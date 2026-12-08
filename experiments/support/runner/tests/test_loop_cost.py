"""E06 Composite Adapter Boundary Test: Diagnose first, then measure."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1]))
import loop_cost
import loop_cost_verify


class LoopCostTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.sample = self.root / "sample"
        self.sample.mkdir()
        self.contract = self.root / "workload.json"
        self.contract.write_text("{}")
        for mock in (patch.object(loop_cost, "verify_frozen", return_value={}),
                     patch.dict(loop_cost.os.environ, {"TXPLANE_SEED": "0", "TXPLANE_ITERATION": "0"})):
            mock.start()
            self.addCleanup(mock.stop)

    def run_cost(self):
        return loop_cost.run(self.root / "artifacts", self.contract, self.sample)

    def test_diagnostic_failure_never_starts_measurement(self):
        with patch.object(loop_cost, "run_pair"), patch.object(loop_cost, "verify", side_effect=ValueError("mismatch")), \
             patch.object(loop_cost, "run_measurements") as measure:
            result = self.run_cost()
        measure.assert_not_called()
        self.assertEqual(result["terminal_status"], "incomplete")
        self.assertEqual(result["error"], "mismatch")
        self.assertTrue((self.sample / "result.json").is_file())

    def test_exact_order_and_no_scientific_claim(self):
        calls = []
        with patch.object(loop_cost, "run_pair", side_effect=lambda *args: calls.append("diagnostic")), \
             patch.object(loop_cost, "verify", side_effect=lambda *args: calls.append("verify")), \
             patch.object(loop_cost, "run_measurements", side_effect=lambda *args: calls.append("measure") or {"terminal_status": "recorded"}):
            result = self.run_cost()
        self.assertEqual(calls, ["diagnostic", "verify", "measure"])
        self.assertEqual(result["case_id"], "E06-LOOP-COST")
        self.assertFalse(result["science_pass"])
        self.assertFalse(result["adoption_eligible"])

    def test_timeout_incomplete_and_old_evidence_preserved(self):
        with patch.object(loop_cost, "run_pair"), patch.object(loop_cost, "verify"), \
             patch.object(loop_cost, "run_measurements", return_value={"terminal_status": "incomplete"}):
            self.assertEqual(self.run_cost()["terminal_status"], "incomplete")
        original = (self.sample / "result.json").read_bytes()
        with self.assertRaises(ValueError): self.run_cost()
        self.assertEqual((self.sample / "result.json").read_bytes(), original)

    def test_independent_wrapper_rejects_forged_metadata(self):
        with patch.object(loop_cost, "run_pair"), patch.object(loop_cost, "verify"), \
             patch.object(loop_cost, "run_measurements", return_value={"terminal_status": "recorded"}):
            result = self.run_cost()
        with patch.object(loop_cost_verify, "verify_frozen", return_value={}), \
             patch.object(loop_cost_verify, "verify_diagnostic"), \
             patch.object(loop_cost_verify, "verify_measurements", return_value={"adoption_eligible": False}):
            self.assertFalse(loop_cost_verify.verify(self.root / "artifacts", self.contract, self.sample)["adoption_eligible"])
            for field, value in (("science_pass", True), ("seed", False), ("terminal_status", "incomplete"),
                                 ("artifacts", {"wrong": "identity"}), ("workload_sha256", "0" * 64)):
                (self.sample / "result.json").write_text(json.dumps({**result, field: value}))
                with self.subTest(field=field), self.assertRaises(ValueError):
                    loop_cost_verify.verify(self.root / "artifacts", self.contract, self.sample)


if __name__ == "__main__":
    unittest.main()
