"""Testing the process boundaries of the real paired adapter; mock tests are not recorded as evidence of object execution."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1]))
import loop_pair


class LoopPairTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.sample = self.root / "sample"
        self.contract = self.root / "workload.json"
        source = Path(__file__).parents[3] / "workloads/opt003-fib-diagnostic.json"
        self.contract.write_bytes(source.read_bytes())
        self.identity = patch.object(loop_pair, "verify_frozen", return_value={})
        self.identity.start()
        self.addCleanup(self.identity.stop)

    def run_pair(self):
        return loop_pair.run_pair(self.root / "artifacts", self.contract, self.sample)

    def test_serial_commands_use_only_frozen_paths_and_clean_environment(self):
        with patch.dict(loop_pair.os.environ, {"RISCV_ITEXT": "1", "TXPLANE_FIB_BPA": "wrong"}):
            with patch.object(loop_pair.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
                result = self.run_pair()
        self.assertEqual(run.call_count, 2)
        for variant, call in zip(("reference", "candidate"), run.call_args_list):
            self.assertEqual(call.args[0][0], str(self.root / "artifacts" / variant))
            self.assertNotIn("RISCV_ITEXT", call.kwargs["env"])
            self.assertEqual(call.kwargs["env"]["TXPLANE_FIB_BPA"], str(self.root / "artifacts/bpa"))
            self.assertIn("--semantic-samples", call.args[0])
            self.assertEqual(call.kwargs["cwd"], self.sample)
        self.assertEqual(result["terminal_status"], "recorded")
        self.assertIs(result["timing_valid"], False)
        self.assertNotIn("semantic_pass", result)

    def test_nonzero_exit_is_retained_for_independent_oracle(self):
        with patch.object(loop_pair.subprocess, "run", return_value=SimpleNamespace(returncode=2)):
            result = self.run_pair()
        self.assertEqual(result["attempts"][0]["returncode"], 2)
        self.assertEqual((self.sample / "candidate.exit").read_text(), "2\n")
        self.assertNotIn("science_pass", result)

    def test_security_uses_same_frozen_module_and_explicit_hook(self):
        contract = json.loads(self.contract.read_text())
        contract["security_hook"] = "call-enter"
        self.contract.write_text(json.dumps(contract))
        with patch.object(loop_pair, "verify_frozen", return_value={"security_txar": {}}), \
             patch.object(loop_pair.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            self.run_pair()
        for call in run.call_args_list:
            command = call.args[0]
            self.assertEqual(command[command.index("--security-txar") + 1],
                             str(self.root / "artifacts/security_txar"))
            self.assertEqual(command[command.index("--security-hook") + 1], "call-enter")

    def test_security_declaration_mismatch_never_starts_child(self):
        original = json.loads(self.contract.read_text())
        for contract, identity in [
                (original | {"security_hook": "call-enter"}, {}),
                (original, {"security_txar": {}}),
                (original | {"security_hook": "unknown"}, {"security_txar": {}}),
                (original | {"security_hook": None}, {"security_txar": {}})]:
            with self.subTest(contract=contract, identity=identity):
                self.contract.write_text(json.dumps(contract))
                with patch.object(loop_pair, "verify_frozen", return_value=identity), \
                     patch.object(loop_pair.subprocess, "run") as run:
                    with self.assertRaises(ValueError): self.run_pair()
                    run.assert_not_called()

    def test_cross_domain_uses_its_frozen_bpa_without_fib_fallback(self):
        contract = json.loads(self.contract.read_text())
        contract["guest"] = "cross-domain"
        self.contract.write_text(json.dumps(contract))
        with patch.object(loop_pair.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            self.run_pair()
        for call in run.call_args_list:
            self.assertIn("cross-domain", call.args[0])
            self.assertNotIn("TXPLANE_FIB_BPA", call.kwargs["env"])
            self.assertEqual(call.kwargs["env"]["TXPLANE_CALL_ROUTER_BPA"], str(self.root / "artifacts/bpa"))

    def test_timeout_preserves_partial_attempt_and_stops_pair(self):
        with patch.object(loop_pair.subprocess, "run", side_effect=subprocess.TimeoutExpired("mock", 60)) as run:
            result = self.run_pair()
        self.assertEqual(run.call_count, 1)
        self.assertEqual(result["terminal_status"], "incomplete")
        self.assertEqual(result["attempts"][0]["outcome"], "timeout")
        self.assertEqual((self.sample / "reference.exit").read_text(), "124\n")

    def test_reentry_uses_only_its_explicit_frozen_bpa(self):
        contract = json.loads(self.contract.read_text())
        contract["guest"] = "reentry"
        self.contract.write_text(json.dumps(contract))
        with patch.object(loop_pair.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            self.run_pair()
        for call in run.call_args_list:
            self.assertIn("reentry", call.args[0])
            self.assertNotIn("TXPLANE_FIB_BPA", call.kwargs["env"])
            self.assertNotIn("TXPLANE_CALL_ROUTER_BPA", call.kwargs["env"])
            self.assertEqual(call.kwargs["env"]["TXPLANE_REENTRY_BPA"], str(self.root / "artifacts/bpa"))

    def test_loop_mix_uses_only_its_explicit_frozen_bpa(self):
        contract = json.loads(self.contract.read_text())
        contract["guest"] = "loop-mix"
        self.contract.write_text(json.dumps(contract))
        with patch.object(loop_pair.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            self.run_pair()
        for call in run.call_args_list:
            self.assertIn("loop-mix", call.args[0])
            self.assertEqual({k for k in call.kwargs["env"] if k.endswith("_BPA")}, {"TXPLANE_LOOP_MIX_BPA"})
            self.assertEqual(call.kwargs["env"]["TXPLANE_LOOP_MIX_BPA"], str(self.root / "artifacts/bpa"))

    def test_rejects_boolean_numeric_parameter_before_execution(self):
        contract = json.loads(self.contract.read_text())
        contract["count"] = True
        self.contract.write_text(json.dumps(contract))
        with patch.object(loop_pair.subprocess, "run") as run:
            with self.assertRaises(ValueError): self.run_pair()
            run.assert_not_called()

    def test_object_effects_uses_only_its_explicit_bpa(self):
        contract = json.loads(self.contract.read_text())
        contract["guest"] = "object-effects"
        self.contract.write_text(json.dumps(contract))
        with patch.object(loop_pair.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            self.run_pair()
        for call in run.call_args_list:
            self.assertIn("object-effects", call.args[0])
            self.assertEqual({k for k in call.kwargs["env"] if k.endswith("_BPA")}, {"TXPLANE_OBJECT_EFFECTS_BPA"})

    def test_refuses_overwrite_of_prior_evidence(self):
        self.sample.mkdir()
        (self.sample / "reference.log").write_text("prior")
        with patch.object(loop_pair.subprocess, "run") as run:
            with self.assertRaises(ValueError): self.run_pair()
            run.assert_not_called()
        self.assertEqual((self.sample / "reference.log").read_text(), "prior")

    def test_object_bulk_uses_only_its_explicit_bpa(self):
        contract = json.loads(self.contract.read_text())
        contract["guest"] = "object-bulk"
        self.contract.write_text(json.dumps(contract))
        with patch.object(loop_pair.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            self.run_pair()
        for call in run.call_args_list:
            self.assertIn("object-bulk", call.args[0])
            self.assertEqual({k for k in call.kwargs["env"] if k.endswith("_BPA")}, {"TXPLANE_OBJECT_EFFECTS_BPA"})
            self.assertEqual(call.kwargs["env"]["TXPLANE_OBJECT_EFFECTS_BPA"], str(self.root / "artifacts/bpa"))

    def test_runner_empty_logs_are_retained(self):
        self.sample.mkdir()
        for name in ("stdout.log", "stderr.log"):
            (self.sample / name).touch()
        with patch.object(loop_pair.subprocess, "run", return_value=SimpleNamespace(returncode=0)):
            self.run_pair()
        self.assertEqual((self.sample / "stdout.log").read_bytes(), b"")
        self.assertEqual((self.sample / "stderr.log").read_bytes(), b"")


if __name__ == "__main__":
    unittest.main()
