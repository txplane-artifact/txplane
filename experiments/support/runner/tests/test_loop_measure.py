"""Testing the boundary of the synthesis process of the measurement collector, no authenticity or performance evidence is generated."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1]))
import loop_measure


class LoopMeasureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.sample = self.root / "sample"
        self.contract = self.root / "workload.json"
        self.contract.write_bytes((Path(__file__).parents[3] / "workloads/opt003-reentry.json").read_bytes())
        for attribute, kwargs in (("verify_frozen", {"return_value": {}}),
                                  ("os.sched_getaffinity", {"side_effect": [{0, 1}, {0}]}),
                                  ("os.sched_setaffinity", {})):
            target = loop_measure
            parts = attribute.split(".")
            for part in parts[:-1]: target = getattr(target, part)
            mock = patch.object(target, parts[-1], **kwargs)
            value = mock.start()
            self.addCleanup(mock.stop)
            if attribute == "os.sched_setaffinity": self.affinity = value

    def run_measurements(self):
        return loop_measure.run_measurements(self.root / "artifacts", self.contract, self.sample)

    def test_schedule_and_clean_uninstrumented_commands(self):
        with patch.object(loop_measure.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            result = self.run_measurements()
        self.assertEqual(run.call_count, 24)
        self.assertEqual([r["variant"] for r in result["attempts"][10:14]],
                         ["reference", "candidate", "candidate", "reference"])
        for variant in ("reference", "candidate"):
            self.assertEqual(sum(r["phase"] == "warmup" and r["variant"] == variant for r in result["attempts"]), 5)
            self.assertEqual(sum(r["phase"] == "measure" and r["variant"] == variant for r in result["attempts"]), 7)
        for call in run.call_args_list:
            self.assertNotIn("--semantic-samples", call.args[0])
            self.assertEqual(call.kwargs["env"]["TXPLANE_REENTRY_BPA"], str(self.root / "artifacts/bpa"))
            self.assertNotIn("TXPLANE_FIB_BPA", call.kwargs["env"])
        self.assertEqual(self.affinity.call_args_list[-1].args, (0, {0, 1}))
        self.assertFalse(result["science_pass"])
        self.assertFalse(result["vm_execution_time_available"])
        self.assertEqual(len(list(self.sample.glob("warmup-*.json"))), 10)

    def test_nonzero_samples_are_kept_not_retried_or_dropped(self):
        with patch.object(loop_measure.subprocess, "run", return_value=SimpleNamespace(returncode=1)) as run:
            result = self.run_measurements()
        self.assertEqual(run.call_count, 24)
        self.assertTrue(all(r["returncode"] == 1 for r in result["attempts"]))
        self.assertFalse(result["science_pass"])

    def test_security_is_identical_for_all_warmup_and_measurement_attempts(self):
        contract = json.loads(self.contract.read_text())
        contract["security_hook"] = "call-enter"
        self.contract.write_text(json.dumps(contract))
        with patch.object(loop_measure, "verify_frozen", return_value={"security_txar": {}}), \
             patch.object(loop_measure.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            self.run_measurements()
        self.assertEqual(run.call_count, 24)
        for call in run.call_args_list:
            command = call.args[0]
            self.assertEqual(command[command.index("--security-txar") + 1],
                             str(self.root / "artifacts/security_txar"))
            self.assertEqual(command[command.index("--security-hook") + 1], "call-enter")
            self.assertNotIn("--semantic-samples", command)

    def test_security_missing_artifact_stops_before_measurement(self):
        contract = json.loads(self.contract.read_text())
        contract["security_hook"] = "call-enter"
        self.contract.write_text(json.dumps(contract))
        with patch.object(loop_measure.subprocess, "run") as run:
            with self.assertRaises(ValueError): self.run_measurements()
            run.assert_not_called()

    def test_timeout_keeps_attempt_and_restores_affinity(self):
        with patch.object(loop_measure.subprocess, "run", side_effect=subprocess.TimeoutExpired("guest", 60)) as run:
            result = self.run_measurements()
        self.assertEqual(run.call_count, 1)
        self.assertEqual(result["terminal_status"], "incomplete")
        self.assertEqual(result["attempts"][0]["returncode"], 124)
        self.assertTrue((self.sample / "warmup-00-reference.json").is_file())
        self.assertEqual(self.affinity.call_args_list[-1].args, (0, {0, 1}))

    def test_spawn_error_is_preserved(self):
        with patch.object(loop_measure.subprocess, "run", side_effect=FileNotFoundError("missing guest")):
            result = self.run_measurements()
        self.assertEqual(result["attempts"][0]["outcome"], "spawn-error")
        self.assertIn("missing guest", (self.sample / "warmup-00-reference.log").read_text())

    def test_last_attempt_timeout_is_still_incomplete(self):
        attempts = [SimpleNamespace(returncode=0)] * 23 + [subprocess.TimeoutExpired("guest", 60)]
        with patch.object(loop_measure.subprocess, "run", side_effect=attempts):
            result = self.run_measurements()
        self.assertEqual(len(result["attempts"]), 24)
        self.assertEqual(result["terminal_status"], "incomplete")

    def test_unavailable_cpu_and_existing_evidence_fail_closed(self):
        with patch.object(loop_measure.os, "sched_getaffinity", return_value={1}):
            with self.assertRaises(ValueError): self.run_measurements()
        self.assertFalse(self.sample.exists())
        self.sample.mkdir()
        (self.sample / "old").write_text("preserve")
        with self.assertRaises(FileExistsError): self.run_measurements()
        self.assertEqual((self.sample / "old").read_text(), "preserve")


if __name__ == "__main__":
    unittest.main()
