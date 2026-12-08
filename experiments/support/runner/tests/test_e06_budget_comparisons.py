import copy
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e06_budget_calibration as calibration
from main import profile_config
from sensitive_workloads import plan
from stage_experiment import select


class CalibrationComparisons(unittest.TestCase):
    def test_selected_comparison_uses_full_requests_and_one_pair(self):
        selected = select(plan(profile_config("e06-formal")), ["ipc-oog"])
        before = copy.deepcopy(selected)
        expected = {
            "reference-aa": ["diagnostic", "reference-a", "reference-b"],
            "cold-rebuild": ["diagnostic", "retained", "cold-rebuild"],
            "direct-copy": ["diagnostic", "transport-reference", "direct-copy"],
            "ipc-copy": ["diagnostic", "transport-reference", "ipc-copy"],
            "probe-count": ["diagnostic", "off", "count"],
            "probe-trace": ["diagnostic", "off", "trace"],
        }
        for comparison, probes in expected.items():
            with self.subTest(comparison=comparison):
                jobs = calibration.calibration_jobs(selected, comparison=comparison)
                self.assertEqual([job["probe"] for job in jobs], probes)
                self.assertEqual({(job["identity"]["seed"], job["identity"]["repetition"])
                                  for job in jobs}, {(0, 0)})
                self.assertEqual(selected, before)
                self.assertEqual(selected["cells"][0]["transactions"], 4005)
                self.assertEqual(selected["cells"][0]["failure_sequence"]["measure"], 2000)
                self.assertEqual(len(selected["schedule"]), 7)

    def test_unsupported_comparison_is_rejected_before_output(self):
        selected = select(plan(profile_config("e06-formal")), ["minimal"])
        for comparison in ("formal-loop", "unknown"):
            with self.subTest(comparison=comparison):
                with self.assertRaisesRegex(ValueError, "unsupported.*comparison"):
                    calibration.calibration_jobs(selected, comparison=comparison)
                with tempfile.TemporaryDirectory() as directory:
                    output = Path(directory) / "output"
                    with self.assertRaisesRegex(ValueError, "unsupported.*comparison"):
                        calibration.run(Path(directory) / "missing-build", output, ["minimal"],
                                        comparison=comparison)
                    self.assertFalse(output.exists())

    def test_transport_calibration_rejects_missing_receiver_and_preserves_receipt_bytes(self):
        from test_e06_transport import fixture
        sequence = fixture()
        sequence["cell_id"] = "ipc-read-reject"
        sequence["transactions"][1].update(function="ipc_forward", payload_hex="01000000")
        for tx in sequence["transactions"]:
            tx["receipt"].update(trace=[], canonical_receipt_hex=(b"RCPT" + bytes([tx["receipt"]["transaction_id"]])).hex())
        expected = [tx["receipt"]["canonical_receipt_hex"] for tx in sequence["transactions"]]
        self.assertEqual(calibration.transport_receipts(sequence), expected)
        changed = copy.deepcopy(sequence)
        changed["transactions"][1]["receipt"]["canonical_receipt_hex"] += "ff"
        self.assertNotEqual(calibration.transport_receipts(changed), expected)
        sequence["e06_transport"]["transactions"][0]["receiver_reads"] = 0
        with self.assertRaisesRegex(ValueError, "real copied receiver"):
            calibration.transport_receipts(sequence)


    def test_run_rejects_actual_missing_ipc_receiver(self):
        self.run_bad_transport(
            lambda value: value["e06_transport"]["transactions"][0].update(receiver_reads=0),
            "real copied receiver")

    def test_run_rejects_changed_canonical_receipt(self):
        self.run_bad_transport(
            lambda value: value["transactions"][1]["receipt"].update(canonical_receipt_hex="52435054ff"),
            "transport changed canonical receipt")

    def run_bad_transport(self, corrupt, message):
        import contextlib
        import json
        from unittest.mock import patch
        from test_e06_transport import fixture
        selected = select(plan(profile_config("e06-formal")), ["ipc-read-reject"])
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as patches:
            build = Path(directory) / "build"
            (build / "handoff").mkdir(parents=True)
            (build / "handoff/plan.json").write_text(json.dumps(selected))
            (build / "handoff/manifest.json").write_text("{}")
            output = Path(directory) / "output"
            def capture(argv, *_args):
                request = json.loads(Path(argv[-2]).read_text())
                mode = request["mode"]
                value = fixture(mode)
                value["cell_id"] = "ipc-read-reject"
                value["transactions"][1].update(function="ipc_forward", payload_hex="01000000")
                for tx in value["transactions"]:
                    tx["receipt"].update(trace=[], canonical_receipt_hex="52435054")
                if mode == "ipc-copy":
                    corrupt(value)
                Path(argv[-1]).write_text(json.dumps(value))
                return 0, 1.0, "finished"
            def seal(path):
                (path / "checksums.json").write_text('{"files": {}}')
            replacements = {
                "stage.prepare": None,
                "check_build": {"driver_sha256": "0" * 64, "source_dirty": False},
                "stage.shared.host_environment": {"affinity": [14], "topology": {}},
                "performance_host.snapshot": {},
                "lifecycle.integrity": None, "lifecycle.unchanged": None,
                "validate_sequence": None, "check_business": [], "comparable": {},
            }
            for name, value in replacements.items():
                patches.enter_context(patch("e06_budget_calibration." + name, return_value=value))
            patches.enter_context(patch("e06_diagnostics.validate"))
            patches.enter_context(patch("e06_budget_calibration.performance_host.exclusive", side_effect=contextlib.nullcontext))
            patches.enter_context(patch("e06_budget_calibration.lifecycle.seal", side_effect=seal))
            patches.enter_context(patch("e06_budget_calibration.lifecycle.invoke", side_effect=capture))
            patches.enter_context(patch("e06_budget_calibration.stage.request_for", side_effect=
                lambda _bundle, _build, _plan, job, *_args, **_kwargs:
                    {"mode": "ipc-copy" if job["probe"] == "ipc-copy" else "reference"}))
            with self.assertRaisesRegex(ValueError, message):
                calibration.run(build, output, ["ipc-read-reject"], comparison="ipc-copy")
            self.assertFalse((output / "calibration.json").exists())
            self.assertEqual(json.loads((output / "interrupted.json").read_text())["status"], "CALIBRATION_FAILED")

if __name__ == "__main__":
    unittest.main()
