"""E08 admission, canonical projection and missing-backend behavior."""
import copy
import importlib.util
import json
from pathlib import Path
from unittest.mock import patch
import sys
import tempfile
import unittest

SUPPORT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SUPPORT))
import e08_oracle
import e08_batch
import e08_archive_oracle

spec = importlib.util.spec_from_file_location("e08_test_runner", SUPPORT / "main.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class E08Tests(unittest.TestCase):
    def test_projection_ignores_physical_values_but_preserves_semantics(self):
        raw = {"before": {"version": 1}, "after": {"version": 2}, "slot": 12,
               "receipt": {"status": "Committed", "gas_consumed": 10, "fee": {"amount": 10},
                           "failure": None, "events": [{"frame": 4, "payload": [7]}, {"frame": 5, "payload": [8]}],
                           "changed_objects": [1], "created_objects": [], "deleted_objects": []}}
        other = copy.deepcopy(raw)
        other["slot"] = 200
        other["receipt"]["events"][0]["frame"] = 40
        other["receipt"]["events"][1]["frame"] = 50
        self.assertEqual(e08_oracle.projection(raw), e08_oracle.projection(other))
        for field, value in (("gas_consumed", 11), ("status", "Rejected"), ("fee", {"amount": 11})):
            changed = copy.deepcopy(other)
            changed["receipt"][field] = value
            self.assertNotEqual(e08_oracle.projection(raw), e08_oracle.projection(changed))
        other["receipt"]["events"][1]["frame"] = 40
        self.assertNotEqual(e08_oracle.projection(raw), e08_oracle.projection(other))

    def test_native_admission_requires_frozen_driver_and_no_paper(self):
        e = next(e for e in runner.registries() if e["id"] == "E08")
        for case in e["case_configs"]:
            if case["id"] not in e08_batch.NATIVE:
                continue
            config = runner.resolved(e, case, runner.profile_config("quick"))
            runner.executable(config)
            self.assertGreaterEqual(config["profile"]["timeout_seconds"], 300)
            changed = copy.deepcopy(config)
            changed["case"]["command"] = ["true"]
            with self.assertRaises(runner.Invalid):
                runner.executable(changed)
            changed = copy.deepcopy(config)
            changed["profile"]["paper_candidate"] = True
            with self.assertRaises(runner.Invalid):
                runner.executable(changed)

    def test_failed_backend_build_is_retained_without_fake_pass(self):
        from argparse import Namespace
        original = runner.RESULTS
        with tempfile.TemporaryDirectory() as temporary:
            runner.RESULTS = Path(temporary)
            try:
                e = next(e for e in runner.registries() if e["id"] == "E08")
                c = next(c for c in e["case_configs"] if c["id"] == "E08-E")
                config = runner.resolved(e, c, runner.profile_config("quick"))
                args = Namespace(profile="quick", resume=False, skip_existing=False, run_id=None,
                                 batch_id="missing-backend", action="all", case="E08-E")
                with patch("e08_batch.e01_build.build", side_effect=ValueError("backend unavailable")):
                    with self.assertRaisesRegex(ValueError,"backend unavailable"):
                        e08_batch.lifecycle(args, [config], runner)
                summary = runner.read(runner.RESULTS / "E08/quick/batches/missing-backend/summary.json")
                self.assertEqual(summary["state"], "infrastructure-fail")
                self.assertEqual(summary["reason"], "backend unavailable")
                self.assertTrue(list((runner.RESULTS/"E08/quick/batches/missing-backend").glob("failure-*.json")))
                self.assertFalse(list(runner.RESULTS.rglob("result.json")))
            finally:
                runner.RESULTS = original

    def test_incomplete_archive_cannot_pass(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "config").mkdir()
            (root / "config/effective.json").write_text(json.dumps({"e08": {"runs": {}}}))
            (root / "result.json").write_text(json.dumps({"references": [], "rebuilt": []}))
            with self.assertRaisesRegex(ValueError, "inventory"):
                e08_archive_oracle.verify_archive(root, root)


if __name__ == "__main__":
    unittest.main()
