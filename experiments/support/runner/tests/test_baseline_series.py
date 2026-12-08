from copy import deepcopy
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from baseline_series import KINDS, validate_transition
from baseline_bootstrap import reference_jobs
from stage_matrix import BATCHES


class SeriesTests(unittest.TestCase):
    def test_bootstrap_keeps_all_aa_before_candidates_and_calibration_before_application(self):
        jobs = reference_jobs(Path("/tmp/reference"))
        modes = [name for name, _ in jobs]
        self.assertEqual(modes[:5], [k+"-reference-aa" for k in BATCHES])
        self.assertEqual(modes[5:10], [k+"-formal-loop" for k in BATCHES])
        self.assertLess(modes.index("application-calibrate"), modes.index("application-reference"))

    def fixture(self):
        old = {"created_unix_ns": 1, "resources": {"rss": 10}, "batches": {}}
        plan = {"schema": "txplane.baseline-series-plan.v1", "created_unix_ns": 2,
                "resources": {"rss": 10}, "batches": {}}
        new = {"created_unix_ns": 4, "resources": {"rss": 10}, "batches": {}}
        for kind in KINDS:
            identity = dict(kernel="k", artifacts={"bpa": "new"}, host_build={})
            expected = dict(identity=identity, plan={}, source_files_sha256="s", driver_sha256="d",
                            comparison_breaks=["artifacts"])
            plan["batches"][kind] = expected
            old["batches"][kind] = {"sources": {"baseline": {"snapshot": {
                "identity": identity | {"artifacts": {"bpa": "old"}}, "plan": {}}}}}
            snap = dict(identity=identity, plan={}, started=3, build=dict(source_files_sha256="s",
                        driver_sha256="d", kernel_sha256="k", host_build={}))
            new["batches"][kind] = {"sources": {role: {"snapshot": deepcopy(snap)} for role in ("baseline", "aa_left", "aa_right")}}
        return plan, old, new

    def test_artifact_transition_is_break_not_gain(self):
        p, old, new = self.fixture()
        self.assertTrue(all(r["trend"] == "DISCONNECTED" for r in validate_transition(p, old, new)))

    def test_pre_registration_evidence_changed_budget_and_build_rejected(self):
        for edit in (lambda n: n.update(resources={"rss": 20}),
                     lambda n: n["batches"]["application"]["sources"]["aa_left"]["snapshot"].update(started=1),
                     lambda n: n["batches"]["normal"]["sources"]["baseline"]["snapshot"]["build"].update(driver_sha256="bad")):
            p, old, new = self.fixture(); edit(new)
            with self.assertRaises(ValueError): validate_transition(p, old, new)

    def test_cannot_hide_break_or_missing_batch(self):
        p, old, new = self.fixture()
        p["batches"]["application"]["comparison_breaks"] = []
        with self.assertRaises(ValueError): validate_transition(p, old, new)
        p, old, new = self.fixture(); p["batches"].pop("t6")
        with self.assertRaises(ValueError): validate_transition(p, old, new)
