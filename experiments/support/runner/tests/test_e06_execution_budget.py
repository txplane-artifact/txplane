import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e06_execution_budget import plan_fields, resolve, for_job, check_attempt
from e06_budget_calibration import calibration_jobs, within_budget
from main import profile_config


class BudgetTests(unittest.TestCase):
    def setUp(self):
        self.profile = profile_config("e06-formal")
        self.plan = plan_fields(self.profile)

    def test_both_formal_plans_freeze_budget_without_changing_sampling(self):
        import sensitive_workloads
        import t6_scan
        for builder in (sensitive_workloads.plan, t6_scan.plan):
            before = builder({k: v for k, v in self.profile.items() if k != "e06_execution"})
            after = builder(self.profile)
            self.assertEqual(after.pop("execution_budget"), resolve(self.plan))
            self.assertEqual(before, after)

    def test_phase_deadlines_and_legacy_are_explicit(self):
        self.assertEqual(for_job(self.plan, {"probe":"diagnostic"})["timeout_seconds"], 1800)
        for probe in ("reference-a", "reference-b", "trace", "count", "ipc-copy", "cold-rebuild"):
            self.assertEqual(for_job(self.plan, {"probe":probe})["timeout_seconds"], 3600)
        self.assertEqual(resolve({})["diagnostic_timeout_seconds"], 600)
        self.assertEqual(plan_fields(profile_config("quick")), {})
        with self.assertRaises(ValueError): resolve({}, explicit=True)

    def test_invalid_and_tampered_budgets_are_rejected(self):
        for field in ("diagnostic_timeout_seconds", "timing_timeout_seconds", "calibration_max_utilization_percent"):
            for invalid in (0, -1, True, 1.5, "1200", None):
                changed = copy.deepcopy(self.plan)
                changed["execution_budget"][field] = invalid
                with self.assertRaises(ValueError): resolve(changed)
        for key, value in (("extra", 3), ("schema", "wrong"), ("calibration_max_utilization_percent", 101)):
            changed = copy.deepcopy(self.plan)
            changed["execution_budget"][key] = value
            with self.assertRaises(ValueError): resolve(changed)

    def test_attempt_must_match_frozen_phase_and_timeout(self):
        job = {"probe":"diagnostic"}
        check_attempt(self.plan, job, for_job(self.plan, job))
        for changed in ({}, {"budget_phase":"timing","timeout_seconds":1800},
                        {"budget_phase":"diagnostic","timeout_seconds":600},
                        {"budget_phase":"diagnostic","timeout_seconds":1800.0}):
            with self.assertRaises(ValueError): check_attempt(self.plan, job, changed)

    def test_calibration_never_reduces_requests_or_becomes_seven_repeats(self):
        from sensitive_workloads import plan
        from stage_experiment import select
        full = plan(self.profile)
        selected = select(full, ["depth-1-oog"])
        before = copy.deepcopy(selected)
        jobs = calibration_jobs(selected)
        self.assertEqual([j["probe"] for j in jobs], ["diagnostic", "reference-a", "reference-b"])
        self.assertEqual(selected, before)
        self.assertEqual(selected["cells"][0]["transactions"], 4005)
        self.assertEqual(selected["cells"][0]["resource_limit"], 2_000_000)
        self.assertEqual(len(selected["schedule"]), 7)
        self.assertTrue(within_budget(1440, 1800, 80))
        self.assertFalse(within_budget(1440.1, 1800, 80))
        for value in (-1, float('nan'), float('inf'), True):
            with self.assertRaises(ValueError): within_budget(value, 1800, 80)


if __name__ == "__main__":
    unittest.main()
