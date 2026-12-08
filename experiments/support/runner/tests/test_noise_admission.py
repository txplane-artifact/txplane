"""Synthetic policy tests only; these data are NEVER performance evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from noise_admission import calibrate, admit, LEGACY_METHOD, validate_policy
from stage_experiment import jobs, recorded_paths


def chart(comparison="reference-aa", ratio=1.01):
    return {"comparison": comparison, "pairs": [dict(cell_id="test", role="measure", raw_status="Committed",
        lifecycle_phase="first-invoke", seed=1, repetition=i, off_mean_ns=100, on_mean_ns=100 * ratio) for i in range(7)]}


class NoiseTests(unittest.TestCase):
    def test_one_noisy_pair_cannot_admit_doubled_candidate_latency(self):
        reference = chart()
        reference["pairs"][-1]["on_mean_ns"] = 10000
        original = deepcopy(reference)
        with self.assertRaisesRegex(ValueError, "INSUFFICIENT_MEASUREMENT"):
            calibrate(reference)
        self.assertEqual(original, reference)
        # Old policy may be reproduced as historical evidence, not admitted.
        legacy = calibrate(reference, method=LEGACY_METHOD)
        self.assertGreater(legacy["strata"][0]["allowed_regression_percent"], 190)
        with self.assertRaisesRegex(ValueError, "not current"):
            admit(chart("formal-loop", 2), legacy)

    def test_ceiling_is_inclusive_and_symmetric(self):
        for left, right in ((95, 105), (105, 95)):
            reference = chart()
            for row in reference["pairs"]:
                row.update(off_mean_ns=left, on_mean_ns=right)
            policy = calibrate(reference)
            validate_policy(policy)
            self.assertEqual(policy["strata"][0]["noise_envelope_percent"], 10)
            reference["pairs"][0].update(on_mean_ns=right + (1 if right > left else -1))
            with self.assertRaisesRegex(ValueError, "INSUFFICIENT_MEASUREMENT"):
                calibrate(reference)

    def test_changed_policy_or_forged_calibration_cannot_bypass_ceiling(self):
        for edit in (lambda p: p["method"].update(maximum_aa_noise_percent=200),
                     lambda p: p["strata"][0].update(allowed_regression_percent=199),
                     lambda p: p["strata"][0]["symmetric_deltas_percent"].__setitem__(0, 100),
                     lambda p: p["strata"][0]["symmetric_deltas_percent"].__setitem__(0, float("nan")),
                     lambda p: p["strata"].clear()):
            policy = deepcopy(calibrate(chart()))
            edit(policy)
            with self.assertRaises(ValueError): admit(chart("formal-loop", 2), policy)

    def test_archive_keeps_original_request_paths_without_mutating_hash_inputs(self):
        request = {"bpa": "/copy/build/handoff/a.bpa", "kernel": "/copy/build/handoff/kernel.elf",
                   "module_input": {"path": "/copy/build/handoff/function/a.txar", "sha256": "unchanged"}}
        original = deepcopy(request)
        restored = recorded_paths(request, Path("/copy/build"), "/original/config/build")
        self.assertEqual(request, original)
        self.assertEqual(restored["bpa"], "/original/config/build/handoff/a.bpa")
        self.assertEqual(restored["module_input"], {"path": "/original/config/build/handoff/function/a.txar", "sha256": "unchanged"})
        for origin in ("relative", "/bad/../namespace"):
            with self.assertRaises(ValueError): recorded_paths(request, Path("/copy/build"), origin)
        request["kernel"] = "/external/kernel.elf"
        with self.assertRaises(ValueError): recorded_paths(request, Path("/copy/build"), "/original")

    def test_aa_pairs_have_distinct_rotated_arms(self):
        plan = {"schema": "txplane.sensitive.plan.v1", "cells": [{"id": "a"}],
                "schedule": [{"cell_id": "a", "seed": 1, "repetition": i} for i in range(2)]}
        self.assertEqual([j["probe"] for j in jobs(plan, "reference-aa")],
                         ["diagnostic", "reference-a", "reference-b", "reference-b", "reference-a"])

    def test_thresholds_from_reference_only_and_all_pairs_retained(self):
        reference = chart()
        reference["pairs"][-1]["on_mean_ns"] = 105
        policy = calibrate(reference)
        self.assertEqual(policy["strata"][0]["noise_envelope_percent"], 5 / 102.5 * 100)
        saved = deepcopy(policy)
        for ratio, expected in ((1.2, "REGRESSION"), (1.001, "WITHIN_OBSERVED_NOISE"),
                                (0.7, "IMPROVEMENT_ABOVE_OBSERVED_NOISE")):
            result = admit(chart("static-validation", ratio), policy)
            self.assertEqual(result["strata"][0]["status"], expected)
            self.assertFalse(result["science_pass"])
            self.assertEqual(policy, saved)

    def test_reject_candidate_as_calibration_empty_short_nonfinite_and_duplicate(self):
        for change in (lambda c: c.update(comparison="formal-loop"), lambda c: c["pairs"].clear(),
                       lambda c: c["pairs"].pop(), lambda c: c["pairs"].append(c["pairs"][0]),
                       lambda c: c["pairs"][0].update(off_mean_ns=float("nan")),
                       lambda c: c["pairs"][0].update(on_mean_ns=0)):
            invalid = chart(); change(invalid)
            with self.assertRaises(ValueError): calibrate(invalid)

    def test_no_mixing_lifecycle_status_or_missing_coverage(self):
        policy = calibrate(chart())
        for key in ("cell_id", "role", "raw_status", "lifecycle_phase"):
            invalid = chart("formal-loop")
            invalid["pairs"][0][key] = "different"
            with self.assertRaises(ValueError): admit(invalid, policy)
        short = chart("formal-loop"); short["pairs"].pop()
        self.assertEqual(admit(short, policy)["status"], "INSUFFICIENT_PAIRS")


if __name__ == "__main__": unittest.main()
