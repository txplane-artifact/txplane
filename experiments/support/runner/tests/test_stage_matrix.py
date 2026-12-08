"""Synthetic admission tests, not performance results."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stage_matrix import BATCHES, canonical_plan, evaluate, protect_output, check_selection, check_reference
from noise_admission import calibrate
from t6_scan import encoded, sha
from observation_coverage import coverage
from test_noise_admission import chart


class MatrixTests(unittest.TestCase):
    def test_cropping_both_matrix_entry_and_selected_plan_cannot_bypass_build_plan(self):
        full = {"cells": [{"id": "a"}, {"id": "b"}]}
        build = {"plan_sha256": sha(encoded(full))}
        entry = {**build, "cells": ["a", "b"]}
        check_selection(build, entry, full)
        cropped = {"cells": [{"id": "a"}]}
        edited = {"plan_sha256": sha(encoded(cropped)), "cells": ["a"]}
        with self.assertRaises(ValueError): check_selection(build, edited, cropped)

    def test_identical_noise_values_do_not_substitute_for_aa_run_identity(self):
        reference = {**chart(), "source_run_id": "aa1", "source_checksums_sha256": "seal1"}
        policy = {**calibrate(reference), "reference_run_id": "aa1", "reference_checksums_sha256": "seal1"}
        check_reference(policy, reference)
        for field in ("reference_run_id", "reference_checksums_sha256"):
            altered = {**policy, field: "different"}
            with self.assertRaises(ValueError): check_reference(altered, reference)

    def test_output_cannot_modify_existing_or_frozen_inputs_even_via_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            frozen = root / "build"
            frozen.mkdir()
            alias = root / "alias"
            alias.symlink_to(frozen, target_is_directory=True)
            existing = root / "old.json"
            existing.touch()
            dangling = root / "dangling.json"
            dangling.symlink_to(root / "absent.json")
            for path in (frozen / "new.json", alias / "new.json", existing, dangling, root / "new.txt"):
                with self.assertRaises(ValueError): protect_output(path, [frozen])
            protect_output(root / "new.json", [frozen])
            self.assertEqual(list(frozen.iterdir()), [])

    def batches(self):
        return {b: {"reference-aa": chart(), "formal-loop": chart("formal-loop")} for b in BATCHES}

    def test_complete_matrix_not_full_optimization_or_science_acceptance(self):
        result = evaluate(self.batches())
        self.assertEqual(result["status"], "ENGINEERING_MATRIX_NO_REGRESSION")
        self.assertFalse(result["science_pass"])
        self.assertEqual(set(result["pending"]), {"OPT-001-full", "OPT-002"})

    def test_noisy_aa_blocks_entire_matrix_before_candidate_admission(self):
        batches = self.batches()
        batches["scale"]["reference-aa"]["pairs"][0]["on_mean_ns"] = 10000
        with self.assertRaisesRegex(ValueError, "INSUFFICIENT_MEASUREMENT"):
            evaluate(batches)

    def test_missing_batch_or_aa_or_candidate_never_passes(self):
        for kind in BATCHES:
            for mode in (None, "reference-aa", "formal-loop"):
                batches = self.batches()
                if mode: del batches[kind][mode]
                else: del batches[kind]
                self.assertEqual(evaluate(batches)["status"], "NOT_ADMITTED")

    def test_failure_marker_gap_and_regression_block_matrix(self):
        for edit in (lambda c: c.update(failure_termination=[{"status": "NOT_OBSERVED"}]),
                     lambda c: c["pairs"][0].update(on_mean_ns=10000),
                     lambda c: c["pairs"].pop()):
            batches = self.batches()
            candidate = batches["sensitive"]["formal-loop"]
            edit(candidate)
            # One outlier alone is retained but does not change median admission.
            if candidate["pairs"][0]["on_mean_ns"] == 10000:
                for r in candidate["pairs"]: r["on_mean_ns"] = 10000
            self.assertEqual(evaluate(batches)["status"], "NOT_ADMITTED")

    def test_required_plans_cover_all_current_cells_and_seven_pairs(self):
        self.assertEqual({b: len(canonical_plan(b)["cells"]) for b in BATCHES},
                         {"t6": 16, "normal": 17, "sensitive": 66, "shape": 31, "scale": 34})
        for kind in BATCHES:
            plan = canonical_plan(kind)
            for cell in plan["cells"]:
                rows = [r for r in plan["schedule"] if r["cell_id"] == cell["id"]]
                self.assertGreaterEqual(len({(r["seed"], r["repetition"]) for r in rows}), 7)

    def test_coverage_names_not_zero_or_whole_family_claim(self):
        chart = {"absolute": [{"stages": [{"name": "vm.reclaim"}]}],
                 "diagnostic_path_costs": [{"observation": {"rows": {"copy.bulk_read_bytes": [1, 4, 0]}}}]}
        original = deepcopy(chart)
        rows = {r["name"]: r for r in coverage(chart)["rows"]}
        self.assertEqual(chart, original)
        self.assertEqual(rows["copy"]["status"], "NAMED_SITES_OBSERVED")
        self.assertEqual(rows["integrity_hash"]["status"], "NOT_OBSERVED")
        self.assertEqual(rows["hardware_mmu"]["status"], "NOT_OBSERVED")
        self.assertEqual(rows["vm.reclaim"]["status"], "OBSERVED")


if __name__ == "__main__": unittest.main()
