"""Synthetic gate tests: not measured performance evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from regression_gate import KINDS, PASS, evaluate, groups, noise, bindings
from continuous_suite import aggregate_admission, required, stage_job
from daily_selection import CELLS, selected_plan
from stage_matrix import canonical_plan
from application_workloads import plan as application_plan
from main import profile_config
from noise_admission import LEGACY_METHOD


def evidence(kind, prefix, mode="formal-loop", started=20):
    rows = []
    for arm in ("left", "right"):
        for repeat in range(7):
            rows.append(dict(arm=arm, cell_id="cell", seed=0, repetition=repeat, role="measure",
                raw_status="Committed", lifecycle_phase="first", process=f"{prefix}-{arm}-{repeat}",
                transactions=1, metrics={"service_ns": 100, "copied_bytes": 0, "peak_memory_bytes": 1000}))
    return {"mode": mode, "workload": kind, "identity": {"kernel": "k", "artifacts": {"guard.txar": "x"}},
            "build": "one", "plan": {"cells": ["cell"]}, "rows": rows, "started": started,
            "rss_missing": [], "rss": [] if kind == "t6" else [{"cell_id": "cell", "seed": 0, "sampled_peak_kib": 100}]}


class GateTests(unittest.TestCase):
    def test_v2_stage_run_uses_stage_validator_not_application_adapter(self):
        from regression_evidence import snapshot
        from t6_scan import write_new
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_new(root / "run.json", {"schema": "txplane.stage-run.v2", "campaign_sha256": None})
            write_new(root / "config/build/build.json", {})
            with patch("stage_experiment.collect", side_effect=ValueError("stage validation required")):
                with self.assertRaisesRegex(ValueError, "stage validation required"):
                    snapshot(root, Path(__file__).resolve().parents[1])

    def fixture(self):
        record = {"created_unix_ns": 10, "resources": {"max_diagnostic_rss_kib": 200, "receipt_regression_percent": 0}, "batches": {}}
        candidates = {}
        for kind in KINDS:
            mode = "application" if kind == "application" else "formal-loop"
            baseline = evidence(kind, "old", mode)
            record["batches"][kind] = {"sources": {"baseline": {"snapshot": baseline}}, "noise": noise(baseline, baseline)}
            candidates[kind] = evidence(kind, "new", mode)
        return record, candidates

    def test_complete_pass_does_not_admit_tails_or_promote_baseline(self):
        record, candidates = self.fixture()
        old = deepcopy(record)
        result = evaluate(record, candidates)
        self.assertEqual(result["status"], PASS)
        self.assertEqual(record, old)
        self.assertFalse(result["baseline_promoted"])
        self.assertEqual(result["tails"], "NOT_ADMITTED")

    def test_legacy_baseline_is_reproducible_but_not_new_candidate_admission(self):
        record, candidates = self.fixture()
        base = record["batches"]["normal"]["sources"]["baseline"]["snapshot"]
        record["batches"]["normal"]["noise"] = noise(base, base, method=LEGACY_METHOD)
        original = deepcopy(record)
        with self.assertRaisesRegex(ValueError, "not current"):
            evaluate(record, candidates)
        self.assertEqual(record, original)

    def test_service_regression_on_fixed_old_version_even_if_current_aa_is_quiet(self):
        record, candidates = self.fixture()
        for row in candidates["normal"]["rows"]:
            row["metrics"]["service_ns"] = 150
        self.assertEqual(evaluate(record, candidates)["status"], "REGRESSION")

    def test_zero_resource_baseline_positive_growth_is_not_divided_away(self):
        for metric, value in (("copied_bytes", 1), ("peak_memory_bytes", 1001)):
            record, candidates = self.fixture()
            candidates["scale"]["rows"][-1]["metrics"][metric] = value
            self.assertEqual(evaluate(record, candidates)["status"], "REGRESSION")

    def test_rss_budget_is_absolute_not_timing_noise(self):
        record, candidates = self.fixture()
        candidates["sensitive"]["rss"][0]["sampled_peak_kib"] = 201
        self.assertEqual(evaluate(record, candidates)["status"], "REGRESSION")

    def test_missing_batch_or_metric_and_duplicate_or_insufficient_repeats_rejected(self):
        edits = [lambda c: c.pop("shape"),
                 lambda c: c["normal"].update(rss=[], rss_missing=[{"cell_id": "cell", "seed": 0}]),
                 lambda c: c["scale"]["rows"][-1]["metrics"].pop("copied_bytes"),
                 lambda c: c["scale"]["rows"].pop(),
                 lambda c: c["scale"]["rows"].append(c["scale"]["rows"][-1])]
        for edit in edits:
            record, candidates = self.fixture(); edit(candidates)
            with self.assertRaises(ValueError): evaluate(record, candidates)

    def test_artifact_drift_mode_swap_pre_registration_samples_and_process_reuse_rejected(self):
        for edit in (lambda c: c["normal"]["identity"]["artifacts"].update({"guard.txar": "changed"}),
                     lambda c: c["normal"].update(mode="reference-aa"),
                     lambda c: c["normal"].update(started=9),
                     lambda c: c["normal"]["rows"][-1].update(process="old-right-6"),
                     lambda c: c["normal"]["rows"][-1].update(transactions=2)):
            record, candidates = self.fixture(); edit(candidates)
            with self.assertRaises(ValueError): evaluate(record, candidates)

    def test_invalid_resource_values_fail_closed(self):
        for value in (None, float("nan"), float("inf"), -1, True):
            data = evidence("normal", "x")
            data["rows"][-1]["metrics"]["peak_memory_bytes"] = value
            with self.assertRaises(ValueError): groups(data, "right")

    def test_daily_all_categories_keep_perf_repeats(self):
        self.assertEqual(set(required("daily")), set(KINDS))
        for kind in KINDS:
            full = application_plan(profile_config("perf")) if kind == "application" else canonical_plan(kind)
            subset = selected_plan(kind, full)
            self.assertTrue(subset["cells"])
            self.assertTrue(all(sum(r["cell_id"] == c["id"] for r in subset["schedule"]) == 7 for c in subset["cells"]))
            if kind != "application": self.assertLess(len(subset["cells"]), len(full["cells"]))
        self.assertEqual(len(selected_plan("t6", canonical_plan("t6"))["cells"]), 2)

    def test_daily_matrix_jobs_use_reference_and_frozen_cell_list(self):
        job = stage_job("sensitive", Path("build"), "unique", "formal-loop", True, "aa")
        self.assertIn("--noise-reference", job["argv"])
        self.assertEqual(job["argv"].count("--cell"), len(CELLS["sensitive"]))

    def test_incomplete_or_rejected_gate_cannot_be_global_pass(self):
        self.assertEqual(aggregate_admission(PASS, "ENGINEERING_MATRIX_NO_REGRESSION", "NO_SERVICE_MEAN_REGRESSION_ABOVE_OBSERVED_NOISE"), "ENGINEERING_CONTINUOUS_NO_REGRESSION")
        self.assertEqual(aggregate_admission("REGRESSION", "ENGINEERING_MATRIX_NO_REGRESSION", "INCOMPLETE"), "REGRESSION")
        self.assertEqual(aggregate_admission(PASS, "NOT_ADMITTED", "NO_SERVICE_MEAN_REGRESSION_ABOVE_OBSERVED_NOISE"), "NOT_ADMITTED")
        self.assertEqual(aggregate_admission(PASS, "ENGINEERING_MATRIX_NO_REGRESSION", "NO_SERVICE_MEAN_REGRESSION_ABOVE_OBSERVED_NOISE",
            {"authorization": "REGRESSION"}), "REGRESSION")
        self.assertEqual(aggregate_admission(PASS, "ENGINEERING_MATRIX_NO_REGRESSION", "NO_SERVICE_MEAN_REGRESSION_ABOVE_OBSERVED_NOISE",
            {"authorization": "NOT_EVALUATED"}), "NOT_ADMITTED")

    def test_bindings_never_allow_partial_or_duplicate_baselines(self):
        for values in ([], ["normal=a", "normal=b"], ["unknown=x"]):
            with self.assertRaises(ValueError): bindings(values)


if __name__ == "__main__": unittest.main()
