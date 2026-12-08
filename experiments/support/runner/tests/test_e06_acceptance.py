import sys
import copy
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from e06_acceptance import (_baseline_table, _formal_dimension_values, _outcome_classes,
                            _sample_statistics, _sampling_capacity, _collect_runs, _coverage,
                            _stage_tables, _has_host_path, _clean_provenance)
from e06_admission import aa_check, probe_check, failure_check
from t6_scan import read, write_new
from e06_cost import CONFIG, POLICY, BASELINES
from test_e06_cost import clocked
from test_stages import sequence


class E06AcceptanceTests(unittest.TestCase):
    def test_engineering_admission_does_not_claim_full_attribution_or_tails(self):
        import e06_acceptance as acceptance
        self.assertTrue(callable(getattr(acceptance, "admission_levels", None)),
                        "engineering readiness has no independent admission path")
        gates = {name: True for name in (
            "coverage", "baseline_equivalence", "probe_overhead", "sample_statistics",
            "provenance", "stage_costs", "aa_noise", "failure_matrix")}
        gates.update(residual=False, tail=False, sampling_capacity=False, uncovered_empty=False)
        levels = acceptance.admission_levels(gates)
        self.assertEqual(levels["engineering"]["status"], "READY_FOR_ENGINEERING_REVIEW")
        self.assertEqual(levels["formal"]["status"], "NOT_ADMITTED")
        self.assertFalse(levels["engineering"]["science_pass"])
        self.assertEqual(set(levels["formal"]["failed_gates"]),
                         {"residual", "tail", "sampling_capacity", "uncovered_empty"})
        for missing in ("coverage", "baseline_equivalence", "probe_overhead", "sample_statistics",
                        "provenance", "stage_costs", "aa_noise", "failure_matrix", "campaign"):
            with self.subTest(gate=missing):
                rejected = acceptance.admission_levels({**gates, missing: False})
                self.assertEqual(rejected["engineering"]["status"], "NOT_ADMITTED")
                self.assertIn(missing, rejected["engineering"]["failed_gates"])
        complete = acceptance.admission_levels({key: True for key in gates})
        self.assertEqual(complete["formal"]["status"], "READY_FOR_FORMAL_PROMOTION")

    def test_engineering_plan_cannot_be_promoted_to_formal_after_sampling(self):
        import e06_acceptance as acceptance
        import inspect
        self.assertIn("plan_level", inspect.signature(acceptance.admission_levels).parameters)
        gates = {name: True for name in (
            "coverage", "baseline_equivalence", "probe_overhead", "sample_statistics",
            "provenance", "stage_costs", "aa_noise", "failure_matrix",
            "residual", "tail", "sampling_capacity", "uncovered_empty")}
        report = acceptance.admission_levels(gates, plan_level="engineering")
        self.assertEqual(report["engineering"]["status"], "READY_FOR_ENGINEERING_REVIEW")
        self.assertEqual(report["formal"]["status"], "NOT_ADMITTED")
        self.assertIn("formal_plan", report["formal"]["failed_gates"])

    def test_engineering_exit_selection_preserves_formal_archive_status(self):
        import e06_acceptance as acceptance
        self.assertTrue(callable(getattr(acceptance, "admission_ready", None)))
        result = {"schema": "txplane.e06-acceptance.v2", "status": "ARCHIVED_NOT_ADMITTED",
                  "admission_levels": {
                      "engineering": {"status": "READY_FOR_ENGINEERING_REVIEW"},
                      "formal": {"status": "NOT_ADMITTED"}}}
        self.assertTrue(acceptance.admission_ready(result, "engineering"))
        self.assertFalse(acceptance.admission_ready(result, "formal"))
        self.assertFalse(acceptance.admission_ready({"status": "ARCHIVED_NOT_ADMITTED"}, "engineering"))
        self.assertTrue(acceptance.admission_ready({"status": "READY_FOR_FORMAL_PROMOTION"}, "formal"))
        with self.assertRaises(ValueError):
            acceptance.admission_ready(result, "anything")

    def test_admission_levels_fail_closed_on_missing_or_unknown_gate(self):
        import e06_acceptance as acceptance
        self.assertTrue(callable(getattr(acceptance, "admission_levels", None)))
        empty = acceptance.admission_levels({})
        self.assertEqual(empty["engineering"]["status"], "NOT_ADMITTED")
        self.assertEqual(empty["formal"]["status"], "NOT_ADMITTED")
        with self.assertRaises(ValueError):
            acceptance.admission_levels({"aa_noise": "PASS"})
        with self.assertRaises(ValueError):
            acceptance.admission_levels({"new_unhandled_gate": True})

    def test_uncovered_replay_rejects_deleted_gap_even_after_resealing(self):
        import e06_acceptance as acceptance
        self.assertTrue(callable(getattr(acceptance, "validate_uncovered", None)),
                        "archive verifier trusts the stored uncovered inventory")
        expected = {"schema": "txplane.e06-uncovered.v1", "items": [
            {"kind": "stage", "name": "auth", "status": "PARTIAL", "sources": ["ledger.stage_authority"]}],
            "pending": ["formal independent repetitions and tail admission"]}
        acceptance.validate_uncovered(copy.deepcopy(expected), expected)
        for forged in ({**expected, "items": []}, {**expected, "pending": []}):
            with self.subTest(forged=forged), self.assertRaisesRegex(ValueError, "uncovered.*replay"):
                acceptance.validate_uncovered(forged, expected)

    def test_probe_controls_must_match_every_plan_and_stratum(self):
        pair = {"cell_id": "a", "role": "measure", "raw_status": "Committed", "lifecycle_phase": "steady"}
        reports = [{"plan_sha256": "one", "comparison": f"probe-{mode}",
                    "chart": {"baseline": "off", "candidate": mode, "pairs": [pair], "overhead": [{}]}}
                   for mode in ("count", "trace")]
        self.assertEqual(probe_check(reports)["status"], "PASS")
        reports[1]["plan_sha256"] = "another-workload"
        self.assertEqual(probe_check(reports)["status"], "NOT_ADMITTED")

    def test_collect_preserves_schedule_and_rejects_reused_runs_or_processes(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / str(i) for i in range(2)]
            for path in paths:
                (path / "config").mkdir(parents=True)
                write_new(path / "config/selection.json", {"plan": {}, "comparison": "direct-copy"})
                write_new(path / "prepare.json", {"environment": {"cpu": 1}})
            values = [({"run_id": str(i)}, {}, [{"sequence": sequence(str(i)), "probe": "direct-copy"}])
                      for i in range(2)]
            with patch("e06_acceptance._collect_one", side_effect=copy.deepcopy(values)):
                _, samples = _collect_runs(paths)
            self.assertEqual([s["sequence"]["repetition"] for s in samples], [0, 0])
            self.assertEqual([s["_source_run_id"] for s in samples], ["0", "1"])
            bound = copy.deepcopy(values)
            bound[0][0]["campaign_sha256"] = "frozen-campaign"
            with patch("e06_acceptance._collect_one", side_effect=bound), self.assertRaisesRegex(ValueError, "campaign.*required"):
                _collect_runs(paths)
            for field in ("run_id", "process"):
                changed = copy.deepcopy(values)
                if field == "run_id":
                    changed[1][0]["run_id"] = "0"
                else:
                    changed[1][2][0]["sequence"]["process_instance_id"] = "0"
                with patch("e06_acceptance._collect_one", side_effect=changed), self.assertRaises(ValueError):
                    _collect_runs(paths)

    def test_multi_run_analysis_does_not_pool_or_rewrite_repetitions(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, samples = [], []
            for index in range(2):
                path = Path(directory) / str(index)
                (path / "config").mkdir(parents=True)
                write_new(path / "run.json", {"run_id": str(index)})
                write_new(path / "config/selection.json", {"plan": {}, "comparison": "reference-aa"})
                paths.append(path)
                for arm in ("reference-a", "reference-b"):
                    samples.append({"_source_run_index": index, "_source_run_id": str(index),
                                    "probe": arm, "sequence": clocked(f"{index}-{arm}")})
            with patch("e06_cost.frozen_config", return_value=(read(CONFIG/POLICY), read(CONFIG/BASELINES))):
                chart, _, rows, residuals = _stage_tables(paths[0], samples, paths)
            self.assertEqual(len(chart["comparison_reports"]), 2)
            self.assertEqual({r["run_id"] for r in rows}, {"0", "1"})
            self.assertEqual({r["repetition"] for r in residuals}, {0})
            self.assertEqual(chart["overhead"], [])

    def test_coverage_uses_each_runs_arms_and_exact_task_set(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            matrix = root / "matrix.json"
            write_new(matrix, {"dimensions": {}, "sampling": {"independent_process_sequences": 1}})
            paths, samples = [], []
            for index, arm in enumerate(("direct-copy", "ipc-copy")):
                path = root / str(index)
                (path / "config").mkdir(parents=True)
                (path / "raw/0").mkdir(parents=True)
                write_new(path / "raw/0/attempt.json", {})
                write_new(path / "config/selection.json", {"plan": {"cells": []},
                    "jobs": [{"identity": {"cell_id": "synthetic", "seed": 1, "repetition": 0}, "probe": arm}]})
                paths.append(path)
                samples.append({"_source_run_index": index, "probe": arm, "sequence": sequence(str(index))})
            def report():
                return _coverage(paths[0], samples, matrix, run_paths=paths)
            self.assertEqual(report()["status"], "COVERAGE_COMPLETE")
            samples[1]["sequence"]["cell_id"] = "wrong-but-same-count"
            self.assertEqual(report()["status"], "COVERAGE_INCOMPLETE")
            self.assertTrue(report()["missing_jobs"])
            self.assertTrue(report()["extra_jobs"])

    def test_empty_host_path_and_event_payload_do_not_count(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "raw/0").mkdir(parents=True)
            write_new(root / "raw/0/attempt.json", {"probe": "diagnostic"})
            write_new(root / "raw/0/sequence.json", {"e06_host_path": {}})
            with patch("e06_diagnostics.host_path", return_value={"cases": []}):
                self.assertFalse(_has_host_path([root]))
            with patch("e06_diagnostics.host_path", side_effect=ValueError("bad scope")), self.assertRaises(ValueError):
                _has_host_path([root])
        self.assertEqual(_formal_dimension_values({"family": "events", "args": [1, 16]},
                                                  "return_length", [0, 4, 8, 16]), set())

    def test_aa_requires_each_stratum_and_a_preregistered_ceiling(self):
        pairs = [{"cell_id": "a", "role": "measure", "raw_status": "Committed",
                  "lifecycle_phase": "steady-state", "seed": 1, "repetition": i,
                  "off_mean_ns": 100, "on_mean_ns": 101} for i in range(7)]
        reports = [{"comparison": "reference-aa", "chart": {"comparison": "reference-aa", "pairs": pairs}}]
        self.assertEqual(aa_check(reports)["threshold_status"], "NOT_FROZEN")
        self.assertEqual(aa_check(reports, 2)["status"], "PASS")
        self.assertEqual(aa_check(reports, .1)["status"], "NOT_ADMITTED")
        reports.append({"comparison": "direct-copy", "chart": {"pairs": [{**pairs[0], "cell_id": "b"}]}})
        self.assertEqual(aa_check(reports, 2)["missing_strata"][0][1], "b")
        reports[0]["chart"]["pairs"] = pairs[:4] + [{**row, "cell_id": "b"} for row in pairs[:3]]
        self.assertFalse(aa_check(reports, 2)["calibration_complete"])

    def test_transport_and_coarse_deltas_do_not_pass_probe_gate(self):
        report = {"comparison": "ipc-copy", "chart": {"overhead": [{"delta_percent": 1}]}}
        self.assertEqual(probe_check([report])["rows"], [])
        report.update(comparison="probe", chart={"baseline": "off", "candidate": "coarse-v1", "overhead": [{}]})
        self.assertEqual(probe_check([report])["missing_modes"], ["count", "trace"])

    def test_failure_labels_do_not_prove_rejection_or_pair_coverage(self):
        self.assertEqual(_outcome_classes([{"cell_id": "early-1-reject", "status": "KernelFault"}])[0], set())
        result = failure_check([], _outcome_classes)
        self.assertEqual(result["status"], "NOT_ADMITTED")
        self.assertEqual(result["missing_comparisons"], ["cold-rebuild", "direct-copy", "ipc-copy"])

    def test_failure_gate_requires_both_arms_rollback_and_same_operation_retry(self):
        samples = []
        for comparison in ("direct-copy", "ipc-copy", "cold-rebuild"):
            for arm in ("left", "right"):
                for cell, status in (("early-1-reject", "Rejected(InvalidEffect)"),
                                     ("late-1-reject", "Rejected(InvalidEffect)"),
                                     ("depth-4-oog", "Rejected(ResourceExhausted)")):
                    tx = {"module": "test", "function": "operation", "payload_hex": "01", "role": "measure", "resource_limit": 100,
                          "objects_before": [{"value": 1}], "objects_after": [{"value": 1}],
                          "receipt": {"transaction_id": 1, "raw_status": status,
                                      "changed_objects": [], "created_objects": [], "deleted_objects": [], "events": []}}
                    retry = {**copy.deepcopy(tx), "role": "recovery", "receipt": {"raw_status": "Committed"}}
                    samples.append({"_source_run_id": comparison, "_comparison": comparison, "probe": arm,
                                    "sequence": {"cell_id": cell, "transactions": [tx, retry]}})
        self.assertEqual(failure_check(samples, _outcome_classes)["status"], "PASS")
        deterministic = copy.deepcopy(samples)
        for sample in deterministic:
            tx, recovery = sample["sequence"]["transactions"]
            retry = copy.deepcopy(tx)
            retry["receipt"]["transaction_id"] = 2
            recovery["function"] = "minimal"
            sample["sequence"]["transactions"] = [tx, retry, recovery]
        self.assertEqual(failure_check(deterministic, _outcome_classes)["status"], "PASS")
        deterministic[0]["sequence"]["transactions"].pop(1)
        self.assertEqual(failure_check(deterministic, _outcome_classes)["status"], "NOT_ADMITTED")
        for change in (
            lambda s: s[0]["sequence"]["transactions"][0].update(objects_after=None),
            lambda s: s[0]["sequence"]["transactions"][0]["receipt"].update(events=["leak"]),
            lambda s: s[0]["sequence"]["transactions"][1].update(function="minimal"),
            lambda s: s[0]["sequence"]["transactions"][1].update(resource_limit=1000),
            lambda s: s.pop(),
        ):
            value = copy.deepcopy(samples)
            change(value)
            self.assertEqual(failure_check(value, _outcome_classes)["status"], "NOT_ADMITTED")

    def test_dirty_build_is_not_redeemed_by_clean_run_commit(self):
        clean = {"source_dirty": False, "build_source_dirty": False, "source_commit": "abc",
                 "build_source_commit": "abc", "run_build_sha256": "123"}
        self.assertTrue(_clean_provenance(clean))
        for key, value in (("build_source_dirty", True), ("source_commit", "different"), ("source_dirty", True)):
            self.assertFalse(_clean_provenance({"runs": [clean, {**clean, key: value}]}))

    def test_sample_statistics_keeps_effective_rejected_and_abnormal(self):
        value = sequence()
        rejected = sequence("rejected")
        rejected["transactions"][0]["receipt"]["raw_status"] = "Rejected(InvalidEffect)"
        abnormal = sequence("abnormal")
        abnormal["transactions"][0]["receipt"]["raw_status"] = "VmExecutionFailed"
        result = _sample_statistics([
            {"probe": "coarse-v1", "sequence": value},
            {"probe": "coarse-v1", "sequence": rejected},
            {"probe": "coarse-v1", "sequence": abnormal},
        ])
        self.assertEqual(result["counts"]["effective"], 1)
        self.assertEqual(result["counts"]["rejected"], 1)
        self.assertEqual(result["counts"]["abnormal"], 1)

    def test_baseline_table_never_promotes_unexecuted_registry_rows(self):
        registry = {
            "baselines": {"baselines": [{
                "id": "B-COLD", "status": "IMPLEMENTED_REQUIRES_RUN_EVIDENCE",
                "comparison_kind": "internal-paired", "equivalence_scope": "transaction",
                "claims_supported": [], "claims_not_supported": [], "falsifier": "missing reset",
            }]}
        }
        result = _baseline_table(registry, "probe")
        self.assertEqual(result["status"], "BASELINES_INCOMPLETE")
        self.assertEqual(result["rows"][0]["execution_status"], "NOT_OBSERVED")

    def test_baseline_table_accumulates_independent_comparison_runs(self):
        registry = {"baselines": {"baselines": [
            {"id": "B-DIRECT-COPY", "status": "IMPLEMENTED_REQUIRES_RUN_EVIDENCE",
             "comparison_kind": "internal-paired", "equivalence_scope": "transaction",
             "claims_supported": [], "claims_not_supported": [], "falsifier": "mismatch"},
            {"id": "B-IPC-COPY", "status": "IMPLEMENTED_REQUIRES_RUN_EVIDENCE",
             "comparison_kind": "internal-paired", "equivalence_scope": "transaction",
             "claims_supported": [], "claims_not_supported": [], "falsifier": "mismatch"},
        ]}}
        result = _baseline_table(registry, "direct-copy", comparisons=["direct-copy", "ipc-copy"])
        self.assertEqual(result["status"], "ALL_REQUIRED_BASELINES_OBSERVED")
        self.assertEqual({row["execution_status"] for row in result["rows"]}, {"OBSERVED_ACROSS_RUNS"})

    def test_formal_dimensions_are_explicit_and_fail_closed(self):
        levels = [4096, 16384, 65536]
        self.assertEqual(_formal_dimension_values({"pages": 4}, "object_bytes", levels), {16384})
        self.assertEqual(_formal_dimension_values({"depth": 2}, "call_depth", [1, 2, 4]), {2})
        self.assertEqual(_formal_dimension_values({}, "call_depth", [1, 2, 4]), set())

    def test_failure_gate_classifies_resource_exhausted_as_deep_oog(self):
        classes, statuses = _outcome_classes([
            {"cell_id": "compute-1000", "status": "Committed"},
            {"cell_id": "early-1-reject", "status": "Rejected(InvalidEffect)"},
            {"cell_id": "late-1-reject", "status": "Rejected(InvalidEffect)"},
            {"cell_id": "depth-4-oog", "status": "Rejected(ResourceExhausted)"},
        ])
        self.assertEqual(classes, {"success", "early-reject", "late-reject", "deep-oog"})
        self.assertIn("Rejected(ResourceExhausted)", statuses)

    def test_sampling_capacity_blocks_formal_p99_without_segmented_receipts(self):
        matrix = {
            "tail_admission": {
                "minimum_sequences": 7,
                "p95": {"minimum_samples_per_sequence": 200},
                "p99": {"minimum_samples_per_sequence": 2000},
            }
        }
        result = _sampling_capacity(matrix, {
            "max_measured_samples_per_sequence": 20,
        })
        # The chain sequence budget now admits the frozen p99 target; this
        # fixture is still short because it only observed 20 samples.
        self.assertEqual(result["status"], "INSUFFICIENT_OBSERVED_SAMPLES")
        self.assertEqual(result["chain_sequence_transaction_limit"], 4096)


if __name__ == "__main__":
    unittest.main()
