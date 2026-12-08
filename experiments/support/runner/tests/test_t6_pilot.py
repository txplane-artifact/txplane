"""Pilot selection/gating tests. All invented receipts stay in disposable unit fixtures."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import t6_experiment as adapter
from benchmark_stats import analyze, render
from main import profile_config
from t6_scan import encoded, plan, read, select_plan, sha, validate_selection, write_new
from t6_scan_oracle import verify
from test_t6_scan import sample_report


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.full = plan(profile_config("perf"))
        self.pilot = select_plan(self.full, "d2-partial-c1-b4")

    def test_matched_pair_is_selected_before_execution(self):
        original = encoded(self.full)
        self.assertEqual(select_plan(self.full), self.full)
        self.assertEqual([c["id"] for c in self.pilot["cells"]], ["d1-separate-c1-b4", "d2-partial-c1-b4"])
        self.assertEqual(self.pilot["coverage"], {"cells": 2, "independent_sequences": 14, "measured_transactions": 280})
        self.assertEqual(self.pilot["sampling"], self.full["sampling"])
        self.assertEqual(self.pilot["artifacts"], self.full["artifacts"])
        ids = {c["id"] for c in self.pilot["cells"]}
        self.assertEqual(self.pilot["schedule"], [s for s in self.full["schedule"] if s["cell_id"] in ids])
        validate_selection(self.full, self.pilot)
        self.assertEqual(encoded(self.full), original)

    def test_all_candidates_have_a_matched_baseline(self):
        for cell in self.full["cells"]:
            if cell["variant"] != "d1-separate":
                selected = select_plan(self.full, cell["id"])
                self.assertEqual({(c["calls"], c["object_bytes"]) for c in selected["cells"]},
                                 {(cell["calls"], cell["object_bytes"])})
                validate_selection(self.full, selected)

    def test_invalid_selection_and_mutations_rejected(self):
        for candidate in ("typo", "d1-separate-c1-b4", "d2-partial-c2-b4"):
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                select_plan(self.full, candidate)
        with self.assertRaises(ValueError):
            select_plan(self.pilot, "d2-partial-c1-b4")
        for change in (lambda p: p["cells"].pop(0), lambda p: p["schedule"].reverse(),
                       lambda p: p["sampling"].update(warmup_transactions=0),
                       lambda p: p["coverage"].update(cells=16),
                       lambda p: p["selection"].update(parent_plan_sha256="other"),
                       lambda p: p["selection"].update(kind="arbitrary-filter"),
                       lambda p: p["selection"].update(baseline_cell="d1-separate-c8-b4096")):
            invalid = deepcopy(self.pilot); change(invalid)
            with self.assertRaisesRegex(ValueError, "projection"):
                validate_selection(self.full, invalid)

    def test_business_oracle_requires_the_full_build_plan(self):
        artifacts, report = sample_report(self.pilot)
        artifacts["plan_sha256"] = sha(encoded(self.full))
        verdict = verify(self.pilot, artifacts, "test-manifest", report, allow_test=True, full_plan=self.full)
        self.assertEqual(verdict["validated_sequences"], 14)
        with self.assertRaisesRegex(ValueError, "build plan"):
            verify(self.pilot, artifacts, "test-manifest", report, allow_test=True)
        with self.assertRaisesRegex(ValueError, "synthetic"):
            verify(self.pilot, artifacts, "test-manifest", report, full_plan=self.full)
        report["sequences"].pop()
        with self.assertRaisesRegex(ValueError, "missing/extra"):
            verify(self.pilot, artifacts, "test-manifest", report, allow_test=True, full_plan=self.full)

    def test_pilot_statistics_are_not_full_matrix_coverage(self):
        _, report = sample_report(self.pilot)
        for sequence in report["sequences"]:
            sequence["sequence_id"] = sequence["process_instance_id"]
            for tx in sequence["transactions"]:
                tx["lifecycle_phase"] = "materials-reused-new-session"
                if sequence["cell_id"] == "d2-partial-c1-b4":
                    tx["service_end_ns"] += 1  # Slower candidate is valid evidence too.
        chart = analyze(self.pilot, report, run_id="unit-pilot")
        self.assertEqual(len(chart["rows"]), 4)
        self.assertEqual(chart["actual_cells"], 2)
        self.assertTrue(all(r["independent_pairs"] == 7 for r in chart["rows"]))
        self.assertTrue(all(r["improvement_percent"] < 0 for r in chart["rows"] if r["cell_id"].startswith("d2") and r["metric"] == "service_ns"))
        self.assertTrue(all(r["p95_ns"] is None and r["p99_ns"] is None for r in chart["latency_distributions"]))
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "chart"
            render(output, chart)
            self.assertIn("paired-cell pilot", (output / "report.html").read_text())
            self.assertNotIn("full 16-cell matrix", (output / "report.html").read_text())


class PilotGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.pilot = self.root / "pilot"
        self.bundle = self.root / "bundle"
        self.pilot_bundle = self.pilot / "config/build"
        self.full = plan(profile_config("perf"))
        self.selected = select_plan(self.full, "d2-partial-c1-b4")
        for directory in (self.bundle, self.pilot_bundle):
            directory.mkdir(parents=True)
            write_new(directory / "build.json", {"unit_test": True})
        write_new(self.pilot / "prepare.json", {"environment": {"affinity": [0]}})
        write_new(self.pilot / "status.json", {"state": "verified"})
        write_new(self.pilot / "checksums.json", {"unit_test": True})
        (self.pilot / "derived").mkdir()
        write_new(self.pilot / "derived/verification.json", {"status": "MEASUREMENTS_VALIDATED",
                  "raw_checksums_sha256": adapter.lifecycle.digest(self.pilot / "checksums.json")})
        # The gate's control flow is isolated from the separately tested raw/build admission.
        for name, value in (("context", ({"run_id": "unit-pilot"}, self.pilot_bundle, {}, self.selected)),
                            ("collect_readonly", ({"from_sealed_raw": True}, False)),
                            ("validate_report", {})):
            mock = patch.object(adapter, name, return_value=value)
            setattr(self, name, mock.start())
            self.addCleanup(mock.stop)
        statistics = patch.object(adapter.performance_stats, "analyze", return_value={"comparisons": []})
        statistics.start()
        self.addCleanup(statistics.stop)

    def gate(self):
        return adapter.pilot_reference(self.pilot, self.bundle, self.full, {"affinity": [0]})

    def update(self, relative, value):
        (self.pilot / relative).write_bytes(encoded(value))

    def test_reference_revalidates_raw_and_does_not_reuse_samples(self):
        before = {p: p.read_bytes() for p in self.pilot.rglob("*") if p.is_file()}
        reference = self.gate()
        self.assertFalse(reference["sample_reuse"])
        self.assertEqual(reference["coverage"]["cells"], 2)
        self.assertEqual(reference["report_sha256"], sha(encoded({"from_sealed_raw": True})))
        self.validate_report.assert_called_once_with(self.pilot_bundle, {}, self.selected, {"from_sealed_raw": True})
        self.assertTrue(all(p.read_bytes() == data for p, data in before.items()))

    def test_unverified_pilot_rejected(self):
        self.update("status.json", {"state": "semantic-fail"})
        with self.assertRaisesRegex(ValueError, "not verified"):
            self.gate()

    def test_wrong_build_rejected(self):
        (self.bundle / "build.json").write_bytes(encoded({"different": True}))
        with self.assertRaisesRegex(ValueError, "same recorded build"):
            self.gate()

    def test_wrong_host_rejected(self):
        self.update("prepare.json", {"environment": {"affinity": [1]}})
        with self.assertRaisesRegex(ValueError, "host differs"):
            self.gate()

    def test_wrong_sampling_rejected(self):
        self.full = plan(profile_config("quick"))
        with self.assertRaisesRegex(ValueError, "projection"):
            self.gate()

    def test_full_run_is_not_a_pilot(self):
        self.context.return_value = ({"run_id": "unit-full"}, self.pilot_bundle, {}, self.full)
        with self.assertRaisesRegex(ValueError, "paired-cell"):
            self.gate()

    def test_stale_verification_rejected(self):
        self.update("checksums.json", {"changed": True})
        with self.assertRaisesRegex(ValueError, "sealed raw"):
            self.gate()

    def test_missing_or_invalid_raw_rejected(self):
        self.collect_readonly.return_value = (None, True)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.gate()
        self.collect_readonly.return_value = ({}, False)
        self.validate_report.side_effect = ValueError("invalid raw")
        with self.assertRaisesRegex(ValueError, "invalid raw"):
            self.gate()

    def test_failed_gate_creates_no_run(self):
        config = {"workload_plan": self.full, "profile": {"probe_mode": "off", "warmup": 0, "name": "perf"}}
        (self.bundle / "handoff").mkdir()
        write_new(self.bundle / "handoff/plan.json", self.full)
        with patch.object(adapter, "check_build", return_value={}), \
             patch.object(adapter, "host_environment", return_value={"affinity": [0]}), \
             patch.object(adapter.lifecycle, "run_path") as run_path:
            self.update("status.json", {"state": "semantic-fail"})
            with self.assertRaisesRegex(ValueError, "not verified"):
                adapter.prepare(config, self.bundle, "must-not-exist", self.pilot)
            run_path.assert_not_called()
