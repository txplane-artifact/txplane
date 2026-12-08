"""Synthetic statistics/plot tests, never performance measurements."""
from copy import deepcopy
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import main
import normal_workloads
import sensitive_workloads
import t6_scan
import performance_host
from performance_stats import analyze, policy
from performance_plot import render, g1, g2, scale_panels
from test_t6_scan import sample_report


def synthetic(selected):
    rows = []
    for i, item in enumerate(selected["schedule"]):
        cell = next(c for c in selected["cells"] if c["id"] == item["cell_id"])
        status = "Rejected" if cell.get("group") == "failure-cost" else "Committed"
        txs = [{"role": "measure", "service_start_ns": 0, "service_end_ns": 100 + item["repetition"],
                "lifecycle_phase": "first-invoke", "receipt": {"status": status, "transaction_id": 1, "gas_consumed": 10, "native_instructions": 10}}]
        if cell.get("family") in ("early", "late", "depth"):
            txs.append({**deepcopy(txs[0]), "role": "recovery", "service_start_ns": 200, "service_end_ns": 220})
        rows.append({**item, "diagnostic": False, "sequence_id": f"test:{i}", "process_instance_id": f"test:{i}",
                     "transactions": txs, "measure_start_ns": 0, "measure_end_ns": txs[0]["service_end_ns"]})
    return {"sequences": rows}, {"status": "MEASUREMENTS_VALIDATED"}


class PerformanceTests(unittest.TestCase):
    def setUp(self):
        self.plan = t6_scan.plan(main.profile_config("perf"))
        _, self.report = sample_report(self.plan)
        self.verdict = {"status": "MEASUREMENTS_VALIDATED"}
        for s in self.report["sequences"]:
            s["sequence_id"] = s["process_instance_id"]
            for t in s["transactions"]:
                t["lifecycle_phase"] = "materials-reused-new-session"

    def chart(self):
        return analyze(self.plan, self.report, self.verdict, run_id="test-only")

    def test_full_scope_no_self_pairs_and_tail_claim(self):
        result = self.chart()
        self.assertEqual(result["coverage"], {"planned_cells": 16, "validated_cells": 16, "missing_or_invalid_cells": 0})
        self.assertEqual(len(result["absolute"]), 96)
        refs = [r for r in result["comparisons"] if r["cell_id"].startswith("d1")]
        self.assertTrue(all(not r["pairs"] and "self-pairs" in r["missing_reason"] for r in refs))
        self.assertTrue(all(r["p99_ns"] is None for r in result["latency_distributions"]))

    def test_policy_is_frozen_and_pilot_projection_valid(self):
        partial = t6_scan.select_plan(self.plan, "d2-partial-c1-b4")
        self.assertEqual(partial["report_policy"], policy(partial["cells"], "t6"))
        self.plan["report_policy"]["cells"]["d2-partial-c1-b4"]["baseline_cell"] = "d3-static-c1-b4"
        with self.assertRaisesRegex(ValueError, "policy"):
            self.chart()

    def test_pair_median_is_not_ratio_of_medians(self):
        for s in self.report["sequences"]:
            times = [10, 10, 10, 100, 1000, 1000, 1000] if s["cell_id"].startswith("d1") else [90, 90, 90, 20, 100, 100, 100]
            for t in s["transactions"]:
                t["service_end_ns"] = t["service_start_ns"] + times[s["repetition"]]
        r = next(r for r in self.chart()["comparisons"] if r["cell_id"] == "d2-partial-c1-b4" and r["metric"] == "service_ns")
        self.assertAlmostEqual(r["improvement_percent"], 80)
        self.assertEqual((r["baseline"], r["candidate"]), (100, 90))
        self.assertEqual(len(r["pairs"]), 7)

    def test_zero_baseline_retains_absolute_deltas_not_percentage(self):
        r = next(r for r in self.chart()["comparisons"] if r["cell_id"] == "d2-partial-c1-b4" and r["metric"] == "rejected_tps")
        self.assertEqual(len(r["pairs"]), 7)
        self.assertIsNone(r["improvement_percent"])
        self.assertEqual(r["pairs"][0]["absolute_delta"], 0)

    def test_reused_process_and_duplicate_sample_rejected(self):
        self.report["sequences"][1]["process_instance_id"] = self.report["sequences"][0]["process_instance_id"]
        with self.assertRaisesRegex(ValueError, "reused a process"):
            self.chart()
        self.report["sequences"][1] = deepcopy(self.report["sequences"][0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.chart()

    def test_missing_not_promoted_or_summarized_as_subset(self):
        missing = self.report["sequences"].pop()
        with self.assertRaisesRegex(ValueError, "missing timing repeats"):
            self.chart()
        self.verdict["cells"] = [{"cell_id": c["id"], "status": "FAILED" if c["id"] == missing["cell_id"] else "MEASUREMENTS_VALIDATED"} for c in self.plan["cells"]]
        result = self.chart()
        self.assertEqual(result["coverage"]["missing_or_invalid_cells"], 1)
        self.assertTrue(all(r["value"] is None for r in result["absolute"] if r["cell_id"] == missing["cell_id"]))

    def test_diagnostics_excluded(self):
        before = self.chart()
        self.report["sequences"].append({"diagnostic": True, "transactions": []})
        after = self.chart()
        self.assertEqual(before["absolute"], after["absolute"])
        self.assertEqual(before["comparisons"], after["comparisons"])

    def test_security_declared_references(self):
        plan = normal_workloads.plan(main.profile_config("perf"))
        report, verdict = synthetic(plan)
        result = analyze(plan, report, verdict, run_id="test-only")
        pairs = [r for r in result["comparisons"] if r["metric"] == "service_ns" and r["pairs"]]
        self.assertEqual(len(pairs), 6)
        self.assertTrue(all(r["baseline_cell_id"].endswith("fixed-allow" if r["cell_id"].endswith("checked-allow") else "unbound") for r in pairs))

    def test_failure_primary_absolute_recovery_paired(self):
        plan = sensitive_workloads.plan(main.profile_config("perf"))
        report, verdict = synthetic(plan)
        result = analyze(plan, report, verdict, run_id="test-only")
        rows = [r for r in result["comparisons"] if r["group"] == "failure-cost"]
        self.assertEqual(sum(bool(r["pairs"]) for r in rows), 10)
        self.assertTrue(all(not r["pairs"] for r in rows if r["metric"] != "recovery_service_ns"))
        self.assertTrue(all(r["value"] == 0 for r in result["absolute"] if r["group"] == "failure-cost" and r["metric"] == "success_tps"))
        self.assertGreater(len(scale_panels(result)), 15)

    def test_cross_version_self_pair_not_allowed(self):
        with self.assertRaisesRegex(ValueError, "self/reused"):
            analyze(self.plan, self.report, self.verdict, run_id="a", baseline_report=self.report,
                    baseline_verdict=self.verdict, baseline_run_id="b")

    def test_g2_numeric_axis_spacing_and_missing_segment(self):
        points = [{"x": x, "value": 10, "q25": 9, "q75": 11, "unit": "ns/transaction", "cell_id": str(x), "series": "read"} for x in (1, 4, 16, 64)]
        svg = g2(("service_ns", "pages", "memory"), points)
        coords = [float(v) for v in re.findall(r'data-x="\d+" x="([\d.]+)"', svg)]
        self.assertAlmostEqual((coords[2]-coords[1])/(coords[1]-coords[0]), 4, places=3)
        points[1].update(value=None, q25=None, q75=None)
        svg = g2(("service_ns", "pages", "memory"), points)
        self.assertEqual(svg.count('class="segment"'), 1)
        self.assertIn("N/A", svg)

    def test_new_output_deterministic_and_escape_html(self):
        chart = self.chart()
        chart["run_id"] = '<script>alert("test")</script>'
        with tempfile.TemporaryDirectory() as root:
            a, b = Path(root) / "a", Path(root) / "b"
            render(a, chart); render(b, chart)
            self.assertEqual({p.name: p.read_bytes() for p in a.iterdir()}, {p.name: p.read_bytes() for p in b.iterdir()})
            self.assertIn("&lt;script&gt;", (a / "report.html").read_text())
            self.assertTrue((a / "pairs.tsv").is_file())
            self.assertTrue(list(a.glob("g2-*.svg")))
            with self.assertRaises(FileExistsError): render(a, chart)
            link = Path(root) / "link"; link.symlink_to(a)
            with self.assertRaises(FileExistsError): render(link, chart)

    def test_readonly_integrity_failure_does_not_write_history(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            main.write(path / "status.json", {"state": "verified"})
            original = (path / "status.json").read_bytes()
            with self.assertRaises(OSError): main.integrity(path, readonly=True)
            self.assertEqual((path / "status.json").read_bytes(), original)

    def test_cooperative_lock_serializes_build_and_perf(self):
        with tempfile.TemporaryDirectory() as root, patch.object(performance_host, "ROOT", Path(root)), \
             patch.dict(os.environ, {'TXPLANE_CACHE_ROOT': str(Path(root) / 'cache')}):
            subprocess.run(['git', 'init', '-q', root], check=True)
            with performance_host.exclusive():
                with self.assertRaisesRegex(ValueError, "run serially"):
                    with performance_host.exclusive(): pass
            with performance_host.exclusive(): pass

    def test_shared_activity_lock_blocks_other_checkout(self):
        with tempfile.TemporaryDirectory() as root, \
             patch.dict(os.environ, {'TXPLANE_CACHE_ROOT': str(Path(root) / 'cache')}):
            first, second = Path(root) / 'first', Path(root) / 'second'
            for path in (first, second):
                subprocess.run(['git', 'init', '-q', str(path)], check=True)
            with patch.object(performance_host, 'ROOT', first), performance_host.exclusive():
                with patch.object(performance_host, 'ROOT', second), self.assertRaisesRegex(ValueError, 'run serially'):
                    with performance_host.exclusive(): pass
            with patch.object(performance_host, 'ROOT', second), performance_host.exclusive(): pass


if __name__ == "__main__":
    unittest.main()
