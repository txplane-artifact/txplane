"""Presentation gates; synthetic values are never experiment evidence."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import domain_plot


def fixture():
    cases = [dict(id=f"size-{size}", factor="size", value=size, variant="group",
                  shape="no-callback", temperature="warm") for size in (3, 4, 8)]
    stats = dict(status="diagnostic", n=5, independent_clusters=1,
                 quantiles={name: dict(estimate=50 if name == "p50" else None,
                    diagnostic_estimate=50, ci95=[45, 55], qualified=False,
                    unavailable_reasons=["insufficient independent clusters"])
                    for name in ("p50", "p95", "p99")})
    summary = dict(schema="txplane.domain-tradeoff.summary.v1", profile="quick",
                   statistics={c["id"]: deepcopy(stats) for c in cases},
                   metric_statistics={c["id"]: {m: deepcopy(stats) for m in ("cpu_ns", "gas")} for c in cases})
    return {"cases": cases, "profile": "quick"}, summary


def qualified_fixture():
    plan, summary = fixture()
    plan["profile"] = summary["profile"] = "paper"
    populations = list(summary["statistics"].values()) + [stats for metrics in summary["metric_statistics"].values()
                                                        for stats in metrics.values()]
    for stats in populations:
        stats.update(status="qualified", n=10000, independent_clusters=20)
        for q in stats["quantiles"].values():
            q.update(qualified=True, estimate=50, unavailable_reasons=[])
    summary["timing_calibration"] = {case["id"] + "::performance::off":
        dict(service={"status": "resolved"}, process_cpu={"status": "resolved"}) for case in plan["cases"]}
    return plan, summary


class DomainPlotTests(unittest.TestCase):
    def test_current_output_keeps_diagnostic_p95_only_and_prints_primary_pairs(self):
        from domain_experiment import run_plan
        from domain_workloads import sampling_aliases
        plan, _ = run_plan("paper")
        plan["cases"] = [row for row in plan["cases"] if row["factor"] == "deployment"
                         and row["temperature"] == "warm" and row["shape"] == "no-callback"]
        plan["performance_aliases"] = sampling_aliases(plan)
        stats = fixture()[1]["statistics"]["size-3"]
        summary = dict(schema="txplane.domain-tradeoff.summary.v1",profile="paper",
                       statistics={row["id"]: stats for row in plan["cases"]}, timing_calibration={})
        for row in plan["cases"]:
            summary["timing_calibration"][row["id"] + "::performance::off"] = {"service": {"status": "resolved"}}
        ids = [row["id"] for row in plan["cases"]]
        summary["paired_comparisons"] = {ids[0]+"::"+ids[1]: {"wall_ns": dict(status="paired-ci-available",
            independent_pairs=20, delta=dict(estimate=-1,ci95=[-4,3]))}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            for name, obj in (("config/plan.json", plan), ("derived/summary.json", summary)):
                target = path / name
                target.parent.mkdir()
                target.write_text(json.dumps(obj))
            report = domain_plot.report(path)
            dest = path / "derived/domain-report"
            self.assertNotIn("p99", (dest / "metrics.tsv").read_text())
            self.assertIn("p95\t50\t45\t55\tFalse", (dest / "metrics.tsv").read_text())
            self.assertIn("20\t-1\t-4\t3\tpaired-ci-available", (dest / report["paired_effects"]).read_text())
            self.assertIn("missing", (dest / report["paired_effects"]).read_text())

    def test_missing_or_unresolved_clocks_cannot_publish_qualified_intervals_or_tails(self):
        for status in (None, "requires-legal-batching-or-coarser-stage", "insufficient-stage-observations", "invalid-block"):
            with self.subTest(status=status):
                plan, summary = qualified_fixture()
                key = "size-3::performance::off"
                summary["timing_calibration"].pop(key)
                if status is not None:
                    summary["timing_calibration"][key] = dict(service={"status": status}, process_cpu={"status": status})
                points = [p for p in domain_plot.rows(plan, summary) if p["case_id"] == "size-3"]
                for point in points:
                    if point["metric"] == "gas":
                        self.assertTrue(point["qualified"])
                        continue
                    self.assertFalse(point["qualified"])
                    self.assertEqual(point["status"], "diagnostic")
                    self.assertEqual(point["estimate"], 50 if point["quantile"] == "p50" else None)
                    self.assertIsNone(point["ci95_low"])
                    self.assertIsNone(point["ci95_high"])
                    self.assertIn(status or "missing", point["unavailable_reasons"])

    def test_wall_and_cpu_resolution_are_independent(self):
        for clock, metric in (("service", "wall_ns"), ("process_cpu", "cpu_ns")):
            with self.subTest(clock=clock):
                plan, summary = qualified_fixture()
                summary["timing_calibration"]["size-3::performance::off"][clock]["status"] = "unresolved"
                for point in domain_plot.rows(plan, summary):
                    affected = point["case_id"] == "size-3" and point["metric"] == metric
                    self.assertEqual(point["qualified"], not affected)
                    if affected:
                        self.assertIn(clock, point["unavailable_reasons"])

    def test_alias_uses_canonical_clock_without_promoting_alias_or_trace_calibration(self):
        plan, summary = qualified_fixture()
        alias = dict(plan["cases"][0], id="duplicate-control")
        plan["cases"].append(alias)
        plan["performance_aliases"] = {alias["id"]: "size-3"}
        summary["statistics"][alias["id"]] = deepcopy(summary["statistics"]["size-3"])
        summary["metric_statistics"][alias["id"]] = deepcopy(summary["metric_statistics"]["size-3"])
        for suffix in ("performance::off", "calibration::off", "performance::trace", "stages::off"):
            summary["timing_calibration"][alias["id"] + "::" + suffix] = dict(service={"status": "unresolved"})
        points = [p for p in domain_plot.rows(plan, summary) if p["case_id"] == alias["id"]]
        self.assertTrue(all(p["qualified"] and p["sampling_case_id"] == "size-3" for p in points))
        summary["timing_calibration"].pop("size-3::performance::off")
        for name in ("duplicate-control::performance::off", "size-3::calibration::off",
                     "size-3::performance::trace", "size-3::stages::off"):
            summary["timing_calibration"][name] = dict(service={"status": "resolved"}, process_cpu={"status": "resolved"})
        points = [p for p in domain_plot.rows(plan, summary) if p["case_id"] == alias["id"] and p["metric"] != "gas"]
        self.assertTrue(all(not p["qualified"] and "missing" in p["unavailable_reasons"] for p in points))

    def test_nonpaper_profiles_remain_diagnostic_even_with_resolved_clocks_and_qualified_statistics(self):
        for profile in ("quick", "debug", "perf"):
            with self.subTest(profile=profile):
                plan, summary = qualified_fixture()
                plan["profile"] = summary["profile"] = profile
                points = domain_plot.rows(plan, summary)
                self.assertTrue(all(not p["qualified"] and p["status"] == "diagnostic" for p in points))
                self.assertTrue(all(p["estimate"] is None for p in points if p["quantile"] != "p50"))
                self.assertTrue(all("diagnostic only" in p["unavailable_reasons"] for p in points))

    def test_unqualified_tails_and_invalid_populations_never_become_points(self):
        plan, summary = fixture()
        # Even an erroneously present tail estimate cannot bypass qualification.
        summary["statistics"]["size-3"]["quantiles"]["p99"]["estimate"] = 99
        summary["statistics"]["size-4"]["status"] = "invalid"
        del summary["statistics"]["size-8"]
        points = domain_plot.rows(plan, summary)
        self.assertEqual(len(points), 27)
        self.assertTrue(all(p["estimate"] is None for p in points if p["quantile"] != "p50"))
        self.assertTrue(all(p["estimate"] is None for p in points
                            if p["metric"] == "wall_ns" and p["case_id"] in ("size-4", "size-8")))
        self.assertEqual(next(p for p in points if p["metric"] == "wall_ns"
                              and p["case_id"] == "size-3" and p["quantile"] == "p50")["estimate"], 50)

    @unittest.skipUnless(importlib.util.find_spec("matplotlib"), "install experiment plotting requirements")
    def test_report_renders_only_diagnostic_median_and_removes_stale_tail(self):
        plan, summary = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            (run / "config").mkdir()
            (run / "derived/domain-report").mkdir(parents=True)
            (run / "config/plan.json").write_text(json.dumps(plan))
            (run / "derived/summary.json").write_text(json.dumps(summary))
            stale = run / "derived/domain-report/old-p99.svg"
            stale.write_text("stale")
            result = domain_plot.report(run)
            self.assertEqual(result["status"], "complete")
            self.assertEqual(result["figures"], ["size-no-callback-warm-p50.svg"])
            self.assertEqual(len(result["omitted_tails"]), 2)
            self.assertFalse(stale.exists())
            svg = (run / "derived/domain-report" / result["figures"][0]).read_text()
            self.assertIn("diagnostic; inference gate not met", svg)
            self.assertIn("n=5; k=1*", svg)
            self.assertIn("Process CPU time (ms)", svg)
            table = (run / "derived/domain-report/metrics.tsv").read_text()
            self.assertEqual(len(table.splitlines()), 28)
            self.assertEqual(result["summary_sha256"], domain_plot.digest(run / "derived/summary.json"))


if __name__ == "__main__":
    unittest.main()
