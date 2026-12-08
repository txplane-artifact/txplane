from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from phase5_delivery import g7_data, g7_svg, g8_svg
from continuous_suite import required, prepare
from workspace_paths import repository_root
from application_admission import pairs, evaluate
from noise_admission import calibrate


class DeliveryTests(unittest.TestCase):
    def test_application_rejects_noisy_calibration_and_preserves_regression(self):
        key = ("a", "measure", "Committed", "first")
        def sample(prefix, started, value=100):
            return {"identity": {"plan": "x"}, "seal": prefix, "started": started, "ended": started+1,
                "groups": {key: {(0, r): {"value": value, "process": f"{prefix}-{r}"} for r in range(7)}}}
        left, right, candidate = sample("a", 1), sample("b", 3), sample("c", 6, 200)
        record = {"identity": left["identity"], "seals": ["a", "b"], "created_unix_ns": 5,
            "policy": calibrate({"comparison": "reference-aa", "pairs": pairs(left, right)})}
        result = evaluate(record, left, right, candidate, "policy-sha", "candidate")
        self.assertEqual(result["status"], "REGRESSION")
        self.assertFalse(result["science_pass"])
        right["groups"][key][0, 6]["value"] = 10000
        with self.assertRaisesRegex(ValueError, "INSUFFICIENT_MEASUREMENT"):
            evaluate(record, left, right, candidate, "policy-sha", "candidate")

    def test_regression_pairs_reject_host_change_and_reused_process(self):
        key = ("a", "measure", "Committed", "first")
        left = {"identity": {"plan": "x"}, "groups": {key: {(0, 0): {"value": 10, "process": "one"}}}}
        right = {"identity": {"plan": "x"}, "groups": {key: {(0, 0): {"value": 11, "process": "two"}}}}
        self.assertEqual(pairs(left, right)[0]["on_mean_ns"], 11)
        right["identity"] = {"plan": "changed"}
        with self.assertRaises(ValueError): pairs(left, right)
        right["identity"] = left["identity"]
        right["groups"][key][0,0]["process"] = "one"
        with self.assertRaises(ValueError): pairs(left, right)

    def test_historical_heatmap_keeps_missing_and_negative(self):
        chart = {"workload": "t6", "coverage": {"missing_or_invalid_cells": 0},
            "parameters": [{"id": "a", "calls": 1, "object_bytes": 4, "variant": "d1-separate"},
                           {"id": "b", "calls": 1, "object_bytes": 4, "variant": "d2-full"}],
            "comparisons": [{"cell_id": "a", "metric": "service_ns", "improvement_percent": None, "missing_reason": "reference"},
                            {"cell_id": "b", "metric": "service_ns", "improvement_percent": -12, "missing_reason": None}]}
        rows = g7_data(chart)
        svg = g7_svg(rows)
        ET.fromstring(svg)
        self.assertIn("-12.00%", svg)
        self.assertIn("N/A", svg)
        self.assertIn("current-build T6", g7_svg(rows, current=True))
        chart["coverage"]["missing_or_invalid_cells"] = 1
        with self.assertRaises(ValueError): g7_data(chart)

    def test_tradeoff_keeps_independent_points(self):
        rows = [{"id": "two", "budget_entries": 2, "sampled_peak_process_rss_kib": 20000, "service_ns": 20000},
                {"id": "four", "budget_entries": 4, "sampled_peak_process_rss_kib": 30000, "service_ns": 10000}]
        svg = g8_svg(rows)
        ET.fromstring(svg)
        self.assertEqual(svg.count("<circle"), 2)
        self.assertIn("Historical", svg)
        current = g8_svg(rows, current=True)
        self.assertIn("Current-build measurements.", current)
        self.assertNotIn("Historical evidence", current)

    def test_suite_refuses_missing_periodic_builds(self):
        self.assertEqual(set(required("daily")), {"application", "normal", "sensitive", "shape", "scale", "t6"})
        self.assertEqual(len(required("periodic")), 6)
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)/"new"
            args = SimpleNamespace(directory=out, prefix="new", build=[], tier="periodic")
            with self.assertRaises(ValueError): prepare(args)
            self.assertFalse(out.exists())

    def test_nested_archives_find_real_checkout(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/"chain/txplane-chain").mkdir(parents=True)
            (root/"Cargo.toml").touch()
            (root/"chain/txplane-chain/Cargo.toml").touch()
            self.assertEqual(repository_root(root/"target/a/b/tools/main.py"), root)
            self.assertIsNone(repository_root(root.parent/"unknown/main.py"))


if __name__ == "__main__":
    unittest.main()
