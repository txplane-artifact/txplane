"""Synthetic tail diagnostics; these vectors are never benchmark evidence."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from e06_acceptance import _stage_tables
from e06_cost import BASELINES, CONFIG, POLICY, freeze_config, tail
from test_e06_cost import clocked
from t6_scan import ROOT, read, sha, write_new


class TailDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.policy = read(CONFIG / POLICY)

    def test_sequence_quantiles_retain_process_identity_and_sample_counts(self):
        clusters = {f"process-{i}": [100] * 2000 for i in reversed(range(7))}
        clusters["process-3"] = [100] * 1980 + [200] * 20
        report = tail(clusters, self.policy, 99)
        self.assertIn("sequence_quantiles", report)
        rows = report["sequence_quantiles"]
        self.assertEqual([row["process_instance_id"] for row in rows],
                         [f"process-{i}" for i in range(7)])
        self.assertEqual([row["sample_count"] for row in rows], [2000] * 7)
        self.assertAlmostEqual(rows[3]["quantile_ns"], 101)
        self.assertEqual(report["status"], "ENGINEERING_DIAGNOSTIC")
        self.assertIsNotNone(report["ns"])

    def test_diagnostics_preserve_spread_boundary_and_failed_null(self):
        for last, status, value, spread in (
                (120, "ENGINEERING_DIAGNOSTIC", 120, .2),
                (121, "UNSTABLE", None, .21)):
            with self.subTest(last=last):
                clusters = {f"process-{i}": [100] * 2000 for i in range(7)}
                clusters["process-6"] = [last] * 2000
                report = tail(clusters, self.policy, 99)
                self.assertEqual(report["status"], status)
                self.assertEqual(report["ns"], value)
                self.assertEqual(report["relative_spread"], spread)
                self.assertIn("sequence_quantiles", report)
                self.assertEqual(report["sequence_quantiles"][-1], {
                    "process_instance_id": "process-6", "sample_count": 2000,
                    "quantile_ns": last})

    def test_insufficient_sequences_keep_counts_without_admitting_tail(self):
        for clusters, expected in (
                ({"single": [100] * 2000}, [{"process_instance_id": "single",
                    "sample_count": 2000, "quantile_ns": 100}]),
                ({"empty": []}, [{"process_instance_id": "empty",
                    "sample_count": 0, "quantile_ns": None}]),
                ({}, [])):
            with self.subTest(processes=list(clusters)):
                report = tail(clusters, self.policy, 99)
                self.assertEqual(report["status"], "INSUFFICIENT_INDEPENDENT_SAMPLES")
                self.assertIsNone(report["ns"])
                self.assertIn("sequence_quantiles", report)
                self.assertEqual(report["sequence_quantiles"], expected)
                self.assertIn("relative_spread", report)
                self.assertIsNone(report["relative_spread"])

    def test_stage_table_exports_diagnostics_with_run_and_stratum_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory)
            freeze_config(run)
            write_new(run / "config/build/source-files.json", {
                str((CONFIG / name).relative_to(ROOT)): sha((CONFIG / name).read_bytes())
                for name in (POLICY, BASELINES)})
            write_new(run / "run.json", {"run_id": "synthetic-tail-run"})
            write_new(run / "config/selection.json", {"plan": {}, "comparison": "reference-aa"})
            samples = [{"probe": arm, "sequence": clocked(arm)}
                       for arm in ("reference-a", "reference-b")]
            _, _, rows, _ = _stage_tables(run, samples)
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(row["run_id"], "synthetic-tail-run")
            self.assertEqual(row["cell_id"], "synthetic")
            self.assertEqual(row["role"], "measure")
            for percentile in (95, 99):
                key = f"p{percentile}"
                self.assertEqual(row[key + "_status"], "INSUFFICIENT_INDEPENDENT_SAMPLES")
                self.assertIsNone(row[key + "_ns"])
                self.assertIn(key + "_relative_spread", row)
                self.assertIsNone(row[key + "_relative_spread"])
                self.assertIn(key + "_sequence_quantiles", row)
                self.assertEqual(row[key + "_sequence_quantiles"], [{
                    "process_instance_id": row["arm"], "sample_count": 1,
                    "quantile_ns": 100}])


if __name__ == "__main__":
    unittest.main()
