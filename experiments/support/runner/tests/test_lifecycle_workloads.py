import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import lifecycle_workloads as w
from lifecycle_report import render_details
from workload_protocol import request_for


class LifecycleTests(unittest.TestCase):
    def plan(self):
        return w.plan({"warmup": 0, "repetitions": 1, "seeds": [7]})

    def test_bounded_grid_and_frozen_controls(self):
        p = self.plan()
        self.assertEqual(len(p["cells"]), 12)
        self.assertEqual(p["definition"]["contract"], "contract-examples/txplane_perf_sensitive")
        cells = {c["id"]: c for c in p["cells"]}
        self.assertEqual(cells["persistent-updates-256"]["transactions"], 256)
        for failure in ("early", "late", "deep"):
            c = cells["recovery-"+failure]
            self.assertEqual(c["recovery"], 4)
            reference = p["report_policy"]["cells"][c["id"]]["baseline_cell"]
            self.assertEqual(cells[reference]["security"], c["security"])
        self.assertFalse(p["science_pass"])
        self.assertEqual([p["report_policy"]["cells"][f"distribution-{n}"]["scales"][0]["x"] for n in (1,4,8)], [1,4,8])

    def test_formal_snapshot_reconstructs_inner_sequence(self):
        profile = {"name": "e06-formal", "warmup": 0, "repetitions": 7,
                   "seeds": [0], "sequence": {"warmup_transactions": 5,
                   "measured_transactions": 2000},
                   "e06_execution": {"diagnostic_timeout_seconds": 1800,
                   "timing_timeout_seconds": 3600,
                   "calibration_max_utilization_percent": 80}}
        frozen = w.plan(profile)
        self.assertEqual(w.plan(w.profile_from_snapshot(frozen)), frozen)
        self.assertIn("execution_budget", frozen)
        self.assertEqual(frozen["execution_budget"]["timing_timeout_seconds"], 3600)

    def test_requests_keep_four_followups_and_latest_version_imports(self):
        p = self.plan()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"handoff").mkdir()
            manifest = {"entries": {c["id"]: {"entry_id": i} for i,c in enumerate(p["cells"])},
                        "files": {name: {"sha256": "test-only"} for name in
                                  ("artifacts/sensitive.bpa", "kernel.elf", "security/early-reject.txar", "security/late-reject.txar")}}
            (root/"handoff/manifest.json").write_text(json.dumps(manifest))
            for c in p["cells"]:
                r = request_for(root, p, c, {"seed": 7, "repetition": 0, "diagnostic": True, "cell_id": c["id"]}, "fixture")
                self.assertTrue(r["lifecycle_pilot"])
                self.assertEqual(len(r["steps"]), c["transactions"])
                if c.get("recovery"):
                    self.assertEqual([s["role"] for s in r["steps"]], ["measure"]+4*["recovery"])
                if c["family"] == "updates":
                    self.assertEqual(r["genesis"], "rw-zero")
                    self.assertTrue(all(s["access"] == "Write" for s in r["steps"]))

    def test_report_keeps_failed_position_and_missing_rss(self):
        chart = {"transaction_timeline": [{"cell_id": "test", "sequence_id": "a", "seed": 7, "repetition": 0,
                "probe": "off", "transaction_id": 2, "role": "measure", "status": "Rejected(ResourceExhausted)",
                "service_ns": 10, "gas": 5, "instructions": 1}],
                 "diagnostic_resources": [{"process_rss_kib": None}], "diagnostic_path_costs": []}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            render_details(root, chart)
            self.assertIn("Rejected(ResourceExhausted)", (root/"transaction-timeline.tsv").read_text())
            self.assertIsNone(json.loads((root/"diagnostic-resources.json").read_text())[0]["process_rss_kib"])
            handoff = json.loads((root/"optimization-handoff.json").read_text())
            self.assertFalse(handoff["science_pass"])
            self.assertIn("unsupported", handoff["OPT-002"]["status"])
