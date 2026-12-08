from pathlib import Path
import csv
import io
import json
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from delivery_archive import files, verify, compare_delivery, compare_report, recompute_residency
from phase5_delivery import g7_data, g7_svg, g8_svg, sealed
from phase4_campaign import historical_id
from long_run import file_sha
from coverage_index import backend_rows, OPTIMIZATION_PENDING
from t6_scan import write_new


class ArchiveTests(unittest.TestCase):
    def delivery(self, root, current=False):
        app = {"workload": "application", "rows": [1]}
        t6 = {"workload": "t6", "coverage": {"missing_or_invalid_cells": 0},
            "source_identity": {"build": "frozen"}, "raw_seal": "raw-sha",
            "parameters": [{"id": "a", "calls": 1, "object_bytes": 4, "variant": "d1-separate"}],
            "comparisons": [{"cell_id": "a", "metric": "service_ns", "improvement_percent": None,
                             "missing_reason": "reference"}]}
        g8 = {"rows": [{"id": "two", "budget_entries": 2, "sampled_peak_process_rss_kib": 20000,
                        "service_ns": 20000}], "pending": ["unmeasured"]}
        arrival = {"results": [{"case": "update", "repetition": 0, "planned": 10, "completed": 9,
            "uncompleted": 1, "offered_rate": 10, "completed_tps": 9, "drain_overrun_ns": 100}]}
        g7 = {"rows": g7_data(t6), "source_identity": t6["source_identity"], "raw_seal": t6["raw_seal"]}
        g8_output = dict(g8, scope=("current-build" if current else "historical") +
                        " same workload bench followup; chain domain-template budgets")
        for name, value in (("g7.json", g7), ("g8.json", g8_output), ("application-perf.json", app), ("arrival.json", arrival)):
            write_new(root/name, value)
        (root/"g7.svg").write_text(g7_svg(g7["rows"], current), encoding="utf-8")
        (root/"g8.svg").write_text(g8_svg(g8["rows"], current), encoding="utf-8")
        stream = io.StringIO(newline="")
        writer = csv.DictWriter(stream, list(arrival["results"][0]), delimiter="\t")
        writer.writeheader(); writer.writerows(arrival["results"])
        (root/"arrival.tsv").write_bytes(stream.getvalue().encode())
        write_new(root/"index.json", {"backend_coverage_version": 1,
            "backends": {"application": backend_rows(), "t6": backend_rows()},
            "optimization_admission": OPTIMIZATION_PENDING, "coverage": {
            "G7": "CURRENT_BUILD_MEASURED_GRID" if current else "HISTORICAL_MEASURED_GRID",
            "G8": "CURRENT_BUILD_MEASURED_RESOURCE_TRADEOFF" if current else "HISTORICAL_MEASURED_RESOURCE_TRADEOFF"}})
        return app, t6, g8, arrival, current, current

    def test_delivery_replay_is_read_only_for_current_and_historical(self):
        for current in (False, True):
            with self.subTest(current=current), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                inputs = self.delivery(root, current)
                before = files(root)
                compare_delivery(root, *inputs)
                self.assertEqual(files(root), before)

    def test_resealed_report_rendering_table_and_coverage_changes_are_rejected(self):
        for name in ("g7.json", "g8.json", "application-perf.json", "arrival.json",
                     "g7.svg", "g8.svg", "arrival.tsv", "index.json"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                inputs = self.delivery(root)
                path = root/name
                if name.endswith(".json"):
                    value = json.loads(path.read_text())
                    if name == "index.json": value["coverage"]["G8"] = "CURRENT_BUILD_MEASURED_RESOURCE_TRADEOFF"
                    else: value["forged"] = True
                    path.write_text(json.dumps(value))
                else:
                    path.write_bytes(path.read_bytes() + b"changed")
                write_new(root/"checksums.json", files(root))
                sealed(root)  # An internally consistent seal alone is insufficient.
                before = files(root)
                with self.assertRaisesRegex(ValueError, "delivery"):
                    compare_delivery(root, *inputs)
                self.assertEqual(files(root), before)

    def test_residency_recomputed_statistics_and_timeline_must_both_match(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            a, b = root/"recorded", root/"rebuilt"
            for p in (a, b):
                p.mkdir(); write_new(p/"report.json", {"service_ns": 10})
                (p/"timeline.tsv").write_text("tx\tlatency\n1\t10\n")
            compare_report(a, b)
            (a/"report.json").write_text('{"service_ns": 1}')
            with self.assertRaisesRegex(ValueError, "statistics differ"): compare_report(a, b)
            (a/"report.json").write_bytes((b/"report.json").read_bytes())
            (a/"timeline.tsv").write_text("tx\tlatency\n1\t1\n")
            with self.assertRaisesRegex(ValueError, "timeline differs"): compare_report(a, b)

    def test_backend_coverage_cannot_be_removed_or_promoted_after_resealing(self):
        for field in ("backends", "backend_coverage_version", "optimization_admission"):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp); inputs = self.delivery(root)
                index = json.loads((root/"index.json").read_text()); index.pop(field)
                (root/"index.json").write_text(json.dumps(index))
                write_new(root/"checksums.json", files(root)); sealed(root)
                with self.assertRaisesRegex(ValueError, "backend coverage"):
                    compare_delivery(root, *inputs)

    def test_residency_replay_uses_archived_identity_not_original_absolute_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            plan, run = root/"history/0000/plan", root/"history/0000/run"
            plan.mkdir(parents=True); run.mkdir()
            write_new(plan/"checksums.json", {})
            case = {"id": "activation-0", "kind": "activation", "plan_sha256": file_sha(plan/"checksums.json")}
            campaign = {"cases": [case]}
            directory = root/"suite/phase4-report"; directory.mkdir(parents=True)
            write_new(directory/"campaign.json", campaign)
            manifest = {"history": [{"id": historical_id(campaign, case["id"]),
                "plan": "history/0000/plan", "run": "history/0000/run"}],
                "original_sources": {"plan": "/nonexistent/old-checkout"}}
            # A small frozen offline reporter proves relocation via a real
            # subprocess; these synthetic rows are not performance evidence.
            tool = plan.parent/"offline/experiments/support/runner/residency_report.py"
            tool.parent.mkdir(parents=True)
            tool.write_text("import argparse, pathlib, shutil\np=argparse.ArgumentParser()\n"
                "for x in ('plan', 'run', 'output'): p.add_argument('--'+x, type=pathlib.Path, required=True)\n"
                "a=p.parse_args(); a.output.mkdir()\n"
                "for n in ('report.json', 'timeline.tsv'): shutil.copy2(a.run/n, a.output/n)\n")
            write_new(run/"report.json", {"service_ns": 10})
            (run/"timeline.tsv").write_text("1\t10\n")
            recorded = directory/case["id"]; recorded.mkdir()
            for name in ("report.json", "timeline.tsv"):
                (recorded/name).write_bytes((run/name).read_bytes())
            before = files(root)
            recompute_residency(root, manifest)
            self.assertEqual(files(root), before)
            # Legacy frozen tools predate historical_id. Migration binds the
            # sealed plan content, not a current helper or directory basename.
            legacy = dict(manifest, history=[dict(manifest["history"][0], id="campaign-activation-0")])
            with patch.dict(sys.modules, {"phase4_campaign": types.ModuleType("phase4_campaign")}):
                try:
                    recompute_residency(root, legacy)
                except ImportError as error:
                    self.fail(f"archive depends on a helper absent from frozen tools: {error}")
            self.assertEqual(files(root), before)
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                recompute_residency(root, dict(manifest, history=[*manifest["history"], *legacy["history"]]))
            with patch("process_budget.run", return_value=(1, 0, "timed-out")):
                with self.assertRaisesRegex(ValueError, "failed or timed out"): recompute_residency(root, manifest)
            with self.assertRaisesRegex(ValueError, "missing raw"):
                recompute_residency(root, dict(manifest, history=[]))
            with self.assertRaisesRegex(ValueError, "duplicate archived"):
                recompute_residency(root, dict(manifest, history=manifest["history"]*2))
            (plan/"checksums.json").write_text('{"changed": true}')
            with self.assertRaisesRegex(ValueError, "plan identity"):
                recompute_residency(root, manifest)

    def test_inventory_rejects_symlink_and_extra_bytes_before_replay(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_new(root/"archive.json", {"schema": "txplane.periodic.archive.v1"})
            write_new(root/"archive-seal.json", files(root))
            (root/"extra").touch()
            with self.assertRaisesRegex(ValueError, "changed bytes"): verify(root)
            (root/"link").symlink_to(root/"extra")
            with self.assertRaisesRegex(ValueError, "symlinks"): files(root)


if __name__ == "__main__": unittest.main()
