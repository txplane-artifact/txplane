"""Check business transaction timing boundaries, missing data and offline redraw, including older reports. No Guest compilation or live measurements. Run: PYTHONPATH=scripts/tests python3 -B -m unittest test_quick_perf_business_report."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile
from copy import deepcopy
from unittest.mock import patch

import script_test_paths

from performance.quick_perf_report import (BUSINESS_METRICS, COIN_METRICS, business_findings, business_rows,
                               panel_characteristics_html, render)


def fixture_case(identity="business-transfer-1"):
    case = dict(id=identity, batch="business", group="Business transaction", label=identity,
                description="Transfer an existing asset", status="PASS", errors=[], completed_repetitions=3,
                requested_repetitions=3, cold_ms=12.0, warm_ms=10.0, warm_tps=95.0,
                warm_instructions=3000.0, warm_gas=4000.0, cold_transaction_ms=14.0,
                warm_transaction_ms=11.0, warm_transaction_tps=90.0, warm_prepare_ms=1.0,
                warm_fee=4000.0, warm_effects=1.0, warm_events=0.0)
    for key in ("cold_ms", "warm_ms", "warm_tps", "cold_transaction_ms", "warm_transaction_ms",
                "warm_transaction_tps", "warm_prepare_ms"):
        case[key + "_min"], case[key + "_max"] = case[key] * .9, case[key] * 1.1
    return case


def fixture_report(cases):
    return dict(cases=cases, source_commit="1234567890abcdef", cpu=7, repetitions=3,
                memory_backend="host-mmu", created_at="2026-10-27T09:00:00+08:00",
                interpreter_loop="host-bounded-segment", measurement_seconds=2,
                timing_build={"host_build": {"features": ["host-mmu-only"]}})


def coin_fixture(identity="business-coin-transfer-1"):
    # Synthetic report data uses real contract event counts and amount units. A batch transfer emits one aggregate
    # event.
    case = fixture_case(identity)
    effects = 3 if identity.endswith("transfer-3") or identity.endswith("merge-pay") else 2 if identity.endswith("pay-change") else 1
    case.update(business_model="native-coin-v2", warm_events=1,
                warm_effects=effects, warm_business_effects=effects, warm_system_effects=1,
                warm_coin_payment=1200 if "transfer-" in identity else 120,
                warm_coin_change=9280 if identity.endswith("pay-change") else 9520 if identity.endswith("merge-pay") else 0,
                warm_fee_pool_delta=case["warm_fee"])
    return case


class BusinessReportTests(unittest.TestCase):
    def test_native_coin_report_requires_model_and_all_financial_evidence(self):
        for key in (*COIN_METRICS, "business_model"):
            case = coin_fixture()
            case.pop(key)
            row = business_rows(fixture_report([case]))[0]
            self.assertEqual(row["status"], "N/A")
            self.assertTrue(all(row[field] is None for field in (*BUSINESS_METRICS, *COIN_METRICS)))
        case = coin_fixture()
        case["business_model"] = "legacy-object-v1"
        self.assertEqual(business_rows(fixture_report([case]))[0]["status"], "N/A")
        for key in COIN_METRICS:
            for bad in (True, -1, float("nan")):
                case = coin_fixture()
                case[key] = bad
                with self.subTest(key=key, bad=bad):
                    self.assertEqual(business_rows(fixture_report([case]))[0]["status"], "N/A")

    def test_coin_effects_and_fee_pool_are_separate_from_payment_and_change(self):
        rows = business_rows(fixture_report([coin_fixture(key) for key in (
            "business-coin-transfer-1", "business-coin-transfer-3", "business-coin-pay-change", "business-coin-merge-pay")]))
        self.assertTrue(all(row["status"] == "PASS" for row in rows))
        self.assertTrue(all(row["warm_events"] == 1 for row in rows))
        self.assertEqual(rows[0]["warm_coin_change"], 0)
        text = " ".join(business_findings(rows))
        for expected in ("Coin base units", "9,280.00", "9,520.00", "system effect objects 1.00",
                         "Scalar reads outside the timer", "different quantities", "rather than the exclusive cost of join", "ms/Coin"):
            self.assertIn(expected, text)
        legacy = business_rows(fixture_report([fixture_case()]))[0]
        self.assertEqual(legacy["status"], "PASS")
        self.assertIn("predates native Coin payments", legacy["principle"])
        self.assertTrue(all(legacy[key] is None for key in COIN_METRICS))

    def test_native_coin_report_renders_financial_table_and_preserves_raw_scope(self):
        report = fixture_report([coin_fixture(key) for key in (
            "business-coin-transfer-1", "business-coin-transfer-3", "business-coin-pay-change", "business-coin-merge-pay")])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / "summary.json").write_text(json.dumps(report))
            render(output, report)
            html = (output / "analysis.html").read_text()
            markdown = (output / "business-analysis.md").read_text()
            for text in ("native-coin-v2", "top-up", "supply conservation", "registry.version", "Measured fee pool delta", "Production deployment is free",
                         "Continuous TPS includes the gaps for these reads", "System mirror updates/tx", "outside the receipt", "1 TX = 10^9", "one business event per transaction"):
                self.assertIn(text, html)
                self.assertIn(text, markdown)
            svg = (output / "business-overview.svg").read_text()
            self.assertIn("NATIVE COIN ECONOMY", svg)
            self.assertIn("Fee-pool base units / tx", svg)
            self.assertIn("1 TX = 1e9 base units", svg)
            self.assertIn("Coin effects / tx", svg)
            self.assertNotIn("derive from receipts", svg)
            with zipfile.ZipFile(output / "host-mmu-report.zip") as archive:
                self.assertIn("business-analysis.md", archive.namelist())

    def test_working_tree_provenance_is_shown_without_reclassifying_failures(self):
        case = coin_fixture()
        case.update(status="FAIL", errors=["PermissionDenied"])
        report = fixture_report([case])
        report["source_status"] = " M scripts/performance/quick_perf_report.py\n"
        before = json.dumps(report, sort_keys=True)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / "summary.json").write_text(json.dumps(report))
            render(output, report)
            for name in ("overview.svg", "business-overview.svg", "analysis.html", "business-analysis.md"):
                self.assertIn("+ working tree", (output / name).read_text())
            for name in ("analysis.html", "business-analysis.md"):
                text = (output / name).read_text()
                self.assertIn("uncommitted changes", text)
                self.assertIn("N/A", text)
            self.assertEqual(json.dumps(report, sort_keys=True), before)
            self.assertEqual(json.loads((output / "summary.json").read_text())["cases"][0]["status"], "FAIL")

    def test_missing_or_failed_business_evidence_masks_whole_metric_group(self):
        for key in BUSINESS_METRICS:
            for bad_value in (None, -1, float("nan"), float("inf"), True):
                with self.subTest(key=key, value=bad_value):
                    case = fixture_case()
                    case[key] = bad_value
                    # Even an apparently usable diagnostic cannot fill a missing timed field.
                    case["diagnostic"] = {key: 7.0}
                    row = business_rows(fixture_report([case]))[0]
                    self.assertEqual(row["status"], "N/A")
                    self.assertTrue(all(row[field] is None for field in (*BUSINESS_METRICS, "warm_ms", "warm_gas")))
        case = fixture_case()
        case.update(status="FAILED", errors=["missing repetition"])
        row = business_rows(fixture_report([case]))[0]
        self.assertEqual(row["status"], "N/A")
        self.assertTrue(all(row[field] is None for field in BUSINESS_METRICS))

    def test_zero_fee_effects_and_events_are_valid_observations(self):
        case = fixture_case("business-counter-read")
        case.update(warm_fee=0, warm_effects=0, warm_events=0, warm_prepare_ms=0)
        row = business_rows(fixture_report([case]))[0]
        self.assertEqual(row["status"], "PASS")
        self.assertEqual(row["warm_effects"], 0)
        case["warm_transaction_tps"] = 0
        self.assertEqual(business_rows(fixture_report([case]))[0]["status"], "N/A")

    def test_batch_analysis_normalizes_work_without_inventing_transactions(self):
        one, three = fixture_case(), fixture_case("business-transfer-3")
        three.update(warm_transaction_ms=15.0, warm_effects=3.0)
        text = " ".join(business_findings(business_rows(fixture_report([one, three]))))
        self.assertIn("11.00 ms/asset", text)
        self.assertIn("5.00 ms/asset", text)
        self.assertIn("measure the TPS of three independent transactions", text)

    def test_original_panel_characteristics_are_selected_and_escaped(self):
        report = fixture_report([dict(id="minimal"), dict(id="fib-10"), dict(id="unknown<script>")])
        html = panel_characteristics_html(report)
        self.assertIn("fixed transaction overhead", html)
        self.assertIn("original fixed Fib(10)", html)
        self.assertNotIn("unknown<script>", html)
        self.assertNotIn("64 KiB", html)

    def test_render_exports_business_scope_metrics_and_offline_package(self):
        cases = [fixture_case(key) for key in ("business-transfer-1", "business-transfer-3",
                                               "business-counter-write", "business-counter-read")]
        cases[1]["warm_effects"] = 3.0
        cases[3]["warm_effects"] = 0.0
        report = fixture_report(cases)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / "summary.json").write_text(json.dumps(report))
            (output / "raw").mkdir()
            (output / "raw/evidence.json").write_text("{}")
            render(output, report)
            html = (output / "analysis.html").read_text()
            markdown = (output / "business-analysis.md").read_text()
            svg = (output / "business-overview.svg").read_text()
            for text in ("full transaction window", "version lookup", "submit", "final JSON", "medians separately", "excluding Gas objects",
                         "same writable binding", "This is a writable grant", "read may require write-directory setup"):
                self.assertIn(text, html)
                self.assertIn(text, markdown)
            self.assertIn("90.00", html)
            self.assertIn("SERVICE / PREPARATION / FULL TRANSACTION", svg)
            self.assertIn("Fee units / tx", svg)
            self.assertIn("2026-10-27", svg)
            with zipfile.ZipFile(output / "host-mmu-report.zip") as archive:
                self.assertTrue({"business-overview.png", "business-overview.svg", "business-analysis.md",
                                 "quick_perf_report.py", "rebuild-report.py", "raw/evidence.json"}
                                <= set(archive.namelist()))
                portable = output / "portable"
                archive.extractall(portable)
            # Only packaged code is available to the child: no project helper imports.
            env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
            result = subprocess.run([sys.executable, "-B", "rebuild-report.py"], cwd=portable,
                                    env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((portable / "business-overview.png").is_file())

    def test_legacy_report_without_business_fields_still_renders(self):
        case = fixture_case()
        case.update(id="minimal", batch="sensitive", group="Baseline", label="Minimal return")
        for key in tuple(case):
            if key.startswith(("cold_transaction", "warm_transaction", "warm_prepare")) or key in ("warm_fee", "warm_effects", "warm_events"):
                del case[key]
        report = fixture_report([case])
        self.assertEqual(business_rows(report), [])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / "summary.json").write_text(json.dumps(report))
            render(output, report)
            self.assertTrue((output / "overview.png").is_file())
            self.assertFalse((output / "business-overview.png").exists())
            html = (output / "analysis.html").read_text()
            self.assertIn('<html lang="en">', html)
            self.assertNotIn(case["description"], html.split("<details>")[0])
            self.assertIn("The highest warm latency in this panel was Minimal return", html)
            self.assertIn("What each scenario measures", html)
            self.assertNotIn("End-to-end business transaction performance", html)

    def test_failed_row_with_stale_numbers_reports_only_na_business_values(self):
        case = fixture_case()
        case.update(status="FAILED", errors=["business oracle <mismatch>"], warm_transaction_ms=1234567.0)
        report = fixture_report([case])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            render(output, report)
            markdown = (output / "business-analysis.md").read_text()
            self.assertIn("| N/A | N/A", markdown)
            self.assertNotIn("1,234,567", markdown)
            self.assertIn("&lt;mismatch&gt;", (output / "analysis.html").read_text())

    def test_pair_business_evidence_recomputes_every_new_metric_from_own_samples(self):
        from performance import quick_perf_compare as comparison
        from test_quick_perf import load_survey
        from test_quick_perf_business import business_sequence
        quick = load_survey()
        backend = "software-mmu"
        config = {"probe_policy": "production-no-observers",
                  "observer_build": {"chain": False, "vm": False, "host_cost": False},
                  "engine": {"memory_backend": backend, "interpreter_loop": "reference-with-step-quiet"}}
        value = business_sequence()
        value.update(configuration=config, process_instance_id="business-process")
        for row in value["transactions"]:
            row["receipt"].update(trace=[], loaded_members=None, loaded_members_source="not-compiled")
        case = quick.summarize_case({"id": "business-counter-read", "batch": "business"},
            [{"repetition": 0, **quick.sequence_statistics(value)}], [], 1)
        report = dict(memory_backend=backend, cpu=7, repetitions=1, interpreter_loop="reference-with-step-quiet",
            timing_build={"driver_sha256": "frozen", "resolved_features": {
                "txplane_chain": [backend, backend + "-only", "riscv32-vm"],
                "riscv32_vm": [backend, backend + "-only"], "txplane_abi": ["stable-v1"]},
                "host_build": {"features": [backend + "-only"], "default_features": False,
                               "profile": "release", "lto": True, "codegen_units": 1}})
        command = {"diagnostic": False, "driver_sha256": "frozen", "argv": ["taskset", "--cpu-list", "7"]}
        request = {"diagnostic": False, "repetition": 0, "execution": {"configuration": config}}
        with tempfile.TemporaryDirectory() as directory, patch("workload_protocol.validate_sequence") as validate, \
                patch.object(quick, "comparable_business", return_value={}):
            root = Path(directory)
            raw = root / "raw/business-counter-read/repeat-01"
            raw.mkdir(parents=True)
            for name, record in (("request", request), ("sequence", value), ("command", command)):
                (raw / f"{name}.json").write_text(json.dumps(record))
            self.assertEqual(comparison.case_evidence(root, report, case, quick)[2], ["business-process"])
            validate.assert_called_once()
            for key in BUSINESS_METRICS:
                changed = deepcopy(case)
                changed[key] += 1
                with self.subTest(metric=key), self.assertRaisesRegex(ValueError, key):
                    comparison.case_evidence(root, report, changed, quick)

    def test_pair_business_failure_masks_service_and_full_transaction_metrics(self):
        from performance import quick_perf_compare as comparison
        from test_quick_perf_pair import PairTests
        reports = PairTests().reports()
        for report in reports.values():
            report["cases"] = [fixture_case()]
        summary = {"backends": {backend: {"status": "PASS"} for backend in comparison.BACKENDS}}
        same = ({"request": "same"}, {"business": "same"}, ["s"])
        changed = ({"request": "same"}, {"business": "wrong fee"}, ["h"])
        with patch.object(comparison, "case_evidence", side_effect=[same, changed]):
            result = comparison.compare(Path("unused"), summary, reports)
        row = result["cases"][0]
        self.assertEqual(row["status"], "NOT_COMPARABLE")
        self.assertEqual(len(row["metrics"]), 6)
        self.assertTrue(all(value is None for value in row["metrics"].values()))
        # One missing new metric must not leave the earlier legacy metrics populated.
        reports["host-mmu"]["cases"][0].pop("warm_transaction_tps")
        with patch.object(comparison, "case_evidence", side_effect=[same, (same[0], same[1], ["h"])]):
            result = comparison.compare(Path("unused"), summary, reports)
        self.assertTrue(all(value is None for value in result["cases"][0]["metrics"].values()))

    def test_pair_exports_full_transaction_chart_scope_and_business_files(self):
        from performance import quick_perf_compare as comparison
        from test_quick_perf_pair import PairTests, pair
        reports = PairTests().reports()
        for report in reports.values():
            report["cases"] = [fixture_case()]
        reports["host-mmu"]["cases"][0].update(warm_transaction_ms=22, warm_transaction_tps=45)
        summary = {"backends": {backend: {"status": "PASS"} for backend in comparison.BACKENDS}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for backend, report in reports.items():
                folder = root / backend
                folder.mkdir()
                (folder / "summary.json").write_text(json.dumps(report))
                (folder / "business-analysis.md").write_text("Business analysis")
                with zipfile.ZipFile(folder / f"{backend}-report.zip", "w") as archive:
                    archive.writestr("raw/evidence.json", "{}")
            with patch.object(comparison, "case_evidence", side_effect=[({}, {}, ["s"]), ({}, {}, ["h"])]):
                pair.render(root, summary)
            self.assertEqual(summary["status"], "PASS")
            page = (root / "analysis.html").read_text()
            self.assertIn("Full business transaction comparison", page)
            self.assertIn("+100.00%", page)
            self.assertIn("-50.00%", page)
            self.assertIn("Service metrics retain their original definition", page)
            self.assertIn("Total latency cannot isolate", page)
            self.assertIn("Whole transaction", (root / "business-comparison.svg").read_text())
            with zipfile.ZipFile(root / "performance-report.zip") as archive:
                self.assertTrue({"business-comparison.png", "business-comparison.svg",
                                 "software-mmu/business-analysis.md", "host-mmu/business-analysis.md",
                                 "software-mmu/software-mmu-report.zip", "host-mmu/host-mmu-report.zip"}
                                <= set(archive.namelist()))


if __name__ == "__main__":
    unittest.main()
