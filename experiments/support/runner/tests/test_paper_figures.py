"""Regression tests for data-driven per-experiment OSDI figures, tables, and macros."""

from __future__ import annotations

import csv
import gzip
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

RUNNER_DIR = Path(__file__).resolve().parents[1]
PLOT_DIR = RUNNER_DIR.parent / "plot"
REPO_ROOT = RUNNER_DIR.parents[2]

for p in (RUNNER_DIR, PLOT_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import compile_policy
from paper_style import DEFAULT_DATASET_REL, sha256_file
from paper_tables import export_e04_security_table, extract_e04_counts
from plot_placement import extract_g3_data, extract_g4_data

CURRENT_DATASET = REPO_ROOT / DEFAULT_DATASET_REL

HAS_PLOT_DEPS = bool(importlib.util.find_spec("matplotlib") and importlib.util.find_spec("numpy"))


class PaperFiguresPolicyAndDataDrivenTests(unittest.TestCase):
    def test_crossover_figure_uses_the_receipt_for_the_selected_csv(self):
        from plot_e08_e10 import _load_e08_crossover

        points = [dict(axis=axis, case_id=axis+"-1", x=1, blocks=12, software_ms=1.0,
                       host_ms=2.0, ratio=2.0, ratio_ci95=[1.9, 2.1]) for axis in "MPV"]
        summary = dict(schema="txplane.e08.crossover-summary.v2", profile="paper",
                       complete=True, semantic_pass=True, points=points)
        with tempfile.TemporaryDirectory() as temporary:
            csv_path = Path(temporary)/"summary.csv"
            receipt = csv_path.with_suffix(".json")
            with csv_path.open("w", newline="") as output:
                rows = [{k:v for k,v in point.items() if k != "ratio_ci95"} |
                        dict(ci95_low=1.9, ci95_high=2.1) for point in points]
                writer = csv.DictWriter(output, fieldnames=list(rows[0]))
                writer.writeheader()
                writer.writerows(rows)
            unknown = "Formal sampling eligibility unverified"
            self.assertEqual(_load_e08_crossover(csv_path, None, {})[1], unknown)
            receipt.write_text("{")
            self.assertEqual(_load_e08_crossover(csv_path, None, {})[1], unknown)
            for changes, note in (
                (dict(formal_sampling_eligible=True), None),
                (dict(formal_sampling_eligible=False), "Scheduling control run"),
                (dict(profile="quick"), "Quick pilot"),
                (dict(schema="txplane.e08.crossover-summary.v1", paper_ready=True), None),
                (dict(schema="txplane.e08.crossover-summary.v1", paper_ready=False), "Scheduling control run"),
                (dict(paper_ready=True), unknown),
                (dict(formal_sampling_eligible=True, complete=False), unknown),
                (dict(formal_sampling_eligible=True, points=points[:-1]), unknown),
                (dict(formal_sampling_eligible=True, points=[dict(p, blocks=3) for p in points]), unknown),
            ):
                with self.subTest(changes=changes):
                    receipt.write_text(json.dumps(dict(summary, **changes)))
                    macros = {}
                    loaded = _load_e08_crossover(csv_path, None, macros)
                    self.assertEqual(loaded[1], note)
                    self.assertIn(receipt, loaded[-1])
                    self.assertIn("EvalBackendMLowRatio", macros)

            environment = csv_path.with_name("environment.json")
            environment.write_text("{}")
            receipt.write_text(json.dumps(dict(summary, profile="quick")))
            self.assertEqual(_load_e08_crossover(csv_path, environment, {}, run_profile="quick")[1], "Quick pilot")
            with self.assertRaisesRegex(ValueError, "matching the measured CSV"):
                _load_e08_crossover(csv_path, environment, {}, run_profile="paper")
            receipt.write_text(json.dumps(dict(summary, profile="quick", points=points[:-1])))
            with self.assertRaisesRegex(ValueError, "matching the measured CSV"):
                _load_e08_crossover(csv_path, environment, {}, run_profile="quick")

    def test_crossover_without_its_own_csv_cannot_use_another_batch_or_prose(self):
        from plot_e08_e10 import extract_e08_crossover_macros
        from source_resolver import PaperSources

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            previous = root / "previous" / "e08-crossover"
            previous.mkdir(parents=True)
            (previous / "summary.csv").touch()
            report = root / "experiments/e08-consistency/crossover/prose-only.md"
            report.parent.mkdir(parents=True)
            report.write_text("| M-10000 | 1 | 2 | 2 |\n")
            current = root / "current"
            current.mkdir()
            with self.assertRaisesRegex(FileNotFoundError, "current/e08-crossover/summary.csv"):
                PaperSources(root, current).resolve_e08_crossover()
            with self.assertRaisesRegex(ValueError, "measured CSV"):
                extract_e08_crossover_macros({}, summary_csv=report)

    def test_registered_round_uses_native_inputs_and_respects_study_overrides(self):
        from source_resolver import default_sources

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            current, previous, override = root / "current", root / "previous", root / "override"
            for folder in (current, previous, override):
                folder.mkdir()
            for folder in ("services", "holdout", "locality"):
                (current / folder).mkdir()
            for name in ("services/application-coverage.tsv", "holdout/speedups.csv", "locality/paired.csv", "full-read.json"):
                (current / name).touch()
            for name in ("service.tsv", "speedups.csv", "paired.csv"):
                (override / name).touch()
            (current / "e04-retest.json").touch()
            registered = {"e04_summary": "e04-retest.json", "e09_dir": "services",
                          "e09_pgo_dir": "holdout", "g2_dir": "locality", "g2_full_read": "full-read.json",
                          "crossover_csv": "formal-crossover.csv"}
            (current / "paper-inputs.json").write_text(json.dumps({"schema": "txplane.paper-inputs.v1", "inputs": registered}))
            sources = default_sources(current)
            self.assertEqual(sources.resolve_e04_summary(), current / "e04-retest.json")
            self.assertEqual(sources.resolve_e09_apps()[0], current / "services/application-coverage.tsv")
            self.assertEqual(sources.resolve_e09_pgo()[0], current / "holdout/speedups.csv")
            self.assertEqual(sources.resolve_g2()[1], current / "full-read.json")
            with self.assertRaises(FileNotFoundError):
                sources.resolve_e08_crossover()
            replaced = default_sources(current, e09_dir=override, g2_dir=override)
            self.assertEqual(replaced.resolve_e09_pgo()[0], override / "speedups.csv")
            self.assertEqual(replaced.resolve_g2(), (override / "paired.csv", None))
            registered["e04_summary"] = "../previous/e04-summary.json"
            (current / "paper-inputs.json").write_text(json.dumps({"schema": "txplane.paper-inputs.v1", "inputs": registered}))
            with self.assertRaisesRegex(ValueError, "outside this batch"):
                default_sources(current)

    def test_r13_uses_current_source_bytes_and_replaces_only_owned_macros(self):
        from dataclasses import replace
        from paper_style import parse_tex_macros, sha256_file, write_tex_macros
        from render_paper_figures import render_targets, sync_to_paper_dir
        from source_resolver import default_sources
        from r13_production import input_digest
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            batch, output, paper = (root/name for name in ('batch', 'render', 'paper'))
            batch.mkdir()
            (root/'kernel.rs').write_text('fn f() {}')
            summary = batch/'paper-input.json'
            with self.assertRaisesRegex(FileNotFoundError, 'no R13 publication'):
                render_targets(default_sources(batch), output, ['R13'])
            values = {'SlocCombinedKernelCore': '123'}
            tex = write_tex_macros(batch/'production-sloc.tex', values)
            summary.write_text(json.dumps(dict(schema='txplane.r13.paper-input.v1',
                count_schema='txplane.r13.production-sloc.v3', inputs=['kernel.rs'],
                source_sha256=input_digest({'kernel.rs':sha256_file(root/'kernel.rs')}),
                components=[dict(table='combined', component='kernel-core', code=123, source_code=175)])))
            (batch/'paper-inputs.json').write_text(json.dumps(dict(schema='txplane.paper-inputs.v1',
                inputs=dict(r13_summary=summary.name), r13_sha256=sha256_file(summary))))
            sources = replace(default_sources(batch), root=root)
            write_tex_macros(paper/'derived/eval_numbers.tex', {'EvalEOneCases':'7','SlocOldMetric':'999'})
            render_targets(sources, output, ['R13'])
            sync_to_paper_dir(output, paper)
            self.assertEqual(parse_tex_macros(paper/'derived/eval_numbers.tex'), {'EvalEOneCases':'7', **values})
            self.assertEqual(parse_tex_macros(paper/'derived/production-sloc.tex'), values)
            (root/'kernel.rs').write_text('fn new() {}')
            with self.assertRaisesRegex(ValueError, 'inputs differ'):
                render_targets(sources, output, ['R13'])
            (root/'kernel.rs').write_text('fn f() {}')
            write_tex_macros(tex, {'SlocCombinedKernelCore':'999'})
            with self.assertRaisesRegex(ValueError, 'macros differ'):
                render_targets(sources, output, ['R13'])
            summary.write_text('{}')
            with self.assertRaisesRegex(ValueError, 'registered digest'):
                render_targets(sources, output, ['R13'])

    def test_plot_pipeline_excluded_from_compiler_inputs(self):
        for rel in (
            "experiments/support/production-sloc/src/main.rs",
            "experiments/support/production-sloc/publication/paper-input.json",
            "experiments/support/runner/r13_production.py",
            "experiments/support/plot/paper_style.py",
            "experiments/support/plot/render_paper_figures.py",
            "experiments/support/plot/experiment_hooks.py",
            "experiments/reproduce-paper.sh",
        ):
            self.assertFalse(compile_policy.eligible(rel), f"should not affect build cache: {rel}")

    def test_e01_e02_e05_e08_count_macros_archived_and_native(self):
        from paper_tables import (
            extract_e01_macros,
            extract_e02_macros,
            extract_e05_macros,
            extract_e08_consistency_macros,
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            e01_native = t / "design-verification.json"
            e01_native.write_text(json.dumps({
                "cases": [{"case": f"C{i}", "state": "verified", "recorded_samples": 3} for i in range(9)],
                "requirements": [{"id": f"r{i}"} for i in range(114)],
            }), encoding="utf-8")
            e02_native = t / "e02-native-summary.json"
            e02_native.write_text(json.dumps({
                "retained_catalog": {"cases": 146, "samples_verified": 438, "pairs_checked": 90, "replays_checked": 292},
                "authorization_family": {"cases": 6, "samples_verified": 18, "pairs_checked": 9, "replays_checked": 12},
                "samples": 456,
            }), encoding="utf-8")
            e05_native = t / "e05-native-summary.json"
            e05_native.write_text(json.dumps({
                "cases": {
                    "E05-COMP": {"status": "PASS", "samples": 1050},
                    "E05-EVOL-FUNC": {"status": "PASS"},
                    "E05-EVOL-SEC": {"status": "PASS", "checks": 219},
                }
            }), encoding="utf-8")
            e08_native = t / "e08-native-summary.json"
            e08_native.write_text(json.dumps({
                "cases": {f"E08-{c}": {"state": "verified"} for c in ("A", "B", "C", "D", "E", "F")}
            }), encoding="utf-8")

            m1_n, m2_n, m5_n, m8_n = {}, {}, {}, {}
            extract_e01_macros(e01_native, m1_n)
            extract_e02_macros(e02_native, m2_n)
            extract_e05_macros(e05_native, m5_n)
            extract_e08_consistency_macros(e08_native, m8_n)
            self.assertEqual(m1_n, {"EvalEOneCases": "9", "EvalEOneSamples": "27"})
            self.assertEqual(m2_n, {"EvalETwoScenarios": "152", "EvalETwoReceipts": "456", "EvalETwoCrossPairs": "99", "EvalETwoIntraComparisons": "304"})
            self.assertEqual(m5_n, {"EvalEFiveCompSamples": "1050", "EvalEFiveSecChecks": "219"})
            self.assertEqual(m8_n, {"EvalEEightGroups": "6"})

            if (CURRENT_DATASET / "paper-inputs.json").is_file():
                from source_resolver import default_sources
                archived = default_sources(CURRENT_DATASET)
                m1_a, m2_a, m5_a, m8_a = {}, {}, {}, {}
                extract_e01_macros(archived.e01_summary, m1_a)
                extract_e02_macros(archived.e02_summary, m2_a)
                extract_e05_macros(archived.e05_summary, m5_a)
                extract_e08_consistency_macros(archived.e08_summary, m8_a)
                self.assertEqual(set(m1_a), set(m1_n))
                self.assertEqual(set(m2_a), set(m2_n))
                self.assertEqual(set(m5_a), set(m5_n))
                self.assertEqual(set(m8_a), set(m8_n))
                self.assertEqual((m1_a, m2_a, m5_a, m8_a), (m1_n, m2_n, m5_n, m8_n))

    def test_e04_security_table_combined_and_single_commit(self):
        from source_resolver import default_sources
        archived = default_sources(CURRENT_DATASET).resolve_e04_summary()
        if archived.is_file():
            with tempfile.TemporaryDirectory() as tmp:
                macros = {}
                tex_path, inputs, agg = export_e04_security_table(archived, Path(tmp), macros)
                self.assertEqual(inputs, [archived])
                self.assertEqual((agg["total_covered"], agg["total_required"], agg["ablation_fail_open"]), (399, 399, 4))
                self.assertEqual(macros["EvalEFourTotalCovered"], "399")
                body = tex_path.read_text(encoding="utf-8")
                self.assertIn("\\label{tab:eval-security}", body)
                self.assertIn("\\textbf{399/399}", body)

        single = {
            "source": "deadbeef",
            "fixed_denominator": {
                "covered": 399,
                "required": 399,
                "cases": {
                    "E04-ATTACK": {"covered": 51, "required": 51},
                    "E04-ATTACK-APP-LIQUIDATION": {"covered": 18, "required": 18},
                    "E04-ATTACK-APP-SWAP": {"covered": 15, "required": 15},
                    "E04-COVER": {"covered": 144, "required": 144},
                    "E04-EFFECT": {"covered": 20, "required": 20},
                    "E04-PATH": {"covered": 151, "required": 151},
                },
            },
            "counterfactuals": {"by_mutation": {f"m{i}": {"seeds_pass": [0, 1, 2], "seeds_fail": []} for i in range(4)}},
        }
        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "summary.json"
            sp.write_text(json.dumps(single), encoding="utf-8")
            agg = extract_e04_counts(sp)
            self.assertEqual((agg["closure_mode"], agg["total_covered"], agg["ablation_fail_open"]), ("single_commit", 399, 4))

    def test_e04_native_control_closeout_summary_and_hook(self):
        from experiment_hooks import export_e04_paper

        mutations = (
            "disable-user-hcall-mode-check",
            "disable-cross-domain-control-check",
            "disable-grant-bound-check",
            "disable-effect-checked-check",
        )
        native_pass = {
            "schema": "txplane.control-closeout.r02-v2",
            "source_base_commit": "e77b492ccc1b701a3031ee49c1f0a8c3129c8a07",
            "status": "PASS",
            "cases": {
                "E04-ATTACK": {
                    "covered": 51,
                    "required": 51,
                    "status": "PASS",
                    "covered_targets": [f"counterfactual/{m}" for m in mutations],
                    "unknown": [],
                },
                "E04-ATTACK-APP-LIQUIDATION": {"covered": 18, "required": 18, "status": "PASS"},
                "E04-ATTACK-APP-SWAP": {"covered": 15, "required": 15, "status": "PASS"},
                "E04-COVER": {"covered": 144, "required": 144, "status": "PASS"},
                "E04-EFFECT": {"covered": 20, "required": 20, "status": "PASS"},
                "E04-PATH": {"covered": 151, "required": 151, "status": "PASS"},
            },
            "counterfactual": {
                "status": "PASS",
                "findings": [
                    {"kind": m, "seed": s, "status": "COUNTEREXAMPLE"}
                    for s in (0, 1, 2)
                    for m in mutations
                ],
                "samples": 72,
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            sp = t / "summary.json"
            sp.write_text(json.dumps(native_pass), encoding="utf-8")
            manifest = export_e04_paper(sp, t / "paper")
            self.assertIsNotNone(manifest)
            self.assertTrue((t / "paper/figures_manifest.json").is_file())
            tex = (t / "paper/derived/table-e04-security.tex").read_text(encoding="utf-8")
            macros_tex = (t / "paper/derived/eval_numbers_e04.tex").read_text(encoding="utf-8")
            self.assertIn("\\textbf{399/399}", tex)
            self.assertIn("\\textbf{All 4 ablations fail-open}", tex)
            self.assertIn("\\newcommand{\\EvalEFourTotalCovered}{399}", macros_tex)
            self.assertIn("\\newcommand{\\EvalEFourAblationPass}{4}", macros_tex)
            self.assertIn("\\newcommand{\\EvalEFourAblationTotal}{4}", macros_tex)
            agg = extract_e04_counts(sp)
            self.assertEqual(agg["source_commit"], "e77b492ccc1b701a3031ee49c1f0a8c3129c8a07")
            compressed = t / "summary.json.gz"
            compressed.write_bytes(gzip.compress(sp.read_bytes(), mtime=0))
            archived_table, archived_inputs, archived = export_e04_security_table(compressed, t / "archive", {})
            self.assertEqual(archived, agg)
            self.assertEqual(archived_inputs, [compressed])
            self.assertEqual(archived_table.read_text(encoding="utf-8"), tex)
            self.assertEqual((agg["total_covered"], agg["total_required"], agg["ablation_fail_open"], agg["ablation_total"]), (399, 399, 4, 4))

            # Incomplete native summary must report 0/4 ablations honestly
            native_inc = json.loads(json.dumps(native_pass))
            native_inc["status"] = "INCOMPLETE"
            native_inc["cases"]["E04-ATTACK"]["covered"] = 47
            native_inc["cases"]["E04-ATTACK"]["covered_targets"] = []
            native_inc["cases"]["E04-ATTACK"]["unknown"] = [f"counterfactual/{m}" for m in mutations]
            native_inc["counterfactual"] = {"status": "INCOMPLETE", "findings": [], "samples": 0}
            sp_inc = t / "summary-inc.json"
            sp_inc.write_text(json.dumps(native_inc), encoding="utf-8")
            agg_inc = extract_e04_counts(sp_inc)
            self.assertEqual((agg_inc["total_covered"], agg_inc["ablation_fail_open"], agg_inc["ablation_total"]), (395, 0, 4))

            # Invalid summary must not leave an empty paper/derived directory behind
            sp_bad = t / "summary-bad.json"
            sp_bad.write_text(json.dumps({"schema": "bad"}), encoding="utf-8")
            bad_paper = t / "paper-bad"
            self.assertIsNone(export_e04_paper(sp_bad, bad_paper))
            self.assertFalse((bad_paper / "derived").exists())

    def test_g3_and_g4_crossover_and_capacity_are_data_driven(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # Synthetic G3 fixture where crossover occurs at 128->256 and capacity rejects at N=32
            g3_rows = []
            for s in (64, 1024, 1048576):
                for pl, val in (("kernel-builtin", 10.0), ("kernel-module", 10.5), ("host-reference", 15.0), ("contract-static", 9.8)):
                    g3_rows.append([f"MIX-{s}-1-1", s, 1, 1, pl, val])
            for r_val, b_ms, h_ms in ((1, 10.0, 12.0), (128, 11.5, 12.0), (256, 13.5, 12.0), (1024, 16.0, 12.0)):
                if r_val == 1:
                    continue
                for pl, val in (("kernel-builtin", b_ms), ("kernel-module", b_ms + 0.5), ("host-reference", h_ms), ("contract-static", b_ms - 0.2)):
                    g3_rows.append([f"MIX-1024-{r_val}-1", 1024, r_val, 1, pl, val])
            for n_val in (4, 16):
                for pl, val in (("kernel-builtin", 10.0), ("kernel-module", 10.4), ("host-reference", 11.0), ("contract-static", 9.9)):
                    g3_rows.append([f"MIX-1024-1-{n_val}", 1024, 1, n_val, pl, val])
            g3_csv = t / "mixed-36-points.csv"
            with g3_csv.open("w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["scenario", "S_bytes", "R_rounds", "N_calls", "placement", "median_block_latency_ms"])
                w.writerows(g3_rows)
            cap_csv = t / "capacity-boundaries.csv"
            with cap_csv.open("w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["scenario", "status", "placement", "successful_tps"])
                w.writerow(["MIX-1024-1-32", "EXPECTED_CAPACITY_REJECTION", "kernel-builtin", ""])

            macros = {}
            (_, _, _, cap_n, cross, cross_dir, _), _ = extract_g3_data(g3_csv, None, macros, capacity_csv=cap_csv)
            self.assertEqual(cap_n, 32)
            self.assertEqual(cross, (128, 256))
            self.assertEqual(cross_dir, "host_wins_above")
            self.assertEqual(macros["EvalGThreeCapN"], "32")
            self.assertEqual((macros["EvalGThreeCrossLo"], macros["EvalGThreeCrossHi"]), ("128", "256"))

            # Synthetic G4 fixture with NO crossover and capacity rejection at N=128
            g4_csv = t / "sampling.csv"
            with g4_csv.open("w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["point", "family", "S_bytes", "R_rounds", "N", "classification", "placement", "median_block_latency_ms"])
                for s in (64, 1024, 1048576):
                    for pl, val in (("kernel-builtin", 8.0), ("kernel-module", 8.6), ("host-reference", 12.0)):
                        w.writerow([f"F-{s}-1-1", "synthetic-function", s, 1, 1, "Committed", pl, val])
                for r_val in (64, 512, 4096):
                    for pl, val in (("kernel-builtin", 8.5), ("kernel-module", 9.0), ("host-reference", 12.0)):
                        w.writerow([f"F-1024-{r_val}-1", "synthetic-function", 1024, r_val, 1, "Committed", pl, val])
                w.writerow(["F-1024-1-128", "synthetic-function", 1024, 1, 128, "CAPACITY_REJECTION", "kernel-builtin", ""])
            macros4 = {}
            (_, _, _, cap4, cross4, dir4, _), _ = extract_g4_data(g4_csv, macros4)
            self.assertEqual(cap4, 128)
            self.assertIsNone(cross4)
            self.assertEqual(dir4, "no_crossover")
            self.assertEqual(macros4["EvalGFourCapN"], "128")
            self.assertNotIn("EvalGFourCrossLo", macros4)

    def test_reproduce_paper_script_cli_and_dry_run(self):
        script = REPO_ROOT / "experiments/reproduce-paper.sh"
        self.assertTrue(script.is_file() and os.access(script, os.X_OK))
        help_res = subprocess.run([str(script), "--help"], capture_output=True, text=True, check=True)
        for flag in ("--from-archived", "--quick", "--full", "--include-composites"):
            self.assertIn(flag, help_res.stdout)
        if HAS_PLOT_DEPS:
            for mode in ("--from-archived", "--quick", "--full"):
                res = subprocess.run([str(script), mode, "--dry-run"], capture_output=True, text=True, check=True)
                if mode == "--from-archived":
                    self.assertIn("render_paper_figures.py", res.stdout)
                else:
                    plan = json.loads(res.stdout)
                    self.assertEqual(len(plan["results"]), 16)
                    self.assertTrue(all("reviewer_export.py" in item["commands"][-1][2] for item in plan["results"]))


@unittest.skipUnless(HAS_PLOT_DEPS, "install matplotlib and numpy to test paper figure rendering")
class PaperFiguresRenderingTests(unittest.TestCase):
    def test_g2_negative_savings_and_negative_ci_are_never_clipped(self):
        import matplotlib.pyplot as plt
        from plot_decoupling import _draw_g2_panel

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "paired.csv"
            rows = []
            for size, calls, wb, dw in ((65536, 8, 8192, 8), (262144, 8, 8192, 8), (1048576, 8, 8192, 8), (1048576, 16, 8192, 16), (1048576, 8, 16384, 1)):
                for base, tgt, est, lo, hi in (
                    ("copy", "handoff", -4.2, -6.5, -1.8),
                    ("copy", "cow", -1.5, -3.0, 0.4),
                    ("cow", "handoff", -2.7, -4.9, -0.5),
                ):
                    rows.append([size, calls, wb, dw, base, tgt, est, lo, hi, -0.5])
            with p.open("w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["size", "calls", "write_bytes", "distinct_windows", "baseline", "target", "saving_pct", "ci_low_pct", "ci_high_pct", "saving_ms"])
                w.writerows(rows)
            fig, ax = plt.subplots()
            macros = {}
            _draw_g2_panel(ax, p, None, macros, "Negative G2 test")
            ymin, ymax = ax.get_ylim()
            plt.close(fig)
            self.assertLess(ymin, -6.5, "negative G2 CI must not be clipped at y=0")
            self.assertGreaterEqual(ymax, 0.4)

    @unittest.skipUnless((CURRENT_DATASET / "paper-inputs.json").is_file(), "registered paper inputs unavailable")
    def test_per_experiment_independence_and_full_reproducibility(self):
        from paper_style import parse_tex_macros
        from render_paper_figures import render_targets, verify_reproducible
        from source_resolver import PaperSources, default_sources

        # Verify standalone G3 runs without any G4 files present in an isolated dataset root
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            iso_root = t / "empty-ds"
            iso_root.mkdir()
            g3_only = PaperSources(root=REPO_ROOT, dataset=iso_root, g3_dir=default_sources(CURRENT_DATASET).g3_dir)
            m3 = render_targets(g3_only, t / "out-g3", targets=("E07-G3",))
            self.assertTrue((t / "out-g3/figures/eval-g3-placement.pdf").is_file())
            self.assertTrue((t / "out-g3/figures/eval-g3-real.pdf").is_file())
            self.assertTrue((t / "out-g3/derived/eval_numbers_e07_g3.tex").is_file())
            self.assertEqual(m3["targets"], ["E07-G3"])

        # Verify all 14 standalone experiment targets + optional composites + byte reproducibility
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            manifest = render_targets(default_sources(CURRENT_DATASET), out, targets=("all",), include_composites=True)
            standalone_stems = {
                "eval-g7-org", "eval-g3-placement", "eval-g3-real",
                "eval-g4-placement", "eval-g4-coin", "eval-e06-breakdown",
                "eval-e03-trust-groups", "eval-g2-zero-copy", "eval-g5-slot-reclaim",
                "eval-g1-dirty-pages", "eval-g6-artifact-cache",
                "eval-e09-apps", "eval-e09-pgo", "eval-e08-crossover", "eval-e10-scaling",
            }
            composite_stems = {"eval-placement-g3-g4", "eval-g3-g4-real", "eval-decoupling-2x2"}
            for stem in standalone_stems | composite_stems:
                self.assertTrue((out / "figures" / f"{stem}.pdf").is_file(), stem)
                self.assertTrue((out / "figures" / f"{stem}.png").is_file(), stem)
            for tex in ("eval_numbers.tex", "eval_numbers_e07_g3.tex", "eval_numbers_e07_g4.tex", "table-e04-security.tex", "table-e06-cost-model.tex", "table-supp-decoupling-sweeps.tex"):
                self.assertTrue((out / "derived" / tex).is_file(), tex)
            merged_m = parse_tex_macros(out / "derived/eval_numbers.tex")
            for key in (
                "EvalGSevenScaleOneSaveMs",
                "EvalGSevenScaleSixFourSaveMs",
                "EvalETenContFullHost",
                "EvalENineBridgeDiffPct",
                "EvalEThreeStaticRecovMinPct",
                "EvalEThreeStaticRecovMaxPct",
                "EvalGThreeRealHostGsSlowMinPct",
                "EvalGThreeRealHostGsSlowMaxPct",
            ):
                self.assertIn(key, merged_m, f"missing derived macro {key}")
            self.assertNotEqual(merged_m["EvalGThreeRealHostNrMinPct"], merged_m["EvalGThreeRealHostNrMaxPct"])
            self.assertGreaterEqual(manifest["macro_count"], 130)
            for item in manifest["artifacts"].values():
                for rel_out, recorded_sha in item["outputs"].items():
                    self.assertEqual(sha256_file(out / rel_out), recorded_sha)
            verify_reproducible(["E04", "E07-G3", "E07-G4", "--dataset", str(CURRENT_DATASET)])

    @unittest.skipUnless((CURRENT_DATASET / "paper-inputs.json").is_file(), "registered paper inputs unavailable")
    def test_partial_sync_preserves_other_experiments_macros(self):
        from paper_style import parse_tex_macros
        from render_paper_figures import render_targets, sync_to_paper_dir
        from source_resolver import PaperSources, default_sources

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            paper_ws = t / "paper-workspace"
            full_out = t / "full-out"
            render_targets(default_sources(CURRENT_DATASET), full_out, targets=("all",))
            sync_to_paper_dir(full_out, paper_ws)
            full_macros = parse_tex_macros(paper_ws / "derived/eval_numbers.tex")
            self.assertGreaterEqual(len(full_macros), 134)
            self.assertIn("EvalETenSoftMinPeak", full_macros)
            self.assertIn("EvalGTwoPeakCopyPct", full_macros)

            # Now generate and sync ONLY E04 with a modified count and verify all other 118+ macros remain intact
            counts = extract_e04_counts(default_sources(CURRENT_DATASET).resolve_e04_summary())["by_case"]
            mod_e04 = {"cases": {key: {"covered": covered, "required": required}
                                 for key, (covered, required) in counts.items()}}
            mod_e04["cases"]["E04-ATTACK"]["covered"] -= 1
            e04_path = t / "e04-mod.json"
            e04_path.write_text(json.dumps(mod_e04), encoding="utf-8")

            e04_out = t / "e04-only-out"
            render_targets(PaperSources(root=REPO_ROOT, dataset=CURRENT_DATASET, e04_summary=e04_path), e04_out, targets=("E04",))
            # Standalone single-experiment run into a fresh dir must not emit a truncated global eval_numbers.tex
            self.assertFalse((e04_out / "derived/eval_numbers.tex").exists())
            self.assertTrue((e04_out / "derived/eval_numbers_e04.tex").is_file())

            sync_to_paper_dir(e04_out, paper_ws)
            after_macros = parse_tex_macros(paper_ws / "derived/eval_numbers.tex")
            self.assertEqual(set(after_macros), set(full_macros))
            self.assertEqual(after_macros["EvalEFourTotalCovered"], "398")
            self.assertEqual(after_macros["EvalEFourAttackCovered"], "50")
            self.assertEqual(after_macros["EvalETenSoftMinPeak"], full_macros["EvalETenSoftMinPeak"])
            self.assertEqual(after_macros["EvalGTwoPeakCopyPct"], full_macros["EvalGTwoPeakCopyPct"])

            # Also verify incremental re-run of E04 into existing full_out preserves all other macros
            render_targets(PaperSources(root=REPO_ROOT, dataset=CURRENT_DATASET, e04_summary=e04_path), full_out, targets=("E04",))
            inc_macros = parse_tex_macros(full_out / "derived/eval_numbers.tex")
            self.assertEqual(set(inc_macros), set(full_macros))
            self.assertEqual(inc_macros["EvalEFourTotalCovered"], "398")
            self.assertEqual(inc_macros["EvalETenSoftMinPeak"], full_macros["EvalETenSoftMinPeak"])

    @unittest.skipUnless((CURRENT_DATASET / "paper-inputs.json").is_file(), "registered paper inputs unavailable")
    def test_incremental_sync_removes_stale_disappeared_macros_and_ownership_is_disjoint(self):
        from paper_style import macro_belongs_to_experiment, parse_tex_macros
        from render_paper_figures import render_targets, sync_to_paper_dir
        from source_resolver import PaperSources, default_sources

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            paper_ws = t / "paper-workspace"
            full_out = t / "full-out"
            manifest = render_targets(default_sources(CURRENT_DATASET), full_out, targets=("all",))
            exp_keys = [k for k in manifest["artifacts"] if k != "eval-macros"]
            # Every exported macro must belong to exactly one experiment (no prefix collision, e.g. EvalGSix vs EvalGSixFour)
            for exp_k in exp_keys:
                for mname in manifest["artifacts"][exp_k].get("macro_keys", []):
                    owners = [ek for ek in exp_keys if macro_belongs_to_experiment(mname, ek)]
                    self.assertEqual(owners, [exp_k], f"macro {mname} ownership mismatch: {owners}")

            sync_to_paper_dir(full_out, paper_ws)
            before = parse_tex_macros(paper_ws / "derived/eval_numbers.tex")
            self.assertEqual((before["EvalGThreeCrossLo"], before["EvalGThreeCrossHi"], before["EvalGThreeCapN"]), ("512", "1024", "48"))

            # New G3 run: NO crossover observed and capacity refusal moved to N=64
            g3_dir = t / "g3-new"
            g3_dir.mkdir()
            g3_rows = []
            for s in (64, 1024, 1048576):
                for pl, val in (("kernel-builtin", 10.0), ("kernel-module", 10.5), ("host-reference", 15.0), ("contract-static", 9.8)):
                    g3_rows.append([f"MIX-{s}-1-1", s, 1, 1, pl, val])
            for r_val in (64, 1024, 4096):
                for pl, val in (("kernel-builtin", 10.5), ("kernel-module", 11.0), ("host-reference", 15.0), ("contract-static", 10.0)):
                    g3_rows.append([f"MIX-1024-{r_val}-1", 1024, r_val, 1, pl, val])
            for n_val in (4, 16):
                for pl, val in (("kernel-builtin", 10.0), ("kernel-module", 10.4), ("host-reference", 12.0), ("contract-static", 9.9)):
                    g3_rows.append([f"MIX-1024-1-{n_val}", 1024, 1, n_val, pl, val])
            with (g3_dir / "mixed-36-points.csv").open("w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["scenario", "S_bytes", "R_rounds", "N_calls", "placement", "median_block_latency_ms"])
                w.writerows(g3_rows)
            with (g3_dir / "capacity-boundaries.csv").open("w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["scenario", "status", "placement", "successful_tps"])
                w.writerow(["MIX-1024-1-64", "EXPECTED_CAPACITY_REJECTION", "kernel-builtin", ""])

            g3_out = t / "g3-only-out"
            render_targets(PaperSources(root=REPO_ROOT, dataset=CURRENT_DATASET, g3_dir=g3_dir), g3_out, targets=("E07-G3",))
            sync_to_paper_dir(g3_out, paper_ws)
            after = parse_tex_macros(paper_ws / "derived/eval_numbers.tex")
            # Stale G3 crossover macros must be completely removed; G3 CapN updated; G6 & E10 untouched!
            self.assertNotIn("EvalGThreeCrossLo", after)
            self.assertNotIn("EvalGThreeCrossHi", after)
            self.assertNotIn("EvalGSixFourBuiltinMs", after)
            self.assertEqual(after["EvalGThreeCapN"], "64")
            self.assertEqual(after["EvalGSixSavePct"], before["EvalGSixSavePct"])
            self.assertEqual(after["EvalETenSoftMinPeak"], before["EvalETenSoftMinPeak"])

            # Also verify in-place incremental update into existing full_out removes stale G3 macros
            render_targets(PaperSources(root=REPO_ROOT, dataset=CURRENT_DATASET, g3_dir=g3_dir), full_out, targets=("E07-G3",))
            after_inc = parse_tex_macros(full_out / "derived/eval_numbers.tex")
            self.assertNotIn("EvalGThreeCrossLo", after_inc)
            self.assertNotIn("EvalGThreeCrossHi", after_inc)
            self.assertEqual(after_inc["EvalGThreeCapN"], "64")
            self.assertEqual(after_inc["EvalGSixSavePct"], before["EvalGSixSavePct"])

    @unittest.skipUnless((CURRENT_DATASET / "paper-inputs.json").is_file(), "registered paper inputs unavailable")
    def test_g5_native_statistics_json_renders_figure_and_macros(self):
        from experiment_hooks import export_g5_paper
        from source_resolver import default_sources

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            src_dir = t / "samples-paper"
            src_dir.mkdir()
            (src_dir / "statistics.json").write_bytes((default_sources(CURRENT_DATASET).g5_dir / "statistics.json").read_bytes())
            manifest = export_g5_paper(src_dir, t / "paper")
            self.assertIsNotNone(manifest)
            self.assertTrue((t / "paper/figures/eval-g5-slot-reclaim.pdf").is_file())
            self.assertTrue((t / "paper/derived/eval_numbers_e07_g5.tex").is_file())

    def test_e08_crossover_hook_renders_from_standalone_summary_csv(self):
        from experiment_hooks import export_e08_crossover_paper

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "environment.json").write_text(json.dumps({"software_data_cache": {"slots_per_read_or_write": 4}}), encoding="utf-8")
            fields = (
                "case_id", "axis", "x", "memory_ops", "active_pages", "mapped_pages", "calls",
                "software_ms", "host_ms", "ratio", "ci95_low", "ci95_high", "cold_ratio", "blocks",
            )
            rows = [
                ("M-10000", "M", 10000, 10000, 16, 16, 1, 5.5, 10.2, 1.85, 1.80, 1.90, 2.0, 12),
                ("M-10000000", "M", 10000000, 10000000, 16, 16, 1, 1400.0, 745.0, 0.532, 0.520, 0.545, 0.60, 12),
                ("P-1", "P", 1, 2000000, 1, 256, 1, 287.0, 316.9, 1.104, 1.08, 1.12, 1.15, 12),
                ("P-256", "P", 256, 2000000, 256, 256, 1, 655.1, 321.8, 0.491, 0.48, 0.50, 0.52, 12),
                ("V-1", "V", 1, 2000000, 16, 16, 1, 591.2, 318.8, 0.539, 0.53, 0.55, 0.56, 12),
                ("V-32", "V", 32, 2000000, 16, 16, 32, 618.5, 414.2, 0.670, 0.66, 0.68, 0.70, 12),
            ]
            with (run_dir / "summary.csv").open("w", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh)
                writer.writerow(fields)
                writer.writerows(rows)
            manifest_path = export_e08_crossover_paper(run_dir)
            self.assertIsNotNone(manifest_path)
            self.assertTrue((run_dir / "paper/figures/eval-e08-crossover.pdf").is_file())
            self.assertTrue((run_dir / "paper/derived/eval_numbers_e08.tex").is_file())
            self.assertNotIn(b"CreationDate", (run_dir / "paper/figures/eval-e08-crossover.pdf").read_bytes())


if __name__ == "__main__":
    unittest.main()
