"""Offline reporting: complete panels, hash binding, sparse costs and safe resume.

Run: target/quick-perf-venv/bin/python -B scripts/tests/test_perf_comparison_report.py
"""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

import script_test_paths

from performance import perf_comparison_report as report
from performance.install_perf_report import adapt, install


class ReportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.charts = self.root / "comparison"
        self.charts.mkdir()
        self.input = self.charts / "comparison.json"
        self.labelpath = self.charts / "chart-labels-manifest.json"
        self.output = self.root / "report"
        c = self.c = {"status": "VALIDATED", "repetitions": 3, "panel_count": 1,
            "before_commit": "a" * 40, "after_commit": "b" * 40, "cpus_by_role": {"before": 31, "after": 31},
            "sampling": {"warm_calls": [4, 5, 6, 7, 8], "calls_per_sequence": 8},
            "cases": [], "measurement_provenance": {}, "artifact_audits": {}, "versions": {}}
        for role in report.ROLES:
            audit = {"status": "PASS", "commit": c[role + "_commit"], "evidence_sha256": {},
                     "checked_artifacts": {"/source/vm/riscv32_vm/src/core/gas.rs": next(iter(report.GAS_SCHEDULES))}}
            for backend in report.BACKENDS:
                path = self.root / role / backend / "raw/create-8/diagnostic/sequence.json"
                path.parent.mkdir(parents=True)
                receipt = {"native_instructions": 10, "gas_consumed": 20, "copied_bytes": 5,
                           "created_objects": [1], "changed_objects": [1], "deleted_objects": [],
                           "workload_observation": {"instruction_mix": {"classes": {"load": 2, "alu": 8},
                               "kernel_steps": 4, "user_steps_by_view": {"1": 6}}}}
                report.write(path, {"transactions": [{"role": "deploy", "receipt": {}}] +
                              [{"role": "measure", "receipt": receipt} for _ in range(8)]})
                audit["evidence_sha256"][str(path.relative_to(self.root))] = report.sha(path)
            audit_path = self.root / (role + "-audit.json")
            report.write(audit_path, audit)
            c["measurement_provenance"][role] = {"audit_path": str(audit_path), "audit_sha256": report.sha(audit_path),
                "original_result_directory": str(self.root / role), "original_archive": str(self.root), "historical_data_reused": True}
            c["artifact_audits"][role] = {"sha256": report.sha(audit_path)}
            c["versions"][role] = {"source_state": "clean", "source_identity": role}
        labels = self.labels = {"status": "PASS", "plots": [], "outputs": {}}
        for backend in report.BACKENDS:
            metrics = {m: {"before": a, "after": b, "change_percent": (b/a-1)*100}
                       for m, a, b in (("cold_ms", 2, 3), ("warm_ms", 1, 2), ("warm_tps", 1000, 500),
                                        ("warm_instructions", 10, 10), ("warm_gas", 20, 20))}
            row = {"id": "create-8", "backend": backend, "status": "VALIDATED", "metrics": metrics,
                   "primary_cold": "cold_ms", "primary_warm": "warm_ms", "primary_tps": "warm_tps",
                   "per_repeat": {role: [{m: v[role] for m, v in metrics.items()} for _ in range(3)] for role in report.ROLES}}
            c["cases"].append(row)
            plot = {"backend": backend, "cases": 1, "numeric_labels": 6, "whiskers": 6, "layout_checks": "PASS", "labels": []}
            for metric in ("cold_ms", "warm_ms", "warm_tps"):
                for role in report.ROLES:
                    v = metrics[metric]
                    label = f"{v[role]:.{2 if metric=='warm_tps' else 3}f}"
                    if role == "after":
                        label += f"  ({v['change_percent']:+.2f}%)"
                    plot["labels"].append({"case": "create-8", "metric": metric, "arm": role,
                        "median": v[role], "minimum": v[role], "maximum": v[role], "label": label})
            labels["plots"].append(plot)
            for ext in ("png", "svg"):
                path = self.charts / (backend + "-comparison." + ext)
                path.write_bytes(b"rendered fixture")
                labels["outputs"][path.name] = report.sha(path)
        self.save()

    def save(self):
        report.write(self.input, self.c)
        self.labels["input_sha256"] = report.sha(self.input)
        report.write(self.labelpath, self.labels)

    def test_full_report_is_offline_and_sparse_mix_is_supported(self):
        value = report.report(self.input, self.output)
        self.assertEqual(value["numeric_labels_checked"], 12)
        data = report.read(self.output / "report.json")
        self.assertEqual(data["costs"]["cases"][0]["roles"]["after"]["means"]["instruction_gas"], 14)
        self.assertFalse(data["chart_review"]["both_pngs_visually_inspected"])
        self.assertEqual(data["new_workload_executions"], 0)
        self.assertIn("-50.00%", (self.output / "documentation.md").read_text())

    def test_chart_mutations_are_rejected(self):
        changes = [lambda p: p["labels"].pop(), lambda p: p["labels"].append(deepcopy(p["labels"][0])),
                   lambda p: p["labels"][0].update(label="wrong"), lambda p: p["labels"][0].update(minimum=0),
                   lambda p: p.update(layout_checks="FAIL"), lambda p: p.update(whiskers=0)]
        original = deepcopy(self.labels)
        for change in changes:
            with self.subTest(change=change):
                self.labels = deepcopy(original)
                change(self.labels["plots"][0]); self.save()
                with self.assertRaises(ValueError):
                    report.report(self.input, self.output)
                self.assertFalse(self.output.exists())

    def test_wrong_percentage_rejected_even_if_label_matches(self):
        self.c["cases"][0]["metrics"]["warm_tps"]["change_percent"] = 5
        self.labels["plots"][0]["labels"][-1]["label"] = "500.00  (+5.00%)"
        self.save()
        with self.assertRaisesRegex(ValueError, "percentage"):
            report.report(self.input, self.output)

    def test_duplicate_case_or_backend_rejected(self):
        self.c["cases"][1] = deepcopy(self.c["cases"][0]); self.save()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            report.report(self.input, self.output)

    def test_raw_mutation_rejected(self):
        p = self.root / "after/host-mmu/raw/create-8/diagnostic/sequence.json"
        p.write_text("{}")
        with self.assertRaisesRegex(ValueError, "Evidence changed"):
            report.report(self.input, self.output)

    def test_audit_mutation_rejected(self):
        (self.root / "after-audit.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "Evidence changed"):
            report.report(self.input, self.output)

    def test_unknown_schedule_does_not_guess_gas(self):
        with patch.dict(report.GAS_SCHEDULES, {}, clear=True):
            costs = report.measured_costs(self.c)
        self.assertEqual(costs["gas_schedules"]["after"]["status"], "UNSUPPORTED_TOTALS_ONLY")
        self.assertNotIn("instruction_gas", costs["cases"][0]["roles"]["after"]["means"])

    def test_gas_schedule_uses_hash_bound_measured_inventory(self):
        path = self.root / "before-inputs.json"
        report.write(path, {"files": {"vm/riscv32_vm/src/core/gas.rs": next(iter(report.GAS_SCHEDULES))}})
        audit_path = self.root / "before-audit.json"
        audit = report.read(audit_path); audit["checked_artifacts"] = {}
        audit["source"] = {"inventories": [{"kind": "chain-timing", "path": str(path), "sha256": report.sha(path)}]}
        report.write(audit_path, audit)
        for binding in (self.c["measurement_provenance"]["before"], self.c["artifact_audits"]["before"]):
            binding["audit_sha256" if "audit_sha256" in binding else "sha256"] = report.sha(audit_path)
        self.assertEqual(report.measured_costs(self.c)["gas_schedules"]["before"]["status"], "SUPPORTED")
        path.write_text("{}")
        with self.assertRaisesRegex(ValueError, "Evidence changed"):
            report.measured_costs(self.c)

    def test_sealed_sources_use_frozen_inputs_and_audited_original_raw(self):
        original = self.root / "removed-live-inputs.json"
        frozen = self.root / "sealed-inputs.json"
        report.write(frozen, {"files": {
            "vm/riscv32_vm/src/core/gas.rs": next(iter(report.GAS_SCHEDULES))}})
        audit_path = self.root / "before-audit.json"
        audit = report.read(audit_path)
        audit["checked_artifacts"] = {}
        audit["source"] = {"inventories": [{"kind": "chain-timing",
            "path": str(original), "sha256": report.sha(frozen)}]}
        report.write(audit_path, audit)
        provenance = self.c["measurement_provenance"]["before"]
        provenance.update(audit_sha256=report.sha(audit_path),
            sealed_baseline="sealed/completion.json", sealed_baseline_sha256="seal-digest")
        self.c["artifact_audits"]["before"]["sha256"] = report.sha(audit_path)

        def resolve(path):
            self.assertEqual(str(path), str(original), "raw must not use the external resolver")
            return frozen

        resolver = Mock(side_effect=resolve)
        sealed = SimpleNamespace(completion_sha256="seal-digest", resolve=resolver)
        with patch.dict("sys.modules", {"seal_baseline": SimpleNamespace(
                SealedBaseline=lambda *_: sealed)}):
            self.assertEqual(report.measured_costs(self.c)["gas_schedules"]["before"]["status"], "SUPPORTED")
            resolver.assert_called_once_with(str(original))
            raw = self.root / "before/software-mmu/raw/create-8/diagnostic/sequence.json"
            raw.write_text("{}")
            with self.assertRaisesRegex(ValueError, "Evidence changed"):
                report.measured_costs(self.c)

    def test_measured_role_count_is_required_even_with_deploy_transactions(self):
        path = self.root / "before/software-mmu/raw/create-8/diagnostic/sequence.json"
        seq = report.read(path); seq["transactions"][-1]["role"] = "deploy"; report.write(path, seq)
        audit_path = self.root / "before-audit.json"; audit = report.read(audit_path)
        audit["evidence_sha256"][str(path.relative_to(self.root))] = report.sha(path); report.write(audit_path, audit)
        self.c["measurement_provenance"]["before"]["audit_sha256"] = report.sha(audit_path)
        self.c["artifact_audits"]["before"]["sha256"] = report.sha(audit_path)
        with self.assertRaisesRegex(ValueError, "sampling"):
            report.measured_costs(self.c)

    def test_accounting_discrepancy_rejected(self):
        self.c["cases"][0]["metrics"]["warm_gas"]["after"] += 1
        self.save()
        with self.assertRaisesRegex(ValueError, "accounting differs"):
            report.report(self.input, self.output)

    def test_review_append_is_explicit_idempotent_and_preserves_notes(self):
        report.report(self.input, self.output)
        doc = self.root / "history.md"; doc.write_text("User notes\n")
        report.review_and_fill(self.output, "fixture reviewer", [doc])
        text = doc.read_text()
        self.assertTrue(text.startswith("User notes\n"))
        self.assertIn("VISUALLY_REVIEWED", text)
        report.review_and_fill(self.output, "fixture reviewer", [doc])
        self.assertEqual(text, doc.read_text())

    def test_chart_changed_after_report_blocks_review_and_docs(self):
        report.report(self.input, self.output)
        (self.charts / "host-mmu-comparison.png").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "Rendered chart changed"):
            report.review_and_fill(self.output, "fixture reviewer")
        self.assertFalse((self.output / "visual-review.json").exists())

    def test_resume_never_overwrites_existing_report(self):
        report.report(self.input, self.output)
        with self.assertRaisesRegex(ValueError, "already exists"):
            report.report(self.input, self.output)

    def test_preparation_duration_is_separate_and_not_double_counted(self):
        timing = self.root / "preparation.json"
        report.write(timing, {"started_at": "2026-11-04T01:00:00+00:00", "finished_at": "2026-11-04T01:01:00+00:00"})
        report.report(self.input, self.output, preparation_timing=timing)
        data = report.read(self.output / "report.json")
        self.assertEqual(data["preparation"]["seconds"], 60)

    def test_unrecognized_comparator_is_not_patched(self):
        with self.assertRaisesRegex(ValueError, "anchor"):
            adapt("new incompatible comparator")

    def test_install_preserves_backup_and_is_repeatable(self):
        tools = self.root / "tools"; tools.mkdir()
        original = '''def main():
    args=parser.parse_args()
    normalize_cli_paths(args, __file__, ('directory',), sequences=('commit_mapping',))
    if args.inspect_arm:
        return
    OUT=args.directory.resolve()
    for backend in []:
        for case in []:
            check_file(command["argv"][3], command["driver_sha256"])
            for repetition in []:
                require(Path(command["argv"][3]).resolve() == Path(report["timing_build"]["path"]).resolve(), "Timing executable path changed")
    print(json.dumps(dict(status='DATA_VALIDATED',aggregate=result['aggregate'])))
'''
        entry = tools / "compare_versions.py"; entry.write_text(original)
        report.write(tools / "provenance.json", {})
        install(tools, self.root / "install-1")
        adapted = entry.read_text()
        self.assertEqual(adapted, adapt(adapted))
        self.assertEqual((self.root / "install-1/tools-before/compare_versions.py").read_text(), original)
        install(tools, self.root / "install-2")
        self.assertEqual(entry.read_text(), adapted)
        provenance = report.read(tools / "provenance.json")
        self.assertEqual(provenance["tool_sha256"]["compare_versions.py"], report.sha(entry))


if __name__ == "__main__":
    unittest.main()
