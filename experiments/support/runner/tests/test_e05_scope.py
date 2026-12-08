"""RQ5 evidence failures; fixtures do not execute the VM or establish C3/C4."""
import copy
import csv
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e05_scope as scope
from e05_func import structural_snapshot, validate_structure


class ScopeDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "repo"
        self.root.mkdir()
        for name in (scope.BOUNDARIES | scope.LOC_SOURCES).values():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("// fixture, not executable evidence\n\nfn example() {}\n")
        (self.root / "experiments/e05-composition-evolution/rq5").mkdir(parents=True, exist_ok=True)
        self.update_reviewed_sources()
        for args in (("init", "-q"), ("add", "."),
                     ("-c", "user.name=RQ5", "-c", "user.email=rq5@example.invalid", "commit", "-qm", "fixture")):
            subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)
        self.output = self.root.parent / "delivery"

    def update_reviewed_sources(self):
        scope.write(self.root / scope.REVIEWED_SOURCES, dict(schema="txplane.rq5.reviewed-sources.v1",
            table_schema=scope.SCHEMA, files={n: scope.inventory_file(self.root / n)
                for n in (scope.BOUNDARIES | scope.LOC_SOURCES).values()}))

    def export(self, **kwargs):
        return scope.export(self.root, self.output, **kwargs)

    def test_draft_is_not_execution_or_development_diff(self):
        value = self.export()
        self.assertEqual(value["status"], "SOURCE_DRAFT")
        self.assertNotIn("paper_ready", value)
        self.assertEqual(value["history"]["status"], "NOT_SUPPLIED")
        self.assertEqual([r["evidence_kind"] for r in value["rows"]],
                         ["implemented", "implemented", "counterfactual", "counterfactual"])
        for row in value["rows"]:
            for field in ("sloc", "change_loc"):
                self.assertIn("N/A", row["cells"][field]["value"])
            for cell in row["cells"].values():
                self.assertTrue(cell["evidence"])
                self.assertTrue(set(cell["evidence"]) <= value["evidence"].keys())
        self.assertNotIn("added_isa_branches", value)
        self.assertEqual(scope.verify(self.output)["status"], "PASS")

    def test_csv_and_markdown_preserve_same_cells_and_evidence(self):
        value = self.export()
        rendered = scope.render(value)
        csv_rows = list(csv.DictReader(io.StringIO(rendered["rq5.csv"])))
        for row, csv_row in zip(value["rows"], csv_rows):
            self.assertEqual(csv_row["row_id"], row["id"])
            for key, _ in scope.COLUMNS:
                cell = row["cells"][key]
                self.assertEqual(csv_row[key], cell["value"])
                self.assertEqual(csv_row[key + "_sources"].split(";"), cell["evidence"])
                self.assertIn(cell["value"], rendered["rq5.md"])
        self.assertIn("Kernel-only service keeps USER calls on the KCALL path", csv_rows[3]["user_privilege"])

    def test_moved_delivery_recomputes_without_source_checkout(self):
        self.export()
        moved = self.root.parent / "moved"
        self.output.rename(moved)
        shutil.rmtree(self.root)
        self.assertEqual(scope.verify(moved)["table_status"], "SOURCE_DRAFT")

    def test_no_overwrite_and_tampered_table_fails(self):
        self.export()
        with self.assertRaisesRegex(ValueError, "destination exists"):
            self.export()
        path = self.output / "rq5.csv"
        path.write_text(path.read_text().replace("unmeasured", "0 ns", 1))
        with self.assertRaisesRegex(ValueError, "inventory changed"):
            scope.verify(self.output)
        # Re-signing the delivery cannot make an invented table agree with its inputs.
        seal = scope.read(self.output / "seal.json")
        seal["files"]["rq5.csv"] = scope.inventory_file(path)
        scope.write(self.output / "seal.json", seal)
        with self.assertRaisesRegex(ValueError, "regenerated table differs"):
            scope.verify(self.output)

    def test_sealed_older_table_replays_without_granting_publication(self):
        value = self.export()
        path = self.output / "rq5.json"
        seal_path = self.output / "seal.json"
        seal = scope.read(seal_path)
        for science_pass in (False, True):
            legacy = dict(value, paper_ready=False, science_pass=science_pass)
            path.write_text(scope.render(legacy)["rq5.json"])
            seal["files"]["rq5.json"] = scope.inventory_file(path)
            scope.write(seal_path, seal)
            if science_pass:
                with self.assertRaisesRegex(ValueError, "regenerated table differs"):
                    scope.verify(self.output)
            else:
                verdict = scope.verify(self.output)
                self.assertEqual(verdict["status"], "PASS")
                self.assertNotIn("paper_ready", verdict)

    def test_missing_source_and_changed_method_are_rejected(self):
        self.export()
        structure = scope.read(self.output / "structural.json")
        structure["sources"].pop()
        scope.write(self.output / "structural.json", structure)
        with self.assertRaisesRegex(ValueError, "source inventory drift"):
            scope.table(self.output)

    def test_method_is_delivered_and_bound_without_internal_design(self):
        self.export()
        method = scope.read(self.output / "method.json")
        self.assertNotIn("repository", method["requirements"])
        self.assertNotIn("commit", method["requirements"])
        self.assertEqual(method["requirements"]["delivered_path"], "method.json")
        self.assertIn("method.json", (self.output / "rq5.md").read_text())
        self.assertNotIn("TxPlane-design-docs", (self.output / "method.json").read_text())
        self.assertFalse((self.output / "method.md").exists())

    def test_missing_changed_and_resigned_method_cannot_pass(self):
        self.export()
        path = self.output / "method.json"
        seal = scope.read(self.output / "seal.json")
        changed = dict(scope.METHOD, limitations=list(scope.METHOD["limitations"]) + ["extra"])
        scope.write(path, changed)
        seal["files"]["method.json"] = scope.inventory_file(path)
        scope.write(self.output / "seal.json", seal)
        with self.assertRaisesRegex(ValueError, "method/limitations changed"):
            scope.verify(self.output)

    def test_working_tree_equality_cannot_be_invented_metrics(self):
        value = structural_snapshot(self.root)
        self.assertTrue(validate_structure(value, require_artifacts=False)["execution_boundary_files_unchanged"])
        value["counterfactuals"] = copy.deepcopy(value["counterfactuals"])
        value["counterfactuals"][1]["loc"] = 0
        with self.assertRaisesRegex(ValueError, "invented measurement"):
            validate_structure(value, require_artifacts=False)
        with self.assertRaisesRegex(ValueError, "artifact inventory"):
            validate_structure(structural_snapshot(self.root))

    def test_dirty_source_cannot_be_relabeled_clean(self):
        module = self.root / scope.LOC_SOURCES["function-module"]
        module.write_text(module.read_text() + "// changed\n")
        self.update_reviewed_sources()
        value = self.export()
        self.assertTrue(value["source_dirty"])
        record = scope.read(self.output / "source.json")
        record["dirty"] = False
        scope.write(self.output / "source.json", record)
        with self.assertRaisesRegex(ValueError, "dirty identity"):
            scope.table(self.output)

    def test_saved_pass_without_frozen_oracle_does_not_supply_execution(self):
        batch = self.root.parent / "fake-e05"
        batch.mkdir()
        scope.write(batch / "summary.json", dict(status="PASS", cases={c: dict(status="PASS") for c in scope.CASES}))
        with self.assertRaises(OSError):
            self.export(run=batch)
        self.assertFalse(self.output.exists())

    def test_legacy_dirty_batch_cannot_claim_clean_before_oracle_dispatch(self):
        batch = self.root.parent / "old-e05"
        batch.mkdir()
        record = scope.record_source(self.root, batch)
        (batch / "source.patch").write_text("retained historical dirty patch\n")
        record["patch_sha256"] = scope.inventory_file(batch / "source.patch")
        scope.write(batch / "source.json", record)
        scope.write(batch / "run.json", dict(replay_inputs={}))
        with self.assertRaisesRegex(ValueError, "E05 dirty identity"):
            scope.frozen_e05(batch)

    def test_paper_base_requires_executed_clean_identity(self):
        base = subprocess.check_output(["git", "-C", str(self.root), "rev-parse", "HEAD"], text=True).strip()
        with self.assertRaisesRegex(ValueError, "clean matching source and executed"):
            self.export(paper_base=base)

    def test_final_table_checks_e05_seeds_and_its_own_module_counts(self):
        self.export()
        source = scope.read(self.output / "source.json")
        scope.write(self.output / "context.json", dict(paper_base=source["base_commit"]))
        batch = self.output / "e05"
        batch.mkdir()
        scope.record_source(self.root, batch)
        for case in scope.CASES:
            raw = batch / "raw" / case / ("seed-0/result.json" if case == "E05-EVOL-FUNC" else "test.raw.json")
            raw.parent.mkdir(parents=True)
            raw.write_text("{}")
            (batch / "records").mkdir(exist_ok=True)
            (batch / "records" / (case+".json")).write_text("{}")
        manifest = batch / "build/evolution/manifest.json"
        manifest.parent.mkdir(parents=True)
        scope.write(manifest, dict(files={}))
        summary = dict(run_id="fixture", cases={c: {} for c in scope.CASES}, profile="quick", seeds=[0])
        with patch.object(scope, "frozen_e05", return_value=summary):
            with self.assertRaisesRegex(ValueError, "paper seed population"):
                scope.table(self.output)
            summary.update(profile="paper", seeds=[0,1,2])
            with self.assertRaisesRegex(ValueError, "both implemented modules"):
                scope.table(self.output)
            tool = self.output / "tools/cloc"
            tool.parent.mkdir()
            tool.write_text("fixture")
            counts = {scope.LOC_SOURCES[k]: {"code": 1} for k in ("function-module", "security-module")}
            with patch.object(scope, "module_sizes", return_value=counts):
                self.assertEqual(scope.table(self.output)["paper_base_status"], "MATCHED")

    def test_module_count_checks_tool_identity_and_the_bound_source_bytes(self):
        self.export()
        tool = self.output / "tools/cloc"
        tool.parent.mkdir()
        tool.write_text("wrong tool")
        with self.assertRaisesRegex(ValueError, "pinned upstream cloc"):
            scope.table(self.output)

        def count(tree, _tool, paths):
            expected = {scope.LOC_SOURCES[k] for k in ("function-module", "security-module")}
            self.assertEqual(set(paths), expected)
            for path in paths:
                self.assertEqual((tree/path).read_bytes(), (self.root/path).read_bytes())
            return {p: {"code": 1} for p in paths}

        with patch("r13_production.check_cloc"), patch("r13_production.count_cloc", side_effect=count):
            cells = scope.table(self.output)["rows"][0]["cells"]
            self.assertIn("1 (cloc 2.04", cells["sloc"]["value"])
            self.assertIn("module-counter", cells["sloc"]["evidence"])

    def test_execution_with_different_module_is_rejected(self):
        self.export()
        batch = self.output / "e05"
        batch.mkdir()
        executed = scope.record_source(self.root, batch)
        executed["files"][scope.LOC_SOURCES["function-module"]] = "0" * 64
        scope.write(batch / "source.json", executed)
        with patch.object(scope, "frozen_e05", return_value=dict(run_id="fixture")):
            with self.assertRaisesRegex(ValueError, "differ from executed E05"):
                scope.table(self.output)

    def test_changed_semantics_cannot_reuse_reviewed_table_claims(self):
        module = self.root / scope.LOC_SOURCES["function-module"]
        module.write_text("fn a_different_function() {}\n")
        with self.assertRaisesRegex(ValueError, "reviewed source changed"):
            self.export()


if __name__ == "__main__":
    unittest.main()
