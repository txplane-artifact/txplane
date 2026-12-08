"""Evidence boundary checks; these fixture tests do not execute TxPlane."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e05_experiment as e05
from e05_build import compilation_inputs, legacy_compilation_inputs, reject_build_overrides


class E05EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "repo"
        config = self.root / e05.DIRECTORY / "config"
        config.mkdir(parents=True)
        contract = config / "oracle.toml"
        contract.write_text("case = 'reviewed'\\n")
        e05.write(config / "design-source.json", dict(schema="txplane.public-protocol.v1",
            inputs={"oracle.toml": str(contract.relative_to(self.root))},
            documents={"oracle.toml": hashlib.sha256(contract.read_bytes()).hexdigest()}))
        for argv in (("init", "-q"), ("add", "."),
                     ("-c", "user.name=E05", "-c", "user.email=e05@example.invalid", "commit", "-qm", "fixture")):
            subprocess.run(["git", "-C", str(self.root), *argv], check=True, capture_output=True)
        self.run = self.root.parent / "run"
        e05.prepare(self.root, self.run, "paper")

    def test_saved_pass_cannot_fill_missing_raw(self):
        e05.write(self.run / "summary.json", dict(status="PASS", e05_complete=True))
        result = e05.verify(self.run)
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertFalse(result["e05_complete"])
        self.assertEqual(set(result["cases"]), set(e05.CASES))

    def test_branch_regression_binds_new_chain_and_batch_to_strict_validation_source(self):
        path = Path(e05.__file__).resolve().parents[2] / "e05-composition-evolution/verify_branch_regression.py"
        spec = importlib.util.spec_from_file_location("e05_branch_regression", path)
        branch = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(branch)
        producer, consumer = "a" * 40, "b" * 40
        regression = self.run / "regression"
        (regression / "strict/run-fixture").mkdir(parents=True)
        checks = [dict(seed=seed, matrix_rows=16, historical_replay_rows=16) for seed in range(3)]
        cases = {"E05-COMP": dict(status="PASS", samples=1050),
                 "E05-EVOL-FUNC": dict(status="PASS", checks=checks),
                 "E05-EVOL-SEC": dict(status="PASS", sample_count=15, checks=219)}
        summary = dict(source_commit=consumer, source_dirty=False, profile="paper", seeds=[0, 1, 2],
                       run_id="fixture", science_pass=True, e05_complete=True, cases=cases)
        e05.write(self.run / "summary.json", summary)
        e05.write(regression / "source.json", dict(source_commit=consumer, source_dirty=False))
        strict = dict(source_commit=producer, validation_source_commit=consumer)
        with patch.object(branch, "verify_build", return_value=strict), patch.object(branch, "verify_chain", return_value={}):
            result = branch.verify(self.run, regression)
            self.assertEqual((result["source_commit"], result["strict"]["source_commit"]), (consumer, producer))
            e05.write(regression / "source.json", dict(source_commit=producer, source_dirty=False))
            with self.assertRaisesRegex(ValueError, "Chain fixture checkout"):
                branch.verify(self.run, regression)

    def test_source_patch_and_oracle_inputs_are_bound(self):
        (self.run / "source.patch").write_text("forged patch")
        with self.assertRaisesRegex(ValueError, "prepared evidence changed"):
            e05.verify(self.run)

    def test_resigned_missing_paper_seed_is_rejected(self):
        metadata = e05.read(self.run / "run.json")
        metadata["seeds"] = [0]
        e05.write(self.run / "run.json", metadata)
        seal = e05.read(self.run / "prepare.json")
        seal["files"]["run.json"] = e05.sha(self.run / "run.json")
        e05.write(self.run / "prepare.json", seal)
        with self.assertRaisesRegex(ValueError, "schedule changed"):
            e05.verify(self.run)

    def test_corrupt_raw_is_rejected_before_oracle(self):
        raw = self.run / "raw/E05-COMP"
        raw.mkdir(parents=True)
        (raw / "result.json").write_text("original")
        e05.write(self.run / "records/E05-COMP.json", dict(state="executed", files=e05.inventory(raw)))
        (raw / "result.json").write_text("edited")
        with self.assertRaisesRegex(ValueError, "raw inventory changed"):
            e05.verify(self.run)

    def test_moved_archive_needs_no_checkout(self):
        moved = self.root.parent / "moved"
        self.run.rename(moved)
        self.assertEqual(e05.verify(moved)["status"], "INCOMPLETE")

    def test_relocated_t9_report_and_imports_survive_a_moved_replay(self):
        names = ("t9-acceptance-report.py", "t9-type-evidence.py",
                 "t9-invariant-report.py", "t9_suite_inventory.py")
        checkout = Path(e05.__file__).resolve().parents[3]
        for name in names:
            path = Path("scripts/acceptance") / name
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_bytes((checkout / path).read_bytes())
        helper = Path("experiments/support/runner/workspace_paths.py")
        (self.root / helper).parent.mkdir(parents=True, exist_ok=True)
        (self.root / helper).write_bytes((checkout / helper).read_bytes())
        run = self.root.parent / "relocated"
        e05.prepare(self.root, run, "quick")
        subprocess.run([sys.executable, "-IB", run / "replay/scripts/acceptance" / names[0],
                        "--help"], cwd=run, check=True, capture_output=True)
        for name in names:
            path = Path("scripts/acceptance") / name
            self.assertEqual((run / "replay" / path).read_bytes(), (checkout / path).read_bytes())

    def test_comp_observation_sources_are_frozen(self):
        prefix = "experiments/support/transaction-driver/src/"
        files = {prefix + name: name for name in ("observations.rs", "receipt_projection.rs")}
        self.assertEqual(compilation_inputs(files), files)

    def test_build_source_layout_is_bound(self):
        source = e05.read(self.run / "source.json")
        # This fixture's only source is metadata; use a compilation input to exercise mode binding.
        source["files"]["kernel/main.rs"] = "content-digest"
        source["layout"]["kernel/main.rs"] = {"mode": "100644"}
        source["files"]["README.md"] = "documentation-digest"
        source["layout"]["README.md"] = {"mode": "100644"}
        legacy = legacy_compilation_inputs(source["files"])
        old_manifest = dict(inputs=legacy, layout={n:source["layout"][n] for n in legacy})
        e05.verify_build_source(old_manifest, source)
        inputs = compilation_inputs(source["files"])
        from compile_policy import metadata
        manifest = dict(inputs=inputs, layout={n: source["layout"][n] for n in inputs},
                        compiler_input_policy=metadata(inputs, legacy))
        e05.verify_build_source(manifest, source)
        manifest["layout"]["kernel/main.rs"] = {"mode": "100755"}
        with self.assertRaisesRegex(ValueError, "inputs or layout"):
            e05.verify_build_source(manifest, source)

    def test_unregistered_compiler_and_make_overrides_are_rejected(self):
        for name in ("CARGO_PROFILE_RELEASE_OPT_LEVEL", "CARGO_TARGET_RISCV32IM_RUSTFLAGS",
                     "TXPLANE_RUSTC_ABI_COLLECT", "CARGO_BUILD_RUSTFLAGS", "PROFILE", "SHARED_ABI_ROOT"):
            with self.subTest(name=name), patch.dict(os.environ, {name: "override"}, clear=True):
                with self.assertRaisesRegex(ValueError, "unregistered E05 build override"):
                    reject_build_overrides()
        with patch.dict(os.environ, CARGO_BUILD_JOBS="2", clear=True):
            reject_build_overrides()


if __name__ == "__main__":
    unittest.main()
