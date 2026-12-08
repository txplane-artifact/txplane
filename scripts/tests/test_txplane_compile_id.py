"""Tests for local dependency identity and finished-artifact validation."""

import importlib.util
from pathlib import Path
import tempfile
import unittest
import sys
import os
from unittest.mock import patch

import script_test_paths


ROOT = script_test_paths.ROOT
sys.path.insert(0, str(ROOT / "vm/scripts"))
from configuration_fixture import seed

SCRIPT = (script_test_paths.SCRIPTS / "build_tools/txplane-compile-id.py")
spec = importlib.util.spec_from_file_location("txplane_compile_id", SCRIPT)
compile_id = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compile_id)


class CompileIdentityTests(unittest.TestCase):
    def test_stamping_sdk_outputs_does_not_change_source_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in ("common/txplane_abi/src", "kernel/gkostd/src/shared", "sdk-and-tools/crates",
                         "sdk-and-tools/tools/source", "sdk-and-tools/tools/scripts"):
                (root / path).mkdir(parents=True)
            seed(root)
            source = root / "sdk-and-tools/crates/runtime.rs"
            source.write_text("source")
            target_spec = root / "sdk-and-tools/crates/rv32.json"
            target_spec.write_text('{"arch":"riscv32"}')
            artifacts = [root / path for path in (
                "sdk-and-tools/reference-build/prebuilt/libtxplane_runtime.so",
                "sdk-and-tools/crates/prebuilt/libtxplane_runtime.so",
                "sdk-and-tools/crates/assets/0x1.bpa",
            )]
            with patch.object(compile_id, "ROOT", root):
                before = compile_id.compile_id()
                for artifact in artifacts:
                    artifact.parent.mkdir(parents=True, exist_ok=True)
                    artifact.write_bytes(b"artifact")
                    compile_id.stamp(artifact, compile_id.compile_id())
                    self.assertEqual(before, compile_id.compile_id(), artifact)
                    self.assertTrue(compile_id.valid(artifact, compile_id.compile_id()))
                    stamped = compile_id.provenance_path(artifact).read_bytes()
                    compile_id.stamp(artifact, compile_id.compile_id())
                    self.assertEqual(stamped, compile_id.provenance_path(artifact).read_bytes())
                target_spec.write_text('{"arch":"changed"}')
                self.assertNotEqual(before, compile_id.compile_id())
                target_spec.write_text('{"arch":"riscv32"}')
                source.write_text("changed source")
                self.assertNotEqual(before, compile_id.compile_id())

    def test_bundle_identity_still_binds_member_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            member = Path(directory) / "project/modules/counter"
            out = member / "out"
            out.mkdir(parents=True)
            artifact = out / "counter.so"
            artifact.write_bytes(b"artifact")
            (out / "package.abi").write_text("abi")
            (out / "counter_struct_layouts.yaml").write_text("layout")
            compile_id.stamp(artifact, "a" * 64)
            before = compile_id.bundle_input([member], "a" * 64, [])
            compile_id.stamp(artifact, "b" * 64)
            self.assertNotEqual(before, compile_id.bundle_input([member], "a" * 64, []))

    def test_digest_uses_path_and_content_but_skips_build_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "src/lib.rs"
            source.parent.mkdir()
            source.write_text("first")
            (root / "Cargo.lock").write_text("locked")
            target = root / "target/debug/example.rs"
            target.parent.mkdir(parents=True)
            target.write_text("generated")
            files = list(compile_id.source_files(root))
            self.assertIn(source, files)
            self.assertIn(root / "Cargo.lock", files)
            self.assertNotIn(target, files)
            before = compile_id.digest(files)
            target.write_text("changed generated output")
            self.assertEqual(before, compile_id.digest(list(compile_id.source_files(root))))
            source.write_text("second")
            self.assertNotEqual(before, compile_id.digest(list(compile_id.source_files(root))))

    def test_sidecar_rejects_missing_changed_and_old_format(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "module.so"
            related = Path(directory) / "package.abi"
            artifact.write_bytes(b"binary")
            related.write_bytes(b"abi")
            identity = "a" * 64
            self.assertFalse(compile_id.valid(artifact, identity, "inputs", [related]))
            compile_id.stamp(artifact, identity, "inputs", [related])
            self.assertTrue(compile_id.valid(artifact, identity, "inputs", [related]))
            self.assertFalse(compile_id.valid(artifact, "b" * 64, "inputs", [related]))
            self.assertFalse(compile_id.valid(artifact, identity, "different", [related]))
            related.write_bytes(b"changed abi")
            self.assertFalse(compile_id.valid(artifact, identity, "inputs", [related]))
            related.write_bytes(b"abi")
            artifact.write_bytes(b"changed binary")
            self.assertFalse(compile_id.valid(artifact, identity, "inputs", [related]))
            compile_id.provenance_path(artifact).write_text('{"schema":1,"source_id":"old"}')
            self.assertFalse(compile_id.valid(artifact, identity, "inputs", [related]))

    def test_switching_metadata_compilers_requires_fresh_collection_without_a_tool_id(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            artifact = Path(directory) / "module.so"
            artifact.write_bytes(b"ELF")
            compile_id.stamp(artifact, "sdk", "inputs")
            for variable in ("GEN_CONTRACT_META_RUSTC", "GEN_CONTRACT_META_CARGO"):
                with patch.dict(os.environ, {variable: "/local/tool"}):
                    self.assertFalse(compile_id.valid(artifact, "sdk", "inputs"))
                    compile_id.stamp(artifact, "sdk", "inputs")
                    self.assertFalse(compile_id.valid(artifact, "sdk", "inputs"))
                    self.assertTrue(compile_id.valid(artifact, "sdk"))
                    with patch.dict(os.environ, {"TXPLANE_BUILD_TOOL_ID": "b" * 64}):
                        compile_id.stamp(artifact, "sdk", "tool-specific-inputs")
                        self.assertTrue(compile_id.valid(artifact, "sdk", "tool-specific-inputs"))
                    compile_id.stamp(artifact, "sdk", "inputs")
                self.assertFalse(compile_id.valid(artifact, "sdk", "inputs"))
                compile_id.stamp(artifact, "sdk", "inputs")
                self.assertTrue(compile_id.valid(artifact, "sdk", "inputs"))

    def test_cargo_config_appends_target_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "riscv32im-unknown-linux-musl.json"
            target.write_text("{}")
            config = root / "out/compile.toml"
            compile_id.write_cargo_config(config, target, "a" * 64)
            self.assertIn(f'[target."{target.stem}"]', config.read_text())
            self.assertIn('txplane_depend_compile_id=', config.read_text())
            self.assertIn("a" * 64, config.read_text())

    def test_actual_tool_identity_enters_cargo_fingerprint(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "rv32.json"
            target.write_text("{}")
            config = root / "config.toml"
            with patch.dict(os.environ, {"TXPLANE_BUILD_TOOL_ID": "b" * 64}):
                compile_id.write_cargo_config(config, target, "a" * 64)
            self.assertIn("txplane_build_tool_id", config.read_text())
            self.assertIn("b" * 64, config.read_text())
            with patch.dict(os.environ, {"TXPLANE_BUILD_TOOL_ID": "bad"}):
                with self.assertRaises(ValueError):
                    compile_id.write_cargo_config(config, target, "a" * 64)


if __name__ == "__main__":
    unittest.main()
