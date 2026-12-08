"""G1 build provenance regressions; no TxPlane release/performance build."""
import gzip
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e07_build as build


class CargoConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="e07-build-test-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root = self.base / "repo"
        self.root.mkdir()
        self.home = self.base / "cargo-home"
        self.home.mkdir()
        (self.root / "Cargo.toml").write_text('[package]\nname="test"\nversion="0.1.0"\n')
        self.files = {"Cargo.toml": build.sha(self.root / "Cargo.toml")}
        self.environment = patch.dict(os.environ, {"CARGO_HOME": str(self.home)})
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def test_external_profile_rejected_in_both_config_filenames(self):
        for name in ("config", "config.toml"):
            with self.subTest(name=name):
                path = self.home / name
                path.write_text('[profile.release]\nopt-level=0\nlto=false\ncodegen-units=8\n')
                with self.assertRaisesRegex(ValueError, "external Cargo configuration"):
                    build._cargo_configuration(self.root, self.files)
                path.unlink()

    def test_default_cargo_home_and_ancestor_are_checked(self):
        with patch.dict(os.environ):
            os.environ.pop("CARGO_HOME", None)
            default = self.base / ".cargo"
            default.mkdir()
            (default / "config.toml").write_text('[build]\nrustflags=["-Copt-level=0"]\n')
            with patch.object(Path, "home", return_value=self.base):
                with self.assertRaisesRegex(ValueError, "external Cargo configuration"):
                    build._cargo_configuration(self.root, self.files)
        (default / "config.toml").write_text('[env]\nRUSTFLAGS="-Copt-level=0"\n')
        with self.assertRaisesRegex(ValueError, "external Cargo configuration"):
            build._cargo_configuration(self.root, self.files)

    def test_legal_local_cache_config_is_retained_and_fingerprinted(self):
        path = self.home / "config.toml"
        path.write_text('[net]\noffline=true\n[build]\njobs=2\ntarget-dir="/tmp/cache"\n')
        before = build._cargo_configuration(self.root, self.files)
        self.assertEqual(before["cargo_home"], str(self.home))
        self.assertEqual(before["files"][str(path)], build.sha(path))
        path.write_text('[net]\noffline=true\n[build]\njobs=3\n')
        after = build._cargo_configuration(self.root, self.files)
        self.assertNotEqual(before, after)
        self.assertNotEqual(build.cache_key(build.RECIPE, {}, {}, {"cargo_configuration": before}),
                            build.cache_key(build.RECIPE, {}, {}, {"cargo_configuration": after}))

    def test_recorded_source_config_allowed_but_ignored_config_rejected(self):
        folder = self.root / ".cargo"
        folder.mkdir()
        path = folder / "config.toml"
        path.write_text('[target.riscv32im-unknown-none-elf]\nrustflags=["-Crelocation-model=static"]\n')
        with self.assertRaisesRegex(ValueError, "unrecorded"):
            build._cargo_configuration(self.root, self.files)
        self.files[".cargo/config.toml"] = build.sha(path)
        self.assertEqual(build._cargo_configuration(self.root, self.files)["files"], {})
        path.write_text('[build]\nrustflags=["-Copt-level=0"]\n')
        with self.assertRaisesRegex(ValueError, "changed source"):
            build._cargo_configuration(self.root, self.files)

    def test_unrecorded_nested_workspace_config_is_detected(self):
        child = self.root / "nested"
        (child / ".cargo").mkdir(parents=True)
        (child / "Cargo.toml").write_text('[package]\nname="nested"\nversion="0.1.0"\n')
        self.files["nested/Cargo.toml"] = build.sha(child / "Cargo.toml")
        (child / ".cargo/config").write_text('[profile.release]\nlto=false\n')
        with self.assertRaisesRegex(ValueError, "unrecorded"):
            build._cargo_configuration(self.root, self.files)

    def test_cargo_home_inside_checkout_remains_a_legal_cache(self):
        local = self.root / "target/cargo-home"
        local.mkdir(parents=True)
        (local / "config.toml").write_text('[net]\noffline=true\n')
        with patch.dict(os.environ, {"CARGO_HOME": str(local)}):
            result = build._cargo_configuration(self.root, self.files)
        self.assertIn(str(local / "config.toml"), result["files"])


class IsolationTests(unittest.TestCase):
    IR = ('source_filename = "riscv32_vm"\ntarget datalayout = "e-p:64:64"\n'
          'target triple = "x86_64-unknown-linux-gnu"\n'
          'define void @restore_resident_backing() {\n  ret void\n}\n'
          'define void @restore_resident_backing_from_store() {\n  ret void\n}\n')

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="e07-ir-test-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.actual = {"riscv32_vm": ["software-mmu", "software-mmu-only"]}
        self.options = build.VARIANTS["clean"]
        self.store(self.IR)

    def store(self, ir):
        value, functions = build._isolation_evidence(ir, self.actual, self.options)
        (self.directory / "vm.ll.gz").write_bytes(gzip.compress(ir.encode()))
        (self.directory / "hot-path-ir.txt").write_text(functions)
        build._write(self.directory / "isolation.json", value)

    def test_actual_ir_and_declared_evidence_match(self):
        build._check_isolation(self.directory, self.actual, self.options)

    def test_resealed_non_llvm_and_empty_function_evidence_rejected(self):
        (self.directory / "vm.ll.gz").write_bytes(gzip.compress(b"not LLVM IR\n"))
        (self.directory / "hot-path-ir.txt").write_text("")
        with self.assertRaisesRegex(ValueError, "complete LLVM module"):
            build._check_isolation(self.directory, self.actual, self.options)

    def test_empty_hot_path_rejected_even_when_llvm_is_valid(self):
        (self.directory / "hot-path-ir.txt").write_text("")
        with self.assertRaisesRegex(ValueError, "differs from actual LLVM"):
            build._check_isolation(self.directory, self.actual, self.options)

    def test_false_digest_or_definitions_are_rejected(self):
        for name, value in (("ir_sha256", "0" * 64), ("restore_definitions", ["fabricated"]),
                            ("schema", "txplane.e07.isolation.v1")):
            with self.subTest(name=name):
                self.store(self.IR)
                path = self.directory / "isolation.json"
                record = json.loads(path.read_text())
                record[name] = value
                build._write(path, record)
                with self.assertRaisesRegex(ValueError, "differs from actual LLVM"):
                    build._check_isolation(self.directory, self.actual, self.options)

    def test_clean_reference_hidden_in_summary_is_rejected(self):
        (self.directory / "vm.ll.gz").write_bytes(gzip.compress((self.IR + '@e07_cleanup_probe = global i8 0\n').encode()))
        with self.assertRaisesRegex(ValueError, "clean includes E07"):
            build._check_isolation(self.directory, self.actual, self.options)

    def test_missing_store_path_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "resident/store"):
            build._isolation_evidence(self.IR.replace('restore_resident_backing_from_store', 'unrelated'),
                                      self.actual, self.options)


class CompilerSettingsTests(unittest.TestCase):
    def test_verbose_build_script_prefix_does_not_hide_other_corrupt_json(self):
        event = json.dumps(dict(reason="compiler-artifact", target=dict(name="txplane-contract-runner"),
            profile=dict(opt_level="3", debug_assertions=False, test=False), executable="/tmp/driver"))
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "cargo.jsonl"
            path.write_text('[quote 1.0.47] cargo:rerun-if-changed=build.rs\n'
                            '[custom_build 1.2.3-beta.1+local] ordinary build-script output\n' + event + '\n')
            self.assertEqual(build._cargo_evidence(path)[1], Path("/tmp/driver"))
            for invalid in ('{broken', '["valid JSON but not a Cargo event"]', '{}',
                            'unprefixed build output', '[quote invalid-version] cargo:directive=value'):
                with self.subTest(invalid=invalid):
                    path.write_text(event + '\n' + invalid + '\n')
                    with self.assertRaises(ValueError):
                        build._cargo_evidence(path)

    def test_missing_or_overridden_actual_rustc_settings_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "rustc.log"
            good = 'Running `rustc --crate-name sample -C opt-level=3 -C codegen-units=1 -C lto`\n'
            path.write_text(good)
            build._check_compiler_settings(path, {"sample"})
            for text in ('Fresh sample\n', good.replace('opt-level=3', 'opt-level=0'),
                         good.replace('-C lto', '-C lto=false'), good.replace('codegen-units=1', 'codegen-units=8'),
                         good.replace(' -C lto', ' -C target-cpu=native -C lto')):
                path.write_text(text)
                with self.assertRaises(ValueError):
                    build._check_compiler_settings(path, {"sample"})

    def test_real_cargo_resolves_fixed_host_optimization_and_records_actual_flags(self):
        if not shutil.which("cargo"):
            self.skipTest("Cargo unavailable")
        repository = Path(__file__).resolve().parents[4]
        with tempfile.TemporaryDirectory(prefix="e07-cargo-test-") as temporary:
            root = Path(temporary)
            (root / "src").mkdir()
            (root / "vm/src").mkdir(parents=True)
            (root / "Cargo.toml").write_text('[package]\nname="txplane-contract-runner"\nversion="0.1.0"\nedition="2021"\n'
                '[dependencies]\nriscv32_vm={path="vm"}\n[profile.release]\nopt-level=0\nlto=false\ncodegen-units=8\n[workspace]\n')
            (root / "vm/Cargo.toml").write_text('[package]\nname="riscv32_vm"\nversion="0.1.0"\nedition="2021"\n')
            (root / "src/main.rs").write_text('fn main(){println!("{}",riscv32_vm::value());}\n')
            (root / "vm/src/lib.rs").write_text('pub fn value()->u64{7}\n')
            (root / "build.rs").write_text('fn main(){println!("cargo:rerun-if-changed=build.rs");'
                                          'println!("ordinary build-script output");}\n')
            shutil.copyfile(repository / "rust-toolchain.toml", root / "rust-toolchain.toml")
            env = os.environ | {"CARGO_HOME": str(root / "cargo-home"), "CARGO_TARGET_DIR": str(root / "target")}
            command = ["cargo", "build", *build.HOST_PROFILE_ARGS, "--release", "--offline", "-vv", "--message-format=json"]
            result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('[txplane-contract-runner 0.1.0] cargo:rerun-if-changed=build.rs', result.stdout)
            self.assertIn('[txplane-contract-runner 0.1.0] ordinary build-script output', result.stdout)
            (root / "rustc.log").write_text(result.stderr)
            (root / "messages.jsonl").write_text(result.stdout)
            build._check_compiler_settings(root / "rustc.log", {"riscv32_vm", "txplane_contract_runner"})
            _, executable = build._cargo_evidence(root / "messages.jsonl")
            self.assertTrue(executable.is_file())
            env["CARGO_TARGET_DIR"] = str(root / "ir-target")
            cleaned = subprocess.run(["cargo", "clean", "--release", "--locked", "--offline", "-p", "riscv32_vm"],
                                     cwd=root, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(cleaned.returncode, 0, cleaned.stderr)
            emitted = subprocess.run(["cargo", "rustc", *build.HOST_PROFILE_ARGS, "-vv", "--release", "--locked",
                "--offline", "-p", "riscv32_vm", "--lib", "--", "--emit=llvm-ir"],
                cwd=root, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(emitted.returncode, 0, emitted.stderr)
            (root / "ir-rustc.log").write_text(emitted.stderr)
            build._check_compiler_settings(root / "ir-rustc.log", {"riscv32_vm"})
            self.assertEqual(len(list((root / "ir-target/release/deps").glob("riscv32_vm-*.ll"))), 1)


if __name__ == "__main__":
    unittest.main()
