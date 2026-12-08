"""Output placement checks; these do not compile or run experiment samples."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from build_workspace import prepare_guest

ROOT = Path(__file__).resolve().parents[4]


class BuildWorkspaceTests(unittest.TestCase):
    def test_artifact_recursion_retains_explicit_makefile_without_dry_run_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            helper=root/'helper.py'
            helper.write_text('import sys\nif sys.argv[1]=="check":sys.exit(1)\n'
                              'if sys.argv[1] in ("id","module-input"):print("fixture")\n')
            makefile=root/'custom.mk'
            makefile.write_text(f'SDK_ROOT := {ROOT}/sdk-and-tools\n'
                f'include {ROOT}/scripts/txplane-module-reuse.mk\n'
                f'COMPILE_ID_HELPER := {helper}\n.PHONY: build strip meta check-abi-bpa\n'
                f'build strip meta check-abi-bpa:\n\t@echo $@ >> {root}/called\n')
            for dry in (True,False):
                result=subprocess.run(['make',*(['-n'] if dry else []),'-f',str(makefile),'artifacts'],
                                      cwd=root,text=True,capture_output=True)
                self.assertEqual(result.returncode,0,result.stderr)
                if dry:self.assertFalse((root/'called').exists())
            self.assertEqual((root/'called').read_text().splitlines(),['build','strip','meta','check-abi-bpa'])

    def test_real_guests_reference_inputs_and_route_all_make_outputs_outside_source(self):
        for relative in ("experiments/workloads/w-smoke-v1", "experiments/workloads/w-transaction-v2", "experiments/e02-authorization/workload"):
            with self.subTest(guest=relative), tempfile.TemporaryDirectory() as temp:
                source = ROOT / relative
                originals = [source / "Cargo.toml", source / "Cargo.lock", source / "guest.rs"]
                before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in originals}
                output = prepare_guest(ROOT, source, Path(temp) / "guest")
                self.assertEqual((output / "Cargo.lock").read_bytes(), (source / "Cargo.lock").read_bytes())
                self.assertTrue((output / "guest.rs").is_symlink())
                members = tomllib.loads((source / "Cargo.toml").read_text())["workspace"]["members"]
                for member in members:
                    staged = output / member
                    manifest = tomllib.loads((staged / "Cargo.toml").read_text())
                    self.assertEqual(Path(manifest["dependencies"]["txplane-runtime"]["path"]), ROOT / "sdk-and-tools/crates/txplane-runtime")
                    self.assertFalse((staged / "src").is_symlink())
                    self.assertTrue((staged / "src/lib.rs").is_symlink())
                    self.assertEqual((staged / "src/lib.rs").resolve(), (source / member / "src/lib.rs").resolve())
                    # Both lexical Rust include resolution and the filesystem
                    # symlink resolution retain the original shared source.
                    self.assertEqual((staged / "src/../../../guest.rs").read_bytes(), (source / "guest.rs").read_bytes())
                    commands = subprocess.check_output([
                        "make", "-n", "-f", str(ROOT / "contract-examples/txplane_foundation_acceptance/module_artifacts.mk"),
                        f"PROJECT_NAME={manifest['package']['name']}", f"MAKEFILE_DIR={staged}/",
                        f"SDK_ROOT={ROOT / 'sdk-and-tools'}", f"WORKSPACE_ROOT={output}",
                        "CARGO_FLAGS=--offline --locked", "RISCV_TOOLCHAIN_MODE=check", "build", "strip", "meta", "check-abi-bpa",
                    ], cwd=staged, text=True)
                    self.assertIn(f'--target-dir "{output}/target"', commands)
                    self.assertIn(f'--dir "{staged}/"', commands)
                    self.assertNotIn('install-riscv32g-musl.sh" ensure', commands)
                    self.assertNotIn(str(source / "target"), commands)
                self.assertEqual(before, {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in originals})

    def test_workspace_rejects_output_inside_inputs(self):
        source = ROOT / "experiments/workloads/w-smoke-v1"
        with self.assertRaisesRegex(ValueError, "separate"):
            prepare_guest(ROOT, source, source / "output")

    def test_ignored_configuration_and_sources_are_not_projected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "repo"
            root.mkdir()
            subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
            abi = root / "sdk-and-tools/crates/abi-deps/0x1/package.abi"
            abi.parent.mkdir(parents=True)
            abi.write_text("[]")
            subprocess.run(["git", "-C", str(root), "add", str(abi)], check=True)
            guest = root / "guest"
            member = guest / "modules/probe"
            (member / "src").mkdir(parents=True)
            (guest / "Cargo.toml").write_text('[workspace]\nmembers = ["modules/probe"]\n')
            (guest / "Cargo.lock").write_text("version = 4\n")
            (guest / ".gitignore").write_text("/.cargo/\n/.platform/\nignored.rs\n")
            (member / "Cargo.toml").write_text('[package]\nname = "probe"\nversion = "0.1.0"\n')
            (member / "src/lib.rs").write_text("pub fn probe() {}")
            (member / "build.rs").write_text("fn main() {}")
            for path in (guest / "ignored.rs", member / "src/ignored.rs"):
                path.write_text("not recorded")
            template = root / "contract-examples/txplane_foundation_acceptance"
            for base, contents in ((template, "recorded"), (guest, "ignored")):
                for name in (".cargo/config.toml", ".platform/target.json"):
                    path = base / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(contents)
            (template / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.0.0"\n')
            output = prepare_guest(root, guest, Path(temporary) / "build")
            self.assertEqual((output / ".cargo/config.toml").read_text(), "recorded")
            self.assertEqual((output / ".platform/target.json").read_text(), "recorded")
            self.assertTrue((output / "modules/probe/build.rs").is_symlink())
            self.assertFalse((output / "ignored.rs").exists())
            self.assertFalse((output / "modules/probe/src/ignored.rs").exists())

    def test_missing_tracked_abi_cannot_fall_back_to_ignored_runtime_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)/"repo";root.mkdir()
            subprocess.run(["git","-C",str(root),"init","-q"],check=True)
            guest=root/"guest";guest.mkdir()
            fallback=root/"sdk-and-tools/crates/txplane-runtime/out/package.abi"
            fallback.parent.mkdir(parents=True);fallback.write_text("unbound generated ABI")
            output=Path(temporary)/"build"
            with self.assertRaisesRegex(ValueError,"tracked runtime ABI"):
                prepare_guest(root,guest,output)
            self.assertFalse(output.exists())

    def test_kernel_shared_abi_respects_output_and_invalidates_workspace_metadata(self):
        spec = importlib.util.spec_from_file_location("prepare_abi", ROOT / "kernel/scripts/prepare-shared-abi.py")
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        with tempfile.TemporaryDirectory() as temp:
            root, output = Path(temp) / "repo", Path(temp) / "build/shared-source"
            source = root / "common/txplane_abi"
            source.mkdir(parents=True)
            (source / "Cargo.toml").write_text('[package]\nname = "test"\n')
            (source / "lib.rs").write_text("pub fn value() {}\n")
            (root / "Cargo.toml").write_text('[workspace]\n[workspace.package]\nversion = "1.0.0"\n')
            for name in ('scripts/configure.py', 'scripts/txplane-build.py', 'scripts/txplane_config/build.rs'):
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / name).read_bytes())
            helper.prepare(root, output)
            self.assertFalse((root / "kernel").exists())
            mirrored = output / "common/txplane_abi/lib.rs"
            mirrored.write_text("corrupted cached source")
            helper.prepare(root, output)
            self.assertEqual(mirrored.read_bytes(), (source / "lib.rs").read_bytes())
            (output / "unexpected.rs").write_text("unrecorded input")
            helper.prepare(root, output)
            self.assertFalse((output / "unexpected.rs").exists())
            before = (output / ".txplane-abi-source.sha256").read_text()
            (root / "Cargo.toml").write_text('[workspace]\n[workspace.package]\nversion = "2.0.0"\n')
            helper.prepare(root, output)
            self.assertNotEqual(before, (output / ".txplane-abi-source.sha256").read_text())
            self.assertIn('"2.0.0"', (output / "Cargo.toml").read_text())
            for unsafe in (source, source / "nested", root):
                with self.subTest(unsafe=unsafe), self.assertRaisesRegex(ValueError, "overlaps"):
                    helper.prepare(root, unsafe)
            unrelated = Path(temp) / "unrelated"
            unrelated.mkdir()
            (unrelated / "keep").write_text("user data")
            with self.assertRaisesRegex(ValueError, "unrelated"):
                helper.prepare(root, unrelated)
            self.assertEqual((unrelated / "keep").read_text(), "user data")


if __name__ == "__main__":
    unittest.main()
