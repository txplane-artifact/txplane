"""Negative tests for the pinned build environment. No downloads or builds."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

SPEC = importlib.util.spec_from_file_location("toolchains", (script_test_paths.SCRIPTS / "build_tools/check-build-toolchains.py"))
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


def seed_configuration(root):
    for relative in ("txplane.toml", "scripts/configure.py", "scripts/txplane-build.py",
                     "scripts/build-toolchains.json", "common/txplane_abi/src/protocol/stable_v1/mod.rs"):
        destination = root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(checker.ROOT / relative, destination)
    shutil.copytree(checker.ROOT / "scripts/txplane_config", root / "scripts/txplane_config",
                    ignore=shutil.ignore_patterns("__pycache__"))


class BuildToolchainTests(unittest.TestCase):
    def test_stable_fingerprint_covers_nested_workspace_locks(self):
        inputs = checker.stable_build_inputs(checker.ROOT)
        required = (
            "sdk-and-tools/Cargo.lock", "vm/tests/Cargo.lock",
            "sdk-and-tools/crates/txplane-build/tests/fixtures/Cargo.lock",
            "contract-examples/txplane_t7_entryprobe_v2/security-modules/Cargo.lock",
            "contract-examples/txplane_t8_function_kcall/modules/merkle_verify/Cargo.lock",
            "contract-examples/txplane_t9_serial_callback/contracts/Cargo.lock",
            "contract-examples/txplane_t9_serial_callback/security-modules/Cargo.lock",
            "contract-examples/txplane_t9_serial_callback/security-tests/Cargo.lock",
        )
        for relative in required:
            self.assertIn(checker.ROOT / relative, inputs)
        self.assertEqual(sum(path.name == "Cargo.lock" for path in inputs), 27)

    def test_all_contract_workspaces_have_the_sdk_toolchain_lock(self):
        sdk_channel = checker.channel(checker.ROOT / "sdk-and-tools/crates/rust-toolchain.toml")
        configs = checker.contract_toolchain_configs(checker.ROOT, sdk_channel)
        self.assertTrue(configs)
        names = {config.parent.name for config in configs}
        self.assertIn("txplane_t8_governance", names)
        self.assertIn("txplane_t8_function_kcall", names)

    def test_missing_or_mismatched_contract_lock_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contract = root / "contract-examples/example"
            contract.mkdir(parents=True)
            (contract / "Cargo.toml").write_text("[workspace]\n")
            with self.assertRaisesRegex(ValueError, "missing contract toolchain lock"):
                checker.contract_toolchain_configs(root, "nightly-2025-11-25")
            config = contract / "rust-toolchain.toml"
            for value in ("nightly", "nightly-2026-08-18", "1.96.1"):
                config.write_text(f'[toolchain]\nchannel="{value}"\n')
                with self.subTest(channel=value), self.assertRaises(ValueError):
                    checker.contract_toolchain_configs(root, "nightly-2025-11-25")
            config.write_text('[toolchain]\nchannel="nightly-2025-11-25"\n')
            self.assertEqual(checker.contract_toolchain_configs(root, "nightly-2025-11-25"), [config])

    def test_t8_make_builds_use_directory_pin_without_newer_cargo_flags(self):
        modules = (
            ("txplane_t8_governance", "kernel_governance"),
            ("txplane_t8_governance", "function_kcall_acceptance"),
            ("txplane_t8_function_kcall", "function_caller"),
            ("txplane_t8_function_kcall", "merkle_verify"),
        )
        for contract, module in modules:
            directory = checker.ROOT / "contract-examples" / contract / "modules" / module
            target = "all" if module == "merkle_verify" else "build"
            with self.subTest(contract=contract, module=module):
                result = subprocess.run(
                    ["make", "-nB", "-C", str(directory), target],
                    text=True, capture_output=True, timeout=20,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                # An empty optional CARGOFLAGS variable leaves two spaces in
                # make's dry-run output; shell tokenization treats them alike.
                self.assertIn("cargo build --offline --release", " ".join(result.stdout.split()))
                self.assertNotIn("+nightly", result.stdout)
                self.assertNotIn("json-target-spec", result.stdout)

    def test_channel_requires_exact_version(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "rust-toolchain.toml"
            for value in ("stable", "nightly", "1.96"):
                config.write_text(f'[toolchain]\nchannel="{value}"\n')
                with self.assertRaisesRegex(ValueError, "unpinned"):
                    checker.channel(config)
            config.write_text('[toolchain]\nchannel="nightly-2026-08-18"\n')
            self.assertEqual(checker.channel(config), "nightly-2026-08-18")

    def test_tree_tracks_driver_sysroot_and_file_names(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "bin").mkdir()
            (root / "lib").mkdir()
            (root / "bin/rustc").write_bytes(b"same version string")
            driver = root / "lib/rustc_driver.so"
            driver.write_bytes(b"original")
            before = checker.tree_identity(root)
            driver.write_bytes(b"modified")
            self.assertNotEqual(before, checker.tree_identity(root))
            driver.write_bytes(b"original")
            driver.rename(root / "lib/other_driver.so")
            self.assertNotEqual(before, checker.tree_identity(root))
            (root / "lib/core.rlib").write_bytes(b"modified standard library")
            self.assertEqual(checker.tree_identity(root)["files"], 3)

    def test_tree_does_not_depend_on_install_path(self):
        with tempfile.TemporaryDirectory() as directory:
            first, second = Path(directory) / "first", Path(directory) / "second"
            (first / "bin").mkdir(parents=True)
            (first / "lib").mkdir()
            (first / "bin/rustc").write_bytes(b"compiler")
            shutil.copytree(first, second)
            self.assertEqual(checker.tree_identity(first), checker.tree_identity(second))

    def test_incomplete_tree_and_symlink_directory_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, "incomplete"):
                checker.tree_identity(root)
            (root / "bin").mkdir()
            (root / "lib").mkdir()
            (root / "lib/external").symlink_to(root / "bin", target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "symlinked directory"):
                checker.tree_identity(root)

    def test_malformed_version_fails_closed(self):
        with patch.object(checker, "run", return_value="rustc 1.96.1"):
            with self.assertRaisesRegex(ValueError, "commit-hash"):
                checker.version(["rustc"])

    def test_wrong_compiler_commit_is_rejected(self):
        with patch.object(checker, "run", return_value="/bin/true"), \
             patch.object(checker, "version", return_value={"commit-hash": "wrong"}):
            with self.assertRaisesRegex(ValueError, "rustc commit"):
                checker.inspect_toolchain("pinned", {"rustc_commit": "expected"})

    def test_build_overrides_are_not_silently_ignored(self):
        for key in checker.OVERRIDES:
            with self.subTest(key=key), patch.dict(os.environ, {key: "unexpected"}, clear=True):
                with self.assertRaisesRegex(ValueError, key):
                    checker.check({"toolchains": {}}, host_only=True)

    def test_cli_overwrites_stale_pass_on_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            report.write_text('{"status":"PASS"}')
            result = subprocess.run(
                ["python3", "-B", str(checker.ROOT / "scripts/build_tools/check-build-toolchains.py"), "--output", str(report)],
                env=os.environ | {"RUSTUP_TOOLCHAIN": "unapproved"}, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(json.loads(report.read_text())["status"], "FAIL")

    def test_acceptance_reports_infra_before_any_cargo_build(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "scripts/build_tools").mkdir(parents=True)
            (root / "vm/scripts").mkdir(parents=True)
            for relative in ("scripts/build_tools/check-build-toolchains.py", "scripts/build_tools/build-file-digests.py", "scripts/build-toolchains.json",
                             "vm/scripts/build-toolchain-preflight.sh", "vm/scripts/acceptance-build-jobs.sh",
                             "vm/scripts/e2e-txplane-foundation.sh", "vm/scripts/e2e-txplane-t6-t8.sh",
                             "vm/scripts/t6-t8-packer-tests.txt"):
                shutil.copy2(checker.ROOT / relative, root / relative)
            seed_configuration(root)
            for name in ("foundation", "t6-t8"):
                for mode in ([], ["--list"]):
                    with self.subTest(name=name, mode=mode):
                        result = subprocess.run(
                            ["bash", str(root / f"vm/scripts/e2e-txplane-{name}.sh"), *mode],
                            env=os.environ | {"RUSTUP_TOOLCHAIN": "unapproved", "TXPLANE_STRICT_SOURCE": "0"},
                            capture_output=True, text=True, timeout=20,
                        )
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertRegex(result.stdout, r"product_fail=0 infra_fail=[1-9][0-9]*")
                        self.assertIn("reason=build-toolchain-preflight", result.stdout)
                        self.assertNotIn("Compiling", result.stdout)

    def test_end_check_rejects_drift_and_binds_unchanged_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "scripts/build_tools").mkdir(parents=True)
            fake_checker = root / "scripts/build_tools/check-build-toolchains.py"
            fake_checker.write_text(
                "import pathlib,sys\npathlib.Path(sys.argv[sys.argv.index('--output')+1]).write_text('{\"status\":\"PASS\"}')\n"
            )
            manifest = root / "artifact-manifest.json"
            manifest.write_text('{"schema":1}')
            before = root / "before.json"
            for start, expected_code in (("PASS", 0), ("DIFFERENT", 1)):
                before.write_text(json.dumps({"status": start}, separators=(",", ":")))
                result = subprocess.run(
                    ["bash", "-c", 'source "$1"; record_infra() { echo "$*"; }; verify_build_toolchains_stable',
                     "test", str(checker.ROOT / "vm/scripts/build-toolchain-preflight.sh")],
                    env=os.environ | {"REPO_ROOT": str(root), "TARGET_DIR": str(root),
                                      "BUILD_TOOLCHAINS_REPORT": str(before), "MANIFEST": str(manifest)},
                    capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, expected_code, result.stderr)
                if expected_code == 0:
                    evidence = json.loads((root / "build-toolchain-evidence.json").read_text())
                    self.assertEqual(evidence["artifact_manifest"]["sha256"], checker.sha256(manifest))
                else:
                    self.assertIn("changed during acceptance", result.stdout)
                    self.assertEqual((root / "build-toolchain-evidence.json").read_text(), "")

    def test_list_preserves_previous_execution_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            seed_configuration(root)
            (root / "scripts/build_tools").mkdir()
            (root / "scripts/build_tools/check-build-toolchains.py").write_text(
                "import pathlib,sys\npathlib.Path(sys.argv[sys.argv.index('--output')+1]).write_text('{}')\n"
            )
            before = root / "build-toolchains.json"
            evidence = root / "build-toolchain-evidence.json"
            before.write_text("previous execution")
            evidence.write_text("previous binding")
            result = subprocess.run(
                ["bash", "-c", 'source "$1"; log() { :; }; record_infra() { echo "$*"; }; check_build_toolchains',
                 "test", str(checker.ROOT / "vm/scripts/build-toolchain-preflight.sh")],
                env=os.environ | {"REPO_ROOT": str(root), "TARGET_DIR": str(root), "LIST_ONLY": "1"},
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((root / "list-build-toolchains.json").is_file())
            self.assertEqual(before.read_text(), "previous execution")
            self.assertEqual(evidence.read_text(), "previous binding")


if __name__ == "__main__":
    unittest.main()
