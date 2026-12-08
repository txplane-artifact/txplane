"""Regression CLI routing tests with a recording Cargo stub, not VM evidence."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import sys

import script_test_paths

ROOT = script_test_paths.ROOT
sys.path.insert(0, str(ROOT / "vm/scripts"))
from configuration_fixture import seed


class RegressionOptionsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="txplane-cli-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "scripts/regression").mkdir(parents=True)
        shutil.copy2(ROOT / "scripts/regression/regression.sh", self.root / "scripts/regression/regression.sh")
        runner = self.root / "chain/txplane-chain/src/bin/txplane-contract-runner.rs"
        runner.parent.mkdir(parents=True)
        runner.touch()
        self.args_file = self.root / "cargo-args.txt"
        binaries = self.root / "bin"
        binaries.mkdir()
        cargo = binaries / "cargo"
        cargo.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$@" > "$TXPLANE_TEST_ARGS"\n'
            'exit "${TXPLANE_TEST_RC:-0}"\n'
        )
        cargo.chmod(0o755)
        self.env = os.environ | {
            "PATH": str(binaries) + os.pathsep + os.environ["PATH"],
            "TXPLANE_TEST_ARGS": str(self.args_file),
            "TXPLANE_TEST_RC": "0",
        }
        self.artifact = self.root / "fixture with spaces.bpa"
        self.artifact.touch()
        self.base = [
            "--bpa", str(self.artifact), "--module", "probe", "--function", "invoke",
            "--kernel", str(self.artifact), "--skip-kernel-build", "--skip-contract-build",
        ]
        self.governance = [
            "--governance-probe", "--function-module", str(self.artifact),
            "--function-kcall-id", "100", "--security-module", str(self.artifact),
            "--kernel-upgrade", str(self.artifact),
        ]
        seed(self.root)

    def invoke(self, options, *, base=True):
        self.args_file.unlink(missing_ok=True)
        return subprocess.run(
            ["bash", str(self.root / "scripts/regression/regression.sh"), *(self.base if base else []), *options],
            env=self.env, capture_output=True, text=True, timeout=10,
        )

    def forwarded(self, options):
        result = self.invoke(options)
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = self.args_file.read_text().splitlines()
        return arguments[arguments.index("--") + 1:]

    def rejected(self, options, message, *, base=True):
        result = self.invoke(options, base=base)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(message, result.stderr)
        self.assertFalse(self.args_file.exists(), "invalid options must fail before Cargo/build")

    def test_three_governance_modes_are_forwarded_without_inferred_bindings(self):
        for extra in [[], ["--governance-entry-selectable"], ["--security-hook", "kcall-request", "--security-kcall-id", "100"]]:
            with self.subTest(extra=extra):
                args = self.forwarded(self.governance + extra)
                self.assertIn("--governance-probe", args)
                self.assertEqual(args[args.index("--security-module") + 1], str(self.artifact))
                for value in extra:
                    self.assertIn(value, args)
                self.assertEqual("--security-hook" in args, "--security-hook" in extra)

    def test_default_and_explicit_system_hooks(self):
        args = self.forwarded([])
        self.assertNotIn("--security-hook", args)
        self.assertNotIn("--governance-entry-selectable", args)
        for hook in ["call-enter", "tx-effect-check"]:
            args = self.forwarded(["--security-module", str(self.artifact), "--security-hook", hook])
            self.assertEqual(args[args.index("--security-hook") + 1], hook)
        self.forwarded(self.governance + ["--governance-entry-selectable", "--security-hook", "call-enter"])

    def test_security_kcall_id_boundaries(self):
        prefix = ["--security-module", str(self.artifact), "--security-hook", "kcall-request", "--security-kcall-id"]
        for value in ["1", "000000100", "0x64", "0X00000064", "2147483647", "0x7fffffff"]:
            with self.subTest(value=value):
                args = self.forwarded(prefix + [value])
                self.assertEqual(args[args.index("--security-kcall-id") + 1], value)
        for value in ["0", "0000", "0x0", "2147483648", "0x80000000", "0xffffffff", "18446744073709551617", "0x10000000000000001", "-1", "oops"]:
            with self.subTest(value=value):
                self.rejected(prefix + [value], "non-zero and bit-31-clear")

    def test_invalid_combinations_fail_before_build(self):
        for options, message in [
            (["--security-hook", "bad"], "--security-hook must be"),
            (["--security-hook", "call-enter"], "requires --security-module"),
            (["--security-module", str(self.artifact), "--security-hook", "kcall-request"], "requires --security-kcall-id"),
            (["--security-kcall-id", "100"], "only valid with --security-hook kcall-request"),
            (["--governance-entry-selectable"], "requires --governance-probe"),
            (self.governance + ["--governance-entry-selectable", "--security-hook", "tx-effect-check"], "without non-default --security-hook"),
            (["--governance-probe", "--governance-entry-selectable"], "requires --function-module"),
        ]:
            with self.subTest(options=options):
                self.rejected(options, message)
        self.rejected(self.governance + ["--governance-entry-selectable"], "require --contract/--bpa", base=False)

    def test_missing_values_and_help(self):
        for option in ["--security-hook", "--security-kcall-id"]:
            for values in [[], [""], ["--skip-kernel-build"]]:
                self.rejected([option, *values], "requires a value")
        result = self.invoke(["--help"], base=False)
        self.assertEqual(result.returncode, 0)
        self.assertIn("--governance-entry-selectable", result.stdout)
        self.assertIn("--security-kcall-id", result.stdout)
        self.assertFalse(self.args_file.exists())

    def test_runner_failure_is_not_masked(self):
        self.env["TXPLANE_TEST_RC"] = "7"
        result = self.invoke(self.governance + ["--governance-entry-selectable"])
        self.assertEqual(result.returncode, 7)
        self.assertIn("overall: FAIL", result.stdout)


if __name__ == "__main__":
    unittest.main()
