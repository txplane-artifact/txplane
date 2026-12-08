"""Exercise reference Make entry points in a disposable SDK tree."""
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


class ReferenceBuildTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="sdk-reference-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.sdk = self.root / "sdk-and-tools"
        self.reference = self.sdk / "reference-build"
        self.reference.mkdir(parents=True)
        (self.sdk / "crates").mkdir()
        for relative in ("reference-build/makefile", "crates/toolchain.mk"):
            shutil.copy2(ROOT / "sdk-and-tools" / relative, self.sdk / relative)
        self.env = os.environ.copy()
        for name in ("GEN_CONTRACT_META", "MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES"):
            self.env.pop(name, None)
        self.generator = self.sdk / "tools/source/gen_contract_meta/run-in-tree.sh"
        self.generator.parent.mkdir(parents=True)
        self.generator.write_text('''#!/bin/sh
set -eu
if [ "$1" = --check ]; then exit "${CHECK_EXIT:-0}"; fi
test "$1" = --dir
mkdir -p "$2/out/modules"
printf 'current-source' > "$2/out/package.abi"
printf 'layout' > "$2/out/txplane-runtime_struct_layouts.yaml"
printf 'module' > "$2/out/modules/runtime"
''')
        stale_bin = self.sdk / "bin"
        stale_bin.mkdir()
        stale = stale_bin / "gen_contract_meta"
        stale.write_text("#!/bin/sh\necho STALE >&2\nexit 97\n")
        stale.chmod(0o755)
        self.env["PATH"] = str(stale_bin) + os.pathsep + self.env["PATH"]
        seed(self.root)

    def run_make(self, *args):
        return subprocess.run(["make", "--no-print-directory", *args],
                              cwd=self.reference, env=self.env,
                              text=True, capture_output=True, timeout=10)

    def assert_published(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        published = self.sdk / "crates/abi-deps/0x1"
        self.assertEqual((published / "package.abi").read_text(), "current-source")
        self.assertEqual((published / "package.layouts").read_text(), "layout")
        self.assertEqual((published / "modules/runtime").read_text(), "module")

    def test_default_metadata_ignores_stale_path_binary(self):
        self.assert_published(self.run_make("meta"))

    def test_explicit_tool_path_remains_supported(self):
        self.generator.chmod(0o755)
        self.assert_published(self.run_make("meta", f"GEN_CONTRACT_META={self.generator}"))

    def test_failed_tool_check_does_not_publish_metadata(self):
        self.env["CHECK_EXIT"] = "23"
        result = self.run_make("meta", f"GEN_CONTRACT_META=sh {self.generator}")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Error 23", result.stderr)
        self.assertFalse((self.sdk / "crates/txplane-runtime/out").exists())
        self.assertFalse((self.sdk / "crates/abi-deps/0x1").exists())

    def test_clean_preserves_shared_cargo_cache_and_published_catalogue(self):
        generated = ("reference-build/prebuilt", "reference-build/out",
                     "crates/txplane-runtime/out", "crates/txplane-runtime/target-gen-meta")
        retained = ("shared cache/debug", "crates/abi-deps/0x1")
        for directory in generated + retained:
            path = self.sdk / directory
            path.mkdir(parents=True)
            (path / "sentinel").write_text("keep")
        result = self.run_make("clean", "CARGO_NIGHTLY=false",
                               f"CARGO_TARGET_DIR={self.sdk / 'shared cache'}")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for directory in generated:
            self.assertFalse((self.sdk / directory).exists())
        for directory in retained:
            self.assertEqual((self.sdk / directory / "sentinel").read_text(), "keep")


if __name__ == "__main__":
    unittest.main()
