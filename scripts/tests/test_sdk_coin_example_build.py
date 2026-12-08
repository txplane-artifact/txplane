"""Exercise Coin package selection with real Make and fixture-local build tools."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import script_test_paths


ROOT = script_test_paths.ROOT
EXAMPLE = ROOT / "contract-examples/txplane_coin_acceptance"


class CoinExampleBuildTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "txplane_coin_acceptance"
        self.root.mkdir()
        shutil.copy2(EXAMPLE / "makefile", self.root / "makefile")
        (self.root / "config_abi_v2.mk").write_text("")
        # These tools replace compilation/packing only. The package selection,
        # recursive module builds and output routing use the production Makefile.
        self.helper = ROOT / "sdk-and-tools/crates/txplane-build/scripts/gen_module_dep_rules.py"
        self.packer = self.root / "pack.py"
        self.packer.write_text('''import json, pathlib, sys
args = sys.argv[1:]
if args[0] == "pack":
    modules = [pathlib.Path(args[i+1]).name for i, arg in enumerate(args) if arg == "--module"]
    pathlib.Path(args[args.index("-o")+1]).write_text(json.dumps(modules))
''')
        for name in ("basic_probe", "coin_probe", "native_probe"):
            module = self.root / "modules" / name
            module.mkdir(parents=True)
            (module / "Cargo.toml").write_text(f'[package]\nname = "{name}"\n')
            (module / "makefile").write_text(".PHONY: artifacts\nartifacts:\n\t@touch built\n")
        self.current = self.root / "out/txplane_coin_acceptance.bpa"
        self.env = os.environ.copy()
        for key in ("MODULES", "BPA_OUTPUT", "BUNDLE_STEM", "MAKEFLAGS", "MFLAGS", "MAKELEVEL"):
            self.env.pop(key, None)

    def make(self, *args):
        return subprocess.run(
            ["make", "--no-print-directory", f"MODULE_DEP_HELPER={self.helper}",
             f"RUST_BPA_PACK=python3 {self.packer}", *args],
            cwd=self.root, env=self.env, text=True, capture_output=True, timeout=10,
        )

    def assert_success(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_default_build_contains_only_current_basic_probe(self):
        self.assert_success(self.make())
        self.assertEqual(json.loads(self.current.read_text()), ["basic_probe"])
        self.assertFalse((self.root / "modules/coin_probe/built").exists())
        self.assertFalse((self.root / "modules/native_probe/built").exists())

    def test_explicit_basic_selection_retains_current_bundle_name(self):
        self.assert_success(self.make("MODULES=modules/basic_probe", "verify-bpa"))
        self.assertEqual(json.loads(self.current.read_text()), ["basic_probe"])

    def test_explicit_historical_and_mixed_builds_preserve_current_bundle(self):
        for modules in ("modules/coin_probe modules/native_probe",
                        "modules/basic_probe modules/native_probe",
                        "./modules/coin_probe"):
            with self.subTest(modules=modules):
                self.current.parent.mkdir(exist_ok=True)
                self.current.write_text("current artifact sentinel")
                self.assert_success(self.make(f"MODULES={modules}"))
                self.assertEqual(self.current.read_text(), "current artifact sentinel")
                historical = self.root / "out/txplane_coin_acceptance-historical.bpa"
                self.assertEqual(json.loads(historical.read_text()),
                                 [Path(module).name for module in modules.split()])

    def test_historical_output_override_cannot_replace_current_bundle(self):
        for option in ("BPA_OUTPUT=out/txplane_coin_acceptance.bpa",
                       "BUNDLE_STEM=txplane_coin_acceptance"):
            with self.subTest(option=option):
                self.current.parent.mkdir(exist_ok=True)
                self.current.write_text("current artifact sentinel")
                result = self.make("MODULES=modules/coin_probe", option)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("reserved for basic_probe", result.stderr)
                self.assertEqual(self.current.read_text(), "current artifact sentinel")


if __name__ == "__main__":
    unittest.main()
