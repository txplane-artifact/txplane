"""Compare the strict T6–T8 inventory with the packer selected by Cargo."""
import os
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[4]


class PackerInventoryTests(unittest.TestCase):
    requires_native_build = True

    def test_compiled_default_binary_matches_strict_inventory(self):
        expected = (ROOT / "vm/scripts/t6-t8-packer-tests.txt").read_text().splitlines()
        manifest = ROOT / "sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml"
        command = [sys.executable, "-B", str(ROOT / "scripts/txplane-build.py"), "run",
                   "cargo", "test", "--manifest-path", str(manifest), "--bin", "rust_bpa_pack", "--locked"]
        if os.environ.get("OFFLINE", "1") == "1":
            command.append("--offline")
        if os.environ.get("PROFILE", "release") == "release":
            command.append("--release")
        if target := os.environ.get("RUST_BPA_PACK_BUILD_TARGET_DIR"):
            command.extend(["--target-dir", target])

        for args, names in [([], expected), (["--ignored"], [])]:
            with self.subTest(harness_options=args):
                result = subprocess.run([*command, "--", "--list", "--format", "terse", *args],
                                        cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                actual = [line.removesuffix(": test") for line in result.stdout.splitlines()
                          if line.endswith(": test")]
                self.assertCountEqual(actual, names)


if __name__ == "__main__":
    unittest.main()
