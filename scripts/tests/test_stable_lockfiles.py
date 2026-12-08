"""Real, offline Cargo fixtures: no build, network or acceptance thresholds."""
import importlib.util
import json
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

SCRIPT = (script_test_paths.SCRIPTS / "acceptance/check-stable-lockfiles.py")
SPEC = importlib.util.spec_from_file_location("stable_locks", SCRIPT)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


class StableLockTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        shutil.copyfile(script_test_paths.ROOT / "rust-toolchain.toml", self.root / "rust-toolchain.toml")
        (self.root / "scripts").mkdir()
        self.package("nested/security-tests", "security_test")
        self.rows = [{"manifest": "nested/security-tests/Cargo.toml", "stage": "T9"}]
        self.inventory = self.root / "scripts/stable-build-workspaces.json"
        self.inventory.write_text(json.dumps({"schema": 1, "workspaces": self.rows}))
        self.lock = self.root / "nested/security-tests/Cargo.lock"

    def package(self, relative, name):
        path = self.root / relative
        (path / "src").mkdir(parents=True)
        (path / "src/lib.rs").write_text("")
        (path / "Cargo.toml").write_text(
            f'[package]\nname="{name}"\nversion="0.1.0"\nedition="2021"\n[workspace]\n')
        return path

    def generate(self):
        result = subprocess.run(["cargo", "generate-lockfile", "--offline"],
                                cwd=self.lock.parent, capture_output=True, text=True,
                                env=os.environ | {"RUSTUP_AUTO_INSTALL": "0"}, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)

    def check(self):
        return checker.check(self.root)

    def test_valid_nested_workspace_is_read_only(self):
        self.generate()
        before = self.lock.read_bytes()
        report = self.check()
        self.assertEqual(report["status"], "PASS", report)
        self.assertEqual(report["workspaces"][0]["lockfile"], "nested/security-tests/Cargo.lock")
        self.assertEqual(before, self.lock.read_bytes())
        self.assertFalse((self.lock.parent / "target").exists())

    def test_missing_lock_is_not_generated(self):
        report = self.check()
        self.assertEqual(report["status"], "FAIL")
        self.assertIn("Cargo.lock", report["workspaces"][0]["error"])
        self.assertFalse(self.lock.exists())

    def test_stale_transitive_dependency_is_rejected_without_repair(self):
        self.generate()
        before = self.lock.read_bytes()
        self.package("nested/dependency", "dependency")
        with (self.lock.parent / "Cargo.toml").open("a") as stream:
            stream.write('[dependencies]\ndependency={path="../dependency"}\n')
        report = self.check()
        self.assertEqual(report["status"], "FAIL")
        self.assertIn("locked", report["workspaces"][0]["error"])
        self.assertEqual(self.lock.read_bytes(), before)

    def test_missing_offline_dependency_fails_without_changing_lock(self):
        self.generate()
        before = self.lock.read_bytes()
        with (self.lock.parent / "Cargo.toml").open("a") as stream:
            stream.write('[dependencies]\nserde="1"\n')
        cache = self.root / "empty-cargo-home"
        cache.mkdir()
        with patch.dict(os.environ, {"CARGO_HOME": str(cache)}):
            report = self.check()
        self.assertEqual(report["status"], "FAIL")
        self.assertIn("offline", report["workspaces"][0]["error"])
        self.assertEqual(self.lock.read_bytes(), before)

    def test_workspace_member_cannot_masquerade_as_independent_lock(self):
        parent = self.root / "nested/security-tests"
        (parent / "Cargo.toml").write_text('[workspace]\nmembers=["child"]\n')
        child = self.package("nested/security-tests/child", "child")
        (child / "Cargo.toml").write_text((child / "Cargo.toml").read_text().replace('[workspace]\n', ''))
        self.generate()
        (child / "Cargo.lock").write_bytes(self.lock.read_bytes())
        self.rows[0]["manifest"] = "nested/security-tests/child/Cargo.toml"
        self.inventory.write_text(json.dumps({"schema": 1, "workspaces": self.rows}))
        report = self.check()
        self.assertEqual(report["status"], "FAIL")
        self.assertIn("workspace_root", report["workspaces"][0]["error"])

    def test_all_failures_reported_and_stale_pass_overwritten(self):
        self.rows.append({"manifest": "missing/Cargo.toml", "stage": "T10"})
        self.inventory.write_text(json.dumps({"schema": 1, "workspaces": self.rows}))
        output = self.root / "report.json"
        output.write_text('{"status":"PASS"}')
        result = subprocess.run(["python3", "-B", str(SCRIPT), "--root", str(self.root),
                                 "--output", str(output)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(output.read_text())
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(sum(row["status"] == "FAIL" for row in report["workspaces"]), 2)
        self.assertIn("T9", result.stdout)
        self.assertIn("T10", result.stdout)

    def test_invalid_inventory_rejects_empty_duplicate_and_outside_root(self):
        for rows in ([], self.rows * 2, [{"manifest": "../Cargo.toml", "stage": "T9"}]):
            with self.subTest(rows=rows):
                self.inventory.write_text(json.dumps({"schema": 1, "workspaces": rows}))
                self.assertEqual(self.check()["status"], "FAIL")

    def test_inventory_and_all_declared_locks_are_fingerprinted(self):
        self.generate()
        paths = checker.required_inputs(self.root)
        self.assertIn(self.lock, paths)
        self.assertIn(self.lock.with_name("Cargo.toml"), paths)
        self.assertIn(self.inventory, paths)
        self.lock.unlink()
        with self.assertRaisesRegex(ValueError, "Cargo.lock"):
            checker.required_inputs(self.root)


if __name__ == "__main__":
    unittest.main()
