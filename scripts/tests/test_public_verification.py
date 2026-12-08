"""Public test selection and failure propagation using disposable Git fixtures."""

import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

import script_test_paths


ROOT = script_test_paths.ROOT
ENTRY = ROOT / "scripts/test.sh"


class PublicVerification(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="public-verification-")
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        self.source = self.temp / "repo with spaces"
        self.source.mkdir()
        self.results = self.temp / "results"
        self.env = dict(os.environ, TXPLANE_REPO=str(self.source), PROFILE="release",
                        VERIFY_RESULTS=str(self.results), VERIFY_CARGO_TARGET_DIR=str(self.temp / "cargo"))
        self.env.pop("VERIFY_CANDIDATE_SHA", None)

    def invoke(self, *args):
        return subprocess.run([ENTRY, *args], cwd=self.temp, env=self.env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.source, *args], text=True).strip()

    def seed(self, command):
        files = {
            "experiments/run.sh": "#!/bin/bash\necho 'test_fixture ... ok'\necho 'Ran 1 test in 0.001s'\n" + command + "\n",
            "kernel/rust-toolchain.toml": '[toolchain]\nchannel = "fixture"\n',
            "vm/scripts/build-toolchain-preflight.sh": "acceptance_banner() { :; }\n",
            "scripts/made_script/placeholder": "fixture",
            "sentinel": "original\n",
        }
        for name, content in files.items():
            path = self.source / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_text(content)
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                 "commit", "--no-gpg-sign", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def test_catalog_and_every_public_selection_resolve(self):
        catalog = self.invoke("--list")
        self.assertEqual(catalog.returncode, 0, catalog.stdout)
        for selector in ("quick", "component vm", "integration", "group data-authorization",
                         "build host-mmu-pgo", "dedicated performance"):
            self.assertIn(selector, catalog.stdout.splitlines())
        for selector in catalog.stdout.splitlines():
            with self.subTest(selector=selector):
                result = self.invoke(*selector.split(), "--list")
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertRegex(result.stdout, r"\([1-9]\d* physical jobs\)")
        self.assertFalse(self.results.exists())

    def test_capabilities_select_the_expected_jobs_and_deduplicate(self):
        selections = ("execution-boundary", "address-space", "cross-domain-calls", "transaction-effects",
                      "data-authorization", "trust-group-composition", "security-hooks",
                      "versioned-configuration", "serial-callbacks", "functional-acceptance")
        expected = [("e2e-" + name,) for name in selections[:4]] + [
            ("e2e-foundation",), ("e2e-composition",), ("e2e-composition",), ("e2e-composition",),
            ("e2e-foundation", "e2e-composition"), ("e2e-final",),
        ]
        for name, jobs in zip(selections, expected, strict=True):
            with self.subTest(group=name):
                cmd = [ROOT / "scripts/made_script/verify.sh"]
                for job in jobs:
                    cmd.extend(("--job", job))
                physical = subprocess.check_output([*cmd, "--list"], env=self.env, text=True)
                titles = [line.strip().split(None, 1)[1] for line in physical.splitlines() if line.startswith("  ")]
                result = self.invoke("group", name, "--list")
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertEqual([line.strip() for line in result.stdout.splitlines() if line.startswith("  ")], titles)
                ids = self.invoke("group", name, "--list-ids")
                self.assertEqual(ids.returncode, 0, ids.stdout)
                self.assertEqual(ids.stdout.splitlines(), list(jobs))
        shared = self.invoke("group", *selections[5:8], "--list-ids")
        self.assertEqual(shared.stdout, "e2e-composition\n")
        union = self.invoke("matrix", "integration,group data-authorization,group serial-callbacks", "--list-ids")
        self.assertEqual(union.stdout, "e2e-final\n")
        self.assertNotIn("quick-perf", self.invoke("quick", "--list-ids").stdout.splitlines())

    def test_id_list_uses_execution_order_and_contains_only_job_ids(self):
        selection = "build host-mmu,component docs,build software-mmu,smoke,component abi"
        expected = ["abi-unit", "reviewer-runner", "spec-consumers", "fib-invoke",
                    "build-software-mmu", "build-host-mmu"]
        result = self.invoke("--list-ids", "matrix", selection)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout, "\n".join(expected) + "\n")
        human = self.invoke("--list", "matrix", selection)
        self.assertEqual(human.returncode, 0, human.stdout)
        self.assertIn("(6 physical jobs)", human.stdout)
        self.assertNotIn("abi-unit", human.stdout)
        self.assertFalse(self.results.exists())

    def test_invalid_id_list_produces_no_machine_output(self):
        for args in ((), ("matrix", ""), ("group", "missing"), ("matrix", "smoke,missing"),
                     ("matrix", "smoke,dedicated performance"), ("smoke", "--list")):
            with self.subTest(args=args):
                result = subprocess.run([ENTRY, "--list-ids", *args], env=self.env,
                                        text=True, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertTrue(result.stderr.strip())

    def test_empty_unknown_and_dedicated_matrix_fail(self):
        for args in ((), ("group",), ("group", "missing"), ("matrix", ""),
                     ("matrix", ",quick"), ("matrix", "quick,,smoke"), ("matrix", "quick,"),
                     ("matrix", "smoke,dedicated performance"), ("--point", "T1")):
            with self.subTest(args=args):
                self.assertNotEqual(self.invoke(*args).returncode, 0)

    def test_archive_can_list_and_rejects_strict_execution(self):
        self.assertEqual(self.invoke("smoke", "--list").returncode, 0)
        result = self.invoke("smoke")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Git checkout", result.stdout)

    def test_failed_job_fails_matrix_and_leaves_original_clean(self):
        self.env["VERIFY_CANDIDATE_SHA"] = self.seed("printf changed > sentinel; exit 23")
        result = self.invoke("matrix", "component runner")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("command_exit=23", result.stdout)
        self.assertIn("TXPLANE_VERIFY_SUMMARY status=FAIL", result.stdout)
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertEqual((self.source / "sentinel").read_text(), "original\n")
        self.assertEqual(len(list(self.results.glob("*/verification-manifest.json"))), 1)

    def test_fixed_commit_binding_and_dirty_source_rejection(self):
        sha = self.seed("exit 0")
        self.env["VERIFY_CANDIDATE_SHA"] = "a" * 40
        self.assertNotEqual(self.invoke("component", "runner").returncode, 0)
        self.env["VERIFY_CANDIDATE_SHA"] = sha
        result = self.invoke("component", "runner")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(f"snapshot_commit={sha}", result.stdout)
        (self.source / "untracked").write_text("not part of the candidate")
        result = self.invoke("component", "runner")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("clean, exact", result.stdout)

    def test_zero_tests_do_not_pass_with_exit_zero(self):
        self.seed("exit 0")
        for outcome in ("Ran 0 tests in 0.000s", "Ran 2 tests in 0.001s\nOK (skipped=2)"):
            with self.subTest(outcome=outcome):
                (self.source / "experiments/run.sh").write_text(f"echo '{outcome}'\n")
                result = self.invoke("component", "runner")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Missing required test or transaction receipt", result.stdout)

    def test_interrupted_job_isolated_and_reentrant(self):
        marker = self.temp / "ready"
        self.env["TEST_READY"] = str(marker)
        self.seed('echo changed > sentinel; if [[ ! -f "$TEST_READY" ]]; then touch "$TEST_READY"; sleep 60; fi')
        process = subprocess.Popen([ENTRY, "component", "runner"], env=self.env, start_new_session=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            deadline = time.monotonic() + 15
            while not marker.exists() and time.monotonic() < deadline and process.poll() is None:
                time.sleep(0.05)
            self.assertTrue(marker.exists())
            os.killpg(process.pid, signal.SIGTERM)
            output, _ = process.communicate(timeout=10)
            self.assertNotEqual(process.returncode, 0, output)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertEqual((self.source / "sentinel").read_text(), "original\n")
        self.assertFalse(list(self.results.glob("*/isolated.*")))
        result = self.invoke("component", "runner")
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_editing_the_scheduler_during_a_job_keeps_its_result_handler(self):
        driver = self.temp / "driver/scripts"
        (driver / "made_script").mkdir(parents=True)
        shutil.copy2(ENTRY, driver / "test.sh")
        (driver / "environment").mkdir()
        shutil.copy2(ROOT / "scripts/environment/load-build-env.sh", driver / "environment/load-build-env.sh")
        for name in ("verify.sh", "verification-matrix.tsv", "write-verification-manifest.py"):
            shutil.copy2(ROOT / "scripts/made_script" / name, driver / "made_script" / name)
        marker = self.temp / "ready"
        self.env["TEST_READY"] = str(marker)
        self.seed('touch "$TEST_READY"; while [[ ! -f "$TEST_READY.resume" ]]; do sleep 0.05; done')
        process = subprocess.Popen([driver / "test.sh", "component", "runner"], env=self.env,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            deadline = time.monotonic() + 10
            while not marker.exists() and time.monotonic() < deadline and process.poll() is None:
                time.sleep(0.05)
            self.assertTrue(marker.exists())
            (driver / "made_script/verify.sh").write_text("failing edit\n" * 10000)
        finally:
            marker.with_suffix(".resume").touch()
            output, _ = process.communicate(timeout=15)
        self.assertEqual(process.returncode, 0, output)
        self.assertIn("TXPLANE_VERIFY_SUMMARY status=PASS", output)


if __name__ == "__main__":
    unittest.main()
