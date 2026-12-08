"""Unit checks for T9 full versus correctness-only report semantics."""

from pathlib import Path
import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

from acceptance.t9_suite_inventory import check_executable, mapped_suites

ROOT = script_test_paths.ROOT
acceptance_overall = runpy.run_path(
    str(ROOT / "scripts/acceptance/t9-acceptance-report.py"))["acceptance_overall"]


class AcceptanceModes(unittest.TestCase):
    def setUp(self):
        self.performance = {f"P0{index}" for index in range(1, 8)}
        self.results = [
            {"case_id": f"H{index:02}", "status": "PASS"} for index in range(38)
        ] + [
            {"case_id": case_id, "status": "NOT_RUN"} for case_id in sorted(self.performance)
        ]
        self.counts = {"PASS": 38, "FAIL": 0, "BLOCKED": 0, "NOT_RUN": 7}
        self.invariants = {"PASS": 10, "FAIL": 0}

    def verdict(self, correctness_only=True):
        return acceptance_overall(
            self.results, self.performance, correctness_only, self.counts,
            self.invariants, False, False)

    def test_correctness_mode_allows_only_performance_omissions(self):
        self.assertEqual(self.verdict(), "PASS")
        self.assertEqual(self.verdict(False), "INCOMPLETE")

    def test_execution_and_list_use_the_registered_exact_methods(self):
        mapping = ROOT / "contract-examples/txplane_t9_serial_callback/contracts/acceptance-map.json"
        registered = mapped_suites(json.loads(mapping.read_bytes()))
        command = subprocess.check_output([sys.executable, "-B", str(ROOT / "scripts/acceptance/t9_suite_inventory.py"),
                                           str(mapping)], text=True)
        expected = [(row["name"], row["test"]) for row in registered]
        self.assertEqual([tuple(line.split(":", 1)) for line in command.splitlines()], expected)
        listing = subprocess.check_output(["bash", str(ROOT / "vm/scripts/e2e-txplane-9.sh"), "--list"], text=True)
        self.assertEqual([tuple(line.split()[1:3]) for line in listing.splitlines()
                          if line.startswith("LISTED ") and not line.startswith("LISTED P")], expected)

    def test_duplicate_or_unsafe_mapping_is_rejected_before_dispatch(self):
        base = {"name": "kernel-lifecycle", "test": "kernel::lifecycle"}
        for label, method in (("kernel-lifecycle", "other"), ("other", "kernel::lifecycle"),
                              ("../escape", "other"), ("other", "--ignored")):
            with self.subTest(label=label, method=method), self.assertRaises(ValueError):
                mapped_suites({"schema_version": 1, "integration_suites": [base],
                               "stable_v1": {"integration_suites": [{"name": label, "test": method}]}})

    def test_binary_must_list_each_mapped_method_once_and_enabled(self):
        registered = [{"name": "lifecycle", "test": "kernel::lifecycle"}]
        row, perf, oracle = "kernel::lifecycle: test\n", "measure: test\n", "grant::check: test\n"
        with patch('subprocess.check_output', side_effect=[row+perf+oracle, perf]):
            check_executable(registered, 'binary', 'measure', 'grant')
        for listing, ignored in [(perf+oracle, perf), (row*2+perf+oracle, perf), (row+perf+oracle, row+perf),
                                (row+oracle, ""), (row+perf+oracle, ""), (row+perf, perf), (row+perf+oracle, perf+oracle)]:
            with self.subTest(listing=listing, ignored=ignored), \
                 patch('subprocess.check_output', side_effect=[listing, ignored]), self.assertRaises(ValueError):
                check_executable(registered, 'binary', 'measure', 'grant')

    def test_non_performance_omission_is_incomplete(self):
        self.results[0]["status"] = "NOT_RUN"
        self.counts.update(PASS=37, NOT_RUN=8)
        self.assertEqual(self.verdict(), "INCOMPLETE")

    def test_failures_and_blockers_remain_fail_closed(self):
        self.counts.update(PASS=37, FAIL=1)
        self.assertEqual(self.verdict(), "FAIL")
        self.counts.update(FAIL=0, BLOCKED=1)
        self.assertEqual(self.verdict(), "INCOMPLETE")
        self.counts.update(BLOCKED=0)
        self.assertEqual(acceptance_overall(
            self.results, self.performance, True, self.counts,
            self.invariants, True, False), "FAIL")

    def test_wrapped_cargo_must_execute_tests(self):
        source = (ROOT / 'scripts/acceptance/e2e-t9-acceptance.sh').read_text()
        function = source[source.index('run_recorded() {'):source.index('skip_recorded() {')]
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            wrapper = folder / 'txplane-build.py'
            for tests in (0, 1):
                wrapper.write_text(f'print("test result: ok. {tests} passed; 0 failed;")\n')
                env = dict(os.environ, STATUS_TSV=str(folder/'status.tsv'), LOG=str(folder/'test.log'))
                result = subprocess.run(['bash', '-c', 'set -euo pipefail\n' + function +
                    '\nrun_recorded TEST wrapped "$LOG" "$@"', 'test',
                    sys.executable, '-B', str(wrapper), 'run', 'cargo', 'test'],
                    env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0 if tests else 1, result.stderr)

    def test_report_cli_uses_native_source_policy_and_keeps_real_edits(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / 'source with spaces'
            root.mkdir()

            def git(*args):
                return subprocess.check_output(['git', '-C', str(root), *args], stderr=subprocess.STDOUT)

            git('init', '-q')
            tracked = root / 'contract-examples/demo/out/input.rs'
            tracked.parent.mkdir(parents=True)
            tracked.write_text('original')
            (root / 'source.rs').write_text('original')
            git('add', '.')
            git('-c', 'user.name=Report test', '-c', 'user.email=test@invalid',
                '-c', 'commit.gpgsign=false', 'commit', '-qm', 'fixture')
            for name in ('kernel/kernel.elf', 'target/config/generated.json',
                         'contract-examples/demo/.make/module-deps.modules_a.mk',
                         'contract-examples/demo/modules/a/deps/0x1/package.abi',
                         'contract-examples/demo/modules/a/target-gen-meta/build.o',
                         'contract-examples/txplane_t7_entryprobe/security-modules/out/guard.elf'):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('generated')
            mapping = ROOT / 'contract-examples/txplane_t9_serial_callback/contracts/acceptance-map.json'
            status = base / 'status.tsv'
            # No product tests are run or represented as passing. The report
            # must retain its FAIL verdict while checking real source identity.
            status.write_text(''.join('SUITE\t' + row['name'] + '\tSKIP\tunused.log\n'
                                      for row in mapped_suites(json.loads(mapping.read_text()))))
            for mutation in ('generated_only', 'source', 'tracked_output', 'hidden_source'):
                with self.subTest(mutation=mutation):
                    (root / 'source.rs').write_text('edited' if mutation in ('source', 'hidden_source') else 'original')
                    tracked.write_text('edited' if mutation == 'tracked_output' else 'original')
                    if mutation == 'hidden_source':
                        git('update-index', '--assume-unchanged', 'source.rs')
                    output = base / (mutation + '.json')
                    result = subprocess.run([sys.executable, '-B', ROOT / 'scripts/acceptance/t9-acceptance-report.py',
                                             '--repo-root', root, '--catalog', mapping.with_name('cases.json'),
                                             '--mapping', mapping, '--status-tsv', status, '--output', output,
                                             '--correctness-only'], capture_output=True, text=True, timeout=15)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    if mutation == 'hidden_source':
                        self.assertFalse(output.exists())
                        self.assertIn('hidden index flags', result.stderr)
                    else:
                        report = json.loads(output.read_text())
                        self.assertEqual(report['overall_status'], 'FAIL')
                        self.assertEqual(report['source']['dirty'], mutation != 'generated_only')


if __name__ == "__main__":
    unittest.main()
