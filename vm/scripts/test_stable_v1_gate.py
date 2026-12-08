#!/usr/bin/env python3
"""Negative tests for the Bash orchestrator using synthetic summaries."""
import os
import fcntl
import importlib.util
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from configuration_fixture import seed as seed_configuration

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "vm/scripts/e2e-txplane-stable-v1.sh"
_spec = importlib.util.spec_from_file_location("memory_backend_evidence", ROOT / "vm/scripts/check-memory-backend-evidence.py")
BACKEND_EVIDENCE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(BACKEND_EVIDENCE)
T1_T8 = "\n".join((
    "TXPLANE_E2E_SUMMARY scope=t1-t5 mode=run status=PASS product_fail=0 infra_fail=0 fallback=0",
    "TXPLANE_E2E_SUMMARY scope=t6-t8-final-acceptance mode=run status=PASS product_fail=0 infra_fail=0 coverage_missing=0 fallback=0",
    "TXPLANE_E2E_SUMMARY scope=t1-t8 mode=run status=PASS stages_pass=2 stages_fail=0",
))
T9 = "\n".join((
    "TXPLANE_T9_ACCEPTANCE_SUMMARY mode=full performance=PASS overall=PASS pass=45 fail=0 blocked=0 not_run=0",
    "TXPLANE_T9_INVARIANT_SUMMARY pass=10 fail=0 blocked=0 partial=0 not_run=0",
    "TXPLANE_E2E_SUMMARY scope=t9-final-acceptance mode=run status=PASS performance_rc=0 acceptance_rc=0 source_dirty=0",
))


class StableGateTests(unittest.TestCase):
    def install_coordination_reader(self, root):
        target = root/'experiments/support/runner'
        target.mkdir(parents=True)
        for name in ('performance_host.py', 't6_scan.py', 'workspace_paths.py'):
            shutil.copy2(ROOT/'experiments/support/runner'/name, target/name)

    def test_local_clone_waits_for_source_measurement_even_with_another_cache(self):
        root, clone = self.log.parent/'source', self.log.parent/'clone'
        self.install_coordination_reader(root)
        for args in (['init', '-q'], ['add', '.'],
                     ['-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                      '-c', 'commit.gpgsign=false', 'commit', '-qm', 'lock fixture'],
                     ['clone', '--quiet', '--no-hardlinks', str(root), str(clone)]):
            subprocess.run(['git', '-C', str(root), *args], check=True, capture_output=True)
        (root/'target').mkdir()
        with (root/'target/opt004-performance.lock').open('a') as active:
            fcntl.flock(active, fcntl.LOCK_EX | fcntl.LOCK_NB)
            child=subprocess.Popen(['bash', '-c',
                'source "$GATE"; REPO_ROOT="$TEST_SOURCE"; acquire_activity_lease && echo ENTERED'],
                env=os.environ | {'GATE':str(SCRIPT),'TEST_SOURCE':str(clone),
                    'TXPLANE_CACHE_ROOT':str(self.log.parent/'new-cache'),'RUN_DIR':str(self.log.parent)},
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,start_new_session=True)
            try:
                with self.assertRaises(subprocess.TimeoutExpired):child.communicate(timeout=0.5)
                fcntl.flock(active, fcntl.LOCK_UN)
                stdout,stderr=child.communicate(timeout=5)
                self.assertEqual(child.returncode,0,stderr)
                self.assertEqual(stdout.strip(),'ENTERED')
                self.assertIn(str(root/'target/opt004-performance.lock'),
                              (self.log.parent/'coordination.txt').read_text())
                self.assertFalse((clone/'target/opt004-performance.lock').exists())
            finally:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.communicate(timeout=5)

    def setUp(self):
        # Synthetic repositories exercise lock discovery independently. The
        # enclosing strict batch already owns the real measurement lease.
        environment = {k: v for k, v in os.environ.items()
                       if k not in ('TXPLANE_ACTIVITY_LOCK', 'TXPLANE_EXPERIMENT_LEASE')}
        isolation = patch.dict(os.environ, environment, clear=True)
        isolation.start()
        self.addCleanup(isolation.stop)
        parent = ROOT / "target/gate-unit-tmp"
        parent.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(prefix="stable-gate-", dir=parent)
        self.addCleanup(temporary.cleanup)
        self.log = Path(temporary.name) / "stage.log"

    def test_preflight_failure_stops_before_next_step_and_list_does_not_resolve(self):
        root = self.log.parent
        (root / 'scripts').mkdir()
        seed_configuration(root)
        (root / 'common/txplane_abi/tests').mkdir(parents=True)
        lock_check = root / 'scripts/acceptance/check-stable-lockfiles.py'
        lock_check.parent.mkdir()
        abi_check = root / 'common/txplane_abi/tests/stable_release.py'
        for lock_rc, abi_rc, mode, expected in ((1, 0, 'run', 2), (0, 1, 'run', 2),
                                                (0, 0, 'run', 0), (1, 1, 'list', 0)):
            lock_check.write_text(f'import sys\nprint("LOCK_CHECK")\nsys.exit({lock_rc})\n')
            abi_check.write_text(f'import sys\nprint("ABI_CHECK")\nsys.exit({abi_rc})\n')
            with self.subTest(lock_rc=lock_rc, abi_rc=abi_rc, mode=mode):
                result = subprocess.run(['bash', '-c',
                    'source "$GATE"; MODE="$TEST_MODE"; preflight_stable_inputs || exit $?; echo NEXT_STEP'],
                    env=os.environ | {'GATE': str(SCRIPT), 'SOURCE_ROOT': str(root),
                                      'RUN_DIR': str(root), 'TEST_MODE': mode},
                    capture_output=True, text=True)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                self.assertEqual('NEXT_STEP' in result.stdout, expected == 0)
                if mode == 'list':
                    self.assertNotIn('LOCK_CHECK', result.stdout)
                    self.assertNotIn('ABI_CHECK', result.stdout)
                elif lock_rc:
                    self.assertNotIn('ABI_CHECK', result.stdout)

    def test_failed_stage_stops_later_builds_and_sampling(self):
        source = SCRIPT.read_text()
        loop = source[source.index('  for stage in t1-t8 components t9 t10; do'):
                      source.index('  local status=PASS scope=stable-v1-t1-t10 candidate=1')]
        root = self.log.parent / 'fake-source'
        (root / 'vm/scripts').mkdir(parents=True)
        (root / 'vm/scripts/e2e-txplane-t1-t8.sh').write_text('echo FIRST_STAGE; exit "$CASE_RC"\n')
        (root / 'vm/scripts/e2e-txplane-t10.sh').write_text('source_changes() { :; }\n')
        for command_rc, backend_rc in [('1', '0'), ('0', '1')]:
            with self.subTest(command_rc=command_rc, backend_rc=backend_rc):
                wrapper = 'main() {\n  local failed=0 stage rc started args\n  local MODE=run STABLE_KIND=final MEMORY_BACKEND=software-mmu source_commit=frozen\n  git() { printf frozen; }\n  check_stage_summary() { return "$3"; }\n  check_stage_backend() { return "$CASE_BACKEND_RC"; }\n  run_components() { echo UNEXPECTED_LATER_STAGE; return 0; }\n' + loop + '\n}; main'
                result = subprocess.run(['bash', '-uc', wrapper],
                    env=os.environ | {'SOURCE_ROOT': str(root), 'RUN_DIR': str(self.log.parent),
                        'CASE_RC': command_rc, 'CASE_BACKEND_RC': backend_rc},
                    text=True, capture_output=True, timeout=10)
                self.assertIn('FIRST_STAGE', result.stdout)
                self.assertIn('stopping after t1-t8', result.stderr)
                self.assertNotIn('UNEXPECTED_LATER_STAGE', result.stdout)
                self.assertFalse((self.log.parent / 't9.log').exists())
                self.assertFalse((self.log.parent / 't10.log').exists())

    def test_list_summary_exposes_a_child_failure(self):
        source = SCRIPT.read_text()
        start = source.index('  local status=PASS scope=stable-v1-t1-t10 candidate=1')
        decision = source[start:source.index("  printf ", start)]
        for failures, expected in [(0, 'LISTED'), (1, 'FAIL')]:
            shell = 'main() {\n' + decision + '\necho "$status"; }; main'
            result = subprocess.check_output(['bash', '-uc', shell], text=True,
                env=os.environ | dict(failed=str(failures), MODE='list', TXPLANE_STRICT_SOURCE='1', STABLE_KIND='final'))
            self.assertEqual(result.strip(), expected)

    def test_preflight_uses_frozen_source_before_compilation(self):
        source = SCRIPT.read_text().split('main() {', 1)[1]
        self.assertLess(source.index('SOURCE_ROOT="$RUN_WORK_ROOT/source"'),
                        source.index('preflight_stable_inputs || return 2'))
        self.assertLess(source.index('preflight_stable_inputs || return 2'),
                        source.index('prepare_acceptance_build_cache 7'))
        self.assertLess(source.index('preflight_stable_inputs || return 2'),
                        source.index('for stage in t1-t8 components t9 t10'))

    def test_both_chain_component_lanes_bind_this_runs_kernel(self):
        # Execute the real lane dispatch with a fake Cargo boundary: stale
        # inherited paths must not replace the artifacts produced by T6-T8.
        root = self.log.parent
        binary = root / 'bin'
        binary.mkdir()
        cargo = binary / 'cargo'
        cargo.write_text('''#!/usr/bin/env bash
printf '%s|%s|%s|%s\\n' "$*" "${TXPLANE_RISCV32_KERNEL-}" \
  "${TXPLANE_RISCV32_KERNEL_V2-}" "${TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL-}" >>"$TRACE"
[[ "$TXPLANE_RISCV32_KERNEL" == "$EXPECTED_KERNEL" &&
   "$TXPLANE_RISCV32_KERNEL_V2" == "$EXPECTED_KERNEL_V2" &&
   "$TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL" == 1 ]]
''')
        cargo.chmod(0o755)
        result = subprocess.run(['bash', '-c', '''
source "$GATE"
acceptance_memory_features() { printf '%s' "$*"; }
acceptance_build_batch() {
  [[ "${1:-}" != --components ]] || shift
  mkdir -p "$1"; shift
  local task
  for task in "$@"; do "$task"; done
}
component_command() {
  local kind=$1 label=$2 rc=0; shift 2
  case "$label" in chain-default|chain-runtime) "$@" || rc=$? ;; esac
  printf '%s\\n' "$rc" >"$RUN_DIR/component-$label.status"
  printf '0\\n' >"$RUN_DIR/component-$label.seconds"
  return "$rc"
}
run_components
'''], env=os.environ | {
            'GATE': str(SCRIPT), 'SOURCE_ROOT': str(ROOT), 'RUN_DIR': str(root),
            'PATH': str(binary) + os.pathsep + os.environ['PATH'],
            'TXPLANE_T6_T8_RESULTS': str(root / 't6'), 'TXPLANE_T6_T8_RUN_ID': 'current',
            'TXPLANE_FOUNDATION_RESULTS': str(root / 'foundation'),
            'TXPLANE_RISCV32_KERNEL': '/stale/kernel.elf',
            'TXPLANE_RISCV32_KERNEL_V2': '/stale/kernel-v2.elf',
            'TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL': '0',
            'EXPECTED_KERNEL': str(root / 't6/runs/current/kernel-stable-v1.elf'),
            'EXPECTED_KERNEL_V2': str(root / 't6/runs/current/kernel-stable-v2.elf'),
            'TRACE': str(root / 'cargo.trace'),
        }, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = (root / 'cargo.trace').read_text().splitlines()
        self.assertEqual(len(calls), 3)  # default tests, runtime compile, runtime tests
        self.assertIn('--test security_hook_profile', calls[0])
        self.assertIn('--no-run', calls[1])
        self.assertIn('foundation-e2e', calls[2])

    def test_main_rejects_missing_lock_before_build_or_stage_in_snapshot(self):
        # Exercise the real main/snapshot/exit path. Only host LLVM discovery
        # and cache-path configuration are substituted; no product is built.
        root = self.log.parent / 'source'
        (root / 'vm/scripts').mkdir(parents=True)
        (root / 'scripts').mkdir()
        self.install_coordination_reader(root)
        seed_configuration(root)
        (root / 'scripts/acceptance').mkdir()
        shutil.copy2(ROOT / 'scripts/acceptance/check-stable-lockfiles.py', root / 'scripts/acceptance')
        (root / 'scripts/stable-build-workspaces.json').write_text(
            '{"schema":1,"workspaces":[{"manifest":"Cargo.toml","stage":"T9"}]}')
        (root / 'Cargo.toml').write_text('[workspace]\n')
        (root / 'vm/scripts/e2e-txplane-t10.sh').write_text('source_changes() { :; }\n')
        (root / 'vm/scripts/acceptance-build-policy.py').write_text(
            'import os\np=os.environ["TEST_CACHE"]\nprint("0\\n"+p+"\\n"+p+"\\n0\\n"+p+"\\n"+p)\n')
        (root / 'vm/scripts/build-toolchain-preflight.sh').write_text(
            'prepare_acceptance_build_cache() { echo UNEXPECTED_BUILD_SETUP; return 99; }\n')
        for args in (['init', '-q'], ['add', '.'],
                     ['-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                      '-c', 'commit.gpgsign=false', 'commit', '-qm', 'test fixture']):
            subprocess.run(['git', '-C', str(root), *args], check=True, capture_output=True)
        result = subprocess.run(['bash', '-c',
            'source "$GATE"; REPO_ROOT="$TEST_SOURCE"; prepare_kernel_llvm_path() { :; }; '
            'main; code=$?; cleanup_stable_worktree; exit "$code"'],
            env=os.environ | {'GATE': str(SCRIPT), 'TEST_SOURCE': str(root),
                              'TEST_CACHE': str(self.log.parent / 'cache'),
                              'TXPLANE_STABLE_RESULTS': str(self.log.parent / 'results'),
                              'TXPLANE_STRICT_SOURCE': '1', 'PROFILE': 'release'},
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn('Stable dependency preflight failed', result.stderr)
        self.assertNotIn('UNEXPECTED_BUILD_SETUP', result.stdout)
        self.assertNotIn('Stable V1 /', result.stdout)
        reports = list((self.log.parent / 'results').rglob('lockfile-preflight.json'))
        self.assertEqual(len(reports), 1)
        self.assertIn('"status": "FAIL"', reports[0].read_text())
        self.assertFalse((root / 'Cargo.lock').exists())

    def result_flags(self, content, mode="run", kind="final", status="FAIL", strict="1"):
        self.log.write_text(content)
        result = subprocess.run(
            ["bash", "-c", 'source "$GATE"; stable_result_flags "$FLAG_MODE" "$FLAG_KIND" "$FLAG_STATUS" "$FLAG_STRICT" "$LOG"'],
            env=os.environ | dict(GATE=str(SCRIPT), FLAG_MODE=mode, FLAG_KIND=kind, FLAG_STATUS=status,
                                  FLAG_STRICT=strict, LOG=str(self.log)),
            text=True, capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_oracle_component_requires_every_configured_script_summary(self):
        command = next(line for line in SCRIPT.read_text().splitlines()
                       if "python3 -B vm/scripts/test_stable_v1_gate.py" in line)
        scripts = re.findall(r"python3 -B (vm/scripts/\w+\.py)", command)
        self.assertIn("vm/scripts/test_t6_t8_gate_integrity.py", scripts)
        self.assertEqual(len(scripts), len(set(scripts)))
        count = len(scripts)
        for label, sizes, command_rc, accepted in (
            ("complete", [1] * count, 0, True),
            ("missing", [1] * (count - 1), 0, False),
            ("extra", [1] * (count + 1), 0, False),
            ("zero_tests", [0] + [1] * (count - 1), 0, False),
            ("empty", [], 0, False),
            ("command_failed", [1] * count, 1, False),
        ):
            with self.subTest(case=label):
                content = "".join(f"Ran {size} tests in 0.001s\n\nOK\n" for size in sizes)
                self.log.write_text(content)
                result = subprocess.run(
                    ["bash", "-c", 'source "$GATE"; component_command oracles gate-oracles '
                     'bash -c \'cat "$ORACLE_OUTPUT"; exit "$ORACLE_RC"\''],
                    env=os.environ | dict(GATE=str(SCRIPT), RUN_DIR=str(self.log.parent),
                                          ORACLE_OUTPUT=str(self.log), ORACLE_RC=str(command_rc)),
                    text=True, capture_output=True,
                )
                self.assertEqual(result.returncode, 0 if accepted else 1,
                                 result.stdout + result.stderr)
                self.assertEqual((self.log.parent / "component-gate-oracles.status").read_text().strip(),
                                 "0" if accepted else "1")
                self.assertEqual((self.log.parent / "component-gate-oracles.log").read_text(), content)

    def test_final_summary_rejects_failed_missing_or_duplicate_performance(self):
        failed = "TXPLANE_E2E_SUMMARY scope=t9-final-acceptance mode=run status=FAIL performance_rc=2 acceptance_rc=1\n"
        passed = "TXPLANE_E2E_SUMMARY scope=t9-final-acceptance mode=run status=PASS performance_rc=0 acceptance_rc=0\n"
        for content in (failed, "", passed + passed):
            with self.subTest(content=content):
                self.assertEqual(self.result_flags(content), "FAIL FAIL")

    def test_final_summary_separates_measurement_from_overall_acceptance(self):
        measured = "TXPLANE_E2E_SUMMARY scope=t9-final-acceptance mode=run status=FAIL performance_rc=0 acceptance_rc=1\n"
        self.assertEqual(self.result_flags(measured), "PASS FAIL")
        self.assertEqual(self.result_flags(measured, status="PASS"), "PASS FAIL")
        passed = measured.replace("status=FAIL", "status=PASS").replace("acceptance_rc=1", "acceptance_rc=0")
        self.assertEqual(self.result_flags(passed, status="PASS"), "PASS PASS")
        self.assertEqual(self.result_flags(measured, status="DEV_PASS", strict="0"), "PASS NOT_RUN")
        self.assertEqual(self.result_flags(measured, kind="functional"), "NOT_RUN NOT_RUN")
        self.assertEqual(self.result_flags(measured, mode="list"), "NOT_RUN NOT_RUN")

    def check(self, stage, content, accepted, rc=0, strict=1, kind="final"):
        self.log.write_text(content)
        result = subprocess.run(
            ["bash", "-c", 'source "$GATE"; check_stage_summary "$STAGE" "$LOG" "$RC" run "$KIND"'],
            env=os.environ | dict(GATE=str(SCRIPT), STAGE=stage, LOG=str(self.log), RC=str(rc),
                                      TXPLANE_STRICT_SOURCE=str(strict), KIND=kind),
            text=True, capture_output=True,
        )
        self.assertEqual(result.returncode == 0, accepted, result.stdout + result.stderr)

    def test_development_summaries_require_matching_mode_and_complete_evidence(self):
        development = T1_T8.replace('t6-t8-final-acceptance', 't6-t8-development-integration')
        development = development.replace('scope=t1-t8 ', 'scope=t1-t8-development-integration ')
        development = '\n'.join(line if 'scope=t1-t5 ' in line else
                                line.replace('status=PASS', 'status=DEV_PASS')
                                for line in development.splitlines())
        t10 = ('TXPLANE_E2E_SUMMARY scope=t10-development-integration mode=run '
               'status=DEV_PASS suite_id=7 source_strict=0 product_fail=0 '
               'infra_fail=0 coverage_missing=0 fallback=0')
        for stage, content in (('t1-t8', development), ('t10', t10)):
            self.check(stage, content, True, strict=0)
            self.check(stage, content, False, strict=1)
            self.check(stage, content, False, rc=1, strict=0)
            for old, new in (('status=DEV_PASS', 'status=PASS'),
                             ('fallback=0', 'fallback=1'),
                             ('coverage_missing=0', 'coverage_missing=1')):
                self.check(stage, content.replace(old, new), False, strict=0)
        self.check('t1-t8', T1_T8, False, strict=0)
        self.check('t10', t10.replace('source_strict=0', 'source_strict=1'), False, strict=0)
        # T9 still validates full evidence from the clean private snapshot.
        self.check('t9', T9, True, strict=0)
        self.check('t9', T9.replace('source_dirty=0', 'source_dirty=1'), False, strict=0)

    def test_invalid_configuration_fails_before_running_stages(self):
        for strict, profile, message in (('invalid', 'release', 'must be 0 or 1'),
                                          ('0', 'debug', 'PROFILE=release')):
            result = subprocess.run(
                ['bash', str(SCRIPT)], text=True, capture_output=True,
                env=os.environ | dict(TXPLANE_STRICT_SOURCE=strict, PROFILE=profile))
            self.assertEqual(result.returncode, 2)
            self.assertIn(message, result.stderr)
            self.assertNotIn('Stable V1 /', result.stdout)

    def test_backend_cli_defaults_to_software_and_composes_with_existing_modes(self):
        for args, expected in [([], "run software-mmu"), (["host-mmu"], "run host-mmu"),
                               (["--list"], "list software-mmu"), (["host-mmu", "--list"], "list host-mmu"),
                               (["--list", "host-mmu"], "list host-mmu"),
                               (["host-mmu", "--self-test"], "self-test host-mmu")]:
            with self.subTest(args=args):
                result = subprocess.run(["bash", "-c", 'source "$GATE"; parse_options "$@" || exit $?; printf "%s %s" "$MODE" "$MEMORY_BACKEND"', "backend-test", *args],
                                        env=os.environ | {"GATE": str(SCRIPT), "TXPLANE_MEMORY_BACKEND": "host-mmu"}, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected)

    def test_backend_cli_rejects_duplicates_unknown_and_conflicting_modes(self):
        for args in [["host-mmu", "host-mmu"], ["software"], ["--list", "--self-test"], ["host-mmu", "--skip-t9"],
                     ["--build-policy"], ["--build-policy", "bad"],
                     ["--build-policy", "reuse", "--build-policy", "source"]]:
            result = subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    def test_build_policy_cli_composes_with_backend_and_scope(self):
        for policy in ('source', 'reuse', 'cold'):
            result = subprocess.run(['bash', '-c',
                'source "$GATE"; parse_options "$@" || exit $?; printf "%s %s %s" "$BUILD_POLICY" "$MEMORY_BACKEND" "$STABLE_KIND"',
                'policy-test', '--build-policy', policy, 'host-mmu', '--functional'],
                env=os.environ | {'GATE': str(SCRIPT)}, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, policy + ' host-mmu functional')

    def test_backend_selection_builds_single_backend_artifacts(self):
        helper = ROOT / "vm/scripts/build-toolchain-preflight.sh"
        for backend, expected in [
            ("software-mmu", "foundation-e2e,software-mmu-only"),
            ("host-mmu", "foundation-e2e,host-mmu-only"),
        ]:
            with self.subTest(backend=backend):
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        'source "$HELPER"; acceptance_memory_features foundation-e2e',
                    ],
                    env=os.environ | {
                        "HELPER": str(helper),
                        "TXPLANE_MEMORY_BACKEND": backend,
                    },
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected)

    def test_backend_evidence_requires_nonzero_exact_ready_records(self):
        for backend in ["software-mmu", "host-mmu"]:
            good = f"TXPLANE_MEMORY_BACKEND transaction_id=3 requested={backend} actual={backend} ready=1\n"
            self.log.write_text(good)
            self.assertEqual(BACKEND_EVIDENCE.check(backend, [self.log])["status"], "PASS")
            for bad in ["", good.replace("ready=1", "ready=0"), good.replace(f"actual={backend}", "actual=wrong"),
                        good + "TXPLANE_MEMORY_BACKEND requested=software-mmu actual=host-mmu ready=1\n",
                        good.strip() + f" actual={backend}\n"]:
                self.log.write_text(bad)
                with self.assertRaises(ValueError):
                    BACKEND_EVIDENCE.check(backend, [self.log])

    def test_backend_evidence_requires_each_stage_log_root(self):
        self.log.write_text("TXPLANE_MEMORY_BACKEND requested=host-mmu actual=host-mmu ready=1\n")
        empty = self.log.parent / "empty"
        empty.mkdir()
        with self.assertRaises(ValueError):
            BACKEND_EVIDENCE.check("host-mmu", [self.log, empty])

    def test_nocapture_prefix_cannot_hide_a_backend_mismatch(self):
        good = "TXPLANE_MEMORY_BACKEND requested=host-mmu actual=host-mmu ready=1\n"
        self.log.write_text("test real_case ... " + good)
        self.assertEqual(BACKEND_EVIDENCE.check("host-mmu", [self.log])["status"], "PASS")
        self.log.write_text("test real_case ... " + good.replace("host-mmu", "software-mmu") + good)
        with self.assertRaises(ValueError):
            BACKEND_EVIDENCE.check("host-mmu", [self.log])

    def test_backend_records_cannot_hide_inside_test_names_or_statuses(self):
        good = "TXPLANE_MEMORY_BACKEND requested=software-mmu actual=software-mmu ready=1\n"
        row = "test fixture::boundary ... ok\n"
        for position in range(len(row)):
            with self.subTest(position=position):
                self.log.write_text(good + row[:position] + good + row[position:])
                self.assertEqual(BACKEND_EVIDENCE.check("software-mmu", [self.log])["sources"][0]["records"], 2)
                bad = good.replace("actual=software-mmu", "actual=host-mmu")
                self.log.write_text(good + row[:position] + bad + row[position:])
                with self.assertRaises(ValueError):
                    BACKEND_EVIDENCE.check("software-mmu", [self.log])

    def test_backend_evidence_rejects_malformed_or_unterminated_records(self):
        good = "TXPLANE_MEMORY_BACKEND requested=software-mmu actual=software-mmu ready=1\n"
        self.log.write_text("+ export TXPLANE_MEMORY_BACKEND=software-mmu\n" + good)
        self.assertEqual(BACKEND_EVIDENCE.check("software-mmu", [self.log])["sources"][0]["records"], 1)
        for bad in (good.rstrip(), good.rstrip() + " extra\n", good.rstrip() + " pid=\n",
                    good.rstrip() + " ready=1\n", "TXPLANE_MEMORY_BACKEND\n"):
            with self.subTest(bad=bad):
                self.log.write_text(good + "test boundary ... ok" + bad)
                with self.assertRaises(ValueError):
                    BACKEND_EVIDENCE.check("software-mmu", [self.log])

    def test_loadgen_records_require_complete_fields_and_exactly_one_result(self):
        good = "TXPLANE_LOADGEN_RESULT status=PASS memory_backend=host-mmu fallback_count=0 native_instructions=3\n"
        self.log.write_text("progress: " + good)
        self.assertEqual(BACKEND_EVIDENCE.check("host-mmu", [self.log], "loadgen")["status"], "PASS")
        for bad in (good + good, good.rstrip(), good.rstrip() + " trailing\n",
                    good.replace("fallback_count=0", "fallback_count=1"),
                    good.replace("native_instructions=3", "native_instructions=0")):
            with self.subTest(bad=bad):
                self.log.write_text(bad)
                with self.assertRaises(ValueError):
                    BACKEND_EVIDENCE.check("host-mmu", [self.log], "loadgen")

    def test_stage_backend_check_uses_all_current_run_roots(self):
        root = self.log.parent
        run = root / "run"
        run.mkdir()
        stage_roots = {
            "t1-t8": [root / "target/foundation-e2e", root / "target/t6-t8-e2e"],
            "t9": [run / "t9-results"],
            "t10": [run / "t10-results"],
        }
        env = os.environ | {
            "GATE": str(SCRIPT), "SOURCE_ROOT": str(root), "RUN_DIR": str(run),
            # Do not inherit the outer Stable invocation's real T1--T8
            # evidence roots.  This negative test must exercise only its
            # fixtures, otherwise an empty fixture can be masked by a prior
            # current-run log in the parent environment.
            "TXPLANE_FOUNDATION_RESULTS": str(stage_roots["t1-t8"][0]),
            "TXPLANE_T6_T8_RESULTS": str(stage_roots["t1-t8"][1]),
            "TXPLANE_T9_RESULTS": str(run / "t9-results"),
            "TXPLANE_T10_RESULTS": str(run / "t10-results"),
        }

        def check_stage(stage, backend, accepted):
            result = subprocess.run(
                ["bash", "-c", 'source "$GATE"; MEMORY_BACKEND="$BACKEND"; check_stage_backend "$STAGE"'],
                env=env | {"STAGE": stage, "BACKEND": backend}, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode == 0, accepted, result.stdout + result.stderr)

        for backend in ["software-mmu", "host-mmu"]:
            for stage, roots in stage_roots.items():
                good = f"TXPLANE_MEMORY_BACKEND requested={backend} actual={backend} ready=1\n"
                for folder in roots:
                    folder.mkdir(parents=True, exist_ok=True)
                    (folder / "execution.log").write_text(good)
                check_stage(stage, backend, True)
                # Another stage's records cannot substitute this stage's log.
                for folder in roots:
                    (folder / "execution.log").write_text("")
                    check_stage(stage, backend, False)
                    (folder / "execution.log").write_text(good.replace("ready=1", "ready=0"))
                    check_stage(stage, backend, False)
                    (folder / "execution.log").write_text(good)
        # Explicit dual-backend component fixtures are not a single-backend gate.
        check_stage("components", "software-mmu", True)
        check_stage("unknown", "software-mmu", False)

    def test_tps_backend_evidence_rejects_old_missing_mixed_and_zero_instruction_records(self):
        good = "TXPLANE_LOADGEN_RESULT status=PASS memory_backend=software-mmu fallback_count=0 native_instructions=10\n"
        self.log.write_text(good)
        self.assertEqual(BACKEND_EVIDENCE.check("software-mmu", [self.log], "loadgen")["status"], "PASS")
        for bad in ["", good.replace("memory_backend=software-mmu", ""), good.replace("software-mmu", "host-mmu"),
                    good.replace("native_instructions=10", "native_instructions=0"), good.replace("PASS", "FAIL"),
                    good.replace("fallback_count=0", "fallback_count=1"), good + good]:
            self.log.write_text(bad)
            with self.assertRaises(ValueError):
                BACKEND_EVIDENCE.check("software-mmu", [self.log], "loadgen")

    def test_backend_selection_does_not_reduce_existing_stage_inventory(self):
        source = SCRIPT.read_text()
        self.assertIn("for stage in t1-t8 components t9 t10", source)
        self.assertIn("result.get('checks_pass') == '14'", source)
        self.assertIn("acceptance.get('pass') == '45'", source)
        self.assertIn("acceptance.get('pass') == '38'", source)
        self.assertIn("invariants.get('pass') == '10'", source)
        self.assertIn("--correctness-only", source)
        self.assertIn("STABLE_KIND=functional", source)
        self.assertIn("python3 -B vm/scripts/test_t6_t8_gate_integrity.py", source)
        self.assertIn('check_stage_backend "$stage"', source)
        self.assertIn('export TXPLANE_MEMORY_BACKEND="$MEMORY_BACKEND"', source)

    def test_complete_t1_t8_and_t9_are_required(self):
        self.check("t1-t8", T1_T8, True)
        self.check("t9", T9, True)

    def test_functional_t1_t8_requires_exact_performance_omissions(self):
        functional = T1_T8.replace("t6-t8-final-acceptance", "t6-t8-functional-acceptance")
        functional = functional.replace("scope=t1-t8 ", "scope=t1-t8-functional ")
        functional = functional.replace("coverage_missing=0 fallback=0", "coverage_missing=0 fallback=0 cases_total=25 cases_pass=22 cases_skipped=3 performance=NOT_RUN")
        self.check("t1-t8", functional, True, kind="functional")
        self.check("t1-t8", functional, False, kind="final")
        self.check("t1-t8", T1_T8, False, kind="functional")
        for old, new in (("cases_pass=22", "cases_pass=21"),
                         ("cases_skipped=3", "cases_skipped=4"),
                         ("performance=NOT_RUN", "performance=PASS"),
                         ("cases_total=25", "cases_total=24")):
            self.check("t1-t8", functional.replace(old, new), False, kind="functional")

    def test_child_failures_unknown_fallback_and_missing_evidence_fail_closed(self):
        for original, value in (("infra_fail=0", "infra_fail=1"),
                                ("product_fail=0", "product_fail=6"),
                                ("coverage_missing=0", "coverage_missing=21"),
                                ("fallback=0", "fallback=unknown"),
                                ("stages_pass=2", "stages_pass=0"),
                                ("status=PASS", "status=FAIL"),
                                ("mode=run", "mode=list")):
            with self.subTest(value=value):
                self.check("t1-t8", T1_T8.replace(original, value), False)

    def test_missing_duplicate_and_nonzero_stage_exit_are_rejected(self):
        for stage, content in (("t1-t8", T1_T8), ("t9", T9)):
            self.check(stage, "", False)
            self.check(stage, content + "\n" + content, False)
            self.check(stage, content, False, rc=1)
            self.check(stage, "\n".join(content.splitlines()[1:]), False)

    def test_t9_cannot_substitute_correctness_only_or_drop_invariants(self):
        for original, value in (("mode=full", "mode=correctness"),
                                ("performance=PASS", "performance=SKIPPED_BY_MODE"),
                                ("pass=45", "pass=38"), ("pass=10", "pass=9"),
                                ("partial=0", "partial=1"), ("not_run=0", "not_run=7"),
                                ("fail=0", "fail=1"), ("blocked=0", "blocked=1"),
                                ("source_dirty=0", "source_dirty=1"),
                                ("performance_rc=0", "performance_rc=1"),
                                ("overall=PASS", "overall=FAIL")):
            with self.subTest(value=value):
                self.check("t9", T9.replace(original, value), False)

    def test_t10_wrong_suite_missing_rows_and_zero_tests_oracle(self):
        result = subprocess.run(["bash", str(SCRIPT), "--self-test"],
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("final and functional summary boundaries", result.stdout)

    def kernel_delivery(self, operations):
        # Only the expensive external Make is replaced. Identity selection,
        # publication, hashes and fail-closed delivery use the production Bash.
        script = r'''
set -euo pipefail
source "$ROOT/vm/scripts/build-toolchain-preflight.sh"
mkdir "$TEST_DIR/store"
export TXPLANE_RUN_KERNEL_STORE="$TEST_DIR/store"
make() {
  if [[ " $* " == *' check-toolchain '* ]]; then echo pinned-toolchain; return; fi
  local output= arg
  for arg in "$@"; do [[ "$arg" != KERNEL_ELF=* ]] || output="${arg#*=}"; done
  printf 'synthetic ELF: %s\n' "$*" >"$output"
  echo build >>"$TEST_DIR/builds"
}
build() {
  acceptance_build_kernel "$ROOT" "$TEST_DIR/target" "$TEST_DIR/used.elf" \
    release-lto "${1:-}" "$TEST_DIR/command.txt"
}
''' + operations
        result = subprocess.run(["bash", "-c", script], text=True, capture_output=True,
                                env=os.environ | dict(ROOT=str(ROOT), TEST_DIR=str(self.log.parent)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_one_fresh_build_per_kernel_release_and_verified_delivery(self):
        self.kernel_delivery(r'''
build
build
[[ "$(wc -l <"$TEST_DIR/builds")" == 1 ]]
build kernel-release-v2
build kernel-release-v2
[[ "$(wc -l <"$TEST_DIR/builds")" == 2 ]]
''')

    def test_diagnostic_kernel_features_have_distinct_cache_identities(self):
        self.kernel_delivery(r'''
build
build security-evidence
build capacity-observation
build security-evidence,capacity-observation
build kernel-release-v2,security-evidence,capacity-observation
build security-evidence
[[ "$(wc -l <"$TEST_DIR/builds")" == 5 ]]
if build e07-stage-trace; then exit 1; fi
[[ "$(wc -l <"$TEST_DIR/builds")" == 5 ]]
''')

    def test_corrupt_per_run_artifact_never_rebuilds_or_passes(self):
        self.kernel_delivery(r'''
build
entry=$(find "$TEST_DIR/store" -mindepth 1 -maxdepth 1 -type d)
echo tampered >>"$entry/kernel.elf"
if build; then exit 1; fi
[[ "$(wc -l <"$TEST_DIR/builds")" == 1 ]]
''')

    def test_missing_hash_row_or_wrong_identity_rejects_delivery(self):
        self.kernel_delivery(r'''
build
entry=$(find "$TEST_DIR/store" -mindepth 1 -maxdepth 1 -type d)
cp "$entry/SHA256SUMS" "$TEST_DIR/hashes"
sed '/kernel.elf/d' "$TEST_DIR/hashes" >"$entry/SHA256SUMS"
if build; then exit 1; fi
cp "$TEST_DIR/hashes" "$entry/SHA256SUMS"
echo wrong-commit >"$entry/identity.txt"
if build; then exit 1; fi
[[ "$(wc -l <"$TEST_DIR/builds")" == 1 ]]
''')


if __name__ == "__main__":
    unittest.main()
