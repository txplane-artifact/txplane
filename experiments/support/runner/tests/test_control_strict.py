"""Adversarial checks for the same-source strict E04 release gate."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from control_strict import ABI_RELEASE, COMPONENTS, CHECK_ONLY, FOUNDATION_GATES, FOUNDATION_ROWS, T10_ROLES, backend_count, verify, verify_build


COMMIT = 'a' * 40
BACKEND = 'software-mmu'
ZERO = hashlib.sha256(b'').hexdigest()
RELEASE = Path(__file__).resolve().parents[4] / ABI_RELEASE


def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data)


def json_put(path, data):
    put(path, json.dumps(data, sort_keys=True) + '\n')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class StrictGateTests(unittest.TestCase):
    def test_backend_evidence_checks_every_interleaving_position(self):
        root = self.run.resolve()
        directory = root/'backend-parser'
        directory.mkdir()
        log = directory/'native.log'
        good = 'TXPLANE_MEMORY_BACKEND requested=software-mmu actual=software-mmu ready=1\n'
        log.write_text('+ export TXPLANE_MEMORY_BACKEND=software-mmu\n' + good)
        self.assertEqual(backend_count(root, directory, BACKEND), 1)
        row = 'test fixture::boundary ... ok\n'
        for position in range(len(row)):
            with self.subTest(position=position):
                log.write_text(good + row[:position] + good + row[position:])
                self.assertEqual(backend_count(root, directory, BACKEND), 2)
                bad = good.replace('actual=software-mmu', 'actual=host-mmu')
                log.write_text(good + row[:position] + bad + row[position:])
                with self.assertRaises(ValueError):
                    backend_count(root, directory, BACKEND)
        for bad in (good.rstrip(), good.rstrip() + ' extra\n', good.rstrip() + ' pid=\n',
                    good.rstrip() + ' ready=1\n', 'TXPLANE_MEMORY_BACKEND\n'):
            with self.subTest(bad=bad):
                log.write_text(good + 'test boundary ... ok' + bad)
                with self.assertRaises(ValueError):
                    backend_count(root, directory, BACKEND)

    def test_non_e04_build_reuses_complete_strict_oracle(self):
        self.assertEqual(verify_build(self.run, self.e04), verify(self.run, self.e04.parent))
        (self.run/'components.log').write_text('PASS\n')
        with self.assertRaises(ValueError):
            verify_build(self.run, self.e04)

    def test_non_e04_build_rejects_hidden_dirty_patch(self):
        patch = self.e04/'source.patch'
        patch.write_text('uncommitted source delta')
        source = json.loads((self.e04/'source.json').read_text())
        source['patch_sha256'] = sha(patch)
        json_put(self.e04/'source.json', source)
        with self.assertRaisesRegex(ValueError, 'clean committed'):
            verify_build(self.run, self.e04)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='control-strict-')
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.e04 = self.home / 'e04' / 'build'
        self.run = self.home / 'strict' / 'run-test'
        self.make_source()
        self.make_run()

    def make_source(self):
        self.e04.mkdir(parents=True)
        put(self.e04 / 'source.patch', '')
        files = {ABI_RELEASE + '/' + name: sha(RELEASE / name)
                 for name in ('abi-lock.toml', 'wire-manifest.txt', 'profile-vectors.txt')}
        files['source.rs'] = 'b' * 64
        json_put(self.e04 / 'source.json', dict(schema='txplane.source-provenance.v1',
            files=files, layout={name: {'mode': '100644', 'target': None} for name in files},
            base_commit=COMMIT, dirty=False, patch_sha256=ZERO))

    def make_run(self):
        r = self.run
        put(r / 'provenance.txt', '\n'.join([
            'source_head=' + COMMIT, 'source_commit=' + COMMIT, 'source_strict=1',
            'suite_id=7', 'release_state=candidate', 'memory_backend=' + BACKEND,
            'stable_kind=final', 't9_performance=REQUIRED', '']))
        for stage in ('t1-t8', 'components', 't9', 't10'):
            put(r / ('source-after-' + stage + '.txt'), '')
        put(r / 'source-changes.txt', '')
        put(r / 'timings.tsv', 'stage\tseconds\texit\nprepare\t1\t0\nt1-t8\t1\t0\ncomponents\t1\t0\nt9\t1\t0\nt10\t1\t0\n')
        put(r / 'summary.txt', 'TXPLANE_E2E_SUMMARY scope=stable-v1-t1-t10 mode=run status=PASS '
            'suite_id=7 source_strict=1 candidate=1 suite_frozen=0 stages_fail=0 '
            f'memory_backend={BACKEND} stable_kind=final t9_performance=PASS stable_final=PASS result_dir={r}\n')
        put(r / 't1-t8.log', 'TXPLANE_E2E_SUMMARY scope=t1-t5 mode=run status=PASS product_fail=0 infra_fail=0 fallback=0\n'
            'TXPLANE_E2E_SUMMARY scope=t6-t8-final-acceptance mode=run status=PASS '
            'cases_total=25 cases_pass=25 cases_fail=0 cases_missing=0 product_fail=0 '
            'infra_fail=0 coverage_missing=0 fallback=0 suite_id=7 source_dirty=0 source_strict=1 run_id=stable-final\n'
            'TXPLANE_E2E_SUMMARY scope=t1-t8 mode=run status=PASS stages_pass=2 stages_fail=0\n')
        components = []
        for name in COMPONENTS:
            path = r / f'component-{name}.log'
            data = ('Ran 1 tests in 0.001s\n\nOK\n' * 4 if name == 'gate-oracles' else
                    'cargo check passed\n' if name in CHECK_ONLY else
                    'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n')
            put(path, data)
            components.append(f'PASS component={name} log={path}')
        put(r / 'components.log', '\n'.join(components) + '\n'
            'TXPLANE_E2E_SUMMARY scope=stable-v1-components mode=run status=PASS checks_pass=14 failed=0\n')
        put(r / 't9.log', 'TXPLANE_T9_INVARIANT_SUMMARY pass=10 fail=0 blocked=0 not_run=0 partial=0\n'
            'TXPLANE_T9_ACCEPTANCE_SUMMARY mode=full performance=PASS overall=PASS pass=45 fail=0 blocked=0 not_run=0\n'
            'TXPLANE_E2E_SUMMARY scope=t9-final-acceptance mode=run status=PASS performance_rc=0 acceptance_rc=0 source_dirty=0\n')
        put(r / 't10.log', 'TXPLANE_E2E_SUMMARY scope=t10-final-acceptance mode=run status=PASS '
            'source_strict=1 suite_id=7 candidate=1 suite_frozen=0 product_fail=0 '
            'infra_fail=0 coverage_missing=0 fallback=0\n')
        source_dirs = ('foundation-results', 't6-t8-results', 't9-results', 't10-results')
        for name in source_dirs:
            put(r / name / 'backend.log',
                f'TXPLANE_MEMORY_BACKEND requested={BACKEND} actual={BACKEND} ready=1\n')
        for stage, names in {'t1-t8': source_dirs[:2], 't9': source_dirs[2:3],
                             't10': source_dirs[3:]}.items():
            json_put(r / f'{stage}-memory-backend.json', dict(status='PASS',
                memory_backend=BACKEND, kind='vm',
                sources=[{'path': str(r / name), 'records': 1} for name in names]))
        foundation = r / 'foundation-results'
        kernel = foundation / 'kernel-stable-v1.elf'
        put(kernel, 'fake test fixture kernel')
        json_put(foundation / 'artifact-manifest.json', dict(schema=1,
            source_commit=COMMIT, source_dirty=False, fallback_count=0,
            build={'kernel_status': 'PASS', 'contract_status': 'PASS', 'errors': []},
            kernel={'path': str(kernel), 'sha256': sha(kernel)}))
        put(foundation / 'test-output.log', ''.join(
            f'FOUNDATION_CASE_RESULT name={name} status=PASS reason_hex=-\n'
            for name in sorted(FOUNDATION_ROWS)) + ''.join(
            f'FOUNDATION_GATE_RESULT name={name} status=PASS reason_hex=-\n'
            for name in sorted(FOUNDATION_GATES)))
        t6 = r / 't6-t8-results' / 'runs' / 'stable-final' / 'acceptance-cases.txt'
        put(t6, ''.join(f'TXPLANE_ACCEPTANCE_CASE point=T6 case=Case{i} status=PASS '
                         f'source_commit={COMMIT} run_id=stable-final fallback=0\n' for i in range(25)))
        observers = {}
        for scope in ('t6', 't7', 't8'):
            path = t6.parent / f'{scope}-host-observer.records'
            put(path, f'{scope} real observer\n')
            observers[scope] = {'path': str(path), 'sha256': sha(path)}
        abi = dict(suite_id=7, release_status='PASS')
        release = r / '.work/source' / ABI_RELEASE
        release.mkdir(parents=True)
        for role, name in (('lock', 'abi-lock.toml'), ('wire_manifest', 'wire-manifest.txt')):
            copied = release / name
            shutil.copy2(RELEASE / name, copied)
            abi[role] = dict(path=str(copied), sha256=sha(copied))
        json_put(t6.parent / 'artifact-manifest.json', dict(schema=1, abi=abi,
            scope='t6-t8-final-acceptance', run_id='stable-final',
            source={'commit': COMMIT, 'dirty': False, 'strict': True, 'status': 'PASS'},
            acceptance={'total': 25, 'pass': 25, 'fail': 0, 'missing': 0,
                        'case_log': {'path': str(t6), 'sha256': sha(t6)},
                        'host_observer_records': observers},
            fallback={'build_count': 0, 'runtime_count': 0}))
        self.make_t9()
        subprocess.run([sys.executable, '-IB', Path(__file__).resolve().parents[1] / 'strict_artifacts.py', r],
                       check=True, capture_output=True, text=True)
        shutil.rmtree(r / '.work')
        self.make_t10()

    def make_t9(self):
        child = self.run / 't9-results' / 'run-abc123'
        fixture = self.run / '.work/source/contract-examples/txplane_t9_serial_callback'
        bpa = fixture / 'out/txplane_t9_serial_callback.bpa'
        fault = fixture / 'security-modules/out/fault_probe.txar'
        kernel = self.run / 't6-t8-results/runs/stable-final/kernel-stable-v1.elf'
        measured_kernel = child / 'txplane-t9-acceptance.fixture/performance-kernel.elf'
        configured = self.run / 'tmp/t9-bindings-fixture/configured.bpa'
        for path in (bpa, fault, kernel, measured_kernel, configured):
            put(path, path.name)
        bpa_digest = sha(bpa)
        samples = [dict(case_id=f'P{1 + (variant % 7):02}', variant=f'v{variant % 11}',
                        repetition=repetition, native_instructions=123, elapsed_ns=999, bpa_sha256=bpa_digest)
                   for variant in range(12) for repetition in range(20)]
        samples[0]['bpa_sha256'] = sha(configured)
        json_put(child / 'performance.json', dict(abi_suite_id=7,
            measurement_class='formal-candidate', warmup=3, repetitions=20, samples=samples,
            artifacts=dict(kernel_sha256=sha(measured_kernel))))
        json_put(child / 'acceptance.json', dict(
            source={'commit': COMMIT, 'dirty': False, 'status_sha256': ZERO},
            abi_suite_id=7, mode='full',
            overall_status='PASS', performance_status='PASS',
            cases=[{'case_id': f'c{i}', 'status': 'PASS', 'abi_suite_id': 7} for i in range(45)],
            invariants=[{'invariant_id': i, 'status': 'PASS', 'abi_suite_id': 7} for i in range(1, 11)],
            summary={'PASS': 45, 'FAIL': 0, 'BLOCKED': 0, 'NOT_RUN': 0},
            invariant_summary={'PASS': 10, 'FAIL': 0, 'BLOCKED': 0, 'NOT_RUN': 0, 'PARTIAL': 0},
            artifacts=dict(performance_report_sha256=sha(child / 'performance.json'),
                bpa_sha256=sha(bpa), kernel_sha256=sha(kernel), fault_probe_sha256=sha(fault),
                security_modules_sha256={}, lifecycle_observation_sources_sha256={},
                type_projection_sources_sha256={}, performance_workloads_sha256={})))

    def make_t10(self):
        child = self.run / 't10-results' / 'run-xyz789'
        artifacts = []
        for role in sorted(T10_ROLES):
            path = child / 'artifacts' / (role + '.bin')
            put(path, role)
            artifacts.append({'role': role, 'path': path.name, 'sha256': sha(path)})
        json_put(child / 'artifacts' / 'manifest.json', dict(schema=1, source_commit=COMMIT,
            suite_id=7, fallback=0, artifacts=artifacts))
        cases = []
        for i in range(46):
            name = f'case_{i}'
            path = child / (name + '.json')
            json_put(path, dict(case_id=name, run_id=child.name, source_commit=COMMIT,
                suite_id=7, profile_version=2, execution_kind='real_vm', status='PASS',
                fallback=0, sessions_cleaned=True,
                kernel_sha256=next(a['sha256'] for a in artifacts if a['role'] == 'kernel'),
                observations=[{'real': True}]))
            put(child / (name + '.log'),
                f'test t10_real_{name} ... ok\n'
                'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n')
            cases.append({'id': name, 'test': 't10_real_' + name, 'status': 'PASS',
                          'fallback': 0, 'evidence_sha256': sha(path)})
        command_log = child / 'abi-release.log'
        put(command_log, 'abi self-test passed\n')
        commands = [{'log': str(command_log), 'exit_code': 0, 'sha256': sha(command_log)}]
        common = dict(schema=1, scope='t10-final-acceptance', source_commit=COMMIT,
            source_strict=1, suite_id=7, candidate=1, suite_frozen=False,
            development_source=None, cases=cases, commands=commands,
            abi={name: sha(RELEASE / name) for name in ('abi-lock.toml', 'wire-manifest.txt', 'profile-vectors.txt')},
            infra=[], product=[],
            artifacts={a['role']: {'sha256': a['sha256']} for a in artifacts})
        json_put(child / 'run.json', dict(common, inventory=[{'id': row['id']} for row in cases]))
        json_put(child / 'summary.json', dict(common, status='PASS', mode='run',
            product_fail=0, infra_fail=0, coverage_missing=0, fallback=0))

    def test_accepts_complete_same_source_raw_run(self):
        report = verify(self.run, self.e04.parent)
        self.assertEqual((report['status'], report['source_commit'], report['t10_cases']),
                         ('PASS', COMMIT, 46))

    def test_t10_abi_hashes_bind_both_ledgers_to_the_verified_release(self):
        child = self.run / 't10-results/run-xyz789'
        for filename in ('run.json', 'summary.json'):
            value = json.loads((child / filename).read_bytes())
            value['abi']['profile-vectors.txt'] = '0' * 64
            json_put(child / filename, value)
            with self.assertRaisesRegex(ValueError, 'T10 ABI digests'):
                verify(self.run, self.e04)

    def test_rejects_lost_retention_manifest_and_changed_retained_bytes(self):
        retained = self.run / 'retained-stage-artifacts'
        manifest = retained / 'manifest.json'
        original = manifest.read_bytes()
        manifest.unlink()
        with self.assertRaisesRegex(ValueError, 'missing evidence file'):
            verify(self.run, self.e04)
        manifest.write_bytes(original)
        next(retained.rglob('*.bpa')).write_bytes(b'changed fixture')
        with self.assertRaisesRegex(ValueError, 'retained bytes differ'):
            verify(self.run, self.e04)

    def test_rejects_a_repeated_t10_case_in_both_ledgers(self):
        child = self.run / 't10-results/run-xyz789'
        for name in ('summary.json', 'run.json'):
            path = child / name
            value = json.loads(path.read_bytes())
            value['cases'][-1] = value['cases'][0]
            if 'inventory' in value:
                value['inventory'][-1] = value['inventory'][0]
            json_put(path, value)
        with self.assertRaisesRegex(ValueError, '46-case inventory incomplete'):
            verify(self.run, self.e04)

    def test_rejects_a_different_abi_in_the_sealed_build(self):
        source = self.e04 / 'source.json'
        value = json.loads(source.read_bytes())
        value['files'][ABI_RELEASE + '/abi-lock.toml'] = '0' * 64
        json_put(source, value)
        with self.assertRaisesRegex(ValueError, 'ABI differs from sealed build'):
            verify_build(self.run, self.e04)

    def test_accepts_provenance_directory_without_extra_build_component(self):
        self.assertEqual(verify(self.run, self.e04)['source_commit'], COMMIT)

    def test_rejects_duplicate_prepare_timing(self):
        path = self.run / 'timings.tsv'
        put(path, path.read_text() + 'prepare\t1\t0\n')
        with self.assertRaisesRegex(ValueError, 'missing or duplicate strict stage timing'):
            verify(self.run, self.e04.parent)

    def test_rejects_failed_prepare_timing(self):
        path = self.run / 'timings.tsv'
        put(path, path.read_text().replace('prepare\t1\t0', 'prepare\t1\t1'))
        with self.assertRaisesRegex(ValueError, 'strict stage not executed successfully: prepare'):
            verify(self.run, self.e04.parent)

    def test_component_transcripts_bound_and_failures_rejected(self):
        for name, failure in [('vm-library', 'test result: FAILED.'), ('gate-oracles', 'FAILED (failures=1)')]:
            path = self.run / f'component-{name}.log'
            original = path.read_text()
            proof = verify_build(self.run, self.e04)
            self.assertEqual(proof['evidence_sha256'][path.name], sha(path))
            path.write_text(original + failure + '\n')
            with self.assertRaisesRegex(ValueError, 'component reported failure'):
                verify_build(self.run, self.e04)
            path.write_text(original)

    def test_nonhex_source_digest_rejected(self):
        path = self.e04 / 'source.json'
        record = json.loads(path.read_text())
        record['files']['source.rs'] = 'z' * 64
        json_put(path, record)
        with self.assertRaisesRegex(ValueError, 'invalid source inventory'):
            verify_build(self.run, self.e04)

    def test_accepts_parallel_component_log_order(self):
        path = self.run / 'components.log'
        lines = path.read_text().splitlines()
        put(path, '\n'.join(lines[1:-1] + lines[:1] + lines[-1:]) + '\n')
        self.assertEqual(verify(self.run, self.e04.parent)['components'], len(COMPONENTS))

    def test_rejects_missing_extra_or_empty_oracle_group(self):
        path = self.run / 'component-gate-oracles.log'
        for counts in ((30, 33, 32), (30, 33, 32, 6, 1), (30, 33, 32, 0)):
            with self.subTest(counts=counts):
                put(path, ''.join(f'Ran {count} tests in 0.001s\n' for count in counts))
                with self.assertRaisesRegex(ValueError, 'oracle groups were skipped'):
                    verify(self.run, self.e04.parent)

    def test_rejects_duplicate_component_in_parallel_log(self):
        path = self.run / 'components.log'
        lines = path.read_text().splitlines()
        put(path, '\n'.join(lines[:1] + lines[:1] + lines[2:]) + '\n')
        with self.assertRaisesRegex(ValueError, 'component order/coverage changed'):
            verify(self.run, self.e04.parent)

    def test_rejects_old_commit_even_if_top_level_says_pass(self):
        path = self.e04 / 'source.json'
        value = json.loads(path.read_text())
        value['base_commit'] = 'c' * 40
        json_put(path, value)
        with self.assertRaisesRegex(ValueError, 'source applicability unavailable'):
            verify(self.run, self.e04.parent)

    def test_rejects_missing_real_case_even_if_reports_remain_pass(self):
        (self.run / 't10-results' / 'run-xyz789' / 'case_45.json').unlink()
        with self.assertRaisesRegex(ValueError, 'missing evidence file'):
            verify(self.run, self.e04.parent)

    def test_accepts_nocapture_events_between_test_and_ok(self):
        path = self.run / 't10-results' / 'run-xyz789' / 'case_0.log'
        put(path, 'running 1 test\ntest t10_real_case_0 ... K20_IMAGE_SEAL real-event\n'
            'ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n')
        self.assertEqual(verify(self.run, self.e04.parent)['t10_cases'], 46)

    def test_rejects_wrong_nocapture_test_name(self):
        path = self.run / 't10-results' / 'run-xyz789' / 'case_0.log'
        put(path, 'test t10_real_wrong ... K20_IMAGE_SEAL real-event\nok\n'
            'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n')
        with self.assertRaisesRegex(ValueError, 'T10 real test was skipped/failed'):
            verify(self.run, self.e04.parent)

    def test_rejects_missing_foundation_scenario(self):
        path = self.run / 'foundation-results' / 'test-output.log'
        lines = path.read_text().splitlines()
        put(path, '\n'.join(lines[1:]) + '\n')
        with self.assertRaisesRegex(ValueError, 'Foundation real scenario'):
            verify(self.run, self.e04.parent)

    def test_rejects_rehashed_t6_observer_gap(self):
        child = self.run / 't6-t8-results' / 'runs' / 'stable-final'
        path = child / 't7-host-observer.records'
        put(path, '')
        manifest = child / 'artifact-manifest.json'
        value = json.loads(manifest.read_text())
        value['acceptance']['host_observer_records']['t7']['sha256'] = sha(path)
        json_put(manifest, value)
        with self.assertRaisesRegex(ValueError, 'raw observer record missing'):
            verify(self.run, self.e04.parent)

    def test_rejects_skipped_formal_performance(self):
        path = self.run / 't9-results' / 'run-abc123' / 'performance.json'
        value = json.loads(path.read_text())
        value['samples'] = []
        json_put(path, value)
        with self.assertRaisesRegex(ValueError, 'performance report hash changed'):
            verify(self.run, self.e04.parent)

    def test_rejects_backend_switch_hidden_by_pass_label(self):
        path = self.run / 't10-results' / 'backend.log'
        put(path, 'TXPLANE_MEMORY_BACKEND requested=software-mmu actual=host-mmu ready=1\n')
        with self.assertRaisesRegex(ValueError, 'actual must be'):
            verify(self.run, self.e04.parent)

    def test_rejects_dirty_e04_source(self):
        path = self.e04 / 'source.json'
        value = json.loads(path.read_text())
        value['dirty'] = True
        json_put(path, value)
        with self.assertRaisesRegex(ValueError, 'clean committed build source'):
            verify(self.run, self.e04.parent)


if __name__ == '__main__':
    unittest.main()
