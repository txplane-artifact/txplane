"""Regression for the actual omitted populations in the November supplement."""
from pathlib import Path
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from experiment_preflight import catalog, critical_catalogs, coverage
import experiment_preflight
import strict_test_inventory
from e05_comp import sample_plan


class PreflightTests(unittest.TestCase):
    def test_current_stable_abi_can_run_without_git_or_an_object_database(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.dict(os.environ, {'PATH': temp, 'GIT_DIR': str(Path(temp)/'missing')}):
                result = experiment_preflight.check_stable_abi(experiment_preflight.ROOT)
        self.assertEqual(result['status'], 'PASS', result['output'])

    def test_global_preflight_reports_abi_failure_even_with_complete_coverage(self):
        with tempfile.TemporaryDirectory() as temp:
            output, observed = Path(temp)/'preflight.json', Path(temp)/'coverage.json'
            observed.write_text(json.dumps({'G4':critical_catalogs()['G4']}))
            failure = dict(status='FAIL', exit_code=1, output='stable source digest changed')
            with patch.object(experiment_preflight, 'check_stable_abi', return_value=failure) as check, \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(experiment_preflight.main(['--output', str(output), '--coverage', str(observed)]), 2)
            check.assert_called_once_with(experiment_preflight.ROOT)
            report = json.loads(output.read_text())
            self.assertEqual(report['status'], 'STABLE_ABI_FAILED')
            self.assertEqual(report['stable_abi'], failure)
            self.assertFalse(report['science_pass'])

    def test_inventory_does_not_claim_build_readiness(self):
        result = experiment_preflight.preflight()
        self.assertEqual(result['status'], 'INVENTORY_OK')
        self.assertNotIn('build_dependencies', result)
        self.assertEqual(result['test_inventory']['status'], 'NOT_CHECKED')

    def test_deleted_implicit_chain_target_stops_before_compilation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'rust-toolchain.toml').write_bytes((experiment_preflight.ROOT/'rust-toolchain.toml').read_bytes())
            (root/'Cargo.toml').write_text('[package]\nname="txplane-chain"\nversion="0.1.0"\nedition="2021"\n')
            (root/'src').mkdir()
            (root/'src/lib.rs').touch()
            (root/'tests').mkdir()
            source = root/'tests/renamed.rs'
            source.write_text('#[test] fn retained() {}\n')
            vm = root/'vm/tests'
            vm.mkdir(parents=True)
            (vm/'Cargo.toml').write_text('[package]\nname="vm-test"\nversion="0.1.0"\nedition="2021"\n'
                                         '[[test]]\nname="explicit"\npath="explicit.rs"\n[workspace]\n')
            (vm/'explicit.rs').touch()
            registered = root/'vm/scripts/stable-chain-tests.txt'
            registered.parent.mkdir(parents=True)
            registered.write_text('renamed\n')
            self.assertEqual(strict_test_inventory.component_targets(root), ['renamed'])
            source.unlink()
            with patch.object(strict_test_inventory, 'exclusive', side_effect=AssertionError('started native build')), \
                 contextlib.redirect_stderr(io.StringIO()):
                result = strict_test_inventory.check(root, ['E10'], root/'out')
            self.assertEqual((result['status'], result['checks']), ('FAIL', []))
            self.assertIn('missing registered txplane-chain test targets: renamed', result['component_targets']['error'])
            source.touch()
            (vm/'explicit.rs').unlink()
            with self.assertRaisesRegex(ValueError, 'missing Cargo target source: .*explicit.rs'):
                strict_test_inventory.component_targets(root)

    def test_native_inventory_stops_at_first_suite_or_collects_both_backends(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path, scope, status in [
                ('vm/scripts/e2e-txplane-t6-t8.sh', 't6-t8-final-acceptance', 1),
                ('vm/scripts/e2e-txplane-foundation.sh', 't1-t5', 0),
                ('scripts/acceptance/e2e-t9-acceptance.sh', 't9-methods', 0),
                ('vm/scripts/e2e-txplane-t10.sh', 't10-final-acceptance', 0),
            ]:
                f = root/path
                f.parent.mkdir(exist_ok=True, parents=True)
                body = f'echo "TXPLANE_E2E_SUMMARY scope={scope} mode=list status=PASS"'
                if scope == 't6-t8-final-acceptance':
                    body = 'echo "INFRA FAIL BPA packer name changed"; echo "$*"'
                if scope == 't9-methods':
                    body = 'echo "missing native receipt"'
                f.write_text(f'{body}\nexit {status}\n')
            (root/'vm/scripts/acceptance-build-policy.py').write_text(
                'import pathlib,sys\npathlib.Path(sys.argv[-1]).write_text(\'{"compiler_partition":"unused"}\')\n')
            subprocess.run(['git', 'init', '-q', root], check=True)
            with patch.object(strict_test_inventory, 'component_targets', return_value=['core']), \
                 patch.object(strict_test_inventory, 'exclusive', side_effect=lambda **kw: contextlib.nullcontext(())), \
                 contextlib.redirect_stderr(io.StringIO()):
                for diagnose, count in [(False, 1), (True, 8)]:
                    result = strict_test_inventory.check(root, ['E07-G1', 'E10'], root/'out', continue_diagnostics=diagnose)
                    self.assertEqual(result['status'], 'FAIL')
                    rows = result['checks']
                    self.assertEqual(len(rows), count)
                    self.assertEqual((rows[0]['backend'], rows[0]['suite']), ('software-mmu', 't6-t8'))
                    self.assertEqual('--continue-diagnostics' in Path(rows[0]['log']).read_text(), diagnose)
                    if diagnose:
                        self.assertEqual([r['suite'] for r in rows if r['status'] == 'FAIL'], ['t6-t8', 't9']*2)
                        self.assertEqual({r['backend'] for r in rows}, {'software-mmu', 'host-mmu'})

    def test_standalone_diagnostic_cli_fails_with_native_receipt(self):
        build = dict(status='PASS', checks=dict(toolchains=dict(status='PASS'),
                     plot_libraries=dict(status='PASS', detail=dict(versions=dict(numpy='1',matplotlib='1',six='1')))))
        failure = dict(status='FAIL', checks=[dict(suite='t9', error='missing method')])
        with tempfile.TemporaryDirectory() as temp, patch('build_readiness.preflight', return_value=build), \
             patch.object(experiment_preflight, 'check_test_inventory', return_value=failure) as check, \
             contextlib.redirect_stdout(io.StringIO()):
            output = Path(temp)/'report.json'
            self.assertEqual(experiment_preflight.main(['--continue-diagnostics', '--target', 'E07-G1',
                                                       '--output', str(output)]), 2)
            check.assert_called_once_with(experiment_preflight.ROOT, ['E07-G1'], output.parent,
                                          continue_diagnostics=True, missing_sources=None)
            report = json.loads(output.read_text())
            self.assertEqual((report['status'], report['test_inventory']), ('TEST_INVENTORY_FAILED', failure))

    def test_single_e08_does_not_require_strict_admission_or_host_control(self):
        fake = dict(status='PASS', checks=dict(toolchains=dict(status='PASS'),
            plot_libraries=dict(status='PASS', detail=dict(versions={k:'1' for k in ('numpy','matplotlib','six')}))))
        with patch('build_readiness.preflight', return_value=fake) as inputs, \
             patch.object(experiment_preflight, 'check_stable_abi', side_effect=AssertionError('unrelated ABI')):
            result = experiment_preflight.preflight(toolchains=True, targets=['E8'])
        inputs.assert_called_once_with(experiment_preflight.ROOT, ['E08'], [], inventory=False)
        self.assertEqual(result['stable_abi']['status'], 'NOT_REQUIRED')
        self.assertEqual(result['status'], 'READY')
        missing = {'guest/Cargo.toml': 'missing Cargo target source: renamed.rs'}
        with patch('build_readiness.preflight', return_value=dict(fake, status='FAIL', missing_target_sources=missing)), \
             contextlib.redirect_stderr(io.StringIO()):
            for diagnose in (False, True):
                report = experiment_preflight.preflight(toolchains=True, targets=['E8'], continue_diagnostics=diagnose)
                self.assertEqual((report['status'], report['test_inventory']['missing_target_sources']),
                                 ('TEST_INVENTORY_FAILED', missing))

    def test_e05_scoped_supplement_cannot_be_complete(self):
        all_rows=sample_plan('paper',(0,1,2))
        skipped={'effect-outside','forged-context','private-a1','private-b1','recursive-callback'}
        partial=[r['id'] for r in all_rows if r['scenario'] not in skipped]
        checked=coverage([r['id'] for r in all_rows],partial)
        self.assertEqual((checked['required'],checked['observed'],len(checked['missing'])),(1050,780,270))
        self.assertFalse(checked['complete'])

    def test_g4_coin_and_cross_domain_negative_cases_are_mandatory(self):
        rows=critical_catalogs()['G4']
        def omit(value):
            parts=value.split('/')
            return ((parts[2]=='coin' and int(parts[3]) in (25,26,27)) or
                    (parts[2]=='legacy-cross' and int(parts[3]) in (3,6,9,11)))
        checked=coverage(rows,[r for r in rows if not omit(r)])
        self.assertEqual((checked['required'],checked['observed'],len(checked['missing'])),(450,372,78))
        self.assertFalse(checked['complete'])

    def test_g7_selected_false_cannot_remove_lifecycles_from_denominator(self):
        from e07_g7_semantics import jobs
        all_jobs=jobs()
        selected=[j['id'] for j in all_jobs if (j['family']=='organization' and
            j['case'] not in ('reentry','negative-fault','negative-ro-write','negative-unauthorized')) or
            (j['family']=='lifecycle' and j['case'] in (0,1,2,8,10,12))]
        checked=coverage([r['id'] for r in all_jobs],selected)
        self.assertEqual((checked['required'],checked['observed'],len(checked['missing'])),(468,336,132))
        self.assertFalse(checked['complete'])
        full=critical_catalogs()['G7']
        self.assertTrue(coverage(full,full)['complete'])
        self.assertFalse(coverage(full,full+[full[0]])['complete'])

    def test_all_current_protocols_are_discoverable_without_building(self):
        spec=catalog()
        self.assertEqual(set(spec['groups']),{f'E{i:02}' for i in range(1,11) if i!=7}|{f'G{i}' for i in range(1,8)})
        self.assertFalse(spec['science_pass'])
        self.assertFalse(spec['groups']['E03']['tail_completion_gate'])
        self.assertEqual(spec['groups']['E01']['repetitions'],1)
        self.assertEqual(len(spec['groups']['G3']['semantic_gates']),5)

    def test_registered_cases_use_source_inputs_outside_saved_runs(self):
        import main as runner
        saved = [runner.EXP / name for name in ('results', 'test-result', 'publication')]
        for experiment in runner.registries():
            for case in experiment['case_configs']:
                paths = set(case.get('inputs', []))
                for key in ('command', 'oracle_command', 'paper_command', 'paper_oracle_command'):
                    paths.update(arg for arg in case.get(key, []) if '/' in arg and '{' not in arg)
                for name in paths:
                    with self.subTest(case=case['id'], path=name):
                        path = runner.contained(runner.ROOT, name)
                        self.assertTrue(path.is_file())
                        self.assertFalse(any(path.is_relative_to(directory) for directory in saved))

    def test_protocol_identity_is_independent_of_python_hash_seed(self):
        import subprocess
        command=[sys.executable,'-B','-c',
                 'import json; from experiment_preflight import catalog; print(json.dumps(catalog(),sort_keys=True))']
        outputs=[subprocess.check_output(command,cwd=Path(__file__).resolve().parents[1],
                    env=dict(os.environ,PYTHONHASHSEED=seed),timeout=30) for seed in ('1','2')]
        self.assertEqual(outputs[0],outputs[1])


if __name__=='__main__':unittest.main()
