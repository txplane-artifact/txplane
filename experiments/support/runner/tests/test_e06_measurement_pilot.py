"""Identity and replay tests for pilot references, using synthetic fixtures."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from t6_scan import encoded, sha


class PilotReferenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.build = {'driver_sha256': 'a' * 64, 'kernel_sha256': 'b' * 64,
                      'source_files_sha256': 'c' * 64, 'source_dirty': False, 'source_commit': 'd' * 40,
                      'host_build': {'profile': 'release'}}
        self.plan = {'cells': [{'id': 'a'}], 'schedule': [{'cell_id': 'a', 'seed': 1, 'repetition': 0}]}
        self.environment = {'cpu': 6, 'machine': 'test-only'}
        self.runs = []
        for comparison in ('reference-aa', 'probe-count', 'probe-trace'):
            path = self.root / comparison; (path / 'config').mkdir(parents=True)
            (path / 'checksums.json').write_bytes(encoded({'files': {}}))
            (path / 'config/selection.json').write_bytes(encoded({'comparison': comparison, 'plan': self.plan}))
            (path / 'prepare.json').write_bytes(encoded({'environment': self.environment}))
            self.runs.append({'comparison': comparison, 'path': str(path),
                              'checksums_sha256': sha((path / 'checksums.json').read_bytes())})
        self.reference = {'schema': 'txplane.e06-measurement-pilot-reference.v1',
            'build_sha256': sha(encoded(self.build)), 'plan_sha256': sha(encoded(self.plan)),
            'environment_sha256': sha(encoded(self.environment)), 'runs': self.runs}

    def verify(self, reference=None, **kwargs):
        from e06_measurement_pilot import verify_reference
        return verify_reference(reference or self.reference, self.build, self.plan, self.environment, **kwargs)

    def test_build_plan_host_drift_rejected_before_any_raw_scan(self):
        for name in ('build_sha256', 'plan_sha256', 'environment_sha256'):
            ref = deepcopy(self.reference); ref[name] = 'f' * 64
            with self.subTest(name=name), patch('stage_experiment.collect') as collect, self.assertRaises(ValueError):
                self.verify(ref)
            collect.assert_not_called()

    def test_manifest_or_selection_drift_rejected_before_collection(self):
        for change in ('manifest', 'selection'):
            path = Path(self.runs[0]['path'])
            target = path / ('checksums.json' if change == 'manifest' else 'config/selection.json')
            old = target.read_bytes(); target.write_bytes(encoded({}))
            with self.subTest(change=change), patch('stage_experiment.collect') as collect, self.assertRaises(ValueError):
                self.verify()
            collect.assert_not_called(); target.write_bytes(old)

    def test_reference_cannot_supply_a_pass_flag_or_omit_controls(self):
        for change in (lambda r: r.update(status='PASS'), lambda r: r['runs'].pop(),
                       lambda r: r['runs'][2].update(path=r['runs'][1]['path'])):
            ref = deepcopy(self.reference); change(ref)
            with self.subTest(ref=ref), self.assertRaises(ValueError): self.verify(ref)

    def test_replay_once_per_reference_and_no_pilot_sample_reuse(self):
        import e06_measurement_pilot as pilot
        result = {'status': 'PASS', 'mechanism_completeness': {'status': 'PARTIAL', 'all_mechanisms_complete': False}}
        cache = {}
        with patch('stage_experiment.collect', return_value=({'run_id': 'test', 'cost_measurement_policy': 'e06-v1'}, self.build, [])) as collect, \
             patch.object(pilot, 'binding_from_run', return_value={}), \
             patch.object(pilot, 'assess', return_value=result):
            first = self.verify(cache=cache)
            second = self.verify(cache=cache)
            self.assertEqual(first, second); self.assertEqual(collect.call_count, 3)
            self.assertFalse(first['sample_reuse']); self.assertFalse(first['science_pass'])
            # The invocation-local cache still checks sealed manifest identity.
            Path(self.runs[0]['path'], 'checksums.json').write_bytes(encoded({'changed': True}))
            with self.assertRaises(ValueError): self.verify(cache=cache)

    def test_valid_binding_does_not_upgrade_failed_measurement(self):
        import e06_measurement_pilot as pilot
        with patch('stage_experiment.collect', return_value=({'run_id': 'test', 'cost_measurement_policy': 'e06-v1'}, self.build, [])), \
             patch.object(pilot, 'binding_from_run', return_value={}), \
             patch.object(pilot, 'assess', return_value={'status': 'NOT_ADMITTED', 'blockers': ['AA_NOISE']}):
            self.assertEqual(self.verify()['status'], 'NOT_ADMITTED')

    def test_readiness_consumes_verified_binding_and_preserves_other_gates(self):
        from e06_campaign import measurement_readiness
        from execution_protocol import capabilities
        from lifecycle_protocol import make_plan
        capability = capabilities('workload'); cap_sha = sha(encoded(capability))
        build = {**self.build, 'files': {'capabilities.json': cap_sha, 'kernel-symbols.elf': 'e' * 64}}
        request = {'schema': 'txplane.workload-sequence.request.v2', 'diagnostic': False,
            'steps': [{'role': 'measure'}], 'execution': {'configuration': {
                'probe_policy': 'workload-measurement', 'cost_measurement': 'e06-clock-v1',
                'host_stage_probe': 'trace', 'e06_execution_partition': {
                    'kernel_symbols': {'path': '/frozen/kernel.elf', 'sha256': 'e' * 64}}}}}
        request['lifecycle_cost_plan'] = make_plan(request['steps'])
        from e06_completeness import PATHS, REGISTRY_SCHEMA
        frozen_input = {'kind': 'single', 'member_count': 1, 'artifact_sha256': 'a' * 64}
        request.update(bpa_sha256='a' * 64, e06_deployment_input=frozen_input,
            e06_path_registry={'schema': REGISTRY_SCHEMA, 'scope': 'deployment-only', 'paths': list(PATHS),
                **{k: build[k] for k in ('driver_sha256', 'kernel_sha256', 'source_files_sha256')},
                'runner_source_sha256': 'a' * 64})
        request['execution']['configuration']['e06_path_proof'] = 'deployment-v1'
        request['execution']['configuration']['e06_execution_partition']['caller_context'] = 'verified-calls-v1'
        plan = {'cells': [{'id': 'a', 'execution_partition': 'symbol-dispatch-v1',
                          'mechanism_proof': 'observed-paths-v1', 'caller_context': 'verified-calls-v1',
                          'deployment_proof': 'deployment-v1', 'deployment_input': frozen_input,
                          'lifecycle_cost_plan': request['lifecycle_cost_plan']}]}
        passed = {'status': 'PASS', 'mechanism_completeness': {'status': 'FULL', 'all_mechanisms_complete': True}}
        with patch('e06_measurement_pilot.verify_reference', return_value=passed) as verify:
            result = measurement_readiness(build, plan, {'a': request}, capability=capability,
                capability_sha256=cap_sha, pilot_reference=self.reference, environment=self.environment)
            self.assertEqual(result['status'], 'READY_FOR_FORMAL_ATTRIBUTION')
            self.assertFalse(result['science_pass']); verify.assert_called_once()
            for missing in ('mechanism_proof', 'caller_context', 'deployment_proof'):
                incomplete = deepcopy(plan); incomplete['cells'][0].pop(missing)
                blocked = measurement_readiness(build, incomplete, {'a': request}, capability=capability,
                    capability_sha256=cap_sha, pilot_reference=self.reference, environment=self.environment)
                self.assertIn('MECHANISM_SCOPE_UNBOUND', {r['code'] for r in blocked['blockers']})
        passed['mechanism_completeness'] = {'status': 'PARTIAL', 'all_mechanisms_complete': False}
        with patch('e06_measurement_pilot.verify_reference', return_value=passed):
            result = measurement_readiness(build, plan, {'a': request}, capability=capability,
                capability_sha256=cap_sha, pilot_reference=self.reference, environment=self.environment)
            self.assertEqual(result['status'], 'BLOCKED_FOR_FORMAL_ATTRIBUTION')
            self.assertEqual(result['pilot_binding'], 'VERIFIED')
            self.assertIn('FULL_ATTRIBUTION_PROOF_UNAVAILABLE', {r['code'] for r in result['blockers']})


if __name__ == '__main__': unittest.main()
