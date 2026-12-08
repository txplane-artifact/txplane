"""Frozen selectors must reach the real capture builder, without changing off."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from execution_protocol import configuration
from e06_completeness import RUNNER_SOURCE, PATHS
from stage_experiment import request_for
from t6_scan import encoded, sha


class MeasurementRequestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bundle = Path(self.tmp.name)
        self.sources = {RUNNER_SOURCE: 'd' * 64}
        (self.bundle / 'source-files.json').write_bytes(encoded(self.sources))
        self.build = {'driver_sha256': 'a' * 64, 'kernel_sha256': 'b' * 64,
                      'source_files_sha256': sha(encoded(self.sources)),
                      'files': {'kernel-symbols.elf': 'e' * 64}}
        self.cell = {'id': 'a', 'execution_partition': 'symbol-dispatch-v1',
                     'caller_context': 'verified-calls-v1', 'deployment_proof': 'deployment-v1',
                     'deployment_input': {'kind': 'bpa', 'member_count': 6, 'artifact_sha256': 'c' * 64}}

    def request(self, arm, *, cell=None, clocks=True, extra=None):
        request = {'schema': 'txplane.workload-sequence.request.v2',
                   'kernel_sha256': 'b' * 64, 'bpa_sha256': 'c' * 64,
                   'execution': {'configuration': configuration(42, arm == 'diagnostic')}}
        request.update(extra or {})
        with patch('stage_experiment.shared.sequence_request', return_value=request):
            return request_for(self.bundle, self.build, {'cells': [self.cell if cell is None else cell]},
                               {'identity': {'cell_id': 'a'}, 'probe': arm}, 'pilot', 0, e06_clocks=clocks)

    def test_timed_requests_carry_frozen_caller_and_deployment_bindings(self):
        original = deepcopy(self.cell)
        for arm in ('trace', 'reference-a', 'reference-b', 'cold-rebuild', 'direct-copy'):
            with self.subTest(arm=arm):
                result = self.request(arm)
                config = result['execution']['configuration']
                self.assertEqual(config['e06_execution_partition']['caller_context'], 'verified-calls-v1')
                self.assertEqual(config['e06_path_proof'], 'deployment-v1')
                self.assertEqual(result['e06_deployment_input'], self.cell['deployment_input'])
                registry = result['e06_path_registry']
                self.assertEqual(registry['paths'], list(PATHS))
                self.assertEqual(registry['source_files_sha256'], self.build['source_files_sha256'])
                self.assertEqual(registry['runner_source_sha256'], self.sources[RUNNER_SOURCE])
                self.assertEqual(registry['driver_sha256'], self.build['driver_sha256'])
        self.assertEqual(self.cell, original)

    def test_count_has_proof_but_off_and_diagnostic_have_no_extra_probes(self):
        counted = self.request('count')
        self.assertNotIn('e06_execution_partition', counted['execution']['configuration'])
        self.assertEqual(counted['execution']['configuration']['e06_path_proof'], 'deployment-v1')
        for arm in ('off', 'diagnostic'):
            result = self.request(arm)
            self.assertNotIn('e06_path_proof', result['execution']['configuration'])
            self.assertNotIn('e06_execution_partition', result['execution']['configuration'])
            self.assertNotIn('e06_path_registry', result)
            self.assertNotIn('e06_deployment_input', result)

    def test_unknown_or_orphaned_selectors_fail_before_capture(self):
        mutations = [lambda c: c.update(caller_context='invented'),
                     lambda c: c.pop('execution_partition'),
                     lambda c: c.update(deployment_proof='invented'),
                     lambda c: c.pop('deployment_input'),
                     lambda c: c.pop('deployment_proof'),
                     lambda c: c['deployment_input'].update(member_count=True),
                     lambda c: c['deployment_input'].update(kind='single'),
                     lambda c: c['deployment_input'].update(artifact_sha256='f' * 64)]
        for mutate in mutations:
            cell = deepcopy(self.cell)
            mutate(cell)
            with self.subTest(cell=cell), self.assertRaises(ValueError):
                self.request('trace', cell=cell)

    def test_build_source_and_kernel_drift_fail_before_capture(self):
        (self.bundle / 'source-files.json').write_bytes(encoded({RUNNER_SOURCE: 'e' * 64}))
        with self.assertRaises(ValueError):
            self.request('trace')
        (self.bundle / 'source-files.json').write_bytes(encoded(self.sources))
        self.build['kernel_sha256'] = 'f' * 64
        with self.assertRaises(ValueError):
            self.request('trace')

    def test_deployment_proof_rejects_unsupported_producers_and_fresh_arrival(self):
        for extra in ({'schema': 'txplane.t6-sequence.request.v1'},
                      {'e06_first_invoke_sequence': {}}, {'arrival': {}}):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                self.request('trace', extra=extra)

    def test_preflight_exposes_optional_request_binding_without_full_promotion(self):
        from e06_campaign import measurement_readiness
        from execution_protocol import capabilities
        capability = capabilities('workload')
        capability_hash = sha(encoded(capability))
        self.build['files']['capabilities.json'] = capability_hash
        request = self.request('trace')
        def inspect():
            return measurement_readiness(self.build, {'cells': [self.cell]}, {'a': request},
                capability=capability, capability_sha256=capability_hash)
        result = inspect()
        self.assertEqual(result['cells'][0]['caller_context'], 'FROZEN_REQUEST_MATCH')
        self.assertEqual(result['cells'][0]['deployment_proof'], 'FROZEN_REQUEST_MATCH')
        self.assertEqual(result['mechanism_completeness'], 'NOT_PROVEN')
        self.assertIn('FULL_ATTRIBUTION_PROOF_UNAVAILABLE', {b['code'] for b in result['blockers']})
        request['execution']['configuration']['e06_execution_partition'].pop('caller_context')
        request['e06_path_registry']['driver_sha256'] = 'f' * 64
        result = inspect()
        codes = {b['code'] for b in result['blockers']}
        self.assertTrue({'CALLER_CONTEXT_UNBOUND', 'DEPLOYMENT_PROOF_UNBOUND'} <= codes)


if __name__ == '__main__':
    unittest.main()
