"""Synthetic deployment proof envelopes; never benchmark evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from execution_protocol import validate_common, workload_capabilities
from test_e06_completeness import deployment
from test_e06_execution_partition_protocol import fixture as stage_fixture
from t6_scan import encoded, sha


def deployment_envelope():
    value, request = stage_fixture()
    source, _ = deployment()
    value['workload_id'] = 'W-SENSITIVE'
    value['capabilities'] = workload_capabilities('workload')
    for key in ('driver_sha256', 'kernel_sha256', 'bpa_sha256',
                'e06_path_registry', 'e06_deployment_input'):
        value[key] = deepcopy(source[key])
    value['configuration'].pop('e06_execution_partition')
    value['configuration']['e06_path_proof'] = 'deployment-v1'
    value['execution_request']['configuration'] = deepcopy(value['configuration'])
    request['execution'] = deepcopy(value['execution_request'])
    for key in ('e06_path_registry', 'e06_deployment_input'):
        request[key] = deepcopy(value[key])
    value['transactions'] = value['transactions'][:2]
    value['host_stages']['transactions'] = value['host_stages']['transactions'][:2]
    value['cost_measurement']['transactions'] = value['cost_measurement']['transactions'][:2]
    value['measure_end_ns'] = value['transactions'][-1]['service_end_ns']
    record = value['host_stages']['transactions'][0]
    start, end = record['service_start_ns'], record['service_end_ns']
    record['spans'] = [
        {'span_id': 0, 'parent_span_id': None, 'name': 'chain.transaction',
         'start_ns': start, 'end_ns': end},
        {'span_id': 1, 'parent_span_id': 0, 'name': 'chain.deploy',
         'start_ns': start, 'end_ns': end},
    ]
    for name in ('chain.deploy_validate', 'chain.deploy_normalize', 'chain.deploy_publish'):
        record['spans'].append({'span_id': len(record['spans']), 'parent_span_id': 1,
                               'name': name, 'start_ns': start, 'end_ns': start})
    record['path_observation'] = deepcopy(source['host_stages']['transactions'][0]['path_observation'])
    value['transactions'][0]['receipt'].update(native_instructions=0, raw_status='Committed')
    value['request_sha256'] = sha(encoded(request))
    return value, request


class DeploymentProtocolTests(unittest.TestCase):
    def test_bounded_continuous_workload_accepts_matching_deployment_proof(self):
        value, request = deployment_envelope()
        validate_common(value, request=request)
        request.update(e06_first_invoke_sequence=None, arrival=None)
        value['request_sha256'] = sha(encoded(request))
        validate_common(value, request=request)

    def test_output_registry_must_match_original_request(self):
        for field in ('source_files_sha256', 'runner_source_sha256'):
            with self.subTest(field=field):
                value, request = deployment_envelope()
                value['e06_path_registry'][field] = 'e' * 64
                with self.assertRaisesRegex(ValueError, 'deployment.*request'):
                    validate_common(value, request=request)

    def test_output_input_must_match_original_request(self):
        value, request = deployment_envelope()
        request['e06_deployment_input']['artifact_sha256'] = 'e' * 64
        value['request_sha256'] = sha(encoded(request))
        with self.assertRaisesRegex(ValueError, 'deployment.*request'):
            validate_common(value, request=request)

    def test_request_requires_both_deployment_bindings(self):
        for field in ('e06_path_registry', 'e06_deployment_input'):
            with self.subTest(field=field):
                value, request = deployment_envelope()
                request.pop(field)
                value['request_sha256'] = sha(encoded(request))
                with self.assertRaisesRegex(ValueError, 'deployment.*request'):
                    validate_common(value, request=request)

    def test_request_cannot_attach_unrequested_deployment_metadata(self):
        for field in ('e06_path_registry', 'e06_deployment_input'):
            with self.subTest(field=field):
                value, request = stage_fixture()
                request[field] = None
                value['request_sha256'] = sha(encoded(request))
                with self.assertRaisesRegex(ValueError, 'unrequested deployment'):
                    validate_common(value, request=request)

    def test_deployment_proof_rejects_t6_and_domain_modes(self):
        for mode, workload in (('t6', 'W-T6-SCAN'), ('domain', 'W-DOMAIN-TRADEOFF')):
            with self.subTest(mode=mode):
                value, request = deployment_envelope()
                value['workload_id'] = workload
                value['capabilities'] = workload_capabilities(mode)
                with self.assertRaisesRegex(ValueError, 'bounded continuous workload'):
                    validate_common(value, request=request)

    def test_deployment_proof_rejects_nonnull_fresh_and_arrival_modes(self):
        for field in ('e06_first_invoke_sequence', 'arrival'):
            for unsupported in ({}, False, {'mode': 'enabled'}):
                with self.subTest(field=field, value=unsupported):
                    value, request = deployment_envelope()
                    request[field] = unsupported
                    value['request_sha256'] = sha(encoded(request))
                    with self.assertRaisesRegex(ValueError, 'bounded continuous workload'):
                        validate_common(value, request=request)


if __name__ == '__main__':
    unittest.main()
