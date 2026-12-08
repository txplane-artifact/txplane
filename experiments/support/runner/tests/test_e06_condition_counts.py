"""Independent count controls must execute the same reset/transport path."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from execution_protocol import configuration
from stage_experiment import jobs, request_for, check_transport_selection
from stage_stats import comparison_arms


class ConditionCountTests(unittest.TestCase):
    def test_frozen_schedule_and_requests_keep_execution_conditions(self):
        selected = {'workload_id': 'W-SENSITIVE', 'cells': [{'id': 'a'}],
                    'schedule': [{'cell_id': 'a', 'seed': 1, 'repetition': 0}]}
        for condition in ('cold-rebuild', 'transport-reference', 'direct-copy', 'ipc-copy'):
            with self.subTest(condition=condition):
                comparison = condition + '-count'
                self.assertEqual(comparison_arms(comparison), (condition, 'count'))
                with patch('stage_experiment.shared.workload_kind', return_value='t6'):
                    schedule = jobs(selected, comparison)
                self.assertEqual([r['probe'] for r in schedule], [condition, 'count'])
                configs = []
                for job in schedule:
                    with patch('stage_experiment.shared.sequence_request', return_value={
                            'execution': {'configuration': configuration()}}):
                        result = request_for(Path('/bundle'), {}, selected, job, 'paired', 0, e06_clocks=True)
                    config = result['execution']['configuration']
                    self.assertEqual(config['host_stage_probe'], 'count' if job['probe'] == 'count' else 'coarse-v1')
                    configs.append({k: v for k, v in config.items() if k != 'host_stage_probe'})
                self.assertEqual(*configs)
                if condition == 'cold-rebuild':
                    self.assertEqual(configs[0]['execution_condition'], 'cold-rebuild-v1')
                else:
                    self.assertEqual(configs[0]['e06_transport'], 'reference' if condition == 'transport-reference' else condition)

    def test_count_control_cannot_skip_ipc_receiver_preflight(self):
        with self.assertRaisesRegex(ValueError, 'real IPC receiver'):
            check_transport_selection({'cells': [{'id': 'no-receiver'}]}, {}, 'ipc-copy-count')

    def test_unknown_or_misapplied_count_condition_is_rejected(self):
        for probe, condition in (('count', 'invented'), ('trace', 'cold-rebuild')):
            with self.subTest(probe=probe, condition=condition), patch(
                    'stage_experiment.shared.sequence_request', return_value={'execution': {'configuration': configuration()}}):
                with self.assertRaisesRegex(ValueError, 'count condition'):
                    request_for(Path('/bundle'), {}, {'cells': []},
                        {'identity': {}, 'probe': probe, 'count_condition': condition}, 'run', 0, e06_clocks=True)

    def test_cold_counts_attest_resets_without_inventing_stage_time(self):
        from test_e06_cost import clocked
        from e06_cost import validate_cold_rebuild
        value = clocked('cold-count')
        tx = value['transactions'][0]
        tx['receipt']['cache'] = {'cache_hits': 0, 'cache_misses': 1}
        observation = value['host_stages']
        observation.update(probe='count', clock='count-only; no stage clock')
        row = observation['transactions'][0]
        names = ['chain.transaction', 'chain.cold_preparation_reset', 'vm.cold_factory_reset',
                 'vm.engine_build', 'vm.kernel_validate_parse']
        row.update(spans=[], failure_boundary=None, counts=[{'name': name, 'count': 1} for name in names])
        result = validate_cold_rebuild(value)[0]
        self.assertIsNone(result['reset_ns'])
        self.assertIsNone(result['engine_build_ns'])
        self.assertEqual(result['counts']['vm.engine_build'], 1)
        for change in ('missing', 'reused', 'cache-hit'):
            broken = deepcopy(value)
            counts = broken['host_stages']['transactions'][0]['counts']
            if change == 'missing': counts.pop()
            elif change == 'reused': counts.append({'name': 'vm.engine_reuse', 'count': 1})
            else: broken['transactions'][0]['receipt']['cache']['cache_hits'] = 1
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_cold_rebuild(broken)

    def test_condition_controls_are_optional_but_complete_and_unique_in_pilot(self):
        from test_e06_measurement_pilot import PilotReferenceTests
        fixture = PilotReferenceTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        from t6_scan import encoded, sha
        path = fixture.root / 'cold-count'
        (path / 'config').mkdir(parents=True)
        (path / 'config/selection.json').write_bytes(encoded({'comparison': 'cold-rebuild-count', 'plan': fixture.plan}))
        (path / 'checksums.json').write_bytes(encoded({'files': {}}))
        (path / 'prepare.json').write_bytes(encoded({'environment': fixture.environment}))
        fixture.reference['runs'].append({'comparison': 'cold-rebuild-count', 'path': str(path),
            'checksums_sha256': sha((path / 'checksums.json').read_bytes())})
        with patch('stage_experiment.collect', return_value=({'run_id': 'fixture', 'cost_measurement_policy': 'e06-v1'}, fixture.build, [])) as collect, \
             patch('e06_measurement_pilot.binding_from_run', return_value={}), \
             patch('e06_measurement_pilot.assess', return_value={'status': 'NOT_ADMITTED'}):
            fixture.verify()
            self.assertEqual(collect.call_count, 4)
        fixture.reference['runs'].append(deepcopy(fixture.reference['runs'][-1]))
        with self.assertRaises(ValueError): fixture.verify()


if __name__ == '__main__':
    unittest.main()
