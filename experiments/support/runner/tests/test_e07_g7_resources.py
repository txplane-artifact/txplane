import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e07_g7_resources import verify_resource_sequence


class ResourceReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((Path(__file__).parent / 'fixtures/g7_resource_traces.json').read_text())

    def raw(self, mode):
        return copy.deepcopy(self.fixture[mode]['raw'])

    def reject(self, mode, mutate):
        raw = self.raw(mode)
        mutate(raw)
        with self.assertRaises(ValueError):
            verify_resource_sequence(raw, mode, 'trace')

    def test_actual_four_path_traces_and_final_destruction(self):
        for mode in 'TFPH':
            result = verify_resource_sequence(self.raw(mode), mode, 'trace')
            self.assertTrue(result['lifecycle_replayed'])
            self.assertFalse(result['heap_bytes_verified'] or result['performance_qualified'])

    def test_rejects_counter_peak_inventory_and_truncation_tampering(self):
        mutations = [
            lambda p: p['counts'].__setitem__('user.construct', 99),
            lambda p: p['peak'].__setitem__('active_user_instances', 2),
            lambda p: p['live_resources'].clear(),
            lambda p: p.__setitem__('dropped_events', 1),
            lambda p: p['events'].pop(),
            lambda p: p['views'].__setitem__('999', [0, 2]),
        ]
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                self.reject('H', lambda raw: mutate(raw['transactions'][0]['execution_resources']))

    def test_rejects_ancestor_instance_reuse_and_wrong_view_generation(self):
        def ancestor(raw):
            events = raw['transactions'][0]['execution_resources']['events']
            activations = [e for e in events if e['operation'] == 'activate']
            activations[1]['id'] = activations[0]['id']
        self.reject('F', ancestor)
        def epoch(raw):
            events = raw['transactions'][0]['execution_resources']['events']
            next(e for e in events if e['operation'] == 'bind')['value'] += 1
        self.reject('H', epoch)

    def test_rejects_false_pool_miss_even_if_counts_are_adjusted(self):
        def mutate(raw):
            p = raw['transactions'][1]['execution_resources']
            next(e for e in p['events'] if e['operation'] == 'checkout_idle')['operation'] = 'miss'
            p['counts']['pool.checkout_idle'] -= 1
            p['counts']['pool.miss'] = 1
        self.reject('P', mutate)

    def test_rejects_failure_publication_and_another_h_executor(self):
        def finalization(raw):
            events = raw['transactions'][1]['execution_resources']['events']
            next(e for e in events if e['operation'] == 'finalize')['value'] = 1
        self.reject('P', finalization)
        def executor(raw):
            events = raw['transactions'][0]['execution_resources']['events']
            e = next(e for e in events if e['operation'] == 'context_executor')
            e['id'] = e['value']
        self.reject('H', executor)

    def test_rejects_lost_factory_destruction_and_cross_transaction_discontinuity(self):
        self.reject('H', lambda raw: raw['resources_after_factory_drop']['events'].pop())
        self.reject('P', lambda raw: raw['transactions'][1]['execution_resources']['initial_resources'].clear())

    def test_probe_modes_cannot_be_relabelled(self):
        for probe in ('off', 'count'):
            with self.assertRaises(ValueError):
                verify_resource_sequence(self.raw('H'), 'H', probe)


if __name__ == '__main__':
    unittest.main()
