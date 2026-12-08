"""Counter oracle rejects reset state, forged callers, read writes and wrong fee payers.

Run: python3 -B -m unittest discover -s experiments/support/runner/tests -p test_counter_workloads.py
Synthetic evidence tests rejection logic; actual Guest execution is checked by quick-perf.
"""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import counter_workloads as counter
from workload_protocol import comparable, kind, request_for
from t6_experiment import workload_kind


class CounterTests(unittest.TestCase):
    def setUp(self):
        self.plan = counter.plan({"warmup": 0, "repetitions": 1, "seeds": [0]})

    def sequence(self, cell, diagnostic):
        objects = [counter.object_record(cell['initial_value'])]
        gas = counter.initial_gas()
        bindings = [[100, 1, 101]]
        sequence = {'workload_id': 'counter', 'counter_model': counter.MODEL, 'diagnostic': diagnostic,
                    'type_binding': dict(defining_artifact=100,local_type_id=7,deployed_type_id=0x80000000,create_set=[0x80000000]),
                    'member_artifact_ids': {'shared_counter': 100}, 'activation': {},
                    'objects_genesis': [counter.object_record(cell['initial_value'], owner='Account')],
                    'gas_accounts_genesis': deepcopy(gas), 'bindings_genesis': [],
                    'objects_before': deepcopy(objects), 'gas_accounts_before': deepcopy(gas),
                    'bindings_before': bindings,
                    'transactions': [{'role': 'deploy', 'caller': 42, 'gas_payer': None,
                                      'receipt': {'raw_status': 'Committed'}, 'fee_settlement': None}]}
        for index in range(8):
            actor = index % 2
            row = {'role': 'measure', 'module': 'shared_counter', 'function': cell['function'],
                   'entry_id': 0 if cell['function'] == 'increment' else 1, 'imports': [],
                   'resource_limit': 5_000_000, 'payload_hex': struct.pack('<I', index).hex(),
                   'caller': 42 + actor, 'gas_payer': 90 - actor,
                   'transaction_hex': counter.transaction_bytes(cell, index).hex()}
            for key, value in [('objects', objects), ('gas_accounts', gas), ('bindings', bindings)]:
                row[key + '_before'] = deepcopy(value) if diagnostic else None
            increment = cell['function'] == 'increment'
            value = index + 1 if increment else 7
            objects = [counter.object_record(value, index + 1 if increment else 0)]
            row['receipt'] = {'status': 'Committed', 'raw_status': 'Committed', 'transaction_id': index + 2,
                'failure': None, 'cross_domain_calls': 0, 'native_instructions': 900,
                'changed_objects': [101] if increment else [], 'created_objects': [], 'deleted_objects': [],
                'returned_hex': struct.pack('<I', value).hex(), 'gas_consumed': 100 + index,
                'events': [{'frame_id': 0, 'contract_handle': 0, 'event_type': 1 if increment else 2,
                    'topics_hex': b'shared-counter-v1'.hex(),
                    'payload_hex': struct.pack('<IQ', index, value).hex()}]}
            row['fee_settlement'] = {'gas_object_id': 90 - actor, 'gas_used': 100 + index, 'fee_amount': 100 + index}
            gas[actor]['balance'] -= 100 + index
            gas[actor]['version'] += 1
            for key, data in [('objects', objects), ('gas_accounts', gas), ('bindings', bindings)]:
                row[key + '_after'] = deepcopy(data) if diagnostic else None
            sequence['transactions'].append(row)
        sequence.update(objects_after=objects, gas_accounts_after=gas, bindings_after=bindings)
        return sequence

    def test_two_cases_and_requests_use_binding_without_sender_object_inputs(self):
        self.assertEqual(kind(self.plan), 'counter')
        self.assertEqual(workload_kind(self.plan), 'counter')
        self.assertEqual([c['id'] for c in self.plan['cells']], ['shared-counter-increment', 'shared-counter-read'])
        manifest = {'entries': {c['id']: {'entry_id': i} for i, c in enumerate(self.plan['cells'])},
                    'files': {name: {'sha256': '0' * 64} for name in ('kernel.elf', 'artifacts/shared_counter.bpa')}}
        with patch('workload_protocol.read', return_value=manifest):
            for cell in self.plan['cells']:
                request = request_for(Path('/bundle'), self.plan, cell,
                    {'cell_id': cell['id'], 'seed': 0, 'repetition': 0, 'diagnostic': False}, 'test')
                self.assertEqual((request['workload'], request['genesis'], request['object_count'], request['object_bytes']),
                                 ('counter', 'shared-counter', 1, 16))
                self.assertEqual(len(request['steps']), 8)
                self.assertTrue(all(s['access'] is None for s in request['steps']))
                self.assertEqual([s['payload_hex'] for s in request['steps']],
                                 [struct.pack('<I', i).hex() for i in range(8)])

    def test_both_modes_have_independent_matching_endpoints_and_receipts(self):
        for cell in self.plan['cells']:
            timed, trace = (self.sequence(cell, diagnostic) for diagnostic in (False, True))
            self.assertEqual(counter.verify(cell, timed), [])
            self.assertEqual(counter.verify(cell, trace), [])
            self.assertEqual(comparable(timed), comparable(trace))

    def test_counter_requires_current_model_and_published_type_binding(self):
        cell = self.plan["cells"][0]
        for diagnostic in (False, True):
            with self.subTest(diagnostic=diagnostic):
                seq = self.sequence(cell, diagnostic)
                seq["counter_model"] = "shared-bound-counter-v1"
                with self.assertRaisesRegex(ValueError, "counter receipt requires"):
                    counter.verify(cell, seq)
                seq["counter_model"] = counter.MODEL
                del seq["type_binding"]
                with self.assertRaisesRegex(ValueError, "counter type binding"):
                    counter.verify(cell, seq)

    def test_current_wire_version_is_exact_and_downgrades_are_rejected(self):
        for cell in self.plan['cells']:
            for diagnostic in (False, True):
                value = self.sequence(cell, diagnostic)
                for row in value['transactions'][1:]:
                    self.assertEqual(bytes.fromhex(row['transaction_hex'])[:6], b'TXPL\x00\x08')
                self.assertEqual(counter.verify(cell, value), [])
                raw = bytes.fromhex(value['transactions'][1]['transaction_hex'])
                corruptions = [raw[:4] + struct.pack('>H', version) + raw[6:]
                               for version in (0, 6, 7, 9, 65535)]
                corruptions += [raw[:-1], raw + b'\x00']
                for altered in corruptions:
                    wrong = deepcopy(value)
                    wrong['transactions'][1]['transaction_hex'] = altered.hex()
                    with self.subTest(case=cell['id'], diagnostic=diagnostic, wire=altered.hex()):
                        with self.assertRaisesRegex(ValueError, 'counter transaction bytes'):
                            counter.verify(cell, wrong)

    def test_receipt_authority_and_state_corruption_is_rejected_in_both_modes(self):
        mutations = [
            lambda v: v['transactions'][2].update(caller=42),
            lambda v: v['transactions'][2].update(gas_payer=90),
            lambda v: v['transactions'][2].update(transaction_hex=v['transactions'][1]['transaction_hex']),
            lambda v: v['transactions'][2].update(imports=[{'id': 101, 'version': 0, 'access': 'Write'}]),
            lambda v: v['transactions'][2]['receipt'].update(returned_hex='00000000'),
            lambda v: v['transactions'][2]['receipt'].update(events=[]),
            lambda v: v['transactions'][2]['fee_settlement'].update(gas_object_id=90),
            lambda v: v['objects_after'][0].update(version=99),
            lambda v: v['objects_after'][0].update(owner={'kind': 'Account', 'id': 43}),
            lambda v: v.update(bindings_after=[]),
            lambda v: v['gas_accounts_after'][1].update(balance=2**64-1),
            lambda v: v['transactions'].pop(),
        ]
        for cell in self.plan['cells']:
            for diagnostic in (False, True):
                for mutation in mutations:
                    with self.subTest(cell=cell['id'], diagnostic=diagnostic, mutation=mutations.index(mutation)):
                        value = self.sequence(cell, diagnostic)
                        mutation(value)
                        with self.assertRaises((ValueError, KeyError)):
                            counter.verify(cell, value)

    def test_increment_cannot_reset_and_reads_cannot_write(self):
        increment, read = self.plan['cells']
        value = self.sequence(increment, True)
        value['transactions'][2]['objects_before'] = [counter.object_record(0)]
        with self.assertRaises(ValueError):
            counter.verify(increment, value)
        for diagnostic in (False, True):
            value = self.sequence(read, diagnostic)
            value['transactions'][2]['receipt']['changed_objects'] = [101]
            with self.assertRaises(ValueError):
                counter.verify(read, value)

    def test_artifact_must_declare_real_domain_binding(self):
        cell = self.plan['cells'][0]
        metadata = {'entries': [{'name': 'increment', 'entry_id': 0, 'rva_symbol': '__txplane_domain_entry',
                     'parameters': ['u32'], 'returns': ['u32'], 'object_slots': [dict(counter.SLOT)]}],
                    'creatable_object_types': [7], 'bound_objects': [{'object_id': 101, 'bound_state_key': 1, 'access': 'write_delete'}]}
        counter.entry_metadata(metadata, cell)
        with self.assertRaisesRegex(ValueError, "declare its state type"):
            counter.entry_metadata({**metadata, 'creatable_object_types': []}, cell)
        metadata['entries'][0]['object_slots'][0]['source'] = 'sender_provided'
        with self.assertRaises(ValueError):
            counter.entry_metadata(metadata, cell)


if __name__ == '__main__':
    unittest.main()
