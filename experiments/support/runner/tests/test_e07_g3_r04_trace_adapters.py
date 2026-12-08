"""Current VM observation adapter tests; synthetic records are not measurements."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e07_g3_r04_admission as admission
from e07_g3_mixed_trace import HOST_ID, module_facts, reprice
from experiments.support.runner.tests.test_e07_g3_r04_admission import fee_fixture


def borrowed_fixture():
    words = (64, 1, 1, 7, 55)
    facts, ranges = [0] * 26, []
    facts[:5] = [1, 2, 11, 12, 0]

    def span(kind, address, data):
        ranges.append(dict(kind=kind, address=address, bytes_hex=data.hex()))

    def table(kind, offset, address, rows, stride, version):
        facts[offset:offset + 4] = [address, len(rows), stride, version]
        span(kind, address, b''.join(struct.pack('<' + 'I' * len(row), *row) for row in rows))

    facts[8:10] = [0x2000, 148]
    span('arguments_raw', 0x2000, bytes(120) + struct.pack('<7I', 3, 64, 1, 7, 55, 0, 11))
    table('argument_masks', 10, 0x3000, [(i * 24, 24) for i in range(5)], 8, 1)
    table('ancestors', 14, 0x4000, [(0, 1, 11, 0)], 16, 1)
    table('proposed_grants', 18, 0x5000,
          [(3, 100 + i, 200 + i, i, 3 if i == 4 else 1, 1,
            2 if i == 4 else 1, 2 if i == 4 else 1, 0x80000000 if i == 4 else 0x80000001)
           for i in range(5)], 36, 2)
    table('object_bodies', 22, 0x6000,
          [(i, 0x80000000 if i == 4 else 0x80000001, 0xf8000000 + i * 4096, 4 if i == 4 else 16)
           for i in range(5)], 16, 1)
    span('facts_descriptor', 0x1000, struct.pack('<26I', *facts))
    header = (4, 48, 1, 0, 2, 0xffffffff, 1031, 0x1000, 104, 0, 0, 0)
    call = dict(borrowed=dict(descriptor_hex=struct.pack('<12I', *header).hex(), ranges=ranges))
    pages = [dict(va=0xf8000 + i, view=3, generation=2, slot=0, object=0x04000001 + i,
                  perm=9) for i in range(5)]
    events = [dict(kind='MemoryPublished', transaction=1000, sequence=1, owner=0, pages=[]),
              dict(kind='MemoryPublished', transaction=1000, sequence=2, owner=None, pages=pages),
              dict(kind='UserToKernel', transaction=1000, sequence=6, call=1, view=3, generation=1),
              dict(kind='UserToKernel', transaction=1000, sequence=10, call=1, view=3, generation=2),
              dict(kind='MemoryPublished', transaction=1000, sequence=11, owner=1, pages=[])]
    execution = dict(receipt=dict(transaction=1000), observations=dict(vm=events, input=dict(
        contracts=[dict(name='e07_a', domain=1, id=11), dict(name='e07_b1', domain=2, id=12)],
        arguments=[dict(object=i) for i in range(5)],
        objects=[dict(id=101 + i, type=0x80000000 if i == 4 else 0x80000001, length=4 if i == 4 else 16)
                 for i in range(5)])))
    return call, execution, words


class TraceAdapterTests(unittest.TestCase):
    def fingerprint(self, receipt):
        execution = dict(receipt=receipt, before=dict(objects=[1], gas=1), after=dict(objects=[2], gas=2))
        rows = [{}, dict(executions=[dict(role='unit', execution=execution)])]
        request = dict(genesis={'unit': True}, vectors=[dict(recipe=dict(steps=[{'unit': True}]))])
        with patch.object(admission, 'transcript', return_value=(rows, request)):
            return admission.semantic_fingerprint(Path('/unit-only'))

    def test_fingerprint_excludes_only_known_observers_and_cache_timings(self):
        receipt = dict(status='Committed', gas=123, fee={'amount': 123}, trace=[
            'txplane-rv32', 'txplane-suite4-result-v1;returned=0c000000',
            'txplane-suite4-cache-v1;cache_hits=0;cache_misses=2;parse_ns=1;prelink_ns=2'])
        trace = deepcopy(receipt)
        trace['gas'] = 456
        trace['fee']['amount'] = 456
        trace['trace'][-1] = trace['trace'][-1].replace('parse_ns=1', 'parse_ns=10')
        trace['trace'] += [prefix + 'unit-only' for prefix in (
            'txplane-loaded-artifacts-v1;', 'txplane-workload-observation-v1;',
            'txplane-suite4-observation-v1;', 'txplane-suite4-entry-bindings-v1;')]
        self.assertEqual(self.fingerprint(receipt), self.fingerprint(trace))
        for altered in ('txplane-suite4-result-v1;returned=0d000000',
                        'unknown-diagnostic;value=1'):
            changed = deepcopy(trace)
            changed['trace'][1] = altered
            self.assertNotEqual(self.fingerprint(receipt), self.fingerprint(changed))
        changed = deepcopy(trace)
        changed['trace'][2] = changed['trace'][2].replace('cache_hits=0', 'cache_hits=1')
        self.assertNotEqual(self.fingerprint(receipt), self.fingerprint(changed))
        changed = deepcopy(trace)
        changed['status'] = 'Rejected(InvalidEffect)'
        self.assertNotEqual(self.fingerprint(receipt), self.fingerprint(changed))

    def test_ownerless_publication_keeps_authoritative_page_identity(self):
        call, execution, words = borrowed_fixture()
        self.assertEqual(module_facts(call, execution, words, 0, 10)['body_bytes'], 68)
        for field, value in (('object', 0x04000002), ('view', 4), ('generation', 3),
                             ('slot', 1), ('perm', 11), ('va', 0xf9000)):
            with self.subTest(field=field):
                changed = deepcopy(execution)
                changed['observations']['vm'][1]['pages'][0][field] = value
                with self.assertRaisesRegex(ValueError, 'object-plane mappings'):
                    module_facts(call, changed, words, 0, 10)

    def test_stale_or_post_call_mapping_cannot_authorize_borrowed_body(self):
        call, execution, words = borrowed_fixture()
        execution['observations']['vm'][1]['sequence'] = 12
        with self.assertRaisesRegex(ValueError, 'object-plane mappings'):
            module_facts(call, execution, words, 0, 10)
        call, execution, words = borrowed_fixture()
        execution['observations']['vm'].insert(2, dict(kind='MemoryPublished', transaction=1000,
                                                     sequence=3, owner=None, pages=[]))
        with self.assertRaisesRegex(ValueError, 'object-plane mappings'):
            module_facts(call, execution, words, 0, 10)

    def test_shifted_body_inside_correct_capacity_mapping_is_rejected(self):
        call, execution, words = borrowed_fixture()
        row = next(row for row in call['borrowed']['ranges'] if row['kind'] == 'object_bodies')
        data = bytearray.fromhex(row['bytes_hex'])
        struct.pack_into('<I', data, 8, 0xf8000004)
        row['bytes_hex'] = data.hex()
        with self.assertRaisesRegex(ValueError, 'object-plane mappings'):
            module_facts(call, execution, words, 0, 10)

    def test_dedicated_host_meter_without_generic_event_reconciles_all_gas(self):
        execution, request = fee_fixture()
        execution['observations']['vm'] = [event for event in execution['observations']['vm']
                                          if event.get('call') != HOST_ID]
        original = deepcopy(execution)
        result = reprice(execution, request, 1024, 4096, 1, 'host-reference')
        self.assertEqual(result['priced_gas'], execution['receipt']['gas'])
        self.assertFalse(result['mixed_host_precharge_gas_observed'])
        self.assertEqual(execution, original)
        for field, value in ((1, 84), (2, 1), (3, False)):
            changed = deepcopy(execution)
            changed['observations']['meters'][0]['hcalls'][0][field] = value
            with self.assertRaisesRegex(ValueError, 'charge/workload'):
                reprice(changed, request, 1024, 4096, 1, 'host-reference')
        with self.assertRaisesRegex(ValueError, 'independent Gas mismatch'):
            reprice(execution, request, 1024, 4095, 1, 'host-reference')


if __name__ == '__main__':
    unittest.main()
