import copy
import unittest
from e06_transport import FIELDS, validate, comparable_receipt


def fixture(mode='ipc-copy'):
    row = dict.fromkeys(FIELDS, 0)
    row.update(transaction_id=2, installations=1, source_bytes=4096,
               intermediate_bytes=4096, receiver_reads=4, peak_live_bytes=8192)
    if mode == 'direct-copy': row['intermediate_bytes'] = 0
    if mode == 'reference': row.update(dict.fromkeys(FIELDS, 0))
    return {'execution_request': {'configuration': {'e06_transport':mode}},
            'transactions':[{'role':'deploy','receipt':{'transaction_id':1}},
                            {'role':'measure','receipt':{'transaction_id':2}}],
            'e06_transport': {'schema':'txplane.e06-byte-transport.v1', 'mode':mode,
                              'budget_bytes':16*1024*1024,'transactions':[row]}}


class Transport(unittest.TestCase):
    def test_entry_boundary_requires_zero_receiver_and_real_denial(self):
        from test_ipc_evidence import entry_fixture
        _, seq, _ = entry_fixture()
        value = fixture()
        value['cell_id'] = 'ipc-entry-reject'
        value['transactions'][1] = seq['transactions'][1]
        value['transactions'][1]['role'] = 'measure'
        value['transactions'][1]['receipt']['transaction_id'] = 2
        counters = value['e06_transport']['transactions'][0]
        counters.update(dict.fromkeys(FIELDS, 0))
        self.assertFalse(validate(value)['actual_receiver_consumed'])
        counters.update(installations=1, source_bytes=4096, intermediate_bytes=4096, peak_live_bytes=8192)
        with self.assertRaises(ValueError): validate(value)
        counters.update(dict.fromkeys(FIELDS, 0))
        value['transactions'][1]['receipt']['cross_domain_calls'] = 0
        with self.assertRaises(ValueError): validate(value)

    def test_ipc_failure_requires_its_own_receiver_reads_and_writes(self):
        value = fixture()
        value['cell_id'] = 'ipc-write-reject'
        value['transactions'][1].update(function='ipc_forward', payload_hex='02000000')
        with self.assertRaises(ValueError):
            validate(value)
        value['e06_transport']['transactions'][0]['receiver_writes'] = 4
        validate(value)
        value['e06_transport']['transactions'][0]['receiver_reads'] = 0
        with self.assertRaises(ValueError):
            validate(value)

    def test_only_host_durations_are_normalized(self):
        def receipt(ns, hits=0):
            s=f'txplane-suite4-cache-v1;cache_hits={hits};cache_misses=2;parse_ns={ns};prelink_ns={ns+1}'
            return {'trace':[s], 'canonical_receipt_hex':(b'RCPT'+len(s).to_bytes(4,'big')+s.encode()+b'effects-gas').hex()}
        self.assertEqual(comparable_receipt(receipt(10)),comparable_receipt(receipt(1000)))
        self.assertNotEqual(comparable_receipt(receipt(10)),comparable_receipt(receipt(10,1)))
        broken=receipt(10); broken['canonical_receipt_hex']='00'
        with self.assertRaises(ValueError): comparable_receipt(broken)
        broken=receipt(10); broken['trace']*=2
        with self.assertRaises(ValueError): comparable_receipt(broken)

    def test_modes(self):
        for mode in ('reference','direct-copy','ipc-copy'):
            self.assertEqual(validate(fixture(mode))['actual_receiver_consumed'], mode != 'reference')

    def test_direct_copy_does_not_claim_object_transport_and_oog_must_discard(self):
        value = fixture('direct-copy')
        value['cell_id'] = 'ipc-oog'
        value['transactions'][1].update(function='ipc_forward', payload_hex='03000000')
        validate(value)  # DIRECT-COPY covers KCALL bytes, not IPC object writes.
        value = fixture('ipc-copy')
        value['cell_id'] = 'ipc-oog'
        value['transactions'][1].update(function='ipc_forward', payload_hex='03000000')
        value['e06_transport']['transactions'][0]['receiver_writes'] = 4096
        with self.assertRaises(ValueError): validate(value)
        value['e06_transport']['transactions'][0]['discarded_bytes'] = 4096
        validate(value)

    def test_noop_is_not_claimed_as_transport_coverage(self):
        value=fixture()
        value['e06_transport']['transactions'][0].update(dict.fromkeys(FIELDS,0))
        self.assertFalse(validate(value)['actual_receiver_consumed'])

    def test_bad_records_fail_closed(self):
        for field,value in [('transaction_id',3),('intermediate_bytes',0),('source_bytes',0),
                            ('receiver_reads',True),('peak_live_bytes',64*1024*1024),
                            ('writeback_bytes',4097)]:
            with self.subTest(field=field):
                data=fixture(); data['e06_transport']['transactions'][0][field]=value
                with self.assertRaises(ValueError): validate(data)
        for rows in ([],fixture()['e06_transport']['transactions']*2):
            data=fixture(); data['e06_transport']['transactions']=rows
            with self.assertRaises(ValueError): validate(data)

    def test_reference_cannot_hide_copies(self):
        data=fixture('reference'); data['e06_transport']['transactions'][0]['receiver_reads']=1
        with self.assertRaises(ValueError): validate(data)

    def test_writeback_and_discard_accounting(self):
        data=fixture(); row=data['e06_transport']['transactions'][0]
        row.update(receiver_writes=4, writeback_bytes=4096)
        validate(data)
        row.update(discarded_bytes=1)
        with self.assertRaises(ValueError): validate(data)
