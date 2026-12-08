"""Fresh ledgers reuse transaction 2; transport evidence must name its ledger session."""
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e06_transport import validate
from test_e06_transport import fixture


def fresh_sequence():
    value = fixture('direct-copy')
    value['fresh_session_ids'] = ['process:invoke:0', 'process:invoke:1']
    tx = value['transactions'][1]
    tx.update(lifecycle_phase='first-invoke', session_instance_id='process:invoke:0')
    value['transactions'].append({**tx, 'session_instance_id': 'process:invoke:1'})
    transport = value['e06_transport']
    transport['schema'] = 'txplane.e06-byte-transport.v2'
    transport['transactions'][0]['session_instance_id'] = 'process:invoke:0'
    transport['transactions'].append({**transport['transactions'][0],
                                      'session_instance_id': 'process:invoke:1'})
    return value


class FreshTransportIdentity(unittest.TestCase):
    def test_empty_minimal_paths_are_rejected_before_transport_capture(self):
        from stage_experiment import check_transport_selection
        for name in ('minimal', 'returns-0'):
            cell = {'id': name, 'module': 'bench', 'function': 'minimal',
                    'payload_hex': '', 'security': None}
            with self.subTest(cell=name):
                with self.assertRaisesRegex(ValueError, 'no copied receiver'):
                    check_transport_selection({'cells': [cell]}, {}, 'direct-copy')
                # Empty path and zero-return coverage still belong to the
                # ordinary probe/cold matrix; only the no-op copy pair is invalid.
                for mode in ('reference-aa', 'probe-count', 'probe-trace', 'cold-rebuild'):
                    check_transport_selection({'cells': [cell]}, {}, mode)
                check_transport_selection({'cells': [cell, {'id': 'compute-1000',
                    'module': 'bench', 'function': 'compute', 'payload_hex': 'e803000007000000'}]},
                    {}, 'direct-copy')

    def test_reused_ledger_transaction_ids_need_distinct_observed_sessions(self):
        result = validate(fresh_sequence())
        self.assertTrue(result['actual_receiver_consumed'])
        self.assertEqual([r['transaction_id'] for r in result['transactions']], [2, 2])

    def test_rejects_missing_swapped_repeated_or_foreign_session_records(self):
        for kind in ('missing', 'swapped', 'repeated', 'foreign', 'transaction', 'legacy'):
            with self.subTest(kind=kind):
                value = fresh_sequence()
                rows = value['e06_transport']['transactions']
                if kind == 'missing': rows[0].pop('session_instance_id')
                if kind == 'swapped': rows.reverse()
                if kind == 'repeated': rows[1]['session_instance_id'] = rows[0]['session_instance_id']
                if kind == 'foreign': rows[0]['session_instance_id'] = 'another-process:invoke:0'
                if kind == 'transaction': rows[0]['transaction_id'] = 3
                if kind == 'legacy': value['e06_transport']['schema'] = 'txplane.e06-byte-transport.v1'
                with self.assertRaises(ValueError): validate(value)

    def test_rejects_duplicate_or_mislabelled_fresh_sessions_in_receipts(self):
        for kind in ('duplicate', 'order', 'lifecycle', 'missing'):
            with self.subTest(kind=kind):
                value = fresh_sequence()
                if kind == 'duplicate':
                    value['fresh_session_ids'][1] = value['fresh_session_ids'][0]
                    value['transactions'][2]['session_instance_id'] = value['fresh_session_ids'][0]
                    value['e06_transport']['transactions'][1]['session_instance_id'] = value['fresh_session_ids'][0]
                if kind == 'order': value['fresh_session_ids'].reverse()
                if kind == 'lifecycle': value['transactions'][1]['lifecycle_phase'] = 'materials-reused-new-session'
                if kind == 'missing': value['transactions'][1].pop('session_instance_id')
                with self.assertRaises(ValueError): validate(value)

    def test_ordinary_ledger_cannot_relabel_duplicate_transactions_as_fresh(self):
        value = fixture('direct-copy')
        value['transactions'].append(copy.deepcopy(value['transactions'][1]))
        value['e06_transport']['transactions'] *= 2
        with self.assertRaises(ValueError): validate(value)
        value['e06_transport']['schema'] = 'txplane.e06-byte-transport.v2'
        with self.assertRaises(ValueError): validate(value)
