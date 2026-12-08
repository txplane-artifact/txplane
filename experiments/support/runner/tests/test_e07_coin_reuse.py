"""Fault injection for composition/rollback acceptance, independent of Coin core."""
import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import json
from e07_coin_reuse import verify, verify_publication, verify_progress, ABORT_CODE


def sample(op=20):
    failure = None if op == 20 else dict(kind='UserPanic', error_code=ABORT_CODE,
                                        message_hex=b'split_join_reuse deliberate abort'.hex())
    return dict(operation=op, count=1, diagnostic=False, fallback_count=0,
                probe_compiled=dict(chain=False, vm=False, host_cost=False), transactions=[dict(
                    batch=0, rollback_equal=op != 20,
                    after=[dict(id=10000, type=0x434f0001, owner='account:42',
                                data_hex=(b'E7G4' + bytes(28) + (1000).to_bytes(8, 'little')).hex(),
                                version=1 if op == 20 else 0)],
                    receipt=dict(transaction_id=2, status='Committed' if op == 20 else 'Rejected',
                                 failure=failure, changed_objects=[10000] if op == 20 else [],
                                 created_objects=[], deleted_objects=[], events=[], events_hex=[],
                                 returned_hex='01000000' if op == 20 else ''))])


class ReuseOracleTests(unittest.TestCase):
    def test_success_and_deliberate_abort(self):
        for op in (20, 21, 22):
            self.assertEqual(len(verify(sample(op))), 1)

    def test_abort_then_recovery_requires_both_real_outcomes(self):
        raw = sample(21)
        raw['operation'] = 28
        success = sample(20)['transactions'][0]
        success.update(batch=1, rollback_equal=False)
        success['receipt'].update(transaction_id=3, changed_objects=[10128])
        success['after'][0].update(id=10128, data_hex=(b'E7G4' + (1).to_bytes(4, 'little') + bytes(24) + (1000).to_bytes(8, 'little')).hex())
        raw['transactions'].append(success)
        self.assertEqual([r['status'] for r in verify(raw)], ['Rejected', 'Committed'])
        for changed in (raw['transactions'][:1], raw['transactions'][1:], list(reversed(raw['transactions']))):
            invalid = copy.deepcopy(raw); invalid['transactions'] = changed
            with self.assertRaises(AssertionError): verify(invalid)
        invalid = copy.deepcopy(raw); invalid['transactions'][1]['receipt']['status'] = 'Rejected'
        with self.assertRaises(AssertionError): verify(invalid)

    def test_corrupt_success_is_rejected(self):
        changes = [lambda r: r['receipt']['created_objects'].append(10001),
                   lambda r: r['receipt']['changed_objects'].append(9002),
                   lambda r: r['after'][0].update(owner='contract:100'),
                   lambda r: r['after'][0].update(version=0),
                   lambda r: r['after'][0].update(data_hex='00' * 40),
                   lambda r: r['receipt'].update(returned_hex='00000000'),
                   lambda r: r['receipt']['events'].append({'leaked': True})]
        for change in changes:
            raw = sample();change(raw['transactions'][0])
            with self.assertRaises(AssertionError):verify(raw)

    def test_wrong_failure_and_partial_rollback_are_rejected(self):
        for op in (21, 22, 23, 24, 25, 26, 27):
            raw = sample(op)
            raw['transactions'][0]['receipt']['failure'].update(error_code=0x434f1003)
            with self.assertRaises(AssertionError):verify(raw)
        raw = sample(21);raw['transactions'][0]['rollback_equal'] = False
        with self.assertRaises(AssertionError):verify(raw)
        raw = sample(22);raw['transactions'][0]['after'].append(copy.deepcopy(raw['transactions'][0]['after'][0]))
        with self.assertRaises(AssertionError):verify(raw)

    def test_publication_must_follow_vm_and_never_happen_on_abort(self):
        raw = sample();raw['diagnostic'] = True
        stage = dict(transaction_id=2, error=None, spans=[
            dict(name='chain.vm_execute', start_ns=1, end_ns=10),
            dict(name='ledger.publish_business', start_ns=11, end_ns=12)])
        raw['diagnostic_stages'] = [stage]
        verify_publication(raw)
        stage['spans'][1]['start_ns'] = 9
        with self.assertRaises(AssertionError):verify_publication(raw)
        raw['operation'] = 21
        with self.assertRaises(AssertionError):verify_publication(raw)
        stage['spans'].pop();verify_publication(raw)
        stage['error'] = 'overflow'
        with self.assertRaises(AssertionError):verify_publication(raw)

    def test_early_permission_failure_cannot_pass_as_expected_rejection(self):
        raw = sample(23)
        work = dict(error=None, coin_kcalls=[dict(id=k, returned_calls=v) for k, v in
                    {0x434f0101: 5, 0x434f0104: 1, 0x434f0105: 1, 0x434f010a: 4}.items()],
                    coin_kcall_incomplete=True, hcall_handlers=[dict(id=0x85000001, calls=12)])
        def update():
            raw['transactions'][0]['receipt']['trace'] = [
                'txplane-workload-observation-v1;' + json.dumps(dict(host_work=work, function_invocations=dict(calls=[])))]
        update();verify_progress(raw, 'B')
        work['coin_kcalls'][0]['returned_calls'] = 4
        update()
        with self.assertRaises(AssertionError):verify_progress(raw, 'B')
        work['coin_kcalls'][0]['returned_calls'] = 5
        work['hcall_handlers'][0]['calls'] = 0
        update()
        with self.assertRaises(AssertionError):verify_progress(raw, 'B')

    def test_write_denial_before_first_join_has_no_join_counter(self):
        raw = sample(26)
        work = dict(error=None, coin_kcalls=[dict(id=k, returned_calls=v) for k, v in
                    {0x434f0101: 4, 0x434f0104: 1, 0x434f010a: 3}.items()],
                    coin_kcall_incomplete=False, hcall_handlers=[])
        raw['transactions'][0]['receipt']['trace'] = [
            'txplane-workload-observation-v1;' + json.dumps(dict(host_work=work, function_invocations=dict(calls=[])))]
        verify_progress(raw, 'A')


if __name__ == '__main__':
    unittest.main()
