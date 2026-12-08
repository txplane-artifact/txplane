import copy
import gzip
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e07_g7_lifecycle as lifecycle
from domain_oracle import canonical_receipt


class LifecycleOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures = json.loads(gzip.decompress((Path(__file__).parent /
            'fixtures/g7_lifecycle.json.gz').read_bytes()))

    def case(self, scenario):
        case = copy.deepcopy(self.fixtures[str(scenario)])
        return case['raw'], case['request']

    def reject(self, scenario, mutate):
        raw, request = self.case(scenario)
        mutate(raw)
        with self.assertRaises(ValueError):
            lifecycle.verify(raw, request)

    def test_thirteen_actual_lifecycle_sequences(self):
        for scenario in range(13):
            with self.subTest(scenario=scenario):
                raw, request = self.case(scenario)
                self.assertEqual(len(lifecycle.verify(raw, request)), 4)
                self.assertEqual(len(lifecycle.semantic_projection(raw, request)['states']), 4)

    def test_v2_declares_backend_and_coin_module_without_reinterpreting_v1(self):
        raw, request = self.case(0)
        request['memory_backend'] = 'host-mmu'
        with self.assertRaises(ValueError):
            lifecycle.verify(raw, request)
        request['schema'] = 'txplane.execution-lifecycle.request.v2'
        raw['schema'] = 'txplane.execution-lifecycle.sequence.v2'
        raw['memory_backend'] = raw['engine']['memory_backend'] = 'host-mmu'
        request['coin_module'] = {'path': 'coin.txar', 'sha256': 'ab' * 32}
        raw['coin_module_sha256'] = 'ab' * 32
        self.assertEqual(len(lifecycle.verify(raw, request)), 4)
        for field, value in [('memory_backend', 'software-mmu'), ('coin_module_sha256', 'cd' * 32)]:
            broken = copy.deepcopy(raw)
            broken[field] = value
            with self.assertRaises(ValueError):
                lifecycle.verify(broken, request)
        request['schema'] = 'txplane.execution-lifecycle.request.v99'
        with self.assertRaises(ValueError):
            lifecycle.verify(raw, request)

    def test_rollback_checks_ledger_bytes_catalog_allocator_and_fee(self):
        mutations = (
            lambda row: row['state']['objects'][0].__setitem__('version', 99),
            lambda row: row['state'].__setitem__('next_object_id', 99),
            lambda row: row['state']['gas'][0].__setitem__('balance', 0),
            lambda row: row.__setitem__('rollback_equal', False),
            lambda row: row['before']['objects'].pop(),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                self.reject(8, lambda raw: mutate(raw['transactions'][2]))

    def test_creator_identity_cannot_be_forged_with_a_matching_owner(self):
        def mutate(raw):
            raw['member_artifact_ids']['g7_lifecycle_b'] = 42
            for row in raw['transactions']:
                for state in (row.get('before'),row['state']):
                    if state:
                        for obj in state['objects']:
                            if obj['id'] > 70803:obj['owner']='Contract(42)'
        self.reject(0,mutate)

    def test_final_check_requires_the_same_frozen_guard(self):
        self.reject(10,lambda raw:raw.__setitem__('effect_guard_sha256','00'*32))

    def test_call_enter_denial_requires_same_guard_and_no_target_activation(self):
        from e07_g7_semantics import validate_activations
        self.reject(12, lambda raw: raw.__setitem__('call_guard_sha256', '00'*32))
        raw, request = self.case(12)
        job = dict(id='call-enter-deny', family='lifecycle', case=12, mode='T', probe='trace')
        validate_activations(raw, request, job)
        raw['transactions'][2]['execution_resources']['counts']['frame.activate'] = 3
        with self.assertRaises(ValueError): validate_activations(raw, request, job)

    def test_failure_frame_and_contract_handle_are_independent_after_bpa_rebuild(self):
        for scenario in (11, 12):
            raw, request = self.case(scenario)
            failure = canonical_receipt(raw['transactions'][2]['receipt'])['failure']
            self.assertNotEqual(failure['source_frame_id'], failure['source_contract_handle'])
            def altered(row):
                result = canonical_receipt(row)
                if result['transaction_id'] == 3:
                    result['failure']['source_contract_handle'] = result['failure']['source_frame_id']
                return result
            with self.subTest(scenario=scenario), patch.object(lifecycle, 'canonical_receipt', altered):
                with self.assertRaises(ValueError): lifecycle.verify(raw, request)

    def test_created_object_must_have_exact_uid_balance_version_and_creator(self):
        for field, value in (('owner','Account(42)'), ('version',1), ('type',7), ('data','00'*40)):
            def mutate(raw):
                row=raw['transactions'][1]
                created=row['receipt']['created_objects'][0]
                next(o for o in row['state']['objects'] if o['id']==created)[field]=value
            with self.subTest(field=field):
                self.reject(0, mutate)

    def test_public_error_semantics_are_checked_beyond_producer_receipt_consistency(self):
        # Simulate a self-consistent alternative canonical receipt. These checks
        # prove the independent semantic contract, not just duplicated JSON fields.
        for scenario in range(1,13):
            raw,request=self.case(scenario)
            def altered(row):
                result=canonical_receipt(row)
                if result['transaction_id']==3:
                    if scenario in (4,5):
                        result['trace']=['unrelated KernelFault a0=0x00000020']
                    elif scenario==2:
                        result['gas_consumed']-=1
                    else:
                        result['failure']['source_frame_id']=99
                return result
            with self.subTest(scenario=scenario), patch.object(lifecycle,'canonical_receipt',altered):
                with self.assertRaises(ValueError):
                    lifecycle.verify(raw,request)

    def test_fail_stop_cannot_be_relabelled_as_charged_or_success_as_uncharged(self):
        for scenario,ordinal in ((4,2),(0,1)):
            raw,request=self.case(scenario)
            def altered(row):
                result=canonical_receipt(row)
                if result['transaction_id']==ordinal+1:
                    result['fee']=None if scenario==0 else dict(object_id=90,gas_used=1,amount=1)
                return result
            with self.subTest(scenario=scenario), patch.object(lifecycle,'canonical_receipt',altered):
                with self.assertRaises(ValueError):lifecycle.verify(raw,request)

    def test_missing_recovery_and_wrong_input_or_return_are_rejected(self):
        for mutate in (lambda raw:raw['transactions'].pop(),
                       lambda raw:raw.__setitem__('kernel_sha256','00'*32),
                       lambda raw:raw['transactions'][1]['receipt'].__setitem__('returned_hex','00000000')):
            self.reject(0,mutate)


if __name__=='__main__':
    unittest.main()
