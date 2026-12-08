"""Current R06 contracts using local unit inputs, without campaign dependencies."""
from collections import Counter
from contextlib import ExitStack, nullcontext
from copy import deepcopy
from pathlib import Path
import sys
import json
import re
import tempfile
import unittest
import zlib
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_r06_contract import grant_calls, grant_capacity, public_capacity
from e07_g7_contract import plan, verify_schedule
from g7_capacity import cases
from e07_g7_semantics import validate_activations
from e07_g5_current import sampling_jobs
from e07_g6_closeout import calibration_jobs
from fixtures_g6 import compiler_ir, correctness_bundle


class CurrentContractTests(unittest.TestCase):
    def test_required_native_methods_are_exact_unique_successes(self):
        from e07_g2_isolated_conformance import conformance_output
        from e07_g5_current import lineage_output
        from e07_g6_closeout import native_output
        cases = [
            (lambda log: conformance_output(log, 'plain', 'copy', 'off'), 465, (
                'g2_entry_rejects_projection_before_transport_mutation',
                'g2_transport_actual_backing_and_latest_return', 'g2_invalid_transport_is_atomic',
                'g2_transport_never_grants_ro_or_stale_view_write_authority', 'g2_copy_does_not_pollute_shared_source')),
            (lambda log: conformance_output(log, 'cow', 'cow', 'count'), 465, (
                'g2_entry_rejects_projection_before_transport_mutation',
                'g2_transport_actual_backing_and_latest_return', 'g2_invalid_transport_is_atomic',
                'g2_transport_never_grants_ro_or_stale_view_write_authority',
                'g2_cow_unique_reuses_and_real_owner_splits', 'g2_cow_first_write_metadata_is_probe_only',
                'g2_cow_probe_counts_first_write_per_owner_and_rearm')),
            (lineage_output, 5, (
                'real_old_lineage_passes_policy_validation', 'later_same_contract_frame_cannot_replace_old_update_or_event',
                'policy_cannot_finalize_before_later_b_returns',
                'fixed_scope_cannot_authorize_a_parent_effect_from_a_child_binding',
                'fixed_scope_requires_the_complete_returned_star')),
            (native_output, 1, ('g6_compiled_policy_alternation_clear_tamper_and_unpublished_material',)),
        ]
        for verify, count, names in cases:
            summary = f'\ntest result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n'
            rows = ['test fixture::' + name + ' ... ok\n' for name in names]
            valid = ''.join(rows) + summary
            verify(valid)
            for name, row in zip(names, rows):
                for bad in (valid.replace(name, 'retired_' + name), valid.replace(name, name + '_extra'),
                            valid.replace(row, ''), valid.replace(row, row + row),
                            valid.replace(row, row.replace(' ... ok', ' ... FAILED')),
                            valid.replace(row, row.replace(' ... ok', ' ... ignored'))):
                    with self.subTest(name=name, bad=bad), self.assertRaises(ValueError):
                        verify(bad)

    def test_g5_samples_only_the_requested_profile(self):
        from e07_r06 import run_g5
        batch = Path('fixture')
        for profile in ('paper', 'quick'):
            with self.subTest(profile=profile), ExitStack() as stack:
                for action in ('prepare', 'execute', 'probes'):
                    stack.enter_context(patch('e07_g5_current.' + action))
                stack.enter_context(patch('e07_g5_current_calibration.prepare'))
                controls = stack.enter_context(patch('e07_g5_current_calibration.execute'))
                sample = stack.enter_context(patch('e07_g5_current.sample'))
                result = run_g5(batch, profile, 'all', 'strict-input', None)
                controls.assert_called_once_with(batch, profile)
                if profile == 'paper':
                    sample.assert_called_once_with(batch, 'paper', admission='strict-input')
                    self.assertNotIn('quick', result)
                    self.assertEqual(len(sampling_jobs(profile)), 100)
                else:
                    sample.assert_called_once_with(batch, 'quick')
                    self.assertEqual(len(sampling_jobs(profile)), 10)

    def test_g7_executes_one_matrix_and_keeps_formal_admission(self):
        import e07_r06 as r06
        out = Path('fixture')
        for profile in ('paper', 'quick'):
            with self.subTest(profile=profile), ExitStack() as stack:
                stack.enter_context(patch.object(r06, 'exclusive', return_value=nullcontext()))
                for module, actions in [('semantics', ('prepare','execute','verify')), ('isolation', ('execute','verify')),
                                        ('current_calibration', ('prepare','execute'))]:
                    for action in actions:
                        stack.enter_context(patch('e07_g7_'+module+'.'+action))
                build = stack.enter_context(patch('e07_g7_experiment.build'))
                prepare = stack.enter_context(patch('e07_g7_experiment.prepare'))
                execute = stack.enter_context(patch('e07_g7_experiment.execute'))
                stack.enter_context(patch('e07_g7_experiment.collect', return_value=dict(status='PASS', performance_accepted=True)))
                admit = stack.enter_context(patch('e07_g7_r06_admission.prepare', return_value={'status':'PASS'}))
                result = r06.run_g7(out, profile, 'all', out/'strict')
                where = out/('measurement' if profile == 'paper' else 'batch')
                execute.assert_called_once_with(r06.ROOT, where)
                self.assertEqual(prepare.call_args.args, (r06.ROOT, where, profile))
                self.assertEqual(prepare.call_count, 1)
                self.assertTrue({'semantics','isolation','calibration'} <= result.keys())
                if profile == 'paper':
                    build.assert_called_once_with(r06.ROOT, out/'batch/build')
                    self.assertEqual(prepare.call_args.kwargs['existing_build'], out/'batch/build')
                    self.assertEqual(set(admit.call_args.kwargs), {'build','semantics','isolation','calibration','strict'})
                    self.assertNotIn('quick', result)
                    self.assertEqual(len(plan(profile)['jobs']), 480)
                else:
                    admit.assert_not_called()
                    self.assertEqual(len(plan(profile)['jobs']), 40)

    def test_g7_public_scope_matches_the_sampling_plan_and_both_protocol_locks(self):
        from public_protocol import freeze
        from e07_r06_contract import NAV_LOCK
        root = Path(__file__).resolve().parents[4]
        folder = root/'experiments/e07-conditional-sharing/cases/execution-organization'
        for lock in (root/NAV_LOCK, folder/'design-source.json'):
            freeze(root, json.loads(lock.read_text()))
        scope = json.loads((folder/'measurement-scope-v2.json').read_text())
        formal = plan('paper')
        self.assertEqual(scope['modes'], list(formal['modes']))
        self.assertEqual(scope['sampling'], dict(scenes=len(formal['scenes']),
            blocks=formal['sampling']['blocks'], steady_transactions_per_sequence=formal['sampling']['steady']))

    def test_public_plans_use_current_variants(self):
        from e07_experiment import plan as cleanup
        from e07_g7_current_calibration import jobs
        for profile in ('quick', 'paper'):
            g1 = cleanup(profile)
            self.assertNotIn('baseline_ref', g1)
            self.assertEqual({j['group'] for j in g1['jobs']},
                             {'ablation','diagnostic','reset-negative','gate-calibration'})
            self.assertEqual({j['variant'] for j in jobs(profile)}, {'clean','dirty-off'})

    def test_g7_current_object_capacity_and_process_identity_cannot_be_downgraded(self):
        from e07_g7_oracle import verify_type_capacity
        for size in (256,4096,65536):
            capacity=max(4096,size)
            raw=dict(schema='txplane.execution-organization.sequence.v2',process_instance_id='123:456',
                object_type_rule=dict(object_type_id=7,layout_ref=9,max_logical_length=capacity,capacity_length=capacity))
            verify_type_capacity(raw,dict(size=size),required=True)
            for field,value in (('capacity_length',capacity*2),('max_logical_length',1),('layout_ref',8)):
                bad=deepcopy(raw);bad['object_type_rule'][field]=value
                with self.subTest(size=size,field=field),self.assertRaisesRegex(ValueError,'type capacity'):
                    verify_type_capacity(bad,dict(size=size),required=True)
            bad=deepcopy(raw);bad['schema']='txplane.execution-organization.sequence.v1'
            with self.assertRaisesRegex(ValueError,'evidence missing'):
                verify_type_capacity(bad,dict(size=size),required=True)
            bad=deepcopy(raw);del bad['process_instance_id']
            with self.assertRaisesRegex(ValueError,'process instance'):
                verify_type_capacity(bad,dict(size=size),required=True)

    def test_grant_limit_remains_independent_of_frame_limit(self):
        cap=public_capacity();limit=grant_capacity(cap)
        rows=dict(cases())
        self.assertEqual(rows['grant-limit']['grant_boundary'],limit)
        self.assertEqual(rows['grant-limit']['calls'],grant_calls(limit))
        self.assertEqual(rows['scale-64']['calls'],64)
        self.assertIn('grant-'+str(limit-1),rows)
        self.assertIn('grant-'+str(limit),rows)
        self.assertLess(grant_calls(limit+1),cap['frames'])
        with self.assertRaises(ValueError):grant_capacity(dict(cap,grants=1024))
        with self.assertRaises(ValueError):grant_capacity(dict(cap,grants=255))
        bad=plan('paper');bad['controls']['public_capacity']=dict(cap,grants=512 if limit!=512 else 256)
        with self.assertRaises(ValueError):verify_schedule(bad)

    def test_overflow_must_fail_before_extra_user_activation(self):
        limit=public_capacity()['grants'];calls=grant_calls(limit)
        req=dict(scenario='grant-limit',calls=calls,grant_boundary=limit)
        job=dict(id='grant-limit-T-count',probe='count',family='organization')
        raw=dict(transactions=[dict(role='failure',execution_resources={'counts':{'frame.activate':calls+1}})])
        validate_activations(raw,req,job)
        bad=deepcopy(raw);bad['transactions'][0]['execution_resources']['counts']['frame.activate']+=1
        with self.assertRaises(ValueError):validate_activations(bad,req,job)

    def test_g5_preserves_actual_nd_and_balanced_pairs(self):
        rows=sampling_jobs('paper')
        self.assertEqual(sum(r['steady'] for r in rows),10000)
        self.assertEqual({(r['scene']['N'],r['scene']['D']) for r in rows},{(1,2),(8,2),(64,2),(3,2),(3,4)})
        self.assertEqual(set(Counter((r['block'],r['scene']['slug']) for r in rows).values()),{2})

    def test_g5_final_denial_skips_commit_snapshot_but_checks_effects_and_fee(self):
        import e07_g5_p3_oracle as oracle
        # Repository-contained bytes exercise the shared DENY logic only;
        # their old wire encoding does not qualify a current native experiment.
        fixture=json.loads((Path(__file__).parent/'fixtures/e07_g5_p3_Depth2-N3-D2.json').read_text())
        data=json.loads(zlib.decompress(bytes.fromhex(fixture['rows']['deny']['json_zlib_hex'])))
        def check(value):
            return oracle.verify_row(value['sequence'],value['row'],value['step'],
                fixture['symbols'],fixture['budget'],'retain','deny','unit rejection check',historical=True)
        with patch.object(oracle,'grant_snapshot',side_effect=AssertionError('DENY decoded commit snapshot')):
            result=check(data)
            self.assertFalse(result['whole_business_commit'])
            self.assertTrue(result['gas_object_advanced'])
            bad=deepcopy(data);bad['row']['objects_after'][0]['version']+=1
            with self.assertRaisesRegex(ValueError,'leaked business effects'):check(bad)
            bad=deepcopy(data);bad['row']['fee_settlement']['fee_amount']-=1
            with self.assertRaisesRegex(ValueError,'Gas/Fee'):check(bad)

    def test_g6_calibration_balances_same_source_reuse_controls(self):
        rows=calibration_jobs('paper')
        self.assertEqual(len(rows),20)
        self.assertEqual(sum(r['steady'] for r in rows),2000)
        self.assertEqual(set(Counter((r['group'],r['block']) for r in rows).values()),{2})
        self.assertEqual({r['group'] for r in rows},{'clean-reuse'})
        self.assertEqual(Counter(r['arm'] for r in rows[::2]),{'clean':5,'reuse-off':5})

    def test_current_g5_clean_control_keeps_full_population(self):
        from e07_g5_current_calibration import jobs as g5
        self.assertEqual(len(g5('paper')),60)
        self.assertEqual(set(Counter((j['group'],j['block'],j['workload']) for j in g5('paper')).values()),{2})

    def test_g6_compiler_evidence_rejects_removed_body_and_counter_leak(self):
        from e07_g6_closeout import isolation
        for variant in ('bypass-off','reuse-off','bypass-count','reuse-count'):
            ir=compiler_ir(count=variant.endswith('-count'));isolation(ir,variant)
            erased=re.sub(r'^define [^\n]*\n.*?^}', '',ir,flags=re.M|re.S)
            with self.assertRaises(ValueError):isolation(erased,variant)
        off=compiler_ir()
        with self.assertRaises(ValueError):isolation(off+'\n@interpreter2g6COUNTS = global i64 0\n','bypass-off')
        with self.assertRaisesRegex(ValueError,'observer absent'):isolation(off,'reuse-count')

    def test_current_g1_paper_cannot_start_without_preflight_and_admission(self):
        import e07_experiment as g1
        import e07_r06 as r06
        metadata=dict(profile='paper',runtime_configuration='current protocol',jobs=[])
        with patch.object(g1,'prepared',return_value=metadata),patch.object(g1,'verify_provenance',side_effect=AssertionError('transaction work started')):
            with self.assertRaisesRegex(ValueError,'requires preflight'):
                g1.execute(Path('.'),Path('.'))
            with patch.object(r06,'require_formal',side_effect=ValueError('strict evidence missing')):
                with self.assertRaisesRegex(ValueError,'strict evidence missing'):
                    g1.execute(Path('.'),Path('.'),stage='samples')

    def test_g6_admission_rejects_incomplete_or_reused_sequences_before_sampling(self):
        import e07_g6_experiment as g6
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);correctness_bundle(directory);original=g6.read
            # These checks target collection and admission. Host qualification
            # and the separate alternating-contract matrix have their own tests.
            with patch('performance_host.check_snapshot'),patch.object(g6,'check_additional',return_value={}),\
                 patch.object(g6,'selected_cpu',return_value=0),\
                 patch.object(g6,'run_one',side_effect=AssertionError('started sampling')):
                self.assertEqual(g6.collect(directory,save=False,functional_only=True)['clear_sequences'],4)
                for case,message in (('missing-clear','correctness catalog'),
                                     ('duplicate-process','reused a process'),
                                     ('paper-all','requires correctness'),
                                     ('paper-before-admission','explicit raw admission')):
                    def changed(path):
                        value=original(path)
                        if case=='missing-clear' and path.name=='runs.json':return value[1:]
                        if case=='duplicate-process' and path.name=='sequence.json':
                            value['process_instance_id']='reused-process'
                        return value
                    with self.subTest(case=case),patch.object(g6,'read',side_effect=changed),\
                         patch('e07_r06.require_formal',side_effect=ValueError('explicit raw admission required')):
                        with self.assertRaisesRegex(ValueError,message):
                            if case.startswith('paper-'):
                                g6.execute(directory,stage='samples' if case=='paper-before-admission' else 'all')
                            else:g6.collect(directory,save=False,functional_only=True)


if __name__=='__main__':unittest.main()
