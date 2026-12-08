"""Invented vectors for rejection and statistics tests, not measurement samples."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e06_domain import analyze
from e06_cost import CONFIG, POLICY, BASELINES, analyze as costs, render
from t6_scan import plan, select_plan, read
from test_e06_cost import samples as clock_samples
from deployment_fixtures import scan_publication


def fixture(repetitions=1, variant='d2-partial'):
    full = plan({'warmup':0, 'repetitions':repetitions, 'seeds':[0],
        'sequence':{'warmup_transactions':1, 'measured_transactions':2}})
    selected = select_plan(full, f'{variant}-c1-b4')
    values = []
    for cell in selected['cells']:
        for rep in range(repetitions):
            same = cell['variant'] != 'd1-separate'
            state = {'object_id':90, 'owner_account':42, 'object_type_id':0x80000000, 'version':0,
                     'length':4, 'sha256':cell['object_sha256']}
            rows = []
            for i, role in enumerate(('deploy', 'warmup', 'measure', 'measure')):
                rows.append({'role':role, 'module':cell['module'], 'function':cell['function'],
                    'payload_hex':cell['payload_hex'], 'lifecycle_phase':'deploy' if i==0 else 'first-invoke' if i==1 else 'materials-reused-new-session',
                    'service_start_ns':i*200, 'service_end_ns':i*200+(80 if same else 100),
                    'receipt':{'transaction_id':i+1, 'status':'Committed', 'raw_status':'Committed',
                        'instruction_verification':'passed', 'returned_hex':'07000000', 'failure':None,
                        'events':[], 'changed_objects':[], 'created_objects':[], 'deleted_objects':[],
                        'object_effect_count':0, 'loaded_members':cell['loaded_members'],
                        'package_member_count':cell['member_count'], 'dependency_count':cell['dependency_count'],
                        'cross_domain_calls':0 if same else 1, 'gas_consumed':70 if same else 120,
                        'native_instructions':60 if same else 100, 'kcalls':1 if same else 2, 'hcalls':2,
                        'canonical_receipt_hex':'0102' if same else '0103'}})
            values.append({'probe':'coarse-v1', 'sequence':{'workload_id':'W-T6-SCAN', 'cell_id':cell['id'],
                'seed':0, 'repetition':rep, 'process_instance_id':f"{cell['id']}-{rep}",
                **scan_publication(not same), 'configuration':{'abi_suite_id':7}, 'resource_limit':5000000,
                'kernel_sha256':'a'*64, 'driver_sha256':'b'*64, 'bpa_sha256':('c' if same else 'd')*64,
                'object_before':state, 'object_after':deepcopy(state),
                'measurement_start_state':{'object':deepcopy(state), 'gas_version':2}, 'transactions':rows,
                'cost_measurement':{'transactions':[{'transaction_id':i+1,'thread_cpu_ns':60 if same else 80} for i in range(4)]}}})
    return selected, values


class DomainTests(unittest.TestCase):
    def setUp(self):
        self.policy = read(CONFIG/POLICY)

    def test_outcome_matches_but_native_gas_work_and_scope_are_not_erased(self):
        selected, values = fixture()
        report = analyze(values, selected, self.policy)
        self.assertEqual(report['status'], 'READ_ONLY_OUTCOMES_MATCHED')
        self.assertEqual(len(report['rows']), 3)  # warmup + two measured, no deploy
        pair, = report['pairs']
        self.assertFalse(pair['gas_charged_equal'])
        self.assertEqual(pair['security_scope'], 'partial')
        self.assertFalse(pair['single_factor_causal_pair'])
        self.assertNotEqual(pair['separate_receipts_sha256'], pair['same_receipts_sha256'])
        row = report['rows'][0]
        self.assertEqual((row['separate_gas_consumed'], row['same_gas_consumed']), (120,70))
        self.assertEqual(row['delta_wall_ns'], -20)
        self.assertEqual(row['delta_cpu_ns'], -20)
        self.assertFalse(report['science_pass'])

    def test_wrong_outcomes_paths_inputs_and_accounting_fail_closed(self):
        selected, values = fixture()
        changes = [
            lambda s:s['object_after'].update(version=1),
            lambda s:s['object_after'].update(owner_account=99),
            lambda s:s['object_after'].update(sha256='e'*64),
            lambda s:s['transactions'][1]['receipt'].update(returned_hex='08000000'),
            lambda s:s['transactions'][1]['receipt'].update(events=[{'payload':'bad'}]),
            lambda s:s['transactions'][1]['receipt'].update(changed_objects=[90]),
            lambda s:s['transactions'][1]['receipt'].update(raw_status='Rejected(InvalidEffect)'),
            lambda s:s['transactions'][1]['receipt'].update(cross_domain_calls=1),
            lambda s:s['transactions'][1]['receipt'].update(loaded_members=[0]),
            lambda s:s['transactions'][1].update(payload_hex='08000000'),
            lambda s:s['transactions'][1].update(function='performance_static'),
            lambda s:s.update(resource_limit=1000),
            lambda s:s.update(kernel_sha256='f'*64),
            lambda s:s['configuration'].update(fee_policy='different'),
            lambda s:s['cost_measurement']['transactions'].pop(),
        ]
        for change in changes:
            invalid = deepcopy(values); change(invalid[1]['sequence'])
            with self.subTest(change=change), self.assertRaises(ValueError):
                analyze(invalid, selected, self.policy)

    def test_registered_scan_uses_each_packages_published_type(self):
        selected, samples = fixture()
        self.assertEqual(analyze(samples, selected, self.policy)['status'], 'READ_ONLY_OUTCOMES_MATCHED')
        samples[0]['sequence']['input_type_binding']['defining_artifact'] += 1
        with self.assertRaisesRegex(ValueError, 'published input type'):
            analyze(samples, selected, self.policy)

    def test_missing_duplicate_wrong_plan_and_reused_process_rejected(self):
        selected, values = fixture()
        for invalid in (values[:1], values+values[:1]):
            with self.assertRaises(ValueError): analyze(invalid, selected, self.policy)
        with self.assertRaises(ValueError): analyze(values, None, self.policy)
        invalid = deepcopy(values)
        invalid[1]['sequence']['process_instance_id'] = invalid[0]['sequence']['process_instance_id']
        with self.assertRaises(ValueError): analyze(invalid, selected, self.policy)
        invalid = deepcopy(values)
        invalid[1]['sequence']['transactions'][1]['role'] = 'measure'
        with self.assertRaises(ValueError): analyze(invalid, selected, self.policy)

    def test_e06_cannot_silently_skip_t6_matching_without_frozen_plan(self):
        values = clock_samples()
        for sample in values:
            sample['sequence']['workload_id'] = 'W-T6-SCAN'
        with self.assertRaisesRegex(ValueError, 'frozen plan'):
            costs(values, self.policy, read(CONFIG/BASELINES))

    def test_static_or_full_group_is_not_silently_called_same_domain_baseline(self):
        for variant in ('d3-static', 'd2-full'):
            selected, values = fixture(variant=variant)
            report = analyze(values, selected, self.policy)
            self.assertEqual(report['status'], 'NOT_SELECTED')
            self.assertEqual(report['rows'], [])

    def test_independent_pairs_not_transactions_drive_confidence(self):
        selected, values = fixture(7)
        report = analyze(values, selected, self.policy)
        self.assertEqual(len(report['pairs']),7)
        self.assertEqual(len(report['summary']),2)  # first warmup vs subsequent measured
        for group in report['summary']:
            self.assertEqual(group['independent_pairs'],7)
            self.assertEqual(group['mean_delta_wall_ci95_ns'],[-20,-20])
        selected, values = fixture()
        self.assertTrue(all(g['mean_delta_wall_ci95_ns'] is None for g in analyze(values, selected, self.policy)['summary']))

    def test_cpu_and_outcome_tables_rebuild_deterministically(self):
        selected, values = fixture()
        domain = analyze(values, selected, self.policy)
        report = costs(clock_samples(), self.policy, read(CONFIG/BASELINES))
        report['domain_baselines'] = domain
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp)/'a', Path(tmp)/'b'
            first.mkdir(); second.mkdir()
            render(first, report); render(second, report)
            self.assertEqual({p.name:p.read_bytes() for p in first.iterdir()}, {p.name:p.read_bytes() for p in second.iterdir()})
            self.assertEqual(read(first/'e06-domain-baselines.json'),domain)
            self.assertIn('same_gas_consumed', (first/'e06-domain-pairs.tsv').read_text())
            self.assertIn('Not a domain-switch-only estimate', (first/'e06.html').read_text())
            with self.assertRaises(FileExistsError): render(first, report)


if __name__ == '__main__':
    unittest.main()
