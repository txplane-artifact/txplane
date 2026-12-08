"""Admission tests for the complete E04 schedule; no synthetic science evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import control_science as science
import control_workloads as workload


def fixture():
    draft = workload.draft_plan()['normal_draft']
    safe = deepcopy(draft['vectors'][0])
    safe.update(id='unit-safe', family='normal', binding='mandatory', source_mode='production-real',
                mutation=None, case_ids=['E04-COVER'], path_targets=['object/load'],
                expected=dict(outcome='commit', terminals=['Completed']))
    unsafe = []
    for definition in science.definitions():
        kind = definition['mutation_kind']
        unsafe.append(dict(id='unit-'+kind, family=definition['family'],
                           workload=definition['workload'], binding=definition['binding'],
                           recipe=deepcopy(definition['recipe']),
                           mutation=dict(kind=kind), source_mode='controlled-unsafe-production',
                           case_ids=['E04-ATTACK'], path_targets=['counterfactual/'+kind],
                           expected=dict(outcome='bypass', terminals=[science.UNSAFE_TERMINALS[kind]])))
    interactions = []
    for source in draft['cache_pairs']:
        if not source.get('interaction'):
            continue
        for binding in ('mandatory', 'selected'):
            history_id = source['id'].rsplit('-cache-', 1)[0]
            interactions.append(dict(id=source['id']+'-'+binding,
                                     source_definition_id=source['id'],
                                     family=source['family'], workload=source['workload'],
                                     binding=binding, source_mode='production-real', mutation=None,
                                     case_ids=['E04-ATTACK'], path_targets=['attack/resource-failure/cleanup'],
                                     interaction=source['interaction'],
                                     comparison_group='interaction/'+history_id+'/'+binding,
                                     recipe=deepcopy(source['recipe']),
                                     expected=dict(outcome=source['expected']['steps'][-1]['outcome'],
                                                   terminals=source['expected']['steps'][-1]['terminals'],
                                                   steps=deepcopy(source['expected']['steps']))))
    return dict(profile='paper', seeds=[0, 1, 2], vectors=[safe, *interactions, *unsafe])


class ScienceScheduleTests(unittest.TestCase):
    def test_causal_gate_rejects_duplicated_seed_and_failed_witness(self):
        report = dict(status='PASS', findings=[
            dict(kind=kind, seed=seed, status='COUNTEREXAMPLE', safe_terminal='UserError',
                 unsafe_terminal=science.UNSAFE_TERMINALS[kind])
            for kind in workload.MUTATIONS for seed in (0, 1, 2)])
        science.verified_mutations(report)
        changed = deepcopy(report)
        changed['findings'][1]['seed'] = 0
        with self.assertRaisesRegex(ValueError, 'three-seed denominator'):
            science.verified_mutations(changed)
        changed = deepcopy(report)
        changed['findings'][0]['status'] = 'FAIL'
        with self.assertRaisesRegex(ValueError, 'terminal prediction'):
            science.verified_mutations(changed)

    def test_every_seed_keeps_all_four_safe_execution_conditions(self):
        rows = science.schedule(fixture())
        self.assertEqual(len(rows), 30)
        self.assertEqual({row['seed'] for row in rows}, {0, 1, 2})
        self.assertEqual({(row['setup'], row['probe']) for row in rows},
                         {('ledger-snapshot', 'trace'), ('fresh-deploy', 'trace'),
                          ('ledger-snapshot', 'count'), ('ledger-snapshot', 'off'),
                          ('cache-replay', 'trace')})
        self.assertEqual(sum(len(row['vector_ids']) for row in rows), 3 * (4 + 40))

    def test_genesis_variants_cannot_share_one_request(self):
        selected = fixture()
        other = deepcopy(selected['vectors'][0])
        other.update(id='unit-cross-page', genesis_variant='core-cross-page')
        selected['vectors'].append(other)
        rows = science.schedule(selected)
        for row in rows:
            if 'unit-cross-page' in row['vector_ids']:
                self.assertEqual(row['vector_ids'], ['unit-cross-page'])
                self.assertEqual(row['genesis_variant'], 'core-cross-page')
            elif 'unit-safe' in row['vector_ids']:
                self.assertNotIn('genesis_variant', row)

    def test_missing_or_altered_cache_history_is_rejected_before_execution(self):
        selected = fixture()
        selected['vectors'] = [row for row in selected['vectors']
                               if row['id'] != 'core-stale-grant-recovery-cache-evicted-selected']
        with self.assertRaisesRegex(ValueError, 'interaction row is missing'):
            science.schedule(selected)
        selected = fixture()
        row = next(row for row in selected['vectors']
                   if row['id'] == 'core-hcall-oog-recovery-cache-warm-mandatory')
        row['expected']['steps'][0]['terminals'] = ['Completed']
        with self.assertRaisesRegex(ValueError, 'differs from independent draft'):
            science.schedule(selected)

    def test_unsafe_control_must_match_real_mutant_input_and_binding(self):
        selected = fixture()
        unsafe = next(row for row in selected['vectors'] if row['mutation'] is not None)
        unsafe['binding'] = 'selected'
        with self.assertRaisesRegex(ValueError, 'does not match the real source counterfactual'):
            science.schedule(selected)
        selected = fixture()
        unsafe = next(row for row in selected['vectors'] if row['mutation'] is not None)
        selected['vectors'].append(deepcopy(unsafe))
        with self.assertRaisesRegex(ValueError, 'unsafe vector schedule differs'):
            science.schedule(selected)

    def test_rejections_and_histories_are_not_probe_off_calibration(self):
        row = fixture()['vectors'][0]
        row['expected'] = dict(outcome='reject', terminals=['UserError'])
        self.assertEqual(science.conditions(row), [('ledger-snapshot', 'trace'), ('fresh-deploy', 'trace')])
        row['recipe']['steps'].append(deepcopy(row['recipe']['steps'][0]))
        row['expected']['steps'] = [dict(outcome='commit'), dict(outcome='reject')]
        self.assertEqual(science.conditions(row), [('history', 'trace'), ('fresh-deploy', 'trace')])
        row = next(row for row in fixture()['vectors']
                   if row['id'] == 'core-hcall-oog-recovery-cache-warm-mandatory')
        self.assertEqual(science.conditions(row), [('cache-replay', 'trace')])

    def test_real_application_stage_retry_only_uses_trace(self):
        frozen = workload.plan('quick')['vectors']
        retries = [row for row in frozen if row.get('application_check') == 'duplicate-stage']
        self.assertEqual({row['workload'] for row in retries}, {'swap', 'liquidation'})
        for row in retries:
            self.assertEqual(science.conditions(row),
                             [('ledger-snapshot', 'trace'), ('fresh-deploy', 'trace')])


if __name__ == '__main__':
    unittest.main()
