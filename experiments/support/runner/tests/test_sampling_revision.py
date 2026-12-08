"""Synthetic protocol tests; no build, native transaction or experiment evidence."""
from copy import deepcopy
import unittest

from domain_statistics import freeze_policy, stopping_decision, validate_policy
from domain_workloads import plan as domain_plan, canonical_performance_cases
from e07_g3_sampling import roles as g3_roles
from e07_g3_r04 import registration as g3_registration, current_config
from e07_g4_catalog import registration as g4_registration
from e07_g7_contract import plan as g7_plan, verify_schedule


class SamplingRevisionTests(unittest.TestCase):
    def test_e03_legacy_is_not_relabeled_and_new_plan_keeps_full_catalog(self):
        legacy = domain_plan('paper', sampling_revision=1)
        new = domain_plan('paper', sampling_revision=2)
        self.assertEqual(domain_plan('paper')['reported_quantiles'], ['p50','p95'])
        self.assertEqual(freeze_policy('pilot','a'*64,['cell'],8)['schema'], 'txplane.domain-statistics-policy.v3')
        self.assertEqual((legacy['blocks'], legacy['measured_transactions']), (20, 500))
        self.assertEqual((new['blocks'], new['measured_transactions']), (20, 50))
        self.assertEqual(new['cases'], legacy['cases'])
        self.assertEqual(len(new['cases']), 193)
        self.assertEqual(len(canonical_performance_cases(new)), 98)
        self.assertFalse(new['automatic_extension'])
        self.assertFalse(new['tail_completion_gate'])
        self.assertEqual(domain_plan('perf')['measured_transactions'], 20)
        with self.assertRaises(ValueError):
            domain_plan('paper', sampling_revision=2, paper_samples=500)

    def test_e03_revised_stopping_accepts_imprecise_tails_but_rejects_missing_data(self):
        policy = freeze_policy('pilot', 'a'*64, ['cell'], 8, revision=2)
        validate_policy(policy)
        report = dict(policy_sha256=policy['policy_sha256'], status='diagnostic',
                      independent_clusters=20, n=1000, samples_per_cluster=[50]*20,
                      source_run_ids=['new-run'])
        self.assertEqual(stopping_decision(policy, 20, {'cell': report})['action'], 'stop-valid')
        for key, value in [('status', 'invalid'), ('status', 'unknown'), ('n', 999),
                           ('samples_per_cluster', [50]*19), ('source_run_ids', ['pilot'])]:
            changed = report | {key: value}
            self.assertEqual(stopping_decision(policy, 20, {'cell': changed})['action'], 'stop-diagnostic')
        with self.assertRaises(ValueError):
            stopping_decision(policy, 20, {})
        with self.assertRaises(ValueError):
            freeze_policy('pilot', 'a'*64, ['cell'], 8, revision=2, extension_blocks=(40,))
        changed = deepcopy(policy)
        changed['samples_per_block'] = 1
        with self.assertRaises(ValueError):
            validate_policy(changed)

    def test_historical_e03_tail_completion_rule_remains_intact(self):
        policy = freeze_policy('pilot', 'b'*64, ['cell'], 8, revision=1, extension_blocks=(40,))
        report = dict(policy_sha256=policy['policy_sha256'], status='diagnostic',
                      independent_clusters=20, n=10000, samples_per_cluster=[500]*20,
                      source_run_ids=['old-paper'])
        self.assertEqual(stopping_decision(policy, 20, {'cell': report})['action'], 'extend-fixed-batch')

    def test_g3_all_scenarios_positions_and_blocks_are_preserved(self):
        current = current_config()
        old = current | {'sampling_revision': 1}
        new, legacy = g3_registration(current), g3_registration(old)
        for key in ('matrix', 'comparisons', 'order', 'scenario_count', 'cell_count'):
            self.assertEqual(new[key], legacy[key])
        self.assertEqual(new['independent_blocks'], 12)
        self.assertEqual(new['planned_successful_steady_transactions'], 41280)
        self.assertEqual(legacy['planned_successful_steady_transactions'], 206400)
        self.assertEqual(len(g3_roles()), 103)
        self.assertEqual(len(g3_roles(current)), 23)
        with self.assertRaises(ValueError):
            g3_roles({'sampling_revision': 3})

    def test_g4_capacity_catalog_and_comparisons_survive_reduction(self):
        new, old = g4_registration(), g4_registration(sampling_revision=1)
        for key in ('coin', 'synthetic', 'placement_order', 'comparisons', 'diagnostic_points', 'capacity_policy'):
            self.assertEqual(new[key], old[key])
        self.assertEqual(len(new['coin'])+len(new['synthetic']), 52)
        self.assertEqual((new['independent_blocks'], new['roles'].count('measure')), (10,20))
        self.assertEqual(new['planned_timing_transactions'], 35880)
        self.assertEqual(old['planned_timing_transactions'], 160680)
        self.assertEqual(g4_registration('quick'), g4_registration('quick',1))

    def test_g7_archive_uses_the_frozen_population_without_weakening_gates(self):
        from e07_g7_archive import eligible, population
        from e07_r06 import plan as public_plan
        new, old = g7_plan('paper'), g7_plan('paper',1)
        self.assertEqual(population(new),(480,9600,480,960))
        self.assertEqual(public_plan()['G7']['steady_transactions'],9600)
        summary=dict(profile='paper',status='PASS',implementation_accepted=True,
            semantic_accepted=True,performance_accepted=True,executed_sequences=480)
        statistics=dict(timer_qualified=True,paper_sampling_complete=True,distributions=[dict(successful=9600)])
        eligible(summary,statistics,new)
        with self.assertRaises(ValueError):eligible(summary,statistics,old)
        with self.assertRaises(ValueError):eligible(summary,statistics|{'timer_qualified':False},new)
        with self.assertRaises(ValueError):eligible(summary,statistics|{'distributions':[dict(successful=9599)]},new)

    def test_g7_legacy_replay_and_new_population_remain_strict(self):
        new, old = g7_plan('paper'), g7_plan('paper',1)
        verify_schedule(new)
        verify_schedule(old)
        self.assertEqual(sum(j['steady'] for j in new['jobs']), 9600)
        self.assertEqual(sum(j['steady'] for j in old['jobs']), 48000)
        self.assertEqual(new['scenes'], old['scenes'])
        self.assertEqual(new['modes'], old['modes'])
        self.assertEqual(new['controls'], old['controls'])
        bad = deepcopy(new)
        bad['jobs'][0]['steady'] = 1
        with self.assertRaises(ValueError):
            verify_schedule(bad)
        self.assertEqual(g7_plan('quick'), g7_plan('quick',1))


if __name__ == '__main__':
    unittest.main()
