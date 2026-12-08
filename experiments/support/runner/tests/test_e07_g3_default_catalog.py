"""Default new plans must retain capacity points without rewriting old inputs."""
import unittest

from e07_g3_r04 import registration


class DefaultCatalogTests(unittest.TestCase):
    def test_new_registration_keeps_both_rejected_endpoints(self):
        plan = registration()
        self.assertEqual((plan['scenario_count'], plan['timing_scenario_count']), (45, 43))
        self.assertEqual({r['scenario']['id'] for r in plan['capacity_scenarios']},
                         {'MIX-1024-1-48', 'MIX-1024-1-64'})
        self.assertEqual(plan['planned_successful_steady_transactions'], 41280)
        self.assertFalse(plan['formal_timing_eligible'])

    def test_explicit_historical_catalog_is_not_silently_expanded(self):
        config = dict(protocol_version=4, mode='four-positions')
        plan = registration(config)
        self.assertEqual(plan['scenario_count'], 43)
        self.assertEqual(plan['planned_successful_steady_transactions'], 206400)
        self.assertNotIn('capacity_policy', plan)
        self.assertEqual(config, dict(protocol_version=4, mode='four-positions'))
