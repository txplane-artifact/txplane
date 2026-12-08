"""Check the study's denominators and clock subtraction, not VM behavior."""
import importlib.util
import unittest

import script_test_paths

spec = importlib.util.spec_from_file_location('study', (script_test_paths.SCRIPTS / 'diagnostics/diagnose-jump-targets.py'))
study = importlib.util.module_from_spec(spec)
spec.loader.exec_module(study)


class AggregationTests(unittest.TestCase):
    def row(self, category, checks, targets, hits, hit_ns, probe_ns, clock_ns):
        return dict(repeat=0, call=4, category=category, checks=checks, targets=targets,
                    hits=hits, hit_translation_ns=hit_ns, probe_ns=probe_ns,
                    clock_ns=clock_ns, translation_ns=hit_ns + 100)

    def test_direct_categories_share_transaction_denominator(self):
        rows = [self.row('jal', 11, 10, 8, 800, 400, 100),
                self.row('branch_taken', 20, 20, 10, 1000, 800, 200)]
        result = study.aggregate(rows)
        self.assertEqual(result['transactions'], 1)
        self.assertEqual(result['checks_per_tx'], 31)
        self.assertEqual(result['hit_rate'], 18 / 30)
        self.assertAlmostEqual(result['net_proxy_us_per_tx'], .72)

    def test_zero_targets_is_missing_rate_and_negative_proxy_is_preserved(self):
        result = study.aggregate([self.row('jalr', 1, 0, 0, 0, 0, 0)])
        self.assertIsNone(result['hit_rate'])
        result = study.aggregate([self.row('jalr', 10, 10, 0, 0, 500, 100)])
        self.assertEqual(result['net_proxy_us_per_tx'], -.4)


if __name__ == '__main__':
    unittest.main()
