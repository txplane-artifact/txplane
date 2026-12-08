"""Realistic small biases, noisy controls and material regressions are distinct."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from calibration_policy import assess, decide, policy
from e07_g5_current_calibration import analyze_calibration, jobs


class CalibrationTests(unittest.TestCase):
    def effect(self, low, high, count=10):
        return dict(estimate=(low+high)/2, ci95=[low,high], independent_pairs=count)

    def test_statistical_difference_can_be_practically_equivalent(self):
        for low, high in ((.11,.69),(-.63,-.21),(.07,.58),(-.53,-.05)):
            self.assertEqual(decide(self.effect(low,high),policy())['status'],'PASS')

    def test_complete_measurements_report_magnitude_and_precision_without_blocking(self):
        frozen = policy(report_only=True)
        for group, key, count in (('gate-calibration','change_percent',10), ('gate-calibration','percent',10),
                                  ('clean-reuse','percent',10), ('gate-calibration','change_percent',12)):
            for low, high, expected in ((-15,-10,'MATERIAL_DIFFERENCE'), (10,15,'MATERIAL_DIFFERENCE'),
                                        (-9,9,'INSUFFICIENT_PRECISION'), (-.5,.6,'PASS')):
                row = dict(group=group, **{key:self.effect(low, high, count)})
                with self.subTest(group=group, count=count, ci=(low,high)):
                    result = assess([row],frozen)
                    self.assertEqual(result['status'],'PASS')
                    self.assertEqual(result['comparisons'][0]['status'],expected)
                    self.assertEqual(result['comparisons'][0][key],row[key])
                    self.assertFalse(result['comparisons'][0]['blocks_admission'])
                    self.assertEqual(result['same_source_equivalent'],expected=='PASS')
                    self.assertEqual(assess([row],policy())['status']=='PASS',expected=='PASS')
        self.assertEqual(assess([],frozen)['status'],'FAIL')
        self.assertEqual(assess([row],frozen,timer_qualified=False)['status'],'FAIL')
        for invalid in (self.effect(0,1,2), dict(self.effect(0,1),ci95=None), self.effect(0,float('inf'))):
            with self.assertRaises(ValueError):
                assess([dict(group='gate-calibration',percent=invalid)],frozen)
        with self.assertRaisesRegex(ValueError,'unexpected comparison'):
            assess([dict(row,group='clean-before-after')],frozen)

    def test_nonsignificance_is_not_an_equivalence_proof(self):
        for low, high in ((-5,5),(.5,1.5),(-1.5,-.5)):
            self.assertEqual(decide(self.effect(low,high),policy())['status'],'INSUFFICIENT_PRECISION')
        for low, high in ((1.1,1.5),(-2,-1.1)):
            self.assertEqual(decide(self.effect(low,high),policy())['status'],'MATERIAL_DIFFERENCE')

    def test_missing_blocks_and_posthoc_margin_changes_never_pass(self):
        self.assertNotEqual(decide(self.effect(.1,.2,1),policy())['status'],'PASS')
        for low, high in ((float('nan'),0),(1,0),(0,float('inf'))):
            with self.assertRaises(ValueError):decide(self.effect(low,high),policy())
        bad=policy();bad['margin_percent']=10
        with self.assertRaises(ValueError):decide(self.effect(.1,.2),bad)

    def test_only_registered_same_source_controls_are_admitted(self):
        row = dict(group='gate-calibration',percent=self.effect(.1,.5))
        self.assertEqual(assess([row],policy())['status'],'PASS')
        self.assertEqual(assess([],policy())['status'],'FAIL')
        self.assertEqual(assess([row],policy(),timer_qualified=False)['status'],'FAIL')
        with self.assertRaisesRegex(ValueError,'unexpected comparison'):
            assess([dict(row,group='clean-before-after')],policy())

    def test_g5_checks_all_same_source_pairs_and_their_receipts(self):
        rows = [dict(job=job,median_ns=100000 if job['arm']=='clean' else 100400,
                     projection=[dict(gas_consumed=1)]) for job in jobs('paper')]
        result = analyze_calibration(rows, policy())
        self.assertEqual(result['status'],'PASS')
        self.assertEqual(len(result['comparisons']),3)
        self.assertEqual(result['calibration_transactions'],60*103)
        for row in rows:
            if row['job']['arm'] != 'clean':
                row['median_ns'] = 115000
        measured = analyze_calibration(rows, policy(report_only=True))
        self.assertEqual(measured['status'],'PASS')
        self.assertFalse(measured['same_source_equivalent'])
        with self.assertRaisesRegex(ValueError,'all paired'):
            analyze_calibration(rows[:-1], policy())
        rows[-1]['projection'] = [dict(gas_consumed=2)]
        with self.assertRaisesRegex(ValueError,'Gas mismatch'):
            analyze_calibration(rows, policy())


if __name__=='__main__':unittest.main()
