"""Check paired design, uncertainty, profile separation, and CPU helper behavior."""
from pathlib import Path
import subprocess
import tempfile
import unittest

import script_test_paths

from performance import pgo_refine as r


class RefinementTests(unittest.TestCase):
    def test_williams_design_balances_positions_and_predecessors(self):
        labels=list('ABCDEF')
        orders=[r.balanced_order(labels,i) for i in range(6)]
        for column in zip(*orders):
            self.assertEqual(set(column),set(labels))
        pairs=[(a,b) for row in orders for a,b in zip(row,row[1:])]
        self.assertEqual(len(set(pairs)),30)

    def test_paired_effect_survives_large_shared_frequency_drift(self):
        records=[]
        for i,scale in enumerate([.7,1.1,.9,1.3,1,.8]):
            for label,factor in [('reference',1),('aa',1),('optimized',1.2)]:
                records.append(dict(case='minimal',block=i,label=label,warm_tps=100*scale*factor,warm_ms=10/(scale*factor)))
        rows=r.summarize(records)
        self.assertAlmostEqual(rows[0]['change_percent'],0)
        self.assertAlmostEqual(rows[1]['paired_change_percent'],20)
        for bound in rows[1]['paired_ci95']: self.assertAlmostEqual(bound,20)

    def test_missing_cell_is_rejected(self):
        rows=[dict(case='x',block=i,label=label,warm_tps=100,warm_ms=10)
              for i in range(6) for label in ('reference','optimized')]
        with self.assertRaisesRegex(ValueError,'missing'):
            r.summarize(rows[:-1])

    def test_identical_binary_aa_interval(self):
        self.assertEqual(r.interval([0]*6),[0,0])

    def test_missing_or_zero_profile_weights_are_rejected(self):
        for weights in ([1],[1,0],[1,-1],[1,True]):
            with self.subTest(weights=weights), self.assertRaisesRegex(ValueError,'weights'):
                r.merge_profile(Path('/tmp/should-not-be-created-pgo'),{},'software-mmu','x',
                                [Path('/tmp/a'),Path('/tmp/b')],weights)

    def test_long_training_preserves_the_first_eight_calls(self):
        request={'steps':[{'payload_hex':'01','role':'measure'} for _ in range(8)]}
        result,count=r.hot_request(request,{'batch':'sensitive'})
        self.assertEqual(count,128)
        self.assertEqual(result['steps'][:8],request['steps'])
        self.assertEqual(len(request['steps']),8)
        market,n=r.hot_request(request,{'batch':'application'})
        self.assertEqual(len(market['steps']),32)
        t6,n=r.hot_request({'measured_transactions':8,'warmup_transactions':0},{'batch':'t6'})
        self.assertEqual(t6['measured_transactions'],128)

    def test_positive_vs_reference_is_insufficient_when_old_pgo_regresses(self):
        rows=[dict(case='security',label='old-pgo',pgo_tps=125,change_percent=25),
              dict(case='security',label='hot',pgo_tps=115,change_percent=15)]
        self.assertTrue(r.candidate_score(rows,'hot',None)['qualified'])
        guarded=r.candidate_score(rows,'hot',-2)
        self.assertFalse(guarded['qualified'])
        self.assertAlmostEqual(guarded['worst_vs_old_pgo'],-8)

    def test_prelude_executes_the_requested_program(self):
        with tempfile.TemporaryDirectory() as directory:
            helper=r.ensure_helper(Path(directory))
            result=subprocess.run([str(helper),'0','/bin/echo','same-exec-path'],capture_output=True,text=True,check=True)
            self.assertEqual(result.stdout,'same-exec-path\n')
            self.assertEqual(subprocess.run([str(helper),'1001','/bin/true'],capture_output=True).returncode,125)


if __name__=='__main__': unittest.main()
