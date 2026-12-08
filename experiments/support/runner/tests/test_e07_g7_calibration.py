from collections import Counter
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g7_current_calibration import ARMS, WORKLOADS, jobs, request, statistics_for
from e07_g7_semantics import validate_activations


class CalibrationTests(unittest.TestCase):
    def test_both_arms_use_identical_bound_guest_and_kernel(self):
        artifacts = {name: str(i)*64 for i,name in enumerate(('fixture/kernel.elf','organization.bpa','fixture/guest.bpa'))}
        for first,second in zip(jobs('quick')[::2],jobs('quick')[1::2]):
            a,b = (request(Path('/archive'),dict(job,id='same-input'),dict(artifacts=artifacts)) for job in (first,second))
            self.assertEqual(a,b)
            self.assertEqual(a['kernel']['sha256'],artifacts['fixture/kernel.elf'])
            if first['path']=='organization':
                self.assertEqual(a['bpa']['sha256'],artifacts['organization.bpa'])
                self.assertEqual(a['schema'],'txplane.execution-organization.request.v2')

    def test_balanced_same_source_pairs_and_missing_blocks(self):
        from calibration_policy import assess, policy
        plan=jobs('paper')
        self.assertEqual(len(plan),7*12*2)
        samples=[]
        for work,path,_ in WORKLOADS:
            selected=[j for j in plan if (j['workload'],j['path'])==(work,path)]
            self.assertEqual(Counter(j['variant'] for j in selected[::2]),{arm:6 for arm in ARMS})
            for job in selected:
                cost=100 if job['variant']=='clean' else 105
                samples.append(dict(job=job,transactions=[dict(role='measure',service_ns=cost,thread_cpu_ns=90)]))
        comparisons=statistics_for(samples)
        self.assertEqual(len(comparisons),7)
        self.assertTrue(all(len(c['pairs'])==12 and abs(c['change_percent']['estimate']-5)<1e-8 for c in comparisons))
        measured = assess(comparisons, policy(report_only=True))
        self.assertEqual(measured['status'],'PASS')
        self.assertFalse(measured['same_source_equivalent'])
        self.assertEqual(sum(c['status']=='MATERIAL_DIFFERENCE' for c in measured['comparisons']),7)
        for bad in (samples[:-1],samples[:-1]+[samples[0]]):
            with self.assertRaisesRegex(ValueError,'missing or duplicate'):
                statistics_for(bad)

    def test_failed_call_enter_cannot_activate_the_target_even_if_resource_trace_is_consistent(self):
        job=dict(id='negative-unauthorized-F-trace',probe='trace',family='organization',case='negative-unauthorized')
        request=dict(scenario='unauthorized',calls=1,grant_boundary=0,semantic='ro')
        result=dict(transactions=[dict(role=role,execution_resources={'counts':{'frame.activate':n}})
            for role,n in [('cold',2),('failure',1),('recovery',2)]])
        validate_activations(result,request,job)
        changed=deepcopy(result);changed['transactions'][1]['execution_resources']['counts']['frame.activate']=2
        with self.assertRaisesRegex(ValueError,'admission timing'):validate_activations(changed,request,job)
        lifecycle=dict(id='lifecycle-6-H-count',probe='count',family='lifecycle',case=6)
        result['transactions']=[dict(role='failure',execution_resources={'counts':{'frame.activate':2}})]
        validate_activations(result,{},lifecycle)
        with self.assertRaises(ValueError):validate_activations(result,{},lifecycle|dict(case=10))


if __name__=='__main__':unittest.main()
