import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import branch_campaign as campaign
import campaign_policy as policy


def job(name,phase='measurement',experiment='E03'):
    return dict(id=name,experiment=experiment,phase=phase,cpu_count=1,memory_bytes=100,io_slots=1,
                argv=['true'],depends_on=[],timeout_seconds=60)


class FormalCampaign(unittest.TestCase):
    def plan(self,jobs):
        return dict(schema='txplane.branch-campaign.v1',profile='paper',jobs=jobs,
                    resources=dict(memory_bytes=1000,io_slots=4))

    def test_auto_cores_budgets_e10_and_sampling_admission(self):
        cores={0:(0,0),1:(0,1),2:(0,2),32:(0,0)}
        original=self.plan([job('e03'),job('e09',experiment='E09'),job('e10',experiment='E10')])
        plan=policy.resolve(original,cores,cores);jobs=campaign.validate(plan,cores,cores)
        self.assertEqual(jobs[0]['cpus'],[0]);self.assertEqual(jobs[1]['cpus'],[1])
        self.assertEqual(jobs[2]['cpus'],[0,1,2])
        self.assertEqual(campaign.ready_jobs(jobs,{},[],cores,plan=plan),jobs[:1])
        self.assertEqual(campaign.ready_jobs(jobs,{},[],cores,plan=plan,groups=[{'e03','e09'}]),jobs[:2])
        self.assertEqual(campaign.ready_jobs(jobs,{},jobs[:1],cores,plan=plan,groups=[{'e03','e09'}]),[])
        completed={n:dict(state='EXECUTED') for n in ('e03','e09')}
        self.assertEqual(campaign.ready_jobs(jobs,completed,[],cores,plan=plan),jobs[2:])

    def test_preparation_parallelism_honors_memory_io_and_mutable_targets(self):
        cores={c:(0,c) for c in range(3)}
        jobs=[job(n,'build') for n in ('a','b','c')]
        jobs[0]['compiler_targets']=['/tmp/same-target'];jobs[1]['compiler_targets']=['/tmp/same-target']
        plan=policy.resolve(self.plan(jobs),cores,cores)
        self.assertEqual([j['id'] for j in campaign.ready_jobs(plan['jobs'],{},[],cores,plan=plan)],['a','c'])
        plan['resources']['io_slots']=1
        self.assertEqual([j['id'] for j in campaign.ready_jobs(plan['jobs'],{},[],cores,plan=plan)],['a'])
        plan['resources']['memory_bytes']=150
        plan['resources']['io_slots']=3
        self.assertEqual([j['id'] for j in campaign.ready_jobs(plan['jobs'],{},[],cores,plan=plan)],['a'])

    def test_retired_e09_cannot_be_queued_by_saved_pilot_or_paper_plans(self):
        for argv in (['run.sh','all','E09','--profile','paper'],['run.sh','prepare','all','--profile=paper'],
                     ['run.sh','all','E09','--profile','full'],['run.sh','prepare','all','--profile=full'],
                     ['branch_tasks.py','E09-PGO']):
            with self.subTest(argv=argv),self.assertRaisesRegex(ValueError,'retired'):policy.retired(argv)
        for argv in (['run.sh','all','E03','--profile','paper'],
                     ['run.sh','all','all','--profile','paper','--until','E08'],
                     ['run.sh','timing','E09','--study','E09-APP-FIT'],
                     ['run.sh','verify','E09','--profile','paper','--batch-id','historical']):
            policy.retired(argv)

    def test_composite_entry_cannot_claim_to_be_a_non_timing_job(self):
        item=job('e03','build');item['argv']=['run.sh','all','E03','--profile','paper']
        with self.assertRaisesRegex(ValueError,'composite'):
            policy.resolve(self.plan([item]),{0},{0:(0,0)})

    def test_full_campaign_selects_the_same_native_scheduling_rules(self):
        old = self.plan([job('e03', 'build')])
        new = {**old, 'profile': 'full'}
        physical = {0: (0, 0)}
        legacy = policy.resolve(old, {0}, physical)
        current = policy.resolve(new, {0}, physical)
        self.assertEqual({**current, 'profile': 'paper'}, legacy)
        self.assertEqual(campaign.validate(current, {0}, physical), campaign.validate(legacy, {0}, physical))

    def test_native_composite_preparation_drains_and_excludes_every_peer(self):
        import campaign_mixed as mixed
        cores={c:(0,c) for c in range(4)}
        first=job('prior','build');entry=job('composite',experiment='E07');later=job('later','functional')
        entry.update(exclusive_preparation=True,exclusive_preparation_reason='native calibration builder precedes its samples',
                     intra=dict(timing_policy='serial'))
        original=self.plan([first,entry,later]);original['environment']={}
        plan=policy.resolve(original,cores,cores);first,entry,later=plan['jobs']
        self.assertEqual(policy.select([entry,later],[first],plan,[],cores),[])
        self.assertEqual(policy.select([entry,later],[],plan,[],cores),[entry])
        self.assertEqual(policy.select([later],[entry],plan,[],cores),[])
        self.assertEqual(policy.select([first,entry,later],[],plan,[],cores),[first])
        env=mixed.environment({'TXPLANE_ARTIFACT_POLICY':'reuse-only'},entry,Path('/tmp/native-entry'))
        self.assertNotIn('TXPLANE_ARTIFACT_POLICY',env)
        ordinary=dict(entry,exclusive_preparation=False)
        self.assertEqual(mixed.environment({},ordinary,Path('/tmp/native-entry'))['TXPLANE_ARTIFACT_POLICY'],'reuse-only')
        for invalid in (dict(phase='build'),dict(experiment='E10'),dict(intra={'timing_policy':'auto'}),
                        dict(exclusive_preparation_reason='')):
            with self.subTest(invalid=invalid),self.assertRaisesRegex(ValueError,'exclusive preparation'):
                policy.resolve(self.plan([dict(entry,**invalid)]),cores,cores)
        for field,value in (('cohorts',[['composite','later']]),
                            ('dynamic_cohorts',[dict(jobs=['composite','later'],launch_delay_seconds=.1)])):
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'exclusive preparation'):
                policy.resolve(dict(original,**{field:value}),cores,cores)
        with self.assertRaisesRegex(ValueError,'exclusive preparation'):
            mixed.environment({},entry,Path('/tmp/native-entry'),role='anchor')

    def test_real_calibration_retains_raw_processes_and_replays_the_decision(self):
        import campaign_calibration as calibration
        import performance_host as host
        allowed=sorted(os.sched_getaffinity(0));topology=policy.host_topology(allowed)
        physical={c:(v['cpu_package_id'],v['cpu_core_id']) for c,v in topology.items()}
        if len(set(physical.values()))<2:self.skipTest('requires two real physical cores')
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);out=root/'experiments/results/validation/aa'
            code=root/'native.py'
            code.write_text('import json,sys,time\nfrom pathlib import Path\ntime.sleep(.1)\n'
                            'Path(sys.argv[1]).write_text(json.dumps(dict(status="PASS",artifact="fixture-driver-v1",input="fixture-v1",window="fixture-window",ns=100)))\n')
            jobs=[job('a'),job('b',experiment='E09')]
            for item in jobs:
                item['calibration']=dict(argv=[sys.executable,str(code),'{output}/result.json'],summary='result.json',
                    metric=['ns'],checks=[dict(role='acceptance',path=['status'],equals='PASS'),
                        dict(role='artifact',path=['artifact'],equals='fixture-driver-v1'),
                        dict(role='input',path=['input'],equals='fixture-v1'),
                        dict(role='window',path=['window'],equals='fixture-window')])
            plan=self.plan(jobs);plan.update(cohorts=[['a','b']],environment={},input_files={str(code):policy.sha(code)})
            owner=root/'owner.json';owner.write_text(json.dumps(dict(activity_lock=str(root/'activity.lock'))))
            plan['resource_owner']=str(owner)
            file=root/'plan.json';file.write_text(json.dumps(plan))
            locks=(root/'activity.lock',root/'checkout.lock')
            for lock in locks:lock.touch()
            with patch.object(campaign,'ROOT',root),patch.object(host,'lock_paths',return_value=locks), \
                 patch('build_storage.record_source',return_value={'files':{},'dirty':False}),patch('build_storage.source_identity',return_value={}), \
                 patch('e07_g4_resource_gate.require_released',return_value={}), \
                 patch.dict(os.environ,TXPLANE_TIMING_LOG=str(root/'timing.md')):
                admitted=calibration.run(file,out)
            resolved=json.loads(admitted.read_text())
            self.assertEqual(policy.qualified(resolved,topology).simultaneous,[{'a','b'}])
            proof=json.loads((out/'qualification.json').read_text())
            raw=Path(proof['cohorts'][0]['pairs'][0]['concurrent']['a']['path'])
            raw.write_text('{}')
            with self.assertRaisesRegex(ValueError,'changed calibration raw'):policy.qualified(resolved,topology)


if __name__=='__main__':unittest.main()
