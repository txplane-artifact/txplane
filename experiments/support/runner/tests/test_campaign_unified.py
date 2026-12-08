"""Real dispatcher -> fixed inner workers; synthetic work, never paper evidence."""
from contextlib import ExitStack
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import branch_campaign as campaign
import campaign_admission as admission
import campaign_intra as inner
import campaign_mixed as mixed
import campaign_policy as policy
import campaign_recommend as recommend
import campaign_schedule as schedule
import intra_execution as execution
import performance_host as host
from component_reuse import sha,write


class UnifiedScheduleTests(unittest.TestCase):
    def fixture(self, root, jobs):
        owner=root/'owner.json';locks=(root/'activity.lock',root/'checkout.lock')
        for path in locks:path.touch()
        write(owner,dict(activity_lock=str(locks[0])))
        plan=dict(schema='txplane.branch-campaign.v1',profile='paper',environment={},
            resource_owner=str(owner),jobs=jobs,resources=dict(memory_bytes=32*inner.GIB,io_slots=8))
        path=root/'commands.json';write(path,plan)
        return path,locks

    def runtime(self, stack, root, locks):
        stack.enter_context(patch.object(campaign,'ROOT',root))
        stack.enter_context(patch.object(host,'lock_paths',return_value=locks))
        source=dict(dirty=False,files={},layout={},base_commit='fixture')
        stack.enter_context(patch('branch_campaign.record_source',return_value=source))
        stack.enter_context(patch('build_storage.record_source',return_value=source))
        stack.enter_context(patch('branch_campaign.source_identity',return_value={}))
        stack.enter_context(patch('branch_campaign.source_layout',return_value={}))
        stack.enter_context(patch('branch_campaign.require_released',return_value={}))
        stack.enter_context(patch('e07_g4_resource_gate.require_released',return_value={}))
        stack.enter_context(patch.dict(os.environ,TXPLANE_TIMING_LOG=str(root/'timing.md'),
            PYTHONPATH=str(Path(execution.__file__).parent)))

    def job(self,name,cpus,script,locks,*,phase='build'):
        return dict(id=name,experiment='E09',phase=phase,cpus=cpus,build_jobs=2 if phase=='build' else 1,
            memory_bytes=8*inner.GIB,io_slots=2,depends_on=[],timeout_seconds=30,
            intra=dict(workers=2,measurement_workers=2,timing_policy='require-qualified' if phase=='measurement' else 'serial'),
            argv=[sys.executable,'-B',str(script),'run','{output}/native',*map(str,locks)])

    def test_default_resources_give_each_timing_job_the_whole_llc_pool(self):
        observed=policy.host_topology(sorted(os.sched_getaffinity(0)))
        lanes=recommend.allocation(observed,{})
        rows=recommend.catalog(lanes,policy.available_memory())
        for row in rows:
            if row['phase']=='measurement' and row['experiment']!='E10':
                self.assertEqual(row['cpus'],lanes['measurement'][:1] if row['id'] in ('e06-measure','e06-diagnostics') else lanes['measurement'])
        self.assertEqual({row['intra']['timing_policy'] for row in rows if row['id']=='e09-services'},
                         {'require-qualified'})
        self.assertEqual({row['intra']['timing_policy'] for row in rows if row['id']=='e06-measure'}, {'serial'})
        functional=next(row for row in rows if row['id']=='e09-functional')
        self.assertEqual(len(inner.contract(functional,observed)['functional_pools']),len(lanes['functional']))

    def test_partial_proofs_do_not_suppress_uncovered_registered_controls(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);controls=[]
            for name in ('services','holdout'):
                path=root/(name+'.json')
                write(path,dict(argv=[name],method='native-block-pairs'))
                controls.append(dict(path=str(path),sha256=sha(path)))
            proof=root/'retained/qualification.json'
            write(proof,{})
            write(proof.parent/'spec.json',json.loads(Path(controls[0]['path']).read_text()))
            plan=dict(jobs=[dict(id='timing',intra=dict(controls=controls,
                qualifications=[dict(path=str(proof),sha256=sha(proof))]))])
            result=admission.budget(plan)
            self.assertEqual([r['will_reuse'] for r in result['controls']],[True,False])
            self.assertEqual(result['planned_native_collections'],2)

    def test_resource_limits_freeze_and_shell_leftovers_cannot_override_them(self):
        cpus=execution.physical_cpus()[:8]
        if len(cpus)<4:self.skipTest('four physical cores required')
        job=dict(id='compile',experiment='E09',phase='build',cpus=cpus,build_jobs=2,
            memory_bytes=8*inner.GIB,io_slots=8,intra=dict(workers=8,measurement_workers=8))
        frozen=inner.contract(job,policy.host_topology(cpus))
        self.assertEqual(len(frozen['build_pools']),1)  # Memory, not declared 8.
        job['intra_execution']=frozen
        env=mixed.environment({'TXPLANE_INTRA_CHILD':'stale','TXPLANE_INTRA_WORKERS':'999',
            'TXPLANE_INTRA_QUALIFICATION':'/wrong/proof'},job,Path('/fixture'))
        self.assertNotIn('TXPLANE_INTRA_CHILD',env)
        self.assertNotIn('TXPLANE_INTRA_QUALIFICATION',env)
        self.assertEqual(json.loads(env['TXPLANE_INTRA_CONTRACT']),frozen)

    def test_launcher_controls_do_not_leak_into_strict_native_configuration(self):
        from control_execution import driver_environment
        env={k:'launcher-only' for k in ('TXPLANE_INTRA_POLICY','TXPLANE_INTRA_CONTRACT',
            'TXPLANE_INTRA_PROOFS','TXPLANE_INTRA_STATUS','TXPLANE_SCHEDULE_AUTHORITY')}
        with patch.dict(os.environ,env):
            actual=driver_environment()
        self.assertFalse(set(env)&actual.keys())

    def test_required_parallelism_cannot_silently_become_a_serial_run(self):
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,TXPLANE_INTRA_POLICY='require-qualified'):
            with self.assertRaisesRegex(ValueError,'requires qualified'):
                execution.measurement_plan('E09-no-proof',list(range(20)),{},
                    min(os.sched_getaffinity(0)),Path(tmp))
            self.assertFalse(list(Path(tmp).rglob('execution.json')))

    def test_missing_timing_proof_stops_only_that_job_before_launch(self):
        cpus=execution.physical_cpus()[:2]
        if len(cpus)<2:self.skipTest('two physical cores required')
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
            root=Path(tmp);path,locks=self.fixture(root,[])
            measured=root/'must-not-exist';functional=root/'functional-done'
            def job(name,cpu,phase,target):
                return dict(id=name,experiment='E09',phase=phase,cpus=[cpu],
                    memory_bytes=4*inner.GIB,io_slots=1,depends_on=[],timeout_seconds=10,
                    intra=dict(timing_policy='require-qualified' if phase=='measurement' else 'serial'),
                    argv=[sys.executable,'-c','from pathlib import Path; import sys; Path(sys.argv[1]).touch()',str(target)])
            plan=json.loads(path.read_text());plan['jobs']=[job('timed',cpus[0],'measurement',measured),
                job('functional',cpus[1],'functional',functional)]
            write(path,plan);self.runtime(stack,root,locks)
            out=root/'experiments/results/validation/no-proof'
            self.assertFalse(campaign.run(path,out))
            self.assertFalse(measured.exists());self.assertTrue(functional.exists())
            recorded=json.loads((out/'state.json').read_text())['completed']
            self.assertEqual(recorded['timed']['state'],'NEEDS_NATIVE_QUALIFICATION')
            self.assertFalse(recorded['timed']['process_started'])
            self.assertEqual(recorded['functional']['state'],'EXECUTED')

    def test_dispatcher_table_and_real_build_workers_use_the_same_frozen_pools(self):
        cpus=execution.physical_cpus()[:8]
        if len(cpus)<8:self.skipTest('eight physical cores required')
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
            root=Path(tmp);script=root/'build_fixture.py'
            script.write_text('''import json,os,sys,time
from pathlib import Path
import intra_execution as intra
import performance_host as host
host.lock_paths=lambda:tuple(Path(p) for p in sys.argv[3:])
out=Path(sys.argv[2]);out.mkdir(parents=True)
authority=json.loads(os.environ['TXPLANE_SCHEDULE_AUTHORITY'])
assert (Path(authority['path']).parent/'schedule.md').is_file()
def task(index):
    start=time.time_ns();time.sleep(.1)
    return dict(index=index,start=start,end=time.time_ns(),cpus=sorted(os.sched_getaffinity(0)),jobs=os.environ['CARGO_BUILD_JOBS'])
rows=intra.parallel_map('fixture-build',range(4),task,phase='build',out=out)
(out/'result.json').write_text(json.dumps(rows))
''')
            path,locks=self.fixture(root,[])
            plan=json.loads(path.read_text())
            plan['jobs']=[self.job(name,pool,script,locks) for name,pool in [('a',cpus[:4]),('b',cpus[4:])]]
            # Two build workers per job need two 8 GiB reservations.
            for job in plan['jobs']:job['memory_bytes']=16*inner.GIB
            write(path,plan);self.runtime(stack,root,locks)
            schedule.inspect_plan(path,root/'resolved')
            out=root/'experiments/results/validation/execution'
            self.assertTrue(campaign.run(root/'resolved/schedule-plan.json',out))
            frozen=json.loads((out/'schedule-plan.json').read_text())
            table=json.loads((out/'schedule-state.json').read_text())
            graph=json.loads((out/'bindings.json').read_text())
            self.assertEqual(graph['authority']['sha256'],sha(out/'schedule-plan.json'))
            self.assertEqual(table['authority'],graph['authority'])
            intervals=[]
            for job,row in zip(frozen['jobs'],table['jobs']):
                values=json.loads((out/'jobs'/job['id']/'native/result.json').read_text())
                pools=job['intra_execution']['build_pools']
                self.assertTrue(all(v['cpus'] in pools for v in values))
                self.assertEqual(len({v['index'] for v in values}),4)
                self.assertEqual({v['jobs'] for v in values},{'2'})
                self.assertLess(max(v['start'] for v in values[:2]),min(v['end'] for v in values[:2]))
                self.assertEqual(row['effective_intra'],job['intra_execution'])
                visual=next(j for j in graph['jobs'] if j['id']==job['id'])
                self.assertEqual(visual['cpus'],job['cpus'])
                self.assertEqual(visual['build_pools'],pools)
                self.assertEqual(row['observed_intra'][0]['workers'],2)
                self.assertEqual(row['observed_intra'][0]['authority']['sha256'],sha(out/'schedule-plan.json'))
                intervals.append((min(v['start'] for v in values),max(v['end'] for v in values)))
            self.assertLess(max(a for a,b in intervals),min(b for a,b in intervals))

    def test_single_qualification_entry_activates_inner_sampling_and_reuses_controls(self):
        cpus=execution.discover_topology(2)['cpus']
        if len(cpus)<2:self.skipTest('two LLC domains required')
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
            root=Path(tmp);script=root/'sampling_fixture.py'
            script.write_text('''import os,sys,time
from pathlib import Path
import intra_execution as intra
import performance_host as host
from component_reuse import write
host.lock_paths=lambda:tuple(Path(p) for p in sys.argv[3:])
out=Path(sys.argv[2])
if sys.argv[1]=='verify':
    assert intra.read_plan(out,'E09-fixture')
else:
    plan=intra.measurement_plan('E09-fixture',list(range(20)),{'test_only':'fixed'},min(os.sched_getaffinity(0)),out,strata=['fixture']*20)
    def work(i,u,c):
        before=time.time_ns();time.sleep(.03);after=time.time_ns()
        return dict(ns=100,host_before={'unix_ns':before},host_after={'unix_ns':after})
    intra.measure(plan,work,out,metrics=lambda r:{'fixture_ns':r['ns']})
    write(out/'result.json',dict(concurrent=plan['concurrent'],mode=plan['mode']))
''')
            path,locks=self.fixture(root,[])
            spec=root/'inner-control.json'
            qualifier=root/'qualifier_fixture.py'
            qualifier.write_text('import argparse,json\nfrom pathlib import Path\nimport performance_host as host\n'
                +'host.lock_paths=lambda:tuple(map(Path,'+repr(list(map(str,locks)))+'))\n'
                +'from intra_qualification import qualify\np=argparse.ArgumentParser()\n'
                +'p.add_argument("--plan",type=Path);p.add_argument("--output",type=Path)\n'
                +'a=p.parse_args();qualify(json.loads(a.plan.read_text()),a.output)\n')
            stack.enter_context(patch.object(admission,'QUALIFIER',qualifier))
            write(spec,dict(argv=[sys.executable,'-B',str(script),'run','{output}',*map(str,locks)],
                verify_argv=[sys.executable,'-B',str(script),'verify','{output}',*map(str,locks)],
                schedules=['intra/E09-fixture/execution.json'],timeout_seconds=15))
            job=self.job('measure',cpus,script,locks,phase='measurement')
            job['intra']['controls']=[dict(path=str(spec),sha256=sha(spec))]
            plan=json.loads(path.read_text());plan['jobs']=[job];write(path,plan)
            self.runtime(stack,root,locks)
            schedule.inspect_plan(path,root/'resolved')
            base=root/'experiments/results/validation'
            try:
                qualified=admission.run(root/'resolved/schedule-plan.json',base/'qualification')
            except Exception:
                for error in (base/'qualification').rglob('*stderr*'):
                    print(error, error.read_text())
                raise
            self.assertEqual(qualified.name,'schedule-plan.json')
            self.assertTrue(campaign.run(qualified,base/'execution'))
            result=json.loads((base/'execution/jobs/measure/native/result.json').read_text())
            self.assertEqual(result,dict(concurrent=True,mode='normal'))
            replay=admission.run(qualified,base/'qualification-reuse')
            self.assertEqual(json.loads(replay.read_text())['jobs'][0]['intra']['qualifications'],
                json.loads(qualified.read_text())['jobs'][0]['intra']['qualifications'])
            self.assertEqual(json.loads((base/'qualification-reuse/qualification-stages.json').read_text())['executed'],[])


if __name__=='__main__':unittest.main()
