"""Mixed-control provenance and real scheduler processes; never paper samples."""
from contextlib import contextmanager
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import branch_campaign as campaign
import campaign_calibration as calibration
import campaign_mixed as mixed
import campaign_policy as policy
import campaign_schedule as schedule
import campaign_recommend as recommendation
from campaign_integrity import InputWatch
import performance_host as host
from test_campaign_paper import job


def spec():
    return dict(argv=['fixture','{output}'],summary='summary.json',metric=['ns'],
        window=dict(start=['start_ns'],end=['end_ns']),checks=[
            dict(role='acceptance',path=['status'],equals='PASS'),
            dict(role='artifact',path=['artifact'],equals='fixture'),
            dict(role='input',path=['input'],equals='fixture'),
            dict(role='window',path=['window'],equals='fixture'),
            dict(role='recipe',path=['recipe'],equals='fixture'),
            dict(role='work',path=['work'],minimum=1)])


def plan(jobs,groups=()):
    for item in jobs:item.setdefault('calibration',spec())
    return dict(schema='txplane.branch-campaign.v1',profile='paper',jobs=jobs,
        resources=dict(memory_bytes=1000,io_slots=4),environment={},
        dynamic_cohorts=[dict(jobs=list(g),launch_delay_seconds=.12) for g in groups])


class DynamicSelection(unittest.TestCase):
    physical={c:(0,c) for c in range(4)}

    def resolve(self,jobs,groups=()):
        p=policy.resolve(plan(jobs,groups),self.physical,self.physical)
        campaign.validate(p,self.physical,self.physical)
        return p

    def ready(self,p,records=None,active=(),admitted=()):
        return campaign.ready_jobs(p['jobs'],records or {},list(active),self.physical,plan=p,
                                   groups=policy.Admission(dynamic=list(map(frozenset,admitted))))

    def test_e01_finishes_e02_compiles_then_e03_joins_and_reverse_join(self):
        a=job('e01','functional','E01');b=job('e02-build','build','E02');m=job('e03','measurement','E03')
        m['depends_on']=['e01'];m['cpus']=[0]
        pair=['e02-build','e03'];p=self.resolve([a,b,m],[pair]);a,b,m=p['jobs']
        done={'e01':dict(state='EXECUTED')}
        self.assertEqual(self.ready(p,done,[b],[pair]),[m])
        self.assertEqual(self.ready(p,done,[m],[pair]),[b])
        self.assertEqual(self.ready(p,done,[b]),[])
        self.assertEqual(self.ready(p,{},[b],[pair]),[a])  # The dependency still matters.

    def test_rejected_timing_candidate_does_not_reserve_resources(self):
        b=job('running','build');m=job('not-qualified');f=job('ready','functional')
        m['cpus']=f['cpus']=[1]
        p=self.resolve([b,m,f]);b,m,f=p['jobs']
        self.assertEqual(self.ready(p,active=[b]),[f])

    def test_pairs_do_not_authorize_a_triple_or_untested_exit_state(self):
        jobs=[job('m'),job('b','build'),job('c','functional')]
        groups=[['m','b'],['m','c'],['m','b','c']];p=self.resolve(jobs,groups);m,b,c=p['jobs']
        self.assertEqual(self.ready(p,active=[m,b],admitted=groups[:2]),[])
        self.assertEqual(self.ready(p,active=[m,b],admitted=groups),[c])
        self.assertEqual(self.ready(p,active=[m,b],admitted=[groups[0],groups[2]]),[])
        with self.assertRaisesRegex(ValueError,'subsets'):
            self.resolve(jobs,[groups[2]])

    def test_memory_cpu_io_target_budgets_and_recovery(self):
        pair=['m','b'];p=self.resolve([job('m'),job('b','build')],[pair]);m,b=p['jobs']
        with patch.object(policy,'available_memory',return_value=50):self.assertEqual(self.ready(p,active=[b],admitted=[pair]),[])
        self.assertEqual(self.ready(p,active=[b],admitted=[pair]),[m])
        for field,value in (('memory_bytes',150),('io_slots',1)):
            changed=copy.deepcopy(p);changed['resources'][field]=value
            self.assertEqual(self.ready(changed,active=[b],admitted=[pair]),[])
        p['jobs'][0]['exclusive_resources']=p['jobs'][1]['exclusive_resources']=['shared-target']
        self.assertEqual(self.ready(p,active=[b],admitted=[pair]),[])

    def test_e10_barrier_for_every_phase_and_no_later_queue_insertion(self):
        for phase in policy.PHASES:
            with self.subTest(phase=phase):
                p=self.resolve([job('e10',phase,'E10'),job('other','build'),job('later','functional')])
                e10,other,later=p['jobs']
                self.assertEqual(self.ready(p,active=[other]),[])
                self.assertEqual(self.ready(p,active=[e10]),[])
                self.assertEqual(self.ready(p),[e10])
                with self.assertRaisesRegex(ValueError,'E10'):
                    self.resolve([job('e10','measurement','E10'),job('m')],[['e10','m']])

    def test_dependency_cannot_overlap_and_zero_work_cannot_calibrate(self):
        m,b=job('m'),job('b','build');m['depends_on']=['b']
        with self.assertRaisesRegex(ValueError,'dependent'):
            self.resolve([m,b],[['m','b']])
        m['depends_on']=[];b['calibration']=spec();b['calibration']['checks'][-1]['minimum']=0
        with self.assertRaisesRegex(ValueError,'positive actual work'):
            self.resolve([m,b],[['m','b']])

    def test_compiler_budget_matches_native_configuration_and_preserves_semantics(self):
        sys.path.insert(0,str(campaign.ROOT/'scripts'))
        from txplane_config import resolve
        from control_execution import driver_environment
        for count in (1,2,4):
            item=job('b','build');item['cpus']=list(range(count))
            parent = dict(TXPLANE_ACCEPTANCE_BUILD_JOBS='4', TXPLANE_CONFIG_BUILD_JOBS='4', CARGO_BUILD_JOBS='4',
                          TXPLANE_CONFIG_CLI=json.dumps({'build.parallelism.build_jobs':4, 'build.parallelism.test_jobs':2}))
            p=self.resolve([item]);env=mixed.environment(parent,p['jobs'][0],Path('/fixture'))
            self.assertEqual(env['CARGO_BUILD_JOBS'],str(count))
            default=resolve(root=campaign.ROOT,overrides={'build.parallelism.test_jobs':2},env={},cpus=list(range(count)))
            actual=resolve(root=campaign.ROOT,env=env,cpus=list(range(count)))
            self.assertEqual(actual['effective']['build']['parallelism']['build_jobs'],count)
            self.assertEqual(actual['effective']['build']['parallelism']['test_jobs'],2)
            self.assertEqual(parent['CARGO_BUILD_JOBS'],'4')
            self.assertEqual(default['projections'],actual['projections'])
            with patch.dict(os.environ,env,clear=True):
                self.assertNotIn('TXPLANE_CONFIG_CLI',driver_environment())
        item['build_jobs']=8
        with self.assertRaisesRegex(ValueError,'limit of four'):self.resolve([item])
        env={'TXPLANE_CONFIG_CLI':json.dumps({'build.parallelism.build_jobs':2,'vm.backend_build':'bad-override'})}
        with patch.dict(os.environ,env,clear=True):
            self.assertEqual(json.loads(driver_environment()['TXPLANE_CONFIG_CLI']),{'vm.backend_build':'bad-override'})

    def test_direct_e10_entry_cannot_escape_and_finite_functional_catalogs_can_overlap(self):
        for argv in (['python','e10_orchestrator.py'],['run.sh','all','E10']):
            item=job('wrong','measurement');item['argv']=argv
            with self.assertRaisesRegex(ValueError,'E10'):self.resolve([item])
        for experiment in ('E01','E02','E05','E08'):
            item=job('finite','functional',experiment);item['argv']=['run.sh','all',experiment]
            self.resolve([item])


class NativeControlEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which('cc'):raise unittest.SkipTest('requires a real local C compiler')
        cls.temp=tempfile.TemporaryDirectory();cls.root=Path(cls.temp.name)
        cls.addClassCleanup(cls.temp.cleanup)
        cls.topology=policy.host_topology(sorted(os.sched_getaffinity(0)))
        if len({(v['cpu_package_id'],v['cpu_core_id']) for v in cls.topology.values()})<2:
            raise unittest.SkipTest('requires two physical cores')
        code=cls.root/'control.py'
        code.write_text('''import json,sys,time,subprocess,os
from pathlib import Path
folder=Path(sys.argv[1]);folder.mkdir(exist_ok=True)
kind,role=sys.argv[2:4]
start=time.time_ns();work=0
if kind=='compiler':
    assert os.environ.get('TXPLANE_ARTIFACT_POLICY')!='reuse-only'
    source=folder/'unit.c';source.write_text('int answer(void) { return 42; }\\n')
    until=time.monotonic()+(.8 if role=='resident' else 0)
    while True:
        subprocess.run(['cc','-c',str(source),'-o',str(folder/'unit.o')],check=True)
        work+=1
        if time.monotonic()>=until:break
else:
    assert os.environ['TXPLANE_ARTIFACT_POLICY']=='reuse-only'
    until=time.monotonic()+.3
    while time.monotonic()<until:work+=1
end=time.time_ns()
(folder/'summary.json').write_text(json.dumps(dict(status='PASS',artifact='fixture',input='fixture',
    recipe='fixture',window='fixture',work=work,ns=100,start_ns=start,end_ns=end)))
''')
        m,b=job('measure'),job('compile','build','E05')
        for item,kind in ((m,'measurement'),(b,'compiler')):
            item['calibration']=spec()
            item['calibration']['argv']=[sys.executable,str(code),'{output}',kind,'anchor']
            item['calibration']['variants']={role:dict(argv=[sys.executable,str(code),'{output}',kind,role])
                                            for role in ('resident','transient')}
        p=plan([m,b],[['measure','compile']]);owner=cls.root/'owner.json'
        owner.write_text(json.dumps(dict(activity_lock=str(cls.root/'activity.lock'))))
        p.update(resource_owner=str(owner),input_files={str(code):policy.sha(code)})
        file=cls.root/'plan.json';file.write_text(json.dumps(p));out=cls.root/'experiments/results/validation/control'
        locks=(cls.root/'activity.lock',cls.root/'checkout.lock')
        for lock in locks:lock.touch()
        with patch.object(campaign,'ROOT',cls.root),patch.object(host,'lock_paths',return_value=locks), \
             patch('build_storage.record_source',return_value=dict(files={},dirty=False)), \
             patch('build_storage.source_identity',return_value={}), \
             patch('e07_g4_resource_gate.require_released',return_value={}), \
             patch.dict(os.environ,TXPLANE_TIMING_LOG=str(cls.root/'timing.md')):
            admitted=calibration.run(file,out)
        cls.plan=json.loads(admitted.read_text());cls.record=json.loads((out/'qualification.json').read_text())

    def test_real_compiler_resident_and_transient_windows_qualify(self):
        admitted=policy.qualified(self.plan,self.topology)
        self.assertEqual(admitted.dynamic,[{'measure','compile'}]);self.assertEqual(len(admitted.decisions),2)
        self.assertTrue(all(r['status']=='PASS' for r in admitted.decisions))
        self.assertEqual(mixed.budget(self.plan)['dynamic'][0]['paired_blocks'],20)

    @contextmanager
    def altered(self,cohort_case,job_name,mutate):
        proof=copy.deepcopy(self.record)
        sample=proof['dynamic_cohorts'][0]['cases'][cohort_case]['pairs'][0]['concurrent'][job_name]
        path=Path(sample['path']);original=path.read_bytes();value=json.loads(original);mutate(value,proof)
        path.write_text(json.dumps(value));sample['sha256']=policy.sha(path)
        try:yield proof
        finally:path.write_bytes(original)

    def test_self_rehashed_cache_hit_and_nonoverlap_are_rejected(self):
        with self.altered(0,'compile',lambda row,proof:row.update(work=0)) as proof:
            with self.assertRaisesRegex(ValueError,'work'):mixed.qualified(self.plan,proof)
        with self.altered(1,'compile',lambda row,proof:row.update(start_ns=row['end_ns']-1)) as proof:
            # Still a nonempty interval inside the anchor; make the anchor end before it.
            anchor=proof['dynamic_cohorts'][0]['cases'][1]['pairs'][0]['concurrent']['measure']
            p=Path(anchor['path']);original=p.read_bytes();row=json.loads(original)
            row['end_ns']=row['start_ns']+1;p.write_text(json.dumps(row));anchor['sha256']=policy.sha(p)
            try:
                with self.assertRaisesRegex(ValueError,'inside the native'):mixed.qualified(self.plan,proof)
            finally:p.write_bytes(original)

    def test_missing_transition_or_pair_does_not_silently_fall_back_to_pass(self):
        proof=copy.deepcopy(self.record);proof['dynamic_cohorts'][0]['cases'].pop()
        with self.assertRaisesRegex(ValueError,'transition coverage'):mixed.qualified(self.plan,proof)
        proof=copy.deepcopy(self.record);proof['dynamic_cohorts'][0]['cases'][0]['pairs'].pop()
        with self.assertRaisesRegex(ValueError,'exactly ten'):mixed.qualified(self.plan,proof)

    def test_actual_compile_flags_and_plan_environment_bind_qualification(self):
        changed=copy.deepcopy(self.plan);changed['environment']['RUSTFLAGS']='-C opt-level=0'
        with self.assertRaisesRegex(ValueError,'different inputs/resources'):policy.qualified(changed,self.topology)

    def test_independent_pairs_and_effect_rejection_are_replayed(self):
        proof=copy.deepcopy(self.record);pairs=proof['dynamic_cohorts'][0]['cases'][0]['pairs']
        pairs[1]=copy.deepcopy(pairs[0])
        with self.assertRaisesRegex(ValueError,'independent'):mixed.qualified(self.plan,proof)
        proof=copy.deepcopy(self.record);originals=[]
        try:
            for pair in proof['dynamic_cohorts'][0]['cases'][0]['pairs']:
                sample=pair['concurrent']['measure'];path=Path(sample['path'])
                originals.append((path,path.read_bytes()));row=json.loads(path.read_text());row['ns']=102
                path.write_text(json.dumps(row));sample['sha256']=policy.sha(path)
            groups,decisions=mixed.qualified(self.plan,proof)
            self.assertEqual(groups,[])
            self.assertTrue(any(r['status']!='PASS' for r in decisions))
        finally:
            for path,data in originals:path.write_bytes(data)

    def test_verified_qualification_reuses_raw_without_starting_any_controls(self):
        file=self.root/'reuse-plan.json';file.write_text(json.dumps(self.plan))
        out=self.root/'experiments/results/validation/reused'
        with patch.object(campaign,'ROOT',self.root), \
             patch.object(subprocess,'Popen',side_effect=AssertionError('reuse must not run controls')), \
             patch.dict(os.environ,TXPLANE_TIMING_LOG=str(self.root/'reuse-timing.md')):
            admitted=calibration.run(file,out)
        self.assertEqual(json.loads(admitted.read_text())['qualification'],self.plan['qualification'])
        self.assertEqual(json.loads((out/'reuse.json').read_text())['executed_controls'],0)
        self.assertEqual(json.loads((out/'completion.json').read_text())['status'],'PASS')


class LivePipeline(unittest.TestCase):
    def execute(self,root,*,failure=False,reverse=False):
        code=root/'task.py'
        code.write_text('''import json,sys,time,os
from pathlib import Path
name,duration,code,witness=sys.argv[1:5]
data=dict(start=time.time_ns(),cpus=sorted(os.sched_getaffinity(0)),policy=os.getenv('TXPLANE_ARTIFACT_POLICY'),arguments=sys.argv[5:])
Path(__file__).with_name(name+'-started.json').write_text(json.dumps(data))
if witness != '-':
    peer = Path(__file__).with_name(witness)
    deadline = time.monotonic() + 10
    while not peer.exists():
        if time.monotonic() >= deadline:
            raise TimeoutError(f'{name} timed out waiting for {witness}')
        time.sleep(.01)
time.sleep(float(duration));data['end']=time.time_ns()
Path(__file__).with_name(name+'.json').write_text(json.dumps(data))
sys.exit(int(code))
''')
        topology=policy.host_topology(sorted(os.sched_getaffinity(0)))
        cores=list(dict.fromkeys((v['cpu_package_id'],v['cpu_core_id']) for v in topology.values()))
        if len(cores)<3:self.skipTest('requires three physical cores')
        cpus=[next(c for c,v in topology.items() if (v['cpu_package_id'],v['cpu_core_id'])==core) for core in cores[:3]]
        a,b,m,end=(job('e01','functional','E01'),job('e02','build','E02'),job('e03'),job('e10','measurement','E10'))
        a['cpus']=[cpus[0]];b['cpus']=[cpus[1]];m['cpus']=[cpus[0]]
        m['depends_on']=['e01'];end['depends_on']=['e02','e03']
        if reverse:
            a['cpus']=[cpus[1]];b['depends_on']=['e01'];m['depends_on']=[]
        jobs=[a,b,m,end]
        # Keep the resident job alive until the real dispatcher launches its peer.
        resident, witness = ('e03', 'e02-started.json') if reverse else ('e02', 'e03.json')
        for item,seconds,rc in ((a,.12,0),(b,.7,7 if failure else 0),(m,.6 if reverse else .16,0),(end,.03,0)):
            wait_for = witness if item['id'] == resident else '-'
            item['argv']=[sys.executable,str(code),item['id'],str(seconds),str(rc),wait_for,'{output}/native','{campaign}']
        cohorts=[['e02','e03']]+([['e01','e03']] if reverse else [])
        proof=root/'unit-proof.json';proof.write_text('{}')
        p=plan(jobs,cohorts);p.update(poll_seconds=.02,qualification=str(proof),resource_owner=str(root/'owner.json'))
        (root/'owner.json').write_text(json.dumps(dict(activity_lock=str(root/'activity.lock'))))
        file=root/'plan.json';file.write_text(json.dumps(p));out=root/'experiments/results/validation/run'
        locks=(root/'activity.lock',root/'checkout.lock')
        for lock in locks:lock.touch()
        source=dict(files={},layout={},dirty=False,base_commit='fixture')
        def outside_measurement(value):
            self.assertFalse((root/'e03-started.json').exists() and not (root/'e03.json').exists(),
                             'full repository/proof replay must not run beside an active measurement')
            return value
        with patch.object(campaign,'ROOT',root),patch.object(host,'lock_paths',return_value=locks), \
             patch.object(campaign,'record_source',return_value=source),patch.object(campaign,'source_identity',side_effect=lambda _:outside_measurement({})), \
             patch.object(campaign,'source_layout',return_value={}),patch.object(campaign,'require_released',return_value={}), \
             patch.object(policy,'qualified',side_effect=lambda *_:outside_measurement(policy.Admission(dynamic=list(map(set,cohorts))))), \
             patch.dict(os.environ,TXPLANE_TIMING_LOG=str(root/'timing.md')):
            completed=campaign.run(file,out)
        return completed,out

    def test_real_dependency_driven_join_then_e10_runs_alone(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);completed,out=self.execute(root)
            rows={n:json.loads((root/(n+'.json')).read_text()) for n in ('e01','e02','e03','e10')}
            self.assertTrue(completed)
            self.assertLess(rows['e01']['end'],rows['e03']['start'])
            self.assertLess(rows['e03']['start'],rows['e02']['end'])
            self.assertGreater(rows['e10']['start'],max(rows[n]['end'] for n in ('e01','e02','e03')))
            self.assertEqual(rows['e03']['policy'],'reuse-only');self.assertNotEqual(rows['e02']['policy'],'reuse-only')
            self.assertEqual(rows['e01']['cpus'],rows['e03']['cpus'])
            self.assertIn('EXECUTION_COMPLETED',(out/'schedule.md').read_text())
            launch=json.loads((out/'jobs/e03/launch.json').read_text())
            self.assertEqual(launch['concurrent_with'],['e02'])
            self.assertEqual(rows['e03']['arguments'],[str(out/'jobs/e03/native'),'run'])

    def test_compilation_joins_active_measurement_without_full_tree_or_proof_reads(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);completed,out=self.execute(root,reverse=True)
            self.assertTrue(completed)
            m=json.loads((root/'e03.json').read_text());b=json.loads((root/'e02.json').read_text())
            self.assertLess(m['start'],b['start']);self.assertLess(b['start'],m['end'])
            launch=json.loads((out/'jobs/e02/launch.json').read_text())
            self.assertEqual(launch['concurrent_with'],['e03'])

    def test_late_background_failure_invalidates_overlapping_measurement(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);completed,out=self.execute(root,failure=True)
            self.assertFalse(completed);self.assertFalse((root/'e10.json').exists())
            state=json.loads((out/'state.json').read_text())
            self.assertFalse(state['completed']['e03']['concurrency_valid'])
            self.assertEqual(state['completed']['e10']['state'],'DEPENDENCY_FAILED')
            self.assertIn('INVALID_CONCURRENCY',(out/'schedule.md').read_text())

    def test_exited_parent_cannot_leave_a_worker_for_the_next_lane(self):
        from campaign_process import finish,remaining_group
        proc=subprocess.Popen([sys.executable,'-c',
            'import subprocess; subprocess.Popen(["sleep","60"])'],start_new_session=True)
        try:
            proc.wait(timeout=5)
            self.assertTrue(finish(proc));self.assertEqual(remaining_group(proc),[])
        finally:
            if proc.poll() is None:campaign.terminate_group(proc)
            finish(proc)


class HostSchedule(unittest.TestCase):
    def test_real_host_proposal_binds_commands_and_inspection_without_running(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);proposal=recommendation.recommend(root/'proposed')
            rows={r['id']:r for r in proposal['jobs']}
            self.assertNotIn('E04',{r['experiment'] for r in rows.values()})
            self.assertLessEqual(max(r['build_jobs'] for r in rows.values()),4)
            names=('e01-build','e01-functional','e01-verify','e10-exclusive')
            jobs=[dict(id=n,argv=['true'],timeout_seconds=60) for n in names]
            p=dict(schema='txplane.branch-campaign.v1',profile='paper',jobs=jobs,environment={})
            path=root/'commands.json';path.write_text(json.dumps(p));resources=root/'proposed/resource-proposal.json'
            with patch.object(subprocess,'Popen',side_effect=AssertionError('inspection must not execute experiments')):
                resolved=schedule.inspect_plan(path,root/'resolved',proposal_path=resources)
            by_id={j['id']:j for j in resolved['jobs']}
            self.assertNotIn('E04',{j['experiment'] for j in resolved['jobs']})
            self.assertEqual(by_id['e10-exclusive']['depends_on'],[])
            self.assertEqual(set(by_id['e10-exclusive']['wait_for']),set(names)-{'e10-exclusive'})
            self.assertEqual(by_id['e01-build']['cpus'],rows['e01-build']['cpus'])
            self.assertIn('PLANNED_NOT_EXECUTED',(root/'resolved/schedule.md').read_text())
            missing=copy.deepcopy(p);missing['jobs']=missing['jobs'][1:]
            with self.assertRaisesRegex(ValueError,'prerequisites'):
                recommendation.bind(missing,resources,policy.host_topology(sorted(os.sched_getaffinity(0))))
            with self.assertRaisesRegex(ValueError,'different host'):
                recommendation.bind(p,resources,{})
            refreshed=recommendation.recommend(root/'refreshed',reuse=resources)
            self.assertEqual(refreshed['lanes'],proposal['lanes'])
            self.assertEqual(refreshed['jobs'],proposal['jobs'])
            self.assertEqual(refreshed['resources'],proposal['resources'])


class FrozenInputs(unittest.TestCase):
    def test_reads_and_unrelated_outputs_are_allowed_without_rereading_input_content(self):
        with tempfile.TemporaryDirectory() as directory:
            file=Path(directory)/'input';file.write_text('fixed')
            guard=InputWatch([file]);self.addCleanup(guard.close)
            file.read_bytes();(file.parent/'output').write_text('new')
            with patch.object(Path,'read_bytes',side_effect=AssertionError('no full hash in live guard')):
                guard.check()

    def test_inplace_atomic_replacement_symlink_and_hardlink_changes_are_detected(self):
        for action in ('inplace','replace','symlink','hardlink'):
            with self.subTest(action=action),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);file=root/'input';file.write_text('fixed')
                link=root/'link';link.symlink_to(file)
                guard=InputWatch([link]);self.addCleanup(guard.close)
                if action=='inplace':file.write_text('new');file.write_text('fixed')
                elif action=='replace':
                    other=root/'replacement';other.write_text('fixed');other.replace(file)
                elif action=='symlink':
                    link.unlink();link.symlink_to(root/'missing')
                else:
                    os.link(file,root/'alias');(root/'alias').write_text('changed')
                with self.assertRaisesRegex(ValueError,'frozen campaign input'):guard.check()

    def test_notification_overflow_is_not_silently_accepted(self):
        import struct
        guard=InputWatch([]);self.addCleanup(guard.close)
        with patch('campaign_integrity.os.read',return_value=struct.pack('iIII',-1,0x4000,0,0)):
            with self.assertRaisesRegex(ValueError,'overflowed'):guard.check()


if __name__=='__main__':unittest.main()
