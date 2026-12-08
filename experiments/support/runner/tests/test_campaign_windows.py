"""Real processes and complete window boundaries; no performance qualification."""
from contextlib import ExitStack
import json
import multiprocessing
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import campaign_windows as windows
from component_reuse import sha


def worker(root, group, role, seconds, signal=None, fail=False):
    os.environ.update({windows.DIRECTORY:str(root), windows.GROUP:group, windows.SCOPE:'complete-block'})
    with windows.window(role, group):
        if signal:Path(signal).touch()
        time.sleep(seconds)
        if fail:raise ValueError('retained failure')


class WindowTests(unittest.TestCase):
    def start(self, root, group, role, seconds, signal=None):
        p=multiprocessing.get_context('fork').Process(target=worker,args=(root,group,role,seconds,signal))
        p.start();self.addCleanup(lambda:p.kill() if p.is_alive() else None)
        return p

    def wait_file(self,path):
        end=time.monotonic()+5
        while not Path(path).exists() and time.monotonic()<end:time.sleep(.005)
        self.assertTrue(Path(path).exists())

    def test_background_drains_whole_block_excludes_it_and_same_job_lanes_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);bg=self.start(root,'build','background',.15,root/'bg-ready')
            self.wait_file(root/'bg-ready')
            first=self.start(root,'sample','measurement',.25,root/'m-ready')
            self.wait_file(root/'m-ready')
            second=self.start(root,'sample','measurement',.1)
            late=self.start(root,'verify','background',.02)
            for p in (bg,first,second,late):p.join(5);self.assertEqual(p.exitcode,0)
            ref=windows.evidence(root)
            result=windows.verify(ref,measured=['sample'],background=['build','verify'])
            self.assertEqual(result['windows'],4);self.assertGreater(result['wait_seconds'],.05)
            rows=[json.loads(s) for s in Path(ref['path']).read_text().splitlines() if json.loads(s)['event']=='END']
            timed=[r for r in rows if r['role']=='measurement']
            self.assertLess(max(r['started_ns'] for r in timed),min(r['finished_ns'] for r in timed))
            self.assertEqual(json.loads((root/'state.json').read_text())['holders'],{})

    def test_isolated_io_windows_share_budget_but_never_memory_or_physical_cores(self):
        from campaign_policy import resource_fit
        timed=dict(phase='measurement',measurement_scope='complete-block',cpus=[0],io_slots=8,memory_bytes=4)
        build=dict(phase='build',cpus=[1],io_slots=4,memory_bytes=8)
        plan=dict(resources=dict(io_slots=8,memory_bytes=12))
        self.assertTrue(resource_fit([timed,build],plan,{0:0,1:1}))
        self.assertFalse(resource_fit([timed,build],plan,{0:0,1:0}))
        self.assertFalse(resource_fit([timed,build],dict(resources=dict(io_slots=8,memory_bytes=11)),{0:0,1:1}))
        timed['measurement_scope']='job'
        self.assertFalse(resource_fit([timed,build],plan,{0:0,1:1}))

    def test_trace_cannot_be_rebound_to_a_different_process_attempt(self):
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,{windows.DIRECTORY:tmp,windows.GROUP:'sample',windows.SCOPE:'complete-block'}):
            with windows.window():pass
            with self.assertRaisesRegex(ValueError,'different process'):
                windows.verify(windows.evidence(tmp),intervals={'sample':(0,1)})

    def test_failed_or_tampered_windows_cannot_qualify(self):
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,{windows.DIRECTORY:tmp,windows.GROUP:'native',windows.SCOPE:'complete-block'}):
            with self.assertRaisesRegex(ValueError,'retained'):
                with windows.window():raise ValueError('retained')
            with self.assertRaisesRegex(ValueError,'failed'):windows.evidence(tmp)
            ref=dict(path=str(Path(tmp)/'events.jsonl'),sha256='0'*64,policy=windows.POLICY)
            with self.assertRaisesRegex(ValueError,'changed'):windows.verify(ref)

    def test_dead_owner_is_never_pruned_or_used_to_grant_a_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);owner=self.start(root,'native','measurement',30,root/'ready')
            self.wait_file(root/'ready');owner.kill();owner.join()
            with self.assertRaisesRegex(ValueError,'unclosed'):windows.evidence(root)
            windows.abort(root,'owner failed')
            with patch.dict(os.environ,{windows.DIRECTORY:str(root),windows.GROUP:'later',windows.SCOPE:'complete-block'}):
                with self.assertRaisesRegex(ValueError,'aborted'):
                    with windows.window('background'):self.fail('entered dead owner window')

    def test_background_wrapper_propagates_failure_and_cleans_before_releasing(self):
        import subprocess,sys
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            env,argv=windows.setup(os.environ,dict(id='build',phase='build',timeout_seconds=3),root,
                                   [sys.executable,'-c','raise SystemExit(7)'])
            result=subprocess.run(argv,env=env,capture_output=True)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(json.loads((root/'state.json').read_text())['holders'],{})
            with self.assertRaisesRegex(ValueError,'failed'):windows.evidence(root)

    def test_mixed_window_percentage_and_trace_are_independently_replayed(self):
        import campaign_mixed as mixed
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,{windows.DIRECTORY:tmp,windows.GROUP:'sample',windows.SCOPE:'complete-block'}):
            with windows.window():pass
            serial=windows.evidence(tmp)
            # Freeze serial proof before a distinct concurrent collection.
            saved=Path(tmp)/'serial.jsonl';saved.write_bytes(Path(serial['path']).read_bytes())
            serial['path']=str(saved)
            os.environ[windows.GROUP]='build'
            with windows.window('background'):pass
            concurrent=windows.evidence(tmp)
            jobs={'sample':dict(phase='measurement',measurement_scope='complete-block'),'build':dict(phase='build')}
            pair=dict(serial={'sample':dict(windows=serial)},concurrent={n:dict(windows=concurrent) for n in jobs})
            with patch.object(mixed,'sample',side_effect=[(100,(0,1)),(102,(0,1)),(None,(0,1))]):
                self.assertAlmostEqual(mixed.evaluate_pair(list(jobs),jobs,dict(anchor='sample',entrant='build'),pair),2)


class CoordinatorWindows(unittest.TestCase):
    def test_real_coordinator_uses_complete_blocks_and_preserves_background_work(self):
        import sys
        import branch_campaign as campaign
        import campaign_policy as policy
        import intra_execution as intra
        from component_reuse import write
        from test_campaign_unified import UnifiedScheduleTests
        cpus=intra.physical_cpus()[:2]
        if len(cpus)<2:self.skipTest('two physical cores required')
        helper=UnifiedScheduleTests()
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
            root=Path(tmp);script=root/'native.py'
            script.write_text("""import os,sys,time
from pathlib import Path
import performance_host as host
import intra_execution as intra
host.lock_paths=lambda:tuple(Path(p) for p in sys.argv[3:])
out=Path(sys.argv[2]);out.mkdir()
if sys.argv[1]=='build':
    time.sleep(.15);(out/'done').touch()
else:
    time.sleep(.04)
    plan=intra.measurement_plan('E07-fixture',[1,2,3],{},min(os.sched_getaffinity(0)),out)
    def block(i,u,c):
        time.sleep(.02);return {'native':1}
    intra.measure(plan,block,out,metrics=lambda r:r)
""")
            path,locks=helper.fixture(root,[])
            jobs=[]
            for name,cpu,phase in [('sample',cpus[0],'measurement'),('build',cpus[1],'functional')]:
                jobs.append(dict(id=name,experiment='E07',phase=phase,cpus=[cpu],build_jobs=1,
                    memory_bytes=4*1024**3,io_slots=1,depends_on=[],timeout_seconds=10,
                    measurement_scope='complete-block' if phase=='measurement' else 'job',
                    intra=dict(timing_policy='serial'),argv=[sys.executable,'-B',str(script),name,'{output}/native',*map(str,locks)]))
            plan=json.loads(path.read_text());plan['jobs']=jobs;write(path,plan)
            helper.runtime(stack,root,locks)
            # Explicit engineering fixture; this does not manufacture a native proof.
            stack.enter_context(patch.object(policy,'qualified',return_value=policy.Admission(dynamic=[frozenset(['sample','build'])])))
            out=root/'experiments/results/validation/gated'
            self.assertTrue(campaign.run(path,out))
            result=json.loads((out/'measurement-windows/summary.json').read_text())
            self.assertEqual(result['windows'],4)
            self.assertTrue((out/'jobs/build/native/done').is_file())
            self.assertGreater(result['wait_seconds'],0)
