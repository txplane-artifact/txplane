"""CPU ownership, real process scheduling, failure retention and qualification gates."""
from contextlib import contextmanager
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import intra_execution as intra
from component_reuse import write

@contextmanager
def fake_lease(**kwargs):
    yield ()


class IntraExecutionTests(unittest.TestCase):
    def test_serial_allocation_cannot_silently_drop_a_sample(self):
        for cpus in ([0], [0,1,2]):
            with self.assertRaisesRegex(ValueError, 'one CPU assignment'):
                intra.serial_results(['first','second'], cpus, self.fail, on_failure=self.fail)

    def test_fallback_is_serial_and_does_not_create_a_qualification(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,{},clear=False):
            os.environ.pop('TXPLANE_INTRA_MODE',None)
            os.environ.pop('TXPLANE_INTRA_QUALIFICATION',None)
            cpu=min(os.sched_getaffinity(0))
            plan=intra.measurement_plan('E07-test',[['A','B'],['B','A']],{'driver':'frozen'},cpu,Path(tmp))
            self.assertFalse(plan['concurrent'])
            self.assertEqual(plan['cpus'],[cpu,cpu])
            self.assertIsNone(plan['qualification'])
            with self.assertRaisesRegex(ValueError,'E10'):
                intra.measurement_plan('E10',[{}],{},cpu,Path(tmp))

    def test_real_workers_have_fixed_cpus_and_ordered_pairs(self):
        cpus=intra.physical_cpus()[:2]
        if len(cpus)<2:self.skipTest('two physical cores required')
        with tempfile.TemporaryDirectory() as tmp, patch.object(intra,'exclusive',fake_lease), \
             patch.object(intra,'lease_environment',return_value={}), \
             patch.object(intra,'allocations',return_value=[[c] for c in cpus]):
            def task(i):
                start=time.time_ns()
                time.sleep(.04 if i==0 else .01)
                return dict(id=i,cpu=list(os.sched_getaffinity(0)),start=start,end=time.time_ns())
            rows=intra.parallel_map('test',range(6),task,out=Path(tmp))
            self.assertEqual([r['id'] for r in rows],list(range(6)))
            for r in rows:self.assertIn(r['cpu'],[[c] for c in cpus])
            for cpu in cpus:
                lane=sorted((r for r in rows if r['cpu']==[cpu]),key=lambda r:r['start'])
                for a,b in zip(lane,lane[1:]):self.assertGreaterEqual(b['start'],a['end'])
            self.assertEqual(rows[2]['cpu'],rows[1]['cpu'])  # Free worker takes the next unit.
            self.assertLess(max(rows[0]['start'],rows[1]['start']),min(rows[0]['end'],rows[1]['end']))

    def test_no_retry_or_success_when_worker_fails(self):
        cpus=intra.physical_cpus()[:2]
        if len(cpus)<2:self.skipTest('two physical cores required')
        with tempfile.TemporaryDirectory() as tmp, patch.object(intra,'exclusive',fake_lease), \
             patch.object(intra,'lease_environment',return_value={}), \
             patch.object(intra,'allocations',return_value=[[c] for c in cpus]):
            def task(i):
                Path(tmp,f'attempt-{i}').write_text('attempt')
                if i==1:raise ValueError('retained native failure')
                return i
            with self.assertRaisesRegex(ValueError,'incomplete'):
                intra.parallel_map('failure',range(3),task,out=Path(tmp))
            record=json.loads(Path(tmp,'intra/failure/execution.json').read_text())
            self.assertEqual(len(record['failures']),1)
            self.assertEqual(record['failures'][0]['index'],1)
            self.assertEqual(len(list(Path(tmp).glob('attempt-*'))),3)

    def test_failure_receipt_visible_before_an_independent_build_finishes(self):
        cpus = sorted(os.sched_getaffinity(0))[:2]
        if len(cpus)<2: self.skipTest('two CPUs required')
        with tempfile.TemporaryDirectory() as tmp, patch.object(intra,'exclusive',fake_lease), \
             patch.object(intra,'lease_environment',return_value={}), \
             patch.object(intra,'allocations',return_value=[[c] for c in cpus]):
            out = Path(tmp)
            folder = out/'intra/E09-functional-builds'
            def build(config):
                if config['case']['id'] == 'E09-COUNTER':
                    raise ValueError('deliberate build failure')
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    for receipt in (folder/'failures').glob('*.json'):
                        failure = json.loads(receipt.read_bytes())
                        self.assertEqual((failure['index'],failure['unit'],failure['phase']),
                                         (1,'E09-COUNTER','build'))
                        self.assertIn('deliberate build failure', failure['error'])
                        self.assertFalse((folder/'execution.json').exists())
                        return 'other build completed'
                    time.sleep(.01)
                raise AssertionError('sibling still cannot see the build failure')
            units = [dict(case=dict(id=case)) for case in ('E09-TRANSFER','E09-COUNTER')]
            with self.assertRaisesRegex(ValueError,'incomplete build'):
                intra.parallel_map('E09-functional-builds',units,build,phase='build',out=out,
                                   identify=lambda item:item['case']['id'])
            final = json.loads((folder/'execution.json').read_bytes())
            self.assertEqual([r['value']['value'] for r in final['results']], ['other build completed'])
            self.assertEqual(len(final['failures']), 1)

    def test_nested_workers_do_not_multiply_and_lease_affinity_is_respected(self):
        with patch.dict(os.environ,{'TXPLANE_INTRA_CHILD':'parent','TXPLANE_INTRA_WORKERS':'8'}):
            self.assertEqual(len(intra.allocations('build',100)),1)

    def test_qualification_identity_binds_bytes_not_git_or_output_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            cpu=min(os.sched_getaffinity(0));a=Path(tmp,'a');b=Path(tmp,'b')
            one=intra.measurement_plan('E07-test',[{}],{'driver':'same'},cpu,a)
            two=intra.measurement_plan('E07-test',[{}],{'driver':'same'},cpu,b)
            changed=intra.measurement_plan('E07-test',[{}],{'driver':'changed'},cpu,Path(tmp,'c'))
            self.assertEqual(one['identity'],two['identity'])
            self.assertNotEqual(one['identity'],changed['identity'])

    def test_offline_schedule_rejects_cpu_collision_and_missing_units(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(intra,'exclusive',fake_lease), \
             patch.object(intra,'lease_environment',return_value={}):
            cpu=min(os.sched_getaffinity(0));out=Path(tmp)
            plan=intra.measurement_plan('E07-test',[1,2],{},cpu,out)
            intra.measure(plan,lambda i,u,c:{'native_ns':10},out,metrics=lambda r:r)
            self.assertEqual(intra.read_plan(out,'E07-test'),plan)
            path=out/'intra/E07-test/execution.json';record=json.loads(path.read_text())
            record['results'][1]['value']['started_ns']=record['results'][0]['value']['started_ns']
            write(path,record)
            with self.assertRaisesRegex(ValueError,'overlap'):
                intra.read_plan(out,'E07-test')


class NativeLaunchIntegration(unittest.TestCase):
    def test_compiler_children_inherit_only_allocated_cpus_and_real_lease(self):
        import performance_host
        import process_budget
        cores=intra.physical_cpus()[:4]
        if len(cores)<4:self.skipTest('four physical cores required')
        pools=[cores[:2],cores[2:]]
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp);locks=(out/'global.lock',out/'checkout.lock')
            script=out/'child.py'
            script.write_text('import json,os,sys\nfrom pathlib import Path\n'
                'import performance_host as host\n'
                'host.lock_paths=lambda:tuple(Path(v) for v in sys.argv[2:])\n'
                'with host.exclusive():\n'
                ' print(json.dumps(dict(cpus=sorted(os.sched_getaffinity(0)),jobs=os.environ["CARGO_BUILD_JOBS"])))\n')
            def compile_component(index):
                path=out/f'component-{index}.json'
                with path.open('w') as stdout:
                    code,_,outcome=process_budget.run([sys.executable,'-B',str(script),str(index),*map(str,locks)],
                        cwd=out,env=dict(os.environ,PYTHONPATH=str(Path(intra.__file__).parent)),stdout=stdout,timeout=10)
                self.assertEqual((code,outcome),(0,'finished'))
                return json.loads(path.read_text())
            with patch.object(performance_host,'lock_paths',return_value=locks), \
                 patch.object(intra,'allocations',return_value=pools), \
                 patch.dict(os.environ,TXPLANE_TIMING_LOG=str(out/'timing.md')):
                with performance_host.exclusive():
                    with self.assertRaises(ValueError):
                        with performance_host.exclusive():pass
                    rows=intra.parallel_map('compile-fixture',range(4),compile_component,phase='build',out=out)
            receipt=json.loads((out/'intra/compile-fixture/execution.json').read_text())
            self.assertEqual(receipt['pools'],pools)
            self.assertEqual([item['index'] for item in receipt['results']],list(range(4)))
            by_anchor={pool[0]:pool for pool in pools}
            for item,row in zip(receipt['results'],rows):
                self.assertEqual(row,dict(cpus=by_anchor[item['cpu']],jobs='2'))

    def test_serial_resume_preserves_completed_prefix_and_failed_attempt(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(intra,'exclusive',fake_lease), \
             patch.object(intra,'lease_environment',return_value={}):
            out=Path(tmp);cpu=min(os.sched_getaffinity(0));attempts=[]
            plan=intra.measurement_plan('E07-resume',[1,2,3],{'binary':'test-only'},cpu,out)
            def interrupted(index,unit,cpu):
                attempts.append(index)
                if index==1:raise KeyboardInterrupt('test interruption')
                return {'native_ns':10+unit}
            with self.assertRaises(KeyboardInterrupt):
                intra.measure(plan,interrupted,out,metrics=lambda r:r)
            path=out/'intra/E07-resume/execution.json';original=path.read_bytes()
            with self.assertRaisesRegex(ValueError,'explicit native serial resume'):
                intra.measure(plan,interrupted,out,metrics=lambda r:r)
            def resumed(index,unit,cpu):
                attempts.append(index)
                return {'native_ns':10+unit}
            rows=intra.measure(plan,resumed,out,metrics=lambda r:r,resume=True)
            self.assertEqual(attempts,[0,1,1,2])
            self.assertEqual(rows,[{'native_ns':11},{'native_ns':12},{'native_ns':13}])
            saved=json.loads(path.read_text())
            self.assertEqual((path.parent/saved['resumed_from']).read_bytes(),original)
            self.assertEqual(intra.read_plan(out,'E07-resume'),plan)

    def test_serial_evidence_errors_do_not_cancel_other_independent_units(self):
        failures = []
        def run(index, value, cpu):
            if value != 'valid':
                raise ValueError(value)
            return index
        items = ['missing raw','valid','hash mismatch','semantic mismatch','bad timer','valid']
        result = intra.serial_results(items,[0]*len(items),run,on_failure=failures.append)
        self.assertEqual([r['index'] for r in result['results']], [1, 5])
        self.assertEqual([r['index'] for r in failures], [0, 2, 3, 4])
        self.assertEqual(result['outcome'], 'worker-failure')
        self.assertEqual(result['uncompleted_indices'], [])

    def test_completed_native_schedule_is_read_only_on_reentry(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(intra,'exclusive',fake_lease), \
             patch.object(intra,'lease_environment',return_value={}):
            out=Path(tmp);cpu=min(os.sched_getaffinity(0))
            plan=intra.measurement_plan('E07-reuse',[1,2],{'binary':'test-only'},cpu,out)
            first=intra.measure(plan,lambda i,u,c:{'native_ns':10+u},out,metrics=lambda r:r)
            path=out/'intra/E07-reuse/execution.json';before=path.read_bytes()
            def unexpected(*args):raise AssertionError('completed raw must not be rerun')
            self.assertEqual(intra.measure(plan,unexpected,out,metrics=unexpected),first)
            self.assertEqual(path.read_bytes(),before)

class ReuseBoundaryTests(unittest.TestCase):
    def test_baseline_commit_is_provenance_but_overlay_and_conformance_role_are_inputs(self):
        from compile_policy import effective_options
        old=dict(component='host',baseline_commit='old',driver_overlay={'driver.rs':'same'},probe_mode='off')
        self.assertEqual(effective_options(old),effective_options(dict(old,baseline_commit='new-docs-only')))
        self.assertNotEqual(effective_options(old),effective_options(dict(old,driver_overlay={'driver.rs':'changed'})))
        current={k:v for k,v in old.items() if k not in ('baseline_commit','driver_overlay')}
        self.assertNotEqual(effective_options(old),effective_options(current))

    def test_g1_current_host_reuses_matching_compiler_inputs_after_docs_change(self):
        from contextlib import ExitStack
        import e07_build as build
        from build_storage import cache_key
        from component_reuse import sha
        from compile_policy import verify_origin
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root=Path(tmp);(root/'rust-toolchain.toml').write_text('test toolchain')
            tools={'toolchains':{'host':{'config':{'sha256':sha(root/'rust-toolchain.toml')}}}}
            inputs={'chain/src/lib.rs':'same-code'}
            files={**inputs,'chain/README.md':'revised-notes'}
            layout={n:{'mode':'100644','target':None} for n in files}
            options=dict(component='host',probe_mode='off')
            old=root/'experiments/results/build-cache'/build.RECIPE/'original'
            old.mkdir(parents=True);(old/'driver').write_bytes(b'test executable')
            record=dict(recipe=build.RECIPE,inputs={**inputs,'chain/README.md':'original-notes'},layout=layout,tools=tools,
                options=dict(options,cargo_configuration={}),files={'driver':sha(old/'driver')})
            write(old/'manifest.json',record);original=(old/'manifest.json').read_bytes()
            stack.enter_context(patch.object(build,'_cargo_configuration',return_value={}))
            stack.enter_context(patch.object(build,'check_component',side_effect=lambda p:json.loads((p/'manifest.json').read_text())))
            stack.enter_context(patch.object(build,'_host',side_effect=AssertionError('equal inputs must not compile')))
            received=build._component(root,root/'delivered',files,layout,tools,{},options)
            self.assertEqual(received['inputs'],inputs)
            self.assertEqual(received['key'],cache_key(build.RECIPE,inputs,tools,received['options'],
                                                      {n:layout[n] for n in inputs}))
            verify_origin(root/'delivered',received)
            self.assertEqual((old/'manifest.json').read_bytes(),original)
            self.assertEqual((root/'delivered/driver').read_bytes(),b'test executable')


if __name__ == '__main__':
    unittest.main()
