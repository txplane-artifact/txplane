"""Synthetic control records test admission, not native performance equivalence."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from component_reuse import sha, write
import intra_execution as execution
import intra_qualification as qualification


class QualificationTests(unittest.TestCase):
    def fixture(self, root, ratio=1.0, count=20, overlap=True):
        """Two independent units per wave on different LLCs; ten per stratum."""
        entry = dict(method='native-block-pairs', runs={})
        for arm in ('serial', 'parallel'):
            out = root / arm
            with patch.dict(os.environ, {'TXPLANE_INTRA_MODE': 'control-' + arm,
                                         'TXPLANE_INTRA_MEASUREMENT_WORKERS': '2'}):
                plan = execution.measurement_plan('E09-test', list(range(count)),
                    {'driver': 'synthetic-test-only'}, min(os.sched_getaffinity(0)), out,
                    strata=['application-' + str(i % 2) for i in range(count)])
            if len(plan['topology']['cpus']) < 2:
                self.skipTest('two actual LLC domains required')
            entry['identity'] = plan['identity']
            rows = []
            for i in range(count):
                start = 1000 + (i // 2 if arm == 'parallel' and overlap else i) * 100
                cpu = plan['cpus'][i]
                values = {'A': 100 * (ratio if arm == 'parallel' else 1),
                          'B': 200 * (ratio if arm == 'parallel' else 1)}
                rows.append(dict(index=i, cpu=cpu, value=dict(cpu=cpu, started_ns=start,
                    finished_ns=start + 50, metrics=values,
                    value=dict(host_before={'unix_ns': start}, host_after={'unix_ns': start + 50}))))
            path = out / 'intra/E09-test/execution.json'
            write(path, dict(plan_sha256=sha(path.parent / 'plan.json'), outcome='finished',
                failures=[], uncompleted_indices=[], cancelled=False, results=rows))
            entry['runs'][arm] = dict(path=str(path), sha256=sha(path))
        return entry

    def test_block_pairs_recompute_both_arms_and_pass_without_twenty_collections(self):
        with tempfile.TemporaryDirectory() as tmp:
            entry = self.fixture(Path(tmp))
            result = qualification.assess_schedule(entry)
            self.assertEqual(result['status'], 'PASS')
            self.assertEqual(result['selected_indices']['application-0'], list(range(0, 20, 2)))
            self.assertEqual(set(result['strata']['application-0']['metrics']), {'A', 'B'})
            self.assertEqual(len(entry['runs']), 2)

    def test_slowdown_retained_as_not_equivalent(self):
        with tempfile.TemporaryDirectory() as tmp:
            entry = self.fixture(Path(tmp), ratio=1.05)
            entry['decision'] = {'status': 'PASS'}  # A saved claim grants nothing.
            self.assertEqual(qualification.assess_schedule(entry)['status'], 'NOT_EQUIVALENT')

    def test_missing_independent_blocks_and_nonoverlap_do_not_qualify(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, 'ten independent'):
                qualification.assess_schedule(self.fixture(Path(tmp) / 'short', count=18))
            with self.assertRaisesRegex(ValueError, 'did not overlap'):
                qualification.assess_schedule(self.fixture(Path(tmp) / 'serial', overlap=False))

    def test_changed_metric_and_resealed_cpu_assignment_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            entry = self.fixture(Path(tmp))
            ref = entry['runs']['parallel']; path = Path(ref['path'])
            original = path.read_bytes(); record = json.loads(original)
            record['results'][0]['value']['metrics']['A'] = 999
            write(path, record)
            with self.assertRaisesRegex(ValueError, 'changed'):
                qualification.assess_schedule(entry)
            path.write_bytes(original)
            plan_path = path.parent / 'plan.json'; plan = json.loads(plan_path.read_text())
            plan['cpus'][0] = plan['cpus'][1]
            write(plan_path, plan); record = json.loads(original)
            record['plan_sha256'] = sha(plan_path); write(path, record); ref['sha256'] = sha(path)
            with self.assertRaisesRegex(ValueError, 'assignment'):
                qualification.assess_schedule(entry)

    def test_admission_replays_sealed_originals_and_identity_miss_is_serial(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); entry = self.fixture(root)
            write(root / 'qualification.json', dict(schema=qualification.SCHEMA,
                policy=qualification.policy(), schedules=[entry],
                evidence={p.relative_to(root).as_posix(): sha(p) for p in root.rglob('*.json')}))
            path = root / 'qualification.json'
            proof = qualification.admission(path, entry['identity'])
            self.assertEqual(proof['decision']['status'], 'PASS')
            self.assertEqual(qualification.replay_admission(proof, entry['identity']), proof)
            self.assertEqual(qualification.admission(path, 'different')['decision']['status'], 'SERIAL')
            Path(entry['runs']['serial']['path']).write_text('{}')
            with self.assertRaisesRegex(ValueError, 'original changed'):
                qualification.replay_admission(proof, entry['identity'])



class QualificationCommandIntegration(unittest.TestCase):
    def test_explicit_commands_transport_lease_collect_two_controls_and_replay(self):
        from domain_execution import discover_topology
        import performance_host
        import sys
        if discover_topology(2)['workers']<2:self.skipTest('two LLC domains required')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);script=root/'test_only_driver.py';locks=[root/'l1',root/'l2']
            script.write_text('''import json,os,sys,time
from pathlib import Path
import intra_execution as intra
import performance_host
from component_reuse import sha,write
performance_host.lock_paths=lambda:tuple(Path(p) for p in sys.argv[3:])
out=Path(sys.argv[2])
if sys.argv[1]=='run':
    plan=intra.measurement_plan('E09-fixture',list(range(20)),{'test_script':sha(__file__)},min(os.sched_getaffinity(0)),out,strata=['test-'+str(i%2) for i in range(20)])
    def sample(index,unit,cpu):
        before=time.time_ns();time.sleep(.02);after=time.time_ns()
        value=dict(unit=unit,cpu=cpu,native_ns=100,host_before={'unix_ns':before},host_after={'unix_ns':after})
        write(out/('unit-'+str(unit)+'.json'),value)
        return value
    intra.measure(plan,sample,out,metrics=lambda r:{'service_ns':r['native_ns']})
else:
    plan=intra.read_plan(out,'E09-fixture')
    for i,u in enumerate(plan['units']):
        row=json.loads((out/('unit-'+str(u)+'.json')).read_text())
        assert row['unit']==u and row['cpu']==plan['cpus'][i] and row['native_ns']==100
    write(out/'native-verification.json',dict(status='PASS',scope='synthetic unit fixture only'))
''')
            spec=dict(cwd=str(root),method='native-block-pairs',
                argv=[sys.executable,'-B',str(script),'run','{output}',*map(str,locks)],
                verify_argv=[sys.executable,'-B',str(script),'verify','{output}',*map(str,locks)],
                schedules=['intra/E09-fixture/execution.json'],
                environment=dict(PYTHONPATH=str(Path(execution.__file__).parent),
                                 TXPLANE_INTRA_MEASUREMENT_WORKERS='2'),timeout_seconds=20)
            with patch.object(performance_host,'lock_paths',return_value=tuple(locks)), \
                 patch.dict(os.environ,TXPLANE_TIMING_LOG=str(root/'timing.md')):
                saved=qualification.qualify(spec,root/'controls')
            self.assertEqual(saved['schedules'][0]['decision']['status'],'PASS')
            self.assertEqual(len(list((root/'controls').glob('pair-*'))),1)
            self.assertEqual(len(list((root/'controls').rglob('native-verification.json'))),2)
            proof=qualification.admission(root/'controls/qualification.json',saved['schedules'][0]['identity'])
            self.assertEqual(proof['decision']['status'],'PASS')
            import shutil
            moved=root/'moved-controls'
            shutil.move(root/'controls',moved)
            with patch.dict(os.environ,TXPLANE_INTRA_QUALIFICATION_ROOT=str(moved)):
                self.assertEqual(qualification.replay_admission(proof,proof['identity']),proof)
                (moved/'budget.json').write_text('{}')
                with self.assertRaisesRegex(ValueError,'original changed'):
                    qualification.replay_admission(proof,proof['identity'])


if __name__ == '__main__':
    unittest.main()
