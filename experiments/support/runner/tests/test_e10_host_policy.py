import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from e10_contract import plan, frozen_plan
from e10_release import register
from e10_host_policy import FULL, LAYOUT, NAME, SMALL, controlled, cores_for, mask, verify_observation, verify_routes, verify_route_interval


class E10HostPolicy(unittest.TestCase):
    def test_unfinished_recovery_is_visible_at_host_preflight(self):
        import e10_host_control as host
        with TemporaryDirectory() as tmp:
            journal = Path(tmp)/'host-rollback.json'
            journal.touch()
            with patch.object(host, 'JOURNAL', journal), self.assertRaisesRegex(RuntimeError, 'unfinished E10 host recovery'):
                host.preflight(SMALL)
            self.assertTrue(journal.is_file())

    def test_missing_and_invalid_native_results_preserve_other_samples(self):
        import e10_experiment as experiment
        cell = plan('quick')['cells'][0]
        jobs = [dict(ordinal=i, block=0, cell=cell['id'], count=16) for i in range(3)]
        protocol = dict(cells=[cell], jobs=jobs)
        inputs = dict(measurement={experiment.input_id(cell):{'path':'input.json'}})
        pgo = dict(backends={cell['backend']:{'binary':'fixture'}})
        attempted = []
        def invoke(root, binary, argv, path, cores, **options):
            i = len(attempted)
            attempted.append(path)
            path.mkdir(parents=True)
            experiment.write(path/'process.json', {})
            if i:
                experiment.write(path/'result.json', dict(manifest={}, ordinal=i))
            return {}
        def verify(raw, *args, **kwargs):
            if raw['ordinal'] == 1:
                raise ValueError('native semantic mismatch')
            return {'ordinal':raw['ordinal']}
        with TemporaryDirectory() as tmp, patch.object(experiment, 'invoke', side_effect=invoke), \
                patch.object(experiment, 'execution_backend_pids'), patch.object(experiment, 'verify_sample', side_effect=verify):
            out = Path(tmp)
            for name in ('runtime.json','input.json'):
                experiment.write(out/name, {})
            with self.assertRaisesRegex(ValueError, '2/3 samples invalid'):
                experiment.measure_matrix(out, out, protocol, inputs, pgo, list(range(32)), Mock())
            failures = experiment.read(out/'sample-failures.json')
            self.assertEqual([r['job'] for r in failures['failures']], jobs[:2])
            self.assertEqual(failures['expected'], 3)
            self.assertIn('FileNotFoundError', failures['failures'][0]['error'])
            self.assertTrue((attempted[1]/'result.json').is_file())
            self.assertFalse((attempted[1]/'verification.json').exists())
            self.assertTrue((attempted[2]/'result.json.gz').is_file())
            self.assertEqual(experiment.read(attempted[2]/'verification.json'), {'ordinal':2})
            controller = Mock()
            controller.select.side_effect = RuntimeError('host restoration failed')
            with self.assertRaisesRegex(RuntimeError, 'host restoration failed'):
                experiment.measure_matrix(out, out, protocol, inputs, pgo, list(range(32)), controller)
            self.assertEqual(len(attempted), 3)

    def test_irq_rescan_after_ack_repaired_and_replayed_without_root(self):
        import e10_host_control as host
        from e10_host_policy import verify_stable_restore
        original = {'89':'25,57','296':'7,39','339':'1'}
        drift = {'89':'26,58','296':'27,59','339':'59'}
        def exercise(persistent):
            now = 0
            actual = dict(original)
            def sleep(seconds):
                nonlocal now
                now += round(seconds * 1e9)
                if persistent or now == 500_000_000:
                    actual.update(drift)
            def put(path, value):
                actual[path.parent.name] = value
            with patch.object(host.time,'monotonic_ns',side_effect=lambda:now), \
                    patch.object(host.time,'sleep',side_effect=sleep), patch.object(host,'put',side_effect=put), \
                    patch.object(host,'requested_routes',side_effect=lambda:dict(actual)):
                return host.restore_routes(original, 1)
        good = exercise(False)
        self.assertEqual(good['repairs'], dict.fromkeys(original, 1))
        receipt = dict(original=dict(requested_routes=original), irq_routes=good)
        verify_stable_restore(receipt)
        altered = copy.deepcopy(receipt)
        altered['irq_routes']['reads'][-1][1] = '0'*64
        with self.assertRaisesRegex(ValueError, 'complete irqbalance interval'):
            verify_stable_restore(altered)
        bad = exercise(True)
        self.assertFalse(bad['verified'])
        self.assertEqual(bad['differences']['89'], dict(expected='25,57', actual='26,58'))
        self.assertEqual(frozen_plan(plan('paper', stable_restore=False)), plan('paper', stable_restore=False))

    def test_new_e10_command_defaults_to_long_blocks(self):
        from unittest.mock import patch
        import main
        with patch.object(main, 'dispatch', side_effect=lambda args: args.profile):
            self.assertEqual(main.cli(['all', 'E10', '--dry-run']), 'paper')
            self.assertEqual(main.cli(['all', 'E10', '--profile', 'quick', '--dry-run']), 'quick')

    def test_quick_requires_the_same_isolation_and_preserves_legacy_replay(self):
        quick = plan('quick')
        self.assertEqual(quick['host_policy'], plan('paper')['host_policy'])
        self.assertEqual(quick, frozen_plan(quick))
        self.assertEqual([j['count'] for j in quick['jobs']], [16] * 42)
        self.assertEqual([('n32' in j['cell']) for j in quick['jobs']], [False] * 38 + [True] * 4)
        historical = plan('quick', legacy=True)
        self.assertEqual(historical, frozen_plan(historical))
        self.assertNotIn('host_policy', historical)
        for spec in (historical, dict(quick, host_policy='schedutil')):
            with self.assertRaisesRegex(ValueError, 'new E10 sampling requires'):
                with controlled(None, spec, None):
                    self.fail('entered an uncontrolled measurement')

    def test_completed_legacy_matrix_cannot_enter_formal_index(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            out = root/'experiments/results/E10/paper/old-run'
            out.mkdir(parents=True)
            for name, data in [('source', {}), ('completion', {'status': 'COMPLETED'}),
                               ('protocol', plan('paper', legacy=True))]:
                (out/(name+'.json')).write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, 'only the performance-isolated matrix'):
                register(root, out)
            self.assertFalse((root/'experiments/results/releases').exists())

    def test_all_paired_cells_survive_phased_rotation_and_v1_replay(self):
        legacy = plan('paper', legacy=True)
        self.assertEqual(frozen_plan(legacy), legacy)
        current = plan('paper')
        self.assertEqual(current['host_policy'], NAME)
        self.assertEqual(current, frozen_plan(current))
        self.assertEqual(current['cells'],legacy['cells'])
        self.assertEqual(len(current['jobs']),420)
        for b in range(10):
            jobs=[j for j in current['jobs'] if j['block']==b]
            self.assertEqual([j['ordinal'] for j in jobs],list(range(42)))
            self.assertEqual({j['cell'] for j in jobs},{c['id'] for c in current['cells']})
            self.assertEqual('n32' in jobs[0]['cell'], bool(b % 2))
        self.assertEqual(cores_for(current,list(range(32)),4), [4,5,6,7])
        self.assertEqual(cores_for(legacy,list(range(32)),4), [0,1,2,3])
        self.assertEqual(cores_for(current,list(range(32)),32), list(range(32)))

    def test_governor_boost_partition_observer_and_workqueue_are_required(self):
        for stage in [SMALL,FULL]:
            group=LAYOUT[stage]
            good=dict(online=list(range(64)),partition='root',reserved=group['reserved'],
                      housekeeping=group['housekeeping'],sampler=group['housekeeping'][:1],boost='1',
                      governors={str(c):['performance','1500000','2500000'] for c in group['frequency']},
                      workqueue=format(mask(group['housekeeping']),'x'),device_irq_counts=[0]*64)
            verify_observation(stage,good)
            for key,value in [('boost','0'),('partition','member'),('sampler',[group['test'][0]]),
                              ('workqueue','ffffffff,ffffffff'),('device_irq_counts',[0]),('governors',{})]:
                with self.subTest(stage=stage,key=key), self.assertRaises(ValueError):
                    verify_observation(stage,dict(good,**{key:value}))
            changed=copy.deepcopy(good)
            changed['governors'][str(group['test'][0])][0]='schedutil'
            with self.assertRaises(ValueError):verify_observation(stage,changed)

    def test_unmovable_irqs_are_retained_and_movable_routes_checked(self):
        r=dict(irqbalance_banned=format(mask(LAYOUT[FULL]['reserved']),'x'),
               routes={'12':dict(requested='32-35',effective='33'),
                       '13':dict(requested='0-63',effective='0')},immutable={'13':5})
        verify_routes(FULL,r)
        for key,val in [('irqbalance_banned','0'),('immutable',{})]:
            with self.assertRaises(ValueError):verify_routes(FULL,dict(r,**{key:val}))
        r['routes']['12']['effective']='1'
        with self.assertRaises(ValueError):verify_routes(FULL,r)

    def test_pending_msi_requires_no_deliveries_on_reserved_cpus(self):
        route=dict(irqbalance_banned=format(mask(LAYOUT[FULL]['reserved']),'x'),
                   routes={'28':dict(requested='32-35', effective='4')}, immutable={},
                   pending_effective=['28'], delivered_to_reserved={'28':3})
        verify_route_interval(FULL,route,copy.deepcopy(route))
        with self.assertRaises(ValueError):
            verify_route_interval(FULL,route,dict(route,delivered_to_reserved={'28':4}))


class E10HistoricalReference(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.util
        from pathlib import Path
        root = Path(__file__).resolve().parents[4]
        spec = importlib.util.spec_from_file_location('e10_reference', root / 'experiments/parallel/e10-reference.py')
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def test_all_auto_cells_run_seven_times_with_the_requested_model(self):
        from collections import Counter
        plan = self.module.protocol()
        self.assertEqual(plan['seed'],42)
        self.assertEqual(len(plan['jobs']),98)
        self.assertEqual(len(plan['cells']),14)
        counts = Counter((j['block'],j['cell']) for j in plan['jobs'])
        self.assertEqual(set(counts.values()),{1})
        for cell in plan['cells']:
            self.assertEqual(cell['requested_model'],'auto')
            model = 'processes' if cell['backend']=='host-mmu' and cell['cores']>1 else 'threads'
            self.assertEqual(cell['model'],model)
            self.assertEqual({b for b,c in counts if c==cell['id']},set(range(7)))
        self.assertEqual({j['count'] for j in plan['jobs']},{2000})

    def test_frequency_requires_actual_pinned_five_second_workers(self):
        row = dict(cpus=[4],workers=[dict(cpu=4,affinity=[4],seconds=5.01,uid=1000)],
                   perf_stat='13000000000;;cycles;0;100.0\n5000.00;msec;task-clock;0;100.0')
        self.assertEqual(self.module.verify_probe(row,[4]),2.6)
        for missing in (dict(affinity=[4,5]),dict(seconds=4.99),dict(uid=0)):
            altered=dict(row,workers=[dict(row['workers'][0],**missing)])
            with self.assertRaises(ValueError):
                self.module.verify_probe(altered,[4])

    def test_offline_tables_cannot_disagree_with_replayed_metrics(self):
        import tempfile
        from pathlib import Path
        report = dict(points=[dict(median=1.0)],samples=[dict(tps=1.0)])
        with tempfile.TemporaryDirectory() as tmp:
            where=Path(tmp)
            self.module.store_report(where,report)
            self.module.store_report(where,report,verify_only=True)
            (where/'samples.csv').write_text('tps\n2.0\n')
            with self.assertRaises(ValueError):
                self.module.store_report(where,report,verify_only=True)
