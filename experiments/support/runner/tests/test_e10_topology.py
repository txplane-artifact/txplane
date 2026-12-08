import copy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from e10_contract import frozen_plan, plan
from e10_host_control import hexmask
from e10_host_policy import FULL, SMALL, LAYOUT, cores_for, device_interrupts, mask, phase, unmask, verify_observation
from e10_topology import discover, native_limits, profile, scaling_points


def inventory(nodes, allowed=None):
    online = sorted(i for groups in nodes.values() for siblings in groups for i in siblings)
    return dict(online=online, allowed=online if allowed is None else allowed, nodes=nodes,
                frequency={str(i):dict(driver='intel_pstate', min_khz='800000', max_khz='3900000',
                                       performance=True) for i in online}, boost='intel_pstate/no_turbo')


class HostTopologyTests(unittest.TestCase):
    def test_standalone_preflight_summary_accepts_single_and_multiple_numa_nodes(self):
        root = Path(__file__).resolve().parents[4]
        source = (root/'experiments/parallel/run-e10-full.sh').read_text()
        # Execute the actual entrypoint's formatter against the topology API,
        # without running privileged host control or starting an experiment.
        formatter = source.split("<<'PYHOST'\n", 1)[1].split('\nPYHOST', 1)[0]
        for nodes in ({'0': [[0, 2], [1, 3]]},
                      {'0': [[0, 2]], '1': [[1, 3]]}):
            with self.subTest(nodes=nodes), TemporaryDirectory() as tmp:
                host = profile(inventory(nodes))
                receipt = Path(tmp)/'host preflight.json'
                receipt.write_text(json.dumps(dict(host=host)))
                result = subprocess.run([sys.executable, '-B', '-', str(receipt)],
                                        input=formatter, capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('Host isolation preflight: PASS', result.stdout)
                self.assertIn(f"NUMA nodes {host['numa_nodes']}", result.stdout)
                self.assertIn(f"physical-core sampling points {host['points']}", result.stdout)

    def test_reference_machine_preserves_both_partitions_and_all_samples(self):
        host = profile(inventory({'0': [[i, i + 32] for i in range(32)]}))
        self.assertEqual(host['layout'], dict(scaling=LAYOUT[SMALL], endpoint=LAYOUT[FULL]))
        formal = plan('paper', host=host)
        self.assertEqual(host['points'], [1, 4, 8, 12, 16, 20, 32])
        self.assertEqual(len(formal['jobs']), 420)
        self.assertEqual(sum(j['count'] for j in formal['jobs']), 840000)
        self.assertEqual(cores_for(formal, host['physical'], 8), list(range(4, 12)))

    def test_sparse_cpu_ids_replay_the_same_registered_jobs_offline(self):
        ids = [2 + 3*i for i in range(33)]
        host = profile(inventory({'0': [[i] for i in ids]}))
        self.assertEqual(host['layout']['endpoint']['housekeeping'], [ids[-1]])
        self.assertEqual(unmask(hexmask(mask(host['physical']))), mask(host['physical']))
        for mode in ('quick', 'paper'):
            native = plan(mode, host=host)
            reference = plan(mode)
            for field in ('cells', 'jobs', 'training', 'measurement', 'bootstrap'):
                self.assertEqual(native[field], reference[field])
            with patch('e10_topology.discover', side_effect=AssertionError('live topology consulted on replay')):
                self.assertEqual(frozen_plan(json.loads(json.dumps(native))), native)
        changed = copy.deepcopy(native)
        changed['host']['layout']['endpoint']['reserved'].append(ids[-1])
        with self.assertRaisesRegex(ValueError, 'recorded host layout'):
            frozen_plan(changed)

    def test_all_native_worker_budgets_have_five_intermediate_points_when_possible(self):
        for maximum in range(1, 257):
            with self.subTest(maximum=maximum):
                points = scaling_points(maximum)
                self.assertEqual(points, sorted(set(points)))
                self.assertEqual((points[0], points[-1]), (1, maximum))
                self.assertEqual(len(points), min(7, maximum))
                self.assertIn(min(8, maximum), points)
                if maximum <= 7:
                    self.assertEqual(points, list(range(1, maximum + 1)))
        self.assertEqual(scaling_points(32), [1, 4, 8, 12, 16, 20, 32])
        self.assertEqual(scaling_points(64), [1, 8, 16, 24, 32, 40, 64])

    def test_uses_all_eligible_numa_nodes_without_counting_smt_twice(self):
        info = inventory({'0': [[0, 8], [1, 9]], '1': [[4, 12], [5, 13], [6, 14]]}, [0, 8, 12, 13, 14])
        host = profile(info)
        self.assertEqual((host['numa_nodes'],host['available_physical']), ([0, 1], 4))
        self.assertEqual(host['physical'], [12, 13, 14, 0])
        self.assertEqual(host['points'], [1, 2, 3, 4])
        self.assertIn(8, host['layout']['endpoint']['housekeeping'])
        self.assertEqual(phase(4, host), 'endpoint')

    def test_isolation_and_native_worker_limit(self):
        with self.assertRaisesRegex(ValueError, 'housekeeping'):
            profile(inventory({'0': [[5]]}))
        one = profile(inventory({'0': [[6, 70]]}))
        self.assertEqual(one['points'], [1])
        self.assertEqual(one['layout']['endpoint']['housekeeping'], [70])
        self.assertEqual(phase(1, one), 'endpoint')
        with self.assertRaisesRegex(ValueError, '32-core reference point.*housekeeping'):
            profile(inventory({'0': [[i] for i in range(32)]}))
        spare = profile(inventory({'0': [[i] for i in range(17)]}))
        self.assertEqual(spare['points'][-1], 16)
        self.assertEqual(spare['layout']['endpoint']['housekeeping'], [16])
        large = profile(inventory({'0': [[i] for i in range(300)]}))
        self.assertEqual((large['available_physical'], large['points'][-1]), (300, 256))
        self.assertEqual(large['layout']['endpoint']['housekeeping'], list(range(256, 300)))

    def test_small_host_has_a_matched_model_control_and_replays_offline(self):
        host = profile(inventory({'0': [[i, i+6] for i in range(6)]}))
        protocol = plan('quick', host=host)
        self.assertEqual(host['points'], [1, 2, 3, 4, 5, 6])
        self.assertEqual(len(protocol['cells']), 38)
        self.assertEqual({c['cores'] for c in protocol['cells'] if c['kind'] == 'contention'}, {6})
        rows = [dict(cell=j['cell'], block=j['block'], committed=j['count'], rejected=0, elapsed_ns=500)
                for j in protocol['jobs']]
        from e10_contract import summarize
        with patch('e10_topology.discover', side_effect=AssertionError('live topology consulted on replay')):
            results = summarize(protocol, rows)
        self.assertEqual(results['samples'], 38)
        model_ids = {c['id'] for c in protocol['cells'] if c['kind'] == 'model-diagnostic'}
        self.assertEqual({r['cell'] for r in results['comparisons'] if r['cell'] in model_ids}, model_ids)

    def test_frequency_controls_and_sparse_interrupt_columns(self):
        ids = [2 + 3*i for i in range(33)]
        host = profile(inventory({'0': [[i] for i in ids]}))
        layout = host['layout']['endpoint']
        self.assertEqual(native_limits(host, 2), ['performance','800000','3900000'])
        data = dict(online=ids, partition='root', reserved=layout['reserved'],
                    housekeeping=layout['housekeeping'], sampler=layout['housekeeping'],
                    governors={str(c):native_limits(host, c) for c in layout['frequency']}, boost='0',
                    workqueue=hexmask(mask(layout['housekeeping'])), device_irq_counts=[0]*len(ids))
        verify_observation('endpoint', data, host)
        with self.assertRaisesRegex(ValueError, 'governor'):
            verify_observation('endpoint', dict(data, boost='1'), host)
        host['inventory']['frequency']['2'] = None
        with self.assertRaisesRegex(ValueError, 'CPU 2'):
            native_limits(host, 2)
        lines = ' CPU2 CPU4 CPU66 CPU68\n21: 3 5 7 9 PCI-MSI device\n NMI: 0 0 0 0'
        with patch('e10_host_policy.read', return_value=lines):
            self.assertEqual(list(device_interrupts([2, 4, 66, 68])), [('21', [3, 5, 7, 9])])

    def test_sysfs_discovery_detects_uma_and_absent_turbo_interface(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'online').write_text('0-32')
            for cpu in range(33):
                directory = root/f'cpu{cpu}/topology'
                directory.mkdir(parents=True)
                (directory/'thread_siblings_list').write_text(str(cpu))
            host = discover(sysfs=root, allowed=set(range(33)))
            self.assertIsNone(host['inventory']['boost'])
            self.assertEqual(host['inventory']['nodes'], {'0': [[i] for i in range(33)]})
            self.assertEqual(host['layout']['endpoint']['housekeeping'], [32])


if __name__ == '__main__':
    unittest.main()
