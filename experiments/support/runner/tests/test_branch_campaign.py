import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import branch_campaign as campaign
import performance_host as host
import process_budget


def job(name, cpus, dependencies=()):
    return dict(id=name, cpus=cpus, depends_on=list(dependencies), argv=['true'], timeout_seconds=60)


class CampaignTests(unittest.TestCase):
    def test_scheduling_preserves_dependencies_and_real_core_exclusion(self):
        physical = {0: (0, 0), 1: (0, 1), 32: (0, 0)}
        jobs = [job('a', [0]), job('b', [1]), job('c', [32]), job('d', [0, 1], ['a', 'b'])]
        plan = dict(schema='txplane.branch-campaign.v1', profile='branch-pilot', jobs=jobs)
        campaign.validate(plan, physical, physical)
        self.assertEqual([j['id'] for j in campaign.ready_jobs(jobs, {}, [], physical)], ['a', 'b'])
        self.assertEqual(campaign.ready_jobs(jobs, {'a': {'state': 'EXECUTED'}}, [jobs[1]], physical), [jobs[2]])
        self.assertEqual(campaign.ready_jobs(jobs, {'a': {'state': 'FAILED'}}, [], physical), [jobs[1], jobs[2]])
        jobs[0]['depends_on'] = ['d']
        with self.assertRaisesRegex(ValueError, 'cyclic'):
            campaign.validate(plan, physical, physical)

    def test_physical_budget_and_override_rejection(self):
        physical = {0: (0, 0), 32: (0, 0)}
        plan = dict(schema='txplane.branch-campaign.v1', profile='branch-pilot', jobs=[job('a', [0, 32])])
        with self.assertRaisesRegex(ValueError, 'SMT'):
            campaign.validate(plan, physical, physical)
        plan['jobs'][0]['cpus'] = [0]
        plan['jobs'][0]['environment'] = {'TXPLANE_ACTIVITY_LOCK': '/another/lock'}
        with self.assertRaisesRegex(ValueError, 'replace'):
            campaign.validate(plan, physical, physical)

    def test_distinct_cpu_lanes_do_not_race_shared_compiler_outputs(self):
        physical = {c: (0, c) for c in range(3)}
        jobs = [job('a', [0]), job('b', [1]), job('c', [2])]
        for selected in jobs[:2]:
            selected['exclusive_resources'] = ['shared-host-target']
        self.assertEqual([j['id'] for j in campaign.ready_jobs(jobs, {}, [], physical)], ['a', 'c'])
        self.assertEqual(campaign.ready_jobs(jobs, {}, jobs[:1], physical), jobs[2:])
        self.assertEqual(campaign.ready_jobs(jobs, {'a': {'state': 'EXECUTED'}}, [], physical), jobs[1:])


class InheritedLeaseTests(unittest.TestCase):
    def test_real_child_receives_same_locks_and_cannot_release_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = tuple(Path(directory) / n for n in ('activity.lock', 'checkout.lock'))
            for path in paths:
                path.touch()
            with patch.dict(os.environ, {}, clear=True), patch.object(host, 'lock_paths', return_value=paths):
                with host.exclusive() as lease:
                    env = host.lease_environment(lease, os.sched_getaffinity(0), 'unit-cohort')
                    code = '''import os,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import performance_host as h
h.lock_paths=lambda:tuple(map(Path,sys.argv[2:]))
with h.exclusive():
    assert h.inherited_lease() is not None
'''
                    result = process_budget.run([sys.executable, '-B', '-c', code,
                        str(Path(host.__file__).parent), *map(str, paths)], env=env,
                        cwd=directory, timeout=10)
                    self.assertEqual((result[0], result[2]), (0, 'finished'))
                    with self.assertRaisesRegex(ValueError, 'active'):
                        with host.exclusive():
                            self.fail('child released parent reservation')
                with host.exclusive():
                    pass

    def test_closed_unheld_wrong_lock_and_cpu_escape_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = tuple(Path(directory) / n for n in ('one', 'two', 'wrong'))
            for path in paths:
                path.touch()
            with patch.dict(os.environ, {}, clear=True), patch.object(host, 'lock_paths', return_value=paths[:2]):
                with paths[0].open() as one, paths[1].open() as two:
                    with self.assertRaisesRegex(ValueError, 'not held'):
                        with host.exclusive(lease=(one.fileno(), two.fileno())):
                            self.fail('unheld lease accepted')
                with host.exclusive() as lease, paths[2].open() as wrong:
                    with self.assertRaisesRegex(ValueError, 'another lock'):
                        with host.exclusive(lease=(wrong.fileno(), lease[1])):
                            self.fail('wrong lease accepted')
                    env = host.lease_environment(lease, os.sched_getaffinity(0), 'unit-cohort')
                    value = json.loads(env[host.LEASE_ENV]); value['cpus'] = [0]
                    with patch.object(os, 'sched_getaffinity', return_value={0, 1}):
                        with self.assertRaisesRegex(ValueError, 'escaped'):
                            host.inherited_lease({host.LEASE_ENV: json.dumps(value)})
                with self.assertRaises(OSError):
                    host.inherited_lease(env)

    def test_launch_setting_is_removed_but_unknown_runtime_override_survives(self):
        from control_execution import driver_environment
        with patch.dict(os.environ, {host.LEASE_ENV: 'launcher-only', 'TXPLANE_ARTIFACT_POLICY':'reuse-only',
                                    'TXPLANE_UNREGISTERED_RUNTIME': '1'}, clear=True):
            actual = driver_environment()
        self.assertNotIn(host.LEASE_ENV, actual)
        self.assertNotIn('TXPLANE_ARTIFACT_POLICY',actual)
        self.assertEqual(actual['TXPLANE_UNREGISTERED_RUNTIME'], '1')


if __name__ == '__main__':
    unittest.main()
