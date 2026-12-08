import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class StorageScheduleTests(unittest.TestCase):
    def test_known_small_cross_disk_jobs_delay_drain_without_lowering_hard_reserves(self):
        from storage_scheduling import MaintenanceSchedule, estimate_key
        gib=2**30
        entries=[{'plan_sha256':str(i),'comparison':'reference-aa'} for i in range(4)]
        estimates={estimate_key(e):{'seconds':10,'bytes':gib} for e in entries}
        schedule=MaintenanceSchedule(entries,estimates)
        policy={'cpus':[6,14,22,30], 'minimum_start_free_bytes':96*gib,
                'minimum_run_free_bytes':64*gib, 'reserve_per_worker_bytes':8*gib}
        active={6:{'entry':0,'started_unix_ns':0}}
        decision=schedule.budget(policy,active,[1,2,3],free=160*gib,separate_image_disk=True)
        self.assertFalse(decision['needed'])
        self.assertEqual(decision['threshold_bytes'],128*gib)
        self.assertEqual(decision['legacy_threshold_bytes'],192*gib)
        self.assertTrue(schedule.budget(policy,active,[1],free=127*gib,separate_image_disk=True)['needed'])
        self.assertEqual(schedule.budget(policy,active,[1],free=160*gib,separate_image_disk=False)['threshold_bytes'],192*gib)
        schedule.estimates.clear()
        self.assertTrue(schedule.budget(policy,active,[1],free=160*gib,separate_image_disk=True)['needed'])

    def test_peer_size_estimates_do_not_invent_durations_or_cross_workload_selections(self):
        from storage_scheduling import MaintenanceSchedule, estimate_key
        entries=[{'plan_sha256':'p','comparison':mode,'cells':['a']} for mode in ('reference-aa','probe-count')]
        entries.append({'plan_sha256':'p','comparison':'probe-trace','cells':['b']})
        schedule=MaintenanceSchedule(entries,{estimate_key(entries[0]):{'seconds':10,'bytes':100}})
        self.assertEqual(schedule.byte_estimate(1),400)
        self.assertIsNone(schedule.estimate(1))
        self.assertIsNone(schedule.byte_estimate(2))
        schedule.observe(1,seconds=20,size=250)
        self.assertEqual(schedule.byte_estimate(1),500)
        schedule.observe(1,seconds=5,size=50)
        self.assertEqual(schedule.estimate(1),{'seconds':30,'bytes':500})

    def test_large_estimates_keep_legacy_threshold_and_pressure_remains_latched(self):
        from storage_scheduling import MaintenanceSchedule, estimate_key
        gib=2**30; e={'plan_sha256':'large','comparison':'reference-aa'}
        schedule=MaintenanceSchedule([e],{estimate_key(e):{'seconds':100,'bytes':100*gib}})
        policy={'cpus':[6,14,22,30], 'minimum_start_free_bytes':96*gib,
                'minimum_run_free_bytes':64*gib, 'reserve_per_worker_bytes':8*gib}
        active={6:{'entry':0,'started_unix_ns':0}}
        self.assertEqual(schedule.budget(policy,active,[],free=180*gib,separate_image_disk=True)['threshold_bytes'],192*gib)
        schedule.pressure(active,now=0)
        self.assertTrue(schedule.budget(policy,active,[],free=500*gib,separate_image_disk=True)['needed'])

    def setup_schedule(self):
        from storage_scheduling import MaintenanceSchedule, estimate_key
        entries = [{'plan_sha256':str(i), 'comparison':'reference-aa'} for i in range(4)]
        estimates = {estimate_key(e):{'seconds':s, 'bytes':b} for e,s,b in zip(entries,[100,10,200,10],[10,5,5,5])}
        schedule = MaintenanceSchedule(entries, estimates, duration_factor=1, bytes_factor=1)
        active = {6:{'entry':0,'started_unix_ns':0}}
        policy = {'minimum_start_free_bytes':50, 'minimum_run_free_bytes':20, 'reserve_per_worker_bytes':5}
        schedule.pressure(active, now=20)
        return schedule, active, policy

    def test_short_queue_head_uses_idle_lane_once_without_extending_drain_target(self):
        schedule, active, policy = self.setup_schedule()
        self.assertTrue(schedule.allow(1,14,active,now=20,free=100,deadline=1000,policy=policy)['allowed'])
        schedule.started(14)
        self.assertFalse(schedule.allow(3,14,active,now=35,free=100,deadline=1000,policy=policy)['allowed'])
        schedule.reset(); schedule.pressure(active,now=20)
        self.assertTrue(schedule.allow(3,14,active,now=20,free=100,deadline=1000,policy=policy)['allowed'])

    def test_long_unknown_late_or_space_hungry_jobs_remain_queued(self):
        schedule, active, policy = self.setup_schedule()
        self.assertEqual(schedule.allow(2,14,active,now=20,free=100,deadline=1000,policy=policy)['reason'],'would_extend_drain')
        self.assertEqual(schedule.allow(1,14,active,now=20,free=59,deadline=1000,policy=policy)['reason'],'space_reserve')
        self.assertEqual(schedule.allow(1,14,active,now=20,free=100,deadline=25,policy=policy)['reason'],'deadline')
        self.assertFalse(schedule.allow(1,14,active,now=95,free=100,deadline=1000,policy=policy)['allowed'])
        schedule.estimates.clear()
        self.assertFalse(schedule.allow(1,14,active,now=20,free=100,deadline=1000,policy=policy)['allowed'])

    def test_pressure_latches_until_maintenance_even_if_free_space_briefly_recovers(self):
        schedule, active, policy = self.setup_schedule()
        due = schedule.drain_target
        schedule.pressure({6:{'entry':0,'started_unix_ns':90*10**9}}, now=95)
        self.assertEqual(schedule.drain_target, due)
        self.assertTrue(schedule.draining)
        schedule.reset(); self.assertFalse(schedule.draining)

    def test_maintenance_affinity_is_restored_on_failure(self):
        from storage_scheduling import maintenance_affinity
        allowed = os.sched_getaffinity(0); one = min(allowed)
        try:
            os.sched_setaffinity(0,{one})
            with self.assertRaisesRegex(RuntimeError,'fixture'):
                with maintenance_affinity(sorted(allowed)[:2]):
                    self.assertEqual(os.sched_getaffinity(0),set(sorted(allowed)[:2]))
                    raise RuntimeError('fixture')
            self.assertEqual(os.sched_getaffinity(0),{one})
        finally: os.sched_setaffinity(0,allowed)

    def test_invalid_estimate_numbers_are_rejected(self):
        from storage_scheduling import MaintenanceSchedule
        for seconds in (float('nan'),float('inf'),-1,True):
            with self.assertRaises(ValueError):
                MaintenanceSchedule([],{'x':{'seconds':seconds,'bytes':5}})

    def test_catalogue_uses_maxima_from_all_complete_attempts_including_rejected_noise(self):
        from storage_scheduling import estimate_key, estimate_runs
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = {'plan_sha256':'frozen-plan', 'comparison':'reference-aa'}
            (root/'campaign.json').write_text(json.dumps({'entries':[entry]}))
            (root/'attempts').mkdir()
            for index, seconds, size, capture, noise in (
                (0,10,8,'COMPLETE','PASS'),
                (1,30,4,'COMPLETE','FAIL'),
                (2,90,100,'INTERRUPTED','not-applicable'),
            ):
                run = root/f'run-{index}'
                run.mkdir(); (run/'raw').write_bytes(b'x'*size)
                row = {'entry':0, 'run':run.name, 'capture':capture, 'aa':noise,
                       'started_unix_ns':10**9, 'finished_unix_ns':(seconds+1)*10**9}
                (root/'attempts'/f'{index}.json').write_text(json.dumps(row))
            catalogue = estimate_runs([root])
            self.assertEqual(catalogue['estimates'][estimate_key(entry)], {'seconds':30,'bytes':8})
            self.assertFalse(catalogue['science_pass'])
            self.assertEqual(catalogue['sources'][0]['root'], str(root.resolve()))


if __name__ == '__main__': unittest.main()
