import sys
from pathlib import Path
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import storage_scheduling
from storage_scheduling import MaintenanceSchedule, estimate_key

G=2**30
class RemainingBudgetTests(unittest.TestCase):
    def setup(self):
        entries=[{'plan_sha256':str(i),'comparison':'reference-aa'} for i in range(3)]
        schedule=MaintenanceSchedule(entries,{estimate_key(entries[0]):{'seconds':100,'bytes':40*G},
                                              estimate_key(entries[1]):{'seconds':10,'bytes':G}})
        policy={'cpus':[6,14,22,30],'minimum_start_free_bytes':96*G,
                'minimum_run_free_bytes':64*G,'reserve_per_worker_bytes':8*G}
        active={6:{'entry':0,'started_unix_ns':0,'attempt':0}}
        return schedule,policy,active

    def test_unknown_queued_job_does_not_drain_known_active_jobs(self):
        s,p,a=self.setup()
        self.assertTrue(hasattr(s,'remaining_budget'),'remaining-write budget is missing')
        b=s.remaining_budget(p,a,[1,2],written={6:60*G},free=150*G,separate_image_disk=True)
        self.assertFalse(b['needed'])
        self.assertEqual(b['threshold_bytes'],128*G)
        self.assertEqual(b['remaining_bytes'],[20*G])
        self.assertTrue(s.start_budget(1,p,a,written={6:60*G},free=150*G,separate_image_disk=True)['allowed'])
        self.assertFalse(s.start_budget(2,p,a,written={6:60*G},free=150*G,separate_image_disk=True)['allowed'])

    def test_full_lane_head_list_is_not_added_to_active_growth(self):
        s,p,a=self.setup()
        self.assertTrue(hasattr(s,'remaining_budget'),'remaining-write budget is missing')
        b=s.remaining_budget(p,a,[0,0,0,0],written={6:60*G},free=150*G,separate_image_disk=True)
        self.assertFalse(b['needed'])
        self.assertFalse(s.start_budget(0,p,a,written={6:60*G},free=150*G,separate_image_disk=True)['allowed'])

    def test_unknown_active_and_same_disk_keep_legacy_floor(self):
        s,p,a=self.setup()
        self.assertTrue(hasattr(s,'remaining_budget'),'remaining-write budget is missing')
        for active,separate in (({6:{'entry':2}},True),(a,False)):
            b=s.remaining_budget(p,active,[1],written={},free=170*G,separate_image_disk=separate)
            self.assertTrue(b['needed']);self.assertGreaterEqual(b['threshold_bytes'],192*G)

    def test_overrun_never_becomes_zero_remaining_and_drain_latches(self):
        s,p,a=self.setup()
        self.assertTrue(hasattr(s,'remaining_budget'),'remaining-write budget is missing')
        b=s.remaining_budget(p,a,[],written={6:81*G},free=170*G,separate_image_disk=True)
        self.assertTrue(b['needed']);self.assertGreaterEqual(b['remaining_bytes'][0],80*G)
        s.pressure(a,now=1)
        self.assertTrue(s.remaining_budget(p,a,[],written={},free=500*G,separate_image_disk=True)['needed'])

    def test_idle_blocked_queue_requests_maintenance_instead_of_spinning(self):
        s,p,a=self.setup()
        self.assertTrue(hasattr(s,'remaining_budget'),'remaining-write budget is missing')
        self.assertTrue(s.remaining_budget(p,{},[2],written={},free=170*G,separate_image_disk=True)['needed'])
        self.assertFalse(s.remaining_budget(p,{},[2,1],written={},free=170*G,separate_image_disk=True)['needed'])
        self.assertFalse(s.remaining_budget(p,{},[],written={},free=170*G,separate_image_disk=True)['needed'])

    def test_invalid_written_bytes_rejected(self):
        s,p,a=self.setup()
        self.assertTrue(hasattr(s,'remaining_budget'),'remaining-write budget is missing')
        for value in (-1,True,float('nan')):
            with self.assertRaises(ValueError):s.remaining_budget(p,a,[],written={6:value},free=150*G,separate_image_disk=True)

    def test_start_refreshes_snapshot_that_crossed_forecast_limit(self):
        cache=storage_scheduling.WrittenBytesCache()
        s,p,a=self.setup()
        with patch.object(storage_scheduling,'observed_bytes',side_effect=[79*G,90*G]) as scan:
            self.assertEqual(cache.get('attempt',Path('/unused')),79*G)
            self.assertEqual(cache.get('attempt',Path('/unused')),79*G)
            current=cache.get('attempt',Path('/unused'),fresh=True)
            self.assertEqual(current,90*G)
            self.assertFalse(s.start_budget(1,p,a,written={6:current},free=170*G,separate_image_disk=True)['allowed'])
            self.assertEqual(scan.call_count,2)

    def test_metadata_scan_counts_renamed_or_linked_inode_once(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/'published').write_bytes(b'payload')
            os.link(root/'published',root/'renamed')
            (root/'link').symlink_to(root/'published')
            self.assertEqual(storage_scheduling.observed_bytes(root),7)

    def test_rejected_start_does_not_rescan_each_poll_but_refreshes_before_launch(self):
        from unittest.mock import Mock
        gate=storage_scheduling.StartBudgetGate()
        active={6:{'entry':0,'attempt':0}}
        check=Mock(side_effect=[{'allowed':False},{'allowed':True},{'allowed':False}])
        with patch.object(storage_scheduling.time,'monotonic',return_value=100) as now:
            self.assertFalse(gate.check(2,14,active,check)['allowed'])
            self.assertFalse(gate.check(2,14,active,check)['allowed'])
            self.assertEqual(check.call_count,1)
            now.return_value=161
            self.assertTrue(gate.check(2,14,active,check)['allowed'])
            self.assertFalse(gate.check(2,14,active,check)['allowed'])
            self.assertEqual(check.call_count,3)
            active[22]={'entry':1,'attempt':0};check.return_value={'allowed':True};check.side_effect=None
            self.assertTrue(gate.check(2,14,active,check)['allowed'])
            self.assertEqual(check.call_count,4)

if __name__=='__main__':unittest.main()
