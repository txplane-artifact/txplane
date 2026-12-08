"""Resume verification may overlap reads, never omit raw checks or leave readers."""
import copy
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from t6_scan import encoded, read, write_new
import e06_continuation as api
import main as lifecycle
import test_e06_continuation as fixtures


class ParallelAuditTests(unittest.TestCase):
    def fixture(self, root):
        campaign, first = fixtures.ContinuationTests().fixture(root)
        second = copy.deepcopy(first)
        second.update(entry=4, cpu=4, run='004-reference-aa')
        rows = [first, second]
        write_new(root/'attempts/004-00.json', second)
        write_new(root/'starts/004-00.json', {k: second[k] for k in ('entry', 'attempt', 'cpu')})
        (root/'interrupted.json').write_bytes(encoded({'error':api.DISK_STOP, 'attempts':rows}))
        (root/'progress.json').write_bytes(encoded({'status':'STOPPED_NOT_ADMITTED', 'active':[], 'results':rows}))
        for row in rows:
            run = root/row['run']
            write_new(run/'run.json', {'campaign_sha256':row['campaign_sha256'],
                                     'campaign_execution':{k:row[k] for k in ('entry', 'attempt', 'cpu')}})
            write_new(run/'config/selection.json', {'jobs':[{}]})
            write_new(run/'raw/0000/attempt.json', {'index':0, 'returncode':0, 'outcome':'finished'})
            (run/'stdout.log').write_text('original raw evidence\n')
            lifecycle.seal(run)
        return campaign, rows

    def require_cpus(self):
        if not {2,4}.issubset(os.sched_getaffinity(0)):
            self.skipTest('parallel audit fixture needs CPUs 2 and 4')

    def test_overlapping_raw_checks_keep_cpu_bounds_and_exact_audit_result(self):
        self.require_cpus()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); campaign, rows=self.fixture(root)
            with patch('stage_experiment.check_campaign_binding'):
                serial=api.audit(root,campaign)
            barrier=threading.Barrier(2, timeout=5)
            cpus=[]; threads=[]; digest=lifecycle.digest; reports=[]
            def checked(path):
                if path.name=='stdout.log':
                    cpus.append(os.sched_getaffinity(0)); threads.append(threading.current_thread())
                    barrier.wait()
                return digest(path)
            original_affinity=os.sched_getaffinity(0)
            with patch('stage_experiment.check_campaign_binding'), patch.object(lifecycle,'digest',side_effect=checked):
                concurrent=api.audit(root,campaign,verification_cpus=[2,4],on_verified=reports.append)
            self.assertEqual(serial,concurrent)
            self.assertEqual({frozenset(c) for c in cpus},{frozenset({2}),frozenset({4})})
            self.assertTrue(all(not thread.is_alive() for thread in threads))
            self.assertEqual(os.sched_getaffinity(0),original_affinity)
            self.assertEqual({(r['entry'],r['attempt']) for r in reports},{(3,0),(4,0)})
            self.assertEqual([r['completed'] for r in reports],[1,2])
            self.assertTrue(all(r['verification_seconds']>=0 and r['total']==2 for r in reports))
            self.assertEqual(concurrent['results'],rows)

    def test_corrupted_raw_fails_without_publication_and_joins_other_reader(self):
        self.require_cpus()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); campaign, rows=self.fixture(root)
            (root/rows[0]['run']/'stdout.log').write_text('changed raw evidence\n')
            before={str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()}
            barrier=threading.Barrier(2, timeout=5); threads=[]; digest=lifecycle.digest
            def checked(path):
                if path.name=='stdout.log':
                    threads.append(threading.current_thread()); barrier.wait()
                return digest(path)
            with patch('stage_experiment.check_campaign_binding'), patch.object(lifecycle,'digest',side_effect=checked):
                with self.assertRaisesRegex(ValueError,'checksum mismatch'):
                    api.audit(root,campaign,verification_cpus=[2,4])
            self.assertTrue(all(not thread.is_alive() for thread in threads))
            after={str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()}
            self.assertEqual(before,after)
            self.assertFalse((root/'continuations').exists())

    def test_invalid_or_unallocated_cpus_rejected_before_reading_captures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); campaign,_=self.fixture(root)
            for cpus in ([],[2,2],[0],[True],[-1]):
                with self.subTest(cpus=cpus), self.assertRaisesRegex(ValueError,'verification CPU'):
                    api.audit(root,campaign,verification_cpus=cpus)

    def test_seal_changed_after_one_reader_finishes_is_not_adopted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); campaign,_=self.fixture(root)
            def changed(report):
                if report['entry']==3:
                    (root/'003-reference-aa/checksums.json').write_text('{}')
            with patch('stage_experiment.check_campaign_binding'):
                with self.assertRaisesRegex(ValueError,'seal changed'):
                    api.audit(root,campaign,on_verified=changed)

    def test_one_storage_layer_never_has_concurrent_readers(self):
        self.require_cpus()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);campaign,_=self.fixture(root)
            active=0;peak=0;guard=threading.Lock();digest=lifecycle.digest
            def checked(path):
                nonlocal active,peak
                if path.name!='stdout.log':return digest(path)
                with guard:active+=1;peak=max(peak,active)
                try:
                    time.sleep(.02)
                    return digest(path)
                finally:
                    with guard:active-=1
            with patch('stage_experiment.check_campaign_binding'),patch.object(lifecycle,'digest',side_effect=checked):
                result=api.audit(root,campaign,verification_cpus=[2,4],separate_filesystems=True)
            self.assertEqual(len(result['results']),2)
            self.assertEqual(peak,1)
            self.assertEqual(active,0)

    def test_distinct_storage_layers_still_overlap(self):
        self.require_cpus()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);campaign,_=self.fixture(root)
            barrier=threading.Barrier(2,timeout=5);digest=lifecycle.digest
            def checked(path):
                if path.name=='stdout.log':barrier.wait()
                return digest(path)
            def devices(path):return {1} if path.name.startswith('003-') else {2}
            with patch('stage_experiment.check_campaign_binding'),patch.object(lifecycle,'digest',side_effect=checked), \
                    patch.object(api,'_capture_devices',side_effect=devices,create=True):
                result=api.audit(root,campaign,verification_cpus=[2,4],separate_filesystems=True)
            self.assertEqual(len(result['results']),2)


if __name__=='__main__': unittest.main()
