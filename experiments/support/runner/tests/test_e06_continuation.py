"""Administrative continuation must preserve whole captures and every rejection."""
import copy
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
import subprocess
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from t6_scan import encoded, read, sha, write_new
import e06_parallel as parallel
from test_e06_parallel import request, entries, environment


class ContinuationTests(unittest.TestCase):
    def fixture(self, root):
        spec = {'schema': 'txplane.e06-campaign-spec.v2', 'execution': request()}
        value = {'schema': 'txplane.e06-campaign.v2', 'spec': spec, 'entries': entries(),
                 'execution': parallel.execution_config(spec['execution'], entries(), [environment(2), environment(4)])}
        write_new(root / 'campaign.json', value)
        index = 3
        row = {'entry': index, 'attempt': 0, 'cpu': 2, 'campaign_sha256': sha(encoded(value)),
               'run': '003-reference-aa', 'capture': 'COMPLETE', 'started_unix_ns': 1,
               'finished_unix_ns': 2, 'aa': {'status': 'NOT_ADMITTED'}}
        write_new(root / 'attempts/003-00.json', row)
        write_new(root / 'starts/003-00.json', {k: row[k] for k in ('entry', 'attempt', 'cpu')})
        write_new(root / row['run'] / 'checksums.json', {'schema_version': 1, 'files': {}})
        write_new(root / 'interrupted.json', {'error': 'ValueError: startup disk guard; no worker can start', 'attempts': [row]})
        write_new(root / 'progress.json', {'status': 'STOPPED_NOT_ADMITTED', 'active': [], 'results': [row]})
        return value, row

    def test_resume_retains_noise_rejection_and_skips_only_complete_entry(self):
        import e06_continuation as api
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); value, row = self.fixture(root)
            with patch.object(parallel, 'check_capture') as validate:
                audit = api.audit(root, value)
            validate.assert_called_once_with(root / row['run'], row)
            self.assertEqual(audit['results'], [row])
            self.assertNotIn(3, audit['pending_entries'])
            self.assertEqual(len(audit['pending_entries']), 8)
            token = api.begin(root, audit, controller_sha256='c')
            self.assertEqual(read(root / 'interrupted.json')['attempts'], [row])
            api.verify(root, value)
            self.assertEqual(read(token)['prior_results'][0]['aa']['status'], 'NOT_ADMITTED')

    def test_changed_capture_or_omitted_history_is_rejected(self):
        import e06_continuation as api
        for change in ('raw', 'summary', 'source', 'orphan', 'active', 'fatal'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp); value, row = self.fixture(root)
                if change == 'raw':
                    with patch.object(parallel, 'check_capture', side_effect=ValueError('checksum mismatch')):
                        with self.assertRaises(ValueError): api.audit(root, value)
                    continue
                if change == 'summary': (root / 'attempts/003-00.json').unlink()
                if change == 'source': value['entries'][0]['build_sha256'] = 'changed'
                if change == 'orphan': write_new(root / 'starts/004-00.json', {'entry': 4})
                if change == 'active': (root / 'progress.json').write_bytes(encoded({'status':'RUNNING','active':[1]}))
                if change == 'fatal': (root / 'interrupted.json').write_bytes(encoded({'error':'source drift','attempts':[row]}))
                with patch.object(parallel, 'check_capture'), self.assertRaises(ValueError): api.audit(root, value)

    def test_storage_view_failure_keeps_failure_history_and_requires_complete_capture_audit(self):
        import e06_continuation as api
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); value,row=self.fixture(root)
            with patch.object(parallel,'check_capture'): checked=api.audit(root,value)
            token=api.begin(root,checked,controller_sha256='first')
            failure={'error':'ValueError: view changed while packing upper layer','attempts':[row]}
            api.stop(root,token,failure)
            original=(root/'continuations/001-stop.json').read_bytes()
            with patch.object(parallel,'check_capture',side_effect=ValueError('raw checksum mismatch')):
                with self.assertRaisesRegex(ValueError,'raw checksum mismatch'): api.audit(root,value)
            with patch.object(parallel,'check_capture'): checked=api.audit(root,value)
            api.begin(root,checked,controller_sha256='repaired')
            api.verify(root,value)
            self.assertEqual((root/'continuations/001-stop.json').read_bytes(),original)
            self.assertNotIn(3,checked['pending_entries'])

    def test_continuation_chain_detects_mutated_prior_seal_or_interruption(self):
        import e06_continuation as api
        for file in ('003-reference-aa/checksums.json', 'interrupted.json', 'attempts/003-00.json'):
            with self.subTest(file=file), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp); value, row = self.fixture(root)
                with patch.object(parallel, 'check_capture'): audited = api.audit(root, value)
                api.begin(root, audited, controller_sha256='c')
                (root / file).write_text('{}')
                with self.assertRaises(ValueError): api.verify(root, value)

    def test_journal_cannot_drop_retained_checksums(self):
        import e06_continuation as api
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); value, row = self.fixture(root)
            with patch.object(parallel, 'check_capture'): audited = api.audit(root, value)
            token = api.begin(root, audited, controller_sha256='c')
            changed = read(token)
            del changed['retained_files']['003-reference-aa/checksums.json']
            token.write_bytes(encoded(changed))
            with self.assertRaisesRegex(ValueError, 'inventory is incomplete'): api.verify(root, value)

    def test_real_scheduler_continues_missing_entries_keeps_first_rejected_complete(self):
        import e06_continuation as api
        import performance_host
        if not {0, 2, 4}.issubset(os.sched_getaffinity(0)):
            self.skipTest('synthetic scheduler needs CPUs 0, 2, 4')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); value, original = self.fixture(root)
            original_bytes = (root / 'interrupted.json').read_bytes()
            spawned = []
            processes = []
            def spawn(campaign, output, index, attempt, lease):
                spawned.append((index, attempt))
                row = {'entry': index, 'attempt': attempt, 'cpu': value['execution']['entry_cpus'][index],
                       'campaign_sha256': sha(encoded(value)), 'capture': 'COMPLETE',
                       'run': str(parallel.destination(root, index, value['entries'][index], attempt).relative_to(root)),
                       'started_unix_ns': time.time_ns(), 'finished_unix_ns': time.time_ns() + 1}
                write_new(root / 'attempts' / f'{index:03}-{attempt:02}.json', row)
                process = subprocess.Popen([sys.executable, '-c', 'pass'], start_new_session=True)
                processes.append(process)
                return process
            case = self
            class Maintenance:
                calls = 0
                def needed(self, output, policy):
                    return not self.calls and len(list((output / 'attempts').glob('*.json'))) > 1
                def compact(self, output, policy, lease):
                    case.assertEqual(read(output / 'progress.json')['status'], 'STORAGE_PAUSED')
                    case.assertEqual(read(output / 'progress.json')['active'], [])
                    case.assertTrue(all(p.poll() is not None for p in processes))
                    with case.assertRaises(ValueError):
                        with performance_host.exclusive(): pass
                    self.calls += 1
            maintenance = Maintenance()
            with patch.object(performance_host, 'lock_paths', return_value=(root/'l1', root/'l2')), \
                 patch.object(parallel, 'check_capture'), patch.object(parallel, '_spawn', side_effect=spawn):
                parallel.execute(value, root, resume=True, maintenance=maintenance)
            self.assertNotIn((3, 0), spawned)
            self.assertEqual(len(spawned), 9)  # Eight missing entries and the frozen supplemental retry.
            self.assertEqual(maintenance.calls, 1)
            self.assertEqual((root / 'interrupted.json').read_bytes(), original_bytes)
            self.assertEqual(read(root / 'attempts/003-00.json'), original)
            completion = read(root / 'completed.json')
            self.assertEqual(completion['selected_attempts'], [0] * 9)
            api.verify(root, value)
            self.assertEqual(parallel.check_collection(root, value), [0] * 9)


if __name__ == '__main__': unittest.main()
