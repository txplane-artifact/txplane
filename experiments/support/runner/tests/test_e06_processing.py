"""Parallel postprocessing preserves ordering, failures and evidence bindings."""
import importlib.util
import json
import os
import stat
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def probe(arg):
    start = time.monotonic()
    time.sleep(arg.get('delay', .1))
    if arg.get('fail'):
        raise ValueError('invalid evidence')
    if arg.get('mutate'):
        Path(arg['mutate']).write_text('changed while another job ran')
    return {'value': Path(arg['source']).read_text(), 'pid': os.getpid(),
            'start': start, 'end': time.monotonic()}


class ProcessingTests(unittest.TestCase):
    def test_directory_inode_reclaim_does_not_invalidate_immutable_evidence(self):
        from e06_processing import fingerprint
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'receipt.json').write_text('{"receipt":1}')
            original_stat = Path.stat
            before = fingerprint([root])
            def reclaimed_inode(path, *args, **kwargs):
                info = original_stat(path, *args, **kwargs)
                values = {name:getattr(info, name) for name in
                          ('st_dev', 'st_ino', 'st_mode', 'st_size', 'st_mtime_ns', 'st_ctime_ns')}
                if stat.S_ISDIR(info.st_mode):
                    values['st_ino'] += 1
                return SimpleNamespace(**values)
            # Overlay xino=off directory identities may change after cache reclaim.
            # Files and directory metadata are real; only the inode observation varies.
            with patch.object(Path, 'stat', reclaimed_inode):
                self.assertEqual(fingerprint([root]), before)
            time.sleep(.02)  # Kernel timestamps can share one clock tick.
            (root/'receipt.json').write_text('{"receipt":2}')
            self.assertNotEqual(fingerprint([root]), before)

    def test_file_replacement_and_empty_directory_replacement_invalidate_fingerprint(self):
        from e06_processing import fingerprint
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root/'source'
            source.mkdir()
            receipt = source/'receipt.json'
            receipt.write_text('same contents')
            empty = source/'empty'
            empty.mkdir()
            before = fingerprint([source])
            replacement = root/'replacement'
            replacement.write_text(receipt.read_text())
            os.utime(replacement, ns=(receipt.stat().st_atime_ns, receipt.stat().st_mtime_ns))
            replacement.replace(receipt)
            self.assertNotEqual(fingerprint([source]), before)
            before = fingerprint([source])
            original_mtime = empty.stat().st_mtime_ns
            time.sleep(.02)
            empty.rmdir()
            empty.mkdir()
            os.utime(empty, ns=(original_mtime, original_mtime))
            self.assertNotEqual(fingerprint([source]), before)

    def test_same_compressed_image_is_serial_but_other_images_overlap(self):
        from e06_processing import Executor
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jobs = self.jobs(root, (1, 1, 1))
            for job in jobs:
                job['arguments']['delay'] = .3
            # The filesystem boundary is synthetic; real child scheduling is exercised.
            with patch('e06_processing.storage_resources', create=True,
                       side_effect=lambda paths: {'image-a' if paths[0].endswith(('input0', 'input1')) else 'image-b'}):
                rows = self.executor(root).map('validation', jobs, probe)
            self.assertLessEqual(rows[0]['end'], rows[1]['start'])
            self.assertLess(max(rows[0]['start'], rows[2]['start']), min(rows[0]['end'], rows[2]['end']))

    def test_overlay_resource_mapping_respects_upper_and_shared_mounts(self):
        import e06_processing as processing
        self.assertTrue(callable(getattr(processing, 'storage_resources', None)))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            view, lower, upper, alias = [root/name for name in ('view', 'lower', 'upper', 'alias')]
            for directory in (view, lower, upper, alias): directory.mkdir()
            for directory in (view, lower, alias):
                with (directory/'big').open('wb') as stream: stream.truncate(2**20)
            mountinfo = (f'1 0 8:1 / / rw - ext4 /dev/sda rw\n'
                         f'6 1 0:4 mnt:[4026535077] /run/netns/example rw - nsfs nsfs rw\n'
                         f'2 1 7:6 / {lower} ro - squashfs /dev/loop6 ro\n'
                         f'3 1 7:6 / {alias} ro - squashfs /dev/loop6 ro\n'
                         f'4 1 0:1 / {view} rw - overlay overlay rw,lowerdir={lower},upperdir={upper}\n')
            self.assertEqual(processing.storage_resources([view], mountinfo=mountinfo), {'squashfs:7:6'})
            self.assertEqual(processing.storage_resources([alias/'big'], mountinfo=mountinfo), {'squashfs:7:6'})
            bound = root/'bound'
            bound.mkdir()
            (lower/'nested').mkdir()
            for path in (bound/'nested-only', lower/'nested/nested-only'):
                with path.open('wb') as stream: stream.truncate(2**20)
            bound_mount = mountinfo + f'5 1 0:1 /nested {bound} rw - overlay overlay rw,lowerdir={lower},upperdir={upper}\n'
            self.assertEqual(processing.storage_resources([bound], mountinfo=bound_mount), {'squashfs:7:6'})
            (upper/'big').write_text('now in upper')
            self.assertEqual(processing.storage_resources([view], mountinfo=mountinfo), set())

    def executor(self, root, workers=2, budget=10, binding='version1'):
        self.assertIsNotNone(importlib.util.find_spec('e06_processing'), 'parallel processing is missing')
        from e06_processing import Executor
        return Executor(root/'cache', workers=workers, memory_bytes=budget, binding=binding)

    def jobs(self, root, weights=(4, 4)):
        result = []
        for index, weight in enumerate(weights):
            source = root/f'input{index}'
            source.write_text(str(index))
            result.append({'id': str(index), 'arguments': {'source': str(source)},
                           'inputs': [str(source)], 'memory_bytes': weight})
        return result

    def test_independent_jobs_overlap_but_results_keep_declared_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jobs = self.jobs(root)
            jobs[0]['arguments']['delay'] = .3
            rows = self.executor(root).map('validation', jobs, probe)
            self.assertEqual([r['value'] for r in rows], ['0', '1'])
            self.assertEqual(len({r['pid'] for r in rows}), 2)
            self.assertLess(max(r['start'] for r in rows), min(r['end'] for r in rows))

    def test_memory_budget_serializes_heavy_jobs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rows = self.executor(root).map('validation', self.jobs(root, (6, 6)), probe)
            self.assertLessEqual(rows[0]['end'], rows[1]['start'])

    def test_checkpoint_reuses_only_same_input_code_and_stage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jobs = self.jobs(root, (1,))
            rows = self.executor(root).map('accept', jobs, probe)
            self.assertEqual(self.executor(root).map('accept', jobs, probe), rows)
            fresh = self.executor(root).map('replay', jobs, probe)
            self.assertNotEqual(fresh[0]['pid'], rows[0]['pid'])
            fresh = self.executor(root, binding='version2').map('accept', jobs, probe)
            self.assertNotEqual(fresh[0]['pid'], rows[0]['pid'])
            Path(jobs[0]['inputs'][0]).write_text('changed')
            fresh = self.executor(root).map('accept', jobs, probe)
            self.assertEqual(fresh[0]['value'], 'changed')

    def test_failed_job_is_not_counted_as_success_and_completed_job_survives(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jobs = self.jobs(root)
            jobs[1]['arguments'].update(fail=True, delay=.3)
            pool = self.executor(root)
            with self.assertRaisesRegex(ValueError, 'invalid evidence'):
                pool.map('validation', jobs, probe)
            state = json.loads((root/'cache/progress.json').read_text())
            self.assertEqual(state['status'], 'FAILED')
            self.assertEqual(state['completed'], 1)
            prior = pool.map('validation', jobs[:1], probe)
            self.assertLess(prior[0]['end'], state['updated_monotonic'])

    def test_file_inventory_detects_added_file_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jobs = self.jobs(root, (1,))
            directory = root/'source'
            directory.mkdir()
            jobs[0]['inputs'] = [str(directory)]
            rows = self.executor(root).map('validation', jobs, probe)
            (directory/'added').write_text('data')
            fresh = self.executor(root).map('validation', jobs, probe)
            self.assertNotEqual(rows[0]['pid'], fresh[0]['pid'])
            (directory/'link').symlink_to(root/'input0')
            with self.assertRaisesRegex(ValueError, 'symlink'):
                self.executor(root).map('validation', jobs, probe)

    def test_corrupt_checkpoint_is_recomputed_and_disabled_cache_never_reuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jobs = self.jobs(root, (1,))
            executor = self.executor(root)
            original = executor.map('validation', jobs, probe)
            checkpoint = next(path for path in (root/'cache').glob('*/*.json') if not path.name.startswith('work-'))
            value = json.loads(checkpoint.read_text())
            value['result']['value'] = 'forged'
            checkpoint.write_text(json.dumps(value))
            fresh = executor.map('validation', jobs, probe)
            self.assertEqual(fresh[0]['value'], '0')
            self.assertNotEqual(fresh[0]['pid'], original[0]['pid'])
            jobs[0]['checkpoint'] = False
            again = executor.map('validation', jobs, probe)
            self.assertNotEqual(again[0]['pid'], fresh[0]['pid'])

    def test_single_job_cannot_bypass_memory_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(ValueError, 'memory budget'):
                self.executor(root).map('validation', self.jobs(root, (11,)), probe)

    def test_reused_input_is_rechecked_after_other_jobs_finish(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jobs = self.jobs(root)
            executor = self.executor(root)
            executor.map('validation', jobs[:1], probe)
            jobs[1]['arguments']['mutate'] = jobs[0]['inputs'][0]
            with self.assertRaisesRegex(ValueError, 'evidence changed.*input0.*before=.*after='):
                executor.map('validation', jobs, probe)

    def test_invalid_budget_and_source_overlapping_outputs_are_rejected_before_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            from e06_processing import Executor
            with self.assertRaises(ValueError):
                self.executor(root, workers=5)
            with self.assertRaises(ValueError):
                self.executor(root, budget=113 * 2**30)
            source = root / 'source'
            source.mkdir()
            (source / 'original').write_text('evidence')
            jobs = [{'id': 'one', 'arguments': {}, 'inputs': [str(source)], 'memory_bytes': 1}]
            for cache, progress in ((source/'cache', root/'progress.json'), (root/'cache', source/'progress.json')):
                executor = Executor(cache, workers=1, memory_bytes=10, binding='test', progress=progress)
                with self.assertRaisesRegex(ValueError, 'overlap'):
                    executor.map('validation', jobs, probe)
                self.assertEqual([p.name for p in source.iterdir()], ['original'])


if __name__ == '__main__':
    unittest.main()
