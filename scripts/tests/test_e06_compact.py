"""Real archive/byte checks; privileged mount round-trip is an explicit smoke test."""
import importlib.util
import json
import os
import random
import subprocess
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import script_test_paths


class CompactTests(unittest.TestCase):
    def test_image_cache_skips_unchanged_bytes_and_rejects_same_size_change_with_restored_mtime(self):
        api=self.api()
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp); root=self.fixture(base); store=base/'packed'
            api.pack(root,store,processors=1)
            cache=api.ImageVerificationCache()
            time.sleep(1.05)
            api.check_image(store,cache=cache)
            first=cache.stats()
            api.check_image(store,cache=cache)
            self.assertEqual(cache.stats()['hashed_bytes'],first['hashed_bytes'])
            self.assertGreater(cache.stats()['cache_hits'],first['cache_hits'])
            image=store/'evidence.squashfs'; before=image.stat()
            with image.open('r+b') as stream: stream.write(b'BAD!')
            os.utime(image,ns=(before.st_atime_ns,before.st_mtime_ns))
            with self.assertRaisesRegex(ValueError,'image changed'): api.check_image(store,cache=cache)
            self.assertTrue((root/'binary').exists())

    def test_new_cache_rechecks_contents_and_changed_inventory_is_rejected(self):
        api=self.api()
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp); root=self.fixture(base); store=base/'packed'
            api.pack(root,store,processors=1)
            a,b=api.ImageVerificationCache(),api.ImageVerificationCache()
            api.check_image(store,cache=a); api.check_image(store,cache=b)
            self.assertGreater(b.stats()['hashed_bytes'],0)
            inventory=store/'source-inventory.json'
            inventory.write_bytes(inventory.read_bytes()+b' ')
            with self.assertRaisesRegex(ValueError,'inventory changed'):api.check_image(store,cache=b)

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST') == '1', 'explicit privileged filesystem smoke test')
    def test_cached_rotations_reuse_old_checks_and_keep_original_files(self):
        api=self.api()
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp); root=self.fixture(base)
            first,second,third=(base/f'pack-{i}' for i in (1,2,3))
            cache=api.ImageVerificationCache()
            try:
                api.pack(root,first,processors=1,verification_mode='quick')
                api.activate(first,overlay_store=base/'overlay-1')
                time.sleep(1.05)
                (root/'sample-2').write_bytes(b'second sample')
                api.rotate(first,second,overlay_store=base/'overlay-2',processors=1,
                           verification_mode='quick',verification_cache=cache)
                before=cache.stats()
                (root/'sample-3').write_bytes(b'third sample')
                result=api.rotate(second,third,overlay_store=base/'overlay-3',processors=1,
                                  verification_mode='quick',verification_cache=cache)
                self.assertGreater(cache.stats()['cache_hits'],before['cache_hits'])
                self.assertEqual((root/'sample-2').read_bytes(),b'second sample')
                self.assertEqual((root/'sample-3').read_bytes(),b'third sample')
                self.assertEqual((root/'binary').read_bytes(),bytes(range(256)))
                self.assertIn('previous_image_check_seconds',result)
            finally:
                self.cleanup_mounts(api,base,root,(third,second,first))

    def api(self):
        path = (script_test_paths.SCRIPTS / "e06" / "e06_compact.py")
        self.assertTrue(path.exists(), 'lossless E06 compactor is missing')
        spec = importlib.util.spec_from_file_location('e06_compact', path)
        api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(api)
        return api

    def fixture(self, base):
        root = base / 'campaign-run'
        (root / '000-reference-aa/raw/0000').mkdir(parents=True)
        (root / '000-reference-aa/raw/0000/sequence.json').write_bytes(b'{"zero":"' + b'0' * 1000000 + b'"}\n')
        (root / 'empty').mkdir()
        (root / 'binary').write_bytes(bytes(range(256)))
        (root / 'binary').chmod(0o755)
        (root / 'campaign.json').write_text('{"frozen":"unchanged"}\n')
        (root / 'progress.json').write_text('{"status":"STOPPED_NOT_ADMITTED","active":[]}\n')
        (root / 'interrupted.json').write_text('{"error":"startup disk guard"}\n')
        return root

    def test_real_image_preserves_all_bytes_and_failure_record(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = self.fixture(base)
            proof = api.pack(root, base / 'packed', processors=1)
            self.assertEqual(proof['verification']['status'], 'BYTE_IDENTICAL')
            self.assertLess(proof['verification']['archive_bytes'], 100000)
            self.assertEqual((root / 'interrupted.json').read_text(), '{"error":"startup disk guard"}\n')
            api.check_prepared(base / 'packed')
            self.assertTrue(root.is_dir())

    def test_source_change_cannot_be_pruned_using_old_proof(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = self.fixture(base)
            api.pack(root, base / 'packed', processors=1)
            (root / 'binary').write_bytes(b'new evidence')
            with self.assertRaisesRegex(ValueError, 'source changed'):
                api.check_prepared(base / 'packed')
            self.assertEqual((root / 'binary').read_bytes(), b'new evidence')

    def test_identical_high_entropy_files_share_storage_without_sharing_writable_inodes(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = self.fixture(base)
            data = random.Random(16).randbytes(1024 * 1024)
            (root / 'artifact-a').write_bytes(data)
            (root / 'artifact-b').write_bytes(data)
            proof = api.pack(root, base / 'packed', processors=1)
            self.assertGreaterEqual(proof['duplicate_files_shared'], 1)
            self.assertLess(proof['verification']['archive_bytes'], len(data) * 1.2)
            self.assertNotEqual((root / 'artifact-a').stat().st_ino, (root / 'artifact-b').stat().st_ino)
            (root / 'artifact-a').write_bytes(b'changed')
            self.assertEqual((root / 'artifact-b').read_bytes(), data)

    def test_image_destination_reserve_never_deletes_originals(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = self.fixture(base)
            with self.assertRaisesRegex(ValueError, 'image-store reserve'):
                api.pack_tree(root, base / 'packed', minimum_free_bytes=10**30)
            self.assertFalse((base / 'packed/verified.json').exists())
            self.assertEqual((root / 'binary').read_bytes(), bytes(range(256)))

    def test_damaged_image_is_rejected_and_originals_remain(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = self.fixture(base)
            api.pack(root, base / 'packed', processors=1)
            with (base / 'packed/evidence.squashfs').open('r+b') as f:
                f.seek(0); f.write(b'BAD!')
            with self.assertRaisesRegex(ValueError, 'image changed'):
                api.check_prepared(base / 'packed')
            self.assertTrue((root / 'binary').is_file())

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST') == '1', 'explicit privileged filesystem smoke test')
    def test_quick_integrity_rotation_remains_readable_without_source_byte_comparison(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = self.fixture(base)
            first, second = base/'pack-1', base/'pack-2'
            try:
                # The old streaming comparator must never be needed in quick mode.
                with patch.object(api, 'verify_image', side_effect=AssertionError('full byte comparison requested')):
                    proof = api.pack(root, first, processors=1, verification_mode='quick')
                    self.assertEqual(proof['verification']['status'], 'STRUCTURE_CHECKED')
                    self.assertFalse(proof['verification']['source_bytes_compared'])
                    self.assertEqual(proof['verification']['archive_sha256'], api.sha(first/'evidence.squashfs'))
                    api.activate(first, overlay_store=base/'overlay-1')
                    (root/'new-sample').write_bytes(b'next original sample\n')
                    api.rotate(first, second, overlay_store=base/'overlay-2', processors=1,
                               verification_mode='quick')
                self.assertFalse((base/'overlay-1/upper').exists())
                self.assertEqual((root/'binary').read_bytes(), bytes(range(256)))
                self.assertEqual((root/'new-sample').read_bytes(), b'next original sample\n')
                self.assertEqual((root/'interrupted.json').read_text(), '{"error":"startup disk guard"}\n')
                self.assertFalse((first/'integrity-view').exists())
                self.assertFalse((second/'integrity-view').exists())
            finally:
                self.cleanup_mounts(api, base, root, (second, first))

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST') == '1', 'explicit privileged filesystem smoke test')
    def test_quick_integrity_rejects_wrong_inventory_and_damaged_image(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = self.fixture(base); store = base/'packed'
            api.pack(root, store, processors=1, verification_mode='quick')
            expected = api.inventory(root)
            expected['binary']['size'] += 1
            with self.assertRaisesRegex(ValueError, 'inventory differs'):
                api.verify_structure(store/'evidence.squashfs', expected)
            self.assertFalse((store/'integrity-view').exists())
            with (store/'evidence.squashfs').open('r+b') as stream:
                stream.write(b'BAD!')
            with self.assertRaisesRegex(ValueError, 'image changed'):
                api.check_prepared(store)
            with self.assertRaisesRegex(ValueError, 'superblock'):
                api.verify_structure(store/'evidence.squashfs', api.inventory(root))
            self.assertEqual((root/'binary').read_bytes(), bytes(range(256)))

    def test_rejects_live_collection_overlap_and_symlinks(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = self.fixture(base)
            with self.assertRaisesRegex(ValueError, 'outside'):
                api.pack(root, root / 'packed')
            (root / 'progress.json').write_text('{"status":"RUNNING","active":[{"pid":1}]}')
            with self.assertRaisesRegex(ValueError, 'quiescent'):
                api.pack(root, base / 'packed')
            (root / 'progress.json').write_text('{"status":"STOPPED_NOT_ADMITTED","active":[]}')
            (root / 'link').symlink_to('/etc/passwd')
            with self.assertRaisesRegex(ValueError, 'symlink'):
                api.pack(root, base / 'packed')
            self.assertFalse((base / 'packed').exists())

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST') == '1', 'explicit privileged filesystem smoke test')
    def test_rotation_survives_overlay_inode_recreation_with_unchanged_bytes(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = self.fixture(base)
            first, second = base/'pack-1', base/'pack-2'
            api.pack(root, first, processors=1)
            try:
                api.activate(first, overlay_store=base/'overlay-1')
                (root/'new-dir').mkdir(); (root/'new-dir/result').write_bytes(b'original sample')
                expected = {str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()}
                pack = api.pack_tree
                def recreate_inode(*args, **kwargs):
                    proof = pack(*args, **kwargs)
                    before = api.inventory(root)
                    keep=base/'old-view'; keep.mkdir()
                    api.mount('--bind',root,keep)
                    try:
                        api.unmount(root)
                        api.mount('-t','overlay','overlay','-o',
                                  f'lowerdir={first}/lower,upperdir={base}/overlay-1/upper,workdir={base}/overlay-1/work,xino=off',root)
                        after=api.inventory(root)
                        self.assertNotEqual((before['.']['device'],before['.']['inode']),
                                            (after['.']['device'],after['.']['inode']))
                    finally: api.unmount(keep)
                    return proof
                with patch.object(api,'pack_tree',side_effect=recreate_inode):
                    api.rotate(first, second, overlay_store=base/'overlay-2', processors=1)
                self.assertEqual({str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()},expected)
                self.assertFalse((base/'overlay-1/upper').exists())
            finally:
                self.cleanup_mounts(api,base,root,(second,first))

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST') == '1', 'explicit privileged filesystem smoke test')
    def test_recover_prepared_rotation_preserves_new_stop_record_and_rejects_sample_drift(self):
        api = self.api()
        for corrupt in (False,True):
            with self.subTest(corrupt=corrupt), tempfile.TemporaryDirectory() as tmp:
                base=Path(tmp); root=self.fixture(base)
                first,second=base/'pack-1',base/'pack-2'
                api.pack(root,first,processors=1)
                try:
                    api.activate(first,overlay_store=base/'overlay-1')
                    (root/'new-sample').write_bytes(b'original sample')
                    (root/'continuations').mkdir()
                    (root/'continuations/001-start.json').write_text('{"start":1}')
                    (root/'progress.json').write_text('{"status":"STORAGE_PAUSED","active":[]}')
                    api.pack_tree(base/'overlay-1/upper',second,processors=1)
                    image_hash=api.sha(second/'evidence.squashfs')
                    stop={'error':'ValueError: view changed while packing upper layer','attempts':[]}
                    (root/'continuations/001-stop.json').write_text(json.dumps(stop))
                    (root/'progress.json').write_text(json.dumps({'status':'STOPPED_NOT_ADMITTED','active':[],**stop}))
                    (root/'progress.txt').write_text('Stopped with all evidence preserved')
                    if corrupt:
                        previous=(root/'new-sample').stat()
                        (root/'new-sample').write_bytes(b'tampered sample')
                        os.utime(root/'new-sample',ns=(previous.st_atime_ns,previous.st_mtime_ns))
                        with self.assertRaisesRegex(ValueError,'outside recovery control files'):
                            api.rotate(first,second,overlay_store=base/'overlay-2',recover=True)
                        self.assertTrue((base/'overlay-1/upper/new-sample').exists())
                    else:
                        expected={str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()}
                        api.rotate(first,second,overlay_store=base/'overlay-2',recover=True)
                        self.assertEqual(api.sha(second/'evidence.squashfs'),image_hash)
                        self.assertEqual({str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()},expected)
                        self.assertFalse((base/'overlay-1/upper').exists())
                        self.assertTrue((second/'recovery.json').exists())
                finally:
                    self.cleanup_mounts(api,base,root,(second,first))

    def cleanup_mounts(self,api,base,root,stores):
        if os.path.ismount(root): api.unmount(root)
        for store in stores:
            if os.path.ismount(store/'lower'): api.unmount(store/'lower')
        for work in base.glob('overlay-*/work'):
            subprocess.run(['sudo','-n','chown','-R',f'{os.getuid()}:{os.getgid()}',str(work)],check=True)
            subprocess.run(['chmod','-R','u+rwx',str(work)],check=True)

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST') == '1', 'explicit privileged filesystem smoke test')
    def test_upper_rotation_keeps_old_bytes_and_new_bytes_without_repacking_old_image(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = self.fixture(base)
            first, second = base / 'pack-1', base / 'pack-2'
            api.pack(root, first, processors=1)
            try:
                api.activate(first, overlay_store=base / 'overlay-1')
                old_image_hash = api.sha(first / 'evidence.squashfs')
                (root / 'next-entry').mkdir()
                (root / 'next-entry/sequence.json').write_bytes(b'new evidence\n' * 1000)
                (root / 'progress.json').write_text('{"status":"STORAGE_PAUSED","active":[]}')
                expected = {str(p.relative_to(root)): p.read_bytes() for p in root.rglob('*') if p.is_file()}
                api.rotate(first, second, overlay_store=base / 'overlay-2', processors=1)
                self.assertFalse((base / 'overlay-1/upper').exists())
                self.assertEqual(api.sha(first / 'evidence.squashfs'), old_image_hash)
                self.assertLess(api.read(second / 'verified.json')['source_bytes'], 20000)
                self.assertEqual({str(p.relative_to(root)): p.read_bytes() for p in root.rglob('*') if p.is_file()}, expected)
                (root / 'next-write').write_bytes(b'continues')
                api.unmount(root)
                api.unmount(second / 'lower'); api.unmount(first / 'lower')
                api.restore_mount(second)
                self.assertEqual((root / 'next-write').read_bytes(), b'continues')
                for name, data in expected.items(): self.assertEqual((root / name).read_bytes(), data)
            finally:
                if os.path.ismount(root): api.unmount(root)
                for store in (second, first):
                    if os.path.ismount(store / 'lower'): api.unmount(store / 'lower')
                for overlay in ('overlay-1', 'overlay-2'):
                    work = base / overlay / 'work'
                    if work.exists():
                        subprocess.run(['sudo', '-n', 'chown', '-R', f'{os.getuid()}:{os.getgid()}', str(work)], check=True)
                        subprocess.run(['chmod', '-R', 'u+rwx', str(work)], check=True)

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST') == '1', 'explicit privileged filesystem smoke test')
    def test_kernel_view_preserves_bytes_accepts_new_files_and_restores_after_unmount(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = self.fixture(base)
            expected = {str(p.relative_to(root)): p.read_bytes() for p in root.rglob('*') if p.is_file()}
            store = base / 'packed'
            api.pack(root, store, processors=1)
            lower = store / 'lower'
            try:
                result = api.activate(store, overlay_store=base / 'overlay')
                self.assertEqual(result['status'], 'COMPRESSED_VIEW_ACTIVE')
                self.assertFalse(Path(result['backup']).exists())
                self.assertTrue(os.path.ismount(root))
                self.assertEqual({str(p.relative_to(root)): p.read_bytes() for p in root.rglob('*') if p.is_file()}, expected)
                (root / 'new-entry').mkdir()
                (root / 'new-entry/receipt').write_bytes(b'future evidence\n')
                api.unmount(root); api.unmount(lower)
                api.restore_mount(store)
                self.assertEqual((root / 'new-entry/receipt').read_bytes(), b'future evidence\n')
                for name, data in expected.items(): self.assertEqual((root / name).read_bytes(), data)
            finally:
                if os.path.ismount(root): api.unmount(root)
                if os.path.ismount(lower): api.unmount(lower)
                # The kernel creates mode-000 root-owned work/work. Only fix
                # ownership of this test fixture after both mounts are gone.
                work = base / 'overlay/work'
                if work.exists():
                    subprocess.run(['sudo', '-n', 'chown', '-R', f'{os.getuid()}:{os.getgid()}', str(work)], check=True)
                    subprocess.run(['chmod', '-R', 'u+rwx', str(work)], check=True)


if __name__ == '__main__':
    unittest.main()
