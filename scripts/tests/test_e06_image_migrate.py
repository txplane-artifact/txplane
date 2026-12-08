import hashlib
from contextlib import contextmanager
from unittest.mock import patch
import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest

import script_test_paths

sys.path.insert(0, str(script_test_paths.SCRIPTS / "e06"))
import e06_compact as compact
import e06_image_disks as disks

class ImageMigrationTests(unittest.TestCase):
    def api(self):
        path=(script_test_paths.SCRIPTS / "e06" / "e06_image_migrate.py")
        self.assertTrue(path.exists(),'sealed-image migration is missing')
        spec=importlib.util.spec_from_file_location('e06_image_migrate',path)
        api=importlib.util.module_from_spec(spec);spec.loader.exec_module(api);return api

    def test_only_read_only_inspection_failure_is_safe_to_defer(self):
        api=self.api()
        with tempfile.TemporaryDirectory() as t:
            config={'audit':t}
            with patch.object(api.subprocess,'run',side_effect=subprocess.CalledProcessError(1,['inspect'])):
                with self.assertRaises(api.PreflightRefusal):api.foreign_references(config,inspect=True)
                with self.assertRaises(subprocess.CalledProcessError):api.foreign_references(config)

    def test_damaged_copy_is_rejected_with_source_preserved(self):
        api=self.api()
        with tempfile.TemporaryDirectory() as t:
            source=Path(t)/'source';source.mkdir()
            (source/'evidence.squashfs').write_bytes(b'original bytes')
            (source/'verified.json').write_text(json.dumps({'verification':{'archive_sha256':'0'*64}}))
            with self.assertRaisesRegex(ValueError,'hash'):
                api.copy_layer(source,Path(t)/'copy')
            self.assertEqual((source/'evidence.squashfs').read_bytes(),b'original bytes')

    def test_copy_preserves_metadata_and_never_walks_lower_mount(self):
        api=self.api()
        with tempfile.TemporaryDirectory() as t:
            source=Path(t)/'source';source.mkdir();(source/'lower').mkdir()
            (source/'lower'/'do-not-copy').write_bytes(b'raw evidence')
            payload=b'image';(source/'evidence.squashfs').write_bytes(payload)
            (source/'verified.json').write_text(json.dumps({'verification':{'archive_sha256':hashlib.sha256(payload).hexdigest()}}))
            (source/'record').write_bytes(b'failed history');(source/'record').chmod(0o444)
            destination=Path(t)/'copy';api.copy_layer(source,destination)
            self.assertEqual((destination/'evidence.squashfs').read_bytes(),payload)
            self.assertEqual((destination/'record').stat().st_mode, (source/'record').stat().st_mode)
            self.assertFalse((destination/'lower'/'do-not-copy').exists())

    @contextmanager
    def mounted_fixture(self):
        api=self.api()
        t=tempfile.mkdtemp(prefix='e06-migration-test-',dir=os.environ.get('E06_STORAGE_TEST_ROOT',Path.cwd()/'target'))
        try:
            b=Path(t);run=b/'run';run.mkdir()
            (run/'progress.json').write_text('{"status":"STOPPED_NOT_ADMITTED","active":[]}')
            (run/'campaign.json').write_text('{"frozen":"unchanged"}')
            (run/'interrupted.json').write_text('{"error":"historical stop"}')
            (run/'sample').write_bytes(b'first frozen sample')
            config={k:str(b/k) for k in ('logical','ssd','nvme','audit')}
            volume=b/'nvme-volume';volume.mkdir()
            # Capacity is a quota, not preallocated RAM; fixture payload is a
            # few KiB, while the production 64-GiB routing guard stays intact.
            disks.mount('-t','tmpfs','-o',f'size=256G,uid={os.getuid()},gid={os.getgid()}','tmpfs',volume)
            config['nvme']=str(volume/'pool')
            config.update(run=str(run),fallback_free_bytes=128*2**30)
            try:
                disks.attach(config)
                first=Path(config['logical'])/'layer-1'
                compact.pack(run,first,processors=1,verification_mode='quick')
                compact.activate(first,overlay_store=b/'overlay-1')
                (Path(config['logical'])/'current-store.json').write_text(json.dumps({'source':str(run),'store':str(first)}))
                disks.pivot(config,target_phase='nvme')
                (run/'next').write_bytes(b'new immutable sample')
                second=Path(config['logical'])/'layer-2'
                compact.rotate(first,second,overlay_store=b/'overlay-2',processors=1,verification_mode='quick')
                (Path(config['logical'])/'current-store.json').write_text(json.dumps({'source':str(run),'store':str(second)}))
                disks.pivot(config,target_phase='ssd')
                (run/'pending').write_bytes(b'unchanged writable layer')
                yield api,config,run,second
            finally:
                if disks.is_mount(run):compact.unmount(run)
                api.unmount_mapping(config)
                disks.unmount(volume)
        except BaseException:
            print(f'Migration fixture retained for diagnosis: {t}',flush=True)
            raise
        else:
            # OverlayFS creates its private work subdirectory as root/000.
            # All fixture mounts are gone before changing only fixture ownership.
            subprocess.run(['sudo','-n','chown','-R',f'{os.getuid()}:{os.getgid()}',t],check=True)
            subprocess.run(['sudo','-n','chmod','-R','u+rwX',t],check=True)
            shutil.rmtree(t)

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST')=='1','privileged migration roundtrip')
    def test_mounted_migration_preserves_upper_and_can_restore_and_route_again(self):
        with self.mounted_fixture() as (api,config,run,second):
            before=(Path(config['nvme'])/'layer-2/evidence.squashfs').stat()
            result=api.migrate(config,second,['layer-2'],minimum_free_bytes=64*2**30)
            self.assertGreater(result['released_bytes'],0)
            image=Path(config['ssd'])/'layer-2/evidence.squashfs'
            self.assertNotEqual((image.stat().st_dev,image.stat().st_ino),(before.st_dev,before.st_ino))
            self.assertEqual((run/'next').read_bytes(),b'new immutable sample')
            self.assertEqual((run/'pending').read_bytes(),b'unchanged writable layer')
            self.assertTrue(os.path.samefile(image,second/'evidence.squashfs'))
            disks.pivot(config,target_phase='nvme')
            compact.unmount(run);api.unmount_mapping(config)
            disks.restore(config);compact.restore_mount(second)
            self.assertEqual((run/'sample').read_bytes(),b'first frozen sample')
            self.assertEqual((run/'pending').read_bytes(),b'unchanged writable layer')

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST')=='1','privileged migration rollback')
    def test_restore_failure_keeps_original_and_rolls_back_mapping(self):
        with self.mounted_fixture() as (api,config,run,second):
            original=Path(config['nvme'])/'layer-2/evidence.squashfs'
            before=api.digest(original);controls=api.controls(run)
            restore=compact.restore_mount
            calls=[]
            def fail_once(store):
                calls.append(store)
                if len(calls)==1:raise OSError('injected restore failure')
                return restore(store)
            with patch.object(compact,'restore_mount',side_effect=fail_once):
                with self.assertRaisesRegex(OSError,'injected'):
                    api.migrate(config,second,['layer-2'],minimum_free_bytes=64*2**30)
            self.assertEqual(api.digest(original),before)
            self.assertEqual(api.controls(run),controls)
            self.assertEqual((run/'pending').read_bytes(),b'unchanged writable layer')
            self.assertEqual(disks.layer_origins(config,disks.latest_pivot(config))['layer-2'],str(original.parent))
            self.assertTrue(os.path.samefile(second/'evidence.squashfs',original))

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST')=='1','privileged migration rollback')
    def test_post_rename_fsync_failure_restores_original_mapping(self):
        with self.mounted_fixture() as (api,config,run,second):
            original=Path(config['nvme'])/'layer-2/evidence.squashfs'
            before=api.digest(original);controls=api.controls(run)
            sync=api.sync_dir;failed=[]
            def fail_once(path):
                if Path(path)==Path(config['ssd']) and not failed:
                    failed.append(True);raise OSError('injected fsync failure')
                return sync(path)
            with patch.object(api,'sync_dir',side_effect=fail_once):
                with self.assertRaisesRegex(OSError,'injected'):
                    api.migrate(config,second,['layer-2'],minimum_free_bytes=64*2**30)
            self.assertTrue(failed)
            self.assertEqual(api.digest(original),before)
            self.assertEqual(api.controls(run),controls)
            self.assertEqual((run/'pending').read_bytes(),b'unchanged writable layer')
            self.assertTrue(os.path.samefile(second/'evidence.squashfs',original))

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST')=='1','privileged migration late failure')
    def test_alias_failure_after_source_release_is_not_a_safe_preflight_refusal(self):
        with self.mounted_fixture() as (api,config,run,second):
            mount=disks.mount
            def fail_alias(*args):
                if args==('--rbind',second,Path(config['nvme'])/'layer-2'):
                    raise OSError('injected alias failure')
                return mount(*args)
            with patch.object(disks,'mount',side_effect=fail_alias):
                with self.assertRaises(OSError) as failure:
                    api.migrate(config,second,['layer-2'],minimum_free_bytes=64*2**30)
            self.assertNotIsInstance(failure.exception,api.PreflightRefusal)
            self.assertTrue((Path(config['ssd'])/'layer-2/evidence.squashfs').is_file())
            self.assertEqual((run/'pending').read_bytes(),b'unchanged writable layer')

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST')=='1','privileged migration refusals')
    def test_live_workers_and_insufficient_space_refused_before_mutation(self):
        with self.mounted_fixture() as (api,config,run,second):
            before=api.controls(run)
            with self.assertRaisesRegex(ValueError,'reserve'):
                api.migrate(config,second,['layer-2'],minimum_free_bytes=10**18)
            self.assertEqual(api.controls(run),before)
            (run/'progress.json').write_text('{"status":"RUNNING","active":[{"entry":1}]}')
            with self.assertRaisesRegex(ValueError,'stopped'):
                api.migrate(config,second,['layer-2'],minimum_free_bytes=64*2**30)
            self.assertEqual((run/'pending').read_bytes(),b'unchanged writable layer')
            (run/'progress.json').write_text('{"status":"STOPPED_NOT_ADMITTED","active":[]}')

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST')=='1','privileged partial mapping recovery')
    def test_missing_nvme_aliases_can_be_restored_without_unmounting_image_root(self):
        import e06_restore_aliases as recovery
        with self.mounted_fixture() as (api,config,run,second):
            before=api.controls(run)
            root_identity=(Path(config['logical']).stat().st_dev,Path(config['logical']).stat().st_ino)
            compact.unmount(run)
            for target in (second,Path(config['ssd'])/'layer-2'):
                subprocess.run(['sudo','-n','umount','-R',str(target)],check=True)
            self.assertFalse((second/'evidence.squashfs').exists())
            recovery.restore_aliases(config,second)
            self.assertEqual((Path(config['logical']).stat().st_dev,Path(config['logical']).stat().st_ino),root_identity)
            try:compact.restore_mount(second)
            except BaseException:
                for line in Path('/proc/self/mountinfo').read_text().splitlines():
                    if str(run.parent) in line:print('RECOVERY_MOUNT '+line,flush=True)
                raise
            self.assertEqual(api.controls(run),before)
            self.assertEqual((run/'pending').read_bytes(),b'unchanged writable layer')

if __name__=='__main__':unittest.main()
