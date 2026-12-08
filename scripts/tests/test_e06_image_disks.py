import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import script_test_paths


class ImageDiskTests(unittest.TestCase):
    def api(self):
        path = (script_test_paths.SCRIPTS / "e06" / "e06_image_disks.py")
        self.assertTrue(path.exists(), 'cross-disk image placement is missing')
        spec = importlib.util.spec_from_file_location('e06_image_disks', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def config(self, base):
        run = base / 'run'; run.mkdir()
        (run / 'progress.json').write_text(json.dumps({'status': 'RUNNING', 'active': [{'pid': 1}]}))
        return {'run': str(run), 'logical': str(base / 'images'), 'ssd': str(base / 'ssd'),
                'nvme': str(base / 'nvme'), 'audit': str(base / 'audit'),
                'coordinator_token': 'e06-image-disk-test', 'fallback_free_bytes': 128 * 2**30}

    def test_nonempty_logical_directory_and_overlapping_paths_are_rejected(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            config = self.config(Path(tmp)); logical = Path(config['logical'])
            logical.mkdir(); (logical / 'evidence').write_bytes(b'retain')
            with self.assertRaisesRegex(ValueError, 'empty'):
                api.attach(config)
            self.assertEqual((logical / 'evidence').read_bytes(), b'retain')
            config['ssd'] = str(logical / 'nested')
            with self.assertRaisesRegex(ValueError, 'overlap'):
                api.validate(config)

    def test_controller_is_resumed_after_error_and_storage_pause_is_refused(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            config = self.config(Path(tmp))
            with subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)', config['coordinator_token']]) as process:
                try:
                    with self.assertRaisesRegex(RuntimeError, 'fixture failure'):
                        with api.pause_controller(config, process.pid):
                            self.assertIn(api.process_state(process.pid), ('T', 't'))
                            raise RuntimeError('fixture failure')
                    self.assertTrue(api.wait_state(process.pid, stopped=False))
                    Path(config['run'], 'progress.json').write_text('{"status":"STORAGE_PAUSED","active":[]}')
                    with self.assertRaisesRegex(ValueError, 'maintenance'):
                        with api.pause_controller(config, process.pid): pass
                    self.assertTrue(api.wait_state(process.pid, stopped=False))
                finally:
                    process.terminate(); process.wait()

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST') == '1', 'privileged bind-mount fixture')
    def test_current_store_pointer_survives_pivot_and_remains_replaceable(self):
        api=self.api()
        with tempfile.TemporaryDirectory(dir=os.environ.get('E06_STORAGE_TEST_ROOT',Path.cwd()/'target')) as tmp:
            base=Path(tmp); config=self.config(base)
            logical,ssd,nvme=(Path(config[k]) for k in ('logical','ssd','nvme'))
            try:
                api.attach(config)
                layer=logical/'layer-123';layer.mkdir()
                (layer/'evidence.squashfs').write_bytes(b'original image')
                for name in ('verified.json','mounted.json','released.json'):(layer/name).write_text('{}')
                (layer/'lower').mkdir();backing=base/'backing';backing.mkdir()
                (backing/'sample').write_bytes(b'original sample')
                api.mount('--bind',backing,layer/'lower')
                original={'source':config['run'],'store':str(layer)}
                pointer=logical/'current-store.json';pointer.write_text(json.dumps(original))
                api.pivot(config)
                self.assertEqual(api.detect(config),'nvme')
                self.assertEqual(json.loads(pointer.read_text()),original)
                self.assertEqual((logical/'layer-123/lower/sample').read_bytes(),b'original sample')
                temp=logical/'current-store.tmp';temp.write_text('{"next":true}')
                temp.replace(pointer)
                self.assertEqual(json.loads((nvme/'current-store.json').read_text()),{'next':True})
                self.assertEqual(json.loads((ssd/'current-store.json').read_text()),original)
            finally:
                for point in (logical,nvme/'layer-123'):
                    while api.is_mount(point):subprocess.run(['sudo','-n','umount','-R',str(point)],check=True)

    def test_inventory_rejects_unknown_or_foreign_pointer_without_changing_files(self):
        api=self.api()
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp);config=self.config(base);logical=Path(config['logical']);logical.mkdir()
            (logical/'unexpected').write_bytes(b'keep')
            with self.assertRaisesRegex(ValueError,'unexpected'):api.image_entries(config)
            (logical/'unexpected').unlink()
            pointer=logical/'current-store.json'
            pointer.write_text(json.dumps({'source':'/foreign','store':str(logical/'layer-123')}))
            with self.assertRaisesRegex(ValueError,'pointer'):api.image_entries(config)
            self.assertTrue(pointer.exists())

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST') == '1', 'privileged bind-mount fixture')
    def test_pivot_preserves_old_images_nested_mounts_and_routes_new_files_to_nvme(self):
        api = self.api()
        with tempfile.TemporaryDirectory(dir=os.environ.get('E06_STORAGE_TEST_ROOT',Path.cwd()/'target')) as tmp:
            base = Path(tmp); config = self.config(base)
            logical, ssd, nvme = (Path(config[k]) for k in ('logical', 'ssd', 'nvme'))
            try:
                api.attach(config)
                self.assertTrue(os.path.samefile(logical, ssd))
                layer = logical / 'layer-123'; layer.mkdir()
                (layer / 'evidence.squashfs').write_bytes(b'frozen-image')
                for name in ('verified.json', 'mounted.json', 'released.json'):
                    (layer / name).write_text('{}')
                lower = layer / 'lower'; lower.mkdir()
                backing = base / 'nested'; backing.mkdir(); (backing / 'raw').write_bytes(b'original-evidence')
                api.mount('--bind', backing, lower)
                original = (layer / 'evidence.squashfs').stat()
                api.pivot(config)
                self.assertTrue(os.path.samefile(logical, nvme))
                self.assertEqual((logical / 'layer-123/lower/raw').read_bytes(), b'original-evidence')
                current = (logical / 'layer-123/evidence.squashfs').stat()
                self.assertEqual((original.st_dev, original.st_ino), (current.st_dev, current.st_ino))
                (logical / 'layer-456').mkdir(); (logical / 'layer-456/new-image').write_bytes(b'new')
                self.assertEqual((nvme / 'layer-456/new-image').read_bytes(), b'new')
                self.assertFalse((ssd / 'layer-456').exists())
                self.assertEqual(api.detect(config), 'nvme')
                self.assertEqual(api.pivot(config)['phase'], 'nvme')
                for point in (logical, nvme / 'layer-123'):
                    while api.is_mount(point):
                        subprocess.run(['sudo', '-n', 'umount', '-R', str(point)], check=True)
                api.restore(config)
                self.assertEqual(api.detect(config), 'nvme')
                self.assertEqual((logical / 'layer-123/evidence.squashfs').read_bytes(), b'frozen-image')
                self.assertEqual((logical / 'layer-456/new-image').read_bytes(), b'new')
            finally:
                # This removes only disposable fixture mounts, including the
                # hidden original root bind. It never operates on a real run.
                for point in (logical, nvme / 'layer-123'):
                    while api.is_mount(point):
                        subprocess.run(['sudo', '-n', 'umount', '-R', str(point)], check=True)


    def add_layer(self, api, config, base, number):
        layer = Path(config['logical']) / f'layer-{number}'
        layer.mkdir()
        (layer/'evidence.squashfs').write_bytes(f'image-{number}'.encode())
        for name in ('verified.json', 'mounted.json', 'released.json'):
            (layer/name).write_text('{}')
        (layer/'lower').mkdir()
        backing = base / f'backing-{number}'; backing.mkdir()
        (backing/'sample').write_bytes(f'sample-{number}'.encode())
        api.mount('--bind', backing, layer/'lower')
        pointer = {'source': config['run'], 'store': str(layer)}
        (Path(config['logical'])/'current-store.json').write_text(json.dumps(pointer))
        return layer

    def test_legacy_origin_history_is_accepted_but_foreign_paths_are_rejected(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            config = self.config(Path(tmp))
            legacy = {'config': config, 'layers': ['layer-111'], 'phase': 'nvme'}
            self.assertEqual(api.layer_origins(config, legacy),
                             {'layer-111': str(Path(tmp)/'ssd/layer-111')})
            invalid = {**legacy, 'origins': {'layer-111': '/foreign/image'}}
            with self.assertRaisesRegex(ValueError, 'origin'):
                api.layer_origins(config, invalid)

    def unmount_fixture(self, api, base):
        # Restrict cleanup to this test's disposable tree, including hidden binds.
        prefix = str(base) + '/'
        points = {line.split()[4] for line in Path('/proc/self/mountinfo').read_text().splitlines()
                  if line.split()[4].startswith(prefix)}
        for point in sorted(points, key=lambda p: (p.count('/'), len(p))):
            while api.is_mount(point):
                subprocess.run(['sudo', '-n', 'umount', '-R', point], check=True)

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST') == '1', 'privileged bind-mount fixture')
    def test_return_to_ssd_preserves_both_disks_and_restores_after_multiple_switches(self):
        api = self.api()
        with tempfile.TemporaryDirectory(dir=os.environ.get('E06_STORAGE_TEST_ROOT', Path.cwd()/'target')) as tmp:
            base = Path(tmp); config = self.config(base)
            logical, ssd, nvme = (Path(config[k]) for k in ('logical', 'ssd', 'nvme'))
            try:
                api.attach(config)
                self.add_layer(api, config, base, 111)
                api.pivot(config)
                self.add_layer(api, config, base, 222)
                original = (nvme/'layer-222/evidence.squashfs').stat()
                api.pivot(config, target_phase='ssd')
                self.assertEqual(api.detect(config), 'ssd')
                self.assertTrue(os.path.samefile(logical, ssd))
                self.add_layer(api, config, base, 333)
                self.assertFalse((nvme/'layer-333').exists())
                current = (logical/'layer-222/evidence.squashfs').stat()
                self.assertEqual((original.st_dev, original.st_ino), (current.st_dev, current.st_ino))
                api.pivot(config)
                api.pivot(config, target_phase='ssd')
                for number in (111, 222, 333):
                    self.assertEqual((logical/f'layer-{number}/lower/sample').read_bytes(),
                                     f'sample-{number}'.encode())
                pointer = json.loads((logical/'current-store.json').read_text())
                self.assertEqual(pointer['store'], str(logical/'layer-333'))
                self.unmount_fixture(api, base)
                api.restore(config)
                self.assertEqual(api.detect(config), 'ssd')
                for number in (111, 222, 333):
                    self.assertEqual((logical/f'layer-{number}/evidence.squashfs').read_bytes(),
                                     f'image-{number}'.encode())
                self.assertEqual(json.loads((logical/'current-store.json').read_text()), pointer)
                (logical/'new-output').write_bytes(b'ssd')
                self.assertEqual((ssd/'new-output').read_bytes(), b'ssd')
            finally:
                self.unmount_fixture(api, base)

    @unittest.skipUnless(os.environ.get('E06_STORAGE_MOUNT_TEST') == '1', 'privileged bind-mount fixture')
    def test_return_rejects_conflicting_destination_without_replacing_pointer(self):
        api = self.api()
        with tempfile.TemporaryDirectory(dir=os.environ.get('E06_STORAGE_TEST_ROOT', Path.cwd()/'target')) as tmp:
            base = Path(tmp); config = self.config(base)
            logical, ssd = Path(config['logical']), Path(config['ssd'])
            try:
                api.attach(config)
                self.add_layer(api, config, base, 111)
                api.pivot(config)
                self.add_layer(api, config, base, 222)
                pointer = (ssd/'current-store.json').read_bytes()
                conflict = ssd/'layer-222'; conflict.mkdir()
                (conflict/'evidence.squashfs').write_bytes(b'foreign-data')
                with self.assertRaises(ValueError):
                    api.pivot(config, target_phase='ssd')
                self.assertEqual(api.detect(config), 'nvme')
                self.assertEqual((ssd/'current-store.json').read_bytes(), pointer)
                self.assertEqual((conflict/'evidence.squashfs').read_bytes(), b'foreign-data')
                self.assertEqual((logical/'layer-222/lower/sample').read_bytes(), b'sample-222')
            finally:
                self.unmount_fixture(api, base)


if __name__ == '__main__': unittest.main()
