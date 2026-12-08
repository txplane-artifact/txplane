"""Selective hashing must preserve source identity and fresh revalidation."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths
sys.path[:0] = [str(script_test_paths.ROOT / 'experiments/support/runner')]
from t6_build import source_files
from t6_scan import sha


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        (self.root/'Cargo.lock').write_text('lock')
        (self.root/'chain').mkdir()
        (self.root/'chain/a.rs').write_text('old')
        (self.root/'chain/unrelated.bin').write_bytes(b'x'*100)

    def test_enumeration_does_not_hash_unselected_files(self):
        real = Path.read_bytes
        reads = []
        def read(path):
            reads.append(path.name)
            return real(path)
        with patch.object(Path, 'read_bytes', read):
            inventory = source_files(self.root, lazy=True)
            self.assertIn('chain/a.rs', inventory)
            list(inventory)
            self.assertEqual(reads, [])
            self.assertEqual(inventory['chain/a.rs'], sha(b'old'))
            self.assertEqual(reads, ['a.rs'])
            self.assertEqual(dict(inventory), source_files(self.root))

    def test_new_pass_detects_same_size_same_mtime_change(self):
        before = source_files(self.root, lazy=True)
        digest = before['chain/a.rs']
        path = self.root/'chain/a.rs'
        stat = path.stat()
        path.write_text('new')
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        self.assertNotEqual(digest, source_files(self.root, lazy=True)['chain/a.rs'])

    def test_new_pass_detects_addition_and_deletion(self):
        first = set(source_files(self.root, lazy=True))
        (self.root/'chain/b.rs').write_text('new')
        (self.root/'chain/a.rs').unlink()
        after = set(source_files(self.root, lazy=True))
        self.assertEqual(after-first, {'chain/b.rs'})
        self.assertEqual(first-after, {'chain/a.rs'})

    def test_timing_hit_runs_full_validation_once(self):
        from types import SimpleNamespace
        import json
        from performance.quick_perf_build import prepare_timing
        folder = self.root/'store/chain-timing/key'
        folder.mkdir(parents=True)
        (folder/'inputs.json').write_text('{}')
        (folder/'driver').write_text('binary')
        (folder/'sealed-files.json').write_text(json.dumps({p.name: sha(p.read_bytes()) for p in folder.iterdir()}))
        context = SimpleNamespace(store=self.root/'store', identity=lambda *a, **k: ('key', {}))
        with patch('performance.quick_perf_driver.prepare_driver', return_value={'path': str(folder/'driver')}) as check:
            record = prepare_timing(context, no_build=True, rebuild=False, backend='software-mmu')
            self.assertTrue(record['component_cache']['hit'])
            check.assert_called_once_with(folder, 'key', no_build=True, memory_backend='software-mmu')
        (folder/'driver').write_text('corrupt')
        with patch('performance.quick_perf_driver.prepare_driver') as check:
            with self.assertRaisesRegex(ValueError, 'CACHE_INVALID'):
                prepare_timing(context, no_build=True, rebuild=False, backend='software-mmu')
            check.assert_not_called()

    def test_external_symlinks_still_rejected(self):
        with tempfile.NamedTemporaryFile() as other:
            (self.root/'chain/external.rs').symlink_to(other.name)
            with self.assertRaisesRegex(ValueError, 'external source symlink'):
                source_files(self.root, lazy=True)


if __name__ == '__main__':
    unittest.main()
