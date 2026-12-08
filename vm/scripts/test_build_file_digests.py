#!/usr/bin/env python3
import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[2] / 'scripts/build_tools/build-file-digests.py'


class DigestTests(unittest.TestCase):
    def test_repeat_edit_replacement_symlink_and_strict_mode(self):
        spec = importlib.util.spec_from_file_location('digests', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
                'TXPLANE_STRICT_SOURCE': '0', 'TXPLANE_T10_DEV_CACHE': tmp}):
            path = Path(tmp) / 'compiler'
            path.write_bytes(b'original')
            # Recently written files must never get a reusable stat-only entry.
            original = module.sha256(path)
            self.assertNotIn(str(path.resolve()), module._cache)
            time.sleep(2.05)
            original = module.sha256(path)
            with patch.object(module.hashlib, 'sha256', side_effect=AssertionError('unexpected rehash')):
                self.assertEqual(module.sha256(path), original)
            old = path.stat()
            path.write_bytes(b'newbytes')
            os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns))
            self.assertNotEqual(module.sha256(path), original)
            replacement = Path(tmp) / 'replacement'
            replacement.write_bytes(b'replaced')
            replacement.replace(path)
            self.assertEqual(module.sha256(path), hashlib.sha256(b'replaced').hexdigest())
            link = Path(tmp) / 'link'
            link.symlink_to(path)
            self.assertEqual(module.sha256(link), module.sha256(path))
            replacement.write_bytes(b'other')
            link.unlink()
            link.symlink_to(replacement)
            self.assertEqual(module.sha256(link), hashlib.sha256(b'other').hexdigest())
            path.chmod(0o755)
            with patch.object(module.hashlib, 'sha256', wraps=hashlib.sha256) as h:
                module.sha256(path)
                self.assertEqual(h.call_count, 1)
            with patch.dict(os.environ, {'TXPLANE_STRICT_SOURCE': '1'}), \
                 patch.object(module.hashlib, 'sha256', wraps=hashlib.sha256) as h:
                module.sha256(path)
                module.sha256(path)
                self.assertEqual(h.call_count, 2)
            with patch.dict(os.environ, {'TXPLANE_DIGEST_CACHE': '0'}), \
                 patch.object(module.hashlib, 'sha256', wraps=hashlib.sha256) as h:
                module.sha256(path)
                self.assertEqual(h.call_count, 1)
            module.flush()


if __name__ == '__main__':
    unittest.main()
