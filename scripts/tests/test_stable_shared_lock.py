"""Exercise Stable's actual lease function against isolated temporary lock files."""
import fcntl
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import script_test_paths


class SharedStableLease(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        source = script_test_paths.ROOT/'vm/scripts/e2e-txplane-stable-v1.sh'
        text = source.read_text()
        self.function = text[text.index('acquire_activity_lease() {'):text.index('\nusage() {')]
        resolver = self.root/'experiments/support/runner/performance_host.py'
        resolver.parent.mkdir(parents=True)
        resolver.write_text('print('+repr(str(self.root))+')\n')
        (self.root/'run').mkdir()
        self.lock = self.root/'owner.lock'
        self.lock.write_bytes(b'owner metadata must survive\n')
        self.environment = dict(os.environ, REPO_ROOT=str(self.root),
            TXPLANE_CACHE_ROOT=str(self.root/'cache'),RUN_DIR=str(self.root/'run'),
            TXPLANE_ACTIVITY_LOCK=str(self.lock))

    def test_external_lock_is_not_truncated_or_replaced(self):
        inode = self.lock.stat().st_ino
        raw = self.lock.read_bytes()
        result = subprocess.run(['bash','-c',self.function+'\nacquire_activity_lease\n'],
            env=self.environment,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(self.lock.read_bytes(),raw)
        self.assertEqual(self.lock.stat().st_ino,inode)
        self.assertIn('activity_lock='+str(self.lock)+'\n',(self.root/'run/coordination.txt').read_text())
        self.assertFalse((self.root/'cache/locks/activity.lock').exists())

    def test_another_checkout_owner_blocks_entry_until_release(self):
        marker = self.root/'entered'
        with self.lock.open('rb') as owner:
            fcntl.flock(owner,fcntl.LOCK_EX|fcntl.LOCK_NB)
            child = subprocess.Popen(['bash','-c',self.function+'\nacquire_activity_lease && touch "$MARKER"\n'],
                env=dict(self.environment,MARKER=str(marker)),stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                with self.assertRaises(subprocess.TimeoutExpired):child.wait(timeout=.1)
                self.assertFalse(marker.exists())
                fcntl.flock(owner,fcntl.LOCK_UN)
                _,error = child.communicate(timeout=5)
                self.assertEqual(child.returncode,0,error)
                self.assertTrue(marker.exists())
            finally:
                if child.poll() is None:
                    child.kill();child.wait()

    def test_absent_relative_and_symlink_external_locks_are_rejected(self):
        alias = self.root/'alias';alias.symlink_to(self.lock)
        for path in (str(self.root/'absent'),'relative.lock',str(alias)):
            with self.subTest(path=path):
                result = subprocess.run(['bash','-c',self.function+'\nacquire_activity_lease\n'],
                    env=dict(self.environment,TXPLANE_ACTIVITY_LOCK=path),
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
                self.assertNotEqual(result.returncode,0)
                self.assertFalse((self.root/'run/coordination.txt').exists())


if __name__ == '__main__':
    unittest.main()
