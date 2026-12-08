import errno
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

sys.path.insert(0, str(script_test_paths.ROOT / 'experiments/support/runner'))
import process_timing


class ProcessTimingTests(unittest.TestCase):
    def invoke(self, code, **kwargs):
        return process_timing.run_process([sys.executable, '-B', '-c', code],
            stdout=kwargs.pop('stdout', subprocess.DEVNULL),
            stderr=kwargs.pop('stderr', subprocess.DEVNULL),
            timeout=kwargs.pop('timeout', 5), **kwargs)

    def test_short_child_and_file_output(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'stdout'
            with path.open('wb') as stream:
                result = self.invoke('import time; time.sleep(.02); print("finished")', stdout=stream)
            self.assertEqual(path.read_text(), 'finished\n')
        self.assertEqual(result.returncode, 0)
        self.assertGreaterEqual(result.process_elapsed_ns, 20_000_000)
        self.assertEqual(result.process_elapsed_ns,
            result.exit_monotonic_ns - result.launch_monotonic_ns)
        self.assertIn(result.wait_method, ('pidfd', 'blocking-wait-thread'))

    def test_nonzero_is_returned(self):
        result = self.invoke('raise SystemExit(7)')
        self.assertEqual(result.returncode, 7)

    def test_wait_never_uses_polling_timeout(self):
        original = subprocess.Popen.wait
        timeouts = []
        def observe(instance, timeout=None):
            timeouts.append(timeout)
            return original(instance, timeout=timeout)
        with patch.object(subprocess.Popen, 'wait', observe):
            self.invoke('import time; time.sleep(.01)')
        self.assertTrue(timeouts)
        self.assertEqual(set(timeouts), {None})

    def test_spurious_selector_wakeup_does_not_timeout(self):
        if not hasattr(os, 'pidfd_open'):
            self.skipTest('pidfd not provided on this platform')
        try:
            descriptor = os.pidfd_open(os.getpid())
        except OSError:
            self.skipTest('pidfd unavailable in this kernel or sandbox')
        os.close(descriptor)
        selector_class = process_timing.selectors.DefaultSelector
        original = selector_class.select
        interrupted = []
        def select(instance, timeout=None):
            if not interrupted:
                interrupted.append(True)
                return []
            return original(instance, timeout)
        with patch.object(selector_class, 'select', select):
            result = self.invoke('import time; time.sleep(.01)')
        self.assertEqual(result.wait_method, 'pidfd')
        self.assertEqual(result.returncode, 0)
        self.assertTrue(interrupted)

    def test_fallback_without_pidfd(self):
        with patch.object(process_timing.os, 'pidfd_open', None, create=True):
            result = self.invoke('import time; time.sleep(.01)')
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.wait_method, 'blocking-wait-thread')

    def test_fallback_when_pidfd_is_denied(self):
        with patch.object(process_timing.os, 'pidfd_open',
                          side_effect=OSError(errno.EPERM, 'not allowed'), create=True):
            result = self.invoke('raise SystemExit(3)')
        self.assertEqual(result.returncode, 3)
        self.assertEqual(result.wait_method, 'blocking-wait-thread')

    def test_fallback_when_selector_is_unavailable(self):
        with patch.object(process_timing.selectors, 'DefaultSelector',
                          side_effect=OSError(errno.EMFILE, 'no selector descriptor')):
            result = self.invoke('raise SystemExit(4)')
        self.assertEqual(result.returncode, 4)
        self.assertEqual(result.wait_method, 'blocking-wait-thread')

    def check_timeout_reaped(self):
        original = subprocess.Popen
        children = []
        def spawn(*args, **kwargs):
            child = original(*args, **kwargs)
            children.append(child)
            return child
        with patch.object(process_timing.subprocess, 'Popen', side_effect=spawn):
            with self.assertRaises(subprocess.TimeoutExpired):
                self.invoke('import time; time.sleep(30)', timeout=.1)
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].returncode)
        with self.assertRaises(ChildProcessError):
            os.waitpid(children[0].pid, os.WNOHANG)

    def test_timeout_kills_and_reaps(self):
        self.check_timeout_reaped()

    def test_fallback_timeout_kills_and_reaps(self):
        with patch.object(process_timing.os, 'pidfd_open', None, create=True):
            self.check_timeout_reaped()

    def test_interrupted_wait_cleans_up(self):
        original = subprocess.Popen
        children = []
        def spawn(*args, **kwargs):
            child = original(*args, **kwargs)
            children.append(child)
            return child
        with patch.object(process_timing.subprocess, 'Popen', side_effect=spawn), \
             patch.object(process_timing, '_pidfd_exit', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.invoke('import time; time.sleep(30)')
        self.assertIsNotNone(children[0].returncode)
        with self.assertRaises(ChildProcessError):
            os.waitpid(children[0].pid, os.WNOHANG)

    def test_rejects_pipe_and_invalid_timeout_before_spawning(self):
        with patch.object(process_timing.subprocess, 'Popen') as spawn:
            for kwargs in ({'stdout': subprocess.PIPE}, {'stderr': subprocess.PIPE},
                           {'timeout': -1}, {'timeout': float('inf')}, {'timeout': float('nan')}):
                with self.assertRaises(ValueError):
                    self.invoke('pass', **kwargs)
            spawn.assert_not_called()


if __name__ == '__main__':
    unittest.main()
