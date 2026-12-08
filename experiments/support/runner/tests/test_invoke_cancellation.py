"""Injecting cancellation signals in the log creation and process startup windows of the production invoke process."""
import ast
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
import os
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import process_budget


class InvokeCancellationTests(unittest.TestCase):
    def setUp(self):
        source = Path(__file__).parents[1] / "main.py"
        node = next(node for node in ast.parse(source.read_text()).body
                    if isinstance(node, ast.FunctionDef) and node.name == "invoke")
        scope = dict(time=time, signal=signal, subprocess=subprocess, os=os, ROOT=source.parent)
        exec(compile(ast.Module(body=[node], type_ignores=[]), str(source), "exec"), scope)
        self.invoke = scope["invoke"]
        self.temp = tempfile.TemporaryDirectory(prefix="txplane-invoke-cancel-")
        self.addCleanup(self.temp.cleanup)
        self.stdout = Path(self.temp.name) / "stdout.log"
        self.stderr = Path(self.temp.name) / "stderr.log"

    def test_signal_during_log_creation_records_interruption_without_spawning(self):
        original_open = Path.open
        for signum in (signal.SIGTERM, signal.SIGINT):
            previous = signal.getsignal(signum)

            def interrupted_open(path, *args, **kwargs):
                stream = original_open(path, *args, **kwargs)
                if path == self.stdout:
                    signal.raise_signal(signum)
                return stream

            with self.subTest(signal=signum), patch.object(Path, "open", interrupted_open), \
                    patch.object(subprocess, "Popen") as spawn:
                code, elapsed, outcome = self.invoke(["fixture"], {}, self.stdout, self.stderr, 10)
            spawn.assert_not_called()
            self.assertIsNone(code)
            self.assertGreaterEqual(elapsed, 0)
            self.assertEqual(outcome, "interrupted")
            self.assertEqual(signal.getsignal(signum), previous)

    def test_signal_during_spawn_retains_handle_and_reaps_process(self):
        for signum in (signal.SIGTERM, signal.SIGINT):
            previous = signal.getsignal(signum)
            process = Mock(pid=12345, returncode=-signal.SIGTERM)

            def interrupted_spawn(*_args, **_kwargs):
                signal.raise_signal(signum)
                return process

            with self.subTest(signal=signum), patch.object(subprocess, "Popen", interrupted_spawn), \
                    patch.object(process_budget, "terminate_group", side_effect=lambda child, grace: child.wait()) as reap:
                code, _, outcome = self.invoke(["fixture"], {}, self.stdout, self.stderr, 10)
            reap.assert_called_once_with(process, 2)
            process.wait.assert_called_once_with()
            self.assertEqual(code, -signal.SIGTERM)
            self.assertEqual(outcome, "interrupted")
            self.assertEqual(signal.getsignal(signum), previous)

    def test_signal_at_supervisor_handoff_never_starts_child(self):
        original = process_budget.run
        marker = Path(self.temp.name) / "started"
        def handoff(*args, **kwargs):
            signal.raise_signal(signal.SIGTERM)
            return original(*args, **kwargs)
        with patch.object(process_budget, "run", handoff):
            code, _, outcome = self.invoke(
                [sys.executable, "-c", "from pathlib import Path; Path('started').touch()"],
                os.environ.copy(), self.stdout, self.stderr, 10, cwd=self.temp.name)
        self.assertEqual(outcome, "interrupted")
        self.assertFalse(marker.exists(), "cancelled invocation spawned a child")
        self.assertIsNone(code)

    def test_timeout_kills_nested_session_even_when_leader_exits(self):
        script = """import os, signal, time
if os.fork() == 0:
    os.setsid()
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    print(os.getpid(), flush=True)
while True: time.sleep(1)
"""
        child = None
        try:
            code, _, outcome = self.invoke([sys.executable, "-c", script], os.environ.copy(),
                                           self.stdout, self.stderr, .5, cwd=self.temp.name)
            self.assertEqual(outcome, "timeout")
            self.assertNotEqual(code, 0)
            child = int(self.stdout.read_text())
            stat = Path(f"/proc/{child}/stat")
            for _ in range(100):
                if not stat.exists() or stat.read_text().rsplit(") ", 1)[1].startswith("Z"):
                    break
                time.sleep(.01)
            else:
                self.fail("timeout left a live nested session")
        finally:
            if child is not None:
                try:
                    os.kill(child, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_exited_process_group_is_still_reaped_after_timeout(self):
        process = Mock(pid=12345, returncode=0)
        process.wait.side_effect = [subprocess.TimeoutExpired(["fixture"], 10), 0]
        with patch.object(subprocess, "Popen", return_value=process), \
                patch.object(os, "killpg", side_effect=ProcessLookupError):
            code, _, outcome = self.invoke(["fixture"], {}, self.stdout, self.stderr, 10)
        self.assertEqual(process.wait.call_count, 2)
        self.assertEqual(code, 0)
        self.assertEqual(outcome, "timeout")


if __name__ == "__main__":
    unittest.main()
