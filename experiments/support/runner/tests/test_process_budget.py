import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from process_budget import run
import process_budget


class ProcessBudgetTests(unittest.TestCase):
    def test_startup_observation_failure_reaps_child_and_restores_handlers(self):
        children = []
        previous = signal.getsignal(signal.SIGTERM)
        def observe(child):
            children.append(child)
            raise ValueError("startup evidence missing")
        with self.assertRaisesRegex(ValueError, "startup evidence"):
            run([sys.executable, "-c", "import time;time.sleep(60)"], timeout=5,
                cwd="/tmp", grace=.05, on_start=observe)
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].poll())
        self.assertEqual(signal.getsignal(signal.SIGTERM), previous)

    def test_startup_observation_is_inside_total_deadline(self):
        process = Mock(pid=12345, returncode=0)
        def observe(child):
            self.assertIs(child, process)
        with patch.object(process_budget.subprocess, "Popen", return_value=process), \
             patch.object(process_budget.time, "monotonic", side_effect=[10, 13, 14]):
            code, seconds, outcome = run(["fake"], timeout=5, cwd="/tmp", on_start=observe)
        process.wait.assert_called_once_with(timeout=2)
        self.assertEqual((code, seconds, outcome), (0, 4, "finished"))

    def test_finished_and_invalid_budget(self):
        code, _, outcome = run([sys.executable, "-c", "pass"], timeout=5, cwd="/tmp")
        self.assertEqual((code, outcome), (0, "finished"))
        for value in (0, -1, float("nan"), float("inf")):
            with self.assertRaises(ValueError): run([], timeout=value, cwd="/tmp")

    def test_timeout_kills_child_even_when_leader_exits_on_term(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            script = """import os, signal, time
pid = os.fork()
if pid == 0:
    os.setsid()  # Nested runner has its own process group.
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    print(os.getpid(), flush=True)
    while True: time.sleep(1)
else:
    while True: time.sleep(1)
"""
            with (path/"pid").open("w") as output:
                code, elapsed, outcome = run([sys.executable, "-c", script], timeout=.5,
                    grace=.05, cwd=tmp, stdout=output)
            self.assertEqual(outcome, "timeout")
            self.assertNotEqual(code, 0)
            self.assertLess(elapsed, 3)
            child = int((path/"pid").read_text())
            for _ in range(100):
                stat = Path(f"/proc/{child}/stat")
                if not stat.exists() or stat.read_text().split(") ")[1].startswith("Z"):
                    break
                time.sleep(.01)
            else:
                os.kill(child, signal.SIGKILL)
                self.fail("timeout left live child")

    def test_signal_during_spawn_retains_handle_and_second_signal_cannot_abort_cleanup(self):
        for signum in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=signum):
                process = Mock(pid=12345, returncode=-signal.SIGKILL)
                original = signal.getsignal(signum)
                before = process_budget.interruption_count()
                def spawn(*args, **kwargs):
                    signal.raise_signal(signum)
                    return process
                def cleanup(child, grace):
                    self.assertIs(child, process)
                    signal.raise_signal(signum)
                    child.wait()
                with patch.object(process_budget.subprocess, "Popen", side_effect=spawn), \
                     patch.object(process_budget, "terminate_group", side_effect=cleanup) as reap:
                    code, _, outcome = run(["fake"], timeout=5, cwd="/tmp")
                self.assertEqual((code, outcome), (-signal.SIGKILL, "interrupted"))
                reap.assert_called_once_with(process, 2)
                process.wait.assert_called_once_with()
                self.assertEqual(signal.getsignal(signum), original)
                self.assertEqual(process_budget.interruption_count(), before + 2)

    def test_real_spawn_signal_reaps_driver_and_restores_handlers(self):
        original = subprocess.Popen
        children = []
        def spawn(*args, **kwargs):
            child = original(*args, **kwargs)
            children.append(child)
            signal.raise_signal(signal.SIGTERM)
            return child
        previous = signal.getsignal(signal.SIGTERM)
        with patch.object(process_budget.subprocess, "Popen", side_effect=spawn):
            code, _, outcome = run([sys.executable, "-c", "import time;time.sleep(60)"],
                                    timeout=5, cwd="/tmp", grace=.05)
        self.assertEqual(outcome, "interrupted")
        self.assertNotEqual(code, 0)
        self.assertIsNotNone(children[0].poll())
        self.assertEqual(signal.getsignal(signal.SIGTERM), previous)

    def test_spawn_error_restores_signal_handlers(self):
        previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
        with self.assertRaises(OSError):
            run(["/definitely/not/an/executable"], timeout=5, cwd="/tmp")
        self.assertEqual({sig: signal.getsignal(sig) for sig in previous}, previous)

    def test_cleanup_recaptures_child_created_during_spawn_cancellation(self):
        process = Mock(pid=12345)
        process.poll.return_value = None
        with patch.object(process_budget, "descendant_handles", side_effect=[[], [77]]) as descendants, \
             patch.object(process_budget.os, "killpg"), \
             patch.object(process_budget.signal, "pidfd_send_signal") as send, \
             patch.object(process_budget.os, "close") as close:
            process_budget.terminate_group(process, grace=0)
        self.assertEqual(descendants.call_count, 2)
        send.assert_called_once_with(77, signal.SIGKILL)
        close.assert_called_once_with(77)
        process.wait.assert_called_once_with()


if __name__ == "__main__": unittest.main()
