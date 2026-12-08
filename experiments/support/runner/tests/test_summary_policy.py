"""Offline adapter/oracle checks, including real process-tree cancellation."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[4]
ADAPTER = ROOT / "experiments/support/runner/summary_policy.py"
ORACLE = ROOT / "experiments/support/runner/summary_policy_oracle.py"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


adapter = load("summary_policy_adapter", ADAPTER)
oracle = load("summary_policy_oracle", ORACLE)


class SummaryAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="txplane-summary-test-")
        self.addCleanup(self.temporary.cleanup)
        self.sample = Path(self.temporary.name) / "sample"
        self.environment = {
            "TXPLANE_SAMPLE_DIR": str(self.sample),
            "TXPLANE_INPUT_DIR": str(ROOT),
            "TXPLANE_SEED": "7",
            "TXPLANE_ITERATION": "0",
        }
        self.env_patch = patch.dict(os.environ, self.environment)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

    def run_adapter(self):
        return subprocess.run(
            [sys.executable, "-B", str(ADAPTER)], capture_output=True, text=True, timeout=5,
        )

    def test_existing_eleven_checks_and_no_overwrite(self):
        result = self.run_adapter()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(oracle.verify().startswith("all 11"))
        original = {path.name: path.read_bytes() for path in self.sample.iterdir()}
        self.assertNotEqual(self.run_adapter().returncode, 0)
        self.assertEqual(original, {path.name: path.read_bytes() for path in self.sample.iterdir()})
        self.assertTrue(oracle.verify().startswith("all 11"))

    def test_raw_and_metadata_tampering_fail_closed(self):
        result = self.run_adapter()
        self.assertEqual(result.returncode, 0, result.stderr)
        read_text = Path.read_text
        mutations = {
            "zero-tests": ("child.stderr.log", lambda value: value.replace("Ran 11 tests", "Ran 0 tests")),
            "skipped-test": ("child.stderr.log", lambda value: value.replace("... ok", "... skipped 'missing'", 1)),
            "missing-test": ("child.stderr.log", lambda value: "\n".join(value.split("\n")[1:])),
            "duplicate-test": ("child.stderr.log", lambda value: value.split("\n")[0] + "\n" + value),
            "forged-summary": ("child.stderr.log", lambda value: "Ran 11 tests in 0.1s\n\nOK\n"),
            "wrong-class": ("child.stderr.log", lambda value: value.replace("SummaryPolicyTests", "UnapprovedTests", 1)),
            "wrong-seed": ("result.json", lambda value: json.dumps(json.loads(value) | {"seed": 8})),
            "boolean-returncode": ("result.json", lambda value: json.dumps(json.loads(value) | {"returncode": False})),
            "extra-stdout": ("child.stdout.log", lambda value: "extra output"),
        }
        for name, (filename, mutate) in mutations.items():
            with self.subTest(name=name):
                def changed(path, *args, **kwargs):
                    value = read_text(path, *args, **kwargs)
                    return mutate(value) if path.name == filename else value

                output = io.StringIO()
                with patch.object(Path, "read_text", changed), contextlib.redirect_stdout(output):
                    self.assertEqual(oracle.main(), 1)
                self.assertEqual(json.loads(output.getvalue())["status"], "semantic-fail")

    def test_timeout_kills_and_reaps_child_session(self):
        process = Mock(pid=12345, returncode=-signal.SIGKILL)
        process.communicate.side_effect = [subprocess.TimeoutExpired(["fixture"], 30), (b"partial", b"error")]
        with patch.object(adapter.subprocess, "Popen", return_value=process), patch.object(adapter.os, "killpg") as kill:
            stdout, stderr, code = adapter.execute(["fixture"], ROOT)
        kill.assert_called_once_with(12345, signal.SIGKILL)
        self.assertEqual(process.communicate.call_count, 2)
        self.assertEqual(stdout, b"partial")
        self.assertIn(b"timeout after 30 seconds", stderr)
        self.assertEqual(code, 124)

    def test_signal_during_spawn_retains_child_for_cleanup(self):
        process = Mock(pid=12345, returncode=-signal.SIGKILL)
        process.communicate.return_value = (b"partial", b"")

        def spawn(*_args, **_kwargs):
            signal.raise_signal(signal.SIGTERM)
            return process

        previous = signal.getsignal(signal.SIGTERM)
        with patch.object(adapter.subprocess, "Popen", side_effect=spawn), patch.object(adapter.os, "killpg") as kill:
            stdout, stderr, code = adapter.execute(["fixture"], ROOT)
        kill.assert_called_once_with(12345, signal.SIGKILL)
        process.communicate.assert_called_once_with()
        self.assertEqual(code, 143)
        self.assertEqual(stdout, b"partial")
        self.assertIn(b"interrupted by signal", stderr)
        self.assertEqual(signal.getsignal(signal.SIGTERM), previous)

    @staticmethod
    def live(pid):
        # Killed grandchildren can briefly remain zombies until their adopter reaps.
        try:
            return Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1].split()[0] != "Z"
        except FileNotFoundError:
            return False

    def test_interrupt_kills_child_and_grandchild_and_keeps_partial_raw(self):
        for signum in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(signal=signum), tempfile.TemporaryDirectory(prefix="txplane-summary-cancel-") as temporary:
                root = Path(temporary)
                script = root / "vm/scripts/test_e2e_summary_policy.py"
                script.parent.mkdir(parents=True)
                script.write_text(
                    "import json, os, subprocess, sys, time\n"
                    "from pathlib import Path\n"
                    "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                    "print('partial output before cancellation', flush=True)\n"
                    "ready = Path(os.environ['TXPLANE_SAMPLE_DIR'], 'pids.tmp')\n"
                    "ready.write_text(json.dumps([os.getpid(), child.pid]))\n"
                    "ready.rename(ready.with_name('pids.json'))\n"
                    "time.sleep(60)\n"
                )
                sample = root / "sample"
                environment = os.environ | {"TXPLANE_SAMPLE_DIR": str(sample), "TXPLANE_INPUT_DIR": str(root)}
                process = subprocess.Popen(
                    [sys.executable, "-B", str(ADAPTER)], env=environment,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                )
                pids = []
                try:
                    deadline = time.monotonic() + 5
                    ready = sample / "pids.json"
                    while not ready.exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertTrue(ready.exists(), "child did not become ready")
                    pids = json.loads(ready.read_text())
                    os.killpg(process.pid, signum)
                    stdout, stderr = process.communicate(timeout=5)
                    self.assertNotEqual(process.returncode, 0, stdout + stderr)
                    result = json.loads((sample / "result.json").read_text())
                    self.assertEqual(result["returncode"], 128 + signum)
                    self.assertEqual(result["terminal_status"], "test-failure")
                    self.assertIn("partial output", (sample / "child.stdout.log").read_text())
                    self.assertFalse(any(self.live(pid) for pid in pids), "descendant survived cancellation")
                finally:
                    for pid in [process.pid, *pids]:
                        try:
                            os.kill(pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                    process.communicate(timeout=5)


if __name__ == "__main__":
    unittest.main()
