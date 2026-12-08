#!/usr/bin/env python3
"""Test counted-workload scheduling without invoking the RV32 toolchain."""
from pathlib import Path
import json
import os
import runpy
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from acceptance_test_env import job_environment

SCRIPT = Path(__file__).resolve().parents[2] / 'contract-examples/txplane_t10_acceptance/build-observe.py'


class ParallelTests(unittest.TestCase):
    def run_builder(self, jobs, fail=False):
        active = peak = completed = 0
        lock = threading.Lock()
        def run(argv, **kwargs):
            nonlocal active, peak, completed
            if argv[0] == 'make':
                with lock:
                    active += 1
                    peak = max(peak, active)
                time.sleep(.05)
                with lock:
                    active -= 1
                    completed += 1
                if fail and 'observe-1/' in argv[2]:
                    raise subprocess.CalledProcessError(1, argv)
        def output(argv, **kwargs):
            return '/tmp/fake-sysroot\n' if '--print' in argv else 'host: fake-host\n'
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, job_environment(), clear=True), \
                 patch.object(sys, 'argv', [str(SCRIPT), '--output', tmp, '--counts', '0', '1', '2', '--jobs', str(jobs)]), \
                 patch('subprocess.run', side_effect=run), patch('subprocess.check_output', side_effect=output):
                if fail:
                    with self.assertRaises(subprocess.CalledProcessError):
                        runpy.run_path(str(SCRIPT), run_name='__main__')
                else:
                    runpy.run_path(str(SCRIPT), run_name='__main__')
        return peak, completed

    def test_bounded_parallelism_and_serial_override(self):
        self.assertEqual(self.run_builder(2), (2, 3))
        self.assertEqual(self.run_builder(1), (1, 3))

    def test_failure_propagates_and_workers_are_joined(self):
        self.assertEqual(self.run_builder(2, fail=True), (2, 3))

    def test_layout_tool_selects_its_recipe_under_host_diagnostics(self):
        layout_environments = []
        def output(argv, **kwargs):
            if argv[0] == 'cargo':
                layout_environments.append(kwargs['env'])
                return '.equ FIXTURE, 1\n'
            return '/tmp/fake-sysroot\n' if '--print' in argv else 'host: fake-host\n'
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / 'local.toml'
            local.write_text('[build.parallelism]\nbuild_jobs = 1\n')
            environment = job_environment(TXPLANE_CONFIG_RECIPES='host diagnostic', TXPLANE_LOCAL_CONFIG=str(local))
            with patch.dict(os.environ, environment, clear=True), \
                 patch.object(sys, 'argv', [str(SCRIPT), '--output', tmp, '--assembly-only']), \
                 patch('subprocess.run'), patch('subprocess.check_output', side_effect=output):
                state = runpy.run_path(str(SCRIPT), run_name='__main__')
            self.assertEqual(state['args'].jobs, 1)
            self.assertEqual(len(layout_environments), 1)
            prepared = layout_environments[0]
            self.assertEqual(prepared['TXPLANE_CONFIG_RECIPES'], 'software')
            self.assertEqual(prepared['CARGO_BUILD_JOBS'], '1')
            manifest = json.loads(Path(prepared['TXPLANE_RUNTIME_MANIFEST']).read_text())
            self.assertEqual(manifest['effective']['vm']['backend_build'], 'software-only')


if __name__ == '__main__':
    unittest.main()
