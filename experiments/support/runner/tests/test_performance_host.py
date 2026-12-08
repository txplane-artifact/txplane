import fcntl
import subprocess
import tempfile
"""Host controls are recorded observations, never a claim of CPU isolation."""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import performance_host as host
import t6_experiment


class PerformanceHostTests(unittest.TestCase):
    def test_cpu_selection_is_explicit_and_within_affinity(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(os, "sched_getaffinity", return_value={2, 14}):
            self.assertEqual(host.selected_cpu(), 2)
            os.environ["TXPLANE_PERF_CPU"] = "14"
            self.assertEqual(host.selected_cpu(), 14)
            self.assertEqual(t6_experiment.host_environment()["affinity"], [14])
            for value in ("", "0", "-1", "1.0", "2,14", " 14", "１４"):
                os.environ["TXPLANE_PERF_CPU"] = value
                with self.subTest(value=value), self.assertRaises(ValueError):
                    host.selected_cpu()

    def test_linux_cpu_lists_and_unknown_topology(self):
        self.assertEqual(host.cpu_list("0-2,5,8-9"), [0, 1, 2, 5, 8, 9])
        self.assertIsNone(host.cpu_list(None))
        for value in ("", "2-1", "1-2-3", "a", "-1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                host.cpu_list(value)

    def test_snapshot_reads_smt_sibling_counters_without_polling(self):
        values = {
            "/proc/stat": "cpu 99 0 0 0\ncpu14 10 0 2 90 0 0 0 0\ncpu46 80 0 10 12 0 0 0 0\n",
            "/sys/devices/system/cpu/cpu14/topology/thread_siblings_list": "14,46",
            "/sys/devices/system/cpu/cpu14/cpufreq/scaling_cur_freq": "3000000"}
        with patch.object(host, "optional_text", side_effect=lambda p: values.get(str(p))), \
             patch.object(host, "frequency_policy", return_value={"scaling_governor": "schedutil"}):
            result = host.snapshot(14)
            self.assertEqual(result["sibling_cpu_stats"], {"46": "cpu46 80 0 10 12 0 0 0 0"})
            self.assertEqual(result["frequency_policy"], {"scaling_governor": "schedutil"})
            values.pop("/sys/devices/system/cpu/cpu14/topology/thread_siblings_list")
            self.assertIsNone(host.snapshot(14)["sibling_cpu_stats"])

    def test_policy_drift_or_missing_endpoint_is_rejected_on_replay(self):
        policy = {"scaling_governor": "performance", "scaling_min_freq": "1500000", "boost": "0"}
        env = {"topology": {"frequency_policy": policy}}
        observation = {"frequency_policy": policy, "frequency_khz": "2200000"}
        attempt = {"host_before": observation, "host_after": observation}
        host.check_attempt(env, attempt)
        # Instantaneous frequency is diagnostic, not a frozen-frequency claim.
        host.check_attempt(env, {**attempt, "host_after": {**observation, "frequency_khz": "3000000"}})
        for endpoint in ("host_before", "host_after"):
            for bad in ({}, {"frequency_policy": {**policy, "boost": "1"}},
                        {"frequency_policy": {**policy, "scaling_governor": "schedutil"}},
                        {"frequency_policy": {**policy, "scaling_min_freq": "2000000"}}):
                with self.subTest(endpoint=endpoint, bad=bad), self.assertRaises(ValueError):
                    host.check_attempt(env, {**attempt, endpoint: bad})

    def test_old_records_are_not_fabricated_or_checked_against_live_host(self):
        with patch.object(host, "frequency_policy", side_effect=AssertionError("offline replay")):
            host.check_attempt({"topology": {}}, {})
            host.check_attempt({"topology": {"frequency_policy": {"boost": "0"}}},
                               {"host_before": {"frequency_policy": {"boost": "0"}},
                                "host_after": {"frequency_policy": {"boost": "0"}}})


class WorktreePerformanceLockTests(unittest.TestCase):
    def test_local_clone_uses_source_lock_without_sharing_source_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root, clone = Path(temp)/'source', Path(temp)/'clone'
            root.mkdir()
            def git(*args):
                return subprocess.run(['git', '-C', str(root), *args], check=True,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            git('init')
            git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                'commit', '--allow-empty', '-m', 'init')
            git('clone', '--no-hardlinks', str(root), str(clone))
            self.assertEqual(host.coordination_root(clone), root)
            (root/'target').mkdir()
            with (root/'target/opt004-performance.lock').open('a') as active:
                fcntl.flock(active, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with patch.object(host, 'ROOT', clone), self.assertRaisesRegex(ValueError, 'active'):
                    with host.exclusive():
                        self.fail('local clone ignored source activity lock')

    def test_linked_worktree_cannot_enter_main_measurement_window(self):
        with tempfile.TemporaryDirectory() as temp:
            root, linked = Path(temp) / "main", Path(temp) / "linked"
            root.mkdir()
            def git(*args):
                return subprocess.run(["git", "-C", str(root), *args], check=True,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            git("init")
            git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-m", "init")
            git("worktree", "add", "--detach", str(linked))
            self.assertEqual(host.coordination_root(linked), root)
            (root / "target").mkdir()
            with (root / "target/opt004-performance.lock").open("a") as active:
                fcntl.flock(active, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with patch.object(host, "ROOT", linked), self.assertRaisesRegex(ValueError, "active"):
                    with host.exclusive():
                        self.fail("worktree ignored original measurement")
            with patch.object(host, "ROOT", linked), host.exclusive():
                self.assertFalse((linked / "target").exists())


if __name__ == "__main__":
    unittest.main()
