import copy
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import domain_execution as execution
from process_budget import run


def alive(pid):
    path = Path(f"/proc/{pid}/stat")
    try:
        return not path.read_text().rsplit(") ", 1)[1].startswith("Z")
    except (FileNotFoundError, ProcessLookupError):
        return False


class DomainExecutionTests(unittest.TestCase):
    def topology(self, root, cpus=range(16)):
        for cpu in cpus:
            base = root / f"cpu{cpu}"
            (base / "topology").mkdir(parents=True)
            for name, value in {"physical_package_id": 0, "core_id": cpu % 8,
                                "thread_siblings_list": f"{cpu % 8},{cpu % 8 + 8}"}.items():
                (base / "topology" / name).write_text(str(value))
            cache = base / "cache/index3"
            cache.mkdir(parents=True)
            group = (cpu % 8) // 2
            for name, value in {"level": 3, "type": "Unified",
                                "shared_cpu_list": f"{group*2}-{group*2+1},{group*2+8}-{group*2+9}"}.items():
                (cache / name).write_text(str(value))

    def test_topology_disjoint_llc_smt_affinity_and_offline_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.topology(root)
            record = execution.discover_topology(sysfs=root, affinity=set(range(16)))
            self.assertEqual(record["cpus"], [0, 2, 4, 6])
            self.assertIsNone(record["fallback_reason"])
            with patch.object(os, "sched_getaffinity", side_effect=AssertionError("offline validator read host")):
                self.assertTrue(execution.validate_topology(record))
            wrong = copy.deepcopy(record)
            wrong["cpus"] = [0, 1]
            wrong["workers"] = 2
            with self.assertRaises(ValueError):
                execution.validate_topology(wrong)
            subset = execution.discover_topology(sysfs=root, affinity={3, 5, 8, 12})
            self.assertEqual(subset["cpus"], [3, 5, 8])
            self.assertEqual(execution.discover_topology(1, sysfs=root, affinity=set(range(16)))["cpus"], [0])
            (root / "cpu9/cache/index3/level").unlink()
            fallback = execution.discover_topology(sysfs=root, affinity=set(range(16)))
            self.assertEqual(fallback["cpus"], [0])
            self.assertTrue(fallback["fallback_reason"])
            fallback["cpus"], fallback["workers"] = [0, 2], 2
            with self.assertRaises(ValueError):
                execution.validate_topology(fallback)

    def test_paired_variants_share_cpu_and_rotate_across_blocks(self):
        base = dict(flavor="full", size=3, declared=3, command=512,
                    temperature="warm", access="write", kind="business")
        cases = {v: dict(base, id=v, variant=v, factor=v, value=v,
                         declared_members=[v], expected=v) for v in ("separate", "group", "static")}
        timeline = [dict(case_id=v, block=b) for b in range(4) for v in cases]
        assignments = execution.assign_cpus(timeline, cases, [0, 4, 8, 12])
        for block in range(4):
            self.assertEqual(len(set(assignments[block*3:block*3+3])), 1)
        self.assertEqual(len(set(assignments[::3])), 4)
        self.assertEqual(assignments, execution.assign_cpus(timeline, cases, [0, 4, 8, 12]))
        with self.assertRaises(ValueError):
            execution.assign_cpus(timeline, cases, [0, 0])

    def test_declared_work_balances_groups_without_timing_or_variant_inputs(self):
        cases, timeline = {}, []
        for control in range(8):
            for variant in ("separate", "group", "static"):
                identity = f"{control}:{variant}"
                cases[identity] = dict(id=identity, variant=variant, flavor="full", size=3,
                    declared=3, command=control, temperature="warm", access="write", kind="business")
                for block in range(2):
                    for phase in ("serial-reference", "performance"):
                        timeline.append(dict(case_id=identity, block=block, phase=phase,
                            samples=10 * (8-control), warmup=2, elapsed_ns=control+1))
        cpus = [0, 4, 8, 12]
        assignments = execution.assign_cpus(timeline, cases, cpus)
        control_cpus, loads = {}, {cpu: 0 for cpu in cpus}
        for item, cpu in zip(timeline, assignments):
            key = (cases[item["case_id"]]["command"], item["block"])
            self.assertEqual(control_cpus.setdefault(key, cpu), cpu)
            if item["block"] == 0 and item["phase"] == "performance":
                loads[cpu] += item["samples"] + item["warmup"]
        self.assertEqual(set(loads.values()), {282})
        altered = [dict(item, elapsed_ns=10**12, benefit=9999) for item in reversed(timeline)]
        self.assertEqual(list(reversed(assignments)), execution.assign_cpus(altered, cases, cpus))

    def test_fork_lanes_order_no_duplicates_affinity_and_callback_errors(self):
        cpus = sorted(os.sched_getaffinity(0))[:2]
        with tempfile.TemporaryDirectory() as directory:
            def callback(index, item, cpu):
                self.assertEqual(os.sched_getaffinity(0), {cpu})
                with (Path(directory) / str(cpu)).open("a") as stream:
                    stream.write(f"{index}\n")
                if index == 2:
                    raise ValueError("deliberate callback failure")
                return item * 10
            assigned = [cpus[i % len(cpus)] for i in range(6)]
            result = execution.run_lanes(list(range(6)), assigned, callback, timeout=5, grace=.05)
            self.assertEqual(result["outcome"], "worker-failure")
            self.assertFalse(result["cancelled"])
            self.assertEqual([r["index"] for r in result["results"]], [0, 1, 3, 4, 5])
            self.assertEqual(result["failures"], [dict(index=2, cpu=assigned[2], error="ValueError: deliberate callback failure")])
            self.assertEqual(result["uncompleted_indices"], [])
            for cpu in cpus:
                self.assertEqual((Path(directory) / str(cpu)).read_text().splitlines(),
                                 [str(i) for i, assigned_cpu in enumerate(assigned) if assigned_cpu == cpu])

    def test_driver_timeout_uses_existing_process_budget(self):
        cpu = min(os.sched_getaffinity(0))
        def callback(index, item, cpu):
            code, _, outcome = run([sys.executable, "-c", "import time;time.sleep(60)"],
                                    timeout=.1, grace=.05, cwd="/tmp")
            return dict(code=code, outcome=outcome)
        result = execution.run_lanes([{}], [cpu], callback, timeout=5, grace=.05)
        self.assertEqual(result["results"][0]["value"]["outcome"], "timeout")
        self.assertNotEqual(result["results"][0]["value"]["code"], 0)

    def cancel_nested_driver(self, *, send_signal):
        cpu = min(os.sched_getaffinity(0))
        previous = signal.getsignal(signal.SIGTERM)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def callback(index, item, cpu):
                if index == 0:
                    (root / "completed").write_text("immutable completed attempt")
                    return "completed"
                (root / "started").write_text(str(index))
                script = """import os,signal,time
from pathlib import Path
signal.signal(signal.SIGTERM,signal.SIG_IGN)
Path('driver.pid').write_text(str(os.getpid()))
if os.fork() == 0:
 os.setsid()
 Path('nested.pid').write_text(str(os.getpid()))
while True: time.sleep(1)
"""
                code, _, outcome = run([sys.executable, "-c", script], timeout=60,
                                        grace=.05, cwd=root)
                (root / "cancelled-attempt").write_text(outcome)
                return dict(code=code, outcome=outcome)
            errors = []
            def cancel():
                deadline = time.monotonic() + 4
                while not (root / "nested.pid").exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                if (root / "nested.pid").exists():
                    os.kill(os.getpid(), signal.SIGTERM)
                else:
                    errors.append("nested child did not start")
            helper = threading.Thread(target=cancel) if send_signal else None
            if helper:
                helper.start()
            result = execution.run_lanes([{}, {}, {}], [cpu]*3, callback,
                                         timeout=5 if send_signal else .4, grace=.15)
            if helper:
                helper.join()
            self.assertFalse(errors)
            self.assertEqual(result["outcome"], "interrupted" if send_signal else "timeout")
            self.assertTrue(result["cancelled"])
            self.assertEqual((root / "completed").read_text(), "immutable completed attempt")
            self.assertEqual((root / "started").read_text(), "1")
            self.assertIn(2, result["uncompleted_indices"])
            for name in ("driver.pid", "nested.pid"):
                pid = int((root / name).read_text())
                for _ in range(100):
                    if not alive(pid):
                        break
                    time.sleep(.01)
                else:
                    os.kill(pid, signal.SIGKILL)
                    self.fail(f"live orphan after cancellation: {pid}")
        self.assertEqual(signal.getsignal(signal.SIGTERM), previous)

    def test_sigterm_preserves_completed_attempt_and_reaps_nested_sessions(self):
        self.cancel_nested_driver(send_signal=True)

    def test_whole_lane_deadline_reaps_nested_sessions(self):
        self.cancel_nested_driver(send_signal=False)

    def test_abrupt_worker_exit_is_not_success_and_threads_are_rejected(self):
        cpu = min(os.sched_getaffinity(0))
        result = execution.run_lanes([{}], [cpu], lambda *args: os._exit(7), timeout=5)
        self.assertEqual(result["outcome"], "worker-failure")
        self.assertEqual(result["failures"][0]["error"], "worker exit 7")
        errors = []
        def threaded():
            try:
                execution.run_lanes([], [], lambda *args: None)
            except ValueError as exc:
                errors.append(str(exc))
        thread = threading.Thread(target=threaded)
        thread.start()
        thread.join()
        self.assertEqual(errors, ["lane supervision requires the main thread for signal handling"])

    def test_expired_startup_never_begins_callback_and_rejects_bad_assignment(self):
        cpu = min(os.sched_getaffinity(0))
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "started"
            result = execution.run_lanes([{}], [cpu], lambda *args: marker.write_text("bad"),
                                         timeout=.000001, grace=.05)
            self.assertEqual(result["outcome"], "timeout")
            self.assertFalse(marker.exists())
            self.assertEqual(result["uncompleted_indices"], [0])
        with self.assertRaises(ValueError):
            execution.run_lanes([{}], [], lambda *args: None)
        with self.assertRaises(ValueError):
            execution.run_lanes([], [], lambda *args: None, timeout=float("nan"))

    def test_direct_lane_signal_is_cancellation_not_a_successful_short_run(self):
        cpu = min(os.sched_getaffinity(0))
        result = execution.run_lanes([{}, {}], [cpu, cpu],
                                     lambda *args: os.kill(os.getpid(), signal.SIGTERM), timeout=5, grace=.05)
        self.assertEqual(result["outcome"], "interrupted")
        self.assertTrue(result["cancelled"])
        self.assertEqual(result["uncompleted_indices"], [1])

    def test_signal_deferred_during_driver_spawn_stops_remaining_lane(self):
        cpu = min(os.sched_getaffinity(0))
        def callback(index, item, cpu):
            original = subprocess.Popen
            def spawn(*args, **kwargs):
                child = original(*args, **kwargs)
                signal.raise_signal(signal.SIGTERM)
                return child
            with patch.object(subprocess, "Popen", side_effect=spawn):
                code, _, outcome = run([sys.executable, "-c", "import time;time.sleep(60)"],
                                        timeout=5, cwd="/tmp", grace=.05)
            return dict(code=code, outcome=outcome)
        result = execution.run_lanes([{}, {}], [cpu, cpu], callback, timeout=5, grace=.1)
        self.assertEqual(result["outcome"], "interrupted")
        self.assertTrue(result["cancelled"])
        self.assertEqual(result["uncompleted_indices"], [1])
        self.assertEqual(result["results"][0]["value"]["outcome"], "interrupted")


if __name__ == "__main__":
    unittest.main()
