"""Independent workers may overlap; their failed evidence must never disappear."""
import copy
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e06_campaign
import performance_host
from t6_scan import read, write_new


def request(cpus=(2, 4), controller=0):
    return {"mode": "parallel-v1", "cpus": list(cpus), "controller_cpu": controller, "deadline_unix_ns": time.time_ns() + 10**12,
            "minimum_start_free_bytes": 100, "minimum_run_free_bytes": 50,
            "reserve_per_worker_bytes": 25, "maximum_attempts": 2, "retry_cooldown_seconds": 1}


def environment(cpu):
    return {"affinity": [cpu], "host_name": "test-host", "topology": {
        "thread_siblings": f"{cpu},{cpu+32}", "cpu_core_id": str(cpu), "cpu_package_id": "0"}}


def entries():
    return [{"build_sha256": "b", "plan_sha256": plan, "comparison": comparison}
            for comparison in ("probe-count", "reference-aa", "probe-trace") for plan in ("a", "b", "c")]


class ParallelPolicyTests(unittest.TestCase):
    def api(self):
        self.assertTrue(callable(getattr(e06_campaign, "parallel_execution", None)),
                        "formal campaign still has no frozen parallel execution policy")
        import e06_parallel
        return e06_parallel

    def test_frozen_assignment_keeps_all_comparisons_on_one_physical_core(self):
        api = self.api()
        policy = api.execution_config(request(), entries(), [environment(2), environment(4)])
        self.assertEqual(policy["entry_cpus"], [2, 4, 2, 2, 4, 2, 2, 4, 2])
        queues = api.queues(policy, entries())
        self.assertEqual(queues, {2: [3, 0, 6, 5, 2, 8], 4: [4, 1, 7]})
        self.assertEqual(policy["retry_selection"], "first-complete-attempt-retain-all")

    def test_rejects_smt_overlap_unknown_topology_and_invalid_retry_limits(self):
        api = self.api()
        bad = environment(34)
        bad["topology"]["thread_siblings"] = "2,34"
        with self.assertRaisesRegex(ValueError, "physical core"):
            api.execution_config(request((2, 34)), entries(), [environment(2), bad])
        for key, value in (("cpus", [2, 2]), ("cpus", [2, True]), ("controller_cpu", 2), ("maximum_attempts", 0),
                           ("maximum_attempts", 4), ("retry_cooldown_seconds", -1),
                           ("minimum_start_free_bytes", 1), ("unknown", True)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                api.execution_config({**request(), key: value}, entries(), [environment(2), environment(4)])
        bad = environment(4)
        bad["topology"]["thread_siblings"] = None
        with self.assertRaises(ValueError):
            api.execution_config(request(), entries(), [environment(2), bad])

    def test_offline_validation_rejects_lane_assignment_and_spec_drift(self):
        api = self.api()
        spec = {"schema": "txplane.e06-campaign-spec.v2", "execution": request()}
        policy = api.execution_config(spec["execution"], entries(), [environment(2), environment(4)])
        campaign = {"schema": "txplane.e06-campaign.v2", "spec": spec, "entries": entries(), "execution": policy}
        with patch("t6_experiment.host_environment", side_effect=AssertionError("offline")):
            api.validate(campaign)
            for changed in ("assignment", "environment", "spec", "missing"):
                value = copy.deepcopy(campaign)
                if changed == "assignment": value["execution"]["entry_cpus"][0] = 4
                if changed == "environment": value["execution"]["environments"][0]["affinity"] = [4]
                if changed == "spec": value["spec"]["execution"]["maximum_attempts"] = 1
                if changed == "missing": value.pop("execution")
                with self.subTest(changed=changed), self.assertRaises(ValueError): api.validate(value)

    def test_retry_requires_whole_new_attempt_and_does_not_replace_failed_primary(self):
        api = self.api()
        policy = api.execution_config(request(), entries(), [environment(2), environment(4)])
        noise = {"capture": "COMPLETE", "aa": {"status": "NOT_ADMITTED"}}
        self.assertTrue(api.retry_needed(policy, noise, 0))
        self.assertFalse(api.retry_needed(policy, noise, 1))
        self.assertTrue(api.retry_needed(policy, {"capture": "INCOMPLETE"}, 0))
        self.assertFalse(api.retry_needed(policy, {"capture": "FATAL"}, 0))
        self.assertFalse(api.retry_needed(policy, {"capture": "COMPLETE", "aa": {"status": "PASS"}}, 0))
        self.assertEqual(api.destination(Path("run"), 0, entries()[0], 0), Path("run/000-probe-count"))
        self.assertEqual(api.destination(Path("run"), 0, entries()[0], 1), Path("run/retries/000/attempt-02"))


class LeaseTests(unittest.TestCase):
    def test_inherited_lease_keeps_global_lock_and_rejects_unlocked_or_wrong_fds(self):
        import inspect
        self.assertIn("lease", inspect.signature(performance_host.exclusive).parameters)
        with tempfile.TemporaryDirectory() as directory:
            locks = (Path(directory)/"shared", Path(directory)/"legacy")
            with patch.object(performance_host, "lock_paths", return_value=locks):
                with performance_host.exclusive() as lease:
                    self.assertEqual(len(lease), 2)
                    with performance_host.exclusive(lease=lease): pass
                    with self.assertRaises(ValueError):
                        with performance_host.exclusive(): pass
                    with open(Path(directory)/"wrong", "w") as wrong:
                        with self.assertRaises(ValueError):
                            with performance_host.exclusive(lease=(lease[0], wrong.fileno())): pass
                with open(locks[0], "a") as a, open(locks[1], "a") as b:
                    with self.assertRaises(ValueError):
                        with performance_host.exclusive(lease=(a.fileno(), b.fileno())): pass



class ParallelAcceptanceTests(unittest.TestCase):
    def test_archive_binds_each_primary_to_its_frozen_lane_and_rejects_retry_substitution(self):
        from e06_acceptance import _campaign_bindings
        from e06_parallel import execution_config
        from stage_matrix import IDENTITY
        from t6_scan import encoded, sha
        build = {key: key for key in IDENTITY}
        plans = [{"cells": [{"id": str(i)}]} for i in range(2)]
        declared = [{"build_sha256": sha(encoded(build)), "plan_sha256": sha(encoded(p)),
                     "comparison": "reference-aa"} for p in plans]
        spec = {"schema": "txplane.e06-campaign-spec.v2", "admission_level": "formal", "execution": request()}
        policy = execution_config(spec["execution"], declared, [environment(2), environment(4)])
        campaign = {"schema": "txplane.e06-campaign.v2", "spec": spec, "admission_level": "formal",
                    "entries": declared, "execution": policy, "build_identity": build,
                    "environment": {}, "created_unix_ns": 1}
        with tempfile.TemporaryDirectory() as directory:
            rows = []
            for i, plan in enumerate(plans):
                path = Path(directory)/str(i)
                write_new(path/"prepare.json", {"environment": environment(policy["cpus"][i])})
                write_new(path/"config/campaign.json", campaign)
                write_new(path/"raw/0/attempt.json", {"host_before": {"unix_ns": 2}})
                rows.append({"path": path, "build": build, "selection": {"plan": plan, "comparison": "reference-aa"},
                             "metadata": {"campaign_sha256": sha(encoded(campaign)),
                                          "campaign_execution": {"entry": i, "attempt": 0, "cpu": policy["cpus"][i]}}})
            _campaign_bindings(rows, campaign)
            rows[0]["metadata"]["campaign_execution"]["attempt"] = 1
            with self.assertRaisesRegex(ValueError, "primary"):
                _campaign_bindings(rows, campaign)
            _campaign_bindings(rows, campaign, attempt_selection=[1,0])
            rows[0]["metadata"]["campaign_execution"]["attempt"] = 0
            (rows[0]["path"]/"prepare.json").write_text('{"environment": {}}')
            with self.assertRaisesRegex(ValueError, "host"):
                _campaign_bindings(rows, campaign)

class SchedulerProcessTests(unittest.TestCase):
    """Real child processes and locks, synthetic captures (not performance evidence)."""
    def test_individual_start_budget_defers_only_its_queue_without_losing_entry(self):
        class Maintenance:
            calls=[]
            deferred=False
            def assess(self,*args,**kwargs):return False
            def permit_start(self,index,cpu,active,**kwargs):
                self.calls.append(index)
                if index==2 and not self.deferred:
                    self.deferred=True
                    return False
                return True
        m=Maintenance()
        root,processes=self.run_fixture('none',maintenance=m)
        self.assertTrue(m.deferred)
        self.assertEqual(m.calls.count(2),2)
        self.assertEqual(len(processes),4)
        self.assertEqual(read(root/'completed.json')['selected_attempts'],[0,0,0,0])

    def test_maintenance_receives_live_queues_and_all_completed_noise_attempts(self):
        class Maintenance:
            observed=[]
            decisions=[]
            def needed(self,*args):raise AssertionError('legacy threshold used')
            def assess(self,output,policy,*,active,pending,retries):
                self.decisions.append((set(active),[i for queue in pending.values() for i in queue],dict(retries)))
                return False
            def observe(self,output,result):self.observed.append(result)
        maintenance=Maintenance()
        root,processes=self.run_fixture(maintenance=maintenance)
        self.assertEqual(len(maintenance.observed),5)
        self.assertTrue(any(r.get('aa',{}).get('status')=='NOT_ADMITTED' for r in maintenance.observed))
        self.assertTrue(maintenance.decisions)
        self.assertEqual(read(root/'completed.json')['selected_attempts'],[0,0,0,0])

    def run_fixture(self, failure="noise", expired=False, disk_full=False, maintenance=None):
        import subprocess
        import e06_parallel as parallel
        from t6_experiment import host_environment
        from t6_scan import encoded
        cpus, cores = [], set()
        for cpu in sorted(os.sched_getaffinity(0)):
            topo = performance_host.topology(cpu)
            key = (topo["cpu_package_id"], topo["cpu_core_id"])
            if key not in cores:
                cpus.append(cpu)
                cores.add(key)
            if len(cpus) == 3: break
        if len(cpus) < 3: self.skipTest("two worker and one controller physical cores required")
        controller, cpus = cpus[2], cpus[:2]
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        output = Path(temporary.name)
        locks = (output/"shared.lock", output/"legacy.lock")
        declared = [{"build_sha256": "b", "plan_sha256": str(i), "comparison": c}
                    for c in ("reference-aa", "probe-count") for i in range(2)]
        spec = {"schema": "txplane.e06-campaign-spec.v2", "execution": request(cpus, controller)}
        if expired: spec["execution"]["deadline_unix_ns"] = 1
        value = {"schema": "txplane.e06-campaign.v2", "spec": spec, "entries": declared,
                 "execution": parallel.execution_config(spec["execution"], declared,
                                                         [host_environment(c) for c in cpus])}
        write_new(output/"campaign.json", value)
        script = output/"fixture.py"
        script.write_text('''import os, sys, time, subprocess
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import performance_host as host
from t6_scan import read, write_new, encoded, sha
out=Path(sys.argv[2]); index=int(sys.argv[3]); attempt=int(sys.argv[4]); kind=sys.argv[5]
lease=tuple(map(int,sys.argv[6:8])); value=read(out/"campaign.json")
host.lock_paths=lambda: (out/"shared.lock",out/"legacy.lock")
cpu=value["execution"]["entry_cpus"][index]
os.sched_setaffinity(0,{cpu}); os.environ["TXPLANE_PERF_CPU"]=str(cpu)
with host.exclusive(lease=lease),host.lane(cpu):
    started=time.time_ns()
    write_new(out/f"ready-{index}-{attempt}.json",{"pid":os.getpid(),"cpu":list(os.sched_getaffinity(0)),"time":started})
    # Both first entries must be alive together, not serialized by the lock.
    if index in (0,1) and attempt==0:
        until=time.monotonic()+5
        while not (out/f"ready-{1-index}-0.json").exists():
            if time.monotonic()>until: raise RuntimeError("workers did not overlap")
            time.sleep(.02)
    if kind=="fatal" and index==1:
        child=subprocess.Popen([sys.executable,"-c","import time; time.sleep(60)"],start_new_session=True)
        write_new(out/"nested-child.json",{"pid":child.pid})
        time.sleep(60)
    time.sleep(2.5 if kind=="storage" and index==1 else .3)
    result={"entry":index,"attempt":attempt,"cpu":cpu,"campaign_sha256":sha(encoded(value)),
            "capture":"COMPLETE","started_unix_ns":started,"finished_unix_ns":time.time_ns()}
    if index==0 and (attempt==0 or kind=="noise-always"):
        if kind in ("noise","noise-always"): result["aa"]={"status":"NOT_ADMITTED"}
        elif kind=="incomplete": result["capture"]="INCOMPLETE"
        elif kind=="fatal": result.update(capture="FATAL",error="source drift")
    write_new(out/"attempts"/f"{index:03}-{attempt:02}.json",result)
''')
        spawned = []
        def spawn(campaign, out, index, attempt, lease):
            process = subprocess.Popen([sys.executable, "-B", str(script), str(Path(performance_host.__file__).parent),
                                        str(out), str(index), str(attempt), failure, *map(str,lease)],
                                       pass_fds=tuple(lease), start_new_session=True)
            spawned.append(process)
            if failure == "cancel-spawn":
                import signal
                os.kill(os.getpid(), signal.SIGTERM)
            return process
        with patch.object(performance_host, "lock_paths", return_value=locks), patch.object(parallel, "_spawn", side_effect=spawn):
            if disk_full:
                with patch.object(parallel.shutil, "disk_usage", return_value=type("Usage", (), {"free": 0})()):
                    with self.assertRaisesRegex(ValueError, "disk guard"): parallel.execute(value, output)
            elif expired:
                with self.assertRaisesRegex(ValueError, "window ended"): parallel.execute(value, output)
            elif failure == "cancel-spawn":
                with self.assertRaises(KeyboardInterrupt): parallel.execute(value, output)
            elif failure == "fatal":
                with self.assertRaisesRegex(ValueError, "validation/source failure"):
                    parallel.execute(value, output)
            else:
                parallel.execute(value, output, maintenance=maintenance)
        self.assertTrue(all(p.poll() is not None for p in spawned))
        return output, spawned

    def test_bounded_storage_backfill_preserves_queue_and_waits_for_all_workers_before_compaction(self):
        class Maintenance:
            calls = 0
            done = False
            filled = []
            def needed(self, output, policy):
                self.calls += 1
                return self.calls > 1 and not self.done
            def pressure(self, active, **kwargs): pass
            def allow_start(self, index, cpu, active, **kwargs): return index == 2
            def started(self, cpu): self.filled.append(cpu)
            def compact(self, output, policy, lease):
                progress = read(output/'progress.json')
                assert progress['active'] == []
                assert all((output/'attempts'/f'{i:03}-00.json').exists() for i in (0,1,2))
                self.done = True
        maintenance = Maintenance()
        root, processes = self.run_fixture('storage', maintenance=maintenance)
        a,b,c = (read(root/'attempts'/f'{i:03}-00.json') for i in (0,1,2))
        self.assertEqual(len(processes),4)
        self.assertEqual(maintenance.filled,[a['cpu']])
        self.assertEqual(c['cpu'],a['cpu'])
        self.assertLess(a['finished_unix_ns'], c['started_unix_ns'])
        self.assertLess(c['started_unix_ns'], b['finished_unix_ns'])
        self.assertTrue(maintenance.done)

    def test_two_workers_overlap_and_noise_rejection_does_not_stop_queue(self):
        root, processes = self.run_fixture()
        self.assertEqual(len(processes), 5)  # 4 primaries, 1 bounded full-entry retry
        a, b = (read(root/"attempts"/f"{i:03}-00.json") for i in (0,1))
        self.assertLess(max(a["started_unix_ns"],b["started_unix_ns"]), min(a["finished_unix_ns"],b["finished_unix_ns"]))
        self.assertNotEqual(a["cpu"],b["cpu"])
        self.assertEqual(read(root/"completed.json")["status"], "EXECUTED_NOT_ADMITTED")
        self.assertEqual(read(root/"completed.json")["selected_attempts"], [0,0,0,0])
        progress = read(root/"progress.json")
        self.assertEqual(progress["primary_complete"], 4)
        self.assertEqual(progress["aa_rejected"], 1)
        self.assertEqual(read(root/"attempts/000-00.json")["aa"]["status"], "NOT_ADMITTED")

    def test_incomplete_attempt_is_restarted_whole_and_first_complete_is_selected(self):
        root, processes = self.run_fixture("incomplete")
        self.assertEqual(len(processes), 5)
        self.assertEqual(read(root/"attempts/000-00.json")["capture"], "INCOMPLETE")
        self.assertEqual(read(root/"attempts/000-01.json")["capture"], "COMPLETE")
        self.assertEqual(read(root/"attempts/003-00.json")["capture"], "COMPLETE")
        completion = read(root/"completed.json")
        self.assertEqual(completion["selected_attempts"], [1,0,0,0])
        self.assertEqual(completion["runs"][0], "retries/000/attempt-02")
        self.assertEqual(completion["status"], "EXECUTED_NOT_ADMITTED")
        self.assertFalse((root/"interrupted.json").exists())

    def test_source_drift_stops_all_workers_without_retry(self):
        root, processes = self.run_fixture("fatal")
        self.assertLess(len(processes), 4)
        self.assertTrue((root/"interrupted.json").exists())
        child = read(root/"nested-child.json")["pid"]
        stat = Path(f"/proc/{child}/stat")
        if stat.exists(): self.assertEqual(stat.read_text().rsplit(") ",1)[1].split()[0], "Z")

    def test_cancellation_during_spawn_reaps_the_new_child(self):
        root, processes = self.run_fixture("cancel-spawn")
        self.assertEqual(len(processes), 1)
        self.assertEqual(read(root/"progress.json")["active"], [])

    def test_persistent_noise_is_bounded_and_other_entries_continue(self):
        root, processes = self.run_fixture("noise-always")
        self.assertEqual(len(processes), 5)
        self.assertEqual(read(root/"progress.json")["aa_rejected"], 2)
        self.assertTrue((root/"attempts/003-00.json").exists())

    def test_expired_window_and_disk_guard_start_no_workers(self):
        for kwargs in ({"expired": True}, {"disk_full": True}):
            with self.subTest(kwargs=kwargs):
                root, processes = self.run_fixture(**kwargs)
                self.assertEqual(processes, [])
                self.assertEqual(read(root/"progress.json")["status"], "STOPPED_NOT_ADMITTED")

class CollectionAuditTests(unittest.TestCase):
    def test_all_attempts_are_required_and_a_retry_cannot_erase_primary(self):
        import e06_parallel as parallel
        self.assertTrue(callable(getattr(parallel, "check_collection", None)))
        from t6_scan import encoded, sha
        declared = entries()[:2]
        spec = {"schema": "txplane.e06-campaign-spec.v2", "execution": request()}
        campaign = {"schema": "txplane.e06-campaign.v2", "spec": spec, "entries": declared,
                    "execution": parallel.execution_config(spec["execution"], declared, [environment(2), environment(4)])}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rows = []
            for i, attempt in ((0,0),(0,1),(1,0)):
                row = {"entry":i,"attempt":attempt,"cpu":campaign["execution"]["entry_cpus"][i],
                       "capture":"COMPLETE","aa":{"status":"NOT_ADMITTED" if (i,attempt)==(0,0) else "PASS"},
                       "campaign_sha256":sha(encoded(campaign)), "started_unix_ns": 10 + attempt*2*10**9,
                       "finished_unix_ns": 20 + attempt*2*10**9,
                       "run": str(parallel.destination(root,i,declared[i],attempt).relative_to(root))}
                rows.append(row)
                write_new(root/"attempts"/f"{i:03}-{attempt:02}.json",row)
                write_new(root/"starts"/f"{i:03}-{attempt:02}.json",{"entry":i,"attempt":attempt,"cpu":row["cpu"]})
            write_new(root/"completed.json",{"attempts":rows,"selected_attempts":[0,0],
                       "runs":[str(parallel.destination(root,i,e,0).relative_to(root)) for i,e in enumerate(declared)]})
            self.assertEqual(parallel.check_collection(root,campaign), [0,0])
            completion = read(root/"completed.json")
            (root/"completed.json").write_text(__import__("json").dumps({**completion, "selected_attempts":[1,0]}))
            with self.assertRaisesRegex(ValueError, "selection"): parallel.check_collection(root,campaign)
            (root/"completed.json").write_text(__import__("json").dumps(completion))
            (root/"attempts/000-00.json").unlink()
            with self.assertRaises(ValueError): parallel.check_collection(root,campaign)



class LargeArchiveTests(unittest.TestCase):
    def test_more_than_99_runs_keep_original_numeric_order_on_replay(self):
        import e06_acceptance as acceptance
        self.assertTrue(callable(getattr(acceptance,"archived_sources",None)))
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for index in range(120): (root/"source-runs"/f"{index:02}-reference-aa").mkdir(parents=True)
            sources=acceptance.archived_sources(root)
            self.assertEqual([int(p.name.split('-',1)[0]) for p in sources],list(range(120)))



class RawCaptureClassificationTests(unittest.TestCase):
    def test_scheduler_label_cannot_hide_a_sealed_complete_capture(self):
        import main as lifecycle
        from e06_parallel import check_capture
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            binding={"entry":0,"attempt":0,"cpu":2}
            write_new(root/"run.json",{"campaign_sha256":"bound","campaign_execution":binding})
            write_new(root/"config/selection.json",{"jobs":[{},{}]})
            for index in range(2):
                write_new(root/"raw"/f"{index:04}"/"attempt.json",{"index":index,"returncode":0,"outcome":"finished"})
            lifecycle.seal(root)
            row={**binding,"campaign_sha256":"bound","capture":"COMPLETE"}
            with patch("stage_experiment.check_campaign_binding"):
                check_capture(root,row)
                with self.assertRaisesRegex(ValueError,"status differs"):
                    check_capture(root,{**row,"capture":"INCOMPLETE"})
                with self.assertRaisesRegex(ValueError,"binding"):
                    check_capture(root,{**row,"cpu":4})

    def test_complete_failed_noise_cannot_be_relabelled_incomplete_to_select_retry(self):
        import e06_parallel as parallel
        self.assertTrue(callable(getattr(parallel,"capture_status",None)))
        finished={"returncode":0,"outcome":"finished"}
        self.assertEqual(parallel.capture_status([finished,finished],2),"COMPLETE")
        self.assertEqual(parallel.capture_status([finished,{"returncode":-9,"outcome":"timeout"}],2),"INCOMPLETE")
        for attempts in ([],[finished],[{"returncode":1,"outcome":"finished"},finished]):
            with self.assertRaises(ValueError): parallel.capture_status(attempts,2)


if __name__ == "__main__": unittest.main()
