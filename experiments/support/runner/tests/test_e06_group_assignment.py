"""New-mode group ownership is durable, replayable and never inferred from speed."""
import copy
import importlib.util
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_e06_parallel import request, environment
from t6_scan import read, encoded, sha, write_new
import e06_parallel as parallel


def campaign():
    declared = [{"build_sha256": "b", "plan_sha256": plan, "comparison": comparison}
                for comparison in ("reference-aa", "probe-count") for plan in ("a", "b", "c")]
    spec = {"schema": "txplane.e06-campaign-spec.v2", "execution": {**request(), "mode": "parallel-v2"}}
    return {"schema": "txplane.e06-campaign.v2", "spec": spec, "created_unix_ns": 1,
            "entries": declared, "execution": parallel.execution_config(
                spec["execution"], declared, [environment(2), environment(4)])}


class AssignmentTests(unittest.TestCase):
    def api(self):
        self.assertIsNotNone(importlib.util.find_spec("e06_assignments"),
                             "dynamic group ownership has no durable/replayable ledger")
        import e06_assignments
        return e06_assignments

    def test_new_mode_is_explicit_and_old_assignment_checks_stay_strict(self):
        api = self.api()
        value = campaign()
        parallel.validate(value)
        self.assertTrue(api.dynamic(value))
        old = copy.deepcopy(value)
        old["spec"]["execution"]["mode"] = "parallel-v1"
        with self.assertRaises(ValueError):
            parallel.validate(old)

    def test_idle_lane_claims_whole_unstarted_group_and_cannot_change_owner(self):
        api = self.api()
        value = campaign()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = api.claim(root, value, 2, 4)
            self.assertEqual(record["entries"], [2, 5])
            self.assertEqual(api.cpu(value, 5, record), 4)
            self.assertEqual(api.claim(root, value, 5, 4), record)
            with self.assertRaisesRegex(ValueError, "owner"):
                api.claim(root, value, 2, 2)
            self.assertEqual(api.load(root, value), {record["group"]: record})
            self.assertEqual(api.for_entry(root, value, 5), record)

    def test_claim_rejects_foreign_group_cpu_and_post_start_publication(self):
        api = self.api()
        value = campaign()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(ValueError):
                api.claim(root, value, 2, 99)
            write_new(root/"starts/002-00.json", {"entry": 2, "cpu": 2})
            with self.assertRaisesRegex(ValueError, "started"):
                api.claim(root, value, 2, 4)
            record = api.claim(root, value, 0, 2)
            for field, replacement in (("cpu", 99), ("entries", [0]), ("campaign_sha256", "wrong"),
                                        ("claimed_unix_ns", 0)):
                bad = {**record, field: replacement}
                with self.subTest(field=field), self.assertRaises(ValueError):
                    api.cpu(value, 0, bad)
            with self.assertRaises(ValueError):
                api.cpu(value, 1, record)

    def test_resume_uses_published_claim_even_before_any_worker_started(self):
        api = self.api()
        value = campaign()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = api.claim(root, value, 2, 4)
            queues = api.queues(value, api.load(root, value))
            self.assertEqual(queues, {2: [0, 3], 4: [1, 4, 2, 5]})
            self.assertEqual(read(root/"assignments"/(record["group"]+".json")), record)

    def test_missing_digest_late_claim_and_different_core_fail_attempt_check(self):
        api = self.api()
        value = campaign()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = api.claim(root, value, 2, 4)
            row = {"entry": 2, "attempt": 0, "cpu": 4,
                   "assignment_sha256": sha(encoded(record)), "started_unix_ns": time.time_ns()}
            api.check_attempt(root, value, row)
            for field, replacement in (("cpu", 2), ("assignment_sha256", "bad"),
                                       ("started_unix_ns", record["claimed_unix_ns"]-1)):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    api.check_attempt(root, value, {**row, field: replacement})


class DynamicSchedulerTests(unittest.TestCase):
    def exercise(self, block_transfer=False, resume_preclaimed=False, incomplete=False,
                 signal_after_claim=False, concurrent_transfers=False, shared_pool=False):
        import e06_assignments as assignments
        import performance_host
        from t6_experiment import host_environment
        available = []
        cores = set()
        for c in sorted(os.sched_getaffinity(0)):
            t = performance_host.topology(c)
            key = (t["cpu_package_id"], t["cpu_core_id"])
            if key not in cores:
                cores.add(key)
                available.append(c)
        if len(available) < (4 if concurrent_transfers else 3):
            self.skipTest("requires separate physical cores for test workers and controller")
        a, b, controller = available[:3]
        cpus = [a, b]
        if concurrent_transfers:
            c, controller = available[2:4]
            cpus.append(c)
        value = campaign()
        if concurrent_transfers:
            value["entries"] = [
                {"build_sha256": "b", "plan_sha256": plan, "comparison": comparison}
                for comparison in ("reference-aa", "probe-count") for plan in "abcdefg"]
        value["spec"]["execution"] = {**request(cpus, controller), "mode": "parallel-v2"}
        if shared_pool:
            value["spec"]["execution"]["scheduling"] = {
                "policy": "shared-longest-group-first-v1", "history": []}
            for entry in value["entries"]:
                entry["scheduling_work"] = {
                    "sequences": 224 if entry["plan_sha256"] == "a" else 15,
                    "jobs_sha256": sha(encoded(entry))}
        value["execution"] = parallel.execution_config(value["spec"]["execution"], value["entries"],
                                                       [host_environment(cpu) for cpu in cpus])
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        write_new(root/"campaign.json", value)
        if resume_preclaimed:
            import e06_continuation
            assignments.claim(root, value, 2, b)
            write_new(root/"interrupted.json", {"error": e06_continuation.DISK_STOP, "attempts": []})
            write_new(root/"progress.json", {"status": "STOPPED_NOT_ADMITTED", "active": [], "results": []})
        worker = root/"worker.py"
        worker.write_text(f"""import argparse,os,sys,time
from pathlib import Path
sys.path.insert(0,{str(Path(parallel.__file__).parent)!r})
import e06_assignments as assignments,e06_parallel as parallel,performance_host
from t6_scan import read,write_new,sha,encoded
p=argparse.ArgumentParser()
p.add_argument('--worker',action='store_true')
for k in ['campaign','output','index','attempt']:p.add_argument('--'+k)
p.add_argument('--lease',nargs=2,type=int)
args=p.parse_args();out=Path(args.output);i=int(args.index);a=int(args.attempt)
c=read(Path(args.campaign));claim=assignments.for_entry(out,c,i)
cpu=assignments.cpu(c,i,claim)
assert os.sched_getaffinity(0)=={{cpu}}
performance_host.lock_paths=lambda:(out/'lock1',out/'lock2')
with performance_host.exclusive(lease=args.lease),performance_host.lane(cpu):
 started=time.time_ns()
 if i==0:
  until=time.monotonic()+12
  while not all((out/('done-'+str(j))).exists() for j in {([10, 13] if concurrent_transfers else [5])!r}) and time.monotonic()<until:time.sleep(.02)
 time.sleep(.05)
 (out/('done-'+str(i))).touch()
 row={{'entry':i,'attempt':a,'cpu':cpu,'campaign_sha256':sha(encoded(c)),
      'started_unix_ns':started,'finished_unix_ns':time.time_ns(),
      'capture':'INCOMPLETE' if {incomplete!r} and i==2 and a==0 else 'COMPLETE',
      'run':str(parallel.destination(out,i,c['entries'][i],a).relative_to(out)),
      **assignments.fields(claim)}}
 write_new(out/'attempts'/f'{{i:03}}-{{a:02}}.json',row)
""")
        class Budget:
            blocked = False
            def assess(self, *args, **kwargs):
                return False
            def permit_start(self, index, cpu, active, **kwargs):
                blocked_index = 3 if concurrent_transfers else 2
                if block_transfer and index == blocked_index and cpu == b and not self.blocked:
                    self.blocked = True
                    self.claim_before_block = (root/"assignments"/(
                        assignments.group(value["entries"][blocked_index])+".json")).exists()
                    return False
                return True
        budget = Budget()
        transfers = []
        original_offers = assignments.offers
        def observe_offers(*args):
            result = original_offers(*args)
            transfers.append(result[1])
            return result
        window = None
        with patch.object(performance_host, "lock_paths", return_value=(root/"lock1", root/"lock2")):
            if signal_after_claim:
                import e06_recovery
                original_claim = assignments.claim
                def interrupt_after_publish(*args):
                    record = original_claim(*args)
                    os.kill(os.getpid(), signal.SIGTERM)
                    return record
                with patch.object(assignments, "claim", side_effect=interrupt_after_publish), \
                        patch.object(parallel, "_spawn") as spawn, \
                        self.assertRaisesRegex(KeyboardInterrupt, "signal 15"):
                    parallel.execute(value, root, worker_script=worker)
                spawn.assert_not_called()
                self.assertEqual(read(root/"interrupted.json")["attempts"], [])
                self.assertEqual(list((root/"starts").glob("*.json")), [])
                before = assignments.snapshot(root, value)
                self.assertEqual(len(before), 1)
                window = {
                    "schema": e06_recovery.WINDOW_SCHEMA, "campaign_sha256": sha(encoded(value)),
                    "starts_unix_ns": time.time_ns()-10**9,
                    "deadline_unix_ns": value["execution"]["deadline_unix_ns"]+10**12,
                    "cpus": cpus, "exclusive_smt": True,
                    "authorization": "isolated test recovery window", "science_pass": False}
                recovered = e06_recovery.prepare(root, value, window)
                self.assertEqual(recovered["assignment_snapshot"], before)
            with patch.object(assignments, "offers", side_effect=observe_offers):
                parallel.execute(value, root, worker_script=worker, maintenance=budget,
                                 resume=resume_preclaimed or signal_after_claim, window=window)
        rows = read(root/"completed.json")["attempts"]
        self.assertEqual(len(rows), len(value["entries"])+(1 if incomplete else 0))
        by_index = {r["entry"]: r for r in rows}
        taken = {3: b, 10: b, 6: c, 13: c} if concurrent_transfers else {2: b, 5: b}
        for index, cpu in taken.items():
            self.assertEqual(by_index[index]["cpu"], cpu, "idle core did not take the untouched group")
            self.assertLess(by_index[index]["finished_unix_ns"], by_index[0]["finished_unix_ns"])
        selected = [1 if incomplete and i == 2 else 0 for i in range(len(value["entries"]))]
        self.assertEqual(parallel.check_collection(root, value), selected)
        if concurrent_transfers:
            self.assertTrue(any(len(offers) == 2 for offers in transfers),
                            "test did not exercise two simultaneous transfers")
        if signal_after_claim:
            after = assignments.snapshot(root, value)
            self.assertTrue(before.items() <= after.items())
            self.assertEqual(len(list((root/"continuations").glob("*-start.json"))), 1)
        if incomplete:
            attempts = [r for r in rows if r["entry"] == 2]
            self.assertEqual([r["capture"] for r in attempts], ["INCOMPLETE", "COMPLETE"])
            self.assertEqual({r["cpu"] for r in attempts}, {b})
            self.assertEqual(len({r["assignment_sha256"] for r in attempts}), 1)
        if block_transfer:
            self.assertTrue(budget.blocked)
            self.assertFalse(budget.claim_before_block, "space refusal must not publish a claim")
        return root, value

    def test_idle_worker_takes_whole_group_while_other_worker_is_busy(self):
        self.exercise()

    def test_space_refusal_keeps_unclaimed_group_available_without_losing_work(self):
        self.exercise(block_transfer=True)

    def test_real_resume_keeps_claim_published_before_first_worker_start(self):
        self.exercise(resume_preclaimed=True)

    def test_stolen_group_retries_whole_entry_on_the_same_claimed_core(self):
        self.exercise(incomplete=True)

    def test_sigterm_after_durable_claim_recovers_before_any_worker_start(self):
        self.exercise(signal_after_claim=True)

    def test_two_idle_workers_take_distinct_groups_despite_one_budget_refusal(self):
        self.exercise(block_transfer=True, concurrent_transfers=True)

    def test_shared_pool_budget_refusal_does_not_claim_or_lose_the_group(self):
        self.exercise(shared_pool=True, block_transfer=True)

    def test_shared_pool_whole_entry_retry_stays_on_claimed_cpu(self):
        self.exercise(shared_pool=True, incomplete=True)

    def test_shared_pool_claim_before_sigterm_survives_resume(self):
        self.exercise(shared_pool=True, signal_after_claim=True)

    def test_shared_pool_resume_keeps_preclaimed_group_ahead_of_unassigned_work(self):
        self.exercise(shared_pool=True, resume_preclaimed=True)


class AssignmentEvidenceTests(unittest.TestCase):
    def test_raw_binding_and_archive_require_the_same_published_assignment(self):
        import e06_assignments as api
        from stage_experiment import check_campaign_binding
        from e06_acceptance import _campaign_bindings, copy_continuation_history
        from stage_matrix import IDENTITY
        value = campaign()
        value["spec"]["admission_level"] = value["admission_level"] = "formal"
        build = {k: k for k in IDENTITY}
        value["build_identity"] = build
        plans = {p: {"cells": [{"id": p}]} for p in ("a", "b", "c")}
        for entry in value["entries"]:
            entry["build_sha256"] = sha(encoded(build))
            entry["plan_sha256"] = sha(encoded(plans[entry["plan_sha256"]]))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rows = []
            for i, entry in enumerate(value["entries"]):
                record = api.claim(root, value, i, 4)
                path = root/f"run-{i}"
                plan = list(plans.values())[i % 3]
                metadata = {"schema": "txplane.stage-run.v2", "campaign_sha256": sha(encoded(value)),
                            "campaign_execution": {"entry": i, "attempt": 0, "cpu": 4},
                            "campaign_assignment_sha256": sha(encoded(record))}
                write_new(path/"config/campaign.json", value)
                write_new(path/"config/campaign-assignment.json", record)
                write_new(path/"config/build/build.json", build)
                selection = {"plan": plan, "comparison": entry["comparison"]}
                write_new(path/"config/selection.json", selection)
                write_new(path/"prepare.json", {"environment": environment(4)})
                write_new(path/"raw/0000/attempt.json", {"host_before": {"unix_ns": time.time_ns()}})
                check_campaign_binding(path, metadata)
                rows.append({"path": path, "build": build, "selection": selection, "metadata": metadata})
            claims = api.load(root, value)
            _campaign_bindings(rows, value, assignment_claims=claims)
            copy_continuation_history(root, root/"archive")
            self.assertEqual(api.load(root/"archive", value), claims)
            bad = read(rows[0]["path"]/"config/campaign-assignment.json")
            bad["cpu"] = 2
            (rows[0]["path"]/"config/campaign-assignment.json").write_bytes(encoded(bad))
            with self.assertRaises(ValueError):
                check_campaign_binding(rows[0]["path"], rows[0]["metadata"])
            with self.assertRaises(ValueError):
                _campaign_bindings(rows, value, assignment_claims=claims)

    def test_resume_retains_claim_without_start_and_rejects_its_mutation(self):
        import e06_assignments as api
        import e06_continuation as continuation
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            value = campaign()
            write_new(root/"campaign.json", value)
            record = api.claim(root, value, 0, 4)
            unused = api.claim(root, value, 2, 4)
            now = time.time_ns()
            row = {"entry": 0, "attempt": 0, "cpu": 4, "campaign_sha256": sha(encoded(value)),
                   "run": "000-reference-aa", "capture": "COMPLETE", "started_unix_ns": now,
                   "finished_unix_ns": now+1, **api.fields(record)}
            write_new(root/"attempts/000-00.json", row)
            write_new(root/"starts/000-00.json", row)
            write_new(root/row["run"]/"checksums.json", {"schema_version": 1, "files": {}})
            write_new(root/"interrupted.json", {"error": continuation.DISK_STOP, "attempts": [row]})
            write_new(root/"progress.json", {"status": "STOPPED_NOT_ADMITTED", "active": [], "results": [row]})
            # Raw collector has separate coverage; this fixture tests the real
            # administrative journal and filesystem retention.
            with patch.object(parallel, "check_capture"):
                checked = continuation.audit(root, value)
            continuation.begin(root, checked, controller_sha256="controller")
            continuation.verify(root, value)
            self.assertIn("assignments/"+unused["group"]+".json", checked["retained_files"])
            path = root/"assignments"/(unused["group"]+".json")
            path.write_bytes(encoded({**unused, "cpu": 2}))
            with self.assertRaises(ValueError):
                continuation.verify(root, value)


if __name__ == "__main__":
    unittest.main()
