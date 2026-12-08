"""Work-aware dispatch must not confuse a unit count with elapsed work."""
import copy
import importlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_e06_parallel import request, environment
from t6_scan import sha, encoded
import e06_assignments as assignments
import e06_parallel as parallel


POLICY = "shared-longest-group-first-v1"


def campaign(history=()):
    # Two comparisons per group. The last group contains 16 times as many
    # paired sequences, despite having exactly the same number of units.
    entries = [
        {"build_sha256": sha(b"build"), "plan_sha256": sha(plan.encode()),
         "comparison": comparison,
         "scheduling_work": {"sequences": count, "jobs_sha256": sha(plan.encode())}}
        for comparison in ("probe-count", "reference-aa")
        for plan, count in (("short-a", 15), ("short-b", 15), ("long", 224))
    ]
    spec = {"schema": "txplane.e06-campaign-spec.v2", "execution": {
        **request(), "mode": "parallel-v2",
        "scheduling": {"policy": POLICY, "history": list(history)}}}
    return {"schema": "txplane.e06-campaign.v2", "spec": spec, "entries": entries,
            "created_unix_ns": 1, "execution": parallel.execution_config(
                spec["execution"], entries, [environment(2), environment(4)])}


class WorkQueueTests(unittest.TestCase):
    def value(self, history=()):
        try:
            return campaign(history)
        except ValueError as error:
            self.fail(f"new scheduler cannot freeze a shared work queue: {error}")

    def api(self):
        spec = importlib.util.find_spec("e06_work_queue")
        self.assertIsNotNone(spec, "missing sequence-aware scheduling model")
        return importlib.import_module("e06_work_queue")

    def test_actual_jobs_include_both_arms_and_diagnostic_sequence(self):
        api = self.api()
        plan = {"schema": "txplane.sensitive.plan.v1", "cells": [{"id": "one"}],
                "schedule": [{"cell_id": "one", "seed": 0, "repetition": i} for i in range(7)]}
        self.assertEqual(api.work(plan, "probe-trace")["sequences"], 15)
        t6 = {**plan, "schema": "txplane.t6-scan.plan.v1"}
        # T6 has no separate diagnostic job.
        self.assertEqual(api.work(t6, "probe-trace")["sequences"], 14)

    def test_long_group_is_offered_first_without_prebinding_any_cpu(self):
        value = self.value()
        self.assertEqual(value["execution"]["entry_cpus"], [None] * 6)
        queues = assignments.queues(value, {})
        self.assertEqual(queues, {2: [], 4: [], "unassigned": [5, 2, 3, 0, 4, 1]})
        preview, moves = assignments.offers(value, queues, {}, {}, {})
        self.assertEqual({c: list(q) for c, q in preview.items()}, {2: [5, 2], 4: [3, 0]})
        self.assertEqual(moves, {2: ("unassigned", [5, 2]), 4: ("unassigned", [3, 0])})
        self.assertEqual(queues["unassigned"], [5, 2, 3, 0, 4, 1],
                         "a budget preview must not consume or bind unstarted work")
        self.assertEqual(value["execution"]["scheduling"]["weight_basis"], "sequences")
        self.assertIsNone(value["execution"]["scheduling"]["entries"][0]["estimated_ns"])

    def test_history_changes_priority_only_when_exact_work_identity_matches(self):
        history = [
            {"build_sha256": sha(b"build"), "plan_sha256": sha(b"short-a"),
             "comparison": c, "sequences": 15, "elapsed_ns": 900_000_000_000,
             "evidence_sha256": sha(c.encode())}
            for c in ("probe-count", "reference-aa")]
        history += [
            {"build_sha256": sha(b"build"), "plan_sha256": sha(b"long"),
             "comparison": c, "sequences": 224, "elapsed_ns": 100_000_000_000,
             "evidence_sha256": sha(("long-" + c).encode())}
            for c in ("probe-count", "reference-aa")]
        value = self.value(history)
        preview, _ = assignments.offers(value, assignments.queues(value, {}), {}, {}, {})
        self.assertEqual(list(preview[2]), [3, 0], "few slow sequences should outrank many fast ones")
        costs = value["execution"]["scheduling"]
        self.assertEqual(costs["weight_basis"], "estimated-nanoseconds")
        self.assertEqual(costs["entries"][0]["estimated_ns"], 900_000_000_000)
        changed = copy.deepcopy(history)
        for row in changed:
            row["build_sha256"] = sha(b"other-build")
        no_match = self.value(changed)
        self.assertEqual(no_match["execution"]["scheduling"]["weight_basis"], "sequences")
        self.assertEqual(assignments.queues(no_match, {})["unassigned"][:2], [5, 2])

    def test_published_owner_is_binding_across_resume_and_retry(self):
        value = self.value()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = assignments.claim(root, value, 5, 4)
            queues = assignments.queues(value, assignments.load(root, value))
            self.assertEqual(queues[4], [5, 2])
            self.assertEqual(queues[2], [])
            self.assertEqual(queues["unassigned"], [3, 0, 4, 1])
            preview, _ = assignments.offers(value, queues, {record["group"]: record},
                                            {4: {"entry": 5}}, {})
            self.assertEqual(list(preview[2]), [3, 0])
            self.assertEqual(assignments.cpu(value, 2, record), 4)
            with self.assertRaisesRegex(ValueError, "owner"):
                assignments.claim(root, value, 2, 2)
            preview, _ = assignments.offers(value, queues, {record["group"]: record},
                                            {}, {2: (0, 1, 100)})
            self.assertEqual(list(preview[2]), [])

    def test_offline_replay_rejects_changed_work_priorities_and_legacy_opt_in(self):
        value = self.value()
        parallel.validate(value)
        changed = copy.deepcopy(value)
        changed["execution"]["scheduling"]["entries"][2]["weight"] = 1
        with self.assertRaises(ValueError):
            parallel.validate(changed)
        changed = copy.deepcopy(value)
        changed["entries"][2]["scheduling_work"]["sequences"] = 1
        with self.assertRaises(ValueError):
            parallel.validate(changed)
        changed = copy.deepcopy(value["spec"]["execution"])
        changed["mode"] = "parallel-v1"
        with self.assertRaises(ValueError):
            parallel.execution_config(changed, value["entries"], [environment(2), environment(4)])

    def test_work_record_cannot_disagree_with_frozen_executable_jobs(self):
        api = self.api()
        plan = {"schema": "txplane.t6-scan.plan.v1", "cells": [{"id": "one"}],
                "schedule": [{"cell_id": "one", "seed": 0, "repetition": 0}]}
        value = self.value()
        with self.assertRaisesRegex(ValueError, "executable sequences"):
            api.check_work(value, 0, plan)
        value["entries"][0]["scheduling_work"] = api.work(plan, "probe-count")
        api.check_work(value, 0, plan)
        plan["schedule"][0]["seed"] = 9
        with self.assertRaisesRegex(ValueError, "executable sequences"):
            api.check_work(value, 0, plan)

    def test_history_uses_all_matching_observations_and_rejects_bad_values(self):
        history = [
            {"build_sha256": sha(b"build"), "plan_sha256": sha(b"short-a"),
             "comparison": "probe-count", "sequences": 15, "elapsed_ns": duration,
             "evidence_sha256": sha(str(i).encode())}
            for i, duration in enumerate((1_000, 100_000, 100_000))]
        costs = self.value(history)["execution"]["scheduling"]["entries"]
        self.assertEqual(costs[0]["estimated_ns"], 100_000)
        self.assertEqual(costs[2]["estimated_ns"], 1_493_333)
        for key, bad in (("elapsed_ns", 0), ("elapsed_ns", float("nan")), ("sequences", True),
                         ("evidence_sha256", "not-a-sha256")):
            with self.subTest(key=key, value=bad), self.assertRaises(ValueError):
                campaign([{**history[0], key: bad}])
        with self.assertRaises(ValueError):
            campaign([history[0], history[0]])

    def test_two_offers_after_budget_refusal_remain_distinct_and_unclaimed(self):
        value = self.value()
        queues = assignments.queues(value, {})
        preview, moves = assignments.offers(value, queues, {}, {}, {})
        # CPU 2's long group was refused; CPU 4 accepted the short group.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            claim = assignments.claim(root, value, 3, 4)
            donor, moved = moves[4]
            queues[donor] = [i for i in queues[donor] if i not in moved]
            queues[4] = moved[1:]
            self.assertEqual(len(assignments.load(root, value)), 1)
            preview, moves = assignments.offers(value, queues, {claim["group"]: claim},
                                                {4: {"entry": 3}}, {})
            self.assertEqual(list(preview[2]), [5, 2])
            self.assertEqual(queues["unassigned"], [5, 2, 4, 1])
            self.assertNotEqual(assignments.group(value["entries"][5]), claim["group"])


class PoolDispatchTests(unittest.TestCase):
    def test_last_unstarted_group_can_use_second_cpu_when_first_cpu_budget_refuses(self):
        import performance_host
        from t6_experiment import host_environment
        from t6_scan import read, write_new
        cores, available = set(), []
        for cpu in sorted(os.sched_getaffinity(0)):
            topology = performance_host.topology(cpu)
            key = (topology["cpu_package_id"], topology["cpu_core_id"])
            if key not in cores:
                cores.add(key)
                available.append(cpu)
        if len(available) < 3:
            self.skipTest("requires separate test workers and controller")
        first, second, controller = available[:3]
        value = campaign()
        value["entries"] = [value["entries"][0], value["entries"][3]]
        value["spec"]["execution"].update(cpus=[first, second], controller_cpu=controller)
        value["execution"] = parallel.execution_config(value["spec"]["execution"], value["entries"],
                                                       [host_environment(first), host_environment(second)])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_new(root / "campaign.json", value)
            worker = root / "worker.py"
            worker.write_text(f"""import argparse,sys,time,os
from pathlib import Path
sys.path.insert(0,{str(Path(parallel.__file__).parent)!r})
import e06_assignments as assignments, e06_parallel as parallel, performance_host
from t6_scan import read,write_new,sha,encoded
p=argparse.ArgumentParser()
p.add_argument('--worker',action='store_true')
for k in ('campaign','output','index','attempt'): p.add_argument('--'+k)
p.add_argument('--lease',nargs=2,type=int)
args=p.parse_args();out=Path(args.output);i=int(args.index);a=int(args.attempt)
c=read(Path(args.campaign));claim=assignments.for_entry(out,c,i);cpu=claim['cpu']
assert os.sched_getaffinity(0)=={{cpu}}
performance_host.lock_paths=lambda:(out/'lock1',out/'lock2')
with performance_host.exclusive(lease=args.lease),performance_host.lane(cpu):
 started=time.time_ns()
 time.sleep(.02)
 write_new(out/'attempts'/f'{{i:03}}-{{a:02}}.json',
  {{'entry':i,'attempt':a,'cpu':cpu,'campaign_sha256':sha(encoded(c)),
   'started_unix_ns':started,'finished_unix_ns':time.time_ns(),'capture':'COMPLETE',
   'run':str(parallel.destination(out,i,c['entries'][i],a).relative_to(out)),
   **assignments.fields(claim)}})
""")
            class Budget:
                calls = 0
                def assess(self, *args, **kwargs):
                    return False
                def permit_start(self, index, cpu, active, **kwargs):
                    self.calls += 1
                    if self.calls > 30:
                        raise AssertionError("last group starved behind a permanently budget-blocked CPU")
                    return cpu != first
            with patch.object(performance_host, "lock_paths", return_value=(root/"lock1", root/"lock2")):
                parallel.execute(value, root, worker_script=worker, maintenance=Budget())
            rows = read(root / "completed.json")["attempts"]
            self.assertEqual([r["entry"] for r in rows], [1, 0])
            self.assertEqual([r["cpu"] for r in rows], [second, second])
            self.assertEqual([r["cpu"] for r in assignments.load(root, value).values()], [second])


if __name__ == "__main__":
    unittest.main()
