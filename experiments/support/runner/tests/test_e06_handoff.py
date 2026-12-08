"""Legacy handoffs retain the original campaign and use the frozen worker."""
import copy
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_e06_parallel import request, environment
import e06_parallel as parallel
from t6_scan import encoded, read, sha, write_new


def fixture(root, *, controller=0):
    entries = [{"build_sha256": "build", "plan_sha256": plan, "comparison": comparison}
               for comparison in ("reference-aa", "probe-count") for plan in ("a", "b", "c")]
    spec = {"schema": "txplane.e06-campaign-spec.v2", "execution": request(controller=controller)}
    campaign = {"schema": "txplane.e06-campaign.v2", "spec": spec, "created_unix_ns": 1,
                "entries": entries, "execution": parallel.execution_config(
                    spec["execution"], entries, [environment(2), environment(4)])}
    write_new(root/"campaign.json", campaign)
    rows = []
    for i in (0, 1, 3, 4):
        row = {"entry": i, "attempt": 0, "cpu": campaign["execution"]["entry_cpus"][i],
               "campaign_sha256": sha(encoded(campaign)), "capture": "COMPLETE",
               "run": str(parallel.destination(root, i, entries[i], 0).relative_to(root)),
               "started_unix_ns": 2, "finished_unix_ns": 3}
        rows.append(row)
        write_new(root/"starts"/f"{i:03}-00.json", row)
        write_new(root/"attempts"/f"{i:03}-00.json", row)
    write_new(root/"progress.json", {"status": "STOPPED_NOT_ADMITTED", "active": [],
                                    "results": rows, "updated_unix_ns": time.time_ns()})
    from e06_continuation import DISK_STOP
    write_new(root/"interrupted.json", {"error": DISK_STOP, "attempts": rows})
    return campaign


class HandoffTests(unittest.TestCase):
    def test_validated_request_is_not_reread_after_preflight(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"request.json"
            data = encoded({"authorization":"approved"})
            path.write_bytes(data)
            request = api.read_request(path, sha(data))
            path.write_bytes(encoded({"authorization":"changed"}))
            self.assertEqual(request, {"authorization":"approved"})
            with self.assertRaises(ValueError):
                api.read_request(path, sha(data))

    def test_request_publication_is_idempotent_and_started_candidates_are_skipped(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); campaign = fixture(root)
            request = {"schema":"txplane.e06-unstarted-group-request.v1", "parent_sha256":sha(encoded(campaign)),
                       "candidates":[{"entry":2, "entries":[2,5], "group":api.identity(campaign["entries"][2]),
                                      "from_cpu":2, "to_cpu":4}],
                       "authorization":"approved", "science_pass":False}
            original = (root/"campaign.json").read_bytes()
            first = api.apply_request(root, campaign, request)
            self.assertEqual(first["status"], "APPLIED")
            self.assertEqual(api.apply_request(root, campaign, request), first)
            self.assertEqual((root/"campaign.json").read_bytes(), original)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); campaign = fixture(root)
            request["parent_sha256"] = sha(encoded(campaign))
            write_new(root/"starts/002-00.json", {"entry":2, "attempt":0, "cpu":2, "started_unix_ns":time.time_ns()})
            self.assertIsNone(api.select_request(root, campaign, request))
            self.assertEqual(api.apply_request(root, campaign, request)["status"], "SKIPPED_NO_ELIGIBLE_GROUP")
            self.assertFalse((root/"handoffs").exists())

    def test_archive_renderer_supports_frozen_and_compact_report_interfaces(self):
        from e06_acceptance import _render_run_report
        seen = []
        def old(path): seen.append((path, None))
        def new(path, *, compact=False): seen.append((path, compact))
        for fn in (old, new):
            with patch("stage_experiment.report", fn):
                _render_run_report(Path("capture"))
        self.assertEqual(seen, [(Path("capture"), None), (Path("capture"), True)])

    def api(self):
        self.assertIsNotNone(importlib.util.find_spec("e06_handoff"),
                             "legacy campaign has no auditable whole-group handoff")
        import e06_handoff
        return e06_handoff

    def test_untouched_group_moves_without_changing_parent_or_frozen_worker_policy(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); campaign = fixture(root)
            original = (root/"campaign.json").read_bytes()
            record = api.prepare(root, campaign, 2, 4, authorization="user approved whole untouched groups")
            self.assertEqual(record["entries"], [2, 5])
            self.assertEqual((root/"campaign.json").read_bytes(), original)
            for i in range(6):
                actual = api.resolve(root, campaign, i)
                parallel.validate(actual)
                self.assertEqual(actual["entries"], campaign["entries"])
                self.assertEqual(actual["execution"]["entry_cpus"][i], 4 if i in (2, 5) else
                                 campaign["execution"]["entry_cpus"][i])
            self.assertEqual(read(api.campaign_path(root, campaign, 2)), api.resolve(root, campaign, 2))
            self.assertEqual(api.resolve(root, campaign, 0), campaign)
            self.assertEqual(api.prepare(root, campaign, 5, 4, authorization=record["authorization"]), record)

    def test_started_group_active_workers_and_busy_destination_are_rejected(self):
        api = self.api()
        for case in ("started", "active", "busy", "unknown_cpu"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp); campaign = fixture(root)
                if case == "active":
                    progress = read(root/"progress.json"); progress["active"] = [{"entry": 0}]
                    (root/"progress.json").write_bytes(encoded(progress))
                if case == "busy":
                    for folder in ("starts", "attempts"):
                        (root/folder/"004-00.json").unlink()
                    progress = read(root/"progress.json")
                    progress["results"] = [r for r in progress["results"] if r["entry"] != 4]
                    (root/"progress.json").write_bytes(encoded(progress))
                with self.assertRaises(ValueError):
                    api.prepare(root, campaign, 0 if case == "started" else 2,
                                99 if case == "unknown_cpu" else 4, authorization="approved")
                self.assertFalse((root/"handoffs").exists())

    def test_replay_rejects_changed_scope_source_or_measurement_before_handoff(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); campaign = fixture(root)
            record = api.prepare(root, campaign, 2, 4, authorization="approved")
            child = api.resolve(root, campaign, 2)
            row = {"entry": 2, "attempt": 0, "cpu": 4,
                   "campaign_sha256": sha(encoded(child)), "started_unix_ns": time.time_ns()}
            api.check_attempt(root, campaign, row)
            for key, value in (("cpu", 2), ("campaign_sha256", sha(encoded(campaign))),
                               ("started_unix_ns", record["created_unix_ns"]-1)):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    api.check_attempt(root, campaign, {**row, key: value})
            path = api.campaign_path(root, campaign, 2)
            bad = copy.deepcopy(child); bad["entries"][2]["comparison"] = "cold-rebuild"
            path.write_bytes(encoded(bad))
            with self.assertRaises(ValueError):
                api.load(root, campaign)

    def test_historical_evidence_is_retained_and_cannot_be_relabelled(self):
        api = self.api()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); campaign = fixture(root)
            api.prepare(root, campaign, 2, 4, authorization="approved")
            snap = api.snapshot(root, campaign)
            api.verify_snapshot(root, campaign, snap)
            with self.assertRaises(ValueError):
                api.verify_snapshot(root, campaign, {}, before_ns=time.time_ns())
            path = root/"attempts/000-00.json"
            row = read(path); row["cpu"] = 4; path.write_bytes(encoded(row))
            with self.assertRaises(ValueError):
                api.load(root, campaign)

    def test_continuation_dispatches_delegated_group_using_legacy_worker_campaign(self):
        api = self.api()
        import e06_continuation
        import performance_host
        if not {2, 4, 8} <= os.sched_getaffinity(0):
            self.skipTest("requires isolated test CPUs 2,4,8")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); campaign = fixture(root, controller=8)
            rows = read(root/"progress.json")["results"]
            for row in rows:
                write_new(root/row["run"]/"checksums.json", {"schema_version": 1, "files": {}})
            record = api.prepare(root, campaign, 2, 4, authorization="approved")
            worker = root/"worker.py"
            worker.write_text(f"""import argparse,os,sys,time
from pathlib import Path
sys.path.insert(0,{str(Path(parallel.__file__).parent)!r})
import e06_parallel as parallel
from t6_scan import read,write_new,sha,encoded
p=argparse.ArgumentParser();p.add_argument('--worker',action='store_true')
for k in ('campaign','output','index','attempt'):p.add_argument('--'+k)
p.add_argument('--lease',nargs=2,type=int)
a=p.parse_args();root=Path(a.output);i=int(a.index);attempt=int(a.attempt)
c=read(Path(a.campaign));policy=parallel.validate(c)
assert policy['mode']=='parallel-v1' and c!=read(root/'campaign.json')
cpu=policy['entry_cpus'][i];assert cpu==4 and os.sched_getaffinity(0)=={{4}}
row={{'entry':i,'attempt':attempt,'cpu':cpu,'capture':'COMPLETE',
     'campaign_sha256':sha(encoded(c)),
     'run':str(parallel.destination(root,i,c['entries'][i],attempt).relative_to(root)),
     'started_unix_ns':time.time_ns()}}
time.sleep(.01);row['finished_unix_ns']=time.time_ns()
write_new(root/'attempts'/f'{{i:03}}-{{attempt:02}}.json',row)
""")
            with patch.object(performance_host, "lock_paths", return_value=(root/"lock1", root/"lock2")), \
                    patch.object(parallel, "check_capture"):
                parallel.execute(campaign, root, resume=True, worker_script=worker)
            self.assertEqual(parallel.check_collection(root, campaign), [0]*6)
            self.assertEqual(read(root/"completed.json")["handoffs"], {record["group"]: sha(encoded(record))})
            for i in (2, 5):
                row = read(root/"attempts"/f"{i:03}-00.json")
                self.assertEqual(row["cpu"], 4)
                self.assertEqual(row["campaign_sha256"], record["child_sha256"])
            e06_continuation.verify(root, campaign)
            self.assertEqual(read(root/"campaign.json"), campaign)

    def test_archive_binds_each_run_to_its_original_or_delegated_campaign(self):
        api = self.api()
        from e06_acceptance import _campaign_bindings, copy_continuation_history
        from stage_matrix import IDENTITY
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); campaign = fixture(root)
            build = {k: k for k in IDENTITY}
            plans = [{"cells": [{"id": p}]} for p in ("a", "b", "c")]
            campaign["build_identity"] = build
            campaign["spec"]["admission_level"] = campaign["admission_level"] = "formal"
            for i, entry in enumerate(campaign["entries"]):
                entry["build_sha256"] = sha(encoded(build))
                entry["plan_sha256"] = sha(encoded(plans[i % 3]))
            (root/"campaign.json").write_bytes(encoded(campaign))
            progress = read(root/"progress.json")
            for row in progress["results"]:
                row["campaign_sha256"] = sha(encoded(campaign))
                for folder in ("starts", "attempts"):
                    (root/folder/f"{row['entry']:03}-00.json").write_bytes(encoded(row))
            (root/"progress.json").write_bytes(encoded(progress))
            stop = read(root/"interrupted.json"); stop["attempts"] = progress["results"]
            (root/"interrupted.json").write_bytes(encoded(stop))
            api.prepare(root, campaign, 2, 4, authorization="approved")
            records = api.load(root, campaign); runs = []
            for i, entry in enumerate(campaign["entries"]):
                actual = api.resolve(root, campaign, i, records)
                cpu = actual["execution"]["entry_cpus"][i]
                path = root/f"source-{i}"
                metadata = {"campaign_sha256": sha(encoded(actual)),
                            "campaign_execution": {"entry": i, "attempt": 0, "cpu": cpu}}
                selection = {"plan": plans[i % 3], "comparison": entry["comparison"]}
                write_new(path/"config/campaign.json", actual)
                write_new(path/"prepare.json", {"environment": environment(cpu)})
                write_new(path/"raw/0000/attempt.json", {"host_before": {"unix_ns": time.time_ns()}})
                runs.append({"path": path, "build": build, "selection": selection, "metadata": metadata})
            with self.assertRaises(ValueError):
                _campaign_bindings(runs, campaign)
            _campaign_bindings(runs, campaign, handoff_records=records)
            copy_continuation_history(root, root/"archive")
            self.assertEqual(api.load(root/"archive", campaign), records)
            bad = copy.deepcopy(records)
            next(iter(bad.values()))["to_cpu"] = 2
            with self.assertRaises(ValueError):
                _campaign_bindings(runs, campaign, handoff_records=bad)

    def test_interrupted_delegated_capture_keeps_derived_campaign_and_owner(self):
        api = self.api()
        import e06_recovery as recovery
        import e06_continuation as continuation
        import main
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); campaign = fixture(root)
            api.prepare(root, campaign, 2, 4, authorization="approved")
            for row in read(root/"progress.json")["results"]:
                write_new(root/row["run"]/"checksums.json", {"schema_version": 1, "files": {}})
            with patch.object(parallel, "check_capture"):
                audit = continuation.audit(root, campaign)
            token = continuation.begin(root, audit, controller_sha256="controller")
            child = api.resolve(root, campaign, 2)
            path = parallel.destination(root, 2, campaign["entries"][2], 0)
            binding = {"entry": 2, "attempt": 0, "cpu": 4}
            write_new(path/"run.json", {"campaign_sha256": sha(encoded(child)), "campaign_execution": binding})
            write_new(path/"config/selection.json", {"jobs": [{}, {}, {}]})
            write_new(path/"raw/0000/attempt.json", {"index": 0, "returncode": 0, "outcome": "finished"})
            main.seal(path)
            write_new(path/"raw/0001/request.json", {"in_flight": True})
            write_new(root/"starts/002-00.json", {**binding, "started_unix_ns": time.time_ns(), "pid": 123})
            progress = read(root/"progress.json")
            progress["updated_unix_ns"] = time.time_ns()
            (root/"progress.json").write_bytes(encoded(progress))
            continuation.stop(root, token, {"error": recovery.WINDOW_STOPS[0], "attempts": progress["results"]})
            window = {"schema": recovery.WINDOW_SCHEMA, "campaign_sha256": sha(encoded(campaign)),
                      "starts_unix_ns": time.time_ns()-10**9,
                      "deadline_unix_ns": campaign["execution"]["deadline_unix_ns"]+10**12,
                      "cpus": [2, 4], "exclusive_smt": True, "authorization": "approved", "science_pass": False}
            with patch("stage_experiment.check_campaign_binding"):
                record = recovery.prepare(root, campaign, window)
                row = read(root/"attempts/002-00.json")
                parallel.check_capture(path, row)
                self.assertEqual(recovery.verify_recovery(root, campaign, root/"continuations/001-stop.json"), record)
            self.assertEqual(row["campaign_sha256"], sha(encoded(child)))
            self.assertEqual(row["cpu"], 4)
            self.assertIn("handoff_snapshot", record)

    def test_replay_cannot_hide_busy_destination_or_old_starts(self):
        api = self.api()
        for tamper_stop in (False, True):
            with self.subTest(tamper_stop=tamper_stop), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp); campaign = fixture(root)
                record = api.prepare(root, campaign, 2, 4, authorization="approved")
                folder = root/"handoffs"/record["group"]
                before = read(folder/"before.json")
                before["results"] = [r for r in before["results"] if r["entry"] != 4]
                (folder/"before.json").write_bytes(encoded(before))
                record["before_sha256"] = sha(encoded(before))
                for name in ("starts/004-00.json", "attempts/004-00.json"):
                    record["retained_files"].pop(name)
                if tamper_stop:
                    stop = read(root/"interrupted.json"); stop["attempts"] = before["results"]
                    (root/"interrupted.json").write_bytes(encoded(stop))
                    from storage import sha as file_sha
                    record["retained_files"]["interrupted.json"] = file_sha(root/"interrupted.json")
                    # Even a self-consistent forged subset cannot conceal a busy lane.
                    (root/"starts/004-00.json").unlink()
                (folder/"handoff.json").write_bytes(encoded(record))
                with self.assertRaises(ValueError):
                    api.load(root, campaign)


if __name__ == "__main__":
    unittest.main()
