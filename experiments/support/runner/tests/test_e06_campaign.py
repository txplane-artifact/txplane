"""Campaign preflight tests; synthetic plans are not scientific evidence."""
import copy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e06_campaign import sampling_check, execute, archive, preview_sampling
from e06_acceptance import _campaign_bindings
from stage_matrix import IDENTITY
from formal_matrix import frozen
from t6_scan import write_new, sha, encoded, read


class CampaignTests(unittest.TestCase):
    def test_shared_queue_preflight_counts_actual_executable_jobs(self):
        import e06_campaign as campaign
        from test_e06_parallel import request, environment
        from formal_matrix import CONFIG
        from t6_scan import ROOT
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_new(root / "source-files.json", {str(CONFIG.relative_to(ROOT)): sha(CONFIG.read_bytes())})
            write_new(root / "handoff/plan.json", {**self.plan, "schema": "txplane.sensitive.plan.v1"})
            spec = {"schema": "txplane.e06-campaign-spec.v2", "admission_level": "engineering",
                    "entries": [{"build": str(root), "comparison": "probe-count"}],
                    "execution": {**request(), "mode": "parallel-v2", "scheduling": {
                        "policy": "shared-longest-group-first-v1", "history": []}}}
            build = {key: key for key in IDENTITY}
            build.update(source_dirty=True, source_commit="test")
            with patch("stage_experiment.prepare"), patch("t6_build.check_build", return_value=build), \
                 patch("t6_experiment.host_environment", side_effect=lambda cpu=0: environment(cpu)), \
                 patch("t6_experiment.sequence_request", return_value={"steps": [{"role": "measure"}]}):
                result = campaign.inspect(spec)
            self.assertEqual(result["entries"][0]["scheduling_work"]["sequences"], 15)
            self.assertEqual(result["execution"]["entry_cpus"], [None])
            # Better scheduling cannot turn a dirty/incomplete campaign into formal evidence.
            self.assertEqual(result["status"], "BLOCKED_BEFORE_EXECUTION")

    def test_engineering_freezes_existing_deadlines_without_formal_tail_profile(self):
        import e06_campaign as campaign
        from formal_matrix import CONFIG
        from t6_scan import ROOT
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_new(root / "source-files.json", {str(CONFIG.relative_to(ROOT)): sha(CONFIG.read_bytes())})
            write_new(root / "handoff/plan.json", {**self.plan, "schema": "txplane.sensitive.plan.v1"})
            spec = {"schema": "txplane.e06-campaign-spec.v2", "admission_level": "engineering",
                    "entries": [{"build": str(root), "comparison": "reference-aa"}]}
            build = {key: key for key in IDENTITY}
            build.update(source_dirty=True, source_commit="test")
            with patch("stage_experiment.prepare"), patch("t6_build.check_build", return_value=build), \
                 patch("t6_experiment.sequence_request", return_value={"steps": [{"role": "measure"}]}):
                result = campaign.inspect(spec)
                self.assertEqual(result["entries"][0]["execution_budget"]["timing_timeout_seconds"], 600)
                self.assertEqual(result["status"], "BLOCKED_BEFORE_EXECUTION")
                self.assertIn("formal execution requires a clean committed build",
                              [row.get("reason") for row in result["blockers"]])
                spec["admission_level"] = "formal"
                with self.assertRaisesRegex(ValueError, "frozen execution budget"):
                    campaign.inspect(spec)

    def test_run_binding_rejects_reclassified_or_missing_campaign(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            identity = {key: key for key in IDENTITY}
            build, plan = identity, {"cells": [{"id": "a"}]}
            campaign = {"schema": "txplane.e06-campaign.v2", "admission_level": "engineering",
                        "spec": {"schema": "txplane.e06-campaign-spec.v2", "admission_level": "engineering"},
                        "build_identity": identity, "environment": {}, "created_unix_ns": 5,
                        "entries": [{"build_sha256": sha(encoded(build)), "plan_sha256": sha(encoded(plan)),
                                     "comparison": "reference-aa"}]}
            write_new(root / "config/campaign.json", campaign)
            write_new(root / "prepare.json", {"environment": {}})
            write_new(root / "raw/0/attempt.json", {"host_before": {"unix_ns": 10}})
            entry = {"path": root, "build": build,
                     "metadata": {"campaign_sha256": sha(encoded(campaign))},
                     "selection": {"plan": plan, "comparison": "reference-aa"}}
            _campaign_bindings([entry], campaign)
            changed = copy.deepcopy(campaign)
            changed["admission_level"] = changed["spec"]["admission_level"] = "formal"
            with self.assertRaisesRegex(ValueError, "campaign.*binding"):
                _campaign_bindings([entry], changed)
            (root / "config/campaign.json").unlink()
            with self.assertRaisesRegex(ValueError, "campaign.*binding"):
                _campaign_bindings([entry], campaign)

    def test_stage_campaign_copy_is_required_and_matches_metadata(self):
        import stage_experiment as stages
        self.assertTrue(callable(getattr(stages, "check_campaign_binding", None)))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            campaign = {"schema": "txplane.e06-campaign.v2", "admission_level": "engineering",
                        "spec": {"schema": "txplane.e06-campaign-spec.v2", "admission_level": "engineering"}}
            metadata = {"schema": "txplane.stage-run.v2", "campaign_sha256": sha(encoded(campaign))}
            with self.assertRaises(ValueError):
                stages.check_campaign_binding(root, metadata)
            write_new(root / "config/campaign.json", campaign)
            self.assertEqual(stages.check_campaign_binding(root, metadata), campaign)
            for changed in ({**metadata, "campaign_sha256": None}, {"schema": "txplane.stage-run.v2"}):
                with self.assertRaises(ValueError):
                    stages.check_campaign_binding(root, changed)

    def test_sampling_preview_does_not_promote_dirty_build_or_ignore_short_requests(self):
        from formal_matrix import CONFIG
        from t6_scan import ROOT
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build = root / 'build'
            choice = root / 'choice.json'
            write_new(choice, {'schema':'txplane.e06-sampling-selection.v1','cells':['a']})
            write_new(build / 'source-files.json', {str(CONFIG.relative_to(ROOT)):sha(CONFIG.read_bytes())})
            write_new(build / 'handoff/plan.json', {**self.plan, 'schema':'txplane.sensitive.plan.v1'})
            with patch('stage_experiment.prepare'), \
                 patch('t6_build.check_build', return_value={'source_commit':'test','source_dirty':True}), \
                 patch('t6_experiment.sequence_request', return_value={'warmup_transactions':5,'measured_transactions':2000}) as request:
                result = preview_sampling(build, choice, root/'ready.json')
                self.assertEqual(result['status'],'SAMPLING_READY')
                self.assertEqual(result['formal_execution'],'BLOCKED_DIRTY_BUILD')
                self.assertFalse(result['executed'])
                self.assertFalse(result['science_pass'])
                request.return_value = {'steps':[{'role':'measure'}]}
                self.assertEqual(preview_sampling(build,choice,root/'short.json')['status'],'BLOCKED')
                with self.assertRaises(ValueError): preview_sampling(build,choice,choice)
                with self.assertRaises(ValueError): preview_sampling(build,choice,build/'bad.json')

    def test_stage_python_entry_normalizes_relative_build_paths(self):
        from stage_experiment import run
        with patch("stage_experiment.performance_host.exclusive"), \
             patch("stage_experiment.check_build", side_effect=ValueError("preflight-stop")) as check:
            with self.assertRaisesRegex(ValueError, "preflight-stop"):
                run(Path("not-created-build"), Path("not-created-e06-run"), [], "probe-count")
            self.assertTrue(check.call_args.args[0].is_absolute())
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "alias"
            output.symlink_to(Path(directory) / "missing")
            with self.assertRaisesRegex(ValueError, "symlink"):
                run(Path("not-created-build"), output, [], "probe-count")

    def test_cross_workload_binding_rejects_subset_drift_and_old_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            identity = {key: key for key in IDENTITY}
            campaign = {"schema": "txplane.e06-campaign.v1", "build_identity": identity,
                        "environment": {}, "created_unix_ns": 5, "entries": []}
            entries = []
            for index in range(2):
                path = root / str(index)
                (path / "raw/0").mkdir(parents=True)
                write_new(path / "prepare.json", {"environment": {}})
                write_new(path / "raw/0/attempt.json", {"host_before": {"unix_ns": 10}})
                build = {**identity, "workload": index}
                plan = {"cells": [{"id": str(index)}]}
                entries.append({"path": path, "build": build,
                                "selection": {"plan": plan, "comparison": "reference-aa"}})
                campaign["entries"].append({"build_sha256": sha(encoded(build)), "plan_sha256": sha(encoded(plan)),
                                            "comparison": "reference-aa"})
            _campaign_bindings(entries, campaign)
            for changed_entries, changed_campaign in (
                (entries[:1], campaign), (entries + entries[:1], campaign),
                (entries, {**campaign, "created_unix_ns": 11}),
                (entries, {**campaign, "environment": {"changed": True}}),
                (entries, {**campaign, "build_identity": {}}),
                (entries, {**campaign, "entries": campaign["entries"] + campaign["entries"][:1]}),
            ):
                with self.assertRaises(ValueError):
                    _campaign_bindings(changed_entries, changed_campaign)

    def test_archive_requires_complete_campaign_and_calls_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_new(root / "campaign.json", {"entries": [{"comparison": "reference-aa"}, {"comparison": "direct-copy"}]})
            write_new(root / "completed.json", {"runs": ["000-reference-aa", "001-direct-copy"]})
            with patch("e06_acceptance.accept", return_value={"status": "ARCHIVED_NOT_ADMITTED"}) as accept, \
                 patch("e06_acceptance.verify") as verify:
                archive(root, root / "archive")
                self.assertEqual(accept.call_args.kwargs["additional_runs"], [root / "001-direct-copy"])
                verify.assert_called_once_with(root / "archive")
                write_new(root / "interrupted.json", {})
                with self.assertRaisesRegex(ValueError, "interrupted"):
                    archive(root, root / "new-archive")

    def setUp(self):
        self.plan = {"cells": [{"id": "a", "transactions": 2000, "warmup_transactions": 5}],
                     "schedule": [{"cell_id": "a", "seed": 0, "repetition": r} for r in range(7)]}

    def check(self, request):
        return sampling_check(self.plan, {"a": request}, frozen())[0]

    def test_engineering_sampling_keeps_independent_pairs_without_claiming_tails(self):
        import inspect
        self.assertIn("admission_level", inspect.signature(sampling_check).parameters,
                      "engineering campaign still requires formal tail samples")
        requests = {"a": {"steps": [{"role": "measure"}, {"role": "recovery"}]}}
        report = sampling_check(self.plan, requests, frozen(), admission_level="engineering")[0]
        self.assertEqual(report["blockers"], [])
        self.plan["schedule"].pop()
        self.assertIn("insufficient independent sequences",
                      sampling_check(self.plan, requests, frozen(), admission_level="engineering")[0]["blockers"])
        requests["a"]["steps"] = [{"role": "recovery"}]
        self.assertIn("no executable measured transactions",
                      sampling_check(self.plan, requests, frozen(), admission_level="engineering")[0]["blockers"])
        with self.assertRaises(ValueError):
            sampling_check(self.plan, requests, frozen(), admission_level="unknown")

    def test_legacy_campaign_cannot_silently_switch_to_engineering_scope(self):
        import e06_campaign as campaign
        self.assertTrue(callable(getattr(campaign, "admission_level", None)))
        self.assertEqual(campaign.admission_level({"schema": "txplane.e06-campaign-spec.v1"}), "formal")
        with self.assertRaises(ValueError):
            campaign.admission_level({"schema": "txplane.e06-campaign-spec.v1", "admission_level": "engineering"})
        self.assertEqual(campaign.admission_level({"schema": "txplane.e06-campaign-spec.v2",
                         "admission_level": "engineering"}), "engineering")
        with self.assertRaises(ValueError):
            campaign.admission_level({"schema": "txplane.e06-campaign-spec.v2"})

    def test_decorative_sampling_does_not_replace_executable_steps(self):
        report = self.check({"steps": [{"role": "measure"}, {"role": "recovery"}]})
        self.assertIn("insufficient executable warmup", report["blockers"])
        self.assertIn("insufficient executable measured transactions", report["blockers"])
        self.assertIn("recovery tail needs a separate lifecycle sampling plan", report["blockers"])

    def test_capacity_includes_deployment_and_warmup(self):
        self.assertEqual(self.check({"warmup_transactions": 5, "measured_transactions": 2000})["blockers"], [])
        self.assertIn("deployment plus request exceeds chain capacity",
                      self.check({"warmup_transactions": 5, "measured_transactions": 4091})["blockers"])

    def test_independent_identity_and_count(self):
        self.plan["schedule"].pop()
        self.assertIn("insufficient independent sequences",
                      self.check({"warmup_transactions": 5, "measured_transactions": 2000})["blockers"])
        self.plan["schedule"].append(copy.deepcopy(self.plan["schedule"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate formal schedule"):
            self.check({"warmup_transactions": 5, "measured_transactions": 2000})

    def test_blocked_or_changed_campaign_never_launches(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "campaign.json"
            current = {"spec": {}, "status": "BLOCKED_BEFORE_EXECUTION"}
            write_new(path, {**current, "created_unix_ns": 1})
            with patch("e06_campaign.inspect", return_value=current), patch("stage_experiment.run") as runner:
                with self.assertRaisesRegex(ValueError, "campaign blocked"):
                    execute(path, Path(directory) / "out")
                runner.assert_not_called()
            with patch("e06_campaign.inspect", return_value={**current, "status": "READY_NOT_EXECUTED"}):
                with self.assertRaisesRegex(ValueError, "preflight changed"):
                    execute(path, Path(directory) / "out")

    def test_execution_is_aa_first_and_failure_stops_without_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "campaign.json"
            entries = [{"build": str(Path(directory) / "build"), "cells": [], "comparison": c}
                       for c in ("direct-copy", "reference-aa", "ipc-copy")]
            current = {"spec": {}, "entries": entries, "status": "READY_NOT_EXECUTED", "environment": {}}
            write_new(path, {**current, "created_unix_ns": 1})
            with patch("e06_campaign.inspect", return_value=current), \
                 patch("t6_experiment.host_environment", return_value={}), \
                 patch("stage_experiment.run", side_effect=[None, ValueError("capture failed")]) as runner:
                with self.assertRaisesRegex(ValueError, "capture failed"):
                    execute(path, Path(directory) / "out")
            self.assertEqual([call.args[3] for call in runner.call_args_list], ["reference-aa", "direct-copy"])
            self.assertTrue(all(call.kwargs.get("campaign") == read(path) for call in runner.call_args_list))
            self.assertTrue((Path(directory) / "out/interrupted.json").is_file())
            self.assertFalse((Path(directory) / "out/completed.json").exists())


if __name__ == "__main__":
    unittest.main()
