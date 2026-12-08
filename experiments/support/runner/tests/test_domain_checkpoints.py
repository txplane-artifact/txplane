"""Paper checkpoint protocol tests; synthetic fixtures confer no experiment credit."""
from contextlib import ExitStack, nullcontext, redirect_stdout
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import domain_experiment as experiment
import domain_workloads as workload
from domain_statistics import freeze_policy
import test_domain_experiment as fixture


class DomainCheckpointTests(unittest.TestCase):
    # Reuse only the small evidence fixture, without rediscovering its test cases.
    setUp = fixture.DomainExperimentTests.setUp
    pilot = fixture.DomainExperimentTests.pilot
    resource_rows = fixture.DomainExperimentTests.resource_rows
    warmup_rows = fixture.DomainExperimentTests.warmup_rows

    def prepare_paper(self, checkpoints=None, sampling_revision=1):
        pilot, proof = self.pilot()
        with patch.object(experiment, "collect", return_value=proof), \
             patch.object(experiment, "probe_capabilities", return_value={}):
            experiment.prepare(self.bundle, self.run, "paper", pilot=pilot, checkpoints=checkpoints, sampling_revision=sampling_revision)
        return experiment.context(self.run)

    def reseal(self, name, key, value):
        fixture.dump(self.run / "config" / name, value)
        meta = experiment.read(self.run / "run.json")
        meta[key] = workload.sha(self.run / "config" / name)
        fixture.dump(self.run / "run.json", meta)

    def test_checkpoint_argument_rejects_invalid_or_nonpaper_extensions(self):
        self.assertEqual(experiment.paper_checkpoints(None, "quick"), [20])
        self.assertEqual(experiment.paper_checkpoints("20,40", "paper"), [20, 40])
        self.assertEqual(experiment.paper_checkpoints((20, 40), "paper"), [20, 40])
        for value in ([], [40], [20, 20], [20, 10], [20, True], [20, 40.0], "", "20,", "20,40.0"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                experiment.paper_checkpoints(value, "paper")
        for profile in ("quick", "debug", "perf"):
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                experiment.paper_checkpoints("20,40", profile)

    def test_new_paper_freezes_maximum_schedule_budget_and_complete_prefix(self):
        meta, _, selected, timeline = self.prepare_paper("20,40")
        self.assertEqual(meta["checkpoint_protocol"], experiment.CHECKPOINT_SCHEMA)
        self.assertEqual(selected["blocks"], 40)
        initial = dict(selected, blocks=20)
        prefix = experiment.schedule(initial)
        self.assertEqual(timeline[:len(prefix)], prefix)
        policy = experiment.read(self.run / "config/policy.json")
        self.assertEqual(policy["block_checkpoints"], [20, 40])
        canonical = {case["id"] for case in workload.canonical_performance_cases(selected)}
        self.assertEqual(len(canonical), 98)
        self.assertEqual(set(policy["cells"]), canonical)
        self.assertEqual({(item["case_id"], item["block"]) for item in timeline if item["phase"] == "performance"},
                         {(case, block) for case in canonical for block in range(40)})
        calibrations = {(item["case_id"], item["probe"]) for item in prefix if item["phase"] == "calibration"}
        self.assertEqual({(item["case_id"], item["probe"], item["block"]) for item in timeline if item["phase"] == "calibration"},
                         {(case, probe, block) for case, probe in calibrations for block in range(40)})
        budget = experiment.read(self.run / "config/paper-budget.json")
        self.assertTrue(budget["admitted"])
        self.assertEqual(budget["sequences"], len(timeline))
        cells = {case["id"]: case for case in selected["cases"]}
        self.assertEqual(budget["transactions"], sum(experiment.transaction_count(cells[item["case_id"]], item) for item in timeline))
        self.assertEqual(experiment.read(self.run / "config/execution.json"), self.topology)
        self.assertEqual(list((self.run / "raw").iterdir()), [])

    def test_default_paper_retains_legacy_twenty_block_schema(self):
        meta, _, selected, timeline = self.prepare_paper()
        self.assertNotIn("checkpoint_protocol", meta)
        self.assertEqual(selected["blocks"], 20)
        self.assertEqual(len(timeline), 2999)
        self.assertEqual(experiment.read(self.run / "config/policy.json")["block_checkpoints"], [20])

    def test_revision_two_freezes_fifty_samples_and_forbids_extension(self):
        meta,_,selected,timeline=self.prepare_paper(sampling_revision=2)
        policy=experiment.read(self.run/'config/policy.json')
        self.assertEqual(selected['sampling_revision'],2)
        self.assertEqual((selected['blocks'],selected['measured_transactions']),(20,50))
        self.assertEqual(policy['schema'],'txplane.domain-statistics-policy.v2')
        self.assertEqual(policy['block_checkpoints'],[20])
        self.assertEqual(len(workload.canonical_performance_cases(selected)),98)
        self.assertEqual({j['samples'] for j in timeline if j['phase']=='performance'},{50})
        with self.assertRaisesRegex(ValueError,'without extension'):
            experiment.prepare(self.bundle,self.run.parent/'forbidden-extension','paper',checkpoints=[20,40])

    def test_quick_keeps_legacy_schema_and_schedule(self):
        with patch.object(experiment, "probe_capabilities", return_value={}):
            experiment.prepare(self.bundle, self.run, "quick", sampling_revision=1)
        meta, _, selected, timeline = experiment.context(self.run)
        self.assertNotIn("checkpoint_protocol", meta)
        self.assertEqual(selected, workload.plan("quick",sampling_revision=1))
        self.assertEqual(len(timeline), 453)
        self.assertFalse((self.run / "config/policy.json").exists())

    def test_current_paper_freezes_p95_and_matches_preview(self):
        _, _, selected, timeline = self.prepare_paper(sampling_revision=workload.CURRENT_SAMPLING_REVISION)
        preview, checkpoints = experiment.run_plan("paper")
        self.assertEqual(selected, preview | {"warmup_transactions": selected["warmup_transactions"]})
        self.assertEqual(checkpoints, [20])
        self.assertEqual(selected["reported_quantiles"], ["p50","p95"])
        self.assertEqual({item["samples"] for item in timeline if item["phase"] == "performance"}, {50})
        policy = experiment.read(self.run / "config/policy.json")
        self.assertEqual(set(policy["minimum_observations"]), {"p50","p95"})
        self.assertEqual(experiment.run_plan("paper",paper_samples=100)[0]["measured_transactions"], 100)
        for opts in ({"checkpoints": "20,40"}, {"cells": [selected["cases"][0]["id"]]}, {"paper_samples": 500}):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                experiment.run_plan("paper", **opts)

    def test_resealed_policy_cannot_drop_cells_or_change_maximum_budget(self):
        self.prepare_paper([20, 40])
        original = experiment.read(self.run / "config/policy.json")
        for changed in (dict(cells=original["cells"][:-1]), dict(extension_blocks=[60]),
                        dict(relative_ci_limits={"p50": 1, "p95": 1, "p99": 1})):
            with self.subTest(changed=changed):
                arguments = dict(pilot_id=original["pilot_id"], pilot_sha256=original["pilot_sha256"],
                    cells=original["cells"], warmup_transactions=original["warmup_transactions"], extension_blocks=[40])
                arguments.update(changed)
                self.reseal("policy.json", "policy_sha256", freeze_policy(**arguments,revision=1))
                with self.assertRaises(ValueError):
                    experiment.context(self.run)

    def test_legacy_paper_cannot_gain_extensions_by_resealing_policy(self):
        self.prepare_paper()
        original = experiment.read(self.run / "config/policy.json")
        policy = freeze_policy(original["pilot_id"], original["pilot_sha256"], original["cells"],
                               original["warmup_transactions"], revision=1,extension_blocks=[40])
        self.reseal("policy.json", "policy_sha256", policy)
        with self.assertRaisesRegex(ValueError, "fixed statistical requirements"):
            experiment.context(self.run)

    def sampling(self, diagnostic=(), invalid=(), probe_valid=True, checkpoints=(20, 40)):
        """Run the real scheduler/replayer; replace VM and expensive estimators only."""
        selected = workload.plan("paper",sampling_revision=1)
        selected["cases"] = [next(case for case in selected["cases"] if case["factor"] == "deployment"
                                 and case["temperature"] == "cold" and case["variant"] == variant)
                             for variant in ("separate", "group")]
        self.assertEqual(len(selected["cases"]), 2)
        selected["performance_aliases"] = workload.sampling_aliases(selected)
        selected["blocks"] = checkpoints[-1]
        timeline = experiment.schedule(selected)
        policy = freeze_policy("fixture-pilot", "a" * 64, [case["id"] for case in selected["cases"]],
                               selected["warmup_transactions"], revision=1, extension_blocks=checkpoints[1:])
        meta = dict(profile="paper", run_id=self.run.name, build_origin=str(self.bundle.resolve()),
                    build_sha256=workload.sha(self.bundle / "build.json"), driver_sha256=workload.sha(self.bundle / "driver"),
                    full_matrix=True, budget_sha256="b" * 64,
                    **({"checkpoint_protocol": experiment.CHECKPOINT_SCHEMA} if len(checkpoints) > 1 else {}))
        for directory in ("raw", "config", "derived", "checkpoints"):
            (self.run / directory).mkdir(parents=True, exist_ok=True)
        fixture.dump(self.run / "config/policy.json", policy)
        fixture.dump(self.run / "config/paper-budget.json", {"required_free_bytes": 0})
        fixture.dump(self.run / "config/optimization-pilot.json", {"comparisons": []})
        fixture.dump(self.run / "config/warmup-pilot.json", {"warnings": []})
        fixture.dump(self.run / "config/execution.json", self.topology)
        fixture.dump(self.run / "config/schedule.json", timeline)
        fixture.dump(self.run / "run.json", meta)
        clock = dict(loop_iterations=256, empty_brackets_ns=[1] * 32,
                     cpu_brackets_ns=[1] * 32, empty_loops_ns=[1] * 32)

        def process(command, **kwargs):
            request = experiment.read(Path(command[-2]))
            fixture.dump(Path(command[-1]), dict(process_instance_id="fixture:" + request["sequence_id"],
                sequence_id=request["sequence_id"], timing_calibration=dict(before=clock, after=clock),
                transactions=[dict(role="measure", service_start_ns=100, service_end_ns=200)]))
            return 0, 0, "finished"

        def distribution(rows, blocks, policy, metric="wall_ns"):
            count = len(blocks)
            return dict(status="invalid" if count in invalid else "diagnostic" if count in diagnostic else "qualified", metric=metric,
                        policy_sha256=policy["policy_sha256"], independent_clusters=count, n=count * 500,
                        samples_per_cluster=[500] * count, source_run_ids=[meta["run_id"]],
                        quantiles={"p50":dict(relative_ci_width=.25, split_relative_drift=.5, qualified=False)}
                            if count in diagnostic else {})

        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(experiment, "context", return_value=(meta, self.bundle, selected, timeline)))
        stack.enter_context(patch.object(experiment.os, "sched_getaffinity", return_value={0}))
        stack.enter_context(patch.object(experiment.performance_host, "exclusive", side_effect=nullcontext))
        stack.enter_context(patch.object(experiment.performance_host, "snapshot", side_effect=lambda cpu: {"unix_ns": __import__("time").time_ns()}))
        stack.enter_context(patch.object(experiment, "run_process", side_effect=process))
        stack.enter_context(patch.object(experiment, "symbols_for", return_value=None))
        stack.enter_context(patch.object(experiment.domain_oracle, "verify", return_value=dict(
            observations=[dict(wall_ns=100, cpu_ns=50)], semantic_digests=["fixture-state"])))
        stack.enter_context(patch("stage_stats.validate_stages", return_value=[{}]))
        stack.enter_context(patch("domain_statistics.distribution", side_effect=distribution))
        stack.enter_context(patch("domain_statistics.paired_comparison", return_value={}))
        equivalent = dict(status="PASS" if probe_valid else "FAIL", synthetic_fixture=True)
        stack.enter_context(patch("domain_statistics.probe_semantics", return_value={}))
        stack.enter_context(patch("domain_statistics.probe_equivalence", return_value=equivalent))
        stack.enter_context(patch("domain_statistics.probe_calibration", return_value=dict(
            status="valid" if probe_valid else "invalid", semantic_equivalence=equivalent)))
        stack.enter_context(patch("domain_acceptance.optional", return_value=dict(engineering_complete=False, pending=["test fixture"])))
        stack.enter_context(patch("domain_plot.report"))
        stack.enter_context(redirect_stdout(io.StringIO()))
        stack.enter_context(patch("sys.stderr", io.StringIO()))
        return selected, timeline, experiment.execute(self.run)

    def test_twenty_block_qualification_stops_without_running_extension(self):
        selected, timeline, summary = self.sampling()
        execution = experiment.read(self.run / "execution.json")
        self.assertEqual(execution["completed_blocks"], 20)
        self.assertEqual(set(execution["checkpoint_records"]), {"20"})
        self.assertEqual(summary["stopping"]["action"], "stop-valid")
        self.assertTrue(summary["matrix_complete"])
        prefix = experiment.schedule(dict(selected, blocks=20))
        self.assertEqual(len(list((self.run / "raw").iterdir())), len(prefix))
        self.assertLess(len(prefix), len(timeline))
        self.assertEqual(experiment.collect(self.run), summary)

    def test_invalid_population_still_extends_every_cell_and_probe(self):
        _, timeline, summary = self.sampling(invalid={20})
        execution = experiment.read(self.run / "execution.json")
        self.assertEqual(execution["completed_blocks"], 40)
        self.assertEqual(set(execution["checkpoint_records"]), {"20", "40"})
        self.assertEqual(experiment.read(self.run / "checkpoints/20.json")["decision"]["action"], "extend-fixed-batch")
        self.assertEqual(experiment.read(self.run / "checkpoints/40.json")["decision"]["action"], "stop-valid")
        self.assertEqual(len(list((self.run / "raw").iterdir())), len(timeline))
        self.assertEqual(execution["completed_attempts"], len(timeline))
        self.assertTrue(summary["matrix_complete"])
        self.assertEqual(experiment.collect(self.run), summary)

    def test_invalid_population_at_final_checkpoint_remains_diagnostic(self):
        _, _, summary = self.sampling(invalid={20, 40})
        self.assertEqual(summary["stopping"]["action"], "stop-diagnostic")
        self.assertTrue(summary["matrix_complete"])
        self.assertFalse(summary["science_pass"])
        self.assertFalse(summary["paper_candidate"])
        self.assertEqual(experiment.read(self.run / "execution.json")["completed_blocks"], 40)

    def test_threshold_warnings_finish_without_extension_and_survive_replay_export(self):
        _, _, summary = self.sampling(diagnostic={20, 40})
        self.assertEqual(summary["stopping"]["action"], "stop-valid")
        self.assertTrue(summary["matrix_complete"])
        self.assertFalse(summary["statistical_qualified"])
        self.assertEqual(experiment.read(self.run / "execution.json")["completed_blocks"], 20)
        self.assertTrue(summary["warnings"])
        self.assertEqual({w["kind"] for w in summary["warnings"]}, {"statistics"})
        self.assertEqual(experiment.collect(self.run), summary)
        import json
        import tarfile
        output = self.root / "threshold-warnings.tar.gz"
        experiment.export(self.run, output)
        with tarfile.open(output, "r:gz") as archive:
            saved = json.load(archive.extractfile("run/derived/summary.json"))
        self.assertEqual(saved["warnings"], summary["warnings"])
        self.assertEqual(saved["stopping"]["action"], "stop-valid")

    def test_probe_invalidity_stops_diagnostic_even_with_qualified_wall_statistics(self):
        _, _, summary = self.sampling(probe_valid=False)
        self.assertTrue(all(row["status"] == "qualified" for row in summary["statistics"].values()))
        self.assertEqual(summary["stopping"]["action"], "stop-diagnostic")
        self.assertIn("probe-validity", summary["stopping"]["reasons"])
        execution = experiment.read(self.run / "execution.json")
        self.assertEqual(execution["completed_blocks"], 20)
        self.assertEqual(set(execution["checkpoint_records"]), {"20"})

    def test_default_twenty_probe_failure_cannot_complete_experiment(self):
        _, timeline, summary = self.sampling(probe_valid=False, checkpoints=(20,))
        self.assertTrue(all(row["status"] == "qualified" for row in summary["statistics"].values()))
        self.assertTrue(summary["matrix_complete"])
        self.assertEqual(summary["stopping"]["action"], "stop-diagnostic")
        self.assertIn("probe-validity", summary["stopping"]["reasons"])
        self.assertTrue(summary["statistical_qualified"])
        self.assertFalse(summary["e03_complete"])
        execution = experiment.read(self.run / "execution.json")
        self.assertNotIn("checkpoint_records", execution)
        self.assertEqual(execution["completed_attempts"], len(timeline))
        self.assertEqual(experiment.collect(self.run), summary)

    def test_default_twenty_valid_probes_preserve_statistical_stop(self):
        _, _, summary = self.sampling(checkpoints=(20,))
        self.assertEqual(summary["stopping"]["action"], "stop-valid")
        self.assertTrue(summary["statistical_qualified"])
        self.assertTrue(summary["probe_semantics_qualified"])
        self.assertNotIn("checkpoint_protocol", summary)
        self.assertEqual(experiment.collect(self.run), summary)

    def test_replay_rejects_missing_prefix_attempt(self):
        self.sampling(diagnostic={20})
        (self.run / "raw/00000/attempt.json").unlink()
        with self.assertRaises((ValueError, FileNotFoundError)):
            experiment.collect(self.run)

    def test_replay_rejects_skipped_initial_checkpoint_even_after_resealing(self):
        self.sampling(diagnostic={20})
        execution = experiment.read(self.run / "execution.json")
        del execution["checkpoint_records"]["20"]
        fixture.dump(self.run / "execution.json", execution)
        (self.run / "checkpoints/20.json").unlink()
        (self.run / "checkpoints/20-execution.json").unlink()
        with self.assertRaises((ValueError, FileNotFoundError)):
            experiment.collect(self.run)

    def test_replay_recomputes_earlier_decision_and_prefix_after_resealing(self):
        self.sampling(invalid={20})
        original = experiment.read(self.run / "checkpoints/20.json")
        execution = experiment.read(self.run / "execution.json")
        for changed in (dict(original, decision={"action": "stop-valid"}),
                        dict(original, raw_prefix_sha256="0" * 64)):
            with self.subTest(changed=changed):
                fixture.dump(self.run / "checkpoints/20.json", changed)
                execution["checkpoint_records"]["20"] = workload.sha(self.run / "checkpoints/20.json")
                fixture.dump(self.run / "execution.json", execution)
                with self.assertRaisesRegex(ValueError, "raw recomputation"):
                    experiment.collect(self.run)

    def test_finalized_execution_cannot_overwrite_or_append_raw(self):
        _, _, summary = self.sampling()
        execution = (self.run / "execution.json").read_bytes()
        raw = {str(path.relative_to(self.run)): workload.sha(path)
               for path in (self.run / "raw").rglob("*") if path.is_file()}
        with self.assertRaises((ValueError, FileExistsError)):
            experiment.execute(self.run)
        self.assertEqual((self.run / "execution.json").read_bytes(), execution)
        self.assertEqual({str(path.relative_to(self.run)): workload.sha(path)
                          for path in (self.run / "raw").rglob("*") if path.is_file()}, raw)
        self.assertEqual(experiment.collect(self.run), summary)

    def test_early_stop_rejects_added_raw_from_unexecuted_extension(self):
        selected, _, _ = self.sampling()
        extra = len(experiment.schedule(dict(selected, blocks=20)))
        (self.run / "raw" / f"{extra:05d}").mkdir()
        with self.assertRaisesRegex(ValueError, "unplanned raw entry"):
            experiment.collect(self.run)


if __name__ == "__main__":
    unittest.main()
