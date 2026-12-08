"""Independent invented timing vectors; never exported as benchmark evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e06_cost import (analyze, validate_clocks, distribution, cluster_ci, tail,
                      CONFIG, POLICY, BASELINES, SITES, frozen_config, freeze_config, validate_cold_rebuild)
from execution_protocol import configuration
from stage_experiment import request_for
from stage_plot import render
from stage_stats import analyze as stages, validate_stages
from test_stages import sequence
from t6_scan import read, sha, write_new, ROOT


def clocked(process, repetition=0):
    value = sequence(process, repetition)
    value["cost_measurement"] = {"schema":"txplane.e06-clocks.v1", "wall_clock":"std::time::Instant",
        "cpu_clock":"CLOCK_THREAD_CPUTIME_ID", "calibration":{"samples":128, "batch_size":32, "resolution":{"wall_ns":1, "thread_cpu_ns":1},
            **{name:[1]*128 for name in ("wall_bracket_ns", "thread_cpu_bracket_ns", "empty_loop_32_ns", "stage_guard_bracket_ns")}},
        "transactions":[{"transaction_id":1, "thread_cpu_ns":90}],
        "counter_availability":{"host_cycles":"unavailable", "pmu":"unavailable"}}
    return value


def samples(n=1):
    return [{"probe":p, "sequence":clocked(f"{p}-{i}", i)} for i in range(n) for p in ("off", "coarse-v1")]


class CostTests(unittest.TestCase):
    def setUp(self):
        self.policy, self.baselines = read(CONFIG/POLICY), read(CONFIG/BASELINES)

    def test_input_serialization_is_not_ipc_or_constant_fixed_work(self):
        self.assertEqual(SITES["chain.input_prepare"], "host/commit")
        self.assertEqual(SITES["chain.package_encode"], "host/commit")

    def test_cold_baseline_requires_real_resets_build_and_misses(self):
        value = clocked("cold")
        tx = value["transactions"][0]
        tx["receipt"].update(native_instructions=0, cache={"cache_hits":0, "cache_misses":1})
        names = ["chain.cold_preparation_reset", "vm.cold_factory_reset", "vm.engine_build"]
        record = value["host_stages"]["transactions"][0]
        record["spans"] = [
            {"span_id":0, "parent_span_id":None, "name":"chain.transaction", "start_ns":0, "end_ns":100},
            {"span_id":1, "parent_span_id":0, "name":"chain.vm_prepare", "start_ns":0, "end_ns":100},
            *[{"span_id":i+2, "parent_span_id":1, "name":name, "start_ns":i*20, "end_ns":i*20+20}
              for i,name in enumerate(names)],
            {"span_id":5, "parent_span_id":1, "name":"vm.profile_prepare", "start_ns":60, "end_ns":100},
            {"span_id":6, "parent_span_id":5, "name":"vm.kernel_validate_parse", "start_ns":60, "end_ns":80},
        ]
        self.assertEqual(validate_cold_rebuild(value)[0]["reset_ns"], 40)
        missing_parse = deepcopy(value)
        missing_parse["host_stages"]["transactions"][0]["spans"].pop()
        with self.assertRaisesRegex(ValueError, r"transaction 1.*missing.*vm.kernel_validate_parse"):
            validate_cold_rebuild(missing_parse)
        missing = deepcopy(value)
        missing["transactions"][0]["receipt"]["cache"] = None
        with self.assertRaises(ValueError): validate_cold_rebuild(missing)
        for index in range(3):
            changed = deepcopy(value)
            changed["host_stages"]["transactions"][0]["spans"][index+2]["name"] = "vm.engine_reuse"
            with self.assertRaises(ValueError): validate_cold_rebuild(changed)
        tx["receipt"]["cache"]["cache_hits"] = 1
        with self.assertRaises(ValueError): validate_cold_rebuild(value)

    def test_materialization_children_are_exclusive_and_bad_parent_is_rejected(self):
        value = clocked("stage")
        spans = [
            (None,"chain.transaction",0,100), (0,"chain.vm_execute",0,90),
            (1,"vm.run_to_exit",0,90), (2,"ledger.stage_request",10,80),
            (3,"ledger.stage_read",11,15), (3,"ledger.stage_validate",15,20),
            (3,"ledger.stage_materialize",20,75), (6,"ledger.stage_authority",20,30),
            (6,"ledger.stage_write_watch",30,35), (6,"ledger.stage_events",35,40),
            (6,"ledger.stage_return",40,45), (6,"ledger.stage_objects",45,70),
            (0,"chain.vm_cleanup",90,100)]
        value["host_stages"]["transactions"][0]["spans"] = [
            dict(span_id=i,parent_span_id=p,name=n,start_ns=a,end_ns=b) for i,(p,n,a,b) in enumerate(spans)]
        costs, = validate_stages(value)
        self.assertEqual(sum(costs.values()),100)
        self.assertEqual(costs["ledger.stage_materialize"],5)
        value["host_stages"]["transactions"][0]["spans"][7]["parent_span_id"] = 3
        with self.assertRaises(ValueError): validate_stages(value)

    def test_cold_and_retained_have_same_probes_but_explicit_execution_condition(self):
        results = []
        for arm in ("retained", "cold-rebuild"):
            request = {"execution":{"configuration":configuration(42, False)}}
            with patch("stage_experiment.shared.sequence_request", return_value=request):
                results.append(request_for(None,None,None,{"identity":{},"probe":arm},"pair",0,e06_clocks=True))
        self.assertEqual(results[1]["execution"]["configuration"].pop("execution_condition"), "cold-rebuild-v1")
        self.assertEqual(results[0],results[1])
        self.assertEqual(results[0]["execution"]["configuration"]["host_stage_probe"],"coarse-v1")

    def test_clocked_probe_arms_are_quiet_and_diagnostic_is_separate(self):
        for arm in ("off", "coarse-v1", "formal-specialized-quiet", "diagnostic"):
            request = {"execution":{"configuration":configuration(42, arm == "diagnostic")}}
            original = deepcopy(request)
            with patch("stage_experiment.shared.sequence_request", return_value=request):
                value = request_for(Path("/bundle"), {"files":{"kernel-symbols.elf":"ab"*32}}, None,
                                    {"identity":{}, "probe":arm}, "test", 0, e06_clocks=True)
            config = value["execution"]["configuration"]
            if arm == "diagnostic":
                self.assertEqual(config.pop("e06_diagnostics"), {"kernel_symbols":{
                    "path":"/bundle/kernel-symbols.elf","sha256":"ab"*32}, "host_path":"sha256-v1"})
                self.assertEqual(value, original)
            else:
                self.assertEqual(config["cost_measurement"], "e06-clock-v1")
                self.assertEqual(config["engine"]["vm_logging"], "quiet")
                self.assertEqual(config["engine"]["interpreter_loop"],
                    arm if arm == "formal-specialized-quiet" else "reference-with-step-quiet")
        request = {"execution":{"configuration":configuration(42, False)}}
        original = deepcopy(request)
        with patch("stage_experiment.shared.sequence_request", return_value=request):
            self.assertEqual(request_for(None, None, None, {"identity":{}, "probe":"off"}, "old", 0), original)

    def test_exact_g3_is_not_explained_mechanism_cost(self):
        result = analyze(samples(), self.policy, self.baselines)
        off, on = result["rows"]
        self.assertIsNone(off["residual_ns"])
        self.assertEqual(on["attributed_ns"], 10)  # only cleanup is assigned
        self.assertEqual(on["coarse_unclassified_ns"], 70)
        self.assertEqual(on["uncovered_ns"], 20)
        self.assertEqual(on["residual_ns"], 90)
        self.assertEqual(on["residual_sources_ns"], {"chain.transaction": 20,
            "chain.vm_execute": 10, "vm.run_to_exit": 40, "service.residual": 20})
        self.assertIsNone(off["residual_sources_ns"])
        self.assertEqual(on["attribution_status"], "UNEXPLAINED_RESIDUAL")
        self.assertIsNone(on["guest_wall_ns"])
        self.assertIsNone(on["wait_ns"])
        self.assertFalse(result["science_pass"])
        self.assertEqual(sum(r["valid_samples"] for r in result["summary"]), 2)
        self.assertEqual(sum(r["excluded_samples"] for r in result["summary"]), 0)
        self.assertEqual({r["stage"]:r["status"] for r in result["coverage"]}["auth"], "NOT_OBSERVED")

    def test_missing_clocks_unknown_domains_and_fake_cpu_rejected(self):
        for change in (lambda v:v.pop("cost_measurement"),
                       lambda v:v["cost_measurement"].update(cpu_clock="guest-cycles"),
                       lambda v:v["cost_measurement"]["transactions"].clear(),
                       lambda v:v["cost_measurement"]["transactions"][0].update(thread_cpu_ns=True),
                       lambda v:v["cost_measurement"]["transactions"][0].update(transaction_id=2),
                       lambda v:v["cost_measurement"]["calibration"].update(samples=True),
                       lambda v:v["cost_measurement"]["calibration"].pop("resolution"),
                       lambda v:v["cost_measurement"]["calibration"]["wall_bracket_ns"].pop(),
                       lambda v:v["cost_measurement"]["calibration"]["stage_guard_bracket_ns"].__setitem__(0, -1),
                       lambda v:v["cost_measurement"]["counter_availability"].update(pmu=0)):
            value = clocked("test"); change(value)
            with self.assertRaises(ValueError): validate_clocks(value)

    def test_bad_spans_incomplete_pairs_and_policy_relaxation_rejected(self):
        with self.assertRaises(ValueError): analyze(samples()[1:], self.policy, self.baselines)
        values = samples()
        values[1]["sequence"]["host_stages"]["transactions"][0]["spans"][3]["start_ns"] = 60
        with self.assertRaises(ValueError): analyze(values, self.policy, self.baselines)
        policy = {**self.policy, "residual_explained_ratio":1}
        with self.assertRaises(ValueError): analyze(samples(), policy, self.baselines)

    def test_per_transaction_residual_not_difference_of_medians(self):
        # Independent example from design chapter 03: (1+1, 1+100, 100+1).
        # Each service is completely covered, yet median totals - median parts = 99.
        values = samples(3)
        for item in values:
            seq = item["sequence"]
            left, right = [(1, 1), (1, 100), (100, 1)][seq["repetition"]]
            row = seq["transactions"][0]
            row.update(service_end_ns=left+right)
            row["receipt"]["native_instructions"] = 0
            record = seq["host_stages"]["transactions"][0]
            record.update(service_start_ns=0, service_end_ns=left+right,
                spans=[{"span_id":0, "parent_span_id":None, "name":"chain.transaction", "start_ns":0, "end_ns":left+right},
                       {"span_id":1, "parent_span_id":0, "name":"chain.input_prepare", "start_ns":0, "end_ns":left},
                       {"span_id":2, "parent_span_id":0, "name":"chain.vm_cleanup", "start_ns":left, "end_ns":left+right}])
        result = analyze(values, self.policy, self.baselines)
        self.assertEqual([r["residual_ns"] for r in result["rows"] if r["arm"] != "off"], [0, 0, 0])
        self.assertEqual(result["summary"][0]["residual_ratio"]["median"], 0)

    def test_cluster_ci_and_tail_do_not_pseudoreplicate_transactions(self):
        self.assertIsNone(cluster_ci({"one-process":[100]*10000}, self.policy, ["x"]))
        self.assertEqual(tail({"one-process":[100]*10000}, self.policy, 99)["status"], "INSUFFICIENT_INDEPENDENT_SAMPLES")
        equal = {str(i):[100]*2000 for i in range(7)}
        self.assertEqual(cluster_ci(equal, self.policy, ["x"]), [100, 100])
        self.assertEqual(tail(equal, self.policy, 99)["ns"], 100)
        unstable = {**equal, "0":[200]*2000}
        self.assertIsNone(tail(unstable, self.policy, 99)["ns"])
        self.assertEqual(tail(unstable, self.policy, 99)["status"], "UNSTABLE")

    def test_cpu_is_separate_and_short_stages_not_corrected(self):
        values = samples()
        values[1]["sequence"]["cost_measurement"]["transactions"][0]["thread_cpu_ns"] = 110
        values[1]["sequence"]["cost_measurement"]["calibration"]["stage_guard_bracket_ns"] = [50]*128
        result = analyze(values, self.policy, self.baselines)
        row = result["rows"][1]
        self.assertEqual(row["service_thread_cpu_ns"], 110)
        self.assertIsNone(row["wait_ns"])
        self.assertIn("chain.vm_cleanup", row["short_stages"])
        self.assertEqual(row["exclusive_families_ns"]["reclaim/reset"], 10)
        self.assertIsNone(result["summary"][0]["mean_wall_ci95_ns"])

    def test_frozen_policy_is_bound_to_build_not_current_posthoc_thresholds(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            (output/"config/build").mkdir(parents=True)
            source = {str((CONFIG/name).relative_to(ROOT)):sha((CONFIG/name).read_bytes()) for name in (POLICY, BASELINES)}
            write_new(output/"config/build/source-files.json", source)
            freeze_config(output)
            self.assertEqual(frozen_config(output), [self.policy, self.baselines])
            # Deliberate fixture corruption, not benchmark evidence.
            (output/"config/e06-measurement-policy.json").write_text('{}')
            with self.assertRaises(ValueError): frozen_config(output)

    def test_render_provenance_is_deterministic_and_no_overwrite(self):
        values = samples(7)
        chart = stages(values)
        chart["e06_cost"] = analyze(values, self.policy, self.baselines)
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp)/"a", Path(tmp)/"b"
            render(first, chart); render(second, chart)
            self.assertEqual({p.name:p.read_bytes() for p in first.iterdir()}, {p.name:p.read_bytes() for p in second.iterdir()})
            self.assertIn("e06-cost.json", read(first/"checksums.json"))
            with self.assertRaises(FileExistsError): render(first, chart)


if __name__ == "__main__":
    unittest.main()
