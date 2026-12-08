"""Synthetic span negatives are validation tests, never benchmark evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stage_stats import analyze, ecdf, validate_stages, failure_termination
from stage_experiment import jobs, select
from stage_plot import render


def sequence(process="on", repeat=0):
    receipt = {"transaction_id": 1, "native_instructions": 9, "raw_status": "Committed"}
    spans = [
        {"span_id": 0, "parent_span_id": None, "name": "chain.transaction", "start_ns": 10, "end_ns": 90},
        {"span_id": 1, "parent_span_id": 0, "name": "chain.vm_execute", "start_ns": 20, "end_ns": 70},
        {"span_id": 2, "parent_span_id": 1, "name": "vm.run_to_exit", "start_ns": 25, "end_ns": 65},
        {"span_id": 3, "parent_span_id": 0, "name": "chain.vm_cleanup", "start_ns": 70, "end_ns": 80},
    ]
    row = {"role": "measure", "receipt": receipt, "lifecycle_phase": "first-invoke", "service_start_ns": 0, "service_end_ns": 100}
    return {"process_instance_id": process, "cell_id": "synthetic", "seed": 1, "repetition": repeat,
        "transactions": [row], "host_stages": {"schema": "txplane.host-stages.v1", "probe": "coarse-v1",
        "thread_id": "ThreadId(1)", "background": "not-observed", "clock": "sequence-relative std::time::Instant nanoseconds",
        "transactions": [{"transaction_id": 1, "service_start_ns": 0, "service_end_ns": 100, "spans": spans, "error": None}]}}


class StageTests(unittest.TestCase):
    def test_business_publication_has_exact_parent_and_preserves_cost_conservation(self):
        value = sequence()
        spans = value["host_stages"]["transactions"][0]["spans"]
        spans.extend([
            {"span_id": 4, "parent_span_id": 0, "name": "chain.fee_ledger_commit",
             "start_ns": 81, "end_ns": 89},
            {"span_id": 5, "parent_span_id": 4, "name": "ledger.publish_business",
             "start_ns": 82, "end_ns": 86},
        ])
        costs, = validate_stages(value)
        self.assertEqual(costs["ledger.publish_business"], 4)
        self.assertEqual(sum(costs.values()), 100)
        for change in (
            lambda s: s[-1].update(parent_span_id=0),
            lambda s: s[-1].update(parent_span_id=1),
            lambda s: s[-1].update(name="ledger.unknown_publication"),
            lambda s: s.append(dict(s[-1], span_id=6, start_ns=87, end_ns=88)),
        ):
            invalid = deepcopy(value)
            change(invalid["host_stages"]["transactions"][0]["spans"])
            with self.assertRaises(ValueError):
                validate_stages(invalid)

    def test_expanded_fine_capacity_is_versioned_and_legacy_remains_bounded(self):
        value = sequence()
        value["transactions"][0]["service_end_ns"] = 1000
        obs = value["host_stages"]
        obs.update(schema="txplane.host-stages.v2", span_capacity=512, count_capacity=256)
        record = obs["transactions"][0]
        record["service_end_ns"] = 1000
        record["spans"] = [
            {"span_id":0,"parent_span_id":None,"name":"chain.transaction","start_ns":0,"end_ns":1000},
            {"span_id":1,"parent_span_id":0,"name":"chain.vm_execute","start_ns":0,"end_ns":900},
            {"span_id":2,"parent_span_id":1,"name":"vm.run_to_exit","start_ns":0,"end_ns":900},
            *[{"span_id":i+3,"parent_span_id":2,"name":"vm.entry_ecall","start_ns":i,"end_ns":i+1}
              for i in range(300)],
            {"span_id":303,"parent_span_id":0,"name":"chain.vm_cleanup","start_ns":900,"end_ns":1000}]
        costs, = validate_stages(value)
        self.assertEqual(sum(costs.values()), 1000)
        self.assertEqual(costs["vm.entry_ecall"], 300)
        from copy import deepcopy
        legacy = deepcopy(value)
        legacy["host_stages"].update(schema="txplane.host-stages.v1")
        del legacy["host_stages"]["span_capacity"]
        del legacy["host_stages"]["count_capacity"]
        with self.assertRaisesRegex(ValueError, "oversized spans"):
            validate_stages(legacy)
        oversized = deepcopy(value)
        oversized["host_stages"]["transactions"][0]["spans"] *= 2
        with self.assertRaisesRegex(ValueError, "oversized spans"):
            validate_stages(oversized)
        for schema, capacity in (("txplane.host-stages.v1",512), ("txplane.host-stages.v2",True),
                                 ("txplane.host-stages.v2",1024), ("txplane.host-stages.v3",512)):
            obs.update(schema=schema, span_capacity=capacity)
            with self.assertRaises(ValueError):
                validate_stages(value)
        obs.update(schema="txplane.host-stages.v3", span_capacity=1024)
        self.assertEqual(validate_stages(value), [costs])
        record["error"]="stage span capacity exceeded"
        with self.assertRaisesRegex(ValueError, "incomplete/truncated"):
            validate_stages(value)

    def test_pair_order_rotates_across_independent_seeds_too(self):
        plan = {"schema": "txplane.scale.plan.v1", "cells": [{"id": "a"}],
                "schedule": [{"cell_id": "a", "seed": seed, "repetition": 0} for seed in range(7)]}
        timing = [j["probe"] for j in jobs(plan, "probe-trace") if j["probe"] != "diagnostic"]
        self.assertEqual(timing, [p for i in range(7) for p in
                                 (("off", "trace") if i % 2 == 0 else ("trace", "off"))])

    def test_ledger_material_resolvers_are_nested_vm_costs_not_extra_time(self):
        for parent, child in (("ledger.stage_authority", "vm.auth_grant"),
                              ("ledger.stage_authority", "vm.domain_frame_authority"),
                              ("ledger.stage_return", "vm.copy_materialize"),
                              ("ledger.stage_events", "vm.copy_materialize"),
                              ("ledger.stage_objects", "vm.copy_materialize_span")):
            value = sequence()
            spans = [(None, "chain.transaction", 0, 100), (0, "chain.vm_execute", 0, 90),
                     (1, "vm.run_to_exit", 0, 90), (2, "vm.effect_commit_abort", 10, 80),
                     (3, "ledger.stage_request", 12, 78), (4, "ledger.stage_materialize", 20, 75),
                     (5, parent, 25, 70), (6, child, 30, 65),
                     (7, "vm.copy_materialize", 40, 50), (0, "chain.vm_cleanup", 90, 100)]
            value["host_stages"]["transactions"][0]["spans"] = [
                dict(span_id=i, parent_span_id=p, name=n, start_ns=a, end_ns=b)
                for i, (p,n,a,b) in enumerate(spans)]
            cost, = validate_stages(value)
            self.assertEqual(sum(cost.values()), 100)
            self.assertEqual(cost[parent], 10)

    def test_vm_mechanisms_subtract_nested_host_and_vm_children(self):
        value = sequence()
        record = value["host_stages"]["transactions"][0]
        cleanup = record["spans"].pop()
        cleanup["span_id"] = 6
        record["spans"] += [
            {"span_id": 3, "parent_span_id": 2, "name": "vm.entry_ecall", "start_ns": 30, "end_ns": 60},
            {"span_id": 4, "parent_span_id": 3, "name": "vm.domain_frame", "start_ns": 35, "end_ns": 55},
            {"span_id": 5, "parent_span_id": 4, "name": "vm.auth_grant", "start_ns": 40, "end_ns": 45}, cleanup]
        costs, = validate_stages(value)
        self.assertEqual(costs["vm.entry_ecall"], 10)
        self.assertEqual(costs["vm.domain_frame"], 15)
        self.assertEqual(costs["vm.auth_grant"], 5)
        self.assertEqual(costs["vm.run_to_exit"], 10)
        self.assertEqual(sum(costs.values()), 100)
        record["spans"][3]["parent_span_id"] = 0
        with self.assertRaisesRegex(ValueError, "parent"):
            validate_stages(value)

    def test_count_probe_is_not_a_timing_observation(self):
        from stage_stats import validate_counts
        from copy import deepcopy
        value = sequence("count")
        observation = value["host_stages"]
        observation.update(probe="count", clock="count-only; no stage clock")
        record = observation["transactions"][0]
        record.update(spans=[], failure_boundary=None, counts=[{"name": "chain.transaction", "count": 1}])
        self.assertEqual(validate_counts(value), [None])
        fine = deepcopy(value)
        fine["host_stages"].update(schema="txplane.host-stages.v2", span_capacity=512, count_capacity=256)
        self.assertEqual(validate_counts(fine), [None])
        result = analyze([{"probe": "off", "sequence": sequence("off")},
                          {"probe": "count", "sequence": value}], comparison="probe-count")
        self.assertEqual(result["absolute"], [])
        self.assertTrue(result["overhead"])
        for change in (
            lambda r: r.update(spans=[{}]),
            lambda r: r.update(failure_boundary={"at_ns": 1}),
            lambda r: r["counts"].append(dict(r["counts"][0])),
            lambda r: r["counts"][0].update(count=True),
            lambda r: r.update(error="capacity exceeded"),
        ):
            invalid = deepcopy(value)
            change(invalid["host_stages"]["transactions"][0])
            with self.assertRaises(ValueError):
                validate_counts(invalid)

    def test_abort_read_validate_materialize_are_exclusive_not_extra_total(self):
        value = sequence()
        receipt = value["transactions"][0]["receipt"]
        receipt.update(raw_status="Rejected(InvalidEffect)", failure={"kind": "UserPanic", "error_code": 77})
        record = value["host_stages"]["transactions"][0]
        cleanup = record["spans"].pop(); cleanup["span_id"] = 7
        record["spans"] += [
            {"span_id": 3, "parent_span_id": 2, "name": "ledger.abort_request", "start_ns": 30, "end_ns": 62},
            {"span_id": 4, "parent_span_id": 3, "name": "ledger.abort_read", "start_ns": 31, "end_ns": 35},
            {"span_id": 5, "parent_span_id": 3, "name": "ledger.abort_validate", "start_ns": 36, "end_ns": 40},
            {"span_id": 6, "parent_span_id": 3, "name": "ledger.abort_materialize", "start_ns": 41, "end_ns": 59}, cleanup]
        record["failure_boundary"] = {"source": "ledger.abort_accepted", "at_ns": 60}
        costs = validate_stages(value)[0]
        self.assertEqual(sum(costs.values()), 100)
        result = failure_termination(value)[0]
        self.assertEqual(result["abort_processing_exclusive_ns"]["ledger.abort_materialize"], 18)
        self.assertEqual(result["exclusive_ns"].get("ledger.abort_materialize", 0), 0)
        self.assertEqual(sum(result["exclusive_ns"].values()), result["total_ns"])
        self.assertEqual(result["failure_class"]["error_code"], 77)

    def test_failure_window_slices_without_counting_pre_failure_work_or_double_counting(self):
        value = sequence()
        value["transactions"][0]["receipt"]["raw_status"] = "Rejected(InvalidEffect)"
        record = value["host_stages"]["transactions"][0]
        self.assertIsNone(failure_termination(value)[0]["total_ns"])
        record["failure_boundary"] = {"source": "ledger.abort_accepted", "at_ns": 60}
        row, = failure_termination(value)
        self.assertEqual(row["total_ns"], 40)
        self.assertEqual(sum(row["exclusive_ns"].values()), 40)
        self.assertEqual(row["exclusive_ns"]["vm.run_to_exit"], 5)
        self.assertEqual(row["exclusive_ns"]["chain.vm_cleanup"], 10)
        self.assertEqual(sum(validate_stages(value)[0].values()), 100)
        for marker in ({"source": "unknown", "at_ns": 60}, {"source": "ledger.abort_accepted", "at_ns": 80},
                       {"source": "ledger.abort_accepted", "at_ns": True}):
            record["failure_boundary"] = marker
            with self.assertRaises(ValueError): failure_termination(value)
        record["failure_boundary"] = {"source": "ledger.abort_accepted", "at_ns": 60}
        value["transactions"][0]["receipt"]["raw_status"] = "Committed"
        with self.assertRaises(ValueError): failure_termination(value)

    def test_repeated_member_costs_sum_without_overwriting_or_double_counting(self):
        value = sequence()
        record = value["host_stages"]["transactions"][0]
        record["spans"] = [record["spans"][0],
            {"span_id": 1, "parent_span_id": 0, "name": "chain.vm_prepare", "start_ns": 20, "end_ns": 70},
            {"span_id": 2, "parent_span_id": 1, "name": "vm.domain_artifact", "start_ns": 21, "end_ns": 40},
            {"span_id": 3, "parent_span_id": 2, "name": "vm.member_validate_header", "start_ns": 22, "end_ns": 30},
            {"span_id": 4, "parent_span_id": 1, "name": "vm.domain_artifact", "start_ns": 41, "end_ns": 60},
            {"span_id": 5, "parent_span_id": 4, "name": "vm.member_validate_header", "start_ns": 42, "end_ns": 50}]
        value["transactions"][0]["receipt"]["native_instructions"] = 0
        result, = validate_stages(value)
        self.assertEqual(result["vm.member_validate_header"], 16)
        self.assertEqual(result["vm.domain_artifact"], 22)
        self.assertEqual(sum(result.values()), 100)

    def test_formal_loop_arms_are_rotated_and_both_stages_reconcile(self):
        arms = ("reference-with-step-quiet", "formal-specialized-quiet")
        result = analyze([{"probe": p, "sequence": sequence(p)} for p in arms], comparison="formal-loop")
        self.assertEqual(len(result["absolute"]), 2)
        self.assertEqual(result["baseline"], arms[0])
        self.assertEqual(result["candidate"], arms[1])
        self.assertEqual(result["pairs"][0]["delta_percent"], 0)
        with self.assertRaises(ValueError):
            analyze([{"probe": "off", "sequence": sequence()}], comparison="formal-loop")
        plan = {"schema": "txplane.sensitive.plan.v1", "cells": [{"id": "a"}],
            "schedule": [{"cell_id": "a", "seed": 1, "repetition": r} for r in range(2)]}
        self.assertEqual([j["probe"] for j in jobs(plan, "formal-loop")], ["diagnostic", *arms, *arms[::-1]])

    def test_nested_exclusive_cost_is_not_double_counted(self):
        cost, = validate_stages(sequence())
        self.assertEqual(cost, {"chain.transaction": 20, "chain.vm_execute": 10,
            "vm.run_to_exit": 40, "chain.vm_cleanup": 10, "service.residual": 20})
        self.assertEqual(sum(cost.values()), 100)

    def test_reject_malformed_missing_truncated_overlapping_or_mismatched_spans(self):
        for change in (
            lambda v: v["host_stages"]["transactions"][0].update(transaction_id=True),
            lambda v: v["host_stages"]["transactions"][0].update(service_end_ns=101),
            lambda v: v["host_stages"]["transactions"][0].update(error="capacity exceeded"),
            lambda v: v["host_stages"]["transactions"].clear(),
            lambda v: v["host_stages"].update(background="included"),
            lambda v: v["host_stages"]["transactions"][0]["spans"][3].update(start_ns=60),
            lambda v: v["host_stages"]["transactions"][0]["spans"][2].update(parent_span_id=0),
            lambda v: v["host_stages"]["transactions"][0]["spans"][2].update(end_ns=95),
            lambda v: v["host_stages"]["transactions"][0]["spans"][1].update(span_id=True),
            lambda v: v["host_stages"]["transactions"][0]["spans"][1].update(name="guess"),
            lambda v: v["host_stages"]["transactions"][0]["spans"].pop(),
        ):
            invalid = sequence(); change(invalid)
            with self.assertRaises(ValueError):
                validate_stages(invalid)

    def test_exact_g3_totals_and_true_empirical_step_cdf(self):
        samples = [{"probe": p, "sequence": sequence(f"{p}{repeat}", repeat)}
                   for repeat in range(7) for p in ("off", "coarse-v1")]
        result = analyze(samples)
        self.assertEqual(result["qualification"], "ENGINEERING_NOT_CALIBRATED")
        absolute, = result["absolute"]
        self.assertEqual(absolute["service_total_ns"], 700)
        self.assertEqual(sum(s["exclusive_total_ns"] for s in absolute["stages"]), 700)
        self.assertEqual(result["overhead"][0]["median_delta_percent"], 0)
        self.assertEqual(ecdf([10, 30, 10]), [
            {"latency_ns": 10, "cumulative_count": 2, "sample_count": 3, "cdf": 2/3},
            {"latency_ns": 30, "cumulative_count": 3, "sample_count": 3, "cdf": 1}])
        self.assertTrue(all(row["p99_ns"] is None for row in result["ecdfs"]))

    def test_no_missing_pairs_or_reused_processes(self):
        for samples in ([{"probe": "coarse-v1", "sequence": sequence()}],
                        [{"probe": p, "sequence": sequence("same")} for p in ("off", "coarse-v1")]):
            with self.assertRaises(ValueError):
                analyze(samples)

    def test_lifecycle_and_recovery_stay_separate(self):
        samples = []
        for p in ("off", "coarse-v1"):
            value = sequence(p)
            recovery = deepcopy(value["transactions"][0])
            recovery.update(role="recovery", lifecycle_phase="materials-reused-new-session", service_start_ns=100, service_end_ns=200)
            recovery["receipt"]["transaction_id"] = 2
            value["transactions"].append(recovery)
            stage = deepcopy(value["host_stages"]["transactions"][0])
            stage.update(transaction_id=2, service_start_ns=100, service_end_ns=200)
            for span in stage["spans"]:
                span["start_ns"] += 100; span["end_ns"] += 100
            value["host_stages"]["transactions"].append(stage)
            samples.append({"probe": p, "sequence": value})
        result = analyze(samples)
        self.assertEqual(len(result["absolute"]), 2)
        self.assertEqual(len(result["ecdfs"]), 4)
        self.assertEqual(len(result["overhead"]), 2)

    def test_probe_order_rotates_for_each_cell_across_repeats(self):
        plan = {"schema": "txplane.sensitive.plan.v1", "cells": [{"id": "a"}, {"id": "b"}],
                "schedule": [{"cell_id": c, "seed": 1, "repetition": r} for r in range(3) for c in ("a", "b")]}
        work = jobs(plan)
        self.assertEqual(sum(j["probe"] == "diagnostic" for j in work), 2)
        a = [j["probe"] for j in work if j["identity"]["cell_id"] == "a" and j["probe"] != "diagnostic"]
        self.assertEqual(a, ["off", "coarse-v1", "coarse-v1", "off", "off", "coarse-v1"])
        self.assertEqual(len(select(plan, ["a"])["cells"]), 1)
        with self.assertRaises(ValueError): select(plan, ["unknown"])

    def test_render_is_reproducible_and_refuses_overwrite(self):
        result = analyze([{"probe": p, "sequence": sequence(p)} for p in ("off", "coarse-v1")])
        with tempfile.TemporaryDirectory() as temporary:
            first, second = Path(temporary) / "first", Path(temporary) / "second"
            render(first, result); render(second, result)
            self.assertEqual({p.name: p.read_bytes() for p in first.iterdir()}, {p.name: p.read_bytes() for p in second.iterdir()})
            with self.assertRaises(FileExistsError): render(first, result)


if __name__ == "__main__":
    unittest.main()
