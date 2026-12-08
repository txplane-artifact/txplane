"""Synthetic exclusive symbol observations; never formal timing evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from execution_protocol import capabilities, configuration, execution_request, validate_common
from stage_stats import analyze as stage_analyze, validate_stages, validate_counts
from e06_cost import analyze, validate_clocks, CONFIG, POLICY, BASELINES
from t6_scan import encoded, read, sha
from test_execution_partition import partitioned
from test_e06_execution_partition_protocol import fixture as protocol_fixture


def detailed():
    value = partitioned("symbol-only")
    profile = configuration()
    profile.update(cost_measurement="e06-clock-v1", host_stage_probe="coarse-v1",
        e06_execution_partition={"kernel_symbols": {"path": "/frozen/kernel-symbols.elf", "sha256": "a" * 64},
                                 "symbol_timing": "exclusive-diagnostic-v1"})
    value["configuration"] = profile
    value["execution_request"] = execution_request("symbol-only")
    value["execution_request"]["configuration"] = deepcopy(profile)
    value["execution_symbol_timing"] = {"schema": "txplane.execution-symbol-map.v1", "scope": "diagnostic-only",
        "kernel_sha256": "a" * 64, "symbols": [
            {"id": 0, "start": 4096, "end": 4112, "symbol": "kernel::grant"},
            {"id": 1, "start": 4112, "end": 4128, "symbol": "kernel::validate"}]}
    value["host_stages"]["transactions"][0]["execution_partitions"][0]["symbol_timing"] = {
        "schema": "txplane.execution-symbol-timing.v1", "scope": "diagnostic-only", "rows": [
            {"symbol_id": None, "name": "guest.execute", "exclusive_ns": 20, "segments": 2},
            {"symbol_id": 0, "name": "kernel.auth", "exclusive_ns": 6, "segments": 1},
            {"symbol_id": 1, "name": "kernel.auth", "exclusive_ns": 4, "segments": 1},
            {"symbol_id": None, "name": "kernel.unclassified", "exclusive_ns": 5, "segments": 1}]}
    return value


def timing(value):
    return value["host_stages"]["transactions"][0]["execution_partitions"][0]["symbol_timing"]


def protocol_detailed():
    value, request = protocol_fixture()
    source = detailed()
    for config in (value["configuration"], value["execution_request"]["configuration"], request["execution"]["configuration"]):
        config["e06_execution_partition"]["symbol_timing"] = "exclusive-diagnostic-v1"
    value["execution_symbol_timing"] = deepcopy(source["execution_symbol_timing"])
    for record in value["host_stages"]["transactions"]:
        start, end = record["service_start_ns"], record["service_end_ns"] - 1
        record["execution_partitions"] = [{"schema": "txplane.execution-partition.v1", "parent_span_id": 2,
            "start_ns": start, "end_ns": end, "complete": True, "error": None,
            "rows": [{"name": "kernel.auth", "exclusive_ns": end - start, "segments": 1}],
            "symbol_timing": {"schema": "txplane.execution-symbol-timing.v1", "scope": "diagnostic-only",
                "rows": [{"symbol_id": 0, "name": "kernel.auth", "exclusive_ns": end - start, "segments": 1}]}}]
    value["request_sha256"] = sha(encoded(request))
    return value, request


class SymbolTimingTests(unittest.TestCase):
    def test_only_instrumented_frontends_declare_symbol_diagnostic_support(self):
        for mode in ("t6", "workload", "domain"):
            self.assertIn("optional-e06-symbol-timing-diagnostic-v1", capabilities(mode)["capabilities"])
        for mode in ("t6", "workload"):
            self.assertNotIn("optional-e06-symbol-timing-diagnostic-v1",
                             capabilities(mode, instrumented=False)["capabilities"])

    def test_hotspot_report_keeps_known_unknown_and_guest_rows_without_formal_claims(self):
        import execution_symbol_timing
        self.assertTrue(callable(getattr(execution_symbol_timing, "hotspots", None)))
        report = execution_symbol_timing.hotspots(detailed())
        self.assertEqual(report["scope"], "diagnostic-only")
        self.assertFalse(report["science_pass"])
        self.assertEqual(report["kernel_sha256"], "a" * 64)
        self.assertEqual([(row["symbol"], row["exclusive_ns"], row["segments"]) for row in report["rows"]],
                         [(None, 20, 2), ("kernel::grant", 6, 1), (None, 5, 1), ("kernel::validate", 4, 1)])
        self.assertEqual(sum(row["exclusive_ns"] for row in report["rows"]), 35)
        self.assertTrue(all(row["role"] == "measure" and row["observed_transactions"] == 1 for row in report["rows"]))
        self.assertNotIn("FULL", str(report))
        bad = detailed()
        timing(bad)["rows"][0]["exclusive_ns"] = 19
        with self.assertRaises(ValueError):
            execution_symbol_timing.hotspots(bad)
        with self.assertRaises(ValueError):
            execution_symbol_timing.hotspots(partitioned())

    def test_exclusive_symbols_reconcile_without_adding_time_to_family_ledger(self):
        costs, = validate_stages(detailed())
        self.assertEqual(costs["guest.execute"], 20)
        self.assertEqual(costs["kernel.auth"], 10)
        self.assertEqual(costs["vm.run_to_exit"], 10)
        self.assertEqual(sum(costs.values()), 100)
        self.assertNotIn("kernel::grant", costs)

    def test_diagnostic_protocol_accepts_explicit_mode_but_public_clock_cost_paths_reject_it(self):
        value, request = protocol_detailed()
        validate_common(value, request=request)
        with self.assertRaisesRegex(ValueError, "diagnostic.*symbol|symbol.*diagnostic"):
            validate_clocks(value)
        samples = [{"probe": arm, "sequence": detailed()} for arm in ("off", "coarse-v1")]
        for index, item in enumerate(samples):
            item["sequence"]["process_instance_id"] = str(index)
        for consumer in (lambda: analyze(samples, read(CONFIG / POLICY), read(CONFIG / BASELINES)),
                         lambda: stage_analyze(samples)):
            with self.assertRaisesRegex(ValueError, "diagnostic.*symbol|symbol.*diagnostic"):
                consumer()

    def test_flag_output_map_and_every_executed_partition_must_be_paired(self):
        changes = [lambda v: v.pop("execution_symbol_timing"),
                   lambda v: v["execution_request"]["configuration"]["e06_execution_partition"].pop("symbol_timing"),
                   lambda v: v["configuration"]["e06_execution_partition"].pop("symbol_timing"),
                   lambda v: v["configuration"]["e06_execution_partition"].update(symbol_timing="formal"),
                   lambda v: v["host_stages"]["transactions"][0]["execution_partitions"][0].pop("symbol_timing"),
                   lambda v: v["host_stages"]["transactions"][0].pop("execution_partitions")]
        for change in changes:
            value = detailed()
            change(value)
            with self.subTest(mutation=changes.index(change)), self.assertRaises(ValueError):
                validate_stages(value)
        for evidence in ("map", "request", "rows"):
            value = detailed()
            if evidence == "map":
                value.pop("configuration"); value.pop("execution_request")
            elif evidence == "request":
                value.pop("execution_symbol_timing")
                value["host_stages"]["transactions"][0]["execution_partitions"][0].pop("symbol_timing")
            else:
                value.pop("configuration"); value.pop("execution_request"); value.pop("execution_symbol_timing")
            with self.subTest(evidence=evidence), self.assertRaisesRegex(ValueError, "symbol"):
                validate_clocks(value)

    def test_symbol_map_rejects_mismatched_hash_noncontiguous_ids_and_bad_ranges(self):
        changes = [lambda m: m.update(schema="unknown"), lambda m: m.update(scope="formal"),
                   lambda m: m.update(kernel_sha256="b" * 64), lambda m: m.update(error="truncated"),
                   lambda m: m.update(symbols=[]), lambda m: m.update(symbols={}),
                   lambda m: m["symbols"][0].update(id=True), lambda m: m["symbols"][1].update(id=0),
                   lambda m: m["symbols"][1].update(id=2), lambda m: m["symbols"][1].update(start=4111),
                   lambda m: m["symbols"][0].update(start=-1), lambda m: m["symbols"][0].update(start=True),
                   lambda m: m["symbols"][1].update(end=2 ** 32), lambda m: m["symbols"][1].update(end=4112),
                   lambda m: m["symbols"][1].update(symbol=""), lambda m: m["symbols"][1].update(extra="unknown")]
        for change in changes:
            value = detailed()
            change(value["execution_symbol_timing"])
            with self.subTest(mutation=changes.index(change)), self.assertRaises(ValueError):
                validate_stages(value)
        value = detailed()
        value["execution_symbol_timing"]["symbols"] = [
            {"id": i, "start": i * 2, "end": i * 2 + 2, "symbol": f"kernel::{i}"} for i in range(4096)]
        self.assertEqual(sum(validate_stages(value)[0].values()), 100)
        value["execution_symbol_timing"]["symbols"].append({"id": 4096, "start": 8192, "end": 8194, "symbol": "too-many"})
        with self.assertRaises(ValueError):
            validate_stages(value)

    def test_symbol_rows_reject_bad_ids_duplicates_family_drift_and_inexact_totals(self):
        changes = [lambda t: t.update(scope="formal"), lambda t: t.update(schema="unknown"),
                   lambda t: t.update(error="truncated"), lambda t: t.update(rows=[]),
                   lambda t: t["rows"][1].update(symbol_id=True), lambda t: t["rows"][1].update(symbol_id=-1),
                   lambda t: t["rows"][1].update(symbol_id=2), lambda t: t["rows"][2].update(symbol_id=0),
                   lambda t: t["rows"][0].update(symbol_id=0),
                   lambda t: t["rows"][1].update(name="kernel.auth/security"),
                   lambda t: t["rows"][1].update(name="unknown"),
                   lambda t: t["rows"][1].update(exclusive_ns=5), lambda t: t["rows"][1].update(exclusive_ns=7),
                   lambda t: t["rows"][1].update(exclusive_ns=True), lambda t: t["rows"][1].update(exclusive_ns=-1),
                   lambda t: t["rows"][1].update(exclusive_ns=2 ** 64),
                   lambda t: t["rows"][1].update(segments=True), lambda t: t["rows"][1].update(segments=0),
                   lambda t: t["rows"][1].update(segments=2),
                   lambda t: t["rows"].append(deepcopy(t["rows"][0]))]
        for change in changes:
            value = detailed()
            change(timing(value))
            with self.subTest(mutation=changes.index(change)), self.assertRaises(ValueError):
                validate_stages(value)
        value = detailed()
        timing(value)["rows"][0].update(exclusive_ns=10, segments=1)
        timing(value)["rows"].append(deepcopy(timing(value)["rows"][0]))
        with self.assertRaises(ValueError):
            validate_stages(value)

    def test_count_and_protocol_cannot_hide_or_reclassify_symbol_diagnostics(self):
        value = detailed()
        value["host_stages"].update(probe="count", clock="count-only; no stage clock")
        record = value["host_stages"]["transactions"][0]
        record.pop("execution_partitions")
        record.update(spans=[], failure_boundary=None, counts=[{"name": "chain.transaction", "count": 1}])
        with self.assertRaises(ValueError):
            validate_counts(value)
        value, request = protocol_detailed()
        for mode in (None, False, "formal", "exclusive-diagnostic-v2"):
            changed, requested = deepcopy(value), deepcopy(request)
            requested["execution"]["configuration"]["e06_execution_partition"]["symbol_timing"] = mode
            changed["configuration"] = deepcopy(requested["execution"]["configuration"])
            changed["execution_request"] = deepcopy(requested["execution"])
            changed["request_sha256"] = sha(encoded(requested))
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                validate_common(changed, request=requested)


if __name__ == "__main__":
    unittest.main()
