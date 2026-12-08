"""Hand-counted direct timing fixtures, never benchmark evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import csv
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e06_cost import analyze, render, freeze_config, CONFIG, POLICY, BASELINES
from e06_acceptance import _stage_tables
from stage_stats import validate_counts, validate_stages
from t6_scan import ROOT, read, sha, write_new
from test_e06_cost import clocked


def partitioned(process="partition"):
    value = clocked(process)
    record = value["host_stages"]["transactions"][0]
    # Parent [20, 80), partition [25, 75), direct host child [40, 55).
    # The host child's nested 5 ns must not be subtracted a second time.
    spans = [(None, "chain.transaction", 0, 100), (0, "chain.vm_execute", 10, 90),
             (1, "vm.run_to_exit", 20, 80), (2, "vm.entry_ecall", 40, 55),
             (3, "vm.auth_grant", 45, 50), (0, "chain.vm_cleanup", 90, 100)]
    record["spans"] = [dict(span_id=i, parent_span_id=p, name=n, start_ns=a, end_ns=b)
                       for i, (p, n, a, b) in enumerate(spans)]
    record["execution_partitions"] = [{"schema": "txplane.execution-partition.v1",
        "parent_span_id": 2, "start_ns": 25, "end_ns": 75, "complete": True, "error": None,
        "rows": [{"name": n, "exclusive_ns": ns, "segments": count} for n, ns, count in
                 [("guest.execute", 20, 2), ("kernel.auth", 10, 2), ("kernel.unclassified", 5, 1)]]}]
    return value


class PartitionTests(unittest.TestCase):
    def test_direct_partition_subtracts_parent_and_excludes_nested_host_time(self):
        costs, = validate_stages(partitioned())
        self.assertEqual(costs.get("guest.execute"), 20)
        self.assertEqual(costs.get("kernel.auth"), 10)
        self.assertEqual(costs.get("kernel.unclassified"), 5)
        self.assertEqual(costs["vm.run_to_exit"], 10)
        self.assertEqual(costs["vm.entry_ecall"], 10)
        self.assertEqual(costs["vm.auth_grant"], 5)
        self.assertEqual(sum(costs.values()), 100)

    def test_parent_window_intersection_not_whole_child_is_excluded(self):
        value = partitioned()
        part = value["host_stages"]["transactions"][0]["execution_partitions"][0]
        part.update(start_ns=45)
        part["rows"] = [{"name": "guest.execute", "exclusive_ns": 20, "segments": 1}]
        cost, = validate_stages(value)
        self.assertEqual(cost.get("guest.execute"), 20)
        self.assertEqual(cost["vm.run_to_exit"], 25)
        self.assertEqual(sum(cost.values()), 100)

    def test_direct_guest_is_attributed_separately_and_unknown_kernel_is_residual(self):
        values = [{"probe": arm, "sequence": partitioned(arm)} for arm in ("off", "coarse-v1")]
        result = analyze(values, read(CONFIG / POLICY), read(CONFIG / BASELINES))
        row = result["rows"][1]
        self.assertEqual(row["guest_wall_ns"], 20)
        self.assertEqual(row["attributed_ns"], 55)
        self.assertEqual(row["residual_ns"], 45)
        self.assertEqual(row["exclusive_families_ns"], {"entry": 10, "auth": 15, "reclaim/reset": 10})
        self.assertNotIn("guest.execute", row["residual_sources_ns"])
        self.assertEqual(row["residual_sources_ns"]["kernel.unclassified"], 5)
        self.assertIsNone(result["rows"][0]["guest_wall_ns"])
        self.assertFalse(result["checks"]["all_required_mechanisms_fully_attributed"])
        self.assertNotIn("FULL", {r["status"] for r in result["coverage"]})

    def test_kernel_security_authorization_is_not_unclassified(self):
        values = [{"probe": arm, "sequence": partitioned(arm)} for arm in ("off", "coarse-v1")]
        for item in values:
            item["sequence"]["host_stages"]["transactions"][0]["execution_partitions"][0]["rows"][1]["name"] = "kernel.auth/security"
        result = analyze(values, read(CONFIG / POLICY), read(CONFIG / BASELINES))
        self.assertEqual(result["rows"][1]["exclusive_families_ns"]["auth"], 15)

    def test_absent_partition_and_empty_bucket_set_do_not_create_guest_zero(self):
        for partition in (None, []):
            value = partitioned()
            record = value["host_stages"]["transactions"][0]
            if partition is None:
                record.pop("execution_partitions")
            else:
                record["execution_partitions"] = partition
            self.assertNotIn("guest.execute", validate_stages(value)[0])
        value = partitioned()
        part = value["host_stages"]["transactions"][0]["execution_partitions"][0]
        part.update(start_ns=40, end_ns=55, rows=[])
        self.assertNotIn("guest.execute", validate_stages(value)[0])

    def test_partition_rejects_parent_clock_overlap_truncation_and_invalid_counts(self):
        changes = [
            lambda p: p.update(parent_span_id=1), lambda p: p.update(parent_span_id=True),
            lambda p: p.update(start_ns=19), lambda p: p.update(end_ns=81),
            lambda p: p.update(start_ns=True), lambda p: p.update(end_ns=False),
            lambda p: p.update(clock="guest-clock"), lambda p: p.update(schema="unknown"),
            lambda p: p.update(complete=False), lambda p: p.update(complete=1),
            lambda p: p.update(error="truncated"), lambda p: p.pop("error"),
            lambda p: p["rows"].append(deepcopy(p["rows"][0])),
            lambda p: p["rows"][0].update(name="guest.fake"),
            lambda p: p["rows"][0].update(exclusive_ns=-1),
            lambda p: p["rows"][0].update(exclusive_ns=True),
            lambda p: p["rows"][0].update(exclusive_ns=21),
            lambda p: p["rows"][0].update(exclusive_ns=19),
            lambda p: p["rows"][0].update(segments=0),
            lambda p: p["rows"][0].update(segments=True),
            lambda p: p.update(rows={}),
        ]
        for change in changes:
            value = partitioned()
            change(value["host_stages"]["transactions"][0]["execution_partitions"][0])
            with self.subTest(change=changes.index(change)), self.assertRaises(ValueError):
                validate_stages(value)
        for parts in (None, {}, [None], [partitioned()["host_stages"]["transactions"][0]["execution_partitions"][0]] * 2):
            value = partitioned()
            value["host_stages"]["transactions"][0]["execution_partitions"] = parts
            with self.subTest(parts=parts), self.assertRaises(ValueError):
                validate_stages(value)

    def test_count_mode_rejects_even_an_empty_partition_field(self):
        value = partitioned()
        observation = value["host_stages"]
        observation.update(probe="count", clock="count-only; no stage clock")
        record = observation["transactions"][0]
        record.update(spans=[], counts=[{"name": "chain.transaction", "count": 1}], failure_boundary=None)
        for parts in (record["execution_partitions"], []):
            record["execution_partitions"] = parts
            with self.assertRaises(ValueError):
                validate_counts(value)

    def test_deploy_attributes_only_measured_children_leaving_wrapper_residual(self):
        values = []
        for arm in ("off", "coarse-v1"):
            seq = clocked(arm)
            seq["transactions"][0].update(role="deploy", lifecycle_phase="deploy")
            seq["transactions"][0]["receipt"]["native_instructions"] = 0
            spans = [(None, "chain.transaction", 0, 100), (0, "chain.deploy", 5, 95),
                     (1, "chain.deploy_validate", 10, 20), (1, "chain.deploy_validate", 20, 30),
                     (1, "chain.deploy_normalize", 30, 40), (1, "chain.deploy_normalize", 40, 50),
                     (1, "chain.deploy_publish", 50, 80)]
            seq["host_stages"]["transactions"][0]["spans"] = [
                dict(span_id=i, parent_span_id=p, name=n, start_ns=a, end_ns=b)
                for i, (p, n, a, b) in enumerate(spans)]
            values.append({"probe": arm, "sequence": seq})
        result = analyze(values, read(CONFIG / POLICY), read(CONFIG / BASELINES))
        row = result["rows"][1]
        self.assertEqual(row["exclusive_families_ns"], {"auth": 20, "load": 20, "host/commit": 30})
        self.assertEqual(row["residual_sources_ns"]["chain.deploy"], 20)
        self.assertEqual(row["residual_ns"], 30)
        self.assertIsNone(row["guest_wall_ns"])

    def test_direct_guest_and_scoped_coverage_survive_export_and_acceptance_tables(self):
        values = [{"probe": arm, "sequence": partitioned(arm)} for arm in ("reference-a", "reference-b")]
        report = analyze(values, read(CONFIG / POLICY), read(CONFIG / BASELINES), comparison="reference-aa")
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            render(output, report)
            with (output / "e06-transactions.tsv").open() as handle:
                exported = list(csv.DictReader(handle, delimiter="\t"))
            self.assertEqual(exported[0].get("guest_wall_ns"), "20")
            coverage = read(output / "e06-coverage.json")
            self.assertTrue(coverage.get("coverage_by_cell_arm"))
            freeze_config(output)
            write_new(output / "config/build/source-files.json", {
                str((CONFIG / name).relative_to(ROOT)): sha((CONFIG / name).read_bytes())
                for name in (POLICY, BASELINES)})
            write_new(output / "run.json", {"run_id": "synthetic-partition"})
            write_new(output / "config/selection.json", {"plan": {}, "comparison": "reference-aa"})
            _, costs, _, residual = _stage_tables(output, values)
            self.assertEqual(residual[0].get("guest_wall_ns"), 20)
            self.assertEqual(costs["coverage_by_cell_arm"][0]["run_id"], "synthetic-partition")


if __name__ == "__main__":
    unittest.main()
