"""Protocol/statistics unit inputs are invented, never benchmark evidence."""
from copy import deepcopy
from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from benchmark_stats import analyze, improvement, quantile, render, svg
from measurement import validate_sequence, sequence_metrics
from execution_protocol import SCHEMA, TIMING_POLICY, configuration, execution_request, workload_capabilities
from t6_build import build, check_build, inventory
import t6_experiment as adapter
from t6_experiment import attempts
from t6_scan import encoded, plan, read, write_new
from test_t6_scan import sample_report


def envelope():
    selected = plan({"warmup": 0, "repetitions": 1, "seeds": [0]})
    _, report = sample_report(selected)
    value = report["sequences"][0]
    value.update(schema=SCHEMA, test_only=False, terminal_status="completed",
                 driver_sha256="unit-driver", entry_id=2, resource_limit=5_000_000,
                 sequence_id="unit-only", ledger_instance_id=value["process_instance_id"] + ":ledger",
                 factory_instance_id=value["process_instance_id"] + ":factory",
                 clock="process-relative std::time::Instant nanoseconds",
                 configuration=configuration(), execution_request=execution_request("unit-only"),
                 request_sha256="0" * 64, capabilities=workload_capabilities("t6"), timing_policy=TIMING_POLICY,
                 workload_id="W-T6-SCAN",
                 unavailable_metrics={"host_rss": "not-collected"})
    value["measurement_start_state"] = {"object": deepcopy(value["object_before"]), "gas_version": 0}
    for i, tx in enumerate(value["transactions"]):
        tx["receipt"].update(transaction_id=i + 1, trace=[], canonical_receipt_hex="00")
        tx["lifecycle_phase"] = "deploy" if i == 0 else "first-invoke" if i == 1 else "materials-reused-new-session"
        tx.update(logical_operation_id=f"unit-only:tx:{i}", attempt_id=1)
    value["measure_end_ns"] = value["transactions"][-1]["service_end_ns"]
    return value


class EnvelopeTests(unittest.TestCase):
    def validate(self, value):
        validate_sequence(value, roles=["deploy", "measure", "measure"], driver_sha256="unit-driver", entry_id=2)

    def test_envelope_only_not_evidence_authentication(self):
        self.validate(envelope())

    def test_scan_input_binds_to_defining_member_and_published_create_set(self):
        value = envelope()
        value["cell_id"] = "d2-full-c8-b4"
        for row in value["transactions"][1:]:
            row["module"] = "group_isolated"
        for obj in (value["object_before"], value["object_after"], value["measurement_start_state"]["object"]):
            obj["object_type_id"] = 0x80000000
        value["input_type_binding"] = dict(defining_member="group_callee", defining_artifact=100, local_type_id=1,
                                           deployed_type_id=0x80000000, create_set=[0x80000000, 0x80000001])
        self.validate(value)
        for key, wrong in (("defining_member", "group_isolated"), ("defining_artifact", 101),
                           ("create_set", [0x80000000]), ("deployed_type_id", 1)):
            changed = deepcopy(value)
            changed["input_type_binding"][key] = wrong
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.validate(changed)
        del value["input_type_binding"]
        with self.assertRaisesRegex(ValueError, "missing defined-writer evidence"):
            self.validate(value)
        del value["type_protocol"]
        with self.assertRaisesRegex(ValueError, "missing defined-writer evidence"):
            self.validate(value)

    def test_identity_and_configuration_rejected(self):
        for key, value in (("schema", "old"), ("test_only", True), ("terminal_status", "incomplete"),
                           ("driver_sha256", "other"), ("entry_id", 9), ("resource_limit", 1),
                           ("factory_instance_id", "new-factory"), ("ledger_instance_id", "reset"),
                           ("clock", "wall-clock"), ("configuration", {}), ("unavailable_metrics", None)):
            data = envelope(); data[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.validate(data)

    def test_partial_missing_receipt_and_wrong_lifecycle(self):
        for change in (lambda d: d["transactions"].pop(),
                       lambda d: d["transactions"][-1].update(lifecycle_phase="first-invoke"),
                       lambda d: d["transactions"][-1]["receipt"].update(observation_error="missing"),
                       lambda d: d["transactions"][-1]["receipt"].update(canonical_receipt_hex="zz"),
                       lambda d: d["transactions"][-1]["receipt"].update(transaction_id=1),
                       lambda d: d["transactions"][-1]["receipt"].update(status="Rejected"),
                       lambda d: d["transactions"][-1]["receipt"].update(gas_consumed=5_000_001),
                       lambda d: d["measurement_start_state"].update(object={})):
            data = envelope(); change(data)
            with self.assertRaises(ValueError):
                self.validate(data)

    def test_success_tps_excludes_deploy_and_rejects(self):
        data = envelope()
        metrics = sequence_metrics(data)
        self.assertEqual(metrics["transactions"], 2)
        self.assertEqual(metrics["success_tps"], 2e9 / metrics["sequence_ns"])
        for tx in data["transactions"][1:]:
            tx["receipt"]["status"] = "Rejected"
        self.assertEqual(sequence_metrics(data)["success_tps"], 0)
        self.assertGreater(sequence_metrics(data)["rejected_tps"], 0)


class StatisticsTests(unittest.TestCase):
    def report(self, repetitions=1):
        selected = plan({"warmup": 0, "repetitions": repetitions, "seeds": [0]})
        _, report = sample_report(selected)
        for sequence in report["sequences"]:
            sequence["sequence_id"] = sequence["process_instance_id"]
            for tx in sequence["transactions"]:
                tx["lifecycle_phase"] = "materials-reused-new-session"
        return selected, report

    def test_direction_quantile_zero(self):
        self.assertEqual(improvement(100, 50, "lower-is-better"), 50)
        self.assertEqual(improvement(100, 200, "higher-is-better"), 100)
        self.assertEqual(improvement(100, 200, "lower-is-better"), -100)
        self.assertIsNone(improvement(0, 1, "higher-is-better"))
        self.assertEqual(quantile([4, 1, 2, 3], .25), 1.75)

    def test_all_cells_retained_and_tail_not_fabricated(self):
        selected, report = self.report()
        chart = analyze(selected, report, run_id="unit")
        self.assertEqual(len(chart["rows"]), 32)
        self.assertTrue(all(r["qualification"] == "DIAGNOSTIC_INSUFFICIENT_PAIRS" for r in chart["rows"]))
        self.assertTrue(all(r["p95_ns"] is None and r["p99_ns"] is None for r in chart["latency_distributions"]))
        self.assertFalse(chart["science_pass"])
        self.assertEqual(svg(chart, "service_ns"), svg(chart, "service_ns"))

    def test_missing_pairs_block_plot(self):
        selected, report = self.report()
        report["sequences"].pop()
        with self.assertRaisesRegex(ValueError, "missing pairs"):
            analyze(selected, report, run_id="unit")

    def test_median_of_pairs_not_ratio_of_medians(self):
        selected, report = self.report(3)
        for s in report["sequences"]:
            if s["cell_id"] in ("d1-separate-c1-b4", "d2-partial-c1-b4"):
                times = [10, 100, 1000] if s["cell_id"].startswith("d1") else [90, 20, 100]
                for t in s["transactions"]:
                    t["service_end_ns"] = t["service_start_ns"] + times[s["repetition"]]
        chart = analyze(selected, report, run_id="unit")
        row = next(r for r in chart["rows"] if r["cell_id"] == "d2-partial-c1-b4" and r["metric"] == "service_ns")
        self.assertEqual([round(p["improvement_percent"]) for p in row["pairs"]], [-800, 80, 90])
        self.assertEqual(row["improvement_percent"], 80)
        self.assertNotEqual(row["improvement_percent"], improvement(row["baseline"], row["candidate"], "lower-is-better"))

    def test_render_is_new_directory_and_has_lineage(self):
        selected, report = self.report()
        chart = analyze(selected, report, run_id="unit")
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "plot"
            render(target, chart)
            self.assertEqual(read(target / "chart-data.json"), chart)
            self.assertIn("G1-service_ns.svg", read(target / "lineage.json")["files"])
            with self.assertRaises(FileExistsError):
                render(target, chart)


class ProvenanceTests(unittest.TestCase):
    def test_cargo_overrides_cannot_redirect_the_recorded_build(self):
        for name in ("CARGO_BUILD_TARGET", "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", "CARGO_PROFILE_RELEASE_LTO"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary, \
                 patch.dict(os.environ, {name: "unexpected"}, clear=True), \
                 patch("t6_build.source_files") as sources:
                with self.assertRaisesRegex(ValueError, "unset"):
                    build(Path(temporary) / "bundle", {})
                sources.assert_not_called()

    def test_old_snapshot_is_not_build_provenance(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            write_new(path / "build.json", {"status": "NOT_ATTESTED"})
            with self.assertRaisesRegex(ValueError, "recorded local build"):
                check_build(path)

    def test_bundle_rejects_symlinks(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            (path / "outside").symlink_to("/etc/hostname")
            with self.assertRaisesRegex(ValueError, "symlinks"):
                inventory(path)

    def test_attempt_cannot_redirect_raw_reads(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            (path / "raw/0000-001").mkdir(parents=True)
            write_new(path / "raw/0000-001/attempt.json", {"sample": "../../escape", "schedule_index": 0})
            with self.assertRaisesRegex(ValueError, "path/index"):
                attempts(path)


class AdapterRecoveryTests(unittest.TestCase):
    def test_business_rejection_is_not_retryable_infrastructure_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sequence.json"
            self.assertEqual(adapter.terminal_state(path, "finished", 1), "infrastructure-fail")
            write_new(path, {"schema": SCHEMA, "terminal_status": "unexpected-rejection"})
            self.assertEqual(adapter.terminal_state(path, "finished", 1), "semantic-fail")
            self.assertEqual(adapter.terminal_state(path, "interrupted", None), "interrupted")
            self.assertEqual(adapter.terminal_state(path, "timeout", None), "infrastructure-fail")

    def test_orphaned_attempt_is_preserved_and_sequence_restarted(self):
        # Mock subprocess only to exercise recovery/file handling. This does
        # not run a chain and is deliberately never passed to admission.
        selected = plan({"warmup": 0, "repetitions": 1, "seeds": [0]})
        selected["schedule"] = selected["schedule"][:1]
        with tempfile.TemporaryDirectory() as temporary:
            run = Path(temporary)
            bundle = run / "config/build"
            (bundle / "handoff").mkdir(parents=True)
            (run / "raw/0000-001").mkdir(parents=True)
            orphan = run / "raw/0000-001/stdout.log"
            orphan.write_text("interrupted partial output")
            write_new(run / "config/effective.json", {"profile": {"timeout_seconds": 2}})
            write_new(run / "status.json", {"state": "running"})
            write_new(run / "prepare.json", {"environment": {"affinity": [0]}})
            write_new(run / "checksums.json", {"files": {}})
            write_new(bundle / "handoff/manifest.json", {
                "files": {"artifacts/separate.bpa": {"sha256": "unit-bpa"}},
                "entries": {"d1-separate": {"entry_id": 2}}})
            metadata = {"run_id": "unit", "case_id": "E03-DOMAIN"}
            with patch.object(adapter, "context", return_value=(metadata, bundle, {"kernel_sha256": "unit-kernel"}, selected)), \
                 patch.object(adapter, "host_environment", return_value={"affinity": [0]}), \
                 patch.object(adapter.lifecycle, "set_status"), patch.object(adapter.lifecycle, "seal"), \
                 patch.object(adapter.lifecycle, "unchanged"), \
                 patch.object(adapter.lifecycle, "invoke", return_value=(1, .001, "finished")) as invoke:
                self.assertFalse(adapter.execute_serial(run))
                self.assertEqual(invoke.call_count, 1)
            self.assertEqual(orphan.read_text(), "interrupted partial output")
            attempt = read(run / "raw/0000-002/attempt.json")
            self.assertEqual(attempt["sequence_id"], "unit:0:2")
            self.assertEqual(attempt["logical_sequence_id"], "unit:0")
            self.assertEqual(attempt["attempt_id"], 2)
            self.assertEqual(attempt["returncode"], 1)
            self.assertEqual(read(run / "raw/0000-002/result.json")["terminal_status"], "infrastructure-fail")


if __name__ == "__main__":
    unittest.main()
