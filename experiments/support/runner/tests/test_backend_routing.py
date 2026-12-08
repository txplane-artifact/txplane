"""Synthetic backend routing/coverage checks, not new performance evidence."""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from execution_protocol import build_backend, execution_request, preview, validate_preview
from t6_experiment import sequence_request
from stage_experiment import check_comparison
from stage_stats import analyze
from coverage_index import backend_rows, OPTIMIZATION_PENDING
from observation_coverage import coverage
from test_stages import sequence


class BackendTests(unittest.TestCase):
    def test_build_label_and_backend_only_features_must_agree(self):
        self.assertEqual(build_backend({}), "software-mmu")  # Historical software-only record.
        for backend in ("software-mmu", "host-mmu"):
            record = {"host_build": {"features": [backend+"-only"]}}
            self.assertEqual(build_backend(record), backend)
            self.assertEqual(build_backend(dict(record, memory_backend=backend)), backend)
            with self.assertRaises(ValueError):
                build_backend(dict(record, memory_backend="host-mmu" if backend == "software-mmu" else "software-mmu"))
        for record in ({"memory_backend": "unknown"},
                       {"host_build": {"features": ["software-mmu-only", "host-mmu-only"]}}):
            with self.assertRaises(ValueError): build_backend(record)

    def test_preview_and_request_preserve_backend_and_quiet_host_default(self):
        for backend, loop in (("software-mmu", "reference-with-step"), ("host-mmu", "host-bounded-segment")):
            request = execution_request("test", memory_backend=backend)
            engine = request["configuration"]["engine"]
            self.assertEqual(engine["memory_backend"], backend)
            self.assertEqual(engine["interpreter_loop"], loop)
            validate_preview({"execution_protocol": preview(backend)}, backend)
        with self.assertRaises(ValueError):
            validate_preview({"execution_protocol": preview("host-mmu")}, "software-mmu")

    def test_frozen_build_backend_reaches_t6_and_batch_request(self):
        cell = dict(id="cell", artifact="a", module="m", function="f", variant="v", calls=1, object_bytes=4)
        plan = {"schema": "txplane.t6-scan.plan.v1", "cells": [cell],
                "sampling": dict(warmup_transactions=1, measured_transactions=2)}
        manifest = {"files": {"artifacts/a.bpa": {"sha256": "a"}}, "entries": {"v": {"entry_id": 0}}}
        build = {"memory_backend": "host-mmu", "kernel_sha256": "k"}
        identity = dict(cell_id="cell", seed=0, repetition=0)
        with patch("t6_experiment.read", return_value=manifest):
            request = sequence_request(Path("/fixture"), build, plan, identity, "run", 0, 1)
            self.assertEqual(request["execution"]["configuration"]["engine"]["memory_backend"], "host-mmu")
            with patch("t6_experiment.workload_kind", return_value="normal"), \
                 patch("workload_protocol.request_for", return_value={}) as request_for:
                sequence_request(Path("/fixture"), build, plan, identity, "run", 0, 1)
                self.assertEqual(request_for.call_args.kwargs["memory_backend"], "host-mmu")

    def test_unsupported_comparisons_are_not_renamed_or_fallen_back(self):
        for name in ("formal-loop", "direct-copy", "ipc-copy"):
            check_comparison({"memory_backend": "software-mmu"}, name)
            with self.assertRaisesRegex(ValueError, "UNSUPPORTED_WORKFLOW"):
                check_comparison({"memory_backend": "host-mmu"}, name)
        for name in ("probe", "probe-count", "probe-trace", "reference-aa", "cold-rebuild", "static-validation"):
            check_comparison({"memory_backend": "host-mmu"}, name)

    def test_unadapted_planners_reject_host_before_creating_output_or_launching(self):
        import authorization_workloads, market_observation, arrival_experiment, long_run, periodic_cycle
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); build, output = root/"build", root/"output"
            for module in (authorization_workloads, market_observation, arrival_experiment):
                with self.subTest(module=module.__name__), \
                     patch.object(module, "check_build", return_value={"memory_backend": "host-mmu"}):
                    with self.assertRaisesRegex(ValueError, "UNSUPPORTED_WORKFLOW"):
                        module.prepare(build, output, "quick")
                    self.assertFalse(output.exists())
            with patch.object(long_run, "check_build", return_value={"memory_backend": "host-mmu"}):
                with self.assertRaisesRegex(ValueError, "UNSUPPORTED_WORKFLOW"):
                    long_run.prepare(SimpleNamespace(build=build))
            with self.assertRaisesRegex(ValueError, "UNSUPPORTED_WORKFLOW"):
                periodic_cycle.run(SimpleNamespace(memory_backend="host-mmu"))

    def test_actual_backend_is_separate_from_implementation_and_admission(self):
        values = [{"probe": "off", "sequence": sequence("left")},
                  {"probe": "coarse-v1", "sequence": sequence("right")}]
        for value in values:
            value["sequence"]["configuration"] = {"engine": {"memory_backend": "host-mmu"}}
        chart = analyze(values)
        self.assertEqual(chart["memory_backends"], ["host-mmu"])
        rows = {r["id"]: r for r in coverage(chart)["backends"]}
        self.assertEqual(rows["host-mmu"]["measurement"], "OBSERVED_THIS_REPORT")
        self.assertEqual(rows["software-mmu"]["measurement"], "NOT_OBSERVED_THIS_REPORT")
        self.assertEqual(rows["host-mmu"]["performance_admission"], "NOT_ASSESSED_BY_BACKEND_SELECTION")
        self.assertTrue(all(r["implementation"] == "IMPLEMENTED" for r in backend_rows()))
        self.assertIn("PENDING_MATCHED_COMPARISON", OPTIMIZATION_PENDING["OPT-002"])
        changed = deepcopy(values)
        changed[1]["sequence"]["configuration"]["engine"]["memory_backend"] = "software-mmu"
        with self.assertRaisesRegex(ValueError, "mixes memory backends"): analyze(changed)
        with self.assertRaises(ValueError): backend_rows(["nonexistent"])

    def test_failure_coverage_is_driven_by_current_diagnostic_not_constant(self):
        chart = {"absolute": [], "diagnostic_guest_failures": [{"observation": {
            "event_write_epoch_discard_ns": 0, "panic_request_to_discard_ns": 10}}]}
        row = next(r for r in coverage(chart)["rows"] if r["name"] == "guest_failure_onset_and_effect_discard")
        self.assertEqual(row["status"], "BOUNDARY_OBSERVED")
        self.assertEqual(row["observed_transactions"], 1)
        chart["diagnostic_guest_failures"][0]["observation"]["event_write_epoch_discard_ns"] = None
        row = next(r for r in coverage(chart)["rows"] if r["name"] == "guest_failure_onset_and_effect_discard")
        self.assertEqual(row["status"], "NOT_OBSERVED")


if __name__ == "__main__": unittest.main()
