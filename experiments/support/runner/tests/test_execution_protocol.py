"""Protocol negatives use invented records, never performance evidence."""
from copy import deepcopy
from pathlib import Path
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from execution_protocol import (capabilities, configuration, execution_environment,
                                execution_request, preview, validate_preview, validate_capabilities, validate_common)
from test_measurement import envelope
from t6_scan import encoded, sha


class ExecutionProtocolTests(unittest.TestCase):
    def test_host_profile_rejects_software_e06_transport(self):
        profile = configuration(memory_backend="host-mmu")
        profile["engine"]["interpreter_loop"] = "reference-with-step-quiet"
        profile.update(host_stage_probe="coarse-v1", cost_measurement="e06-clock-v1")
        for mode in ("reference", "direct-copy", "ipc-copy"):
            with self.subTest(mode=mode):
                profile["e06_transport"] = mode
                request = {"execution": {"configuration": deepcopy(profile)}}
                with self.assertRaisesRegex(ValueError, "E06 byte transport requires software-mmu"):
                    validate_common(envelope(), request=request)

    def test_host_profile_rejects_wrong_backend_and_unsupported_specialization(self):
        from execution_protocol import select_loop, workload_capabilities
        value = envelope()
        profile = configuration(instrumented=False, memory_backend="host-mmu")
        self.assertEqual(profile["engine"]["memory_backend"], "host-mmu")
        self.assertEqual(profile["engine"]["interpreter_loop"], "host-bounded-segment")
        self.assertEqual(profile["engine"]["vm_logging"], "quiet")
        value["configuration"] = deepcopy(profile)
        value["execution_request"]["configuration"] = deepcopy(profile)
        value["capabilities"] = workload_capabilities("t6", instrumented=False)
        request = {"execution": deepcopy(value["execution_request"])}
        value["request_sha256"] = sha(encoded(request))
        validate_common(value, request=request)
        value["configuration"]["engine"]["memory_backend"] = "software-mmu"
        with self.assertRaises(ValueError):
            validate_common(value, request=request)
        select_loop(profile, "reference-with-step-quiet")
        self.assertEqual(profile["engine"]["memory_backend"], "host-mmu")
        with self.assertRaises(ValueError):
            select_loop(profile, "formal-specialized-quiet")
        with self.assertRaises(ValueError):
            validate_capabilities(capabilities("t6"), "t6", memory_backend="host-mmu")

    def test_production_envelope_rejects_instrumented_or_mislabeled_binary(self):
        from execution_protocol import workload_capabilities
        value = envelope()
        profile = configuration(instrumented=False)
        value["configuration"] = deepcopy(profile)
        value["execution_request"]["configuration"] = deepcopy(profile)
        value["capabilities"] = workload_capabilities("t6", instrumented=False)
        self.assertFalse(any(c.startswith("optional-e06-") for c in value["capabilities"]))
        request = {"execution": deepcopy(value["execution_request"])}
        value["request_sha256"] = sha(encoded(request))
        validate_common(value, request=request)
        for change in (lambda v: v["configuration"]["observer_build"].update(vm=True),
                       lambda v: v["configuration"]["observer_build"].update(host_cost=1),
                       lambda v: v["configuration"].update(probe_policy="workload-measurement"),
                       lambda v: v["capabilities"].append("observed-member-load-set")):
            invalid = deepcopy(value); change(invalid)
            with self.assertRaises(ValueError):
                validate_common(invalid, request=request)
        with self.assertRaises(ValueError):
            validate_capabilities(capabilities("t6"), "t6", instrumented=False)
        with self.assertRaises(ValueError):
            configuration(diagnostic=True, instrumented=False)

    def test_changed_preview_is_not_silently_ignored(self):
        value = {"execution_protocol": preview()}
        validate_preview(value)
        value["execution_protocol"]["base_configuration"]["engine"]["interpreter_loop"] = "quiet"
        with self.assertRaisesRegex(ValueError, "preview profile"):
            validate_preview(value)

    def test_capabilities_are_checked_not_echoed(self):
        for mode in ("t6", "workload"):
            value = capabilities(mode)
            validate_capabilities(value, mode)
            for change in (lambda v: v.update(envelope_schema="txplane.measurement.sequence.v1"),
                           lambda v: v["configuration"]["engine"].update(interpreter_loop="quiet"),
                           lambda v: v["configuration"].update(abi_suite_id=5),
                           lambda v: v["capabilities"].pop(),
                           lambda v: v.update(max_transactions=True)):
                invalid = deepcopy(value); change(invalid)
                with self.assertRaises(ValueError):
                    validate_capabilities(invalid, mode)

    def test_output_must_bind_to_the_frozen_request(self):
        value = envelope()
        request = {"execution": deepcopy(value["execution_request"]), "fixture": "unit-only"}
        value["request_sha256"] = sha(encoded(request))
        validate_common(value, request=request)
        for change in (lambda v: v.update(request_sha256="a" * 64),
                       lambda v: v["execution_request"].update(logical_sequence_id="another"),
                       lambda v: v["transactions"][2].update(logical_operation_id=v["transactions"][1]["logical_operation_id"]),
                       lambda v: v["transactions"][1].update(attempt_id=2),
                       lambda v: v["transactions"][1]["receipt"].update(transaction_id=3),
                       lambda v: v["configuration"]["engine"].update(memory_backend="hardware-mmu"),
                       lambda v: v.update(fallback_count=True),
                       lambda v: v["timing_policy"].update(numerator="all-records")):
            invalid = deepcopy(value); change(invalid)
            with self.assertRaises(ValueError):
                validate_common(invalid, request=request)

    def test_retry_changes_attempt_not_logical_sequence(self):
        first, second = execution_request("run:0", 1), execution_request("run:0", 2)
        self.assertEqual(first["logical_sequence_id"], second["logical_sequence_id"])
        self.assertNotEqual(first["attempt_id"], second["attempt_id"])
        for attempt in (0, -1, True, 1.0, 1 << 32):
            with self.assertRaises(ValueError):
                execution_request("unit", attempt)

    def test_probe_off_does_not_claim_zero_observation_cost(self):
        profile = configuration()
        self.assertEqual(profile["probe_policy"], "workload-measurement")
        self.assertEqual(profile["engine"]["vm_logging"], "progress-stdout")
        self.assertNotEqual(configuration(diagnostic=True), profile)
        self.assertEqual(profile["abi_suite_id"], 7)
        self.assertEqual(profile["security_invocation_observer"], "disabled")
        self.assertEqual(configuration(diagnostic=True)["security_invocation_observer"],
                         "bounded-pic-transitions-and-config-loads-v1")

    def test_optional_execution_overrides_are_removed_from_controlled_environment(self):
        with patch.dict(os.environ, {"TXPLANE_PRELINK_BASE_LAYOUT": "x", "RISCV_ITEXT": "1", "PATH": "kept"}, clear=True):
            self.assertEqual(execution_environment(), {"PATH": "kept"})


if __name__ == "__main__":
    unittest.main()
