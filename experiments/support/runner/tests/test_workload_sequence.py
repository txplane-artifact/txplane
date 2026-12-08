"""Invented envelopes test admission only; never saved as measured evidence."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import main
import normal_workloads
import sensitive_workloads
from measurement import sequence_metrics
from execution_protocol import SCHEMA, TIMING_POLICY, workload_capabilities, validate_deployed_configuration
from t6_scan import sha, encoded
from t6_experiment import schedule
from workload_protocol import request_for, validate_sequence, comparable, check_business, security_invocations, security_allow_evidence, function_invocations
from workload_experiment import evaluate, render


class ConfigurationPublicationTests(unittest.TestCase):
    def test_only_directory_and_config_versions_advance_once_during_publish(self):
        before = bytearray(256)
        struct.pack_into("<4sIII", before, 0, b"KDC2", 2, 256, len(before))
        struct.pack_into("<Q", before, 84, 42)
        after = before.copy()
        for offset in (20, 92):
            struct.pack_into("<Q", before, offset, 255)
            struct.pack_into("<Q", after, offset, 256)
        activation = {"active_hex":before.hex(), "final_hex":after.hex(),
                      "deployment":{"declared_types":2, "configuration_sha256":sha(after)}}
        validate_deployed_configuration(activation)
        for offset in (0, 20, 84, 92, 124):
            wrong = after.copy()
            wrong[offset] ^= 1
            for digest in (sha(after), sha(wrong)):
                with self.subTest(offset=offset, digest=digest), self.assertRaises(ValueError):
                    validate_deployed_configuration({**activation, "final_hex":wrong.hex(),
                        "deployment":{"declared_types":2, "configuration_sha256":digest}})
        with self.assertRaises(ValueError):
            validate_deployed_configuration({**activation, "deployment":{"declared_types":0, "configuration_sha256":sha(after)}})
        with self.assertRaises(ValueError):
            validate_deployed_configuration({"active_hex":before.hex(), "final_hex":after.hex()})

        previous_master = {"active_hex": before.hex(), "post_deploy_hex": after.hex(), "final_hex": after.hex()}
        with self.assertRaisesRegex(ValueError, "missing deployment"):
            validate_deployed_configuration(previous_master)


def envelope(request):
    rows = []
    for i, step in enumerate([{"role": "deploy"}] + request["steps"]):
        expected = step.get("expected", "Committed")
        rows.append({**step, "objects_before": None, "objects_after": None, "imports": [],
            "logical_operation_id": f'{request["execution"]["logical_sequence_id"]}:tx:{i}',
            "attempt_id": request["execution"]["attempt_id"],
            "service_start_ns": i * 100 + 1, "service_end_ns": i * 100 + 90,
            "lifecycle_phase": "deploy" if i == 0 else "first-invoke" if i == 1 else "materials-reused-new-session",
            "receipt": {"transaction_id": i + 1, "status": "Committed" if expected == "Committed" else "Rejected",
                "raw_status": {"Committed": "Committed", "Deny77": "Rejected(InvalidEffect)", "OutOfGas": "Rejected(ResourceExhausted)"}[expected],
                "native_instructions": 123, "gas_consumed": step.get("resource_limit", 456) if expected == "OutOfGas" else 456,
                "instruction_verification": "passed" if i == 0 else "not-applicable", "canonical_receipt_hex": "00", "trace": [],
                "failure": {"error_code": 77} if expected == "Deny77" else None}})
    measured = [r for r in rows if r["role"] == "measure"]
    member = request["steps"][0]["module"]
    binding = {"name": member, "artifact_id": 100, "type_bindings": [], "create_set": []}
    config_hex = "01" if request["module_input"] else "00"
    return {"schema": SCHEMA, "test_only": False, "terminal_status": "completed",
        "execution_request": deepcopy(request["execution"]), "configuration": deepcopy(request["execution"]["configuration"]),
        "capabilities": workload_capabilities("workload"), "timing_policy": TIMING_POLICY, "request_sha256": sha(encoded(request)),
        **{k: request[k] for k in ("sequence_id", "cell_id", "seed", "repetition", "diagnostic", "bpa_sha256", "kernel_sha256")},
        "workload_id": request["workload"], "driver_sha256": "test-driver", "backend": "TxPlaneRv32", "fallback_count": 0,
        "type_identity_scheme": "code-local-v1", "type_protocol": "defined-writer-v1", "member_artifact_ids": {member: 100},
        "deployed_type_bindings": [binding] if request["diagnostic"] else [],
        "process_instance_id": "test", "ledger_instance_id": "test:ledger", "factory_instance_id": "test:factory",
        "clock": "process-relative std::time::Instant nanoseconds", "caller": 0xA11CE if request["genesis"] == "foundation" else 42,
        "activation": {"before_hex": "00", "active_hex": config_hex, "final_hex": config_hex,
                       "deployment": {"declared_types": 0, "configuration_sha256": sha(bytes.fromhex(config_hex))},
                       "module_sha256": (request["module_input"] or {}).get("sha256")},
        "transactions": rows, "measure_start_ns": measured[0]["service_start_ns"], "measure_end_ns": measured[-1]["service_end_ns"]}


class WorkloadSequenceTests(unittest.TestCase):
    def setUp(self):
        self.normal = normal_workloads.plan(main.profile_config("perf"))
        self.sensitive = sensitive_workloads.plan(main.profile_config("quick"))
        self.formal_sensitive = sensitive_workloads.plan(main.profile_config("e06-formal"))

    def request(self, selected, name, diagnostic=False):
        cell = next(c for c in selected["cells"] if c["id"] == name)
        class Hashes(dict):
            def __missing__(self, key):
                return {"sha256": key}
        manifest = {"files": Hashes(), "entries": {c["id"]: {"entry_id": 1 if c["function"] == "update" else 0} for c in selected["cells"]}}
        with patch("workload_protocol.read", return_value=manifest):
            return request_for(Path("/unit-only"), selected, cell,
                               {"cell_id": name, "seed": 0, "repetition": 0, "diagnostic": diagnostic}, "test")

    def test_grid_diagnostics_are_separate_from_repetitions(self):
        normal = schedule(self.normal)
        self.assertEqual((sum(i["diagnostic"] for i in normal), len(normal)), (17, 136))
        sensitive = schedule(self.sensitive)
        self.assertEqual((sum(i["diagnostic"] for i in sensitive), len(sensitive)), (66, 132))

    def test_all_77_cells_generate_valid_roles_and_expected_outcomes(self):
        for selected in (self.normal, self.sensitive):
            for cell in selected["cells"]:
                request = self.request(selected, cell["id"])
                with self.subTest(cell=cell["id"]):
                    validate_sequence(envelope(request), request, "test-driver")

    def test_counter_request_requires_deployment_proof_in_both_modes(self):
        from counter_workloads import plan
        selected = plan({"warmup": 0, "repetitions": 1, "seeds": [0]})
        for diagnostic in (False, True):
            request = self.request(selected, "shared-counter-increment", diagnostic)
            value = envelope(request)
            value["counter_model"] = "shared-bound-counter-v1"
            del value["activation"]["deployment"]
            with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(ValueError, "missing deployment configuration proof"):
                validate_sequence(value, request, "test-driver")

    def test_generic_request_requires_current_publication(self):
        for diagnostic in (False, True):
            request = self.request(self.sensitive, "minimal", diagnostic)
            for missing in ("type_protocol", "deployed_type_bindings", "deployment"):
                value = envelope(request)
                del (value["activation"] if missing == "deployment" else value)[missing]
                with self.subTest(diagnostic=diagnostic, missing=missing), self.assertRaises(ValueError):
                    validate_sequence(value, request, "test-driver")

    def test_fine_host_diagnostic_cannot_leak_into_timing_samples(self):
        request = self.request(self.sensitive, "minimal")
        value = envelope(request)
        validate_sequence(value, request, "test-driver")
        value["transactions"][1]["receipt"]["workload_observation"] = {"host_work": {"schema": "txplane.host-work.v1"}}
        with self.assertRaises(ValueError): validate_sequence(value, request, "test-driver")

    def test_foundation_is_never_warmed_or_repeated_in_place(self):
        req = self.request(self.normal, "foundation-ReadWriteOneStore")
        self.assertEqual(req["genesis"], "foundation")
        self.assertEqual(len(req["steps"]), 1)
        self.assertEqual(req["steps"][0]["access"], "Write")

    def test_security_and_function_activation(self):
        req = self.request(self.normal, "security-kcall-request-checked-allow")
        self.assertEqual((req["module_input"]["event"], req["module_input"]["kcall_id"]), (2, 4))
        self.assertEqual([s["role"] for s in req["steps"]], ["warmup"] * 3 + ["measure"] * 20)
        req = self.request(self.normal, "function-known-pair")
        self.assertEqual(req["module_input"]["kind"], "function")
        self.assertEqual(req["module_input"]["kcall_id"], 0x830)
        req = self.request(self.normal, "security-tx-effect-check-checked-allow")
        self.assertEqual(req["module_input"]["event"], 3)  # Not TXAR hook_mask=4.

    def test_updates_and_expected_failure_recovery(self):
        req = self.request(self.sensitive, "updates-64")
        self.assertEqual(req["object_bytes"], 262144)
        self.assertEqual([s["access"] for s in req["steps"]], ["Write"] * 8)
        for name, expected in (("early-4-reject", "Deny77"), ("late-8-reject", "Deny77"), ("depth-4-oog", "OutOfGas")):
            req = self.request(self.sensitive, name)
            self.assertEqual(req["steps"][0]["expected"], expected)
            self.assertEqual(req["steps"][1]["function"], "minimal")
            self.assertEqual(req["steps"][1]["resource_limit"], 5_000_000)
            metric = sequence_metrics(envelope(req))
            self.assertEqual(metric["transactions"], 1)
            self.assertEqual(metric["success_tps"], 0)

    def test_formal_minimal_is_a_real_fresh_ledger_sequence(self):
        request = self.request(self.formal_sensitive, "minimal")
        self.assertEqual(request["e06_first_invoke_sequence"]["order"], "fresh-ledger-per-invoke")
        self.assertEqual(len(request["steps"]), 2005)
        value = envelope(request)
        value["fresh_session_ids"] = []
        for i, row in enumerate(value["transactions"][1:]):
            row["receipt"]["transaction_id"] = 2
            session = f"session:{i}"
            row.update(session_instance_id=session, ledger_instance_id=session + ":ledger",
                       factory_instance_id=session + ":factory", lifecycle_phase="first-invoke")
            value["fresh_session_ids"].append(session)
        validate_sequence(value, request, "test-driver")
        value["transactions"][2]["session_instance_id"] = value["transactions"][1]["session_instance_id"]
        value["transactions"][2]["ledger_instance_id"] = value["transactions"][1]["ledger_instance_id"]
        value["transactions"][2]["factory_instance_id"] = value["transactions"][1]["factory_instance_id"]
        value["fresh_session_ids"][1] = value["fresh_session_ids"][0]
        with self.assertRaisesRegex(ValueError, "sessions were reused"):
            validate_sequence(value, request, "test-driver")

    def test_envelope_fail_closed(self):
        request = self.request(self.sensitive, "early-1-reject")
        for mutate in (lambda v: v.update(driver_sha256="other"), lambda v: v.update(diagnostic=True),
                       lambda v: v.update(ledger_instance_id="reset"), lambda v: v["activation"].update(final_hex="00"),
                       lambda v: v["transactions"].pop(), lambda v: v["transactions"][1]["receipt"].update(failure={"error_code": 78}),
                       lambda v: v["transactions"][2]["receipt"].update(transaction_id=1),
                       lambda v: v["transactions"][1]["receipt"].update(workload_observation={"security_invocations": {}}),
                       lambda v: v["transactions"][1].update(objects_before=[]), lambda v: v.update(measure_end_ns=999999)):
            value = envelope(request); mutate(value)
            with self.assertRaises(ValueError):
                validate_sequence(value, request, "test-driver")

    def test_business_checksum_cannot_be_promoted_to_memory_cost(self):
        cell = next(c for c in self.sensitive["cells"] if c["id"] == "memory-1-permuted-same-store")
        from sensitive_oracle import expected_return
        row = {"module": "bench", "imports": [], "objects_before": [], "objects_after": [],
               "receipt": {"returned_hex": expected_return(cell), "events": [], "changed_objects": []}}
        value = {"diagnostic": True, "member_artifact_ids": {"bench": 100}, "transactions": [{}, row]}
        gaps = check_business(self.sensitive, cell, value)
        self.assertIn("retired memory", gaps[0])
        row["receipt"]["returned_hex"] = "00000000"
        with self.assertRaisesRegex(ValueError, "business return"):
            check_business(self.sensitive, cell, value)

    def test_security_requires_pic_completion_and_actual_config_loads(self):
        for cell in (c for c in self.normal["cells"] if c["workload"] == "security"):
            with self.subTest(cell=cell["id"]):
                self.assertTrue(security_invocations(cell, {}))
                config = bytes.fromhex(cell["config_hex"])
                consumed = 0 if cell["variant"] == "fixed-allow" else 8 if cell["hook"]["mask"] == 1 else len(config)
                call = {"module_id": cell["hook"]["module_id"], "image_start": 4096, "entry_pc": 4100,
                        "input_hex": struct.pack("<11I", {1: 1, 2: 2, 4: 3}[cell["hook"]["mask"]],
                            0, 0, 0, 44, 0, 8192, 4, len(config), 44, 0).hex(),
                        "config_hex": cell["config_hex"], "config_byte_reads": [1] * consumed + [0] * (len(config) - consumed),
                        "abi_status": 0, "output_hex": "0100000000000000"}
                evidence = {"schema": "txplane.security-invocations.v1", "error": None,
                            "calls": [] if cell["variant"] == "unbound" else [call]}
                receipt = {"workload_observation": {"security_invocations": evidence}}
                self.assertEqual(security_invocations(cell, receipt), [])
                receipt["raw_status"] = "Committed"
                receipt["workload_observation"]["security_evidence_hex"] = "00" * 80
                self.assertEqual(security_allow_evidence(cell, receipt), [])
                for mutate in (
                    lambda r: r.update(raw_status="Rejected(InvalidEffect)"),
                    lambda r: r["workload_observation"].pop("security_invocations"),
                    lambda r: r["workload_observation"].update(security_evidence_hex="ff" + "00" * 79),
                    lambda r: r["workload_observation"]["security_invocations"].update(error="capture failed"),
                ):
                    invalid=deepcopy(receipt);mutate(invalid)
                    with self.assertRaises(ValueError):security_allow_evidence(cell, invalid)
                evidence["schema"] = "txplane.security-invocations.v2"
                call["borrowed"] = None
                self.assertEqual(security_invocations(cell, receipt), [])
                if cell["variant"] != "unbound":
                    call["borrowed"] = {"invocation_abi": 4}
                    with self.assertRaises(ValueError): security_invocations(cell, receipt)
                    call["borrowed"] = None
                evidence["error"] = "capacity exceeded"
                with self.assertRaises(ValueError): security_invocations(cell, receipt)
                evidence["error"] = None
                if cell["variant"] == "unbound":
                    evidence["calls"].append(call)
                    with self.assertRaises(ValueError): security_invocations(cell, receipt)
                    continue
                for field, wrong in (("module_id", 999), ("abi_status", None), ("config_hex", "ff"),
                        ("output_hex", "020000004d000000"), ("config_byte_reads", [])):
                    original = call[field]; call[field] = wrong
                    with self.assertRaises(ValueError): security_invocations(cell, receipt)
                    with self.assertRaises(ValueError): security_allow_evidence(cell, receipt)
                    call[field] = original
                call["config_byte_reads"][0] = 1 if consumed == 0 else 0
                with self.assertRaises(ValueError): security_invocations(cell, receipt)

    def test_function_requires_real_request_return_and_sha_bytes(self):
        service = self.normal["definitions"]["function"]["service"]
        self.assertTrue(function_invocations(service, {}))
        call = {"entry_pc": 4096, "module_id": 32, "kcall_id": 0x830,
                "request_hex": service["pair_hex"] + service["root_hex"], "status": 0, "value": 1, "result_hex": "01",
                "sha256": [{"hcall_id": service["hcall_id"], "input_hex": service["pair_hex"], "output_hex": service["root_hex"]}]}
        evidence = {"schema": "txplane.function-invocations.v1", "error": None, "calls": [call]}
        receipt = {"workload_observation": {"function_invocations": evidence}}
        self.assertEqual(function_invocations(service, receipt), [])
        for key, wrong in (("module_id", 33), ("kcall_id", 0), ("request_hex", ""), ("status", None),
                           ("value", 0), ("result_hex", "00"), ("sha256", []), ("sha256", call["sha256"] * 2)):
            original = call[key]; call[key] = wrong
            with self.assertRaises(ValueError): function_invocations(service, receipt)
            call[key] = original
        evidence["error"] = "overflow"
        with self.assertRaises(ValueError): function_invocations(service, receipt)

    def test_report_retains_all_failed_cells_and_null_metrics(self):
        report = {"run_id": "unit-only", "sequences": [], "issues": [], "raw_checksums_sha256": "unit-only"}
        verdict = evaluate(self.sensitive, report)
        self.assertEqual(len(verdict["cells"]), 66)
        self.assertEqual(verdict["summary"]["EXECUTION_OR_VALIDATION_FAILED"], 66)
        self.assertTrue(all(r["service_ns"] is None and r["success_tps"] is None for r in verdict["cells"]))
        self.assertFalse(verdict["science_pass"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root / "figures").mkdir()
            output = render(root, verdict, self.sensitive, report, {})
            self.assertIn("N/A", (output / "report.html").read_text())


if __name__ == "__main__":
    unittest.main()
