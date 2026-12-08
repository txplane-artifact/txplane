"""Synthetic K23 consumer-interface tests; never evidence of Kernel execution."""
import copy
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest

import script_test_paths

spec = importlib.util.spec_from_file_location("k23", (script_test_paths.SCRIPTS / "acceptance/owner-rights-evidence.py"))
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="k23-interface-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.prepared = {"bpa": {"sha256": "a" * 64}, "handoff_sha256": "b" * 64,
                         "handoff": tool.handoff()}
        self.report = {
            "schema": "txplane.k23.observations.v1", "producer": "chain-k23-harness",
            "test_only": True, "run_id": "synthetic", "source_commit": "c" * 40,
            "bpa_sha256": "a" * 64, "handoff_sha256": "b" * 64,
            "recipient_encoding": "contract_handle",
            "contract_handles": {"owner_probe": 0, "recipient_probe": 1},
            "cases": [],
        }
        for name in ("kernel", "profile", "execution_log"):
            self.report[name] = self.file(name, ("synthetic " + name).encode())
        self.report["object_type_directory"] = self.file("directory", b"".join(
            struct.pack("<8I", ty, 9, rights, 0, 1, 0, 4, 4096)
            for ty, rights in ((7, 3), (8, 1))))
        for index, case in enumerate(tool.cases()):
            rights = 3 if case["type_id"] == 7 else 1
            expected = case["expected"]
            events = []
            if expected["transaction"] == "Committed":
                events.append(f"K23 role=owner op=created object=0 grant=0 rights={rights} length=4")
                events += [f"K23 role=owner op=second_write value={tool.PAYLOAD}",
                           "K23 role=owner op=delete status=0", "K23 role=owner op=read value=0"]
                if case["function"] == "cross":
                    cb_rights = rights if case["arguments"][-1] == 0 else 0
                    events += [f"K23 role=recipient op=callback_return rights={cb_rights}"] * 2
                    if case["arguments"][-1] == 0:
                        events += ["K23 role=recipient op=lookup object=0 kind=NONE"] * 2
                    else:
                        events += [f"K23 role=recipient op=lookup object=0 grant=1 rights={rights} length=4"] * 2
                        events += ["K23 role=callback op=lookup object=0 kind=NONE"] * 2
            receipt = {
                "case_id": case["id"], "run_id": "synthetic", "bpa_sha256": "a" * 64,
                "transaction_identity": f"synthetic-tx-{index}", "deploy": "Committed", "phase": "invoke",
                "module": "owner_probe", "function": case["function"],
                "arguments": [1 if v == "$recipient_handle" else v for v in case.get("arguments", [])],
                "payload_hex": case.get("payload_hex"), "committed_events": events,
                "state_unchanged": expected["transaction"] == "Rejected",
                "raw_receipt": self.file(f"raw-{index}", f"synthetic receipt {index}".encode()),
                "trace": self.file(f"trace-{index}", f"synthetic trace {index}".encode()),
                **{key: expected.get(key) for key in
                   ("transaction", "terminal_status", "return_u32", "failure_operation",
                    "failure_code", "failure_stage")},
                **{field + "_sha256": self.report[field]["sha256"] for field in
                   ("kernel", "profile", "object_type_directory")},
            }
            self.report["cases"].append({"id": case["id"], "observation": self.file(
                f"case-{index}.json", json.dumps(receipt).encode())})

    def file(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return tool.file_record(path)

    def validate(self):
        return tool.verify(self.prepared, self.report, self.root, allow_test=True)

    def mutate_case(self, index, callback):
        row = self.report["cases"][index]
        path = Path(row["observation"]["path"])
        value = tool.read_json(path)
        callback(value)
        path.write_text(json.dumps(value))
        row["observation"] = tool.file_record(path)

    def test_synthetic_is_not_real_execution(self):
        with self.assertRaisesRegex(ValueError, "test-only"):
            tool.verify(self.prepared, self.report, self.root)
        result = self.validate()
        self.assertEqual(result["status"], "TEST_REPORT_MATCH")
        self.assertEqual(result["acceptance"], "NOT_EVALUATED")
        self.assertEqual(result["validated_cases"], 39)
        self.assertEqual(result["pending_cases"], [])

    def test_zero_based_owner_handle_is_valid(self):
        self.assertEqual(self.report["contract_handles"], {"owner_probe": 0, "recipient_probe": 1})
        self.assertEqual(self.validate()["validated_cases"], 39)

    def test_invalid_handles_are_not_zero_based_indices(self):
        original = self.report["contract_handles"]
        for handles in (None, [], {}, {"owner_probe": 0},
                        {"owner_probe": 0, "recipient_probe": 0},
                        *({"owner_probe": bad, "recipient_probe": 1}
                          for bad in (-1, 0xFFFFFFFF, 0x100000000, False, "0", 0.0))):
            with self.subTest(handles=handles):
                self.report["contract_handles"] = handles
                with self.assertRaisesRegex(ValueError, "actual contract handles"):
                    self.validate()
        self.report["contract_handles"] = original

    def test_short_recipients_require_immediate_kcall_rejection(self):
        plan = tool.handoff()
        self.assertEqual(tool.read_json(tool.FIXTURE / "handoff.json"), plan)
        self.assertEqual(plan["pending_cases"], [])
        for label, type_id in (("ordinary", 7), ("restricted", 8)):
            for name, op in (("short-recipient", 5), ("short-contract-recipient", 9)):
                active = next(c for c in plan["cases"] if c["id"] == label + "-" + name)
                self.assertEqual(active["arguments"], [type_id, op])
                self.assertEqual(active["expected"]["transaction"], "Rejected")
                self.assertEqual(active["expected"]["terminal_status"], -1)
                self.assertEqual(active["expected"]["failure_stage"], "kcall")

    def test_address_probe_cannot_replace_contract_probe(self):
        contract = next(i for i, c in enumerate(self.report["cases"])
                        if c["id"] == "ordinary-short-contract-recipient")
        address = next(c for c in self.report["cases"] if c["id"] == "ordinary-short-recipient")
        self.report["cases"][contract] = copy.deepcopy(address)
        with self.assertRaisesRegex(ValueError, "duplicate/unplanned"):
            self.validate()

    def test_late_effect_rejection_is_not_an_immediate_kcall_rejection(self):
        for label in ("ordinary", "restricted"):
            for name in ("short-recipient", "short-contract-recipient"):
                index = next(i for i, c in enumerate(tool.cases()) if c["id"] == label + "-" + name)
                with self.subTest(case=label + "-" + name):
                    # Even with the same errno/operation, the rejection stage must match.
                    self.mutate_case(index, lambda c: c.update(failure_stage="effect_stage"))
                    with self.assertRaisesRegex(ValueError, "failure_stage mismatch"):
                        self.validate()
                    self.mutate_case(index, lambda c: c.update(failure_stage="kcall"))

    def test_missing_failure_stage_is_not_inferred(self):
        self.mutate_case(3, lambda c: c.pop("failure_stage"))
        with self.assertRaisesRegex(ValueError, "failure_stage mismatch"):
            self.validate()

    def test_missing_duplicate_and_unplanned_cases(self):
        original = copy.deepcopy(self.report["cases"])
        for rows in (original[:-1], [original[0]] * len(original),
                     [dict(original[0], id="invented"), *original[1:]]):
            self.report["cases"] = rows
            with self.assertRaisesRegex(ValueError, "coverage|duplicate/unplanned"):
                self.validate()

    def test_frozen_restricted_rights_cannot_be_replaced_by_rw(self):
        data = bytearray(Path(self.report["object_type_directory"]["path"]).read_bytes())
        struct.pack_into("<I", data, 32 + 8, 3)
        self.report["object_type_directory"] = self.file("wrong-directory", data)
        with self.assertRaisesRegex(ValueError, "frozen owner_access_rights mismatch"):
            self.validate()

    def test_frozen_directory_requires_both_types_and_unique_rows(self):
        data = Path(self.report["object_type_directory"]["path"]).read_bytes()
        for invalid, message in ((data[:32], "required type"), (data + data[:32], "duplicate"),
                                 (data[:-1], "row length")):
            self.report["object_type_directory"] = self.file("invalid-directory", invalid)
            with self.assertRaisesRegex(ValueError, message):
                self.validate()

    def test_wrong_kernel_context_or_bpa_is_rejected(self):
        self.mutate_case(0, lambda c: c.update(profile_sha256="f" * 64))
        with self.assertRaisesRegex(ValueError, "frozen context mismatch"):
            self.validate()
        self.report["bpa_sha256"] = "e" * 64
        with self.assertRaisesRegex(ValueError, "BPA identity mismatch"):
            self.validate()

    def test_deploy_failure_cannot_satisfy_permission_negative(self):
        self.mutate_case(3, lambda c: c.update(phase="deploy", deploy="Rejected"))
        with self.assertRaisesRegex(ValueError, "deploy/loader rejection"):
            self.validate()

    def test_wrong_rejection_status_is_not_expected_failure(self):
        self.mutate_case(3, lambda c: c.update(terminal_status=-22))
        with self.assertRaisesRegex(ValueError, "terminal_status mismatch"):
            self.validate()

    def test_rejected_events_and_mutations_must_rollback(self):
        self.mutate_case(3, lambda c: c.update(committed_events=["counter deleted"]))
        with self.assertRaisesRegex(ValueError, "published events"):
            self.validate()
        self.mutate_case(3, lambda c: c.update(committed_events=[], state_unchanged=False))
        with self.assertRaisesRegex(ValueError, "changed ledger state"):
            self.validate()

    def test_missing_callback_and_return_are_rejected(self):
        index = next(i for i, c in enumerate(tool.cases()) if c["id"] == "ordinary-recipient-repeated-callbacks")
        self.mutate_case(index, lambda c: c.update(committed_events=[e for e in c["committed_events"]
                                                         if "role=callback" not in e]))
        with self.assertRaisesRegex(ValueError, "callback revived"):
            self.validate()
        self.mutate_case(0, lambda c: c.update(return_u32=None))
        with self.assertRaisesRegex(ValueError, "return_u32 mismatch"):
            self.validate()

    def test_booleans_are_not_numeric_status_or_arguments(self):
        self.mutate_case(2, lambda c: c.update(return_u32=False))
        with self.assertRaisesRegex(ValueError, "return_u32 mismatch"):
            self.validate()

    def test_trace_hash_is_verified(self):
        observation = tool.read_json(self.report["cases"][0]["observation"]["path"])
        Path(observation["trace"]["path"]).write_bytes(b"different trace")
        with self.assertRaisesRegex(ValueError, "evidence (digest|size) mismatch"):
            self.validate()

    def test_report_output_cannot_replace_input_or_alias(self):
        source = self.root / "input.json"
        source.write_text("source")
        with self.assertRaisesRegex(ValueError, "overwrite"):
            tool.safe_output(source, [source])
        alias = self.root / "alias.json"
        alias.symlink_to(source)
        with self.assertRaisesRegex(ValueError, "symlink"):
            tool.safe_output(alias, [source])
        hard = self.root / "hard.json"
        hard.hardlink_to(source)
        with self.assertRaisesRegex(ValueError, "hard links"):
            tool.safe_output(hard, [source])

    def test_failure_report_replaces_old_pass(self):
        report = self.root / "report.json"
        tool.write_report(report, {"status": "PASS"})
        tool.write_report(report, {"status": "FAIL"})
        self.assertEqual(tool.read_json(report)["status"], "FAIL")

    def test_lookup_abi_must_retain_variant_payloads(self):
        # Regression for tuple payloads being erased by the current collector.
        abi = [{"self_module_handle_idx": 0, "module_handles": [{"name": 0}],
                "identifiers": ["object", "ObjectHandle", "ObjectLookup", "Found", "Missing", "Failed",
                                "view", "code", "find_by_object_id", "find_by_bound_state_key"],
                "datatype_handles": [{"name": 1}, {"name": 2}],
                "enum_defs": [{"enum_handle": 1, "variants": [
                    {"variant_name": 3, "fields": [{"name": 6, "signature": {"Datatype": 0}}]},
                    {"variant_name": 4, "fields": []},
                    {"variant_name": 5, "fields": [{"name": 7, "signature": "U32"}]}]}],
                "function_handles": [{"name": 8, "return_": 0}, {"name": 9, "return_": 0}],
                "signatures": [[{"Datatype": 1}]]}]
        tool.validate_lookup_abi(abi)
        removed_api = copy.deepcopy(abi)
        removed_api[0]["identifiers"].append("transfer_to_object")
        removed_api[0]["function_handles"].append({"name": 10, "return_": 0})
        with self.assertRaisesRegex(ValueError, "unsupported transfer_to_object"):
            tool.validate_lookup_abi(removed_api)
        abi[0]["enum_defs"][0]["variants"][0]["fields"] = []
        with self.assertRaisesRegex(ValueError, "lost its VIEW/error payload"):
            tool.validate_lookup_abi(abi)


if __name__ == "__main__":
    unittest.main()
