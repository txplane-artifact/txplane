"""Synthetic business observations only; never benchmark samples."""
from copy import deepcopy
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import normal_workloads as normal
import normal_workloads_oracle as oracle
import normal_smoke as smoke
from t6_scan import encoded, read, sha


def observations(plan):
    files = {name: {"sha256": sha(name.encode())} for name in (
        "kernel.elf", "artifacts/foundation.bpa", "artifacts/security.bpa", "artifacts/function.bpa", "function/merkle_verify.txar")}
    files.update({c["security_txar"]: {"sha256": sha(c["security_txar"].encode())}
                  for c in plan["cells"] if c.get("security_txar")})
    manifest = {"plan_sha256": sha(encoded(plan)), "files": files,
                "entries": {c["id"]: {"entry_id": 42} for c in plan["cells"]}}
    rows = []
    for cell in plan["cells"]:
        row = {"cell_id": cell["id"], "module": cell["module"], "function": cell["function"],
               "payload_hex": cell["payload_hex"], "entry_id": 42, "backend": "TxPlaneRv32",
               "execution_path": "production-deploy", "status": "Committed", "fallback_count": 0,
               "native_instructions": 100, "gas_consumed": 100, "returned_hex": "", "cross_domain_calls": 0,
               "object_effects": {"changed": [], "created": [], "deleted": []}, "module_txar_sha256": None,
               "bpa_sha256": files[f'artifacts/{cell["workload"]}.bpa']["sha256"]}
        if cell["workload"] == "foundation":
            from domain_oracle import member_artifacts
            members = member_artifacts(row["bpa_sha256"], ("root_a", "worker_b"))
            row["deployed_type_bindings"] = [
                dict(name="root_a",artifact_id=members["root_a"],type_bindings=[[61447,0x80000000]],create_set=[0x80000000]),
                dict(name="worker_b",artifact_id=members["worker_b"],type_bindings=[],create_set=[])]
            def obj(oid, text):
                return {"id": oid, "version": 0, "owner": {"kind": "Account", "id": 0xA11CE},
                        "object_type_id": 0x80000000, "data_hex": text.encode().hex()}
            row["objects_before"] = {"bound": obj(0xF005, "foundation-bound-state-v0"),
                                     "argument": obj(0xF006, "foundation-state-v0"), "created": None}
            row["objects_before"]["bound"]["owner"] = {"kind": "Contract", "id": 100}
            row["objects_after"] = deepcopy(row["objects_before"])
            row["member_artifact_ids"] = members
            row["object_access"] = cell["access"]
            row["cross_domain_calls"] = cell["cross_domain_calls"]
            selector = cell["selector"]
            if selector in (4, 5):
                row["objects_after"]["argument"]["version"] = 1
                row["objects_after"]["argument"]["data_hex"] = b"foundation-state-v1".hex()
                row["object_effects"]["changed"] = [0xF006]
            elif selector == 6:
                value = obj(900, "foundation-created-v1")
                value["owner"] = {"kind": "Contract", "id": members["worker_b"]}
                row["objects_after"]["created"] = value
                row["object_effects"] = {"changed": [900], "created": [900], "deleted": []}
            elif selector == 7:
                row["objects_after"]["argument"] = None
                row["object_effects"] = {"changed": [0xF006], "created": [], "deleted": [0xF006]}
            frames = {label: i for i, label in enumerate(dict.fromkeys(cell["event_path"]))}
            row["events"] = [{"event_type": 1, "topics_hex": b"foundation-v1".hex(), "payload_hex": label.encode().hex(),
                              "frame_id": frames[path], "emitter_member": "root_a" if path.startswith("A") else "worker_b"}
                             for label, path in zip(cell["events"], cell["event_path"])]
        else:
            text = "Fibonacci 5 is 5\n" if cell["workload"] == "security" else "FunctionKCall merkle verification passed\n"
            row["events"] = [{"event_type": 1, "topics_hex": b"txplane-runtime.println".hex(), "payload_hex": text.encode().hex()}]
            if cell["workload"] == "security":
                row["security"] = {"active_bindings": 0, "invocations": 0} if cell["variant"] == "unbound" else {
                    "active_bindings": 1, "invocations": 1, "dispatch": "kernel-typed", "event": cell["hook"]["event"],
                    "kcall_id": cell["hook"]["kcall_id"], "config_hex": cell["config_hex"], "decision": "ALLOW"}
                if cell["security_txar"]:
                    row["module_txar_sha256"] = files[cell["security_txar"]]["sha256"]
            else:
                row["module_txar_sha256"] = files["function/merkle_verify.txar"]["sha256"]
                row["function_service"] = {"dispatch": "kernel-function", "kcall_id": 0x830, "module_id": 32,
                    "export_id": 0, "request_hex": bytes(64).hex() + "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
                    "result_hex": "01", "business_sha256_calls": 1, "business_sha256_bytes": 64, "hcall_id": 0x83000001}
        rows.append(row)
    return manifest, {"schema": "txplane.normal.observations.v1", "test_only": True,
                      "plan_sha256": manifest["plan_sha256"], "manifest_sha256": "test-manifest",
                      "kernel_sha256": files["kernel.elf"]["sha256"], "observations": rows}


class NormalPlanTests(unittest.TestCase):
    def setUp(self):
        from main import profile_config
        self.profile = profile_config("perf")
        self.plan = normal.plan(self.profile)

    def test_plan_counts_and_one_shot_lifecycle(self):
        self.assertEqual(self.plan["coverage"], {"foundation": 7, "security": 9, "function": 1,
                         "cells": 17, "independent_sequences": 119, "measured_transactions": 1449})
        for cell in self.plan["cells"][:7]:
            self.assertEqual(cell["sequence"], {"warmup_transactions": 0, "measured_transactions": 1})
        self.assertEqual(len({tuple(row.values()) for row in self.plan["schedule"]}), 119)
        self.assertEqual(self.plan["execution"]["status"], "NOT_RUN")

    def test_illegal_grid_config_or_vector_rejected(self):
        mutations = [("foundation", lambda d: d["cases"][0].update(selector=11)),
                     ("foundation", lambda d: d["sequence"].update(measured_transactions=20)),
                     ("security", lambda d: d["hooks"][0].update(config_u32=[5, 5])),
                     ("security", lambda d: d["hooks"][1].update(kcall_id=5)),
                     ("function", lambda d: d["service"].update(root_hex="00" * 32)),
                     ("function", lambda d: d["service"].update(request_bytes=64))]
        for role, mutate in mutations:
            with self.subTest(role=role), tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / "definition"
                shutil.copytree(normal.DEFINITION, root)
                path = root / f"{role}.json"
                data = read(path)
                mutate(data)
                path.write_bytes(encoded(data))
                with self.assertRaises(ValueError):
                    normal.plan(self.profile, root)

    def test_outer_warmup_rejected(self):
        with self.assertRaises(ValueError):
            normal.plan({**self.profile, "warmup": 1})

    def test_fixed_checked_pack_same_metadata(self):
        for index in (7, 10, 13):
            fixed, checked = self.plan["cells"][index + 1:index + 3]
            args = normal.security_args(fixed, "same-input", "same-output", "frozen-kernel")
            self.assertEqual(args, normal.security_args(checked, "same-input", "same-output", "frozen-kernel"))
            self.assertEqual(args[-2:], ["--kernel", "frozen-kernel"])
            self.assertTrue(fixed["config_hex"])

    def test_metadata_cannot_hide_extra_bindings(self):
        cell = self.plan["cells"][7]
        entry = {"name": cell["function"], "parameters": ["u32"], "returns": [], "entry_id": 19, "rva_symbol": "real_entry"}
        self.assertEqual(normal.entry_metadata({"entries": [entry]}, cell)["entry_id"], 19)
        for field, value in (("parameters", []), ("returns", ["u32"]), ("rva_symbol", ""),
                             ("security_bindings", [{}]), ("object_slots", [{}])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                normal.entry_metadata({"entries": [{**entry, field: value}]}, cell)

    def test_snapshot_and_smoke_output_protection(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "overwrite"):
                normal.freeze(Path(directory), self.plan, Path("absent"), Path("absent"), Path("absent"))
        with self.assertRaisesRegex(ValueError, "Foundation"):
            smoke.invocation(self.plan["cells"][0], Path("input"), Path("runner"))

    def test_smoke_requires_real_deploy_and_invoke(self):
        good = "deploy: status=Committed tx=1 instruction_verification=passed\ninvoke: status=Committed tx=2 native_instructions=1\nTXPLANE_CONTRACT_RUN_RESULT status=PASS backend=TxPlaneRv32 configured_backend_count=1 fallback_count=0\n"
        self.assertTrue(smoke.successful(good, 0))
        for text in (good.replace("native_instructions=1", "native_instructions=0"),
                     good.replace("status=Committed", "status=Rejected"), good.replace("fallback_count=0", "fallback_count=1"), "PASS"):
            self.assertFalse(smoke.successful(text, 0))
        self.assertFalse(smoke.successful(good, 1))


class NormalOracleTests(unittest.TestCase):
    def setUp(self):
        self.plan = normal.plan({"warmup": 0, "repetitions": 1, "seeds": [0]})
        self.manifest, self.report = observations(self.plan)

    def verify(self, allow_test=True):
        return oracle.verify(self.plan, self.manifest, "test-manifest", self.report, allow_test)

    def row(self, cell_id):
        return next(r for r in self.report["observations"] if r["cell_id"] == cell_id)

    def test_synthetic_never_becomes_performance(self):
        with self.assertRaisesRegex(ValueError, "synthetic"):
            self.verify(False)
        result = self.verify()
        self.assertEqual(result["observations"], 17)
        self.assertEqual(result["performance_verdict"], "NOT_EVALUATED")
        self.assertEqual(result["status"], "TEST_OBSERVATIONS_MATCH")

    def test_missing_duplicate_wrong_artifact(self):
        baseline = deepcopy(self.report)
        for mutate in (lambda r: r["observations"].pop(), lambda r: r["observations"].__setitem__(1, r["observations"][0]),
                       lambda r: r.update(kernel_sha256="wrong"), lambda r: r["observations"][0].update(bpa_sha256="wrong"),
                       lambda r: r["observations"][0].update(entry_id=0)):
            self.report = deepcopy(baseline)
            mutate(self.report)
            with self.assertRaises(ValueError):
                self.verify()

    def test_rw_no_store_requires_unchanged_bytes_version_and_effects(self):
        row = self.row("foundation-ReadWriteNoStore")
        self.verify()
        row["objects_after"]["argument"]["version"] = 1
        with self.assertRaisesRegex(ValueError, "final object"):
            self.verify()
        row["objects_after"]["argument"]["version"] = 0
        row["object_effects"]["changed"] = [0xF006]
        with self.assertRaisesRegex(ValueError, "receipt effects"):
            self.verify()

    def test_bound_state_cannot_change(self):
        self.row("foundation-ReadOnly")["objects_after"]["bound"]["data_hex"] = "00"
        with self.assertRaisesRegex(ValueError, "final object"):
            self.verify()

    def test_created_owner_is_worker_not_root(self):
        self.row("foundation-CreateTransferLookupUpdate")["objects_after"]["created"]["owner"]["id"] = 100
        with self.assertRaisesRegex(ValueError, "final object"):
            self.verify()

    def test_deleted_object_must_be_absent(self):
        row = self.row("foundation-TransferImportedDelete")
        row["objects_after"]["argument"] = row["objects_before"]["argument"]
        with self.assertRaisesRegex(ValueError, "final object"):
            self.verify()

    def test_reentry_must_create_distinct_frame(self):
        self.row("foundation-A1_B1_A2")["events"][2]["frame_id"] = 0
        with self.assertRaisesRegex(ValueError, "frame reused"):
            self.verify()

    def test_security_config_and_real_dispatch_required(self):
        baseline = deepcopy(self.report)
        for field, value in (("config_hex", ""), ("dispatch", "host-hook"), ("invocations", 0), ("decision", "DENY")):
            self.report = deepcopy(baseline)
            self.row("security-kcall-request-checked-allow")["security"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verify()

    def test_business_event_cannot_be_silenced(self):
        self.row("security-call-enter-unbound")["events"] = []
        with self.assertRaisesRegex(ValueError, "business events"):
            self.verify()

    def test_sha_counter_and_service_result_not_guest_return(self):
        baseline = deepcopy(self.report)
        for mutate in (lambda r: r["function_service"].update(business_sha256_bytes=96),
                       lambda r: r["function_service"].update(request_hex="00" * 96),
                       lambda r: r["function_service"].update(result_hex="00"), lambda r: r.update(returned_hex="01")):
            self.report = deepcopy(baseline)
            mutate(self.row("function-known-pair"))
            with self.assertRaises(ValueError):
                self.verify()


if __name__ == "__main__":
    unittest.main()
