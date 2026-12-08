"""Synthetic protocol tests, deliberately not benchmark samples or chain evidence."""
from copy import deepcopy
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

RUNNER = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RUNNER))
from deployment_fixtures import scan_publication
import t6_scan as t6
import t6_scan_oracle as oracle


def sample_report(selected):
    """Invented times and receipts ONLY for testing rejection rules."""
    files = {name: {"sha256": t6.sha(name.encode())} for name in
             ("kernel.elf", "artifacts/separate.bpa", "artifacts/group.bpa")}
    artifacts = {"plan_sha256": t6.sha(t6.encoded(selected)), "files": files}
    report = {"schema": "txplane.t6-scan.measurements.v1", "test_only": True,
              "run_id": "synthetic-protocol-test", "abi_suite_id": 7,
              "plan_sha256": artifacts["plan_sha256"],
              "artifact_manifest_sha256": "test-manifest", "sequences": []}
    sampling = selected["sampling"]
    roles = ["deploy"] + ["warmup"] * sampling["warmup_transactions"] + ["measure"] * sampling["measured_transactions"]
    for cell in selected["cells"]:
        for seed in sampling["seeds"]:
            for repetition in range(sampling["independent_repetitions"]):
                txs = []
                for index, role in enumerate(roles):
                    txs.append({"role": role, "service_start_ns": index * 20 + 1,
                                "service_end_ns": index * 20 + 11,
                                "module": cell["module"], "function": cell["function"],
                                "payload_hex": cell["payload_hex"],
                                "receipt": {"transaction_id": index, "status": "Committed",
                                    "instruction_verification": "passed", "returned_hex": "07000000",
                                    "native_instructions": 100, "gas_consumed": 100, "kcalls": 1,
                                    "hcalls": 1, "cross_domain_calls": cell["calls"] if cell["cross_domain_calls"] == "calls" else 0,
                                    "object_effect_count": 0, "package_member_count": cell["member_count"],
                                    "dependency_count": cell["dependency_count"], "loaded_members": cell["loaded_members"]}})
                report["sequences"].append({
                    "cell_id": cell["id"], "seed": seed, "repetition": repetition,
                    "process_instance_id": f'{cell["id"]}-{seed}-{repetition}',
                    "backend": "TxPlaneRv32", "fallback_count": 0,
                    "kernel_sha256": files["kernel.elf"]["sha256"],
                    "bpa_sha256": files[f'artifacts/{cell["artifact"]}.bpa']["sha256"],
                    "capabilities": selected["workload"]["required_driver_capabilities"],
                    **scan_publication(cell["variant"] == "d1-separate"),
                    "object_before": {"object_type_id": 0x80000000, "object_id": 97, "owner_account": 42, "version": 0, "sha256": cell["object_sha256"]},
                    "object_after": {"object_type_id": 0x80000000, "object_id": 97, "owner_account": 42, "version": 0, "sha256": cell["object_sha256"]},
                    "measure_start_ns": (1 + sampling["warmup_transactions"]) * 20,
                    "measure_end_ns": len(roles) * 20, "transactions": txs})
    order = {(s["cell_id"], s["seed"], s["repetition"]): i for i, s in enumerate(selected["schedule"])}
    report["sequences"].sort(key=lambda s: order[s["cell_id"], s["seed"], s["repetition"]])
    return artifacts, report


class T6PlanTests(unittest.TestCase):
    def test_formal_sampling_counts_deploy_and_warmup_in_capacity(self):
        from main import profile_config
        profile = profile_config("e06-formal")
        value = t6.plan(profile)
        self.assertEqual(value["sampling"]["measured_transactions"], 2000)
        self.assertEqual(value["sampling"]["independent_repetitions"], 7)
        profile["sequence"]["measured_transactions"] = 4090
        t6.plan(profile)  # 1 deployment + 5 warmup + 4090 measure
        profile["sequence"]["measured_transactions"] += 1
        with self.assertRaisesRegex(ValueError, "capacity"):
            t6.plan(profile)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="t6-plan-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.definition = self.root / "definition"
        shutil.copytree(t6.DEFINITION, self.definition)
        self.profile = {"warmup": 0, "repetitions": 1, "seeds": [0]}

    def mutate(self, filename, change):
        path = self.definition / filename
        value = t6.read(path)
        change(value)
        path.write_bytes(t6.encoded(value))

    def test_grid_and_independent_sum(self):
        plan = t6.plan(self.profile)
        self.assertEqual(len(plan["cells"]), 16)
        self.assertEqual(len({c["id"] for c in plan["cells"]}), 16)
        self.assertEqual(t6.encoded(plan), t6.encoded(t6.plan(self.profile)))
        for cell in plan["cells"]:
            self.assertEqual(sum(t6.object_bytes(cell["object_bytes"])), 7)
            self.assertEqual(cell["logical_bytes_scanned"], cell["calls"] * cell["object_bytes"])
        self.assertEqual(plan["execution"]["status"], "NOT_RUN")

    def test_invalid_grid(self):
        for value in ([1, 16], [True, 8], [1, 8, 8]):
            with self.subTest(value=value):
                self.mutate("matrix.json", lambda v: v.update(calls=value))
                with self.assertRaisesRegex(ValueError, "grid"):
                    t6.plan(self.profile, self.definition)

    def test_boolean_schema_is_not_a_version(self):
        self.mutate("workload.json", lambda v: v.update(schema_version=True))
        with self.assertRaisesRegex(ValueError, "schema"):
            t6.plan(self.profile, self.definition)

    def test_variant_duplicates(self):
        self.mutate("matrix.json", lambda v: v["variants"].__setitem__(1, v["variants"][0]))
        with self.assertRaisesRegex(ValueError, "variant"):
            t6.plan(self.profile, self.definition)

    def test_incorrect_topology(self):
        self.mutate("matrix.json", lambda v: v["variants"][0].update(dependency_count=0))
        with self.assertRaisesRegex(ValueError, "topology"):
            t6.plan(self.profile, self.definition)

    def test_oracle_not_taken_from_result(self):
        self.mutate("expected.json", lambda v: v.update(returned_u32=8))
        with self.assertRaisesRegex(ValueError, "oracle"):
            t6.plan(self.profile, self.definition)

    def test_outer_warmup_is_not_cache_warmup(self):
        with self.assertRaisesRegex(ValueError, "inside the sequence"):
            t6.plan({**self.profile, "warmup": 3})

    def test_perf_profile(self):
        from main import profile_config
        plan = t6.plan(profile_config("perf"))
        self.assertEqual(plan["sampling"]["independent_repetitions"], 7)
        self.assertEqual(plan["sampling"]["warmup_transactions"], 3)
        self.assertEqual(plan["sampling"]["measured_transactions"], 20)

    def test_entry_metadata(self):
        entry = {"name": "scan", "entry_id": 9, "rva_symbol": "actual_symbol",
                 "parameters": ["u32"], "returns": ["u32"], "object_slots": [t6.SLOT]}
        self.assertEqual(t6.check_entry({"entries": [entry]}, "scan")["entry_id"], 9)
        for field, value in (("parameters", []), ("returns", []), ("object_slots", []), ("rva_symbol", "")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                t6.check_entry({"entries": [{**entry, field: value}]}, "scan")

    def test_path_escape_and_duplicate_json(self):
        with self.assertRaises(ValueError):
            t6.inside(self.root, "../escape")
        path = self.root / "input.json"
        path.write_text('{"a":1,"a":2}')
        with self.assertRaisesRegex(ValueError, "duplicate JSON"):
            t6.read(path)

    def test_output_protection(self):
        path = self.root / "report.json"
        t6.write_new(path, {"first": 1})
        with self.assertRaises(FileExistsError):
            t6.write_new(path, {"second": 2})
        alias = self.root / "alias.json"
        alias.symlink_to(path)
        with self.assertRaises(FileExistsError):
            t6.write_new(alias, {})
        self.assertEqual(t6.read(path), {"first": 1})

    def test_snapshot_tamper(self):
        path = self.root / "snapshot"
        path.mkdir()
        names = ("plan.json", "kernel.elf", "artifacts/separate.bpa", "artifacts/group.bpa")
        files = {name: {"size": 2, "sha256": t6.sha(b"{}") } for name in names}
        for name in names:
            destination = path / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text("{}")  # checksum unit fixture, not a valid BPA
        t6.write_new(path / "manifest.json", {"schema": "txplane.t6-scan.artifacts.v1",
                     "status": "ARTIFACTS_VALIDATED", "files": files,
                     "plan_sha256": files["plan.json"]["sha256"]})
        t6.check_snapshot(path)
        (path / "plan.json").write_text('{"changed":true}')
        with self.assertRaisesRegex(ValueError, "digest"):
            t6.check_snapshot(path)

    def test_freeze_never_overwrites_existing_directory(self):
        with self.assertRaisesRegex(ValueError, "overwrite"):
            t6.freeze(self.root, {}, Path("missing"), Path("missing"))


class T6FreezeTests(unittest.TestCase):
    """Copy/validation orchestration with a stub packer, NOT ELF acceptance tests."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="t6-freeze-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.plan = t6.plan({"warmup": 0, "repetitions": 1, "seeds": [0]})
        self.kernel = self.root / "input-kernel.elf"
        self.kernel.write_bytes(b"\x7fELF mock TXPLANE_ABI_SUITE_7")
        self.binary = self.root / "mock-packer"
        self.binary.write_bytes(b"not executed")
        self.binary.chmod(0o700)
        self.output = self.root / "handoff"
        self.metadata = {}
        for role, artifact in self.plan["artifacts"].items():
            bpa = self.root / artifact["bpa"]
            bpa.parent.mkdir(parents=True, exist_ok=True)
            bpa.write_bytes(role.encode())
            for index, name in enumerate(artifact["modules"]):
                module = self.root / name
                (module / "out").mkdir(parents=True, exist_ok=True)
                (module / "Cargo.toml").write_text("mock manifest")
                for filename in ("package.abi", f"{module.name}.so", f"{module.name}.so.provenance.json", f"{module.name}_struct_layouts.yaml"):
                    (module / "out" / filename).write_bytes(b"mock artifact")
                entries = [{"name": cell["function"], "entry_id": 23, "rva_symbol": "derived_symbol",
                            "parameters": ["u32"], "returns": ["u32"], "object_slots": [t6.SLOT]}
                           for cell in self.plan["cells"] if cell["module"] == module.name]
                self.metadata[module.name] = {"domain_id": index + 1 if role == "separate" else 9,
                                              "entries": list({e["name"]: e for e in entries}.values())}
        self.stale = False

    def run_freeze(self):
        def pack(_binary, action, *args):
            if action == "pack":
                destination = Path(args[-1])
                destination.write_bytes(b"stale" if self.stale else destination.stem.encode())

        with patch.object(t6, "packer", side_effect=pack) as calls, \
             patch.object(t6, "manifest_from_abi", side_effect=lambda p: self.metadata[p.parents[1].name]), \
             patch.object(t6.subprocess, "check_output", side_effect=["test-commit\n", b""]):
            result = t6.freeze(self.output, self.plan, self.kernel, self.binary, source_root=self.root)
        return result, calls

    def test_snapshot_and_entry_derived_without_mutating_sources(self):
        original = self.kernel.read_bytes()
        manifest, calls = self.run_freeze()
        self.assertEqual(calls.call_count, 4)  # verify + repack for each BPA
        self.assertEqual(manifest["entries"]["d1-separate"]["entry_id"], 23)
        self.assertEqual(manifest["build_provenance"], "NOT_ATTESTED")
        self.assertEqual(manifest["chain_execution"], "NOT_RUN")
        self.assertEqual(t6.check_snapshot(self.output), manifest)
        self.assertEqual(self.kernel.read_bytes(), original)

    def test_missing_member_provenance_is_not_published(self):
        sidecar = next(self.root.rglob("*.so.provenance.json"))
        sidecar.unlink()
        with self.assertRaises(FileNotFoundError):
            self.run_freeze()
        self.assertFalse(self.output.exists())

    def test_stale_bpa_is_not_published(self):
        self.stale = True
        with self.assertRaisesRegex(ValueError, "stale BPA/sidecar"):
            self.run_freeze()
        self.assertFalse(self.output.exists())

    def test_wrong_domain_topology_is_not_published(self):
        self.metadata["group_caller"]["domain_id"] = 10
        with self.assertRaisesRegex(ValueError, "domain topology"):
            self.run_freeze()
        self.assertFalse(self.output.exists())

    def test_wrong_kernel_suite_is_not_published(self):
        self.kernel.write_bytes(b"\x7fELF mock TXPLANE_ABI_SUITE_5")
        with self.assertRaisesRegex(ValueError, "Suite7"):
            self.run_freeze()
        self.assertFalse(self.output.exists())


class T6ReportTests(unittest.TestCase):
    def setUp(self):
        self.plan = t6.plan({"warmup": 0, "repetitions": 1, "seeds": [0],
                             "sequence": {"warmup_transactions": 1, "measured_transactions": 2}})
        self.artifacts, self.report = sample_report(self.plan)

    def verify(self, report=None, **kwargs):
        return oracle.verify(self.plan, self.artifacts, "test-manifest", report or self.report, **kwargs)

    def test_synthetic_report_is_not_performance(self):
        with self.assertRaisesRegex(ValueError, "synthetic"):
            self.verify()
        result = self.verify(allow_test=True)
        self.assertEqual(result["status"], "TEST_REPORT_MATCH")
        self.assertEqual(result["performance_verdict"], "NOT_EVALUATED")
        self.assertEqual(result["measured_transactions"], 32)  # not deploy or warmup

    def test_missing_and_duplicate_sequences(self):
        for change in (lambda v: v["sequences"].pop(),
                       lambda v: v["sequences"].__setitem__(1, v["sequences"][0])):
            report = deepcopy(self.report)
            change(report)
            with self.assertRaises(ValueError):
                self.verify(report, allow_test=True)

    def test_wrong_plan_and_artifact_identity(self):
        for field in ("plan_sha256", "artifact_manifest_sha256", "abi_suite_id"):
            report = deepcopy(self.report)
            report[field] = "wrong"
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verify(report, allow_test=True)

    def test_wrong_sequence_conditions(self):
        for field, value in (("backend", "fixture"), ("fallback_count", 1), ("fallback_count", False),
                             ("capabilities", []), ("kernel_sha256", "wrong"), ("bpa_sha256", "wrong"),
                             ("object_after", {"version": 1, "sha256": "wrong"}),
                             ("measure_start_ns", 0), ("measure_end_ns", 45)):
            report = deepcopy(self.report)
            report["sequences"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verify(report, allow_test=True)

    def test_independent_process_required(self):
        self.report["sequences"][1]["process_instance_id"] = self.report["sequences"][0]["process_instance_id"]
        with self.assertRaisesRegex(ValueError, "process reused"):
            self.verify(allow_test=True)

    def test_interleaved_order_is_frozen(self):
        self.report["sequences"][0], self.report["sequences"][1] = self.report["sequences"][1], self.report["sequences"][0]
        with self.assertRaisesRegex(ValueError, "interleaved schedule"):
            self.verify(allow_test=True)

    def test_object_owner_cannot_change(self):
        self.report["sequences"][0]["object_after"]["owner_account"] = 43
        with self.assertRaisesRegex(ValueError, "identity/owner"):
            self.verify(allow_test=True)

    def test_wrong_transaction(self):
        for field, value in (("role", "verify"), ("module", "wrong"), ("function", "wrong"),
                             ("payload_hex", "ff"), ("service_start_ns", -1), ("service_end_ns", True)):
            report = deepcopy(self.report)
            report["sequences"][0]["transactions"][-1][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verify(report, allow_test=True)

    def test_wrong_receipt(self):
        for field, value in (("status", "Rejected"), ("returned_hex", "08000000"),
                             ("native_instructions", 0), ("gas_consumed", True), ("cross_domain_calls", 0),
                             ("loaded_members", [0]), ("dependency_count", 0), ("object_effect_count", 1),
                             ("transaction_id", 0)):
            report = deepcopy(self.report)
            report["sequences"][0]["transactions"][-1]["receipt"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verify(report, allow_test=True)

    def test_early_deploy_failure_is_not_invoke_failure(self):
        self.report["sequences"][0]["transactions"][0]["receipt"]["instruction_verification"] = "failed"
        with self.assertRaisesRegex(ValueError, "deployment"):
            self.verify(allow_test=True)


if __name__ == "__main__":
    unittest.main()
