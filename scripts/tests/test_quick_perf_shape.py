"""Test shape/application plans derived from existing images without rebuilding Sensitive modules. Run: python3 -B scripts/tests/test_quick_perf_shape.py."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

ROOT = script_test_paths.ROOT
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "experiments/support/runner")]
import application_workloads as application
import application_market as market
from performance import quick_perf_shape as derive
import sensitive_workloads as sensitive
import shape_workloads as shape
from t6_scan import encoded, read, sha

PROFILE = {"warmup": 0, "repetitions": 1, "seeds": [7]}
RANGE = {"rva": 256, "size": 16}
WORDS = [0x02000033, 0x02005033, 0x00004033, 0x00000063]


def abi_bytes(entries, **extra):
    value = encoded({"manifest": {"entries": entries, **extra}})
    return encoded([{"metadata": [{"key": list(b"txplane.contract-manifest.v1"), "value": list(value)}]}])


def entry(cell, number):
    return {"name": cell["function"], "entry_id": number, "rva_symbol": "entry",
            "parameters": cell["parameters"], "returns": cell["returns"],
            "object_slots": cell.get("object_slots", [sensitive.SLOT] if cell["function"] == "scan" else [])}


class ShapeDerivationTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source, self.output = self.root / "source", self.root / "output"
        self.source.mkdir()
        for name, result in (("function_range", RANGE), ("symbol_range", RANGE), ("function_words", WORDS)):
            item = patch.object(sensitive, name, return_value=result)
            item.start()
            self.addCleanup(item.stop)
        # Exercise canonical hash/inventory/ABI checks with deterministic ELF
        # observations; a separate local integration check uses real ELF images.
        cell = {"id": "minimal", "family": "minimal", "module": "bench", "function": "minimal",
                "parameters": [], "returns": []}
        files = {name: b"fixture" for name in ("kernel.elf", "artifacts/sensitive.bpa", "security/cost_guard.elf")}
        for name in ("early-control", "early-reject", "late-control", "late-reject"):
            files[f"security/{name}.txar"] = b"verified-security"
        all_cells = [cell] + shape.plan(PROFILE)["cells"] + application.plan(PROFILE)["cells"]
        for member in sensitive.MODULES:
            rows = {}
            for candidate in all_cells:
                if candidate["module"] == member:
                    rows.setdefault(candidate["function"], entry(candidate, len(rows)))
            declarations = {}
            if member == "state":
                declarations = {"creatable_object_types": [7],
                                "object_type_imports": [{"local_type_id": 1, "defining_contract": "self::depth3", "defining_type_id": 1}],
                                "call_imports": [{"import_id": 0, "object_slots": [sensitive.IPC_SLOT],
                                                  "target_contract": "self::depth3", "target_entry_id": 1}]}
                rows.setdefault("ipc_forward", {"name": "ipc_forward"})["object_slots"] = [sensitive.IPC_SLOT]
            elif member == "depth3":
                declarations = {"creatable_object_types": [1]}
                rows.setdefault("ipc_receive", {"name": "ipc_receive"})["object_slots"] = [sensitive.IPC_SLOT]
            for name in ("Cargo.toml", "src/lib.rs", "out/package.abi", f"out/{member}.so",
                         f"out/{member}.so.provenance.json", f"out/{member}_struct_layouts.yaml"):
                files[f"members/{member}/{name}"] = abi_bytes(list(rows.values()), **declarations) if name == "out/package.abi" else b"fixture"
            files[f"diagnostics/{member}.disassembly.txt"] = b"frozen-disassembly"
        for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/config.toml",
                     ".platform/riscv32im-unknown-linux-musl.json", ".platform/txplane-domain.ld", ".platform/txplane-security.ld",
                     "security-modules/.cargo/config.toml", "security-modules/.platform/riscv32im-unknown-linux-musl.json",
                     "security-modules/Cargo.lock", "security-modules/cost_guard/src/lib.rs"):
            files[f"build/{name}"] = b"fixture-source"
        files["plan.json"] = encoded({"schema": "txplane.sensitive.plan.v1", "cells": [cell]})
        manifest = {"schema": "txplane.sensitive.artifacts.v1", "status": "ARTIFACTS_VALIDATED", "type_protocol": sensitive.TYPE_PROTOCOL,
            "files": {}, "entries": {"minimal": entry(cell, 0)}, "memory_buffer": RANGE,
            "leaf_ranges": {member: RANGE for member in sensitive.MODULES if member.startswith("depth")},
            "prefix_ranges": {member: RANGE for member in sensitive.MODULES if member.startswith("depth")},
            "tools_sha256": {"bpa": "base-packer", "module": "base-module", "objdump": "base-objdump"},
            "source_commit_at_freeze": "base-commit", "plan_sha256": sha(files["plan.json"])}
        for name, content in files.items():
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            manifest["files"][name] = {"size": len(content), "sha256": sha(content)}
        (self.source / "manifest.json").write_bytes(encoded(manifest))
        sensitive.check_snapshot(self.source)

    def test_shape_uses_no_external_build_and_rebuilds_all_plan_entries(self):
        source_manifest = read(self.source / "manifest.json")
        with patch("subprocess.run", side_effect=AssertionError("must not build or pack")), \
             patch("subprocess.check_output", side_effect=AssertionError("must not execute tools")):
            result = derive.derive_handoff(self.source, self.output, PROFILE)
        selected = read(self.output / "plan.json")
        self.assertEqual(selected, shape.plan(PROFILE))
        self.assertEqual(set(result["entries"]), {cell["id"] for cell in selected["cells"]})
        self.assertEqual(len(result["entries"]), 31)
        self.assertNotIn("minimal", result["entries"])
        self.assertEqual(result["shape_ranges"]["object_scan_words"], WORDS)
        for name in source_manifest["files"]:
            if name != "plan.json":
                self.assertEqual((self.source / name).read_bytes(), (self.output / name).read_bytes())
        self.assertEqual(result, shape.check_snapshot(self.output))
        self.assertEqual(source_manifest, read(self.source / "manifest.json"))

    def test_existing_shape_can_derive_different_sampling_without_build(self):
        derive.derive_handoff(self.source, self.output, PROFILE)
        changed = {**PROFILE, "repetitions": 3}
        result = derive.derive_handoff(self.output, self.root / "second", changed)
        self.assertEqual(read(self.root / "second/plan.json"), shape.plan(changed))
        self.assertEqual(len(result["entries"]), 31)

    def test_tampered_or_missing_artifact_rejected_without_output(self):
        target = self.source / "artifacts/sensitive.bpa"
        target.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "checksum"):
            derive.derive_handoff(self.source, self.output, PROFILE)
        self.assertFalse(self.output.exists())
        target.unlink()
        with self.assertRaisesRegex(ValueError, "snapshot files"):
            derive.derive_handoff(self.source, self.output, PROFILE)
        self.assertFalse(self.output.exists())

    def test_entry_signature_failure_leaves_no_partial_output(self):
        with patch.object(sensitive, "entry_metadata", side_effect=ValueError("entry signature mismatch")):
            with self.assertRaisesRegex(ValueError, "signature"):
                derive.derive_handoff(self.source, self.output, PROFILE)
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.glob(".shape-handoff-*")), [])

    def test_final_validation_failure_leaves_no_partial_output(self):
        with patch.object(shape, "check_snapshot", side_effect=ValueError("shape mix missing")):
            with self.assertRaisesRegex(ValueError, "shape mix"):
                derive.derive_handoff(self.source, self.output, PROFILE)
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.glob(".shape-handoff-*")), [])

    def test_symlinks_and_output_overwrite_rejected(self):
        self.output.mkdir()
        with self.assertRaisesRegex(ValueError, "overwrite"):
            derive.derive_handoff(self.source, self.output, PROFILE)
        self.output.rmdir()
        (self.source / "extra-link").symlink_to(self.root / "missing")
        with self.assertRaisesRegex(ValueError, "symlinks"):
            derive.derive_handoff(self.source, self.output, PROFILE)
        (self.source / "extra-link").unlink()
        with self.assertRaisesRegex(ValueError, "inside source"):
            derive.derive_handoff(self.source, self.source / "derived", PROFILE)

    def test_application_only_freezes_market_extra(self):
        tools = [self.root / name for name in ("packer", "objdump")]
        for tool in tools:
            tool.write_bytes(b"current-tool")
        calls = []

        def freeze_market(save, source_root, selected, packer, objdump, temporary):
            calls.append((source_root, packer, objdump))
            rows = {}
            for cell in selected["cells"]:
                if cell["module"] == "market":
                    rows.setdefault(cell["function"], entry(cell, len(rows)))
            metadata = abi_bytes(list(rows.values()), creatable_object_types=[7], bound_objects=[
                {"object_id": 98, "bound_state_key": 1, "access": "write"},
                {"object_id": 99, "bound_state_key": 2, "access": "write"}])
            abi = None
            for name in market.required_extra():
                path = save(name, metadata if name == "market/member/out/package.abi" else b"new-market")
                if name == "market/member/out/package.abi":
                    abi = path
            return market.metadata_entries(abi, selected)

        with patch.object(market, "freeze_extra", side_effect=freeze_market), \
             patch("subprocess.run", side_effect=AssertionError("no compilation")):
            result = derive.derive_application_handoff(self.source, self.output, PROFILE, *tools, self.root)
        self.assertEqual(len(calls), 1)
        self.assertEqual(read(self.output / "plan.json"), application.plan(PROFILE))
        self.assertEqual(result, application.check_snapshot(self.output))
        self.assertEqual((self.output / "artifacts/sensitive.bpa").read_bytes(), b"fixture")
        self.assertEqual((self.output / "artifacts/market.bpa").read_bytes(), b"new-market")
        self.assertTrue(market.required_extra() <= set(result["files"]))


if __name__ == "__main__":
    unittest.main()
