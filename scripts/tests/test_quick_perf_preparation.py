"""Test cache identity and failure isolation: check sources, toolchains, backend features and frozen files; interrupted preparation must not produce a reusable bundle. Run: python3 -B scripts/tests/test_quick_perf_preparation.py."""
from contextlib import nullcontext
from copy import deepcopy
import importlib.util
import os
from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

ROOT = script_test_paths.ROOT
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "experiments/support/runner")]
import normal_workloads
import application_workloads
import business_workloads
import counter_workloads
from performance import quick_perf_normal
from performance import quick_perf_preparation as preparation
from performance import quick_perf_shape
import sensitive_workloads
import shape_workloads
import t6_build
import t6_scan
from execution_protocol import capabilities
from performance.quick_perf_diagnostic import diagnostic_recipe
from t6_scan import encoded, read, require, sha


class PreparationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.inputs = {"vm/src.rs": sha(b"source"), "Cargo.lock": sha(b"lock")}
        self.report = {"status": "PASS", "toolchains": {"host": {"rustc": "host1"},
                       "kernel": {"rustc": "kernel1"}}, "linker": {"version": "link1", "objdump": {"path": str(self.root / "objdump")}}}
        self.context = SimpleNamespace(root=self.root, records=[], rebuild=False,
                                       report=deepcopy(self.report), acquire=self.acquire)
        self.profile = {"warmup": 0, "repetitions": 1, "seeds": [0]}
        self.acquisitions, self.executions, self.native_requests, self.guests = [], [], [], []
        self.output = self.root / "output"
        replacements = [
            patch.object(preparation, "exclusive", side_effect=nullcontext),
            patch.object(preparation, "build_sources", side_effect=lambda root: dict(self.inputs)),
            patch.object(preparation, "prepare_diagnostic", side_effect=self.native),
            patch.object(preparation.subprocess, "check_output", return_value="test-commit\n"),
            patch.object(preparation.subprocess, "run", side_effect=self.run_command),
            patch.object(quick_perf_normal, "prepare_handoff", side_effect=self.normal),
            patch.object(quick_perf_normal, "check_snapshot", side_effect=self.check_handoff),
            patch.object(quick_perf_shape, "derive_handoff", side_effect=self.derive),
            patch.object(quick_perf_shape, "derive_application_handoff", side_effect=self.derive),
            patch.object(shape_workloads, "check_snapshot", side_effect=self.check_handoff),
            patch.object(application_workloads, "check_snapshot", side_effect=self.check_handoff),
            patch("performance.quick_perf_guest_cache.acquire_guest", side_effect=self.acquire_guest),
        ]
        for module in (sensitive_workloads, business_workloads, counter_workloads, t6_scan):
            replacements.extend((patch.object(module, "plan", return_value={"schema": "fixture.plan"}),
                patch.object(module, "freeze", side_effect=self.freeze),
                patch.object(module, "check_snapshot", side_effect=self.check_handoff)))
        for replacement in replacements:
            replacement.start()
            self.addCleanup(replacement.stop)

    def acquire(self, kind, manifests, options, outputs, produce, extra):
        self.acquisitions.append((kind, manifests, options, extra))
        for name, destination in outputs.items():
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((kind + ":" + name).encode())
        self.context.records.append({"kind": kind, "hit": True, "build_key": sha(kind.encode())})

    def native(self, context, backend, *, rebuild=False):
        self.native_requests.append((backend, rebuild))
        path = self.root / (backend + "-driver")
        path.write_bytes((backend + " native").encode())
        command, build, _ = diagnostic_recipe(backend)
        return {"schema": "txplane.quick-perf.diagnostic.v1", "path": str(path),
            "memory_backend": backend, "driver_sha256": sha(path.read_bytes()),
            "host_build": build, "command": command,
            "capabilities": {"workload": capabilities("workload", memory_backend=backend),
                             "t6": capabilities("t6", memory_backend=backend)},
            "component_cache": {"hit": True, "build_key": sha(backend.encode())}}

    def run_command(self, argv, **kwargs):
        self.executions.append((argv, kwargs))
        self.assertEqual(kwargs["cwd"], self.root)
        self.assertEqual(kwargs["env"]["TXPLANE_STRICT_SOURCE"], "1")
        self.assertEqual(len(kwargs["env"]["TXPLANE_BUILD_TOOL_ID"]), 64)
        return subprocess.CompletedProcess(argv, 0)

    def handoff(self, output, kernel=b"kernel"):
        output.mkdir(parents=True)
        plan = encoded({"schema": "fixture.plan", "cells": ["fixture"]})
        (output / "kernel.elf").write_bytes(kernel)
        (output / "plan.json").write_bytes(plan)
        manifest = {"schema": quick_perf_normal.SCHEMA, "status": "ARTIFACTS_VALIDATED",
            "plan_sha256": sha(plan), "files": {
                "kernel.elf": {"size": len(kernel), "sha256": sha(kernel)},
                "plan.json": {"size": len(plan), "sha256": sha(plan)}}}
        (output / "manifest.json").write_bytes(encoded(manifest))
        return manifest

    def normal(self, output, profile, kernel, packer, module, run, root):
        self.assertEqual(root, self.root)
        self.assertEqual(profile, self.profile)
        run(["make", "fixture-needed-contract"])
        return self.handoff(output, kernel.read_bytes())

    def derive(self, source, output, profile, *extra):
        result = self.handoff(output, (source / "kernel.elf").read_bytes())
        result["quick_perf_derivation"] = {"schema": "txplane.quick-perf.shape-derivation.v1",
            "source_manifest_sha256": sha((source / "manifest.json").read_bytes()),
            "target_plan_schema": read(output / "plan.json")["schema"]}
        (output / "manifest.json").write_bytes(encoded(result))
        return result

    def freeze(self, output, selected, kernel, *args, **kwargs):
        self.assertEqual(kwargs.get("source_root"), self.root)
        return self.handoff(output, kernel.read_bytes())

    def acquire_guest(self, context, batch, profile, kernel, packer, metadata, security, produce,
                      *, rebuild=False, dependencies=None):
        self.assertIs(context, self.context)
        self.assertEqual(profile, self.profile)
        destination = self.root / "guest-cache" / f"{batch}-{len(self.guests)}" / "handoff"
        self.guests.append((batch, rebuild, dependencies))
        produce(destination)
        return destination, {"batch": batch, "hit": False, "build_key": sha(batch.encode()),
                             "path": str(destination)}

    def check_handoff(self, directory):
        manifest = read(directory / "manifest.json")
        for name, record in manifest["files"].items():
            data = (directory / name).read_bytes()
            require(record == {"size": len(data), "sha256": sha(data)}, "fixture handoff changed")
        return manifest

    def prepare(self, backend="software-mmu", **kwargs):
        return preparation.prepare_bundle(self.context, self.output, "normal", backend,
                                          self.profile, **kwargs)

    def rewrite_record(self, record):
        (self.output / "build.json").write_bytes(encoded(record))

    def reseal_inventory(self):
        record = read(self.output / "build.json")
        record["files"] = t6_build.inventory(self.output)
        self.rewrite_record(record)

    def producer(self):
        path = self.root / "sensitive"
        self.handoff(path / "handoff")
        (path / "source-files.json").write_bytes(encoded(self.inputs))
        (path / "toolchains.json").write_bytes(encoded(self.report))
        record = {"schema": "txplane.local-build.v1", "workload": "sensitive",
                  "source_commit": "source-commit", "source_files_sha256": sha(encoded(self.inputs))}
        (path / "build.json").write_bytes(encoded(record))
        return path, record

    def test_normal_both_backend_records_exact_native_identity(self):
        for backend in ("software-mmu", "host-mmu"):
            with self.subTest(backend=backend):
                self.output = self.root / backend
                record = self.prepare(backend)
                self.assertEqual(record["schema"], preparation.SCHEMA)
                self.assertEqual(record["host_build"], diagnostic_recipe(backend)[1])
                self.assertEqual(record["memory_backend"], backend)
                self.assertEqual(record["source_files_sha256"], sha(encoded(self.inputs)))
                self.assertEqual(record["files"], t6_build.inventory(self.output))
                self.assertEqual(record["diagnostic_provenance"]["driver_sha256"], record["driver_sha256"])
                self.assertTrue(preparation.current_recipe(self.output))
                self.assertEqual(preparation.check_build(self.output), record)
                self.assertIsNone(record["derived_from"])
        self.assertEqual(len(self.native_requests), 2)
        self.assertEqual({row[0] for row in self.acquisitions},
                         {"tool-rust_bpa_pack", "tool-gen_contract_meta", "tool-security-pack", "kernel"})

    def test_cold_prerequisites_prepare_their_own_native_recipe(self):
        sys.path.insert(0, str(ROOT / "vm/scripts"))
        from configuration_fixture import seed
        seed(self.root)
        def cold_acquire(kind, manifests, options, outputs, produce, extra):
            produce()
            self.acquire(kind, manifests, options, outputs, produce, extra)
            self.context.records[-1]["hit"] = False
        self.context.acquire = cold_acquire
        environment = {k: v for k, v in os.environ.items()
                       if not k.startswith("TXPLANE_PREPARED_") and k not in
                       ("TXPLANE_CONFIG", "TXPLANE_LOCAL_CONFIG", "TXPLANE_RUNTIME_MANIFEST")}
        environment["TXPLANE_CONFIG_RECIPES"] = "host diagnostic"
        with patch.dict(os.environ, environment, clear=True):
            self.prepare("host-mmu")
        commands = [(argv, kw["env"]) for argv, kw in self.executions if argv[0] == "cargo"]
        self.assertEqual(len(commands), 3)
        for argv, env in commands:
            self.assertEqual(env["TXPLANE_CONFIG_RECIPES"], "software", argv)
            self.assertTrue(Path(env["TXPLANE_PREPARED_ABI"]).is_dir())
            manifest = read(Path(env["TXPLANE_RUNTIME_MANIFEST"]))
            self.assertEqual(manifest["effective"]["vm"]["backend_build"], "software-only")
            self.assertFalse(manifest["effective"]["build"]["diagnostics"])

    def test_source_change_between_batches_cannot_reuse_session_driver(self):
        self.prepare()
        self.inputs["vm/src.rs"] = sha(b"changed native code")
        self.output = self.root / "second-batch"
        with self.assertRaisesRegex(ValueError, "source changed between preparation batches"):
            self.prepare()
        self.assertEqual(len(self.native_requests), 1)
        self.assertFalse(self.output.exists())

    def test_changed_host_features_and_provenance_are_rejected(self):
        original = self.prepare()
        for field in ("host_build", "provenance_host_build", "command", "provenance_capabilities"):
            with self.subTest(field=field):
                record = deepcopy(original)
                if field == "host_build":
                    record[field]["features"] = ["host-mmu-only"]
                elif field == "provenance_host_build":
                    record["diagnostic_provenance"]["host_build"]["features"] = ["host-mmu-only"]
                elif field == "command":
                    record["diagnostic_provenance"][field] = ["cargo", "wrong-features"]
                else:
                    record["diagnostic_provenance"]["capabilities"]["workload"] = capabilities("workload", memory_backend="host-mmu")
                self.rewrite_record(record)
                with self.assertRaises(ValueError):
                    preparation.check_build(self.output)

    def test_payload_corruption_and_wrong_backend_rejected(self):
        original = self.prepare()
        for name in ("driver", "handoff/kernel.elf", "recipe/quick_perf_normal.py"):
            with self.subTest(name=name):
                path = self.output / name
                contents = path.read_bytes()
                path.write_bytes(contents + b"changed")
                with self.assertRaisesRegex(ValueError, "inventory"):
                    preparation.check_build(self.output)
                path.write_bytes(contents)
        record = deepcopy(original)
        record["memory_backend"] = "host-mmu"
        self.rewrite_record(record)
        with self.assertRaises(ValueError):
            preparation.check_build(self.output)

    def test_current_recipe_false_after_revision_but_old_seal_remains_valid(self):
        record = self.prepare()
        with patch.object(preparation, "recipe_identity", return_value="new-recipe"):
            self.assertFalse(preparation.current_recipe(self.output))
            self.assertEqual(preparation.check_build(self.output), record)

    def test_source_changes_during_prepare_reject_without_complete_marker(self):
        with patch.object(preparation, "build_sources", side_effect=[dict(self.inputs), {"changed": "source"}]):
            with self.assertRaisesRegex(ValueError, "inputs changed"):
                self.prepare()
        self.assertFalse((self.output / "build.json").exists())

    def test_recipe_changes_during_prepare_reject_without_complete_marker(self):
        current = preparation.recipe_identity("normal")
        with patch.object(preparation, "recipe_identity", side_effect=[current, "new-recipe"]):
            with self.assertRaisesRegex(ValueError, "inputs changed"):
                self.prepare()
        self.assertFalse((self.output / "build.json").exists())

    def test_interrupted_preparer_retains_logs_but_no_complete_marker(self):
        with patch.object(quick_perf_normal, "prepare_handoff", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.prepare(rebuild=True)
        self.assertTrue((self.output / "source-files.json").is_file())
        self.assertFalse((self.output / "build.json").exists())
        self.assertFalse(self.context.rebuild)

    def test_build_command_failure_is_not_a_complete_bundle(self):
        with patch.object(preparation.subprocess, "run", return_value=subprocess.CompletedProcess([], 1)):
            with self.assertRaisesRegex(ValueError, "preparation failed"):
                self.prepare()
        self.assertFalse((self.output / "build.json").exists())
        self.assertTrue(list(self.output.glob("build-*.log")))

    def test_failed_final_validation_leaves_no_complete_marker(self):
        with patch.object(quick_perf_normal, "check_snapshot", side_effect=ValueError("invalid handoff")):
            with self.assertRaisesRegex(ValueError, "invalid handoff"):
                self.prepare()
        self.assertFalse((self.output / "build.json").exists())

    def test_cached_source_inventory_digest_is_checked_independently(self):
        self.prepare()
        (self.output / "source-files.json").write_bytes(encoded({"changed": "bytes"}))
        self.reseal_inventory()
        with self.assertRaisesRegex(ValueError, "source inventory"):
            preparation.check_build(self.output)

    def test_cached_failed_toolchain_rejected_even_with_matching_inventory(self):
        self.prepare()
        (self.output / "toolchains.json").write_bytes(encoded({**self.report, "status": "FAIL"}))
        self.reseal_inventory()
        with self.assertRaisesRegex(ValueError, "toolchain"):
            preparation.check_build(self.output)

    def test_derived_requires_current_source_and_toolchain_before_building(self):
        source, record = self.producer()
        for kind in ("source", "tool"):
            with self.subTest(kind=kind):
                source_inputs = {"changed": "source"} if kind == "source" else self.inputs
                report = deepcopy(self.report)
                if kind == "tool":
                    report["toolchains"]["host"]["rustc"] = "other-rustc"
                (source / "source-files.json").write_bytes(encoded(source_inputs))
                (source / "toolchains.json").write_bytes(encoded(report))
                with patch.object(t6_build, "check_build", return_value=record):
                    with self.assertRaisesRegex(ValueError, "identity differs|toolchain differs"):
                        preparation.prepare_bundle(self.context, self.output, "shape", "host-mmu", self.profile,
                                                   source_bundle=source)
                self.assertFalse(self.output.exists())
                self.assertEqual(self.native_requests, [])

    def test_shape_records_checked_producer_and_avoids_make(self):
        source, producer = self.producer()
        with patch.object(t6_build, "check_build", return_value=producer) as checked:
            record = preparation.prepare_bundle(self.context, self.output, "shape", "host-mmu", self.profile,
                                                source_bundle=source)
        checked.assert_called_once_with(source)
        self.assertEqual(self.executions, [])
        self.assertEqual(self.acquisitions, [])
        self.assertEqual(record["derived_from"]["build_sha256"], sha((source / "build.json").read_bytes()))
        self.assertEqual(record["derived_from"]["source_commit"], "source-commit")
        self.assertEqual(record["memory_backend"], "host-mmu")

    def test_sensitive_business_counter_and_t6_use_canonical_handoff_routes(self):
        expected = {"sensitive": ["txplane_perf_sensitive"], "business": ["txplane_perf_business"],
                    "counter": ["txplane_perf_counter"], "t6": ["txplane_t7_call_router", "txplane_trust_group"]}
        for batch, contracts in expected.items():
            with self.subTest(batch=batch):
                start = len(self.executions)
                destination = self.root / ("route-" + batch)
                record = preparation.prepare_bundle(self.context, destination, batch, "software-mmu", self.profile)
                commands = [argv for argv, _ in self.executions[start:]]
                self.assertEqual([argv[2] for argv in commands], ["contract-examples/" + c for c in contracts])
                self.assertTrue(all(argv[:2] == ["make", "-C"] for argv in commands))
                self.assertEqual(record["workload"], batch)
                self.assertEqual(record["guest_cache"]["batch"], batch)
                self.assertIsNone(record["derived_from"])
                self.assertEqual(preparation.check_build(destination), record)
                expected_mode = "t6" if batch == "t6" else "workload"
                self.assertEqual(read(destination / "capabilities.json"),
                                 capabilities(expected_mode, memory_backend="software-mmu"))

    def test_rebuild_prepares_native_and_prerequisites_once_for_all_batches(self):
        sensitive = None
        for batch in ("normal", "sensitive", "shape", "application", "business", "counter", "t6"):
            destination = self.root / ("rebuild-" + batch)
            preparation.prepare_bundle(self.context, destination, batch, "host-mmu", self.profile,
                source_bundle=sensitive if batch in ("shape", "application") else None, rebuild=True)
            if batch == "sensitive":
                sensitive = destination
        self.assertEqual(self.native_requests, [("host-mmu", True)])
        self.assertEqual(len(self.acquisitions), 4)
        self.assertEqual({row[0] for row in self.acquisitions},
                         {"tool-rust_bpa_pack", "tool-gen_contract_meta", "tool-security-pack", "kernel"})
        self.assertEqual([batch for batch, _, _ in self.guests],
                         ["normal", "sensitive", "shape", "application", "business", "counter", "t6"])
        self.assertTrue(all(rebuild for _, rebuild, _ in self.guests))
        self.assertFalse(self.context.rebuild)

    def test_guest_cache_hit_never_calls_make_or_freeze_again(self):
        first = self.prepare()
        original = self.output
        command_count = len(self.executions)
        self.output = self.root / "same-guest-second-bundle"
        cached = next((self.root / "guest-cache").glob("*/handoff"))
        with patch("performance.quick_perf_guest_cache.acquire_guest", return_value=(cached,
                  {"batch": "normal", "hit": True, "build_key": "same-guest", "path": str(cached)})) as acquire, \
             patch.object(quick_perf_normal, "prepare_handoff", side_effect=AssertionError("cache hit must not freeze")):
            second = self.prepare()
        acquire.assert_called_once()
        self.assertEqual(len(self.executions), command_count)
        self.assertEqual(len(self.native_requests), 1)
        self.assertEqual(first["kernel_sha256"], second["kernel_sha256"])
        self.assertTrue(second["guest_cache"]["hit"])
        self.assertEqual((original / "handoff/manifest.json").read_bytes(),
                         (self.output / "handoff/manifest.json").read_bytes())

    def test_derived_origin_must_match_frozen_handoff(self):
        source, producer = self.producer()
        with patch.object(t6_build, "check_build", return_value=producer):
            original = preparation.prepare_bundle(self.context, self.output, "shape", "host-mmu", self.profile,
                                                  source_bundle=source)
        for origin in (None, {}, {**original["derived_from"], "handoff_sha256": "wrong-origin"}):
            with self.subTest(origin=origin):
                self.rewrite_record({**original, "derived_from": origin})
                with self.assertRaisesRegex(ValueError, "producer provenance"):
                    preparation.check_build(self.output)

    def test_normal_cannot_claim_a_derived_origin(self):
        record = self.prepare()
        self.rewrite_record({**record, "derived_from": {"path": "unrelated-producer"}})
        with self.assertRaisesRegex(ValueError, "must not claim"):
            preparation.check_build(self.output)

    def test_metadata_reports_frozen_driver_and_retains_component_identity(self):
        spec = importlib.util.spec_from_file_location("quick_preparation_metadata", ROOT / "scripts/quick-perf.py")
        quick = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(quick)
        record = self.prepare()
        metadata = quick.diagnostic_metadata(record, self.output)
        self.assertEqual(metadata["path"], str(self.output / "driver"))
        self.assertEqual(metadata["component_path"], record["diagnostic_provenance"]["path"])
        self.assertEqual(metadata["component_cache"], record["diagnostic_provenance"]["component_cache"])
        cross_backend = {"path": "/other-backend/driver", "component_cache": {"hit": True}}
        self.assertEqual(quick.diagnostic_metadata({**record, "diagnostic_driver": cross_backend}, self.output),
                         cross_backend)
        self.assertIsNone(quick.diagnostic_metadata({}, self.output))

    def test_legacy_checker_dispatch_unchanged_and_legacy_recipe_allowed(self):
        source, record = self.producer()
        with patch.object(t6_build, "check_build", return_value=record) as checked:
            self.assertEqual(preparation.check_build(source), record)
        checked.assert_called_once_with(source)
        self.assertTrue(preparation.current_recipe(source))

    def test_full_normal_validator_rejects_scoped_bundle(self):
        self.prepare()
        with self.assertRaisesRegex(ValueError, "wrong snapshot schema"):
            normal_workloads.check_snapshot(self.output / "handoff")

    def test_existing_destination_is_never_overwritten(self):
        self.prepare()
        count = len(self.native_requests)
        with self.assertRaisesRegex(ValueError, "overwrite"):
            self.prepare()
        self.assertEqual(len(self.native_requests), count)


if __name__ == "__main__":
    unittest.main()
