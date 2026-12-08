"""Test cross-backend reuse of matching Guest images and selection of the backend-specific runner. Reject mismatched sources or toolchains and incomplete or corrupt cache entries. Run: python3 -B scripts/tests/test_quick_perf_guest_reuse.py."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import script_test_paths

ROOT = script_test_paths.ROOT
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "experiments/support/runner")]
spec = importlib.util.spec_from_file_location("quick_perf_guest_entry", ROOT / "scripts/quick-perf.py")
quick = importlib.util.module_from_spec(spec)
spec.loader.exec_module(quick)
from t6_scan import read, sha
from performance import quick_perf_preparation


class GuestReuseTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = {"vm/riscv32_vm/src/lib.rs": "current-source", "kernel/src/main.rs": "kernel-source"}
        self.report = {"toolchains": {"host": {"rustc": "host1"}, "kernel": {"rustc": "kernel1"}}, "linker": {}}
        self.context = SimpleNamespace()
        self.native = {"path": str(self.root / "H-diagnostic"), "driver_sha256": "H-driver",
            "host_build": {"features": ["host-mmu-only", "workload-measurement"]},
            "component_cache": {"hit": True, "build_key": "H-native"}}
        self.timing = {"path": str(self.root / "H-timing"), "driver_sha256": "H-timing",
            "component_cache": {"hit": True, "build_key": "H-timing"}}
        for item in (patch.object(quick, "ROOT", self.root),
                     patch.object(quick, "build_sources", return_value=self.source),
                     patch("performance.quick_perf_build.bundle_identity", side_effect=lambda root, source, report, backend: self.key(backend)),
                     patch("txplane_build_cache.components.preflight", return_value=self.report),
                     patch("txplane_build_cache.components.Components", return_value=self.context),
                     patch("txplane_build_cache.components.validate_environment"),
                     patch("performance.quick_perf_build.prepare_timing", return_value=self.timing)):
            item.start()
            self.addCleanup(item.stop)
        self.checker = patch("t6_build.check_build", side_effect=lambda folder: read(folder / "build.json"))
        self.checked = self.checker.start()
        self.addCleanup(self.checker.stop)
        self.diag_patch = patch("performance.quick_perf_diagnostic.prepare_diagnostic", return_value=self.native)
        self.diagnostic = self.diag_patch.start()
        self.addCleanup(self.diag_patch.stop)

    @staticmethod
    def key(backend):
        return ("a" if backend == "software-mmu" else "b") * 64

    def bundle(self, backend="software-mmu", batch="sensitive", *, complete=True, source=None, report=None):
        directory = self.root / "target/quick-perf-builds" / backend / self.key(backend)[:20] / batch
        directory.mkdir(parents=True, exist_ok=True)
        self.write(directory / "source-files.json", self.source if source is None else source)
        self.write(directory / "toolchains.json", self.report if report is None else report)
        if complete:
            self.write(directory / "build.json", {"memory_backend": backend, "workload": batch,
                "driver_sha256": "H-driver" if backend == "host-mmu" else "S-driver",
                "kernel_sha256": "same-kernel", "source_commit": "guest-commit", "source_files_sha256": "guest-source",
                "host_build": {"features": [backend + "-only", "workload-measurement"]}, "component_artifacts": []})
        return directory

    @staticmethod
    def write(path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value))

    @staticmethod
    def selected(*batches):
        return [{"id": batch + "-case", "batch": batch, "group": "Memory"} for batch in batches]

    def test_same_source_other_backend_is_checked_and_composed(self):
        guest = self.bundle()
        original = (guest / "build.json").read_bytes()
        bundles, builds, _ = quick._prepare_builds(self.selected("sensitive"), False, False, "host-mmu")
        self.assertEqual(bundles["sensitive"], guest)
        record = builds["sensitive"]
        self.assertTrue(record["guest_reused"])
        self.assertEqual(record["memory_backend"], "host-mmu")
        self.assertEqual(record["guest_bundle"]["memory_backend"], "software-mmu")
        self.assertEqual(record["driver_sha256"], "H-driver")
        self.assertEqual(record["diagnostic_driver"]["path"], self.native["path"])
        self.assertEqual(record["timing_driver"]["path"], self.timing["path"])
        self.assertEqual(original, (guest / "build.json").read_bytes())
        self.checked.assert_called_once_with(guest)

    def test_no_build_uses_actual_backend_diagnostic_once_for_two_guests(self):
        for batch in ("sensitive", "shape"):
            self.bundle(batch=batch)
        _, builds, _ = quick._prepare_builds(self.selected("sensitive", "shape"), False, True, "host-mmu")
        self.diagnostic.assert_called_once_with(self.context, "host-mmu", no_build=True)
        self.assertTrue(all(record["driver_sha256"] == "H-driver" for record in builds.values()))

    def test_no_build_missing_native_rejects_even_with_guest_cache(self):
        self.bundle()
        self.diagnostic.side_effect = ValueError("component missing: chain-diagnostic")
        with self.assertRaisesRegex(ValueError, "component missing"):
            quick._prepare_builds(self.selected("sensitive"), False, True, "host-mmu")

    def test_source_mismatch_is_rejected_before_native_lookup(self):
        self.bundle(source={**self.source, "vm/riscv32_vm/src/lib.rs": "old-source"})
        with self.assertRaisesRegex(ValueError, "source identity differs"):
            quick._prepare_builds(self.selected("sensitive"), False, False, "host-mmu")
        self.diagnostic.assert_not_called()

    def test_tool_mismatch_is_rejected_before_native_lookup(self):
        self.bundle(report={**self.report, "toolchains": {"host": {"rustc": "other"}, "kernel": {"rustc": "kernel1"}}})
        with self.assertRaisesRegex(ValueError, "toolchain identity differs"):
            quick.find_shared_guest("sensitive", self.source, self.report, "host-mmu")
        self.diagnostic.assert_not_called()

    def test_corrupt_guest_validation_failure_is_not_silently_ignored(self):
        self.bundle()
        self.checked.side_effect = ValueError("build bundle checksum/file inventory mismatch")
        with self.assertRaisesRegex(ValueError, "checksum"):
            quick.find_shared_guest("sensitive", self.source, self.report, "host-mmu")
        self.diagnostic.assert_not_called()

    def test_partial_guest_is_not_reused(self):
        self.bundle(complete=False)
        self.assertIsNone(quick.find_shared_guest("sensitive", self.source, self.report, "host-mmu"))
        self.checked.assert_not_called()
        with self.assertRaisesRegex(ValueError, "no current build"):
            quick._prepare_builds(self.selected("sensitive"), False, True, "host-mmu")
        self.diagnostic.assert_not_called()

    def test_mixed_native_bundle_and_shared_guest_use_same_h_driver(self):
        self.bundle(backend="host-mmu", batch="sensitive")
        shared = self.bundle(batch="shape")
        _, builds, _ = quick._prepare_builds(self.selected("sensitive", "shape"), False, True, "host-mmu")
        self.assertFalse(builds["sensitive"]["guest_reused"])
        self.assertNotIn("diagnostic_driver", builds["sensitive"])
        self.assertEqual(builds["shape"]["guest_bundle"]["path"], str(shared))
        self.assertEqual(builds["sensitive"]["driver_sha256"], builds["shape"]["driver_sha256"])

    def test_rebuild_bypasses_shared_guest(self):
        self.bundle()
        with patch.object(quick, "find_shared_guest", side_effect=AssertionError("must bypass shared cache")), \
             patch("performance.quick_perf_preparation.prepare_bundle", side_effect=ValueError("source-build-selected")) as builder:
            with self.assertRaisesRegex(ValueError, "source-build-selected"):
                quick._prepare_builds(self.selected("sensitive"), True, False, "host-mmu")
        self.assertEqual(builder.call_args.args[2:4], ("sensitive", "host-mmu"))
        self.assertTrue(builder.call_args.kwargs["rebuild"])
        self.diagnostic.assert_not_called()

    def prepared_record(self, backend, batch):
        return {"schema": quick_perf_preparation.SCHEMA, "memory_backend": backend, "workload": batch,
            "driver_sha256": "H-driver" if backend == "host-mmu" else "S-driver",
            "kernel_sha256": "same-kernel", "source_commit": "prepared-commit", "source_files_sha256": "prepared-source",
            "host_build": {"features": [backend + "-only", "workload-measurement"]},
            "component_artifacts": [], "derived_from": None}

    def test_normal_miss_calls_scoped_preparer_with_actual_quick_profile(self):
        # Do not mock profile_config: this catches importing it from the wrong module.
        from main import profile_config
        selected = [case for case in quick.cases() if case["batch"] == "normal"]
        with patch("performance.quick_perf_preparation.prepare_bundle", return_value=self.prepared_record("host-mmu", "normal")) as prepare, \
             patch.object(quick, "run_build_logged", side_effect=AssertionError("full normal recipe must not run")), \
             patch.object(quick, "prepare_original_fib", return_value={"bpa_sha256": "original-fib"}) as fib:
            bundles, builds, _ = quick._prepare_builds(selected, False, False, "host-mmu")
        prepare.assert_called_once()
        context, destination, batch, backend, profile = prepare.call_args.args
        self.assertIs(context, self.context)
        self.assertEqual((batch, backend), ("normal", "host-mmu"))
        self.assertEqual(profile, profile_config("quick"))
        self.assertEqual(prepare.call_args.kwargs, {"source_bundle": None, "rebuild": False})
        self.assertEqual(destination, bundles["normal"])
        self.assertTrue(destination.name.startswith("normal-qprep-"))
        self.assertFalse(builds["normal"]["bundle_hit"])
        self.assertEqual(builds["normal"]["build_cache"]["preparation_schema"], quick_perf_preparation.SCHEMA)
        fib.assert_called_once()
        self.assertEqual(fib.call_args.kwargs, {"args_no_build": False, "context": self.context, "rebuild": False})

    def test_sensitive_business_counter_and_t6_route_through_unified_preparer(self):
        from main import profile_config
        batches = ("sensitive", "business", "counter", "t6")
        def prepare(context, destination, batch, backend, profile, **kwargs):
            self.assertIs(context, self.context)
            self.assertEqual(profile, profile_config("quick"))
            self.assertEqual(kwargs, {"source_bundle": None, "rebuild": False})
            return {**self.prepared_record(backend, batch), "guest_cache": {"batch": batch, "hit": True}}
        with patch("performance.quick_perf_preparation.prepare_bundle", side_effect=prepare) as builder, \
             patch.object(quick, "run_build_logged", side_effect=AssertionError("legacy full builder must not run")):
            _, builds, _ = quick._prepare_builds(self.selected(*batches), False, False, "host-mmu")
        self.assertEqual([call.args[2] for call in builder.call_args_list], list(batches))
        for batch in batches:
            self.assertEqual(builds[batch]["build_cache"]["guest_cache"], {"batch": batch, "hit": True})

    def test_shape_and_application_prepare_missing_sensitive_base_only_once(self):
        for rebuild in (False, True):
            with self.subTest(rebuild=rebuild):
                def prepare(context, destination, batch, backend, profile, **kwargs):
                    return self.prepared_record(backend, batch)
                with patch("performance.quick_perf_preparation.prepare_bundle", side_effect=prepare) as builder, \
                     patch.object(quick, "run_build_logged", side_effect=AssertionError("legacy builder must not run")):
                    _, builds, _ = quick._prepare_builds(self.selected("shape", "application"), rebuild, False, "host-mmu")
                self.assertEqual([call.args[2] for call in builder.call_args_list], ["sensitive", "shape", "application"])
                source = builder.call_args_list[0].args[1]
                for call in builder.call_args_list[1:]:
                    self.assertEqual(call.kwargs["source_bundle"], source)
                    self.assertEqual(call.kwargs["rebuild"], rebuild)
                self.assertEqual(set(builds), {"shape", "application"})

    def test_shape_and_application_miss_use_checked_sensitive_producer(self):
        from main import profile_config
        producer = self.bundle(backend="host-mmu", batch="sensitive")
        for batch in ("shape", "application"):
            with self.subTest(batch=batch), \
                 patch("performance.quick_perf_preparation.prepare_bundle", return_value=self.prepared_record("host-mmu", batch)) as prepare, \
                 patch.object(quick, "run_build_logged", side_effect=AssertionError("producer should avoid full rebuild")):
                _, builds, _ = quick._prepare_builds(self.selected(batch), False, False, "host-mmu")
                self.assertEqual(prepare.call_args.args[2:], (batch, "host-mmu", profile_config("quick")))
                self.assertEqual(prepare.call_args.kwargs, {"source_bundle": producer, "rebuild": False})
                self.assertFalse(builds[batch]["bundle_hit"])

    def obsolete_prepared_bundle(self, backend="host-mmu"):
        bundle = self.bundle(backend=backend, batch="normal")
        record = read(bundle / "build.json")
        record.update(schema=quick_perf_preparation.SCHEMA, recipe_sha256="obsolete-recipe")
        self.write(bundle / "build.json", record)
        return bundle

    def test_obsolete_default_bundle_is_not_a_hit_and_remains_untouched(self):
        old = self.obsolete_prepared_bundle()
        original = (old / "build.json").read_bytes()
        with patch("performance.quick_perf_preparation.prepare_bundle", return_value=self.prepared_record("host-mmu", "normal")) as prepare:
            bundles, builds, _ = quick._prepare_builds(self.selected("normal"), False, False, "host-mmu")
        prepare.assert_called_once()
        self.assertNotEqual(bundles["normal"], old)
        self.assertFalse(builds["normal"]["bundle_hit"])
        self.assertEqual((old / "build.json").read_bytes(), original)
        self.checked.assert_not_called()

    def test_no_build_cannot_bypass_obsolete_default_bundle_recipe(self):
        self.obsolete_prepared_bundle()
        with patch("performance.quick_perf_preparation.prepare_bundle") as prepare:
            with self.assertRaisesRegex(ValueError, "no current build"):
                quick._prepare_builds(self.selected("normal"), False, True, "host-mmu")
        prepare.assert_not_called()
        self.checked.assert_not_called()

    def test_current_suffixed_bundle_wins_over_obsolete_default_bundle(self):
        old = self.obsolete_prepared_bundle()
        fresh = old.with_name("normal-qprep-current")
        record = self.prepared_record("host-mmu", "normal")
        record["recipe_sha256"] = quick_perf_preparation.recipe_identity("normal")
        self.write(fresh / "build.json", record)
        self.write(fresh / "source-files.json", self.source)
        with patch("performance.quick_perf_preparation.check_build", side_effect=lambda path: read(path / "build.json")) as checked, \
             patch("performance.quick_perf_preparation.prepare_bundle") as prepare:
            bundles, builds, _ = quick._prepare_builds(self.selected("normal"), False, True, "host-mmu")
        self.assertEqual(bundles["normal"], fresh)
        self.assertTrue(builds["normal"]["bundle_hit"])
        checked.assert_called_once_with(fresh)
        prepare.assert_not_called()

    def test_other_backend_obsolete_prepared_bundle_cannot_be_shared(self):
        self.obsolete_prepared_bundle(backend="software-mmu")
        self.assertIsNone(quick.find_shared_guest("normal", self.source, self.report, "host-mmu"))
        self.checked.assert_not_called()

    def test_no_build_does_not_derive_missing_shape_from_sensitive_only(self):
        self.bundle(backend="host-mmu", batch="sensitive")
        with patch("performance.quick_perf_preparation.prepare_bundle") as prepare:
            with self.assertRaisesRegex(ValueError, "no current build"):
                quick._prepare_builds(self.selected("shape"), False, True, "host-mmu")
        prepare.assert_not_called()

    def test_complete_base_uses_independent_fib_cache_without_legacy_marker(self):
        cache = self.root / "target/quick-perf-builds/host-mmu"
        identity = self.key("host-mmu")
        candidate = cache / (identity[:20] + "-rebuilt")
        self.write(candidate / "normal-qprep-current/build.json", {"complete": True})
        selected = [{"id": "fib-10", "batch": "normal", "group": "Baseline"}]
        self.assertFalse((candidate / "original-fib/build.json").exists())
        self.assertEqual(quick.find_build_base(identity, selected, cache_root=cache, external_timing=True),
                         candidate)
        # The legacy non-component mode still needs its local timing/Fib markers.
        self.assertEqual(quick.find_build_base(identity, selected, cache_root=cache), cache / identity[:20])

    def test_no_build_requires_independent_fib_even_when_normal_bundle_exists(self):
        self.bundle(backend="host-mmu", batch="normal")
        selected = [{"id": "fib-10", "batch": "normal", "group": "Baseline"}]
        with patch.object(quick, "prepare_original_fib", side_effect=ValueError("original Fib cache missing")) as fib, \
             patch("performance.quick_perf_preparation.prepare_bundle") as build:
            with self.assertRaisesRegex(ValueError, "original Fib cache missing"):
                quick._prepare_builds(selected, False, True, "host-mmu")
        fib.assert_called_once()
        self.assertEqual(fib.call_args.kwargs, {"args_no_build": True, "context": self.context, "rebuild": False})
        build.assert_not_called()

    def test_run_sequence_selects_h_diagnostic_and_keeps_timing_separate(self):
        guest = self.bundle()
        self.write(guest / "handoff/manifest.json", {})
        case = self.selected("sensitive")[0]
        build = {"memory_backend": "host-mmu", "driver_sha256": "H-driver",
                 "diagnostic_driver": self.native, "timing_driver": self.timing}
        kernel = self.root / "clean-kernel"
        kernel.write_bytes(b"fixture kernel")
        helper = self.root / "scripts/performance/quick_perf_cpu.py"
        helper.parent.mkdir(parents=True, exist_ok=True)
        helper.write_bytes((ROOT / "scripts/performance/quick_perf_cpu.py").read_bytes())
        binding = {"mode": "legacy-project-resolver"}
        build["runtime_bindings"] = {"timing": binding, "diagnostic": binding}
        request = {"kernel": str(kernel), "execution": {"configuration": {"engine": {"interpreter_loop": "host-bounded-segment"}}}}
        value = {"configuration": {"engine": {"memory_backend": "host-mmu"}}}
        invoked = []

        def execute(argv, **kwargs):
            invoked.append(argv)
            self.write(Path(argv[-1]), value)
            import time
            from process_timing import ProcessResult
            now = time.monotonic_ns()
            return ProcessResult(0, 1, "pidfd", now, now + 1)

        with patch.object(quick, "make_request", return_value=(request, {}, {})), \
             patch.object(quick, "verify_diagnostic"), \
             patch("performance.quick_perf_driver.check_diagnostic_loop"), \
             patch("performance.quick_perf_driver.check_unobserved_sequence"), \
             patch("workload_protocol.validate_sequence"), \
             patch("process_timing.run_process", side_effect=execute):
            for observed in (True, False):
                quick.run_sequence(case, guest, build, 0, self.root / "run", 10, 30, diagnostic=observed)
        self.assertEqual(invoked[0][3], self.native["path"])
        self.assertEqual(invoked[1][3], self.timing["path"])
        raw = self.root / "run/raw" / case["id"]
        self.assertEqual(read(raw / "diagnostic/command.json")["driver_sha256"], "H-driver")
        self.assertEqual(read(raw / "repeat-01/command.json")["driver_sha256"], "H-timing")


if __name__ == "__main__":
    unittest.main()
