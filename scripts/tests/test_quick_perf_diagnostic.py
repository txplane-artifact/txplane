"""Test independent diagnostic caches, exact features, cache hits, corruption and forced rebuilds for each backend. Run: python3 -B scripts/tests/test_quick_perf_diagnostic.py."""
from contextlib import nullcontext
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

ROOT = script_test_paths.ROOT
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "experiments/support/runner")]
from execution_protocol import capabilities
from performance import quick_perf_diagnostic as diagnostic
from txplane_build_cache.components import Components


class DiagnosticCacheTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "repo"
        self.root.mkdir()
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        self.put("Cargo.toml", '[workspace]\nmembers=["chain/txplane-chain"]\n')
        self.put("Cargo.lock", "lock")
        self.put("chain/txplane-chain/Cargo.toml", '[package]\nname="txplane-chain"\nversion="0.1.0"\n')
        self.put("chain/txplane-chain/src/lib.rs", "fn chain() {}")
        self.put("scripts/txplane_build_cache/components.py", "recipe")
        self.environment = patch.dict(os.environ, {"TXPLANE_CACHE_ROOT": str(Path(temporary.name) / "cache")})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.context = Components(self.root, {
            "toolchains": {"host": {"rustc": "host1"}, "kernel": {"rustc": "kernel1"}}, "linker": {}})
        self.builds, self.probes = [], []
        original_run, original_output = subprocess.run, subprocess.check_output

        def run(argv, **kwargs):
            if argv[:2] != ["cargo", "build"]:
                return original_run(argv, **kwargs)
            self.builds.append(argv)
            flavor = argv[argv.index("--features") + 1]
            self.put("target/release/txplane-contract-runner", "executable: " + flavor)
            return subprocess.CompletedProcess(argv, 0)

        def output(argv, **kwargs):
            if argv[-2:] == ["rev-parse", "HEAD"]:
                return "test-commit\n"
            return original_output(argv, **kwargs)

        def probe(driver, mode, *, instrumented, memory_backend):
            self.assertTrue(instrumented)
            self.assertIn(memory_backend + "-only", driver.read_text())
            self.probes.append((mode, memory_backend))
            return capabilities(mode, instrumented=instrumented, memory_backend=memory_backend)

        for item in (patch.object(diagnostic, "exclusive", side_effect=nullcontext),
                     patch.object(subprocess, "run", side_effect=run),
                     patch.object(subprocess, "check_output", side_effect=output),
                     patch.object(diagnostic, "probe_capabilities", side_effect=probe)):
            item.start()
            self.addCleanup(item.stop)

    def put(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def test_recipe_matches_existing_component_for_both_backends(self):
        for backend in ("software-mmu", "host-mmu"):
            with self.subTest(backend=backend):
                command, build, options = diagnostic.diagnostic_recipe(backend)
                features = [backend + "-only", "workload-measurement"]
                if backend == "software-mmu":
                    features.append("e06-transport")
                expected = ["cargo", "build", "--locked", "--release", "-p", "txplane-chain",
                    "--no-default-features", "--features", ",".join(features), "--bin", "txplane-contract-runner"]
                self.assertEqual(command, expected)
                self.assertEqual(build["features"], features)
                self.assertEqual(options, {"argv": expected, "lto": True, "codegen_units": 1})
                result = diagnostic.prepare_diagnostic(self.context, backend)
                key, _ = self.context.identity("chain-diagnostic", ["chain/txplane-chain/Cargo.toml"], options)
                self.assertEqual(result["component_cache"]["build_key"], key)
                self.assertEqual(Path(result["path"]), self.context.store / "chain-diagnostic" / key / "driver")
                self.assertEqual(set(result["capabilities"]), {"t6", "workload"})
                self.assertEqual(result["memory_backend"], backend)
        self.assertEqual(len(self.builds), 2)
        self.assertEqual(len(self.probes), 4)

    def test_warm_hit_and_no_build_use_immutable_driver(self):
        first = diagnostic.prepare_diagnostic(self.context, "software-mmu")
        self.put("target/release/txplane-contract-runner", "another flavor")
        second = diagnostic.prepare_diagnostic(self.context, "software-mmu", no_build=True)
        self.assertEqual(len(self.builds), 1)
        self.assertEqual(first["path"], second["path"])
        self.assertEqual(first["driver_sha256"], second["driver_sha256"])
        self.assertTrue(second["component_cache"]["hit"])
        self.assertIsNone(second["build_log"])
        self.assertFalse(self.context.no_build)

    def test_no_build_miss_never_builds_and_restores_context(self):
        with self.assertRaisesRegex(ValueError, "component missing"):
            diagnostic.prepare_diagnostic(self.context, "host-mmu", no_build=True)
        self.assertEqual(self.builds, [])
        self.assertFalse(self.context.no_build)

    def test_corruption_is_rejected_without_rebuilding(self):
        record = diagnostic.prepare_diagnostic(self.context, "software-mmu")
        Path(record["path"]).write_text("corrupt")
        with self.assertRaisesRegex(ValueError, "CACHE_INVALID"):
            diagnostic.prepare_diagnostic(self.context, "software-mmu")
        self.assertEqual(len(self.builds), 1)

    def test_rebuild_keeps_cache_and_publishes_separate_program(self):
        cached = diagnostic.prepare_diagnostic(self.context, "host-mmu")
        rebuilt = diagnostic.prepare_diagnostic(self.context, "host-mmu", rebuild=True)
        self.assertEqual(len(self.builds), 2)
        self.assertNotEqual(cached["path"], rebuilt["path"])
        self.assertTrue(Path(rebuilt["path"]).is_file())
        self.assertTrue(Path(rebuilt["build_log"]).is_file())
        self.assertEqual(rebuilt["component_cache"]["policy"], "source")
        self.assertFalse(self.context.rebuild)
        hit = diagnostic.prepare_diagnostic(self.context, "host-mmu", no_build=True)
        self.assertEqual(hit["path"], cached["path"])

    def test_source_change_misses_instead_of_using_wrong_program(self):
        first = diagnostic.prepare_diagnostic(self.context, "software-mmu")
        self.put("chain/txplane-chain/src/lib.rs", "fn changed() {}")
        with self.assertRaisesRegex(ValueError, "component missing"):
            diagnostic.prepare_diagnostic(self.context, "software-mmu", no_build=True)
        second = diagnostic.prepare_diagnostic(self.context, "software-mmu")
        self.assertNotEqual(first["path"], second["path"])
        self.assertNotEqual(first["source_identity"], second["source_identity"])

    def test_conflicting_flags_and_unknown_backend_rejected(self):
        with self.assertRaisesRegex(ValueError, "cannot be combined"):
            diagnostic.prepare_diagnostic(self.context, "host-mmu", no_build=True, rebuild=True)
        with self.assertRaisesRegex(ValueError, "unsupported"):
            diagnostic.prepare_diagnostic(self.context, "both")
        self.assertEqual(self.builds, [])


if __name__ == "__main__":
    unittest.main()
