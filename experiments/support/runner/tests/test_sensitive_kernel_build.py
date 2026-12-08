"""Recipe tests only: intercept before any compiler or VM is executed."""
import contextlib
import io
from pathlib import Path
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

# In-tree unittest discovery uses the production module. The target-only
# candidate harness preloads its reviewed replacement under the same name.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import t6_build as build


class StopBeforeKernel(Exception):
    pass


class SensitiveKernelBuildTests(unittest.TestCase):
    def kernel_command(self, workload, cached):
        calls = []
        options = []

        def execute(argv, **kwargs):
            argv = list(map(str, argv))
            calls.append(argv)
            if argv[:3] == ["make", "-C", "kernel"]:
                raise StopBeforeKernel
            return SimpleNamespace(returncode=0)

        class Components:
            def __init__(self, *args):
                self.records = []

            def acquire(self, kind, manifests, identity, outputs, produce, extra):
                if kind == "kernel":
                    options.append(identity)
                    produce()
                self.records.append({"hit": False})

        cache = ModuleType("txplane_build_cache.components")
        cache.Components = Components
        cache.preflight = lambda root: {"status": "PASS"}
        cache.validate_environment = lambda: None
        storage = ModuleType("build_storage")
        storage.tool_identity = lambda report: {"fixture": "no tools executed"}
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            root = Path(directory)
            (root / "Cargo.lock").write_text("recipe fixture, not a real lockfile\n")
            before = {"Cargo.lock": build.sha((root / "Cargo.lock").read_bytes())}
            stack.enter_context(patch.object(build, "ROOT", root))
            stack.enter_context(patch.object(build, "source_files", return_value=before))
            stack.enter_context(patch.object(build, "validate_recorded_build_environment"))
            stack.enter_context(patch("e06_measurement_plan.prepare", return_value=None))
            stack.enter_context(patch.object(build.subprocess, "run", side_effect=execute))
            stack.enter_context(patch.dict(sys.modules, {"txplane_build_cache.components": cache, "build_storage": storage}))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            old_path = sys.path[:]
            try:
                with self.assertRaises(StopBeforeKernel):
                    build.build_serial(root / "output", {}, workload, component_reuse=cached)
            finally:
                sys.path[:] = old_path
        return calls[-1], options

    def test_sensitive_diagnostics_enabled_in_executed_command(self):
        command, _ = self.kernel_command("sensitive", False)
        self.assertIn("FEATURES=security-evidence", command)
        self.assertFalse(any("e07-stage-trace" in value for value in command))

    def test_other_workloads_keep_clean_kernel_recipe(self):
        for workload in ("t6", "normal", "shape", "scale", "lifecycle", "application", "business", "counter"):
            with self.subTest(workload=workload):
                command, _ = self.kernel_command(workload, False)
                self.assertIn("FEATURES=", command)
                self.assertFalse(any("security-evidence" in value for value in command))

    def test_component_identity_records_actual_diagnostic_feature(self):
        sensitive, sensitive_options = self.kernel_command("sensitive", True)
        clean, clean_options = self.kernel_command("shape", True)
        self.assertIn("FEATURES=security-evidence", sensitive_options[0]["argv"])
        self.assertIn("FEATURES=", clean_options[0]["argv"])
        self.assertNotEqual(build.encoded(sensitive_options[0]), build.encoded(clean_options[0]))
        for command, options in ((sensitive, sensitive_options), (clean, clean_options)):
            self.assertEqual(options[0]["argv"], [arg for arg in command if not arg.startswith("KERNEL_ELF=")])


if __name__ == "__main__":
    unittest.main()
