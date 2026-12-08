"""Plan/provenance regression fixtures; synthetic BPA bytes are not measurements."""
from copy import deepcopy
from importlib import import_module
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e06_measurement_plan as measurement
import sensitive_workloads
import t6_build
from lifecycle_protocol import make_plan
from main import profile_config
from t6_scan import encoded, read, sha, write_new
from workload_protocol import request_for


def envelope(count=6):
    return b"BPA\0" + struct.pack("<9I", 1, 40, 0, 0, count, 40, 40, 40, 40) + b"unit-test-payload"


class MeasurementPlanTests(unittest.TestCase):
    def prepare(self, workload="sensitive", profile="e06-ipc-quick", cells=("compute-1000", "ipc-commit")):
        return measurement.prepare(workload, profile_config(profile), measurement.MODE, cells)

    def test_default_does_not_modify_old_plan_or_profile(self):
        for workload in ("sensitive", "scale"):
            profile = profile_config("quick")
            before = encoded(import_module(workload + "_workloads").plan(profile))
            self.assertIsNone(measurement.prepare(workload, profile))
            self.assertEqual(encoded(import_module(workload + "_workloads").plan(profile)), before)
            self.assertNotIn("sequence", profile)

    def test_short_plan_has_only_explicit_cells_and_two_continuous_measurements(self):
        selected = self.prepare()
        self.assertEqual([c["id"] for c in selected["cells"]], ["compute-1000", "ipc-commit"])
        self.assertEqual(len(selected["schedule"]), 2)
        self.assertEqual(selected["coverage"]["planned_transactions"], 4)
        self.assertFalse(selected["science_pass"])
        self.assertEqual(selected["e06_measurement"]["status"], "NOT_RUN")
        for cell in selected["cells"]:
            self.assertEqual(cell["success_sequence"], {"warmup": 0, "measure": 2, "order": "warmup-then-measure"})
            self.assertEqual(cell["lifecycle"], "same-ledger-repeated-success")
            self.assertEqual({key: cell[key] for key in measurement.SELECTORS}, measurement.SELECTORS)
            self.assertNotIn("deployment_input", cell)

    def test_formal_preserves_existing_sampling_and_all_selected_schedule_rows(self):
        for workload, cells in (("sensitive", ("compute-1000", "ipc-commit")),
                                ("scale", ("function-b64-c1",))):
            profile = profile_config("e06-formal")
            original = import_module(workload + "_workloads").plan(profile)
            selected = self.prepare(workload, "e06-formal", cells)
            self.assertEqual(selected["execution_budget"], original["execution_budget"])
            self.assertEqual(selected["schedule"], [s for s in original["schedule"] if s["cell_id"] in cells])
            for cell in selected["cells"]:
                source = next(c for c in original["cells"] if c["id"] == cell["id"])
                for key in ("success_sequence", "transactions", "warmup_transactions", "lifecycle"):
                    self.assertEqual(cell[key], source[key])
                self.assertEqual(len(cell["lifecycle_cost_plan"]["denominator"]["transaction_ids"]), 2000)
            self.assertEqual(len(selected["schedule"]), 7 * len(cells))

    def test_short_pilot_freezes_existing_deadline_without_upgrading_sampling(self):
        from e06_execution_budget import resolve
        for workload, cells in measurement.SUPPORTED.items():
            selected = self.prepare(workload, cells=cells)
            full = import_module(workload + "_workloads").plan(profile_config("e06-ipc-quick"))
            self.assertEqual(resolve(selected, explicit=True), resolve(full))
            self.assertEqual(len(selected["schedule"]), len(cells))
            self.assertTrue(all(c["success_sequence"]["measure"] == 2 for c in selected["cells"]))

    def test_bad_or_unsupported_inputs_fail_before_build_or_output_creation(self):
        variants = [("sensitive", "quick", None, ["compute-1000"]),
                    ("t6", "quick", measurement.MODE, ["compute-1000"]),
                    ("sensitive", "quick", "forged", ["compute-1000"]),
                    ("sensitive", "quick", measurement.MODE, []),
                    ("sensitive", "quick", measurement.MODE, ["minimal"]),
                    ("sensitive", "quick", measurement.MODE, ["compute-1000", "compute-1000"]),
                    ("sensitive", "quick", measurement.MODE, ["ipc-commit"]),
                    ("sensitive", "perf", measurement.MODE, ["compute-1000"]),
                    ("scale", "quick", measurement.MODE, ["security-modules-1"])]
        for workload, profile, mode, cells in variants:
            with self.subTest(workload=workload, profile=profile, cells=cells), tempfile.TemporaryDirectory() as tmp, \
                 patch("t6_build.source_files") as sources:
                target = Path(tmp) / "bundle"
                with self.assertRaises(ValueError):
                    t6_build.build_serial(target, profile_config(profile), workload,
                                          e06_measurement=mode, e06_cells=cells)
                sources.assert_not_called()
                self.assertFalse(target.exists())

    def test_unsupported_fresh_arrival_and_failure_modes_are_not_reinterpreted(self):
        for extra in ({"first_invoke_sequence": {}}, {"arrival": {}}, {"failure_sequence": {}},
                      {"group": "failure-cost"}):
            full = sensitive_workloads.plan(profile_config("quick"))
            next(c for c in full["cells"] if c["id"] == "compute-1000").update(extra)
            with patch("sensitive_workloads.plan", return_value=full), self.assertRaisesRegex(ValueError, "continuous"):
                self.prepare(profile="quick", cells=("compute-1000",))

    def test_deployment_binding_is_derived_from_actual_bpa_and_rejects_bad_envelopes(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "actual.bpa"
            artifact.write_bytes(envelope())
            selected = measurement.bind_artifact(self.prepare(), artifact)
            expected = {"kind": "bpa", "member_count": 6, "artifact_sha256": sha(artifact.read_bytes())}
            self.assertTrue(all(c["deployment_input"] == expected for c in selected["cells"]))
            for data in (b"bad", envelope(5), b"BPA\0" + struct.pack("<9I", 3, 40, 0, 0, 6, 40, 40, 40, 40)):
                artifact.write_bytes(data)
                with self.assertRaises(ValueError):
                    measurement.bind_artifact(self.prepare(), artifact)

    def test_lifecycle_denominator_matches_real_request_generator_for_every_supported_cell(self):
        for workload, cells in measurement.SUPPORTED.items():
            selected = self.prepare(workload, cells=cells)
            artifact_cells = measurement.artifact_cells(selected)
            manifest = {"entries": {c["id"]: {"entry_id": index} for index, c in enumerate(artifact_cells)},
                        "files": {name: {"sha256": "a" * 64} for name in
                                  ("artifacts/sensitive.bpa", "kernel.elf", "function/scale_function.txar")}}
            for cell in selected["cells"]:
                with patch("workload_protocol.read", return_value=manifest):
                    request = request_for(Path("/fixture"), selected, cell,
                                          {"cell_id": cell["id"], "diagnostic": False}, "fixture")
                self.assertEqual(request["lifecycle_cost_plan"], make_plan(request["steps"]))
                self.assertEqual([s["function"] for s in request["steps"]], [cell["function"]] * 2)
                self.assertEqual([s["role"] for s in request["steps"]], ["measure"] * 2)
            if workload == "sensitive":
                # IPC's eager recovery lookup is available without adding a
                # minimal workload, schedule row, or inferred proof selector.
                self.assertEqual(artifact_cells[-1]["id"], "minimal")
                self.assertNotIn("minimal", {c["id"] for c in selected["cells"]})
                self.assertNotIn("minimal", {s["cell_id"] for s in selected["schedule"]})

    def test_recorded_plan_checks_selection_helper_source_and_frozen_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp)
            artifact = bundle / "handoff/artifacts/sensitive.bpa"
            artifact.parent.mkdir(parents=True)
            artifact.write_bytes(envelope())
            selected = measurement.bind_artifact(self.prepare(), artifact)
            write_new(bundle / "handoff/plan.json", selected)
            sources = {measurement.SOURCE: "b" * 64}
            build = {"workload": "sensitive", "e06_measurement": measurement.record(selected, sources)}
            measurement.check(bundle, build, sources)
            altered = deepcopy(build)
            altered["e06_measurement"]["cells"] = ["compute-1000"]
            with self.assertRaises(ValueError):
                measurement.check(bundle, altered, sources)
            with self.assertRaisesRegex(ValueError, "source identity"):
                measurement.check(bundle, build, {measurement.SOURCE: "c" * 64})
            with self.assertRaisesRegex(ValueError, "opt-in"):
                measurement.check(bundle, {"workload": "sensitive"}, sources)
            artifact.write_bytes(envelope() + b"changed")
            with self.assertRaisesRegex(ValueError, "artifact"):
                measurement.check(bundle, build, sources)

    def test_builder_freezes_opt_in_before_publication_and_records_real_artifact_identity(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = root / "build"
            script = "experiments/support/runner/t6_build.py"
            sources = {script: "a" * 64, measurement.SOURCE: "b" * 64}
            for name in sources:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("fixture source")
            for name, data in (("target/release/txplane-contract-runner", b"driver"),
                               ("symbol.elf", b"symbols"), ("objdump", b"objdump"),
                               ("contract-examples/txplane_perf_sensitive/out/txplane_perf_sensitive.bpa", envelope())):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)

            def run(argv, **kwargs):
                if "scripts/build_tools/check-build-toolchains.py" in argv:
                    write_new(Path(argv[argv.index("--output") + 1]),
                              {"linker": {"objdump": {"path": str(root / "objdump")}}})
                for arg in argv:
                    if arg.startswith("KERNEL_ELF="):
                        Path(arg.split("=", 1)[1]).write_bytes(b"kernel")
                return SimpleNamespace(returncode=0)

            def output(argv, **kwargs):
                if argv[0] == "make":
                    return str(root / "symbol.elf")
                return "test-commit" if kwargs.get("text") else b"dirty"

            frozen = []

            def freeze(target, selected, *args):
                frozen.append(deepcopy(selected))
                target.mkdir()
                write_new(target / "plan.json", selected)

            with patch("t6_build.ROOT", root), patch("t6_build.source_files", return_value=sources), \
                 patch("t6_build.validate_recorded_build_environment"), patch("t6_build.subprocess.run", side_effect=run), \
                 patch("t6_build.subprocess.check_output", side_effect=output), \
                 patch("t6_build.shutil.which", return_value=str(root / "objdump")), \
                 patch("t6_build.probe_capabilities", return_value={}), patch("sensitive_workloads.freeze", side_effect=freeze), \
                 patch("t6_build.check_build"):
                t6_build.build_serial(bundle, profile_config("e06-ipc-quick"), "sensitive",
                    e06_measurement=measurement.MODE, e06_cells=["compute-1000", "ipc-commit"])
            self.assertEqual(len(frozen), 1)
            record = read(bundle / "build.json")
            self.assertEqual(record["plan_sha256"], sha(encoded(frozen[0])))
            self.assertEqual(record["e06_measurement"], measurement.record(frozen[0], sources))
            self.assertTrue(all(c["deployment_input"]["artifact_sha256"] == sha(envelope()) for c in frozen[0]["cells"]))


if __name__ == "__main__":
    unittest.main()
