"""Small regression tests for survey timing, sample integrity and reporting."""
from contextlib import contextmanager
import importlib.util
import json
import os
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

import script_test_paths


SCRIPT = (script_test_paths.SCRIPTS / "quick-perf.py")
sys.path.insert(0, str(SCRIPT.resolve().parents[1] / "experiments/support/runner/tests"))


def load_survey():
    if not SCRIPT.exists():
        return None
    spec = importlib.util.spec_from_file_location("quick_perf", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module



@contextmanager
def working_directory(path):
    previous = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


def sequence():
    rows, clock = [], 0
    # Deployment and two extra warmups must not enter either reported mean.
    for index, ms in enumerate([500, 100, 20, 30, 5, 5, 5, 5, 5]):
        start = clock + 1_000_000
        clock = start + ms * 1_000_000
        rows.append({"role": "deploy" if index == 0 else "measure",
                     "service_start_ns": start, "service_end_ns": clock,
                     "receipt": {"status": "Committed", "raw_status": "Committed",
                                 "native_instructions": 10, "gas_consumed": 30}})
    return {"transactions": rows}


class QuickPerfTests(unittest.TestCase):
    def setUp(self):
        self.survey = load_survey()
        self.assertIsNotNone(self.survey, "quick-perf.py entrypoint is missing")

    def test_cpu_priming_exec_evidence_and_legacy_bypass(self):
        import subprocess
        import sys
        from performance.quick_perf_cpu import primed_command
        cpu = min(os.sched_getaffinity(0))
        with tempfile.TemporaryDirectory() as folder:
            evidence = Path(folder) / "cpu-priming.json"
            command = ["taskset", "--cpu-list", str(cpu), sys.executable, "-c",
                       "import os; print(sorted(os.sched_getaffinity(0)))", "unused"]
            self.assertEqual(primed_command(command, evidence, 0), command)
            self.assertFalse(evidence.exists())
            for invalid in (-1, 5001):
                with self.assertRaises(ValueError):
                    primed_command(command, evidence, invalid)
            result = subprocess.run(primed_command(command, evidence, 5), capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), str([cpu]))
            record = json.loads(evidence.read_text())
            self.assertEqual(record["cpu"], cpu)
            self.assertEqual(record["requested_ms"], 5)
            self.assertGreaterEqual(record["cpu_ns"], 5_000_000)
            from performance.quick_perf_compare import driver_command
            wrapped = primed_command(command, evidence, 5)
            record_command = dict(argv=wrapped, cpu_prime_ms=5,
                                  priming_script_sha256=hashlib.sha256(Path(wrapped[4]).read_bytes()).hexdigest())
            report = dict(cpu=cpu, cpu_conditioning=dict(milliseconds=5))
            self.assertEqual(driver_command(record_command, Path(folder), report), command)
            altered = dict(record, cpu_ns=1)
            evidence.write_text(json.dumps(altered))
            with self.assertRaises(ValueError):
                driver_command(record_command, Path(folder), report)
            evidence.write_text(json.dumps(record))
            # Never overwrite a prior attempt's evidence.
            again = subprocess.run(primed_command(command, evidence, 5), capture_output=True)
            self.assertNotEqual(again.returncode, 0)

    def test_cli_output_paths_ignore_caller_directory_and_keep_default_layout(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            root, elsewhere = base / "checkout", base / "caller"
            root.mkdir(); elsewhere.mkdir()
            with working_directory(elsewhere), patch.object(self.survey, "ROOT", root), \
                 patch.object(self.survey, "run_survey", return_value=0) as run, \
                 patch.object(self.survey.shutil, "which", return_value="unused-tool"), \
                 patch.dict(os.environ, dict(os.environ)):
                relative = Path("target/custom-output")
                absolute = base / "absolute-output"
                for argument, expected in ((relative, root / relative), (absolute, absolute)):
                    self.assertEqual(self.survey.main(["--case", "minimal", "--output", str(argument)]), 0)
                    self.assertEqual(run.call_args.args[2], expected)
                    self.assertTrue(expected.is_dir())
                self.assertEqual(self.survey.main(["--case", "minimal"]), 0)
                default = run.call_args.args[2]
                self.assertEqual(default.parent, root / "target/quick-perf")
                self.assertTrue(default.is_dir())
                self.assertTrue(run.call_args.args[0].vm_pgo)
                self.assertEqual(self.survey.main(['--case','minimal','--no-vm-pgo']),0)
                self.assertFalse(run.call_args.args[0].vm_pgo)
                with self.assertRaisesRegex(ValueError,'conflicts'):
                    self.survey.main(['--no-vm-pgo','--pgo-build','unused'])
                self.assertEqual(list(elsewhere.iterdir()), [])

    def test_cli_report_paths_use_checkout_for_reading_rendering_and_pair_dispatch(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            root, elsewhere = base / "checkout", base / "caller"
            root.mkdir(); elsewhere.mkdir()
            relative = Path("target/existing-report")
            report_dir = root / relative
            report_dir.mkdir(parents=True)
            single = {"schema": "txplane.quick-perf.v1", "status": "PASS"}
            (report_dir / "summary.json").write_text(json.dumps(single))
            with working_directory(elsewhere), patch.object(self.survey, "ROOT", root), \
                 patch("performance.quick_perf_report.render") as render, \
                 patch.object(self.survey, "pair_module") as pair, \
                 patch.object(self.survey, "run_survey") as run:
                for argument in (relative, report_dir):
                    self.assertEqual(self.survey.main(["--report", str(argument)]), 0)
                    render.assert_called_with(report_dir, single)
                paired = {"schema": "txplane.quick-perf-pair.v1", "status": "PASS"}
                (report_dir / "summary.json").write_text(json.dumps(paired))
                self.assertEqual(self.survey.main(["--report", str(relative)]), 0)
                pair.return_value.render.assert_called_once_with(report_dir, paired)
                run.assert_not_called()
                self.assertEqual(list(elsewhere.iterdir()), [])

    def test_preparation_details_are_logged_without_hiding_results_or_warnings(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        import sys
        for verbose in (False, True):
            with self.subTest(verbose=verbose), tempfile.TemporaryDirectory() as folder:
                log = Path(folder) / "preparation.log"
                console, errors = StringIO(), StringIO()
                with redirect_stdout(console), redirect_stderr(errors):
                    with self.survey.preparation_output(log, verbose=verbose) as progress:
                        progress("Build normal (outside all timing windows)…")
                        print("Component kernel: hit key123")
                        sys.stdout.write("partial command")
                        sys.stdout.write(" output\n")
                        sys.stdout.write("WARN")
                        sys.stdout.write("ING: verify environment\n")
                        print("compiler warning", file=sys.stderr)
                        sys.stdout.write("ERROR: incomplete preparation")
                    print("Measure 1/3: fib-10")
                    print("  cold 5.000 ms · warm 2.000 ms · 500.0 TPS")
                text = console.getvalue()
                self.assertEqual(text.count("Build normal"), 1)
                self.assertEqual("Component kernel" in text, verbose)
                self.assertEqual("partial command output" in text, verbose)
                self.assertIn("WARNING: verify environment", text)
                self.assertIn("ERROR: incomplete preparation", text)
                self.assertIn("500.0 TPS", text)
                self.assertEqual(errors.getvalue(), "compiler warning\n")
                details = log.read_text()
                self.assertIn("Component kernel: hit key123", details)
                self.assertIn("partial command output\n", details)
                self.assertIn("compiler warning", details)
                self.assertNotIn("500.0 TPS", details)

    def test_preparation_failure_and_interrupt_keep_the_cause_and_restore_streams(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        import sys
        for failure in (ValueError("cached binary changed"), KeyboardInterrupt()):
            with self.subTest(failure=type(failure)), tempfile.TemporaryDirectory() as folder:
                log = Path(folder) / "preparation.log"
                console, errors = StringIO(), StringIO()
                with redirect_stdout(console), redirect_stderr(errors):
                    with self.assertRaises(type(failure)) as caught:
                        with self.survey.preparation_output(log):
                            print("component check before failure")
                            raise failure
                    self.assertIs(caught.exception, failure)
                    self.assertIs(sys.stdout, console)
                    self.assertIs(sys.stderr, errors)
                self.assertIn(str(log), errors.getvalue())
                self.assertIn("component check before failure", log.read_text())
                self.assertIn(type(failure).__name__, log.read_text())

    def test_source_edit_during_measurement_still_exports_successful_results(self):
        from contextlib import ExitStack, nullcontext, redirect_stderr
        from io import StringIO
        from types import SimpleNamespace
        from unittest.mock import patch
        from t6_scan import encoded, sha
        case = self.survey.cases()[0]
        build = {key: "fixture" for key in (
            "source_commit", "source_files_sha256", "driver_sha256", "kernel_sha256", "host_build")}
        build["timing_driver"] = {"capabilities": {"workload": {"runtime_configuration_schema": "txplane.runtime-configuration.v1"}}}
        build["diagnostic_driver"] = dict(build["timing_driver"])
        args = SimpleNamespace(rebuild=False, no_build=False, memory_backend="software-mmu",
            interpreter_loop="reference-with-step-quiet", cpu=0, repetitions=3, timeout=180)
        for changed in (False, True):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
                sample = Path(folder) / "sample"
                sample.mkdir()
                (sample / "process.json").write_text('{"process_elapsed_ns": 1000}')
                after = {"file": "new" if changed else "old"}
                before_identity = sha(encoded({"file": "old"}))
                stack.enter_context(patch.object(self.survey, "prepare_builds", return_value=(
                    {case["batch"]: Path(folder)}, {case["batch"]: dict(build)}, before_identity)))
                stack.enter_context(patch.object(self.survey, "build_sources", return_value=after))
                stack.enter_context(patch.object(self.survey, "prepare_survey_layout", return_value={}))
                calls = stack.enter_context(patch.object(self.survey, "run_sequence", return_value=(sequence(), "sample")))
                stack.enter_context(patch.object(self.survey, "comparable_business", return_value={}))
                stack.enter_context(patch.object(self.survey.subprocess, "check_output", return_value="fixture"))
                stack.enter_context(patch("performance_host.exclusive", side_effect=nullcontext))
                stack.enter_context(patch("performance_host.snapshot", return_value={}))
                stack.enter_context(patch("performance_host.topology", return_value={}))
                tables = stack.enter_context(patch.object(self.survey, "write_tables"))
                render = stack.enter_context(patch("performance.quick_perf_report.render"))
                stderr = stack.enter_context(redirect_stderr(StringIO()))
                self.assertEqual(self.survey.run_survey(args, [case, dict(case, id="second")], Path(folder)), 0)
                self.assertEqual([c.kwargs["cpu_prime_ms"] for c in calls.call_args_list], [250, 0]*4)
                self.assertEqual([c.args[0]["id"] for c in calls.call_args_list],
                                 [case["id"], "second", case["id"], "second", "second", case["id"], case["id"], "second"])
                report = tables.call_args.args[1]
                self.assertEqual(report["status"], "PASS")
                self.assertEqual(report["source_changed_during_measurement"], changed)
                self.assertEqual(report["build_source_identity"], before_identity)
                self.assertEqual(report["source_identity_after_measurement"], sha(encoded(after)))
                self.assertEqual("source changed during measurement" in stderr.getvalue(), changed)
                render.assert_called_once_with(Path(folder), report)

    def test_host_timing_build_rejects_profile_features_and_wrong_backend(self):
        from copy import deepcopy
        from performance.quick_perf_driver import check_features
        features = {"txplane_chain": ["riscv32-vm", "host-mmu", "host-mmu-only"],
                    "riscv32_vm": ["host-mmu", "host-mmu-only"], "txplane_abi": ["stable-v1"]}
        check_features(features, memory_backend="host-mmu")
        for feature in ("host-mmu-diagnostics", "host-mmu-lifecycle-counts",
                        "host-mmu-lifecycle-profile", "mmu-flow-profile", "software-mmu"):
            invalid = deepcopy(features)
            invalid["riscv32_vm"].append(feature)
            with self.assertRaises(ValueError):
                check_features(invalid, memory_backend="host-mmu")
        with self.assertRaises(ValueError):
            check_features(features, memory_backend="software-mmu")

    def test_diagnostic_loop_evidence_cannot_contradict_the_selected_loop(self):
        import json
        from performance import quick_perf_driver
        self.assertTrue(hasattr(quick_perf_driver, "check_diagnostic_loop"), "diagnostic loop admission missing")
        receipt = {"trace": ['txplane-workload-observation-v1;' + json.dumps({"formal_loop": "reference-with-step"})]}
        value = {"transactions": [{"role": "deploy"}, {"role": "measure", "receipt": receipt}]}
        with self.assertRaises(ValueError):
            quick_perf_driver.check_diagnostic_loop(value, "host-bounded-segment")
        receipt["trace"] = ['txplane-workload-observation-v1;' + json.dumps({"formal_loop": "host-bounded-segment"})]
        quick_perf_driver.check_diagnostic_loop(value, "host-bounded-segment")


    def test_timing_provenance_rejects_transitive_observers_and_observation_records(self):
        import importlib.util
        self.assertIsNotNone(importlib.util.find_spec("performance.quick_perf_driver"), "timing driver build admission is missing")
        from performance.quick_perf_driver import check_features, check_unobserved_sequence
        from copy import deepcopy
        features = {"txplane_chain": ["riscv32-vm", "software-mmu", "software-mmu-only"],
                    "riscv32_vm": ["software-mmu", "software-mmu-only"], "txplane_abi": ["stable-v1"]}
        check_features(features)
        for crate, feature in (("txplane_chain", "workload-measurement"),
                               ("riscv32_vm", "workload-measurement"),
                               ("txplane_abi", "host-cost-observation")):
            bad = deepcopy(features); bad[crate].append(feature)
            with self.assertRaises(ValueError):
                check_features(bad)
        with self.assertRaises(ValueError):
            check_features({"txplane_chain": ["riscv32-vm"]})
        value = {"configuration": {"probe_policy": "production-no-observers",
                 "observer_build": {"chain": False, "vm": False, "host_cost": False}},
                 "transactions": [{"receipt": {"loaded_members": None,
                    "loaded_members_source": "not-compiled", "trace": []}}]}
        check_unobserved_sequence(value)
        for change in (lambda v: v["configuration"]["observer_build"].update(vm=True),
                       lambda v: v["transactions"][0]["receipt"].update(workload_observation={}),
                       lambda v: v["transactions"][0]["receipt"]["trace"].append("txplane-loaded-artifacts-v1;artifacts=100"),
                       lambda v: v.update(host_stages={})):
            bad = deepcopy(value); change(bad)
            with self.assertRaises(ValueError):
                check_unobserved_sequence(bad)

    def test_rebuild_cache_is_discovered_without_reusing_partial_newer_build(self):
        import importlib.util
        self.assertTrue(hasattr(self.survey, "find_build_base"), "rebuild cache discovery is missing")
        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder)
            complete = cache / ("a" * 20 + "-20260923T100000")
            for relative in ("t6/build.json", "production-driver/build.json"):
                path = complete / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("{}")
            partial = cache / ("a" * 20 + "-20260923T110000")
            partial.mkdir()
            picked = self.survey.find_build_base("a" * 64, [{"batch": "t6", "id": "scan", "group": "Calls"}], cache_root=cache)
            self.assertEqual(picked, complete)
            # A different source identity must not reuse even a completed root.
            picked = self.survey.find_build_base("b" * 64, [{"batch": "t6", "id": "scan", "group": "Calls"}], cache_root=cache)
            self.assertEqual(picked, cache / ("b" * 20))

    def test_timing_excludes_deploy_and_warmup_but_retains_between_call_gaps(self):
        result = self.survey.sequence_statistics(sequence())
        self.assertEqual(result["cold_ms"], 100)
        self.assertEqual(result["warm_ms"], 5)
        self.assertEqual(result["warm_transactions"], 5)
        self.assertAlmostEqual(result["warm_tps"], 5 / 0.029)

    def test_rejection_or_incomplete_sequence_never_becomes_success_throughput(self):
        value = sequence()
        value["transactions"][-1]["receipt"]["status"] = "Rejected"
        with self.assertRaises(ValueError):
            self.survey.sequence_statistics(value)
        with self.assertRaises(ValueError):
            self.survey.sequence_statistics({"transactions": sequence()["transactions"][:-1]})

    def test_non_monotonic_or_zero_length_timing_is_rejected(self):
        value = sequence()
        value["transactions"][4]["service_end_ns"] = value["transactions"][4]["service_start_ns"]
        with self.assertRaises(ValueError):
            self.survey.sequence_statistics(value)

    def test_request_bytes_match_driver_protocol_digest_including_nested_key_order(self):
        from t6_scan import encoded
        value = {"z": 1, "execution": {"z": "Original Fib", "a": 2}, "a": 3}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "request.json"
            self.survey.write_json(path, value)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                             hashlib.sha256(encoded(value)).hexdigest())

    def test_repeated_object_reads_extend_modes_without_changing_source_plan(self):
        original = {"id": "read", "transactions": 1, "modes": [0], "objects": 1}
        changed = self.survey.repeat_cell(original)
        self.assertEqual(changed["transactions"], 8)
        self.assertEqual(changed["modes"], [0] * 8)
        self.assertEqual(original["modes"], [0])
        self.assertEqual(original["transactions"], 1)

    def test_fib10_uses_original_artifact_entry_and_independent_55_event_oracle(self):
        import json
        plan = {"schema": "txplane.normal.plan.v1", "definitions": {"security": {"argument": 5}},
                "cells": [{"id": "security-call-enter-unbound", "workload": "security", "module": "fib",
                           "function": "fib_boot_with_argument", "payload_hex": "05000000", "security_txar": None,
                           "sequence": {"warmup_transactions": 0, "measured_transactions": 1}}]}
        manifest = {"entries": {"security-call-enter-unbound": {"entry_id": 9}},
                    "files": {"artifacts/security.bpa": {"sha256": "b" * 64}, "kernel.elf": {"sha256": "a" * 64}}}
        with tempfile.TemporaryDirectory() as folder:
            bundle = Path(folder)
            (bundle / "handoff").mkdir()
            for name, value in [("plan.json", plan), ("manifest.json", manifest)]:
                (bundle / "handoff" / name).write_text(json.dumps(value))
            build = {"survey_fib": {"bpa": "/original/fib.bpa", "bpa_sha256": "c" * 64, "entry_id": 1}}
            req, selected, cell = self.survey.make_request({"id": "fib-10", "batch": "normal"}, bundle, build, 0, "test", False)
            self.assertEqual(len(req["steps"]), 8)
            self.assertEqual(req["bpa"], "/original/fib.bpa")
            self.assertEqual(req["bpa_sha256"], "c" * 64)
            self.assertTrue(all(step["payload_hex"] == "" and step["function"] == "fib_boot_v1"
                                and step["entry_id"] == 1 for step in req["steps"]))
            self.assertEqual(selected["definitions"]["security"]["argument"], 10)
            self.assertEqual(req["execution"]["configuration"]["probe_policy"], "production-no-observers")
            self.assertEqual(req["execution"]["configuration"]["observer_build"],
                             {"chain": False, "vm": False, "host_cost": False})
            from normal_workloads_oracle import events
            events(selected["definitions"]["security"], cell, {"events": [{"event_type": 1,
                   "topics_hex": b"txplane-runtime.println".hex(), "payload_hex": b"Fibonacci 10 is 55\n".hex()}]})

    def test_one_missing_repeat_invalidates_whole_case_instead_of_cherry_picking(self):
        case = {"id": "demo", "label": "Demo", "group": "compute", "batch": "sensitive"}
        good = {"repetition": 0, **self.survey.sequence_statistics(sequence())}
        row = self.survey.summarize_case(case, [good], ["second process failed"], 2)
        self.assertEqual(row["status"], "FAILED")
        self.assertIsNone(row["warm_tps"])
        self.assertIsNone(row["cold_ms"])

    def test_t6_repeated_calls_return_last_scan_not_accumulated_sum(self):
        cell = {"module": "call_router", "function": "call_capability", "payload_hex": "08000000",
                "calls": 8, "cross_domain_calls": "calls", "loaded_members": [0, 1],
                "member_count": 2, "dependency_count": 1, "object_bytes": 4, "object_sha256": "a" * 64}
        obj = {"version": 0, "length": 4, "sha256": "a" * 64}
        receipt = {"returned_hex": "07000000", "loaded_members": [0, 1], "package_member_count": 2,
                   "dependency_count": 1, "cross_domain_calls": 8, "object_effect_count": 0, "native_instructions": 100}
        value = {"object_before": obj, "object_after": obj,
                 "transactions": [{}, {**cell, "receipt": receipt}]}
        self.survey.verify_t6(cell, value, {"returned_le_hex": "07000000"})
        receipt["returned_hex"] = "38000000"
        with self.assertRaises(ValueError):
            self.survey.verify_t6(cell, value, {"returned_le_hex": "07000000"})
        receipt["returned_hex"] = "07000000"
        receipt["cross_domain_calls"] = 7
        with self.assertRaises(ValueError):
            self.survey.verify_t6(cell, value, {"returned_le_hex": "07000000"})

    def test_repeated_create_preserves_old_objects_and_checks_new_effects(self):
        prior, rows = [], [{}]
        for step in range(8):
            added = [{"id": 100 + step * 8 + i, "version": 0, "type_id": 0x80000000, "length": 512,
                      "owner": {"kind": "Address", "hex": "2a" + "00" * 31},
                      "data_hex": "00" * 512, "data_sha256": hashlib.sha256(bytes(512)).hexdigest()}
                     for i in range(8)]
            after = prior + added
            rows.append({"objects_before": prior, "objects_after": after,
                         "receipt": {"returned_hex": "08000000", "created_objects": [o["id"] for o in added],
                                     "changed_objects": [o["id"] for o in added], "deleted_objects": [], "events": []}})
            prior = after
        from deployment_fixtures import member_publication
        value = {**member_publication(), "transactions": rows, "objects_after": prior}
        self.survey.verify_diagnostic({"batch": "sensitive"}, {}, {"family": "create"}, value, {})
        rows[-1]["receipt"]["created_objects"] = []
        with self.assertRaises(ValueError):
            self.survey.verify_diagnostic({"batch": "sensitive"}, {}, {"family": "create"}, value, {})

    def test_reports_preserve_failed_row_and_emit_raw_and_aggregate_tables(self):
        case = {"id": "a", "label": "A <sample>", "group": "compute", "batch": "sensitive"}
        sample = {"repetition": 0, **self.survey.sequence_statistics(sequence())}
        good = self.survey.summarize_case(case, [sample], [], 1)
        bad = self.survey.summarize_case({**case, "id": "b"}, [], ["missing"], 1)
        report = {"schema": "txplane.quick-perf.v1", "status": "PARTIAL", "source_commit": "abc1234",
                  "cpu": 0, "repetitions": 1, "cases": [good, bad], "measurement_seconds": 1,
                  "created_at": "2026-09-23", "memory_backend": "software-guest-memory"}
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            self.survey.write_tables(output, report, [{"case_id": "a", "phase": "cold", "ms": 100}], [])
            self.assertTrue((output / "transactions.csv").is_file())
            self.assertTrue((output / "summary.csv").is_file())
            self.assertTrue((output / "sequences.csv").is_file())
            import csv
            with (output / "summary.csv").open() as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(rows[1]["status"], "FAILED")
            self.assertEqual(rows[1]["warm_tps"], "")


class QuietTimingTests(unittest.TestCase):
    def test_production_rejects_output_on_either_stream(self):
        load_survey()
        from performance.quick_perf_driver import check_quiet_timing_output
        with tempfile.TemporaryDirectory() as folder:
            sample = Path(folder)
            for stream in ("stdout.log", "stderr.log"):
                for name in ("stdout.log", "stderr.log"):
                    (sample/name).write_text("")
                check_quiet_timing_output(sample)
                (sample/stream).write_text("unexpected progress\n")
                with self.assertRaises(ValueError):
                    check_quiet_timing_output(sample)
                self.assertTrue((sample/stream).stat().st_size)

    def test_progress_loop_is_not_a_timing_cli_option(self):
        from contextlib import redirect_stderr
        from io import StringIO
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
            load_survey().main(["--interpreter-loop", "reference-with-step", "--list"])
        self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
