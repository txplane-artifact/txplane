#!/usr/bin/env python3
"""Counterexamples for Suite-specific performance report admission."""

import copy
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
import json
import subprocess
import sys

spec = importlib.util.spec_from_file_location(
    "performance_oracle", Path(__file__).with_name("verify-performance-report.py"))
oracle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle)


class PerformanceReportTests(unittest.TestCase):
    def setUp(self):
        self.expected = oracle.expected_variants(list(oracle.DEFAULT_WORKLOADS))
        self.report = {
            "schema_version": 1, "abi_suite_id": 7,
            "measurement_class": "formal-candidate", "warmup": 3, "repetitions": 1,
            "hardware": {"arch": "test-fixture", "single_cpu_pinned": True, "cpus_allowed_list": "0"},
            "artifacts": {
                "kernel_sha256": "a" * 64,
                "security_modules_sha256": {name: "b" * 64 for name in oracle.REQUIRED_MODULES}},
            "samples": [],
        }
        for (case_id, variant), case in self.expected.items():
            self.report["samples"].append({
                "case_id": case_id, "variant": variant,
                "outcome": case["expected_outcome"], "repetition": 0,
                "input_sha256": hashlib.sha256(case["mode"].to_bytes(4, "little")).hexdigest(),
                "elapsed_ns": 1, "native_unit": "RiscvInstruction",
                **{key: 0 for key in ("native_instructions", "kcalls", "hcalls",
                                      "copied_bytes", "cross_domain_calls", "peak_memory_bytes")},
                **{key: "c" * 64 for key in ("profile_sha256", "bpa_sha256", "semantic_sha256")},
            })

    def test_stable_and_retired_reports(self):
        oracle.validate(self.report, self.expected, False, 7)
        for identity in (None, 1, 4, 5, 6):
            legacy = copy.deepcopy(self.report)
            legacy["abi_suite_id"] = identity
            with self.subTest(identity=identity), self.assertRaisesRegex(ValueError, "unsupported abi_suite_id"):
                oracle.validate(legacy, self.expected, False, 7)

    def test_candidate_cannot_use_legacy_module(self):
        modules = self.report["artifacts"]["security_modules_sha256"]
        modules["grant_shape_guard_suite6.txar"] = modules.pop("grant_shape_guard.txar")
        with self.assertRaisesRegex(ValueError, "digest set"):
            oracle.validate(self.report, self.expected, False, 7)

    def test_preserved_measurement_kernel_and_tampering(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            current = root / "kernel/kernel.elf"
            current.parent.mkdir()
            current.write_bytes(b"correctness kernel with security-evidence")
            measured = root / "performance-kernel.elf"
            measured.write_bytes(b"measured kernel without instrumentation")
            self.report["artifacts"]["kernel_sha256"] = oracle.file_sha256(measured)
            bpa = root / "contract-examples/txplane_t9_serial_callback/out/txplane_t9_serial_callback.bpa"
            bpa.parent.mkdir(parents=True)
            bpa.write_bytes(b"bpa")
            for row in self.report["samples"]:
                row["bpa_sha256"] = oracle.file_sha256(bpa)
            for name in oracle.REQUIRED_MODULES:
                module = bpa.parent.parent / "security-modules/out" / name
                module.parent.mkdir(parents=True, exist_ok=True)
                module.write_bytes(name.encode())
                self.report["artifacts"]["security_modules_sha256"][name] = oracle.file_sha256(module)
            with self.assertRaisesRegex(ValueError, "Kernel digest"):
                oracle.validate_current_artifacts(self.report, root)
            oracle.validate_current_artifacts(self.report, root, measured)
            report_path = root / "report.json"
            report_path.write_text(json.dumps(self.report))
            command = [sys.executable, "-B", str(Path(__file__).with_name("verify-performance-report.py")), str(report_path)]
            for options, expected, message in (
                ([], 0, "T9_PERF_ORACLE_PASS"),
                (["--current-artifacts-root", str(root), "--kernel", str(measured)], 0, "T9_PERF_ORACLE_PASS"),
                (["--current-artifacts-root", str(root)], 1, "Kernel digest"),
                (["--kernel", str(measured)], 2, "--kernel requires --current-artifacts-root"),
            ):
                with self.subTest(options=options):
                    result = subprocess.run(command + options, text=True, capture_output=True)
                    self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                    self.assertIn(message, result.stdout + result.stderr)
            measured.write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "Kernel digest"):
                oracle.validate_current_artifacts(self.report, root, measured)

    def test_separate_formal_kernel_still_checks_current_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = root / "kernel/kernel.elf"
            evidence.parent.mkdir()
            evidence.write_bytes(b"evidence")
            formal = root / "formal.elf"
            formal.write_bytes(b"formal")
            self.report["artifacts"]["kernel_sha256"] = oracle.file_sha256(formal)
            fixture = root / "contract-examples/txplane_t9_serial_callback"
            bpa = fixture / "out/txplane_t9_serial_callback.bpa"
            bpa.parent.mkdir(parents=True)
            bpa.write_bytes(b"guest")
            for sample in self.report["samples"]:
                sample["bpa_sha256"] = oracle.file_sha256(bpa)
            modules = fixture / "security-modules/out"
            modules.mkdir(parents=True)
            for name in oracle.REQUIRED_MODULES:
                module = modules / name
                module.write_bytes(name.encode())
                self.report["artifacts"]["security_modules_sha256"][name] = oracle.file_sha256(module)

            oracle.validate_current_artifacts(self.report, root, formal)
            with self.assertRaisesRegex(ValueError, "Kernel digest"):
                oracle.validate_current_artifacts(self.report, root)
            bpa.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "BPA digest"):
                oracle.validate_current_artifacts(self.report, root, formal)

    def test_wrong_suite_rejected(self):
        with self.assertRaisesRegex(ValueError, "Suite does not match"):
            oracle.validate(self.report, self.expected, False, 4)

    def test_missing_variant_rejected(self):
        self.report["samples"].pop()
        with self.assertRaisesRegex(ValueError, "sample count"):
            oracle.validate(self.report, self.expected, False, 7)

    def test_wrong_outcome_rejected(self):
        self.report["samples"][0]["outcome"] = "deny"
        with self.assertRaisesRegex(ValueError, "wrong outcome"):
            oracle.validate(self.report, self.expected, False, 7)


if __name__ == "__main__":
    unittest.main()
