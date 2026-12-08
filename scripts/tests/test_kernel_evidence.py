"""Synthetic tests for the kernel artifact evidence interface."""

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import script_test_paths

TOOL = (script_test_paths.SCRIPTS / "acceptance/kernel-evidence.py")
spec = importlib.util.spec_from_file_location("kernel_evidence", TOOL)
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


class KernelEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="txplane-kernel-evidence-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.manifest_path = self.root / "artifact-manifest.json"
        self.plan_path = self.root / "load-plan.json"
        release = script_test_paths.ROOT / "common/txplane_abi/releases/stable-v1"
        self.manifest = {
            "schema": 1, "run_id": "test-run", "source": {
                "commit": "a" * 40, "dirty": False, "strict": True, "status": "PASS"},
            "build": {"kernel": "PASS"}, "abi": {"suite_id": 7, "release_status": "PASS",
                "lock": self.artifact("lock.toml", (release / "abi-lock.toml").read_bytes()),
                "wire_manifest": self.artifact("wire.txt", (release / "wire-manifest.txt").read_bytes())},
            "fallback": {"build_count": 0, "runtime_count": None},
            "kernel_toolchain": self.artifact("toolchain.txt", b"fixture toolchain"),
            "kernel_build_log": self.artifact("build.log", b"synthetic build log"),
            "kernel_release_implementation": self.artifact("release.txt", b"synthetic implementation"),
            "kernels": [],
        }
        for role in ("v1", "v2"):
            elf = bytearray(52)
            elf[:7] = b"\x7fELF\x01\x01\x01"
            elf[18:20] = (243).to_bytes(2, "little")
            elf.extend(role.encode())
            self.manifest["kernels"].append(dict(
                self.artifact(role + ".elf", elf), role=role,
                target="riscv32im-unknown-none-elf", profile="release-lto", features="security-evidence" if role == "v1" else "kernel-release-v2,security-evidence",
                build_command=self.artifact(role + ".command", b"fixture make command")))
        self.plan = {"schema": "txplane.kernel-load-plan.v1", "run_id": "test-run",
                     "loads": [dict(load_id=role, case_id="upgrade", kernel_role=role,
                                    transaction_sha256=evidence.digest(role.encode()))
                               for role in ("v1", "v2")]}
        self.save()

    def artifact(self, name, data):
        (self.root / name).write_bytes(data)
        return {"path": name, "sha256": evidence.digest(data), "size": len(data)}

    def save(self):
        self.manifest_path.write_text(json.dumps(self.manifest))
        self.plan_path.write_text(json.dumps(self.plan))

    def prepare(self, strict=False):
        return evidence.prepare(self.manifest_path, self.plan_path, strict)

    def report(self, expected):
        return {
            "schema": "txplane.kernel-consumption.v1", "run_id": expected["run_id"],
            "source_commit": expected["source"]["commit"],
            "build_manifest_sha256": expected["build_manifest_sha256"],
            "load_plan_sha256": expected["load_plan_sha256"],
            "producer": "vm.kernel-loader", "measurement": "consumed-buffer", "test_only": True,
            "loads": [dict(
                {key: row[key] for key in ("load_id", "case_id", "kernel_role", "transaction_sha256")},
                phase="elf-parse", fallback_count=0, kernel_sha256=row["expected_kernel"]["sha256"],
                kernel_size=row["expected_kernel"]["size"])
                for row in expected["loads"]],
        }

    def test_prepare_is_deterministic_and_does_not_assert_consumption(self):
        first = self.prepare(True)
        self.assertEqual(first, self.prepare(True))
        self.assertEqual(first["consumption_evidence"], "MISSING")
        self.assertNotEqual(first["loads"][0]["expected_kernel"]["sha256"],
                            first["loads"][1]["expected_kernel"]["sha256"])

    def test_correlated_pair_matches_only_as_test_report(self):
        expected = self.prepare()
        report = self.report(expected)
        with self.assertRaisesRegex(evidence.EvidenceError, "test-only"):
            evidence.verify(expected, report)
        result = evidence.verify(expected, report, allow_test_report=True)
        self.assertEqual(result["status"], "TEST_REPORT_MATCH")
        self.assertEqual(result["acceptance"], "NOT_EVALUATED")

    def test_report_rejections(self):
        expected = self.prepare()
        original = self.report(expected)
        for field, value, message in [
            ("run_id", "stale", "run_id mismatch"),
            ("source_commit", "b" * 40, "source commit mismatch"),
            ("build_manifest_sha256", "f" * 64, "build_manifest_sha256 mismatch"),
            ("load_plan_sha256", "f" * 64, "load_plan_sha256 mismatch"),
            ("producer", "observer", "VM kernel loader"),
            ("measurement", "path-read", "not consumption evidence"),
            ("loads", [], "EVIDENCE_MISSING"),
            ("loads", original["loads"] * 2, "duplicate/unplanned"),
        ]:
            with self.subTest(field=field, value=value):
                report = deepcopy(original)
                report[field] = value
                with self.assertRaisesRegex(evidence.EvidenceError, message):
                    evidence.verify(expected, report, allow_test_report=True)
        for field, value, message in [
            ("load_id", "unexpected", "unplanned"),
            ("case_id", "other", "case_id mismatch"),
            ("kernel_role", "v2", "kernel_role mismatch"),
            ("kernel_sha256", original["loads"][1]["kernel_sha256"], "digest mismatch"),
            ("kernel_size", 999, "size mismatch"),
            ("transaction_sha256", "0" * 64, "transaction_sha256 mismatch"),
            ("phase", "path-read-before-parse", "consumer boundary"),
            ("fallback_count", 1, "fallback"),
            ("fallback_count", False, "fallback"),
        ]:
            with self.subTest(field=field):
                report = deepcopy(original)
                report["loads"][0][field] = value
                with self.assertRaisesRegex(evidence.EvidenceError, message):
                    evidence.verify(expected, report, allow_test_report=True)

    def test_wrong_same_size_or_missing_kernel_rejected(self):
        path = self.root / "v1.elf"
        path.write_bytes((self.root / "v2.elf").read_bytes())
        with self.assertRaisesRegex(evidence.EvidenceError, "digest mismatch"):
            self.prepare()
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.prepare()

    def test_manifest_integrity_source_and_fallback(self):
        original = deepcopy(self.manifest)
        mutations = [
            ("kernel_build_log", "sha256", "0" * 64, "digest mismatch"),
            ("build", "kernel", "FAIL", "not PASS"),
            ("fallback", "build_count", 1, "fallback"),
            ("fallback", "runtime_count", 1, "fallback"),
            ("source", "dirty", True, "cannot be dirty"),
        ]
        for parent, field, value, message in mutations:
            with self.subTest(parent=parent, field=field):
                self.manifest = deepcopy(original)
                self.manifest[parent][field] = value
                self.save()
                with self.assertRaisesRegex(evidence.EvidenceError, message):
                    self.prepare()
        self.manifest = original
        self.manifest["source"].update(strict=False, dirty=True, status="DIRTY_RECORDED")
        self.save()
        self.prepare()
        with self.assertRaisesRegex(evidence.EvidenceError, "strict-source"):
            self.prepare(True)

    def test_requires_current_suite_across_build_manifest_lock_and_wire(self):
        for invalid in (4, 7.0, "7", None):
            with self.subTest(manifest_suite=invalid):
                self.manifest["abi"]["suite_id"] = invalid
                self.save()
                with self.assertRaisesRegex(evidence.EvidenceError, "Stable V1 requires suite_id 7"):
                    self.prepare()
        self.manifest["abi"]["suite_id"] = 7
        for key, data, message in [
            ("lock", b"suite_id = 4", "ABI lock suite_id mismatch"),
            ("lock", b"suite_id = 7\n", "ABI lock differs from this Stable release"),
            ("wire_manifest", b"suite.id=4", "wire manifest suite.id mismatch"),
            ("wire_manifest", b"suite.id=7\nsuite.id=4", "wire manifest suite.id mismatch"),
            ("wire_manifest", b"suite.id=7\n", "wire manifest differs from this Stable release"),
        ]:
            with self.subTest(attachment=key, data=data):
                original = self.manifest["abi"][key]
                self.manifest["abi"][key] = self.artifact("other", data)
                self.save()
                with self.assertRaisesRegex(evidence.EvidenceError, message):
                    self.prepare()
                self.manifest["abi"][key] = original

    def test_plan_rejections(self):
        original = deepcopy(self.plan)
        for field, value, message in [
            ("loads", [], "empty load plan"),
            ("loads", original["loads"] * 2, "duplicate load_id"),
            ("run_id", "old-run", "run_id mismatch"),
        ]:
            self.plan = dict(original, **{field: value})
            self.save()
            with self.subTest(field=field), self.assertRaisesRegex(evidence.EvidenceError, message):
                self.prepare()
        self.plan = deepcopy(original)
        self.plan["loads"][0]["kernel_role"] = "unknown"
        self.save()
        with self.assertRaisesRegex(evidence.EvidenceError, "unknown"):
            self.prepare()

    def test_duplicate_json_keys_fail_closed(self):
        self.plan_path.write_text('{"schema": 1, "schema": 2}')
        with self.assertRaisesRegex(evidence.EvidenceError, "duplicate JSON key"):
            self.prepare()

    def test_missing_report_cli_replaces_stale_success(self):
        output = self.root / "result.json"
        output.write_text('{"status":"REPORT_MATCH"}')
        result = subprocess.run([sys.executable, "-B", str(TOOL), "verify",
                                 "--build-manifest", str(self.manifest_path),
                                 "--load-plan", str(self.plan_path), "--consumption", str(self.root / "absent.json"),
                                 "--output", str(output)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(output.read_text())["status"], "EVIDENCE_MISSING")

    def test_cli_cannot_overwrite_direct_or_referenced_inputs(self):
        self.manifest["kernel_toolchain"] = self.artifact("toolchain.json", b'{"fixture":true}')
        self.save()
        for output in [self.manifest_path, self.plan_path, self.root / "toolchain.json"]:
            original = output.read_bytes()
            result = subprocess.run([sys.executable, "-B", str(TOOL), "prepare",
                                     "--build-manifest", str(self.manifest_path),
                                     "--load-plan", str(self.plan_path), "--output", str(output)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("must not overwrite", result.stderr)
            self.assertEqual(output.read_bytes(), original)

    def test_inventory_tracks_missing_and_dynamic_without_claiming_test_isolation(self):
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        (self.root / "src").mkdir()
        (self.root / "src/fixture.bin").write_bytes(b"fixture")
        subprocess.run(["git", "-C", str(self.root), "add", "src/fixture.bin"], check=True)
        (self.root / "src/lib.rs").write_text('''
// include_bytes!("not-real");
/* nested /* include_bytes!("also-not-real"); */ comment */
const A: &[u8] = include_bytes!("fixture.bin");
const B: &[u8] = include_bytes!(r#"missing.bin"#,);
const C: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/kernel.elf"));
const D: &str = "include_bytes!(not_a_macro)";
''')
        result = evidence.inventory(self.root, "src")
        rows = result["fixtures"]
        self.assertEqual([row["status"] for row in rows], ["PRESENT", "MISSING", "UNRESOLVED"])
        self.assertTrue(rows[0]["tracked"])
        self.assertEqual(rows[0]["sha256"], evidence.digest(b"fixture"))
        self.assertTrue(all(row["use"] == "UNCLASSIFIED" for row in rows))


if __name__ == "__main__":
    unittest.main()
