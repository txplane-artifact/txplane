"""A synthetic counterexample determined by independent measurements, without using a collector to generate the expected result."""
import csv
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1]))
import loop_measure_oracle as oracle
from loop_pair_oracle import RESOURCE_FIELDS, SEMANTIC_FIELDS


class LoopMeasureOracleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.sample = self.root / "sample"
        self.diagnostic = self.root / "diagnostic"
        self.artifacts = self.root / "artifacts"
        self.sample.mkdir()
        self.diagnostic.mkdir()
        self.contract = self.root / "workload.json"
        self.contract.write_text(json.dumps({"schema_version": 1, "guest": "fib", "count": 1,
            "redeploy_every": 0, "limit": 100, "imports": 1, "object_bytes": 256,
            "transactions": [{"kind": "deploy", "status": "committed"}, {"kind": "invoke", "status": "committed"}]}))
        digest = hashlib.sha256(self.contract.read_bytes()).hexdigest()
        self.log = "kcalls=2 cross_domain_calls=0\nTXPLANE_LOADGEN_RESULT status=PASS backend=TxPlaneRv32 configured_backend_count=1 fallback_count=0 source=single_backend_router transactions=2 committed=2\n"
        resource_rows = [[str(i), kind, str(i), "200", "committed", "50", "3", "3", "1", "12", "10"]
                         for i, kind in ((1, "deploy"), (2, "invoke"))]
        for variant in ("reference", "candidate"):
            self.csv(self.diagnostic / f"{variant}-resources.csv", RESOURCE_FIELDS, resource_rows)
            self.csv(self.diagnostic / f"{variant}-semantic.csv", SEMANTIC_FIELDS,
                     [[str(i), kind, str(i), "200", "a" * 64] for i, kind in ((1, "deploy"), (2, "invoke"))])
            (self.diagnostic / f"{variant}.exit").write_text("0\n")
            (self.diagnostic / f"{variant}.log").write_text("diagnostic_semantics=true timing_valid=false\n" + self.log)
        self.write(self.diagnostic / "result.json", {"case_id": "E08-LOOP-PAIR", "terminal_status": "recorded",
                   "timing_valid": False, "artifacts": {}, "workload_sha256": digest})
        attempts = []
        for phase, count in (("warmup", 5), ("measure", 7)):
            for pair in range(count):
                variants = ["reference", "candidate"]
                if pair % 2: variants.reverse()
                for variant in variants:
                    name = f"{phase}-{pair:02d}-{variant}"
                    command = [str(self.artifacts / variant), "--guest", "fib", "--quiet", "--count", "1",
                               "--redeploy-every", "0", "--limit", "100", "--imports", "1", "--object-bytes", "256",
                               "--samples", str(self.sample / f"{name}-resources.csv")]
                    row = {"phase": phase, "pair": pair, "variant": variant, "name": name, "command": command,
                           "returncode": 0, "outcome": "finished", "process_elapsed_ns": 1000 if variant == "reference" else 900}
                    attempts.append(row)
                    self.write(self.sample / f"{name}.json", row)
                    self.csv(self.sample / f"{name}-resources.csv", RESOURCE_FIELDS, resource_rows)
                    (self.sample / f"{name}.log").write_text(self.log)
        self.result = {"schema_version": 1, "terminal_status": "recorded", "cpu": 0,
            "window": "supervised-process-wall-clock-including-output", "warmup_per_variant": 5, "pairs": 7,
            "order": "alternating-R-O-O-R", "initialization": "fresh-process-each-attempt", "semantic_probe": False,
            "vm_execution_time_available": False, "pmu": "not-collected", "science_pass": False,
            "workload_sha256": digest, "artifacts": {}, "attempts": attempts}
        self.save()
        mock = patch.object(oracle, "verify_frozen", return_value={})
        mock.start()
        self.addCleanup(mock.stop)

    def csv(self, path, fields, rows):
        with path.open("w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(fields)
            writer.writerows(rows)

    def write(self, path, value):
        path.write_text(json.dumps(value))

    def save(self):
        self.write(self.sample / "measurements.json", self.result)

    def verify(self):
        return oracle.verify_measurements(self.sample, self.artifacts, self.contract, self.diagnostic)

    def test_statistics_keep_seven_pairs_without_adoption_claim(self):
        result = self.verify()
        self.assertFalse(result["adoption_eligible"])
        self.assertFalse(result["science_pass"])
        self.assertEqual(result["process_wall_ns"]["paired_change_percent"],
                         {"samples": [-10.0] * 7, "median": -10.0, "mad": 0.0})
        self.assertEqual(oracle.stats([1, 2, 3, 4, 5, 6, 100]),
                         {"samples": [1, 2, 3, 4, 5, 6, 100], "median": 4, "mad": 2})

    def enable_vm_windows(self):
        for root in (self.diagnostic, self.sample):
            for path in root.glob("*-resources.csv"):
                self.csv(path.with_suffix(".vm.csv"), oracle.VM_FIELDS,
                         [["1", "1", "0", ""], ["2", "2", "1", "25"]])
        self.result["vm_execution_time_available"] = True
        self.save()

    def test_security_commands_bind_frozen_module_and_hook(self):
        contract = json.loads(self.contract.read_text())
        contract["security_hook"] = "call-enter"
        self.write(self.contract, contract)
        digest = hashlib.sha256(self.contract.read_bytes()).hexdigest()
        identity = {"security_txar": {}}
        evidence = json.loads((self.diagnostic / "result.json").read_text())
        evidence.update(artifacts=identity, workload_sha256=digest)
        self.write(self.diagnostic / "result.json", evidence)
        self.result.update(artifacts=identity, workload_sha256=digest)
        for attempt in self.result["attempts"]:
            attempt["command"].extend(["--security-txar", str(self.artifacts / "security_txar"),
                                       "--security-hook", "call-enter"])
            self.write(self.sample / f"{attempt['name']}.json", attempt)
        self.save()
        with patch.object(oracle, "verify_frozen", return_value=identity):
            self.verify()
            attempt = self.result["attempts"][0]
            attempt["command"][-1] = "tx-effect-check"
            self.write(self.sample / f"{attempt['name']}.json", attempt)
            self.save()
            with self.assertRaises(ValueError): self.verify()

    def test_vm_windows_are_independently_paired(self):
        self.enable_vm_windows()
        result = self.verify()
        self.assertTrue(result["vm_execution_time_available"])
        self.assertEqual(result["sum_vm_execution_ns"]["reference"]["samples"], [25] * 7)
        self.assertFalse(result["adoption_eligible"])

    def test_vm_windows_reject_missing_wrong_identity_and_boundaries(self):
        self.enable_vm_windows()
        for name in ("warmup-00-reference-resources.vm.csv", "measure-06-candidate-resources.vm.csv"):
            path = self.sample / name
            original = path.read_text()
            path.unlink()
            with self.assertRaises(ValueError): self.verify()
            for old, new in (("2,2,1,25", "2,3,1,25"), ("2,2,1,25", "2,2,0,"),
                             ("1,1,0,", "1,1,0,0"), ("2,2,1,25", "2,2,1,51"),
                             ("2,2,1,25", "2,2,1,0"), ("2,2,1,25", "2,2,1,-1"),
                             ("2,2,1,25", "2,2,2,25")):
                path.write_text(original.replace(old, new))
                with self.assertRaises(ValueError): self.verify()
            path.write_text(original)
        (self.diagnostic / "candidate-resources.vm.csv").unlink()
        with self.assertRaises(ValueError): self.verify()

    def test_vm_window_claim_cannot_replace_missing_evidence(self):
        self.result["vm_execution_time_available"] = True
        self.save()
        with self.assertRaises(ValueError): self.verify()
        self.enable_vm_windows()
        self.result["vm_execution_time_available"] = False
        self.save()
        with self.assertRaises(ValueError): self.verify()

    def test_missing_and_reordered_attempts_fail(self):
        valid = self.result["attempts"][:]
        for invalid in (valid[:-1], valid[1:] + valid[:1]):
            self.result["attempts"] = invalid
            self.save()
            with self.assertRaises(ValueError): self.verify()

    def test_changed_probe_exit_timing_and_cpu_fail(self):
        attempt = self.result["attempts"][10]
        original = dict(attempt)
        for field, value in (("command", attempt["command"] + ["--semantic-samples", "hidden.csv"]),
                             ("returncode", 1), ("process_elapsed_ns", True), ("outcome", "timeout")):
            attempt.clear()
            attempt.update(original)
            attempt[field] = value
            self.write(self.sample / f"{attempt['name']}.json", attempt)
            self.save()
            with self.assertRaises(ValueError): self.verify()
        self.result["cpu"] = True
        self.save()
        with self.assertRaises(ValueError): self.verify()

    def test_changed_diagnostic_identity_fails(self):
        path = self.diagnostic / "result.json"
        value = json.loads(path.read_text())
        value["workload_sha256"] = "0" * 64
        self.write(path, value)
        with self.assertRaises(ValueError): self.verify()

    def test_resource_and_backend_mismatch_fail_even_in_warmup(self):
        path = self.sample / "warmup-00-reference-resources.csv"
        original = path.read_text()
        path.write_text(original.replace(",3,3,", ",4,3,"))
        with self.assertRaises(ValueError): self.verify()
        path.write_text(original)
        (self.sample / "warmup-00-reference.log").write_text(self.log.replace("fallback_count=0", "fallback_count=1"))
        with self.assertRaises(ValueError): self.verify()

    def test_bulk_mechanism_must_match_diagnostic_in_every_attempt(self):
        evidence = ("object_bulk_checked=1 objects_per_call=2 bytes=8192 rounds=4\n"
                    "  object bulk objects=2 bytes=8192 rounds=4 checksum=705265093\n")
        for path in self.diagnostic.glob("*.log"):
            path.write_text(path.read_text() + evidence)
        for path in self.sample.glob("*.log"):
            path.write_text(path.read_text() + evidence)
        self.verify()
        for phase in ("warmup-00-reference", "measure-06-candidate"):
            path = self.sample / f"{phase}.log"
            valid = path.read_text()
            for old, new in ((evidence, ""), ("checksum=705265093", "checksum=0"),
                             ("checked=1", "checked=0")):
                with self.subTest(phase=phase, old=old):
                    path.write_text(valid.replace(old, new))
                    with self.assertRaises(ValueError): self.verify()
            path.write_text(valid)


if __name__ == "__main__":
    unittest.main()
