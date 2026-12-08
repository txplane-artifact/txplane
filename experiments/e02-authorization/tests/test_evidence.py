"""Synthetic harness tests only: these are not E02 attack or execution evidence."""
import copy
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))
import build
import pipeline
from contract import CONTRACT, matrix
from oracle import EvidenceError, digest


class SealTests(unittest.TestCase):
    def setUp(self):
        root = BASE.parent / "results/E02/harness-selftests"
        root.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix="seal-", dir=root)
        self.addCleanup(self.temp.cleanup)
        self.batch = Path(self.temp.name)
        for name in ("raw", "records", "source", "tmp"):
            (self.batch / name).mkdir()
        self.case = matrix()[0]
        self.case["pair"] = None
        self.task = dict(case=self.case, condition="fresh")
        self.key = pipeline.name(self.case, "fresh")
        self.spec = dict(cases=[self.case], conditions=["fresh"], complete_matrix=True)
        self.write("source.json", dict(files={}, dirty=False))
        self.write("artifacts.json", dict(suite=7))
        self.write("contract.json", self.spec)
        self.write("batch.json", dict(contract=CONTRACT, profile="quick", selection=None, frozen={
            name: build.sha(self.batch / name) for name in ("source.json", "contract.json")}))
        self.proof = dict(kernel_sha256="kernel", bpa_sha256="guest")
        self.deployment = "deployment-bind-4096.json"
        self.write("raw/" + self.deployment, self.proof)
        (self.batch / "raw/worker.log").write_text("synthetic harness log\n")
        self.raw = dict(batch=self.batch.name, case=self.case, condition="fresh",
                        diagnostics_log="worker.log", contract=CONTRACT,
                        deployment_sha256=digest(self.proof))
        self.write("raw/" + self.key + ".json", self.raw)
        self.verdict = dict(status="pass", errors=[], metrics={}, canonical=dict(gas=10, fee=None))
        for target, value in (
            ("verify_source", {}), ("verify_artifacts", (self.batch, {})),
            ("verify_artifact_binding", (self.batch, dict(files={"kernel.elf": "kernel", "workload.bpa": "guest"}))),
            ("manifest", self.spec), ("audit", dict(no_layout_permission_branch_in_audited_scope=True)),
            ("validate_protocol", None),
            ("evaluate", self.verdict),
        ):
            mock = patch.object(pipeline, target, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def write(self, name, value):
        # This fixture deliberately corrupts files only in its own temporary
        # tree. Production dump() is exclusive and cannot overwrite records.
        (self.batch / name).write_text(json.dumps(value))

    def seal(self):
        pipeline.seal_record(self.batch, self.task)

    def test_valid_seal_and_offline_verdict(self):
        self.seal()
        self.assertEqual(pipeline.verify(self.batch, offline=True), 0)

    def test_wrong_deployed_artifact_fails_before_seal(self):
        self.write("raw/" + self.deployment, dict(self.proof, bpa_sha256="wrong"))
        with self.assertRaisesRegex(EvidenceError, "wrong deployed"):
            self.seal()

    def test_cross_batch_raw_rejected(self):
        self.write("raw/" + self.key + ".json", dict(self.raw, batch="foreign"))
        with self.assertRaisesRegex(EvidenceError, "cross-batch"):
            self.seal()

    def test_raw_source_artifact_log_and_deployment_tampering(self):
        self.seal()
        for name in ("source.json", "artifacts.json", "raw/" + self.key + ".json",
                     "raw/" + self.deployment, "raw/worker.log"):
            path = self.batch / name
            original = path.read_bytes()
            with self.subTest(name=name):
                path.write_bytes(original + b" ")
                with self.assertRaises(EvidenceError):
                    pipeline.load_record(self.batch, self.task, recheck=True)
                path.write_bytes(original)

    def test_stored_pass_is_not_trusted(self):
        self.seal()
        path = self.batch / "records" / (self.key + ".json")
        value = build.read(path)
        value["oracle"]["canonical"]["gas"] = 0
        path.write_text(json.dumps(value))
        with self.assertRaisesRegex(EvidenceError, "verdict changed"):
            pipeline.load_record(self.batch, self.task, recheck=True)
        with patch.object(pipeline.subprocess, "Popen") as run:
            with self.assertRaisesRegex(EvidenceError, "verdict changed"):
                pipeline.execute(self.batch, 1, resume=True)
            run.assert_not_called()

    def test_case_substitution_duplicate_and_missing_sample(self):
        self.seal()
        changed = copy.deepcopy(self.task)
        changed["case"]["limit"] = 1
        with self.assertRaisesRegex(EvidenceError, "case declaration"):
            pipeline.load_record(self.batch, changed)
        duplicate = self.batch / "records/duplicate.json"
        duplicate.write_text((self.batch / "records" / (self.key + ".json")).read_text())
        with self.assertRaisesRegex(EvidenceError, "missing/extra records"):
            pipeline.verify(self.batch)
        duplicate.unlink()
        (self.batch / "records" / (self.key + ".json")).unlink()
        with self.assertRaisesRegex(EvidenceError, "missing/extra records"):
            pipeline.verify(self.batch)

    def test_completed_semantic_failure_is_never_rerun(self):
        self.verdict["status"] = "counterexample"
        self.verdict["errors"] = ["real semantic mismatch"]
        self.seal()
        with patch.object(pipeline.subprocess, "Popen") as run:
            pipeline.execute(self.batch, 4, resume=True)
            run.assert_not_called()
        self.assertEqual(pipeline.verify(self.batch), 1)

    def test_complete_unsealed_raw_is_judged_without_running_again(self):
        with patch.object(pipeline.subprocess, "Popen") as run:
            pipeline.execute(self.batch, 1, resume=True)
            run.assert_not_called()
        self.assertTrue((self.batch / "records" / (self.key + ".json")).exists())
        with self.assertRaises(EvidenceError):
            pipeline.execute(self.batch, 1, resume=False)

    def test_duplicate_zero_and_missing_raw_inventory(self):
        for spec in (dict(cases=[], conditions=["fresh"]),
                     dict(cases=[self.case, self.case], conditions=["fresh"])):
            with self.assertRaisesRegex(EvidenceError, "zero/duplicate"):
                pipeline.expected_tasks(spec)
        self.seal()
        (self.batch / "raw" / (self.key + ".json")).unlink()
        with self.assertRaisesRegex(EvidenceError, "raw samples"):
            pipeline.verify(self.batch)

    def test_worker_crash_is_infrastructure_not_counterexample(self):
        # Real child process death, synthetic harness task; no VM claim.
        (self.batch / "raw" / (self.key + ".json")).unlink()
        driver = self.batch / "driver"
        driver.write_text("#!/bin/sh\nkill -KILL $$\n")
        driver.chmod(0o700)
        with self.assertRaisesRegex(EvidenceError, "worker failed"):
            pipeline.execute(self.batch, 1, resume=False)
        self.assertFalse(list((self.batch / "records").iterdir()))

    def test_notification_without_raw_or_failure_exit_is_infra(self):
        (self.batch / "raw" / (self.key + ".json")).unlink()
        driver = self.batch / "driver"
        driver.write_text("#!/bin/sh\nprintf '%s\\n' '" + json.dumps(dict(id=self.key, exit_code=9)) + "'\n")
        driver.chmod(0o700)
        with self.assertRaises(EvidenceError):
            pipeline.execute(self.batch, 1, resume=False)
        failures = [build.read(p) for p in self.batch.glob("failure-*.json")]
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["exit_code"], 2)


class SourceLockTests(unittest.TestCase):
    def test_unexpected_oracle_exception_uses_infrastructure_exit(self):
        root=BASE.parent/"results/E02/harness-selftests"
        root.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="exception-",dir=root) as tmp:
            # Synthetic CLI fault only. No raw transaction result is produced.
            script=("import sys,runpy\n"
                    f"sys.path.insert(0,{str(BASE)!r})\n"
                    "import build\n"
                    "def broken(_): raise TypeError('injected decoder exception')\n"
                    "build.verify_source=broken\n"
                    f"runpy.run_path({str(BASE/'pipeline.py')!r},run_name='__main__')\n")
            result=subprocess.run([sys.executable,"-B","-c",script,"--internal",tmp,"--action","verify"],
                                  capture_output=True,text=True)
            self.assertEqual(result.returncode,2,result.stderr)
            reports=[build.read(p) for p in Path(tmp).glob("failure-*.json")]
            self.assertEqual(reports[0]["exception"],"TypeError")
            self.assertIn("Traceback",result.stderr)

    def test_atomic_publish_never_replaces_prior_record(self):
        root = BASE.parent / "results/E02/harness-selftests"
        root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="atomic-", dir=root) as tmp:
            path=Path(tmp)/"raw.json"
            build.dump(path, dict(value="first"))
            with self.assertRaises(FileExistsError):
                build.dump(path, dict(value="replacement"))
            self.assertEqual(build.read(path), dict(value="first"))

    def test_changed_or_extra_snapshot_source_fails(self):
        root = BASE.parent / "results/E02/harness-selftests"
        root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="source-", dir=root) as tmp:
            batch = Path(tmp)
            source = batch / "source"
            source.mkdir()
            subprocess.run(["git", "init", "-q", str(source)], check=True)
            file = source / "oracle.py"
            file.write_text("original")
            build.dump(batch / "source.json", dict(files={"oracle.py": build.sha(file)}))
            build.verify_source(batch)
            file.write_text("tampered")
            with self.assertRaisesRegex(ValueError, "source changed"):
                build.verify_source(batch)
            file.write_text("original")
            (source / "shadow.py").write_text("new executable input")
            with self.assertRaisesRegex(ValueError, "inventory changed"):
                build.verify_source(batch)


if __name__ == "__main__":
    unittest.main()
