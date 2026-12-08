"""PGO refuses to merge incomplete, tampered, or mixed training materials; failure means no completion record will be published."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from pgo_merge import merge, profiles
from pgo_train import CASES


class PgoMergeTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.training = self.root / "training"
        raw = self.training / "raw"
        raw.mkdir(parents=True)
        records = {}
        for name, _, _ in CASES:
            path = raw / (name + "-123-456.profraw")
            path.write_bytes(name.encode())
            records[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        (self.training / "profiles.json").write_text(json.dumps(records))
        (self.training / "identity.json").write_text("{}")
        (self.training / "summary.json").write_text(json.dumps({
            "cases": [{"workload": name} for name, _, _ in CASES],
            "heldout_executed": False, "timing_valid": False, "adoption_eligible": False}))
        self.tool = self.root / "llvm-profdata"
        self.tool.write_bytes(b"mock tool")
        self.output = self.root / "output"

    def fake_run(self, command, **kwargs):
        if command[1] == "merge":
            Path(command[3]).write_bytes(b"merged profile")
        return subprocess.CompletedProcess(command, 0)

    def test_success_freezes_inputs_and_never_adopts(self):
        with patch("pgo_merge.subprocess.run", side_effect=self.fake_run):
            merge(self.training, self.tool, self.output)
        summary = json.loads((self.output / "summary.json").read_text())
        self.assertEqual(summary["profile_count"], 4)
        self.assertFalse(summary["adoption_eligible"])
        self.assertEqual(len(list((self.output / "raw").glob("*.profraw"))), 4)
        with self.assertRaises(FileExistsError):
            merge(self.training, self.tool, self.output)

    def test_rejects_extra_and_tampered_profiles(self):
        extra = self.training / "raw/heldout.profraw"
        extra.write_bytes(b"heldout")
        with self.assertRaisesRegex(ValueError, "unregistered profiles"):
            profiles(self.training)
        extra.unlink()
        next((self.training / "raw").glob("*.profraw")).write_bytes(b"tamper")
        with self.assertRaisesRegex(ValueError, "hash"):
            profiles(self.training)

    def test_missing_completion_and_duplicate_json_rejected(self):
        (self.training / "summary.json").write_text('{}')
        with self.assertRaisesRegex(ValueError, "four training workloads"):
            profiles(self.training)
        (self.training / "summary.json").write_text('{"cases": [], "cases": []}')
        with self.assertRaisesRegex(ValueError, "duplicate fields"):
            profiles(self.training)

    def test_failure_timeout_and_tool_change_do_not_publish(self):
        for mode in ("failure", "timeout", "tool-change"):
            output = self.root / mode
            def run(command, **kwargs):
                if command[1] == "merge":
                    if mode == "timeout":
                        raise subprocess.TimeoutExpired(command, 1)
                    if mode == "failure":
                        return subprocess.CompletedProcess(command, 1)
                    self.tool.write_bytes(b"changed")
                return self.fake_run(command, **kwargs)
            with self.subTest(mode=mode), patch("pgo_merge.subprocess.run", side_effect=run):
                with self.assertRaises(ValueError):
                    merge(self.training, self.tool, output)
            self.assertFalse((output / "summary.json").exists())
            self.assertTrue((output / "merge-outcome.json").exists())


if __name__ == "__main__":
    unittest.main()
