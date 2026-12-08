"""The PGO candidate builds fixes the source code/toolschain/profile relationships, and retains evidence of failures."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "vm/scripts"))
sys.path.insert(0, str(ROOT / "scripts"))

from pgo_build import build_candidate, source_manifest, validate


class PgoBuildTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.repo = Path(self.directory.name).resolve()
        self.build = self.repo / "build"
        self.merged = self.repo / "merged"
        self.output = self.repo / "output with spaces"
        self.build.mkdir()
        self.merged.mkdir()
        (self.build / "source_manifest").write_bytes(b"source")
        (self.build / "toolchain").write_bytes(b"host: test-host\ncargo test\n")
        (self.build / "target-triple").write_text("test-host\n")
        records = {}
        for name in ("reference", "instrumented"):
            path = self.build / name
            path.write_bytes(name.encode())
            records[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        (self.build / "binaries.sha256").write_text(
            "".join(f"{digest}  {path}\n" for path, digest in records.items()))
        (self.merged / "training-identity.json").write_text(json.dumps({"binaries": records}))
        (self.merged / "merged.profdata").write_bytes(b"profile")
        self.digest = hashlib.sha256(b"profile").hexdigest()
        (self.merged / "summary.json").write_text(json.dumps({"profile_count": 4,
            "profile_sha256": self.digest, "adoption_eligible": False, "timing_valid": False}))
        self.addCleanup(patch.stopall)
        patch("pgo_build.source_manifest", return_value=b"source").start()
        patch("pgo_build.subprocess.check_output", side_effect=lambda command, **kwargs:
              b"host: test-host\n" if command[0] == "rustc" else b"cargo test\n").start()
        patch.dict(os.environ, {}, clear=True).start()

    def test_rejects_changed_source_toolchain_profile_and_training_identity(self):
        self.assertEqual(validate(self.repo, self.build, self.merged), ("test-host", self.digest))
        for path, replacement in ((self.build / "source_manifest", b"new source"),
                                  (self.build / "toolchain", b"new compiler"),
                                  (self.merged / "merged.profdata", b"new profile"),
                                  (self.merged / "training-identity.json", b'{}')):
            original = path.read_bytes()
            path.write_bytes(replacement)
            with self.subTest(path=path.name), self.assertRaises(ValueError):
                validate(self.repo, self.build, self.merged)
            path.write_bytes(original)

    def test_success_uses_explicit_flags_and_does_not_adopt(self):
        def run(command, **kwargs):
            flags = kwargs["env"]["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")
            self.assertEqual(flags[1], f"profile-use={self.output / 'profile.profdata'}")
            binary = self.output / "target/test-host/release/txplane-ledger-loadgen"
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b"candidate")
            return subprocess.CompletedProcess(command, 0)
        with patch("pgo_build.subprocess.run", side_effect=run):
            build_candidate(self.repo, self.build, self.merged, self.output)
        summary = json.loads((self.output / "summary.json").read_text())
        self.assertFalse(summary["adoption_eligible"])
        self.assertEqual((self.output / "candidate").read_bytes(), b"candidate")

    def test_current_native_build_records_scoped_pgo_flags(self):
        from configuration_fixture import seed
        from build_tools.native_build_policy import HOST_TARGET, HOST_RUSTFLAGS, FLAGS
        seed(self.repo)
        self.output=self.repo/'native-output'
        def run(command, **kwargs):
            environment=kwargs['env']
            self.assertNotIn('CARGO_ENCODED_RUSTFLAGS',environment)
            self.assertNotIn('RUSTFLAGS',environment)
            effective=environment[HOST_RUSTFLAGS]
            self.assertIn(f'profile-use={self.output / "profile.profdata"}',effective)
            self.assertIn('llvm-args=-pgo-warn-missing-function',effective)
            for flag in FLAGS:self.assertIn(flag,effective)
            binary=self.output/'target'/HOST_TARGET/'release/txplane-ledger-loadgen'
            binary.parent.mkdir(parents=True);binary.write_bytes(b'candidate')
            return subprocess.CompletedProcess(command,0)
        with patch('pgo_build.validate',return_value=(HOST_TARGET,self.digest)), \
             patch('build_tools.native_build_policy.supported_host',return_value=True), \
             patch('pgo_build.subprocess.run',side_effect=run):
            build_candidate(self.repo,self.build,self.merged,self.output)
        record=json.loads((self.output/'command.json').read_text())
        self.assertIsNone(record['CARGO_ENCODED_RUSTFLAGS'])
        self.assertIn(HOST_RUSTFLAGS,record['effective_rustflags_environment'])

    def test_failure_and_timeout_keep_logs_without_summary(self):
        for mode in ("failed", "timeout"):
            def run(command, **kwargs):
                if mode == "timeout":
                    raise subprocess.TimeoutExpired(command, 1)
                return subprocess.CompletedProcess(command, 1)
            output = self.repo / mode
            with patch("pgo_build.subprocess.run", side_effect=run), self.assertRaises(ValueError):
                build_candidate(self.repo, self.build, self.merged, output)
            self.assertTrue((output / "outcome.json").exists())
            self.assertFalse((output / "summary.json").exists())

    def test_build_override_rejected_before_output(self):
        with patch.dict(os.environ, {"RUSTFLAGS": "-C target-cpu=native"}):
            with self.assertRaisesRegex(ValueError, "build override variables"):
                build_candidate(self.repo, self.build, self.merged, self.output)
        self.assertFalse(self.output.exists())


class SourceManifestTests(unittest.TestCase):
    def test_manifest_includes_new_source_and_matches_sha256sum_order(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            (repo / "one.rs").write_bytes(b"one")
            (repo / "two.py").write_bytes(b"two")
            (repo / "ignored.md").write_bytes(b"ignored")
            with patch("pgo_build.subprocess.check_output",
                       return_value=b"one.rs\0two.py\0ignored.md\0"):
                value = source_manifest(repo)
            expected = sorted(f"{hashlib.sha256(data).hexdigest()}  {name}\n".encode()
                              for name, data in (("one.rs", b"one"), ("two.py", b"two")))
            self.assertEqual(value, b"".join(expected))


if __name__ == "__main__":
    unittest.main()
