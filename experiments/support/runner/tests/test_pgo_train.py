"""The PGO training list must cover actual inputs. Failure to do so will result in no completion records being published."""
import hashlib
from pathlib import Path
import tempfile
import unittest

from pgo_train import check_manifest, train


class PgoManifestTests(unittest.TestCase):
    def test_identity_missing_duplicate_tamper_and_escape(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            build = repo / "build"
            build.mkdir()
            artifact = build / "reference"
            artifact.write_bytes(b"immutable")
            digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
            manifest = build / "hashes"
            row = f"{digest}  build/reference\n"
            manifest.write_text(row)
            self.assertEqual(check_manifest(build, repo, manifest, {artifact}), {artifact: digest})
            with self.assertRaisesRegex(ValueError, "does not cover all required inputs"):
                check_manifest(build, repo, manifest, {artifact, build / "missing"})
            manifest.write_text(row * 2)
            with self.assertRaisesRegex(ValueError, "duplicate path"):
                check_manifest(build, repo, manifest, {artifact})
            manifest.write_text(row)
            artifact.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "hash"):
                check_manifest(build, repo, manifest, {artifact})
            outside = repo / "outside"
            outside.write_bytes(b"immutable")
            manifest.write_text(f"{digest}  outside\n")
            with self.assertRaisesRegex(ValueError, "outside the build directory"):
                check_manifest(build, repo, manifest, set())

    def test_empty_manifest_cannot_authorize_training(self):
        with tempfile.TemporaryDirectory() as directory:
            build = Path(directory)
            (build / "inputs.sha256").write_text("")
            output = build / "output"
            with self.assertRaisesRegex(ValueError, "does not cover all required inputs"):
                train(build, build, output)
            self.assertFalse(output.exists())

    def test_timeout_must_be_positive_integer(self):
        with tempfile.TemporaryDirectory() as directory:
            build = Path(directory)
            for timeout in (0, -1, True, 0.5):
                with self.subTest(timeout=timeout), self.assertRaisesRegex(ValueError, "timeout"):
                    train(build, build, build / "output", timeout=timeout)


if __name__ == "__main__":
    unittest.main()
