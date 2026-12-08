"""Use synthetic byte tests to freeze the artifact, without running any fake clients or Host programs."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("loop_artifacts", Path(__file__).parents[1] / "loop_artifacts.py")
artifacts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(artifacts)


class LoopArtifactsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.manifest = self.root / "manifest.json"
        self.destination = self.root / "frozen"
        self.records = {}
        for role in artifacts.ROLES:
            body = role.encode()
            (self.root / role).write_bytes(body)
            self.records[role] = {"path": role, "sha256": hashlib.sha256(body).hexdigest()}
        self.save()

    def save(self):
        self.manifest.write_text(json.dumps({"schema_version": 1, "artifacts": self.records}))

    def freeze(self):
        return artifacts.freeze(self.root, self.manifest, self.destination)

    def test_frozen_copies_survive_source_change_and_refuse_overwrite(self):
        self.freeze()
        (self.root / "candidate").write_bytes(b"new-build")
        artifacts.verify_frozen(self.destination)
        self.assertEqual((self.destination / "candidate").read_bytes(), b"candidate")
        self.assertEqual((self.destination / "reference").stat().st_mode & 0o777, 0o500)
        with self.assertRaises((ValueError, FileExistsError)): self.freeze()

    def test_wrong_hash_never_publishes_snapshot(self):
        self.records["kernel"]["sha256"] = "0" * 64
        self.save()
        with self.assertRaises(ValueError): self.freeze()
        self.assertFalse(self.destination.exists())

    def test_optional_security_is_frozen_and_hash_checked(self):
        body = b"security-fixture"
        (self.root / "security.txar").write_bytes(body)
        self.records["security_txar"] = {
            "path": "security.txar", "sha256": hashlib.sha256(body).hexdigest()}
        self.save()
        self.freeze()
        (self.root / "security.txar").write_bytes(b"new-source")
        self.assertEqual((self.destination / "security_txar").read_bytes(), body)
        artifacts.verify_frozen(self.destination)
        target = self.destination / "security_txar"
        target.chmod(0o600)
        target.write_bytes(b"changed")
        with self.assertRaises(ValueError): artifacts.verify_frozen(self.destination)

    def test_unknown_optional_role_is_not_accepted(self):
        self.records["security_config"] = self.records["kernel"]
        self.save()
        with self.assertRaises(ValueError): self.freeze()

    def test_missing_role_rejected(self):
        del self.records["reference_patch"]
        self.save()
        with self.assertRaises(ValueError): self.freeze()

    def test_duplicate_json_field_rejected(self):
        self.manifest.write_text('{"schema_version":1,"schema_version":1,"artifacts":{}}')
        with self.assertRaises(ValueError): self.freeze()

    def test_source_symlink_escape_rejected(self):
        (self.root / "kernel").unlink()
        (self.root / "kernel").symlink_to(Path(__file__).resolve())
        with self.assertRaises(ValueError): self.freeze()

    def test_modified_frozen_bytes_rejected(self):
        self.freeze()
        target = self.destination / "bpa"
        target.chmod(0o600)
        target.write_bytes(b"bad")
        with self.assertRaises(ValueError): artifacts.verify_frozen(self.destination)

    def test_changed_during_copy_does_not_publish_manifest(self):
        from unittest.mock import patch
        original = artifacts.transfer
        def changed(source, expected, limit, destination=None):
            if destination is not None:
                source.write_bytes(b"changed-after-preflight")
            return original(source, expected, limit, destination)
        with patch.object(artifacts, "transfer", side_effect=changed):
            with self.assertRaises(ValueError): self.freeze()
        self.assertFalse((self.destination / "artifacts.json").exists())


if __name__ == "__main__":
    unittest.main()
