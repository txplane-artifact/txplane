"""The isolated operator must carry scheduling dependencies with it."""
import json
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

import script_test_paths

from e06 import e06_prepare_operator


class PackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = script_test_paths.ROOT
        temporary = tempfile.TemporaryDirectory(prefix="e06-package-test-")
        cls.addClassCleanup(temporary.cleanup)
        cls.repository = Path(temporary.name) / "measurement"
        cls.repository.mkdir()
        # Exercise real frozen dependencies without requiring a particular
        # worktree layout or a clean developer checkout. This Git repository
        # is a disposable fixture; the user's repository is read only.
        archive = subprocess.check_output([
            "git", "-C", str(cls.source), "archive", "HEAD",
            "experiments/support/runner", "experiments/e06-cost-breakdown/config",
        ])
        with tarfile.open(fileobj=io.BytesIO(archive)) as stream:
            for member in stream.getmembers():
                path = Path(member.name)
                if path.is_absolute() or ".." in path.parts or not (member.isdir() or member.isfile()):
                    raise ValueError("unexpected frozen fixture member")
                destination = cls.repository / path
                if member.isdir():
                    destination.mkdir(parents=True, exist_ok=True)
                else:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(stream.extractfile(member).read())
        git = ["git", "-C", str(cls.repository), "-c", "core.hooksPath=/dev/null"]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "add", "experiments"], check=True)
        subprocess.run([*git, "-c", "user.name=E06 fixture", "-c", "user.email=fixture@invalid",
                        "-c", "commit.gpgsign=false", "commit", "-q", "-m", "Frozen test dependencies"], check=True)

    def test_continuation_rejects_scheduler_dependency_omitted_from_manifest(self):
        source, repository = self.source, self.repository
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "operator"
            e06_prepare_operator.prepare(source, repository, output)
            command = [sys.executable, "-B", str(output/"e06_continue.py"), "check-imports",
                       "--repository", str(repository), "--operator", str(output),
                       "--run", str(Path(directory)/"run"), "--store", str(Path(directory)/"store")]
            result = subprocess.run(command, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest = json.loads((output / "operator.json").read_text())
            del manifest["files"]["e06_work_queue.py"]
            (output / "operator.json").write_text(json.dumps(manifest))
            result = subprocess.run(command, text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0, "an unhashed scheduler dependency was loaded")

    def test_packaged_queue_imports_with_frozen_measurement_dependencies(self):
        source, repository = self.source, self.repository
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "operator"
            e06_prepare_operator.prepare(source, repository, output)
            code = """
import sys
from pathlib import Path
import e06_archive_operator
e06_archive_operator.load(Path(sys.argv[1]), Path(sys.argv[2]))
import e06_work_queue
assert Path(e06_work_queue.__file__).resolve().parent == Path(sys.argv[1]).resolve()
assert e06_work_queue.POLICY == 'shared-longest-group-first-v1'
"""
            result = subprocess.run([sys.executable, "-B", "-c", code, str(output), str(repository)],
                                    cwd=output, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest = json.loads((output / "operator.json").read_text())
            self.assertIn("e06_work_queue.py", manifest["files"])

    def test_packaged_storage_commands_start_outside_checkout(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "operator"
            e06_prepare_operator.prepare(self.source, self.repository, output)
            for command in ("e06_compact.py", "e06_image_migrate.py"):
                with self.subTest(command=command):
                    result = subprocess.run([sys.executable, "-B", str(output / command), "--help"],
                                            cwd=directory, text=True, capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("--repository", result.stdout)


if __name__ == "__main__":
    unittest.main()
