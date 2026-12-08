"""Result namespaces remain stable and safe before any evidence is written."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SUPPORT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SUPPORT))
import result_layout as layout


class ResultLayoutTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="txplane-result-layout-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.results = self.root / layout.RESULTS_RELATIVE

    def test_canonical_paths_do_not_create_results(self):
        self.assertEqual(layout.run_directory(self.results, "E07", "paper", "g3-001"),
                         self.results / "E07/paper/g3-001")
        self.assertEqual(layout.run_directory(self.results, "E10", "paper", "parallel-001"),
                         self.results / "E10/paper/parallel-001")
        for eid in ("E01", "E02", "E08", "E09"):
            self.assertEqual(layout.batch_directory(self.results, eid, "quick", "batch-001"),
                             self.results / eid / "quick/batches/batch-001")
            self.assertEqual(layout.batch_parent(self.results, eid, "quick"),
                             self.results / eid / "quick/batches")
        self.assertEqual(layout.release_index_path(self.results, "opt012"),
                         self.results / "releases/opt012/index.json")
        self.assertFalse(self.results.exists())

    def test_batch_namespace_is_not_a_run(self):
        with self.assertRaisesRegex(ValueError, "reserved"):
            layout.run_directory(self.results, "E02", "paper", "batches")
        for eid in ("E03", "E04", "E05", "E06", "E07", "E10"):
            with self.subTest(eid=eid), self.assertRaisesRegex(ValueError, "batch layout"):
                layout.batch_directory(self.results, eid, "paper", "one")

    def test_invalid_components_are_rejected_without_writes(self):
        for value in ("../escape", "/tmp/escape", "a/b", "a\\b", ".", "..", "", "x" * 129, None):
            for fn in (
                lambda: layout.run_directory(self.results, "E01", value, "run"),
                lambda: layout.run_directory(self.results, "E01", "paper", value),
                lambda: layout.batch_directory(self.results, "E02", "paper", value),
                lambda: layout.release_directory(self.results, value),
            ):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    fn()
        for eid in ("E00", "E11", "E1", "../E01", "", None):
            with self.subTest(eid=eid), self.assertRaises(ValueError):
                layout.run_directory(self.results, eid, "paper", "run")
        self.assertFalse(self.results.exists())

    def test_run_symlink_cannot_escape_or_alias_another_experiment(self):
        outside = self.root / "outside"
        outside.mkdir()
        self.results.mkdir(parents=True)
        for target in (outside, self.results / "E02"):
            link = self.results / "E01"
            link.symlink_to(target, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "symlink"):
                layout.run_directory(self.results, "E01", "quick", "one")
            with self.assertRaisesRegex(ValueError, "symlink"):
                layout.batch_directory(self.results, "E01", "quick", "one")
            link.unlink()

    def test_final_components_and_release_index_reject_symlinks(self):
        parent = self.results / "E08/quick/batches"
        parent.mkdir(parents=True)
        (parent / "one").symlink_to(self.root / "missing")
        with self.assertRaisesRegex(ValueError, "symlink"):
            layout.batch_directory(self.results, "E08", "quick", "one")
        release = self.results / "releases/opt012"
        release.mkdir(parents=True)
        (release / "index.json").symlink_to(self.root / "outside.json")
        with self.assertRaisesRegex(ValueError, "symlink"):
            layout.release_index_path(self.results, "opt012")

    def test_results_root_can_be_mounted_elsewhere(self):
        disk = self.root / "disk"
        disk.mkdir()
        self.results.parent.mkdir(parents=True)
        self.results.symlink_to(disk, target_is_directory=True)
        self.assertEqual(layout.run_directory(self.results, "E01", "quick", "one"),
                         disk / "E01/quick/one")
        self.assertEqual(list(disk.iterdir()), [])

    def test_existing_evidence_is_not_moved_or_rewritten(self):
        old = self.results / "E02/paper/batches/historical/raw.json"
        old.parent.mkdir(parents=True)
        old.write_bytes(b"historical evidence\n")
        before = old.stat()
        self.assertEqual(layout.batch_directory(self.results, "E02", "paper", "historical"), old.parent)
        self.assertEqual(old.read_bytes(), b"historical evidence\n")
        self.assertEqual(old.stat().st_mtime_ns, before.st_mtime_ns)

    def test_shared_runner_uses_current_e01_e10_layout_without_writing_results(self):
        spec = importlib.util.spec_from_file_location("result_layout_test_runner", SUPPORT / "main.py")
        runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
        with patch.object(runner, "RESULTS", self.results):
            self.assertEqual(runner.run_path("E08", "quick", "one"), self.results / "E08/quick/one")
            self.assertEqual(runner.batch_path("E09", "quick", "one"),
                             self.results / "E09/quick/batches/one")
            self.assertEqual(runner.batch_root("E02", "paper"), self.results / "E02/paper/batches")
            self.assertEqual(runner.run_path("E10", "paper", "one"), self.results / "E10/paper/one")
            with self.assertRaisesRegex(ValueError, "reserved"):
                runner.run_path("E08", "quick", "batches")
        self.assertFalse(self.results.exists())


if __name__ == "__main__":
    unittest.main()
