from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from archive_store import publish, index, sync_tree
from t6_scan import write_new
from long_run import file_sha


class StoreTests(unittest.TestCase):
    def test_interruption_never_publishes_and_retry_does_not_erase_it(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with patch("archive_store.export", side_effect=ValueError("interrupted copy")):
                for _ in range(2):
                    with self.assertRaisesRegex(ValueError, "interrupted copy"):
                        publish(root/"suite", root/"store", "run1", 10)
            report = index(root/"store")
            self.assertEqual(report["archives"], [])
            self.assertEqual(len(report["interrupted_publications"]), 2)

    def test_publication_requires_real_verifier_success(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            def export_stub(_, out): out.mkdir(parents=True)
            with patch("archive_store.export", side_effect=export_stub), patch("archive_store.run", return_value=(0, 1, "timeout")):
                with self.assertRaisesRegex(ValueError, "verification failed"):
                    publish(root/"suite", root/"store", "run", 10)
            self.assertFalse((root/"store/run").exists())
            self.assertEqual(index(root/"store")["archives"], [])

    def test_index_identity_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Path(temp)
            (store/"run/evidence").mkdir(parents=True)
            write_new(store/"run/evidence/archive-seal.json", {})
            write_new(store/"run/catalog-entry.json", {"archive": "run", "archive_seal_sha256": file_sha(store/"run/evidence/archive-seal.json")})
            self.assertEqual(len(index(store)["archives"]), 1)
            with self.assertRaisesRegex(ValueError, "already used"): publish(store/"suite", store, "run", 10)
            (store/"run/evidence/archive-seal.json").write_text("changed")
            with self.assertRaisesRegex(ValueError, "changed"): index(store)
            (store/"link").symlink_to(store/"run")
            with self.assertRaisesRegex(ValueError, "symlinks"): sync_tree(store)


if __name__ == "__main__": unittest.main()
