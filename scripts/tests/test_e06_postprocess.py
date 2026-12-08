import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

import script_test_paths


class PostprocessTests(unittest.TestCase):
    def test_parallel_paths_cannot_write_to_collection_or_archive(self):
        module = self.module()
        self.assertTrue(callable(getattr(module, 'validate_parallel', None)))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = {'output': str(root/'output'), 'collection': str(root/'collection'),
                      'operator': str(root/'operator'),
                      'parallel': {'workers': 4, 'memory_gib': 112, 'checkpoints': str(root/'cache')}}
            module.validate_parallel(config)
            for path in (root/'collection', root/'collection/cache', root/'output/archive/cache', root/'operator/cache'):
                with self.assertRaisesRegex(ValueError, 'overlap'):
                    module.validate_parallel({**config, 'parallel': {**config['parallel'], 'checkpoints': str(path)}})

    def module(self):
        path = (script_test_paths.SCRIPTS / "e06" / "e06_postprocess.py")
        self.assertTrue(path.is_file(), "missing completion-triggered postprocessing")
        spec = importlib.util.spec_from_file_location("postprocess", path)
        value = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(value)
        return value

    def test_completed_count_alone_cannot_start_postprocessing(self):
        module = self.module()
        progress = {"status": "EXECUTED_NOT_ADMITTED", "active": [], "entries_complete": 2}
        completion = {"status": "EXECUTED_NOT_ADMITTED", "runs": ["a", "b"]}
        self.assertTrue(module.ready(progress, completion, "inactive", 0, 2))
        self.assertFalse(module.ready(progress, completion, "active", 0, 2))
        self.assertFalse(module.ready(progress, completion, "failed", 1, 2))
        self.assertFalse(module.ready({**progress, "active": [{}]}, completion, "inactive", 0, 2))
        self.assertFalse(module.ready(progress, {}, "inactive", 0, 2))
        self.assertFalse(module.ready(progress, completion, "inactive", 0, 3))

    def test_not_admitted_still_replays_and_reports_and_restart_skips_accept(self):
        module = self.module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls = []
            config = {"output": str(root), "minimum_output_free_bytes": 0}

            def command(action, archive, result):
                calls.append(action)
                if action == "accept":
                    archive.mkdir()
                    (archive / "acceptance.json").write_text(json.dumps({
                        "status": "ARCHIVED_NOT_ADMITTED", "gates": {"residual": False}}))
                    (archive / "archive-seal.json").write_text("{}")
                    value = {"status": "ARCHIVED_NOT_ADMITTED"}
                else:
                    value = {"status": "E06_ARCHIVE_REPRODUCED", "acceptance_status": "ARCHIVED_NOT_ADMITTED"}
                result.write_text(json.dumps(value))

            reports = []
            module.pipeline(config, command=command, reporter=lambda a, r: reports.append(a))
            self.assertEqual(calls, ["accept", "verify"])
            self.assertEqual(len(reports), 1)
            self.assertEqual(json.loads((root / "status.json").read_text())["status"], "COMPLETE_NOT_ADMITTED")
            calls.clear()
            module.pipeline(config, command=command, reporter=lambda a, r: reports.append(a))
            self.assertEqual(calls, ["verify"])

    def test_failed_replay_does_not_claim_complete_and_keeps_archive(self):
        module = self.module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = {"output": str(root), "minimum_output_free_bytes": 0}
            def command(action, archive, result):
                if action == "accept":
                    archive.mkdir()
                    (archive / "acceptance.json").write_text('{"status":"ARCHIVED_NOT_ADMITTED"}')
                    (archive / "archive-seal.json").write_text("{}")
                    result.write_text('{"status":"ARCHIVED_NOT_ADMITTED"}')
                else:
                    raise ValueError("archive seal mismatch")
            with self.assertRaisesRegex(ValueError, "seal mismatch"):
                module.pipeline(config, command=command, reporter=lambda a, r: self.fail("replay failed"))
            self.assertEqual(json.loads((root / "status.json").read_text())["status"], "FAILED")
            self.assertTrue((root / "archive/acceptance.json").is_file())

    def test_resume_rejects_output_reused_for_another_campaign(self):
        module = self.module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = {"output": str(root), "minimum_output_free_bytes": 0, "campaign_sha256": "first"}
            def command(action, archive, result):
                if action == "accept":
                    archive.mkdir()
                    (archive / "acceptance.json").write_text('{"status":"ARCHIVED_NOT_ADMITTED"}')
                    (archive / "archive-seal.json").write_text("{}")
                result.write_text('{"status":"E06_ARCHIVE_REPRODUCED","acceptance_status":"ARCHIVED_NOT_ADMITTED"}')
            module.pipeline(config, command=command, reporter=lambda a, r: None)
            with self.assertRaisesRegex(ValueError, "binding"):
                module.pipeline({**config, "campaign_sha256": "second"},
                    command=lambda *args: self.fail("foreign campaign reached replay"), reporter=lambda a, r: None)

    def test_foreign_archive_cannot_satisfy_current_completion(self):
        module = self.module()
        self.assertTrue(callable(getattr(module, "check_collection_binding", None)))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            collection, archive = root / "collection", root / "archive"
            collection.mkdir(); archive.mkdir()
            (archive / "collection").mkdir()
            campaign = {"entries": [{"id": 1}]}
            completion = {"runs": ["run-1"]}
            for path in (collection, archive):
                (path / "campaign.json").write_text(json.dumps(campaign))
            for path in (collection, archive / "collection"):
                (path / "completed.json").write_text(json.dumps(completion))
            (archive / "source-references.json").write_text(json.dumps({
                "sources": [{"path": str(collection / "run-1")}]}))
            config = {"collection": str(collection),
                      "campaign_sha256": module.digest(collection / "campaign.json")}
            module.check_collection_binding(config, archive)
            (archive / "campaign.json").write_text('{"entries":[{"id":2}]}')
            with self.assertRaisesRegex(ValueError, "campaign"):
                module.check_collection_binding(config, archive)


if __name__ == "__main__":
    unittest.main()
