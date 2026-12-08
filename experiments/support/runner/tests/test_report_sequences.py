"""Parsed report inputs never bypass changed-file checks or outlive a report."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from report_sequences import ParsedSequences


class ParsedSequencesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.raw = self.root/'raw'
        self.raw.mkdir()
        self.path = self.raw/'sequence.json'
        self.path.write_text('{"transactions": [1]}')
        self.reader = Mock(side_effect=lambda path: json.loads(path.read_text()))

    def test_repeated_consumers_parse_once_and_receive_identical_data(self):
        with ParsedSequences(self.raw, self.reader) as read:
            first = read(self.path)
            self.assertEqual(first, {'transactions': [1]})
            self.assertIs(read(self.path), first)
            self.assertIs(read(self.path), first)
            self.assertEqual(self.reader.call_count, 1)

    def test_separate_reports_do_not_reuse_old_inputs(self):
        with ParsedSequences(self.raw, self.reader) as read:
            read(self.path)
        self.path.write_text('{"transactions": [2]}')
        with ParsedSequences(self.raw, self.reader) as read:
            self.assertEqual(read(self.path), {'transactions': [2]})
        self.assertEqual(self.reader.call_count, 2)

    def test_modified_file_fails_instead_of_returning_stale_object(self):
        with self.assertRaisesRegex(ValueError, 'changed'):
            with ParsedSequences(self.raw, self.reader) as read:
                read(self.path)
                self.path.write_text('{"transactions": [2]}')
                read(self.path)

    def test_exit_detects_change_even_without_a_second_read(self):
        with self.assertRaisesRegex(ValueError, 'changed'):
            with ParsedSequences(self.raw, self.reader) as read:
                read(self.path)
                self.path.write_text('{"transactions": [2]}')

    def test_replacement_with_preserved_size_and_mtime_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'changed'):
            with ParsedSequences(self.raw, self.reader) as read:
                read(self.path)
                before = self.path.stat()
                replacement = self.raw/'replacement.json'
                replacement.write_text('{"transactions": [2]}')
                os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
                replacement.replace(self.path)
                read(self.path)

    def test_change_during_parse_is_rejected(self):
        def changing(path):
            value = json.loads(path.read_text())
            path.write_text('{"transactions": [2]}')
            return value
        with self.assertRaisesRegex(ValueError, 'changed'):
            with ParsedSequences(self.raw, changing) as read:
                read(self.path)

    def test_input_outside_raw_directory_is_rejected(self):
        outside = self.root/'outside.json'
        outside.write_text('{}')
        alias = self.raw/'alias.json'
        alias.symlink_to(outside)
        for path in (outside, alias):
            with self.assertRaisesRegex(ValueError, 'outside'):
                with ParsedSequences(self.raw, self.reader) as read:
                    read(path)
        self.reader.assert_not_called()

    def test_parse_errors_propagate(self):
        self.path.write_text('broken json')
        with self.assertRaises(json.JSONDecodeError):
            with ParsedSequences(self.raw, self.reader) as read:
                read(self.path)

    def test_closed_report_cannot_serve_cached_objects(self):
        with ParsedSequences(self.raw, self.reader) as read:
            read(self.path)
        with self.assertRaisesRegex(ValueError, 'closed'):
            read(self.path)


if __name__ == '__main__':
    unittest.main()
