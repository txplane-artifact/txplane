import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class TimingTests(unittest.TestCase):
    def test_phase_failure_and_counts_are_preserved_outside_raw_evidence(self):
        from operation_timing import OperationTiming
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); timing = OperationTiming(root)
            with timing.phase('seal', sequence=1) as stats: stats['hashed_bytes'] = 42
            with self.assertRaisesRegex(ValueError, 'failed'):
                with timing.phase('analysis'): raise ValueError('failed')
            rows = [json.loads(line) for line in (root/'operations/timing.jsonl').read_text().splitlines()]
            self.assertEqual([r['status'] for r in rows], ['complete', 'failed'])
            self.assertEqual(rows[0]['counters'], {'hashed_bytes':42})
            self.assertEqual(rows[0]['sequence'], 1)
            self.assertTrue(all(r['elapsed_seconds'] >= 0 and r['science_pass'] is False for r in rows))
            self.assertFalse((root/'raw').exists())


if __name__ == '__main__': unittest.main()
