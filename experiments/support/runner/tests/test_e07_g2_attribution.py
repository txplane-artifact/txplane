import tempfile
import unittest
from pathlib import Path

from e07_g2_attribution import parse_dump


class CallgrindTests(unittest.TestCase):
    def test_instruction_parser_keeps_self_and_inclusive_counts_distinct(self):
        dump = 'part: 1\npositions: line\nevents: Ir\nsummary: 17\nfn=roi\n1 3\ncfn=run_next\ncalls=1 2\n2 14\nfn=run_next\n2 14\n'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'callgrind.out'
            path.write_text(dump)
            parsed = parse_dump(path)
            self.assertEqual(parsed['functions']['roi'], dict(self_Ir=3, inclusive_Ir=17))
            self.assertEqual(parsed['calls'], [dict(caller='roi', callee='run_next', calls=1, Ir=14)])
            path.write_text(dump.replace('events: Ir', 'events: Ir Dr'))
            with self.assertRaises(AssertionError): parse_dump(path)
