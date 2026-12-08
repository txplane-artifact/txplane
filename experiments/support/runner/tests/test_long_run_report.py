import sqlite3
import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from long_run_report import tail_gate


class TailQualification(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE samples (run INTEGER,arm TEXT,category TEXT,ordinal INTEGER,ns INTEGER)")

    def insert(self,runs,count):
        self.db.executemany("INSERT INTO samples VALUES (?,?,?,?,?)",
            ((r,"mixed","normal",i,100) for r in range(runs) for i in range(count)))

    def test_stable_independent_runs_admit_both_tails(self):
        self.insert(7,1600)
        for q in (.95,.99):
            self.assertEqual(tail_gate(self.db,"mixed","normal",q,True)["value_ns"],100)

    def test_many_transactions_do_not_replace_independent_runs(self):
        self.insert(1,12000)
        gate=tail_gate(self.db,"mixed","normal",.99,True)
        self.assertIsNone(gate["value_ns"])
        self.assertIn("insufficient-independent-runs",gate["reasons"])

    def test_p99_needs_more_samples_and_unstable_windows_never_pass(self):
        self.insert(7,400)
        self.assertEqual(tail_gate(self.db,"mixed","normal",.95,True)["value_ns"],100)
        self.assertIsNone(tail_gate(self.db,"mixed","normal",.99,True)["value_ns"])
        self.db.execute("UPDATE samples SET ns=200 WHERE ordinal>=300")
        gate=tail_gate(self.db,"mixed","normal",.95,True)
        self.assertIn("unstable-ordered-windows",gate["reasons"])
        self.assertIsNone(gate["value_ns"])

    def test_between_run_drift_and_missing_reference_block_tail(self):
        self.insert(7,1600)
        self.assertIsNone(tail_gate(self.db,"mixed","normal",.95,False)["value_ns"])
        self.db.execute("UPDATE samples SET ns=200 WHERE run=6")
        self.assertIn("unstable-independent-runs",tail_gate(self.db,"mixed","normal",.95,True)["reasons"])
