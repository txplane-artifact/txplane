"""Boundary verdicts must depend on restored authority and real ledger observations."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT/"experiments/support/runner"))
sys.path.insert(0, str(ROOT/"experiments/e02-authorization"))
import control_family


class ControlFamilyTests(unittest.TestCase):
    def test_missing_restoration_stops_even_an_expected_terminal(self):
        from oracle import EvidenceError
        x = {"observations": {"vm": []}, "receipt": {"transaction": 10}}
        with self.assertRaises((AssertionError, EvidenceError)):
            control_family.boundary(dict(op=31), x)

    def test_handoff_requires_the_business_commit_after_the_stage(self):
        expected = [7]+[0]*15
        dest = {"address": [77]+[0]*31}
        state = {"id": 101, "value": {"owner":"address:0x"+(bytes([77])+bytes(31)).hex(), "bytes":expected}}
        case = dict(op=29, terminal="Completed", length=16)
        sample = dict(receipt=dict(transaction=10, status="Committed", changed=[101], events=[], fee={"amount":80}),
                      after=dict(objects=[state]), observations=dict(
                          termination=[dict(transaction=10, **{"class":"Completed"})],
                          host=[dict(kind="LedgerStage"), dict(kind="ChainCommitFinish")],
                          effects=[dict(objects=[dict(id=0, operation="Update", ownership={"recipient":dest}, data=expected)])]))
        with patch("family.family_timeline", return_value=([], {"sequence":6})), \
             patch("oracle.accounting", return_value={"actual_gas":80}), patch("real_evidence.cleanup"):
            self.assertEqual(control_family.boundary(case,sample)["boundary"], "released-borrower-resumed")
            for mutation in ("order", "data", "fee"):
                x = deepcopy(sample)
                if mutation == "order":
                    x["observations"]["host"].reverse()
                elif mutation == "data":
                    x["observations"]["effects"][0]["objects"][0]["data"] = [0]*16
                else:
                    x["receipt"]["fee"]["amount"] = 0
                with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                    control_family.boundary(case,x)
