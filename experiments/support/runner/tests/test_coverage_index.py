from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from coverage_index import extension_rows, pending
from phase5_delivery import extension_inputs


class CoverageTests(unittest.TestCase):
    def test_output_cannot_mutate_either_aa_arm_or_campaign(self):
        campaign = Path("/tmp/example-campaign")
        args = SimpleNamespace(authorization_plan=campaign/"plan", authorization_run=campaign/"candidate",
                               authorization_campaign=campaign)
        for out in (campaign/"aa-left/report", campaign/"aa-right/report", campaign, campaign/"calibration/report"):
            with self.assertRaises(ValueError): extension_inputs(args, out)
        self.assertIn("authorization", extension_inputs(args, Path("/tmp/separate-report"))[0])

    def test_orphan_campaign_or_half_evidence_rejected(self):
        for args in (SimpleNamespace(authorization_campaign=Path("/tmp/campaign")),
                     SimpleNamespace(authorization_plan=Path("/tmp/plan"))):
            with self.assertRaises(ValueError): extension_inputs(args, Path("/tmp/report"))

    def test_absent_is_not_unimplemented_or_historical_pass(self):
        self.assertTrue(all(r["business"] == "NOT_RUN_THIS_DELIVERY" for r in extension_rows({})))

    def test_quick_does_not_close_admission_or_long_run(self):
        reports = {"market-observation": dict(status="SEMANTICS_VALIDATED", measurement_status="QUICK_DIAGNOSTIC",
                    performance_admission="NOT_EVALUATED", pending=["noise"])}
        row = extension_rows(reports)[1]
        self.assertEqual(row["measurement"], "QUICK_DIAGNOSTIC")
        self.assertIn("market-observation: noise/resource admission not evaluated", pending(reports))
        self.assertIn("Kernel/FUNCTION activation long-run", pending(reports))
        self.assertFalse(any("beyond three" in p for p in pending(reports)))
