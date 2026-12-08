import sys
from pathlib import Path
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from closure_campaign import acceptable


class ClosureTests(unittest.TestCase):
    def test_measured_regression_preserved_not_retried(self):
        self.assertTrue(acceptable(1, "finished", {"status": "REGRESSION"}))
        self.assertTrue(acceptable(1, "finished", {"business_status": "VALIDATED", "measurement_status": "VALIDATED"}))
        for code, outcome, result in ((1,"finished",None), (0,"timeout",None), (2,"finished",{"status":"REGRESSION"}),
                                      (1,"finished",{"business_status":"VALIDATED"})):
            self.assertFalse(acceptable(code, outcome, result))
