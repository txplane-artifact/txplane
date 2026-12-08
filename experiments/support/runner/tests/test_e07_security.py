import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_security_oracle import expected,VARIANTS
class RuleOracleTests(unittest.TestCase):
    def test_reentry_is_only_disabled_in_calibration(self):
        for v in VARIANTS:self.assertEqual(expected(v,100),('commit',7) if v=='kernel-unbound' else ('reject',77))
    def test_sequential_calls_are_not_active_ancestors(self):
        for v in VARIANTS:
            for op,n in ((1,1),(8,8),(18,8)):self.assertEqual(expected(v,op),('commit',7*n))
    def test_capacity_point_is_retained(self):
        for v in VARIANTS:self.assertEqual(expected(v,64),('capacity','resource_frames'))
    def test_failure_is_not_a_performance_success(self):
        for v in VARIANTS:self.assertEqual(expected(v,101),('reject',79))
    def test_unknown_input_fails_closed(self):
        with self.assertRaises(ValueError):expected('host-reference',999)
if __name__=='__main__':unittest.main()
