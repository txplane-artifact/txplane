import unittest
from runner_regression import skip_native_builds


class NoBuildMode(unittest.TestCase):
    def test_opt_in_mode_skips_compiler_fixture_and_still_runs_ordinary_test(self):
        called=[]
        class Fixture(unittest.TestCase):
            def test_real_cargo_resolves_fixed_host_optimization_and_records_actual_flags(self):
                raise AssertionError('must not launch the synthetic compiler')
            def test_ordinary(self):called.append('ran')
        suite=unittest.defaultTestLoader.loadTestsFromTestCase(Fixture)
        skip_native_builds(suite)
        result=unittest.TestResult();suite.run(result)
        self.assertTrue(result.wasSuccessful())
        self.assertEqual(result.testsRun,2)
        self.assertEqual(len(result.skipped),1)
        self.assertEqual(called,['ran'])


if __name__=='__main__':unittest.main()
