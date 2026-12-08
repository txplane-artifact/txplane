"""Experiment runner regression, including selected native build checks."""
import argparse
import os
from pathlib import Path
import sys
import unittest

FAST = ('test_reviewer_campaign','test_reviewer_schedule','test_source_applicability','test_compiler_inputs','test_campaign_paper','test_campaign_mixed','test_experiment_reuse','test_experiment_timing','test_r07_entry',
        'test_cargo_binary_cache',
        'test_calibration_policy','test_science_acceptance','test_experiment_preflight',
        'test_acceptance_reuse','test_domain_acceptance','test_r07_closeout','test_control_strict',
        'test_sampling_revision','test_execution_protocol','test_e07_r06','test_e07_g6',
        'test_e07_g2_object_scale','test_e07_g2_execution_slot','test_e08_g2_upstream',
        'test_e08_g2_compiler_closure','test_e10_topology',
        'test_e07_g4_sampling_integrity','test_e07_g7_calibration','test_e07_g7_r06_admission',
        'test_e05_comp','test_e09_sampling','test_e09_scope','test_e10_lifecycle',
        'test_case_reports','test_probe_counts','test_e07_r06_registration','test_result_layout',
        'test_e08_crossover','test_paper_figures')


def skip_native_builds(suite):
    for item in suite:
        if isinstance(item,unittest.TestSuite):
            skip_native_builds(item)
        elif (getattr(item, 'requires_native_build', False)
              or item.id().endswith('.test_real_cargo_resolves_fixed_host_optimization_and_records_actual_flags')):
            method=getattr(type(item),item._testMethodName)
            setattr(type(item),item._testMethodName,
                    unittest.skip('native build check skipped by --no-native-builds')(method))


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--full',action='store_true',help='all experiment runner unit regressions')
    parser.add_argument('--no-native-builds',action='store_true',
                        help='skip checks that compile native test fixtures or the BPA packer')
    args=parser.parse_args(argv)
    here=Path(__file__).resolve().parent
    os.environ.setdefault('TXPLANE_CONFIG_PYTHON',sys.executable)
    os.environ.setdefault('TXPLANE_EXPERIMENT_PYTHON',sys.executable)
    sys.path.insert(0,str(here.parents[2]))
    sys.path.insert(0,str(here/'tests'))
    loader=unittest.TestLoader()
    suite=loader.discover(str(here/'tests')) if args.full else loader.loadTestsFromNames(FAST)
    if args.no_native_builds:
        skip_native_builds(suite)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__=='__main__':raise SystemExit(main())
