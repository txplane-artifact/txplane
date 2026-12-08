"""A leftover valid-looking result cannot turn a failed native app into PASS."""
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import e09_cases
import main as runner


class ApplicationExit(unittest.TestCase):
    def test_registered_coin_case_freezes_its_actual_guest_and_requires_artifacts(self):
        experiment = next(e for e in runner.registries() if e['id'] == 'E09')
        cases = {c['id'] for c in experiment['case_configs']}
        self.assertEqual(cases, set(e09_cases.NAMES))
        self.assertEqual(len(cases), 28)
        self.assertEqual(len(e09_cases.SEQUENCE_CASES), 3)
        self.assertNotEqual(e09_cases.specification('E09-COIN'), e09_cases.specification('E09-COIN-SPLIT-MERGE'))
        case = next(c for c in experiment['case_configs'] if c['id'] == 'E09-COIN-SPLIT-MERGE')
        config = runner.resolved(experiment, case, runner.profile_config('quick'))
        self.assertIn('experiments/workloads/w-app-coin-v1/guest.rs', config['input_sha256'])
        for name in ('main.rs', 'coin.rs', 'probes.rs'):
            self.assertIn('experiments/e09-application/adapter/src/' + name, config['input_sha256'])
        self.assertGreaterEqual(config['profile']['timeout_seconds'], 300)
        with self.assertRaisesRegex(runner.Invalid, 'batch-bound artifacts'):
            runner.prepare(config, {}, 'unbound-coin-must-not-create-output')

    def test_native_failure_never_reaches_the_application_oracle(self):
        for case in ('TRANSFER', 'COUNTER', 'COIN-SPLIT-MERGE'):
            for code in (0, 1, -9):
                with self.subTest(case=case, code=code), tempfile.TemporaryDirectory() as temporary:
                    root=Path(temporary);(root/'derived').mkdir()
                    config=dict(experiment_id='E09',case=dict(contract='E09-'+case+'-v1',oracle_command=['oracle']),
                        profile=dict(seeds=[0],warmup=0,repetitions=1,timeout_seconds=10))
                    row=dict(state='executed',schema_error=None,returncode=code,sample='raw/one',seed=0,iteration=0)
                    def read(path):
                        return config if path.name=='effective.json' else dict(schema_version=1,status='pass')
                    with mock.patch.object(runner,'collect',return_value=[row]), \
                            mock.patch.object(runner,'read',side_effect=read), \
                            mock.patch.object(runner,'integrity'), mock.patch.object(runner,'digest',return_value='a'*64), \
                            mock.patch.object(runner,'write'), mock.patch.object(runner,'set_status'), \
                            mock.patch.object(runner,'frozen_command',return_value=['oracle']), \
                            mock.patch.object(runner,'environment',return_value={}), \
                            mock.patch.object(runner,'invoke',return_value=(0,.01,'finished')) as invoke:
                        self.assertEqual(runner.verify(root),code==0)
                        self.assertEqual(invoke.call_count,int(code==0))


if __name__=='__main__':
    unittest.main()
