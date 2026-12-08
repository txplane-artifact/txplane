"""Regression fixture only; no synthesized performance evidence."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e06_measurement_plan as measurement
import scale_workloads
from main import profile_config
from t6_scan import encoded


class ScaleMeasurementSnapshotTests(unittest.TestCase):
    def test_scale_opt_in_rederives_frozen_plan_before_artifact_validation(self):
        for profile in ('quick', 'e06-formal'):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                artifact = directory / 'artifacts/sensitive.bpa'
                artifact.parent.mkdir()
                artifact.write_bytes(b'BPA\0' + struct.pack('<9I', 1, 40, 0, 0, 6, 40, 40, 40, 40) + b'fixture')
                selected = measurement.prepare('scale', profile_config(profile), measurement.MODE, ['function-b64-c1'])
                measurement.bind_artifact(selected, artifact)
                plan = directory / 'plan.json'
                plan.write_bytes(encoded(selected))
                with patch('scale_workloads.artifacts.check_snapshot', return_value={'verified': True}) as checker:
                    self.assertEqual(scale_workloads.check_snapshot(directory), {'verified': True})
                    checker.assert_called_once_with(directory)
                for key, value in (('resource_limit', 1), ('caller_context', None)):
                    changed = deepcopy(selected)
                    changed['cells'][0][key] = value
                    plan.write_bytes(encoded(changed))
                    with patch('scale_workloads.artifacts.check_snapshot') as checker, self.assertRaises(ValueError):
                        scale_workloads.check_snapshot(directory)
                    checker.assert_not_called()

    def test_default_scale_plan_still_requires_the_complete_original_plan(self):
        selected = scale_workloads.plan(profile_config('quick'))
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / 'plan.json').write_bytes(encoded(selected))
            with patch('scale_workloads.artifacts.check_snapshot', return_value={}) as checker:
                scale_workloads.check_snapshot(directory)
                checker.assert_called_once_with(directory)
            selected['cells'].pop()
            (directory / 'plan.json').write_bytes(encoded(selected))
            with patch('scale_workloads.artifacts.check_snapshot') as checker, self.assertRaises(ValueError):
                scale_workloads.check_snapshot(directory)
            checker.assert_not_called()


if __name__ == '__main__':
    unittest.main()
