import json, tempfile, unittest, sys
from unittest.mock import patch
from types import SimpleNamespace
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g3_providers import RULES, provider_artifacts, is_v4

class ProviderRequestTests(unittest.TestCase):
    def test_driver_probe_and_native_rule_are_checked_from_copied_binary(self):
        from e07_g3_providers import validate_native_driver
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory, 'driver')
            expected = dict(compiled_g3_probe='off', compiled_host_rules=['NoReentry'])
            for actual in (dict(expected, compiled_g3_probe='trace'),
                           dict(expected, compiled_host_rules=[]),
                           dict(expected, compiled_host_rules=['SyntheticGuard'])):
                with patch('e07_g3_providers.subprocess.run', return_value=SimpleNamespace(stdout=json.dumps(actual))):
                    with self.assertRaisesRegex(ValueError, 'feature identity'):
                        validate_native_driver(binary, 'off', ['NoReentry'])
                self.assertFalse(Path(str(binary)+'.capabilities.json').exists())
            with patch('e07_g3_providers.subprocess.run', return_value=SimpleNamespace(stdout=json.dumps(expected))):
                self.assertEqual(validate_native_driver(binary, 'off', ['NoReentry']), expected)
            self.assertEqual(json.loads(Path(str(binary)+'.capabilities.json').read_text()), expected)

    def test_formal_sampler_rejects_instrumented_v4_before_execution(self):
        from e07_g3_sampling import freeze
        from e07_g3_matrix import paper_matrix
        scenario = paper_matrix()[0]
        with tempfile.TemporaryDirectory() as directory:
            for probe in ('trace', 'count', None):
                Path(directory, 'resolved.json').write_text(json.dumps(dict(
                    security_abi=4, provider_dispatch='formal-v2', compiled_probe=probe)))
                with patch('e07_g3_sampling.selected_scenarios', return_value=(scenario,)):
                    with self.assertRaisesRegex((ValueError, AssertionError), 'probe-off'):
                        freeze(dict(builds={'nr': directory}))

    def test_current_builders_reject_legacy_position_shortcuts(self):
        from e07_security import prepare as nr
        from opt009_grant_shape import prepare as gs
        from e07_g3_synthetic import prepare as synthetic
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory, 'must-not-be-created')
            for build in (lambda: nr(output, four_positions=True),
                          lambda: gs(None, output), lambda: synthetic(output)):
                with self.assertRaisesRegex(ValueError, 'borrowed-v4'):
                    build()
                self.assertFalse(output.exists())

    def test_actual_imports_match_position(self):
        with tempfile.TemporaryDirectory() as directory:
            for rule,(module,artifact,filename) in RULES.items():
                Path(directory,filename).write_bytes(b'fixture')
                for placement in ('kernel-builtin','kernel-module','host-reference','contract-static'):
                    value=provider_artifacts(directory,placement,rule)
                    self.assertEqual(len(value['security_modules']),int(placement=='kernel-module'))
                    self.assertEqual(len(value['security_builtins']),int(placement in ('kernel-builtin','host-reference')))
                    if value['security_builtins']:
                        self.assertEqual(value['security_builtins'][0]['module_id'],module)
                        self.assertNotIn('artifact_id',value['security_builtins'][0])
                        self.assertEqual(value['security_builtins'][0]['configs'],[[1,0,0,0,2,0,0,0]] if rule=='NoReentry' else [[]])
                    if value['security_modules']:
                        self.assertEqual(value['security_modules'][0]['artifact_id'],artifact)
    def test_v4_identity_cannot_be_inferred_from_label(self):
        self.assertFalse(is_v4({}))
        self.assertFalse(is_v4(dict(security_abi=3)))
        self.assertTrue(is_v4(dict(security_abi=4,provider_dispatch='formal-v2')))
        for value in ({'security_abi':4},{'security_abi':True},{'security_abi':5}):
            with self.assertRaises(ValueError):is_v4(value)

if __name__=='__main__':unittest.main()
