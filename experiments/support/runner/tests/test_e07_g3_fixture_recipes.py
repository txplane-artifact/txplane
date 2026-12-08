"""Guard against losing probes or using stale artifacts in negative fixtures."""
import copy
import sys
import tempfile
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e07_g3_gs_overwide as overwide
import e07_g3_v4_rollback as rollback


class FixtureRecipeTests(unittest.TestCase):
    def test_bound_removes_only_static_wiring_and_keeps_probe(self):
        for defaults in ('["static-rule"]',
                         '["e07-stage-trace","static-rule"]',
                         '["static-rule","e07-stage-trace"]'):
            source = ('[features]\ndefault = ' + defaults + ' # keep comment\n'
                      'static-rule=[]\ne07-stage-trace=[]\n'
                      '[package.metadata.test]\nvalue="default=[]"\n')
            original = tomllib.loads(source)
            for variant in ('bound', 'static', 'forged', 'unwired'):
                with self.subTest(defaults=defaults, variant=variant):
                    expected = copy.deepcopy(original)
                    if variant == 'bound':
                        expected['features']['default'].remove('static-rule')
                    result = overwide.variant_features(source, variant)
                    self.assertEqual(tomllib.loads(result), expected)
                    self.assertIn('# keep comment', result)

    def test_ambiguous_features_fail_closed(self):
        for defaults in ('[]', '["static-rule","static-rule"]',
                         '[\n"static-rule"\n]'):
            with self.subTest(defaults=defaults), self.assertRaises(Exception):
                overwide.variant_features('[features]\ndefault=' + defaults + '\n', 'bound')

    def test_rollback_preserves_trace_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            (workspace / 'guest.rs').write_text('include!("measurement.rs");\n')
            (workspace / 'measurement.rs').write_text('// generated trace support\n')
            text = rollback.rollback_source(workspace, 'trace')
            self.assertEqual(text.count('include!("measurement.rs");'), 1)
            self.assertIn('fn guard()', text)
            (workspace / 'measurement.rs').unlink()
            with self.assertRaises(Exception):
                rollback.rollback_source(workspace, 'trace')
            (workspace / 'guest.rs').write_text('// probe-off\n')
            self.assertNotIn('include!("measurement.rs");', rollback.rollback_source(workspace, 'off'))
            with self.assertRaises(Exception):
                rollback.rollback_source(workspace, 'trace')

    def test_rebuilds_complete_catalog_without_stale_outputs(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(rollback, 'command') as command:
            root = Path(directory)
            members = [root / 'modules' / name for name in rollback.NAMES]
            rollback.compile_members(members, root / 'compiler', root, {})
            self.assertEqual([call.args[1].name for call in command.call_args_list], list(rollback.NAMES))
            for call in command.call_args_list:
                self.assertIn('PROJECT_NAME=' + call.args[1].name, call.args[0])
            command.reset_mock()
            with self.assertRaises(Exception):
                rollback.compile_members(members[:1], root, root, {})
            command.assert_not_called()


if __name__ == '__main__':
    unittest.main()
