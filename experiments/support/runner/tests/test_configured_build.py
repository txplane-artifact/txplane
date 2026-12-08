"""Semantic configuration keys for the existing experiment build caches."""
import json
import os
import re
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from build_storage import cache_key
from configured_build import options, recipe_matches
import real_build, e01_build, e05_build, control_build, domain_build, e07_build

ROOT = Path(__file__).resolve().parents[4]


class ConfiguredBuildTests(unittest.TestCase):
    def test_runtime_and_comment_changes_reuse_all_existing_cache_projections(self):
        source = (ROOT / 'txplane.toml').read_text().replace('manifest = "scripts/build-toolchains.json"',
            'manifest = ' + json.dumps(str(ROOT / 'scripts/build-toolchains.json')))
        adapters = [real_build.compilation_inputs, e05_build.compilation_inputs,
                    control_build.compilation_inputs, domain_build.compilation_inputs,
                    lambda files: e07_build._inputs(files, 'host'),
                    lambda files: e07_build._inputs(files, 'guest'),
                    lambda files: e01_build.compilation_inputs(files, {'experiment': 'e01', 'workload': 'w'})]
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / 'txplane.toml'
            with patch.dict(os.environ, {'TXPLANE_CONFIG': str(config)}, clear=True):
                keys = []
                for label, value in [('initial', source), ('comment', source+'\n# no semantic change\n'),
                    ('runtime', source.replace('workers = 1', 'workers = 2').replace('object_backing_mib = 64', 'object_backing_mib = 0')),
                    ('protocol', re.sub(r'(?m)^max_events_per_tx = \d+', 'max_events_per_tx = 4', source))]:
                    config.write_text(value)
                    selected = options(ROOT, {'recipe': 'fixed'})
                    self.assertTrue(recipe_matches(selected, {'recipe': 'fixed'}))
                    files = {'common/txplane_abi/src/lib.rs': 'fixed code', 'txplane.toml': label}
                    keys.append([cache_key('test', adapter(files), {}, selected) for adapter in adapters])
                self.assertEqual(keys[0], keys[1])
                self.assertEqual(keys[0], keys[2])
                self.assertTrue(all(a != b for a, b in zip(keys[0], keys[3])))
                config.write_text(source.replace('workers = 1', 'workers = false'))
                with self.assertRaises(ValueError):
                    options(ROOT, {'recipe': 'fixed'})

    def test_frozen_pre_configuration_recipes_remain_readable(self):
        self.assertTrue(recipe_matches({'recipe': 'old'}, {'recipe': 'old'}))
        self.assertFalse(recipe_matches({'recipe': 'changed'}, {'recipe': 'old'}))
        self.assertFalse(recipe_matches({'recipe': 'old', 'unregistered': 1}, {'recipe': 'old'}))


if __name__ == '__main__':
    unittest.main()
