"""Real Cargo freshness regression for the mandatory ENG-003 build wrapper."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import script_test_paths

ROOT = script_test_paths.ROOT


class CargoConfigurationTests(unittest.TestCase):
    def test_runtime_and_comments_are_fresh_protocol_changes_rebuild_invalid_input_rejects(self):
        with tempfile.TemporaryDirectory(prefix='eng003-cargo-') as temporary:
            folder = Path(temporary)
            config = folder / 'txplane.toml'
            text = (ROOT / 'txplane.toml').read_text().replace(
                'manifest = "scripts/build-toolchains.json"',
                'manifest = ' + json.dumps(str(ROOT / 'scripts/build-toolchains.json')))
            env = {k: v for k, v in os.environ.items() if not k.startswith(('TXPLANE_PREPARED_', 'TXPLANE_CONFIG', 'TXPLANE_LOCAL_CONFIG', 'TXPLANE_RUNTIME_MANIFEST'))}
            env.update(CARGO_TARGET_DIR=str(folder / 'target'), CARGO_INCREMENTAL='0',
                       CARGO_NET_OFFLINE='true', RUSTUP_AUTO_INSTALL='0')
            argv = [sys.executable, '-B', str(ROOT / 'scripts/txplane-build.py'), '--config', str(config),
                    'cargo', 'check', '--offline', '--locked', '-p', 'txplane_abi', '--features', 'stable-v1', '--message-format=json']
            for label, source, fresh in (
                ('initial', text, False),
                ('comment', text + '\n# semantic identity is unchanged\n', True),
                ('workers', text.replace('workers = 1', 'workers = 2'), True),
                ('local cache', text.replace('object_backing_mib = 64', 'object_backing_mib = 0'), True),
                ('protocol', text.replace('max_events_per_tx = 64', 'max_events_per_tx = 4'), False),
            ):
                with self.subTest(label=label):
                    config.write_text(source)
                    process = subprocess.run(argv, cwd=ROOT / 'common', env=env, capture_output=True, text=True)
                    self.assertEqual(process.returncode, 0, process.stderr)
                    messages = [json.loads(line) for line in process.stdout.splitlines() if line.startswith('{')]
                    artifact, = [m for m in messages if m.get('reason') == 'compiler-artifact'
                                 and m['target']['name'] == 'txplane_abi' and m['target']['kind'] == ['lib']]
                    self.assertEqual(artifact['fresh'], fresh, label)
            config.write_text(text.replace('workers = 1', 'workers = false'))
            rejected = subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, text=True)
            self.assertEqual(rejected.returncode, 2, rejected.stderr)
            self.assertIn('CONFIG_ERROR', rejected.stderr)
            self.assertNotIn('compiler-artifact', rejected.stdout)


if __name__ == '__main__':
    unittest.main()
