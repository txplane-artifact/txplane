"""Exercise the real recursive Make boundary with a caller-supplied tool."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import script_test_paths

ROOT = script_test_paths.ROOT
sys.path.insert(0, str(ROOT / 'vm/scripts'))
from configuration_fixture import seed


class ModuleMakeConfigurationTests(unittest.TestCase):
    def test_recursive_make_prepares_explicit_tool_and_rejects_invalid_config(self):
        with tempfile.TemporaryDirectory(prefix='module-make-config-') as temporary:
            root = Path(temporary)
            seed(root)
            scripts = root / 'scripts'
            shutil.copy2(ROOT / 'scripts/txplane-module-reuse.mk', scripts)
            (root / 'sdk-and-tools').mkdir(exist_ok=True)
            (scripts / 'build_tools/txplane-compile-id.py').write_text(
                "import sys\nif sys.argv[1] == 'check': sys.exit(1)\nprint('fixture')\n")
            tool = root / 'metadata.py'
            tool.write_text('''import json, os, pathlib
root = pathlib.Path(__file__).parent
prepared = {key: os.environ[key] for key in ('TXPLANE_PREPARED_ABI', 'TXPLANE_PREPARED_SDK')}
assert all(pathlib.Path(value).is_dir() for value in prepared.values())
(root / 'calls.json').write_text(json.dumps(prepared))
''')
            (root / 'makefile').write_text('''SDK_ROOT := $(CURDIR)/sdk-and-tools
MAKEFILE_DIR := $(CURDIR)
OUT_DIR := $(CURDIR)/out
APP_NAME := fixture
PROJECT_NAME := fixture
include scripts/txplane-module-reuse.mk
.PHONY: build strip meta check-abi-bpa
build strip check-abi-bpa:
\t@:
meta:
\t$(GEN_CONTRACT_META)
''')
            env = {k: v for k, v in os.environ.items() if not k.startswith('TXPLANE_')}
            env['TXPLANE_CACHE_ROOT'] = str(root / 'cache')
            command = ['make', '-C', str(root), 'artifacts',
                       'GEN_CONTRACT_META=' + sys.executable + ' ' + str(tool)]
            result = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            calls = root / 'calls.json'
            before = calls.read_bytes()
            self.assertEqual(set(json.loads(before)), {'TXPLANE_PREPARED_ABI', 'TXPLANE_PREPARED_SDK'})
            (root / 'txplane.toml').write_text('invalid config')
            result = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('CONFIG_ERROR', result.stderr)
            self.assertEqual(calls.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
