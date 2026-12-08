import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from e07_g3_build_profile import ENV, record, workspace


class CompilerProfileTests(unittest.TestCase):
    def test_generated_target_enables_rust_m_and_binds_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            build = Path(temp)
            work = build / 'workspace-static'
            (work / '.platform').mkdir(parents=True)
            target = work / '.platform/riscv32im-unknown-linux-musl.json'
            target.write_text(json.dumps(dict(arch='riscv32', features='-a,-c,-f,-d,-zmmul')))
            cargo = work / 'Cargo.toml'
            lock = work / 'Cargo.lock'
            lock.write_text('version = 4\n')
            cargo.write_text('[profile.release]\nopt-level="z"\nlto=false\ncodegen-units=1\n')
            workspace(work)
            self.assertEqual(json.loads(target.read_text())['features'], '+m,-a,-c,-f,-d')
            self.assertIn('opt-level=3', cargo.read_text())
            self.assertIn('lto=true', cargo.read_text())
            record(build)
            profile = json.loads((build / 'compile-profile.json').read_text())
            self.assertEqual(profile['environment'], ENV)
            self.assertIn('workspace-static/Cargo.lock', profile['files'])
            for path, digest in profile['files'].items():
                self.assertEqual(hashlib.sha256((build / path).read_bytes()).hexdigest(), digest)
            target.write_text(json.dumps(dict(features='-m')))
            with self.assertRaisesRegex(ValueError, 'enable M'):
                record(build)


if __name__ == '__main__':
    unittest.main()
