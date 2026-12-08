import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

import script_test_paths

from e06 import e06_validation_handoff as handoff
from e06 import e06_prepare_operator as prepare


class ValidationHandoffTests(unittest.TestCase):
    def test_package_declares_new_analysis_dependency(self):
        self.assertIn('e06_evidence_analysis.py', prepare.RUNNER)

    def fixture(self, root):
        old, new = root/'old', root/'new'
        old.mkdir(); new.mkdir()
        common = 'def validate(x):\n    return x > 0\n\n'
        prefix = 'def _auxiliary_analyses(executor=None):\n    x = 1\n    if executor is None:\n        return x\n'
        sources = {'e06_acceptance.py': common + prefix + '    return executor.old(x)\n',
                   'e06_archive_operator.py': "def load():\n    return ('e06_admission',)\n",
                   'validator.py': 'unchanged\n'}
        for name, data in sources.items():
            (old/name).write_text(data); (new/name).write_text(data)
        (new/'e06_acceptance.py').write_text(common + prefix + '    return executor.new(x)\n')
        (new/'e06_archive_operator.py').write_text("def load():\n    return ('e06_admission', 'e06_evidence_analysis')\n")
        (new/'e06_evidence_analysis.py').write_text('def analyze():\n    pass\n')
        def seal(path):
            value = {'measurement_commit': 'fixed', 'files': {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                     for p in path.iterdir() if p.name != 'operator.json'}}
            (path/'operator.json').write_text(json.dumps(value))
            return hashlib.sha256((path/'operator.json').read_bytes()).hexdigest()
        return old, new, seal

    def test_only_parallel_analysis_and_declared_loader_change_are_compatible(self):
        with tempfile.TemporaryDirectory() as directory:
            old, new, seal = self.fixture(Path(directory))
            handoff.compatible(old, seal(old), new, seal(new))
            path = new/'e06_acceptance.py'
            path.write_text(path.read_text().replace('x > 0', 'x >= 0'))
            with self.assertRaisesRegex(ValueError, 'validation|acceptance'):
                handoff.compatible(old, seal(old), new, seal(new))

    def test_changed_serial_or_dependency_or_package_is_rejected(self):
        for name, before, after in [('e06_acceptance.py', 'return x\n', 'return 0\n'),
                                    ('validator.py', 'unchanged', 'changed'),
                                    ('e06_archive_operator.py', 'return', 'yield')]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                old, new, seal = self.fixture(Path(directory))
                (new/name).write_text((new/name).read_text().replace(before, after))
                with self.assertRaises(ValueError):
                    handoff.compatible(old, seal(old), new, seal(new))

    def test_checkpoint_requires_same_inputs_boot_namespace_result_and_only_rekeys_binding(self):
        pool_path = script_test_paths.ROOT/'experiments/support/runner/e06_processing.py'
        spec = importlib.util.spec_from_file_location('handoff_pool_test', pool_path)
        pool = importlib.util.module_from_spec(spec); spec.loader.exec_module(pool)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'evidence'; path.mkdir(); (path/'raw').write_text('sealed')
            identity = {'binding': 'old', 'boot_id': 'boot', 'namespace': 'accept', 'stage': 'validation',
                        'arguments': {'path': str(path), 'index': 0, 'total': 1}, 'inputs': pool.fingerprint([str(path)])}
            record = {'key': handoff.sha(pool.encoded(identity)), 'result': {'validated': True}}
            record['result_sha256'] = handoff.sha(pool.result_bytes(record['result']))
            migrated = handoff.rekey(pool, record, identity, 'new')
            self.assertEqual(migrated, {**record, 'key': handoff.sha(pool.encoded({**identity, 'binding': 'new'}))})
            for field, value in [('boot_id', 'other'), ('namespace', 'verify'), ('stage', 'analysis')]:
                with self.assertRaises(ValueError):
                    handoff.rekey(pool, record, {**identity, field: value}, 'new')
            corrupt = copy.deepcopy(record); corrupt['result']['validated'] = False
            with self.assertRaises(ValueError):
                handoff.rekey(pool, corrupt, identity, 'new')
            (path/'raw').write_text('tampered')
            with self.assertRaises(ValueError):
                handoff.rekey(pool, record, {**identity, 'inputs': pool.fingerprint([str(path)])}, 'new')
