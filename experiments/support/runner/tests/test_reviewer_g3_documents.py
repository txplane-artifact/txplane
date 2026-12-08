"""Current G3 design binding from executable protocol modules, without Markdown fallback."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import reviewer_g3_evidence as g3


class PublicG3Documents(unittest.TestCase):
    def test_registration_binds_actual_public_documents(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            def put(name, value):
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(value) if isinstance(value, dict) else value)
                return path
            matrix = put('experiments/support/runner/e07_g3_matrix.py', '# G3 matrix\n')
            protocol = put('experiments/support/runner/e07_g3_r04.py', '# G3 protocol\n')
            builds = {}
            for family in ('mixed', 'nr', 'gs'):
                folder = 'builds/'+family
                builds[family] = str(root/folder)
                for name in ('source.patch', 'toolchains.json', 'resolved.json', 'kernel.elf', 'guest.bpa', 'host-driver'):
                    put(folder+'/'+name, '{}')
                put(folder+'/source.json', dict(dirty=False, base_commit='current-source'))
            run = 'docs-binding'
            samples = 'experiments/results/E07/paper/'+run
            for name in ('plan.json', 'registration.json', 'statistics.json', 'request.json'):
                put(samples+'/'+name, '{}')
            for name in ('g3-config.json', 'g3-formal-admission.json', 'g3-formal-admission-audit.json'):
                put('metadata/'+name, '{}')
            for name in ('e07_g3_sampling.py', 'e07_g3_r04_admission.py', 'e07_g3_mixed.py', 'e07_security_oracle.py'):
                put('experiments/support/runner/'+name, '# oracle input\n')
            plan = dict(config=dict(builds=builds, mode='current', protocol_version=4, sampling_revision=2),
                        order=list(range(12)), roles=['steady']*20)
            statistics = dict(status='PASS', acceptance=dict(gaps=['archive-reproduction']),
                              scenario_count=43, schema='test-statistics')
            required = (*g3.admission.SEMANTIC_GATES, 'clean-regression', 'same-mechanism-calibration')
            frozen = dict(r04_admission=dict(gates={name:'PASS' for name in required}))
            binding = dict(raw_inventory={'request.json':g3.release.sha(root/samples/'request.json')})
            with patch.object(g3.sampling, 'replay', return_value=(statistics, {}, plan, frozen)), \
                 patch.object(g3.sampling, 'batch_binding', return_value=binding), \
                 patch.object(g3.release, 'init'), patch.object(g3.release, 'verify'), \
                 patch.object(g3.release, 'add') as add:
                g3.register(root, root/'metadata', run, 'current-source')
            entry = add.call_args.args[2]
            self.assertEqual(entry['design_version'], hashlib.sha256(protocol.read_bytes()).hexdigest())
            recorded = {row['path']:row['sha256'] for row in entry['evidence']['design']['files']}
            for path in (matrix, protocol):
                self.assertEqual(recorded[path.relative_to(root).as_posix()], g3.release.sha(path))
            self.assertEqual(entry['external_gates'][0]['status'], 'pending')
            self.assertFalse((root/'.git').exists())

    def test_missing_current_protocol_cannot_fall_back_to_another_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/'experiments/support/runner').mkdir(parents=True)
            (root/'experiments/support/runner/e07_g3_matrix.py').write_text('# matrix\n')
            (root/'experiments/support/runner/other.py').write_text('# other input\n')
            with self.assertRaisesRegex(ValueError, 'missing or external G3 public design input'):
                g3.design_documents(root)

    def test_document_must_not_escape_source_tree(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as external:
            root = Path(temp)
            (root/'experiments/support/runner').mkdir(parents=True)
            outside = Path(external)/'guide.py'
            outside.write_text('# guide\n')
            (root/'experiments/support/runner/e07_g3_matrix.py').symlink_to(outside)
            (root/'experiments/support/runner/e07_g3_r04.py').write_text('# protocol\n')
            with self.assertRaisesRegex(ValueError, 'missing or external G3 public design input'):
                g3.design_documents(root)


if __name__ == '__main__':
    unittest.main()
