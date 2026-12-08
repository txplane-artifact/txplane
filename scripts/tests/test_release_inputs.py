"""Reject missing, corrupted and escaping publication inputs and lost notices."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

import script_test_paths

spec = importlib.util.spec_from_file_location('release_inputs', (script_test_paths.SCRIPTS / 'check-release-inputs.py'))
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)


class ReleaseInputsTests(unittest.TestCase):
    def fixture(self, root):
        dataset = 'experiments/publication/current'
        batch = root/dataset
        (batch/'data').mkdir(parents=True)
        (batch/'paper/figures').mkdir(parents=True)
        raw = batch/'data/input.csv'
        raw.write_bytes(b'value\n7\n')
        output = batch/'paper/figures/test.png'
        output.write_bytes(b'frozen-output')
        source = {raw.relative_to(root).as_posix():checks.digest(raw)}
        manifest = dict(schema='txplane.paper-figures-manifest.v1', dataset=dataset, inputs_sha256=source,
                        artifacts={'figure':dict(inputs=source, outputs={'figures/test.png':checks.digest(output)})})
        (batch/'paper-inputs.json').write_text(json.dumps(dict(schema='txplane.paper-inputs.v1',inputs={'source':'data/input.csv'})))
        (batch/'paper/figures_manifest.json').write_text(json.dumps(manifest))
        return dataset, raw, output, manifest

    def test_complete_current_dataset_is_verifiable_without_git(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp);dataset, *_ = self.fixture(root)
            self.assertEqual(checks.verify_dataset(root, dataset),dict(artifacts=1,inputs=1,frozen_outputs=1))
            self.assertFalse((root/'.git').exists())

    def test_e08_build_path_is_checked_even_when_the_digest_matches(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            dataset, raw, _, manifest = self.fixture(root)
            batch = root/dataset
            (batch/'paper-inputs.json').write_text(json.dumps(dict(
                schema='txplane.paper-inputs.v1', inputs={'crossover_csv': 'data/input.csv'})))
            env = raw.with_name('environment.json')
            for build in ('experiments/results/E08/build', '/home/operator/build', 'experiments/results/../private'):
                with self.subTest(build=build):
                    env.write_text(json.dumps({'build': build}))
                    manifest['inputs_sha256'][env.relative_to(root).as_posix()] = checks.digest(env)
                    (batch/'paper/figures_manifest.json').write_text(json.dumps(manifest))
                    if build == 'experiments/results/E08/build':
                        self.assertEqual(checks.verify_dataset(root, dataset)['inputs'], 2)
                    else:
                        with self.assertRaisesRegex(ValueError, 'checkout-relative'):
                            checks.verify_dataset(root, dataset)

    def test_missing_input_is_not_satisfied_by_its_manifest(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp);dataset, raw, *_ = self.fixture(root);raw.unlink()
            with self.assertRaisesRegex(ValueError, 'missing dataset reference'):
                checks.verify_dataset(root,dataset)

    def test_corrupt_input_and_output_cannot_inherit_success(self):
        for role in ('input','output'):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as temp:
                root=Path(temp);dataset,raw,out,_=self.fixture(root)
                (raw if role=='input' else out).write_bytes(b'changed')
                with self.assertRaisesRegex(ValueError,'digest mismatch'):
                    checks.verify_dataset(root,dataset)

    def test_missing_frozen_output_is_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);dataset,_,out,_=self.fixture(root);out.unlink()
            with self.assertRaisesRegex(ValueError,'missing or external input'):
                checks.verify_dataset(root,dataset)

    def test_dataset_and_symlink_cannot_escape_delivery(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            root=Path(temp);dataset,raw,*_=self.fixture(root)
            other=Path(outside)/'other.csv';other.write_bytes(raw.read_bytes());raw.unlink();raw.symlink_to(other)
            with self.assertRaisesRegex(ValueError,'missing dataset reference'):
                checks.verify_dataset(root,dataset)
            with self.assertRaisesRegex(ValueError,'unsafe input path'):
                checks.contained(root,'../outside')

    def test_vm_fixture_notice_is_verified(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            assets = root/'vm/tests/assets'
            assets.mkdir(parents=True)
            notice = assets/'LICENSE-MIT'
            with self.assertRaisesRegex(ValueError, 'missing or external input.*LICENSE-MIT'):
                checks.verify_vm_fixtures(root)
            notice.write_text('MIT License')
            with self.assertRaisesRegex(ValueError, 'digest mismatch.*LICENSE-MIT'):
                checks.verify_vm_fixtures(root)
            notice.write_bytes((checks.ROOT/'vm/tests/assets/LICENSE-MIT').read_bytes())
            self.assertEqual(checks.verify_vm_fixtures(root), {'prebuilt_binaries': 0})

    def test_vm_fixture_tree_rejects_prebuilt_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            assets = root/'vm/tests/assets'
            nested = assets/'nested'
            nested.mkdir(parents=True)
            (assets/'LICENSE-MIT').write_bytes((checks.ROOT/'vm/tests/assets/LICENSE-MIT').read_bytes())
            for name in ('example.ELF', 'example.so', 'example.bpa'):
                with self.subTest(name=name):
                    artifact = nested/name
                    artifact.touch()
                    with self.assertRaisesRegex(ValueError, 'prebuilt VM fixture present'):
                        checks.verify_vm_fixtures(root)
                    artifact.unlink()
            core = root/'chain/rv32-core'
            core.mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, 'retired interpreter present'):
                checks.verify_vm_fixtures(root)


if __name__ == '__main__':
    unittest.main()
