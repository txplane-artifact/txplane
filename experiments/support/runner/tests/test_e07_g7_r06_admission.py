"""Unit fixtures exercise portable G7 strict admission; no experiment results are synthesized."""
from contextlib import ExitStack
from pathlib import Path
import shutil
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import test_control_strict as strict_fixtures
import e07_g7_r06_admission as admission
from control_strict import verify_build
from e05_experiment import inventory, read, write


class PortableStrictAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.fixture = strict_fixtures.StrictGateTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.home
        self.build = self.root/'release'
        shutil.copytree(self.fixture.e04, self.build/'provenance')
        write(self.build/'manifest.json', {'unit_fixture': True})
        self.paths = {'build': self.build, 'strict': self.fixture.run}
        for name in ('semantics','isolation','quick','calibration'):
            self.paths[name] = self.root/name
            write(self.paths[name]/admission.ANCHORS[name], {'unit_fixture': name})
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(admission, 'equivalent_build', return_value={}))
        self.stack.enter_context(patch.object(admission, 'copy_run',
            side_effect=lambda origin, destination, **kwargs: shutil.copytree(origin, destination)))
        # This test isolates packaging. The unchanged full strict oracle is real;
        # the independent G7 semantic/calibration oracles have their own suites.
        self.stack.enter_context(patch.object(admission, 'verify', side_effect=self.verify_strict))
        self.destination = self.root/'package'

    @staticmethod
    def verify_strict(build, semantics, isolation, quick, calibration, strict):
        return dict(status='PASS', evidence_identity={'semantic_anchor': admission.sha(Path(semantics)/'prepare.json')},
                    common_regressions=verify_build(strict, Path(build)/'provenance'))

    def freeze(self):
        directory = self.root/'inputs'
        admission.prepare(directory, **self.paths)
        return admission.freeze(directory, self.destination, self.build)

    def test_freeze_preserves_strict_identity_through_independent_relocation(self):
        original = (self.fixture.run/'summary.txt').read_bytes()
        checked = self.freeze()
        frozen = self.destination/'strict'/self.fixture.run.name
        self.assertEqual((frozen/'summary.txt').read_bytes(), original)
        self.assertEqual(read(self.destination/'seal.json')['strict_run_name'], self.fixture.run.name)
        moved = self.root/'independent'/'renamed-package'
        shutil.copytree(self.destination, moved)
        shutil.rmtree(self.fixture.run)
        shutil.rmtree(self.destination)
        self.assertEqual(admission.verify_package(moved, self.build), checked)

    def test_changed_strict_bytes_cannot_pass_the_package_seal(self):
        self.freeze()
        strict = self.destination/'strict'/self.fixture.run.name
        (strict/'summary.txt').write_text('altered unit fixture')
        with self.assertRaisesRegex(ValueError, 'package changed'):
            admission.verify_package(self.destination, self.build)

    def test_direct_full_package_replays_without_a_quick_directory(self):
        self.paths.pop('quick')
        checked = self.freeze()
        seal = read(self.destination/'seal.json')
        self.assertEqual(seal['schema'], admission.DIRECT_SCHEMA)
        self.assertFalse((self.destination/'quick').exists())
        moved = self.root/'relocated'
        self.destination.rename(moved)
        self.assertEqual(admission.verify_package(moved, self.build), checked)
        (moved/'quick').mkdir()
        with self.assertRaisesRegex(ValueError, 'unexpected quick'):
            admission.verify_package(moved, self.build)

    def test_consistent_inventory_still_requires_the_full_strict_oracle(self):
        self.freeze()
        (self.destination/'strict'/self.fixture.run.name/'components.log').write_text('PASS\n')
        seal = read(self.destination/'seal.json')
        seal['files'] = {n:h for n,h in inventory(self.destination).items() if n != 'seal.json'}
        write(self.destination/'seal.json', seal)
        with self.assertRaisesRegex(ValueError, 'strict T1-T10'):
            admission.verify_package(self.destination, self.build)

    def test_strict_run_name_cannot_escape_the_package(self):
        self.freeze()
        original = read(self.destination/'seal.json')
        for name in ('', '.', '..', '../run-test', 'nested/run-test', '/tmp/run-test', None):
            with self.subTest(name=name):
                write(self.destination/'seal.json', dict(original, strict_run_name=name))
                with self.assertRaisesRegex(ValueError, 'strict run name'):
                    admission.verify_package(self.destination, self.build)

    def test_legacy_flat_package_keeps_its_existing_strict_validation(self):
        # A legacy package could only qualify when the original run was named strict.
        strict = self.root/'legacy-input'/'strict'
        self.fixture.run = strict
        self.fixture.make_run()
        self.paths['strict'] = strict
        checked = self.freeze()
        nested = self.destination/'strict'/'strict'
        temporary = self.root/'strict-copy'
        shutil.move(nested, temporary)
        (self.destination/'strict').rmdir()
        shutil.move(temporary, self.destination/'strict')
        seal = read(self.destination/'seal.json')
        seal['schema'] = 'txplane.r06.g7.admission-package.v1'
        seal.pop('strict_run_name')
        seal['files'] = {n:h for n,h in inventory(self.destination).items() if n != 'seal.json'}
        write(self.destination/'seal.json', seal)
        self.assertEqual(admission.verify_package(self.destination, self.build), checked)


if __name__ == '__main__':
    unittest.main()
