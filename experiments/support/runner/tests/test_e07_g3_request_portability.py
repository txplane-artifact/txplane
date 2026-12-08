from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from e07_g3_mixed_replay import portable_inputs
from e07_g3_r04_admission import relocated_build_artifact


class RequestPortability(unittest.TestCase):
    def reference(self, prefix='/original'):
        return dict(recipe=dict(parameters=dict(security_build=dict(
            path=prefix+'/build/resolved.json', sha256='a'*64, security_abi=4))))

    def test_recognized_manifest_locator_moves_without_changing_raw(self):
        original = self.reference()
        before = deepcopy(original)
        self.assertEqual(portable_inputs(original), portable_inputs(self.reference('/retrieved')))
        self.assertEqual(original, before)

    def test_manifest_identity_and_abi_are_not_normalized_away(self):
        expected = portable_inputs(self.reference())
        for key,value in (('sha256','b'*64),('security_abi',5),('path','/retrieved/other.json')):
            actual = self.reference('/retrieved')
            actual['recipe']['parameters']['security_build'][key] = value
            self.assertNotEqual(portable_inputs(actual), expected)

    def test_unknown_shapes_and_abi_types_preserve_absolute_locator(self):
        for extra in ({'unregistered':True}, {'security_abi':4.0}, {'security_abi':True}):
            actual = self.reference()['recipe']['parameters']['security_build']
            actual.update(extra)
            self.assertEqual(portable_inputs(actual)['path'], actual['path'])

    def test_ordinary_artifact_relocation_is_unchanged(self):
        self.assertEqual(portable_inputs(dict(path='/one/kernel.elf',sha256='c'*64)),
                         portable_inputs(dict(path='/two/kernel.elf',sha256='c'*64)))

    def test_artifact_resolution_reads_only_the_registered_package(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            artifact = root/'guest.bpa'
            artifact.write_bytes(b'fixed package artifact')
            relocated = relocated_build_artifact('/absent/build/guest.bpa','/absent/build',root)
            self.assertEqual(relocated.read_bytes(), b'fixed package artifact')
            with self.assertRaisesRegex(ValueError, 'outside registered'):
                relocated_build_artifact('/another/build/guest.bpa','/absent/build',root)
            with self.assertRaises(ValueError):
                relocated_build_artifact('/absent/build/../guest.bpa','/absent/build',root)

    def test_artifact_resolution_cannot_follow_an_external_alias(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            build = root/'build'
            build.mkdir()
            (root/'outside').write_bytes(b'outside')
            (build/'guest.bpa').symlink_to(root/'outside')
            with self.assertRaisesRegex(ValueError, 'escapes'):
                relocated_build_artifact('/original/guest.bpa','/original',build)


if __name__ == '__main__':
    unittest.main()
