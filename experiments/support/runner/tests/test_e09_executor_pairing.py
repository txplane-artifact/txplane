"""Cargo output paths are not scientific controls; effective choices still are."""
import unittest

from e09_executor import paired_build_command


class PairingTests(unittest.TestCase):
    def setUp(self):
        self.off = ['cargo', 'build', '--release', '--offline', '--locked',
                    '--manifest-path', '/source/adapter/Cargo.toml',
                    '--target', 'x86_64-unknown-linux-gnu', '--target-dir', '/cache/off',
                    '--no-default-features', '--features', 'software-mmu-only',
                    '--bin', 'txplane-e09', '--message-format=json-render-diagnostics']

    def test_separate_off_and_pgo_output_paths_are_paired_without_changing_records(self):
        original = self.off[:]
        on = self.off[:]
        on[on.index('--target-dir') + 1] = '/cache/use-profile-digest'
        self.assertEqual(paired_build_command(self.off), paired_build_command(on))
        self.assertEqual(self.off, original)
        self.assertEqual(on[on.index('--target-dir') + 1], '/cache/use-profile-digest')

    def test_manifest_target_features_binary_and_extra_options_remain_controls(self):
        for option, value in (('--manifest-path', '/other/adapter/Cargo.toml'),
                              ('--target', 'aarch64-unknown-linux-gnu'),
                              ('--features', 'host-mmu-only'), ('--bin', 'other')):
            changed = self.off[:]
            changed[changed.index(option) + 1] = value
            with self.subTest(option=option):
                self.assertNotEqual(paired_build_command(self.off), paired_build_command(changed))
        for changed in (self.off + ['--profile', 'test'],
                        [x for x in self.off if x != '--no-default-features'],
                        [x for x in self.off if x != '--locked']):
            self.assertNotEqual(paired_build_command(self.off), paired_build_command(changed))

    def test_duplicate_or_missing_output_operand_fails(self):
        for command in (self.off + ['--target-dir', '/ambiguous'],
                        ['cargo', 'build', '--target-dir'],
                        ['cargo', 'build', '--target-dir', '--release'],
                        ['cargo', 'build', '--target-dir', '']):
            with self.subTest(command=command), self.assertRaises(ValueError):
                paired_build_command(command)

    def test_legacy_recipes_without_explicit_directory_are_unchanged(self):
        command = ['cargo', 'build', '--release', '--features', 'software-mmu-only']
        self.assertEqual(paired_build_command(command), command)


if __name__ == '__main__':
    unittest.main()
