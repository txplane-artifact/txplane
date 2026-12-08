"""SDK public Make entrypoints must explicitly select the user target profile."""
import subprocess
import unittest

import script_test_paths

ROOT = script_test_paths.ROOT


class ContractTargetProfileTests(unittest.TestCase):
    def test_perf_pack_and_verify_use_selected_target(self):
        for example in ('txplane_perf_counter', 'txplane_perf_business'):
            for profile in ('stable-v1', 'format-only'):
                with self.subTest(example=example, profile=profile):
                    # Skip module recipes; exercise the actual top-level pack/verify command.
                    module = 'shared_counter' if example.endswith('counter') else 'business_coin'
                    result = subprocess.run(['make', '-n', '-C', str(ROOT/'contract-examples'/example),
                                             '-o', module, 'verify-bpa', f'TXPLANE_TARGET_PROFILE={profile}'],
                                            capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if profile == 'stable-v1':
                        self.assertGreaterEqual(result.stdout.count('--target-profile stable-v1'), 2)
                    else:
                        self.assertNotIn('--target-profile', result.stdout)

    def dry_run(self, directory, target, *options):
        # Recursive Make recipes run even under -n. Omit module prerequisites
        # here; metadata is inspected separately, without executing the reuse gate.
        skip = ['-o', 'modules/fib'] if directory == 'contract-examples/txplane_fib_entry' else []
        result = subprocess.run(['make', '-n', *skip, '-C', str(ROOT/directory), target, *options],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_public_metadata_pack_and_verify_check_stable_target(self):
        output = self.dry_run('contract-examples/txplane_fib_entry', 'verify-bpa')
        output += self.dry_run('contract-examples/txplane_fib_entry/modules/fib', 'meta')
        flattened = output.replace('\\\n', ' ')
        commands = [line for line in flattened.splitlines()
                    if ('--des both' in line or ') pack ' in line or 'run-in-tree.sh pack ' in line
                        or 'run-in-tree.sh verify ' in line)]
        self.assertGreaterEqual(len(commands), 3, output)
        for command in commands:
            self.assertIn('--target-profile stable-v1', command)

    def test_format_only_is_an_explicit_escape_for_negative_fixtures(self):
        output = self.dry_run('contract-examples/txplane_fib_entry', 'verify-bpa',
                              'TXPLANE_TARGET_PROFILE=format-only')
        self.assertNotIn('--target-profile stable-v1', output)

    def test_unknown_profile_fails_early(self):
        result = subprocess.run(['make', '-n', '-C', str(ROOT/'contract-examples/txplane_fib_entry'),
                                 'bpa', 'TXPLANE_TARGET_PROFILE=typo'], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('TXPLANE_TARGET_PROFILE', result.stderr)


if __name__ == '__main__':
    unittest.main()
