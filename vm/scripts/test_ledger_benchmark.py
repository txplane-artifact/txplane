"""Exercise the real benchmark shell entry with isolated load-generator outputs."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
ENTRY = ROOT / 'chain/txplane-chain/scripts/e2e-benchmark-prelink.sh'


class BenchmarkTests(unittest.TestCase):
    def run_entry(self, mode='pass', args=()):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / 'target/release/txplane-ledger-loadgen'
            binary.parent.mkdir(parents=True)
            binary.write_text('''#!/usr/bin/env python3
import csv, os, sys
args = sys.argv[1:]
assert '--events' not in args and '--result-bytes' not in args
assert args[args.index('--guest')+1] == 'fib'
mode = os.environ['TEST_MODE']
if mode == 'exit': sys.exit(7)
count = int(args[args.index('--count')+1])
rows = [('deploy', 'committed')] + [('invoke', 'committed')] * count
if mode == 'missing': rows.pop()
if mode == 'rejected': rows[-1] = ('invoke', 'rejected:InvalidTransaction')
with open(args[args.index('--samples')+1], 'w') as f:
    writer = csv.writer(f)
    writer.writerow(['kind', 'status'])
    writer.writerows(rows)
print('TXPLANE_LOADGEN_RESULT status=PASS backend=TxPlaneRv32 configured_backend_count=1 '
      'fallback_count=0 source=single_backend_router transactions=%d committed=%d native_instructions=%d'
      % (len(rows), len(rows), 0 if mode == 'zero' else 123))
''')
            binary.chmod(0o755)
            artifact = root / 'artifact'
            artifact.write_bytes(b'test artifact')
            return subprocess.run(['bash', str(ENTRY), '--minikernel', '--skip-build',
                '--count', '3', '--out', str(root / 'results'), *args],
                env=os.environ | {'CARGO_TARGET_DIR': str(root / 'target'),
                    'TXPLANE_RISCV32_KERNEL': str(artifact), 'TXPLANE_FIB_BPA': str(artifact),
                    'TEST_MODE': mode}, capture_output=True, text=True, timeout=15)

    def test_real_guest_arguments_and_evidence(self):
        result = self.run_entry()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('benchmark passed', result.stdout)

    def test_rejects_incomplete_fake_success_and_preserves_failure(self):
        for mode in ('missing', 'rejected', 'zero', 'exit'):
            with self.subTest(mode=mode):
                result = self.run_entry(mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn('benchmark passed', result.stdout)
                if mode == 'exit':
                    self.assertEqual(result.returncode, 7)

    def test_retired_modes_fail_explicitly(self):
        for args in (('--guest', 'fixture'), ('--events', '2'), ('--keep-node',)):
            result = self.run_entry(args=args)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn('retired', result.stderr)


if __name__ == '__main__':
    unittest.main()
