import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths
from build_tools import ledger_benchmark_build as build


class LedgerAdapterTests(unittest.TestCase):
    def test_recipes_and_backend_keys(self):
        for backend, expected in [('software-mmu', 'riscv32-vm'), ('host-mmu', 'riscv32-vm,host-mmu')]:
            with tempfile.TemporaryDirectory() as folder, patch.object(build, 'validate_environment'), patch.object(build, 'preflight', return_value={}), patch.object(build, 'tool_identity', return_value={}), patch.object(build, 'LedgerComponents') as factory:
                factory.return_value.records = []
                out = Path(folder) / 'build.json'
                build.prepare(out, backend)
                calls = factory.return_value.acquire.call_args_list
                self.assertEqual([c.args[0] for c in calls], ['kernel-ledger', 'ledger-fib', 'ledger-loadgen'])
                argv = calls[-1].args[2]['argv']
                self.assertEqual(argv[argv.index('--features') + 1], expected)
                self.assertIn('fib.bpa.provenance.json', calls[1].args[3])
                self.assertEqual(json.loads(out.read_text())['memory_backend'], backend)
                self.assertIn('scripts/build_tools/ledger_benchmark_build.py', calls[0].kwargs['extra'])

    def test_materialized_abi_is_rechecked(self):
        instance = build.LedgerComponents(build.ROOT, {})
        with patch.object(build.subprocess, 'check_output', side_effect=['old-abi', 'new-abi']), patch.object(build.Components, 'identity', return_value=('key', {})) as parent:
            instance.identity('ledger-fib', [], {})
            instance.identity('ledger-fib', [], {})
            self.assertEqual([call.args[2]['module_input'] for call in parent.call_args_list], ['old-abi', 'new-abi'])

    def test_force_rebuild_forwarded(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(build, 'validate_environment'), patch.object(build, 'preflight', return_value={}), patch.object(build, 'tool_identity', return_value={}), patch.object(build, 'LedgerComponents') as factory:
            factory.return_value.records = []
            build.prepare(Path(folder)/'build.json', 'software-mmu', True)
            self.assertTrue(factory.call_args.kwargs['rebuild'])


if __name__ == '__main__':
    unittest.main()
