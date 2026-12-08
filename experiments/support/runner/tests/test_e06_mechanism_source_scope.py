"""Observed-path proofs must bind the source of newly classified paths."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import test_e06_mechanisms as fixtures
from e06_mechanisms import analyze
from t6_scan import encoded, sha


class SourceScopeTests(unittest.TestCase):
    def test_missing_classified_context_or_encoder_source_is_not_a_proof(self):
        for path in (
            'kernel/src/hcall/context.rs',
            'kernel/src/pmp/mod.rs',
            'common/txplane_abi/src/protocol/stable_v1/records/ledger/mod.rs',
            'common/txplane_abi/src/protocol/stable_v1/records/effect/mod.rs',
        ):
            with self.subTest(path=path):
                samples, bindings = fixtures.MechanismProofTests().invoke_evidence()
                # Even an internally consistent build inventory cannot omit a
                # source whose semantics supply the claimed classification.
                for binding in bindings:
                    binding['source_files'].pop(path, None)
                    binding['build']['source_files_sha256'] = sha(encoded(binding['source_files']))
                with self.assertRaisesRegex(ValueError, 'mechanism source inventory drift'):
                    analyze(samples, bindings=bindings)

    def test_partial_proof_exposes_exact_remaining_sites_without_raw_rescan(self):
        from e06_mechanisms import observe, reconcile
        samples, bindings = fixtures.MechanismProofTests().invoke_evidence()
        evidence = observe(samples, bindings=bindings)
        evidence[1]['patterns'][0]['unclassified_sites'] = ['chain.vm_execute', 'service.residual']
        result = reconcile(evidence, details=False)
        row = result['populations'][0]
        self.assertEqual(row.get('unclassified_sites'), {'chain.vm_execute': 1, 'service.residual': 1})
        self.assertEqual(result['status'], 'PARTIAL')
        self.assertFalse(result['all_mechanisms_complete'])
        self.assertNotIn('transactions', result)


if __name__ == '__main__':
    unittest.main()
