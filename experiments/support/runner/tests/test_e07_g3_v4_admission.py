import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g3_v4_admission import PROFILE, audit_matrix, check_provider
from e07_g3_matrix import PLACEMENTS

class V4AdmissionTests(unittest.TestCase):
    def test_all_27_points_fit_actual_profile(self):
        rows=audit_matrix(PROFILE)
        self.assertEqual(len(rows),27)
        gs={r['scenario']:r['estimated_history_demand'] for r in rows}
        self.assertEqual(gs['GS-64x1']['grant_history'],128)
        self.assertEqual(gs['GS-16x8']['write_epoch_history'],136)
        self.assertEqual(gs['GS-16x8']['grant_history'],144)
    def test_capacity_rejects_history_exhaustion(self):
        for budget,value in [('grant_history',100),('write_epoch_history',100),('call_bytes',256),('frame_history',12)]:
            with self.subTest(budget=budget):
                with self.assertRaises(ValueError):audit_matrix(dict(PROFILE,**{budget:value}))
    def test_no_placeholder_module_or_v3_relabelling(self):
        for placement in PLACEMENTS:
            evidence=dict(semantic_position=placement,security_abi=4,
                provider_kind='module' if placement=='kernel-module' else 'none' if placement=='contract-static' else 'builtin',
                security_imports=['module.txar'] if placement=='kernel-module' else [],
                binding_verified=True,execution_verified=True,identity_evidence=['trace.json'])
            check_provider(placement,evidence)
            for update in (dict(security_abi=3),dict(execution_verified=False),dict(binding_verified=False),dict(identity_evidence=[])):
                with self.assertRaises(ValueError):check_provider(placement,dict(evidence,**update))
            with self.assertRaises(ValueError):check_provider(placement,dict(evidence,security_imports=[] if placement=='kernel-module' else ['unused.txar']))

if __name__=='__main__':unittest.main()
