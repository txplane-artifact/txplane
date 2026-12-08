import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_security_v2 import expected,jobs,VARIANTS,NAMES
class SecurityV2Tests(unittest.TestCase):
    def test_bypass_is_an_explicit_counterfactual(self):
        self.assertEqual(expected('static-bypass','bypass',100,'negative'),('commit',7))
        self.assertEqual(expected('contract-static','reentry',100,'negative'),('reject',77))
    def test_context_failures_are_not_reentry_detections(self):
        for variant in ('static-missing','static-corrupt','static-forge'):
            self.assertEqual(expected(variant,'security-context',1,'negative'),('reject',78))
            self.assertEqual(expected(variant,'security-context',200,'recovery'),('commit',7))
    def test_every_entry_has_negative_coverage(self):
        matrix=jobs('acceptance')
        self.assertEqual({(j['variant'],j['root']) for j in matrix if j['kind']=='reentry'}, {(v,n) for v in VARIANTS for n in NAMES})
    def test_negative_artifacts_never_enter_performance(self):
        matrix=jobs('paper');self.assertEqual(len(matrix),150)
        self.assertTrue(all(j['variant'] in VARIANTS and j['probe']=='off' and j['op'] in (1,8,18) for j in matrix))
        for cohort in ('binding','placement'):
            self.assertEqual({j['block'] for j in matrix if j['cohort']==cohort},set(range(10)))

class NegativeOffTests(unittest.TestCase):
    def test_negative_off_covers_trace_artifacts_without_runtime_injection(self):
        matrix=jobs('negative-off')
        expected_jobs={(j['variant'],j['kind'],j['op'],j['root']) for j in jobs('acceptance')
                       if j['kind'] not in ('equivalence','runtime-context')}
        self.assertEqual(len(matrix),36)
        self.assertEqual({(j['variant'],j['kind'],j['op'],j['root']) for j in matrix},expected_jobs)
        self.assertTrue(all(j['probe']=='off' for j in matrix))

    def test_build_revision_feature_sets_are_checked(self):
        import json,tempfile
        from e07_security import check_build, VARIANTS as BUILD_VARIANTS
        features=['e07-reference-paths','e07-host','e07-static']
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)
            manifest=dict(schema='txplane.e07.security-build.v1',variants=list(BUILD_VARIANTS),files={},experiment_revision='v2')
            (path/'resolved.json').write_text(json.dumps(manifest))
            def commands(fs):
                (path/'commands.json').write_text(json.dumps([dict(argv=['make','FEATURES='+f],exit_code=0,outcome='finished') for f in fs]))
            commands(features)
            with self.assertRaisesRegex(ValueError,'compile options'):check_build(path)
            commands(features+['','e07-static-context-missing','e07-static-context-corrupt'])
            self.assertEqual(check_build(path)['experiment_revision'],'v2')
            commands(features+['','e07-static-context-missing','e07-static-context-corrupt','unknown'])
            with self.assertRaisesRegex(ValueError,'compile options'):check_build(path)

if __name__=='__main__':unittest.main()
