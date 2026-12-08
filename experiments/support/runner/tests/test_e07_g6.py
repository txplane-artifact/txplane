"""G6 verifier mutations on local unit inputs, not measured experiment evidence."""
import copy
from pathlib import Path
import sys
import unittest

SUPPORT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(SUPPORT))
import e07_g6_experiment as g6
from fixtures_g6 import sequence

class G6EvidenceTests(unittest.TestCase):
    def test_cross_revision_manifest_cannot_enter_current_sampling(self):
        with self.assertRaisesRegex(ValueError, 'verifier archived with the batch'):
            g6.current_build({'schema': 'txplane.e07-g6.build.v2'})

    def test_compile_mode_and_probe_are_separate(self):
        self.assertEqual(set(g6.features('reuse-count'))-set(g6.features('reuse-off')),
                         {'e07-artifact-cache-count'})
        self.assertNotIn('e07-probe-count',g6.features('reuse-count'))
        self.assertNotIn('e07-artifact-cache-reuse',g6.features('bypass-off'))

    def test_cache_evidence_mutations_are_rejected(self):
        v=sequence();g6.check(v,'reuse','count',True)
        def hit(x): x['transactions'][2]['receipt']['cache']['cache_hits']=0
        def entries(x): x['artifact_cache_experiment']['rows'][0]['after']['entries']=0
        def identity(x): x['artifact_cache_experiment']['rows'][0]['after']['reuse_verified_identity']=True
        def omission(x): x['artifact_cache_experiment']['rows'].pop()
        def fail(x): x['terminal_status']='unexpected-rejection'
        def count(x): x['artifact_cache_experiment']['rows'][0]['after']['counts']['cold_constructions']+=1
        for mutate in (hit,entries,identity,omission,fail,count):
            changed=copy.deepcopy(v); mutate(changed)
            with self.subTest(mutate=mutate.__name__),self.assertRaises(ValueError):
                g6.check(changed,'reuse','count',True)

if __name__=='__main__':unittest.main()
