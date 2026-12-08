"""No native run: preserve business suffix while expanding only steady inputs."""
from copy import deepcopy
from pathlib import Path
import json
import unittest
from e09_sampling import expand

ROOT=Path(__file__).resolve().parents[4]

class SamplingTests(unittest.TestCase):
    def test_three_populations_and_suffixes(self):
        for name in ('transfer','counter','coin-split-merge'):
            spec=json.loads((ROOT/f'experiments/e09-application/expected/{name}-v1.json').read_text())
            original=deepcopy(spec);paper=expand(spec,'paper')
            self.assertEqual(spec,original)
            self.assertEqual(paper['sampling'],dict(cold=1,warmup=2,steady=100))
            self.assertEqual(paper['steps'][:3],spec['steps'][:3])
            self.assertEqual(paper['steps'][103:],spec['steps'][11:])
            self.assertTrue(all(v['expect']=='commit' for v in paper['steps'][:103]))
            self.assertEqual([v['name'] for v in paper['steps'][3:103]],['steady-'+str(i) for i in range(100)])
            self.assertEqual(expand(spec,'quick'),original)
            if name=='transfer':
                self.assertTrue(all(a['recipient']==b['caller'] for a,b in zip(paper['steps'][:102],paper['steps'][1:103])))
    def test_refuse_undefined_population(self):
        with self.assertRaises(ValueError):expand({},'paper')
        with self.assertRaises(ValueError):expand({},'stress')

if __name__=='__main__':unittest.main()
