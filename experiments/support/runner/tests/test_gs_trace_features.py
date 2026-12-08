"""Exercise the real GS generator's bound -> static transition in both probes."""
import sys,tempfile,unittest
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from opt009_grant_shape import ROOT,DEFAULT_POINTS,generate_workspace,enable_static_rule
from e07_g3_trace_build import guest_markers

class GrantShapeFeatureTests(unittest.TestCase):
    def test_generated_static_keeps_probe_and_rule_instrumentation(self):
        for trace in (False,True):
            with self.subTest(trace=trace),tempfile.TemporaryDirectory() as directory:
                work=generate_workspace(Path(directory),DEFAULT_POINTS)
                guest_markers(ROOT,work,trace)
                before_rule=(work/'rule.rs').read_bytes()
                before_guest=(work/'guest.rs').read_bytes()
                manifests=list((work/'modules').glob('*/Cargo.toml'))
                before=[tomllib.loads(p.read_text()) for p in manifests]
                enable_static_rule(work)
                self.assertEqual((work/'rule.rs').read_bytes(),before_rule)
                self.assertEqual((work/'guest.rs').read_bytes(),before_guest)
                self.assertEqual(before_rule.count(b'G3TraceGuard::<5>::measure'),int(trace))
                for path,old in zip(manifests,before):
                    now=tomllib.loads(path.read_text())
                    self.assertEqual(set(now['features']['default']),{'static-rule','e07-stage-trace'} if trace else {'static-rule'})
                    self.assertEqual(len(now['features']['default']),2 if trace else 1)
                    self.assertEqual(now['package'],old['package'])
                    self.assertEqual(now['dependencies'],old['dependencies'])

if __name__=='__main__':unittest.main()
