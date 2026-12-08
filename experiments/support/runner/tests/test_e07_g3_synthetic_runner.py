import json,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g3_synthetic import parameters,make_request,PLACEMENTS
from e07_g3_matrix import encode_synthetic_root,synthetic_inputs
class SyntheticRunnerTests(unittest.TestCase):
    def test_exact_parameter_sizes(self):
        for s in (64,128,256,512,1024,2048,4096,8192):
            for root,h in ((True,64),(False,24)):
                p=parameters(s,root)
                self.assertEqual(sum(256 if t=='bytes256' else 4 for t in p),h+s)
                self.assertLessEqual(len(p)+1,128)
        for s in (0,65,8196):
            with self.assertRaises(ValueError):parameters(s,True)
    def test_location_and_negative_recovery(self):
        with tempfile.TemporaryDirectory() as d:
            b=Path(d);(b/'resolved.json').write_text(json.dumps(dict(schema='txplane.e07.g3-synthetic-build.v1',s=1024)))
            (b/'workspace-plain').mkdir();(b/'workspace-plain/guest.rs').write_text('fixture')
            for name in ['plain.bpa','static.bpa','synthetic.txar']+[p+suffix for p in PLACEMENTS for suffix in ('.elf','-symbols.txt')]:(b/name).write_bytes(name.encode())
            for p in PLACEMENTS:
                req,meta=make_request(b,p,n=8,negative=True)
                v=req['vectors'][0];steps=v['recipe']['steps']
                self.assertEqual(v['recipe']['parameters'],dict(S=1024,R=64,N=8,state_object_id=101))
                self.assertEqual([s['role'] for s in steps],['negative','recovery'])
                expected=encode_synthetic_root(synthetic_inputs(1024,64,8,transaction_index=1),bytes(24))[24:]
                self.assertEqual(bytes.fromhex(steps[1]['payload_hex']),expected)
                bad=bytes.fromhex(steps[0]['payload_hex'])
                original=encode_synthetic_root(synthetic_inputs(1024,64,8,transaction_index=0),bytes(24))[24:]
                self.assertEqual(sum(x!=y for x,y in zip(bad,original)),1)
                self.assertNotEqual(bad[8:12],expected[8:12], 'recovery must use a new transaction seed')
                self.assertEqual(len(req['artifacts']['security_modules']),0 if p=='contract-static' else 1)
if __name__=='__main__':unittest.main()
