"""Protocol counterfactuals must fail even when JSONL seals are recomputed."""
import copy,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_security_oracle import OPS,validate_request
from e07_security_paired import interval

def request():
    return {'vectors':[dict(id=f'op-{op}',probe='trace',trace_scope='security-only',setup='history',recipe=dict(steps=[dict(role='cold' if i==0 else 'recovery' if i==1 else 'sample',payload_hex=(1 if i==1 else op).to_bytes(4,'little').hex(),module='e07_a',function='run',objects=[],limit=100000000,transaction_id=1000+i) for i in range(5)])) for op in OPS]}
class ProtocolTests(unittest.TestCase):
    def test_original(self):validate_request(request())
    def test_relabelled_work_cannot_pass(self):
        mutations=[lambda r:r['vectors'].pop(),
          lambda r:r['vectors'][1]['recipe']['steps'][0].update(payload_hex='01000000'),
          lambda r:r['vectors'][0]['recipe']['steps'][1].update(role='sample'),
          lambda r:r['vectors'][0]['recipe']['steps'].pop(),
          lambda r:r['vectors'][0].update(probe='off'),
          lambda r:r['vectors'][0]['recipe']['steps'][2].update(function='bypass')]
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                value=request();mutate(value)
                with self.assertRaises(ValueError):validate_request(value)
    def test_paired_offset_not_between_group_variance(self):
        # Paired block offsets can be constant despite huge machine drift.
        a=[1,10,100,1000];b=[x+2 for x in a]
        self.assertEqual(interval([y-x for x,y in zip(a,b)]),(2,2,2))
if __name__=='__main__':unittest.main()
