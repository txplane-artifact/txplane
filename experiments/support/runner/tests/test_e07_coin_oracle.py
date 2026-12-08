"""Fault injection into the independent ledger oracle; never invokes Coin core."""
import copy
from pathlib import Path
import sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_coin import verify

def sample():
    data=(b'E7G4'+bytes(28)+(1000).to_bytes(8,'little')).hex()
    return dict(operation=1,count=1,diagnostic=False,fallback_count=0,
        probe_compiled=dict(chain=False,vm=False,host_cost=False),transactions=[dict(batch=0,rollback_equal=False,
        after=[dict(id=10000,type=0x434f0001,owner='address:0x'+(43).to_bytes(8,'little').hex()+'00'*24,data_hex=data,version=1)],
        receipt=dict(status='Committed',raw_status='Committed',failure=None,changed_objects=[10000],created_objects=[],deleted_objects=[],events=[],returned_hex='01000000'))])
class CoinOracleTests(unittest.TestCase):
    def test_transfer_effect(self):self.assertEqual(verify(sample())[0]['status'],'Committed')
    def test_corrupt_balance_is_rejected(self):
        v=sample();v['transactions'][0]['after'][0]['data_hex']=v['transactions'][0]['after'][0]['data_hex'][:-16]+'00'*8
        with self.assertRaises(AssertionError):verify(v)
    def test_unexpected_metadata_write_is_rejected(self):
        v=sample();v['transactions'][0]['receipt']['changed_objects'].append(9002)
        with self.assertRaises(AssertionError):verify(v)
    def test_wrong_recipient_is_rejected(self):
        v=sample();v['transactions'][0]['after'][0]['owner']='account:42'
        with self.assertRaises(AssertionError):verify(v)
    def test_unexpected_authority_failure_is_not_resource_success(self):
        v=sample();v['count']=64;r=v['transactions'][0];r['rollback_equal']=True
        r['receipt'].update(status='Rejected',failure=dict(error_code=0x434f1002),trace=[])
        with self.assertRaises(AssertionError):verify(v)
    def test_failure_with_partial_state_is_rejected(self):
        v=sample();v['count']=64;r=v['transactions'][0]
        r['receipt'].update(status='Rejected',failure=dict(error_code=0x434f1003),trace=[])
        with self.assertRaises(AssertionError):verify(v)
    def test_formal_probe_artifact_is_rejected(self):
        v=sample();v['probe_compiled']['vm']=True
        with self.assertRaises(AssertionError):verify(v)
if __name__=='__main__':unittest.main()
