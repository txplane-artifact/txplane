"""Mutation checks for fault acceptance; producer rejection alone is insufficient."""
import copy,unittest
from pathlib import Path
from unittest.mock import patch
import e07_g3_context_faults as faults
from opt009_grant_shape_oracle import expected_transition

def fixture():
    objects=[dict(id=i,value=dict(type=t,owner=42,version=1,bytes=list(v.to_bytes(4,'little')))) for i,t,v in ((101,61447,10),(102,61447,11),(201,61448,1),(202,61448,2))]
    before=dict(objects=objects,gas=dict(balance=1000,version=1))
    after=dict(objects=copy.deepcopy(objects),gas=dict(balance=990,version=2))
    bad=dict(before=before,after=after,receipt=dict(status='Rejected(UserError)',failure=dict(code=77),changed=[],created=[],deleted=[],events=[],gas=10,fee=dict(amount=10),trace=[]),observations=dict(vm=[dict(kind='EcallEnter',call=0x708,sequence=1,view=4,generation=3),dict(kind='MemoryPublished',pages=[dict(view=1,slot=1,va=4,object=9)]),dict(kind='ObjectStore',mode='User',sequence=2,view=1,owner=1,access_address=4*4096,ids=[9],output=[11,0,0,0]),dict(kind='EcallEnter',call=0x708,sequence=3,view=5,generation=4)]))
    expected,checksum,changed=expected_transition(objects,4,1)
    good=dict(before=copy.deepcopy(after),after=dict(objects=[dict(id=i,value=v) for i,v in expected.items()],gas=dict(balance=980,version=3)),receipt=dict(status='Committed',failure=None,changed=changed,created=[],deleted=[],events=[],gas=10,fee=dict(amount=10),trace=['txplane-suite4-result-v1;returned='+checksum.to_bytes(4,'little').hex()]))
    return [{},dict(executions=[dict(execution=bad),dict(execution=good)]),{}]

class ContextFaultOracleTests(unittest.TestCase):
    def check(self,rows):
        with patch.object(faults,'transcript',return_value=(rows,{})),patch.object(faults,'sha',return_value='fixture'):
            return faults.verify(Path('/unused'),'grant-shape')
    def test_real_write_rollback_recovery_model(self):
        self.assertEqual(self.check(fixture())['status'],'PASS')
    def test_no_write_cannot_pass_as_rollback(self):
        r=fixture();r[1]['executions'][0]['execution']['observations']['vm'].pop(2)
        with self.assertRaises(ValueError):self.check(r)
    def test_unmapped_store_cannot_pass_as_object_write(self):
        r=fixture();r[1]['executions'][0]['execution']['observations']['vm'][2]['ids']=[10]
        with self.assertRaises(ValueError):self.check(r)
    def test_kernel_failure_not_optional_rejection(self):
        r=fixture();r[1]['executions'][0]['execution']['receipt']['failure']=None
        with self.assertRaises(ValueError):self.check(r)
    def test_leaked_business_write_rejected(self):
        r=fixture();r[1]['executions'][0]['execution']['after']['objects'][0]['value']['bytes'][0]=99
        with self.assertRaises(ValueError):self.check(r)
    def test_failed_recovery_rejected(self):
        r=fixture();r[1]['executions'][1]['execution']['receipt']['status']='Rejected(UserError)'
        with self.assertRaises(ValueError):self.check(r)
    def test_missing_query_rejected(self):
        r=fixture();r[1]['executions'][0]['execution']['observations']['vm'].pop()
        with self.assertRaises(ValueError):self.check(r)
    def test_wrong_recovery_return_rejected(self):
        r=fixture();r[1]['executions'][1]['execution']['receipt']['trace']=[]
        with self.assertRaises(ValueError):self.check(r)

if __name__=='__main__':unittest.main()
