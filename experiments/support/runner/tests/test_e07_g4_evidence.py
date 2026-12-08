"""Small fabricated witnesses test rejection logic; these are not VM evidence."""
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g4_trace import function, coin_cross
from e07_g4_model import verify_coin_import_capacity


def witness(route='A',deny=False):
    control=struct.pack('<70I',64,1,1,17,6 if deny else 0,9,*([0]*64))
    gpr=[0]*32;gpr[17]=0x705;gpr[11]=48
    call_gpr=[0]*32;call_gpr[17]=1
    stages={7:10,8 if route=='B' else 5:10,9:10}
    clock=dict(errors=[],stack=[],first_ns=0,last_ns=30,exclusive_ns=stages,
        entries={k:1 for k in stages},marker_count=6)
    meter=dict(traps=[dict(gpr=call_gpr),dict(gpr=gpr)],g3_stages=clock,
        hcalls=[[0x85000705,220,0,True]] if route=='B' else [],
        g3_host_phases=[[0x85000705,220,[1,2,3,4]]] if route=='B' else [])
    invocation=dict(module_id=0x53464e31,kcall_id=0x705,entry_pc=0x40000,
        request_hex=struct.pack('<12I',1,64,1,0,17,9,int(deny),11,12,13,14,15).hex(),
        status=1 if deny else 0,value=91 if deny else 0)
    trace=dict(function_invocations=dict(schema='txplane.function-invocations.v1',error=None,
        calls=[invocation] if route=='C' else []))
    execution=dict(receipt=dict(trace=['txplane-workload-observation-v1;'+json.dumps(trace)]),
        observations=dict(meters=[meter],vm=[dict(kind='UserToKernel',call=0x705,
            object_words=[dict(object=0x04000005,word=9)])]))
    return execution,control


class R05EvidenceTests(unittest.TestCase):
    def test_coin_uid_identity_includes_the_frozen_system_import(self):
        uids=[b'E7G4'+bytes(28)]+[b'TxPlane/TXUID/v1'+(2).to_bytes(8,'little')+i.to_bytes(8,'little') for i in (1,2)]
        views=[dict(request_hex=(uid+(0x434f0001).to_bytes(4,'little')).hex(),
            view_hex=struct.pack('<6I',2,i,i+1,0xf8000000+4096*(i+1),40,1).hex()) for i,uid in enumerate(uids)]
        work=dict(error=None,coin_kcalls=[dict(id=k,returned_calls=2) for k in (0x434f0104,0x434f0105)],
            coin_kcall_incomplete=False,hcall_handlers=[],coin_bind_views=views)
        def record(operation=30):
            evidence=dict(host_work=work,function_invocations=dict(error=None,calls=[]))
            return dict(count=1,operation=operation,transactions=[dict(batch=0,
                receipt=dict(trace=['txplane-workload-observation-v1;'+json.dumps(evidence)]))])
        self.assertEqual(coin_cross(record(),'A')['status'],'PASS')
        original=deepcopy(work)
        work['coin_kcalls']=[dict(id=0x434f0104,returned_calls=1)]
        work['coin_bind_views']=views[:2]
        work['coin_kcall_incomplete']=True
        self.assertEqual(coin_cross(record(32),'A')['status'],'PASS')
        work['coin_kcall_incomplete']=False
        with self.assertRaises(ValueError):coin_cross(record(32),'A')
        work.clear();work.update(original);views=work['coin_bind_views']
        views[0]['view_hex']=struct.pack('<6I',2,0,0,0xf8000000,40,1).hex()
        with self.assertRaises(ValueError):coin_cross(record(),'A')

    def test_import_capacity_cannot_hide_effects_or_an_unrelated_failure(self):
        cause='TxPlane bring-up failed: Failed to materialize the objects: imported object identity budget exceeded'
        rec=dict(trace=[cause],status='Rejected',raw_status='Rejected(VmExecutionFailed)',failure=None,returned_hex='')
        rec.update({k:[] for k in ('changed_objects','created_objects','deleted_objects','events','events_hex')})
        rec.update({k:0 for k in ('kcalls','hcalls','cross_domain_calls','native_instructions','gas_consumed','object_effect_count')})
        after=[dict(id=10000+i,version=0,type=0x434f0001,owner='account:42',
            data_hex=(b'E7G4'+bytes(4)+i.to_bytes(4,'little')+bytes(20)+(1000).to_bytes(8,'little')).hex()) for i in range(64)]
        raw=dict(operation=1,count=64,transactions=[dict(batch=0,role='cold',rollback_equal=True,receipt=rec,after=after)])
        self.assertTrue(verify_coin_import_capacity(raw))
        for mutation in ('effect','owner','amount','rollback','phase'):
            bad=deepcopy(raw);row=bad['transactions'][0]
            if mutation=='effect':row['receipt']['changed_objects']=[10000]
            elif mutation=='owner':row['after'][0]['owner']='account:43'
            elif mutation=='amount':row['after'][0]['data_hex']='00'*40
            elif mutation=='rollback':row['rollback_equal']=False
            else:row['receipt']['kcalls']=1
            with self.assertRaises(ValueError):verify_coin_import_capacity(bad)
        rec['trace']=['unrelated execution error']
        self.assertFalse(verify_coin_import_capacity(raw))

    def test_matching_final_state_cannot_hide_absent_or_wrong_route(self):
        for route in ('A','C','B'):
            e,control=witness(route)
            self.assertEqual(function(e,control,route,100)['status'],'PASS')
            e['observations']['meters'][0]['traps'].pop()
            with self.assertRaises(ValueError):function(e,control,route,100)
        e,control=witness('B')
        e['observations']['meters'][0]['hcalls'][0][1]=1048576+156
        with self.assertRaises(ValueError):function(e,control,'B',100)

    def test_stale_current_result_and_oversized_values_fail(self):
        for mutation in ('stale','large'):
            e,control=witness()
            if mutation=='stale':e['observations']['vm'][0]['object_words'][0]['word']=0
            else:e['observations']['meters'][0]['traps'][-1]['gpr'][11]=112
            with self.assertRaises(ValueError):function(e,control,'A',100)

    def test_early_denial_and_unclosed_writeback_do_not_prove_rollback_case(self):
        e,control=witness('C',True)
        self.assertEqual(function(e,control,'C',100)['status'],'PASS')
        bad=deepcopy(e);bad['observations']['meters'][0]['g3_stages']['entries'].pop(9)
        with self.assertRaises(ValueError):function(bad,control,'C',100)
        bad=deepcopy(e);bad['observations']['meters'][0]['g3_stages']['stack']=[9]
        with self.assertRaises(ValueError):function(bad,control,'C',100)
        bad=deepcopy(e);bad['receipt']['trace'][0]=bad['receipt']['trace'][0].replace('"value": 91','"value": 90')
        with self.assertRaises(ValueError):function(bad,control,'C',100)


if __name__=='__main__':unittest.main()
