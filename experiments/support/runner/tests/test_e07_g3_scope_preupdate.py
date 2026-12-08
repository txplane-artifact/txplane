"""Independent small transcripts for heterogeneous GS calls, never VM evidence."""
from copy import deepcopy
import unittest

from e07_g3_gs_overwide import unwired_transition, variant_source
from e07_security import ROOT
from opt009_grant_shape_oracle import defining_writes, verify_trace_evidence


def fixture(deny=False):
    objects=[]
    for oid,value,kind in ((101,10,0x80000000),(102,11,0x80000000),
                           (201,1,0x80000001),(202,2,0x80000001)):
        objects.append(dict(id=oid,value=dict(bytes=list(value.to_bytes(4,'little')),
                       type=kind,version=5,owner=42)))
    edge=lambda sequence:dict(kind='UserToKernel',call=1,sequence=sequence,
                             view=1,generation=1,transaction=1000)
    vm=[edge(10)]
    for sequence,view,values in [(11,2,[11])]+([] if deny else [(21,3,[12,13])]):
        if sequence==21:vm.append(edge(20))
        pages=[dict(object=0x04000001+i,slot=1,view=view,generation=1,perm=11,va=100+i)
               for i in range(len(values))]
        vm.append(dict(kind='MemoryPublished',sequence=sequence,pages=pages))
        for i,value in enumerate(values):
            vm.append(dict(kind='ObjectStore',mode='User',sequence=sequence+1+i,
                           view=view,generation=1,owner=1,ids=[0x04000001+i],
                           output=list(value.to_bytes(4,'little')),access_address=(100+i)*4096))
        vm.append(dict(kind='UserToKernel',call=2,sequence=sequence+len(values)+1,
                       view=view,generation=1))
    if deny:vm.append(edge(20))
    return dict(receipt=dict(transaction=1000),before=dict(objects=objects),observations=dict(
        vm=vm,input=dict(contracts=[dict(name='e07_a',domain=0),dict(name='e07_b1',domain=1)],
                          arguments=[dict(object=i,rights=3 if i<2 else 1) for i in range(4)],
                          objects=[dict(id=o['id']) for o in objects]),
        meters=[dict(hcalls=[[0x85000702,88,0,True],[0x85000702,160,0,True]])]))


class ScopePreupdate(unittest.TestCase):
    def test_preupdate_uses_unchanged_two_slot_entry(self):
        guest=(ROOT/'experiments/workloads/w-grant-shape-v1/guest.rs').read_text()
        for tag in ('bound','static','unwired','forged'):
            source=variant_source(guest,tag)
            self.assertIn('call::invoke(import_for(3),&preupdate,&mut result)',source)
            self.assertIn('preupdate[24..48].copy_from_slice(&child[(k/2)*24..(k/2+1)*24]);',source)
            self.assertLess(source.index('call::invoke(import_for(3)'),source.index('child[k*24..k*24+4].copy_from_slice(&control.to_le_bytes());'))

    def test_denial_retains_one_real_defining_domain_store(self):
        got=defining_writes(fixture(True),4,2,True,call_widths=(2,4))
        self.assertEqual((got['successful_calls'],got['physical_stores']),(1,1))

    def test_unwired_second_call_updates_two_objects(self):
        got=defining_writes(fixture(),4,2,False,call_widths=(2,4))
        self.assertEqual((got['successful_calls'],got['physical_stores']),(2,3))

    def test_missing_or_extra_store_and_wrong_order_are_rejected(self):
        for mutation in ('missing','extra','order'):
            e=fixture();stores=[v for v in e['observations']['vm'] if v['kind']=='ObjectStore']
            if mutation=='missing':e['observations']['vm'].remove(stores[0])
            elif mutation=='extra':e['observations']['vm'].append(deepcopy(stores[0]))
            else:stores[0]['sequence']=21
            with self.assertRaises(AssertionError):defining_writes(e,4,2,False,call_widths=(2,4))

    def test_second_object_does_not_inherit_first_objects_preupdate(self):
        e=fixture();stores=[v for v in e['observations']['vm'] if v['kind']=='ObjectStore']
        stores[-1]['output']=[15,0,0,0]
        with self.assertRaises(AssertionError):defining_writes(e,4,2,False,call_widths=(2,4))

    def test_actual_host_packet_lengths_follow_each_call(self):
        e=fixture(True)
        got=verify_trace_evidence(e,'host-reference',4,2,True,defined_writer=True,call_widths=(2,4))
        self.assertEqual((got['host_calls'],got['host_packet_bytes']),(2,248))
        e['observations']['meters'][0]['hcalls'][0][1]=160
        with self.assertRaisesRegex(AssertionError,'packet length'):
            verify_trace_evidence(e,'host-reference',4,2,True,defined_writer=True,call_widths=(2,4))

    def test_invalid_call_width_catalog_rejected(self):
        for widths in ((4,),(0,4),(3,4),(True,4),(2,6)):
            with self.assertRaisesRegex(AssertionError,'call widths'):
                defining_writes(fixture(),4,2,False,call_widths=widths)

    def test_independent_unwired_state_amount_version_and_checksum(self):
        before=fixture()['before']['objects'];saved=deepcopy(before)
        after,checksum,changed=unwired_transition(before,{61447:0x80000000,61448:0x80000001})
        self.assertEqual(after[101],dict(bytes=[12,0,0,0],type=0x80000000,version=6,owner=42))
        self.assertEqual(after[102],dict(bytes=[13,0,0,0],type=0x80000000,version=6,owner=42))
        self.assertEqual((checksum,changed),(28,[101,102]))
        self.assertEqual(after[201],before[2]['value'])
        self.assertEqual(after[202],before[3]['value'])
        self.assertEqual(before,saved)


if __name__=='__main__':unittest.main()
