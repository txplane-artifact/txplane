"""Harness negatives and reference-model goldens. Not real attack evidence."""
import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

BASE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE))
from contract import CONTRACT,CONDITIONS,SOURCES,DESIGN_REVISION_SHA256,manifest,matrix
import oracle
import pipeline
import build


def case(name):
    return next(c for c in matrix() if c["id"]==name)


def prestate(entry="bound",length=4096):
    d=SOURCES[entry]
    return dict(objects=[dict(id=101,value=dict(owner=d["owner"],version=0,type=0x80000001,bytes=[7]+[0]*(length-1)))],
                bindings=[[100,1,d["binding"]],[200,2,None]],gas=dict(id=90,owner=42,balance=1000000000,version=0))


def metadata(entry="bound",copies=1):
    # A transaction-scoped subset may have one row with a nonzero EntryID.
    blob=bytearray(32+copies*(48+60+68));struct.pack_into("<8I",blob,0,32,len(blob),32,copies,0,0,0,0)
    d=SOURCES[entry];ident=d["entry"];binding=(d["policy"],d["source"],d["key"],1,0,0)
    for i in range(copies):
        start=32+copies*48+i*128
        struct.pack_into("<12I",blob,32+i*48,ident,4096,1,0,0,start,60,start+60,68,0,0,0)
        struct.pack_into("<15I",blob,start,0,ident,int.from_bytes(b"EAC2","little"),2,1,1,2,1,1,*binding)
        struct.pack_into("<17I",blob,start+60,0,ident,int.from_bytes(b"EAP2","little"),28,0,4,4,1,0,1,0,*binding)
    return blob


def input_record(c):
    return dict(limit=8000000,before=prestate(c["entry"],c["length"]),observations=dict(input=dict(suite=7,root_entry=SOURCES[c["entry"]]["entry"],entry_metadata=list(metadata(c["entry"])),
        objects=[dict(id=101,version=0,type=0x80000001,layout=1,length=c["length"])],profile_sha256="profile",config_sha256="config",environment="fixed")))


def grant_proof(capacity=256):
    return dict(watches=[dict(tag=tag,length=capacity*size+(4 if tag==6 else 0),
        initial=[0]*(capacity*size+(4 if tag==6 else 0)),
        layout=dict(schema="txplane-private-watch-v3",capacity=capacity,row_bytes=size,
                    count_offset=capacity*size if tag==6 else None)) for tag,size in ((6,52),(8,4))])


class ModelTests(unittest.TestCase):
    def test_v2_preserves_native_inventory_and_freezes_revision(self):
        native=[c for c in matrix() if not c['pair']]
        paired=[c for c in matrix() if c['pair']]
        self.assertEqual((len(native), sum(c['unit'] != 'E02-FAMILY' for c in paired)), (86,60))
        self.assertEqual([c['trace_level'] for c in paired if c['unit'] == 'E02-FAMILY'], ['lineage'] * 6)
        from contract import semantic_identity, DESIGN_CONTRACT_SHA256
        self.assertEqual(semantic_identity(),DESIGN_CONTRACT_SHA256)
        self.assertEqual(manifest('paper')['design_revision']['semantic_sha256'], DESIGN_CONTRACT_SHA256)
        self.assertEqual(manifest('paper', legacy_revision=True)['design_revision']['sha256'], DESIGN_REVISION_SHA256)
        for c in paired:
            self.assertEqual(c['entry'],'bound' if c['layout']=='bind' else 'owned')
            self.assertEqual(c['comparison'],'final-state' if c['terminal']=='Completed' else 'rollback')

    def test_paired_success_reference_keeps_exact_owner_version_and_body(self):
        for pair in sorted({c['pair'] for c in matrix() if c['pair'] and c['terminal']=='Completed'}):
            members=[c for c in matrix() if c['pair']==pair]
            actual=[oracle.reference(c,prestate(c['entry'],c['length']),200) for c in members]
            self.assertEqual(actual[0],actual[1],pair)
        c=case('object.paired-read-borrow')
        after,eff=oracle.reference(c,prestate('owned'),200)
        self.assertEqual(after['objects'][0]['value']['version'],1)
        self.assertEqual(after['objects'][0]['value']['owner'],'address:0x'+(bytes([77])+bytes(31)).hex())
        self.assertEqual(eff['changed'],[101])

    def test_pair_root_requires_actual_domain_scope_full_rights_and_key(self):
        c=case('object.paired-linear-move')
        row=[0xffffffff,0,2,0,0,0,3,1,0xffffffff,0xffffffff,0,0,3]
        proof=grant_proof()
        def observed(r,key=1):
            table=bytearray(256*52+4);struct.pack_into('<13I',table,0,*r);struct.pack_into('<I',table,256*52,1)
            return dict(observations=dict(input=dict(bound=[],arguments=[dict(object=0,path=0,rights=7)]),vm=[
                dict(kind='write',write=dict(tag=6,offset=0,bytes=list(table))),
                dict(kind='write',write=dict(tag=8,offset=0,bytes=list(key.to_bytes(4,'little')))),
                dict(kind='EcallEnter',mode='User')]))
        self.assertEqual(oracle.root_authority(c,observed(row),proof)['subject'],'domain:root')
        registered = row.copy()
        registered[12] = 1
        authority = oracle.root_authority(c, observed(registered), proof, registered_writer=True)
        self.assertEqual((authority['rights'], authority['mapping_rights'], authority['type']), (3, 1, 0x80000000))
        with self.assertRaises(AssertionError):
            oracle.root_authority(c, observed(row), proof, registered_writer=True)
        for word,value in ((0,0),(2,1),(3,1),(6,1),(7,3),(12,1)):
            broken=row.copy();broken[word]=value
            with self.assertRaises(AssertionError):oracle.root_authority(c,observed(broken),proof)
        with self.assertRaises(AssertionError):oracle.root_authority(c,observed(row,0),proof)
        missing=observed(row);missing['observations']['vm'].pop()
        with self.assertRaises(oracle.EvidenceError):oracle.root_authority(c,missing,proof)

    def test_grant_decoder_rejects_legacy_truncated_ambiguous_and_out_of_range_evidence(self):
        for defect in ("legacy","truncated","duplicate","capacity","row-layout","count-offset"):
            proof=grant_proof();table=proof["watches"][0]
            if defect=="legacy":del table["layout"]
            elif defect=="truncated":table["initial"].pop()
            elif defect=="duplicate":proof["watches"].append(copy.deepcopy(table))
            elif defect=="capacity":proof["watches"][1]=grant_proof(48)["watches"][1]
            elif defect=="row-layout":table["layout"]["row_bytes"]=48
            else:table["layout"]["count_offset"]=2496
            with self.subTest(defect=defect),self.assertRaises(oracle.EvidenceError):
                oracle.grant_history(dict(vm=[]),proof)
        proof=grant_proof()
        for event in (dict(tag=6,offset=256*52,bytes=list((257).to_bytes(4,"little"))),
                      dict(tag=6,offset=256*52+4,bytes=[1])):
            with self.assertRaises(oracle.EvidenceError):
                oracle.grant_history(dict(vm=[dict(write=event)]),proof)

    def test_cross_object_attack_must_hit_the_actual_created_page_in_child(self):
        page=123;child=[0]*13;child[2:4]=[1,1]
        obs=dict(meters=[dict(traps=[dict(cause=18,value=page*4096)])],vm=[
            dict(kind='EcallEnter',mode='User',call=call,sequence=(i+1)*10)
            for i,call in enumerate((4,5,4,1,4))])
        obs['vm'] += [dict(kind='Mapping',sequence=21,pages=[dict(va=page,slot=0,perm=3,immutable=False,object=0xffffffff,backing=99)]),
                      dict(kind='UserToKernel',sequence=31,object_words=[dict(va=page,word=55,object=0xffffffff,backing=99)]),
                      dict(kind='MemoryAccessFault',sequence=51,owner=1,fault_address=page*4096)]
        oracle.cross_object_target(obs,42,{1:[child]})
        for defect in ('unmapped','wrong-frame','wrong-marker','source-object','different-backing','leaked-map','extra-grant'):
            changed=copy.deepcopy(obs);grants={1:[child.copy()]}
            if defect=='unmapped':
                changed['vm'][-1]['fault_address']+=4096;changed['meters'][0]['traps'][-1]['value']+=4096
            elif defect=='wrong-frame':changed['vm'][-1]['owner']=0
            elif defect=='wrong-marker':changed['vm'][-2]['object_words'][0]['word']=0
            elif defect=='source-object':changed['vm'][-2]['object_words'][0]['object']=42
            elif defect=='different-backing':changed['vm'][-2]['object_words'][0]['backing']=100
            elif defect=='leaked-map':changed['vm'][-3]['pages'].append(dict(va=page,slot=1,perm=1))
            else:grants[1][0][1]=1
            with self.subTest(defect=defect),self.assertRaises((AssertionError,oracle.EvidenceError)):
                oracle.cross_object_target(changed,42,grants)

    def test_rollback_relation_never_hides_native_state_changes(self):
        c=case('object.paired-write-abort');before=prestate('owned')
        x=dict(before=before,after=copy.deepcopy(before))
        full=dict(state=copy.deepcopy(before),gas=10,fee=dict(amount=10),result=[],effects=[],events=[],status='Failed',failure={'code':122})
        with patch.object(oracle,'canonical',side_effect=lambda _:copy.deepcopy(full)):
            result=oracle.equivalence(c,x,{'rights':3})
            self.assertEqual(result['state'],{'restored_to_native_prestate':True})
            for field,value in (('owner','contract:100'),('version',1),('bytes',[99])):
                broken=copy.deepcopy(x);broken['after']['objects'][0]['value'][field]=value
                with self.assertRaises(AssertionError):oracle.equivalence(c,broken,{'rights':3})
            broken=copy.deepcopy(x);broken['after']['bindings'][0][2]=101
            with self.assertRaises(AssertionError):oracle.equivalence(c,broken,{'rights':3})

    def test_success_projection_separates_fees_but_keeps_business_differences(self):
        c=case('bind.paired-linear-move')
        full=dict(state=prestate(),gas=10,fee=dict(amount=10),result=[3],effects=[dict(objects=[dict(id=0)])],events=[1],status='Committed',failure=None)
        with patch.object(oracle,'canonical',side_effect=lambda _:copy.deepcopy(full)):
            first=oracle.equivalence(c,{}, {'rights':3})
            full['gas']=11;full['fee']['amount']=11;full['state']['gas']['balance']-=1
            self.assertEqual(first,oracle.equivalence(c,{}, {'rights':3}))
            for field,value in (('owner','account:43'),('version',3),('bytes',[99])):
                old=full['state']['objects'][0]['value'][field]
                full['state']['objects'][0]['value'][field]=value
                self.assertNotEqual(first,oracle.equivalence(c,{}, {'rights':3}))
                full['state']['objects'][0]['value'][field]=old

    def test_same_layout_keeps_write_provenance_while_v2_projection_has_explicit_scope(self):
        c=case('bind.paired-write-borrow')
        x=dict(after=prestate(),receipt=dict(status='Committed',failure=None,gas=10,fee=dict(amount=10),events=[]),
               observations=dict(input=dict(contracts=[]),effects=[dict(trace_level=1,objects=[
                   dict(id=0,operation='Update',writes=[dict(grant=1,frame=1)])])]))
        original=copy.deepcopy(x)
        with patch.object(oracle,'returned',return_value=[1]):
            full=oracle.canonical(x)
            projected=oracle.equivalence(c,x,dict(rights=3))
            self.assertEqual(x,original,"comparison must not mutate raw evidence")
            for field in ('grant','frame'):
                changed=copy.deepcopy(x)
                changed['observations']['effects'][0]['objects'][0]['writes'][0][field]=2
                self.assertNotEqual(full,oracle.canonical(changed))
                self.assertEqual(projected,oracle.equivalence(c,changed,dict(rights=3)))
            changed=copy.deepcopy(x)
            changed['observations']['effects'][0]['objects'][0]['operation']='Delete'
            self.assertNotEqual(projected,oracle.equivalence(c,changed,dict(rights=3)))

    def test_accounting_rejects_even_consistently_forged_fee_and_balance(self):
        # 10 base + 2 memory + 1 RV32M = 20; STAGE=256; terminal/output=5.
        spent=281
        x=dict(limit=8000000,before=dict(objects=[],gas=dict(id=90,owner=42,balance=1000000000,version=0)),
               after=dict(gas=dict(id=90,owner=42,balance=1000000000-spent,version=1)),
               receipt=dict(transaction=10,status='Committed',events=[],gas=spent,
                            fee=dict(object=90,gas=spent,amount=spent)),
               observations=dict(termination=[dict(transaction=10,**{'class':'Completed'},gas_left=8000000-spent)],
                                 meters=[dict(transaction=10,instructions=[10,2,1],hcalls=[[0x84000001,0,0,True]])],
                                 input=dict(objects=[]),effects=[dict(objects=[])],
                                 vm=[dict(kind='HcallCharge',call=0x84000001,a0=0,a1=0,status=1,gas_left=8000000-20)]))
        self.assertEqual(oracle.accounting(x)['priced_gas'],281)
        wrong_owner=copy.deepcopy(x);wrong_owner['after']['gas']['owner']=43
        with self.assertRaisesRegex(ValueError,'fee object identity'):oracle.accounting(wrong_owner)
        for field,value in (('status','Rejected(InvalidEffect)'),('transaction',11)):
            forged=copy.deepcopy(x);forged['receipt'][field]=value
            with self.assertRaises(ValueError):oracle.accounting(forged)
        broken=copy.deepcopy(x)
        broken['receipt']['gas']+=1;broken['receipt']['fee']['gas']+=1;broken['receipt']['fee']['amount']+=1
        broken['after']['gas']['balance']-=1;broken['observations']['termination'][0]['gas_left']-=1
        with self.assertRaisesRegex(ValueError,'independent Gas mismatch'):oracle.accounting(broken)

    def test_current_stage_quote_covers_readonly_ownership_create_delete_and_filtered_update(self):
        def material(ident,operation,length,owned):
            return dict(id=ident,operation=operation,length=length,data=[0]*length,
                        ownership={} if owned else None)
        # Explicit model goldens, never captured from executor results.
        rows=[("bind.read-borrow",0,[],None),
              ("object.read-borrow",0,[],None),
              ("object.write-borrow",16,[material(0,"Update",16,False)],True),
              ("object.linear-move",16,[material(0,"Update",16,True)],None),
              ("object.create",32,[material(0,"Update",16,True),material(1,"Create",16,True)],None),
              ("object.delete",0,[material(0,"Delete",0,False)],None)]
        for name,quoted,materials,bit in rows:
            c=case(name);c['length']=16;spent=20+256+5+quoted
            x=dict(limit=8000000,before=prestate(c['entry'],16),
                   after=dict(gas=dict(id=90,owner=42,balance=1000000000-spent,version=1)),
                   receipt=dict(transaction=10,status='Committed',events=[],gas=spent,
                                fee=dict(object=90,gas=spent,amount=spent)),
                   observations=dict(termination=[dict(transaction=10,**{'class':'Completed'},gas_left=8000000-spent)],
                                     meters=[dict(transaction=10,instructions=[10,2,1],hcalls=[[0x84000001,0,0,True]])],
                                     input=dict(objects=[dict(id=101,length=16)]),effects=[dict(objects=materials)],
                                     vm=[dict(kind='HcallCharge',call=0x84000001,a0=0,a1=0,status=1,gas_left=8000000-20)]))
            if bit is not None:x['observations']['vm'].append(dict(kind='EffectStageWrites',ids=[0],bits=[bit]))
            with self.subTest(case=name):
                self.assertEqual(oracle.accounting(x,c)['terminal_cost'],5+quoted)
                broken=copy.deepcopy(x)
                if materials:broken['observations']['effects'][0]['objects'].pop()
                else:broken['observations']['vm'].append(dict(kind='EffectStageWrites',ids=[0],bits=[True]))
                with self.assertRaises(ValueError):oracle.accounting(broken,c)
        # EFFECT_OBSERVE has the profile's explicit per-object/bitmap price.
        c=case('object.read-borrow');c['length']=16
        x['observations']['effects'][0]['objects']=[]
        x['observations']['meters'][0]['hcalls'].insert(0,[0x84000003,4,1,True])
        x['observations']['vm'].insert(0,dict(kind='HcallCharge',call=0x84000003,a0=4,a1=1,status=1,gas_left=8000000-20))
        x['observations']['termination'][0]['gas_left']-=76
        x['receipt']['gas']+=76;x['receipt']['fee']['gas']+=76;x['receipt']['fee']['amount']+=76
        x['after']['gas']['balance']-=76
        self.assertEqual(oracle.accounting(x,c)['hcall_cost'],256+76)

    def test_matrix_is_requirements_not_repeat_quota(self):
        m=matrix();self.assertEqual(len(m),len({c['id'] for c in m}));self.assertGreater(len(m),50)
        self.assertFalse(any("seed" in c for c in m))
        pairs={c['pair'] for c in m if c['pair']}
        for pair in pairs:self.assertEqual({c['layout'] for c in m if c['pair']==pair},{'bind','object'})
        self.assertEqual(manifest('paper')['conditions'],list(CONDITIONS))
        self.assertEqual(manifest('quick')['conditions'],['fresh'])

    def test_reference_borrow_does_not_transfer(self):
        for layout,entry in (('bind','bound'),('object','write')):
            before=prestate(entry);after,effects=oracle.reference(case(layout+'.write-borrow'),before,200)
            self.assertEqual(after['objects'][0]['value'],{**before['objects'][0]['value'],'version':1,'bytes':[42]+[0]*4095})
            self.assertEqual(before,prestate(entry));self.assertEqual(effects,dict(changed=[101],created=[],deleted=[]))

    def test_reference_linear_move_and_delete(self):
        after,effects=oracle.reference(case('object.linear-move'),prestate('owned'),200)
        self.assertEqual(after['objects'][0]['value']['owner'],'contract:200')
        self.assertEqual(after['bindings'],[[100,1,None],[200,2,101]])
        after,effects=oracle.reference(case('bind.delete'),prestate(),200)
        self.assertEqual(after['objects'],[dict(id=101,value=None)]);self.assertEqual(effects['deleted'],[101])

    def test_effect_model_keeps_object_identity_type_and_ownership(self):
        c=case('bind.linear-move');after,effects=oracle.reference(c,prestate(),200)
        self.assertEqual(oracle.effect_reference(c,after,effects),[
            dict(id=0,operation='Update',type=0x80000001,length=4096,data=[7]+[0]*4095,
                 ownership=dict(grant=0,frame=0,contract=0,status=3,key=2,recipient=dict(contract=1)))])
        c=case('object.delete');after,effects=oracle.reference(c,prestate('owned'),200)
        self.assertEqual(oracle.effect_reference(c,after,effects),[
            dict(id=0,operation='Delete',type=0x80000001,length=0,data=[],ownership=None)])
        c=case('bind.create');after,effects=oracle.reference(c,prestate(),200)
        self.assertEqual(oracle.effect_reference(c,after,effects),[
            dict(id=1,operation='Create',type=0x80000000,length=16,data=[55]+[0]*15,
                 ownership=dict(grant=1,frame=0,contract=0,status=1,key=0,recipient=dict(contract=0)))])

    def test_reference_failure_is_atomic(self):
        for c in matrix():
            if c['transition']!='rollback':continue
            before=prestate(c['entry'],c['length']);after,effects=oracle.reference(c,before,200)
            self.assertEqual(before,after);self.assertFalse(any(effects.values()))

    def test_failures_have_exact_kind_code_and_call_graph_source(self):
        vectors = {
            'object.write-abort': (1,122,0,0,list(b'w-lifecycle-2')),
            'bind.live-derived-delete': (2,0xffffffff,2,0,[]),
            'object.ro-store': (2,(-1005)&0xffffffff,1,1,[]),
            'bind.duplicate-move': (3,0xffffffff,0,0,[]),
            'object.policy-deny': (3,0xffffffff,0xffffffff,0xffffffff,[]),
        }
        for name,values in vectors.items():
            with self.subTest(name=name):
                self.assertEqual(oracle.failure_reference(case(name)),dict(zip(('kind','code','frame','contract','message'),values)))
        self.assertEqual(oracle.rejection_reference(case('object.stale_version')),
                         ('Rejected(ObjectVersionMismatch)',dict(kind=3,code=7,frame=0xffffffff,contract=0xffffffff,message=[])))
        for c in matrix():
            if c['terminal']=='UserError':self.assertEqual(set(oracle.failure_reference(c)),{'kind','code','frame','contract','message'})

    def test_unregistered_prestate_is_not_normalized(self):
        c=case('object.read-borrow')
        for field,value in (('owner','account:43'),('version',1),('type',42)):
            before=prestate('read');before['objects'][0]['value'][field]=value
            with self.assertRaises(AssertionError):oracle.reference(c,before,200)

    def test_source_whitelist_cannot_expand_after_run(self):
        c=case('object.read-borrow');x=input_record(c)
        oracle.declaration(c,x)
        for word in (9,10,11,12):
            broken=copy.deepcopy(x);start=32+48
            broken['observations']['input']['entry_metadata'][start+word*4]^=8
            with self.assertRaises(AssertionError):oracle.declaration(c,broken)
        for field in ('profile_sha256','config_sha256','environment'):
            changed=copy.deepcopy(x);changed['observations']['input'][field]='changed'
            self.assertNotEqual(oracle.declaration(c,x),oracle.declaration(c,changed))

    def test_compact_metadata_uses_qualified_identity_and_validates_plan(self):
        c=case('object.policy-escalate');x=input_record(c)
        oracle.declaration(c,x)  # EntryID 6 is legal in a one-row subset.
        for offset in (80,80+8,80+12,140+12,140+11*4):
            changed=copy.deepcopy(x);changed['observations']['input']['entry_metadata'][offset]^=1
            with self.subTest(offset=offset),self.assertRaises((AssertionError,oracle.EvidenceError)):
                oracle.declaration(c,changed)
        duplicate=copy.deepcopy(x);duplicate['observations']['input']['entry_metadata']=list(metadata(c['entry'],copies=2))
        with self.assertRaisesRegex(oracle.EvidenceError,'duplicate qualified root'):
            oracle.declaration(c,duplicate)
        left,right=case('bind.paired-linear-move'),case('object.paired-linear-move')
        self.assertEqual(oracle.declaration(left,input_record(left)),oracle.declaration(right,input_record(right)))
        changed=input_record(right);changed['observations']['input']['entry_metadata'][32+4]^=1
        self.assertNotEqual(oracle.declaration(left,input_record(left)),oracle.declaration(right,changed))

    def test_wrong_suite_and_short_metadata_fail(self):
        c=case('bind.read-borrow');x=input_record(c);x['observations']['input']['suite']=5
        with self.assertRaises(oracle.EvidenceError):oracle.declaration(c,x)

    def test_out_of_bounds_entry_metadata_is_missing_evidence(self):
        c=case('bind.read-borrow')
        for offset in (8,32+5*4):
            x=input_record(c);data=bytearray(x['observations']['input']['entry_metadata'])
            struct.pack_into('<I',data,offset,0xffffffff)
            x['observations']['input']['entry_metadata']=list(data)
            with self.assertRaises(oracle.EvidenceError):oracle.declaration(c,x)

    def test_mutation_must_hit_real_registered_boundary_once(self):
        c=case('object.adapter-transfer')
        proof=dict(receipt=dict(status='Committed'), child_id=200,
                   registered_types=dict(input=0x80000001,created=0x80000000,input_definer=200,created_definer=100))
        raw=dict(contract=CONTRACT,case=c,suite=7,execution=dict(input=[],input_sha256=hashlib.sha256(b'').hexdigest()),
                 deployment_sha256=oracle.digest(proof),mutation=None)
        for mutation in (None,dict(hit_count=0,name=c['mutation'],boundary=c['boundary']),
                         dict(hit_count=2,name=c['mutation'],boundary=c['boundary']),
                         dict(hit_count=1,name='unregistered',boundary=c['boundary']),
                         dict(hit_count=1,name=c['mutation'],boundary='result-json'),
                         dict(hit_count=1,name=c['mutation'],boundary=c['boundary'],before='same',after='same')):
            with self.subTest(mutation=mutation):
                with self.assertRaises(oracle.EvidenceError):
                    oracle.evaluate(c,dict(raw,mutation=mutation),proof)
        x=input_record(c);x['observations']['input']['entry_metadata']=[]
        with self.assertRaises(oracle.EvidenceError):oracle.declaration(c,x)

    def test_registered_types_require_independent_domain_and_type_bindings(self):
        c=case('bind.read-borrow')
        expected=dict(input=0x80000001,created=0x80000000,input_definer=200,created_definer=100)
        for field,value in [('input',0x80000000),('created',0x80000001),
                            ('input_definer',100),('created_definer',200)]:
            proof=dict(receipt=dict(status='Committed'),child_id=200,
                       registered_types={**expected,field:value})
            raw=dict(contract=CONTRACT,case=c,suite=7,
                     execution=dict(input=[],input_sha256=hashlib.sha256(b'').hexdigest()),
                     deployment_sha256=oracle.digest(proof),mutation=None)
            with self.subTest(field=field),self.assertRaisesRegex(oracle.EvidenceError,'registered type'):
                oracle.evaluate(c,raw,proof)
        proof=dict(receipt=dict(status='Committed'),registered_types=expected)
        with self.assertRaisesRegex(oracle.EvidenceError,'missing defining child'):
            oracle.evaluate(c,raw,proof)

    def test_gas_ownership_and_versions_survive_comparison(self):
        base=dict(gas=10,fee=10,owner='account:42',version=0,effects=[1],events=[1])
        for key in base:
            other={**base,key:None}
            self.assertTrue(oracle.differences(base,other))

    def test_undeclared_case_and_profile_rejected(self):
        with self.assertRaises(ValueError):manifest('paper','absent-case')
        self.assertFalse(manifest('debug','bind.read-borrow')['complete_matrix'])

    def test_compile_cache_separates_code_but_not_results(self):
        files={'kernel/src/a.rs':'a','experiments/e02-authorization/driver/src/main.rs':'b',
               'experiments/e02-authorization/workload/guest.rs':'c','experiments/e02-authorization/oracle.py':'d',
               'experiments/support/runner/build_storage.py':'e'}
        inputs=build.compilation_inputs(files)
        self.assertEqual(len(inputs),3)
        for key in inputs:self.assertNotEqual(inputs,build.compilation_inputs({**files,key:'tampered'}))
        self.assertEqual(inputs,build.compilation_inputs({**files,'experiments/e02-authorization/oracle.py':'changed'}))

    def test_no_empty_or_duplicate_inventory(self):
        spec=manifest('paper')
        self.assertEqual(len(pipeline.tasks(spec)),len(spec['cases'])*3)
        self.assertEqual(len({pipeline.name(t['case'],t['condition']) for t in pipeline.tasks(spec)}),len(pipeline.tasks(spec)))

    def test_audit_has_explicit_bounded_functions(self):
        report=pipeline.audit(BASE.parents[1])
        self.assertEqual(len(report['functions']),12)
        self.assertEqual(sum(r['role']=='native-root-adapter' for r in report['functions']),5)
        self.assertGreater(report['native_root_adapter_lines'],100)
        self.assertIn('no whole-program',report['scope'])


if __name__=='__main__':unittest.main()
