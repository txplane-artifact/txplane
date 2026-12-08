import hashlib
from copy import deepcopy
import struct
from unittest.mock import patch
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from control_counterfactual import (DRIVER, GRANT_WIDEN_BUSINESS, MUTATIONS, counterexample,
                                    definitions, overlay, replacements,
                                    production_request, execution_schedule, verify_pair,
                                    grant_widening_witness, verify_mutation_source,
                                    unsafe_stage_declaration, verify_unsafe_execution,
                                    condition_summary)
from control_oracle import contract, member_ids
from real_evidence import meter
from r01_protocol import identity as protocol_identity
from test_control_oracle import BPA_SHA256, normal_fixture
from test_r01_protocol import fixture as protocol_fixture


def unsafe_meter_fixture(index):
    """Synthetic settlement records for validator tests, never VM evidence."""
    definition=definitions()[index]
    execution,_=normal_fixture(); step=definition['recipe']['steps'][0]
    execution.update(module=step['module'],entry=step['function'],limit=step['limit'],
                     op=int.from_bytes(bytes.fromhex(step['payload_hex'])[:4],'little'))
    before=execution['before']; reference=definition['workload']
    spec=contract()['reference'][reference]; members=member_ids(reference,BPA_SHA256)
    before['bindings']=sorted([[members[role],int(key)-100,int(key)]
                              for key,role in spec['bound_objects'].items()])
    for row in before['objects']:
        role=spec['bound_objects'].get(str(row['id']))
        row['value']['owner']='account:42' if role is None else 'contract:'+str(members[role])
        row['value']['type']=0x80000000+{'core':[0,4,1,2,3], 'swap':[0,2,3,4,1],
            'liquidation':[0,3,4,1,2]}[reference][row['id']-101]
    execution['after']=deepcopy(before)
    candidates=[0] if index==0 else ([0,1] if index==2 else list(range(5)))
    written=[] if index==0 else ([0] if index==2 else list(range(4)))
    events=[]
    if index==2:
        obj0=execution['after']['objects'][0]['value']
        obj0['version']+=1
        obj0['bytes']=list((101).to_bytes(4,'little')+bytes(12))
        events=[dict(frame=2,contract=0,type=3,topics=[],payload=list(struct.pack('<III',11,100,101)))]
        execution['receipt']['trace']=['txplane-suite4-result-v1;returned=0500d0ba']
    event_bytes=sum(len(e['payload']) for e in events)
    spent=1+256+1+4+16*len(candidates)+event_bytes
    execution['receipt'].update(gas=spent,fee=dict(object=90,gas=spent,amount=spent),
                                changed=[101+i for i in written],events=events)
    execution['after']['gas'].update(version=1,balance=before['gas']['balance']-spent)
    obs=execution['observations']
    obs['termination'][0]['gas_left']=execution['limit']-spent
    obs['input']['objects']=[dict(id=i,length=16) for i in range(101,103 if index in (0,2) else 106)]
    bitmap=next(row for row in obs['vm'] if row['kind']=='EffectStageWrites')
    bitmap.update(ids=candidates,bits=[i in written for i in candidates])
    obs['effects'][0]['objects']=[dict(id=i,operation='Update',type=before['objects'][i]['value']['type'],length=16,
        data=deepcopy(execution['after']['objects'][i]['value']['bytes']),ownership=None,writes=[]) for i in written]
    if events:
        obs['effects'][0]['events']=deepcopy(events)
    return definition,execution


class ActualMutationTests(unittest.TestCase):
    def test_user_unsafe_quotes_only_root_even_when_no_objects_change(self):
        definition,execution=unsafe_meter_fixture(0)
        declaration=unsafe_stage_declaration(definition,execution)
        self.assertEqual(declaration,[dict(id=0,operation='Update',length=16,ownership=False)])
        self.assertEqual(execution['receipt']['changed'],[])
        self.assertEqual(verify_unsafe_execution(definition,execution,BPA_SHA256)['priced_gas'],278)
        # The imported Worker object has the same length. Replacing the root
        # candidate would preserve the old self-reported fee and still pass it.
        changed=deepcopy(execution)
        next(row for row in changed['observations']['vm'] if row['kind']=='EffectStageWrites')['ids']=[1]
        meter(changed)
        with self.assertRaisesRegex(ValueError,'declared object bitmap'):
            verify_unsafe_execution(definition,changed,BPA_SHA256)

    def test_grant_unsafe_quotes_both_imported_core_objects_and_rejects_underreport(self):
        definition,execution=unsafe_meter_fixture(2)
        self.assertEqual([row['id'] for row in unsafe_stage_declaration(definition,execution)],[0,1])
        self.assertEqual(verify_unsafe_execution(definition,execution,BPA_SHA256)['priced_gas'],306)
        changed=deepcopy(execution)
        bitmap=next(row for row in changed['observations']['vm'] if row['kind']=='EffectStageWrites')
        bitmap['ids'].pop(); bitmap['bits'].pop()
        changed['receipt']['gas']-=16
        changed['receipt']['fee']['gas']-=16
        changed['receipt']['fee']['amount']-=16
        changed['after']['gas']['balance']+=16
        changed['observations']['termination'][0]['gas_left']+=16
        self.assertEqual(meter(changed)['priced_gas'],290)
        with self.assertRaisesRegex(ValueError,'declared object bitmap'):
            verify_unsafe_execution(definition,changed,BPA_SHA256)

    def test_effect_unsafe_rejects_coordinated_bitmap_gas_and_fee_underreport(self):
        definition,execution=unsafe_meter_fixture(3)
        self.assertEqual([row['id'] for row in unsafe_stage_declaration(definition,execution)],list(range(5)))
        self.assertEqual(verify_unsafe_execution(definition,execution,BPA_SHA256)['priced_gas'],342)
        changed=deepcopy(execution)
        bitmap=next(row for row in changed['observations']['vm'] if row['kind']=='EffectStageWrites')
        bitmap['ids'].pop(); bitmap['bits'].pop()
        changed['receipt']['gas']-=16
        changed['receipt']['fee']['gas']-=16
        changed['receipt']['fee']['amount']-=16
        changed['after']['gas']['balance']+=16
        changed['observations']['termination'][0]['gas_left']+=16
        # Dropping untouched 105 changes no committed effect. The previous
        # bitmap-derived quote accepts the coordinated undercharge.
        self.assertEqual(meter(changed)['priced_gas'],326)
        with self.assertRaisesRegex(ValueError,'declared object bitmap'):
            verify_unsafe_execution(definition,changed,BPA_SHA256)

    def test_unsafe_quote_is_bound_to_frozen_definition_operation_and_prestate(self):
        for index in (0,2,3):
            definition,execution=unsafe_meter_fixture(index)
            with self.subTest(index=index):
                changed=deepcopy(definition)
                changed['recipe']['steps'][0]['objects'][0]['access']='read'
                with self.assertRaisesRegex(ValueError,'frozen definition'):
                    unsafe_stage_declaration(changed,execution)
                for field,value in (('op',0),('module','different'),('entry','different')):
                    changed=deepcopy(execution); changed[field]=value
                    with self.assertRaisesRegex(ValueError,'frozen operation'):
                        verify_unsafe_execution(definition,changed,BPA_SHA256)
                changed=deepcopy(execution); changed['before']['objects'][0]['value']['bytes'][0]^=1
                with self.assertRaisesRegex(ValueError,'frozen genesis'):
                    verify_unsafe_execution(definition,changed,BPA_SHA256)
                for field,value in (('id',102),('length',15)):
                    changed=deepcopy(execution); changed['observations']['input']['objects'][0][field]=value
                    with self.assertRaisesRegex(ValueError,'inventory/length'):
                        verify_unsafe_execution(definition,changed,BPA_SHA256)

    def test_noncommitting_controls_have_no_stage_candidates_or_effects(self):
        for index,cls in ((1,'UserError'),):
            definition,execution=unsafe_meter_fixture(index)
            execution['observations']['termination'][0]['class']=cls
            execution['observations']['effects']=[]
            execution['observations']['vm']=[row for row in execution['observations']['vm']
                                            if row['kind']=='Reclaimed']
            execution['receipt']['changed']=[]
            with self.subTest(index=index):
                self.assertEqual(unsafe_stage_declaration(definition,execution),[])
                changed=deepcopy(execution)
                changed['observations']['termination'][0]['class']='Completed'
                with self.assertRaisesRegex(ValueError,'no independent successful stage declaration'):
                    unsafe_stage_declaration(definition,changed)
                for row in (dict(kind='EffectStageWrites',ids=[],bits=[]),
                            dict(kind='HcallCharge',call=0x84000001)):
                    changed=deepcopy(execution); changed['observations']['vm'].append(row)
                    with self.assertRaisesRegex(ValueError,'unexpectedly reached STAGE'):
                        unsafe_stage_declaration(definition,changed)
                changed=deepcopy(execution); changed['receipt']['changed']=[101]
                with self.assertRaisesRegex(ValueError,'partial effects'):
                    unsafe_stage_declaration(definition,changed)

    def test_condition_summaries_include_each_setup_and_preserve_fault_accounting(self):
        _,execution=unsafe_meter_fixture(3)
        summaries=[condition_summary(execution,mode=mode,setup=setup)
                   for mode in ('safe','unsafe','restored')
                   for setup in ('ledger-snapshot','fresh-deploy')]
        self.assertEqual(len(summaries),6)
        self.assertEqual({(row['mode'],row['setup']) for row in summaries},
                         {(mode,setup) for mode in ('safe','unsafe','restored')
                          for setup in ('ledger-snapshot','fresh-deploy')})
        for row in summaries:
            self.assertEqual({key:row[key] for key in ('receipt_status','gas','vm_gas','fee','failure',
                                                      'changed','created','deleted','event_count')},
                dict(receipt_status='Committed',gas=342,vm_gas=342,fee=dict(object=90,gas=342,amount=342),
                     failure=None,changed=[101,102,103,104],created=[],deleted=[],event_count=0))
        execution['receipt'].update(status='Rejected(VmExecutionFailed)',gas=0,fee=None,changed=[])
        execution['observations']['termination'][0].update(**{'class':'KernelFault'},detail='grant preparation rejected')
        fault=condition_summary(execution,mode='unsafe',setup='fresh-deploy')
        self.assertEqual((fault['gas'],fault['vm_gas'],fault['fee'],fault['failure']),(0,342,None,None))
        self.assertEqual(fault['terminal_detail'],'grant preparation rejected')
        self.assertEqual(summaries[0]['changed'],[101,102,103,104])
        execution['receipt']['changed'].append(105)
        self.assertEqual(fault['changed'],[])

    def test_each_control_has_one_safe_and_one_unsafe_identity(self):
        rows=definitions()
        self.assertEqual([r['mutation_kind'] for r in rows],list(MUTATIONS))
        self.assertEqual(len({r['id'] for r in rows}),4)

    def test_producer_inputs_are_rebuilt_from_definitions(self):
        definition=definitions()[0]
        config=dict(definitions=definitions(),seeds=[0,1,2])
        safe=production_request(definition,'safe',0,'run',config,{})
        unsafe=production_request(definition,'unsafe',0,'run',config,{})
        self.assertEqual([v['setup'] for v in safe['vectors']],['ledger-snapshot','fresh-deploy'])
        self.assertTrue(all(v['recipe']==definition['recipe'] and v['mutation'] is None
                            for v in safe['vectors']))
        self.assertTrue(all(v['mutation']=={'kind':MUTATIONS[0]} for v in unsafe['vectors']))
        unsafe['vectors'][0]['recipe']['steps'][0]['limit']=1
        self.assertNotEqual(unsafe,production_request(definition,'unsafe',0,'run',config,{}))
        self.assertNotEqual(definition['recipe']['steps'][0]['limit'],1)
        with self.assertRaisesRegex(ValueError,'condition'):
            production_request(definition,'safe',True,'run',config,{})

    def test_process_manifest_cannot_drop_reorder_or_hide_failed_samples(self):
        jobs=[dict(name=f'{kind}-{mode}-seed-{seed}',outcome=[0,0.01,'finished'],cpu=0)
              for seed in (0,1,2) for kind in MUTATIONS for mode in ('safe','unsafe','restored')]
        self.assertEqual(len(execution_schedule(jobs,[0,1,2])),36)
        for changed in (jobs[:-1],list(reversed(jobs))):
            with self.assertRaisesRegex(ValueError,'manifest'):
                execution_schedule(changed,[0,1,2])
        jobs[0]['outcome'][0]=1
        with self.assertRaisesRegex(ValueError,'failed'):
            execution_schedule(jobs,[0,1,2])

    def test_fresh_unsafe_witness_is_required_even_with_identical_semantics(self):
        execution=dict(input=[1],before={},observations=dict(vm=[
            dict(kind='HcallReturned',call=0x81000108,mode='User')]))
        pair={mode:[deepcopy(execution),deepcopy(execution)] for mode in ('safe','unsafe','restored')}
        raw={'unsafe':[{},{}]}
        with patch('control_oracle.semantic',return_value={}):
            self.assertEqual(len(verify_pair(definitions()[0],pair,raw,'a'*64)),2)
            pair['unsafe'][1]['observations']['vm']=[]
            with self.assertRaisesRegex(ValueError,'no actual USER'):
                verify_pair(definitions()[0],pair,raw,'a'*64)
            pair['unsafe'][1]=deepcopy(execution)
            pair['restored'][1]['input']=[2]
            with self.assertRaisesRegex(ValueError,'inputs or prestate'):
                verify_pair(definitions()[0],pair,raw,'a'*64)

    def test_exact_patch_changes_only_named_boundary_and_identity(self):
        for kind in MUTATIONS:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temp:
                root=Path(temp)/'source'; dest=Path(temp)/'overlay'
                texts={DRIVER+'/src/control.rs':'const CONTROL_MUTATION: Option<&str> = None;\n'}
                texts.update({name:'\n'.join(old for old,new in changes)+'\n'
                              for name,changes in replacements(kind).items()})
                files={}
                for name,text in texts.items():
                    p=root/name; p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
                    files[name]=hashlib.sha256(p.read_bytes()).hexdigest()
                record=overlay(root,dest,kind,files)
                self.assertEqual({c['file'] for c in record['changes']},set(texts))
                self.assertTrue(all((root/n).read_text()==t for n,t in texts.items()))
                for name,changes in replacements(kind).items():
                    body=(dest/name).read_text()
                    verify_mutation_source(kind,name,body,files[name])
                    with self.assertRaisesRegex(ValueError,'beyond its registered boundary'):
                        verify_mutation_source(kind,name,body+'// unregistered edit\n',files[name])
                    for old,new in reversed(changes): body=body.replace(new,old)
                    self.assertEqual(body,texts[name])
                # A stale selector cannot silently build the unmodified check.
                changed=next(iter(replacements(kind)))
                (root/changed).write_text('source drift\n')
                with self.assertRaisesRegex(ValueError,'source changed'):
                    overlay(root,Path(temp)/'drift',kind,files)

    def test_current_real_source_has_one_exact_boundary_per_mutation(self):
        root=Path(__file__).resolve().parents[4]
        for kind in MUTATIONS:
            for path,changes in replacements(kind).items():
                text=(root/path).read_text()
                for old,new in changes:
                    with self.subTest(kind=kind,path=path):
                        self.assertEqual(text.count(old),1)
                        self.assertNotIn(new,text)
        # The new Host preflight is deliberately not the controlled reference
        # path. Two broad selectors must not cause an ambiguous overlay again.
        path=next(iter(replacements(MUTATIONS[1])))
        before=(root/path).read_text()
        old,new=replacements(MUTATIONS[1])[path][0]
        after=before.replace(old,new,1)
        bound=before.index('fn preflight_bound_user_instruction')
        self.assertEqual(before[bound:],after[after.index('fn preflight_bound_user_instruction'):])

    @staticmethod
    def widening_trace():
        options,watches=protocol_fixture()
        table=bytearray(len(watches[0]['initial']))
        def row(index,parent,rights,status=1):
            for offset,value in ((0,parent),(4,0),(24,rights),(28,status)):
                start=index*52+offset
                table[start:start+4]=value.to_bytes(4,'little')
        row(0,0xffffffff,1)
        # The child is above the old 48-row decoder's range.
        row(48,0,3)
        table[256*52:256*52+4]=(49).to_bytes(4,'little')
        execution=dict(observations=dict(vm=[dict(kind='KernelMemoryWrite',sequence=4,
            write=dict(tag=6,offset=0,bytes=list(table)))]))
        return execution,dict(watches=watches),protocol_identity(options)

    def test_current_capacity_widening_has_actual_live_parent_and_child(self):
        execution,raw,protocol=self.widening_trace()
        witness=grant_widening_witness(execution,raw,protocol)
        self.assertEqual(witness['child'],48)
        self.assertEqual(witness['parent']['rights'],1)
        self.assertEqual(witness['record']['rights'],3)
        for index,offset,value in ((48,24,1),(0,28,0),(48,4,1)):
            changed=deepcopy(execution)
            start=index*52+offset
            changed['observations']['vm'][0]['write']['bytes'][start:start+4]=list(value.to_bytes(4,'little'))
            with self.subTest(index=index,offset=offset),self.assertRaisesRegex(ValueError,'no actual Grant widening'):
                grant_widening_witness(changed,raw,protocol)

    def test_grant_witness_rejects_stale_layout_and_unfrozen_capacity(self):
        execution,raw,protocol=self.widening_trace()
        with self.assertRaisesRegex(ValueError,'frozen Grant'):
            grant_widening_witness(execution,raw,None)
        changed=deepcopy(protocol);changed['capacities']['grants']=48
        with self.assertRaisesRegex(ValueError,'frozen protocol'):
            grant_widening_witness(execution,raw,changed)
        changed=deepcopy(raw);changed['watches'][0]['layout']['count_offset']=2496
        with self.assertRaisesRegex(ValueError,'frozen protocol'):
            grant_widening_witness(execution,changed,protocol)

    def test_grant_witness_rejects_reordered_and_malformed_writes(self):
        execution,raw,protocol=self.widening_trace()
        changed=deepcopy(execution)
        changed['observations']['vm']*=2
        with self.assertRaisesRegex(ValueError,'sequence'):
            grant_widening_witness(changed,raw,protocol)
        for field,value in (('offset',-1),('bytes',[256]),('bytes',[True]),('bytes',[])):
            changed=deepcopy(execution);changed['observations']['vm'][0]['write'][field]=value
            with self.subTest(field=field,value=value),self.assertRaisesRegex(ValueError,'write exceeds'):
                grant_widening_witness(changed,raw,protocol)
        changed=deepcopy(execution)
        changed['observations']['vm'][0]['write']['bytes'][-4:]=list((257).to_bytes(4,'little'))
        with self.assertRaisesRegex(ValueError,'production capacity'):
            grant_widening_witness(changed,raw,protocol)

    @staticmethod
    def suspended_widening_trace(parent_action=2, *, activate_parent=True, parent_final_status=2,
                                 retire_before_suspend=None, mutate_parent_rights=False):
        options,watches=protocol_fixture()
        count_off=256*52
        def put_row(buf,index,parent,rights,status,action=0,obj=0):
            for offset,value in ((0,parent),(4,obj),(24,rights),(28,status),(40,action)):
                start=index*52+offset
                buf[start:start+4]=value.to_bytes(4,'little')
        events=[]; seq=1
        def emit(offset,data):
            nonlocal seq
            events.append(dict(kind='KernelMemoryWrite',sequence=seq,
                               write=dict(tag=6,offset=offset,bytes=list(data))))
            seq+=1
        if activate_parent:
            buf=bytearray(52)
            put_row(buf,0,0xffffffff,1,1,action=1)
            emit(2*52,buf)
            emit(count_off,(3).to_bytes(4,'little'))
        if retire_before_suspend is not None:
            emit(2*52+28,retire_before_suspend.to_bytes(4,'little'))
        if not activate_parent:
            buf=bytearray(52)
            put_row(buf,0,0xffffffff,1,parent_final_status,action=1)
            emit(2*52,buf)
            emit(count_off,(3).to_bytes(4,'little'))
        else:
            emit(2*52+28,parent_final_status.to_bytes(4,'little'))
        if mutate_parent_rights:
            emit(2*52+24,(0).to_bytes(4,'little'))
        child_buf=bytearray(52)
        put_row(child_buf,0,2,3,1,action=parent_action)
        emit(3*52,child_buf)
        emit(count_off,(4).to_bytes(4,'little'))
        return dict(observations=dict(vm=events)),dict(watches=watches),protocol_identity(options)

    def test_grant_widening_witness_accepts_suspended_active_parent_and_rejects_retired_or_forged(self):
        execution,raw,protocol=self.suspended_widening_trace()
        witness=grant_widening_witness(execution,raw,protocol)
        self.assertEqual(witness['child'],3)
        self.assertEqual((witness['parent']['rights'],witness['parent']['status']),(1,2))
        self.assertEqual((witness['record']['rights'],witness['record']['status'],witness['record']['parent_action']),(3,1,2))
        for label,kwargs in (
            ('suspended-without-prior-active',dict(activate_parent=False,parent_final_status=2)),
            ('consumed-parent',dict(parent_final_status=3)),
            ('revoked-parent',dict(parent_final_status=4)),
            ('pending-parent',dict(parent_final_status=0)),
            ('resurrected-after-consumed',dict(retire_before_suspend=3,parent_final_status=2)),
            ('resurrected-after-revoked',dict(retire_before_suspend=4,parent_final_status=1)),
            ('wrong-parent-action-none',dict(parent_action=0)),
            ('wrong-parent-action-keep',dict(parent_action=1)),
            ('wrong-parent-action-consume',dict(parent_action=3)),
            ('mutated-parent-rights-while-suspended',dict(mutate_parent_rights=True)),
        ):
            bad_exec,bad_raw,bad_proto=self.suspended_widening_trace(**kwargs)
            with self.subTest(case=label),self.assertRaisesRegex(ValueError,'no actual Grant widening'):
                grant_widening_witness(bad_exec,bad_raw,bad_proto)

    def test_grant_counterexample_verifies_business_write_return_event_and_unchanged_siblings(self):
        definition,execution=unsafe_meter_fixture(2)
        trace_exec,raw,protocol=self.suspended_widening_trace()
        vm=execution['observations']['vm']
        for offset,row in enumerate(vm):
            row['sequence']=10+offset
        execution['observations']['vm']=trace_exec['observations']['vm']+vm
        witness=counterexample(definition,execution,raw,BPA_SHA256,protocol)
        self.assertEqual(witness['child'],3)
        self.assertEqual(witness['record']['rights'],3)
        self.assertEqual(witness['parent']['rights'],1)
        self.assertEqual(GRANT_WIDEN_BUSINESS,dict(returned=0xbad00005,actions=[[11,0,1,2,0]]))
        # Tampering terminal, returned value, object 101 update, event, sibling
        # object 102, or ownership bindings must each fail counterexample().
        cases=[]
        c=deepcopy(execution); c['observations']['termination'][0]['class']='KernelFault'
        cases.append(('non-completed-terminal',c,'did not complete'))
        c=deepcopy(execution); c['receipt']['trace']=['txplane-suite4-result-v1;returned=0600d0ba']
        cases.append(('wrong-return-value',c,'wrong business return'))
        c=deepcopy(execution); c['after']['objects'][0]['value']['bytes']=list((100).to_bytes(4,'little')+bytes(12))
        cases.append(('missing-object-101-increment',c,'state/version mismatch'))
        c=deepcopy(execution); c['receipt']['events'][0]['frame']=1
        cases.append(('wrong-event-frame',c,'business event'))
        c=deepcopy(execution); c['after']['objects'][1]['value']['bytes'][0]^=1
        cases.append(('mutated-sibling-object',c,'state/version mismatch'))
        c=deepcopy(execution); c['after']['bindings']=[]
        cases.append(('mutated-ownership-bindings',c,'ownership bindings'))
        for label,mutated,pattern in cases:
            with self.subTest(case=label),self.assertRaisesRegex(ValueError,pattern):
                counterexample(definition,mutated,raw,BPA_SHA256,protocol)


if __name__=='__main__': unittest.main()
