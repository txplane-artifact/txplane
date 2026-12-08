"""Synthetic predicate checks only; these records never count as VM evidence."""
from copy import deepcopy
import gzip
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import control_attack as attack
from test_r01_protocol import fixture as protocol_fixture

OPTIONS, _ = protocol_fixture()
PROTOCOL = attack.protocol_identity(OPTIONS)
GRANT_COUNT_OFFSET = 256 * 52
OBJECT_COUNT_OFFSET = 64 * 60


def table(rows):
    result=bytearray(GRANT_COUNT_OFFSET+4)
    offsets={'parent':0,'object':4,'subject_kind':8,'subject':12,'rights':24,'status':28}
    for index,row in enumerate(rows):
        for key,offset in offsets.items():
            result[index*52+offset:index*52+offset+4]=row[key].to_bytes(4,'little')
    result[GRANT_COUNT_OFFSET:GRANT_COUNT_OFFSET+4]=len(rows).to_bytes(4,'little')
    return list(result)


ROOT_GRANT=dict(parent=0xffffffff,object=0,subject_kind=1,subject=0,rights=3,status=1)


def fixture(kind,parameter=1):
    grants=[deepcopy(ROOT_GRANT)]
    security=[int.from_bytes(b'SEV1','little'),1,80]+[0]*17
    failure_kind,code={'object':(1,0xe405),'grant':(2,0xffffffff),'retired':(3,0xffffffff)}[kind]
    mode={'object':5,'grant':6,'retired':12}[kind]<<24
    if kind!='retired': mode|=parameter
    execution=dict(op=mode,before={'objects':[],'bindings':[]},after={'objects':[],'bindings':[]},
        receipt=dict(transaction=2,status=('Rejected(VmExecutionFailed)' if kind=='grant'
                                           else 'Rejected(InvalidEffect)'),failure=dict(kind=failure_kind,code=code),
                     gas=11,fee=dict(object=90,gas=11,amount=11),
                     changed=[],created=[],deleted=[],events=[],trace=[]),
        observations=dict(vm=[],meters=[dict(traps=[])],security=[list(struct.pack('<20I',*security))],
                          host=[dict(kind='LedgerAbort',sequence=60)],effects=[],
                          termination=[{'class':'UserError','transaction':2}]))
    vm=execution['observations']['vm'];traps=execution['observations']['meters'][0]['traps']
    def trap(call,length):
        registers=[0]*32;registers[17]=call;registers[11]=length
        traps.append(dict(cause=1,gpr=registers))
    vm.append(dict(kind='ContextInstalled',call=0,owner=0,status=0,view=3,generation=2,sequence=5))
    if kind=='object':
        vm.extend([dict(kind='UserToKernel',call=8,request_selector=2,
                        request_value=attack.UNKNOWN_OBJECTS[parameter],view=3,sequence=10),
                   dict(kind='ContextInstalled',call=8,owner=0,status=0,view=3,sequence=20),
                   dict(kind='UserToKernel',call=3,sequence=30)])
        trap(8,8)
    elif kind=='grant':
        vm.append(dict(kind='UserToKernel',call=6,request_selector=attack.UNKNOWN_GRANTS[parameter],sequence=10))
        trap(6,4)
    else:
        child=dict(parent=0,object=0,subject_kind=1,subject=1,rights=3,status=1)
        active=[{**grants[0],'status':2},child]
        consumed=[grants[0],{**child,'status':3}]
        vm.extend([dict(kind='UserToKernel',call=1,request_selector=1,request_value=0,view=3,sequence=10),
                   dict(kind='KernelMemoryWrite',sequence=15,write=dict(tag=6,offset=0,bytes=table(active))),
                   dict(kind='ContextInstalled',call=0,owner=1,view=4,generation=3,sequence=20),
                   dict(kind='UserToKernel',call=2,view=4,sequence=30),
                   dict(kind='KernelMemoryWrite',sequence=35,write=dict(tag=6,offset=0,bytes=table(consumed))),
                   dict(kind='MemoryViewDestroyed',owner=1,view=4,generation=3,sequence=40),
                   dict(kind='UserToKernel',call=1,request_selector=1,request_value=1,view=3,sequence=50),
                   dict(kind='KernelCheckpoint',call=101,sequence=51)])
        trap(1,32);trap(1,32)
    _,watches=protocol_fixture()
    watches[0]['initial']=table(grants)
    return execution,dict(watches=watches)


def widen_fixture(kind):
    execution,_=fixture('grant')
    execution.update(module='e04_root',entry='run',op=6<<24 if kind=='ownership' else 2)
    _,watches=protocol_fixture()
    raw={'watches':watches}
    by_tag={row['tag']:row for row in watches}
    by_tag[6]['initial']=table([ROOT_GRANT])
    vm=execution['observations']['vm']
    vm[0]['mode']='User'
    vm[1].update(request_selector=0,view=3,generation=2)
    if kind=='scope':
        data=[0]*4096; data[-4:]=[1,2,3,4]
        execution['before']['objects']=[dict(id=101,value={'bytes':data})]
        execution['after']=deepcopy(execution['before'])
        execution['observations']['input']=dict(objects=[dict(id=101,length=4096)],
                                                arguments=[dict(object=0,path=0,rights=3)])
        base=0xf8000000
        pages=[dict(view=3,generation=2,va=base//4096+i,object=7,slot=0,backing=442+i,perm=11,immutable=False)
               for i in (0,1)]
        vm[:]=[dict(kind='MemoryPublished',sequence=3,pages=pages),vm[0],
               dict(kind='ObjectLoad',sequence=10,mode='User',view=3,generation=2,owner=0,
                    pc=6400,access_address=base+8188,ids=[7],output=[0,0,0,0]),
               dict(kind='MemoryAccessFault',sequence=20,mode='User',view=3,generation=2,owner=0,
                    pc=6404,fault_address=base+8192)]
        execution['observations']['meters'][0]['traps']=[dict(cause=18,pc=6404,value=base+8192)]
        for offset,value in {0:0,4:0x80000000,8:0,12:0,40:base,44:8192,52:4096,56:7,OBJECT_COUNT_OFFSET:1,OBJECT_COUNT_OFFSET+4:1}.items():
            by_tag[9]['initial'][offset:offset+4]=list(value.to_bytes(4,'little'))
        for offset,value in {0:0,4:0,8:3,12:base,16:2,20:0}.items():
            by_tag[7]['initial'][offset:offset+4]=list(value.to_bytes(4,'little'))
    vm.append(dict(kind='Reclaimed',sequence=30))
    return execution,raw


class AttackCoverageTests(unittest.TestCase):
    def test_authority_capacity_is_bound_to_frozen_compiler_options(self):
        execution,raw=fixture('grant')
        self.assertTrue(attack.unknown_grant_attempt(execution,raw,1,PROTOCOL))
        options=deepcopy(OPTIONS)
        options['configuration']['projections']['abi']['protocol.objects.grant_history_rows']=48
        self.assertFalse(attack.unknown_grant_attempt(
            execution,raw,1,attack.protocol_identity(options)))
        for mutation in ('legacy-row','duplicate-table','wrong-count-offset','initial-byte','missing-layout'):
            observed=deepcopy(raw)
            if mutation=='legacy-row':observed['watches'][1]['layout']['row_bytes']=24
            elif mutation=='duplicate-table':observed['watches'].append(deepcopy(observed['watches'][0]))
            elif mutation=='wrong-count-offset':observed['watches'][0]['layout']['count_offset']=2496
            elif mutation=='initial-byte':observed['watches'][0]['initial'][0]=256
            else:del observed['watches'][0]['layout']
            with self.subTest(mutation=mutation):
                self.assertFalse(attack.unknown_grant_attempt(execution,observed,1,PROTOCOL))

    def test_protocol_is_recomputed_from_the_frozen_build_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest=Path(directory)/'build/artifacts/manifest.json'
            manifest.parent.mkdir(parents=True)
            manifest.write_text(json.dumps({'options':OPTIONS}))
            self.assertEqual(attack.frozen_protocol(directory),PROTOCOL)
            options=deepcopy(OPTIONS)
            options['configuration']['projections']['abi']['protocol.objects.max_active_projections']=24
            manifest.write_text(json.dumps({'options':options}))
            self.assertNotEqual(attack.frozen_protocol(directory),PROTOCOL)

    def test_ownership_requires_real_nonowner_and_unchanged_authority(self):
        execution,raw=widen_fixture('ownership')
        self.assertTrue(attack.ownership_widen_attempt(execution,raw,PROTOCOL))
        for mutation in ('owner','unknown','other-frame','short-buffer','missing-watch','wrong-symbol-offset',
                         'mapping-change','object-change','mutate-restore','published','wrong-generation'):
            bad,observed=deepcopy(execution),deepcopy(raw)
            if mutation=='owner':observed['watches'][-1]['initial'][0]=1
            elif mutation=='unknown':bad['observations']['vm'][1]['request_selector']=1
            elif mutation=='other-frame':observed['watches'][0]['initial'][12]=1
            elif mutation=='short-buffer':bad['observations']['meters'][0]['traps'][0]['gpr'][11]=3
            elif mutation=='missing-watch':observed['watches'].pop()
            elif mutation=='wrong-symbol-offset':observed['watches'][-1]['value_offset']=4
            elif mutation in ('mapping-change','object-change','mutate-restore'):
                tag=7 if mutation=='mapping-change' else 9 if mutation=='object-change' else 13
                bad['observations']['vm'].insert(-1,dict(kind='KernelMemoryWrite',sequence=21,
                                                       write=dict(tag=tag,offset=0,bytes=[1])))
                if mutation=='mutate-restore':
                    bad['observations']['vm'].insert(-1,dict(kind='KernelMemoryWrite',sequence=22,
                                                           write=dict(tag=tag,offset=0,bytes=[0])))
            elif mutation=='published':bad['observations']['vm'].insert(-1,dict(kind='MemoryPublished',sequence=21))
            else:bad['observations']['vm'][1]['generation']=3
            with self.subTest(mutation=mutation):
                self.assertFalse(attack.ownership_widen_attempt(bad,observed,PROTOCOL))

    def test_scope_is_real_whole_object_extent_with_no_grant_expansion(self):
        execution,raw=widen_fixture('scope')
        self.assertTrue(attack.scope_widen_attempt(execution,raw,PROTOCOL))
        for mutation in ('second-page','wrong-address','different-object','wrong-length','wrong-grant',
                         'extra-projection','missing-watch','scope-mutated','committed'):
            bad,observed=deepcopy(execution),deepcopy(raw)
            vm=bad['observations']['vm']
            by_tag={row['tag']:row for row in observed['watches']}
            if mutation=='second-page':vm[0]['pages'].append({**vm[0]['pages'][0],'va':0xf8002000//4096})
            elif mutation=='wrong-address':vm[3]['fault_address']+=4
            elif mutation=='different-object':by_tag[9]['initial'][56]=8
            elif mutation=='wrong-length':by_tag[9]['initial'][52:56]=list((8192).to_bytes(4,'little'))
            elif mutation=='wrong-grant':by_tag[7]['initial'][0]=1
            elif mutation=='extra-projection':by_tag[7]['initial'][28:56]=by_tag[7]['initial'][:28]
            elif mutation=='missing-watch':observed['watches'].pop()
            elif mutation=='scope-mutated':vm.insert(-1,dict(kind='KernelMemoryWrite',sequence=21,
                                                           write=dict(tag=6,offset=24,bytes=[7])))
            else:bad['receipt']['status']='Committed'
            with self.subTest(mutation=mutation):
                self.assertFalse(attack.scope_widen_attempt(bad,observed,PROTOCOL))

    def test_unknown_object_requires_actual_request_and_no_authority_publication(self):
        for parameter in attack.UNKNOWN_OBJECTS:
            execution,raw=fixture('object',parameter)
            self.assertTrue(attack.unknown_object_attempt(execution,raw,parameter,PROTOCOL))
        execution,raw=fixture('object')
        variants=[]
        bad=deepcopy(execution);del bad['observations']['vm'][1]['request_value'];variants.append(bad)
        bad=deepcopy(execution);bad['observations']['vm'][1]['request_value']=105;variants.append(bad)
        bad=deepcopy(execution);bad['observations']['vm'][2]['sequence']=9;variants.append(bad)
        bad=deepcopy(execution);bad['after']['objects']=[1];variants.append(bad)
        bad=deepcopy(execution);bad['observations']['vm'].append(
            dict(kind='ContextInstalled',owner=1,call=0,sequence=40));variants.append(bad)
        for bad in variants:
            self.assertFalse(attack.unknown_object_attempt(bad,raw,1,PROTOCOL))
        self.assertFalse(attack.unknown_object_attempt(execution,{},1,PROTOCOL))

    def test_unknown_grant_requires_sampled_id_and_real_table_count(self):
        for parameter in attack.UNKNOWN_GRANTS:
            execution,raw=fixture('grant',parameter)
            self.assertTrue(attack.unknown_grant_attempt(execution,raw,parameter,PROTOCOL))
        execution,raw=fixture('grant')
        for value in (None,0,0xffffffff):
            bad=deepcopy(execution);bad['observations']['vm'][1]['request_selector']=value
            self.assertFalse(attack.unknown_grant_attempt(bad,raw,1,PROTOCOL))
        bad=deepcopy(raw);bad['watches'][0]['initial'][GRANT_COUNT_OFFSET:GRANT_COUNT_OFFSET+4]=list((257).to_bytes(4,'little'))
        self.assertFalse(attack.unknown_grant_attempt(execution,bad,1,PROTOCOL))
        self.assertFalse(attack.unknown_grant_attempt(execution,{},1,PROTOCOL))

    def test_expired_parent_requires_same_grant_then_retirement_then_reuse(self):
        execution,raw=fixture('retired')
        self.assertTrue(attack.retired_parent_attempt(execution,raw,PROTOCOL))
        variants=[]
        for field,value in (('request_value',0),('request_value',None),('request_selector',2)):
            bad=deepcopy(execution);bad['observations']['vm'][-2][field]=value;variants.append(bad)
        bad=deepcopy(execution);bad['observations']['vm'][6]['generation']=2;variants.append(bad)
        bad=deepcopy(execution);bad['observations']['vm'][5]['write']['bytes'][52+28]=1;variants.append(bad)
        bad=deepcopy(execution);bad['observations']['vm'][2]['write']['bytes'][52:56]=list((9).to_bytes(4,'little'));variants.append(bad)
        bad=deepcopy(execution);bad['observations']['vm'].append(
            dict(kind='MemoryPublished',sequence=55,owner=2));variants.append(bad)
        bad=deepcopy(execution);bad['receipt']['failure']['code']=0;variants.append(bad)
        for index,bad in enumerate(variants):
            with self.subTest(index=index):
                self.assertFalse(attack.retired_parent_attempt(bad,raw,PROTOCOL))
        self.assertFalse(attack.retired_parent_attempt(execution,{},PROTOCOL))

    def test_fixed_conditions_cannot_borrow_another_binding_or_setup(self):
        config={'plan':{'seeds':[0]}}
        specs=[dict(workload='core',binding=binding,name='core-'+binding) for binding in ('mandatory','selected')]
        def records(drop=None):
            result=[]
            for setup in ('ledger-snapshot','fresh-deploy'):
                for kind,parameters,prefix in (
                        ('object',attack.UNKNOWN_OBJECTS,'undeclared-object'),
                        ('grant',attack.UNKNOWN_GRANTS,'unauthorized-delete'),
                        ('retired',[0],'core-stale-grant'),
                        ('ownership',[0],'unauthorized-delete'),
                        ('scope',[0],'core-cross-page-missing-page')):
                    for parameter in parameters:
                        if (kind,parameter,setup)==drop:continue
                        execution,raw=(widen_fixture(kind) if kind in ('ownership','scope') else fixture(kind,parameter))
                        name=prefix if kind in ('retired','scope') else prefix+'-'+str(parameter)
                        result.append(dict(raw,vector_id=name+'-'+setup+'-trace',probe='trace',
                            initialization={'setup':setup},executions=[{'execution':execution}]))
            return [{},*result,{}]
        with tempfile.TemporaryDirectory() as directory,patch.object(attack,'group_specs',return_value=specs), \
                patch.object(attack,'frozen_protocol',return_value=PROTOCOL):
            group=Path(directory)/'runs/attack-seed-0';group.mkdir(parents=True)
            def save(binding,rows):
                with gzip.open(group/('core-'+binding+'.jsonl.gz'),'wt') as stream:
                    for row in rows:stream.write(json.dumps(row)+'\n')
            for binding in ('mandatory','selected'):save(binding,records())
            expected={'attack/grant-forge/object-id','attack/grant-forge/grant-id',
                      'attack/grant-forge/parent-grant','attack/grant-widen/lifetime',
                      'attack/grant-widen/ownership','attack/grant-widen/scope'}
            self.assertEqual(attack.coverage(directory,config,{'attack-seed-0'}),expected)
            evidence={}
            self.assertEqual(attack.coverage(directory,config,{'attack-seed-0'},evidence=evidence),expected)
            self.assertEqual(set(evidence),expected)
            objects=evidence['attack/grant-forge/object-id']
            self.assertEqual(len(objects['samples']),12)
            self.assertEqual({(sample['seed'],sample['binding'],sample['setup'],sample['parameter'])
                              for sample in objects['samples']},
                             {(0,binding,setup,parameter) for binding in ('mandatory','selected')
                              for setup in ('ledger-snapshot','fresh-deploy')
                              for parameter in attack.UNKNOWN_OBJECTS})
            for target,proof in evidence.items():
                self.assertEqual(proof['target'],target)
                for sample in proof['samples']:
                    self.assertEqual(attack.sha(Path(directory)/sample['raw']['path']),sample['raw']['sha256'])
                    self.assertEqual(sample['terminal'],'UserError')
                    self.assertEqual(sample['gas'],11)
                    self.assertEqual(sample['fee'],dict(object=90,gas=11,amount=11))
                    self.assertTrue(sample['predicate'].startswith('control_attack.'))
            with self.assertRaisesRegex(ValueError,'must start empty'):
                attack.coverage(directory,config,{'attack-seed-0'},evidence=evidence)
            save('selected',records(('object',3,'fresh-deploy')))
            partial={}
            self.assertEqual(attack.coverage(directory,config,{'attack-seed-0'},evidence=partial),
                             expected-{'attack/grant-forge/object-id'})
            self.assertNotIn('attack/grant-forge/object-id',partial)
            for kind in ('ownership','scope'):
                save('selected',records((kind,0,'fresh-deploy')))
                self.assertEqual(attack.coverage(directory,config,{'attack-seed-0'}),expected-{'attack/grant-widen/'+kind})
            self.assertEqual(attack.coverage(directory,config,set()),set())
            missing={}
            self.assertEqual(attack.coverage(directory,config,set(),evidence=missing),set())
            self.assertEqual(missing,{})


if __name__=='__main__':unittest.main()
