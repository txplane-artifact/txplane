import copy,json,struct,sys,tempfile,unittest
from functools import partial
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g3_call_trace import verify_nr,verify_nr_topology,verify_gs as verify_gs_receipt,invocations,request_abi
from e07_security import sha

# The receipt fixture carries the two deployed type IDs used by the production oracle.
verify_gs = partial(verify_gs_receipt, state_type=0x80000000, config_type=0x80000001)


def call(mid,mask,facts,kind,records,stride,version,deny=False):
    offset=14 if kind=='ancestors' else 18
    facts=list(facts);facts[offset:offset+4]=[2000 if records else 0,len(records),stride,version]
    raw=b''.join(struct.pack('<'+'I'*(stride//4),*row) for row in records)
    return dict(module_id=mid,abi_status=0,input_hex=None,output_hex=struct.pack('<2I',*((2,77) if deny else (1,0))).hex(),borrowed=dict(invocation_abi=4,descriptor_hex=struct.pack('<12I',4,48,1,1,1,0,mask,1000,88,0,0,0).hex(),ranges=[dict(kind='facts_descriptor',address=1000,bytes_hex=struct.pack('<22I',*facts).hex()),dict(kind=kind,address=2000 if records else 0,bytes_hex=raw.hex())]))


def execution(calls):
    return dict(receipt=dict(trace=['txplane-workload-observation-v1;'+json.dumps(dict(security_invocations=dict(schema='txplane.security-invocations.v2',error=None,calls=calls)))]),observations=dict(grant_snapshots=[]))


def replace_calls(e,calls):
    value=json.loads(e['receipt']['trace'][0].split(';',1)[1]);value['security_invocations']['calls']=calls;e['receipt']['trace'][0]='txplane-workload-observation-v1;'+json.dumps(value)


def nr(negative):
    facts=[];calls=[]
    for i in range(3 if negative else 2):
        f=[0]*22;f[:5]=[501 if i==1 else 502 if i==2 else 0,501 if i!=1 else 502,41 if i==1 else 72 if i==2 else 0xffffffff,72 if i==1 else 41,0]
        ancestors=[] if i==0 else [(100,501,41,0)] if i==1 else [(101,502,72,0),(100,501,41,0)]
        calls.append(call(91,2,f,'ancestors',ancestors,16,1,negative and i==2));facts.append(f)
    return execution(calls),calls


def gs(deny):
    f=[0]*22;f[4]=2
    rows=[(3,4+i,i,9000+i,1 if (i>=2 or deny and i==1) else 3,1,2 if i<2 else 1,2 if i<2 else 1,0x80000000 if i<2 else 0x80000001) for i in range(4)]
    c=call(93,4,f,'proposed_grants',rows,36,2,deny);e=execution([c]);e['observations']['grant_snapshots']=[dict(records={'Ok':[dict(object=9000+i,rights=3 if i<2 else 1) for i in range(4)]})]
    return e,c


class CallTraceTests(unittest.TestCase):
    def test_topology_uses_opaque_authority_handles_not_catalog_order(self):
        names=['e07_a','e07_b1','e07_b2','e07_b3','e07_b4']
        catalog=[dict(name=name,id=handle,artifact='elf-'+name,domain=90+i,entry_ids=[0]) for i,(name,handle) in enumerate(zip(names,[43,9,21,76,1]))]
        for count,calls in [(2,1),(2,8),(5,8)]:
            order=[0]+([1]*calls if count==2 else [1+i%4 for i in range(calls)])
            frames=[dict(parent=0xffffffff if i==0 else 0,contract=catalog[n]['id'],domain=catalog[n]['domain'],entry=0,state=1) for i,n in enumerate(order)]
            e=dict(receipt=dict(status='Committed',transaction=12),observations=dict(input=dict(contracts=catalog),grant_snapshots=[dict(transaction=12,sequence=18,frames={'Ok':frames})],vm=[dict(kind='MemoryPublished',owner=43,view=i,generation=8) for i in range(calls+1)],meters=[dict(traps=[dict(gpr=[0]*17+[1]) for _ in range(calls)])]))
            self.assertEqual(verify_nr_topology(e,calls,count)['actual_entered_contracts'],count)
            changes={
                'missing_frame':lambda x:x['observations']['grant_snapshots'][-1]['frames']['Ok'].pop(),
                'unknown_handle':lambda x:x['observations']['grant_snapshots'][-1]['frames']['Ok'][1].update(contract=999),
                'wrong_scope':lambda x:x['observations']['grant_snapshots'][-1]['frames']['Ok'][1].update(domain=999),
                'wrong_parent':lambda x:x['observations']['grant_snapshots'][-1]['frames']['Ok'][1].update(parent=1),
                'wrong_entry':lambda x:x['observations']['grant_snapshots'][-1]['frames']['Ok'][1].update(entry=3),
                'unfinished':lambda x:x['observations']['grant_snapshots'][-1]['frames']['Ok'][1].update(state=0),
                'resolver_failure':lambda x:x['observations']['grant_snapshots'][-1].update(frames={'Err':'invalid'}),
                'stale_transaction':lambda x:x['observations']['grant_snapshots'][-1].update(transaction=11),
                'no_snapshot':lambda x:x['observations'].update(grant_snapshots=[]),
                'no_views':lambda x:x['observations'].update(vm=[]),
                'duplicate_view':lambda x:x['observations']['vm'][1].update(view=0),
                'missing_call':lambda x:x['observations'].update(meters=[]),
                'shared_domain':lambda x:x['observations']['input']['contracts'][1].update(domain=90),
                'denied_candidate':lambda x:x['receipt'].update(status='Rejected(InvalidEffect)'),
            }
            for label,change in changes.items():
                bad=copy.deepcopy(e);change(bad)
                with self.subTest(contracts=count,calls=calls,mutation=label),self.assertRaises(ValueError):verify_nr_topology(bad,calls,count)

    def test_real_nr_chain_and_decisions(self):
        for negative in (False,True):
            e,calls=nr(negative);verify_nr(e,'kernel-module',1,2,negative,4)
            for mutation in ('missing-call','wrong-module','bad-event','fact-mask','ancestor','decision','abi-status','missing-range'):
                bad=copy.deepcopy(calls)
                if mutation=='missing-call':bad.pop()
                elif mutation=='wrong-module':bad[0]['module_id']=93
                elif mutation in ('bad-event','fact-mask'):
                    h=list(struct.unpack('<12I',bytes.fromhex(bad[0]['borrowed']['descriptor_hex'])));h[2 if mutation=='bad-event' else 6]=3;bad[0]['borrowed']['descriptor_hex']=struct.pack('<12I',*h).hex()
                elif mutation=='ancestor':bad[1]['borrowed']['ranges'][1]['bytes_hex']=struct.pack('<4I',100,501,99,0).hex()
                elif mutation=='decision':bad[0]['output_hex']=struct.pack('<2I',2,77).hex()
                elif mutation=='abi-status':bad[0]['abi_status']=1
                else:bad[0]['borrowed']['ranges'].pop()
                changed=copy.deepcopy(e);replace_calls(changed,bad)
                with self.subTest(negative=negative,mutation=mutation):
                    with self.assertRaises(ValueError):verify_nr(changed,'kernel-module',1,2,negative,4)

    def test_candidates_resolve_opaque_handles_not_ledger_ids(self):
        for deny in (False,True):
            e,c=gs(deny);verify_gs(e,'kernel-module',4,1,deny,2 if deny else 0,4)
            for mutation in ('type','source','scope','parent','object','rights','action','stride','version','output'):
                changed=copy.deepcopy(e);bad=copy.deepcopy(c)
                if mutation in ('stride','version'):
                    f=list(struct.unpack('<22I',bytes.fromhex(bad['borrowed']['ranges'][0]['bytes_hex'])));f[20 if mutation=='stride' else 21]=1;bad['borrowed']['ranges'][0]['bytes_hex']=struct.pack('<22I',*f).hex()
                elif mutation=='output':bad['output_hex']=struct.pack('<2I',2 if not deny else 1,77 if not deny else 0).hex()
                else:
                    values=list(struct.unpack('<36I',bytes.fromhex(bad['borrowed']['ranges'][1]['bytes_hex'])));field={'type':8,'source':0,'scope':5,'parent':2,'object':3,'rights':4,'action':6}[mutation];values[field]=12345;bad['borrowed']['ranges'][1]['bytes_hex']=struct.pack('<36I',*values).hex()
                replace_calls(changed,[bad])
                with self.subTest(deny=deny,mutation=mutation):
                    with self.assertRaises(ValueError):verify_gs(changed,'kernel-module',4,1,deny,2 if deny else 0,4)

    def test_denied_first_child_has_no_effect_stage_snapshot(self):
        e,c=gs(True)
        e['receipt'].update(status='Rejected(InvalidEffect)',transaction=1001,failure=dict(code=77,frame=1))
        objects=[dict(type=0x80000000,length=4),dict(type=0x80000001,length=4),dict(type=0x80000000,length=4),dict(type=0x80000001,length=4)]
        order=[2,0,3,1]
        e['observations'].update(grant_snapshots=[],input=dict(bound=[],root_entry=2,objects=objects,
            arguments=[dict(path=i,object=obj,rights=3 if i<2 else 1) for i,obj in enumerate(order)],
            contracts=[dict(name='e07_a',id=43,domain=10),dict(name='e07_b1',id=72,domain=20)]),
            vm=[dict(kind='MemoryPublished',owner=0,transaction=1001,view=7,generation=8,sequence=10),
                dict(kind='UserToKernel',call=1,transaction=1001,view=7,generation=8,sequence=20)],
            meters=[dict(traps=[dict(gpr=[0]*17+[1])])])
        f=list(struct.unpack('<22I',bytes.fromhex(c['borrowed']['ranges'][0]['bytes_hex'])))
        f[:4]=[10,20,43,72];c['borrowed']['ranges'][0]['bytes_hex']=struct.pack('<22I',*f).hex()
        values=list(struct.unpack('<36I',bytes.fromhex(c['borrowed']['ranges'][1]['bytes_hex'])))
        for i,obj in enumerate(order):values[9*i+3]=obj
        c['borrowed']['ranges'][1]['bytes_hex']=struct.pack('<36I',*values).hex();replace_calls(e,[c])
        r=verify_gs(e,'kernel-module',4,1,True,2,4)
        self.assertEqual(r['authority_witnesses'][0]['kind'],'admitted-root-imports-plus-actual-first-CALL')
        mutations={
            'missing-root-arguments':lambda x:x['observations']['input'].update(arguments=[]),
            'bound-precedes-root':lambda x:x['observations']['input'].update(bound=[dict(object=2)]),
            'wrong-import-order':lambda x:x['observations']['input']['arguments'][0].update(path=1),
            'wrong-root-object':lambda x:x['observations']['input']['arguments'][0].update(object=1),
            'wrong-root-rights':lambda x:x['observations']['input']['arguments'][0].update(rights=1),
            'wrong-import-type':lambda x:x['observations']['input']['objects'][2].update(type=0x80000001),
            'wrong-import-length':lambda x:x['observations']['input']['objects'][2].update(length=8),
            'missing-call':lambda x:x['observations'].update(meters=[]),
            'two-calls':lambda x:x['observations']['meters'][0]['traps'].append(dict(gpr=[0]*17+[1])),
            'later-child':lambda x:x['receipt']['failure'].update(frame=2),
            'mandatory-rejection':lambda x:x['receipt']['failure'].update(code=45),
            'no-root-publication':lambda x:x['observations']['vm'].pop(0),
            'stale-root-generation':lambda x:x['observations']['vm'][1].update(generation=7),
            'wrong-view':lambda x:x['observations']['vm'][1].update(view=8),
            'old-transaction':lambda x:x['observations']['vm'][1].update(transaction=1000),
            'transition-before-publish':lambda x:x['observations']['vm'][1].update(sequence=9),
            'retired-view':lambda x:x['observations']['vm'].append(dict(kind='BackingRetired',view=7,generation=8,sequence=15)),
            'wrong-caller-domain':lambda x:x['observations']['input']['contracts'][0].update(domain=99),
        }
        for name,mutate in mutations.items():
            bad=copy.deepcopy(e);mutate(bad)
            with self.subTest(mutation=name),self.assertRaises(ValueError):verify_gs(bad,'kernel-module',4,1,True,2,4)
        for field in (1,2,3):
            bad=copy.deepcopy(e);modified=copy.deepcopy(c);words=list(struct.unpack('<36I',bytes.fromhex(modified['borrowed']['ranges'][1]['bytes_hex'])))
            words[field]=99;modified['borrowed']['ranges'][1]['bytes_hex']=struct.pack('<36I',*words).hex();replace_calls(bad,[modified])
            with self.subTest(candidate_field=field),self.assertRaises(ValueError):verify_gs(bad,'kernel-module',4,1,True,2,4)
        # A successful transaction still requires the real terminal authority.
        bad=copy.deepcopy(e);bad['receipt'].update(status='Committed')
        with self.assertRaises(ValueError):verify_gs(bad,'kernel-module',4,1,False,0,4)

    def test_capture_failure_and_version_mixing(self):
        e,calls=nr(False)
        with self.assertRaises(ValueError):invocations(e,91,2,3)
        for field,value in [('schema','txplane.security-invocations.v1'),('error','truncated')]:
            changed=copy.deepcopy(e);record=json.loads(changed['receipt']['trace'][0].split(';',1)[1]);record['security_invocations'][field]=value;changed['receipt']['trace'][0]='txplane-workload-observation-v1;'+json.dumps(record)
            with self.assertRaises(ValueError):invocations(changed,91,2,4)
        legacy=copy.deepcopy(calls)
        for c in legacy:c['borrowed']=None;c['input_hex']='00'
        replace_calls(e,legacy);self.assertEqual(len(invocations(e,91,2,3)),2)
        with self.assertRaises(ValueError):invocations(e,91,2,4)

    def test_request_cannot_relabel_old_build_or_swap_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);artifact=base/'module.elf';artifact.write_bytes(b'kernel');manifest=base/'resolved.json'
            m=dict(security_abi=3,files={'module.elf':sha(artifact)});manifest.write_text(json.dumps(m))
            marker=dict(path=str(manifest),sha256=sha(manifest),security_abi=4);vector=dict(recipe=dict(parameters=dict(security_build=marker)));req=dict(artifacts=dict(kernel=dict(path=str(artifact),sha256=sha(artifact))))
            with self.assertRaises(ValueError):request_abi(req,vector)
            m.update(security_abi=4,provider_dispatch='formal-v2');manifest.write_text(json.dumps(m));marker['sha256']=sha(manifest)
            self.assertEqual(request_abi(req,vector),4);artifact.write_bytes(b'swapped')
            with self.assertRaises(ValueError):request_abi(req,vector)

if __name__=='__main__':unittest.main()
