"""Independent V4 CALL diagnostic oracle. Snapshots are not transport bytes."""
import json,struct
from collections import Counter
from pathlib import Path
from e07_security import sha
from e07_g3_providers import is_v4
from real_evidence import require
MAX=0xffffffff


def verify_nr_topology(execution,calls,contracts):
    """Check entered contracts from authority, independently of provider facts.

    All points share the five-member catalog. The two/five distinction is the
    actual transaction topology, not the number of deployed or imported ELFs.
    This success-only check must not count an unpublished denied candidate.
    """
    names=('e07_a','e07_b1','e07_b2','e07_b3','e07_b4')
    require(type(calls) is int and 1<=calls<=12 and contracts in (2,5),'invalid expected topology')
    require(contracts!=5 or calls>=4,'five active contracts require four child calls')
    receipt=execution['receipt']
    require(receipt['status']=='Committed','success topology cannot interpret denied candidates as entered')
    obs=execution['observations'];directory=obs['input']['contracts']
    require(len(directory)==5 and {c['name'] for c in directory}==set(names),'wrong common five-contract catalog')
    require(len({c['id'] for c in directory})==len({c['artifact'] for c in directory})==len({c['domain'] for c in directory})==5,'catalog identities/domains are not independent')
    require(all(c['entry_ids']==[0] for c in directory),'wrong protected entry catalog')
    by_handle={c['id']:c for c in directory}
    snapshots=obs['grant_snapshots'];require(snapshots,'missing authoritative final FrameHistory snapshot')
    snapshot=snapshots[-1]
    require(snapshot['transaction']==receipt['transaction'],'snapshot belongs to another transaction')
    require(set(snapshot['frames'])=={'Ok'},'FrameHistory resolver failed')
    frames=snapshot['frames']['Ok'];require(len(frames)==calls+1,'wrong actual Frame/call count')
    expected=['e07_a']+(['e07_b1']*calls if contracts==2 else [names[1+i%4] for i in range(calls)])
    actual=[]
    for fid,row in enumerate(frames):
        require(row['contract'] in by_handle,'Frame refers to unimported contract')
        contract=by_handle[row['contract']];actual.append(contract['name'])
        require(row['domain']==contract['domain'],'Frame authority domain differs from imported contract')
        require(row['entry']==0 and row['state']==1,'wrong entry or unfinished/failed Frame')
        require(row['parent']==(MAX if fid==0 else 0),'wrong actual parent/depth; not sequential root children')
    require(actual==expected and len(set(actual))==contracts,'actual entered contract sequence/distinct count differs')
    published=[v for v in obs['vm'] if v['kind']=='MemoryPublished' and v['owner'] is not None]
    require(len(published)==len(frames),'published USER views do not match completed Frames')
    require(all(type(v['view']) is int and type(v['generation']) is int for v in published),'missing actual view/generation')
    require(len({(v['view'],v['generation']) for v in published})==len(frames),'duplicate published view generation')
    traps=[t for m in obs['meters'] for t in m['traps']]
    require(sum(t['gpr'][17]==1 for t in traps)==calls,'actual CALL instruction count differs')
    return dict(deployed_catalog_contracts=5,imported_contracts=len(directory),actual_entered_contracts=len(set(actual)),actual_frames=len(frames),actual_child_calls=calls,actual_entered_names=actual,visits=dict(Counter(actual)),snapshot_sequence=snapshot['sequence'],evidence='resolver-validated FrameHistoryV2 + actual USER MemoryPublished; no module-fact inference')


def request_abi(request,vector,*,artifact_resolver=Path):
    marker=vector['recipe'].get('parameters',{}).get('security_build')
    if marker is None:return 3
    require(set(marker)=={'path','sha256','security_abi'},'invalid security build identity')
    path=artifact_resolver(marker['path']);require(sha(path)==marker['sha256'],'security build manifest changed')
    manifest=json.loads(path.read_text());actual=4 if is_v4(manifest) else 3
    require(marker['security_abi']==actual,'security ABI relabeled')
    artifacts=request['artifacts']
    inputs=[value for value in artifacts.values() if isinstance(value,dict) and 'path' in value]
    inputs += [module['input'] for module in artifacts.get('security_modules',[])]
    for value in inputs:
        require(manifest['files'].get(Path(value['path']).name)==value['sha256'] and
                sha(artifact_resolver(value['path']))==value['sha256'],'request artifact not bound to declared security build')
    return actual


def invocations(execution,module_id,count,abi):
    records=[json.loads(t.split(';',1)[1]) for t in execution['receipt']['trace'] if t.startswith('txplane-workload-observation-v1;')]
    require(len(records)==1,'missing unique workload observation')
    record=records[0]['security_invocations']
    require(record.get('error') is None,'SECURITY capture failed')
    require(record.get('schema') in (('txplane.security-invocations.v2',) if abi==4 else ('txplane.security-invocations.v1','txplane.security-invocations.v2')),'wrong invocation schema for ABI')
    calls=record['calls'];require(len(calls)==count,'wrong real module invocation count')
    for call in calls:
        require(call['module_id']==module_id and call['abi_status']==0,'wrong module/ABI result')
        if abi==4:require(call.get('input_hex') is None and isinstance(call.get('borrowed'),dict) and call['borrowed'].get('invocation_abi')==4,'not actual ABI4 call')
        else:require(call.get('borrowed') is None and isinstance(call.get('input_hex'),str),'V3 invocation upgraded by label')
    return calls


def decision(call,deny):
    output=bytes.fromhex(call['output_hex']);require(len(output)==8,'missing rule output')
    require(struct.unpack('<2I',output)==((2,77) if deny else (1,0)),'wrong actual optional decision')


def call_facts(call,mask):
    borrowed=call['borrowed'];raw=bytes.fromhex(borrowed['descriptor_hex'])
    require(len(raw)==48,'wrong descriptor length')
    h=struct.unpack('<12I',raw)
    require(h[:3]==(4,48,1) and h[6]==mask and h[8]==88 and h[11]==0,'wrong CALL descriptor/fact mask')
    ranges=borrowed['ranges'];require(len({r['kind'] for r in ranges})==len(ranges),'duplicate captured range')
    by_kind={r['kind']:r for r in ranges}
    def span(kind,address,length):
        require(kind in by_kind,'missing captured '+kind)
        row=by_kind[kind];data=bytes.fromhex(row['bytes_hex'])
        require(row['address']==address and len(data)==length,'captured range differs from descriptor')
        require((length==0 and address==0) or (length>0 and 0<address<=MAX-length and address%4==0),'invalid borrowed range')
        return data
    f=struct.unpack('<22I',span('facts_descriptor',h[7],h[8]))
    def table(kind,offset,stride,version,capacity):
        address,count,actual_stride,actual_version=f[offset:offset+4]
        require(actual_stride==stride and actual_version==version and count<=capacity,'wrong record geometry/version')
        data=span(kind,address,count*stride)
        return [struct.unpack('<'+'I'*(stride//4),data[i:i+stride]) for i in range(0,len(data),stride)]
    return h,f,table


def verify_nr(execution,placement,calls,contracts,negative,abi):
    attempted=3 if negative else calls+1
    rows=invocations(execution,91,attempted if placement=='kernel-module' else 0,abi)
    if abi!=4:return dict(module_calls=len(rows),abi=abi)
    facts=[]
    for i,call in enumerate(rows):
        h,f,table=call_facts(call,2);ancestors=table('ancestors',14,16,1,64)
        expected_count=i if negative else int(i>0)
        require(len(ancestors)==expected_count,'wrong real ancestor depth')
        require(len({a[0] for a in ancestors})==len(ancestors),'duplicate ancestor Frame')
        require(all(a[3]==0 for a in ancestors) and f[4]==0,'wrong protected NR entry')
        if i:
            expected=list(reversed(facts)) if negative else facts[:1]
            require([(a[1],a[2],a[3]) for a in ancestors]==[(p[1],p[3],p[4]) for p in expected],'ancestor logical chain differs')
            parent=facts[i-1] if negative else facts[0]
            require((f[0],f[2])==(parent[1],parent[3]),'wrong actual caller scope')
        denied=any(a[2]==f[3] for a in ancestors)
        require(denied==(negative and i==attempted-1),'NoReentry logical facts disagree with requested case')
        decision(call,denied);facts.append(f)
    if rows and not negative:
        require(len({f[3] for f in facts})==contracts,'wrong distinct contract count')
    return dict(module_calls=len(rows),abi=abi,ancestor_rows=sum(i if negative else int(i>0) for i in range(len(rows))))


def gs_rejected_root_authority(execution, header, facts, rows, k, *, state_type=61447, config_type=61448,
                               defined_writer=False, call_index=0):
    """Check a candidate call against the root imports of an aborted transaction.

    A DENY precedes EffectSink.stage, so the terminal Grant snapshot does not
    exist. This is an independent root-import witness, NOT a reconstructed
    runtime Grant snapshot. All calls originate in the root. The defined-writer
    workload has one completed child before the root requests the smaller grant.
    """
    obs=execution['observations'];receipt=execution['receipt'];tid=receipt['transaction']
    require(receipt['status']=='Rejected(InvalidEffect)' and receipt['failure']['code']==77,
            'root witness requires actual optional-rule rejection')
    call_count=2 if defined_writer else 1
    require(0<=call_index<call_count and header[4]==1+call_index and receipt['failure']['frame']==call_count,
            'candidate or failed GS frame differs from the registered topology')
    inp=obs['input'];arguments=inp['arguments'];objects=inp['objects']
    require(not inp['bound'] and len(arguments)==len(objects)==k,
            'root witness requires only K imported root argument Grants')
    require([a['path'] for a in arguments]==list(range(k)) and
            len({a['object'] for a in arguments})==k, 'ambiguous root import order')
    catalog={c['name']:c for c in inp['contracts']}
    require(set(catalog)=={'e07_a','e07_b1'}, 'wrong GS contract catalog')
    root,child=catalog['e07_a'],catalog['e07_b1']
    require(facts[:4]==(root['domain'],child['domain'],root['id'],child['id']) and
            facts[4]==inp['root_entry'], 'candidate caller/callee scope differs from imports')
    traps=[t for m in obs['meters'] for t in m['traps'] if t['gpr'][17]==1]
    require(len(traps)==call_count, 'root witness cannot describe a different CALL population')
    pubs=[v for v in obs['vm'] if v['kind']=='MemoryPublished' and v['owner'] is not None]
    require([p['owner'] for p in pubs]==([0,1] if defined_writer else [0]) and
            all(p['transaction']==tid for p in pubs),'wrong GS root/child publications before rejection')
    pub=pubs[0]
    require(type(pub['view']) is int and type(pub['generation']) is int,
            'missing root view/generation')
    transitions=[v for v in obs['vm'] if v['kind']=='UserToKernel' and v['call']==1]
    require(len(transitions)==call_count, 'missing actual root-to-child CALL transition')
    transition=transitions[call_index]
    require(all(t['transaction']==tid and t['view']==pub['view'] and
                t['generation']==pub['generation'] and t['sequence']>pub['sequence'] for t in transitions),
            'CALL uses a stale or different root generation')
    if defined_writer:
        first_child=pubs[1]
        returns=[v for v in obs['vm'] if v['kind']=='UserToKernel' and v['call']==2 and
                 (v['view'],v['generation'])==(first_child['view'],first_child['generation'])]
        require(len(returns)==1 and transitions[0]['sequence']<first_child['sequence']<returns[0]['sequence']<transitions[1]['sequence'],
                'the first GS child did not complete before the narrower grant')
    require(not any(v['kind']=='BackingRetired' and v['view']==pub['view'] and
            v['generation']==pub['generation'] and pub['sequence']<v['sequence']<transition['sequence']
            for v in obs['vm']), 'root generation retired before CALL')
    for position,(row,arg) in enumerate(zip(rows,arguments)):
        rights=3 if position<k//2 else 1
        require(arg['rights']==rights and 0<=arg['object']<len(objects),
                'wrong admitted root permission/object')
        imported=objects[arg['object']]
        require(imported['type']==(state_type if position<k//2 else config_type) and imported['length']==4,
                'wrong actual imported object type/extent')
        require(row[1]==(1+call_index)*k+position and row[2]==position and row[3]==arg['object'] and
                rights & row[4]==row[4], 'candidate does not derive from admitted root authority')
    return dict(kind='admitted-root-imports-plus-sequential-CALL' if defined_writer else 'admitted-root-imports-plus-actual-first-CALL',
                root_view=pub['view'],root_generation=pub['generation'],
                call_sequence=transition['sequence'],terminal_grant_snapshot_available=False)


def verify_gs(execution,placement,k,calls,deny,fault,abi,*,state_type=61447,config_type=61448,defined_writer=False):
    modules=invocations(execution,93,calls if placement=='kernel-module' else 0,abi)
    if abi!=4:return dict(module_calls=len(modules),abi=abi)
    object_order=None;authority=[]
    for index,call in enumerate(modules):
        denied_call=deny and index==len(modules)-1
        h,f,table=call_facts(call,4);rows=table('proposed_grants',18,36,2,64)
        require(f[4]=={64:0,16:1,4:2,2:3}[k] and len(rows)==k,'wrong GS entry/candidate count')
        objects=[r[3] for r in rows];require(len(set(objects))==k,'duplicate candidate object')
        if object_order is None:object_order=objects
        require(objects==object_order,'candidate object order changed across calls')
        if deny and not execution['observations']['grant_snapshots']:
            authority.append(gs_rejected_root_authority(execution,h,f,rows,k,state_type=state_type,config_type=config_type,
                                                        defined_writer=defined_writer,call_index=index))
        else:
            authority.append(dict(kind='resolver-validated-terminal-GrantHistory'))
        malformed=[]
        for position,row in enumerate(rows):
            rw=position<k//2
            require(row[0]==3 and row[1]!=MAX and row[2]!=MAX and row[5]==1 and row[6] in (1,2),'wrong candidate origin/scope')
            require(row[7]==(2 if rw else 1) and row[8]==(state_type if rw else config_type),'wrong candidate policy/type')
            changed=denied_call and position=={1:0,2:k//4,3:k//2-1}[fault]
            require(row[4]==(1 if changed or not rw else 3),'wrong requested permission shape')
            # Resolve opaque object identity against real authority snapshots;
            # never equate a VM object handle with a ledger ObjectId.
            parents=[s['records']['Ok'][row[2]] for s in execution['observations']['grant_snapshots'] if 'Ok' in s['records'] and row[2]<len(s['records']['Ok'])]
            if authority[-1]['kind']=='resolver-validated-terminal-GrantHistory':
                require(any(p['object']==row[3] and p['rights']&row[4]==row[4] for p in parents),'candidate parent/object lacks real authority witness')
            valid=(row[4]==(3 if rw else 1) and row[6]==(2 if rw else 1))
            if not valid:malformed.append(position)
        require(malformed==([{1:0,2:k//4,3:k//2-1}[fault]] if denied_call else []),'unexpected GS rule violation positions')
        decision(call,denied_call)
    return dict(module_calls=len(modules),abi=abi,candidate_rows=k*len(modules),authority_witnesses=authority)
