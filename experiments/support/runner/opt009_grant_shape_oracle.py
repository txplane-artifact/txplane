"""Independent GS business and execution oracle; no Rust rule/core import."""
import json,re
from pathlib import Path
from e07_security_oracle import transcript
from e07_security import sha

PLACEMENTS=('kernel-module','kernel-builtin','host-reference','contract-static')

def object_types(deployment, vector):
    if vector['family'] in ('e07-g03-grant-shape-registered','e07-g03-grant-shape-defined-writer'):
        from e07_mixed_compute import registered_types
        return registered_types(deployment, (61447,61448))
    if vector['family']!='e07-g03-grant-shape':
        raise ValueError('unknown GS object protocol')
    return {61447:61447,61448:61448}

def expected_transition(before,k,n,*,state_type=61447,config_type=61448):
    """Read actual config values, model N sequential updates and exact effects."""
    values={o['id']:o['value'] for o in before}
    after={key:dict(value) for key,value in values.items()}
    checksum=0
    for i in range(k//2):
        state,config=values[101+i],values[201+i]
        assert state['type']==state_type and config['type']==config_type
        step=int.from_bytes(bytes(config['bytes']),'little')
        value=(int.from_bytes(bytes(state['bytes']),'little')+n*step)&0xffffffff
        after[101+i].update(bytes=list(value.to_bytes(4,'little')),version=state['version']+1)
        checksum=(checksum+value+step)&0xffffffff
    return after,checksum,list(range(101,101+k//2))

def defining_writes(execution,k,calls,deny,*,call_widths=None):
    """Check the ordered state stores against the live B views and configuration values."""
    obs=execution['observations'];vm=obs['vm']
    contracts={c['name']:c for c in obs['input']['contracts']}
    assert set(contracts)=={'e07_a','e07_b1'}
    writer=contracts['e07_b1']['domain']
    edges=[v for v in vm if v['kind']=='UserToKernel' and v['call']==1]
    stores=[v for v in vm if v['kind']=='ObjectStore' and v['mode']=='User']
    pubs=[v for v in vm if v['kind']=='MemoryPublished']
    widths=tuple(call_widths) if call_widths is not None else (k,)*calls
    assert len(widths)==calls and all(type(n) is int and 2<=n<=k and n%2==0 for n in widths),'invalid GS call widths'
    successful=calls-int(deny)
    assert len(edges)==calls and len(stores)==sum(n//2 for n in widths[:successful]),'wrong GS calls or store population'
    assert all(edge['transaction']==execution['receipt']['transaction'] and edge['view']==edges[0]['view']
               and edge['generation']==edges[0]['generation'] for edge in edges),'GS root calling view differs'
    data={o['id']:o['value']['bytes'] for o in execution['before']['objects']}
    seen=set();cursor=0
    for i in range(successful):
        boundary=edges[i+1]['sequence'] if i+1<len(edges) else float('inf')
        width=widths[i]//2;group=stores[cursor:cursor+width];cursor+=width
        view=(group[0]['view'],group[0]['generation'])
        assert view not in seen and view!=(edges[0]['view'],edges[0]['generation'])
        seen.add(view)
        for position,store in enumerate(group):
            arg=obs['input']['arguments'][position]
            obj=obs['input']['objects'][arg['object']]
            assert arg['rights']==3 and obj['id']==101+position
            expected=(int.from_bytes(bytes(data[obj['id']]),'little')+
                      sum(position<n//2 for n in widths[:i+1])*int.from_bytes(bytes(data[201+position]),'little')) & 0xffffffff
            handle=0x04000001+arg['object']
            assert store['ids']==[handle] and store['owner']==writer and (store['view'],store['generation'])==view
            assert edges[i]['sequence']<store['sequence']<boundary and store['output']==list(expected.to_bytes(4,'little'))
            publication=max((p for p in pubs if p['sequence']<store['sequence']),key=lambda p:p['sequence'])
            assert any((p['object'],p['slot'],p['view'],p['generation'],p['perm'])==(handle,writer,*view,11)
                       and p['va']*4096==store['access_address'] for p in publication['pages']),'GS writer mapping differs'
        returns=[e for e in vm if e['kind']=='UserToKernel' and e['call']==2 and (e['view'],e['generation'])==view]
        assert len(returns)==1 and group[-1]['sequence']<returns[0]['sequence']<boundary,'GS child did not return before the next CALL'
    return dict(defining_domain=writer,objects_per_call=k//2,call_widths=list(widths),successful_calls=successful,physical_stores=len(stores),
                last_store_sequence=stores[-1]['sequence'])


def verify_trace_evidence(execution,placement,k,calls,deny,*,defined_writer=False,call_widths=None):
    """Tie a real USER store to its published object page and actual Host IO."""
    observations=execution['observations'];vm=observations['vm']
    host_calls=[h for meter in observations['meters'] for h in meter['hcalls'] if h[0]==0x85000702]
    expected_calls=calls if placement=='host-reference' else 0
    assert len(host_calls)==expected_calls,'wrong measured GS Host call count'
    widths=tuple(call_widths) if call_widths is not None else (k,)*calls
    assert len(widths)==calls and all(type(n) is int and 2<=n<=k and n%2==0 for n in widths),'invalid GS call widths'
    assert all(len(h)==4 and h[1]==16+36*width and h[2]==0 and h[3] is True for h,width in zip(host_calls,widths)),'wrong measured GS Host packet length/completion'
    evidence=dict(host_calls=len(host_calls),host_packet_bytes=sum(h[1] for h in host_calls),pre_rejection_store=None)
    if defined_writer:
        evidence['writer']=defining_writes(execution,k,calls,deny,call_widths=widths)
        return evidence
    if not deny:return evidence
    stores=[v for v in vm if v['kind']=='ObjectStore' and v['mode']=='User' and v['output']==[120,86,52,18]]
    assert len(stores)==1,'missing or duplicate actual pre-rejection USER object store'
    store=stores[0];address=store['access_address']
    assert isinstance(address,int) and 0<=address<=0xffffffff-3 and len(store['ids'])==1,'invalid store range/object identity'
    pages=[(event,page) for event in vm if event['kind']=='MemoryPublished' and event['sequence']<store['sequence'] and event['transaction']==store['transaction'] for page in event['pages'] if page['object']==store['ids'][0] and page['view']==store['view'] and page['slot']==store['owner'] and page['generation']==store['generation'] and page['va']*4096<=address and address+4<=page['va']*4096+4096 and page['perm']&2 and not page['immutable']]
    assert pages,'pre-rejection store is not backed by a matching writable published object page'
    publication,page=max(pages,key=lambda pair:pair[0]['sequence'])
    assert not any(v['kind']=='BackingRetired' and publication['sequence']<v['sequence']<store['sequence'] and v['view']==store['view'] and v['generation']==store['generation'] for v in vm),'store refers to retired generation'
    boundary_id={'host-reference':0x85000702,'contract-static':0x708}.get(placement)
    boundary_sequence=None
    if boundary_id is not None:
        boundary=[v for v in vm if v['kind']=='EcallEnter' and v['call']==boundary_id]
        assert len(boundary)==1 and boundary[0]['transaction']==store['transaction'] and boundary[0]['sequence']>store['sequence'],'rejection boundary did not follow the real object store'
        boundary_sequence=boundary[0]['sequence']
    evidence['pre_rejection_store']=dict(sequence=store['sequence'],published_sequence=publication['sequence'],object=store['ids'][0],view=store['view'],owner=store['owner'],generation=store['generation'],address=address,bytes=store['output'],boundary_sequence=boundary_sequence)
    return evidence

def verify(directory,*,artifact_resolver=Path):
    directory=Path(directory)
    rows,request=transcript(directory/'raw.jsonl',directory/'request.json')
    placement=request['run_id'];assert placement in PLACEMENTS
    for artifact in request['artifacts'].values():
        if isinstance(artifact,dict):assert sha(artifact_resolver(artifact['path']))==artifact['sha256']
    results=[]
    for row,vector in zip(rows[1:-1],request['vectors']):
        types=object_types(rows[0].get('seed_deployment'),vector)
        match=re.fullmatch(r'GS-(\d+)x(\d+)(?:-rights-([123]))?',row['vector_id']);assert match
        k,n=int(match[1]),int(match[2]);fault=int(match[3] or 0)
        assert row['completed'] and len(row['executions'])==(2 if fault else 1)
        for index,record in enumerate(row['executions']):
            e=record['execution'];r=e['receipt'];deny=fault!=0 and index==0
            defined_writer=vector['family']=='e07-g03-grant-shape-defined-writer'
            calls=(2 if defined_writer else 1) if deny else n
            if defined_writer:
                assert r['cross_domain_calls']==calls,'wrong GS paid CALL count'
            trace_evidence=None
            if vector['probe']=='trace':
                trace_evidence=verify_trace_evidence(e,placement,k,calls,deny,defined_writer=defined_writer)
                from e07_g3_call_trace import request_abi,verify_gs
                verify_gs(e,placement,k,calls,deny,fault,request_abi(request,vector,artifact_resolver=artifact_resolver),state_type=types[61447],
                          config_type=types[61448],defined_writer=defined_writer)
                for call_id,expected in ((0x708,calls if placement=='contract-static' else 0),(0x85000702,calls if placement=='host-reference' else 0)):
                    actual=sum(v['kind']=='EcallEnter' and v.get('call')==call_id for v in e['observations']['vm'])
                    assert actual==expected,('wrong rule transport',placement,actual,expected)
            if deny:
                if vector['probe']=='trace':
                    publications=[v for v in e['observations']['vm'] if v['kind']=='MemoryPublished' and v['owner'] is not None]
                    expected_owners=[0]+([1] if defined_writer else [])+([1] if placement=='contract-static' else [])
                    assert [v['owner'] for v in publications]==expected_owners,'wrong target View publication before GS rejection'
                    assert len({v['view'] for v in publications})==len(publications),'reused published View identity'
                    if defined_writer:
                        if placement in ('contract-static','host-reference'):
                            selector=0x708 if placement=='contract-static' else 0x85000702
                            boundaries=[v for v in e['observations']['vm'] if v['kind']=='EcallEnter' and v['call']==selector]
                            assert len(boundaries)==2 and boundaries[0]['sequence']<trace_evidence['writer']['last_store_sequence']<boundaries[1]['sequence']
                            if placement=='contract-static':assert publications[-1]['sequence']<boundaries[-1]['sequence']
                    elif placement=='contract-static':
                        assert publications[1]['sequence']<trace_evidence['pre_rejection_store']['boundary_sequence'],'static query did not follow target publication'
                    trace_evidence['published_owners_before_rejection']=expected_owners
                    trace_evidence['published_views_before_rejection']=[v['view'] for v in publications]
                assert r['status']!='Committed' and r['failure']['code']==77,('not optional GS rejection',r['failure'])
                assert e['before']['objects']==e['after']['objects'],'rollback failed'
                assert r['changed']==r['created']==r['deleted']==[]
                # Trace mode separately proves the actual USER store against
                # its writable publication before checking failure atomicity.
            else:
                assert r['status']=='Committed',(row['vector_id'],r['failure'])
                after,checksum,changed=expected_transition(e['before']['objects'],k,n,state_type=types[61447],config_type=types[61448])
                assert {o['id']:o['value'] for o in e['after']['objects']}==after,'business oracle mismatch'
                assert 'txplane-suite4-result-v1;returned='+checksum.to_bytes(4,'little').hex() in r['trace'],'wrong checksum'
                assert r['changed']==changed and r['created']==r['deleted']==[],'wrong effects'
                if vector['probe']=='trace':
                    snapshots=e['observations']['grant_snapshots'];assert snapshots
                    grants=snapshots[-1]['records']['Ok'];frames=snapshots[-1]['frames']['Ok']
                    assert len(grants)==k*(n+1) and len(frames)==n+1,'wrong invocation/history count'
                    for i,g in enumerate(grants[k:]):
                        position=i%k
                        assert g['parent']==position and g['rights']==(3 if position<k//2 else 1)
                        assert g['subject']==1+i//k and g['subject_kind']==2
            results.append(dict(case=row['vector_id'],phase='recovery' if index else 'sample',objects=k,calls=calls,status='DENY-77' if deny else 'PASS',gas=r['gas'],grant_row_bytes=k*36,expected_host_packet_bytes=(16+k*36)*calls if placement=='host-reference' else 0,trace_evidence=trace_evidence))
    return dict(status='PASS',placement=placement,scope='correctness only; probes='+','.join(sorted({v['probe'] for v in request['vectors']}))+'; no formal timing claim',raw_sha256=sha(directory/'raw.jsonl'),cases=results)
