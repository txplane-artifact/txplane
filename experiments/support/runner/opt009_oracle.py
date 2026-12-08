"""Independent business/history oracle; never imports the Rust GS rule."""
if not __debug__:
    raise RuntimeError('capacity oracle requires Python assertions; unset PYTHONOPTIMIZE and do not use -O')

import json
from pathlib import Path
from e07_security_oracle import transcript
from e07_security import sha
from real_evidence import cleanup,meter_cost,no_business_commit,returned,terminal

def resource_usage(execution,watches):
    selected=[watch for watch in watches if watch['tag']==14]
    assert len(selected)==1 and selected[0]['length']==40,'missing exact ResourceLedger watch'
    value=bytearray(selected[0]['initial']);peak=[0]*10;writes=0
    for event in execution['observations']['vm']:
        write=event['write']
        if write is None or write['tag']!=14:continue
        offset=write['offset'];data=bytes(write['bytes'])
        assert 0<=offset<40 and offset+len(data)<=40,'resource observation outside ledger'
        value[offset:offset+len(data)]=data;writes+=1
        words=[int.from_bytes(value[i:i+4],'little') for i in range(0,40,4)]
        peak=[max(old,new) for old,new in zip(peak,words)]
    assert writes>0,'no real ledger writes'
    return dict(frames=peak[3],depth_including_root=peak[2]+1,slots=peak[4],copied=peak[5],return_bytes=peak[6])

def object_heads(words,pages):
    groups={}
    for word in words: groups.setdefault(word['object'],[]).append(word)
    heads=[]
    for rows in groups.values():
        rows.sort(key=lambda r:r['va'])
        assert len(rows)==pages,'object projection does not cover its frozen capacity'
        assert len({r['backing'] for r in rows})==pages,'object capacity aliases itself'
        for index,row in enumerate(rows[1:],1):
            # The VM diagnostic names virtual page numbers, not byte addresses.
            assert row['va']==rows[0]['va']+index,'non-contiguous object capacity'
            assert row['word']==0 and row['backing'] not in row['dirty'],'unused capacity was written'
        heads.append(rows[0])
    return heads

def verify_dirty_sources(execution):
    snapshots=execution['observations']['grant_snapshots']
    assert snapshots,'missing sealed authority snapshot'
    snapshot=snapshots[-1]
    dirty=snapshot['dirty']['Ok']  # Producer validates every row against Host evidence.
    grants=snapshot['records']['Ok'];frames=snapshot['frames']['Ok']
    assert len(dirty)<=256 and len({r['handle'] for r in dirty})==len(dirty)
    for row in dirty:
        assert row['handle']!=0 and 0<=row['grant']<len(grants) and 0<=row['frame']<len(frames)
        assert grants[row['grant']]['object']==row['object'],'dirty source object/grant mismatch'
    return len(dirty)

def verify_frames(execution,step,watches,pages=1):
    count=int.from_bytes(bytes.fromhex(step['payload_hex']),'little')
    receipt=execution['receipt'];obs=execution['observations']
    assert execution['entry']=='tiny' and execution['op']==count,'frame workload differs'
    usage=resource_usage(execution,watches)
    assert usage['frames']==min(count+1,65) and usage['depth_including_root']==usage['slots']==2,'history/residency count differs'
    calls=sum(trap['gpr'][17]==1 for meter in obs['meters'] for trap in meter['traps'])
    assert calls==count,'wrong number of actual CALL attempts'
    before={row['id']:row['value'] for row in execution['before']['objects']}
    after={row['id']:row['value'] for row in execution['after']['objects']}
    returns=[event for event in obs['vm'] if event['kind']=='UserToKernel' and event['call']==2]
    child_returns=returns if count==65 else returns[:-1]
    assert len(child_returns)==min(count,64),'wrong number of successful child RETURN traps'
    initial=int.from_bytes(bytes(before[101]['bytes']),'little')
    handles=set()
    for index,event in enumerate(child_returns):
        words=object_heads(event['object_words'],pages)
        assert len(words)==1,'tiny child must expose exactly one writable object page'
        word=words[0];handles.add(word['object'])
        assert word['word']==initial+index+1 and word['backing'] in word['dirty'],'child increment/authoritative object dirty evidence differs'
    assert len(handles)==1,'child writes changed object identity'
    if count==65:
        assert terminal(execution)=='KernelFault' and receipt['status']=='Rejected(VmExecutionFailed)','frame limit became a business failure'
        detail=obs['termination'][0]['detail']
        assert 'event=resource_frames ' in detail and 'a0=0x00000021' in detail,'failed before the Frame budget'
        no_business_commit(execution)
        assert receipt['gas']==0 and receipt['fee'] is None and execution['before']['gas']==execution['after']['gas']
        assert usage['copied']==64*(52+4),'rejected 65th CALL changed copied bytes'
    else:
        assert count in (1,64) and receipt['status']=='Committed',(count,receipt['status'],receipt['failure'])
        expected=int.from_bytes(bytes(before[101]['bytes']),'little')+count
        result=expected+int.from_bytes(bytes(before[102]['bytes']),'little')
        assert bytes(returned(execution))==result.to_bytes(4,'little'),'serial CALL result differs'
        for object_id,old in before.items():
            changed=dict(old)
            if object_id==101:changed.update(bytes=list(expected.to_bytes(4,'little')),version=old['version']+1)
            assert after[object_id]==changed,'serial CALL state differs'
        assert receipt['changed']==[101] and receipt['created']==receipt['deleted']==receipt['events']==[]
        snapshot=obs['grant_snapshots'][-1]
        frames=snapshot['frames']['Ok'];records=snapshot['records']['Ok']
        assert len(frames)==count+1 and len(records)==2*(count+1),'sealed Frame/Grant history differs'
        assert all(frame['parent']==0 and frame['entry']==3 for frame in frames[1:]),'history is not depth two'
        assert usage['copied']==count*(52+4)+4,'actual CALL/RETURN copy accounting differs'
        assert receipt['gas']>0 and receipt['fee']['amount']==receipt['gas']
        b,a=execution['before']['gas'],execution['after']['gas']
        assert a['balance']==b['balance']-receipt['gas'] and a['version']==b['version']+1
    priced=meter_cost(execution)
    if count!=65:assert priced['actual_gas']==receipt['gas']
    return dict(case=f'frames{count}',status='DENY-FRAMES' if count==65 else 'PASS',usage=usage,
                gas=receipt['gas'],meter=priced,reset=cleanup(execution))

def verify_root_execution(execution,step,pages=1):
    name=step['function'];k=5 if name=='root5' else 64
    interleaved=name=='root_interleaved64'
    op=int.from_bytes(bytes.fromhex(step['payload_hex']),'little')
    receipt=execution['receipt'];obs=execution['observations']
    assert execution['entry']==name and execution['op']==op,'root execution input differs'
    assert execution['before']['objects']==execution['after']['objects'],'root return changed object state'
    assert not any(receipt[field] for field in ('changed','created','deleted','events'))
    if op==2:
        assert receipt['status']=='Rejected(InvalidEffect)' and receipt['failure']['kind']==3 and receipt['failure']['code']==0,'wrong malformed reference rejection'
        no_business_commit(execution)
        # This negative is only meaningful after the Guest actually wrote.
        returns=[event for event in obs['vm'] if event['kind']=='UserToKernel' and event['call']==2]
        assert len(returns)==2,'missing child/root RETURN boundary'
        words=object_heads(returns[-1]['object_words'],pages)
        assert len(words)==k//2 and len({word['object'] for word in words})==k//2,'root writable object identities differ'
        changed=[word for word in words if word['word']==123 and word['backing'] in word['dirty']]
        assert len(changed)==1 and all(word['word'] in (10,123) for word in words),'malformed return did not precede the real object write'
        size=0
    else:
        assert op==1 and receipt['status']=='Committed',(name,receipt['status'],receipt['failure'])
        result=bytes(returned(execution));stride=28 if interleaved else 24;size=k*stride
        assert len(result)==size,'wrong root return extent'
        assert len(obs['effects'])==1,'missing unique effect stage'
        imported={row['id']:index for index,row in enumerate(obs['input']['objects'])}
        projections=[dict(path=2*i+1 if interleaved else i,object=imported[101+i],offset=0,length=0) for i in range(k)]
        assert obs['effects'][0]['projections']==projections,'root ValuePath/ObjectID projection differs'
        records=obs['grant_snapshots'][-1]['records']['Ok']
        frames=obs['grant_snapshots'][-1]['frames']['Ok']
        assert len(records)==2*k and len(frames)==2,'root return authority/history differs'
        for i in range(k):
            start=i*stride+(4 if interleaved else 0)
            if interleaved:assert result[i*stride:start]==(0xCAFE0000+i).to_bytes(4,'little'),'ordinary value changed'
            words=[int.from_bytes(result[start+j:start+j+4],'little') for j in range(0,24,4)]
            assert words[0]==3 and words[2:]==[0,0,0,0],'noncanonical root reference'
            assert records[words[1]]['object']==projections[i]['object'],'root reference identity differs'
    priced=meter_cost(execution,result_length=size)
    assert receipt['gas']==priced['actual_gas']>0 and receipt['fee']['amount']==receipt['gas'],'fee differs'
    before,after=execution['before']['gas'],execution['after']['gas']
    assert after['balance']==before['balance']-receipt['gas'] and after['version']==before['version']+1
    return dict(case=name,status='DENY-MALFORMED-REF' if op==2 else 'PASS',objects=k,
                result_bytes=size,gas=receipt['gas'],meter=priced,reset=cleanup(execution))

def activation_boundary_owners(events):
    # UserToKernel keeps the active view/generation but its generic observer
    # intentionally has no owner. Bind it to the preceding installed context
    # and the independently published live view; never infer a slot from a VA.
    published={};context=None;owners={}
    for event in events:
        key=(event['view'],event['generation'])
        if event['kind']=='MemoryPublished':
            if event['view'] is None:
                # Generic memory-batch publication has no view identity.
                assert event['owner'] is None and event['generation'] is None,'partial publication identity'
                continue
            owner=event['owner']
            assert type(owner) is int and 0<=owner<31,'invalid published active SlotID'
            assert key not in published and owner not in published.values(),'live activations reused one slot/view'
            published[key]=owner
        elif event['kind']=='MemoryViewDestroyed':
            assert key in published and published[key]==event['owner'],'destroyed view identity differs'
            del published[key]
        elif event['kind']=='ContextInstalled':
            assert event['mode']=='User' and key in published,'installed context has no live published view'
            assert event['owner']==published[key],'installed context owner differs'
            context=(key,event['owner'])
        elif event['kind']=='UserToKernel':
            assert context is not None and context[0]==key,'trap does not match the preceding installed context'
            assert key in published and published[key]==context[1],'trap view is no longer live'
            assert event['owner'] is None or event['owner']==context[1],'explicit trap owner differs'
            owners[event['sequence']]=context[1]
            context=None
    return owners

def verify_depth(execution,step,watches):
    depth=int.from_bytes(bytes.fromhex(step['payload_hex']),'little')
    assert execution['entry']=='depth' and execution['op']==depth,'activation workload differs'
    assert depth in (3,6,16,31,32),'unreviewed activation depth'
    receipt=execution['receipt'];obs=execution['observations'];used=min(depth,31)
    usage=resource_usage(execution,watches)
    assert usage['frames']==usage['depth_including_root']==usage['slots']==used,'active residency/history differs'
    attempts=sum(trap['gpr'][17]==1 for meter in obs['meters'] for trap in meter['traps'])
    assert attempts==depth-1,'wrong number of actual recursive CALL attempts'
    calls=[event for event in obs['vm'] if event['kind']=='UserToKernel' and event['call']==1]
    returns=[event for event in obs['vm'] if event['kind']=='UserToKernel' and event['call']==2]
    assert len(calls)==depth-1,'missing recursive CALL boundaries'
    boundary_owners=activation_boundary_owners(obs['vm'])
    call_owners=[boundary_owners[event['sequence']] for event in calls]
    assert all(type(owner) is int and 0<=owner<31 for owner in call_owners),'invalid active SlotID'
    assert len(set(call_owners))==len(call_owners),'suspended activations reused one slot'
    assert execution['before']['objects']==execution['after']['objects'],'activation fixture changed an object'
    assert not any(receipt[field] for field in ('changed','created','deleted','events'))
    if depth==32:
        assert terminal(execution)=='KernelFault' and receipt['status']=='Rejected(VmExecutionFailed)'
        assert 'event=resource_slots ' in obs['termination'][0]['detail'],'32nd activation failed outside Slots admission'
        assert not returns,'rejected recursive chain unexpectedly returned'
        assert usage['copied']==30*4,'rejected 32nd activation changed CALL copied-byte accounting'
        no_business_commit(execution)
        assert receipt['gas']==0 and receipt['fee'] is None
        assert execution['before']['gas']==execution['after']['gas']
    else:
        assert receipt['status']=='Committed',(depth,receipt['status'],receipt['failure'])
        assert bytes(returned(execution))==depth.to_bytes(4,'little'),'callback private data/stack sentinel failed'
        return_owners=[boundary_owners[event['sequence']] for event in returns]
        assert len(returns)==depth and len(set(return_owners))==depth,'returned activations share a SlotID'
        assert all(type(owner) is int and 0<=owner<31 for owner in return_owners)
        snapshot=obs['grant_snapshots'][-1]
        frames=snapshot['frames']['Ok'];records=snapshot['records']['Ok']
        assert len(frames)==depth and not records,'ordinary callback Frame/Grant history differs'
        assert all(frame['parent']==index-1 and frame['entry']==7 for index,frame in enumerate(frames[1:],1)),'activation history is not a parent chain'
        contracts=obs['input']['contracts']
        assert [row['name'] for row in contracts]==['e07_a','e07_b1'],'callback member identities differ'
        assert len({row['domain'] for row in contracts})==2,'A/B unexpectedly share a domain'
        assert [(frame['contract'],frame['domain']) for frame in frames]==[(contracts[index%2]['id'],contracts[index%2]['domain']) for index in range(depth)],'callback contract/domain identities do not alternate A/B'
        assert usage['copied']==4*(depth-1)+4*depth,'actual CALL/RETURN copy accounting differs'
        assert receipt['gas']>0 and receipt['fee']['amount']==receipt['gas']
        before,after=execution['before']['gas'],execution['after']['gas']
        assert after['balance']==before['balance']-receipt['gas'] and after['version']==before['version']+1
    priced=meter_cost(execution)
    if depth!=32:assert priced['actual_gas']==receipt['gas']
    return dict(case=f'depth{depth}',status='DENY-SLOTS' if depth==32 else 'PASS',usage=usage,
                distinct_call_slots=len(set(call_owners)),gas=receipt['gas'],meter=priced,reset=cleanup(execution))

def verify(directory):
    directory=Path(directory);rows,request=transcript(directory/'raw.jsonl',directory/'request.json')
    for artifact in (request['artifacts']['kernel'],request['artifacts']['symbols'],request['artifacts']['guest_bpa']):
        assert sha(artifact['path'])==artifact['sha256'],'changed artifact'
    if request['run_id'] in ('opt010-capacity-v2','opt010-capacity-v3','opt010-capacity-v4'):
        reference=json.loads((directory/'build-reference.json').read_text())
        assert rows[0]['memory_backend']==reference['memory_backend'],'wrong compiled memory backend'
        assert sha(reference['path'])==reference['sha256'],'build manifest changed'
        assert sha(reference['driver']['path'])==reference['driver']['sha256'],'driver changed'
        required=['run','small','return64','tiny','root5','root64','root_interleaved64','root_projection_recovery','frames64','frames65']
        if request['run_id'] in ('opt010-capacity-v3','opt010-capacity-v4'):required += ['depth6','depth16','depth31','depth32']
        assert [row['vector_id'] for row in rows[1:-1]]==required,'missing capacity/root/frame/activation regression'
        recovery=request['vectors'][7]['recipe']['steps']
        assert [(step['function'],int.from_bytes(bytes.fromhex(step['payload_hex']),'little')) for step in recovery]==[
            ('root5',1),('root_interleaved64',1),('root5',1),('root_interleaved64',2),('root5',1)],'root recovery sequence differs'
    results=[]
    dirty_results=[]
    if request['run_id']=='opt010-capacity-v4':
        for row in rows[1:-1]:
            for item in row['executions']:
                execution=item['execution']
                if execution['receipt']['status']=='Committed':
                    dirty_results.append(dict(case=row['vector_id'],dirty_rows=verify_dirty_sources(execution)))
    for row,spec in zip(rows[1:-1],request['vectors']):
        name=row['vector_id']
        if name.startswith('depth'):
            assert row['completed'] and len(row['executions'])==len(spec['recipe']['steps'])==2
            assert [int.from_bytes(bytes.fromhex(step['payload_hex']),'little') for step in spec['recipe']['steps']]==[int(name[5:]),3],'missing post-depth recovery'
            for raw,step in zip(row['executions'],spec['recipe']['steps']):
                results.append(verify_depth(raw['execution'],step,row['watches']))
            continue
        if name.startswith('frames'):
            assert row['completed'] and len(row['executions'])==len(spec['recipe']['steps'])==2
            for raw,step in zip(row['executions'],spec['recipe']['steps']):
                results.append(verify_frames(raw['execution'],step,row['watches'],2 if request['run_id']=='opt010-capacity-v4' else 1))
            continue
        if name.startswith('root'):
            assert row['completed'] and len(row['executions'])==len(spec['recipe']['steps'])
            for raw,step in zip(row['executions'],spec['recipe']['steps']):
                results.append(verify_root_execution(raw['execution'],step,2 if request['run_id']=='opt010-capacity-v4' else 1))
            continue
        e=row['executions'][0]['execution']
        calls=8 if name=='small' else 1
        placement=request['run_id']
        if placement in ('kernel-module','kernel-builtin','host-reference','contract-static'):
            workload=json.loads(next(t.split(';',1)[1] for t in e['receipt']['trace'] if t.startswith('txplane-workload-observation-v1;')))
            module_calls=workload['security_invocations']['calls']
            assert len(module_calls)==(calls if placement=='kernel-module' else 0),'wrong enforcement adapter'
            assert all(c['module_id']==93 for c in module_calls)
            for call_id,expected in [(0x708,calls if placement=='contract-static' else 0),(0x85000702,calls if placement=='host-reference' else 0)]:
                actual=sum(v['kind']=='EcallEnter' and v.get('call')==call_id for v in e['observations']['vm'])
                assert actual==expected,('wrong rule transport',placement,call_id,actual,expected)
        if name=='rights-downgrade':
            assert row['completed'] and len(row['executions'])==1
            e=row['executions'][0]['execution'];r=e['receipt']
            assert r['status']!='Committed' and r['failure']['code']==77,(name,r['status'],r['failure'])
            assert e['before']['objects']==e['after']['objects'] and not r['changed'] and not r['created'] and not r['deleted']
            results.append(dict(case=name,status='DENY-77',business_unchanged=True,gas=r['gas']))
            continue
        k,n={'run':(64,1),'small':(16,8),'return64':(64,1),'tiny':(2,1)}[name]
        assert row['completed'] and len(row['executions'])==1
        execution=row['executions'][0]['execution'];receipt=execution['receipt']
        assert receipt['status']=='Committed',(name,receipt['status'],receipt['failure'])
        expected_result=64 if name=='return64' else k*10+k//2*n
        assert 'txplane-suite4-result-v1;returned='+expected_result.to_bytes(4,'little').hex() in receipt['trace'],'wrong result'
        before={o['id']:o['value'] for o in execution['before']['objects']}
        after={o['id']:o['value'] for o in execution['after']['objects']}
        for object_id,old in before.items():
            updated=name!='return64' and 101<=object_id<101+k//2
            expected=dict(old)
            if updated:expected.update(bytes=list((10+n).to_bytes(4,'little')),version=old['version']+1)
            assert after[object_id]==expected,('object mismatch',name,object_id)
        assert receipt['changed']==([] if name=='return64' else list(range(101,101+k//2)))
        assert receipt['created']==receipt['deleted']==[]
        snapshots=execution['observations']['grant_snapshots'];assert snapshots
        records=snapshots[-1]['records']['Ok'];frames=snapshots[-1]['frames']['Ok']
        assert len(records)==k*(n+1) and len(frames)==n+1,'history differs'
        for i,r in enumerate(records[k:]):
            parent=i%k
            assert r['parent']==parent and r['rights']==(3 if parent<k//2 else 1)
            assert r['subject']==1+i//k and r['subject_kind']==2
        priced=meter_cost(execution)
        assert receipt['gas']==priced['actual_gas']>0 and receipt['fee']['amount']==receipt['gas'],'fee differs'
        b,a=execution['before']['gas'],execution['after']['gas']
        assert a['balance']==b['balance']-receipt['gas'] and a['version']==b['version']+1
        results.append(dict(case=name,objects=k,calls=n,result=expected_result,grant_history=len(records),frame_history=len(frames),gas=receipt['gas'],meter=priced,reset=cleanup(execution)))
    return dict(status='PASS',scope='real VM business and Grant/Frame histories; trace, not timing',memory_backend=rows[0].get('memory_backend'),raw_sha256=sha(directory/'raw.jsonl'),cases=results,dirty_sources=dirty_results)

if __name__=='__main__':
    import sys
    print(json.dumps(verify(sys.argv[1]),indent=2))
