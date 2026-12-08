"""Independent C4 oracle over detached VM writes and publication events.

The wire decoder and policy predicates below use the frozen Hook ABI and the
E05 declarative bindings. No producer verdict or T9 test assertion is consumed.
"""
import json
import hashlib
from pathlib import Path
import struct
from collections import defaultdict
from real_evidence import cleanup, digest, require, terminal, meter, failure, file_digest, returned
from security_observation import legacy_security_calls

NONE = 0xffffffff
MATRIX = ('base','callback','reentry-entry','reentry-contract','reentry-domain','grant','effect','all-bound')
SCENARIOS = {'no-callback':46,'callback':0,'wrong-caller-contract':4,'wrong-caller-domain':5,
 'wrong-caller-entry':6,'recursive-callback':21,'withdraw':2,'same-domain-member':23,
 'same-domain-direct':20,'grant-count':30,'grant-rights':31,'effect-outside':33,
 'private-a1':40,'private-b1':41,'callback-panic':7,'deep-callback':8,'out-of-gas':44,
 'repeated-callback':45,'forged-context':0x015b00fe}


def words(blob, offset, count):
    require(type(offset) is int and offset >= 0 and offset + 4*count <= len(blob), 'truncated hook wire bytes')
    return list(struct.unpack_from('<'+'I'*count, blob, offset))


def bundle_identity(blob):
    """Read BPA v1 directly; optional entry declarations are the sole ABI delta."""
    h=words(blob,0,10)
    require(blob[:4]==b'BPA\0' and h[1:3]==[1,40] and h[5]==5,'wrong frozen BPA format')
    at=h[8];members={}
    for _ in range(h[5]):
        unit,length=words(blob,at,2);at+=8
        name=blob[at:at+length].decode();at+=length
        offset,size=words(blob,at,2);checksum=blob[at+8:at+40];at+=40
        payload=blob[offset:offset+size]
        require(len(payload)==size and hashlib.sha256(payload[4:6]+payload[8:]).digest()==checksum,
                'BPA member checksum differs')
        index,abi_encoding,layout_encoding,flags,abi_len,layout_len,elf_len=struct.unpack_from('<IBBHIII',payload)
        require(index==unit and abi_encoding==layout_encoding==1 and flags==0 and
            20+abi_len+layout_len+elf_len==size,'BPA member format differs')
        abi=json.loads(payload[20:20+abi_len]);found=0
        for module in abi:
            for record in module['metadata']:
                if bytes(record['key'])==b'txplane.contract-manifest.v1':
                    envelope=json.loads(bytes(record['value']));found+=1
                    for entry in envelope['manifest']['entries']:entry.pop('security_bindings',None)
                    record['value']=list(json.dumps(envelope,sort_keys=True,separators=(',',':')).encode())
        require(found==1 and name not in members,'BPA manifest/member missing or duplicated')
        members[name]=dict(abi=digest(abi),layout=hashlib.sha256(payload[20+abi_len:20+abi_len+layout_len]).hexdigest(),
            elf=hashlib.sha256(payload[20+abi_len+layout_len:]).hexdigest())
    require(set(members)=={'lending_market','lending_market_peer','liquidation_adapter',
        'liquidation_adapter_alt_contract','liquidation_adapter_alt_domain'},'guest member closure differs')
    return members


def observation_limits(projection):
    """Decode the sealed build configuration, not capacities claimed by raw."""
    formats = projection['formats']
    require(formats['suite_id'] == 7 and formats['hook'] == 8 and formats['ledger'] == 11,
            'unsupported COMP observation ABI')
    fields = dict(slots='execution.max_active_slots', frames='execution.max_frame_history_rows',
        call_bytes='materials.max_call_facts_bytes', effect_bytes='materials.max_effect_facts_bytes',
        grants='objects.grant_history_rows', candidates='objects.max_typed_candidate_grants',
        pending='objects.max_pending_grants', members='execution.max_loaded_members')
    limits = {name: projection['protocol.' + field] for name, field in fields.items()}
    require(all(type(v) is int and 0 < v <= 262144 for v in limits.values()),
            'invalid COMP observation budget')
    require(limits['slots'] < limits['frames'] and limits['candidates'] <= limits['grants']
            and limits['grants'] * 52 + 4 <= 262144, 'inconsistent COMP observation budget')
    return limits


def build_limits(output):
    manifest = json.loads((Path(output) / 'build/manifest.json').read_text())
    return observation_limits(manifest['options']['configuration']['projections']['abi'])


def call_context(blob, *, max_ancestors=64, max_grants=64):
    h = words(blob,0,11)
    require(h[0] == 1 and h[4:6] == [44,56] and h[10] == 0 and 100 <= h[9] <= len(blob),
            'invalid CALL_ENTER header')
    p=words(blob,44,14)
    require(p[11] <= max_ancestors and p[13] <= max_grants, 'invalid CALL_ENTER counts')
    for offset,count,size in ((p[10],p[11],16),(p[12],p[13],32)):
        require((count==0 and offset==0) or 100<=offset and offset+count*size<=h[9], 'invalid fact span')
    ancestors=[words(blob,p[10]+16*i,4) for i in range(p[11])]
    grants=[words(blob,p[12]+32*i,8) for i in range(p[13])]
    return dict(frame=h[2],source=p[0],domain=p[1],caller=p[2],contract=p[3],entry=p[4],
                ancestors=ancestors,grants=grants)


def effect_context(blob, *, max_frames=65, max_grants=256):
    h=words(blob,0,11)
    require(h[0] == 3 and h[4:6] == [44,32] and h[10] == 0 and 76 <= h[9] <= len(blob),
            'invalid TX_EFFECT_CHECK header')
    p=words(blob,44,8)
    require(p[6:]==[0,0] and p[3] <= max_frames and p[5] <= max_grants, 'invalid effect counts')
    require(p[2]+20*p[3]<=h[9] and p[4]+32*p[5]<=h[9], 'effect context outside material')
    require(p[0]+p[1]<=h[9], 'effect material outside facts')
    material=blob[p[0]:p[0]+p[1]];m=words(material,0,12)
    require(m[0]==48 and m[1]==len(material) and m[2]+40*m[3]<=len(material)
            and m[8]+28*m[9]<=len(material), 'invalid effect material ABI')
    return dict(frame=h[2],frames=[words(blob,p[2]+20*i,5) for i in range(p[3])],
                grants=[words(blob,p[4]+32*i,8) for i in range(p[5])],scope=h[3],
                objects=[words(material,m[2]+40*i,10)[:3] for i in range(m[3])],
                events=[words(material,m[8]+28*i,7)[:3] for i in range(m[9])])


def effect_error(context):
    # The frozen E05 binding is on root A.liquidate: its subtree is the whole
    # transaction. Event-limit denial takes precedence over object mismatch.
    require(context['frame']==context['scope']==0,'effect binding is not on the frozen root scope')
    if len(context['events'])>3: return 82
    return 0 if all(row[:2] in ([0,2],[1,2],[2,2],[4,2],[5,2]) for row in context['objects']) else 83


def business_return(raw):
    value=returned(raw)
    if raw['receipt']['status']=='Committed':
        scenario=raw['sample']['scenario']
        require(scenario in SCENARIOS or scenario=='wrong-ancestor','unknown return-value obligation')
        # Frozen T9 return markers: nested recursion ends at the direct peer
        # probe; deep callback ends at Settled(0). All other settled calls echo
        # only the low byte of the fixed mode, never arbitrary producer bytes.
        expected={'recursive-callback':0xa614,'deep-callback':0xa200,'withdraw':0xa402,
                  'same-domain-direct':0xa614,'same-domain-member':0xa617}.get(
                      scenario,0xa200 | (SCENARIOS.get(scenario,0)&0xff))
        require(value==list(struct.pack('<I',expected)),'typed business return differs from frozen scenario')
    return value


def typed_call_context(blob, *, max_ancestors=64, max_grants=64):
    h=words(blob,0,11);p=words(blob,44,16)
    require(h[0]==1 and h[4:6]==[44,64] and h[10]==0 and h[9]==len(blob) and p[14:]==[1,36],
            'invalid module typed CALL_ENTER input')
    require(p[11]<=max_ancestors and p[13]<=max_grants,'typed CALL_ENTER count exceeds budget')
    return dict(frame=h[2],source=p[0],domain=p[1],caller=p[2],contract=p[3],entry=p[4],
        ancestors=[words(blob,p[10]+16*i,4) for i in range(p[11])],
        grants=[words(blob,p[12]+36*i,9)[:8] for i in range(p[13])])


def grant_rows(blob, capacity):
    count=words(blob,52*capacity,1)[0]
    require(count<=capacity, 'Grant table overflow')
    return [words(blob,52*i,13) for i in range(count)]


def native_call_context(tables, limits, contexts, validation, caller_frame):
    """Reconstruct the no-consumer path from live Kernel writes, never stale Hook scratch.

    Private Grant/PENDING strides follow kernel/src/grant.rs; CTT0 and SEV1
    are frozen wire records. This decodes facts, not the Kernel's verdict.
    """
    evidence=words(tables[10],0,20)
    require(evidence[:3]==[0x31564553,1,80], 'missing current SEV1 context')
    fid,contract,entry=evidence[16:19]
    directory=words(tables[11],0,4)
    require(directory[:2]==[int.from_bytes(b'CTT0','little'),1]
            and 0<directory[2]<=limits['members'], 'invalid native contract directory')
    rows=[words(tables[11],16+24*i,6) for i in range(directory[2])]
    def domain(cid):
        matches=[r[3] for r in rows if r[0]==cid]
        require(len(matches)==1, 'native contract does not resolve uniquely')
        return matches[0]
    grants=grant_rows(tables[6],limits['grants'])
    proposed=[]
    if validation[0]==14:
        require(fid==0 and directory[3]==contract and validation[1:]==(contract,entry) and caller_frame is None,
                'root validation context differs')
        ancestors=[];source=caller=NONE
        for gid,g in enumerate(grants):
            require(g[7]==1 and g[0]==NONE and (g[2:4]==[1,0] or g[2]==2),
                    'invalid observed root authority')
            proposed.append([1 if g[2]==1 else 2,gid,NONE,g[1],g[6],g[2],0,NONE])
    else:
        parent_slot,child_slot=validation[1:]
        require(1<=parent_slot<=limits['slots'] and 1<=child_slot<=limits['slots'],
                'invalid validation slots')
        require(words(tables[2],4*child_slot,1)[0]==fid and
                words(tables[2],4*parent_slot,1)[0]==caller_frame and caller_frame in contexts,
                'validation slot/frame differs from actual caller')
        parent=contexts[caller_frame]
        caller=words(tables[13],0,1)[0]
        require(caller==parent['contract'], 'pinned caller differs from authenticated parent')
        source=domain(caller)
        ancestors=[[caller_frame,parent['domain'],caller,parent['entry']],*parent['ancestors']]
        count=words(tables[12],48*limits['pending'],1)[0]
        require(count<=limits['pending'], 'pending Grant count overflow')
        derived=0
        for i in range(count):
            slot=words(tables[12],48*i,12);parent_id=slot[0]
            if parent_id==NONE:
                gid=slot[11]
                require(gid<len(grants) and grants[gid][2]==2 and grants[gid][7]==1,
                        'pending domain Grant is absent or inactive')
                g=grants[gid]
                proposed.append([2,gid,NONE,g[1],g[6],2,0,NONE])
            else:
                require(parent_id<len(grants), 'pending parent Grant absent')
                g=grants[parent_id];gid=len(grants)+derived;derived+=1
                require(slot[1]==g[1] and slot[7]&~g[6]==0 and gid<limits['grants'],
                        'pending Grant changed object or widened rights')
                proposed.append([3,gid,parent_id,slot[1],slot[7],slot[10],slot[9],slot[3]])
    require(len(proposed)<=limits['candidates'] and len(ancestors)<=limits['slots'],
            'native candidate exceeds configured budget')
    return dict(frame=fid,source=source,domain=domain(contract),caller=caller,
        contract=contract,entry=entry,ancestors=ancestors,grants=proposed)


def selected(binding, context, names):
    full=binding in ('all-bound','reverse-order')
    contract,entry=context['contract'],context['entry']
    mids=[]
    if (binding.startswith('reentry-') or full) and (
        contract==names['lending_market']['id'] and entry in (0,3,4)
        or contract==names['lending_market_peer']['id']): mids.append(91)
    if contract==names['lending_market']['id'] and entry in (1,5,6):
        if binding in ('callback','invalid-return') or full: mids.append(92)
        if binding=='grant' or full: mids.append(93)
    return list(reversed(mids)) if binding=='reverse-order' else mids


def policy(mid, context, binding, names):
    c=context; ancestors=c['ancestors']
    if mid==91:
        scope={'reentry-entry':1,'reentry-contract':2}.get(binding,3)
        return not any((a[2]==c['contract'] and a[3]==c['entry']) if scope==1 else
                       a[2]==c['contract'] if scope==2 else a[1]==c['domain'] for a in ancestors)
    if mid==92:
        b=names['liquidation_adapter']; a=names['lending_market']
        return (bool(ancestors) and len(ancestors)+1<=3 and c['caller']==b['id']
                and c['source']==b['domain'] and ancestors[0][1:]==[b['domain'],b['id'],{1:0,5:1,6:2}[c['entry']]]
                and any(row[2:]==[a['id'],0] for row in ancestors))
    if mid==93: return [g[4] for g in c['grants']]==[3,1]
    raise ValueError('unrecognized bound module')


def transaction_wire(raw, names):
    """Independent frozen TXPL v8 envelope; no transaction-supplied hook switch."""
    s=raw['sample'];root=s.get('root_module','lending_market')
    args=(root+'\0'+s.get('root_entry','liquidate')+'\0').encode()+struct.pack('<I',s['mode'])
    deps=sorted(c['artifact'] for name,c in names.items() if name!=root)
    objects=[(59005,1,1)] if root=='liquidation_adapter' else []
    return (b'TXPL'+struct.pack('>HQQQBQIQBQI',8,9850,42,s['limit'],1,90,1,0,1,names[root]['artifact'],len(deps))
        +b''.join(struct.pack('>Q',d) for d in deps)+struct.pack('>I',len(args))+args
        +struct.pack('>I',len(objects))+b''.join(struct.pack('>QQB',*o) for o in objects))


def frozen_prestate(rows, scenario, seed):
    """Check the preregistered initial bytes and defining-member types independently."""
    before_by_id={r['id']:r for r in rows}
    require(len(before_by_id)==len(rows), 'duplicate object prestate')
    require(set(before_by_id)==(set(range(59001,59009)) | {59015}), 'incomplete frozen object prestate')
    for oid,row in before_by_id.items():
        if oid==59005 and scenario not in ('wrong-ancestor','forged-context'):
            require(row['value'] is None,'unexpected root argument object');continue
        expected=[100,0] if oid in (59001,59005) else [7 if oid==59006 else 9 if oid==59008 else 25+seed]
        require(row['value'] is not None and row['value']['bytes']==list(struct.pack('<'+'I'*len(expected),*expected)),
                'unfrozen callback prestate')
        expected_type = {59001:0x80000000,59005:0x80000000,
            59002:0x80000001,59003:0x80000001,59006:0x80000001,59015:0x80000001,
            59007:0x80000002,59008:0x80000003,59004:0x80000004}[oid]
        require(row['value']['type']==expected_type, 'wrong defining-member object identity')
    return before_by_id


def inspect(raw, limits):
    sample=raw['sample'];binding=sample['binding'];scenario=sample['scenario']
    require(raw['schema']=='txplane.e05-comp-raw.v3' and raw['bpa_sha256']==sample['bpa_sha256'], 'wrong raw/package')
    obs=raw['observations'];receipt=raw['receipt'];committed=receipt['status']=='Committed'
    require(obs['input']['suite']==7, 'wrong Suite')
    names={c['name']:c for c in obs['input']['contracts']}
    require({'lending_market','lending_market_peer','liquidation_adapter'}<=names.keys(),'guest closure missing')
    require(bytes(raw['input'])==transaction_wire(raw,names), 'raw transaction differs from fixed invocation')
    if receipt['failure'] is not None: failure(raw)
    else: require(not obs['failure_materials'], 'receipt discarded guest failure material')
    cleanup(raw)
    before_by_id=frozen_prestate(raw['before'],scenario,sample['seed'])
    priced=dict(raw,limit=sample['limit'],
        before=dict(objects=[before_by_id[r['id']] for r in obs['input']['objects']],gas=raw['gas_before']),
        after=dict(gas=raw['gas_after']))
    meter(priced)
    snapshots=raw.get('vm_terminal_workloads',[])
    require(len(snapshots)==1 and snapshots[0].get('schema')=='txplane.vm-terminal-workload.v1',
            'missing terminal module invocation evidence')
    invocation_evidence=snapshots[0]['security_invocations']
    calls=legacy_security_calls(invocation_evidence)
    tables={2:bytearray(b'\xff' * (4 * (limits['slots'] + 1))),
        3:bytearray(limits['call_bytes']),6:bytearray(52 * limits['grants'] + 4),
        10:bytearray(80),11:bytearray(16+24*limits['members']),
        12:bytearray(48*limits['pending']+4),13:bytearray(b'\xff'*4),
        50:bytearray(limits['effect_bytes'])}
    call_bounds = dict(max_ancestors=limits['slots'], max_grants=limits['candidates'])
    effect_bounds = dict(max_frames=limits['frames'], max_grants=limits['grants'])
    contexts={};allowed={};modules=defaultdict(list);views={};publications=[];effect=None
    invocation_context={};last_sequence=0;denied=[];effect_allowed=None;module_order=[];module_decisions=[];projected=set();pending_call_frame=None
    validation=None;last_enter=0;last_writes={}
    for event in obs['vm']:
        require(event['sequence']>last_sequence, 'VM event order drift')
        last_sequence=event['sequence']
        w=event.get('write')
        if w and w['tag'] in tables:
            table=tables[w['tag']];at=w['offset'];data=bytes(w['bytes'])
            require(at>=0 and at+len(data)<=len(table),'watch write out of bounds')
            table[at:at+len(data)]=data
            last_writes[w['tag']]=event['sequence']
        if event['kind']=='UserToKernel' and event['call']==1:
            candidates=[fid for fid,identity in views.items() if identity==(event['view'],event['generation'])]
            require(len(candidates)==1,'CALL lacks a unique published caller view')
            pending_call_frame=candidates[0]
        if event['kind']=='KernelCheckpoint' and event['call']==51:
            require(len(module_order)<len(calls), 'module transfer lacks invocation record')
            actual_call=calls[len(module_order)]
            require(actual_call['entry_pc'] in (event['a0'],event['a1']),
                    'actual module entry differs from sealed transfer')
            mid=actual_call['module_id']
            require(mid in (91,92,93,94), 'unexpected module transfer')
            module_order.append(mid)
            if mid==94:
                effect=effect_context(tables[50], **effect_bounds);continue
            context=call_context(tables[3], **call_bounds);fid=context['frame']
            require(words(tables[10],64,3)==[fid,context['contract'],context['entry']]
                    and last_writes.get(3,0)>last_enter, 'module saw stale CALL_ENTER facts')
            require(invocation_context.setdefault(fid,context)==context,'modules saw different logical CALL_ENTER contexts')
            modules[fid].append(mid)
        if event['kind']=='KernelCheckpoint' and event['call'] in (9,14):
            require(validation is None, 'overlapping validation candidates')
            validation=(event['call'],event['a0'],event['a1'])
        if event['kind']=='KernelCheckpoint' and event['call']==4:
            native=validation is not None
            if native:
                if validation[0]==9:
                    require(all(last_writes.get(tag,0)>last_enter for tag in (12,13)),
                            'native candidate lacks fresh pending/caller facts')
                c=native_call_context(tables,limits,contexts,validation,pending_call_frame)
                require(not selected(binding,c,names) and event['a0']==1,
                        'bound or denied call used no-consumer validation')
                validation=None
            else:
                c=call_context(tables[3], **call_bounds)
                require(last_writes.get(3,0)>last_enter, 'stale CALL_ENTER scratch')
            fid=c['frame']
            require(words(tables[10],64,3)==[fid,c['contract'],c['entry']],
                    'CALL_ENTER context differs from current SEV1 identity')
            last_enter=event['sequence']
            if scenario=='forged-context' and not native:
                p=words(tables[3],44,14)
                require(p[9]>=4 and words(tables[3],p[8]+p[9]-4,1)[0]==SCENARIOS['forged-context'],
                        'forged ordinary scalar did not reach actual CALL_ENTER unchanged')
            if fid==0:
                if not native:
                    payload=words(tables[3],44,14)
                    require(payload[9]>=4 and payload[8]+payload[9]<=words(tables[3],0,11)[9], 'root scalar input missing')
                    require(words(tables[3],payload[8]+payload[9]-4,1)[0]==sample['mode'], 'actual guest mode differs from request')
                root_name=sample.get('root_module','lending_market')
                require(c['contract']==names[root_name]['id'] and c['entry']==0,'actual root entry differs')
                expected_grants=[(1,r['object'],r['rights']) for r in obs['input']['arguments']]+[
                    (2,r['object'],r['rights']) for r in obs['input']['bound']]
                require(sorted((g[5],g[3],g[4]) for g in c['grants'])==sorted(expected_grants),
                        'root candidate differs from actual imported authority')
            require(fid not in contexts and fid==len(contexts),'FrameID duplicated/skipped')
            expected_modules=selected(binding,c,names)
            actual=modules[fid];decisions=[policy(mid,c,binding,names) for mid in expected_modules]
            stop=next((i+1 for i,v in enumerate(decisions) if not v),len(decisions))
            require(actual==expected_modules[:stop], 'module order/binding/deny short circuit differs')
            module_decisions.extend(dict(frame=fid,module=mid,allow=decision,context_digest=digest(c))
                for mid,decision in zip(actual,decisions[:stop]))
            predicted=all(decisions)
            require(event['a0'] in (0,1) and bool(event['a0'])==predicted,'hook decision differs from independent policy')
            require(invocation_context.get(fid,c)==c,'context changed before CALL_ENTER completion')
            for a in c['ancestors']:
                require(a[0] in contexts and [contexts[a[0]]['domain'],contexts[a[0]]['contract'],contexts[a[0]]['entry']]==a[1:],
                        'ancestor identity not previously entered')
            if c['ancestors']:
                parent=c['ancestors'][0][0]
                require(parent==pending_call_frame and c['ancestors'][1:]==contexts[parent]['ancestors'], 'ancestor order differs from actual caller stack')
                require(c['source']==c['ancestors'][0][1] and c['caller']==c['ancestors'][0][2], 'caller is not direct ancestor')
                pending_call_frame=None
            contexts[fid]=c;allowed[fid]=(predicted,event['sequence'])
            if not predicted: denied.append(fid)
        if event['kind']=='MemoryPublished' and event['owner'] is not None:
            fid=words(tables[2],4*(event['owner']+1),1)[0]
            require(fid in allowed and allowed[fid][0] and allowed[fid][1]<event['sequence'], 'View/PTE published before CALL_ENTER allow')
            identity=(event['view'],event['generation'])
            require(fid not in views and identity not in views.values(),'logical Frame/View/epoch alias')
            views[fid]=identity;publications.append(fid)
        if event['kind']=='ContextInstalled' and event['mode']=='User' and event['owner'] is not None:
            fid=words(tables[2],4*(event['owner']+1),1)[0]
            require(fid in views and views[fid]==(event['view'],event['generation']), 'USER context has unapproved/reused identity')
            if fid not in projected:
                c=contexts[fid];count=words(tables[6],52 * limits['grants'],1)[0]
                require(count<=limits['grants'],'Grant table overflow')
                rows=[words(tables[6],52*i,13) for i in range(count)]
                for grant in c['grants']:
                    source,gid,parent,oid,rights,scope,_,_=grant
                    require(gid<count,'unminted candidate Grant')
                    g=rows[gid]
                    require([g[0],g[1],g[2],g[6],g[7]]==[parent,oid,scope,rights,1], 'published Grant differs from proposed authority')
                    if fid:
                        require(g[2:4] in ([1,fid],[2,c['domain']]),'Grant belongs to another frame/domain')
                    if parent!=NONE:
                        require(parent<count,'missing parent Grant')
                        ancestor=rows[parent]
                        caller_frame=c['ancestors'][0][0] if c['ancestors'] else NONE
                        require(ancestor[1]==oid and rights & ~ancestor[6]==0 and
                            ancestor[2:4] in ([1,caller_frame],[2,c['source']]), 'source authority absent or widened')
                projected.add(fid)
        if event['kind']=='KernelCheckpoint' and event['call']==52:
            effect_allowed=bool(event['a0'])
            guarded=binding in ('effect','all-bound','reverse-order') and 'root_module' not in sample
            effect=effect_context(tables[50], **effect_bounds) if guarded else None
            predicted=not guarded or effect_error(effect)==0
            require(effect_allowed==predicted,'effect decision differs from independent commitment')
            require(module_order.count(94)==int(guarded), 'effect module omitted/duplicated')
            if guarded:
                require(len(effect['frames'])==len(contexts) and all(
                    frame[:4]==[c['ancestors'][0][0] if c['ancestors'] else NONE,c['domain'],c['contract'],c['entry']]
                    for frame,c in zip(effect['frames'],contexts.values())),
                    'effect history differs from authenticated CALL_ENTER contexts')
                module_decisions.append(dict(frame=effect['frame'],module=94,allow=predicted,context_digest=digest(effect)))
    require(publications and all(fid not in views for fid in denied),'missing publication or denied target published')
    if binding=='invalid-return':
        require(terminal(raw)=='KernelFault' and receipt['failure'] is None and not committed,'invalid module return not KernelFault')
        require(92 in module_order and 2 not in views,'fault module absent or callback published')
    elif denied:
        require(not committed and receipt['failure'] is not None,'deny became allow/fault')
        fid=denied[0]; c=contexts[fid]; mids=selected(binding,c,names)
        first=next(mid for mid in mids if not policy(mid,c,binding,names))
        require([receipt['failure'][k] for k in ('kind','code','frame','contract')]==
            [3,78 if first==93 else 77,fid,c['contract']],'denial attribution differs')
    elif effect_allowed is False:
        require(binding in ('effect','all-bound','reverse-order') and not committed and
                receipt['failure'] is not None and
                [receipt['failure'][k] for k in ('kind','code','frame','contract')]==
                [3,effect_error(effect),effect['frame'],contexts[effect['frame']]['contract']],
                'effect denial attribution differs from module decision/context')
    elif scenario in ('private-a1','private-b1'):
        require(not committed and any(e['kind']=='MemoryAccessFault' and e['fault_address_owner_slot'] in (0,1)
                for e in obs['vm']), 'private pointer did not fault in real translation')
    elif scenario=='callback-panic': require(not committed and receipt['failure']['frame']==2,'callback panic did not abort')
    elif scenario=='out-of-gas': require(terminal(raw)=='OutOfGas' and receipt['gas']==sample['limit'],'OOG not deterministic/exhausted')
    else:
        require(committed, 'unexpected mandatory-path rejection')
    if not committed:
        require(raw['before']==raw['after'] and all(not receipt[k] for k in ('changed','created','deleted','events')),
                'partial state/effects committed on failure')
        require(not obs['effects'] and not any(e['kind'] in ('LedgerStage','ChainCommitFinish') for e in obs['host']),
                'failed execution retained staged effects')
    else:
        require(effect_allowed is True and obs['effects'], 'missing final effect check')
        require(set(views)==set(contexts),'allowed frame never published')
        final=obs['grant_snapshots'][-1]['frames']['Ok']
        final_frames=[[r['parent'],r['domain'],r['contract'],r['entry'],r['state']] for r in final]
        if effect is not None:
            require(effect['frames']==final_frames, 'typed effect facts differ from final authenticated history')
        require(len(final_frames)==len(contexts), 'effect/enter frame count differs')
        for fid,frame in enumerate(final_frames):
            c=contexts[fid];parent=c['ancestors'][0][0] if c['ancestors'] else NONE
            require(frame[:4]==[parent,c['domain'],c['contract'],c['entry']], 'CALL_ENTER/TX_EFFECT_CHECK context mismatch')
        require(sum(e['kind']=='ChainCommitFinish' for e in obs['host'])==1,'real atomic commit missing')
        before={o['id']:o['value'] for o in raw['before']};after={o['id']:o['value'] for o in raw['after']}
        require(len(after)==len(raw['after']) and after.keys()==before.keys(),'poststate object set changed')
        require(after[59015]==before[59015], 'read-only callback object mutated')
        require(len(obs['effects'])==1,'multiple staged effects')
        stage=obs['effects'][0];require(stage['trace_level']==2,'LINEAGE evidence missing')
        require(stage['events']==receipt['events'],'staged/receipt events differ')
        for e in stage['events']:
            contracts={c['id']:c for c in names.values()}
            require(e['frame'] in contexts and e['contract'] in contracts and
                contracts[e['contract']]['domain']==contexts[e['frame']]['domain'],'event context differs')
        if effect is not None:
            require(effect['events']==[[e['frame'],e['contract'],e['type']] for e in stage['events']],
                    'typed/committed event context differs')
        expected_after=dict(before);changed=[]
        for obj in stage['objects']:
            require(obj['operation']=='Update' and obj['ownership'] is None and
                    obj['length']==len(obj['data']),'unexpected effect operation')
            oid=obs['input']['objects'][obj['id']]['id'];changed.append(oid)
            require(obj['type']==before[oid]['type'],'effect object type differs')
            expected_after[oid]=dict(before[oid],bytes=obj['data'],version=before[oid]['version']+1)
            for writer in obj['writes']:
                require(writer['frame'] in contexts,'write has nonexistent frame')
                grant=obs['grant_snapshots'][-1]['records']['Ok'][writer['grant']]
                c=contexts[writer['frame']]
                require(grant['object']==obj['id'] and grant['rights']&2 and
                    ((grant['subject_kind']==1 and grant['subject']==c['domain']) or
                     (grant['subject_kind']==2 and grant['subject']==writer['frame'])), 'write lacks source authority')
        require(after==expected_after and len(changed)==len(set(changed)) and
            receipt['changed']==sorted(changed) and not receipt['created'] and not receipt['deleted'],
            'committed state/receipt differs from independent effect application')
        if scenario in ('callback','wrong-caller-contract','wrong-caller-domain','wrong-caller-entry'):
            require(after[59001]['bytes']==list(struct.pack('<II',99,25+sample['seed'])),'independent callback object outcome differs')
        if scenario in ('wrong-ancestor','forged-context'):
            require(after[59001]['bytes']==list(struct.pack('<II',100,25+sample['seed'])),'independent root-B outcome differs')
        require(all(o is None or o['owner']==before[oid]['owner'] and o['type']==before[oid]['type'] for oid,o in after.items()),
                'callback mutated object ownership/type')
    if scenario=='callback' and committed:
        require(list(contexts)==[0,1,2] and contexts[0]['domain']==contexts[2]['domain']!=contexts[1]['domain'], 'not A1 B1 A2')
        require(views[0]!=views[2], 'callback reused logical view')
    if scenario=='same-domain-direct':
        require(len(contexts)==len(views)==1 and not any(e['kind']=='UserToKernel' and e['call']==1 for e in obs['vm']),
                'group direct call falsely emitted cross-domain hook')
    traces=[json.loads(row.split(';',1)[1]) for row in receipt['trace']
            if row.startswith('txplane-workload-observation-v1;')]
    if binding!='invalid-return':
        require(len(traces)==1,'actual module invocation evidence missing')
        receipt_calls=legacy_security_calls(traces[0]['security_invocations'])
        require(len(receipt_calls)==len(calls) and all(
            all(r.get(k)==c.get(k) for k in ('module_id','image_start','entry_pc','input_hex',
                'borrowed','config_hex','config_byte_reads','abi_status','output_hex'))
            and (r.get('candidate') is not None)==c['candidate_present']
            for r,c in zip(receipt_calls,calls)), 'receipt and terminal module invocation evidence differ')
        require([c['module_id'] for c in calls]==module_order and len(calls)==len(module_decisions),
                'actual module invocation/order missing')
        for call,decision in zip(calls,module_decisions):
            blob=bytes.fromhex(call['input_hex']);mid=call['module_id']
            context=effect_context(blob, **effect_bounds) if mid==94 else typed_call_context(blob, **call_bounds)
            require(digest(context)==decision['context_digest'],'module actual input differs from shared logical context')
            if scenario=='forged-context' and mid!=94:
                p=words(blob,44,16)
                require(p[9]>=4 and words(blob,p[8]+p[9]-4,1)[0]==SCENARIOS['forged-context'],
                        'actual module input lost forged ordinary scalar')
            config=[1,3] if mid==91 else [1,2,3,1] if mid==93 else [1,5,3,0,2,1,2,2,2,4,2,5,2]
            if mid==91:config[1]={'reentry-entry':1,'reentry-contract':2}.get(binding,3)
            if mid==92:
                b=names['liquidation_adapter'];a=names['lending_market']
                config=[1,7,b['id'],{1:0,5:1,6:2}[context['entry']],b['domain'],a['id'],0,3]
            require(bytes.fromhex(call['config_hex'])==struct.pack('<'+'I'*len(config),*config),
                    'actual module configuration differs from frozen declarations')
            error=78 if mid==93 else effect_error(context) if mid==94 else 77
            require(call['abi_status']==0 and bytes.fromhex(call['output_hex'])==struct.pack('<II',
                1 if decision['allow'] else 2,0 if decision['allow'] else error),
                'actual module return differs from independently evaluated decision')
    else:
        require(len(calls)==len(module_order)==1 and calls[0]['module_id']==92
                and calls[0]['abi_status']==0 and calls[0]['output_hex']=='ffffffff00000000',
                'invalid-return did not execute the frozen noncanonical module output')
        fault_context=typed_call_context(bytes.fromhex(calls[0]['input_hex']), **call_bounds)
        require(fault_context==invocation_context.get(2) and fault_context['ancestors']==[
            [1,contexts[1]['domain'],contexts[1]['contract'],contexts[1]['entry']],
            [0,contexts[0]['domain'],contexts[0]['contract'],contexts[0]['entry']]],
            'faulting callback did not receive its actual authenticated context')
    logical_events=[]
    for e in obs['vm']:
        if e['kind']=='KernelMemoryWrite': continue
        fid=next((fid for fid,identity in views.items() if identity==(e['view'],e['generation'])),None)
        row={k:e[k] for k in ('kind','call','mode','gas_left','fault','bits')}
        row['frame']=fid
        if e['kind'] in ('HcallCharge','HcallReturned'):
            row.update(a0=e['a0'],a1=e['a1'],status=e['status'])
        if e['kind'] in ('ObjectLoad','ObjectStore','EffectStageWrites','EffectObserveCompleted'):
            row.update(ids=e['ids'],output=e['output'])
        logical_events.append(row)
    result=business_return(raw)
    logical=dict(contexts=contexts,module_order=module_order,effect_context=effect,transaction=raw['input'],
        logical_events=logical_events,returned=result,
        state=raw['after'],receipt={k:receipt[k] for k in ('status','failure','gas','fee','events','changed','created','deleted')},
        effects=obs['effects'],reset=cleanup(raw),termination=terminal(raw))
    owners={f'contract:{row["artifact"]}':'contract:'+name for name,row in names.items()}
    normalized_before=[dict(row,value=None if row['value'] is None else
        dict(row['value'],owner=owners.get(row['value']['owner'],row['value']['owner']))) for row in raw['before']]
    return dict(allow=committed,returned=result,semantic_digest=digest(logical),context_digest=digest(contexts),
        entered=len(views),deny_frames=denied,modules=module_order,module_decisions=module_decisions,gas=receipt['gas'],
        prestate_digest=digest(normalized_before),profile_sha256=obs['input']['profile_sha256'],config_sha256=obs['input']['config_sha256'],
        rejection_stage='CALL_ENTER' if denied else 'TX_EFFECT_CHECK' if effect_allowed is False else terminal(raw))


def coverage(sample, row):
    """Freeze why each adversarial workload exists, separately from its wire facts."""
    b=sample['binding'];s=sample['scenario'];full=b in ('all-bound','reverse-order')
    deny=None
    if (b.startswith('reentry-') or full) and (s=='recursive-callback' or
        s=='withdraw' and b!='reentry-entry' or s=='same-domain-member' and (b=='reentry-domain' or full)):
        deny=91
    elif (b=='callback' or full) and s in ('wrong-caller-contract','wrong-caller-domain','wrong-caller-entry',
                                           'wrong-ancestor','forged-context','deep-callback'):
        deny=92
    elif (b=='grant' or full) and s=='grant-count': deny=93
    elif (b=='effect' or full) and s in ('effect-outside','wrong-caller-domain','deep-callback','recursive-callback','repeated-callback'):
        deny=94
    if deny is not None:
        require(not row['allow'] and any(d['module']==deny and not d['allow'] for d in row['module_decisions']),
                'required adversarial guard branch was not exercised')
    elif b=='invalid-return' or s in ('private-a1','private-b1','callback-panic','out-of-gas'):
        require(not row['allow'],'required failure case committed')
    else:
        require(row['allow'],'required allow control failed')
        frames={'no-callback':2,'callback':3,'wrong-ancestor':2,'forged-context':2,
                'same-domain-direct':1,'repeated-callback':4,'deep-callback':5}
        if s in frames: require(row['entered']==frames[s],'required callback topology not exercised')


def verify(output):
    checks=[]; failures=[]; summaries={};request=json.loads((output/'request.json').read_text())
    require(request['profile'] in ('quick','debug','paper') and request['seeds']==([0,1,2] if request['profile']=='paper' else [0]), 'profile seed denominator changed')
    limits=build_limits(output)
    require(request['matrix']==list(MATRIX) and request['scenarios']==SCENARIOS,'unfrozen/partial COMP matrix')
    identities=[]
    for binding in (*MATRIX,'reverse-order','invalid-return'):
        path=output/'packages'/f'{binding}.bpa'
        require(file_digest(path)==request['artifacts'][f'{binding}.bpa'],'frozen BPA content differs')
        identities.append(bundle_identity(path.read_bytes()))
    require(all(row==identities[0] for row in identities),'OFAT changed guest ELF/layout/ABI beyond optional bindings')
    expected={}
    def obligation(seed,binding,scenario,replay):
        sid=f'{seed}-{binding}-{scenario}-{replay}'
        row=dict(id=sid,seed=seed,binding=binding,scenario=scenario,replay=replay,
                 mode=SCENARIOS.get(scenario,0),limit=2_000_000 if scenario=='out-of-gas' else 50_000_000)
        if scenario in ('wrong-ancestor','forged-context'):
            row.update(root_module='liquidation_adapter',root_entry='execute_sale')
        expected[sid]=row
    for seed in request['seeds']:
        for b in (*MATRIX,'reverse-order'):
            for s in SCENARIOS:
                for r in range(2): obligation(seed,b,s,r)
        for b in ('base','callback','all-bound'):
            for r in range(2): obligation(seed,b,'wrong-ancestor',r)
        for r in range(2): obligation(seed,'invalid-return','callback',r)
    require({s['id'] for s in request['samples']}==set(expected) and len(request['samples'])==len(expected),'missing/duplicated E05 obligation')
    require({p.stem for p in (output/'raw').glob('*.json')}==set(expected),'missing/unexpected raw samples')
    for sample in request['samples']:
        try:
            frozen={k:v for k,v in sample.items() if k not in ('bpa_path','bpa_sha256')}
            require(digest(frozen)==digest(expected[sample['id']]),'sample fields differ from frozen obligation')
            raw=json.loads((output/'raw'/f'{sample["id"]}.json').read_text())
            require(raw['sample']==sample,'request/raw differs')
            require(raw['kernel_sha256']==request['artifacts']['kernel.elf'] and
                raw['producer_sha256']==request['artifacts']['producer'] and
                raw['bpa_sha256']==request['artifacts'][sample['binding']+'.bpa'], 'executed build identity differs')
            require(raw['security_sha256']=={name:request['artifacts']['security-modules/'+name+'.txar'] for name in
                ('no_reentry','callback_topology_guard','grant_shape_guard','effect_commitment_guard','fault_probe')}, 'activated guard artifact identity differs')
            require(sample['mode']==SCENARIOS.get(sample['scenario'],0),'guest input changed')
            result=inspect(raw, limits);coverage(sample,result);summaries[sample['id']]=result
        except (ValueError,KeyError,TypeError,IndexError,struct.error) as exc:
            failures.append(dict(sample=sample['id'],reason=str(exc)))
    if failures: return dict(status='FAIL',checks=checks,seeds=request['seeds'],failures=failures,samples=len(summaries),limitations=[])
    for sample in request['samples']:
        identity=sample['id'];row=summaries[identity]
        if sample['replay']==0:
            require(row['semantic_digest']==summaries[identity[:-1]+'1']['semantic_digest'],'same-key replay digest differs')
        if sample['binding'] in MATRIX[1:]:
            base=summaries[f'{sample["seed"]}-base-{sample["scenario"]}-{sample["replay"]}']
            require(not row['allow'] or base['allow'],'deny-only hook enlarged allow set')
            require(row['prestate_digest']==base['prestate_digest'],'OFAT changed prestate')
        if sample['binding']=='reverse-order':
            full=summaries[f'{sample["seed"]}-all-bound-{sample["scenario"]}-{sample["replay"]}']
            require(row['allow']==full['allow'],'permutation changed deny-only conjunction')
        if sample['binding']=='all-bound':
            for single in ('callback','reentry-domain','grant','effect'):
                key=f'{sample["seed"]}-{single}-{sample["scenario"]}-{sample["replay"]}'
                if key in summaries: require(not row['allow'] or summaries[key]['allow'],'full combination reversed single deny')
    ordinary=[v for k,v in summaries.items() if 'invalid-return' not in k]
    require(len({v['profile_sha256'] for v in ordinary})==len({v['config_sha256'] for v in ordinary})==1,'profile changed across OFAT')
    checks=['complete OFAT matrix','identical guest ELF/layout/ABI apart from optional bindings',
        'independent per-module policy','actual module order and deny short circuit',
        'actual typed module inputs/configs/outputs','scenario-specific allow/deny and MaxCallDepth coverage',
        'raw TXPL invocation and exact module/context failure attribution','effect/receipt/state conservation',
        'independent typed business return and replay equality',
        'Frame/View/epoch identity','publication after CALL_ENTER','CALL_ENTER/effect context agreement',
        'A1/B1 private memory negative paths','atomic failure and reset','deny monotonicity','same-key fresh replay',
        'same-domain direct expected_absent','binding permutation has explicit deterministic event order']
    costs={}
    for seed in request['seeds']:
        base=summaries[f'{seed}-base-callback-0']['gas']
        costs[str(seed)]={b:summaries[f'{seed}-{b}-callback-0']['gas']-base for b in MATRIX}
    return dict(status='PASS',checks=checks,seeds=request['seeds'],samples=len(summaries),matrix=summaries,marginal_gas=costs,
        grant_rights_control='RW request is narrowed to ABI READ; effective authority cannot expand. Grant-count is the guard-deny counterexample.',
        deployment_identity='Same guest ELF/ABI and profile; optional binding declarations produce new BPA hashes. Cross-variant owner identities are mapped by frozen module names.',
        limitations=['Selected serial A-B-A and entry-local guards only; no commutative policy algebra.',
            'Logical identity replay excludes physical SlotID/address; diagnostic timings are not performance statistics.',
            'Marginal Gas includes binding-induced deployment metadata/layout changes; it is not isolated module instruction cost.',
            'Application swap/liquidation business semantics and parallel rollback are not claimed.'])
