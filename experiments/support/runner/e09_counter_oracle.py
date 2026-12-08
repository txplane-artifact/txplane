"""Independent model for the supported contract-owned counter core."""
from probe_counts import verify_counts
from copy import deepcopy
import hashlib
import json
import struct
from e01_oracle import check, meter, reset, sequence


def transaction_bytes(step, before, transaction_id):
    index=step['caller']-42
    args=b'app_counter\0run\0'+struct.pack('<IQ',step['mode'],step['delta'])
    inputs=struct.pack('>I',0)
    if 'input_object' in step:
        obj=next(row for row in before['objects'] if row['id']==step['input_object'])
        version=step.get('input_version',obj['value']['version'])
        inputs=struct.pack('>IQQB',1,obj['id'],version,3)
    return (b'TXPL'+struct.pack('>HQQQBQIQBQII',8,transaction_id,step['caller'],step['limit'],
            1,90-index,1,before['gas'][index]['version'],1,100,0,len(args))+args+inputs)


def authorization_rejection(step, before):
    """Independent counter entry model, from bound-state access-plan semantics.

    The target contract's bound object is resolved by its binding. Supplying it
    again as a sender argument violates this entry's zero sender-object arity.
    A foreign contract's object instead fails root ownership admission first.
    These are distinct pre-execution rejection obligations, not interchangeable
    statuses or an expectation copied from a receipt.
    """
    obj=next(row for row in before['objects'] if row['id']==step['input_object'])
    owner=obj['value']['owner']
    bound=any(contract==100 and object_id==obj['id'] for contract,_,object_id in before['bindings'])
    if owner=='contract:100' and bound:
        return 'Rejected(InvalidAbi)',19
    check(owner!=f"account:{step['caller']}" and owner!='contract:100',
          'unauthorized fixture does not identify a foreign object')
    return 'Rejected(InvalidTransaction)',1


def expected_terminal(step, before):
    expectation = step['expect']
    if expectation in ('unauthorized', 'invalid-abi'):
        status, code = authorization_rejection(step, before)
        if expectation == 'invalid-abi':
            check(code == 19, 'invalid-abi requires the entry-bound object as a sender argument')
        return status, code
    return {
        'commit': ('Committed', None),
        'oog': ('Rejected(ResourceExhausted)', None),
        'overflow': ('Rejected(InvalidEffect)', None),
        'panic': ('Rejected(InvalidEffect)', None),
        'stale': ('Rejected(ObjectVersionMismatch)', 7),
    }[expectation]


def verify_data(raw, spec, prices, manifest):
    from e09_oracle import exact, canonical
    exact(raw['business_semantics'],'specified','business semantics')
    modes=spec.get('probe_modes',['off','trace'])
    exact([v['probe'] for v in raw['variants']],modes,'probe inventory')
    projections=[]
    for variant in raw['variants']:
        trace=variant['probe']=='trace'
        exact(variant['observer_attached'],trace,'probe attachment')
        if 'count-only' in modes:
            exact(variant['controller_attached'],trace,'controller attachment')
        d=variant['deployment']
        exact(d['suite'],7,'suite')
        for name,file in [('kernel_sha256','kernel.elf'),('bpa_sha256','smoke.bpa')]:
            exact(d[name],manifest['artifacts'][file],'artifact identity')
        exact(d['receipt']['status'],'Committed','deployment')
        exact(d['input_type_binding'],spec['input_type_binding'],'registered input type')
        # Deployment legitimately adopts the initial account-owned object.
        prior=dict(objects=[dict(id=101,value=dict(owner='contract:100',version=0,type=2147483648,bytes=list(struct.pack('<QQ',42,0))))],
                   bindings=[[100,1,101]],gas=[dict(id=90-i,balance=spec['gas_balance'],version=0,owner=42+i) for i in range(2)])
        if spec.get('authorization_inputs'):
            prior['objects'].extend(dict(id=id,value=dict(owner=owner,version=version,type=2147483648,
                bytes=list(struct.pack('<QQ',43,123)))) for id,owner,version in
                ((102,'contract:200',0),(103,'account:43',1)))
        exact(variant['initial'],prior,'deployed counter and binding')
        rows=variant['transactions'];exact(len(rows),len(spec['steps']),'step coverage')
        last=variant['setup_ns']
        for ordinal,(row,step) in enumerate(zip(rows,spec['steps'])):
            exact(row['name'],step['name'],'step order')
            exact(row['before'],prior,'continuous ledger')
            exact(bytes(row['transaction_bytes']),transaction_bytes(step,prior,ordinal+2),'trusted transaction inputs')
            check(last<=row['start_ns']<row['end_ns'],'nonmonotonic timing');last=row['end_ns']
            rc=row['receipt'];expect=step['expect'];ok=expect=='commit';read=step['mode']==1
            status, early_code = expected_terminal(step, prior)
            early = early_code is not None
            exact(rc['transaction'],ordinal+2,'receipt identity')
            exact(rc['created'],[],'no creation');exact(rc['deleted'],[],'no deletion')
            exact(rc['status'],status,'terminal status')
            expected=deepcopy(prior)
            old=struct.unpack('<QQ',bytes(prior['objects'][0]['value']['bytes']))[1]
            value=old if read else old+step['delta']
            if ok:
                check(value<2**64,'overflow committed')
                exact(rc['failure'],None,'success failure material')
                exact(rc['changed'],[] if read else [101],'read/write effects')
                if not read:
                    expected['objects'][0]['value']['bytes']=list(struct.pack('<QQ',42,value))
                    expected['objects'][0]['value']['version']+=1
                exact(len(rc['events']),1,'counter result event')
                event=rc['events'][0]
                exact({k:event[k] for k in ('contract','type','topics','payload')},
                    dict(contract=0,type=step['mode']+1,topics=list(b'counter-v1'),payload=list(struct.pack('<Q',value))),'read/result value')
            else:
                exact(rc['changed'],[],'failure leaked write');exact(rc['events'],[],'failure leaked event')
                if early:
                    # chain-types SemanticError, outside any guest frame/contract.
                    exact(rc['failure'],dict(kind=3,code=early_code,
                        frame=2**32-1,contract=2**32-1,message=[]),'pre-execution semantic failure')
                    obj=next(obj for obj in prior['objects'] if obj['id']==step['input_object'])
                    if expect=='stale':
                        exact(obj['value']['owner'],f"account:{step['caller']}",'stale input ownership')
                        check(step['input_version']!=obj['value']['version'],'stale input is current')
                    else:
                        check(obj['value']['owner']!=f"account:{step['caller']}",'unauthorized input owned by caller')
                elif expect=='oog': exact(rc['failure'],None,'OOG invented user failure')
                else:
                    exact(rc['failure']['code'],914 if expect=='overflow' else 915,'failure code')
                    exact(rc['failure']['message'],list(b'counter overflow' if expect=='overflow' else b'counter rollback'),'failure message')
                    if expect=='overflow': check(value>=2**64,'overflow scenario did not overflow')
            used=rc['gas'];index=step['caller']-42
            check(type(used) is int and 0<=used<=step['limit'],'gas budget')
            if early:
                exact(used,0,'pre-execution gas');exact(rc['fee'],None,'pre-execution fee')
            else:
                check(used>0,'guest execution gas absent')
                exact(rc['fee'],dict(object=90-index,gas=used,amount=used),'fee payer/amount')
                expected['gas'][index]['balance']-=used;expected['gas'][index]['version']+=1
            exact(row['after'],expected,'counter state/admin/ownership/bindings/fee')
            if variant['probe']=='count-only':
                verify_counts(row['probe_counts'], ordinal+2, executed=not early)
            else:
                exact(row.get('probe_counts'),None,'unexpected count recorder')
            obs=row['observation']
            if not trace: exact(obs,None,'off observer leak')
            elif early:
                for field in ('termination','meters','effects','vm'):
                    exact(obs[field],[],'pre-execution rejection leaked '+field)
                check(not any(e['kind']=='ChainCommitBegin' for e in obs['host']),'early rejection committed')
            else:
                inp=obs['input']
                exact(inp['bound'],[dict(object=0,contract=0,key=1,rights=7)],'BoundStateAccess authority')
                exact(inp['arguments'],[],'sender input cannot replace bound object')
                exact(inp['objects'],[dict(id=101,version=prior['objects'][0]['value']['version'],type=2147483648,layout=1,length=16)],'bound import')
                exact(len(obs['termination']),1,'terminal count');exact(len(obs['meters']),1,'meter count')
                terminal=obs['termination'][0]
                exact(terminal['class'],'Completed' if ok else 'OutOfGas' if expect=='oog' else 'UserError','terminal class')
                execution=dict(meter=obs['meters'][0],terminal=dict(class_=terminal['class'],gas_left=terminal['gas_left']),
                    receipt=dict(events=rc['events'],failure=rc['failure'],gas_consumed=used,fee=dict(gas_object=90,gas_used=used,amount=used)),
                    vm_events=[dict(e,call_id=e['call'],reset_counts=e['reset'],old_views=e['ids'],revoked=e['bits'],output_before=e['before'],output_after=e['output']) for e in obs['vm']],
                    host_events=obs['host'],effect_stages=obs['effects'],gas_limit=step['limit'],before=dict(gas=prior['gas'][index]),after=dict(gas=expected['gas'][index]))
                execution['terminal']['class']=execution['terminal'].pop('class_')
                # The bound WriteDelete grant declares one 16-byte UPDATE,
                # including on read. Host quote precedes untouched-write filtering;
                # final material count remains independently checked below.
                meter(execution,prices,declared_object_bytes=16);reset(execution,prices)
                if ok:
                    sequence(execution,'GrantConverged','LedgerStage','CleanupBegin','CleanupFinish','ChainCommitBegin','ChainCommitFinish')
                    exact(len(obs['effects']),1,'stage count')
                    materials=obs['effects'][0]['objects'];exact(len(materials),0 if read else 1,'read/write materials')
                    if not read:
                        m=materials[0]
                        exact([m['id'],m['operation'],m['type'],m['length'],m['data'],m['ownership']],
                              [0,'Update',2147483648,16,expected['objects'][0]['value']['bytes'],None],'counter effect')
                        check(bool(m['writes']),'missing write authority')
                else:
                    exact(obs['effects'],[],'failed stage')
                    check(not any(e['kind']=='ChainCommitBegin' for e in obs['host']),'failure committed')
            prior=expected
        exact(variant['final'],prior,'final ledger')
        exact(variant['steady_start_ns'],rows[spec['sampling']['cold']+spec['sampling']['warmup']]['start_ns'],'steady start')
        exact(variant['steady_end_ns'],rows[sum(spec['sampling'].values())-1]['end_ns'],'steady end')
        check(variant['total_ns']>=last,'unclosed work')
        projections.append([canonical(r) for r in rows])
    for projection in projections[1:]:
        exact(projections[0],projection,'counter probe semantic drift')
    from e09_sequence_timing import verify as verify_timing
    perf=verify_timing(raw,spec)
    return dict(semantic_sha256=hashlib.sha256(json.dumps(projections[0],sort_keys=True).encode()).hexdigest(),performance=perf,
                coverage=dict(supported=['bound-state','multiple-callers','read','increment','overflow','rollback','oog','recovery','off-trace'] +
                              (['direct-bound-input-rejected','stale-account-input','foreign-contract-input-rejected','authorization-recovery'] if spec.get('authorization_inputs') else []),
                              authorization_inputs=bool(spec.get('authorization_inputs')),
                              missing=[] if spec.get('authorization_inputs') else ['stale-object','foreign-object'],
                              out_of_scope=['admin-set','admin-delete'], trusted_sender_admin=False, core_gate_pass=True, full_gate_pass=False))
