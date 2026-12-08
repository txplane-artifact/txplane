"""Continuous Coin ledger model; reuse G4's wire, allocation and continuation rules."""
from copy import deepcopy
import hashlib
import json
import struct
from e01_oracle import check, meter, reset
from e09_oracle import exact, canonical
from domain_oracle import member_artifacts
from probe_counts import verify_counts
from real_evidence import returned
from e09_sequence_timing import verify as verify_timing

SOURCE=10000
LIMIT=50_000_000
COIN=0x434f0001
def uid(batch,slot):return b'E7G4'+struct.pack('<II',batch,slot)+bytes(20)


def initial():
    records=[(9001,0x434f0002,uid(2**32-1,0)+struct.pack('<Q',1000)),
        (9002,0x434f0003,uid(2**32-1,1)+bytes([9,0,0,0,0])),
        (9003,0x434f0008,uid(2**32-1,2)+uid(2**32-1,0)+uid(2**32-1,1)+bytes(66)),
        (SOURCE,COIN,uid(0,0)+struct.pack('<Q',1000))]
    return dict(objects=[dict(id=i,value=dict(owner='account:42',version=0,type=t,bytes=list(b))) for i,t,b in records],
        bindings=[],gas=[dict(id=90-i,owner=42+i,version=0,balance=1_000_000_000_000) for i in range(2)])


def transaction(step,prior,number,n,bpa_hash):
    index=step['caller']-42
    version=step['version'] if isinstance(step['version'],int) else prior['objects'][-1]['value']['version']
    dependency=member_artifacts(bpa_hash,['g4_coin_a','g4_coin_b'])['g4_coin_b']
    args=b'g4_coin_a\0run\0'+struct.pack('<III',step['operation'],n,0)
    return (b'TXPL'+struct.pack('>HQQQBQIQBQI',8,number,step['caller'],LIMIT,1,90-index,1,
        prior['gas'][index]['version'],1,100,1)+struct.pack('>QI',dependency,len(args))+args+
        struct.pack('>IQQB',1,SOURCE,version,2))


def wiring(row,operation,n,number):
    # Same G4 allocation rule: two fresh objects per split/use/merge round;
    # their UIDs use this transaction's public identity, never a returned UID.
    traces=[json.loads(s.split(';',1)[1]) for s in row['receipt']['trace'] if s.startswith('txplane-workload-observation-v1;')]
    check(len(traces)==1,'missing Coin route observation')
    observation=traces[0];work=observation['host_work']
    check(work['error'] is None,'Coin route capture failed')
    counts={x['id']:x['returned_calls'] for x in work['coin_kcalls']}
    fresh=2*n-int(operation==32);joins=2*n-2 if operation in (31,32) else 2*n
    check(counts.get(0x434f0104,0)==fresh and counts.get(0x434f0105,0)==joins,'wrong split/use/merge stage')
    check(work['coin_kcall_incomplete']==(operation in (32,33)),'wrong rejected Coin service boundary')
    check(sum(x['calls'] for x in work['hcall_handlers'] if x['id']==0x85000001)==0,
          'application used Host Coin implementation')
    module=observation['function_invocations']
    check(module and module['error'] is None and module['calls']==[],'application used independent Coin module')
    ids={uid(0,0):1}
    ids.update({b'TxPlane/TXUID/v1'+struct.pack('<QQ',number,i):i+1 for i in range(1,fresh+1)})
    seen=set()
    for item in work['coin_bind_views']:
        request=bytes.fromhex(item['request_hex']);view=bytes.fromhex(item['view_hex'])
        check(len(request)==36 and request[32:]==struct.pack('<I',COIN) and request[:32] in ids,
              'unrecognized Coin UID/type')
        check(len(view)==24,'malformed Coin view')
        kind,grant,object_id,address,length,rights=struct.unpack('<6I',view)
        check(kind==2 and grant!=2**32-1 and object_id==ids[request[:32]] and address>0 and length==40 and rights==1,
              'wrong Coin object identity or read capability')
        seen.add(request[:32])
    check(seen==set(ids),'fresh child/grandchild was not read back')
    return dict(fresh_objects=fresh,split_calls=fresh,merge_calls=joins,authenticated_uids=len(seen),placement='builtin')


def verify_data(raw,spec,prices,manifest):
    exact(raw['case_id'],'E09-COIN-SPLIT-MERGE','application identity')
    exact([s['rounds'] for s in raw['scales']],[1,8],'Coin scale inventory')
    projections={};performance=[];stages=[]
    for scale in raw['scales']:
        n=scale['rounds'];exact([v['probe'] for v in scale['variants']],spec['probe_modes'],'probe population')
        pairs=[]
        for variant in scale['variants']:
            trace=variant['probe']=='trace';exact(variant['observer_attached'],trace,'observer attachment')
            exact(variant['controller_attached'],trace,'controller attachment')
            d=variant['deployment'];exact(d['receipt']['status'],'Committed','deployment')
            exact(d['suite'],7,'Suite');exact(d['memory_backend'],'SoftwareMmu','application backend')
            exact(d['backend_fallback'],False,'backend fallback')
            for key,file in [('kernel_sha256','kernel.elf'),('bpa_sha256','smoke.bpa')]:exact(d[key],manifest['artifacts'][file],'artifact')
            identities=member_artifacts(d['bpa_sha256'],['g4_coin_a','g4_coin_b'])
            exact(d['dependencies'],sorted(identities.values()),'actual cross-contract closure')
            prior=initial();exact(variant['initial'],prior,'Coin genesis')
            rows=variant['transactions'];exact(len(rows),len(spec['steps']),'continuous sequence length')
            projected=[]
            for ordinal,(row,step) in enumerate(zip(rows,spec['steps']),2):
                exact(row['name'],step['name'],'step order');exact(row['before'],prior,'continuous ledger')
                exact(bytes(row['transaction_bytes']),transaction(step,prior,ordinal,n,d['bpa_sha256']),'frozen transaction inputs')
                rc=row['receipt'];exact(rc['transaction'],ordinal,'transaction identity');op=step['operation'];expect=step['expect']
                early=expect in ('unauthorized','stale');good=expect=='commit';expected=deepcopy(prior)
                exact(rc['created'],[],'temporary Coin leaked');exact(rc['deleted'],[],'persistent Coin destroyed');exact(rc['events'],[],'unexpected event')
                exact(rc['changed'],[SOURCE] if good else [],'Coin effect inventory')
                status='Committed' if good else 'Rejected(InvalidTransaction)' if expect=='unauthorized' else 'Rejected(ObjectVersionMismatch)' if expect=='stale' else 'Rejected(InvalidEffect)'
                exact(rc['status'],status,'Coin terminal')
                output=returned(dict(receipt=rc))
                if good:
                    exact(output,list(struct.pack('<I',n)),'returned result not consumed');exact(rc['failure'],None,'unexpected failure')
                    expected['objects'][-1]['value']['version']+=1
                elif not early:
                    child=op in (31,32);panic=op in (31,34)
                    message=b'R05 abort with live child' if op==31 else b'R05 abort after merge' if op==34 else b''
                    exact(rc['failure'],dict(kind=1 if panic else 3,code=0x52550001 if panic else 0x434f1002,
                        contract=1 if child else 0,frame=n if child else 0,message=list(message)),'Coin rejection cause')
                index=step['caller']-42;used=rc['gas']
                if early:
                    exact(used,0,'early rejection charged Gas');exact(rc['fee'],None,'early rejection settled fee')
                else:
                    check(type(used) is int and 0<used<=LIMIT,'Coin Gas budget')
                    exact(rc['fee'],dict(object=90-index,gas=used,amount=used),'Coin unit fee')
                    expected['gas'][index]['version']+=1;expected['gas'][index]['balance']-=used
                    exact(rc['cross_domain_calls'],n,'cross-contract call count')
                exact(row['after'],expected,'identity/amount/ownership/conservation/rollback/fee')
                if variant['probe']=='count-only':verify_counts(row['probe_counts'],ordinal,executed=not early)
                else:exact(row['probe_counts'],None,'unexpected counter recorder')
                obs=row['observation']
                if not trace:exact(obs,None,'unobserved path attached diagnostics')
                elif early:exact(obs['termination'],[],'early failure entered VM')
                else:
                    exact(len(obs['termination']),1,'terminal evidence');exact(len(obs['meters']),1,'meter evidence')
                    terminal=obs['termination'][0];exact(terminal['class'],'Completed' if good else 'UserError','Coin VM terminal')
                    execution=dict(meter=obs['meters'][0],terminal=dict(class_=terminal['class']),
                        receipt=dict(gas_consumed=used,fee=dict(gas_object=90,gas_used=used,amount=used),events=rc['events'],failure=rc['failure']),
                        vm_events=[dict(e,call_id=e['call'],reset_counts=e['reset'],old_views=e['ids'],revoked=e['bits'],output_before=e['before'],output_after=e['output']) for e in obs['vm']],
                        host_events=obs['host'],effect_stages=obs['effects'],gas_limit=LIMIT,
                        before=dict(gas=prior['gas'][index]),after=dict(gas=expected['gas'][index]))
                    execution['terminal']=dict(zip(('class','gas_left'),(terminal['class'],terminal['gas_left'])))
                    meter(execution,prices,declared_result_bytes=4 if good else 0);reset(execution,prices)
                    stages.append(dict(rounds=n,transaction=ordinal,**wiring(row,op,n,ordinal)))
                projected.append(dict(canonical(row),returned=output));prior=expected
            exact(variant['final'],prior,'final Coin ledger');pairs.append(projected)
        for other in pairs[1:]:exact(other,pairs[0],'Coin probe semantics differ')
        timed=verify_timing(scale,spec)
        for row in scale['timed_sequence']['transactions']:
            exact(returned(dict(receipt=row['receipt'])),list(struct.pack('<I',n)),'timed USER return differs')
        performance.append(dict(rounds=n,**timed));projections[n]=pairs[0]
    return dict(semantic_sha256=hashlib.sha256(json.dumps(projections,sort_keys=True).encode()).hexdigest(),
        performance_rows=performance,continuation_stages=stages,core_gate_pass=True,
        scope='builtin Coin; one continuous source Coin; 1/8 rounds; temporary children fully consumed')
