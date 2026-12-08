"""Detached R05 routing/current-object evidence; never a timing estimator."""
import json
import struct

from e07_g3_attribution import summarize_stages, STAGE_NAMES
from real_evidence import require

KCALL = 0x705
HCALL = 0x85000705


def coin_split_capacity(raw,route,capacity):
    # One source Coin plus registry 9003 are imported before the first split.
    completed=capacity-2
    require(raw['operation']==2 and raw['count']>completed and len(raw['transactions'])==1,
        'not the registered split capacity endpoint')
    row=raw['transactions'][0]
    records=[json.loads(t.split(';',1)[1]) for t in row['receipt']['trace']
        if t.startswith('txplane-workload-observation-v1;')]
    require(len(records)==1,'missing split capacity observation')
    work=records[0]['host_work'];module=records[0]['function_invocations']
    require(work['error'] is None and module['error'] is None,'incomplete split capacity capture')
    require({r['id']:r['returned_calls'] for r in work['coin_kcalls']}=={0x434f0104:completed}
        and work['coin_kcall_incomplete'] is True,'split did not reach the public object identity boundary')
    native=sum(r['calls'] for r in work['hcall_handlers'] if r['id']==0x85000001)
    require(native==(completed+1 if route=='B' else 0)
        and len(module['calls'])==(completed+1 if route=='C' else 0),'split capacity used the wrong provider')
    return dict(status='PASS',initial_objects=2,completed_splits=completed,
        rejected_split=completed+1,object_capacity=capacity,module_calls=len(module['calls']),host_calls=native)


def coin_cross(raw,route):
    """Bind witnesses prove fresh UID/object identity and actual service route.

    Expected identities derive from the input transaction and allocation rule,
    never from the executor's output. The existing oracle separately checks
    final ownership, conservation, rollback and recovery.
    """
    n=raw['count'];reports=[]
    for row in raw['transactions']:
        op=(31 if row['batch']==0 else 30) if raw['operation']==35 else raw['operation']
        records=[json.loads(t.split(';',1)[1]) for t in row['receipt']['trace']
            if t.startswith('txplane-workload-observation-v1;')]
        require(len(records)==1,'missing cross-domain Coin workload evidence')
        observation=records[0];work=observation['host_work']
        require(work['error'] is None,'Coin capture failed')
        counts={r['id']:r['returned_calls'] for r in work['coin_kcalls']}
        fresh=2*n-int(op==32)
        joins=2*n-2 if op in (31,32) else 2*n
        require(counts.get(0x434f0104,0)==fresh and counts.get(0x434f0105,0)==joins,
            'Coin did not reach the intended split/use/merge stage')
        # Read-only delegation reaches B's split and fails its write authority;
        # consumed UID reaches A's final Bind. Neither KCALL returns to USER.
        incomplete=op in (32,33)
        require(work['coin_kcall_incomplete']==incomplete,'wrong incomplete Coin service')
        calls=sum(counts.values())+int(incomplete)
        native=sum(r['calls'] for r in work['hcall_handlers'] if r['id']==0x85000001)
        module=observation['function_invocations']
        require(module and module['error'] is None,'Coin module capture failed')
        require(native==(calls if route=='B' else 0) and len(module['calls'])==(calls if route=='C' else 0),
            'wrong actual Coin placement')
        # Canonical imports sort registry 9003 before the business Coin
        # 10000+128*batch. ObjectID 0 belongs to that frozen system import.
        uids={b'E7G4'+row['batch'].to_bytes(4,'little')+bytes(24):1}
        uids.update({b'TxPlane/TXUID/v1'+(row['batch']+2).to_bytes(8,'little')+i.to_bytes(8,'little'):i+1
            for i in range(1,fresh+1)})
        observed=set()
        for bound in work['coin_bind_views']:
            req=bytes.fromhex(bound['request_hex']);view=bytes.fromhex(bound['view_hex'])
            require(len(req)==36 and req[32:]==(0x434f0001).to_bytes(4,'little') and req[:32] in uids,
                'unexpected authenticated Coin UID/type')
            require(len(view)==24,'invalid Coin VIEW')
            kind,grant,object_id,address,length,rights=struct.unpack('<6I',view)
            require(kind==2 and grant!=0xffffffff and object_id==uids[req[:32]]
                and address>0 and length==40 and rights==1,'Coin UID/object identity or readonly VIEW differs')
            observed.add(req[:32])
        require(observed==set(uids),'missing fresh child/grandchild Bind evidence')
        reports.append(dict(batch=row['batch'],fresh_objects=fresh,split_calls=fresh,merge_calls=joins,
            authenticated_uids=len(observed),module_calls=len(module['calls']),host_calls=native))
    return dict(status='PASS',transactions=reports,formal_timing_eligible=False)


def function(execution, control, route, service_ns, capacity=False):
    s, rounds, n, nonce, mode, initial, *expected = struct.unpack('<70I', control)
    # Other negatives have different admission cutoffs. Their precise error
    # and rollback are checked by the business oracle, not guessed here.
    if mode not in (0, 6):
        return dict(status='not_applicable', reason='negative admission cutoff; see semantic oracle')
    completed = 50 if capacity else n
    obs = execution['observations']; meters = obs['meters']
    traps = [t for m in meters for t in m['traps']]
    entries = [t for t in traps if t['gpr'][17] == KCALL]
    require(len(entries) == completed, 'missing real FUNCTION KCALL entries')
    require(all(t['gpr'][11:14] == [48, 0, 0] for t in entries), 'large body in FUNCTION value buffer')
    require(sum(t['gpr'][17] == 1 for t in traps) == completed + int(capacity),
            'wrong actual cross-domain CALL count')
    edges = [e for e in obs['vm'] if e['kind'] == 'UserToKernel' and e['call'] == KCALL]
    require(len(edges) == completed, 'missing FUNCTION object-plane boundary')
    for index, edge in enumerate(edges):
        actual = [w['word'] for w in edge['object_words'] if w['object'] == 0x04000005]
        require(actual == [initial if index == 0 else expected[index-1]],
                'FUNCTION did not see the current transaction result')
    records = [json.loads(t.split(';', 1)[1]) for t in execution['receipt']['trace']
               if t.startswith('txplane-workload-observation-v1;')]
    require(len(records) == 1, 'missing unique FUNCTION observation')
    record = records[0]['function_invocations']
    require(record and record['schema'] == 'txplane.function-invocations.v1'
            and record['error'] is None, 'FUNCTION capture failed')
    calls = record['calls']
    require(len(calls) == (completed if route == 'C' else 0), 'wrong independent FUNCTION route/count')
    for index, call in enumerate(calls):
        req = bytes.fromhex(call['request_hex'])
        require(call['module_id'] == 0x53464e31 and call['kcall_id'] == KCALL
                and len(req) == 48 and call['entry_pc'] > 0, 'wrong invoked module or input extent')
        words = struct.unpack('<12I', req)
        deny = mode == 6 and index + 1 == n
        require(words[:7] == (1, s, rounds, index, (nonce+index) & 0xffffffff,
                              initial if index == 0 else expected[index-1], int(deny)),
                'actual module input does not follow the independently derived chain')
        require(len(set(words[7:])) == 5, 'actual module object aliases')
        require((call['status'], call['value']) == ((1, 91) if deny else (0, 0)),
                'module did not return the expected semantic result')
    hcalls = [h for m in meters for h in m['hcalls'] if h[0] == HCALL]
    host = [h for m in meters for h in m['g3_host_phases'] if h[0] == HCALL]
    count = completed if route == 'B' else 0
    require(hcalls == [[HCALL, s+156, 0, True]] * count and len(host) == count,
            'Host did not execute the complete frozen packet')
    require(all(h[1] == s+156 and len(h[2]) == 4 and
                all(type(t) is int and t >= 0 for t in h[2]) for h in host), 'invalid Host phase evidence')
    partition = summarize_stages(meters, service_ns)
    # R05 reuses the marker clock and closure checks, but names its own stages.
    # G3's stage 9 is a static snapshot; R05's stage 9 is controlled writeback.
    names = {5:'scan_compute', 7:'borrow_or_marshal', 8:'host_roundtrip', 9:'controlled_writeback'}
    attribution = dict(status=partition['status'], service_ns=service_ns,
        exclusive_ns={name:partition.get('exclusive_ns', {}).get(STAGE_NAMES[k]) for k,name in names.items()},
        unattributed_ns=partition.get('unattributed_ns'),
        host_handler_slices_ns={name:sum(h[2][i] for h in host) if host else None
            for i,name in enumerate(('input_copy_decode','gas_charge','native_rule','result_registers'))},
        host_slices_overlap_roundtrip=True, formal_timing_eligible=False)
    require(partition['status'] == 'complete-observed-partition', 'unclosed diagnostic scopes')
    for k in (7, 9, 8 if route == 'B' else 5):
        require(partition['entries'].get(STAGE_NAMES[k]) == completed, 'incomplete FUNCTION lifecycle stages')
    return dict(status='PASS', actual_function_kcalls=completed, actual_module_calls=len(calls),
        actual_host_calls=count, observed_host_packet_bytes=sum(h[1] for h in host),
        buffer_capacity_bytes=1048576+156 if route == 'B' else None,
        schema_body_copy_bytes=(s+16)*count, semantic_scan_bytes=s*completed,
        derived_fields=['buffer_capacity_bytes','schema_body_copy_bytes','semantic_scan_bytes'],
        cpu_memory_traffic_bytes=None, attribution=attribution)
