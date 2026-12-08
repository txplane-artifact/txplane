"""G3-D independent SyntheticGuard control-transcript outcome oracle.

Sealed producer traces are checked against raw request bytes, never a producer
PASS flag. Trace mode also checks real placement transports and object stores;
trusted context fault tests remain separate.
"""
import json
from pathlib import Path
from e07_g3_matrix import Scenario, synthetic_mix, U32_MAX
from e07_security import sha
from e07_security_oracle import transcript
from real_evidence import require, returned


def decode_root(payload_hex):
    """Decode ordinary A parameters (the driver supplies the object slot)."""
    data = bytes.fromhex(payload_hex)
    require(len(data) >= 64, 'short synthetic root arguments')
    words = [int.from_bytes(data[i:i + 4], 'little') for i in range(0, 64, 4)]
    s, r, seed, n = words[:4]
    Scenario('wire', 'SyntheticGuard', s=s, r=r, n=n, k=1)
    require(len(data) == 64 + s, 'synthetic root argument length differs')
    require(not any(words[4 + n:]), 'noncanonical unused token tail')
    calls = []
    for i in range(n):
        payload = bytes(byte ^ i for byte in data[64:])
        token = synthetic_mix(payload, (seed + i) & U32_MAX, r)
        calls.append(dict(token=token, expected_token=words[4 + i], allow=token == words[4 + i], payload_hex=payload.hex(), seed=(seed+i)&U32_MAX))
    return dict(S=s, R=r, N=n, calls=calls)


def verify_execution(execution, step, current_objects, state_id):
    decoded = decode_root(step['payload_hex'])
    require(step['objects'] == [dict(id=state_id, access='write')], 'wrong synthetic state reference')
    before, after = execution['before']['objects'], execution['after']['objects']
    require(before == current_objects, 'Factory history discontinuity')
    objects = {obj['id']: obj['value'] for obj in before}
    require(state_id in objects, 'missing state object')
    old = objects[state_id]
    require(len(old['bytes']) == 4, 'state must be exactly u32')
    state = int.from_bytes(bytes(old['bytes']), 'little')
    allowed = all(call['allow'] for call in decoded['calls'])
    receipt = execution['receipt']
    require(receipt['transaction'] == step['transaction_id'], 'transaction identity differs')
    require(execution['module'] == step['module'] and execution['entry'] == step['function'], 'target differs')
    require(not any(receipt[key] for key in ('created', 'deleted', 'events')), 'unexpected synthetic effects')
    if allowed:
        require(state + decoded['N'] <= U32_MAX, 'test state overflows')
        require(receipt['status'] == 'Committed', 'valid synthetic transaction rejected')
        require(returned(execution) == list((state + decoded['N']).to_bytes(4, 'little')), 'wrong returned counter')
        require(receipt['changed'] == [state_id], 'wrong synthetic write set')
        expected = dict(old, bytes=list((state + decoded['N']).to_bytes(4, 'little')), version=old['version'] + 1)
        require(after == [dict(obj, value=expected) if obj['id'] == state_id else obj for obj in before],
                'wrong object bytes, version, identity, owner or type')
    else:
        require(receipt['status'].startswith('Rejected(') and receipt['failure']
                and receipt['failure']['code'] == 77, 'not optional SyntheticGuard rejection')
        require(after == before and not receipt['changed'], 'rejected writes were committed')
        require(returned(execution) is None, 'rejected transaction retained return value')
    # Gas is intentionally not equated across placements, but must settle.
    require(receipt['gas'] > 0 and receipt['fee']['amount'] == receipt['gas'], 'missing fee accounting')
    bg, ag = execution['before']['gas'], execution['after']['gas']
    require(bg['balance'] - ag['balance'] == receipt['gas'] and ag['version'] == bg['version'] + 1,
            'fee balance/version mismatch')
    attempted = next((i + 1 for i, c in enumerate(decoded['calls']) if not c['allow']), decoded['N'])
    return dict(status='COMMIT' if allowed else 'DENY-77', N=decoded['N'],
                expected_rule_calls=attempted, expected_consumed_bytes=decoded['S'] * attempted,
                expected_rounds=decoded['R'] * attempted, gas=receipt['gas']), after


def verify_borrowed_call(call, decoded, index):
    """Validate V4 diagnostic span snapshots; never count them as transport."""
    import struct
    borrowed = call['borrowed']
    require(borrowed['invocation_abi'] == 4 and call.get('input_hex') is None, 'V4 invocation mislabeled')
    descriptor = bytes.fromhex(borrowed['descriptor_hex'])
    require(len(descriptor) == 48, 'wrong V4 descriptor size')
    h = struct.unpack('<12I', descriptor)
    require(h[:3] == (4,48,1) and h[6] & 1 and h[8] == 88 and h[11] == 0, 'wrong V4 CALL descriptor')
    ranges = borrowed['ranges']
    require(len({r['kind'] for r in ranges}) == len(ranges), 'duplicate V4 span kind')
    by_kind = {r['kind']: r for r in ranges}
    def span(kind, address, length):
        require(kind in by_kind, 'missing V4 span '+kind)
        row = by_kind[kind]; data = bytes.fromhex(row['bytes_hex'])
        require(row['address'] == address and len(data) == length and 0 < address <= U32_MAX-length, 'wrong V4 span geometry '+kind)
        return data
    facts = struct.unpack('<22I', span('facts_descriptor', h[7], h[8]))
    raw = span('arguments_raw', facts[8], facts[9])
    require(facts[9] == 48+decoded['S'] and facts[11:14] == (1,8,1), 'wrong V4 argument geometry')
    require(span('argument_masks',facts[10],8) == struct.pack('<2I',0,24), 'wrong V4 object normalization mask')
    expected = decoded['calls'][index]
    suffix = struct.pack('<6I',1,decoded['S'],decoded['R'],expected['seed'],expected['expected_token'],index)+bytes.fromhex(expected['payload_hex'])
    require(raw[24:] == suffix, 'V4 borrowed arguments differ from real call')


def verify_trace(execution, placement, decoded, state_id=101):
    """Validate trace-only actual transport and nonempty tentative writes.

    Counting transport bytes does not measure time or instructions in the rule.
    Builtin absence of external dispatch is an isolation check, not a direct
    builtin invocation counter; its decision is independently checked above.
    """
    require(placement in ('kernel-builtin', 'kernel-module', 'host-reference', 'contract-static'),
            'unknown synthetic placement')
    attempted = next((i + 1 for i, call in enumerate(decoded['calls']) if not call['allow']), decoded['N'])
    allowed = all(call['allow'] for call in decoded['calls'])
    prefix = 'txplane-workload-observation-v1;'
    records = [json.loads(line[len(prefix):]) for line in execution['receipt']['trace'] if line.startswith(prefix)]
    require(len(records) == 1, 'missing/duplicate workload observation')
    invocation_record = records[0]['security_invocations']
    require(invocation_record.get('error') is None, 'SECURITY invocation capture failed')
    schema = invocation_record.get('schema')
    require(schema in ('txplane.security-invocations.v1','txplane.security-invocations.v2'), 'unknown SECURITY observation schema')
    modules = invocation_record['calls']
    if schema == 'txplane.security-invocations.v1':
        require(all(call.get('borrowed') is None and isinstance(call.get('input_hex'), str) for call in modules), 'V1 observation contains V4 borrowed data')
    else:
        require(all('borrowed' in call and ((call['borrowed'] is None and isinstance(call.get('input_hex'), str)) or (isinstance(call['borrowed'], dict) and call.get('input_hex') is None)) for call in modules), 'invalid V2 observation shape')
    require(len(modules) == (attempted if placement == 'kernel-module' else 0), 'wrong module invocation count')
    require(all(call['module_id'] == 94 for call in modules), 'wrong SECURITY module')
    for index, call in enumerate(modules):
        if call.get('borrowed') is not None:
            verify_borrowed_call(call, decoded, index)
    observed = execution['observations']
    vm = observed['vm']
    host_events = [event for event in vm if event['kind'] == 'EcallEnter' and event.get('call') == 0x85000703]
    static_events = [event for event in vm if event['kind'] == 'EcallEnter' and event.get('call') == 0x709]
    host_count = attempted if placement == 'host-reference' else 0
    static_count = attempted if placement == 'contract-static' else 0
    require(len(host_events) == host_count and len(static_events) == static_count, 'wrong real placement transport')
    services = [h for meter in observed['meters'] for h in meter['hcalls'] if h[0] == 0x85000703]
    require(len(services) == host_count, 'missing Host transport meter')
    require(all(h[1] == 24 + decoded['S'] and h[2] == 0 and h[3] for h in services),
            'Host transported wrong bytes or failed metering')
    imports = observed['input']['objects']
    require(len(imports) == 1 and imports[0]['id'] == state_id, 'wrong imported synthetic state')
    pages = [page for event in vm for page in (event.get('pages') or [])]
    handles = {page['object'] for page in pages}
    require(len(handles) == 1, 'missing unique object mapping')
    stores = [event for event in vm if event['kind'] == 'ObjectStore'
              and set(event['ids']) == handles
              and any(event['view'] == page['view'] and event['owner'] == page['slot']
                      and event['access_address'] // 4096 == page['va'] for page in pages)]
    old = next(obj['value'] for obj in execution['before']['objects'] if obj['id'] == state_id)
    start = int.from_bytes(bytes(old['bytes']), 'little')
    writes = attempted if allowed else attempted - 1
    cursor = -1
    for delta in range(1, writes + 1):
        matching = [event for event in stores if event['sequence'] > cursor
                    and event['output'] == list((start + delta).to_bytes(4, 'little'))]
        require(matching, 'missing real state increment before completion/rejection')
        cursor = min(event['sequence'] for event in matching)
    require(not any(event['output'] == list((start + writes + 1).to_bytes(4, 'little')) for event in stores),
            'business wrote after denied call / extra invocation')
    if not allowed and writes:
        # Host/static observers share the VM event sequence with ObjectStore.
        # Module calls lack a comparable sequence field; do not invent one.
        boundaries = host_events if placement == 'host-reference' else static_events if placement == 'contract-static' else []
        if boundaries:
            require(cursor < boundaries[-1]['sequence'], 'writes did not precede the rejecting rule boundary')
    return dict(module_calls=len(modules), host_calls=len(host_events), static_queries=len(static_events),
                host_context_bytes=sum(h[1] for h in services), observed_state_increments=writes,
                nonempty_writes_before_rejection=not allowed and writes > 0,
                builtin_direct_counter_available=False)


def verify(directory):
    directory = Path(directory)
    rows, request = transcript(directory / 'raw.jsonl', directory / 'request.json')
    for key in ('kernel', 'symbols', 'guest_bpa'):
        artifact = request['artifacts'][key]
        require(sha(artifact['path']) == artifact['sha256'], 'changed ' + key)
    for module in request['artifacts'].get('security_modules', []):
        artifact = module['input']
        require(sha(artifact['path']) == artifact['sha256'], 'changed security module')
    results = []
    for row, spec in zip(rows[1:-1], request['vectors']):
        steps = spec['recipe']['steps']
        require(row['completed'] and len(row['executions']) == len(steps), 'incomplete vector')
        params = spec['recipe']['parameters']
        state_id = params.get('state_object_id', 101)
        state = None
        executions = []
        for raw, step in zip(row['executions'], steps):
            decoded = decode_root(step['payload_hex'])
            require(all(decoded[k] == params[k] for k in ('S', 'R', 'N')), 'declared matrix point differs')
            execution = raw['execution']
            if state is None:
                state = execution['before']['objects']
                actual = next(obj['value'] for obj in state if obj['id'] == state_id)
                require(actual['bytes'] == list((10).to_bytes(4, 'little')), 'initial counter differs')
            result, state = verify_execution(execution, step, state, state_id)
            if spec['probe'] == 'trace':
                placement = request['run_id'].removeprefix('synthetic-')
                result['trace_counts'] = verify_trace(execution, placement, decoded, state_id)
            result['role'] = step['role']
            executions.append(result)
        results.append(dict(case=row['vector_id'], executions=executions))
    return dict(status='PASS', scope='sealed request/receipt, state/effects/history and fee; not timing or context-fault coverage',
                raw_sha256=sha(directory / 'raw.jsonl'), cases=results)


if __name__ == '__main__':
    import sys
    print(json.dumps(verify(sys.argv[1]), indent=2))
