"""Independent mixed-v2 trace gates; diagnostic counts are not off timings."""
import argparse
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import struct

from e05_comp import write
from e07_g3_attribution import summarize_stages, summarize_counters
from e07_g3_call_trace import invocations, decision
from e07_g3_mixed import verify, compute, MASK
from e07_security import sha
from e07_security_oracle import transcript
from real_evidence import require

HOST_ID = 0x85000704
QUERY_ID = 0x70A
PHASES = ('input_copy_decode', 'gas_charge', 'native_rule', 'result_registers')
MODES = ('USER', 'KERNEL', 'SECURITY')


def packet_size(s):
    # Version/rule/identity, args, ancestry, grants, five object identities and
    # canonical vector prefixes. S excludes the fixed four-byte counter.
    prefix = max(1, ((s // 4).bit_length() + 6) // 7)
    return s + 309 + 4 * prefix


def reprice(execution, request, s, r, attempted, placement):
    """Recompute current public fees plus the versioned mixed Host service.

    The shared public meter does not know experimental HCALL 0x85000704.
    Remove only that independently priced service from a private model copy;
    raw bytes and observed instruction counts are never modified on disk.
    The successful STAGE declaration is the one 4-byte RW counter, independent
    of the observed bitmap/changed set. The four data objects remain read-only.
    """
    from real_evidence import meter_cost
    require(request['vectors'][0]['family'] in ('e07-g3-mixed-v3', 'e07-g3-mixed-v4', 'e07-g3-mixed-v5'),
            'R04 prices require Kernel canonical transport')
    receipt, observations = execution['receipt'], execution['observations']
    require(len(observations['meters']) == len(observations['termination']) == 1,
            'missing unique fee meter/termination')
    host = [event for event in observations['vm']
            if event['kind'] == 'HcallCharge' and event['call'] == HOST_ID]
    expected_calls = attempted if placement == 'host-reference' else 0
    cost = 1 + packet_size(s) + 8 * r
    # The dedicated mixed service calls TestSupportContext.hcall_charge but
    # bypasses the generic dispatcher that emits a VM HcallCharge event. Its
    # meter row is authoritative. If generic events are present, also verify
    # them; never fabricate a per-call precharge gas value when unobserved.
    metered = [row for row in observations['meters'][0]['hcalls'] if row[0] == HOST_ID]
    require(metered == [[HOST_ID, packet_size(s), 0, True]] * expected_calls,
            'wrong mixed Host charge/workload')
    require((not host or len(host) == expected_calls) and all(
        (event['a0'], event['a1'], event['status']) == (packet_size(s), 0, 1)
        and event['gas_left'] >= cost for event in host), 'wrong mixed Host charge/workload')
    host_cost = cost * expected_calls
    model = deepcopy(execution)
    model['observations']['vm'] = [event for event in model['observations']['vm']
        if not (event['kind'] == 'HcallCharge' and event['call'] == HOST_ID)]
    model['observations']['meters'][0]['hcalls'] = [row for row in
        model['observations']['meters'][0]['hcalls'] if row[0] != HOST_ID]
    model['observations']['termination'][0]['gas_left'] += host_cost
    # Compact transcripts seal full body hashes. Expand only the prestate for
    # the existing public fee oracle after the mixed state oracle has checked it.
    genesis = {obj['id']: bytes.fromhex(obj['data_hex']) for obj in request['genesis']['objects']}
    for obj in model['before']['objects']:
        data = bytes.fromhex(obj['value']['prefix_hex']) if obj['id'] == 105 else genesis[obj['id']]
        require(len(data) == obj['value']['byte_len'], 'wrong compact pricing prestate')
        obj['value']['bytes'] = list(data)
    declarations = [dict(id=4, operation='Update', length=4, ownership=False)]
    priced = meter_cost(model, stage_objects=declarations)
    expected = priced['priced_gas'] + host_cost
    spent = execution['limit'] - observations['termination'][0]['gas_left']
    require(expected == spent == receipt['gas'], 'mixed independent fee mismatch')
    require(receipt['fee'] == dict(object=90, gas=expected, amount=expected),
            'mixed independent settlement mismatch')
    return dict(status='PASS', instruction_gas=priced['instruction_cost'],
                public_and_instruction_gas=priced['priced_gas'], mixed_host_gas=host_cost,
                mixed_host_price_per_call=cost if expected_calls else None,
                mixed_host_charge_evidence='meter.hcalls + complete independent gas reconciliation',
                mixed_host_precharge_gas_observed=bool(host) if expected_calls else None,
                priced_gas=expected, actual_gas=spent,
                model='public-meter-v1 + mixed-host(1+canonical-bytes(S)+8*R); counter-only STAGE')


def attribution_fields(partition, placement):
    """Keep unobserved work null and do not add nested Host timing slices."""
    stages = partition['exclusive_ns']
    def total(names):
        values = [stages.get(name) for name in names]
        return sum(values) if all(value is not None for value in values) else None
    material = {'kernel-builtin': ('dispatch',), 'kernel-module': ('dispatch', 'sdk_access_decode'),
                'host-reference': ('host_request',), 'contract-static': ('static_snapshot', 'static_query_copy')}
    return dict(fact_preparation_ns=stages.get('optional_facts'),
                material_preparation_ns=total(material[placement]),
                transport_decode_ns=stages.get('host_roundtrip_excluding_handler') if placement == 'host-reference' else None,
                scan_compute_ns=stages.get('rule') if placement != 'host-reference' else None,
                return_ns=stages.get('result'), unexplained_ns=partition['unattributed_ns'],
                additive=False, timing_source='same-run exclusive marker stages; overlapping detailed Host slices separate')


def module_facts(call, execution, root_words, index, old_counter, *, registered=True):
    edge_index=2*index+1 if registered else index
    h = struct.unpack('<12I', bytes.fromhex(call['borrowed']['descriptor_hex']))
    require(h[:3] == (4, 48, 1) and h[4] == edge_index + 1 and h[5] == MASK
            and h[6] == 1031 and h[8] == 104 and h[11] == 0,
            'wrong borrowed CALL extension/header')
    ranges = call['borrowed']['ranges']
    by_kind = {r['kind']: r for r in ranges}
    require(len(by_kind) == len(ranges), 'duplicate captured range')

    def span(kind, address, length):
        row = by_kind[kind]
        data = bytes.fromhex(row['bytes_hex'])
        require(row['address'] == address and len(data) == length, 'borrowed span mismatch')
        return data

    f = struct.unpack('<26I', span('facts_descriptor', h[7], h[8]))

    def table(kind, offset, count, stride, version):
        address, actual_count, actual_stride, actual_version = f[offset:offset + 4]
        require((actual_count, actual_stride, actual_version) == (count, stride, version),
                'wrong table geometry')
        return list(struct.iter_unpack('<' + 'I' * (stride // 4),
                                      span(kind, address, count * stride)))

    contracts = {c['name']: c for c in execution['observations']['input']['contracts']}
    a, b = contracts['e07_a'], contracts['e07_b1']
    require(f[:5] == (a['domain'], b['domain'], a['id'], b['id'], 0),
            'wrong authoritative caller/callee')
    require(table('ancestors', 14, 1, 16, 1) == [(0, a['domain'], a['id'], 0)],
            'wrong parent chain')
    masks = table('argument_masks', 10, 5, 8, 1)
    require(masks == [(i * 24, 24) for i in range(5)], 'wrong argument redaction')
    arguments = span('arguments_raw', f[8], f[9])
    require(len(arguments) == 148, 'S leaked into CALL packet size')
    s, r, n, nonce = root_words[:4]
    require(struct.unpack('<7I', arguments[120:]) ==
            (3 if registered else 2, s, r, (nonce + index) & MASK, root_words[4 + index],
             index, old_counter + 2 * index + 1), 'stale or wrong CALL material')
    grants = table('proposed_grants', 18, 5, 36, 2)
    objects = table('object_bodies', 22, 5, 16, 1)
    require(set(by_kind) == {'facts_descriptor', 'object_bodies', 'argument_masks',
                            'ancestors', 'proposed_grants', 'arguments_raw'},
            'unexpected captured body projection')
    events = execution['observations']['vm']
    edges = [event for event in events if event['kind'] == 'UserToKernel' and event['call'] == 1]
    require(edge_index < len(edges), 'missing borrowed CALL boundary')
    edge = edges[edge_index]
    require(edge['transaction'] == execution['receipt']['transaction']
            and type(edge['view']) is int and type(edge['generation']) is int,
            'borrowed CALL has no authoritative view/generation')
    # MemoryPublished contains the complete object-page projection. A lazy
    # materialization has owner=None on the event, while each page still names
    # its owner/view/generation. Use the last snapshot before this CALL, never
    # a stale union or pages first published after the optional-rule decision.
    snapshots = [event for event in events if event['kind'] == 'MemoryPublished'
                 and event['transaction'] == edge['transaction']
                 and event['sequence'] < edge['sequence']]
    require(snapshots, 'missing pre-CALL object-plane publication')
    snapshot = max(snapshots, key=lambda event: event['sequence'])
    pages = [page for page in snapshot['pages'] if page['view'] == edge['view']
             and page['generation'] == edge['generation'] and page['slot'] == 0]
    mappings = {page['va']: page for page in pages}
    require(len(mappings) == len(pages), 'ambiguous pre-CALL object-plane mapping')
    imported = execution['observations']['input']['arguments']
    inputs = execution['observations']['input']['objects']
    require(len(imported) == len(inputs) == 5 and
            [item['object'] for item in imported] == list(range(5)),
            'wrong mixed root object import order')
    for i, (obj, grant) in enumerate(zip(objects, grants)):
        oid, ty, address, length = obj
        counter_type, data_type = (0x80000000, 0x80000001) if registered else (61449, 61450)
        require(oid == imported[i]['object'] and ty == (counter_type if i == 4 else data_type)
                and length == (4 if i == 4 else s // 4)
                and inputs[oid]['type'] == ty and inputs[oid]['length'] == length,
                'wrong object/body identity')
        require(grant[0] == 3 and grant[1] != MASK and grant[2] != MASK
                and grant[3:] == (oid, 3 if i == 4 else 1, 1,
                                 2 if i == 4 else 1, 2 if i == 4 else 1, ty),
                'candidate grants do not describe the same objects')
        # execution_core::build_object_imports assigns HOST_OBJECT_BASE+index;
        # the input object list independently binds that index to ledger identity.
        handle = 0x04000001 + oid
        object_pages = [page['va'] for page in pages if page['object'] == handle]
        require(object_pages and address == min(object_pages) * 4096
                and 0 < address <= MASK - length + 1 and address % 4 == 0 and
                all(page in mappings and mappings[page]['object'] == handle
                    and mappings[page]['perm'] == (11 if i == 4 and not registered else 9)
                    for page in range(address // 4096,
                    (address + length - 1) // 4096 + 1)),
                'borrowed body does not point into observed object-plane mappings')
    return dict(fact_bytes=104, object_table_bytes=80, body_bytes=s + 4,
                body_addresses=[o[2] for o in objects])


def counter_writes(execution, attempted, rejected, old):
    """Match each successful B call to its physical store and return on the same view."""
    observations = execution['observations']
    vm = observations['vm']
    edges = [e for e in vm if e['kind'] == 'UserToKernel' and e['call'] == 1]
    stores = [e for e in vm if e['kind'] == 'ObjectStore' and e['mode'] == 'User']
    require(len(edges) == 2 * attempted and len(stores) == len(edges) - int(rejected),
            'wrong number of actual CALLs or defining-domain stores')
    root, writer = (next(c for c in observations['input']['contracts'] if c['name'] == name)
                    for name in ('e07_a', 'e07_b1'))
    address = stores[0]['access_address']
    handle = 0x04000001 + observations['input']['arguments'][4]['object']
    publications = [e for e in vm if e['kind'] == 'MemoryPublished']
    def mapping(event, slot, perm):
        prior = max((e for e in publications if e['sequence'] < event['sequence']),
                    key=lambda e: e['sequence'])
        match = [p for p in prior['pages'] if p['view'] == event['view'] and
                 p['generation'] == event['generation'] and p['va'] * 4096 == address]
        require(len(match) == 1 and (match[0]['object'], match[0]['slot'], match[0]['perm'])
                == (handle, slot, perm), 'counter mapping or defining-domain write permission differs')
        return match[0]['backing']
    for index, edge in enumerate(edges):
        require(edge['request_selector'] == (1 if index % 2 == 0 else 0) and
                edge['view'] == edges[0]['view'] and edge['generation'] == edges[0]['generation'],
                'wrong preupdate/guarded CALL order or caller view')
        backing = mapping(edge, root['domain'], 9)
        if index == len(stores):
            break  # The last guarded call rejected before its write.
        store = stores[index]
        expect = (old + index + 1) & MASK
        require(edge['sequence'] < store['sequence'] and store['ids'] == [handle]
                and store['owner'] == writer['domain'] and store['view'] != edge['view']
                and store['access_address'] == address and store['output'] == list(expect.to_bytes(4, 'little'))
                and mapping(store, writer['domain'], 11) == backing, 'wrong counter store/frame/value')
        returns = [e for e in vm if e['kind'] == 'UserToKernel' and e['call'] == 2
                   and (e['view'], e['generation']) == (store['view'], store['generation'])]
        require(len(returns) == 1 and store['sequence'] < returns[0]['sequence'] and
                (index + 1 == len(edges) or returns[0]['sequence'] < edges[index + 1]['sequence']),
                'counter store did not return before the next CALL')
        words = [w for w in returns[0]['object_words'] if w['va'] * 4096 == address]
        require(len(words) == 1 and (words[0]['object'], words[0]['word'], words[0]['backing']) ==
                (handle, expect, backing) and backing in words[0]['dirty'], 'counter return snapshot differs')
    if not rejected:
        stages = observations['effects']
        require(len(stages) == 1 and len(stages[0]['objects']) == 1, 'missing committed counter material')
        item = stages[0]['objects'][0]
        require(item['id'] == 4 and item['operation'] == 'Update' and
                [w['frame'] for w in item['writes']] == list(range(1, 2 * attempted + 1)),
                'committed counter write epochs differ from actual writer frames')
    return address


def analyze(directory):
    directory = Path(directory)
    verify(directory)  # receipt/state/rollback/gas oracle, independent of traces
    rows, request = transcript(directory / 'raw.jsonl', directory / 'request.json')
    require(request['vectors'][0]['probe'] == 'trace', 'not a separate trace artifact')
    canonical_request = request['vectors'][0]['family'] in ('e07-g3-mixed-v3', 'e07-g3-mixed-v4', 'e07-g3-mixed-v5')
    require(canonical_request or request['vectors'][0]['family'] == 'e07-g3-mixed-v2',
            'unknown mixed transport identity')
    registered = request['vectors'][0]['family'] == 'e07-g3-mixed-v5'
    phases = PHASES if canonical_request else ('gather_encode_decode', *PHASES[1:])
    placement = request['run_id'].removeprefix('mixed-')
    results = []
    for raw, spec in zip(rows[1]['executions'], request['vectors'][0]['recipe']['steps']):
        execution = raw['execution']
        words = struct.unpack('<68I', bytes.fromhex(spec['payload_hex']))
        s, r, n, nonce = words[:4]
        base = sum(w for obj in request['genesis']['objects'][:4]
                   for w, in struct.iter_unpack('<I', bytes.fromhex(obj['data_hex']))) & MASK
        bad = next((i for i in range(n)
                    if compute(base ^ ((nonce + i) & MASK), r) != words[4 + i]), None)
        attempted = n if bad is None else bad + 1
        old = int.from_bytes(bytes.fromhex(execution['before']['objects'][4]['value']['prefix_hex']), 'little')
        meters = execution['observations']['meters']
        traps = [t for m in meters for t in m['traps']]
        actual_calls = (2 if registered else 1) * attempted
        require(sum(t['gpr'][17] == 1 for t in traps) == actual_calls, 'wrong actual CALL count')
        require(sum(t['gpr'][17] == QUERY_ID for t in traps) ==
                (attempted if placement == 'contract-static' else 0), 'wrong static fact-query route')
        calls = invocations(execution, 95, attempted if placement == 'kernel-module' else 0, 4)
        borrowed = []
        for i, call in enumerate(calls):
            borrowed.append(module_facts(call, execution, words, i, old, registered=registered))
            decision(call, i == bad)
        if registered:
            address = counter_writes(execution, attempted, bad is not None, old)
        else:
            events=execution['observations']['vm']
            stores=[e for e in events if e['kind']=='ObjectStore' and e['mode']=='User']
            edges=[e for e in events if e['kind']=='UserToKernel' and e['call']==1]
            require(len(edges)==attempted and stores, 'archived mixed CALL/store evidence incomplete')
            address=stores[0]['access_address']
            require(all(e['access_address']==address for e in stores), 'archived counter write extent differs')
            for index,edge in enumerate(edges):
                words_at_call=[w['word'] for w in edge['object_words'] if w['va']*4096==address]
                require(words_at_call==[old+2*index+1], 'archived counter snapshot differs')
        if borrowed:
            require(all(b['body_addresses'][-1] == address for b in borrowed),
                    'module did not borrow the live counter address')
        hcalls = [h for m in meters for h in m['hcalls'] if h[0] == HOST_ID]
        host = [h for m in meters for h in m['g3_host_phases']]
        expected_host = attempted if placement == 'host-reference' else 0
        require(len(hcalls) == len(host) == expected_host, 'wrong actual Host route/count')
        request_bytes = packet_size(s) if canonical_request else 84
        require(all(h == [HOST_ID, request_bytes, 0, True] for h in hcalls),
                'Host boundary does not carry the declared request extent')
        require(all(h[0] == HOST_ID and h[1] == packet_size(s)
                    and len(h[2]) == 4 and all(type(t) is int and t >= 0 for t in h[2])
                    for h in host), 'Host serialized extent/phase evidence differs')
        modes = Counter()
        for m in meters:
            for mode, view, pc, count in m['g3_pc_counts']:
                require(mode in range(3) and count > 0, 'invalid instruction histogram')
                modes[MODES[mode]] += count
        require(bool(modes.get('SECURITY')) == (placement == 'kernel-module'),
                'unexpected or absent SECURITY execution')
        partition = summarize_stages(meters, raw['e07_service_ns'])
        counters = summarize_counters(meters)
        require(partition['status'] == 'complete-observed-partition'
                and counters['status'] == 'observed', 'incomplete diagnostic scopes')
        pricing = reprice(execution, request, s, r, attempted, placement) if request['vectors'][0]['family'] in ('e07-g3-mixed-v4','e07-g3-mixed-v5') else None
        calls_by_kind=dict(protected_calls=attempted, preupdates=attempted) if registered else {}
        results.append(dict(role=spec['role'], S=s, R=r, N=n, attempted_calls=actual_calls, **calls_by_kind,
            module_calls=len(calls), static_queries=sum(t['gpr'][17] == QUERY_ID for t in traps),
            borrowed=borrowed, host_calls=len(host),
            host_transport='kernel-canonical-request-v1' if canonical_request else 'legacy-native-gather-v1',
            host_request_bytes=request_bytes * len(host),
            host_descriptor_bytes=0 if canonical_request else 84 * len(host),
            host_serialized_bytes=sum(h[1] for h in host),
            # These are schema-derived extents, not memory-traffic counters.
            # Actual transport length above and module spans are trace-checked.
            semantic_scan_bytes=s * attempted,
            kernel_encoded_body_bytes=(s + 4) * len(host) if canonical_request else 0,
            derived_fields=['semantic_scan_bytes', 'kernel_encoded_body_bytes'],
            cpu_memory_traffic_bytes=None,
            fee_recomputation=pricing,
            attribution=attribution_fields(partition, placement),
            host_handler_exclusive_ns={phase: sum(h[2][i] for h in host)
                                       for i, phase in enumerate(phases)},
            charged_attempts_by_mode=dict(modes), stage_partition=partition, counters=counters))
    return dict(status='PASS', placement=placement, results=results,
                raw_sha256=sha(directory / 'raw.jsonl'), request_sha256=sha(directory / 'request.json'),
                formal_timing_eligible=False,
                scope='Actual routing, descriptor/object-plane identity, current counter, rollback and diagnostic attribution. Host handler slices overlap the stage-8 roundtrip; do not add them or substitute trace time for off timing.')


def batch(directory, output):
    directory, output = Path(directory).resolve(), Path(output).resolve()
    require(not output.exists(), 'diagnostic output already exists')
    files = sorted(directory.rglob('raw.jsonl'))
    require(files, 'no diagnostic transcripts')
    reports = [dict(directory=str(p.parent.relative_to(directory)), **analyze(p.parent)) for p in files]
    report = dict(status='PASS', formal_timing_eligible=False, cells=len(reports),
                  transactions=sum(len(r['results']) for r in reports), reports=reports)
    write(output, report)
    return {k: v for k, v in report.items() if k != 'reports'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(batch(args.directory, args.output), indent=2))
