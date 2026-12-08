"""Explicit R04 capacity coverage; an arbitrary rejection never admits timing.

Historical protocol 3 retains its Grant-history N64 certificate. Defined-writer
protocol 4 separately registers frame-history N48/N64. Both certificates bind
the actual build, both probes, all positions, adjacent success/failure controls,
observed resource exhaustion, rollback and same-Factory recovery.
"""
from copy import deepcopy
from itertools import accumulate
import json
from pathlib import Path
import struct

from e05_comp import command, write
from e07_security import ROOT, sha
from e07_g3_matrix import PLACEMENTS
from e07_g3_mixed import request, root_payload, digest_value, verify as verify_mixed
from e07_security_oracle import transcript
from real_evidence import require, returned

RESOURCE = 'protocol.objects.grant_history_rows'
SCENARIO = 'MIX-1024-1-64'
POLICY = dict(schema='txplane.e07.g3-capacity-policy.v1', resource=RESOURCE,
              scenarios=[SCENARIO], treatment='verified-resource-rejection')
BOUNDARY_CALLS = (49, 50, 51, 64)


def policy(config):
    value = config.get('capacity_policy')
    if value is not None:
        from e07_g3_defined_capacity import POLICY as DEFINED_POLICY
        require((config.get('protocol_version') == 3 and value == POLICY) or
                (config.get('protocol_version') == 4 and value == DEFINED_POLICY),
                'unsupported or altered capacity preregistration')
    return deepcopy(value)


def excluded(config):
    value = policy(config)
    return set(value['scenarios']) if value and config.get('mode', 'four-positions') == 'four-positions' else set()


def require_same_request(actual, expected):
    from e07_g3_mixed_replay import portable_inputs
    actual, expected = deepcopy(actual), deepcopy(expected)
    actual.pop('plan_sha256', None); expected.pop('plan_sha256', None)
    require(portable_inputs(actual) == portable_inputs(expected), 'capacity request/artifacts changed')


def defined_writer(build):
    return json.loads((Path(build)/'resolved.json').read_text()).get('implementation', {}).get(
        'capacity_certificate') == 'defined-writer-frame-history-v2'


def rejection_request(build, placement, n=64, probe='off'):
    if defined_writer(build):
        from e07_g3_defined_capacity import rejection_request as current
        return current(build,placement,n,probe)
    require(n in (51, 64), 'unregistered capacity rejection control')
    value = request(build, placement, 1024, 1, n,
                    steps=[('capacity-rejection', None), ('recovery', None)], probe=probe)
    bodies = [bytes.fromhex(o['data_hex']) for o in value['genesis']['objects'][:4]]
    recipe = value['vectors'][0]['recipe']
    recipe['steps'][1]['payload_hex'] = root_payload(bodies, 1, 1, 0, 1)
    recipe['parameters']['capacity_recovery_N'] = 1
    return value


def initial_word(path, address):
    data = Path(path).read_bytes()
    require(data[:6] == b'\x7fELF\x01\x01', 'capacity observation requires ELF32 LE')
    phoff = struct.unpack_from('<I', data, 28)[0]
    size, count = struct.unpack_from('<HH', data, 42)
    for i in range(count):
        kind, offset, va, _, filesz, memsz = struct.unpack_from('<6I', data, phoff + i*size)
        if kind == 1 and va <= address and address + 4 <= va + memsz:
            relative = address - va
            result = bytes(data[offset+j] if j < filesz else 0 for j in range(relative, relative+4))
            require(len(result) == 4, 'truncated Grant count image')
            return list(result)
    raise ValueError('Grant count not mapped by sealed Kernel')


def grant_counts(execution, vector, build, placement, *, publication_widths=None):
    build = Path(build)
    capacity = json.loads((build/'build-options.json').read_text())['configuration']['projections']['abi'][RESOURCE]
    require(capacity == 256, 'this capacity certificate requires the registered common 256-row budget')
    name = 'minikernel::grant::TABLE'
    rows = [row.split() for row in (build/(placement+'-symbols.txt')).read_text().splitlines() if row.endswith(name)]
    require(len(rows) == 1 and len(rows[0]) >= 4, 'missing unique Grant table symbol')
    base, size = (int(value, 16) for value in rows[0][:2])
    require(size == 4 + capacity*52 + 4, 'Grant private layout differs')
    address = base + 4 + capacity*52
    expected = dict(tag=15, symbol=name, symbol_address=base, symbol_size=size,
        address=address, length=4, initial=initial_word(build/(placement+'.elf'), address),
        capacity=capacity, row_bytes=52, schema='txplane.g3-grant-count-watch.v1')
    require(expected['initial'] == [0]*4, 'unexpected initial Grant count')
    watches = [w for w in vector['watches'] if w.get('tag') == 15]
    require(watches == [expected], 'Grant count observer not bound to the actual Kernel')
    values, sequences = [], []
    previous = -1
    for event in execution['observations']['vm']:
        require(type(event['sequence']) is int and event['sequence'] > previous, 'unordered capacity trace')
        previous = event['sequence']
        change = event.get('write')
        if not change or change.get('tag') != 15:
            continue
        require(event['kind'] == 'KernelMemoryWrite' and event['mode'] == 'Kernel'
                and change['address'] == address and change['offset'] == 0
                and len(change['bytes']) == 4 and all(type(v) is int and 0 <= v <= 255 for v in change['bytes']),
                'invalid actual Grant count write')
        count = int.from_bytes(bytes(change['bytes']), 'little')
        require(0 <= count <= capacity, 'observed Grant count exceeds frozen capacity')
        values.append(count); sequences.append(event['sequence'])
    require(values, 'missing actual Grant count writes')
    positive = [n for i,n in enumerate(values) if n and (i == 0 or values[i-1] != n)]
    expected_counts = (list(accumulate(publication_widths)) if publication_widths is not None
                       else list(range(1, max(values)+1)))
    require(positive == expected_counts, 'Grant history was skipped, reset or invented')
    return dict(capacity=capacity, peak=max(values), values=values, sequences=sequences,
                provenance='observed Kernel writes to sealed same-build private GrantTable.count')


def verify_rejection(directory, build, placement, n=64, probe='off'):
    if defined_writer(build):
        from e07_g3_defined_capacity import verify_rejection as current
        return current(directory,build,placement,n,probe)
    directory, build = Path(directory), Path(build)
    rows, req = transcript(directory/'raw.jsonl', directory/'request.json')
    require_same_request(req, rejection_request(build, placement, n, probe))
    require(rows[0]['memory_backend'] == 'software-mmu'
            and rows[0]['interpreter_loop'] == 'reference-with-step-quiet'
            and rows[0]['capabilities']['compiled_g3_probe'] == probe, 'capacity execution mode differs')
    records = rows[1]['executions']
    require(len(records) == 2 and [r['role'] for r in records] == ['capacity-rejection','recovery'],
            'missing rejection/same-Factory recovery')
    bad, good = [r['execution'] for r in records]
    genesis = req['genesis']['objects']
    before = [dict(id=o['id'], value=digest_value(bytes.fromhex(o['data_hex']),o['version'],o['type_id'])) for o in genesis]
    require(bad['before']['objects'] == before, 'capacity initial object state differs')
    gas = req['genesis']['gas']
    require(bad['before']['gas']['balance'] == gas['balance'] and bad['before']['gas']['version'] == gas['version'],
            'capacity initial gas state differs')
    receipt = bad['receipt']
    require(receipt['status'] == 'Rejected(InvalidEffect)' and receipt['failure'] ==
            dict(code=0xffffffff, contract=1, frame=51, kind=3, message=[]),
            'not the registered Grant-exhaustion boundary failure')
    require(not any(receipt[k] for k in ('changed','created','deleted','events')) and returned(bad) is None,
            'capacity rejection leaked effects')
    require(bad['after']['objects'] == before and bad['after']['bindings'] == bad['before']['bindings'],
            'capacity rollback changed business state')
    require(good['before'] == bad['after'], 'capacity recovery did not continue the same Factory')
    expected = deepcopy(before)
    expected[-1]['value'] = digest_value(struct.pack('<I',12),2,61449)
    require(good['receipt']['status'] == 'Committed' and not good['receipt']['failure']
            and good['after']['objects'] == expected and good['after']['bindings'] == good['before']['bindings']
            and returned(good) == list(struct.pack('<I',12)) and good['receipt']['changed'] == [105]
            and not any(good['receipt'][k] for k in ('created','deleted','events')), 'capacity recovery failed')
    for index,e in enumerate((bad,good)):
        require(e['receipt']['transaction'] == 1000+index, 'capacity transaction identity differs')
        require(e['before']['gas']['balance']-e['after']['gas']['balance'] == e['receipt']['gas'] > 0
                and e['receipt']['fee'] == dict(object=90,amount=e['receipt']['gas'],gas=e['receipt']['gas'])
                and e['after']['gas']['version'] == e['before']['gas']['version']+1, 'capacity fees differ')
        if probe == 'off':
            require(all(not value for value in e['observations'].values()), 'capacity off emitted diagnostics')
    result = dict(status='EXPECTED_CAPACITY_REJECTION', resource=RESOURCE, scenario=f'MIX-1024-1-{n}',
                  same_factory_recovery=True, successful_tps=None, raw_sha256=sha(directory/'raw.jsonl'))
    if probe == 'trace':
        counts = grant_counts(bad, rows[1], build, placement)
        calls = sum(t['gpr'][17] == 1 for m in bad['observations']['meters'] for t in m['traps'])
        # CALL_ENTER constructs all five candidate IDs before publishing any of
        # them. The root holds five Grants; each completed child adds five.
        grants_per_frame = len(genesis)
        require(grants_per_frame == 5 and counts['peak'] == calls * grants_per_frame
                and counts['peak'] <= counts['capacity'] < counts['peak'] + grants_per_frame,
                'rejection did not reach the first unpublishable five-Grant call')
        require(calls == 51, 'capacity failure at another call')
        stores = [v for v in bad['observations']['vm'] if v['kind'] == 'ObjectStore' and v['mode'] == 'User']
        pages = [p for v in bad['observations']['vm'] for p in (v.get('pages') or [])]
        require(any(v['output'] and any(p['object'] in v['ids'] and p['view'] == v['view']
            and p['generation'] == v['generation'] and p['slot'] == v['owner']
            and p['va'] == v['access_address']//4096 and p['perm'] & 2 for p in pages) for v in stores),
            'no mapped tentative USER write before capacity rollback')
        recovery_count = grant_counts(good, rows[1], build, placement)
        require(recovery_count['peak'] == 10, 'recovery retained exhausted Grant history')
        from e07_g3_mixed_trace import reprice, HOST_ID
        fees=[]
        for e in (bad,good):
            actual_calls=sum(row[0] == HOST_ID for row in e['observations']['meters'][0]['hcalls'])
            require(actual_calls <= 51, 'Host work exceeds attempted capacity calls')
            fees.append(reprice(e,req,1024,1,actual_calls,placement))
        result.update(grants=counts, remaining_grant_rows=counts['capacity']-counts['peak'],
                      requested_grant_rows=grants_per_frame, recovery_grants=recovery_count, actual_user_calls=calls,
                      fee_recomputation=fees, tentative_store_count=len(stores))
    return result


def run_cell(build, directory, placement, n, probe, cpu=None):
    if defined_writer(build):
        from e07_g3_defined_capacity import run_cell as current
        return current(build,directory,placement,n,probe,cpu)
    directory=Path(directory);directory.mkdir(parents=True,exist_ok=False)
    if n in (49,50):
        value=request(build,placement,1024,1,n,steps=[('sample',None),('negative',n-1),('recovery',None)],probe=probe)
    else:
        value=rejection_request(build,placement,n,probe)
    write(directory/'request.json',value)
    driver=Path(build)/(('host' if placement=='host-reference' else 'plain')+'-'+probe+'-driver')
    prefix=['taskset','-c',str(cpu)] if cpu is not None else []
    command(['env','-u','TXPLANE_CACHE_ROOT',*prefix,driver,'--control-sequence',directory/'request.json',directory/'raw.jsonl'],ROOT,directory,timeout=1800)
    result=verify_control(directory,build,placement,n,probe)
    write(directory/'verification.json',result)
    return result


def verify_control(directory,build,placement,n,probe):
    if defined_writer(build):
        from e07_g3_defined_capacity import verify_control as current
        return current(directory,build,placement,n,probe)
    directory,build=Path(directory),Path(build)
    if n in (51,64):
        return verify_rejection(directory,build,placement,n,probe)
    require(n in (49,50),'unknown adjacent capacity control')
    rows,req=transcript(directory/'raw.jsonl',directory/'request.json')
    expected=request(build,placement,1024,1,n,steps=[('sample',None),('negative',n-1),('recovery',None)],probe=probe)
    require_same_request(req,expected)
    result=verify_mixed(directory)
    require([r['allowed'] for r in result['results']]==[True,False,True],'capacity control failed')
    if probe=='trace':
        peaks=[grant_counts(raw['execution'],rows[1],build,placement)['peak'] for raw in rows[1]['executions']]
        # Each frame receives five object Grants. CALL_ENTER can deny the last
        # child before publication. The static rule runs inside that child.
        successful_peak = 5 * (n + 1)
        denied_peak = successful_peak if placement == 'contract-static' else 5 * n
        require(peaks == [successful_peak, denied_peak, successful_peak],
                'adjacent control has a different Grant workload')
        result['observed_grant_peaks']=peaks
    return result


def run_boundary(off,trace,output,cpu=None):
    if defined_writer(off):
        from e07_g3_defined_capacity import run_boundary as current
        return current(off,trace,output,cpu)
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    cells=[]
    for n in BOUNDARY_CALLS:
        for placement in PLACEMENTS:
            for probe,build in (('off',off),('trace',trace)):
                relative=f'N{n}/{placement}/{probe}'
                result=run_cell(build,output/relative,placement,n,probe,cpu)
                cells.append(dict(n=n,placement=placement,probe=probe,directory=relative,status=result['status']))
                print('capacity',n,placement,probe,result['status'],flush=True)
    write(output/'verification.json',dict(status='PASS',cells=cells,formal_timing_eligible=False))
    return cells


def verify_boundary(root,evidence,config,trace,prefix='boundary',*,original_off=None):
    if defined_writer(config['builds']['mixed']):
        from e07_g3_defined_capacity import verify_boundary as current
        return current(root,evidence,config,trace,prefix,original_off=original_off)
    from e07_g3_r04_admission import raw_cell,gate_driver,semantic_fingerprint
    require(policy(config) is not None,'capacity evidence has no preregistered treatment')
    results=[]
    off=Path(config['builds']['mixed'])
    original_trace = Path(evidence['trace_build']['path']).parent
    for n in BOUNDARY_CALLS:
        for placement in PLACEMENTS:
            directories={}
            for probe,build in (('off',off),('trace',trace)):
                name=f'{prefix}/N{n}/{placement}/{probe}'
                original = (original_off or off) if probe == 'off' else original_trace
                d=raw_cell(root,evidence,name,gate_driver(build,placement,probe),
                           original_driver=gate_driver(original,placement,probe))
                result=verify_control(d,build,placement,n,probe)
                results.append(dict(n=n,placement=placement,probe=probe,**result));directories[probe]=d
            require(semantic_fingerprint(directories['off'])==semantic_fingerprint(directories['trace']),
                    'capacity controls disagree between probes')
    return dict(status='PASS',policy=policy(config),maximum_successful_calls=50,first_rejected_calls=51,
                resource=RESOURCE,capacity=256,results=results,
                qualification='All 45 scenarios remain registered; N64 is certified capacity coverage with no successful TPS.')
