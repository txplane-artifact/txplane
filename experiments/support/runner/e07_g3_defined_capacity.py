"""Defined-writer G3 endpoint certificate under the unchanged common budget.

N is the number of protected rule invocations. Each has an actual pre-update
CALL plus a protected CALL. N48/N64 therefore reach the 65-frame limit; they
remain in the 45-scenario inventory with no successful throughput value.
"""
from copy import deepcopy
import json
import re
from pathlib import Path
import struct

from e05_comp import command, write
from e07_g3_matrix import PLACEMENTS
from e07_g3_mixed import request, root_payload, data_objects, digest_value, verify as verify_mixed
from e07_mixed_compute import registered_types
from e07_security import ROOT, sha
from e07_security_oracle import transcript
from real_evidence import require, returned

RESOURCE = 'protocol.execution.max_frame_history_rows'
POLICY = dict(schema='txplane.e07.g3-capacity-policy.v2', resource=RESOURCE,
    scenarios=['MIX-1024-1-48', 'MIX-1024-1-64'], treatment='verified-resource-rejection',
    protected_calls_per_step=1, actual_calls_per_step=2, frame_budget=65,
    grant_budget=256, maximum_successful_steps=32, first_rejected_steps=33)
BOUNDARY_CALLS = (31, 32, 33, 48, 64)


def normalize_fault(event):
    if 'KernelFault' not in event:
        return event
    require('a0=0x00000021' in event and 'event=resource_frames ' in event,
            'unknown KernelFault cannot be normalized as a capacity observation')
    value, first = re.subn(r', a1=0x[0-9A-Fa-f]{8},', ', a1=<Kernel-reason-address>,', event)
    value, second = re.subn(r'\(at PC=0x[0-9A-Fa-f]{8}\)', '(at PC=<Kernel-code-address>)', value)
    require(first == second == 1, 'capacity fault address encoding differs')
    return value


def rejection_request(build, placement, n, probe):
    require(n in (33, 48, 64), 'unregistered defined-writer capacity input')
    value = request(build, placement, 1024, 1, n,
                    steps=[('capacity-rejection', None), ('recovery', None)], probe=probe)
    recipe = value['vectors'][0]['recipe']
    recipe['steps'][1]['payload_hex'] = root_payload(data_objects(1024, 0), 1, 1, 0, 1)
    recipe['parameters']['capacity_recovery_N'] = 1
    return value


def grant_publications(objects, calls, role, placement):
    # Root installs its grants individually. Each completed iteration first
    # admits the one-object writer and then publishes the protected call's set.
    require(objects == 5 and calls > 0, 'unexpected defined-writer input shape')
    widths = [1] * objects + [1, objects] * calls
    if role == 'negative' and placement != 'contract-static':
        widths.pop()  # An entry-policy refusal precedes child publication.
    return widths


def usage(execution, vector, build, placement, widths):
    from e07_g3_capacity import initial_word, grant_counts
    from opt009_oracle import resource_usage
    name = 'minikernel::resource_ledger::LEDGER'
    rows = [line.split() for line in (build/(placement+'-symbols.txt')).read_text().splitlines()
            if line.endswith(name)]
    require(len(rows) == 1 and len(rows[0]) >= 4, 'missing unique resource ledger symbol')
    base, size = map(lambda s: int(s, 16), rows[0][:2])
    require(size == 44, 'resource ledger layout changed')
    expected = dict(tag=14, symbol=name, address=base+4, length=40,
        initial=sum((initial_word(build/(placement+'.elf'), base+4+i) for i in range(0,40,4)), []))
    require([w for w in vector['watches'] if w.get('tag') == 14] == [expected],
            'resource observer is not bound to the sealed Kernel')
    measured = resource_usage(execution, vector['watches'])
    return dict(resources=measured, grants=grant_counts(execution, vector, build, placement,
                publication_widths=widths))


def verify_history(rows):
    vector = rows[1]
    require([r['role'] for r in vector['executions']] == ['capacity-rejection', 'recovery']
            and vector.get('initialization', {}).get('setup') == 'history'
            and rows[0]['capabilities'].get('history_restore_between_steps') is False,
            'capacity/recovery must continue one Factory and ledger')


def verify_rejection(directory, build, placement, n, probe):
    from e07_g3_capacity import require_same_request
    directory, build = Path(directory), Path(build)
    manifest=json.loads((build/'resolved.json').read_text())
    require(manifest['implementation'].get('capacity_certificate') == 'defined-writer-frame-history-v2',
            'capacity endpoint requires the prepared 64-step guest/rule identity')
    rows, req = transcript(directory/'raw.jsonl', directory/'request.json')
    require_same_request(req, rejection_request(build, placement, n, probe))
    budget = json.loads((build/'build-options.json').read_text())['configuration']['projections']['abi']
    require(budget[RESOURCE] == 65 and budget['protocol.objects.grant_history_rows'] == 256,
            'defined-writer capacity requires the unchanged common frame/grant budgets')
    require(rows[0]['memory_backend'] == 'software-mmu' and
            rows[0]['interpreter_loop'] == 'reference-with-step-quiet' and
            rows[0]['capabilities']['compiled_g3_probe'] == probe, 'capacity backend/probe differs')
    vector = rows[1]
    verify_history(rows)
    bad, good = [r['execution'] for r in vector['executions']]
    types = registered_types(rows[0]['seed_deployment'], (61449,61450))
    before = [dict(id=o['id'], value=digest_value(bytes.fromhex(o['data_hex']),o['version'],types[o['type_id']]))
              for o in req['genesis']['objects']]
    require(bad['before']['objects'] == before and bad['after'] == bad['before'],
            'resource fail-stop leaked business state or fees')
    receipt = bad['receipt']
    require(receipt['status'] == 'Rejected(VmExecutionFailed)' and receipt['failure'] is None and
            receipt['gas'] == 0 and receipt['fee'] is None and returned(bad) is None and
            not any(receipt[k] for k in ('changed','created','deleted','events')) and
            any('KernelFault' in line and 'event=resource_frames ' in line and 'a0=0x00000021' in line
                for line in receipt['trace']), 'endpoint failed outside the registered frame boundary')
    require(good['before'] == bad['after'], 'capacity recovery restored/replaced the ledger')
    expected = deepcopy(before)
    expected[-1]['value'] = digest_value(struct.pack('<I',12),2,types[61449])
    receipt = good['receipt']
    require(receipt['status'] == 'Committed' and receipt['failure'] is None and receipt['changed'] == [105]
            and not any(receipt[k] for k in ('created','deleted','events')) and returned(good) == [12,0,0,0]
            and receipt['cross_domain_calls'] == 2 and good['after']['objects'] == expected and
            good['after']['bindings'] == good['before']['bindings'], 'capacity successor failed to recover')
    require(receipt['gas'] > 0 and receipt['fee'] == dict(object=90,amount=receipt['gas'],gas=receipt['gas']) and
            good['after']['gas'] == dict(good['before']['gas'],
                balance=good['before']['gas']['balance']-receipt['gas'], version=good['before']['gas']['version']+1),
            'recovery fee/state settlement differs')
    result = dict(status='EXPECTED_CAPACITY_REJECTION', resource=RESOURCE, requested_protected_calls=n,
                  requested_actual_calls=2*n, successful_tps=None, same_factory_recovery=True,
                  raw_sha256=sha(directory/'raw.jsonl'))
    if probe == 'trace':
        steps = req['vectors'][0]['recipe']['steps']
        completed = (budget[RESOURCE] - 1) // 2
        failing, recovered = (usage(e, vector, build, placement, grant_publications(
            len(step['objects']), calls, step['role'], placement))
            for e, step, calls in zip((bad, good), steps, (completed, 1)))
        require(failing['resources']['frames'] == 65 and failing['resources']['slots'] == 2 and
                failing['resources']['depth_including_root'] == 2 and failing['grants']['peak'] == 197,
                'endpoint did not exhaust frame history after 32 full protected steps')
        require(recovered['resources']['frames'] == 3 and recovered['grants']['peak'] == 11,
                'recovery inherited exhausted frame/grant state')
        calls=sum(t['gpr'][17] == 1 for meter in bad['observations']['meters'] for t in meter['traps'])
        returns=[e for e in bad['observations']['vm'] if e['kind']=='UserToKernel' and e['call']==2]
        require(calls == 65 and len(returns) == 64, 'capacity did not follow 64 successful child returns')
        stores = [e for e in bad['observations']['vm'] if e['kind'] == 'ObjectStore' and
                  e['mode'] == 'User' and e.get('output')]
        require(stores, 'no observed tentative USER writes before capacity rejection')
        from e07_g3_mixed_trace import reprice
        priced = reprice(good,req,1024,1,1,placement)
        result.update(usage=failing, recovery_usage=recovered, tentative_stores=len(stores),
                      recovery_fee=priced, failing_fee='KernelFault fail-stop has no receipt fee')
    else:
        require(all(not v for e in (bad,good) for v in e['observations'].values()), 'off emitted observers')
    return result


def run_cell(build, directory, placement, n, probe, cpu=None):
    directory=Path(directory);directory.mkdir(parents=True,exist_ok=False)
    value = rejection_request(build,placement,n,probe) if n >= 33 else request(build,placement,1024,1,n,
        steps=[('sample',None),('negative',n-1),('recovery',None)],probe=probe)
    write(directory/'request.json',value)
    driver=Path(build)/(('host' if placement=='host-reference' else 'plain')+'-'+probe+'-driver')
    command(['env','-u','TXPLANE_CACHE_ROOT',*(['taskset','-c',str(cpu)] if cpu is not None else []),
             driver,'--control-sequence',directory/'request.json',directory/'raw.jsonl'],ROOT,directory,timeout=1800)
    result=verify_control(directory,build,placement,n,probe)
    write(directory/'verification.json',result)
    return result


def verify_control(directory,build,placement,n,probe):
    require(n in BOUNDARY_CALLS,'unregistered defined-writer boundary control')
    if n >= 33:return verify_rejection(directory,build,placement,n,probe)
    result=verify_mixed(directory)
    require([r['allowed'] for r in result['results']] == [True,False,True], 'adjacent capacity control differs')
    if probe=='trace':
        rows,req=transcript(Path(directory)/'raw.jsonl',Path(directory)/'request.json')
        observed=[usage(r['execution'], rows[1], Path(build), placement,
                        grant_publications(len(step['objects']), n, step['role'], placement))
                  for r,step in zip(rows[1]['executions'],req['vectors'][0]['recipe']['steps'])]
        require(observed[0]['resources']['frames'] == observed[2]['resources']['frames'] == 2*n+1,
                'adjacent successful endpoint used another frame population')
        result['observed_usage']=observed
    return result


def run_boundary(off,trace,output,cpu=None):
    output=Path(output);output.mkdir(parents=True,exist_ok=False);cells=[]
    for n in BOUNDARY_CALLS:
        for placement in PLACEMENTS:
            for probe,build in (('off',off),('trace',trace)):
                relative=f'N{n}/{placement}/{probe}'
                result=run_cell(build,output/relative,placement,n,probe,cpu)
                cells.append(dict(n=n,placement=placement,probe=probe,directory=relative,status=result['status']))
    write(output/'verification.json',dict(status='PASS',cells=cells,formal_timing_eligible=False))
    return cells


def verify_boundary(root,evidence,config,trace,prefix='boundary',*,original_off=None):
    from e07_g3_r04_admission import raw_cell,gate_driver,semantic_fingerprint
    require(config.get('capacity_policy')==POLICY,'defined-writer boundary not preregistered')
    off=Path(config['builds']['mixed']);original_trace=Path(evidence['trace_build']['path']).parent;results=[]
    for n in BOUNDARY_CALLS:
        for placement in PLACEMENTS:
            dirs={}
            for probe,build in (('off',off),('trace',trace)):
                original=(original_off or off) if probe=='off' else original_trace
                d=raw_cell(root,evidence,f'{prefix}/N{n}/{placement}/{probe}',gate_driver(build,placement,probe),
                           original_driver=gate_driver(original,placement,probe))
                result=verify_control(d,build,placement,n,probe);dirs[probe]=d
                results.append(dict(n=n,placement=placement,probe=probe,**result))
            require(semantic_fingerprint(dirs['off'])==semantic_fingerprint(dirs['trace']),
                    'defined-writer off/trace business rejection or recovery differs')
    return dict(status='PASS',policy=POLICY,results=results,resource=RESOURCE,
        maximum_successful_steps=32,first_rejected_steps=33,capacity=65,
        qualification='45 scenarios retained; N48/N64 have verified resource rejection and null successful TPS')
