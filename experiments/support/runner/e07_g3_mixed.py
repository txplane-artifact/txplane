"""G3 mixed-state v2: portable build, independent oracle, and OFAT sampling.

No historical result is relabelled. Quick is exploratory, never paper admission.
The four placements use a single workload for all 36 defined-writer points.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import statistics
import struct

from e05_comp import command, write
from e07_security import ROOT, sha
from e07_security_oracle import transcript
from e07_g3_matrix import PLACEMENTS, placement_order
from e07_g3_providers import provider_artifacts
from real_evidence import require, returned

from e07_mixed_compute import S_POINTS, R_POINTS, N_POINTS as SHARED_N_POINTS, MASK, matrix as parameter_matrix, validate as validate_parameters, compute, registered_types

N_POINTS = tuple(n for n in SHARED_N_POINTS if n <= 32)

def matrix():
    return parameter_matrix(N_POINTS)

def validate(s, r, n):
    validate_parameters(s, r, n)
    # N counts protected rule invocations. Each has one real pre-update
    # CALL and one protected CALL; 48/64 remain registered capacity endpoints.
    # Common frame/grant budgets are unchanged; native rejection is required.

def resource_preflight(build_options, s, r, n):
    validate(s, r, n)
    abi = build_options['configuration']['projections']['abi']
    needs = {'protocol.objects.grant_history_rows': 5+6*n,
             'protocol.execution.max_frame_history_rows': 2*n+1,
             'protocol.execution.max_active_slots': 2,
             'protocol.objects.max_distinct_objects_per_tx': 5,
             'protocol.objects.max_write_epochs': 2*n}
    checks = {k: dict(required=v, available=abi[k], fits=v<=abi[k]) for k,v in needs.items()}
    return dict(status='PASS' if all(v['fits'] for v in checks.values()) else 'CAPACITY_BOUNDARY',
                checks=checks, source='derived workload demand versus sealed compiler configuration',
                runtime_required=True, successful_tps_eligible=False)

def data_objects(s,seed):
    validate(s,1,1)
    # Prefix stable runtime data, no all-zero/compile-time answer. Each object
    # has its own stream so changing S cannot change already-existing words.
    result=[]
    for i in range(4):
        raw=hashlib.shake_256(b'G3-MixedStateScanV2'+struct.pack('<II',seed,i)).digest(s//4)
        words=[(w&65535)+1 for (w,) in struct.iter_unpack('<I',raw)]
        result.append(bytearray(struct.pack('<'+'I'*len(words),*words)))
    return result

def root_payload(data,r,n,seed,index=0,bad_call=None):
    s=sum(map(len,data));validate(s,r,n)
    base=sum(w for b in data for (w,) in struct.iter_unpack('<I',b))&MASK
    nonce=(0x10203040+seed*65537+index*257)&MASK
    tokens=[compute(base^((nonce+i)&MASK),r) for i in range(n)]
    if bad_call is not None:tokens[bad_call]^=1
    return struct.pack('<68I',s,r,n,nonce,*tokens,*([0]*(64-n))).hex()

def request(build,placement,s,r,n,block=0,steps=None,probe='off'):
    build=Path(build).resolve(); manifest=json.loads((build/'resolved.json').read_text())
    require(manifest['schema'] == 'txplane.e07.g3-mixed-build.v5','G3 requires the deployed-writer build')
    family = 'e07-g3-mixed-' + manifest['schema'].rsplit('.', 1)[1]
    require(manifest['implementation']['host_transport']=='kernel-canonical-request-v1'
            and manifest['implementation']['scan']=='aligned-u32-sum-v1','unknown implementation identity')
    require(manifest['compiled_probe']==probe,'probe/build mismatch')
    for name,digest in manifest['files'].items():require(sha(build/name)==digest,'artifact changed: '+name)
    data=data_objects(s,block)
    def item(name):return dict(path=str(build/name),sha256=sha(build/name))
    artifacts=dict(kernel=item(placement+'.elf'),symbols=item(placement+'-symbols.txt'),guest_bpa=item('static.bpa' if placement=='contract-static' else 'plain.bpa'))
    artifacts.update(provider_artifacts(build,placement,'MixedStateScanV2'))
    objects=[dict(id=101+i,version=1,owner=42,type_id=61450,data_hex=b.hex()) for i,b in enumerate(data)]
    objects.append(dict(id=105,version=1,owner=42,type_id=61449,data_hex=struct.pack('<I',10).hex()))
    recipe=[]
    for index,(role,bad) in enumerate(steps or [('sample',None)]):
        recipe.append(dict(role=role,module='e07_a',function='run',payload_hex=root_payload(data,r,n,block,index,bad),
            objects=[dict(id=101+i,access='write' if i==4 else 'read') for i in range(5)],limit=100000000,transaction_id=1000+index))
    return dict(schema='txplane.control-sequence.request.v1',run_id=f'mixed-{placement}',seed=block,artifacts=artifacts,
        profile='quick',compact_state=True,genesis=dict(objects=objects,gas=dict(id=90,version=1,owner=42,balance=1000000000000),caller=42),
        runner_config=dict(max_resource_limit=100000000,block_height=100,epoch=1,timestamp=1),
        vectors=[dict(id=f'MIX-{s}-{r}-{n}',family=family,case_ids=['E07-SEMANTIC-PLACEMENT-SEC'],path_targets=[],
            probe=probe,trace_scope='full',setup='history',recipe=dict(steps=recipe,parameters=dict(S=s,R=r,N=n)))],
        contract_id='w-mixed-state-guard-v2',contract_sha256=sha(build/'workspace-plain/guest.rs'),plan_sha256=sha(Path(__file__)))

def digest_value(b,version,ty):
    return dict(owner='account:42',version=version,type=ty,byte_len=len(b),bytes_sha256=hashlib.sha256(b).hexdigest(),prefix_hex=b[:4].hex())

def verify(directory, *, backend="software-mmu"):
    require(backend in ("software-mmu","host-mmu"), "unknown expected backend")
    directory=Path(directory);rows,req=transcript(directory/'raw.jsonl',directory/'request.json')
    require(rows[0].get('memory_backend')==backend,'unexpected MMU')
    require(rows[0].get('interpreter_loop')=='reference-with-step-quiet','unexpected loop')
    probe=req['vectors'][0]['probe']
    require(rows[0]['capabilities']['compiled_g3_probe']==probe,'compiled probe mismatch')
    genesis=req['genesis']['objects'];bodies=[bytearray.fromhex(o['data_hex']) for o in genesis]
    family=req['vectors'][0]['family']
    require(family in ('e07-g3-mixed-v2','e07-g3-mixed-v3','e07-g3-mixed-v4','e07-g3-mixed-v5') and
            [o['type_id'] for o in genesis]==[61450]*4+[61449], 'G3 mixed inputs differ')
    registered=family=='e07-g3-mixed-v5'
    types=registered_types(rows[0]['seed_deployment'], (61449,61450)) if registered else {61449:61449,61450:61450}
    require(len(rows[1]['executions'])==len(req['vectors'][0]['recipe']['steps']),'execution count mismatch')
    versions=[1]*5;results=[]
    for raw,spec in zip(rows[1]['executions'],req['vectors'][0]['recipe']['steps']):
        require('execution' in raw,'transaction did not execute: '+str(raw.get('submission')))
        e=raw['execution'];receipt=e['receipt'];words=struct.unpack('<68I',bytes.fromhex(spec['payload_hex']))
        s,r,n,nonce=words[:4]
        (validate if registered else validate_parameters)(s,r,n)
        require(req['vectors'][0]['recipe']['parameters']==dict(S=s,R=r,N=n),'declared point/payload mismatch')
        require(len(bodies)==5 and all(len(b)==s//4 for b in bodies[:4]) and len(bodies[4])==4,'scan byte count mismatch')
        expected_before=[dict(id=101+i,value=digest_value(b,versions[i],types[genesis[i]['type_id']])) for i,b in enumerate(bodies)]
        require(e['before']['objects']==expected_before,'before state/hash/history mismatch')
        require(raw['role']==spec['role'],'sample role mismatch')
        if probe=='off':require(all(not v for v in e['observations'].values()),'off emitted diagnostics')
        base=sum(w for b in bodies[:4] for (w,) in struct.iter_unpack('<I',b))&MASK
        bad=next((i for i in range(n) if compute(base^((nonce+i)&MASK),r)!=words[4+i]),None)
        allow=bad is None
        if registered:
            require(receipt['cross_domain_calls']==2*(n if allow else bad+1), 'G3 paid CALL count differs')
        require(allow==(spec['role']!='negative'),'unexpected rejection counted as throughput / negative unexpectedly allowed')
        require(not any(receipt[k] for k in ('created','deleted','events')),'unexpected effects')
        require(receipt['transaction']==spec['transaction_id'],'transaction identity mismatch')
        if allow:
            require(receipt['status']=='Committed','valid mixed transaction rejected: '+str(receipt))
            old=struct.unpack('<I',bodies[4])[0]
            bodies[4][:]=struct.pack('<I',old+2*n)
            versions[4]+=1
            require(returned(e)==list(bodies[4]),'wrong counter/call count')
            require(set(receipt['changed'])=={105},'wrong changed objects')
        else:
            require(receipt['status'].startswith('Rejected(') and receipt['failure'] and receipt['failure']['code']==77,'not optional rule denial')
            require(not receipt['changed'] and returned(e) is None,'denied effects escaped')
        expected_after=[dict(id=101+i,value=digest_value(b,versions[i],types[genesis[i]['type_id']])) for i,b in enumerate(bodies)]
        for expected,prior in zip(expected_after,expected_before):expected['value']['owner']=prior['value']['owner']
        require(e['after']['objects']==expected_after,'after state/rollback mismatch')
        require(e['after']['bindings']==e['before']['bindings'],'unexpected owner binding')
        require(receipt['gas']>0 and e['before']['gas']['balance']-e['after']['gas']['balance']==receipt['gas'],'bad gas settlement')
        require(receipt['fee']['amount']==receipt['gas'],'fee mismatch')
        require(e['after']['gas']['version']==e['before']['gas']['version']+1,'gas version mismatch')
        results.append(dict(role=spec['role'],allowed=allow,service_ns=raw['e07_service_ns'],cpu_ns=raw['g3_thread_cpu_ns'],gas=receipt['gas']))
    require(len(results)==len(req['vectors'][0]['recipe']['steps']),'incomplete sample sequence')
    return dict(status='PASS',raw_sha256=sha(directory/'raw.jsonl'),results=results)

def cell(build,out,placement,point,block,steps,probe='off',cpu=None):
    out=Path(out);out.mkdir(parents=True,exist_ok=False)
    req=request(build,placement,point['S'],point['R'],point['N'],block,steps,probe)
    write(out/'request.json',req)
    binary=Path(build)/(('host' if placement=='host-reference' else 'plain')+'-'+probe+'-driver')
    argv=(["taskset","-c",str(cpu)] if cpu is not None else [])+[binary,'--control-sequence',out/'request.json',out/'raw.jsonl']
    command(['env', '-u', 'TXPLANE_CACHE_ROOT', *argv], ROOT, out, timeout=1800)
    result=verify(out);write(out/'verification.json',result);return result

def run(build,out,profile='quick',cpu=None,selected=None,*,sampling_revision=2):
    build=Path(build).resolve();out=Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    points=matrix()
    if selected:points=[p for p in points if p['id'] in selected]
    require(points and (not selected or len(points)==len(set(selected))),'unknown selected point')
    require(profile in ('quick','paper') and sampling_revision in (1,2), 'unknown G3 mixed sampling protocol')
    blocks,steady=(12,100 if sampling_revision==1 else 20) if profile=='paper' else (4,10)
    revision=sampling_revision if profile=='paper' else 1
    steps=[('cold',None)]+[('warmup',None)]*2+[('steady',None)]*steady
    write(out/'plan.json',dict(schema='txplane.e07.g3-mixed-plan.v3' if revision==2 else 'txplane.e07.g3-mixed-plan.v2',
        **(dict(sampling_revision=2) if revision==2 else {}),profile=profile,blocks=blocks,steady=steady,cpu=cpu,
        build=os.path.relpath(build,out),build_sha256=sha(build/'resolved.json'),points=points,
        formal_timing_eligible=False,implementation=json.loads((build/'resolved.json').read_text()).get('implementation'),
        note='Implementation identity is sealed by build_sha256; no historical paper admission is reused.'))
    # Gates before timing, all positions: deny the last of four calls after
    # tentative writes, verify exact rollback, then recover in the same Factory.
    for p in PLACEMENTS:
        cell(build,out/'gates'/p,p,dict(S=1024,R=1,N=4),0,[('negative',3),('recovery',None)],cpu=cpu)
    records=[]
    for block in range(blocks):
        for point in points:
            for place in placement_order(block):
                relative=Path(f'block-{block:02}')/point['id']/place
                result=cell(build,out/relative,place,point,block,steps,cpu=cpu)
                warm=[r for r in result['results'] if r['role']=='steady']
                records.append(dict(point=point['id'],placement=place,block=block,directory=str(relative),
                    service_ns=statistics.median(r['service_ns'] for r in warm),cpu_ns=statistics.median(r['cpu_ns'] for r in warm),
                    gas=statistics.median(r['gas'] for r in warm),cold_ns=result['results'][0]['service_ns']))
                write(out/'progress.json',records)
                print(f"{block+1}/{blocks} {point['id']} {place}: {records[-1]['service_ns']/1e6:.3f} ms",flush=True)
    summary=[]
    for point in points:
        entry=dict(point)
        for place in PLACEMENTS:
            samples=[r for r in records if r['point']==point['id'] and r['placement']==place]
            ns=statistics.median(r['service_ns'] for r in samples)
            entry[place]=dict(warm_ms=ns/1e6,tps=1e9/ns,gas=statistics.median(r['gas'] for r in samples),
                cold_ms=statistics.median(r['cold_ns'] for r in samples)/1e6)
        summary.append(entry)
    write(out/'summary.json',dict(status='PASS',scope='mixed-v2 paired exploratory rerun',profile=profile,blocks=blocks,steady=steady,
        formal_timing_eligible=False,scenarios=summary,transaction_count=len(records)*(3+steady)+8))
    return out

if __name__=='__main__':
    from experiment_profile import protocol_profile, public_profile
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prepare','run','verify','matrix','smoke'))
    p.add_argument('--build',type=Path);p.add_argument('--output',type=Path);p.add_argument('--profile',type=public_profile, choices=('quick','full'),default='quick')
    p.add_argument('--probe',choices=('off','count','trace'),default='off');p.add_argument('--cpu',type=int)
    p.add_argument('--points',nargs='+');p.add_argument('--resume',action='store_true');a=p.parse_args()
    a.profile = protocol_profile(a.profile)
    if a.action=='matrix':print(json.dumps(matrix(),indent=2))
    elif a.action=='prepare':
        from e07_g3_synthetic import prepare
        print(prepare(a.output,1024,a.probe,True,mixed=True,resume=a.resume))
    elif a.action=='verify':print(json.dumps(verify(a.output),indent=2))
    elif a.action=='smoke':
        for place in PLACEMENTS:
            print(place,cell(a.build,a.output/place,place,dict(S=1024,R=1,N=4),0,[('sample',None),('negative',3),('recovery',None)],probe=a.probe,cpu=a.cpu)['status'],flush=True)
    else:print(run(a.build,a.output,a.profile,a.cpu,a.points))
