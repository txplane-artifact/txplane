"""G5 frame-reuse workload, production requests and receipt checks."""
import json
from pathlib import Path

from e07_g5_p0 import BUDGET, GAS_LIMIT, request, sha
from e07_g5_scenarios import scene, validate_scene
from t6_scan import require


def features(variant):
    if variant == 'clean':return ['software-mmu-only']
    policy,probe=variant.split('-')
    return ['software-mmu-only','e07-lifetime-'+policy]+([]if probe=='off'else['workload-measurement','e07-probe-'+probe])


def configuration(diagnostic):
    from execution_protocol import configuration as cfg
    v=cfg(42,diagnostic,instrumented=diagnostic)
    v['engine']['interpreter_loop']='reference-with-step-quiet';v['engine']['vm_logging']='quiet'
    return v


def make_request(build,variant,identity,argument,*,diagnostic,control=None,repetitions=3):
    a=json.loads((build/variant/'artifacts.json').read_text())
    roles=(['warmup','warmup','measure']if repetitions==3 else['warmup']*3+['measure']*100)
    req=request(a,identity,[(argument,GAS_LIMIT,r,'Committed')for r in roles],diagnostic=diagnostic)
    req['execution']['configuration']=configuration(diagnostic)
    if control and control[1]!='G5':
        control_build,kind=control;req['bpa']=str(control_build/'minimal-fib.bpa');req['bpa_sha256']=sha(control_build/'minimal-fib.bpa')
        for s in req['steps']:s.update(module='root_a',function='minimal'if kind=='minimal'else'fib10',entry_id=0 if kind=='minimal'else 1)
    return req


def validate_actual_scene_name(name,payload_hex,receipt):
    actual=scene(payload_hex)
    require(actual['slug'] in Path(name).name and receipt['cross_domain_calls']==actual['N'],
        'scene name differs from actual full N/D or CALL count')
    return actual


def projection(row):
    from domain_oracle import canonical_receipt
    decoded=canonical_receipt(row['receipt'])
    # Host diagnostic trace and physical residency are deliberately outside the
    # business projection. Independent canonical decoding still validates them.
    return {k:v for k,v in decoded.items()if k not in ('trace','peak_memory_bytes')}


def verify_output(side,build,variant,*,diagnostic,control=None,budget=None,backend="software-mmu"):
    require(backend in ("software-mmu","host-mmu"), "unknown expected backend")
    from domain_oracle import canonical_receipt, observation
    from e07_g5_historical import frames
    from e07_g5_oracle import verify, VALUE
    from e07_g5_p2 import verify_guards
    from e07_g5_p4 import backing_check, reset_check
    req=json.loads((side/'request.json').read_text());raw=json.loads((side/'output.json').read_text())
    require(raw['request_sha256']==sha(side/'request.json')and raw['driver_sha256']==sha(build/variant/'driver'),'request/driver mismatch')
    require(raw['kernel_sha256']==req['kernel_sha256']and raw['bpa_sha256']==req['bpa_sha256'],'guest drift')
    require(raw['terminal_status']=='completed'and raw['fallback_count']==0 and raw['configuration']==req['execution']['configuration'],'execution/configuration failed')
    require(raw['configuration']['engine']['memory_backend']==backend and raw['configuration']['engine']['vm_logging']=='quiet','unexpected backend/logging')
    require(raw['objects_before']==raw['objects_after']==[],'business state drift')
    require(len(raw['transactions'])==len(req['steps'])+1 and raw['transactions'][0]['receipt']['status']=='Committed','missing/deployment rejected')
    projections=[];scenes=[]
    for step,row in zip(req['steps'],raw['transactions'][1:]):
        r=row['receipt'];p=projection(row);require(r['status']=='Committed'and r['raw_status']=='Committed','business rejected')
        require(row['payload_hex']==step['payload_hex']and row['resource_limit']==GAS_LIMIT,'actual input/budget drift')
        if control:
            kind=control;require(r['cross_domain_calls']==0,'control unexpectedly crossed domains')
            expected=7 if kind=='minimal'else 55
            require(int.from_bytes(bytes.fromhex(step['payload_hex']),'little')==(0 if kind=='minimal'else 10),'control argument differs')
            ident=dict(name=('minimal return'if kind=='minimal'else'Fib10')+' (N=0, D=1)',N=0,D=1)
        else:
            ident=validate_actual_scene_name(side.name,step['payload_hex'],r)
            expected=(VALUE*ident['N'])&0xffffffff
        require(r['returned_hex']==expected.to_bytes(4,'little').hex(),'independent business result mismatch')
        require(not r['changed_objects']and not r['created_objects']and not r['deleted_objects']and not r['events']and not r['failure'],'unexpected business effects')
        require(row['fee_settlement']['gas_used']==r['gas_consumed']==row['fee_settlement']['fee_amount']==p['fee']['amount'],'Gas/Fee mismatch')
        require(row['service_end_ns']>row['service_start_ns'],'invalid service clock')
        if diagnostic:
            obs=observation(r);require(obs==r['workload_observation'],'canonical observer mismatch')
            require(validate_scene(step,r,frames(obs))==ident,'actual complete N/D differs')
            verify_guards(raw,row,ident['argument'],json.loads((build/'guard-ranges.json').read_text()))
            backing_check(raw,row,json.loads((build/'data-ranges.json').read_text()),variant.split('-')[0])
        else:
            require('workload_observation'not in r and not any('txplane-workload-observation' in t for t in r['trace']),'off emitted workload diagnostic')
        projections.append(p);scenes.append(dict(scene=ident))
    if diagnostic:
        verify(raw,req,json.loads((build/'data-ranges.json').read_text()),json.loads(BUDGET.read_text()) if budget is None else budget,backing_policy=variant.split('-')[0],ancestor_resume=True)
        reset_check(raw,variant.split('-')[0]);counts=raw['e07_cleanup_observation']
        require(counts['probe_mode']==variant.split('-')[1]and counts['cleanup_policy']=='dirty-pages','probe compiled mode differs')
        require(sum(counts['paths'][p]['calls']for p in ('cold','resident','store'))>0,'no actual cleanup probes')
        if variant.endswith('trace'):
            require(counts['dropped_events']==0 and counts['event_limit']==65536,'trace truncated')
            for path in ('cold','resident','store'):
                events=[e for e in counts['events']if e['path']==path]
                require(sum(e['operation']=='reset_recipe'for e in events)==counts['paths'][path]['reset_pages'],'trace recipe/count mismatch')
                require(sum(e['operation']=='frozen_dirty'for e in events)==counts['paths'][path]['dirty_pages'],'trace dirty/count mismatch')
    else:require('e07_cleanup_observation'not in raw,'off emitted cleanup probes')
    return dict(projections=projections,scenes=scenes,services=[r['service_end_ns']-r['service_start_ns']for r in raw['transactions'][1:]],raw=raw)
