"""R08 G5 success / root panic / recovery, including the no-observer arm."""
from domain_oracle import canonical_receipt,deployment_receipt,observation
from e05_experiment import read,require
from e07_g5_oracle import VALUE,verify as positive
from e07_g5_p2 import verify_guards
from e07_g5_p4 import backing_check,reset_check,check_terminal_frames
from e07_g5_scenarios import scene,validate_scene
from e07_g5_wire import check_wire


def verify(raw,request,build,job):
    backend,probe,policy=job['backend'],job['probe'],job['variant']
    cfg=request['execution']['configuration'];steps=request['steps'];rows=raw['transactions']
    require(raw['terminal_status']=='completed' and raw['fallback_count']==0 and
        raw['configuration']==cfg and cfg['engine']['memory_backend']==backend and
        cfg['engine']['interpreter_loop']=='reference-with-step-quiet','G5 runtime/configuration differs')
    require(len(rows)==4 and len(steps)==3 and
        [s['expected'] for s in steps]==['Committed','UserPanic77','Committed'], 'G5 recovery sequence incomplete')
    require(raw['objects_before']==raw['objects_after']==[] and
        raw['activation']['active_hex']==raw['activation']['final_hex'],'G5 durable state changed')
    deployment_receipt(rows[0]['receipt'])
    identity=scene((3).to_bytes(4,'little').hex());budget=read(build/'budget.json')
    symbols=read(build/'p4/data-ranges.json');guards=read(build/'p4/guard-ranges.json')
    require([s['role'] for s in steps]==['measure','measure','recovery'], 'G5 workload wire roles differ')
    genesis=dict(id=90,owner=42,type_id=7,version=0,balance=2**64-1)
    require(raw['gas_before']==genesis,'G5 fee genesis differs')
    cursor=dict(genesis)
    for index,(step,row) in enumerate(zip(steps,rows[1:])):
        receipt=canonical_receipt(row['receipt']);failure=index==1
        require(row['payload_hex']==step['payload_hex']==(3).to_bytes(4,'little').hex() and
            row['resource_limit']==step['resource_limit']==budget['gas_limit'], 'G5 input/budget differs')
        require(row['role']==step['role'] and not row['imports'] and
            row['objects_before']==row['objects_after']==([] if probe!='off' else None) and
            all(not receipt[k] for k in ('changed_objects','created_objects','deleted_objects','events','events_hex')),
            'G5 panic or recovery published an unintended effect')
        require(receipt['cross_domain_calls']==3,'G5 failed before the complete B/C/B scene')
        if failure:
            detail=receipt['failure']
            require(receipt['status']=='Rejected' and receipt['rejection_code']==13 and detail is not None and
                detail['kind']=='UserPanic' and detail['error_code']==77 and detail['source_frame_id']==0 and
                not row['receipt']['returned_hex'],'G5 root panic attribution differs')
        else:
            require(receipt['status']=='Committed' and receipt['failure'] is None and
                row['receipt']['returned_hex']==((VALUE*3)&0xffffffff).to_bytes(4,'little').hex(),
                'G5 independent checksum or continuation differs')
        gas=receipt['gas_consumed']
        require(0<gas<=step['resource_limit'] and receipt['fee']==dict(object_id=90,gas_used=gas,amount=gas)
            and row['fee_settlement']==dict(gas_object_id=90,gas_used=gas,fee_amount=gas),
            'G5 canonical fee/settlement differs')
        after=dict(cursor,balance=cursor['balance']-gas,version=cursor['version']+1)
        if probe=='off':
            require(row['gas_before'] is None and row['gas_after'] is None,
                    'G5 production path unexpectedly read per-transaction state')
        else:
            require(row['gas_before']==cursor and row['gas_after']==after,
                    'G5 diagnostic ledger/fee continuity differs')
        cursor=after
        if probe=='off':
            require('workload_observation' not in row['receipt'] and not any(
                s.startswith('txplane-workload-observation') for s in receipt['trace']), 'G5 off emitted observers')
        else:
            observed=observation(row['receipt'])
            require(observed==row['receipt']['workload_observation'],'G5 observer differs from canonical receipt')
            history=check_wire(observed,budget)
            require(validate_scene(step,row['receipt'],history)==identity,'G5 observed N/D differs')
            check_terminal_frames(history,step['expected'])
            if failure:
                require(detail['source_contract_handle']==history[0][1] and
                    observed['security_invocations']['calls']==[],'G5 panic reached the success policy')
            verify_guards(raw,row,3,guards)
            backing_check(raw,row,symbols,policy)
    require(raw['gas_after']==cursor,'G5 endpoint fee conservation differs')
    if probe!='off':
        # Existing semantic oracle also proves full positive canaries and
        # physical backing lifetimes; the failed row retains its own checks.
        positive(raw|dict(transactions=[rows[0],rows[1],rows[3]]),
            request|dict(steps=[steps[0],steps[2]]),symbols,budget,backing_policy=policy,ancestor_resume=True)
        reset_check(raw,policy)
        counts=raw['e07_cleanup_observation']
        require(counts['probe_mode']==probe and counts['cleanup_policy']=='dirty-pages','G5 compiled probe differs')
        if probe=='trace':
            require(counts['dropped_events']==0 and counts['event_limit']==65536,'G5 trace truncated')
            for path in ('cold','resident','store'):
                events=[e for e in counts['events'] if e['path']==path]
                require(sum(e['operation']=='reset_recipe' for e in events)==counts['paths'][path]['reset_pages'] and
                    sum(e['operation']=='frozen_dirty' for e in events)==counts['paths'][path]['dirty_pages'],
                    'G5 trace/count discrepancy')
        return {p:{k:v for k,v in c.items() if not k.endswith('_ns')} for p,c in counts['paths'].items()}
    require('e07_cleanup_observation' not in raw,'G5 off emitted cleanup instrumentation')
    return None
