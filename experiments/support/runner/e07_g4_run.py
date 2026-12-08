"""R05 real execution adapters and detached business-state verification."""
import hashlib
import json
import os
from pathlib import Path
import statistics
import struct
import sys

from e05_comp import command, write
from e07_security import ROOT, sha
from e07_security_oracle import transcript
from real_evidence import require, returned
from e07_mixed_compute import registered_types
from e07_g4_catalog import CASE, ROUTES, PLACEMENTS, roles, registration, DIAGNOSTICS
from e07_g4_model import data_objects, payload, expected_result, resource_preflight, NEGATIVES, verify_coin_import_capacity, negative_failure


def build_manifest(build):
    build=Path(build).resolve();manifest=json.loads((build/'resolved.json').read_text())
    require(manifest.get('schema') in ('txplane.e07.g4-build.v1','txplane.e07.g4-build.v2'),'not an R05 build')
    for name,digest in manifest['files'].items():
        require(not Path(name).is_absolute() and '..' not in Path(name).parts
            and (build/name).resolve().is_relative_to(build) and sha(build/name)==digest,'artifact changed: '+name)
    return manifest


def function_request(build,route,point,block,steps,probe='off'):
    build=Path(build).resolve();manifest=build_manifest(build)
    require(manifest['compiled_probe']==probe,'probe/build mismatch')
    s,r,n=point['S'],point['R'],point['N'];data=data_objects(s,block)
    def item(name):return dict(path=str(build/name),sha256=sha(build/name))
    artifacts=dict(kernel=item(f'function-{route}.elf'),symbols=item(f'function-{route}-symbols.txt'),
        guest_bpa=item('function.bpa'),security_modules=[],security_builtins=[])
    if route=='C':artifacts['function_module']=item('synthetic-function.txar')
    recipe=[]
    for index,step in enumerate(steps):
        role,mode=step[:2];calls=step[2] if len(step)>2 else n
        recipe.append(dict(role=role,module='e07_a',function='run',
            payload_hex=payload(data,r,calls,block,index,mode).hex(),
            objects=[dict(id=101+i,access='write' if i==4 else 'read') for i in range(5)],
            limit=100000000,transaction_id=1000+index))
    objects=[dict(id=101+i,version=1,owner=42,type_id=61450,data_hex=b.hex()) for i,b in enumerate(data)]
    objects.append(dict(id=105,version=1,owner=42,type_id=61451,data_hex=bytes(16).hex()))
    return dict(schema='txplane.control-sequence.request.v1',run_id=f'R05-{route}-{s}-{r}-{n}-{block}',seed=block,
        artifacts=artifacts,profile='quick',compact_state=True,genesis=dict(objects=objects,
            gas=dict(id=90,version=1,owner=42,balance=1000000000000),caller=42),
        runner_config=dict(max_resource_limit=100000000,block_height=100,epoch=1,timestamp=1),
        vectors=[dict(id=f'FUNCTION-{s}-{r}-{n}',family='e07-g4-r05-defined-writer' if manifest['schema'].endswith('.v2') else 'e07-g4-r05',case_ids=[CASE],
            path_targets=[],probe=probe,trace_scope='full',setup='history',
            recipe=dict(steps=recipe,parameters=dict(S=s,R=r,N=n)))],
        contract_id='w-synthetic-function-v1',contract_sha256=sha(build/'workspace-function/guest.rs'),
        plan_sha256=sha(Path(__file__)))


def digest(body,version,kind):
    return dict(owner='account:42',version=version,type=kind,byte_len=len(body),
        bytes_sha256=hashlib.sha256(body).hexdigest(),prefix_hex=body[:4].hex())


def verify_function(directory,build=None,route=None,*,original_build=None,backend="software-mmu"):
    require(backend in ("software-mmu","host-mmu"), "unknown expected backend")
    directory=Path(directory);rows,req=transcript(directory/'raw.jsonl',directory/'request.json')
    require(rows[0]['memory_backend']==backend and rows[0]['interpreter_loop']=='reference-with-step-quiet',
        'unexpected runtime/backend')
    vector=req['vectors'][0];probe=vector['probe']
    require(req['runner_config']==dict(max_resource_limit=100000000,block_height=100,epoch=1,timestamp=1)
        and req['genesis']['caller']==42 and req['genesis']['gas']==dict(id=90,version=1,owner=42,balance=1000000000000),
        'FUNCTION common runner budget/genesis changed')
    require(vector['setup']=='history' and vector['trace_scope']=='full'
        and rows[0]['capabilities']['history_restore_between_steps'] is False
        and rows[0]['capabilities']['expected_predicates_executed'] is False,
        'FUNCTION must retain the live Factory and use a detached oracle')
    initialization=rows[1]['initialization']
    require(initialization['setup']=='history' and initialization['fresh_factory'] is True
        and initialization['snapshot_equal'] is True
        and initialization['factory_initial']==dict(engine_counts=[0,0],image_page_counts=[0,0,0],module_links=0),
        'FUNCTION sequence did not start with a fresh Factory')
    if build is not None:
        build=Path(build).resolve();manifest=build_manifest(build)
        locator=Path(original_build) if original_build is not None else build
        require(locator.is_absolute() and '..' not in locator.parts,'invalid original FUNCTION build locator')
        require(route in ROUTES and manifest['compiled_probe']==probe,'wrong frozen placement/probe')
        names=dict(kernel=f'function-{route}.elf',symbols=f'function-{route}-symbols.txt',guest_bpa='function.bpa')
        if route=='C':names['function_module']='synthetic-function.txar'
        require(req['artifacts']==dict(
            **{k:dict(path=str(locator/name),sha256=manifest['files'][name]) for k,name in names.items()},
            security_modules=[],security_builtins=[]),'FUNCTION request uses different artifacts')
        require(rows[0]['capabilities']['compiled_host_rules']==(['SyntheticFunctionV1'] if route=='B' else []),
            'unexpected compiled native rule set')
    require(rows[0]['capabilities']['compiled_g3_probe']==probe,'compiled probe differs')
    genesis=req['genesis']['objects'];bodies=[bytes.fromhex(x['data_hex']) for x in genesis]
    versions=[x['version'] for x in genesis]
    require(len(bodies)==5 and [o['id'] for o in genesis]==list(range(101,106)),'wrong genesis identities')
    require(bodies[:4]==data_objects(vector['recipe']['parameters']['S'],req['seed']), 'noncanonical input bytes')
    require([o['type_id'] for o in genesis]==[61450]*4+[61451] and bodies[-1]==bytes(16)
        and all(o['version']==1 and o['owner']==42 for o in genesis),'wrong initial type/version/ownership')
    bound = vector['family'] == 'e07-g4-r05-defined-writer'
    require(bound or vector['family'] == 'e07-g4-r05', 'unknown G4 function workload')
    types = registered_types(rows[0]['seed_deployment'], (61450,61451)) if bound else {61450:61450, 61451:61451}
    executions=rows[1]['executions'];steps=vector['recipe']['steps']
    require(len(executions)==len(steps),'incomplete transaction history')
    results=[];previous=None
    for transaction_index,(raw,spec) in enumerate(zip(executions,steps)):
        require(set(spec)=={'role','module','function','payload_hex','objects','limit','transaction_id'}
            and spec['module']=='e07_a' and spec['function']=='run' and spec['limit']==100000000
            and spec['objects']==[dict(id=101+i,access='write' if i==4 else 'read') for i in range(5)],
            'FUNCTION authority, transaction budget or history controls changed')
        require(raw['cache_boundary'] is None and raw['fault'] is None and raw['fault_hits']==0,
            'FUNCTION history injected a fault or replaced the Factory')
        require('execution' in raw,'submission failed before guest execution')
        e=raw['execution'];rec=e['receipt'];control=bytes.fromhex(spec['payload_hex'])
        s,r,n,nonce,mode,initial,*_=struct.unpack('<70I',control)
        parameters=vector['recipe']['parameters']
        require((s,r)==(parameters['S'],parameters['R']) and
            n==(1 if spec['role']=='recovery' and parameters['N'] in (51,64) else parameters['N']),
            'FUNCTION axes differ from the registered cell')
        require(control==payload(bodies[:4],r,n,req['seed'],transaction_index,mode)
            and spec['transaction_id']==1000+transaction_index,'control seed or transaction order changed')
        expected=expected_result(bodies[:4],control)
        require(raw['role']==spec['role'] and rec['transaction']==spec['transaction_id'],'transaction identity/role mismatch')
        before=[dict(id=101+i,value=digest(body,versions[i],types[genesis[i]['type_id']])) for i,body in enumerate(bodies)]
        require(e['before']['objects']==before,'input content/version/ownership mismatch')
        if previous is None:require(e['before']['gas']==req['genesis']['gas'],'initial gas state differs')
        if previous is not None:require(e['before']==previous,'history discontinuity, including fee state')
        require(not any(rec[k] for k in ('created','deleted','events')),'unexpected object/event inventory')
        if probe=='off':require(all(not value for value in e['observations'].values()),'off path installed observers')
        classification='Committed';capacity_witness=None
        if spec['role']=='capacity-rejection':
            require(mode==0 and n in (51,64),'unregistered capacity rejection')
            require(rec['status']=='Rejected(InvalidEffect)' and rec['failure']==
                dict(code=0xffffffff,contract=1,frame=51,kind=3,message=[]),'not the Grant capacity boundary')
            if probe=='trace':
                require(build is not None and route in ROUTES,'capacity trace requires sealed build')
                from e07_g3_capacity import grant_counts
                # Root grants appear one at a time; the child publishes a
                # whole argument vector only if every requested row fits.
                width = len(spec['objects'])
                require(width == 5, 'G4 capacity fixture must pass five objects')
                widths = [1] * width + [width] * ((256 - width) // width)
                observed=grant_counts(e,rows[1],Path(build),'function-'+route,
                                      publication_widths=widths if bound else None)
                # CandidateGrants checks all five proposed IDs before this
                # CALL publishes any new Grant: 5 root + 50*5 child rows.
                require(observed['capacity']==256 and observed['peak']==5*(1+50)
                    and observed['peak']+5>observed['capacity'],'Grant batch admission boundary not observed')
                capacity_witness=dict(capacity=256,peak=255,next_call_grants=5,remaining_rows=1,
                    rejection_frame=51,provenance=observed['provenance'])
            classification='CAPACITY_REJECTION'
        elif mode:
            require(rec['status']=='Rejected(InvalidEffect)' and rec['failure']==negative_failure(mode,n),
                'wrong rejection kind, cause or final B-frame identity')
            classification='EXPECTED_REJECTION'
        else:
            require(rec['status']=='Committed' and rec['failure'] is None,'valid FUNCTION rejected: '+str(rec))
            require(type(raw['e07_service_ns']) is int and raw['e07_service_ns']>0,'invalid successful service time')
            require(returned(e)==list(expected) and rec['changed']==[105],'USER readback or write set differs')
            bodies[-1]=expected;versions[-1]+=1
        if classification!='Committed':
            require(not rec['changed'] and returned(e) is None,'failed effects escaped')
        after=[dict(id=101+i,value=digest(body,versions[i],types[genesis[i]['type_id']])) for i,body in enumerate(bodies)]
        require(e['after']['objects']==after and e['after']['bindings']==e['before']['bindings'],'object writeback/rollback differs')
        require(rec['gas']>0 and e['before']['gas']['balance']-e['after']['gas']['balance']==rec['gas'],'fee amount mismatch')
        require(rec['fee']['amount']==rec['gas'] and e['after']['gas']['version']==e['before']['gas']['version']+1,'fee/version mismatch')
        previous=e['after']
        wiring=None
        if probe=='trace':
            require(route in ROUTES,'trace requires the sealed placement identity')
            from e07_g4_trace import function as trace_function
            wiring=trace_function(e,control,route,raw['e07_service_ns'],classification=='CAPACITY_REJECTION')
        results.append(dict(role=spec['role'],classification=classification,
            service_ns=raw['e07_service_ns'] if classification=='Committed' else None,
            gas=rec['gas'],result_hex=bodies[-1].hex(),objects=after,wiring=wiring))
        if capacity_witness is not None:results[-1]['capacity_witness']=capacity_witness
    return dict(status='PASS',raw_sha256=sha(directory/'raw.jsonl'),results=results)


def execute(argv,out,cpu=None):
    argv=(["taskset","-c",str(cpu)] if cpu is not None else [])+list(argv)
    command(['env','-u','TXPLANE_CACHE_ROOT',*argv],ROOT,out,timeout=1800)


def function_cell(build,out,route,point,block,steps,probe='off',cpu=None):
    out=Path(out);out.mkdir(parents=True,exist_ok=False)
    write(out/'request.json',function_request(build,route,point,block,steps,probe))
    execute([Path(build)/f'function-{route}-driver','--control-sequence',out/'request.json',out/'raw.jsonl'],out,cpu)
    result=verify_function(out,build,route);write(out/'verification.json',result);return result


def coin_request(build,route,op,n,profile='quick',diagnostic=False,kernel=None,*,sampling_revision=1):
    build=Path(build).resolve();build_manifest(build)
    bpa=build/('coin-cross.bpa' if op>=30 else 'coin.bpa');elf=Path(kernel) if kernel else build/f'coin-{route}.elf'
    return coin_artifact_request(bpa,elf,build/'coin-function.txar' if route=='C' else None,op,n,profile,diagnostic,sampling_revision=sampling_revision)


def coin_artifact_request(bpa,elf,module,op,n,profile,diagnostic,*,sampling_revision=1):
    from e07_g4_catalog import roles
    population=roles(profile,sampling_revision)
    return dict(schema='txplane.e07.coin-sequence.v2',bpa=str(bpa),bpa_sha256=sha(bpa),
        kernel=str(elf),kernel_sha256=sha(elf),coin_module=str(module) if module is not None else None,
        coin_module_sha256=sha(module) if module is not None else None,
        operation=op,count=n,measured_transactions=population.count('measure'),
        warmup_transactions=population.count('warmup'),resource_limit=50000000,diagnostic=diagnostic)


def verify_coin(directory,build=None,route=None,kernel=None,*,original_build=None,artifact_resolver=Path,backend="software-mmu"):
    require(backend in ("software-mmu","host-mmu"), "unknown expected backend")
    directory=Path(directory);raw=json.loads((directory/'raw.json').read_text());req=json.loads((directory/'request.json').read_text())
    for key in ('schema','operation','count','diagnostic','bpa_sha256','kernel_sha256'):
        require(raw[key]==req[key],'Coin request/raw mismatch: '+key)
    op,n=req['operation'],req['count'];wiring=None
    require(raw['backend']==backend and raw['formal_loop']=='reference-with-step-quiet','wrong Coin runtime')
    require(raw['fallback_count']==0,'Coin fallback')
    if not req['diagnostic']:require(not any(raw['probe_compiled'].values()),'Coin off contains observers')
    if build is not None:
        require(req['measured_transactions'] in (1,20,100), 'unregistered Coin sample count')
        profile='paper' if req['measured_transactions'] in (20,100) else 'quick'
        revision=2 if req['measured_transactions']==20 else 1
        expected=coin_request(build,route,op,n,profile,req['diagnostic'],kernel,sampling_revision=revision)
        if original_build is not None:
            locator=Path(original_build)
            require(locator.is_absolute() and '..' not in locator.parts,'invalid original Coin build locator')
            for name in ('kernel','bpa','coin_module'):
                if expected[name] is not None:
                    expected[name]=str(locator/Path(expected[name]).relative_to(Path(build).resolve()))
        require(req==expected,'Coin request differs from frozen build')
        driver=Path(build)/('coin-diagnostic-driver' if req['diagnostic'] else 'coin-driver')
        require(raw['driver_sha256']==sha(driver),'Coin producer identity differs')
    if op<20:
        from e07_coin import verify
        if not verify_coin_import_capacity(raw):verify(raw)
        for row in raw['transactions']:
            batch=row['batch'];base=10000+batch*128
            if row['receipt']['status']!='Committed':
                # Independently reconstruct the original business objects;
                # rollback_equal alone is a producer claim, not the oracle.
                slots=n if op==1 else n+1 if op==3 else 1
                expected=[dict(id=base+i,version=0,type=0x434f0001,owner='account:42',
                    data_hex=(b'E7G4'+batch.to_bytes(4,'little')+i.to_bytes(4,'little')+bytes(20)+
                        (1000 if op in (1,2) or i==0 else 1).to_bytes(8,'little')).hex()) for i in range(slots)]
                require(row['after']==expected and not any(row['receipt'][k] for k in
                    ('changed_objects','created_objects','deleted_objects','events','events_hex')),
                    'capacity rejection changed original Coin identity/amount/owner/version')
                if op==2 and n==64:
                    require(build is not None,'split capacity requires a sealed budget')
                    budget=json.loads((Path(build)/'build-options.json').read_text())['configuration']['projections']['abi']
                    capacity=budget['protocol.objects.max_distinct_objects_per_tx']
                    require(capacity==64 and row['receipt']['kcalls']==capacity-1,
                        'split failed before the registered object identity boundary')
                    if req['diagnostic']:
                        from e07_g4_trace import coin_split_capacity
                        wiring=coin_split_capacity(raw,route,capacity)
                continue
            created=sorted(row['receipt']['created_objects'])
            for obj in row['after']:
                if obj['id'] in created:
                    expected_uid=b'TxPlane/TXUID/v1'+(batch+2).to_bytes(8,'little')+(created.index(obj['id'])+1).to_bytes(8,'little')
                else:
                    expected_uid=b'E7G4'+batch.to_bytes(4,'little')+(obj['id']-base).to_bytes(4,'little')+bytes(20)
                require(bytes.fromhex(obj['data_hex'])[:32]==expected_uid,'Coin object UID differs from independent allocation/input rule')
    elif op<30:
        from e07_coin_reuse import verify
        verify(raw)
        if raw['diagnostic'] and op!=28:
            from e07_coin_reuse import verify_progress,verify_publication
            from e07_coin_traps import probe_sites,verify_traps
            route='C' if req['coin_module'] else 'B' if Path(req['kernel']).name=='coin-B.elf' else 'A'
            verify_progress(raw,route);verify_publication(raw)
            probe_bpa=Path(build)/'coin.bpa' if build is not None else artifact_resolver(req['bpa'])
            require(sha(probe_bpa)==req['bpa_sha256'],'Coin diagnostic BPA differs')
            verify_traps(raw,probe_sites(probe_bpa.read_bytes()))
    else:
        require(raw['fallback_count']==0,'Coin fallback')
        if not req['diagnostic']:require(not any(raw['probe_compiled'].values()),'Coin off contains observers')
        for row in raw['transactions']:
            batch=row['batch'];rec=row['receipt'];operation=(31 if batch==0 else 30) if op==35 else op
            good=operation==30
            uid=b'E7G4'+batch.to_bytes(4,'little')+bytes(24)
            expected=[dict(id=10000+batch*128,version=1 if good else 0,type=0x434f0001,
                owner='account:42',data_hex=(uid+(1000).to_bytes(8,'little')).hex())]
            require(row['after']==expected,'cross-domain identity/ownership/amount/conservation/rollback mismatch')
            require(not any(rec[k] for k in ('created_objects','deleted_objects','events','events_hex')),'temporary child or event leaked')
            if good:
                require(rec['status']=='Committed' and rec['failure'] is None and
                    rec['returned_hex']==n.to_bytes(4,'little').hex() and rec['changed_objects']==[10000+batch*128],
                    'cross-domain continuation did not complete')
            else:
                require(rec['status']=='Rejected' and row['rollback_equal'] is True and not rec['changed_objects'],
                    'cross-domain rejection escaped rollback')
                failure=rec['failure'];require(failure is not None,'cross-domain cause absent')
                child=operation in (31,32);panic=operation in (31,34)
                message=b'R05 abort with live child' if operation==31 else b'R05 abort after merge' if operation==34 else b''
                require(failure==dict(kind='UserPanic' if panic else 'SemanticError',
                    error_code=0x52550001 if panic else 0x434f1002,message_hex=message.hex(),
                    source_contract_handle=1 if child else 0,source_frame_id=n if child else 0),
                    'wrong Coin rejection cause or lifecycle frame')
        if req['diagnostic']:
            from e07_g4_trace import coin_cross
            route='C' if req['coin_module'] else 'B' if Path(req['kernel']).name=='coin-B.elf' else 'A'
            wiring=coin_cross(raw,route)
    require(len(raw['transactions'])==1+req['warmup_transactions']+req['measured_transactions']
        or (n==64 and len(raw['transactions'])==1),'incomplete Coin sample population')
    results=[]
    for row in raw['transactions']:
        good=row['receipt']['status']=='Committed'
        if good:require(type(row['service_end_ns']) is int and type(row['service_start_ns']) is int
            and row['service_end_ns']>row['service_start_ns'],'invalid successful Coin service time')
        results.append(dict(role=row['role'],classification='Committed' if good else
            'CAPACITY_REJECTION' if n==64 else 'EXPECTED_REJECTION',
            service_ns=row['service_end_ns']-row['service_start_ns'] if good else None,
            objects=row['after'],result_hex=row['receipt']['returned_hex']))
    return dict(status='PASS',raw_sha256=sha(directory/'raw.json'),results=results,wiring=wiring)


def coin_cell(build,out,route,op,n,profile='quick',diagnostic=False,cpu=None,kernel=None,*,sampling_revision=1):
    out=Path(out);out.mkdir(parents=True,exist_ok=False)
    write(out/'request.json',coin_request(build,route,op,n,profile,diagnostic,kernel,sampling_revision=sampling_revision))
    execute([Path(build)/('coin-diagnostic-driver' if diagnostic else 'coin-driver'),
        '--coin-sequence',out/'request.json',out/'raw.json'],out,cpu)
    result=verify_coin(out,build,route,kernel);write(out/'verification.json',result);return result


def semantic(result):
    return [{k:r[k] for k in ('role','classification','objects','result_hex')} for r in result['results']]


def legacy_request(build,route,scenario,*,original_build=None):
    build=Path(build).resolve();fixture=build/'legacy-cross'
    locator=Path(original_build) if original_build is not None else build
    require(locator.is_absolute() and '..' not in locator.parts,'invalid original lifecycle build locator')
    def original(path):return str(locator/path.relative_to(build))
    def item(path):return dict(path=original(path),sha256=sha(path))
    req=dict(schema='txplane.execution-lifecycle.request.v2',sequence_id=f'R05-legacy-{route}-{scenario}',
        bpa=original(fixture/'guest.bpa'),bpa_sha256=sha(fixture/'guest.bpa'),
        kernel=original(build/f'coin-{route}.elf'),kernel_sha256=sha(build/f'coin-{route}.elf'),
        memory_backend='software-mmu',scenario=scenario,diagnostics=False)
    if route=='C':req['coin_module']=item(build/'coin-function.txar')
    if scenario in (10,12):
        name='effect_guard' if scenario==10 else 'call_guard'
        req[name]=item(fixture/(name+'.txar'))
    return req


def verify_legacy(directory,build,route,scenario,*,original_build=None):
    from e07_g7_lifecycle import verify
    from e07_coin_r13_cross_domain import business
    directory,build=Path(directory),Path(build)
    req=json.loads((directory/'request.json').read_text());raw=json.loads((directory/'raw.json').read_text())
    require(req==legacy_request(build,route,scenario,original_build=original_build),'legacy cross-domain request changed')
    require(raw['request_sha256']==sha(directory/'request.json') and raw['driver_sha256']==sha(build/'coin-driver'),
        'legacy request/driver identity differs')
    require(raw['compiled']==dict(reference_paths=False,execution_mode='production',probe_mode='off'),
        'legacy Coin gate must use production execution organization')
    receipts=verify(raw,req)
    return dict(status='PASS',raw_sha256=sha(directory/'raw.json'),projection=business(raw,receipts))


def legacy_cell(build,out,route,scenario,cpu=None):
    out=Path(out);out.mkdir(parents=True,exist_ok=False)
    write(out/'request.json',legacy_request(build,route,scenario))
    execute([Path(build)/'coin-driver','--execution-lifecycle-sequence',out/'request.json',out/'raw.json'],out,cpu)
    result=verify_legacy(out,build,route,scenario);write(out/'verification.json',result);return result


def gates(build,out,cpu=None):
    build,out=Path(build).resolve(),Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    manifest=build_manifest(build);probe=manifest['compiled_probe'];records=[]
    point=dict(S=1024,R=1,N=8)
    for route in ROUTES:
        for mode in (0,*NEGATIVES):
            steps=[('negative',mode),('recovery',0)] if mode else [('continuation',0),('recovery',0)]
            rel=f'function/{route}/mode-{mode}'
            result=function_cell(build,out/rel,route,point,0,steps,probe,cpu)
            records.append(dict(family='function',route=route,mode=mode,directory=rel,projection=semantic(result)))
        for s,r,n in (*DIAGNOSTICS,(1024,1,50),(1024,1,51)):
            capacity=n in (51,64)
            steps=[('capacity-rejection',0),('recovery',0,1)] if capacity else [('endpoint',0)]
            rel=f'endpoints/{route}/{s}-{r}-{n}'
            result=function_cell(build,out/rel,route,dict(S=s,R=r,N=n),0,steps,probe,cpu)
            records.append(dict(family='endpoint',route=route,point=[s,r,n],directory=rel,projection=semantic(result)))
        for n in (1,4,8):
            for op in tuple(range(20,29))+(tuple(range(30,36)) if n!=4 else ()):
                rel=f'coin/{route}/{op}-{n}'
                result=coin_cell(build,out/rel,route,op,n,diagnostic=probe!='off',cpu=cpu)
                records.append(dict(family='coin',route=route,operation=op,N=n,directory=rel,projection=semantic(result)))
        for op in (1,2,3):
            rel=f'coin-capacity/{route}/{op}-64'
            result=coin_cell(build,out/rel,route,op,64,diagnostic=probe!='off',cpu=cpu)
            records.append(dict(family='coin-capacity',route=route,operation=op,N=64,directory=rel,projection=semantic(result)))
        for scenario in range(13):
            rel=f'legacy-cross/{route}/{scenario}'
            result=legacy_cell(build,out/rel,route,scenario,cpu)
            records.append(dict(family='legacy-cross',route=route,scenario=scenario,directory=rel,projection=result['projection']))
        write(out/'progress.json',records)
    groups={}
    for row in records:
        key=json.dumps({k:v for k,v in row.items() if k not in ('route','directory','projection')},sort_keys=True)
        groups.setdefault(key,[]).append(row['projection'])
    for values in groups.values():require(len(values)==3 and values[0]==values[1]==values[2],'three-route semantic mismatch')
    result=dict(schema='txplane.e07.g4-gates.v1',status='PASS',probe=probe,
        build=str(build),build_sha256=sha(build/'resolved.json'),records=records,
        formal_timing_eligible=False,qualification='Development semantics/capacity only; requires trace/off replay and clean regression before formal sampling.')
    write(out/'gates.json',result);return result


def smoke(build,out,cpu=None):
    """Smallest real path before the larger semantics/capacity campaign."""
    build,out=Path(build).resolve(),Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    manifest=build_manifest(build);probe=manifest['compiled_probe'];records=[]
    for route in ROUTES:
        function_result=function_cell(build,out/'function'/route,route,dict(S=64,R=1,N=1),0,
            [('continuation',0),('recovery',0)],probe,cpu)
        coin_result=coin_cell(build,out/'coin'/route,route,30,1,diagnostic=probe!='off',cpu=cpu)
        records.append(dict(route=route,function=semantic(function_result),coin=semantic(coin_result)))
    require(all(row['function']==records[0]['function'] and row['coin']==records[0]['coin']
        for row in records),'smallest three-route business mismatch')
    result=dict(status='PASS',scope='smallest FUNCTION and cross-domain Coin continuation only',
        build_sha256=sha(build/'resolved.json'),records=records,formal_timing_eligible=False)
    write(out/'verification.json',result);return result
