"""Native representative dispatch and independent verification of retained raw."""
import copy
from pathlib import Path

from e05_experiment import read,require,write
from e07_build import sha
from e07_r06_build import command
from e08_group_projection import control,sequence,g5_sequence,metering,without_metering
from execution_protocol import configuration,execution_environment,execution_request,select_loop


def request_for(build,job):
    build=Path(build).resolve();family=job['family'];backend=job['backend'];probe=job['probe']
    variant=job['variant'];p=job['parameters'];identity=f'r08-s{job["scenario"]:02}'
    if family=='mixed':
        from e07_g3_mixed import request
        req=request(build/('G3-'+probe),variant,p['S'],p['R'],p['N'],0,job['schedule'],probe)
    elif family=='function':
        from e07_g4_run import function_request
        req=function_request(build/('G4-'+probe),variant,p,0,job['schedule'],probe)
    elif family=='coin':
        from e07_g4_run import coin_request
        req=coin_request(build/('G4-'+probe),variant,p['operation'],p['N'],diagnostic=probe!='off')
    elif family=='lifetime':
        from e07_g5_p0 import request,GAS_LIMIT
        from e07_g5_p4 import TERMINALS
        fixture=build/'G5';native=driver_for(build,job)
        item=lambda path:dict(path=str(path),sha256=sha(path))
        artifacts=dict(bpa=item(fixture/'p4/guest.bpa'),kernel=item(fixture/'p2/kernel.elf'),
            guard=item(fixture/'p4/allow.txar'),driver=item(native))
        req=request(artifacts,identity,[(3,GAS_LIMIT,'measure','Committed'),
            (3,GAS_LIMIT,'measure','UserPanic77'),(3,GAS_LIMIT,'recovery','Committed')],diagnostic=probe!='off')
        req['steps'][1].update(function=TERMINALS['UserPanic77'][0],entry_id=TERMINALS['UserPanic77'][1])
        req['execution']=execution_request(identity,diagnostic=probe!='off',memory_backend=backend)
        # Off uses the production driver; its declared capabilities reject measurement probes.
        req['execution']['configuration']=configuration(42,probe!='off',
            instrumented=probe!='off',memory_backend=backend)
        select_loop(req['execution']['configuration'],'reference-with-step-quiet')
    elif family=='lifecycle':
        guest=build/'G7-lifecycle/guest.bpa';kernel=build/('G7-'+backend)/'kernel/kernel.elf'
        req=dict(schema='txplane.execution-lifecycle.request.v2',sequence_id=identity,
            bpa=str(guest),bpa_sha256=sha(guest),kernel=str(kernel),kernel_sha256=sha(kernel),
            scenario=p['scenario'],diagnostics=False,memory_backend=backend)
    else:raise ValueError('unregistered R08 representative family')
    return req


def driver_for(build,job):
    override=Path(build)/'host-observers/manifest.json'
    if override.is_file():
        manifest=read(override)
        if job['id'] in manifest['jobs']:
            from e08_host_observers import affected,key
            require(affected(job) and manifest['jobs'][job['id']]==key(job),'invalid Host observer override')
            return Path(build)/'host-observers'/key(job)/'driver'
    backend,probe,variant=job['backend'],job['probe'],job['variant'];family=job['family']
    if family=='mixed':name=f'G3-{"host" if variant=="host-reference" else "plain"}-{backend}-{probe}'
    elif family=='function':name=f'G4-{variant}-{backend}-{probe}'
    elif family=='coin':name=f'coin-{backend}-{probe}'
    elif family=='lifetime':name=f'G5-{variant}-{backend}-{probe}'
    elif family=='lifecycle':
        root=build/('G7-'+backend);manifest=read(root/'manifest.json')
        return root/manifest['variants'][variant+'-'+probe]['driver']
    else:raise ValueError('unregistered R08 native producer')
    return build/'drivers'/name/'driver'


def relocate(value,old,new):
    if isinstance(value,dict):return {k:relocate(v,old,new) for k,v in value.items()}
    if isinstance(value,list):return [relocate(v,old,new) for v in value]
    if isinstance(value,str) and value.startswith(str(old)+'/'):
        return str(new/Path(value).relative_to(old))
    return value


def input_projection(value):
    """Remove only backend selector and relocatable artifact locators."""
    if isinstance(value,list):return [input_projection(v) for v in value]
    if isinstance(value,dict):
        excluded={'memory_backend'}
        if 'sha256' in value:excluded.add('path')
        for key in ('bpa','kernel','coin_module'):
            if key+'_sha256' in value:excluded.add(key)
        return {k:input_projection(v) for k,v in value.items() if k not in excluded}
    return value


def execute(root,build,side,job,cpu):
    side.mkdir(parents=True,exist_ok=False);req=request_for(build,job)
    write(side/'job.json',job);write(side/'request.json',req)
    driver=driver_for(build,job);family=job['family']
    control_family=family in ('mixed','function')
    raw='raw.jsonl' if control_family else 'raw.json' if family=='coin' else 'result.json'
    verb='--control-sequence' if control_family else '--coin-sequence' if family=='coin' else \
         '--workload-sequence' if family=='lifetime' else '--execution-lifecycle-sequence'
    write(side/'producer.json',dict(driver_sha256=sha(driver),request_sha256=sha(side/'request.json'),
        driver=str(driver),verb=verb,raw=raw))
    command(side,'execute',['taskset','-c',str(cpu),driver,verb,side/'request.json',side/raw],
        root=root,env=execution_environment(),inherit=False,timeout=600)
    return verify(build,side,job,original_build=build)


def verify(build,side,job,*,original_build):
    build,side=Path(build).resolve(),Path(side).resolve();expected=request_for(build,job)
    require(read(side/'job.json')==job and read(side/'request.json')==relocate(expected,build,Path(original_build)),
            'R08 request differs from its preregistered scenario')
    req=read(side/'request.json');producer=read(side/'producer.json');driver=driver_for(build,job)
    require(producer['driver_sha256']==sha(driver) and producer['request_sha256']==sha(side/'request.json'),
            'R08 native artifact/request identity changed')
    attempt=read(side/'execute.command.json')
    require(attempt['exit_code']==0 and attempt['outcome']=='finished','R08 native attempt failed/interrupted')
    family=job['family'];probe=job['probe'];backend=job['backend'];counters=None
    if family in ('mixed','function'):
        from e07_security_oracle import transcript
        rows,_=transcript(side/'raw.jsonl',side/'request.json')
        require(rows[0]['memory_backend']==backend,'R08 actual control backend differs')
        if family=='mixed':
            from e07_g3_mixed import verify as independent
            independent(side,backend=backend)
        else:
            from e07_g4_run import verify_function
            verify_function(side,build/('G4-'+probe),job['variant'],
                original_build=Path(original_build)/('G4-'+probe),backend=backend)
        canonical=control(rows)
    elif family=='coin':
        from e07_g4_run import verify_coin
        # The R08 producer is independently bound above. Frozen R05's guest,
        # Kernel and module are checked by the request and build inventories.
        verify_coin(side,backend=backend,artifact_resolver=lambda p:Path(relocate(str(p),Path(original_build),build)))
        raw=read(side/'raw.json');require(raw['driver_sha256']==sha(driver),'R08 Coin producer differs')
        canonical=sequence(raw,coin=True)
        for row in canonical[1:]:
            receipt=row['receipt'];gas=receipt['gas_consumed']
            require(0<gas<=req['resource_limit'] and receipt['fee'] is not None and
                receipt['fee']['gas_used']==receipt['fee']['amount']==gas,'R08 Coin canonical fee mismatch')
    else:
        raw=read(side/'result.json')
        require(raw['driver_sha256']==sha(driver) and raw['request_sha256']==sha(side/'request.json') and
            raw['kernel_sha256']==req['kernel_sha256'] and raw['bpa_sha256']==req['bpa_sha256'],
            'R08 sequence raw provenance differs')
        if family=='lifetime':
            from e08_g5_oracle import verify as independent
            counters=independent(raw,req,build/'G5',job)
        else:
            from e07_g7_lifecycle import verify as independent
            from e07_g7_contract import compiled
            from e07_g7_resources import verify_resource_sequence
            require(raw['compiled']==compiled(job['variant'],probe,backend=backend), 'G7 compiled organization/backend differs')
            independent(raw,req);verify_resource_sequence(raw,job['variant'],probe)
            if probe!='off':
                counters=[dict(role=r['role'],counts=r['execution_resources']['counts'],peak=r['execution_resources']['peak'])
                    for r in raw['transactions'] if r['role']!='deploy']
        canonical=g5_sequence(raw) if family=='lifetime' else sequence(raw)
    return dict(job=job,status='PASS',inputs=input_projection(req),canonical=canonical,
        business=without_metering(canonical),metering=metering(canonical),counters=counters,
        driver_sha256=sha(driver),raw_sha256=sha(side/producer['raw']))
