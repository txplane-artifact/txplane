"""Seven predeclared R07 diagnostics; no full E06 qualification or TPS claim."""
from pathlib import Path
import csv

import e06_r07_build as build
import e06_r07_sequence as sequence
from e06_r07_diagnostics import catalog,analyze
from e05_experiment import read,require,write
from e07_build import sha
from execution_protocol import execution_environment
from performance_host import exclusive,selected_cpu,snapshot,check_snapshot,topology


def request_projection(value):
    """Ignore only artifact locators; retain hashes and every semantic field."""
    if isinstance(value,dict):
        return {key:request_projection(item) for key,item in value.items()
            if not (key in ('path','bpa','kernel','coin_module') and isinstance(item,str))}
    if isinstance(value,list):return [request_projection(item) for item in value]
    return value


def invoke(driver,flag,request,side,cpu,*,raw_name='raw.json'):
    side.mkdir(parents=True,exist_ok=False);write(side/'request.json',request)
    before=snapshot(cpu)
    try:
        build.common.command(side,'execute',['taskset','-c',str(cpu),driver,flag,side/'request.json',side/raw_name],
            env=execution_environment(),inherit=False)
    finally:
        write(side/'attempt.json',dict(cpu=cpu,before=before,after=snapshot(cpu),driver_sha256=sha(driver),
            request_sha256=sha(side/'request.json')))


def capture_reference(build_dir,out,cell,cpu):
    identity=cell['id'];side=out/identity
    if cell['family'] in ('sensitive','G6'):
        request=sequence.minimal(build_dir,identity)
        driver=build_dir/(identity if cell['family']=='G6' else 'ordinary')/'driver'
        invoke(driver,'--workload-sequence',request,side,cpu)
    elif cell['family']=='t6':
        request,definition=sequence.d1(build_dir,identity)
        invoke(build_dir/'ordinary/driver','--t6-sequence',request,side,cpu)
        write(side/'cell.json',definition)
    elif cell['family']=='G5':
        # The existing protocol deliberately forbids instruction and
        # stage observers in one invocation. Run matched sequences and
        # compare canonical business receipts before interpreting time.
        driver=build_dir/'g5-reclaim/driver'
        invoke(driver,'--workload-sequence',sequence.g5(build_dir,identity),side,cpu)
        invoke(driver,'--workload-sequence',sequence.g5(build_dir,identity+'-semantic',instruction_diagnostic=True),
            out/(identity+'-semantic'),cpu)
    elif cell['family']=='G3':
        from e07_g3_mixed import request as mixed
        request=mixed(build_dir/'g3',cell['placement'],cell['S'],cell['R'],cell['N'],
            steps=[('sample',None)]*cell['invocations'],probe='trace')
        invoke(build_dir/'g3/plain-trace-driver','--control-sequence',request,side,cpu,raw_name='raw.jsonl')
    elif cell['family']=='G4':
        request=sequence.coin(build_dir)
        invoke(build_dir/'g4/coin-diagnostic-driver','--coin-sequence',request,side,cpu)


def capture_cell(build_dir,out,cell,cpu):
    capture_reference(build_dir,out,cell,cpu)
    result=verify_cell(build_dir,out,cell)
    if read(build_dir/'manifest.json')['schema'].endswith('.v2'):
        from e06_r07_profile import replay_cell
        replay_cell(build_dir,out,cell,capture_now=True)
    write(out/cell['id']/'verification.json',result)


def run(build_dir,out):
    build_dir,out=Path(build_dir).resolve(),Path(out).resolve();build.check(build_dir)
    out.mkdir(parents=True,exist_ok=False);cpu=selected_cpu()
    write(out/'plan.json',dict(schema='txplane.r07.diagnostics.v1',catalog=catalog(),cpu=cpu,topology=topology(cpu),
        build_sha256=sha(build_dir/'manifest.json'),original_build=str(build_dir),
        scope='finite representative diagnostics, no full E06/H6 or formal performance acceptance'))
    failures=[]
    with exclusive():
        for cell in catalog():
            try:
                capture_cell(build_dir,out,cell,cpu)
            except (OSError,ValueError,KeyError,TypeError) as error:
                failures.append(dict(id=cell['id'],error=str(error),type=type(error).__name__))
    if failures:
        write(out/'failures.json',failures)
        raise ValueError('failed E06 representatives: '+', '.join(row['id'] for row in failures))
    return collect(build_dir,out,save=True)


def verify_cell(build_dir,out,cell):
    from execution_protocol import validate_common
    identity=cell['id'];side=out/identity;request=read(side/'request.json')
    attempt=read(side/'attempt.json');plan=read(out/'plan.json')
    require(attempt['cpu']==plan['cpu'] and attempt['request_sha256']==sha(side/'request.json'),'R07 execution binding differs')
    for key in ('before','after'):check_snapshot(plan['topology'],attempt[key])
    if cell['family']=='G3':
        from e07_g3_mixed import request as mixed
        from e07_g3_mixed_trace import analyze as mixed_diagnostics
        expected=mixed(build_dir/'g3',cell['placement'],cell['S'],cell['R'],cell['N'],
            steps=[('sample',None)]*cell['invocations'],probe='trace')
        driver=build_dir/'g3/plain-trace-driver'
        result=mixed_diagnostics(side)
        from e07_security_oracle import transcript
        raw,_=transcript(side/'raw.jsonl',side/'request.json')
        executions=raw[1]['executions']
        require(len(executions)==len(result['results'])==cell['invocations'],'G3 diagnostic population differs')
        rows=[]
        for execution,observed in zip(executions,result['results']):
            partition=observed['stage_partition']
            rows.append(dict(observed,transaction_id=execution['execution']['receipt']['transaction'],
                exclusive_ns=dict(partition['exclusive_ns'],**{'service.residual':partition['unattributed_ns']}),
                service_ns=partition['service_ns'],service_residual_ns=partition['unattributed_ns']))
        diagnostic=dict(schema='txplane.r07.mixed-diagnostics.v1',status='OBSERVED_DIAGNOSTICS',rows=rows,
            formal_timing_eligible=False,complete_e06=False,complete_h6=False,
            scope='same-transaction G3 markers; preparation/transport/rule/result/residual, unobserved fields null')
        business=dict(status=result['status'],transactions=len(result['results']))
    else:
        raw=read(side/'raw.json')
        schema=read(build_dir/'manifest.json').get('host_stage_schema','txplane.host-stages.v2')
        require(raw.get('host_stages',{}).get('schema')==schema,'observed stage schema differs from diagnostic build')
        if cell['family'] in ('sensitive','G6'):
            expected=sequence.minimal(build_dir,identity)
            driver=build_dir/(identity if cell['family']=='G6' else 'ordinary')/'driver'
            business=sequence.verify_minimal(raw,request)
            diagnostic=analyze(raw)
            if cell['family']=='G6':business['cache']=sequence.cache_observation(raw,cell['cache'])
        elif cell['family']=='t6':
            expected,definition=sequence.d1(build_dir,identity)
            require(read(side/'cell.json')==definition,'D1 definition differs')
            driver=build_dir/'ordinary/driver'
            business=sequence.verify_d1(raw,request,definition)
            diagnostic=analyze(raw)
        elif cell['family']=='G5':
            expected=sequence.g5(build_dir,identity);driver=build_dir/'g5-reclaim/driver'
            business=sequence.verify_g5(raw,request,build_dir/'g5');diagnostic=analyze(raw)
            semantic=out/(identity+'-semantic');semantic_request=read(semantic/'request.json');semantic_raw=read(semantic/'raw.json')
            require(request_projection(semantic_request)==request_projection(
                sequence.g5(build_dir,identity+'-semantic',instruction_diagnostic=True)),
                'G5 semantic request differs')
            require(semantic_raw['request_sha256']==sha(semantic/'request.json') and semantic_raw['driver_sha256']==sha(driver),
                'G5 semantic binding differs')
            business['full_semantics']=sequence.verify_g5(semantic_raw,semantic_request,build_dir/'g5',instruction_diagnostic=True)
            from e07_g5_workload import projection
            require([projection(row) for row in raw['transactions']]==[projection(row) for row in semantic_raw['transactions']],
                'G5 stage/instruction probes changed canonical business receipts')
            business['separate_semantic_sequence']=dict(raw_sha256=sha(semantic/'raw.json'),status='PASS')
        elif cell['family']=='G4':
            from e07_g4_run import verify_coin
            expected=sequence.coin(build_dir);driver=build_dir/'g4/coin-diagnostic-driver'
            def resolve(original):
                recorded=Path(plan['original_build']);path=Path(original)
                require(path.is_absolute() and '..' not in path.parts and path.is_relative_to(recorded),
                    'Coin artifact escaped recorded diagnostic build')
                return build_dir/path.relative_to(recorded)
            business=verify_coin(side,artifact_resolver=resolve);diagnostic=analyze(raw,coin=True)
        require(raw['driver_sha256']==sha(driver),'R07 actual driver differs')
        for key in ('bpa','kernel'):require(raw[key+'_sha256']==request[key+'_sha256'],'R07 actual guest differs')
    # Absolute artifact locators are the only permitted relocation adjustment.
    require(request_projection(request)==request_projection(expected),'R07 input/authority/budget differs from finite recipe')
    require(attempt['driver_sha256']==sha(driver),'R07 recorded driver differs')
    return dict(status='PASS',id=identity,business=business,diagnostic=diagnostic,
        raw_sha256=sha(side/('raw.jsonl' if cell['family']=='G3' else 'raw.json')),
        request_sha256=sha(side/'request.json'),formal_timing_eligible=False)


def collect(build_dir,out,*,save=False):
    build_dir,out=Path(build_dir).resolve(),Path(out).resolve();build.check(build_dir)
    plan=read(out/'plan.json');require(plan['catalog']==catalog() and plan['build_sha256']==sha(build_dir/'manifest.json'),
        'R07 catalog/build identity differs')
    results=[verify_cell(build_dir,out,cell) for cell in catalog()]
    # Counts of parses are observations, not fabricated cache hit durations.
    result=dict(schema='txplane.r07.representatives.v1',status='PASS',results=results,
        functional_verified=True,formal_sampling=False,complete_e06=False,complete_h6=False,
        scope='seven finite representative sequences and one matched G5 full-semantic sequence')
    if read(build_dir/'manifest.json')['schema'].endswith('.v2'):
        from e06_r07_profile import replay_cell
        profiles={cell['id']:replay_cell(build_dir,out,cell) for cell in catalog()}
        result['profiles']={name:len(rows) for name,rows in profiles.items()}
        if save:
            with (out/'kernel-phases.jsonl').open('x') as stream:
                import json
                for name,rows in profiles.items():
                    for row in rows:stream.write(json.dumps(dict(representative=name,**row))+'\n')
        else:
            import json
            expected=[dict(representative=name,**r) for name,rows in profiles.items() for r in rows]
            require([json.loads(line) for line in (out/'kernel-phases.jsonl').read_text().splitlines()]==expected,
                    'E06 published kernel phases differ from replay')
        if all('accounting' in row for rows in profiles.values() for row in rows):
            from e06_publication import export
            import tempfile
            if save:
                export(out/'source-tables', profiles)
            else:
                with tempfile.TemporaryDirectory() as tmp:
                    export(tmp, profiles)
                    for p in Path(tmp).iterdir():
                        require(p.read_bytes()==(out/'source-tables'/p.name).read_bytes(),
                                'E06 mechanism source table differs: '+p.name)
    if save:
        write(out/'verification.json',result)
        with (out/'exclusive-stages.csv').open('x',newline='') as stream:
            table=csv.writer(stream);table.writerow(['representative','transaction_id','role','stage','exclusive_ns'])
            for case in results:
                for row in case['diagnostic']['rows']:
                    for name,value in row.get('exclusive_ns',{}).items():
                        table.writerow([case['id'],row['transaction_id'],row['role'],name,value])
        (out/'report.md').write_text('R07 indicates that the sequence diagnosis has been passed.\n\nThis batch was built using independent diagnostics and cannot be used in official TPS scenarios.'
            'Each nested interval is accounted for mutually exclusive according to the actual records; null values are retained for unobserved windows, and the residuals are listed separately.'
            'vm.run_to_exit includes mixed execution and cannot be interpreted as pure guest time. G3 uses its own marker partition.'
            'The execution of G5 instruction semantics and phase observation is separated, and the receipt of the standard business input is checked together.'
            'This batch does not grant the full E06 or H6 qualifications.\n')
    return result
