"""R05 paired sampling and fail-closed formal admission, separate family tables."""
import json
from pathlib import Path
import statistics
from e05_comp import write
from e07_security import sha
from real_evidence import require
from e07_g4_catalog import registration, ROUTES, COMPARISONS, DIAGNOSTICS
from e07_g4_run import build_manifest, function_cell, coin_cell, verify_function, verify_coin, verify_legacy, semantic


def paired_ci(left,right):
    from e07_coin import paired_block_delta
    require(len(left)==len(right)==10,'R05 requires ten paired blocks')
    return paired_block_delta([a-b for a,b in zip(left,right)])


def expected_gates():
    """Semantic denominator shared by replay and the pre-run coverage inventory."""
    expected={(route,'function',mode) for route in ROUTES for mode in range(12)}
    expected|={(route,'endpoint',s,r,n) for route in ROUTES
        for s,r,n in (*DIAGNOSTICS,(1024,1,50),(1024,1,51))}
    expected|={(route,'coin',op,n) for route in ROUTES for n in (1,4,8)
        for op in tuple(range(20,29))+(tuple(range(30,36)) if n!=4 else ())}
    expected|={(route,'coin-capacity',op,64) for route in ROUTES for op in (1,2,3)}
    expected|={(route,'legacy-cross',scenario) for route in ROUTES for scenario in range(13)}
    return expected


def replay_gates(directory,build,*,original_build=None):
    directory,build=Path(directory).resolve(),Path(build).resolve()
    saved=json.loads((directory/'gates.json').read_text())
    require(saved['schema']=='txplane.e07.g4-gates.v1' and saved['status']=='PASS'
        and saved['build_sha256']==sha(build/'resolved.json')
        and saved['probe']==build_manifest(build)['compiled_probe'],'gate identity/status differs')
    expected=expected_gates()
    actual=set();groups={}
    for row in saved['records']:
        key=(row['route'],row['family'],row['mode']) if row['family']=='function' else \
            (row['route'],row['family'],*row['point']) if row['family']=='endpoint' else \
            (row['route'],row['family'],row['scenario']) if row['family']=='legacy-cross' else \
            (row['route'],row['family'],row['operation'],row['N'])
        require(key in expected and key not in actual,'duplicate/unknown gate cell')
        actual.add(key)
        cell=(directory/row['directory']).resolve()
        require(cell.is_relative_to(directory),'gate cell escapes its evidence directory')
        groups.setdefault(key[1:],[]).append(row['projection'])
        if row['family']=='legacy-cross':
            result=verify_legacy(cell,build,row['route'],row['scenario'],original_build=original_build)
            require(result['projection']==row['projection'],'legacy cross-domain projection changed')
            continue
        request=json.loads((cell/'request.json').read_text())
        if row['family'] in ('function','endpoint'):
            require(request['seed']==0,'gate input seed changed')
            parameters=request['vectors'][0]['recipe']['parameters']
            if row['family']=='endpoint':require([parameters[k] for k in ('S','R','N')]==row['point'],
                'endpoint mislabeled')
            else:
                import struct
                steps=request['vectors'][0]['recipe']['steps']
                require(parameters==dict(S=1024,R=1,N=8) and len(steps)==2
                    and [struct.unpack('<70I',bytes.fromhex(s['payload_hex']))[4] for s in steps]==[row['mode'],0],
                    'negative/recovery gate mislabeled')
            result=verify_function(cell,build,row['route'],original_build=original_build)
        else:
            require((request['operation'],request['count'])==(row['operation'],row['N']),'Coin gate mislabeled')
            result=verify_coin(cell,build,row['route'],original_build=original_build)
        require(semantic(result)==row['projection'],'gate projection changed')
    require(actual==expected,'missing R05 semantics/capacity coverage')
    require(all(len(v)==3 and v[0]==v[1]==v[2] for v in groups.values()),'three-route gate business mismatch')
    return saved


def compare_probes(off_build,off_gates,trace_build,trace_gates,*,original_off_build=None,original_trace_build=None):
    """Replay development probe evidence without promoting it to a clean run."""
    off_build,trace_build=Path(off_build),Path(trace_build)
    off_manifest,trace_manifest=build_manifest(off_build),build_manifest(trace_build)
    require(off_manifest['compiled_probe']=='off' and trace_manifest['compiled_probe']=='trace','wrong probe pair')
    changed=sorted(name for name in off_manifest['source'].keys()|trace_manifest['source'].keys()
        if off_manifest['source'].get(name)!=trace_manifest['source'].get(name))
    require(all(name.endswith('.py') and name.startswith(('experiments/support/runner/e07_g4',
        'experiments/support/runner/tests/test_e07_g4')) for name in changed),
        'probe pair compiled source differs; complete matching rebuild required')
    options=[json.loads((b/'build-options.json').read_text()) for b in (off_build,trace_build)]
    require({k:v for k,v in options[0].items() if k!='probe'}==
        {k:v for k,v in options[1].items() if k!='probe'},'probe pair common configuration differs')
    off=replay_gates(off_gates,off_build,original_build=original_off_build)
    traced=replay_gates(trace_gates,trace_build,original_build=original_trace_build)
    require([row['projection'] for row in off['records']]==[row['projection'] for row in traced['records']],
        'probe-off/trace semantic mismatch')
    return dict(status='PASS',qualification='development probe comparison; complete clean build required for formal sampling',
        off_build_sha256=sha(off_build/'resolved.json'),trace_build_sha256=sha(trace_build/'resolved.json'),
        off_gates_sha256=sha(Path(off_gates)/'gates.json'),trace_gates_sha256=sha(Path(trace_gates)/'gates.json'),
        cells_per_probe=len(off['records']),replay_source_changes=changed,formal_timing_eligible=False)


def admit(build,config):
    """Require the live checkout identity before invoking the offline gates."""
    from build_storage import verify_provenance, source_identity, source_layout
    from e07_g4_build import ROOT
    import subprocess
    source=verify_provenance(Path(build))
    current_commit=subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip()
    require(current_commit==source['base_commit'] and source_identity(ROOT)==source['files']
        and source_layout(ROOT)==source['layout'],'formal sampler and artifacts must use the same clean source identity')
    return verify_admission(build,config)


def verify_admission(build,config,*,original_build=None,original_trace_build=None):
    """Recheck strict, native gates and calibration using delivered artifacts.

    Original build locators identify the preserved requests. Every artifact
    byte and semantic predicate is still checked by its owning oracle.
    This offline proof never substitutes for admit()'s live source check.
    """
    from build_storage import verify_provenance
    from control_strict import verify_build
    build=Path(build);manifest=build_manifest(build)
    require('development_derivation' not in manifest,'formal sampling requires a complete clean build, not a development driver refresh')
    source=verify_provenance(build)
    require(not source['dirty'] and manifest['compiled_probe']=='off','formal sampling requires clean off artifacts')
    strict=verify_build(Path(config['strict']),build)
    off=replay_gates(config['off_gates'],build,original_build=original_build)
    trace_build=Path(config['trace_build']);trace=build_manifest(trace_build)
    require('development_derivation' not in trace,'formal sampling requires a complete clean trace build')
    require(trace['source']==manifest['source'] and trace['compiled_probe']=='trace','diagnostic source differs')
    traced=replay_gates(config['trace_gates'],trace_build,original_build=original_trace_build)
    require([row['projection'] for row in off['records']]==[row['projection'] for row in traced['records']],
        'probe-off/trace semantic mismatch')
    calibration=verify_calibration(config['calibration'],build,original_build=original_build)
    return dict(status='PASS',strict=strict,calibration=calibration,
        off_gates_sha256=sha(Path(config['off_gates'])/'gates.json'),
        trace_gates_sha256=sha(Path(config['trace_gates'])/'gates.json'))


def statistics_for(records,points,profile):
    rows=[]
    for point in points:
        selected=[r for r in records if r['point']==point['id']]
        by_route={route:sorted((r for r in selected if r['route']==route),key=lambda r:r['block']) for route in ROUTES}
        require(all([row['block'] for row in items]==list(range(10 if profile=='paper' else 1))
            for items in by_route.values()),'duplicate or missing rotation block')
        capacity=any(r['classification']=='CAPACITY_REJECTION' for r in selected)
        require(len(selected)==3*(10 if profile=='paper' else 1),'incomplete rotation population')
        if capacity:
            require(all(r['classification']=='CAPACITY_REJECTION' for r in selected),'placement-dependent capacity boundary')
            rows.append(dict(point=point,classification='CAPACITY_REJECTION',successful_service_tx_per_s=None,comparisons=None))
            continue
        values={ROUTES[route]:[r['median_ns'] for r in items] for route,items in by_route.items()}
        rows.append(dict(point=point,classification='Committed',
            median_ns={place:statistics.median(v) for place,v in values.items()},
            successful_service_tx_per_s={ROUTES[route]:1e9*sum(len(row['steady_ns']) for row in items)/
                sum(sum(row['steady_ns']) for row in items) for route,items in by_route.items()},
            throughput_scope='successful transactions / sum of measured service windows; excludes preparation/evidence persistence',
            comparisons={left+' minus '+right:paired_ci(values[left],values[right])
                for left,right in COMPARISONS} if profile=='paper' else None))
    return rows


def check_paper_admission_paths(config):
    require(isinstance(config, dict), 'R05 paper sampling requires its admission configuration')
    revision = config.get('sampling_revision', 2)
    require(type(revision) is int and revision == 2, 'new R05 paper sampling requires sampling_revision=2')
    for key in ('strict', 'off_gates', 'trace_build', 'trace_gates', 'calibration'):
        require(isinstance(config.get(key), (str, Path)) and config[key] and Path(config[key]).is_dir(),
                'R05 paper sampling requires admission directory ' + key)


def sample(build,out,profile='quick',cpu=None,config=None,selected=None):
    if profile=='paper':
        check_paper_admission_paths(config)
    from performance_host import selected_cpu
    cpu=selected_cpu() if cpu is None else cpu
    build,out=Path(build).resolve(),Path(out).resolve();manifest=build_manifest(build)
    require(manifest['compiled_probe']=='off','timing requires probe off')
    if profile=='paper':require(not selected,'formal sampling cannot silently omit cells')
    require(config and config.get('off_gates'),'sampling requires prior same-build semantics and capacity gates')
    admission=admit(build,config) if profile=='paper' else dict(
        qualification='development only',gates_sha256=sha(Path(config['off_gates'])/'gates.json'))
    if profile=='quick':replay_gates(config['off_gates'],build)
    plan=registration(profile,config.get('sampling_revision',2));points=plan['coin']+plan['synthetic']
    if selected:
        points=[p for p in points if p['id'] in selected]
        require(len(points)==len(selected)==len(set(selected)),'unknown/duplicate point selection')
    out.mkdir(parents=True,exist_ok=False)
    if profile == 'paper':
        paths = {key: str(Path(config[key]).resolve()) for key in
                 ('strict', 'off_gates', 'trace_build', 'trace_gates', 'calibration')}
        write(out/'admission-input.json', dict(paths, sampling_revision=plan['sampling_revision']))
    from intra_execution import measurement_plan, measure
    units=[dict(block=b,point=p['id']) for b in range(len(plan['placement_order'])) for p in points]
    schedule=measurement_plan('E07-G4',units,dict(build=sha(build/'resolved.json'),
        protocol=plan,runner=sha(__file__)),cpu,out,strata=[None if next(p for p in points if p['id']==u['point'])['N']==64 else u['point'] for u in units])
    write(out/'plan.json',dict(plan,build=str(build),build_sha256=sha(build/'resolved.json'),
        runner_sha256=sha(__file__),selected=points,admission=admission,cpu=cpu,intra=schedule))
    from performance_host import snapshot,topology,check_snapshot
    host=topology(cpu);write(out/'host.json',host)
    def run_block(index,unit,cpu):
        block=unit['block'];point=next(p for p in points if p['id']==unit['point'])
        order=plan['placement_order'][block];records=[]
        for place in order:
            route=next(k for k,v in ROUTES.items() if v==place)
            rel=f'block-{block:02}/{point["id"]}/{route}';directory=out/rel
            before=snapshot(cpu)
            if point['family']=='synthetic-function':
                steps=[('capacity-rejection',0),('recovery',0,1)] if point['N']==64 else [(role,0) for role in plan['roles']]
                result=function_cell(build,directory,route,point,block,steps,cpu=cpu)
            else:
                op=dict(transfer=1,split=2,merge=3,fib=0).get(point['operation'],
                    30 if point.get('topology')=='cross-domain' else 20)
                result=coin_cell(build,directory,route,op,point['N'],profile,cpu=cpu,
                    sampling_revision=plan.get('sampling_revision',1))
            after=snapshot(cpu)
            check_snapshot(schedule['host'][str(cpu)],before);check_snapshot(schedule['host'][str(cpu)],after)
            bad=[r for r in result['results'] if r['classification']!='Committed']
            require(not bad or all(r['classification']=='CAPACITY_REJECTION' for r in bad),'semantic failure in timing batch')
            warm=[r['service_ns'] for r in result['results'] if r['role']=='measure']
            if not bad:require(len(warm)==plan['roles'].count('measure'),'missing steady samples')
            record=dict(point=point['id'],route=route,block=block,directory=rel,
                verification_sha256=sha(directory/'verification.json'),host_before=before,host_after=after,
                classification='CAPACITY_REJECTION' if bad else 'Committed',
                median_ns=None if bad else statistics.median(warm),
                cold_ns=result['results'][0]['service_ns'],steady_ns=warm)
            records.append(record)
            print(block,point['id'],route,record['classification'],flush=True)
        return records
    groups=measure(schedule,run_block,out,metrics=lambda rows:{r['route']:r['median_ns'] for r in rows if r['median_ns'] is not None})
    records=[r for group in groups for r in group];write(out/'progress.json',records)
    tables=statistics_for(records,points,profile)
    from science_acceptance import result as science_result
    science_scope='G4 full registered three-position semantics and paired effects'
    science_checks=dict(formal_protocol=profile=='paper' and schedule['mode']=='normal', native_admission=admission.get('status')=='PASS', raw_replayed=False)
    result=dict(schema='txplane.e07.g4-statistics.v1',status='NOT_VERIFIED',profile=profile,
        **science_result(science_scope, science_checks),
        coin=[r for r in tables if r['point']['family']=='coin'],
        synthetic_function=[r for r in tables if r['point']['family']=='synthetic-function'],
        formal_timing_eligible=False,
        remaining=['evidence archive/retrieval and final release registration'])
    write(out/'statistics.json',result)
    verification=verify_sample(build,out)
    science_checks['raw_replayed']=verification['status']=='PASS'
    result.update(status='PASS',formal_timing_eligible=profile=='paper' and schedule['mode']=='normal',**science_result(science_scope,science_checks))
    write(out/'statistics.json',result)
    write(out/'verification.json',verification)
    report=['# R05 '+profile+' sampling','',
        'Development/concurrency-control evidence.' if profile=='quick' or schedule['mode']!='normal' else 'Formal sampling completed; final archive/retrieval remains separate.','']
    for title,key in (('Coin','coin'),('SyntheticFunction','synthetic_function')):
        report += ['## '+title,'','| Point | Status | builtin service tx/s | module service tx/s | Host service tx/s |',
            '| --- | --- | ---: | ---: | ---: |']
        for row in result[key]:
            values=row.get('successful_service_tx_per_s')
            rate=lambda place:'—' if values is None else f'{values[place]:.3f}'
            report.append('| '+' | '.join([row['point']['id'],row['classification'],*[rate(ROUTES[r]) for r in ROUTES]])+' |')
        report.append('')
    report+=['Throughput denominator: sum of successful steady service windows. Cold/warmup, preparation and evidence persistence are separate.',
        'Paired block differences and confidence intervals: statistics.json. Capacity failures have no successful TPS.','']
    (out/'report.md').write_text('\n'.join(report))
    return result


def verify_sample(build,directory):
    """Recompute population, semantics, steady windows and all statistics."""
    from science_acceptance import stage_record
    build,directory=Path(build).resolve(),Path(directory).resolve()
    saved=stage_record(json.loads((directory/'plan.json').read_text()));profile=saved['profile']
    revision=saved.get('sampling_revision',1)
    plan=registration(profile,revision)
    require(all(saved[k]==v for k,v in json.loads(json.dumps(plan)).items()),'sampling plan differs')
    require(saved['build_sha256']==sha(build/'resolved.json') and build_manifest(build)['compiled_probe']=='off',
        'sampling build identity changed')
    original_build=Path(saved['build'])
    require(original_build.is_absolute() and '..' not in original_build.parts,
        'invalid sampling build locator')
    points=saved['selected'];catalog={p['id']:p for p in plan['coin']+plan['synthetic']}
    require(points and len({p['id'] for p in points})==len(points) and all(catalog.get(p['id'])==p for p in points),'empty/unknown/duplicate points')
    if profile=='paper':require(points==plan['coin']+plan['synthetic'],'formal point omitted')
    expected={(b,p['id'],route) for b in range(plan['independent_blocks']) for p in points for route in ROUTES}
    rows=json.loads((directory/'progress.json').read_text());seen=set();groups={}
    ordered=[(b,p['id'],next(r for r,v in ROUTES.items() if v==place))
        for b,order in enumerate(plan['placement_order']) for p in points for place in order]
    require([(r['block'],r['point'],r['route']) for r in rows]==ordered,'rotation schedule changed')
    from performance_host import check_snapshot
    host=json.loads((directory/'host.json').read_text())
    from intra_execution import read_plan
    schedule=read_plan(directory,'E07-G4')
    require(saved.get('intra')==schedule,'G4 intra schedule binding differs')
    successful_raw = set()
    for row in rows:
        key=row['block'],row['point'],row['route']
        if schedule is not None:
            i=schedule['units'].index(dict(block=row['block'],point=row['point']))
            host=schedule['host'][str(schedule['cpus'][i])]
        require(key in expected and key not in seen,'missing/duplicate sampling cell');seen.add(key)
        relative = f'block-{row["block"]:02}/{row["point"]}/{row["route"]}'
        cell = directory / relative
        require(row['directory'] == relative and cell.resolve() == cell, 'sampling cell must own its block/point/route directory')
        require(sha(cell/'verification.json')==row['verification_sha256'],'saved cell verification changed')
        request=json.loads((cell/'request.json').read_text());point=catalog[row['point']]
        if point['family']=='synthetic-function':
            require(request['seed']==row['block'] and request['vectors'][0]['recipe']['parameters']==
                {k:point[k] for k in ('S','R','N')},'sample axes/seed changed')
            import struct
            require(all(struct.unpack('<70I',bytes.fromhex(s['payload_hex']))[4]==0
                for s in request['vectors'][0]['recipe']['steps']),'negative input in timing population')
            result=verify_function(cell,build,row['route'],original_build=original_build)
            expected_roles=['capacity-rejection','recovery'] if point['N']==64 else plan['roles']
        else:
            op=dict(transfer=1,split=2,merge=3,fib=0).get(point['operation'],
                30 if point.get('topology')=='cross-domain' else 20)
            require((request['operation'],request['count'],request['measured_transactions'],request['warmup_transactions'])==
                (op,point['N'],plan['roles'].count('measure'),plan['roles'].count('warmup')),'Coin population changed')
            result=verify_coin(cell,build,row['route'],original_build=original_build)
            expected_roles=['cold'] if result['results'][0]['classification']=='CAPACITY_REJECTION' else plan['roles']
        require(json.loads((cell/'verification.json').read_text()) == result, 'saved cell verdict differs from raw replay')
        require([r['role'] for r in result['results']]==expected_roles,'cold/warmup/steady schedule changed')
        bad=[r for r in result['results'] if r['classification']!='Committed']
        require(not bad or all(r['classification']=='CAPACITY_REJECTION' for r in bad),'failed transaction entered successful timing')
        if not bad:
            require(result['raw_sha256'] not in successful_raw, 'successful raw reused across independent sampling cells')
            successful_raw.add(result['raw_sha256'])
        steady=[r['service_ns'] for r in result['results'] if r['role']=='measure']
        check=dict(classification='CAPACITY_REJECTION' if bad else 'Committed',
            steady_ns=steady,median_ns=None if bad else statistics.median(steady),cold_ns=result['results'][0]['service_ns'])
        require(all(row[k]==v for k,v in check.items()),'raw timing differs from summary')
        check_snapshot(host,row['host_before']);check_snapshot(host,row['host_after'])
        groups.setdefault(key[:2],[]).append(semantic(result))
    require(seen==expected and all(len(v)==3 and v[0]==v[1]==v[2] for v in groups.values()),
        'incomplete or different three-route business outcomes')
    tables=statistics_for(rows,points,profile);statistics_file=json.loads((directory/'statistics.json').read_text())
    require(statistics_file['coin']==[r for r in tables if r['point']['family']=='coin'] and
        statistics_file['synthetic_function']==[r for r in tables if r['point']['family']=='synthetic-function'],
        'statistics cannot be reproduced from raw')
    return dict(status='PASS',cells=len(rows),reexecuted=False,
        scope='raw semantic replay, exact population and paired-statistic recomputation; no new runtime or release claim')


def calibrate(build,out,cpu=None):
    """Same USER/input/driver, configured production builtin vs R05 builtin.

    This measures the reference build's instrumentation/boundary overhead. No
    calibration value is subtracted from any placement curve.
    """
    build,out=Path(build).resolve(),Path(out).resolve();build_manifest(build)
    out.mkdir(parents=True,exist_ok=False);records=[]
    from performance_host import topology,snapshot,check_snapshot
    host=topology(cpu);write(out/'host.json',host)
    for block in range(10):
        for op,n in ((0,1),(1,8),(2,8),(3,8)):
            for variant in (('reference','default') if block%2==0 else ('default','reference')):
                rel=f'b{block:02}/{op}-{n}/{variant}'
                before=snapshot(cpu)
                result=coin_cell(build,out/rel,'A',op,n,'paper',cpu=cpu,
                    kernel=build/'default.elf' if variant=='default' else None)
                after=snapshot(cpu);check_snapshot(host,before);check_snapshot(host,after)
                records.append(dict(block=block,op=op,N=n,variant=variant,directory=rel,projection=semantic(result),
                    host_before=before,host_after=after))
                write(out/'progress.json',records)
    write(out/'calibration.json',dict(schema='txplane.e07.g4-calibration.v1',build_sha256=sha(build/'resolved.json'),cpu=cpu,records=records))
    result=verify_calibration(out,build);write(out/'verification.json',result);return result


def verify_calibration(directory,build,*,original_build=None):
    directory,build=Path(directory),Path(build);saved=json.loads((directory/'calibration.json').read_text())
    require(saved['schema']=='txplane.e07.g4-calibration.v1' and saved['build_sha256']==sha(build/'resolved.json'),'calibration identity differs')
    from performance_host import check_snapshot
    host=json.loads((directory/'host.json').read_text())
    expected={(b,op,n,v) for b in range(10) for op,n in ((0,1),(1,8),(2,8),(3,8)) for v in ('reference','default')}
    rows={};projections={}
    for row in saved['records']:
        key=row['block'],row['op'],row['N'],row['variant'];require(key in expected and key not in rows,'duplicate calibration cell')
        require(row['directory']==f'b{key[0]:02}/{key[1]}-{key[2]}/{key[3]}', 'calibration cell directory differs')
        check_snapshot(host,row['host_before']);check_snapshot(host,row['host_after'])
        cell=directory/row['directory'];request=json.loads((cell/'request.json').read_text())
        require(request['kernel_sha256']==sha(build/('default.elf' if row['variant']=='default' else 'coin-A.elf')),'not the frozen same-mechanism Kernel')
        result=verify_coin(cell,build,'A',build/'default.elf' if row['variant']=='default' else None,
                           original_build=original_build)
        require(semantic(result)==row['projection'],'calibration raw changed')
        steady=[r['service_ns'] for r in result['results'] if r['role']=='measure']
        require(len(steady)==100 and all(v is not None for v in steady),'calibration steady population incomplete')
        rows[key]=statistics.median(steady);projections[key]=semantic(result)
    require(set(rows)==expected,'missing calibration blocks')
    for b,op,n,v in expected:require(projections[b,op,n,'reference']==projections[b,op,n,'default'],'calibration behavior differs')
    return dict(status='PASS',qualification='same-mechanism calibration; no subtraction',
        paired={f'{op}-{n}':paired_ci([rows[b,op,n,'reference'] for b in range(10)],
            [rows[b,op,n,'default'] for b in range(10)]) for op,n in ((0,1),(1,8),(2,8),(3,8))})
