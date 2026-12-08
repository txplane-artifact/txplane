"""G7 main-matrix lifecycle with sealed inputs and independent offline replay.

The archive verifier checks portable replay after the measurement matrix completes.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import sys
import time
import uuid

from build_storage import record_source, seal_inputs, source_identity, verify_inputs, verify_provenance
from e05_experiment import inventory, read, require, write
from e07_g7_build import check_build, prepare as build, sha
from e07_g7_contract import CASE, MODES, compiled, plan, verify_schedule
from e07_g7_oracle import request_schema, semantic_projection
from e07_g7_resources import verify_resource_sequence
from e07_g7_stats import analyze

DIRECTORY='experiments/e07-conditional-sharing/cases/execution-organization'


def replay_inputs(files):
    from e07_r06_contract import configuration_replay_inputs
    return {n:h for n,h in files.items() if
        (n.startswith(('experiments/support/runner/','scripts/txplane_build_cache/')) and n.endswith('.py'))
        or n.startswith(DIRECTORY+'/') or n=='experiments/e07-conditional-sharing/config/r06-design-source.json'} | configuration_replay_inputs(files)


def copy_build(source, destination):
    source,destination=Path(source).resolve(),Path(destination).resolve()
    manifest=check_build(source)
    destination.mkdir()
    for name,component in manifest['components'].items():
        for filename in component['artifacts']:
            target=destination/name/filename
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(source/name/filename,target)
    for filename in ('manifest.json','toolchains.json','provenance/source.json','provenance/source.patch'):
        target=destination/filename;target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(source/filename,target)
    check_build(destination)


def prepare(root,directory,profile,*,existing_build=None,admission=None,design_lock=None):
    from performance_host import selected_cpu,topology
    root,directory=Path(root).resolve(),Path(directory).resolve()
    require(not directory.exists(),'G7 run already exists')
    require(profile!='paper' or admission is not None,'G7 paper preparation requires combined admission evidence')
    selected=plan(profile);directory.mkdir(parents=True)
    files=source_identity(root);source=record_source(root,directory,files)
    replay=seal_inputs(root,directory/'replay',replay_inputs(files),files)
    lock_path=design_lock or DIRECTORY+'/design-source.json'
    require(not Path(lock_path).is_absolute() and '..' not in Path(lock_path).parts,'invalid G7 design lock path')
    lock=read(root/lock_path)
    from public_protocol import freeze
    freeze(root, lock, directory / "design")
    write(directory/'status.json',dict(state='building'))
    if existing_build:copy_build(existing_build,directory/'build')
    else:build(root,directory/'build')
    artifacts=check_build(directory/'build')
    require(all(n in artifacts['variants'] for n in [m+'-'+p for m in MODES for p in ('off','count','trace')]+['clean-off']),
            'G7 missing clean or probe build')
    require(all(files.get(n)==h for c in artifacts['components'].values() for n,h in c['inputs']['files'].items()),
            'G7 build differs from recorded compilation sources')
    require(all(sha(root/n)==h for n,h in replay.items()),'G7 verifier changed during preparation')
    cpu=selected_cpu()
    metadata=dict(schema='txplane.e07.g7.run.v1',plan=selected,run_id=directory.name,replay_inputs=replay,
        recorded_directory=str(directory),
        source_commit=source['base_commit'],source_patch_sha256=source['patch_sha256'],design=lock,cpu=cpu,
        host=dict(machine_id=sha(Path('/etc/machine-id')),topology=topology(cpu)))
    if design_lock:metadata['design_lock_path']=lock_path
    if profile=='paper':
        from e07_g7_r06_admission import freeze
        freeze(admission,directory/'admission',directory/'build')
        metadata['admission_sha256']=sha(directory/'admission/seal.json')
    write(directory/'run.json',metadata)
    sealed=['run.json','source.json','source.patch','build/manifest.json',*('design/'+n for n in lock['documents'])]
    if profile=='paper':sealed.append('admission/seal.json')
    write(directory/'prepare.json',dict(schema='txplane.e07.g7.prepare.v1',files={n:sha(directory/n) for n in sealed}))
    write(directory/'status.json',dict(state='prepared'))
    return metadata


def prepared(directory):
    directory=Path(directory).resolve();seal=read(directory/'prepare.json')
    require(seal['schema']=='txplane.e07.g7.prepare.v1' and all(not Path(n).is_absolute() and
        '..' not in Path(n).parts and sha(directory/n)==h for n,h in seal['files'].items()),'G7 prepared inputs changed')
    metadata=read(directory/'run.json');verify_schedule(metadata['plan'])
    require(Path(metadata['recorded_directory']).is_absolute(),'G7 invalid recorded run location')
    expected={'run.json','source.json','source.patch','build/manifest.json'}|{'design/'+n for n in metadata['design']['documents']}
    if metadata['plan']['profile']=='paper':expected.add('admission/seal.json')
    require(set(seal['files'])==expected,'G7 prepared inventory differs')
    source=verify_provenance(directory)
    require(metadata['source_commit']==source['base_commit'] and metadata['source_patch_sha256']==source['patch_sha256'],
            'G7 source binding differs')
    require(metadata['replay_inputs']==replay_inputs(source['files']),'G7 replay inventory differs')
    verify_inputs(directory/'replay',metadata['replay_inputs'])
    lock_path=metadata.get('design_lock_path',DIRECTORY+'/design-source.json')
    require(not Path(lock_path).is_absolute() and '..' not in Path(lock_path).parts,'invalid frozen G7 design lock path')
    require(read(directory/'replay'/lock_path)==metadata['design'],'G7 frozen design differs')
    artifacts=check_build(directory/'build')
    require(all(source['files'].get(n)==h for c in artifacts['components'].values() for n,h in c['inputs']['files'].items()),
            'G7 compiled sources differ from run')
    if metadata['plan']['profile']=='paper':
        from e07_g7_r06_admission import verify_package
        require(metadata.get('admission_sha256')==sha(directory/'admission/seal.json'),'G7 admission identity differs')
        verify_package(directory/'admission',directory/'build')
    return metadata


def request_for(directory,job):
    directory=Path(directory).resolve()
    recorded=Path(read(directory/'run.json')['recorded_directory'])
    def artifact(path):
        p=directory/'build'/path
        return dict(path=str(recorded/'build'/path),sha256=sha(p))
    return dict(schema=request_schema(read(directory/'build/manifest.json')),sequence_id=job['id'],
        bpa=artifact('guest/guest.bpa'),kernel=artifact('kernel/kernel.elf'),**job['input'],
        scenario='normal',grant_boundary=0,diagnostics=False,
        warmup_transactions=job['warmup'],measured_transactions=job['steady'])


def execute(root,directory):
    from performance_host import exclusive,snapshot,check_snapshot
    from execution_protocol import execution_environment
    from process_budget import run
    root,directory=Path(root).resolve(),Path(directory).resolve();metadata=prepared(directory)
    require(str(directory)==metadata['recorded_directory'],'G7 execution relocation requires a fresh preparation')
    # prepared() recomputes the sealed combined admission before any paper tx.
    require(sha(Path('/etc/machine-id'))==metadata['host']['machine_id'],'G7 execution host differs')
    cpu=metadata['cpu'];require(cpu in os.sched_getaffinity(0),'G7 selected CPU unavailable')
    artifacts=read(directory/'build/manifest.json')
    require(all(sha(root/n)==h for c in artifacts['components'].values() for n,h in c['inputs']['files'].items()),
            'G7 live compilation source changed after prepare')
    write(directory/'status.json',dict(state='running'))
    from intra_execution import measurement_plan, measure
    groups={}
    for job in metadata['plan']['jobs']:
        groups.setdefault((job['scene'],job['block']),[]).append(job)
    schedule=measurement_plan('E07-G7',list(groups.values()),dict(
        artifacts={n:{k:v for k,v in c['artifacts'].items() if k in ('driver','guest.bpa','kernel.elf')} for n,c in artifacts['components'].items()},runner=sha(__file__)),cpu,directory,
        strata=[g[0]['scene'] for g in groups.values()])
    def observation(raw,job):
        result=read(raw/'result.json');attempt=read(raw/'attempt.json')
        return dict(mode=job['mode'],median_ns=statistics.median(
            t['service_ns'] for t in result['transactions'] if t['role']=='measure'),
            host_before=attempt['host_before'],host_after=attempt['host_after'])
    def run_block(index,group,cpu):
        rows=[]
        for job in group:
            raw=directory/'raw'/job['id'];record=directory/'records'/(job['id']+'.json')
            if record.exists():
                saved=read(record);require(saved['files']==inventory(raw),'G7 saved raw changed')
                require(saved['state']=='executed','G7 failed sample retained; use a fresh run ID')
                rows.append(observation(raw,job))
                continue
            require(not raw.exists(),'G7 unfinished sample retained; use a fresh run ID')
            raw.mkdir(parents=True);write(raw/'request.json',request_for(directory,job))
            variant=artifacts['variants'][job['mode']+'-off'];driver=directory/'build'/variant['driver']
            require(sha(driver)==variant['sha256'],'G7 executable changed')
            before=snapshot(cpu);check_snapshot(schedule['host'][str(cpu)],before)
            argv=['taskset','-c',str(cpu),'prlimit','--as=4294967296',str(driver),
                '--execution-organization-sequence',str(raw/'request.json'),str(raw/'result.json')]
            print('G7 RUN',job['id'],flush=True);started=time.monotonic_ns()
            with (raw/'stdout.log').open('x') as out,(raw/'stderr.log').open('x') as err:
                code,_,outcome=run(argv,cwd=root,env=execution_environment(),stdout=out,stderr=err,timeout=300)
            after=snapshot(cpu)
            write(raw/'attempt.json',dict(argv=argv,job=job,cpu=cpu,driver_sha256=variant['sha256'],
                exit_code=code,outcome=outcome,elapsed_ns=time.monotonic_ns()-started,host_before=before,host_after=after))
            state='executed' if code==0 and outcome=='finished' else 'failed'
            write(record,dict(state=state,files=inventory(raw)))
            check_snapshot(schedule['host'][str(cpu)],after)
            require(state!='failed','G7 failed native sample retained')
            rows.append(observation(raw,job))
        return rows
    measure(schedule,run_block,directory,metrics=lambda rows:{r['mode']:r['median_ns'] for r in rows})
    write(directory/'status.json',dict(state='executed',failed=[]))



def verify(directory):
    from performance_host import check_snapshot
    directory=Path(directory).resolve();metadata=prepared(directory);selected=metadata['plan']
    artifacts=read(directory/'build/manifest.json');samples=[];references={};failures=[]
    direct_full = False
    if selected['profile'] == 'paper':
        from e07_g7_r06_admission import DIRECT_SCHEMA
        direct_full = read(directory/'admission/seal.json')['schema'] == DIRECT_SCHEMA
    from intra_execution import read_plan,formal
    schedule=read_plan(directory,'E07-G7')
    require({p.name for p in (directory/'raw').iterdir()}=={j['id'] for j in selected['jobs']} and
        {p.name for p in (directory/'records').iterdir()}=={j['id']+'.json' for j in selected['jobs']},
        'G7 missing, extra or incomplete raw inventory')
    for job in selected['jobs']:
        raw=directory/'raw'/job['id'];record=read(directory/'records'/(job['id']+'.json'))
        require(record['files']==inventory(raw),'G7 raw evidence changed')
        req=read(raw/'request.json');require(req==request_for(directory,job),'G7 frozen request differs')
        attempt=read(raw/'attempt.json');variant=artifacts['variants'][job['mode']+'-off']
        cpu=metadata['cpu'];host=metadata['host']['topology']
        if schedule is not None:
            index=next(i for i,g in enumerate(schedule['units']) if job in g)
            cpu=schedule['cpus'][index];host=schedule['host'][str(cpu)]
        require(attempt['job']==job and attempt['cpu']==cpu and
            attempt['driver_sha256']==variant['sha256'],'G7 attempt identity differs')
        if direct_full:
            require(attempt['argv'][:5] == ['taskset','-c',str(cpu),'prlimit','--as=4294967296'],
                    'G7 formal CPU binding or process budget differs')
        for when in ('host_before','host_after'):check_snapshot(host,attempt[when])
        if record['state']!='executed':
            failures.append(dict(job_id=job['id'],outcome=attempt['outcome'],exit_code=attempt['exit_code']))
            continue
        require(attempt['exit_code']==0 and attempt['outcome']=='finished','G7 failed process relabelled executed')
        result=read(raw/'result.json')
        require(result['compiled']==compiled(job['mode'],'off') and result['driver_sha256']==variant['sha256'] and
            result['request_sha256']==sha(raw/'request.json') and result['bpa_sha256']==req['bpa']['sha256'] and
            result['kernel_sha256']==req['kernel']['sha256'],'G7 raw artifact selection differs')
        projection=semantic_projection(result,req,require_type_capacity=bool(metadata.get('design_lock_path')))
        verify_resource_sequence(result,job['mode'],'off')
        pair=(job['scene'],job['block'])
        if pair in references:require(references[pair]==projection,'G7 canonical semantics differ within paired block')
        else:references[pair]=projection
        samples.append(dict(job=job,raw=result))
    # Missing process samples stay explicit; unaffected pairs retain their raw
    # statistics. A failed/missing pair cannot acquire a CI or speed ratio.
    statistics=analyze(selected,samples,process_failures=failures)
    summary=dict(schema='txplane.e07.g7.summary.v1',case_id=CASE,run_id=metadata['run_id'],
        profile=selected['profile'],status='PASS' if not failures else 'FAIL',
        main_matrix_pass=not failures,executed_sequences=len(samples),expected_sequences=len(selected['jobs']),
        process_failures=failures,implementation_accepted=False,semantic_accepted=False,
        performance_accepted=False,science_pass=False,
        pending=['combined semantic/probe admission','clean isolation and regression calibration',
                 'physical resource accounting','12-block paper sampling and offline reproduction'])
    if selected['profile']=='paper' and formal(schedule):
        summary.update(implementation_accepted=True,semantic_accepted=True,
            performance_accepted=not failures and statistics['timer_qualified'] and statistics['paper_sampling_complete'],
            admission_sha256=metadata['admission_sha256'],
            pending=['final portable paper replay, tamper audit and artifact publication'])
        from science_acceptance import result as science_result
        summary.update(science_result('G7 full registered semantics and paired frame-organization effects',
                                      dict(admitted_native_measurements=summary['performance_accepted'])))
        disclosure=read(directory/'admission/checks.json').get('calibration_disclosure')
        if disclosure is not None:
            summary['calibration_disclosure']={k:disclosure[k] for k in (
                'status','original_calibration_status','covered_workloads','original_gate_comparisons',
                'limitations','timing_correction_applied','packet_manifest_sha256')}
        measurement_disclosure=read(directory/'admission/checks.json').get('measurement_disclosure')
        if measurement_disclosure is not None:
            summary['measurement_disclosure']=measurement_disclosure
        if not statistics['timer_qualified']:
            summary['pending'].insert(0,'timer calibration or incomplete samples')
            if not failures:summary['status']='HOLD'
    return summary,statistics


def collect(directory):
    summary,statistics=verify(directory);write(Path(directory)/'summary.json',summary)
    if statistics is not None:write(Path(directory)/'statistics.json',statistics)
    return summary


def lifecycle(args,runner):
    preview=plan(args.profile)
    if args.dry_run or args.action=='list':
        print(json.dumps(dict(action=args.action,**preview),ensure_ascii=False,indent=2));return 0
    require(args.action in ('prepare','run','all','collect','verify'),'G7 supports prepare/run/all/collect/verify')
    identity=args.run_id or ('e07-g7-'+uuid.uuid4().hex[:12] if args.action in ('prepare','run','all') else '')
    require(identity and runner.ID.fullmatch(identity),'G7 needs a valid run ID')
    directory=runner.run_path('E07',args.profile,identity);directory.parent.mkdir(parents=True,exist_ok=True)
    with runner.locked(directory.parent):
        if args.action in ('prepare','run','all'):
            if directory.exists():
                require(args.resume or args.skip_existing,'G7 run exists; use resume or a fresh ID')
                require(prepared(directory)['plan']==preview,'G7 selection changed')
            else:
                require(not(args.resume or args.skip_existing),'G7 resume requires an existing run')
                prepare(runner.ROOT,directory,args.profile,admission=getattr(args,'e07_g7_admission',None))
            if args.action=='prepare':
                print(json.dumps(dict(status='PREPARED',directory=str(directory))));return 0
            if not args.skip_existing:execute(runner.ROOT,directory)
        result=collect(directory)
    print(json.dumps(dict(directory=str(directory),**result),ensure_ascii=False,indent=2))
    return 0 if result['status']=='PASS' else 1


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=['verify','collect'])
    parser.add_argument('directory',type=Path);args=parser.parse_args()
    result=collect(args.directory) if args.action=='collect' else verify(args.directory)[0]
    print(json.dumps(result,ensure_ascii=False,indent=2))
    raise SystemExit(0 if result['status']=='PASS' else 1)
