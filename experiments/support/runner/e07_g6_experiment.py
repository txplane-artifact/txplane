"""E07 G6: compile-fixed artifact cache, same-process minimal-return sequences.

Preparation consumes an explicit existing production workload request, verifying
its sealed BPA/Kernel hashes. No guest rebuild or all-cache coldness is implied.
"""
from configured_build import environment as configured_environment
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import sys
import time

from build_storage import record_source, source_identity
from e07_build import HOST_PROFILE_ARGS
from execution_protocol import execution_environment
from performance_host import exclusive, selected_cpu, snapshot, topology

ROOT = Path(__file__).resolve().parents[3]
CASE = 'E07-COST-ARTIFACT-CACHE'
VARIANTS = ('bypass-off', 'reuse-off', 'bypass-count', 'reuse-count')


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def read(path):
    return json.loads(path.read_text())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(ok, why):
    if not ok:
        raise ValueError(why)


def current_build(manifest):
    schema = manifest['schema']
    require(schema in ('txplane.e07-g6.build.v1', 'txplane.e07-g6.build.v3'),
            'G6 build schema differs; use the verifier archived with the batch')
    return schema == 'txplane.e07-g6.build.v3'


def features(variant):
    require(variant in VARIANTS, 'G6 unknown compiled variant')
    mode, probe = variant.split('-')
    return ['software-mmu-only', 'e07-artifact-cache-' + mode] + (
        ['e07-artifact-cache-count'] if probe == 'count' else [])


def prepare(directory, request, profile):
    require(not directory.exists(), 'use a new output directory')
    base = read(request)
    require(base['workload'] == 'sensitive' and base['genesis'] == 'plain' and
            all(s['module'] == 'bench' and s['function'] == 'minimal' and s['entry_id'] == 0
                and not s['payload_hex'] and s['access'] is None for s in base['steps']),
            'G6 requires an existing successful production minimal-return request')
    directory.mkdir(parents=True)
    write(directory/'source-request.json', base)
    for kind, suffix in [('bpa', '.bpa'), ('kernel', '.elf')]:
        source = Path(base[kind])
        require(sha(source) == base[kind+'_sha256'], 'sealed input hash changed: '+kind)
        target = directory/(kind+suffix)
        shutil.copy2(source, target)
        base[kind] = str(target)
    record_source(ROOT, directory/'source')
    sources = source_identity(ROOT)
    compiler_inputs = {n:h for n,h in sources.items() if n.startswith(('chain/', 'vm/', 'common/', 'sdk-and-tools/', 'kernel/')) or n in ('Cargo.toml','Cargo.lock','rust-toolchain.toml','.cargo/config.toml')}
    manifest = dict(schema='txplane.e07-g6.build.v1', case=CASE, profile=profile,
                    source_request=str(request), base=base, compiler_inputs=compiler_inputs,
                    rustc=subprocess.check_output(['rustc','-Vv'],text=True), builds={})
    target = ROOT/'target/e07-g6-compiler'
    feature_proof={}
    for variant in VARIANTS:
        command = ['cargo','build', *HOST_PROFILE_ARGS, '--release','--locked','--offline',
                   '-p','txplane-chain','--no-default-features','--features',','.join(features(variant)),
                   '--bin','txplane-contract-runner']
        print('Build '+variant, flush=True)
        with (directory/(variant+'.build.log')).open('w') as log:
            subprocess.run(command, cwd=ROOT, env=configured_environment(ROOT, command, dict(os.environ, CARGO_TARGET_DIR=str(target))),
                           stdout=log, stderr=subprocess.STDOUT, check=True)
        binary = directory/variant
        shutil.copy2(target/'release/txplane-contract-runner', binary)
        expected=set(features(variant))|{'e07-cleanup-dirty-pages','e07-reference-paths','riscv32-vm','software-mmu'}
        fingerprints=[p for p in (target/'release/.fingerprint').glob('txplane-chain-*/bin-txplane-contract-runner.json')
                      if set(json.loads(read(p)['features']))==expected]
        require(fingerprints, 'actual Cargo feature fingerprint absent')
        fp=max(fingerprints,key=lambda p:p.stat().st_mtime_ns)
        feature_proof[variant]=dict(fingerprint_path=str(fp),fingerprint=read(fp))
        write(directory/'compiled-features.json',feature_proof)
        manifest['builds'][variant] = dict(argv=command, sha256=sha(binary), features=features(variant))
        write(directory/'manifest.json', manifest)
    require(all(sha(ROOT/n)==h for n,h in compiler_inputs.items()), 'compiler inputs changed during build')
    return manifest


def run_one(directory, manifest, variant, name, cpu, clear=False):
    request = copy.deepcopy(manifest['base'])
    count = 8 if clear else (103 if manifest['profile']=='paper' else 11)
    step = request['steps'][0]
    request['steps'] = [dict(step, role='warmup' if i<3 else 'measure') for i in range(count)]
    request['e06_success_sequence'] = dict(warmup=3, measure=count-3, order='warmup-then-measure')
    request['artifact_cache_experiment'] = dict(mode=variant.split('-')[0], clear_before_steps=[4] if clear else [])
    request['sequence_id'] = name
    request['execution']['logical_sequence_id'] = name
    raw = directory/'raw'/name
    require(not raw.exists(),'G6 attempt already exists; preserve its raw and use a new batch')
    write(raw/'request.json', request)
    command = ['taskset','--cpu-list',str(cpu),str(directory/variant), '--workload-sequence',
               str(raw/'request.json'),str(raw/'sequence.json')]
    write(raw/'command.json', dict(argv=command, binary_sha256=sha(directory/variant), before=snapshot(cpu)))
    with (raw/'stdout.log').open('w') as out, (raw/'stderr.log').open('w') as err:
        subprocess.run(command,cwd=ROOT,env=execution_environment(),stdout=out,stderr=err,check=True,timeout=180)
    write(raw/'host-after.json',snapshot(cpu))
    return read(raw/'sequence.json')


SEMANTIC = ('status','raw_status','failure','returned_hex','events_hex','changed_objects','created_objects',
            'deleted_objects','gas_consumed','native_instructions','cross_domain_calls','object_effect_count')

def projection(value):
    return dict(objects_before=value['objects_before'], objects_after=value['objects_after'],
                gas_before=value['gas_before'], gas_after=value['gas_after'],
                transactions=[dict(receipt={k:t['receipt'][k] for k in SEMANTIC},
                                   fee_settlement=t['fee_settlement']) for t in value['transactions']])


def check(value, mode, probe, clear=False):
    require(value['terminal_status']=='completed' and value['fallback_count']==0, 'transaction failure/fallback')
    g6=value['artifact_cache_experiment']; rows=g6['rows']
    require(g6['mode']==mode and g6['probe']==probe,'compiled variant mismatch')
    require(len(rows)==len(value['transactions'])-1,'cache evidence coverage')
    for i,(row,tx) in enumerate(zip(rows,value['transactions'][1:])):
        require(tx['receipt']['status']=='Committed' and tx['receipt']['returned_hex']=='', 'minimal result mismatch')
        a,b=row['before'],row['after']
        require(row['step']==i and a['cleared']==(clear and i==4) and not b['cleared'], 'cache clear schedule mismatch')
        if i==0: require(a['entries']==0, 'first invocation is not cache cold')
        require(not a['reuse_verified_identity'] and not b['reuse_verified_identity'],'identity shortcut enabled')
        cold=mode=='bypass' or i==0 or (clear and i==4)
        c=tx['receipt']['cache']
        require(c['cache_hits']==(0 if cold else 1) and c['cache_misses']==(1 if cold else 0),'cache behavior mismatch')
        require(b['entries']==(0 if mode=='bypass' else 1),'cache residency mismatch')
        if probe=='count':
            delta={k:b['counts'][k]-a['counts'][k] for k in a['counts']}
            require(delta['lookups']==1 and delta['hits']==(0 if cold else 1) and
                    delta['cold_constructions']==int(cold),'cache counter mismatch')
        else:
            require(a['counts'] is None and b['counts'] is None,'off has counters')
    return projection(value)


def run_catalog(profile):
    require(profile in ('quick','paper'),'unknown G6 sampling profile')
    runs=[dict(name='clear-'+v,variant=v,clear=True,block=None) for v in VARIANTS]
    for block in range(10 if profile=='paper' else 1):
        for variant in (('bypass-off','reuse-off') if block%2==0 else ('reuse-off','bypass-off')):
            runs.append(dict(name=f'block-{block:02d}-{variant}',variant=variant,clear=False,block=block))
    return runs


def execute(directory,*,stage='all',admission=None):
    directory=Path(directory)
    manifest=read(directory/'manifest.json');cpu=selected_cpu()
    require(stage in ('all','correctness','samples'),'invalid G6 execution stage')
    current=current_build(manifest)
    require(not (current and manifest['profile']=='paper' and stage=='all'),
            'R06 G6 paper requires correctness, calibration, admission, then samples')
    require(all(sha(directory/v)==b['sha256'] for v,b in manifest['builds'].items()),'driver hash mismatch')
    catalog=run_catalog(manifest['profile']);clear=[r for r in catalog if r['clear']]
    if stage=='samples':
        require(current and manifest['profile']=='paper','G6 samples stage requires the current paper adapter')
        from e07_r06 import require_formal
        require_formal(directory,admission,'G6')
        require(read(directory/'runs.json')==clear,'G6 samples already started or correctness inventory differs')
        from performance_host import check_snapshot
        check_snapshot(read(directory/'host.json'),snapshot(cpu))
        runs=clear.copy();pending=[r for r in catalog if not r['clear']]
    else:
        require(not (directory/'runs.json').exists() and not (directory/'host.json').exists(),
                'G6 execution already started; preserve the original attempt')
        write(directory/'host.json',topology(cpu));runs=[]
        pending=clear if stage=='correctness' else catalog
    from intra_execution import measurement_plan,measure,parallel_map
    functional=[r for r in pending if r['clear']]
    # Diagnostic cache-clear histories remain indivisible and keep their original
    # CPU observation. Their timings are explanatory, never production samples.
    for item in functional:
        run_one(directory,manifest,item['variant'],item['name'],cpu,True)
        runs.append(item);write(directory/'runs.json',runs)
    samples=[r for r in pending if not r['clear']]
    if samples:
        groups=[samples[i:i+2] for i in range(0,len(samples),2)]
        execution=measurement_plan('E07-G6',groups,dict(builds=manifest['builds'],
            bpa=manifest['base']['bpa_sha256'],kernel=manifest['base']['kernel_sha256'],runner=sha(Path(__file__))),cpu,directory,strata=['minimal-cache']*len(groups))
        def run_pair(index,group,cpu):
            result=[]
            for item in group:
                value=run_one(directory,manifest,item['variant'],item['name'],cpu,False)
                raw=directory/'raw'/item['name']
                check(value,*item['variant'].split('-'),False)
                result.append(dict(item=item,mean_ns=statistics.mean(t['service_end_ns']-t['service_start_ns'] for t in value['transactions'][1:] if t['role']=='measure'),
                    host_before=read(raw/'command.json')['before'],host_after=read(raw/'host-after.json')))
            return result
        for group in measure(execution,run_pair,directory,metrics=lambda rows:{r['item']['variant']:r['mean_ns'] for r in rows}):
            runs.extend(r['item'] for r in group)
        write(directory/'runs.json',runs)
    if stage!='samples':additional_correctness(directory)
    return collect(directory,functional_only=stage=='correctness')


def additional_correctness(directory):
    """Different legally deployed member contents; never pooled with timing."""
    manifest=read(directory/'manifest.json'); cpu=selected_cpu(); oracle=None; evidence=[]
    for variant in VARIANTS:
        mode,probe=variant.split('-'); request=copy.deepcopy(manifest['base'])
        a=dict(request['steps'][0],role='measure')
        b=dict(a,module='depth0',function='walk',entry_id=0,payload_hex='0000000000000000')
        request['steps']=[copy.deepcopy(a if i%2==0 else b) for i in range(8)]
        request.pop('e06_success_sequence',None)
        request['artifact_cache_experiment']=dict(mode=mode,clear_before_steps=[])
        name='alternation-'+variant;request['sequence_id']=name
        request['execution']['logical_sequence_id']=name
        raw=directory/'raw'/name;write(raw/'request.json',request)
        command=['taskset','--cpu-list',str(cpu),str(directory/variant),'--workload-sequence',
                 str(raw/'request.json'),str(raw/'sequence.json')]
        write(raw/'command.json',dict(argv=command,binary_sha256=sha(directory/variant)))
        with (raw/'stdout.log').open('w') as out,(raw/'stderr.log').open('w') as err:
            subprocess.run(command,cwd=ROOT,env=execution_environment(),stdout=out,stderr=err,check=True,timeout=180)
        evidence.append(dict(name=name,variant=variant))
    rejects=[]
    for mode in ('bypass','reuse'):
        base=read(directory/'raw'/('clear-'+mode+'-off')/'request.json')
        mutations=[('wrong-mode',lambda r:r['artifact_cache_experiment'].update(mode='reuse' if mode=='bypass' else 'bypass')),
                   ('duplicate-clear',lambda r:r['artifact_cache_experiment'].update(clear_before_steps=[1,1])),
                   ('out-of-range-clear',lambda r:r['artifact_cache_experiment'].update(clear_before_steps=[8])),
                   ('identity-shortcut',lambda r:r['execution']['configuration'].update(static_validation='verified-arc-identity'))]
        for name,mutate in mutations:
            r=copy.deepcopy(base);mutate(r);raw=directory/'negative'/(mode+'-'+name)
            write(raw/'request.json',r)
            command=[str(directory/(mode+'-off')),'--workload-sequence',str(raw/'request.json'),str(raw/'sequence.json')]
            result=subprocess.run(command,cwd=ROOT,env=execution_environment(),capture_output=True,text=True,timeout=30)
            (raw/'stderr.log').write_text(result.stderr);(raw/'stdout.log').write_text(result.stdout)
            require(result.returncode!=0 and 'invalid G6 mode, identity policy' in result.stderr and not (raw/'sequence.json').exists(),'invalid request was not rejected at G6 validation: '+name)
            rejects.append(dict(mode=mode,case=name,exit_code=result.returncode,argv=command))
    write(directory/'additional.json',dict(alternation=evidence,rejections=rejects))
    return check_additional(directory)


def check_additional(directory):
    evidence=read(directory/'additional.json');manifest=read(directory/'manifest.json');oracle=None
    require({e['variant'] for e in evidence['alternation']}==set(VARIANTS),'missing alternation variant')
    for e in evidence['alternation']:
        raw=directory/'raw'/e['name'];value=read(raw/'sequence.json');mode,probe=e['variant'].split('-')
        require(value['terminal_status']=='completed' and value['fallback_count']==0,'alternating deployment/execution rejected')
        require(value['driver_sha256']==manifest['builds'][e['variant']]['sha256'] and
                value['request_sha256']==sha(raw/'request.json') and value['bpa_sha256']==manifest['base']['bpa_sha256'],
                'alternation identity binding')
        rows=value['artifact_cache_experiment']['rows'];txs=value['transactions'][1:]
        require(len(rows)==len(txs)==8,'alternation coverage')
        require(rows[0]['before']['entries']==0,'alternation is not cold')
        for i,(row,tx) in enumerate(zip(rows,txs)):
            require(tx['module']==('bench' if i%2==0 else 'depth0') and tx['receipt']['status']=='Committed', 'wrong alternating root')
            require(tx['receipt']['returned_hex']==('' if i%2==0 else '0169ea40'), 'alternate return differs from source-derived oracle')
            c=tx['receipt']['cache'];a,b=row['before'],row['after']
            require(not a['reuse_verified_identity'] and not b['reuse_verified_identity'],'identity shortcut enabled')
            if mode=='bypass':
                require(c['cache_hits']==0 and c['cache_misses']>0 and b['entries']==0,'bypass alternation cached')
            elif i<2:
                require(c['cache_misses']>0 and b['entries']>a['entries'],'different deployed content not reconstructed')
            else:
                require(c['cache_hits']>0 and c['cache_misses']==0 and b['entries']==a['entries'],'alternate content failed to reuse')
            if probe=='count':
                require(b['counts']['hits']-a['counts']['hits']==c['cache_hits'] and
                        b['counts']['cold_constructions']-a['counts']['cold_constructions']==c['cache_misses'], 'alternation counters')
        current=projection(value)
        if oracle is None:oracle=current
        require(current==oracle,'alternation off/count/mode semantic divergence')
    require(len(evidence['rejections'])==8 and all(r['exit_code']!=0 for r in evidence['rejections']),'missing negative requests')
    for reject in evidence['rejections']:
        raw=directory/'negative'/(reject['mode']+'-'+reject['case'])
        require('invalid G6 mode, identity policy' in (raw/'stderr.log').read_text() and not (raw/'sequence.json').exists(), 'wrong rejection boundary')
    return dict(status='PASS',alternation='bench/minimal <-> depth0/walk(0,0); same deployed BPA, different member contents',
                variants=4,invocations=32,invalid_requests_rejected=8)


def collect(directory, *, save=True, functional_only=False):
    directory=Path(directory).resolve()
    manifest=read(directory/'manifest.json'); runs=read(directory/'runs.json')
    proof=read(directory/'compiled-features.json')
    require(set(proof)==set(manifest['builds'])==set(VARIANTS), 'missing compiled variant evidence')
    current=current_build(manifest)
    for variant in VARIANTS:
        expected=set(features(variant))|({'e07-artifact-cache'} if current else
                                        {'e07-cleanup-dirty-pages','e07-reference-paths'})|{'riscv32-vm','software-mmu'}
        actual=(proof[variant]['resolved']['txplane_chain'] if current else
                json.loads(proof[variant]['fingerprint']['features']))
        require(set(actual)==expected and
                manifest['builds'][variant]['features']==features(variant), 'actual compile feature mismatch')
        if current:
            require(set(proof[variant]['resolved']['riscv32_vm'])=={'software-mmu','software-mmu-only'},
                    'G6 changed a VM mechanism other than ReadonlyArtifactCache')
    pairs={}; clear_projection=None; summaries=[];instances=set()
    require(manifest['profile'] in ('quick','paper'), 'unknown sampling profile')
    catalog=run_catalog(manifest['profile'])
    if functional_only:
        clear=[r for r in catalog if r['clear']]
        require(runs==clear or runs==catalog,'incomplete G6 correctness catalog')
        runs=clear
    else:require(runs==catalog,'G6 sampling order or population differs')
    require({r['variant'] for r in runs if r['clear']}==set(VARIANTS), 'missing off/count clear variant')
    require(all(r['variant'] in ('bypass-off','reuse-off') for r in runs if not r['clear']), 'probe timing mixed in')
    require(len(runs)==(4 if functional_only else 4+2*(10 if manifest['profile']=='paper' else 1)), 'missing required run')
    require(len({r['name'] for r in runs})==len(runs), 'duplicate run')
    for kind,suffix in (('bpa','.bpa'),('kernel','.elf')):
        require(sha(directory/(kind+suffix))==manifest['base'][kind+'_sha256'], 'sealed input changed')
    for variant,build in manifest['builds'].items():
        require(sha(directory/variant)==build['sha256'], 'compiled driver changed')
    from intra_execution import read_plan
    schedule=read_plan(directory,'E07-G6')
    for run in runs:
        raw=directory/'raw'/run['name']; value=read(raw/'sequence.json')
        mode,probe=run['variant'].split('-')
        request=read(raw/'request.json')
        instance=value['process_instance_id']
        require(instance not in instances,'G6 independent sequence reused a process');instances.add(instance)
        from performance_host import check_snapshot
        command=read(raw/'command.json')
        require(command['binary_sha256']==manifest['builds'][run['variant']]['sha256'],'G6 launch driver identity differs')
        host=read(directory/'host.json')
        if schedule is not None and not run['clear']:
            i=next(i for i,g in enumerate(schedule['units']) if run in g);cpu=schedule['cpus'][i]
            require(command['argv'][:3]==['taskset','--cpu-list',str(cpu)],'G6 paired CPU changed')
            host=schedule['host'][str(cpu)]
        for state in (command['before'],read(raw/'host-after.json')):check_snapshot(host,state)
        require(value['request_sha256']==sha(raw/'request.json') and
                value['driver_sha256']==manifest['builds'][run['variant']]['sha256'] and
                all(value[k+'_sha256']==manifest['base'][k+'_sha256'] for k in ('bpa','kernel')),
                'request/driver/guest binding mismatch')
        require(request['artifact_cache_experiment']==dict(mode=mode, clear_before_steps=[4] if run['clear'] else []),
                'changed cache schedule')
        expected_count=8 if run['clear'] else (103 if manifest['profile']=='paper' else 11)
        require(len(value['transactions'])==len(request['steps'])+1==expected_count+1, 'transaction coverage mismatch')
        require(all(t['module']=='bench' and t['function']=='minimal' and t['entry_id']==0 and
                    t['payload_hex']=='' and t['access'] is None and t['expected']=='Committed' and
                    t['role']==('warmup' if i<3 else 'measure') for i,t in enumerate(request['steps'])), 'minimal sampling workload changed')
        require(all(t['role']==request['steps'][i]['role'] for i,t in enumerate(value['transactions'][1:])), 'observed roles changed')
        semantic=check(value,mode,probe,run['clear'])
        if run['clear']:
            if clear_projection is None: clear_projection=semantic
            require(semantic==clear_projection,'off/count/bypass/reuse semantic divergence')
        else:
            pairs.setdefault(run['block'],{})[mode]=semantic
        tx=value['transactions'][1:];steady=tx[3:]
        require(all(t['service_end_ns']>t['service_start_ns'] for t in tx),'G6 nonpositive service interval')
        summaries.append(dict(**run, cold_ns=tx[0]['service_end_ns']-tx[0]['service_start_ns'],
            steady_mean_ns=statistics.mean(t['service_end_ns']-t['service_start_ns'] for t in steady),
            parse_mean_ns=statistics.mean(t['receipt']['cache']['parse_ns'] for t in steady),
            prelink_mean_ns=statistics.mean(t['receipt']['cache']['prelink_ns'] for t in steady),
            last_cache=value['artifact_cache_experiment']['rows'][-1]['after']))
    if functional_only:
        result=dict(schema='txplane.g6.correctness.v1',status='PASS',clear_sequences=4,
                    additional_correctness=check_additional(directory),formal_sampling=False)
        if save:write(directory/'correctness.json',result)
        return result
    require(all(p['bypass']==p['reuse'] for p in pairs.values()),'paired semantic divergence')
    paired=[]
    for block in sorted(pairs):
        p={r['variant']:r['steady_mean_ns'] for r in summaries if r['block']==block and not r['clear']}
        paired.append(100*(1-p['reuse-off']/p['bypass-off']))
    ci=None
    if len(paired)>=10:
        rng=random.Random(0)
        samples=sorted(statistics.mean(rng.choices(paired,k=len(paired))) for _ in range(10000))
        ci=[samples[249],samples[9749]]
    require(set(pairs)==set(range(10 if manifest['profile']=='paper' else 1)), 'missing paired block')
    result=dict(schema='txplane.e07-g6.result.v1',status='PASS',acceptance='PRELIMINARY',scope='minimal-return paired timing and cache-clear oracle',
                formal_sampling_eligible=schedule is None or schedule['mode']=='normal',
                profile=manifest['profile'],blocks=len(paired),paired_latency_reduction_percent=statistics.mean(paired),
                paired_bootstrap_95_percent_ci=ci,rows=summaries,
                limitations=['Content alternation/tamper covered by unit tests, not deployed alternating-BPA sequence',
                             'Reserved bytes are cache budget accounting, not RSS',
                             'Existing sealed guest artifacts reused; not a guest rebuild',
                             'No clean-production calibration or full paper acceptance is asserted'])
    require((directory/'additional.json').exists(), 'deployed content alternation and rejection evidence absent')
    result['additional_correctness']=check_additional(directory)
    if current:
        require(sha(directory/'fixture/manifest.json')==manifest['fixture_manifest_sha256'],'current-source fixture identity changed')
        result['limitations']=[item for item in result['limitations'] if item!='Existing sealed guest artifacts reused; not a guest rebuild']
        result['guest_build_scope']='R06 current-source fixture; any reuse retains original build provenance and artifacts'
    if result['additional_correctness']['status']=='PASS':
        result['limitations'][0]='Content alternation uses two deployed members of the same sealed BPA; redeployment of the same identity is not covered'
    if save: write(directory/'result.json',result)
    return result


def lifecycle(args, runner):
    if args.action=='list' or args.dry_run:
        print(json.dumps(dict(case=CASE,profiles=['quick','full'],input='--g6-request production minimal request.json')))
        return 0
    require(args.action in ('all','run','collect','verify'), 'G6 supports all/run/collect/verify')
    require(args.profile in ('quick','paper'), 'G6 supports quick/full only')
    require(args.run_id and runner.ID.fullmatch(args.run_id),'G6 requires a valid explicit --run-id')
    directory=runner.run_path('E07',args.profile,args.run_id).resolve()
    if args.action in ('all','run'):
        require(args.g6_request,'G6 requires --g6-request')
        with exclusive():
            prepare(directory,Path(args.g6_request).resolve(),args.profile)
            result=execute(directory)
    else: result=collect(directory)
    print(json.dumps(dict(directory=str(directory),status=result['status']),ensure_ascii=False))
    return 0


if __name__=='__main__':
    from experiment_profile import protocol_profile, public_profile
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['run','verify','execute'])
    parser.add_argument('directory',type=Path)
    parser.add_argument('--request',type=Path)
    profile_argument = parser.add_argument('--profile',type=public_profile, choices=['quick','full'],default=None)
    args=parser.parse_args();directory=args.directory.resolve()
    if args.profile is None:
        from configured_build import configured_profile
        args.profile = configured_profile(profile_argument.choices)
    args.profile = protocol_profile(args.profile)
    if args.action=='verify': result=collect(directory)
    else:
        with exclusive():
            if args.action=='run': prepare(directory,args.request.resolve(),args.profile)
            result=execute(directory)
    print(json.dumps({k:v for k,v in result.items() if k!='rows'},ensure_ascii=False,indent=2))
