#!/usr/bin/env python3
"""Refine PGO using immutable v1 inputs, paired measurements and explicit ablations.

No changes to Guest/Kernel, safety checks, instruction accounting or timing windows.
"""
import argparse
from copy import deepcopy
import csv
import json
import os
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import time

if __package__:
    from . import pgo_panel as p
else:
    import pgo_panel as p
from execution_protocol import execution_environment, probe_capabilities
from performance_host import exclusive, topology, snapshot, check_snapshot
from performance.quick_perf_driver import check_features, check_unobserved_sequence, check_quiet_timing_output

ROOT = p.ROOT
DEFAULT_BASE = ROOT / 'target/vm-pgo/panel'


def balanced_order(labels, block):
    # Williams Latin square: balance arm positions and first-order carryover.
    count = len(labels)
    order = [0]
    for i in range(1, count):
        order.append((i+1)//2 if i%2 else count-i//2)
    result = [labels[(i+block)%count] for i in order]
    return result if count%2==0 or (block//count)%2==0 else list(reversed(result))


def ensure_helper(out):
    folder = out / 'prelude'
    folder.mkdir(parents=True, exist_ok=True)
    source = ROOT / 'scripts/performance/pgo_cpu_prelude.c'
    binary = folder / 'cpu-prelude'
    p.require(not binary.exists(), 'prelude already exists')
    shutil.copy2(source, folder / source.name)
    argv = ['cc', '-O2', '-std=c11', '-Wall', '-Wextra', '-Werror', str(folder / source.name), '-o', str(binary)]
    subprocess.run(argv, check=True)
    record = {'command': argv, 'cc': p.capture(['cc', '--version']), 'sha256': p.sha(binary),
              'source_sha256': p.sha(source)}
    p.write(folder / 'build.json', record)
    return binary


def execute(base, protocol, backend, case, binary, folder, *, prelude=None, burn_ms=0, active_root=None, raw_profile=None,
            request_override=None, training=False):
    folder.mkdir(parents=True)
    request = deepcopy(request_override) if request_override is not None else p.read(base / backend / 'inputs' / case['id'] / 'request.json')
    p.check_artifacts(request)
    p.write(folder / 'request.json', request)
    digest = p.sha(binary)
    mode = 't6' if case['batch'] == 't6' else 'workload'
    # Same executable/request/output argv paths for every arm in the block.
    active_root = active_root or folder
    active_root.mkdir(parents=True, exist_ok=True)
    active = active_root / 'driver'
    if active.is_symlink():
        active.unlink()
    p.require(not active.exists(), 'active executable is not a managed symlink')
    active.symlink_to(binary)
    request_path, output_path = active_root / 'request.json', active_root / 'sequence.json'
    p.write(request_path, request)
    argv = ['taskset', '--cpu-list', str(protocol['cpu'])]
    if prelude is not None:
        argv += [str(prelude), str(burn_ms)]
    argv += [str(active), '--' + mode + '-sequence', str(request_path), str(output_path)]
    environment = execution_environment()
    if raw_profile:
        environment['LLVM_PROFILE_FILE'] = str(raw_profile)
    p.write(folder / 'command.json', {'argv': argv, 'driver_sha256': digest,
            'prelude_ms': burn_ms if prelude else 0, 'prelude_sha256': p.sha(prelude) if prelude else None,
            'request_sha256': p.sha(request_path), 'LLVM_PROFILE_FILE': str(raw_profile) if raw_profile else None})
    before = snapshot(protocol['cpu'])
    with (folder / 'stdout.log').open('w') as stdout, (folder / 'stderr.log').open('w') as stderr:
        process_start=time.perf_counter_ns()
        result = subprocess.run(argv, cwd=ROOT, env=environment, stdout=stdout, stderr=stderr, timeout=180)
        process_end=time.perf_counter_ns()
    after = snapshot(protocol['cpu'])
    p.write(folder / 'host.json', {'before': before, 'after': after,
            'process_start_perf_ns':process_start,'process_end_perf_ns':process_end})
    p.require(result.returncode == 0, 'driver failed: ' + str(folder))
    output_path.replace(folder / 'sequence.json')
    check_quiet_timing_output(folder)
    value = p.read(folder / 'sequence.json')
    check_unobserved_sequence(value)
    p.require(value['configuration']['engine']==request['execution']['configuration']['engine'],'engine/configuration differs')
    from workload_protocol import validate_sequence as wvalidate
    from measurement import validate_sequence as tvalidate
    if mode == 't6':
        count=request['measured_transactions'] if training else 8
        tvalidate(value, roles=['deploy'] + ['measure'] * count, driver_sha256=digest, entry_id=request['entry_id'], request=request)
    else:
        wvalidate(value, request, digest)
    business=p.quick.comparable_business(case,value)
    expected=p.read(base/backend/'inputs'/case['id']/'expected.json')
    if training:
        field='receipts' if mode=='t6' else 'transactions'
        p.require(business[field][:8]==expected[field],'long training differs from original eight-call prefix')
        return {'case':case['id'],'process_instance_id':value['process_instance_id'],'business':business,
                'training_calls':len(value['transactions'])-1,'not_scored':True}
    p.require(business==expected,'business/state/Gas/instruction mismatch')
    warm = value['transactions'][4:]
    return {'case': case['id'], 'process_instance_id': value['process_instance_id'],
            **p.quick.sequence_statistics(value),
            'process_wall_ms':(process_end-process_start)/1e6,
            **{f'call{i+4}_ms': (r['service_end_ns']-r['service_start_ns'])/1e6 for i,r in enumerate(warm)}}


def interval(values, *, seed=1729):
    rng = random.Random(seed)
    boot = sorted(statistics.median(rng.choices(values, k=len(values))) for _ in range(10000))
    return [boot[249], boot[9749]]


def summarize(records, reference='reference'):
    rows = []
    cases = list(dict.fromkeys(r['case'] for r in records))
    labels = list(dict.fromkeys(r['label'] for r in records))
    for cid in cases:
        cells = {(r['block'], r['label']): r for r in records if r['case'] == cid}
        blocks = sorted({r['block'] for r in records if r['case'] == cid})
        p.require(len(cells) == len(blocks) * len(labels), 'missing/duplicate paired cells')
        for label in labels:
            if label == reference:
                continue
            a = [cells[b, reference]['warm_tps'] for b in blocks]
            b = [cells[b, label]['warm_tps'] for b in blocks]
            changes = [(y/x-1)*100 for x,y in zip(a,b)]
            rows.append({'case': cid, 'label': label, **p.comparison(a,b),
                         'paired_change_percent': statistics.median(changes), 'paired_ci95': interval(changes),
                         'block_change_percent': changes,
                         'reference_warm_ms': statistics.median(cells[i,reference]['warm_ms'] for i in blocks),
                         'candidate_warm_ms': statistics.median(cells[i,label]['warm_ms'] for i in blocks),
                         'reference_cold_ms':statistics.median(cells[i,reference].get('cold_ms',0) for i in blocks),
                         'candidate_cold_ms':statistics.median(cells[i,label].get('cold_ms',0) for i in blocks),
                         'reference_process_wall_ms':statistics.median(cells[i,reference].get('process_wall_ms',0) for i in blocks),
                         'candidate_process_wall_ms':statistics.median(cells[i,label].get('process_wall_ms',0) for i in blocks)})
    return rows


def measure(base, protocol, backend, binaries, selected, out, *, blocks=12, prelude=None, burn_ms=0):
    p.require(not out.exists(), 'measurement output must be new')
    out.mkdir(parents=True)
    labels = list(binaries)
    p.require(blocks >= 6 and blocks % 2 == 0, 'use an even number of at least six paired blocks')
    hashes = {k:p.sha(v) for k,v in binaries.items()}
    p.write(out / 'protocol.json', {'backend': backend, 'cpu': protocol['cpu'], 'blocks': blocks,
            'binaries': {k:{'path':str(v),'sha256':hashes[k]} for k,v in binaries.items()},
            'cases': [c['id'] for c in selected], 'prelude_ms': burn_ms if prelude else 0,
            'same_argv_paths': True, 'order': 'Williams Latin square arm order; rotated cases',
            'sampling': protocol['sampling'], 'script_sha256':p.sha(__file__),
            'ci': 'pointwise 95% bootstrap; paired process block; 10000 replicates; seed 1729'})
    topo = topology(protocol['cpu'])
    p.write(out / 'environment.json', {'topology':topo, 'before':snapshot(protocol['cpu'])})
    records, seen = [], set()
    for label,binary in binaries.items():
        for case in selected:
            execute(base, protocol, backend, case, binary, out/'warmup'/label/case['id'],
                    prelude=prelude, burn_ms=burn_ms, active_root=out/'active')
    for block in range(blocks):
        shift = block % len(selected)
        cases = selected[shift:] + selected[:shift]
        for case in cases:
            for label in balanced_order(labels, block):
                check_snapshot(topo, snapshot(protocol['cpu']))
                row = execute(base, protocol, backend, case, binaries[label],
                        out/'raw'/case['id']/f'block-{block+1:02}'/label,
                        prelude=prelude, burn_ms=burn_ms, active_root=out/'active')
                p.require(row['process_instance_id'] not in seen, 'reused process')
                seen.add(row['process_instance_id'])
                records.append({'block':block, 'label':label, **row})
                check_snapshot(topo, snapshot(protocol['cpu']))
        p.write_csv(out/'sequences.csv', records)
        print(f'{backend} {out.name}: block {block+1}/{blocks}, {len(selected)}/{len(selected)} PASS',flush=True)
    p.require({k:p.sha(v) for k,v in binaries.items()} == hashes, 'binary changed during measurement')
    p.write(out/'summary.json', {'status':'PASS','processes':len(records),'rows':summarize(records)})
    p.write(out/'environment-after.json', snapshot(protocol['cpu']))
    return records


def diagnose(args):
    base, out = args.base, args.output
    p.require(not out.exists(), 'output must be new')
    out.mkdir(parents=True)
    protocol = p.read(base/'protocol.json')
    helper = ensure_helper(out)
    binaries = {k:base/'software-mmu/builds'/v/'driver' for k,v in
                [('reference','reference'),('aa','reference'),('old-pgo','pgo-self'),('five-pgo','pgo-heldout')]}
    selected = [c for c in p.quick.cases() if c['id']=='minimal']
    with exclusive():
        for name,prelude in [('no-prelude',None),('prelude-100ms',helper)]:
            measure(base, protocol, 'software-mmu', binaries, selected, out/name,
                    blocks=args.blocks, prelude=prelude, burn_ms=100)
    print('PASS diagnosis',out,flush=True)


def prepare(args):
    base,out=args.base,args.output
    p.require(not out.exists(), 'output must be new')
    old=p.read(base/'protocol.json')
    p.require(p.read(base/'status.json')['status']=='PASS','base experiment is incomplete')
    p.verify_sources(base,old)
    out.mkdir(parents=True)
    sources={key:p.freeze_source(ref,out/'sources'/key) for key,ref in
             [('reference',args.reference),('candidate',args.candidate)]}
    p.require(sources['reference']['files']==sources['candidate']['files']==old['sources']['candidate']['files'],
              'this refinement requires unchanged committed runtime source')
    p.require(p.source_inventory(base/'build-source')==sources['candidate']['files'],'base build source changed')
    protocol={**deepcopy(old),'sources':sources,'base_experiment':str(base),
            'script_sha256':p.sha(__file__),'candidate_selection_cases':[
                'minimal','fib-10','compute-10000','memory-4-permuted-increment',
                'imported-16-sparse-increment','d1-separate-c8-b4',
                'security-call-enter-checked-allow','security-tx-effect-check-checked-allow'],
            'weights':{c['id']:5 if c['id'] in p.TRAIN_FIVE else 1 for c in p.quick.cases()},
            'final_blocks':args.blocks,'prelude_ms':0,
            'cpu_target_specific':'native','build_source':str(base/'build-source'),
            'selection_rule':'highest screen median gain; no case below -2% vs reference or -2% vs old PGO; otherwise fail',
            'old_pgo_guard_floor_percent':-2,
            'screen_is_tuning':True,'new_blind_workloads':False}
    p.write(out/'protocol.json',protocol)
    for backend in protocol['backends']:
        dest=out/backend/'builds'
        for label,variant in [('reference','reference'),('old-pgo','pgo-self'),('old-five','pgo-heldout')]:
            source=base/backend/'builds'/variant
            p.require(p.sha(source/'driver')==p.read(source/'build.json')['driver_sha256'],'base binary changed')
            shutil.copytree(source,dest/label)
        shutil.copytree(base/backend/'inputs',out/backend/'inputs')
        p.require(p.inventory(out/backend/'inputs')==p.read(base/backend/'inputs.sha256.json'),'input copy differs')
    p.write(out/'status.json',{'status':'PREPARED'})


def build(out,protocol,backend,variant,*,native=False,generate=False,profile=None):
    p.check_build_environment()
    source=Path(protocol['build_source'])
    p.require(p.source_inventory(source)==protocol['sources']['candidate']['files'],'source changed')
    folder=out/backend/'builds'/variant
    folder.mkdir(parents=True)
    flags=['--remap-path-prefix',str(source)+'=/txplane-pgo-source']
    if native: flags+=['-C','target-cpu=native']
    if generate: flags+=['-C','profile-generate='+str(out/backend/'unused-profiles')]
    if profile: flags+=['-C','profile-use='+str(profile),'-C','llvm-args=-pgo-warn-missing-function']
    argv=['cargo','build','--offline','--locked','--release','--target',protocol['target'],
          '--target-dir',str(out/'cargo-cache'),'-p','txplane-chain','--no-default-features',
          '--features',backend+'-only','--bin','txplane-contract-runner','--message-format=json-render-diagnostics']
    env=os.environ|{'CARGO_ENCODED_RUSTFLAGS':'\x1f'.join(flags),
                    'CARGO_PROFILE_RELEASE_LTO':'true','CARGO_PROFILE_RELEASE_CODEGEN_UNITS':'1'}
    env=p.configured_environment(source,argv,env)
    from build_tools.native_build_policy import effective_flags_environment
    record={'configuration':p.configured_options(source,{}),'variant':variant,'command':argv,'cwd':str(source),'rustflags':flags,
            'effective_rustflags_environment':effective_flags_environment(env),
            'source_commit':protocol['sources']['candidate']['commit'],
            'native':native,'instrumented':generate,'profile_sha256':p.sha(profile) if profile else None}
    if native:
        record['cpu_cfg'] = p.capture(['rustc', '--print', 'cfg', '--target', protocol['target'],
                                      '-C', 'target-cpu=native'])
    p.write(folder/'command.json',record)
    print('Build',backend,variant,flush=True)
    started=time.monotonic()
    with (folder/'cargo-messages.jsonl').open('w') as stdout,(folder/'build.log').open('w') as stderr:
        result=subprocess.run(argv,cwd=source,env=env,stdout=stdout,stderr=stderr)
    p.require(result.returncode==0,'build failed: '+str(folder))
    features={}; executable=None
    for line in (folder/'cargo-messages.jsonl').read_text().splitlines():
        value=json.loads(line)
        if value.get('reason')!='compiler-artifact': continue
        name=value['target']['name']
        if name in ('txplane_chain','riscv32_vm','txplane_abi'): features[name]=value['features']
        if name=='txplane-contract-runner' and value.get('executable'): executable=value['executable']
    check_features(features,memory_backend=backend)
    p.require(executable,'missing executable')
    shutil.copy2(executable,folder/'driver')
    record.update(driver_sha256=p.sha(folder/'driver'),resolved_features=features,
                  bytes=(folder/'driver').stat().st_size,build_seconds=time.monotonic()-started,
                  capabilities={m:probe_capabilities(folder/'driver',m,instrumented=False,memory_backend=backend)
                                for m in ('t6','workload')})
    p.write(folder/'build.json',record)
    p.require(p.source_inventory(source)==protocol['sources']['candidate']['files'],'source changed during build')
    return folder/'driver'


def merge_profile(out,protocol,backend,track,raw_files,weights):
    p.require(len(raw_files)==len(weights)>0 and all(type(w) is int and w>0 for w in weights),'invalid profile weights')
    folder=out/backend/'profiles'/track
    folder.mkdir(parents=True)
    target=folder/'merged.profdata'
    argv=[protocol['llvm_profdata'],'merge','-o',str(target)]
    identities={}
    for path,weight in zip(raw_files,weights):
        argv.append('--weighted-input='+str(weight)+','+str(path))
        identities[str(path)]={'sha256':p.sha(path),'weight':weight}
    p.require(p.sha(protocol['llvm_profdata'])==protocol['llvm_profdata_sha256'],'LLVM tool changed')
    with (folder/'merge.log').open('w') as log:
        subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,check=True)
    p.write(folder/'profile.json',{'track':track,'command':argv,'inputs':identities,'sha256':p.sha(target)})
    return target


def build_all(args):
    out=args.output; protocol=p.read(out/'protocol.json'); base=Path(protocol['base_experiment'])
    p.require(p.read(out/'status.json')['status']=='PREPARED','expected prepared experiment')
    p.write(out/'status.json',{'status':'BUILDING'})
    with exclusive():
        for backend in protocol['backends']:
            old_raw=sorted((base/backend/'training/self/raw').glob('*.profraw'))
            old_identity=p.read(base/backend/'training/self/profile.json')
            p.require(p.inventory(base/backend/'training/self/raw')==old_identity['raw_files'],'old sampling data changed')
            weights=[5 if any(path.name.startswith(cid+'-') for cid in p.TRAIN_FIVE) else 1 for path in old_raw]
            profile=merge_profile(out,protocol,backend,'generic-balanced',old_raw,weights)
            build(out,protocol,backend,'generic-balanced',profile=profile)
            build(out,protocol,backend,'native-only',native=True)
            sampler=build(out,protocol,backend,'native-instrumented',native=True,generate=True)
            raw=out/backend/'training/native/raw';raw.mkdir(parents=True)
            for repeat in range(protocol['training_rounds']):
                for case in p.quick.cases():
                    execute(base,protocol,backend,case,sampler,
                            raw.parent/'runs'/case['id']/f'repeat-{repeat+1:02}',
                            active_root=raw.parent/'active',
                            raw_profile=raw/f'{case["id"]}-{repeat+1}-%p.profraw')
            files=sorted(raw.glob('*.profraw'))
            p.require(len(files)==26*protocol['training_rounds'],'incomplete native training')
            p.write(raw.parent/'raw.sha256.json',p.inventory(raw))
            for track in ('native-balanced','native-five'):
                selected=[f for f in files if track=='native-balanced' or any(f.name.startswith(cid+'-') for cid in p.TRAIN_FIVE)]
                weights=[5 if track=='native-balanced' and any(f.name.startswith(cid+'-') for cid in p.TRAIN_FIVE) else 1 for f in selected]
                profile=merge_profile(out,protocol,backend,track,selected,weights)
                build(out,protocol,backend,track,native=True,profile=profile)
    p.write(out/'status.json',{'status':'BUILT'})


def hot_request(request,case):
    result=deepcopy(request)
    # Existing frozen market fixture admits 8 or 32 swaps. Others admit 128.
    count=32 if case['batch']=='application' else 128
    if case['batch']=='t6':
        result['measured_transactions']=count
        result['warmup_transactions']=0
    else:
        p.require(len(result['steps'])==8 and all(s==result['steps'][0] for s in result['steps']),
                  'hot training requires repeatable frozen calls')
        result['steps']=[deepcopy(result['steps'][0]) for _ in range(count)]
    return result,count


def build_hot(args):
    out=args.output;protocol=p.read(out/'protocol.json');base=Path(protocol['base_experiment'])
    p.require(p.read(out/'status.json')['status']=='BUILT','expected complete initial candidates')
    # Freeze this extension before any screen or final results exist.
    p.require(not any((out/b/'screen').exists() for b in protocol['backends']),'hot extension must precede screening')
    p.write(out/'additional-candidate-plan.json',{'reason':'startup validation dominates short-sequence profile counts',
            'training_cases':list(p.TRAIN_FIVE),'calls':{'market-swap-series-8':32,'other_four_cases':128},
            'repetitions':1,'training_only':True,'scored_calls':8,'market_merge_weight':4,
            'screen_blocks':8,'generic_profiles':['generic-balanced','generic-hot'],
            'native_profiles':['native-balanced','native-five','native-hot'],'screen_floor_percent':-2,
            'selection_rule':'highest median gain among candidates passing all six screen case floors',
            'no_current_screen_or_final_data_inspected':True})
    p.write(out/'status.json',{'status':'BUILDING_HOT'})
    selected=[c for c in p.quick.cases() if c['id'] in p.TRAIN_FIVE]
    with exclusive():
        for backend in protocol['backends']:
            for track,native in [('generic-hot',False),('native-hot',True)]:
                control=out/backend/'builds'/('native-only' if native else 'reference')/'driver'
                sampler=(out/backend/'builds/native-instrumented/driver' if native else base/backend/'builds/instrumented/driver')
                folder=out/backend/'training'/track;raw=folder/'raw';raw.mkdir(parents=True)
                plan=[];files=[];weights=[]
                for case in selected:
                    request,count=hot_request(p.read(out/backend/'inputs'/case['id']/'request.json'),case)
                    control_value=execute(out,protocol,backend,case,control,folder/'runs'/case['id']/'reference',
                                          active_root=folder/'active',request_override=request,training=True)
                    sampled=execute(out,protocol,backend,case,sampler,folder/'runs'/case['id']/'instrumented',
                                    active_root=folder/'active',request_override=request,training=True,
                                    raw_profile=raw/(case['id']+'-%p.profraw'))
                    p.require(control_value['business']==sampled['business'],'long training reference/sampler semantic mismatch')
                    matches=list(raw.glob(case['id']+'-*.profraw'))
                    p.require(len(matches)==1,'missing/duplicate long profile')
                    files+=matches;weights.append(4 if count==32 else 1)
                    plan.append({'case':case['id'],'calls':count,'reference_driver_sha256':p.sha(control),
                                 'sampler_driver_sha256':p.sha(sampler),'full_business_paired':True,
                                 'prefix_eight_matches_original':True,'not_scored':True})
                p.write(folder/'plan.json',plan)
                p.write(folder/'raw.sha256.json',p.inventory(raw))
                profile=merge_profile(out,protocol,backend,track,files,weights)
                build(out,protocol,backend,track,native=native,profile=profile)
    p.write(out/'status.json',{'status':'BUILT_TUNED'})


def screen(args):
    out=args.output; protocol=p.read(out/'protocol.json')
    p.require(p.read(out/'status.json')['status']=='BUILT_TUNED','expected all tuned candidates')
    p.write(out/'status.json',{'status':'SCREENING'})
    selected=[c for c in p.quick.cases() if c['id'] in protocol['candidate_selection_cases']]
    choices={}
    with exclusive():
        for backend in protocol['backends']:
            labels=['reference','old-pgo','generic-balanced','generic-hot','native-only','native-balanced','native-five','native-hot']
            binaries={k:out/backend/'builds'/k/'driver' for k in labels}
            records=measure(out,protocol,backend,binaries,selected,out/backend/'screen',blocks=8)
            rows=summarize(records)
            candidates=[]
            for label in ['generic-balanced','generic-hot','native-balanced','native-five','native-hot']:
                candidates.append(candidate_score(rows,label,protocol.get('old_pgo_guard_floor_percent')))
            qualified=[c for c in candidates if c['qualified'] and c['label'].startswith('native-')]
            generic=[c for c in candidates if c['qualified'] and c['label'].startswith('generic-')]
            p.require(qualified and generic,'PGO failed screening floor; inspect candidates before continuing')
            choice=max(qualified,key=lambda c:c['median_gain'])['label']
            choices[backend]={'selected':choice,'generic_selected':max(generic,key=lambda c:c['median_gain'])['label'],
                              'candidates':candidates,'selection_cases':protocol['candidate_selection_cases'],
                              'selection_is_not_blind':True}
            print('Selected',backend,choice,flush=True)
    p.write(out/'selection.json',choices)
    p.write(out/'status.json',{'status':'SCREENED'})


def candidate_score(rows,label,old_floor=None):
    subset=[r for r in rows if r['label']==label]
    old={r['case']:r for r in rows if r['label']=='old-pgo'}
    increments=[(r['pgo_tps']/old[r['case']]['pgo_tps']-1)*100 for r in subset]
    return {'label':label,'median_gain':statistics.median(r['change_percent'] for r in subset),
            'worst_gain':min(r['change_percent'] for r in subset),
            'worst_vs_old_pgo':min(increments), 'old_pgo_guard_floor':old_floor,
            'qualified':all(r['change_percent']>=-2 for r in subset)
                        and (old_floor is None or all(v>=old_floor for v in increments))}


def measure_final(args):
    out=args.output; protocol=p.read(out/'protocol.json'); choices=p.read(out/'selection.json')
    p.require(p.read(out/'status.json')['status']=='SCREENED','expected screened candidates')
    p.write(out/'status.json',{'status':'MEASURING'})
    with exclusive():
        for backend in protocol['backends']:
            labels={'reference':'reference','aa':'reference','old-pgo':'old-pgo',
                    'pure-pgo':choices[backend]['generic_selected'],'native-only':'native-only',
                    'optimized':choices[backend]['selected']}
            binaries={label:out/backend/'builds'/variant/'driver' for label,variant in labels.items()}
            measure(out,protocol,backend,binaries,p.quick.cases(),out/backend/'final',blocks=protocol['final_blocks'])
    p.write(out/'status.json',{'status':'MEASURED'})
    report(args)


def reload_verified(out,protocol,backend,dataset='final'):
    folder=out/backend/dataset
    spec=p.read(folder/'protocol.json')
    with (folder/'sequences.csv').open() as stream:
        listed=list(csv.DictReader(stream))
    labels=list(spec['binaries']); blocks=spec['blocks']
    p.require(len(listed)==26*len(labels)*blocks,'incomplete final measurement')
    p.require(p.inventory(out/backend/'inputs')==p.read(Path(protocol['base_experiment'])/backend/'inputs.sha256.json'),
              'frozen input/oracle changed')
    hashes={label:p.sha(Path(v['path'])) for label,v in spec['binaries'].items()}
    p.require(hashes=={label:v['sha256'] for label,v in spec['binaries'].items()},'binary changed')
    for label,entry in spec['binaries'].items():
        build_info=p.read(Path(entry['path']).parent/'build.json')
        p.require(build_info['driver_sha256']==hashes[label]
                  and not any(flag.startswith('profile-generate=') for flag in build_info['rustflags']), 'sampling program in timed arms')
        check_features(build_info['resolved_features'],memory_backend=backend)
    records=[];seen=set();positions=set()
    for row in listed:
        block=int(row['block']);label=row['label'];cid=row['case']
        key=(block,label,cid)
        p.require(0<=block<blocks and label in labels and key not in positions,'duplicate/invalid cell')
        positions.add(key)
        raw=folder/'raw'/cid/f'block-{block+1:02}'/label
        request,value,command=(p.read(raw/name) for name in ['request.json','sequence.json','command.json'])
        p.require(request==p.read(out/backend/'inputs'/cid/'request.json'),'request differs')
        p.check_artifacts(request)
        p.require(command['driver_sha256']==hashes[label] and command['prelude_ms']==0
                  and command['LLVM_PROFILE_FILE'] is None,'invalid timed program')
        p.require(command['argv'][:3]==['taskset','--cpu-list',str(protocol['cpu'])], 'wrong CPU')
        case=next(c for c in p.quick.cases() if c['id']==cid)
        check_unobserved_sequence(value)
        p.require(value['configuration']['engine']==request['execution']['configuration']['engine'],'timed engine differs')
        from workload_protocol import validate_sequence as wvalidate
        from measurement import validate_sequence as tvalidate
        if case['batch']=='t6':
            tvalidate(value,roles=['deploy']+['measure']*8,driver_sha256=hashes[label],entry_id=request['entry_id'],request=request)
        else: wvalidate(value,request,hashes[label])
        p.require(p.quick.comparable_business(case,value)==p.read(out/backend/'inputs'/cid/'expected.json'),'semantic difference')
        stats=p.quick.sequence_statistics(value)
        p.require(all(float(row[k])==v for k,v in stats.items()),'CSV differs from raw timestamps')
        host=p.read(raw/'host.json')
        wall=(host['process_end_perf_ns']-host['process_start_perf_ns'])/1e6
        p.require(float(row['process_wall_ms'])==wall,'process wall time differs from raw clock')
        p.require(row['process_instance_id']==value['process_instance_id'] and row['process_instance_id'] not in seen,'reused process')
        seen.add(row['process_instance_id'])
        records.append({**row,**stats,'block':block,'process_wall_ms':wall})
    return records


def check_profiles(out,protocol,backend):
    for track in ['generic-balanced','native-balanced','native-five','generic-hot','native-hot']:
        folder=out/backend/'profiles'/track;identity=p.read(folder/'profile.json')
        p.require(p.sha(folder/'merged.profdata')==identity['sha256']
                  ==p.read(out/backend/'builds'/track/'build.json')['profile_sha256'],'profile/build identity changed')
        hot=track.endswith('-hot')
        cases=[c['id'] for c in p.quick.cases() if (track not in ['native-five','generic-hot','native-hot']) or c['id'] in p.TRAIN_FIVE]
        repeats=1 if hot else protocol['training_rounds']
        p.require(len(identity['inputs'])==len(cases)*repeats,'missing training profiles')
        for cid in cases:
            files=[(path,info) for path,info in identity['inputs'].items() if Path(path).name.startswith(cid+'-')]
            p.require(len(files)==repeats,'case sampling coverage differs')
            expected=(4 if cid=='market-swap-series-8' else 1) if hot else (5 if track!='native-five' and cid in p.TRAIN_FIVE else 1)
            p.require(all(info['weight']==expected and p.sha(path)==info['sha256'] for path,info in files),'profile weight/raw bytes changed')


def diagnosis_evidence(base):
    root=base.parent/'pgo-minimal-diagnosis'
    modes={}
    for name in ['no-prelude','prelude-100ms']:
        folder=root/name
        if not (folder/'summary.json').is_file(): return None
        spec=p.read(folder/'protocol.json')
        expected={'reference':'reference','old-pgo':'pgo-self'}
        if any(spec['binaries'][label]['sha256']!=p.sha(base/'software-mmu/builds'/variant/'driver')
               for label,variant in expected.items()): return None
        if p.read(folder/'raw/minimal/block-01/reference/request.json')!=p.read(base/'software-mmu/inputs/minimal/request.json'):
            return None
        modes[name]={'path':str(folder),'summary_sha256':p.sha(folder/'summary.json'),
                     'rows':p.read(folder/'summary.json')['rows']}
    return modes


def report(args):
    out=args.output;protocol=p.read(out/'protocol.json');selection=p.read(out/'selection.json')
    datasets={b:'final' for b in protocol['backends']}
    if (out/'balanced-revalidation-plan.json').exists():
        validation=p.read(out/'balanced-revalidation-plan.json')
        selection=validation['final_selection']
        datasets.update(validation['primary_datasets'])
    p.require(p.read(out/'status.json')['status'] in ['MEASURED','PASS'],'measurement is incomplete')
    p.verify_sources(out,protocol)
    p.write(out/'status.json',{'status':'VERIFYING'})
    evidence=diagnosis_evidence(Path(protocol['base_experiment']))
    if evidence:
        p.write(out/'diagnosis-evidence.json',evidence)
        raw={r['label']:r for r in evidence['no-prelude']['rows']}
        warm={r['label']:r for r in evidence['prelude-100ms']['rows']}
        r=raw['old-pgo'];ci=r['paired_ci95']
        diagnosis_text=[
            f'Interleaved diagnostic of the previous executable: ratio of median TPS for previous PGO {r["change_percent"]:+.2f}%; median paired block change '
            f'{r["paired_change_percent"]:+.2f}%, pointwise 95% interval [{ci[0]:+.2f}%, {ci[1]:+.2f}%]; '
            f'same-binary A/A ratio of medians {raw["aa"]["change_percent"]:+.2f}%. The comparison with 100 ms of priming outside the timed window was '
            f'{warm["old-pgo"]["change_percent"]:+.2f}%.','',
            'Fast samples from the previous PGO run beat the reference, but some processes started with several unusually slow calls. The benefit reappeared when versions were interleaved. '
            'The earlier negative point estimate was not reproduced consistently. Dynamic frequency and process startup conditions are plausible explanations. '
            'The governor was not varied to isolate causation. See diagnosis-evidence.json for the diagnostics and digests.','']
    else:
        diagnosis_text=['No minimal diagnostic matched the frozen binaries and inputs. Historical diagnostics are excluded from this run.','']
    combined={}
    text=['# PGO refinement: minimal diagnostic and 26-scenario retest','',
          f'Reference `{protocol["sources"]["reference"]["commit"]}`; candidate `{protocol["sources"]["candidate"]["commit"]}`. '
          'Source files and build source paths match. Both use opt3, LTO, one codegen unit, unwind, all checks, gas and production instruction counting.','',
          f'CPU {protocol["cpu"]}; {protocol["final_blocks"]} rounds per version. Each round makes eight calls after deployment. Warm TPS = 5e9 / '
          '(service_end of call 8 − service_start of call 4), including gaps. Within each scenario, version order follows a Williams Latin square and the starting scenario rotates. '
          'Arguments, requests and output paths match. All variants receive warm-up. The runs use no CPU priming or governor changes.','',
          'Change = candidate median TPS / reference median TPS − 1. Paired block changes are also reported with pointwise 95% bootstrap intervals. '
          'These are neither simultaneous coverage guarantees nor p95/p99 estimates. All samples are retained without outcome-based exclusions or retries.','',
          '## Negative point estimate for minimal','',
          *diagnosis_text,
          '## Optimizations and controls','',
          '- Previous PGO: remeasure the frozen self-trained executable.',
          '- Generic CPU PGO: use the preset selection rule to choose between weighted 26-scenario and five-scenario long-sequence profiles and isolate profile changes.',
          '- Native only: target-cpu=native without PGO isolates CPU-specific code generation.',
          '- Optimized PGO: native CPU with a new native training profile. Choose a weighted 26-scenario, five-scenario short or five-scenario long profile on six frozen selection scenarios, then independently measure all 26.',
          '- Long sequences are for training only: 128 calls for four scenarios and 32 for market. Full workload, gas and instructions must match the uninstrumented control, and the first eight calls must match the old panel. Scoring still uses eight calls.',
          '- A/A: run the same reference executable as an independent arm to measure noise between nearby samples.','',
          'Candidate selection uses prior panel knowledge. Five-scenario profiles omit the other 21 during training, but those cases were observed in previous rounds. '
          'Native binaries require a compatible CPU. The report distinguishes combined gains from PGO-only gains.','']
    for backend in protocol['backends']:
        check_profiles(out,protocol,backend)
        records=reload_verified(out,protocol,backend,datasets[backend])
        rows=summarize(records)
        label_rows={label:[r for r in rows if r['label']==label] for label in ['aa','old-pgo','pure-pgo','native-only','optimized']}
        stats={label:p.aggregate(group) for label,group in label_rows.items()}
        final={r['case']:r for r in label_rows['optimized']}
        generic={r['case']:r for r in label_rows['pure-pgo']}
        old={r['case']:r for r in label_rows['old-pgo']}
        native={r['case']:r for r in label_rows['native-only']}
        detailed=[]
        for case in p.quick.cases():
            cid=case['id'];r=final[cid]
            detailed.append({'case':cid,'reference_tps':r['reference_tps'],'old_pgo_tps':old[cid]['pgo_tps'],
                'pure_pgo_tps':generic[cid]['pgo_tps'],'native_only_tps':native[cid]['pgo_tps'],
                'optimized_tps':r['pgo_tps'],'optimized_change_percent':r['change_percent'],
                'pure_pgo_change_percent':generic[cid]['change_percent'],
                'paired_change_percent':r['paired_change_percent'],'ci95_low':r['paired_ci95'][0],'ci95_high':r['paired_ci95'][1],
                'pgo_over_native_percent':(r['pgo_tps']/native[cid]['pgo_tps']-1)*100,
                'optimized_over_old_pgo_percent':(r['pgo_tps']/old[cid]['pgo_tps']-1)*100,
                'reference_cold_ms':r['reference_cold_ms'],'optimized_cold_ms':r['candidate_cold_ms'],
                'reference_process_wall_ms':r['reference_process_wall_ms'],'optimized_process_wall_ms':r['candidate_process_wall_ms']})
        combined[backend]={'status':'PASS','processes':len(records),'selection':selection[backend],
                           'primary_dataset':datasets[backend],'summary':stats,'rows':rows,'cases':detailed}
        increments=summarize(records,reference='old-pgo')
        combined[backend]['increment_vs_old']=increments
        p.write(out/backend/'increment-vs-old.json',{'primary_dataset':datasets[backend],
                                                    'reference':'old-pgo','rows':increments})
        p.write_csv(out/backend/'comparison.csv',detailed)
        p.write(out/backend/'comparison.json',combined[backend])
        text+=['## '+backend,'',f'Generic CPU selection: `{selection[backend]["generic_selected"]}`; native selection: `{selection[backend]["selected"]}`; '
               f'full dataset: `{datasets[backend]}`.','',
               '| Scenario | Reference TPS | Previous PGO retest | Improved PGO only | Native only | Optimized PGO TPS | Relative to reference | Paired 95% interval |',
               '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |']
        for r in sorted(detailed,key=lambda x:x['optimized_change_percent'],reverse=True):
            text.append(f'| {r["case"]} | {r["reference_tps"]:.1f} | {r["old_pgo_tps"]:.1f} | {r["pure_pgo_tps"]:.1f} | '
                        f'{r["native_only_tps"]:.1f} | **{r["optimized_tps"]:.1f}** | {r["optimized_change_percent"]:+.2f}% | '
                        f'[{r["ci95_low"]:+.2f}%, {r["ci95_high"]:+.2f}%] |')
        for label,title in [('old-pgo','Previous PGO retest'),('pure-pgo','Improved PGO only'),('native-only','Native only'),('optimized','native+PGO')]:
            s=stats[label]
            text+=['',f'{title}: median scenario TPS {s["reference_tps_median"]:.1f} → {s["pgo_tps_median"]:.1f}; '
                   f'median per-scenario change {s["change_percent_median"]:+.2f}%; {s["improved"]}/26 improved.']
        incremental=statistics.median(r['pgo_over_native_percent'] for r in detailed)
        added=statistics.median(r['optimized_over_old_pgo_percent'] for r in detailed)
        aa=label_rows['aa']
        text+=['',f'Median per-scenario gain over native only: {incremental:+.2f}%. Median optimized gain over previous PGO: {added:+.2f}%.',
               '',f'A/A median per-scenario change: {stats["aa"]["change_percent_median"]:+.2f}%; '
               f'largest absolute change: {max(abs(r["change_percent"]) for r in aa):.2f}%.','']
        inc=[r for r in increments if r['label']=='optimized']
        losses=[r for r in inc if r['change_percent']<0]
        material=[r for r in inc if r['change_percent'] < -2 and r['paired_ci95'][1] < 0]
        text += [f'Compared with previous PGO, {sum(r["change_percent"]>0 for r in inc)}/26 point estimates improved and '
                 f'{sum(r["paired_ci95"][0]>0 for r in inc)}/26 pointwise intervals have a lower bound above zero. '
                 f'{len(material)} regressions exceed 2% and are supported by paired intervals. See increment-vs-old.json for per-scenario changes and intervals.','']
        if losses:
            text += ['Negative point estimates relative to previous PGO:'+'; '.join(f'{r["case"]} {r["change_percent"]:+.2f}%' for r in losses)+'.','']
        cold=statistics.median((r['optimized_cold_ms']/r['reference_cold_ms']-1)*100 for r in detailed)
        wall=statistics.median((r['optimized_process_wall_ms']/r['reference_process_wall_ms']-1)*100 for r in detailed)
        text += [f'Median per-scenario cold first-call latency change: {cold:+.2f}%. Median complete subprocess wall time change: {wall:+.2f}%. '
                 'Negative latency changes are faster. Subprocess wall time includes startup validation, deployment, eight calls and serialization. It does not enter warm TPS or isolate VM time.','']
        text += ['| Configuration | Median per-scenario change in cold first-call latency |','| --- | ---: |']
        for label,title in [('old-pgo','Previous PGO'),('pure-pgo','Improved PGO only'),('native-only','native-only'),('optimized','native+PGO')]:
            change=statistics.median((r['candidate_cold_ms']/r['reference_cold_ms']-1)*100 for r in label_rows[label])
            text.append(f'| {title} | {change:+.2f}% |')
        text += ['','The generic CPU variant remains portable. The native combination incurs a cold first-call cost. Warm TPS alone does not justify using it for all workloads.','']
        for name,group in [('Original 20 scenarios',detailed[:20]),('Six new scenarios',detailed[20:])]:
            text += [f'{name}: median per-scenario improvement for the combined variant '
                     f'{statistics.median(r["optimized_change_percent"] for r in group):+.2f}%, '
                     f'{sum(r["optimized_change_percent"]>0 for r in group)}/{len(group)} improved.','']
    text+=['## Interpretation limits','',
           'This single-threaded serial survey includes gaps between calls. It does not measure concurrent saturation or p95/p99 acceptance. Gains depend on the workload. '
           'The historical 20-scenario report has no verified binary and baseline match to this version. In the previous round, the original 20 improved by 19.64% and the new six by 23.03%. '
           'Adding scenarios did not dilute that gain. The earlier +31.38% is not a PGO-only target for this commit.','',
           'Formal raw data live in each backend\'s final/raw and final/sequences.csv. Screen measurements are used for selection only. '
           'Each round uses eight calls with a warm interval spanning calls 4–8. Digests cover source, tools, binaries, profiles, weights, selection rules and commands.','']
    if (out/'balanced-revalidation-plan.json').exists():
        text+=['## Initial validation and independent retest','',
               'Initial software screening chose the long-sequence profile. In full validation, two Security scenarios were about 6.5%–6.7% slower than previous PGO. '
               'Their paired upper bounds were below zero. Full initial results are retained in initial-validation/ and software-mmu/final/. '
               'An independent second round fixed the balanced profile covering all 26 scenarios and measured all six arms again. '
               'The software table uses only the complete new final-balanced/ samples. Host uses the full final/ dataset for its previously fixed balanced candidate. '
               'Software rounds remain separate. No per-scenario best version is selected. This was iterative tuning on a known panel.','']
    p.write(out/'comparison.json',combined)
    (out/'REPORT.md').write_text('\n'.join(text))
    p.write(out/'status.json',{'status':'PASS','report':str(out/'REPORT.md')})
    print('PASS',out/'REPORT.md',flush=True)


def revalidate_balanced(args):
    out=args.output;protocol=p.read(out/'protocol.json')
    p.require(p.read(out/'status.json')['status']=='PASS','initial validation must complete first')
    previous=out/'initial-validation';previous.mkdir()
    for name in ['REPORT.md','comparison.json','status.json','selection.json']:
        shutil.copy2(out/name,previous/name)
    for backend in protocol['backends']:
        sub=previous/backend;sub.mkdir()
        for name in ['comparison.csv','comparison.json','increment-vs-old.json']:
            if (out/backend/name).exists():shutil.copy2(out/backend/name,sub/name)
    selected=deepcopy(p.read(out/'selection.json'))
    selected['software-mmu'].update(selected='native-balanced',generic_selected='generic-balanced',
            revalidation_reason='long-profile Security regressions versus old PGO in independent full validation')
    p.write(out/'balanced-revalidation-plan.json',{'final_selection':selected,
            'primary_datasets':{'software-mmu':'final-balanced','host-mmu':'final'},
            'new_validation_before_data':True,'fresh_complete_software_panel':True,
            'no_sample_pooling':True,'no_per_case_binary_selection':True,
            'source_of_rejection':str(previous/'software-mmu/increment-vs-old.json')})
    p.write(out/'status.json',{'status':'REVALIDATING'})
    backend='software-mmu'
    variants={'reference':'reference','aa':'reference','old-pgo':'old-pgo',
              'pure-pgo':'generic-balanced','native-only':'native-only','optimized':'native-balanced'}
    with exclusive():
        measure(out,protocol,backend,{k:out/backend/'builds'/v/'driver' for k,v in variants.items()},
                p.quick.cases(),out/backend/'final-balanced',blocks=protocol['final_blocks'])
    p.write(out/'status.json',{'status':'MEASURED'})
    report(args)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('diagnose','prepare','build','build-hot','screen','measure','test','report','revalidate-balanced'))
    parser.add_argument('--base',type=Path,default=DEFAULT_BASE)
    parser.add_argument('--reference', default='HEAD')
    parser.add_argument('--candidate', default='HEAD')
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--blocks',type=int,default=12)
    args=parser.parse_args()
    args.base=(ROOT/args.base).resolve()
    args.output=(ROOT/args.output).resolve()
    if args.output.exists():
        folder=args.output/'tooling';folder.mkdir(exist_ok=True)
        target=folder/(args.action+'-'+str(time.time_ns())+'.py')
        shutil.copy2(__file__,target)
        p.write(target.with_suffix('.json'),{'sha256':p.sha(target),'argv':list(os.sys.argv)})
    if args.action=='diagnose': diagnose(args)
    if args.action=='prepare': prepare(args)
    if args.action=='build':
        build_all(args)
        build_hot(args)
    if args.action=='build-hot': build_hot(args)
    if args.action=='screen': screen(args)
    if args.action=='measure': measure_final(args)
    if args.action=='test':
        screen(args)
        measure_final(args)
    if args.action=='report': report(args)
    if args.action=='revalidate-balanced':revalidate_balanced(args)


if __name__=='__main__':
    main()
