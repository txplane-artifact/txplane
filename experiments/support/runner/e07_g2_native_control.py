"""End-to-end controls for G2 using each transport's required backend and frozen guest inputs."""
import argparse
import csv
from contextlib import nullcontext
import gzip
import itertools
import json
from pathlib import Path
import random
import statistics
import subprocess
import uuid

from e05_experiment import require
from e07_g2_causal import contention, digest, reservation, sha, write
from e07_g2_execution_slot import SCHEME, ExecutionSlot, command as slot_command, paired_request_bytes, verify_binding
from e07_g2_locality import verify_page_work
from e07_g2_object_scale import verify
from e07_g2_scale_main import read, verify_layout_binding
from e07_g2_statistics import ACCEPTANCE_POLICY
from execution_protocol import execution_environment
from performance_host import check_snapshot, snapshot


BACKEND = {'copy': 'plain', 'share': 'plain', 'handoff': 'plain', 'cow': 'cow'}
GROUPS = [('write-locality','rw'), ('full-read','rw'), ('full-read','ro')]


def hosts_for(run, probe, host_dir, *, phase=False, common_core=False):
    hosts, plans = {}, {}
    for backend, group in [('plain','ro'), ('cow','rw')]:
        spec = read(run/'full-read'/'batch'/f'{group}-{probe}'/'spec.json')
        verify_layout_binding(spec)
        require(not phase or (host_dir and probe=='off'), 'crossing clocks need a separate audited off-phase layout')
        name=f'{group}-{probe}' + ('-phase' if phase else '') + '-layout'
        layout = host_dir/name if host_dir else Path(spec['audits'][0]['path']).parent
        layout_record=read(layout/'plan.json')
        build=Path(layout_record['build'])
        require(sha(build/'result.json')==layout_record['build_result_sha256'], 'layout linked a different build')
        plans[backend] = read(build/'plan.json')
        result=read(layout/'audit.json')
        require(result['status']=='PASS', 'candidate layout failed its audit')
        audit = result['variants']
        for mode in audit:
            key = None
            if BACKEND[mode] == backend:
                key = mode
            elif common_core and backend=='cow' and mode in ('copy','handoff'):
                key = 'rw-'+mode
            if key is not None:
                binary = layout/mode/'driver'
                require(sha(binary)==audit[mode]['sha256'], 'ELF differs from its static build audit')
                hosts[key] = dict(path=str(binary),sha256=audit[mode]['sha256'],backend=backend)
    for key in ('compiler','inputs','fat_lto','profile','probe','configuration','public_configuration','phase_timing'):
        require(plans['plain'][key]==plans['cow'][key], 'transport cores differ in '+key)
    plain, cow = (set(plans[k]['features']) for k in ('plain','cow'))
    require(plans['plain']['backend']=='plain' and plans['cow']['backend']=='cow'
            and plans['plain']['probe']==probe and plans['plain']['phase_timing']==phase and plans['plain']['fat_lto']
            and ('e07-phase-timing' in plain)==phase
            and 'e07-object-source' in plain and 'e07-cow-backend' not in plain and cow==plain|{'e07-cow-backend'},
            'incorrect backend or observer features')
    expected = set(BACKEND) | ({'rw-copy','rw-handoff'} if common_core else set())
    require(set(hosts)==expected, 'incomplete audited transports')
    return hosts


def point(study, semantic, job):
    return (study,semantic,job['size'],job['calls'],job['write_bytes'],job.get('distinct_windows',0))


def needs_recheck(comparison):
    # Triage both small gains and slowdowns. Never discard or replace the original blocks.
    return comparison['saved_pct'] <= .5 or 2*comparison['faster'] <= comparison['blocks']


def schedule(run, previous, host_dir, *, phase=False, common_core=False, confirm_all=False):
    hosts = {p:hosts_for(run,p,host_dir,phase=phase and p=='off',common_core=common_core) for p in ('count','off')}
    # The work counters and the timing run must describe the same implementation.
    plans = {}
    for probe in hosts:
        layout = Path(hosts[probe]['cow']['path']).parents[1]
        plans[probe] = read(Path(read(layout/'plan.json')['build'])/'plan.json')
    for key in ('inputs','compiler','profile','configuration','public_configuration'):
        require(plans['count'][key]==plans['off'][key], 'count and off cores differ in '+key)
    common=set(plans['off']['features'])-({'e07-phase-timing'} if phase else set())
    require(set(plans['count']['features'])==common|{'e07-probe-count'},
            'unexpected changes in observer build')
    specs, checks, samples = {}, [], {}
    selected = None
    profile = read(run/'full-read'/'batch'/'bundle.json')['profile']
    require(profile in ('quick','paper') and read(run/'write-locality'/'batch'/'bundle.json')['profile']==profile,
            'source studies must have the same registered profile')
    repeats = 6 if profile=='quick' else 12
    if phase and profile=='quick':
        repeats = 3
    if previous:
        earlier = read(previous/'manifest.json')
        require(earlier['hosts']==hosts and earlier['run']==str(run), 'recheck inputs differ')
        summary = read(previous/'verification.json')
        comparisons = read(previous/'comparisons.json')
        require(earlier.get('recheck_from') is None and summary['semantic_verification']=='PASS'
                and summary['timing_sequences']>0 and len(comparisons)==summary['comparisons'],
                'recheck requires a completed first batch')
        if 'artifacts' in summary:
            require(sha(previous/'comparisons.json')==summary['artifacts']['comparisons.json'],
                    'first-batch comparisons changed')
        if not confirm_all:
            selected = {tuple(row['point']) for row in comparisons if needs_recheck(row)}
        repeats = 12
    for study, semantic in GROUPS:
        for probe in ('count','off'):
            arm = run/study/'batch'/f'{semantic}-{probe}'
            spec = read(arm/'spec.json')
            verify_layout_binding(spec)
            specs[study,semantic,probe] = spec
            for job in spec['jobs']:
                cell = point(study,semantic,job)
                base = dict(point=cell,mode=job['variant'],source=job['id'],probe=probe,scenario=job['scenario'])
                if selected is not None and cell not in selected:
                    continue
                if probe=='count' or job['scenario']!='normal':
                    if not previous:
                        checks.append(dict(base,block=-1))
                else:
                    samples.setdefault(cell,{}).setdefault(job['block'],{})[job['variant']]=base
    jobs=list(checks)
    rng=random.Random(260212 if confirm_all else 260211 if previous else 260210)
    for block in range(repeats):
        cells=sorted(samples)
        rng.shuffle(cells)
        for cell in cells:
            options=samples[cell]
            source=options[block % len(options)]
            modes=sorted(source)
            orders=list(itertools.permutations(modes))
            if phase and repeats==3:
                orders=[modes[i:]+modes[:i] for i in range(len(modes))]
            # Each group of six gives every RW mode every position twice.
            order=orders[(block+sum(cell[2:])+int(previous is not None))%len(orders)]
            for mode in order:
                jobs.append(dict(source[mode],block=block))
    return hosts,specs,jobs


def handle_job(run, out, job, spec, host, *, replay, phase=False, reference_counts=None,
               launch_scheme=None, slot=None, backing_groups=None):
    study,semantic,size,calls,width,windows = job['point']
    mode,probe,block = job['mode'],job['probe'],job['block']
    source = run/study/'batch'/f'{semantic}-{probe}'/'raw'/job['source']
    saved = read(source/'record.json')['files']
    for filename in ('request.json','verification.json'):
        require(sha(source/filename)==saved[filename], 'registered request or semantic oracle was modified')
    request_bytes=(source/'request.json').read_bytes()
    if launch_scheme:
        request_bytes = paired_request_bytes(json.loads(request_bytes))
    request=json.loads(request_bytes)
    require(all(request[k]==v for k,v in spec['fixture'].items()), 'fixture mismatch')
    proof=read(source/'verification.json')['normalized_sha256']
    arm=f'{study}-{semantic}-{probe}-b{block}-{size}-{calls}-{width}-{windows}-{job["source"]}'
    path=out/'raw'/arm
    receipt=path/'result.json.gz'
    request_file=path/'request.json'
    cpu=spec['cpu']
    command=['setarch','x86_64','-R','taskset','-c',str(cpu),host['path'],'--ipc-object-sequence',str(request_file),str(path/'result.json')]
    backing_key = digest([job['point'], probe, block, job['scenario']])
    if launch_scheme:
        command = slot_command(out/'.g2-exec', cpu)
    # Only fully written, hash-bound attempts are reused. A stopped run retries its unfinished slot.
    if not (path/'seal.json').is_file():
        require(not replay, 'missing sealed attempt '+arm)
        if path.exists():
            archive = out/'incomplete'/arm
            archive.mkdir(parents=True, exist_ok=True)
            path.rename(archive/uuid.uuid4().hex)
        path.mkdir(parents=True,exist_ok=True)
        request_file.write_bytes(request_bytes)
        launch = (slot.launch(backing_key, host['path'], host['sha256'], request_file, path/'result.json')
                  if launch_scheme else nullcontext(None))
        with launch as binding:
            if binding is not None:
                verify_binding(backing_groups, backing_key, host['sha256'], binding)
            before=snapshot(cpu)
            check_snapshot(spec['host'],before)
            with (path/'stdout').open('w') as log,(path/'stderr').open('w') as err:
                subprocess.run(command,cwd=Path(__file__).resolve().parents[3],env=execution_environment(),
                               stdout=log,stderr=err,check=True,timeout=180)
            after = snapshot(cpu)
        attempt = dict(command=command, host_before=before, host_after=after)
        if binding is not None:
            attempt['execution_file'] = binding
        write(path/'attempt.json', attempt)
        result=path/'result.json'
        receipt.write_bytes(gzip.compress(result.read_bytes(),compresslevel=1,mtime=0))
        result.unlink()
        write(path/'seal.json',{f:sha(path/f) for f in ('request.json','result.json.gz','attempt.json')})
    seal=read(path/'seal.json')
    require(all(sha(path/f)==seal[f] for f in ('request.json','result.json.gz','attempt.json'))
            and request_file.read_bytes()==request_bytes, 'changed native control attempt')
    attempt=read(path/'attempt.json')
    require(attempt['command']==command, 'different host, CPU, or command')
    if launch_scheme:
        verify_binding(backing_groups, backing_key, host['sha256'], attempt.get('execution_file'), seal['request.json'])
    check_snapshot(spec['host'],attempt['host_before'])
    with gzip.open(receipt,'rt') as stream:
        raw=json.load(stream)
    compiled=raw['compiled']
    require(raw['driver_sha256']==host['sha256'] and compiled['probe_mode']==probe
            and compiled['phase_timing']==(phase and probe=='off')
            and compiled['transport_mode']==spec['binaries'][mode]['compiled_transport'],
            'wrong transport or observer')
    normalized=digest(verify(raw,request,request_bytes=request_bytes,workload=spec['workload'])['normalized'])
    require(normalized==proof, 'native transport differs from the frozen semantic receipt')
    if probe=='count':
        recorded_result = source/'result.json.gz'
        require(sha(recorded_result)==saved['result.json.gz'],'count reference changed')
        with gzip.open(recorded_result,'rt') as stream:
            recorded=json.load(stream)
        for tx,reference in zip(raw['transactions'][2:],recorded['transactions'][2:],strict=True):
            require(tx['role']==reference['role'],'reference transaction order differs')
            if tx['role']!='failure':
                verify_page_work(tx['probe'],mode,size)
                counts,original=tx['probe']['counts'],reference['probe']['counts']
                keys=('logical_clone_bytes','source_fork_pages','source_cache_copy_bytes','ipc_copy_bytes',
                      'source_first_write_bytes','transport_operation_pages','callee_read_bytes','callee_write_bytes')
                require(all(counts[k]==original[k] for k in keys),'core change altered physical work')
                if phase and job['scenario']=='normal' and tx['role']=='measure':
                    reference_counts[tuple(job['point']),mode]=counts
    if block==-1:
        return None
    measured=[t for t in raw['transactions'] if t['role']=='measure']
    require(len(measured)==request['measured_transactions'], 'missing warm transaction')
    row=dict(study=study,semantic=semantic,size=size,calls=calls,write_bytes=width,distinct_windows=windows,
                block=block,mode=mode,service_ms=statistics.mean(t['service_ns'] for t in measured)/1e6,
                cpu_ms=statistics.mean(t['thread_cpu_ns'] for t in measured)/1e6,
                instructions=measured[0]['receipt']['native_instructions'],semantic_sha256=normalized,**contention(attempt))
    if phase:
        counts=reference_counts[tuple(job['point']),mode]
        row.update(crossing_costs(measured,calls,counts))
    return row


def crossing_costs(transactions,calls,counts):
    columns={'crossing_ms':'crossing_entry_ns','deferred_cow_ms':'cow_deferred_write_ns',
             'source_first_write_ms':'source_materialize_ns','callee_ms':'callee_user_ns','root_ms':'root_user_ns'}
    observations=[]
    for tx in transactions:
        p=tx['probe']['phases']
        require(p['crossing_entries']==2*calls and p['cow_deferred_writes']==counts['cow_ownership_checks']
                and p['source_materialize_pages']*4096==counts['source_first_write_bytes'],
                'crossing, ownership, or ledger materialization clocks differ from the separate count build')
        require(p['boundary_preparation_ns']<=p['crossing_entry_ns'] and
                p['crossing_entry_ns']+p['root_user_ns']+p['callee_user_ns']<=tx['service_ns'],
                'overlapping boundary and guest clocks')
        observations.append(p)
    means={name:statistics.mean(p[key] for p in observations)/1e6 for name,key in columns.items()}
    return dict(**means,crossings=2*calls,ipc_copy_bytes=counts['ipc_copy_bytes'],
                source_first_write_bytes=counts['source_first_write_bytes'],
                cow_deferred_writes=counts['cow_ownership_checks'],operation_pages=counts['transport_operation_pages'])


def summarize(rows):
    groups={}
    for row in rows:
        cell=point(row['study'],row['semantic'],row)
        groups.setdefault(cell,{}).setdefault(row['block'],{})[row['mode']]=row
    comparisons=[]
    for cell,blocks in sorted(groups.items()):
        pairs = [('copy','handoff'),('cow','handoff'),('copy','cow')] if cell[1]=='rw' else [('copy','share')]
        for baseline,target in pairs:
            delta,ratios,quiet_ratios=[],[],[]
            cpu_delta = []
            for arms in blocks.values():
                require(len({r['semantic_sha256'] for r in arms.values()})==1 and
                        len({r['instructions'] for r in arms.values()})==1, 'different business or receipt within a block')
                a,b=arms[baseline]['service_ms'],arms[target]['service_ms']
                delta.append(a-b)
                ratios.append(100*(1-b/a))
                if arms[baseline].get('cpu_ms') is not None and arms[target].get('cpu_ms') is not None:
                    cpu_delta.append(arms[baseline]['cpu_ms']-arms[target]['cpu_ms'])
                if not any(arm.get('sibling_contended',False) for arm in arms.values()):
                    quiet_ratios.append(ratios[-1])
            comparisons.append(dict(point=cell,target=target,baseline=baseline,blocks=len(delta),faster=sum(x>0 for x in delta),
                                    saved_ms=statistics.median(delta),saved_pct=statistics.median(ratios),block_ms=delta,
                                    cpu_saved_ms=statistics.median(cpu_delta) if len(cpu_delta)==len(delta) else None,
                                    noncontended_blocks=len(quiet_ratios),
                                    noncontended_saved_pct=statistics.median(quiet_ratios) if quiet_ratios else None))
    return comparisons



def verify_recorded(out, rows, comparisons, phase):
    """Verify the archived measurements and decision without replacing a registered result or figure."""
    result = read(out/'verification.json')
    require(result['semantic_verification']=='PASS', 'incomplete original verification')
    policy = result.get('acceptance_policy')
    require(policy in (None, ACCEPTANCE_POLICY), 'unknown G2 acceptance policy')
    if policy:
        require(read(out/'manifest.json').get('acceptance_policy') == policy,
                'G2 acceptance policy differs from preregistration')
    for name, expected in result.get('artifacts',{}).items():
        require(sha(out/name)==expected, 'registered result artifact changed: '+name)
    if rows:
        with (out/'blocks.csv').open() as stream:
            stored = list(csv.DictReader(stream))
        require(len(stored)==len(rows), 'different number of registered timing rows')
        for old, current in zip(stored,rows,strict=True):
            require(all(key in current and ('' if current[key] is None else str(current[key]))==value
                        for key,value in old.items()),
                    'registered timing row differs from its sealed receipts')
    if phase:
        path = out/'crossing-comparisons.json'
        if not path.exists():
            require('page_work_comparisons' not in result, 'missing registered crossing comparisons')
            return int(not policy and any(row['saved_pct'] <= 0 for row in comparisons))
    else:
        path = out/'comparisons.json'
    old_pairs = read(path)
    require(len(old_pairs)==len(comparisons), 'different number of comparisons')
    for old, fresh in zip(old_pairs,comparisons,strict=True):
        require(all(key in fresh and digest(value)==digest(fresh[key]) for key,value in old.items()),
                'registered paired result differs from its sealed receipts')
    reversed_pairs = sum(r['saved_pct']<=0 for r in comparisons)
    if phase:
        require(reversed_pairs==result['page_work_nonpositive'], 'different crossing ordering result')
        return int(not policy and reversed_pairs > 0)
    require(reversed_pairs==result['nonpositive'], 'different engineering ordering result')
    return int(not policy and reversed_pairs>0)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-dir',type=Path,required=True,help='existing G2 quick or full batch with both frozen studies')
    parser.add_argument('--out',type=Path,required=True,help='separate native-control directory')
    parser.add_argument('--recheck-from',type=Path,help='remeasure reversals and close or split results in a fresh 12-block run')
    parser.add_argument('--confirm-all',action='store_true',
        help='with --recheck-from, replay every point in independent blocks regardless of its first result')
    parser.add_argument('--host-dir',type=Path,help='audited candidate host layouts to run with the same frozen guest inputs')
    parser.add_argument('--common-core',action='store_true',
        help='link all RW transports against the same audited CoW-capable interpreter; RO keeps the same plain core')
    parser.add_argument('--attribute-crossings',action='store_true',
        help='replay with dedicated crossing and first-write clocks, verify event counts, and write per-block phase costs')
    parser.add_argument('--verify-only',action='store_true')
    args=parser.parse_args()
    run,out=args.run_dir.resolve(),args.out.resolve()
    previous=args.recheck_from.resolve() if args.recheck_from else None
    if args.attribute_crossings and (not args.host_dir or previous):
        parser.error('--attribute-crossings requires --host-dir and a separate attribution output')
    if args.confirm_all and not previous:
        parser.error('--confirm-all needs the registered first batch via --recheck-from')
    hosts,specs,jobs=schedule(run,previous,args.host_dir.resolve() if args.host_dir else None,
                              phase=args.attribute_crossings,common_core=args.common_core,confirm_all=args.confirm_all)
    profile = read(run/'full-read'/'batch'/'bundle.json')['profile']
    require(all(s['profile']==('check' if p=='count' else profile) for (_,_,p),s in specs.items()),
            'registered host plan has incorrect sampling profile')
    fixtures = {f'{s}-{a}-{p}':sha(run/s/'batch'/f'{a}-{p}'/'spec.json') for s,a,p in specs}
    for spec in specs.values():
        for item in spec['fixture'].values():
            require(sha(Path(item['path']))==item['sha256'], 'frozen fixture changed')
    registration=dict(run=str(run),hosts=hosts,source_specs=fixtures,schedule=jobs,recheck_from=str(previous) if previous else None)
    if args.confirm_all:
        registration['confirmation']='all registered points, independent of the first result'
    if args.common_core:
        registration['layout_scope']='one audited interpreter per semantic group'
    if args.attribute_crossings:
        registration['metric']='crossing and deferred first-write clocks'
    out.mkdir(parents=True,exist_ok=True)
    manifest=out/'manifest.json'
    predecessor = read(previous/'manifest.json') if previous else None
    original = read(manifest) if manifest.is_file() else predecessor
    acceptance = original.get('acceptance_policy') if original is not None else ACCEPTANCE_POLICY
    require(acceptance in (None, ACCEPTANCE_POLICY), 'unknown G2 acceptance policy')
    if acceptance:
        registration['acceptance_policy'] = acceptance
    launch_scheme = original.get('launch_scheme') if original is not None else SCHEME
    require(launch_scheme in (None, SCHEME), 'unsupported G2 executable backing scheme')
    if launch_scheme:
        registration['launch_scheme'] = launch_scheme
        helper = Path(__file__).with_name('e07_g2_execution_slot.py')
        helper_sha = sha(helper)
        registered_sha = original.get('launch_helper_sha256') if original is not None else helper_sha
        require(args.verify_only or helper_sha == registered_sha, 'use the recorded launch helper for this batch')
        registration['launch_helper_sha256'] = registered_sha
    verifier_sha=sha(Path(__file__))
    if manifest.is_file():
        recorded=read(manifest)
        sampler_sha=recorded.pop('sampler_sha256',None)
        require(digest(recorded)==digest(registration), 'this output holds a different run')
        require(args.verify_only or sampler_sha==verifier_sha, 'use the registered sampler to resume an unfinished run')
    else:
        require(not args.verify_only,'no registered control')
        sampler_sha=verifier_sha
        write(manifest,dict(registration,sampler_sha256=sampler_sha))
    rows=[]
    counts={}
    backing_groups={}
    with (nullcontext() if args.verify_only else reservation()):
        slot = ExecutionSlot(out/'.g2-exec') if launch_scheme and not args.verify_only else None
        for ordinal,job in enumerate(jobs,1):
            study,semantic,*_=job['point']
            mode=job['mode']
            layouts=hosts[job['probe']]
            host=layouts.get(semantic+'-'+mode,layouts[mode])
            row=handle_job(run,out,job,specs[study,semantic,job['probe']],host,
                           replay=args.verify_only,phase=args.attribute_crossings,reference_counts=counts,
                           launch_scheme=launch_scheme,slot=slot,backing_groups=backing_groups)
            if row: rows.append(row)
            if ordinal%50==0: print(f'{ordinal}/{len(jobs)} verified',flush=True)
        if slot is not None:
            slot.finish()
    require(len({v[2] for v in backing_groups.values()}) == len(backing_groups), 'backing reused across paired samples')
    comparisons=summarize(rows)
    page_work = None
    if args.attribute_crossings:
        page_work = summarize([
            dict(r, cpu_ms=None, service_ms=r['crossing_ms']+r['deferred_cow_ms']+r['source_first_write_ms'])
            for r in rows
        ])
    if args.verify_only:
        return verify_recorded(out,rows,page_work if args.attribute_crossings else comparisons,args.attribute_crossings)
    if rows:
        with (out/'blocks.csv').open('w') as stream:
            writer=csv.DictWriter(stream,list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    if args.attribute_crossings:
        from e07_g2_locality_plot import plot_crossing_costs
        plot_crossing_costs(out,rows)
        write(out/'crossing-comparisons.json',page_work)
        inversions=sum(r['saved_pct']<=0 for r in page_work)
        write(out/'verification.json',dict(status='ORDERING_NOT_MET' if inversions and not acceptance else 'PASS',
              **({'acceptance_policy':acceptance} if acceptance else {}),
              ordering_gate='FAIL' if inversions else 'PASS',semantic_verification='PASS',profile=profile,sequences=len(jobs),
              attributed_sequences=len(rows),clock_counts_verified=True,metric=registration['metric'],
              page_work_comparisons=len(page_work),page_work_nonpositive=inversions,
              sampler_sha256=sampler_sha,verifier_sha256=verifier_sha,
              artifacts={name:sha(out/name) for name in ('blocks.csv','crossing-comparisons.json','crossing-costs.png','crossing-costs.pdf')}))
        return int(not acceptance and inversions > 0)
    write(out/'comparisons.json',comparisons)
    artifacts = {'comparisons.json':sha(out/'comparisons.json')}
    if comparisons:
        from e07_g2_locality_plot import plot_native_comparisons
        plot_native_comparisons(out,comparisons,common_core=args.common_core)
        for name in ('blocks.csv','pairwise-ordering.png','pairwise-ordering.pdf'):
            artifacts[name]=sha(out/name)
    inversions=sum(r['saved_pct']<=0 for r in comparisons)
    ordering = 'FAIL' if inversions else ('PASS' if comparisons else 'NO_RECHECK_NEEDED')
    write(out/'verification.json',dict(status='ORDERING_NOT_MET' if inversions and not acceptance else 'PASS',
        **({'acceptance_policy':acceptance} if acceptance else {}),
        semantic_verification='PASS',ordering_gate=ordering,profile=profile,sequences=len(jobs),
        timing_sequences=len(rows),comparisons=len(comparisons),nonpositive=inversions,
        sampler_sha256=sampler_sha,verifier_sha256=verifier_sha,artifacts=artifacts,
        points_for_independent_recheck=len({tuple(r['point']) for r in comparisons if needs_recheck(r)}),
        scope=registration.get('layout_scope','standalone backends, full semantics; code layout may differ across backend families')))
    return int(not acceptance and inversions != 0)


if __name__=='__main__':
    raise SystemExit(main())
