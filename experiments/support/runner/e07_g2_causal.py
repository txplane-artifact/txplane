"""Run a declared, immutable G2 comparison; reuse the full byte/receipt oracle.
The spec names binaries, cohorts, static audits and jobs. No runtime mode switch.
Quick and paper schedules are fixed before sampling; every attempt is retained.
"""
import argparse,contextlib,csv,gzip,hashlib,json,pathlib,random,statistics,sys,time,uuid
ROOT=pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'experiments/support/runner'))
from e07_g2_execution_slot import SCHEME, ExecutionSlot, command as slot_command, paired_request_bytes, verify_binding
from e07_g2_object_scale import verify, fixture_workload, RESOURCE_LIMIT, EFFECT_MATERIAL_LIMIT
import e07_g2_locality as locality
from execution_protocol import execution_environment
from performance_host import exclusive,snapshot,topology,check_snapshot
from process_budget import run

def sha(p):return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def write(p,v):
    tmp = p.with_name(p.name+'.tmp')
    tmp.write_text(json.dumps(v,ensure_ascii=False,indent=2)+'\n')
    tmp.replace(p)
def digest(v):return hashlib.sha256(json.dumps(v,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def contention(attempt):
    """Whole-sequence diagnostic; never discard an individual slow transaction."""
    values=[]
    before=attempt['host_before'].get('sibling_cpu_stats') or {}
    after=attempt['host_after'].get('sibling_cpu_stats') or {}
    for cpu,line in before.items():
        if not line or not after.get(cpu):continue
        delta=[b-a for a,b in zip(map(int,line.split()[1:9]),map(int,after[cpu].split()[1:9]))]
        total=sum(delta);busy=total-delta[3]-delta[4]
        values.append((busy/max(total,1),busy))
    return dict(sibling_busy_fraction=max((x[0] for x in values),default=0),
                sibling_contended=any(f>.05 and ticks>2 for f,ticks in values))

def registered_jobs(workload, profile, semantic):
    from e07_g2_object_scale import cells, ORDERS
    local = workload == locality.WORKLOAD
    chosen = [c for c in cells() if c['semantic'] == semantic]
    if local:
        assert semantic == 'rw'
        chosen = locality.cells()
    count,warm,measured={'quick':(3,1,3),'paper':(12,2,10),'check':(1,0,1),'equivalence':(1,0,1)}[profile]
    if local and profile == 'quick':
        count = 6  # Each transport appears in all six ordering permutations.
    jobs=[]
    for block in range(count):
        ordered=list(enumerate(chosen));random.Random(0xE07+block).shuffle(ordered)
        for cell,c in ordered:
            for mode in (ORDERS[block%6].split(',') if semantic=='rw' else
                         (('copy','share') if block%2==0 else ('share','copy'))):
                jobs.append(dict(id=f'b{block:02d}-c{cell:02d}-{mode}',variant=mode,block=block,
                    size=c['size'],calls=c['calls'],write_bytes=c['write_bytes'],seed=1+block%3,
                    scenario='normal',warmup_transactions=warm,measured_transactions=measured,
                    **({k:c[k] for k in ('pattern','distinct_windows')} if local else {})))
    if local:
        for size, calls, width, windows, scenario in locality.negative_cells():
            for mode in (locality.MODES if semantic=='rw' else ('copy','share')):
                jobs.append(dict(id=f'negative-{windows}-{scenario}-{mode}', variant=mode, block=0,
                                 size=size, calls=calls, write_bytes=width, distinct_windows=windows,
                                 pattern=locality.PATTERN, seed=1, scenario=scenario, warmup_transactions=0, measured_transactions=1))
    else:
        scenarios = (('user-fail','oog','fault','unauthorized','router-write') if semantic=='rw'
                     else ('unauthorized','ro-write'))
        for scenario in scenarios:
            for mode in (locality.MODES if semantic=='rw' else ('copy','share')):
                jobs.append(dict(id=f'negative-{scenario}-{mode}', variant=mode, block=0,
                                 size=65536, calls=8, write_bytes=65536 if semantic=='rw' else 0,
                                 seed=1, scenario=scenario, warmup_transactions=0, measured_transactions=1))
    return jobs


def plan(layout,fixture,out,profile,matrix,cpu,negative=False,semantic='rw'):
    layout=layout.resolve();fixture=fixture.resolve()
    assert not out.exists()
    audit=json.loads((layout/'audit.json').read_text());assert audit['status']=='PASS'
    placed=json.loads((layout/'plan.json').read_text())
    core=json.loads((pathlib.Path(placed['build'])/'plan.json').read_text())
    assert core['fat_lto'] and core['backend']==('cow' if semantic=='rw' else 'plain'), 'common optimized backend mismatch'
    assert 'e07-object-source' in core['features'], 'shared committed source is required'
    assert not core['phase_timing'] and core['probe'] == ('count' if profile == 'check' else 'off'), 'wrong observation build'
    assert negative, 'each build must prove rollback and recovery'
    binaries={}
    for mode in (('copy','cow','handoff') if semantic=='rw' else ('copy','share')):
        binary=layout/mode/'driver'
        binaries[mode]=dict(path=str(binary),sha256=sha(binary),
            compiled_transport={'copy':'ipc-copy-buffer','cow':'ipc-cow-rw','handoff':'ipc-handoff-rw','share':'ipc-share-ro'}[mode],
            phase_timing=False,expected_probe=core['probe'])
    fixture_manifest=json.loads((fixture/'manifest.json').read_text())
    guest_features=fixture_manifest.get('guest_features',[])
    workload=fixture_workload(fixture_manifest)
    local = workload == locality.WORKLOAD
    assert matrix == ('locality' if local else 'rw')
    jobs = registered_jobs(workload,profile,semantic)
    spec=dict(schema='txplane.g2.causal-schedule.v1',profile=profile,matrix=matrix,semantic=semantic,cpu=cpu,host=topology(cpu),
        workload=workload,guest_features=guest_features,
        fixture_manifest=dict(path=str(fixture/'manifest.json'),sha256=sha(fixture/'manifest.json')),
        scope='Transports on identical optimized common code and loaded addresses; no runtime selector',
        units='all derived durations use milliseconds; raw durations use nanoseconds',
        binaries=binaries,audits=[dict(path=str(layout/'audit.json'),sha256=sha(layout/'audit.json'))],
        fixture={k:dict(path=str(fixture/f),sha256=sha(fixture/f)) for k,f in [('bpa','guest.bpa'),('kernel','kernel.elf')]},
        jobs=jobs,p95_p99_required=False,disable_aslr=True,launch_scheme=SCHEME,
        contention_policy='Retain all samples. Flag the whole paired block/cell if any arm has SMT sibling busy >5% and >2 ticks. Report sensitivity separately; no automatic retries.')
    if local:
        spec['transport_planning'] = locality.ON_DEMAND
        locality.validate_schedule(spec)
    write(out,spec);print('Planned',len(jobs),'sequences',flush=True)

@contextlib.contextmanager
def reservation():
    for attempt in range(3600):
        context=exclusive()
        try:lease=context.__enter__();break
        except ValueError:
            if attempt%30==0:print('Waiting for host reservation',flush=True)
            time.sleep(1)
    else:raise RuntimeError('host stayed reserved for one hour; preserve this attempt')
    try:yield lease
    finally:context.__exit__(None,None,None)

def backing_key(job):
    return digest([job.get(k) for k in ('block','size','calls','write_bytes','distinct_windows','seed','scenario')])


def collect(out, *, original_directory=None, source_files=None, persist=True):
    """Replay raw receipts; portable consumers supply the frozen launch/source identity.

    Original absolute paths remain evidence, not paths to open on the replay host.
    ``persist=False`` verifies semantics without rewriting evidence or repeating
    the timing statistics that R08 does not consume.
    """
    assert __debug__, 'G2 receipt checks require Python without -O'
    spec=json.loads((out/'spec.json').read_text());rows=[];normal={};comparisons=0
    representatives={}
    assert spec['jobs'] == registered_jobs(spec['workload'],spec['profile'],spec['semantic']), 'schedule differs from registration'
    assert {p.name for p in (out/'raw').iterdir()} == {j['id'] for j in spec['jobs']}, 'missing or extra raw sequence'
    imports = {}
    local = spec.get('workload') == locality.WORKLOAD
    if local:
        locality.validate_schedule(spec)
    partitions = {}
    backing_groups = {}
    assert spec.get('launch_scheme') in (None, SCHEME), 'unsupported launch scheme'
    manifest=out/'oracle-manifest.json'
    if manifest.exists():
        for name,value in json.loads(manifest.read_text()).items():
            expected=(source_files.get('experiments/support/runner/'+name) if source_files is not None
                      else sha(pathlib.Path(__file__).parent/name))
            assert sha(out/'recorded-runner'/name)==value==expected, 'replay with the recorded oracle: '+name
    from intra_execution import read_plan
    schedule=read_plan(out,'E07-G2')
    for job in spec['jobs']:
        cpu=spec['cpu'];expected_host=spec.get('host',{});slot_name='.g2-exec'
        if schedule is not None:
            i=next(i for i,g in enumerate(schedule['units']) if job in g)
            cpu=schedule['cpus'][i];expected_host=schedule['host'][str(cpu)];slot_name+=f'/group-{i:04}'
        p=out/'raw'/job['id'];record=json.loads((p/'record.json').read_text())
        assert all(sha(p/n)==h for n,h in record['files'].items())
        request=json.loads((p/'request.json').read_text())
        with gzip.open(p/'result.json.gz','rt') as f:raw=json.load(f)
        fixture,workload=spec['fixture'],spec['workload']
        assert all(request[k]==v for k,v in fixture.items()), 'job guest identity differs'
        dimensions = ('size','calls','write_bytes','seed','scenario','warmup_transactions','measured_transactions')
        if local:
            dimensions += ('pattern','distinct_windows')
        assert all(request[k] == job[k] for k in dimensions), 'request and registered job differ'
        binary = spec['binaries'][job['variant']]
        assert raw['driver_sha256'] == binary['sha256'] and raw['compiled']['probe_mode'] == binary['expected_probe']
        assert raw['compiled']['transport_mode'] == binary['compiled_transport'] and not raw['compiled']['phase_timing']
        result=verify(raw,request,request_bytes=(p/'request.json').read_bytes(),workload=workload)
        if not persist:
            representatives[job['id']]=digest([t for t in result['normalized']
                                               if t['role'] in ('cold','failure','recovery')])
        if raw['compiled']['probe_mode'] == 'count':
            for tx in raw['transactions'][2:]:
                if tx['role'] != 'failure':
                    locality.verify_page_work(tx['probe'],job['variant'],job['size'])
                    c = tx['probe']['counts']
                    signature = (c['logical_clone_bytes'], c['source_fork_pages'], c['source_cache_copy_bytes'])
                    point = tuple(job.get(k) for k in ('block','size','calls','write_bytes','distinct_windows','seed','scenario'))
                    key = (point, tx['role'], tx['transaction_index'], tx['before']['version'])
                    private = job['size'] if spec['semantic']=='rw' else 0
                    assert signature[:2] == (private,private//4096) and imports.setdefault(key,signature)==signature
                    if tx['role']=='cold':
                        assert signature[2] == job['size'], 'incomplete first ledger load'
                elif job['variant'] in ('handoff','share'):
                    # A failed entry may have no projected object. Check actual page work only.
                    assert tx['probe']['counts'].get('transport_operation_pages') == 0 and not any(locality.page_planning(tx['probe']).values())
        same_bank = local and locality.key(job) in locality.series()['calls']
        if same_bank and job['scenario'] == 'normal':
            states = [(t['role'], t['state']['id'], t['state']['owner'], t['state']['version'],
                       t['state']['object_type_id'], t['receipt']['returned_hex'],
                       hashlib.sha256(bytes.fromhex(t['state']['data_hex'])).hexdigest())
                      for t in raw['transactions'] if t['role'] in ('cold', 'warmup', 'measure')]
            group = partitions.setdefault((job['block'],job['seed'],job['size']), dict(digest=digest(states), cells=[]))
            assert digest(states) == group['digest'], 'partitioning changed object state or return: '+job['id']
            group['cells'].append([job['calls'], job['variant']])
        attempt = json.loads((p/'attempt.json').read_text())
        assert attempt['exit_code']==0 and attempt['outcome']=='finished', 'unfinished G2 attempt'
        if spec.get('launch_scheme'):
            assert (p/'request.json').read_bytes() == paired_request_bytes(request), 'noncanonical paired request'
            verify_binding(backing_groups, backing_key(job), binary['sha256'], attempt.get('execution_file'), raw['request_sha256'])
            origin=pathlib.Path(original_directory) if original_directory is not None else out.resolve()
            assert attempt['command'] == slot_command(origin/slot_name, cpu, spec['disable_aslr'])
        for when in ('host_before','host_after'):check_snapshot(expected_host,attempt[when])
        host=contention(attempt)
        key=(fixture['bpa']['sha256'],)+tuple(job.get(k) for k in ('block','size','calls','write_bytes','seed','scenario','pattern','distinct_windows'))
        fingerprint=digest(result['normalized'])
        if key in normal:assert normal[key]==fingerprint,('semantic mismatch',job['id']);comparisons+=1
        else:normal[key]=fingerprint
        for t in raw['transactions']:
            if t['role'] not in ('cold','warmup','measure','failure','recovery'):continue
            row={k:job[k] for k in ('id','variant','block','size','calls','write_bytes','seed','scenario')}
            row['workload'] = workload
            if local:
                row['distinct_windows'] = job['distinct_windows']
            if 'pattern' in job:
                row['pattern'] = job['pattern']
            row.update(role=t['role'],service_ms=t['service_ns']/1e6,cpu_ms=t['thread_cpu_ns']/1e6,
                instructions=t['receipt']['native_instructions'])
            row.update(host)
            counts=(t['probe'] or {}).get('counts')
            if counts:
                row.update({k:counts.get(k,0) for k in ('ipc_copy_bytes','source_first_write_bytes',
                    'source_transport_copy_bytes','cow_ownership_checks','cow_split_pages','cow_unique_pages',
                    'cow_first_write_pages','callee_read_bytes','callee_write_bytes','immutable_source_pages_changed')})
                if local:
                    row.update({k:counts[k] for k in ('crossings','business_read_bytes','dirty_pages','cow_armed_pages',
                                                      'cow_metadata_allocations','peak_transport_extra_pages')})
            rows.append(row)
    assert len({v[2] for v in backing_groups.values()}) == len(backing_groups), 'backing reused across paired samples'
    if not persist:
        return dict(status='PASS', semantic_comparisons=comparisons, sequences=len(spec['jobs']),
                    representative_fingerprints=representatives)
    group_fields=('block','size','calls','write_bytes','seed','scenario') + (('distinct_windows',) if local else ())
    flagged={tuple(r[k] for k in group_fields) for r in rows if r['sibling_contended']}
    for r in rows:r['paired_group_contended']=tuple(r[k] for k in group_fields) in flagged
    keys=list(dict.fromkeys(k for r in rows for k in r));
    with (out/'transactions.csv').open('w') as f:
        w=csv.DictWriter(f,keys);w.writeheader();w.writerows(rows)
    blocks=[]
    for job in spec['jobs']:
        r=[r for r in rows if r['id']==job['id'] and r['role']=='measure']
        if not r:continue
        b=dict(job)
        b.update(paired_group_contended=r[0]['paired_group_contended'],
                 sibling_busy_fraction=r[0]['sibling_busy_fraction'])
        for k in ('service_ms','cpu_ms','instructions'):
            if k in r[0]:b[k]=statistics.mean(x[k] for x in r)
        blocks.append(b)
    fields=list(dict.fromkeys(k for r in blocks for k in r))
    with (out/'blocks.csv').open('w') as f:
        w=csv.DictWriter(f,fields);w.writeheader();w.writerows(blocks)
    from e07_g2_statistics import paired
    pair_rows=[dict(group='performance',semantic=spec.get('semantic','rw'), **b,
                    mode=b['variant'],mean_ms=b['service_ms']) for b in blocks]
    if local:
        pairs = []
        for windows in sorted({b['distinct_windows'] for b in blocks}):
            matched = [b for b in pair_rows if b['distinct_windows'] == windows]
            primary = {(s,n,w,baseline,'handoff') for s,n,w,d in locality.series()['locality']
                       if d == windows for baseline in ('copy','cow')}
            for item in paired(matched, spec['profile'], primary_cells=primary, primary_family_size=6):
                pairs.append(dict(item, distinct_windows=windows))
    else:
        pairs=paired(pair_rows,spec['profile'])
    write(out/'paired.json',pairs)
    summary=dict(status='PASS',semantic_comparisons=comparisons,sequences=len(spec['jobs']),
                 contended_paired_groups=len(flagged),curves=[],quiet_sensitivity=[])
    if partitions:
        summary['partition_equivalence'] = [dict(block=k[0], seed=k[1], size=k[2], **v) for k,v in sorted(partitions.items())]
    dims = locality.CELL if local else ('size','calls','write_bytes')
    cells = sorted({tuple(r[k] for k in dims) for r in blocks})
    for cell in cells:
        coords = dict(zip(dims, cell))
        for variant in spec['binaries']:
            rs=[r for r in blocks if r['variant']==variant and all(r[k]==v for k,v in coords.items())]
            if rs:
                row=dict(**coords,variant=variant,blocks=len(rs))
                for k in ('service_ms','cpu_ms','instructions'):
                    if k in rs[0]:row[k]=statistics.median(x[k] for x in rs)
                summary['curves'].append(row)
                quiet=[r for r in rs if not r['paired_group_contended']]
                if quiet:summary['quiet_sensitivity'].append(dict(**coords,
                    variant=variant,blocks=len(quiet),service_ms=statistics.median(x['service_ms'] for x in quiet)))
    write(out/'summary.json',summary);print(json.dumps(summary,ensure_ascii=False),flush=True)
    return summary

def execute(spec_path,out,resume=False):
    spec=json.loads(spec_path.read_text())
    if spec.get('workload') == locality.WORKLOAD:
        locality.validate_schedule(spec)
    assert spec.get('launch_scheme') in (None, SCHEME), 'unsupported launch scheme'
    if resume:
        assert json.loads((out/'spec.json').read_text())==spec
        assert (out/'runner.py').read_bytes()==pathlib.Path(__file__).read_bytes()
    else:
        assert not out.exists();out.mkdir(parents=True);write(out/'spec.json',spec)
        names=('e07_g2_locality.py','e07_g2_causal.py','e07_g2_object_scale.py','e07_g2_statistics.py','domain_oracle.py',
               'e07_oracle.py','e05_experiment.py','performance_host.py','execution_protocol.py','process_budget.py',
               'intra_execution.py','intra_qualification.py','campaign_intra.py','domain_execution.py','component_reuse.py',
               'calibration_policy.py','campaign_policy.py','experiment_profile.py','e07_stats.py')
        if spec.get('launch_scheme'):
            names += ('e07_g2_execution_slot.py',)
        saved=out/'recorded-runner';saved.mkdir()
        for name in names:(saved/name).write_bytes((pathlib.Path(__file__).parent/name).read_bytes())
        write(out/'oracle-manifest.json',{name:sha(saved/name) for name in names})
    for value in spec['binaries'].values():assert sha(value['path'])==value['sha256']
    for value in spec.get('audits',[]):
        assert sha(value['path'])==value['sha256'];assert json.loads(pathlib.Path(value['path']).read_text())['status']=='PASS'
    for meta in ([spec['fixture_manifest']] if 'fixture_manifest' in spec else []) + [f['manifest'] for f in spec.get('fixtures',{}).values()]:
        assert sha(meta['path'])==meta['sha256']
    (out/'runner.py').write_bytes(pathlib.Path(__file__).read_bytes())
    base=dict(schema='txplane.ipc-object.request.v3',semantic=spec.get('semantic','rw'),resource_limit=RESOURCE_LIMIT,max_effect_material_bytes=EFFECT_MATERIAL_LIMIT)
    from intra_execution import measurement_plan,measure
    groups={}
    for job in spec['jobs']:groups.setdefault(backing_key(job),[]).append(job)
    units=list(groups.values())
    schedule=measurement_plan('E07-G2',units,dict(runner=sha(__file__),
        binaries={n:v['sha256'] for n,v in spec['binaries'].items()},
        fixture={k:v['sha256'] for k,v in spec['fixture'].items()},workload=spec['workload'],
        semantic=spec['semantic'],disable_aslr=spec.get('disable_aslr'),launch_scheme=spec.get('launch_scheme')),
        spec['cpu'],out,strata=[digest({k:v for k,v in g[0].items() if k not in ('id','variant','block','seed')}) if g[0]['scenario']=='normal' else None for g in units])
    (out/'.g2-exec').mkdir(exist_ok=True)
    def observation(job,raw,attempt):
        times=[t['service_ns'] for t in raw['transactions'] if t['role']=='measure']
        return dict(variant=job['variant'],metric=statistics.mean(times) if times else None,
            host_before=attempt['host_before'],host_after=attempt['host_after'])
    def run_group(i,group,cpu):
        slot=ExecutionSlot(out.resolve()/'.g2-exec'/f'group-{i:04}') if spec.get('launch_scheme') else None
        backing_groups={};results=[]
        for job in group:
            print('RUN',i+1,len(spec['jobs']),job['id'],flush=True)
            p=out/'raw'/job['id']
            if resume and (p/'record.json').is_file():
                record=json.loads((p/'record.json').read_text())
                assert all(sha(p/n)==h for n,h in record['files'].items())
                if slot is not None:
                    binding = json.loads((p/'attempt.json').read_text()).get('execution_file')
                    verify_binding(backing_groups, backing_key(job), spec['binaries'][job['variant']]['sha256'], binding)
                raw=json.loads(gzip.decompress((p/'result.json.gz').read_bytes()))
                results.append(observation(job,raw,json.loads((p/'attempt.json').read_text())))
                continue
            if resume and p.exists():
                attempts = out/'incomplete'/job['id']
                attempts.mkdir(parents=True, exist_ok=True)
                p.rename(attempts/uuid.uuid4().hex)
            assert not p.exists()
            p.mkdir(parents=True)
            fixture,workload=spec['fixture'],spec['workload']
            assert all(sha(v['path'])==v['sha256'] for v in fixture.values())
            req=base|fixture|{k:job[k] for k in ('size','calls','write_bytes','seed','scenario','warmup_transactions','measured_transactions')}
            if workload == locality.WORKLOAD:
                req.update(schema='txplane.ipc-object.request.v5', pattern=job['pattern'], distinct_windows=job['distinct_windows'])
            if slot is not None:
                submitted = paired_request_bytes(req)
                (p/'request.json').write_bytes(submitted)
                req = json.loads(submitted)
            else:
                req['sequence_id']=job['id']
                write(p/'request.json',req)
            binary=spec['binaries'][job['variant']]
            cmd=['taskset','-c',str(cpu),binary['path'],'--ipc-object-sequence',str(p/'request.json'),str(p/'result.json')]
            if spec.get('disable_aslr',False):cmd=['setarch','x86_64','-R',*cmd]
            if slot is not None:
                cmd=slot_command(slot.directory, cpu, spec['disable_aslr'])
                launch=slot.launch(backing_key(job), binary['path'], binary['sha256'], p/'request.json', p/'result.json')
            else:
                launch=contextlib.nullcontext(None)
            with launch as binding:
                if binding is not None:
                    verify_binding(backing_groups, backing_key(job), binary['sha256'], binding)
                before=snapshot(cpu)
                check_snapshot(schedule['host'][str(cpu)],before)
                with (p/'stdout.log').open('x') as stdout,(p/'stderr.log').open('x') as stderr:
                    code,seconds,outcome=run(cmd,cwd=ROOT,env=execution_environment(),stdout=stdout,stderr=stderr,timeout=180)
                after=snapshot(cpu)
            attempt=dict(command=cmd,exit_code=code,seconds=seconds,outcome=outcome,host_before=before,host_after=after)
            if binding is not None:
                attempt['execution_file'] = binding
            write(p/'attempt.json',attempt)
            assert code==0 and outcome=='finished',str(p)
            payload=(p/'result.json').read_bytes();raw=json.loads(payload)
            assert raw['driver_sha256']==binary['sha256'] and raw['compiled']['transport_mode']==binary['compiled_transport']
            assert raw['compiled'].get('phase_timing',False)==binary.get('phase_timing',False)
            if 'expected_probe' in binary:
                assert raw['compiled']['probe_mode'] == binary['expected_probe']
            result=verify(raw,req,request_bytes=(p/'request.json').read_bytes(),workload=workload);write(p/'verification.json',dict(status='PASS',workload=workload,normalized_sha256=digest(result['normalized'])))
            (p/'result.json.gz').write_bytes(gzip.compress(payload,compresslevel=1,mtime=0))
            write(p/'record.json',dict(files={n:sha(p/n) for n in ('request.json','result.json.gz','attempt.json','verification.json','stdout.log','stderr.log')}))
            (p/'result.json').unlink()
            results.append(observation(job,raw,attempt))
        if slot is not None:slot.finish()
        return results
    with reservation():
        measure(schedule,run_group,out,metrics=lambda rows:{r['variant']:r['metric'] for r in rows if r['metric'] is not None},resume=resume)
    collect(out)
