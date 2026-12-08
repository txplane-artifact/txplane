"""Prospective mixed-workload controls and exact dynamic overlap states.

Native workload adapters supply their actual work-window timestamps. Process
lifetime alone cannot prove a compiler overlapped the measured service window.
"""
from itertools import combinations
import json
import math
import os
from pathlib import Path

from calibration_policy import decide, policy
from campaign_policy import assign_build_jobs, binding as legacy_binding, build_jobs, digest, observe, require, resource_fit, sha
from e07_stats import paired


def spec_for(job, role='anchor'):
    base=job['calibration']
    return {k:v for k,v in base.items() if k!='variants'} | base.get('variants',{}).get(role,{})


def scenarios(names, jobs):
    for name in names:
        if jobs[name]['phase']!='measurement':continue
        yield dict(anchor=name,entrant=None)
        for peer in names:
            if peer!=name:yield dict(anchor=name,entrant=peer)


def launch_groups(names, scenario):
    anchor,entrant=scenario['anchor'],scenario['entrant']
    resident=[n for n in names if n not in (anchor,entrant)]
    groups=[resident,[anchor]]+([[entrant]] if entrant else [])
    return [g for g in groups if g]


def roles_for(names, scenario):
    return {n:'anchor' if n==scenario['anchor'] else
            'transient' if n==scenario['entrant'] else 'resident' for n in names}


def needed_subsets(group, measurements):
    for count in range(2,len(group)):
        for subset in combinations(sorted(group),count):
            if set(subset)&measurements:yield frozenset(subset)


def closed_states(groups, plan):
    """A peer may finish at any time; every remaining timed state must qualify."""
    groups={frozenset(g) for g in groups}
    measured={j['id'] for j in plan['jobs'] if j['phase']=='measurement'}
    return {g for g in groups if all(s in groups for s in needed_subsets(g,measured))}


def validate(plan, physical):
    jobs={j['id']:j for j in plan['jobs']}
    registered=plan.get('dynamic_cohorts',[])
    groups=[]
    for cohort in registered:
        names=cohort['jobs'];delay=cohort['launch_delay_seconds']
        require(isinstance(names,list) and len(names)>=2 and len(set(names))==len(names)
                and set(names)<=set(jobs),'invalid dynamic cohort')
        group=frozenset(names)
        require(group not in groups,'duplicate dynamic cohort');groups.append(group)
        selected=[jobs[n] for n in names]
        if any(j.get('measurement_scope')=='complete-block' for j in selected):
            require(sum(j['phase']=='measurement' for j in selected)==1,
                    'block-window cohort needs exactly one measured job and non-timing peers')
        require(any(j['phase']=='measurement' for j in selected)
                and all(j['experiment']!='E10' for j in selected),'dynamic cohort needs sampling and excludes E10')
        require(type(delay) in (int,float) and math.isfinite(delay) and 0<delay<min(j['timeout_seconds'] for j in selected),
                'positive bounded preregistered launch delay required')
        require(resource_fit(selected,plan,physical),'dynamic cohort shares CPUs/targets or exceeds its budget')
        for job in selected:
            ancestors=set(job['depends_on']);pending=list(ancestors)
            while pending:
                for name in jobs[pending.pop()]['depends_on']:
                    if name not in ancestors:ancestors.add(name);pending.append(name)
            require(not ancestors&group,'dependent tasks cannot belong to the same concurrent state')
            for role in ('anchor','resident','transient'):
                spec=spec_for(job,role)
                require(isinstance(spec.get('argv'),list) and spec['argv']
                        and all(isinstance(v,str) and v for v in spec['argv']),'native calibration command required')
                require(isinstance(spec.get('window'),dict) and set(spec['window'])=={'start','end'},
                        'dynamic controls need actual native Unix-nanosecond work windows')
                required={'acceptance','artifact','input','window'} if job['phase']=='measurement' else {'acceptance','recipe','input','work'}
                require(required<={c.get('role') for c in spec.get('checks',[])},'missing native calibration identity/work checks')
                if job['phase']!='measurement':
                    work=[c for c in spec['checks'] if c.get('role')=='work']
                    require(all(type(c.get('equals',c.get('minimum'))) in (int,float)
                                and c.get('equals',c.get('minimum'))>0 for c in work),
                            'background control must prove positive actual work, not a cache hit or an exit code')
    measured={n for n,j in jobs.items() if j['phase']=='measurement'}
    require(all(s in groups for g in groups for s in needed_subsets(g,measured)),
            'register timed subsets too; an arbitrary peer completion cannot create an untested state')
    return registered


def inherited_build_environment(plan):
    names=('RUSTFLAGS','RUSTDOCFLAGS','RUSTUP_TOOLCHAIN','CC','CXX','AR','LD','MAKEFLAGS','CFLAGS','CXXFLAGS','LDFLAGS',
           'TXPLANE_CONFIG','TXPLANE_LOCAL_CONFIG')
    return {k:v for k,v in (os.environ|plan.get('environment',{})).items()
            if k in names or k.startswith(('CARGO_','RUSTC_','TXPLANE_CONFIG_'))}


def binding(plan,host):
    return digest(dict(legacy=legacy_binding(plan,host), dynamic_cohorts=plan.get('dynamic_cohorts',[]),
                       environment=plan.get('environment',{}),inherited_build_environment=inherited_build_environment(plan),
                       boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                       protocol='native-window-transitions-v1',
                       **(dict(window_runner=sha(Path(__file__).with_name('campaign_windows.py')))
                          if any(j.get('measurement_scope')=='complete-block' for j in plan['jobs']) else {})))


def environment(base,job,folder,*,role=None):
    env=dict(base,**job.get('environment',{}))
    # Campaign jobs take inner resources/proofs only from their frozen row.
    # Shell leftovers must not turn another job serial or grant it a proof.
    for key in list(env):
        if key.startswith('TXPLANE_INTRA_') or key=='TXPLANE_SCHEDULE_AUTHORITY':
            env.pop(key)
    # Use the documented CLI override channel too, so a local explicit default
    # cannot silently conflict with the coordinator's smaller job reservation.
    component_jobs = None
    if 'intra_execution' in job and job['experiment'] in ('E02','E04'):
        component_jobs=min(4,len(job['intra_execution']['functional_pools']))
    assign_build_jobs(env, build_jobs(job), component_jobs=component_jobs)
    env['TXPLANE_PERF_CPU']=str(job.get('measurement_cpu',job['cpus'][0]))
    env['TXPLANE_INTRA_WINDOW_SCOPE']=job.get('measurement_scope','job')
    env['TXPLANE_INTRA_MODE']='normal'
    inner=job.get('intra',{})
    env['TXPLANE_INTRA_POLICY']=inner.get('timing_policy','auto')
    env['TXPLANE_INTRA_PROOFS']=json.dumps(inner.get('qualifications',[]))
    env['TXPLANE_INTRA_STATUS']=str(folder/'intra-status')
    if 'intra_execution' in job:
        env['TXPLANE_INTRA_CONTRACT']=json.dumps(job['intra_execution'])
    env['TXPLANE_INTRA_WORKERS']=str(inner.get('workers',8))
    env['TXPLANE_INTRA_MEASUREMENT_WORKERS']=str(inner.get('measurement_workers',8))
    env['TXPLANE_INTRA_MEMORY_BYTES']=str(job['memory_bytes'])
    env['TXPLANE_INTRA_IO_SLOTS']=str(job['io_slots'])
    if 'worker_memory_bytes' in inner:
        env['TXPLANE_INTRA_WORKER_MEMORY_BYTES']=str(inner['worker_memory_bytes'])
    if job['experiment']=='E10':
        env['TXPLANE_INTRA_WORKERS']='1'
        env['TXPLANE_INTRA_MEASUREMENT_WORKERS']='1'
    if job.get('exclusive_preparation',False):
        require(role is None, 'exclusive preparation cannot run as a concurrency control')
        # The scheduler drains every other job for this complete native entry.
        # Its own ordered preparation may compile before sampling; it cannot
        # acquire a background peer later. Ordinary measurements stay reuse-only.
        env.pop('TXPLANE_ARTIFACT_POLICY',None)
    elif job['phase']=='measurement' and job['experiment']!='E10':
        # An initially solo measurement can acquire a peer later.
        env['TXPLANE_ARTIFACT_POLICY']='reuse-only'
    elif role is not None:
        env.pop('TXPLANE_ARTIFACT_POLICY',None)
    if role is not None and job['phase'] in ('build','prepare'):
        # Each control gets independent cold mutable storage. Never clear a
        # production cache just to manufacture compiler activity for a control.
        # Native builders reject externally injected CARGO_TARGET_DIR. Their
        # registered control command selects its isolated target/overlay using
        # supported arguments; the component store can be scoped directly.
        env['TXPLANE_CACHE_ROOT']=str(folder/'compiler-cache')
    return env


def field(row,path):
    for part in path:row=row[int(part)] if isinstance(row,list) else row[part]
    return row


def observe_work(path,spec,job):
    if job['phase']=='measurement':return observe(path,spec)
    row=json.loads(Path(path).read_text())
    for check in spec['checks']:
        value=field(row,check['path'])
        if 'equals' in check:require(value==check['equals'],'background native acceptance/identity differs')
        else:
            require('minimum' in check and type(value) in (int,float) and math.isfinite(value)
                    and value>=check['minimum'],'background work count is missing or insufficient')
        if check.get('role')=='work':
            require(type(value) in (int,float) and math.isfinite(value) and value>0,
                    'background did no actual work')
    return None


def sample(sample,job,role):
    spec=spec_for(job,role)
    for kind in ('path','launch','exit','stdout','stderr'):
        key='sha256' if kind=='path' else kind+'_sha256'
        require(sha(sample[kind])==sample[key],'changed mixed calibration '+kind)
    launch=json.loads(Path(sample['launch']).read_text());ending=json.loads(Path(sample['exit']).read_text())
    folder=Path(sample['launch']).parent
    expected=(folder/spec['summary']).resolve()
    require(expected.is_relative_to(folder.resolve()) and Path(sample['path']).resolve()==expected
            and all(Path(sample[k]).resolve()==(folder/name).resolve() for k,name in
                    (('launch','launch.json'),('exit','exit.json'),('stdout','stdout.log'),('stderr','stderr.log'))),
            'mixed calibration evidence belongs to a different attempt')
    require(launch['argv']==[v.replace('{output}',str(folder)) for v in spec['argv']]
            and launch['cpus']==job['cpus'] and launch.get('role')==role
            and launch.get('build_jobs')==build_jobs(job)
            and ending['code']==0 and ending.get('pid',0)>0 and ending.get('remaining_group_workers')==[],
            'mixed calibration process/recipe differs or left workers')
    expected_policy='reuse-only' if job['phase']=='measurement' else None
    require(launch.get('artifact_policy')==expected_policy,'mixed calibration compiler policy differs')
    if job['phase'] in ('build','prepare'):
        require(launch.get('compiler_cache')==str(folder/'compiler-cache'),
                'background control reused live component storage')
    if 'windows' in sample:
        from campaign_windows import verify as verify_windows
        ref=sample['windows']
        require(Path(ref['path']).resolve()==(folder.parent/'measurement-windows/events.jsonl').resolve(),
                'window trace belongs to a different calibration attempt')
        verify_windows(ref, intervals={job['id']:(launch['started_ns'],ending['finished_ns'])})
    row=json.loads(Path(sample['path']).read_text())
    start,end=(field(row,spec['window'][k]) for k in ('start','end'))
    require(type(start) is int and type(end) is int and
            launch['started_ns']<=start<end<=ending['finished_ns'],
            'native work window is missing or outside its own process interval')
    return observe_work(sample['path'],spec,job),(start,end)


def qualified(plan,record):
    jobs={j['id']:j for j in plan['jobs']}
    registered={frozenset(c['jobs']):c for c in plan.get('dynamic_cohorts',[])}
    observed=record.get('dynamic_cohorts',[])
    require(len(observed)==len(registered) and {frozenset(c['jobs']) for c in observed}==set(registered),
            'mixed calibration cohort population differs')
    admitted=[];decisions=[];attempts=set();intervals=[]
    for cohort in observed:
        names=cohort['jobs'];group=frozenset(names)
        expected=list(scenarios(names,jobs));cases=cohort['cases']
        require(len(cases)==len(expected) and {(c['anchor'],c['entrant']) for c in cases}==
                {(c['anchor'],c['entrant']) for c in expected},'mixed transition coverage differs')
        passed=True
        for case in cases:
            anchor,entrant=case['anchor'],case['entrant'];roles=roles_for(names,case)
            require(len(case['pairs'])==10,'mixed calibration requires exactly ten preregistered pairs per transition')
            changes=[]
            for index,pair in enumerate(case['pairs']):
                spans={}
                for arm in ('serial','concurrent'):
                    starts=[];ends=[]
                    for entry in pair[arm].values():
                        identity=str(Path(entry['launch']).resolve())
                        require(identity not in attempts,'calibration attempts must be independent, not repeated raw references')
                        attempts.add(identity)
                        starts.append(json.loads(Path(entry['launch']).read_text())['started_ns'])
                        ends.append(json.loads(Path(entry['exit']).read_text())['finished_ns'])
                    spans[arm]=(min(starts),max(ends))
                first,second=('serial','concurrent') if index%2==0 else ('concurrent','serial')
                require(spans[first][1]<=spans[second][0],'calibration pair order differs from preregistration')
                interval=(spans[first][0],spans[second][1])
                require(not intervals or intervals[-1][1]<=interval[0],'independent calibration pairs overlapped or reused timestamps')
                intervals.append(interval)
                changes.append(evaluate_pair(names,jobs,case,pair))
            estimate=paired(changes,True,expected_blocks=10);decision=decide(estimate,policy())
            decisions.append(dict(jobs=names,anchor=anchor,entrant=entrant,estimate=estimate,**decision))
            passed &= decision['status']=='PASS'
        if passed:admitted.append(group)
    return sorted(closed_states(admitted,plan),key=lambda g:sorted(g)),decisions


def evaluate_pair(names,jobs,case,pair):
    anchor,entrant=case['anchor'],case['entrant'];roles=roles_for(names,case)
    require(set(pair['serial'])=={anchor} and set(pair['concurrent'])==set(names),'mixed control population differs')
    baseline,_=sample(pair['serial'][anchor],jobs[anchor],'anchor')
    measured={n:sample(pair['concurrent'][n],jobs[n],roles[n]) for n in names}
    if any(jobs[n].get('measurement_scope')=='complete-block' for n in names):
        from campaign_windows import verify as verify_windows
        for arm, entries in pair.items():
            refs=[entry.get('windows') for entry in entries.values()]
            require(refs and refs[0] and all(ref==refs[0] for ref in refs), 'missing or mixed block window evidence')
            verify_windows(refs[0], measured=[n for n in entries if jobs[n]['phase']=='measurement'],
                           background=[n for n in entries if jobs[n]['phase']!='measurement'])
        return (measured[anchor][0]/baseline-1)*100
    a,b=measured[anchor][1]
    for n,(_, (start,end)) in measured.items():
        if n==anchor:continue
        if n==entrant:
            require(a<start<end<b,'joining/leaving work did not occur inside the native measurement window')
        else:
            require(start<a<b<end,'resident work did not span the entire native measurement window')
    return (measured[anchor][0]/baseline-1)*100


def budget(plan):
    jobs={j['id']:j for j in plan['jobs']}
    rows=[]
    for cohort in plan.get('dynamic_cohorts',[]):
        count=len(list(scenarios(cohort['jobs'],jobs)))
        rows.append(dict(jobs=cohort['jobs'],transitions=count,paired_blocks=count*10,
                         command_invocations=count*10*(1+len(cohort['jobs']))))
    return dict(dynamic=rows,legacy_paired_blocks=10*len(plan.get('cohorts',[])),
                note='Fixed before execution; commands may be expensive. No automatic retries or paper sampling.')
