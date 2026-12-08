"""Generate an E01--E10 resource/dependency table from this host, without sampling."""
import argparse
from experiment_profile import public_profile
from datetime import datetime
import json
import os
from pathlib import Path
import time
from zoneinfo import ZoneInfo

from campaign_policy import available_memory, host_topology
from campaign_schedule import snapshot
from component_reuse import write
from campaign_resource_identity import POLICY, projection, validate as validate_proposal
from campaign_policy import digest, require, sha


def cpu_ticks():
    rows={}
    for line in Path('/proc/stat').read_text().splitlines():
        label,*fields=line.split()
        if label.startswith('cpu') and label[3:].isdigit():
            values=list(map(int,fields[:8]));rows[int(label[3:])]=(sum(values),values[3]+values[4])
    return rows


def allocation(host,busy, strategy="inner-first", scope="main"):
    physical={}
    for cpu,row in sorted(host.items()):
        physical.setdefault((row['cpu_package_id'],row['cpu_core_id']),[]).append(cpu)
    representatives=[min(cpus,key=lambda c:(busy.get(c,100),c)) for cpus in physical.values()]
    # E10's established layout uses the first SMT sibling, regardless of the
    # short diagnostic load sample used to propose the other jobs' lanes.
    e10=[min(cpus) for cpus in physical.values()]
    llcs={}
    for cpu in representatives:
        cache=max(host[cpu]['cache_domains'].values(),key=lambda r:int(r['level']))
        llcs.setdefault(cache['shared_cpu_list'],[]).append(cpu)
    sample=sorted(min(cpus,key=lambda c:(busy.get(c,100),c)) for _,cpus in sorted(llcs.items())[:8])
    if strategy == 'inner-first':
        # Without an admitted outer timed overlap, splitting eight LLCs into
        # two four-LLC pools leaves half the measurement capacity idle.
        # Leave measurement anchors free; window admission still owns LLC interference.
        ordered=sorted(representatives) if scope=='e04-only' else (sorted(c for c in representatives if c not in sample) or sorted(representatives))
        width=max(1,len(ordered)//2)
        return dict(measurement=sample,build_a=ordered[:width],
                    build_b=ordered[width:] or ordered[:width],functional=ordered[:8],
                    housekeeping=[],e10=sorted(e10))
    if strategy != 'mixed':raise ValueError('unknown allocation strategy')
    spare=[c for c in sorted(representatives) if c not in sample]
    reserve_count=min(4,max(0,len(spare)//6))
    housekeeping=sorted(spare,key=lambda c:(-busy.get(c,0),c))[:reserve_count]
    spare=[c for c in spare if c not in housekeeping]
    functional_count=min(4,max(0,len(spare)//5))
    functional=spare[-functional_count:] if functional_count else sample[:1]
    compiler=spare[:-functional_count] if functional_count else spare
    width=min(16,max(1,len(compiler)//2))
    first=compiler[:width] or sample[:1]
    second=compiler[width:2*width] or first
    return dict(measurement=sample,build_a=first,build_b=second,functional=functional,
                housekeeping=housekeeping,e10=sorted(e10))


def catalog(lanes,memory,strategy="inner-first",scope="main"):
    """Resource nodes, not fabricated executable commands or accepted evidence."""
    require(scope in ('main','e04-only'),'unknown experiment resource scope')
    rows=[];build_index=0;function_index=0;measurement_index=0
    per_build=min(64*1024**3,max(1024**3,int(memory*.3)))
    per_run=min(16*1024**3,max(1024**3,int(memory*.1)))
    def add(name,experiment,phase,dependencies=(),description='',lane=None,compiles=False):
        nonlocal build_index,function_index,measurement_index
        if lane is None:
            if phase=='build':
                lane='build_a' if build_index%2==0 else 'build_b';build_index+=1
            elif phase=='measurement':lane='measurement'
            else:lane='functional'
        cpus=lanes[lane]
        if strategy=='mixed' and lane=='measurement' and name!='e03-measure':
            width=max(1,len(cpus)//2)
            pools=[cpus[:width],cpus[width:]] if len(cpus)>1 else [cpus]
            cpus=pools[measurement_index%len(pools)];measurement_index+=1
        # Reserve the native width, not the largest generic pool. Rotate small
        # non-timing jobs across both compiler pools so independent work can fit.
        if phase=='postprocess':
            pool=list(dict.fromkeys(lanes['build_a']+lanes['build_b']))
            cpus=[pool[function_index%len(pool)]];function_index+=1
        elif phase=='functional' and not compiles:
            pool=lanes['build_a'] if function_index%2==0 else lanes['build_b']
            cpus=pool[:4 if experiment in ('E02','E04') else 8];function_index+=1
        if name in ('e06-diagnostics','e06-measure'):
            cpus=cpus[:1]
        rows.append(dict(id=name,experiment=experiment,phase=phase,cpus=cpus,depends_on=list(dependencies),
            build_jobs=min(4,len(cpus)) if phase=='build' or compiles else 1,
            memory_bytes=min(per_build,max(1,len(cpus)//min(4,len(cpus)))*8*1024**3) if phase=='build' or compiles else min(per_run,4*1024**3) if phase=='postprocess' else min(8,len(cpus))*4*1024**3,
            io_slots=min(8,max(1,len(cpus)//4)) if phase=='build' or compiles else min(8,len(cpus)) if phase=='measurement' else 1,
            intra=dict(workers=min(8,max(1,len(cpus)//min(4,len(cpus)) if phase=='build' or compiles else len(cpus))),
                       measurement_workers=1 if experiment=='E10' or name=='e06-diagnostics' else min(8,len(cpus)),
                       timing_policy='require-qualified' if phase=='measurement' and experiment!='E10' and name not in ('e06-diagnostics','e06-measure') else 'serial'),description=description,
            admission='The specific run-id, applicable original, and native entry need to be associated. For mixed combinations involving timing, calibration is also required'))
        rows[-1]['measurement_scope']='complete-block' if phase=='measurement' and (experiment in ('E03','E07','E08','E09') or name=='e06-measure') else 'job'
    for experiment in ('E01','E02','E05'):
        prefix=experiment.lower();add(prefix+'-build',experiment,'build',description='Verify reuse; only build missing components')
        add(prefix+'-functional',experiment,'functional',[prefix+'-build'],'Complete limited function directory, no performance sampling',
            lane='build_b' if experiment=='E05' else None,compiles=experiment=='E05')
        add(prefix+'-verify',experiment,'postprocess',[prefix+'-functional'],'Independent verification, reporting, and archiving')
    add('e03-build','E03','build',description='Preparation and applicability verification of guest/kernel/driver components')
    add('e03-measure','E03','measurement',['e03-build'],'The pilot and formal windows will remain as per the original agreement',lane='measurement')
    add('e03-verify','E03','postprocess',['e03-measure'],'Recomputing and archiving raw data')
    add('e06-build','E06','build',description='Diagnose/produce artifacts and prepare fixed inputs')
    add('e06-diagnostics','E06','measurement',['e06-build'],'Native limited diagnostics, with retained metering requirements')
    add('e06-measure','E06','measurement',['e06-diagnostics'],'Seven independently produced paired blocks')
    add('e06-verify','E06','postprocess',['e06-measure'],'Decomposition, verification, reporting, and archiving')
    for number in range(1,8):
        prefix=f'e07-g{number}';add(prefix+'-build','E07','build',description=f'G {number} Independent variants, artifacts, and preparation for admission')
        add(prefix+'-measure','E07','measurement',[prefix+'-build'],f'G {number} Native calibration and formal matrix')
        add(prefix+'-verify','E07','postprocess',[prefix+'-measure'],f'G {number} Independent verification and delivery')
    add('e08-main','E08','functional',description='A–F; F retains the obligation of conducting independent reconstructions',lane='build_a',compiles=True)
    add('e08-representatives','E08','functional',description=
        'This group generates a sequence representing the cleanup and object transfer; it is used for building identity reuse artifacts',lane='build_b',compiles=True)
    add('e08-verify','E08','postprocess',['e08-main','e08-representatives'],'Complete consistency verification and delivery')
    add('e08-crossover-build','E08','build',description='The dual backend artifacts studied in the optional cross-matching mechanism; first check for reuse')
    add('e08-crossover-measure','E08','measurement',['e08-crossover-build'],
        'When using this mechanism in the conclusion of the paper, it is recommended to choose a complete dual-backend paired structure, without integrating it into limited-function nodes')
    add('e08-crossover-verify','E08','postprocess',['e08-crossover-measure'],'Independent calculations for the research of optional mechanisms')
    add('e09-app-build','E09','build',description='28 functional loads and shared production artifacts')
    add('e09-functional','E09','functional',['e09-app-build'],'28 business function categories')
    add('e09-services','E09','measurement',['e09-functional'],'27 services with timing')
    add('e09-pgo-prepare','E09','build',['e09-app-build'],'First, verify and freeze the training packages. Only train, merge, and build them if no hits occur')
    add('e09-holdout','E09','measurement',['e09-pgo-prepare'],'Leave a paired block between native A/A and PGO')
    add('e09-verify','E09','postprocess',['e09-services','e09-holdout'],'Only two main studies, including independent recalculations and delivery')
    # E04 is executed by a separate operator/model in a separate campaign.
    # Keep its resource scope explicit; do not change the main campaign's pools.
    def e04(name,phase,dependencies=(),description='',lane='functional',compiles=False):
        add(name,'E04',phase,dependencies,description,lane=lane,compiles=compiles)
        row=rows[-1]
        if phase!='build' and not compiles:row['cpus']=row['cpus'][:4]
        row['build_jobs']=min(4,len(row['cpus'])) if phase=='build' or compiles else 1
        if len(row['cpus'])<=4:row['memory_bytes']=min(row['memory_bytes'],16*1024**3)
        row['io_slots']=min(4,len(row['cpus']))
        row['intra']=dict(workers=min(4,len(row['cpus'])),measurement_workers=1,timing_policy='serial')
    e04('e04-reuse','postprocess',description='The complete batch has undergone native retesting, E04 input suitability checks, and original reference checks. No re-sampling is required')
    e04('e04-prepare','build',description='Safe artifacts, directed testing, PATH, and frozen inputs; verify reuse first',lane='build_a')
    e04('e04-strict','functional',['e04-prepare'],
        'Verify and bind the applicable full T1–T10; only proceed with the process if there are any missing items. The process will not be rerun due to changes in the submission number',lane='build_b',compiles=True)
    e04('e04-run','functional',['e04-prepare','e04-strict'],
        'Native composite run: H0, FAMILY, normal/science, four-way three-arm control; still includes supplementary constructs',lane='build_a',compiles=True)
    e04('e04-verify','postprocess',['e04-run'],
        'Collect/verify all 399 targets, supplementary groups, strict regression, and sealing records independently')
    if scope=='e04-only':return [r for r in rows if r['experiment']=='E04']
    rows=[r for r in rows if r['experiment']!='E04']
    terminal=[r['id'] for r in rows if not any(r['id'] in other['depends_on'] for other in rows)]
    add('e10-exclusive','E10','measurement',terminal,'Native preparation, host isolation, host-specific matrix (10 blocks × 2000 transactions per cell) and acceptance',lane='e10',compiles=True)
    return rows


def recommend(out,*,reuse=None,strategy="inner-first",scope="main"):
    out=Path(out).resolve()
    if out.exists():raise ValueError('preserve the previous recommendation; select a new directory')
    host=host_topology(sorted(os.sched_getaffinity(0)))
    before=cpu_ticks();time.sleep(.25);after=cpu_ticks()
    busy={cpu:round(100*(1-(after[cpu][1]-before[cpu][1])/(after[cpu][0]-before[cpu][0])),2)
          for cpu in host if after[cpu][0]>before[cpu][0]}
    lanes=allocation(host,busy,strategy,scope);memory=available_memory()
    resources=dict(memory_bytes=int(memory*.7),io_slots=8)
    allocation_memory=memory;allocation_busy=busy
    previous=None
    if reuse:
        previous=json.loads(Path(reuse).read_text())
        validate_proposal(previous,host,strategy=strategy,path=reuse,scope=scope)
        require(previous['resources']['memory_bytes']<=memory,'previous resource budget no longer fits current available RAM')
        lanes=previous['lanes'];resources=previous['resources']
        allocation_memory=previous['allocation_memory_bytes'];allocation_busy=previous['allocation_cpu_busy_percent']
    rows=catalog(lanes,allocation_memory,strategy,scope)
    out.mkdir(parents=True)
    observation=snapshot()
    value=dict(schema='txplane.campaign-resource-proposal.v1',status='NOT_EXECUTED_NOT_QUALIFIED',
        observed_at=datetime.now(ZoneInfo('Asia/Shanghai')).isoformat(),host=observation,topology=host,
        sampled_cpu_busy_percent=busy,lanes=lanes,resources=resources,jobs=rows,
        scope='E04 standalone; no E01-E03/E05-E10 jobs' if scope=='e04-only' else 'E01-E09 excluding E04; E10 unchanged and exclusive',
        resource_scope=scope,strategy=strategy,
        policy_revision=POLICY,allocation_memory_bytes=allocation_memory,
        allocation_cpu_busy_percent=allocation_busy,catalog_sha256=digest(projection(rows)),
        execution_authority=False,canonical_entry='branch_campaign.py',
        caveat='The host snapshot records CPU and available RAM. Per-job memory and I/O are initial reservations. '
               'Bind actual commands, immutable inputs, component reuse decisions and native calibration receipts before execution.')
    if reuse:value['reused_allocation']=dict(path=str(Path(reuse).resolve()),sha256=sha(reuse))
    validate_proposal(value,host,strategy=strategy,scope=scope)
    write(out/'resource-proposal.json',value)
    lines=['# Current host resources recommendations (not actual scheduling actions))','',
           'Generation time (Beijing time)):'+value['observed_at'],
           'Policy: `'+strategy+'`; Rule version:`'+POLICY+'`; The unique data source of this form:` resource-proposal.json `, SHA-256: `'+sha(out/'resource-proposal.json')+'`.',
           'Execution scope: `'+scope+'`;E04 independent batches cannot be used in conjunction with other experimental main batches.',
           f"This observation: {len(lanes['e10'])} One physical core; available memory {memory/1024**3:.2f} GiB; CPU usage observation window every 0.25 seconds.",'',
           '**This is a resource reservation table generated by real hosts. The admission has not been executed, and the concurrency sampling qualification has not been granted yet.** '
           'Memory/I/O is an initial reservation and cannot be considered as a measured peak value. The ETA is not calculated by dividing the historical time spent by the number of cores.', '',
           'Before execution, bind the CPU and dependencies in the table to the actual original commands `branch_campaign.py --inspect-plan --resource-proposal resource-proposal.json` Generate an executable freezing plan;'
           'Only those that have been frozen `schedule-plan.json` Used for execution. Internal native controls are preferred; only necessary inter-group controls are registered when a mixed strategy is chosen.','',
           '| subtask | stage | CPU | Number of jobs per compiler / Maximum internal concurrency | Memory Reservation in GiB | Prerequisite dependencies | Scope of work |',
           '| --- | --- | --- | ---: | ---: | --- | --- |']
    for row in rows:
        lines.append(f"| {row['id']} | {row['phase']} | {','.join(map(str,row['cpus']))} | {row['build_jobs']} / {row['intra']['measurement_workers' if row['phase']=='measurement' else 'workers']} | "
                     f"{row['memory_bytes']/1024**3:.1f} | {', '.join(row['depends_on']) or 'No inter-group dependencies; native admission still required'} | {row['description']} |")
    lines+=['','Compilation tasks queuing together in the same compilation slot; the actual mutual exclusion of the same key cache lock and shared target continues to apply.'
            'E03 uses different measurement cores for LLC; the compilation slot avoids measuring the CPU, but it may still share LLC resources; E07 waits for background tasks to be completed before timing the complete block window. Background scheduling continues outside the block, and the hybrid combination still requires native compatibility.',
            'It will start immediately when the dependencies are met, the specified CPU is idle, the memory/I/O is sufficient, and the combination is calibrated. No requirement is placed on the completion of the previous E-number group.',
            ('E04 Independent Directory: Only recheck for e04-reuse; add new tasks: prepare → strict → run → verify. The ”run” step still includes supplementary builds;'
             'The construction pool can accommodate up to 4 workers × 4 jobs. For native normal/science applications, up to 4 single-core workers are available. The order of the three parallel processes remains unchanged.'
             if scope=='e04-only' else
             'E10 only waits for the main batch node actually selected in this round; E04 is executed by an independent e04-only plan and does not join this table or wait for new scientific results.'),'']
    (out/'resource-recommendations.md').write_text('\n'.join(lines))
    write(out/'resource-bundle.json',dict(schema='txplane.resource-bundle.v1',execution_authority=False,
        json_sha256=sha(out/'resource-proposal.json'),table_sha256=sha(out/'resource-recommendations.md')))
    print(out/'resource-recommendations.md')
    return value


def bind(plan,proposal_path,host):
    """Apply an observed table to real commands, preserving extra native dependencies."""
    import copy
    from campaign_policy import digest, require, sha
    proposal=json.loads(Path(proposal_path).read_text())
    validate_proposal(proposal,host,path=proposal_path)
    require(public_profile(plan['profile']) == 'full','resource proposals bind formal command plans')
    result=copy.deepcopy(plan);rows={j['id']:j for j in proposal['jobs']}
    names={j['id'] for j in result['jobs']}
    require(names<=set(rows),'command plan has jobs absent from the resource table')
    for job in result['jobs']:
        row=rows[job['id']]
        for key in ('experiment','phase','cpus','build_jobs','memory_bytes','io_slots','measurement_scope'):
            require(key not in job or job[key]==row[key],'command plan conflicts with resource table: '+job['id']+'/'+key)
            job[key]=copy.deepcopy(row[key])
        supplied=job.get('intra',{})
        require(all(k in ('qualifications','controls','timing_policy') or row['intra'].get(k)==v
                    for k,v in supplied.items()),'command plan conflicts with inner resource budget: '+job['id'])
        job['intra']=copy.deepcopy(row['intra'])|copy.deepcopy(supplied)
        dependencies=set(job.get('depends_on',[]))
        if row['experiment']=='E10':
            # Drain the selected host, including failed jobs. Only explicit
            # data inputs require the earlier job to have succeeded.
            job['wait_for']=sorted(names-{job['id']}-dependencies)
        else:
            dependencies.update(row['depends_on'])
        require(dependencies<=names,'bind prerequisites too (reuse verification is a real task): '+job['id'])
        job['depends_on']=sorted(dependencies)
    require('resources' not in result or result['resources']==proposal['resources'],
            'command plan conflicts with observed total resource budget')
    result['resources']=proposal['resources']
    result['resource_proposal']=dict(path=str(Path(proposal_path).resolve()),sha256=sha(proposal_path),
                                    observed_at=proposal['observed_at'])
    result['scheduling_policy']=dict(revision=POLICY,strategy='inner-first',scope=proposal['resource_scope'],catalog_sha256=proposal['catalog_sha256'])
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--reuse-proposal',type=Path,help='retain an applicable allocation while refreshing live observations')
    parser.add_argument('--strategy',choices=('inner-first','mixed'),default='inner-first')
    parser.add_argument('--scope',choices=('main','e04-only'),default='main',help='E04 always uses a separate campaign')
    args=parser.parse_args();recommend(args.output,reuse=args.reuse_proposal,strategy=args.strategy,scope=args.scope)
