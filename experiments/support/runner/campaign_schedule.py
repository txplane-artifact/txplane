"""Resolved CPU/dependency plans and live host-based scheduling tables."""
from experiment_profile import public_profile
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
from zoneinfo import ZoneInfo

from campaign_policy import Admission, available_memory, build_jobs
from component_reuse import write


def snapshot():
    model=next((s.split(':',1)[1].strip() for s in Path('/proc/cpuinfo').read_text().splitlines()
                if s.startswith('model name')),None)
    return dict(observed_utc=datetime.now(timezone.utc).isoformat(),hostname=os.uname().nodename,cpu_model=model,
                boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),allowed_cpus=sorted(os.sched_getaffinity(0)),
                available_memory_bytes=available_memory(),load_average=list(os.getloadavg()))


def reasons(job,plan,records,active,ready):
    if job['id'] in records:
        row=records[job['id']]
        return row['state'] if row.get('concurrency_valid',True) else 'INVALID_CONCURRENCY'
    if any(j['id']==job['id'] for j in active):return 'RUNNING'
    if job['id'] in ready:return 'READY'
    missing=[d for d in job['depends_on'] if records.get(d,{}).get('state')!='EXECUTED'
             or not records[d].get('concurrency_valid',True)]
    if missing:return 'Waiting for dependencies:'+', '.join(missing)
    draining=[d for d in job.get('wait_for',[]) if d not in records]
    if draining:return 'Wait for resource release:'+', '.join(draining)
    if any(j.get('experiment')=='E10' for j in active) or job.get('experiment')=='E10':return 'Wait for the exclusive E10 barrier'
    if any(j.get('exclusive_preparation') for j in active) or job.get('exclusive_preparation'):
        return 'Wait for the exclusive barrier of the composite entrance machine'
    if active and (job.get('phase')=='measurement' or any(j.get('phase')=='measurement' for j in active)):
        return 'Waiting for admission qualifications or CPU/memory/I/O/shareable directories'
    return 'Waiting for CPU/memory/I/O/shared directory or earlier ready tasks'


def update(out,plan,host,records,active,admission,status,*,force=False):
    from branch_campaign import ready_jobs
    from campaign_intra import observations, status as inner_status
    out=Path(out);path=out/'schedule.md'
    manifest=json.loads((out/'view-manifest.json').read_text())
    signature=dict(status=status,completed=records,active=sorted(j['id'] for j in active))
    cache=out/'schedule-state.json'
    if not force and path.exists() and time.time()-path.stat().st_mtime<1:
        return
    physical={int(c):(v['cpu_package_id'],v['cpu_core_id']) for c,v in host.items()}
    ready={j['id'] for j in ready_jobs(plan['jobs'],records,active,physical,plan=plan,groups=admission)}
    observation=snapshot()
    rows=[]
    for job in plan['jobs']:
        rows.append(dict(id=job['id'],experiment=job.get('experiment',job['id']),phase=job.get('phase','execute'),
            cpus=job['cpus'],build_jobs=build_jobs(job),memory_bytes=job.get('memory_bytes'),
            io_slots=job.get('io_slots'),depends_on=job['depends_on'],wait_for=job.get('wait_for',[]),
            successors=[j['id'] for j in plan['jobs'] if job['id'] in j['depends_on']+j.get('wait_for',[])],
            state=reasons(job,plan,records,active,ready),argv=job['argv'],
            intra=job.get('intra',{}),measurement_scope=job.get('measurement_scope','job'),
            exclusive_preparation=job.get('exclusive_preparation',False),
            effective_intra=job.get('intra_execution'), inner_admission=inner_status(job),
            observed_intra=observations(out/'jobs'/job['id']),
            llc_groups=sorted({v['shared_cpu_list'] for c in job['cpus'] for v in host[c].get('cache_domains',{}).values() if int(v['level'])>=3})))
    value=dict(signature,authority=manifest['authority'],host=observation,jobs=rows,admission=admission.record() if isinstance(admission,Admission) else {},
               formal_paper_acceptance=False)
    write(cache,value)
    def cell(v):return str(v).replace('|','\\|').replace('\n','<br>')
    def names(v):return ','.join(map(str,v)) or '—'
    lines=['# Unified experiment execution schedule','',
        '**Only basis for execution: This directory `schedule-plan.json`. This table shows its operational status; resource recommendations and capability lists are not involved in the next allocation.**','',
        'Plan SHA-256: `'+manifest['authority']['sha256']+'`; [Homologous CPU binding diagram](cpu-bindings.html) / [SVG](cpu-bindings.svg).','',
        'Execution scope: `'+plan.get('scheduling_policy',{}).get('scope','explicit-command-plan')+'`;E04 Independent batches are not mixed with the main batch.','',
        'Update time (Beijing time)):'+datetime.fromisoformat(observation['observed_utc']).astimezone(ZoneInfo('Asia/Shanghai')).isoformat()+'; status:'+status+'.',
        f"Available physical cores: {len(set(physical.values()))}; Available memory: {observation['available_memory_bytes']/1024**3:.2f} GiB; "
        f"1/5/15 minutes of load: {observation['load_average']}.",'',
        'The CPU number and dependencies come from the freezing plan. During runtime, only the start time is determined, and the already calibrated tasks are not migrated temporarily. “READY” indicates that the scheduling is ready, not that the artifact has passed the acceptance test.', '',
        '| Experiment/Subtask | stage | CPU | Valid compilation process ×jobs / Functional process / LLC candidate | Inner qualification and actual operation | Memory GiB / I/O | Prerequisite dependencies | successor | Current status |',
        '| --- | --- | --- | --- | --- | --- | --- | --- | --- |']
    for row in rows:
        memory='—' if row['memory_bytes'] is None else f"{row['memory_bytes']/1024**3:.2f}"
        inner=row['effective_intra']
        capacity=(f"{len(inner['build_pools'])}×{inner['build_jobs']} / {len(inner['functional_pools'])} / "
                  f"{inner['measurement_topology']['workers']}" if inner else 'The old plan did not freeze the internal pool')
        actual='; '.join(f"{r['name']}: {r['state']} ({r['workers']} Process, CPU {r['cpus']})"
            +('; '+str(r['decision'].get('status'))+' '+r['decision'].get('reason','') if r.get('decision') else '')
            for r in row['observed_intra'])
        values=[row['experiment']+' / '+row['id'],row['phase'],names(row['cpus']),capacity,
                row['inner_admission']+' / '+row['measurement_scope']+(' / The composite entrance is exclusively for this route' if row['exclusive_preparation'] else '')+('; '+actual if actual else '; There is still no receipt for the internal operation'),
                memory+' / '+str(row['io_slots']),names(row['depends_on'])+(' / Emptying '+names(row['wait_for']) if row['wait_for'] else ''),names(row['successors']),row['state']]
        lines.append('| '+' | '.join(map(cell,values))+' |')
    lines+=['','The successor still needs to meet all its dependencies, available cores, resource budget, and concurrency requirements; it cannot queue in groups based on E numbers.',
            'When E10 is called upon based on the registration priority, tasks in progress will be emptied first. No other nodes will be inserted during the execution process.', '',
            'The resource reservation is based on the available memory at the time of startup. The calibration and execution times are noted separately.', '']
    temp=path.with_suffix('.md.new');temp.write_text('\n'.join(lines));temp.replace(path)
    # Event-driven history is small; do not append identical polling snapshots.
    event=out/'schedule-events.jsonl'
    event_signature=dict(signature,ready=sorted(ready))
    previous=getattr(update,'_previous',{}).get(str(out))
    if previous!=event_signature:
        with event.open('a') as stream:stream.write(json.dumps(dict(event_signature,host=observation),ensure_ascii=False)+'\n')
        if not hasattr(update,'_previous'):update._previous={}
        # Copy mutable record dictionaries before the next scheduler poll.
        update._previous[str(out)]=json.loads(json.dumps(event_signature))
    return value


def inspect_plan(plan_path,out,*,proposal_path=None):
    from branch_campaign import ROOT, validate
    from campaign_policy import resolve, host_topology, qualified
    from campaign_mixed import budget
    out=Path(out).resolve()
    if out.exists():raise ValueError('inspection output already exists; preserve the previous plan')
    raw=json.loads(Path(plan_path).read_text());host=host_topology(sorted(os.sched_getaffinity(0)))
    if raw.get('schema')!='txplane.branch-campaign.v1':
        raise ValueError('inspection needs a command plan; resource/capability tables contain no executable commands')
    if proposal_path:
        from campaign_recommend import bind
        raw=bind(raw,proposal_path,host)
    physical={c:(v['cpu_package_id'],v['cpu_core_id']) for c,v in host.items()}
    plan=resolve(raw,sorted(host),physical);validate(plan,sorted(host),physical)
    from campaign_resource_identity import check_plan
    check_plan(plan,host)
    from campaign_intra import freeze, check_proofs
    plan=freeze(plan,host)
    check_proofs(plan)
    admission=qualified(plan,host) if public_profile(plan.get('profile')) == 'full' else Admission()
    out.mkdir(parents=True)
    write(out/'schedule-plan.json',plan);write(out/'calibration-budget.json',budget(plan))
    from campaign_admission import budget as inner_budget
    write(out/'inner-control-budget.json',inner_budget(plan))
    write(out/'topology.json',host)
    from campaign_views import write_views
    write_views(out,plan)
    update(out,plan,host,{},[],admission,'PLANNED_NOT_EXECUTED',force=True)
    print(out/'schedule.md')
    return plan
