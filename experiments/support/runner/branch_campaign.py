"""A frozen branch cohort with disjoint CPU lanes under one shared lease.

This schedules existing runners; it does not replace their sampling contracts,
oracles or verdicts. Failed jobs and dependent skips remain visible. Successful
process exit is execution completion, never a scientific acceptance by itself.
"""
import argparse
from experiment_profile import public_profile
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import traceback
import uuid

from build_storage import record_source, source_identity, source_layout
from e07_g4_resource_gate import process, require_released
from performance_host import exclusive, lease_environment, topology
from process_budget import terminate_group
from campaign_process import finish as finish_process
from campaign_integrity import watch

ROOT = Path(__file__).resolve().parents[3]


def require(value, message):
    if not value:
        raise ValueError(message)


def write(path, value):
    path = Path(path)
    temp = path.with_suffix(path.suffix + '.new')
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    temp.replace(path)


def validate(plan, allowed, physical):
    require(plan.get('schema') == 'txplane.branch-campaign.v1', 'unknown campaign schema')
    require(public_profile(plan.get('profile')) in ('branch-pilot','full'), 'unknown campaign profile')
    jobs = plan['jobs']
    names = [job['id'] for job in jobs]
    require(jobs and len(names) == len(set(names)), 'empty or duplicate job population')
    for job in jobs:
        from campaign_policy import retired
        retired(job['argv'])
        require(job['id'] and all(c.isascii() and (c.isalnum() or c in '._-') for c in job['id']),
                'invalid job id')
        require(job['argv'] and all(isinstance(v, str) and v for v in job['argv']), 'invalid argv')
        cpus = job['cpus']
        require(cpus and len(cpus) == len(set(cpus)) and set(cpus) <= set(allowed), 'invalid CPU allocation')
        require(type(job.get('measurement_cpu',cpus[0])) is int and job.get('measurement_cpu',cpus[0]) in cpus,
                'measurement CPU escaped allocation')
        require(len({physical[c] for c in cpus}) == len(cpus), 'SMT siblings are not independent physical cores')
        require(set(job['depends_on']).union(job.get('wait_for',[])) <= set(names) - {job['id']}, 'unknown or cyclic self-dependency')
        require(type(job['timeout_seconds']) in (int, float) and 0 < job['timeout_seconds'] <= 57600,
                'job requires a bounded execution deadline')
        require(not set(job.get('environment', {})) & {'TXPLANE_EXPERIMENT_LEASE', 'TXPLANE_ACTIVITY_LOCK'},
                'job cannot replace the coordinator lease')
        resources = job.get('exclusive_resources', [])
        require(isinstance(resources, list) and len(resources) == len(set(resources))
                and all(isinstance(r, str) and r for r in resources), 'invalid shared build resource')
    visited = set()
    while len(visited) < len(jobs):
        ready = {j['id'] for j in jobs if set(j['depends_on']).union(j.get('wait_for',[])) <= visited} - visited
        require(ready, 'cyclic job dependencies')
        visited |= ready
    if public_profile(plan['profile']) == 'full':
        from campaign_mixed import validate as validate_mixed
        validate_mixed(plan,physical)
    return jobs


def ready_jobs(jobs, records, active, physical, *, plan=None, groups=()):
    eligible=[j for j in jobs if j['id'] not in records and not any(a['id']==j['id'] for a in active)
              and all(d in records for d in j.get('wait_for',[]))
              and all(records.get(d,{}).get('state')=='EXECUTED'
                      and records[d].get('concurrency_valid',True) for d in j['depends_on'])]
    if plan and public_profile(plan['profile']) == 'full':
        from campaign_policy import select
        return select(eligible,active,plan,groups,physical)
    occupied = {physical[c] for j in active for c in j['cpus']}
    resources = {r for j in active for r in j.get('exclusive_resources', [])}
    selected = []
    for job in eligible:
        cores = {physical[c] for c in job['cpus']}
        claimed = set(job.get('exclusive_resources', []))
        if occupied & cores or resources & claimed:
            continue
        selected.append(job)
        occupied |= cores
        resources |= claimed
    return selected


def run(plan_path, out):
    plan_path, out = Path(plan_path).resolve(), Path(out).resolve()
    plan = json.loads(plan_path.read_text())
    require(plan.get('schema')=='txplane.branch-campaign.v1',
            'execute schedule-plan.json, not a resource proposal or capability inventory')
    require(out.is_relative_to((ROOT / 'experiments/results/validation').resolve()) and not out.exists(),
            'select a new local validation run-id; previous attempts are immutable')
    allowed = sorted(os.sched_getaffinity(0))
    from campaign_policy import resolve, qualified, host_topology
    host = host_topology(allowed)
    require(all(v['cpu_package_id'] is not None and v['cpu_core_id'] is not None for v in host.values()),
            'physical CPU topology must be known')
    physical = {c: (v['cpu_package_id'], v['cpu_core_id']) for c, v in host.items()}
    plan = resolve(plan,allowed,physical)
    from campaign_resource_identity import check_plan
    from campaign_views import verify as verify_views, write_views
    check_plan(plan,host)
    verify_views(plan_path)
    from campaign_intra import freeze, check_proofs
    if not plan.get('qualification') or any('intra_execution' in j for j in plan['jobs']):
        plan = freeze(plan,host)
    jobs = validate(plan, allowed, physical)
    check_proofs(plan)
    groups = qualified(plan,host) if public_profile(plan['profile']) == 'full' else []
    environment = dict(os.environ, **plan['environment'], PYTHONDONTWRITEBYTECODE='1')
    # These settings are scoped to the strict job, never the native drivers.
    for key in ('TXPLANE_STRICT_SOURCE', 'TXPLANE_STABLE_RESULTS', 'TXPLANE_EXPERIMENT_LEASE'):
        environment.pop(key, None)
        os.environ.pop(key, None)
    os.environ.update(environment)
    owner = json.loads(Path(plan['resource_owner']).read_text())
    observation = require_released(owner)
    os.environ['TXPLANE_ACTIVITY_LOCK'] = environment['TXPLANE_ACTIVITY_LOCK'] = owner['activity_lock']
    out.mkdir(parents=True)
    (out / 'jobs').mkdir()
    source = record_source(ROOT, out / 'source')
    require(not source['dirty'], 'freeze the complete branch source before starting its cohort')
    (out / 'preregistered.json').write_bytes(plan_path.read_bytes())
    write(out/'schedule-plan.json',plan)
    write_views(out,plan)
    from campaign_policy import sha
    schedule_authority=dict(path=str(out/'schedule-plan.json'),sha256=sha(out/'schedule-plan.json'))
    write(out / 'coordination.json', dict(resource_before=observation, topology=host,
        started_utc=datetime.now(timezone.utc).isoformat(),
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), coordinator=process(os.getpid()),
        cpu_rule='disjoint physical cores; shared LLC/memory and external host activity remain possible'))
    started = time.monotonic()
    records, running = {}, {}
    overlaps={j['id']:set() for j in jobs};invalid={};last_progress=time.monotonic()
    from campaign_mixed import environment as job_environment
    from campaign_schedule import update as update_schedule
    poll=plan.get('poll_seconds',.2);idle_limit=plan.get('resource_wait_seconds',300)
    require(type(poll) in (int,float) and .01<=poll<=5 and
            type(idle_limit) in (int,float) and 0<idle_limit<=57600,'invalid scheduler polling/wait budget')
    from experiment_timing import destination, emit
    # All children append to this resolved path, including jobs which change
    # cwd or launch an archived runner. Their parent IDs live in this log.
    os.environ['TXPLANE_TIMING_LOG'] = environment['TXPLANE_TIMING_LOG'] = str(destination())
    audit_prefix=out.name+':'+uuid.uuid4().hex[:12]
    audit_groups={j.get('experiment',j['id']):audit_prefix+':'+j.get('experiment',j['id']) for j in jobs}
    closed_groups=set()
    for name,identifier in audit_groups.items():
        emit(dict(id=identifier,experiment=identifier,event='START',stage='Experiment entry',task=name))
    for job in jobs:
        identifier=audit_groups[job.get('experiment',job['id'])]
        emit(dict(id=audit_prefix+':wait:'+job['id'],parent=identifier,experiment=identifier,
                  event='START',stage='Dependency and resource waiting',task=job['id']))

    def unchanged():
        require(source_identity(ROOT) == source['files'] and source_layout(ROOT,source['files']) == source['layout'],
                'frozen branch source changed; stop this cohort before launching more work')

    def state(status):
        write(out / 'state.json', dict(status=status, elapsed_seconds=time.monotonic()-started,
            source_commit=source['base_commit'], completed=records,
            running={n: dict(job=v['job'], pid=v['process'].pid,
                elapsed_seconds=time.monotonic()-v['started']) for n, v in running.items()},
            planned_jobs=len(jobs), formal_paper_acceptance=False))
        update_schedule(out,plan,host,records,[v['job'] for v in running.values()],groups,status,force=status!='RUNNING')

    def failed_peer(name):
        from campaign_windows import enabled, abort
        if enabled(jobs):abort(out/'measurement-windows', 'job failed: '+name)
        for peer in overlaps[name]:
            job=next(j for j in jobs if j['id']==peer)
            if job.get('phase')=='measurement':
                invalid.setdefault(peer,[]).append('overlapping task failed: '+name)
                if peer in records:records[peer]['concurrency_valid']=False
        changed=True
        while changed:
            changed=False
            for job in jobs:
                if job['id'] not in invalid and any(d in invalid for d in job['depends_on']):
                    invalid[job['id']]=['dependency used invalid concurrent evidence'];changed=True
                    if job['id'] in records:records[job['id']]['concurrency_valid']=False
        write(out/'concurrency-validity.json',dict(invalid=invalid,formal_paper_acceptance=False))

    def interrupted(signum, frame):
        raise KeyboardInterrupt('campaign interrupted by signal ' + str(signum))

    previous = {sig: signal.signal(sig, interrupted) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        state('PREPARED_NOT_EXECUTED')
        with exclusive() as lease, watch(ROOT,source,plan,plan_path) as guard:
            guard.add(out/'schedule-plan.json',None)
            guard.add(out,{'schedule-plan.json'})
            unchanged()
            if public_profile(plan['profile']) == 'full' and plan.get('qualification'):
                require(qualified(plan,host_topology(allowed))==groups,'concurrency qualification changed before execution')
            guard.check()
            while len(records) < len(jobs):
                guard.check()
                for name, child in list(running.items()):
                    proc = child['process']
                    expired = time.monotonic()-child['started'] > child['job']['timeout_seconds']
                    if proc.poll() is None and not expired:
                        continue
                    if proc.poll() is None:
                        terminate_group(proc)
                    remaining=finish_process(proc)
                    child['stack'].close()
                    record = dict(state='EXECUTED' if proc.returncode == 0 and not expired and not remaining else 'FAILED',
                        returncode=proc.returncode, outcome='timeout' if expired else 'remaining-workers' if remaining else 'finished',
                        remaining_group_workers=remaining,
                        elapsed_seconds=time.monotonic()-child['started'],
                        finished_utc=datetime.now(timezone.utc).isoformat(),
                        scientific_status='read each native oracle result; exit status alone is insufficient')
                    records[name] = record
                    record['concurrency_valid']=name not in invalid
                    if record['state']!='EXECUTED':failed_peer(name)
                    last_progress=time.monotonic()
                    audit=audit_groups[child['job'].get('experiment',name)]
                    emit(dict(id=audit_prefix+':job:'+name,parent=audit,experiment=audit,event='END',
                        stage=child['job'].get('phase','execute'),task=name,seconds=record['elapsed_seconds'],status=record['state']))
                    write(out / 'jobs' / name / 'exit.json', record)
                    del running[name]
                for job in jobs:
                    if job['id'] not in records and job['id'] not in running:
                        failed = [d for d in job['depends_on'] if d in records and
                                  (records[d]['state'] != 'EXECUTED' or not records[d].get('concurrency_valid',True))]
                        if failed:
                            records[job['id']] = dict(state='DEPENDENCY_FAILED', dependencies=failed)
                            audit=audit_groups[job.get('experiment',job['id'])]
                            emit(dict(id=audit_prefix+':wait:'+job['id'],parent=audit,experiment=audit,event='END',
                                stage='Dependency and resource waiting',task=job['id'],seconds=time.monotonic()-started,status='DEPENDENCY_FAILED'))
                        elif (job.get('phase')=='measurement' and job.get('experiment')!='E10'
                              and job.get('intra',{}).get('timing_policy')=='require-qualified'
                              and not job.get('intra',{}).get('qualifications')):
                            # Do not spend a long native preflight only to discover
                            # that this explicitly parallel job has no proof at all.
                            records[job['id']]=dict(state='NEEDS_NATIVE_QUALIFICATION',
                                process_started=False,reason='run the registered --qualify stage first')
                            audit=audit_groups[job.get('experiment',job['id'])]
                            emit(dict(id=audit_prefix+':wait:'+job['id'],parent=audit,experiment=audit,event='END',
                                stage='Dependency and resource waiting',task=job['id'],seconds=time.monotonic()-started,
                                status='NEEDS_NATIVE_QUALIFICATION'))
                ready = ready_jobs(jobs, records, [v['job'] for v in running.values()], physical,
                                   plan=plan,groups=groups)
                if ready:
                    guard.check()
                    # Hashing the entire tree/proof beside an active measurement
                    # creates I/O interference absent from its native A/A control.
                    # Existing sealed inputs are watched; full replay brackets the
                    # campaign and may also run while no measurement is active.
                    if not any(v['job'].get('phase')=='measurement' for v in running.values()):
                        unchanged()
                        if public_profile(plan['profile']) == 'full' and plan.get('qualification'):
                            require(qualified(plan,host_topology(allowed))==groups,
                                    'concurrency qualification changed before launch')
                    guard.check()
                for job in ready:
                    directory = out / 'jobs' / job['id']
                    directory.mkdir()
                    for folder in ('tmp', 'matplotlib'):
                        (directory / folder).mkdir()
                    env = dict(environment, **job.get('environment', {}),
                        TXPLANE_PERF_CPU=str(job.get('measurement_cpu', job['cpus'][0])),
                        TMPDIR=str(directory/'tmp'), MPLCONFIGDIR=str(directory/'matplotlib'))
                    if public_profile(plan['profile']) == 'full':
                        env=job_environment(env,job,directory)
                    env['TXPLANE_SCHEDULE_AUTHORITY']=json.dumps(dict(schedule_authority,job_id=job['id']))
                    audit=audit_groups[job.get('experiment',job['id'])]
                    job_audit=audit_prefix+':job:'+job['id']
                    emit(dict(id=audit_prefix+':wait:'+job['id'],parent=audit,experiment=audit,event='END',
                        stage='Dependency and resource waiting',task=job['id'],seconds=time.monotonic()-started,status='READY'))
                    emit(dict(id=job_audit,parent=audit,experiment=audit,event='START',
                        stage=job.get('phase','execute'),task=job['id']))
                    env['TXPLANE_TIMING_CONTEXT']=json.dumps(dict(id=job_audit,experiment=audit))
                    env['TXPLANE_TIMING_LOG']=environment['TXPLANE_TIMING_LOG']
                    require(int(env['TXPLANE_PERF_CPU']) in job['cpus'], 'measurement CPU escaped allocation')
                    env.update(lease_environment(lease, job['cpus'], out.name))
                    native=[v.replace('{output}',str(directory)).replace('{campaign}',out.name) for v in job['argv']]
                    from campaign_windows import enabled, setup
                    if enabled(jobs):
                        env,native=setup(env,job,out/'measurement-windows',native)
                    argv = ['taskset', '-c', ','.join(map(str, job['cpus'])), *native]
                    stack = ExitStack()
                    try:
                        stdout = stack.enter_context((directory / 'stdout.log').open('xb'))
                        stderr = stack.enter_context((directory / 'stderr.log').open('xb'))
                        write(directory / 'launch.json', dict(job=job, argv=argv,
                            environment={k:v for k,v in env.items() if k.startswith(('TXPLANE_', 'CARGO_'))
                                         or k in ('TMPDIR','MPLCONFIGDIR')},
                            started_utc=datetime.now(timezone.utc).isoformat(),
                            concurrent_with=sorted(running),qualification=plan.get('qualification'),
                            wait_from_campaign_start_seconds=time.monotonic()-started))
                        proc = subprocess.Popen(argv, cwd=ROOT, env=env, stdout=stdout, stderr=stderr,
                            start_new_session=True, pass_fds=tuple(lease))
                        child = dict(process=proc, stack=stack, job=job, started=time.monotonic())
                        running[job['id']] = child
                        for name in running:
                            if name!=job['id']:
                                overlaps[name].add(job['id']);overlaps[job['id']].add(name)
                        last_progress=time.monotonic()
                        write(directory / 'process.json', process(proc.pid))
                    except BaseException:
                        stack.close()
                        raise
                state('RUNNING')
                for name,identifier in audit_groups.items():
                    members=[j['id'] for j in jobs if j.get('experiment',j['id'])==name]
                    if name not in closed_groups and all(n in records for n in members):
                        emit(dict(id=identifier,experiment=identifier,event='END',stage='Experiment entry',task=name,
                            seconds=time.monotonic()-started,status='EXECUTED' if all(records[n]['state']=='EXECUTED'
                                and records[n].get('concurrency_valid',True) for n in members) else 'FAILED'))
                        closed_groups.add(name)
                if len(records) < len(jobs):
                    require(running or time.monotonic()-last_progress<idle_limit,
                            'resource wait budget exhausted; retain the schedule and pending jobs')
                    time.sleep(5 if any(v['job'].get('experiment')=='E10' for v in running.values()) else poll)
            unchanged()
            check_proofs(plan)
            check_plan(plan,host)
            verify_views(out/'schedule-plan.json',required=True)
            if public_profile(plan['profile']) == 'full' and plan.get('qualification'):
                require(qualified(plan,host_topology(allowed))==groups,'concurrency qualification changed during execution')
            guard.check()
        from campaign_windows import enabled, evidence, verify as verify_windows
        if enabled(jobs) and all(r['state']=='EXECUTED' for r in records.values()):
            receipt=evidence(out/'measurement-windows')
            costs=verify_windows(receipt, measured=[j['id'] for j in jobs if j.get('measurement_scope')=='complete-block'],
                                 background=[j['id'] for j in jobs if j['phase']!='measurement'])
            write(out/'measurement-windows/summary.json',dict(evidence=receipt,**costs))
        write(out/'concurrency-validity.json',dict(invalid=invalid,overlaps={n:sorted(v) for n,v in overlaps.items()},
              formal_paper_acceptance=False))
        cost=plan_path.parent/'qualification-cost.json'
        qualification_cost=json.loads(cost.read_text()) if cost.is_file() else None
        write(out/'execution-cost.json',dict(schema='txplane.execution-cost.v1',
            execution_wall_seconds=time.monotonic()-started,
            qualification_cost=qualification_cost,
            qualification_cost_source=str(cost) if qualification_cost else None,
            note='Qualification is reported separately; a referenced historical cost is not charged as fresh work. Window wait totals overlap across workers and must not be added to wall time.'))
        state('EXECUTION_COMPLETED' if all(r['state'] == 'EXECUTED' and r.get('concurrency_valid',True) for r in records.values())
              else 'COMPLETED_WITH_FAILURES')
        return all(r['state']=='EXECUTED' and r.get('concurrency_valid',True) for r in records.values())
    except BaseException as error:
        # Reap only this coordinator's recorded child process trees.
        for name,child in running.items():
            if child['process'].poll() is None:
                terminate_group(child['process'])
            else:
                finish_process(child['process'])
            child['stack'].close()
            audit=audit_groups[child['job'].get('experiment',name)]
            emit(dict(id=audit_prefix+':job:'+name,parent=audit,experiment=audit,event='END',
                stage=child['job'].get('phase','execute'),task=name,seconds=time.monotonic()-child['started'],status='INTERRUPTED'))
        for name,identifier in audit_groups.items():
            if name not in closed_groups:
                emit(dict(id=identifier,experiment=identifier,event='END',stage='Experiment entry',task=name,
                    seconds=time.monotonic()-started,status='INTERRUPTED_OR_FAILED'))
        write(out / 'interruption.json', dict(error=repr(error), traceback=traceback.format_exc(),
            originals_preserved=True))
        state('INTERRUPTED_OR_FAILED')
        raise
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--qualify', action='store_true', help='collect the preregistered 10 paired concurrency controls')
    parser.add_argument('--inspect-plan', action='store_true',help='resolve resources and write the live-host schedule without launching work')
    parser.add_argument('--resource-proposal',type=Path,help='bind a generated resource table when inspecting a command plan')
    args = parser.parse_args()
    require(not (args.qualify and args.inspect_plan),'select inspection or calibration')
    require(not args.resource_proposal or args.inspect_plan,'bind resources with --inspect-plan before qualification or execution')
    if args.inspect_plan:
        from campaign_schedule import inspect_plan
        inspect_plan(args.plan,args.output,proposal_path=args.resource_proposal)
    elif args.qualify:
        from campaign_admission import run as calibrate
        calibrate(args.plan,args.output)
    else:
        raise SystemExit(0 if run(args.plan, args.output) else 2)
