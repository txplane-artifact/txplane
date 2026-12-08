"""Execute fixed-budget serial/concurrent A/A controls under the actual host lease."""
from experiment_profile import public_profile
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import time

from calibration_policy import policy
from campaign_policy import binding, build_jobs, host_topology, observe, qualified, require, resolve, sha
from component_reuse import write
from performance_host import exclusive, lease_environment
from process_budget import terminate_group
from campaign_process import finish as finish_process
from experiment_timing import timed
from campaign_integrity import watch
import campaign_mixed as mixed


@timed('Experiment entry')
def run(plan_path,out):
    from branch_campaign import ROOT, validate
    from build_storage import record_source, source_identity
    from e07_g4_resource_gate import require_released
    plan=json.loads(Path(plan_path).read_text());out=Path(out).resolve()
    require(public_profile(plan['profile']) == 'full' and (plan.get('cohorts') or plan.get('dynamic_cohorts')),
            'paper calibration needs preregistered cohorts')
    require(not out.exists() and out.is_relative_to((ROOT/'experiments/results/validation').resolve()),
            'calibration requires a fresh local validation directory')
    allowed=sorted(os.sched_getaffinity(0));host=host_topology(allowed)
    physical={c:(h['cpu_package_id'],h['cpu_core_id']) for c,h in host.items()}
    plan=resolve(plan,allowed,physical);jobs={j['id']:j for j in validate(plan,allowed,physical)}
    mixed.validate(plan,physical)
    if plan.get('qualification'):
        # Recompute from original raw evidence. A valid NOT_EQUIVALENT decision
        # is reusable too; never silently resample the same conditions to pass.
        groups=qualified(plan,host)
        passed=(len(groups.simultaneous)==len(plan.get('cohorts',[])) and
                len(groups.dynamic)==len(plan.get('dynamic_cohorts',[])))
        out.mkdir(parents=True)
        write(out/'admitted-plan.json',plan)
        write(out/'reuse.json',dict(original=plan['qualification'],sha256=sha(plan['qualification']),
            validation='native raw/proof/input/host replay',executed_controls=0))
        write(out/'calibration-budget.json',dict(planned=mixed.budget(plan),executed_controls=0,reused=True))
        write(out/'completion.json',dict(status='PASS' if passed else 'NOT_EQUIVALENT',
            admitted=groups.record(),formal_sampling=False,reused=True))
        return out/'admitted-plan.json'
    identity_function=mixed.binding if plan.get('dynamic_cohorts') else binding
    identity=identity_function(plan,host)
    require(all(len(group)>=2 and len(group)==len(set(group)) and set(group)<=set(jobs)
                for group in plan.get('cohorts',[])), 'invalid calibration cohort')
    for group in plan.get('cohorts',[]):
        selected=[jobs[n] for n in group]
        require(all(j['experiment']!='E10' and j['phase']=='measurement' and j.get('measurement_scope','job')=='job' and j.get('calibration')
                    for j in selected), 'only registered non-E10 sampling commands may qualify')
        cpus=[physical[c] for j in selected for c in j['cpus']]
        resources=[r for j in selected for r in j.get('exclusive_resources',[])]
        require(len(cpus)==len(set(cpus)) and len(resources)==len(set(resources)), 'cohort shares physical cores or mutable outputs')
        require(sum(j['memory_bytes'] for j in selected)<=plan['resources']['memory_bytes']
                and sum(j['io_slots'] for j in selected)<=plan['resources']['io_slots'], 'cohort exceeds resource budget')
    owner=json.loads(Path(plan['resource_owner']).read_text())
    observation=require_released(owner)
    os.environ['TXPLANE_ACTIVITY_LOCK']=owner['activity_lock']
    out.mkdir(parents=True);source=record_source(ROOT,out/'source')
    require(not source['dirty'],'freeze the branch source before collecting concurrency controls')
    write(out/'plan.json',plan)
    write(out/'coordination.json',dict(resource_before=observation,topology=host))
    record=dict(schema='txplane.campaign-calibration.v2' if plan.get('dynamic_cohorts') else 'txplane.campaign-calibration.v1',
                binding=identity,policy=policy(),cohorts=[],dynamic_cohorts=[])
    write(out/'calibration-budget.json',mixed.budget(plan))
    environment=os.environ | plan.get('environment',{})
    environment['TXPLANE_ACTIVITY_LOCK']=owner['activity_lock']
    # Existing leases are verified by exclusive; descriptors go to every child.
    with exclusive() as lease, watch(ROOT,source,plan,plan_path) as guard:
        @timed('Concurrent eligibility control')
        def execute(names,base,*,scenario=None,delay=0):
            children={};results={};overlap=None
            waves=mixed.launch_groups(names,scenario) if scenario else [names]
            roles=mixed.roles_for(names,scenario) if scenario else {n:'anchor' for n in names}
            next_launch=time.monotonic()
            with ExitStack() as stack:
                try:
                    while children or waves:
                        guard.check()
                        if waves and time.monotonic()>=next_launch:
                            for name in waves.pop(0):
                                job=jobs[name];role=roles[name];spec=mixed.spec_for(job,role)
                                folder=base/name;folder.mkdir(parents=True)
                                argv=[str(v).replace('{output}',str(folder)) for v in spec['argv']]
                                env=mixed.environment(environment,job,folder,role=role)
                                env['TXPLANE_TIMING_CONTEXT']=os.environ['TXPLANE_TIMING_CONTEXT']
                                env.update(lease_environment(lease,job['cpus'],out.name))
                                launch=dict(argv=argv,cpus=job['cpus'],started_ns=time.time_ns(),role=role,
                                    build_jobs=build_jobs(job),
                                    artifact_policy=env.get('TXPLANE_ARTIFACT_POLICY'),
                                    cargo_target=env.get('CARGO_TARGET_DIR'),compiler_cache=env.get('TXPLANE_CACHE_ROOT'))
                                write(folder/'launch.json',launch)
                                stdout=stack.enter_context((folder/'stdout.log').open('xb'))
                                stderr=stack.enter_context((folder/'stderr.log').open('xb'))
                                from campaign_windows import enabled, setup
                                if enabled(jobs[n] for n in names):
                                    env,argv=setup(env,job,base/'measurement-windows',argv)
                                proc=subprocess.Popen(['taskset','-c',','.join(map(str,job['cpus'])),*argv],
                                    cwd=ROOT,env=env,stdout=stdout,stderr=stderr,start_new_session=True,pass_fds=tuple(lease))
                                children[name]=dict(process=proc,started=time.monotonic(),folder=folder,launch=launch)
                            next_launch=time.monotonic()+delay
                            if not scenario and len(names)>1:
                                overlap=time.time_ns()
                                require(all(child['process'].poll() is None for child in children.values()),
                                        'calibration controls did not stay alive together; retain this attempt')
                        for name,child in list(children.items()):
                            proc=child['process'];job=jobs[name];spec=mixed.spec_for(job,roles[name]);folder=child['folder']
                            if proc.poll() is None:
                                require(time.monotonic()-child['started']<job['timeout_seconds'],
                                        'calibration timed out; retain this attempt')
                                continue
                            remaining=finish_process(proc)
                            write(folder/'exit.json',dict(code=proc.returncode,finished_ns=time.time_ns(),remaining_group_workers=remaining,
                                seconds=time.monotonic()-child['started'],pid=proc.pid,observed_overlap_ns=overlap))
                            require(proc.returncode==0 and not remaining,'calibration command failed or left workers; retain this attempt')
                            path=(folder/spec['summary']).resolve()
                            require(path.is_relative_to(folder),'calibration summary escaped its attempt')
                            mixed.observe_work(path,spec,job)
                            results[name]=dict(path=str(path),sha256=sha(path),
                                launch=str(folder/'launch.json'),launch_sha256=sha(folder/'launch.json'),
                                exit=str(folder/'exit.json'),exit_sha256=sha(folder/'exit.json'),
                                stdout=str(folder/'stdout.log'),stdout_sha256=sha(folder/'stdout.log'),
                                stderr=str(folder/'stderr.log'),stderr_sha256=sha(folder/'stderr.log'))
                            del children[name]
                        if children or waves: time.sleep(.01)
                finally:
                    for child in children.values():
                        if child['process'].poll() is None: terminate_group(child['process'])
                        else:finish_process(child['process'])
            from campaign_windows import enabled, evidence
            if enabled(jobs[n] for n in names):
                receipt=evidence(base/'measurement-windows')
                for result in results.values():result['windows']=receipt
            return results
        def unchanged(*,full=False):
            guard.check()
            require(host_topology(allowed)==host,'calibration host changed')
            if full:
                require(identity_function(plan,host)==identity and source_identity(ROOT)==source['files'],
                        'calibration source/inputs changed')
            guard.check()

        unchanged(full=True)
        for index,group in enumerate(plan.get('cohorts',[])):
            cohort=dict(jobs=group,pairs=[]);record['cohorts'].append(cohort)
            for repeat in range(10):
                unchanged()
                pair={};base=out/f'cohort-{index:02}'/f'pair-{repeat:02}'
                # Alternate order prospectively; no effect-based retries or extensions.
                for arm in (('serial','concurrent') if repeat%2==0 else ('concurrent','serial')):
                    if arm=='serial':
                        pair[arm]={name:execute([name],base/arm)[name] for name in group}
                    else:
                        pair[arm]=execute(group,base/arm)
                cohort['pairs'].append(pair);write(out/'qualification.json',record)
        for index,spec in enumerate(plan.get('dynamic_cohorts',[])):
            names=spec['jobs'];cohort=dict(jobs=names,cases=[]);record['dynamic_cohorts'].append(cohort)
            for ordinal,scenario in enumerate(mixed.scenarios(names,jobs)):
                case=dict(scenario,pairs=[]);cohort['cases'].append(case)
                for repeat in range(10):
                    unchanged();pair={};base=out/f'mixed-{index:02}'/f'transition-{ordinal:02}'/f'pair-{repeat:02}'
                    for arm in (('serial','concurrent') if repeat%2==0 else ('concurrent','serial')):
                        pair[arm]=(execute([scenario['anchor']],base/arm) if arm=='serial' else
                            execute(names,base/arm,scenario=scenario,delay=spec['launch_delay_seconds']))
                    case['pairs'].append(pair);write(out/'qualification.json',record)
                    mixed.evaluate_pair(names,jobs,case,pair)
        unchanged(full=True)
    plan['qualification']=str(out/'qualification.json')
    groups=qualified(plan,host_topology(allowed))
    write(out/'admitted-plan.json',plan)
    passed=(len(groups.simultaneous)==len(plan.get('cohorts',[])) and len(groups.dynamic)==len(plan.get('dynamic_cohorts',[])))
    write(out/'completion.json',dict(status='PASS' if passed else 'NOT_EQUIVALENT',
        admitted=groups.record(),budget_pairs_per_transition=10,formal_sampling=False))
    return out/'admitted-plan.json'
