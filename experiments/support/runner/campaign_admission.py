"""One explicit qualification entry: inner controls first, then outer overlap.

Only preregistered native command specs are executed. No guessed commands,
automatic protocol expansion, or reuse of test-fixture performance evidence.
"""
import copy
import json
import os
from pathlib import Path
import sys

from campaign_policy import host_topology, require, resolve, sha
from campaign_intra import freeze, check_proofs
from component_reuse import write

QUALIFIER = Path(__file__).with_name('intra_qualification.py')

def reusable_control(inner, spec, window_scope="job"):
    """A proof for another native command does not cover all registered controls.

    This only avoids repeating the same control spec. check_proofs replays its
    sealed evidence; the sampler still checks actual input/host applicability.
    """
    matches=[]
    for ref in inner.get('qualifications',[]):
        root=Path(ref['path']).parent
        if json.loads((root/'spec.json').read_text())!=spec:continue
        if window_scope=='complete-block':
            from intra_qualification import reference_path
            schedules=json.loads(Path(ref['path']).read_text()).get('schedules',[])
            if not schedules:continue
            paths=[reference_path((row.get('runs') or row['pairs'][0])['serial'],root).parent/'plan.json' for row in schedules]
            if any(json.loads(p.read_text())['scope'].get('window_scope','job')!=window_scope for p in paths):continue
        matches.append(ref)
    return matches

def budget(plan):
    rows=[]
    for job in plan['jobs']:
        inner=job.get('intra',{})
        for ref in inner.get('controls',[]):
            require(sha(ref['path'])==ref['sha256'],'registered inner control spec changed')
            spec=json.loads(Path(ref['path']).read_text())
            method=spec.get('method','native-block-pairs')
            require(method in ('native-block-pairs','whole-run-pairs'),'unknown inner control method')
            count=2 if method=='native-block-pairs' else 20
            rows.append(dict(job=job['id'],spec=ref,method=method,native_collections=count,
                verification_commands=count,will_reuse=bool(reusable_control(inner,spec,job.get('measurement_scope','job')))))
    return dict(controls=rows,automatic_expansion=False,
                planned_native_collections=sum(r['native_collections'] for r in rows if not r['will_reuse']))


def _run(plan_path,out):
    from branch_campaign import ROOT,validate
    from campaign_calibration import run as outer
    original=json.loads(Path(plan_path).read_text())
    from campaign_resource_identity import check_plan
    from campaign_views import verify as verify_views, write_views
    host=host_topology(sorted(os.sched_getaffinity(0)))
    check_plan(original,host)
    verify_views(plan_path)
    missing=[j['id'] for j in original['jobs'] if j.get('phase')=='measurement' and j.get('experiment')!='E10'
             and j.get('intra',{}).get('timing_policy')=='require-qualified'
             and not j['intra'].get('controls') and not j['intra'].get('qualifications')]
    require(not missing,'register native intra.controls or applicable intra.qualifications for: '+', '.join(missing))
    if not any(j.get('intra',{}).get('controls') or j.get('intra',{}).get('qualifications') for j in original['jobs']):
        # Preserve the existing protocol, including its immutable old originals.
        result=outer(plan_path,out)
        plan=json.loads(result.read_text())
        write(Path(out)/'schedule-plan.json',plan)
        write_views(out,plan)
        from campaign_schedule import update
        from campaign_policy import qualified
        host=host_topology(sorted(os.sched_getaffinity(0)))
        update(out,plan,host,{},[],qualified(plan,host),'ADMISSION_REVIEWED_NOT_EXECUTED',force=True)
        return Path(out)/'schedule-plan.json'
    out=Path(out).resolve()
    require(not out.exists() and out.is_relative_to((ROOT/'experiments/results/validation').resolve()),
            'qualification needs a fresh local validation directory')
    host=host_topology(sorted(os.sched_getaffinity(0)))
    physical={c:(v['cpu_package_id'],v['cpu_core_id']) for c,v in host.items()}
    plan=freeze(resolve(original,sorted(host),physical),host)
    validate(plan,sorted(host),physical)
    planned=budget(plan)
    require(not plan.get('qualification') or planned['planned_native_collections']==0,
        'changing inner qualification invalidates an outer proof; register the changed plan explicitly')
    from build_storage import record_source
    from e07_g4_resource_gate import require_released
    from performance_host import exclusive,lease_environment
    from campaign_integrity import watch
    from campaign_mixed import environment
    from process_budget import run as command
    owner=json.loads(Path(plan['resource_owner']).read_text())
    released=require_released(owner)
    os.environ['TXPLANE_ACTIVITY_LOCK']=owner['activity_lock']
    out.mkdir(parents=True)
    source=record_source(ROOT,out/'source')
    require(not source['dirty'],'freeze branch source before collecting controls')
    write(out/'input-plan.json',plan)
    write(out/'inner-control-budget.json',planned)
    write(out/'coordination.json',dict(resource_before=released,topology=host))
    # Watching the original plan, specs and already-sealed proofs must not treat
    # the newly collected controls as an old input being changed.
    watched=copy.deepcopy(plan)
    executed=[]
    with exclusive() as lease,watch(ROOT,source,watched,plan_path) as guard:
        check_proofs(plan)
        for job in plan['jobs']:
            inner=job.get('intra',{})
            if inner.get('qualifications'):
                write(out/(job['id']+'-reuse.json'),dict(qualifications=inner['qualifications'],executed_controls=0))
            for ordinal,ref in enumerate(inner.get('controls',[])):
                require(job['experiment']!='E10','E10 has no generic inner control')
                guard.check()
                spec=json.loads(Path(ref['path']).read_text())
                if reusable_control(inner,spec,job.get('measurement_scope','job')):
                    continue
                folder=out/job['id']/f'control-{ordinal:02}'
                folder.mkdir(parents=True)
                env=environment(os.environ|plan.get('environment',{}),job,folder)
                env.update(lease_environment(lease,job['cpus'],out.name))
                target=folder/'native-controls'
                argv=['taskset','-c',','.join(map(str,job['cpus'])),sys.executable,'-B',
                      str(QUALIFIER),
                      '--plan',ref['path'],'--output',str(target)]
                count=2 if spec.get('method','native-block-pairs')=='native-block-pairs' else 20
                timeout=spec.get('timeout_seconds',86400)
                require(type(timeout) in (int,float) and 0<timeout<=86400,'invalid native control timeout')
                with (folder/'stdout.log').open('x') as stdout,(folder/'stderr.log').open('x') as stderr:
                    previous=os.sched_getaffinity(0)
                    try:
                        # process_budget validates the inherited lease in the
                        # launching process as well as in the child.
                        os.sched_setaffinity(0,job['cpus'])
                        code,seconds,outcome=command(argv,cwd=ROOT,env=env,stdout=stdout,stderr=stderr,
                            timeout=count*timeout*2+30)
                    finally:
                        os.sched_setaffinity(0,previous)
                write(folder/'launch-result.json',dict(argv=argv,cpus=job['cpus'],code=code,
                    outcome=outcome,seconds=seconds,intra_execution=job['intra_execution']))
                require(code==0 and outcome=='finished','inner control failed; retained without retry: '+job['id'])
                proof=target/'qualification.json'
                inner.setdefault('qualifications',[]).append(dict(path=str(proof),sha256=sha(proof)))
                executed.append(dict(job=job['id'],proof=str(proof),native_collections=count))
                guard.check()
        check_proofs(plan)
        guard.check()
    write(out/'inner-qualified-plan.json',plan)
    if plan.get('cohorts') or plan.get('dynamic_cohorts'):
        path=outer(out/'inner-qualified-plan.json',out/'outer-controls')
        plan=json.loads(path.read_text())
    write(out/'schedule-plan.json',plan)
    write_views(out,plan)
    write(out/'qualification-stages.json',dict(executed=executed,
        outer_registered=bool(plan.get('cohorts') or plan.get('dynamic_cohorts')),
        native_applicability='matched again against the actual units/artifacts at sampling',formal_sampling=False))
    # The same canonical plan supplies the human view, including actual effective
    # inner pools; this is not another allocation or another source of commands.
    from campaign_schedule import update
    from campaign_policy import qualified
    update(out,plan,host,{},[],qualified(plan,host),'ADMISSION_REVIEWED_NOT_EXECUTED',force=True)
    return out/'schedule-plan.json'


def run(plan_path,out):
    """Count fresh qualification wall time once, including verification/control overhead."""
    import time
    started=time.monotonic()
    result=_run(plan_path,out)
    original=json.loads(Path(plan_path).read_text())
    write(Path(out)/'qualification-cost.json',dict(schema='txplane.qualification-cost.v1',
        elapsed_seconds=time.monotonic()-started,
        reused_outer_proof=bool(original.get('qualification')),
        inner_budget=budget(original),includes='native controls, replay, coordination and export; no paper sampling'))
    return result
