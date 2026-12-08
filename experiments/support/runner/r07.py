"""OPT-012 R07: existing E03 lifecycle plus a finite E06 diagnostic catalog."""
from experiment_timing import timed
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import traceback

from build_storage import record_source,source_identity,source_layout,seal_inputs,verify_provenance
from configured_build import options
from e05_experiment import read,require,write
from e07_build import sha
from e07_g4_resource_gate import require_released
from e07_r06_contract import configuration_replay_inputs

ROOT=Path(__file__).resolve().parents[3]
CASES={'E03':'E03-DOMAIN','E06':'E06-STAGES'}


def plan(profile='quick',scope=None, *, paper_samples=None, checkpoints=None):
    from domain_experiment import run_plan
    from domain_workloads import canonical_performance_cases
    from e06_r07_diagnostics import catalog
    selected,_=run_plan(profile,scope,paper_samples=paper_samples,checkpoints=checkpoints)
    formal,points=run_plan('paper',paper_samples=paper_samples)
    declared=dict(schema='txplane.r07.plan.v1',E03=dict(cases=len(formal['cases']),forms=['separate','group','static'],
        catalog_sha256=selected['source_contract_sha256'],sampling='paired-effects paper policy v3',
        paper_block_checkpoints=points,samples_per_block=formal['measured_transactions'],reported_quantiles=formal['reported_quantiles'],
        stopping='complete frozen paired comparisons and their 95% CIs; p95 descriptive; no automatic extension'),
        E06=dict(catalog=catalog(),full_e06=False,full_h6=False,formal_timing_eligible=False),
        formal_requires=['clean frozen PAPER_BASE','same-source strict T1-T10','full same-build E03 perf pilot and original admission'],
        shared_activity_lock=True,pgo=False,archive='experiments/test-result')
    if scope:
        declared['E03'].update(case_scope=scope,selected_cases=[c['id'] for c in selected['cases']],
            independent_configurations=len(canonical_performance_cases(selected)))
    return declared


def register(out,group,*,release_id=None):
    import release_index as index
    source=read(out/'source.json');completion=read(out/'completion.json')
    # Retain actual generated-input bytes; no mutable symlink to source/caches.
    for path in out.rglob('*'):
        if path.is_symlink():
            target=path.resolve();require(target.is_file() and target.is_relative_to(ROOT),'R07 external input link')
            data=target.read_bytes();mode=target.stat().st_mode;path.unlink();path.write_bytes(data);path.chmod(mode&0o777)
    entry=index.template(group,CASES[group],out.parent.name,out.name,out.relative_to(ROOT).as_posix())
    entry.update(source=dict(commit=source['base_commit'],dirty=source['dirty']),design_version='OPT-012-R07',
        contract_version='E03-shared-domain-v1' if group=='E03' else 'R07-finite-diagnostics-v1',
        configuration=dict(sha256=sha(out/'configuration.json'),flags=['shared-activity-lock','PGO-off'],features=[]),
        pgo=dict(mode='off',profile_id=None),oracle_version='R07-frozen-owning-workload-oracles-v1')
    def role(name,paths):
        paths=sorted({p for p in paths if p.is_file()})
        if paths:entry['evidence'][name]=dict(state='recorded',files=[dict(path=p.relative_to(ROOT).as_posix(),sha256=sha(p)) for p in paths])
    role('source',[out/'source.json',out/'source.patch']);role('design',[out/'opt012-design.json',out/'plan.json'])
    role('configuration',[out/'configuration.json']);role('toolchain',out.rglob('toolchains.json'))
    if entry['evidence']['toolchain']['state']=='recorded':entry['toolchain']=dict(identity='pinned toolchains and binary hashes in retained build records')
    role('host',[out/'coordination.json']);role('inputs',[out/'plan.json',*out.rglob('request.json')])
    role('oracle',(out/'oracle-source').rglob('*.py'));role('acceptance',[out/'completion.json'])
    for name,extension in (('kernel','elf'),('bpa','bpa'),('txar','txar')):role(name,out.rglob('*.'+extension))
    if group=='E03' and entry['evidence']['txar']['state']=='missing':
        entry['evidence']['txar']=dict(state='not_applicable',reason='E03 uses Kernel/BPA and its original domain contract')
    entry['evidence']['pgo']=dict(state='not_applicable',reason='R07 diagnostics/domain mechanism builds use PGO off')
    if completion.get('formal_sampling') or (out.parent.name=='perf' and (out/'measurement/config/plan.json').is_file()):
        policy=out/'measurement/config/policy.json'
        role('statistics',[out/'completion.json',policy,*out.rglob('summary.json')])
        if policy.is_file():
            entry['statistics_version']=read(policy)['schema']
        else:
            revision=read(out/'measurement/config/plan.json').get('sampling_revision',1)
            entry['statistics_version']=f'txplane.domain-statistics-policy.v{revision}'
    else:entry['evidence']['statistics']=dict(state='not_applicable',reason='Development/domain quick or finite diagnostics; no formal performance claim')
    local_status={'COMPLETED':'pass' if completion.get('functional_verified') else 'not_run',
                  'INTERRUPTED':'incomplete','FAIL':'fail'}[completion['status']]
    entry['local_acceptance']=dict(status=local_status,
        scope=' '.join(filter(None,(group,'R07',completion.get('case_scope'),out.parent.name))))
    entry['external_gates']=publication_gates(completion)
    entry['external_gates'].append(dict(id='portable-archive',status='pending',
        reason='Independent retrieval/replay is recorded separately'))
    entry['raw']=index.inventory(ROOT,entry['run_dir'])
    release=release_id or ('r07-paper' if out.parent.name=='paper' else 'r07-development');index.init(ROOT,release)
    return index.add(ROOT,release,entry)


def publication_gates(completion):
    """A completed sampling attempt can still end at a diagnostic checkpoint."""
    if not completion.get('formal_sampling'):
        return [dict(id='common-PAPER_BASE',status='pending',
            reason='Same-source clean strict regression and original pilot required before formal E03')]
    require(completion.get('status')=='COMPLETED' and completion.get('functional_verified')
        and completion.get('group')=='E03' and completion.get('action')=='all',
        'formal E03 registration needs a completed functional batch')
    measurement=completion['result']['measurement']
    decision=measurement.get('stopping',{})
    require(decision.get('action') in ('stop-valid','stop-diagnostic'),
        'formal E03 registration lacks a terminal frozen stopping decision')
    if decision['action']=='stop-diagnostic':
        return [dict(id='E03-formal-statistics',status='fail',
            reason='Frozen block rule ended diagnostic; retain all raw and unqualified statistics')]
    if measurement.get('e03_complete') is not True:
        return [dict(id='E03-local-acceptance',status='pending',
            reason='Sampling finished; same-source engineering, clock resolution and independent replay must also qualify')]
    return []


def verify_domain_result(result,profile,scope):
    if scope is None:
        require(result['matrix_complete'] and not result['failures'],'E03 full catalog failed')
        return
    from domain_workloads import plan as domain
    from domain_experiment import schedule
    selected=domain(profile,scope)
    require(not result['matrix_complete'] and not result['failures']
        and result['verified_cases']==result['required_cases']==len(selected['cases'])
        and result['verified_sequences']==result['expected_sequences']==len(schedule(selected)),
        'E03 scoped catalog or sequence coverage differs')


@timed('Verify')
def verify(out, *, write_reports=False):
    out=Path(out).resolve()
    if (out/'closeout.json').is_file():
        from r07_closeout import verify as verify_closeout
        return verify_closeout(ROOT,out)
    verify_provenance(out)
    saved=read(out/'completion.json');group=saved['group']
    require(saved['status']=='COMPLETED' and saved['action']=='all','no completed R07 batch')
    if group=='E03':
        from domain_experiment import collect
        batches={'measurement':out.parent.name}
        if saved['formal_sampling']:
            batches['pilot']='perf'
        elif out.parent.name=='perf':
            batches['quick']='quick'
        if write_reports:
            result={name:collect(out/name) for name in batches}
        else:
            # E03 collect regenerates its tables and figures. Keep the source
            # and the R00-indexed evidence immutable during a read-only replay.
            with tempfile.TemporaryDirectory(prefix='r07-domain-verify-') as directory:
                scratch=Path(directory)
                (scratch/'build').symlink_to(out/'build',target_is_directory=True)
                def skip_output(path, names):
                    return {'derived','tables','figures'} if Path(path).parent == out else set()
                for name in batches:
                    shutil.copytree(out/name,scratch/name,ignore=skip_output)
                    for folder in ('derived','tables','figures'):
                        (scratch/name/folder).mkdir()
                result={name:collect(scratch/name) for name in batches}
        for name,report in result.items():
            verify_domain_result(report,batches[name],saved.get('case_scope'))
    else:
        from e06_r07_run import collect
        result=collect(out/'build',out/'diagnostics')
    require(json.loads(json.dumps(result,allow_nan=False))==saved['result'],'R07 independent replay differs from saved verification')
    return result


def retain_diagnostic_build(origin,out,current):
    from e06_r07_build import check
    from performance_host import exclusive
    origin=Path(origin).resolve()
    require(origin.parent.parent==ROOT/'experiments/results/E06/quick' and origin.name=='build',
        'an existing canonical E06 diagnostic build is required')
    with exclusive():
        manifest=check(origin)
        frozen=verify_provenance(origin/'source')
        from source_applicability import require_applicable
        applicability=require_applicable(frozen,current,'e06-diagnostic-build')
        dest=out/'build'
        dest.mkdir()
        def retain(path):
            resolved=path.resolve(strict=True)
            require(resolved.is_file() and resolved.is_relative_to(ROOT),'invalid diagnostic build input')
            target=dest/path.relative_to(origin)
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(resolved,target)
        for base,dirs,files in os.walk(origin):
            base=Path(base)
            dirs[:]=[d for d in dirs if d not in ('target','target-gen-meta')]
            require(all(not (base/d).is_symlink() for d in dirs),'linked diagnostic build directory')
            for name in files:retain(base/name)
        for name in manifest['artifacts']:
            if not (dest/name).exists():retain(origin/name)
        check(dest)
        write(out/'build-reuse.json',dict(original_run=origin.parent.name,original_manifest_sha256=sha(origin/'manifest.json'),
            retained_manifest_sha256=sha(dest/'manifest.json'),native_source_sha256=sha(origin/'source/source.json'),
            analysis_changes=applicability['unrelated_changes'],source_applicability=applicability))


def domain_measurements(out, profile, scope=None, *, workers=None, paper_samples=None, checkpoints=None):
    """Use the same registered CPU/LLC policy for the pilot and its measurement."""
    from domain_experiment import prepare, execute
    result = {}
    if profile == 'paper':
        prepare(out/'build', out/'pilot', 'perf', workers=workers)
        result['pilot'] = execute(out/'pilot')
        require(result['pilot']['matrix_complete'] and not result['pilot']['failures'], 'E03 full pilot failed')
    elif profile == 'perf':
        prepare(out/'build', out/'quick', 'quick', workers=workers)
        result['quick'] = execute(out/'quick')
        verify_domain_result(result['quick'], 'quick', scope)
    prepare(out/'build', out/'measurement', profile,
            pilot=out/'pilot' if profile == 'paper' else None, workers=workers,
            checkpoints=checkpoints, paper_samples=paper_samples)
    result['measurement'] = execute(out/'measurement')
    verify_domain_result(result['measurement'], profile, scope)
    return result


def native_build(group, path, profile, scope, samples):
    if group == 'E03':
        from domain_build import build
        build(path, profile, scope=scope, paper_samples=samples)
    else:
        from e06_r07_build import prepare
        prepare(path)


def staged_build(group, out, profile, scope, samples, *, prepare):
    """Prepare once in the final native location. Existing all/prepare stay independent."""
    manifest = out/'build'/('build.json' if group == 'E03' else 'manifest.json')
    receipt = out/'prepared-build.json'
    selection = dict(group=group, profile=profile, case_scope=scope, paper_samples=samples)
    if prepare:
        out.mkdir(parents=True, exist_ok=False)
        native_build(group, out/'build', profile, scope, samples)
        write(receipt, dict(selection=selection, manifest_sha256=sha(manifest)))
    else:
        require({p.name for p in out.iterdir()} == {'build', receipt.name} and
                read(receipt) == dict(selection=selection, manifest_sha256=sha(manifest)),
                'R07 requires the untouched preparation for this selection')


@timed('Experiment entry')
def run(group,out,owner,*,action='all',profile='quick',strict=None,scope=None,diagnostic_build=None,
        paper_samples=None,checkpoints=None,workers=None,staged=False):
    from domain_workloads import DEVELOPMENT_PROFILES
    require(group in CASES and action in ('prepare','all'),'unknown R07 group/action')
    require(workers is None or (group == 'E03' and type(workers) is int and 1 <= workers <= 8),
            'E03 workers must be 1..8 or automatic')
    require(diagnostic_build is None or group=='E06','diagnostic build reuse is specific to E06')
    require(scope is None or (group=='E03' and profile in DEVELOPMENT_PROFILES.get(scope, ())),
        'unsupported R07 development scope/profile')
    require(profile in ('quick','perf','paper') and (group=='E03' or profile=='quick' or
            (profile=='paper' and staged and action=='prepare'))
        and (profile!='perf' or scope in (None,'business')),'invalid R07 group/profile/scope')
    selected_plan=plan(profile,scope,paper_samples=paper_samples,checkpoints=checkpoints)
    out=Path(out).resolve()
    require(out.parent==ROOT/'experiments/results'/group/profile and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*',out.name),
        'R07 requires a new canonical result directory/run-id')
    owner=read(Path(owner));observation=require_released(owner)
    os.environ['TXPLANE_ACTIVITY_LOCK']=owner['activity_lock']
    os.environ.setdefault('TXPLANE_CACHE_ROOT',str(ROOT/'experiments/results/compiler-cache/r07-shared'))
    require(Path(os.environ['TXPLANE_CACHE_ROOT']).is_absolute(),'R07 cache must use an explicit absolute build-storage path')
    if staged:
        require(diagnostic_build is None, 'choose one R07 build source')
        staged_build(group, out, profile, scope, paper_samples, prepare=action=='prepare')
        if action=='prepare':
            return
    else:
        out.mkdir(parents=True,exist_ok=False)
    source=record_source(ROOT,out)
    if staged:
        producer=verify_provenance(out/'build' if group=='E03' else out/'build/source')
        require(producer['files']==source['files'] and producer['layout']==source['layout'],
                'R07 prepared build/source differs')
    scope_fields={'case_scope':scope} if scope else {}
    write(out/'configuration.json',options(ROOT,dict(group=group,profile=profile,pgo=False,**scope_fields)))
    write(out/'coordination.json',dict(owner=owner,observation=observation,cache_root=os.environ['TXPLANE_CACHE_ROOT']))
    write(out/'plan.json',selected_plan)
    from e07_r06_contract import freeze_opt012_design
    freeze_opt012_design(ROOT, out)
    inputs={n:h for n,h in source['files'].items() if n.startswith(('experiments/support/runner/','experiments/workloads/'))}
    inputs.update(configuration_replay_inputs(source['files']));seal_inputs(ROOT,out/'oracle-source',inputs,source['files'])
    result={}
    completed=False
    try:
        if profile=='paper':
            from control_strict import verify_build
            require(strict is not None,'formal E03 requires explicit same-source strict regression')
            require(not source['dirty'] and (out/'source.patch').read_bytes()==b'','formal E03 requires a clean committed PAPER_BASE')
            write(out/'strict-verification.json',verify_build(Path(strict),out))
        if not staged:
            if diagnostic_build is None:
                native_build(group, out/'build', profile, scope, paper_samples)
            else:
                retain_diagnostic_build(diagnostic_build,out,source)
        if group=='E03':
            if action=='all':
                result=domain_measurements(out,profile,scope,workers=workers,
                    checkpoints=checkpoints,paper_samples=paper_samples)
        else:
            from e06_r07_run import run as diagnostics
            if action=='all':result=diagnostics(out/'build',out/'diagnostics')
        require(source_identity(ROOT)==source['files'] and source_layout(ROOT)==source['layout'],'R07 source changed during batch')
        from science_acceptance import result as science_result
        scientific = science_result(
            'E03 complete registered domain matrix and paired effects' if group=='E03' else
            'E06 seven registered representative diagnostic sequences; measured stages and explicit residual only',
            dict(executed_and_verified=action=='all', clean_source=not source['dirty'],
                 registered_scope=scope is None,
                 appropriate_protocol=group=='E06' or profile=='paper'))
        write(out/'completion.json',dict(status='COMPLETED',group=group,action=action,result=result,
            **scientific,
            **scope_fields,
            functional_verified=action=='all',formal_sampling=group=='E03' and profile=='paper' and action=='all',
            full_e06=False,full_h6=False,evidence_archived=False))
        completed=True
    except BaseException as error:
        write(out/'completion.json',dict(status='INTERRUPTED' if isinstance(error,(KeyboardInterrupt,SystemExit)) else 'FAIL',
            group=group,action=action,error=str(error),traceback=traceback.format_exc(),formal_sampling=False,evidence_archived=False,**scope_fields))
        raise
    finally:
        try:register(out,group)
        except Exception as error:
            write(out/'registration-error.json',dict(error=str(error),traceback=traceback.format_exc()))
            if completed:
                raise
    return result


def main():
    from experiment_profile import protocol_profile, public_profile
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('plan','prepare','all','verify'))
    parser.add_argument('--group',choices=CASES);parser.add_argument('--run-id');parser.add_argument('--resource-owner',type=Path)
    parser.add_argument('--profile',type=public_profile, choices=('quick','perf','full'),default='quick');parser.add_argument('--strict',type=Path)
    from domain_workloads import DEVELOPMENT_PROFILES
    parser.add_argument('--scope',choices=tuple(DEVELOPMENT_PROFILES))
    parser.add_argument('--diagnostic-build',type=Path)
    parser.add_argument('--domain-samples-per-block', '--domain-paper-samples', dest='domain_paper_samples', type=int,choices=(50,100))
    parser.add_argument('--domain-workers',type=int,choices=range(1,9),
                        help='automatic CPU/LLC lanes by default; bounded by the assigned affinity')
    args=parser.parse_args()
    args.profile = protocol_profile(args.profile)
    if args.action=='plan':print(json.dumps(plan(args.profile,args.scope,paper_samples=args.domain_paper_samples),ensure_ascii=False,indent=2));return
    require(args.group and args.run_id,'R07 requires explicit group/run-id')
    require(args.action=='verify' or args.resource_owner is not None,'R07 execution requires the released owner record')
    out=ROOT/'experiments/results'/args.group/args.profile/args.run_id
    result=verify(out) if args.action=='verify' else run(args.group,out,args.resource_owner,
        action=args.action,profile=args.profile,strict=args.strict,scope=args.scope,diagnostic_build=args.diagnostic_build,
        paper_samples=args.domain_paper_samples,workers=args.domain_workers)
    print(json.dumps(dict(status='COMPLETED',action=args.action,group=args.group,run_id=args.run_id,formal_sampling=args.group=='E03' and args.profile=='paper' and args.action=='all'),ensure_ascii=False))


if __name__=='__main__':main()
