"""R06 bounded current-source revalidation; each invocation gets a fresh run-id.

Existing G1/G7 runners and G2/G5/G6 adapters own their actual mechanisms and
oracles. This entry only coordinates resources, provenance and R00 recording.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import traceback

from build_storage import record_source, seal_inputs, source_identity, source_layout, verify_provenance
from e05_experiment import read, require, write
from e07_build import sha
from e07_g4_resource_gate import require_released
from e07_r06_build import ROOT
from e07_r06_contract import configuration_replay_inputs, freeze_opt012_design, opt012_design_version, public_capacity
from performance_host import exclusive

DESIGN_LOCK='experiments/e07-conditional-sharing/config/r06-design-source.json'
CASES=dict(G1='E07-COST-CLEANUP',G2='E07-SHARE-IPC',G5='E07-LIFETIME-DECOUPLING',
           G6='E07-COST-ARTIFACT-CACHE',G7='E07-EXECUTION-ORGANIZATION')


def plan():
    from e07_experiment import control_interval_use
    from e07_g2_scale_main import STUDIES, preview
    from e07_g2_statistics import ACCEPTANCE_POLICY
    from e07_g5_current import sampling_jobs
    from e07_g6_closeout import calibration_jobs
    from e07_g7_contract import plan as g7
    return dict(schema='txplane.r06.plan.v1',public_capacity=public_capacity(),groups=CASES,
        calibration_interval_use=control_interval_use(),
        G1=dict(paths=['resident','store'],business_pages=[0,1,16,128],blocks=10,cold=1,warmup=2,steady=100),
        G2={profile:[preview(study,profile) for study in STUDIES] for profile in ('quick','paper')},
        G5=dict(sequences=len(sampling_jobs('paper')),steady_transactions=10000),
        G6=dict(blocks=10,cold=1,warmup=2,steady=100,calibration_sequences=len(calibration_jobs('paper'))),
        G7=dict(sequences=len(g7('paper')['jobs']),steady_transactions=sum(j['steady'] for j in g7('paper')['jobs'])),
        formal_requirements=['same-source clean strict T1-T10','independent semantics and capacity',
            'off/probe isolation','group-specific calibration/layout controls','R00 portable archive and retrieval'],
        g2_acceptance_policy=ACCEPTANCE_POLICY,
        historical_results='immutable; no qualification inherited',pgo='off',archive='experiments/test-result')


def require_formal(directory,admission,group):
    """Never turn a dirty development build or a caller-written PASS into paper."""
    from control_strict import verify_build
    directory=Path(directory).resolve();source_dir=directory if group in ('G1','G7') else directory/'source'
    source=verify_provenance(source_dir)
    require(not source['dirty'] and (source_dir/'source.patch').read_bytes()==b'',
            'R06 formal sampling requires a committed clean build and a new batch')
    require(source_identity(ROOT)==source['files'] and source_layout(ROOT)==source['layout'],
            'R06 formal source differs from frozen build')
    require(admission is not None,'R06 formal sampling requires explicit raw admission evidence')
    config=read(Path(admission)) if not isinstance(admission,dict) else admission
    verify_build(Path(config['strict']),source_dir)
    if group=='G1':
        from e07_experiment import verify_preflight
        try:
            result=verify_preflight(directory)
        except (OSError, ValueError, KeyError, TypeError) as error:
            write(directory/'control-admission.json', dict(status='INCOMPLETE', error=str(error), formal_sampling=False))
            raise
        write(directory/'control-admission.json', result)
        if result['status'] != 'PASS':
            failures = []
            for row in result['comparisons']:
                if row.get('blocks_admission') and row['status'] != 'PASS':
                    effect = row['change_percent']
                    failures.append(f"{row['workload']}/{row['path']}/{row['business_pages']}: {row['status']} "
                                    f"(pairs={effect['independent_pairs']}, CI95%={effect['ci95']})")
            raise ValueError('G1 control admission HOLD: ' + (', '.join(failures) or str(result.get('reasons', [])))
                             + f'; see {directory / "control-admission.json"}')
        return result
    if group=='G6':
        from e07_g6_closeout import verify,verify_native
        result=verify(directory,functional_only=True)
        require(result['functional']=='PASS' and result['calibration']['status']=='PASS','G6 calibration is incomplete or HOLD')
        result['native']=verify_native(directory)
        return result
    if group=='G5':
        from e07_g5_current import verify_admission
        return verify_admission(directory,config)
    raise ValueError('G7 paper uses the current combined admission package via e07_g7_r06_admission')


def publication_state(out, source, completion):
    """Register actual execution scope; recheck clean strict proof for paper."""
    status = {'COMPLETED': 'pass' if completion.get('functional_verified') else 'not_run',
              'INTERRUPTED': 'incomplete', 'FAIL': 'fail'}[completion['status']]
    gates = []
    if completion.get('formal_sampling'):
        require(out.parent.name == 'paper' and status == 'pass' and completion['action'] == 'all'
                and not source['dirty'] and (out/'source.patch').read_bytes() == b'',
                'formal registration requires a completed clean paper batch')
        from control_strict import verify_build
        retained = read(out/'strict-verification.json')
        require(verify_build(Path(retained['strict']), out) == retained['verification'],
                'formal registration strict proof changed')
    else:
        gates.append(dict(id='clean-PAPER_BASE', status='pending',
            reason='Development or incomplete execution; clean source, strict regression and all group gates required'))
    gates.append(dict(id='portable-archive', status='pending',
        reason='Seal and retrieve under experiments/test-result after verification'))
    return status, gates


def formal_outputs(out, group, result):
    """Bind the native group decision and its statistics to this completion."""
    paths = {
        'G1': ('batch/summary.json', 'batch/statistics.json'),
        'G2': ('batch/paper/verification.json', 'batch/paper/verification.json'),
        'G5': ('batch/samples-paper/statistics.json', 'batch/samples-paper/statistics.json'),
        'G6': ('batch/closeout.json', 'batch/result.json'),
        'G7': ('measurement/summary.json', 'measurement/statistics.json'),
    }
    acceptance, statistics = (out/path for path in paths[group])
    native = read(acceptance)
    require(native == (result['measurement'] if group in ('G2','G5','G7') else result),
            group + ' native decision differs from completion')
    if group=='G2':
        require(native.get('schema')=='txplane.r06.g2-object-studies.v1', 'G2 requires the registered object studies')
        from e07_g2_scale_main import study_statistics
        statistics = out/'batch/paper/statistics.json'
        require(read(statistics)==study_statistics(out/'batch','paper') and native['statistics_sha256']==sha(statistics),
                'G2 registered studies or paired statistics differ')
    field = {'G1':'paper_sampling_qualified', 'G2':'formal_sampling', 'G5':'formal_sampling',
             'G6':'formal_sampling_qualified', 'G7':'performance_accepted'}[group]
    require(native.get(field) is True and statistics.is_file(),
            group + ' native formal sampling decision or statistics incomplete')
    return acceptance, statistics


def register(out,group,*,release_id=None):
    import release_index as index
    source=read(out/'source.json');completion=read(out/'completion.json')
    # Generated workspaces can reference original inputs. Seal ordinary file
    # links before indexing, so later edits cannot mutate the completed record.
    for path in out.rglob('*'):
        if path.is_symlink():
            target=path.resolve();require(target.is_file() and target.is_relative_to(ROOT),'R06 external source link')
            data=target.read_bytes();mode=target.stat().st_mode;path.unlink();path.write_bytes(data);path.chmod(mode&0o777)
    relative=out.relative_to(ROOT).as_posix()
    entry=index.template('E07',CASES[group],out.parent.name,out.name,relative)
    entry['source']=dict(commit=source['base_commit'],dirty=source['dirty'])
    entry['design_version']=opt012_design_version(out, source, 'OPT-012-R06')
    entry['contract_version']='current-public-config-v1'
    entry['configuration']=dict(sha256=sha(out/'configuration.json'),flags=['shared-activity-lock','offline','PGO-off'],features=[])
    entry['pgo']=dict(mode='off',profile_id=None);entry['oracle_version']='R06-current-source-v1'
    def role(name,paths):
        paths=[p for p in paths if p.is_file()]
        if paths:entry['evidence'][name]=dict(state='recorded',files=[dict(path=p.relative_to(ROOT).as_posix(),sha256=sha(p)) for p in paths])
    role('source',[out/'source.json',out/'source.patch'])
    role('design',[out/'specification.md',out/'plan.json',out/'opt012-design.json',
                   *sorted((out/'protocol').glob('*')), out/'experimental-navigation.md',out/'opt012-specification.json',out/'r06-design-source.json',out/'g2-object-transport.json'])
    role('configuration',[out/'configuration.json'])
    role('toolchain',sorted({*out.rglob('toolchains.json'),*out.rglob('toolchain.json')}))
    if entry['evidence']['toolchain']['state']=='recorded':
        entry['toolchain']=dict(identity='pinned compiler/linker versions and binary hashes in toolchains.json')
    role('host',[out/'coordination.json'])
    role('oracle',sorted((out/'oracle-source').rglob('*.py')))
    role('inputs',sorted({out/'plan.json',*out.rglob('request.json'),*out.rglob('source-request.json')}))
    acceptance_files = [out/'completion.json']
    if group == 'G1' and (out/'batch/control-admission.json').is_file():
        acceptance_files.append(out/'batch/control-admission.json')
    for name,extension in (('kernel','elf'),('bpa','bpa'),('txar','txar')):
        role(name,sorted(out.rglob('*.'+extension)))
        if name=='txar' and group in ('G1','G2','G6','G7') and entry['evidence'][name]['state']=='missing':
            entry['evidence'][name]=dict(state='not_applicable',reason='This group uses source-built Kernel/BPA directly and has no TXAR input')
    entry['evidence']['pgo']=dict(state='not_applicable',reason='R06 mechanism experiment, PGO disabled')
    if completion.get('formal_sampling'):
        accepted, statistics = formal_outputs(out, group, completion['result'])
        acceptance_files.extend((accepted, out/'strict-verification.json'))
        role('statistics',[statistics])
        entry['statistics_version']='group-original-paired-block-bootstrap-10000-seed0'
    else:entry['evidence']['statistics']=dict(state='not_applicable',reason='No completed formal sampling; planned jobs and attempted raw remain recorded')
    role('acceptance',acceptance_files)
    local_status, entry['external_gates'] = publication_state(out, source, completion)
    entry['local_acceptance']=dict(status=local_status,scope=group+' '+completion['action']+' '+out.parent.name+'; publication qualification is separate')
    entry['raw']=index.inventory(ROOT,relative)
    paper_base = source['base_commit'] if completion.get('formal_sampling') else None
    if release_id is None:
        import hashlib
        run_key = hashlib.sha256(out.name.encode()).hexdigest()[:12]
        release_id = f'r06-paper-{paper_base[:12]}-{run_key}' if paper_base else 'r06-development'
    index.init(ROOT,release_id,paper_base=paper_base)
    return index.add(ROOT,release_id,entry)


def run_g5(batch, profile, action, admission, reuse_build):
    import e07_g5_current as g5
    import e07_g5_current_calibration as controls
    g5.prepare(batch, reuse_build=reuse_build)
    if action == 'prepare':
        return {}
    result = dict(functional=g5.execute(batch), probes=g5.probes(batch))
    if profile == 'quick':
        result['quick'] = g5.sample(batch, 'quick')
    controls.prepare(batch)
    result['calibration'] = controls.execute(batch, profile)
    if profile == 'paper':
        result['measurement'] = g5.sample(batch, 'paper', admission=admission)
    return result


def run_g7(out, profile, action, strict):
    import e07_g7_experiment as g7
    import e07_g7_semantics as semantics
    import e07_g7_isolation as isolation
    import e07_g7_current_calibration as calibration
    from e07_g7_r06_admission import prepare as admit
    batch = out/'batch'
    build = batch/'build'
    if profile == 'quick':
        g7.prepare(ROOT, batch, 'quick', design_lock=DESIGN_LOCK)
    else:
        g7.build(ROOT, build)
    if action == 'prepare':
        return {}
    result = {}
    if profile == 'quick':
        g7.execute(ROOT, batch)
        result['quick'] = g7.collect(batch)
        require(result['quick']['status'] == 'PASS', 'G7 quick failed; preserve batch')
    semantics.prepare(ROOT, out/'semantics', build)
    semantics.execute(ROOT, out/'semantics')
    result['semantics'] = semantics.verify(out/'semantics')
    isolation.execute(ROOT, out/'isolation', build)
    result['isolation'] = isolation.verify(out/'isolation', build)
    with exclusive():
        calibration.prepare(out/'calibration', build, profile)
        result['calibration'] = calibration.execute(out/'calibration', release=build)
    if profile == 'paper':
        result['admission'] = admit(out/'admission-input', build=build, semantics=out/'semantics',
                                    isolation=out/'isolation', calibration=out/'calibration', strict=strict)
        require(result['admission']['status'] == 'PASS', 'G7 admission HOLD; retain all evidence')
        measurement = out/'measurement'
        g7.prepare(ROOT, measurement, 'paper', existing_build=build, admission=out/'admission-input', design_lock=DESIGN_LOCK)
        g7.execute(ROOT, measurement)
        result['measurement'] = g7.collect(measurement)
        require(result['measurement']['performance_accepted'], 'G7 formal matrix incomplete or clock HOLD')
    return result


def run(group,out,owner,action='all',*,reuse_build=None,profile='quick',admission=None):
    require(group in CASES and action in ('prepare','all'),'R06 unknown group/action')
    require(reuse_build is None or group in ('G5','G6'),'build reuse requires a G5/G6 oracle correction with identical compiler inputs')
    require(profile in ('quick','paper'),'R06 unknown profile')
    require(reuse_build is None or profile=='quick','R06 oracle-correction build reuse is development-only; paper requires a clean current build')
    out=Path(out).resolve();require(out.parent==ROOT/'experiments/results/E07'/profile,'R06 canonical result directory required')
    if profile=='paper':require(admission is not None,'R06 paper requires same-source strict regression evidence')
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*',out.name),'invalid R06 run-id')
    owner=read(Path(owner));observation=require_released(owner)
    os.environ['TXPLANE_ACTIVITY_LOCK']=owner['activity_lock']
    os.environ.setdefault('TXPLANE_CACHE_ROOT',str(ROOT/'experiments/results/compiler-cache/r06-shared'))
    require(Path(os.environ['TXPLANE_CACHE_ROOT']).is_absolute(),'R06 cache must use an explicit absolute build-storage path')
    out.mkdir(parents=True,exist_ok=False)
    source=record_source(ROOT,out)
    from configured_build import options
    write(out/'configuration.json',options(ROOT,dict(group=group,pgo=False,profile=profile)))
    write(out/'coordination.json',dict(owner=owner,observation=observation,cache_root=os.environ['TXPLANE_CACHE_ROOT']))
    registered=plan()
    write(out/'plan.json',registered)
    freeze_opt012_design(ROOT, out)
    if group=='G2':
        import e07_g2_object_scale as g2
        spec='experiments/support/runner/e07_g2_object_scale.py'
        require(sha(ROOT/spec)==source['files'][spec], 'G2 public specification changed')
        write(out/'g2-object-transport.json', g2.public_protocol())
    replay={n:h for n,h in source['files'].items() if n.startswith('experiments/support/runner/')}
    replay.update(configuration_replay_inputs(source['files']));seal_inputs(ROOT,out/'oracle-source',replay,source['files'])
    batch=out/'batch';result={};completed=False
    try:
        if profile=='paper':
            from control_strict import verify_build
            config=read(Path(admission)) if not isinstance(admission,dict) else admission
            strict=verify_build(Path(config['strict']),out)
            write(out/'strict-verification.json',dict(strict=str(Path(config['strict']).resolve()),verification=strict))
        if group=='G1':
            import e07_experiment as g1
            g1.prepare(ROOT,batch,profile,current_protocol=True,design_lock=DESIGN_LOCK)
            if action=='all':
                if profile=='paper':
                    g1.execute(ROOT,batch,stage='preflight')
                    g1.execute(ROOT,batch,stage='samples',admission=admission)
                else:g1.execute(ROOT,batch)
                result=g1.collect(batch)
                require(result['status']=='PASS','G1 verification incomplete; preserve batch')
        elif group=='G2':
            from e07_g2_scale_main import perform, study_statistics, STUDIES
            from performance_host import selected_cpu
            result['studies'] = perform(batch,tuple(STUDIES),profile,selected_cpu(),action)
            if action=='all':
                final = batch/profile
                final.mkdir()
                write(final/'statistics.json',study_statistics(batch,profile))
                ordering = result['studies']['common_core_ordering']
                result['measurement'] = dict(schema='txplane.r06.g2-object-studies.v1', status=result['studies']['status'],
                       semantic_verification='PASS', common_core_ordering=ordering,
                       acceptance_policy=result['studies']['acceptance_policy'],
                       ordering_hypothesis_supported=result['studies']['ordering_hypothesis_supported'],
                       formal_sampling=profile=='paper' and result['studies'].get('formal_sampling_eligible',True), statistics_sha256=sha(final/'statistics.json'))
                write(final/'verification.json',result['measurement'])
                require(result['measurement']['status']=='PASS', 'G2 measurement verification failed')
        elif group=='G7':
            result = run_g7(out, profile, action, Path(config['strict']) if profile == 'paper' else None)
        else:
            with exclusive() as lease:
                if group=='G5':
                    result = run_g5(batch, profile, action, admission, reuse_build)
                else:
                    import e07_g6_closeout as g6
                    import e07_g6_experiment as legacy
                    g6.prepare(batch,profile,reuse_build=reuse_build)
                    if action=='all':
                        g6.native(batch)
                        legacy.execute(batch,stage='correctness' if profile=='paper' else 'all')
                        g6.calibration(batch)
                        if profile=='paper':legacy.execute(batch,stage='samples',admission=admission)
                        result=g6.verify(batch)
                        write(batch/'closeout.json',result)
        require(source_identity(ROOT)==source['files'],'R06 source changed during the batch')
        if profile == 'paper' and action == 'all':
            formal_outputs(out, group, result)
            plot_support = Path(__file__).resolve().parents[1] / 'plot'
            if str(plot_support) not in sys.path:
                sys.path.insert(0, str(plot_support))
            import experiment_hooks as _paper_hooks
            if group == 'G1':
                _paper_hooks.export_g1_paper(out / 'batch/derived', out / 'paper')
            elif group == 'G2':
                _paper_hooks.export_g2_paper(out / 'batch/write-locality/report', out / 'paper',
                                             paired_all_tsv=out / 'batch/full-read/report/paired.json')
            elif group == 'G5':
                _paper_hooks.export_g5_paper(out / 'batch/samples-paper', out / 'paper')
            elif group == 'G6':
                _paper_hooks.export_g6_paper(out / 'batch/result.json', out / 'paper')
            elif group == 'G7':
                _paper_hooks.export_g7_paper(out / 'measurement', out / 'paper')
        from science_acceptance import result as science_result
        write(out/'completion.json',dict(status='COMPLETED',action=action,group=group,result=result,
            **science_result(group+' complete registered native matrix and paired effects; no universal speedup claim', dict(
                executed_and_verified=action=='all', formal_protocol=profile=='paper', clean_source=not source['dirty'])),
            code_connected=True,functional_verified=action=='all',formal_sampling=profile=='paper' and action=='all',evidence_archived=False))
        completed=True
    except BaseException as error:
        write(out/'completion.json',dict(status='INTERRUPTED' if isinstance(error,(KeyboardInterrupt,SystemExit)) else 'FAIL',
            action=action,group=group,error=str(error),traceback=traceback.format_exc(),formal_sampling=False,evidence_archived=False))
        raise
    finally:
        try:register(out,group)
        except Exception as error:
            write(out/'registration-error.json',dict(error=str(error),traceback=traceback.format_exc()))
            if completed:
                raise
    return result


def main(argv=None):
    from experiment_profile import protocol_profile, public_profile
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('plan','prepare','all'))
    parser.add_argument('--group',choices=CASES)
    parser.add_argument('--run-id')
    parser.add_argument('--resource-owner',type=Path)
    parser.add_argument('--profile',type=public_profile, choices=('quick','full'),default='quick')
    parser.add_argument('--admission',type=Path,help='JSON with strict: same-source clean T1-T10 result directory')
    parser.add_argument('--reuse-build',type=Path,help='G5/G6 retained build with identical compiler inputs/recipes; audit again')
    args=parser.parse_args(argv)
    args.profile = protocol_profile(args.profile)
    if args.action=='plan':print(json.dumps(plan(),ensure_ascii=False,indent=2));return
    require(args.group and args.run_id and args.resource_owner,'R06 requires group/run-id/resource-owner')
    result=run(args.group,ROOT/'experiments/results/E07'/args.profile/args.run_id,args.resource_owner,args.action,reuse_build=args.reuse_build,profile=args.profile,admission=args.admission)
    print(json.dumps(dict(run_id=args.run_id,status='COMPLETED',formal_sampling=args.profile=='paper' and args.action=='all'),ensure_ascii=False))


if __name__=='__main__':main()
