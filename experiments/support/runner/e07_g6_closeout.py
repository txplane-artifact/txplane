"""R06 G6 current-source build, clean calibration and relocatable verification.

The historical preliminary runner remains the cache oracle and AB/BA sampler.
This adapter supplies real current guests, clean controls and release IR proof.
"""
import copy
import json
import os
from pathlib import Path
import re
import shutil
import statistics

import e07_g6_experiment as legacy
import e07_r06_build as build
from build_storage import record_source, seal_inputs, source_identity, verify_provenance
from e05_experiment import read, require, write
from e07_build import sha
from e07_stats import paired
from execution_protocol import configuration, execution_environment
from performance_host import selected_cpu, snapshot, topology, check_snapshot

ROOT=build.ROOT
ARMS=('clean','reuse-off')


def request(fixture):
    cfg=configuration(instrumented=False)
    cfg['engine']['interpreter_loop']='reference-with-step-quiet'
    cfg['engine']['vm_logging']='quiet'
    return dict(schema='txplane.workload-sequence.request.v2',sequence_id='g6-minimal',cell_id='g6-minimal',
        seed=0,repetition=0,workload='sensitive',diagnostic=False,genesis='plain',object_bytes=0,module_input=None,
        bpa=str(fixture/'guest.bpa'),kernel=str(fixture/'kernel.elf'),
        bpa_sha256=sha(fixture/'guest.bpa'),kernel_sha256=sha(fixture/'kernel.elf'),
        execution=dict(logical_sequence_id='g6-minimal',attempt_id=1,configuration=cfg),
        steps=[dict(module='bench',function='minimal',entry_id=0,payload_hex='',role='measure',
                    resource_limit=5_000_000,access=None,expected='Committed')])


def isolation(ir, variant):
    require(all(re.search('^'+key+r'\s*=',ir,re.M) for key in ('source_filename','target datalayout','target triple')),
            'G6 complete optimized IR required')
    functions=re.findall(r'^define [^\n]*\n.*?^}',ir,re.M|re.S)
    # opt3 can inline domain_artifact into create_inner. Require the real
    # construction body, not a declaration, debug string or empty stand-in.
    hot=[f for f in functions if 'domain_artifact' in f.splitlines()[0] or
         'interpreter' in f.splitlines()[0] and 'create_inner' in f.splitlines()[0] and 'domain_artifact' in f]
    require(hot,'G6 artifact construction disappeared from compiler evidence')
    if variant == 'clean':
        require(not re.search(r'(?:interpreter[.:_]*|11interpreter).*?(?:2g6|::g6)',ir) and
                'artifact_cache_experiment' not in ir,'G6 experiment leaked into clean release')
    elif variant.endswith('-off'):
        require('COUNTS' not in '\n'.join(line for line in ir.splitlines() if '2g6' in line or '::g6' in line),
                'G6 off includes diagnostic counters')
        require(not any('2g6' in line or '::g6' in line for f in hot for line in f.splitlines()),
                'G6 timed artifact path includes experiment calls')
    else:
        require('COUNTS' in ir and ('2g6' in ir or '::g6' in ir),'G6 count observer absent')
        require(any('COUNTS' in f for f in hot),'G6 construction counters absent from real hot path')
    return dict(status='PASS',variant=variant,hot_functions=len(hot),
                scope='optimized Chain IR; clean excludes G6; off artifact path excludes selectors and counters')


def check_host(directory, variant):
    record=read(directory/'build.json')
    require(all(sha(directory/n)==h for n,h in record['artifacts'].items()),'G6 release artifact changed')
    clean=variant == 'clean'
    selected=['software-mmu-only'] if clean else legacy.features(variant)
    expected=set(selected)|{'riscv32-vm','software-mmu'}|(set() if clean else {'e07-artifact-cache'})
    require(record['requested']==selected and set(record['resolved']['txplane_chain'])==expected and
        set(record['resolved']['riscv32_vm'])=={'software-mmu-only','software-mmu'} and
        'host-cost-observation' not in record['resolved']['txplane_abi'],'G6 release feature isolation differs')
    return isolation((directory/'chain.ll').read_text(),variant)


def prepare(directory, profile='quick', *, reuse_build=None):
    directory=Path(directory).resolve()
    require(profile in ('quick','paper'),'G6 unsupported profile')
    # A calibration is a separate prerequisite, never silently a formal result.
    directory.mkdir(parents=True,exist_ok=False)
    source=record_source(ROOT,directory/'source')
    from e07_r06_contract import configuration_replay_inputs
    replay=sorted({n for n in source['files'] if n.startswith('experiments/support/runner/')}
                  | configuration_replay_inputs(source['files']).keys())
    seal_inputs(ROOT,directory/'replay',replay,source['files'])
    previous=Path(reuse_build).resolve() if reuse_build else None
    if previous:
        require(previous.is_relative_to(ROOT/'experiments/results/E07'),'G6 reuse must reference local retained evidence')
        parent=verify_provenance(previous/'source')
        from source_applicability import require_applicable
        applicability=require_applicable(parent,source,'e07-g6-build')
        fixture=read(previous/'fixture/manifest.json')
        require(fixture['project']=='contract-examples/txplane_perf_sensitive'
                and fixture['members']==['bench','depth0','depth1','depth2','depth3'],
                'G6 reused guest recipe changed')
        require(all(sha(previous/'fixture'/n)==h for n,h in fixture['artifacts'].items()),'G6 reused fixture changed')
        from txplane_build_cache.components import preflight
        from build_storage import tool_identity
        require(tool_identity(preflight(ROOT))==fixture['tools'],'G6 reused compiler/tool identity changed')
        shutil.copytree(previous/'fixture',directory/'fixture')
        write(directory/'reuse.json',dict(parent=str(previous),source_sha256=sha(previous/'source/source.json'),
            original_source=parent,
            fixture_manifest_sha256=sha(previous/'fixture/manifest.json'),
            source_applicability=applicability,
            scope='identical production inputs and build recipes; new independent audit, no old qualification inherited'))
    else:
        build.fixture(directory/'fixture','contract-examples/txplane_perf_sensitive',
                      ('bench','depth0','depth1','depth2','depth3'))
    base=request(directory/'fixture')
    write(directory/'source-request.json',base)
    for kind,suffix in (('bpa','.bpa'),('kernel','.elf')):
        shutil.copy2(base[kind],directory/(kind+suffix));base[kind]=str(directory/(kind+suffix))
    builds={};proof={};audit={}
    def build_variant(variant):
        side=directory/'build'/variant
        old=previous/'build'/variant if previous else None
        if old and (old/'build.json').exists():
            check_host(old,variant)
            side.parent.mkdir(exist_ok=True);shutil.copytree(old,side);record=read(side/'build.json')
            write(side/'reuse.json',dict(parent=str(old),build_sha256=sha(old/'build.json')))
        else:
            record=build.host(side,['software-mmu-only'] if variant == 'clean' else legacy.features(variant),
                              ir=True)
        checked=check_host(side,variant)
        if variant in legacy.VARIANTS:
            shutil.copy2(side/'driver',directory/variant)
            native=dict(sha256=sha(directory/variant),features=legacy.features(variant))
            evidence=dict(resolved=record['resolved'],build_sha256=sha(side/'build.json'))
        return variant,checked,(native,evidence) if variant in legacy.VARIANTS else None
    from intra_execution import parallel_map
    for variant,checked,details in parallel_map('E07-G6-hosts',list(legacy.VARIANTS)+['clean'],build_variant,phase='build',out=directory):
        audit[variant]=checked
        if details is not None:builds[variant],proof[variant]=details
    write(directory/'release-audit.json',audit)
    require(source_identity(ROOT)==source['files'],'G6 source changed during preparation')
    import e07_r06_timing as timing
    timing.prepare(directory/'timer')
    write(directory/'compiled-features.json',proof)
    from calibration_policy import policy
    write(directory/'manifest.json',dict(schema='txplane.e07-g6.build.v3',case=legacy.CASE,profile=profile,
        calibration_policy=policy(report_only=True),
        base=base,builds=builds,
        source_sha256=sha(directory/'source/source.json'),qualification='development-and-calibration-only',
        fixture_manifest_sha256=sha(directory/'fixture/manifest.json'),timer_manifest_sha256=sha(directory/'timer/manifest.json'),
        **(dict(reuse_sha256=sha(directory/'reuse.json')) if previous else {})))


def calibration_jobs(profile):
    require(profile in ('quick','paper'),'G6 unknown calibration profile')
    # Separate AB/BA comparisons. Each side has a new process/Factory and uses
    # identical bytes; no clear or mode request changes the clean path.
    return [dict(id=f'clean-reuse-{block:02}-{arm}',group='clean-reuse',block=block,arm=arm,
                 cold=1,warmup=2,steady=100 if profile=='paper' else 8)
        for block in range(10 if profile=='paper' else 1)
        for arm in (ARMS if block%2==0 else ARMS[::-1])]


def native(directory):
    """Clear/tamper/unpublished-artifact tests on this exact build source."""
    directory=Path(directory);out=directory/'native';out.mkdir()
    source=record_source(ROOT,out/'source')
    require(source['files']==verify_provenance(directory/'source')['files'],'G6 native source differs')
    target=ROOT/'experiments/results/compiler-cache/r06-g6-native'
    for mode in ('bypass','reuse'):
        build.command(out,mode,['cargo','test','--offline','--locked','-p','txplane-chain',
            '--no-default-features','--features',','.join(legacy.features(mode+'-count')),
            '--lib','g6_compiled_policy_','--','--test-threads=1'],env=dict(CARGO_TARGET_DIR=str(target)))
    write(out/'manifest.json',dict(files={p.name:sha(p) for p in out.iterdir() if p.is_file()},
                                  source_sha256=sha(out/'source/source.json')))
    return verify_native(directory)


def native_output(log):
    required='g6_compiled_policy_alternation_clear_tamper_and_unpublished_material'
    rows=re.findall(r'^test (\S+) \.\.\. (.+)$',log,re.MULTILINE)
    require([status for test,status in rows if test.rsplit('::',1)[-1]==required]==['ok']
            and re.search(r'test result: ok\. [1-9][0-9]* passed; 0 failed;',log),
            'G6 native clear/tamper gate missing')


def verify_native(directory):
    directory=Path(directory);out=directory/'native';manifest=read(out/'manifest.json')
    require(sha(out/'source/source.json')==manifest['source_sha256'] and
        verify_provenance(out/'source')['files']==verify_provenance(directory/'source')['files'],
        'G6 native source provenance differs')
    require(all(sha(out/n)==h for n,h in manifest['files'].items()),'G6 native transcripts changed')
    for mode in ('bypass','reuse'):
        command=read(out/(mode+'.command.json'));log=(out/(mode+'.stdout')).read_text()
        require(command['exit_code']==0 and command['outcome']=='finished',
                'G6 native clear/tamper gate missing')
        native_output(log)
    return dict(status='PASS',policies=['bypass','reuse'],source_sha256=manifest['source_sha256'])


def calibration_request(base, job):
    request=copy.deepcopy(base)
    preparation=job['cold']+job['warmup']
    # The sequence driver labels the first (cold) invocation as warmup.
    roles=['warmup']*preparation+['measure']*job['steady']
    request['steps']=[dict(base['steps'][0],role=role) for role in roles]
    request['e06_success_sequence']=dict(warmup=preparation,measure=job['steady'],order='warmup-then-measure')
    return request


def calibration(directory):
    directory=Path(directory).resolve();manifest=read(directory/'manifest.json')
    output=directory/'calibration';output.mkdir()
    cpu=selected_cpu();frozen=topology(cpu)
    plan=dict(schema='txplane.g6.calibration.v1',jobs=calibration_jobs(manifest['profile']),host=frozen,cpu=cpu,
        **({'calibration_policy':manifest['calibration_policy']} if 'calibration_policy' in manifest else {}),
        statistics='paired block steady medians; bootstrap 10000 seed 0; frozen calibration policy')
    write(output/'plan.json',plan)
    for job in plan['jobs']:
        side=output/job['id'];side.mkdir()
        req=calibration_request(manifest['base'],job)
        write(side/'request.json',req)
        import e07_r06_timing as timing
        timing.execute(directory/'timer',side,cpu)
        before=snapshot(cpu);check_snapshot(frozen,before)
        build.command(side,'execute',['taskset','-c',str(cpu),directory/'build'/job['arm']/'driver',
            '--workload-sequence',side/'request.json',side/'sequence.json'],env=execution_environment(),timeout=180,inherit=False)
        after=snapshot(cpu);write(side/'host.json',dict(before=before,after=after));check_snapshot(frozen,after)
    return verify_calibration(directory)


def verify_calibration(directory):
    directory=Path(directory);manifest=read(directory/'manifest.json');out=directory/'calibration'
    plan=read(out/'plan.json');require(plan['jobs']==calibration_jobs(manifest['profile']),'G6 calibration matrix changed')
    import calibration_policy
    require(plan.get('calibration_policy')==manifest.get('calibration_policy'),'G6 calibration policy changed')
    if 'calibration_policy' in plan:
        calibration_policy.validate(plan['calibration_policy'])
    rows=[];seen=set();requests={}
    for job in plan['jobs']:
        side=out/job['id'];raw=read(side/'sequence.json');req=read(side/'request.json')
        require(req==calibration_request(manifest['base'],job),'G6 calibration request differs from frozen workload')
        build_record=read(directory/'build'/job['arm']/'build.json')
        require(raw['request_sha256']==sha(side/'request.json') and raw['driver_sha256']==build_record['artifacts']['driver']
            and all(raw[k+'_sha256']==manifest['base'][k+'_sha256'] for k in ('bpa','kernel')),'G6 calibration identity differs')
        require('artifact_cache_experiment' not in raw and 'artifact_cache_experiment' not in req,
                'G6 calibration has diagnostics/clear request')
        require(raw['process_instance_id'] not in seen,'G6 calibration reused a process')
        seen.add(raw['process_instance_id'])
        digest=sha(side/'request.json');key=job['group'],job['block']
        require(requests.setdefault(key,digest)==digest,'G6 clean/reuse inputs differ byte-for-byte')
        require(raw['terminal_status']=='completed' and raw['fallback_count']==0,'G6 calibration execution failed')
        require(raw['cell_id']==req['cell_id'] and raw['sequence_id']==req['sequence_id']
            and raw['configuration']==req['execution']['configuration'],'G6 calibration configuration or logical sequence differs')
        deploy=raw['transactions'][0]
        require(deploy['role']=='deploy' and deploy['receipt']['status']=='Committed' and deploy['receipt']['failure'] is None,
            'G6 calibration did not deploy successfully')
        tx=raw['transactions'][1:]
        require([t['role'] for t in tx]==[s['role'] for s in req['steps']],
                'G6 calibration population changed')
        require(all(t['receipt']['status']=='Committed' and t['receipt']['failure'] is None
            and not any(t['receipt'][k] for k in ('returned_hex','changed_objects','created_objects','deleted_objects','events'))
            and t['module']==s['module'] and t['function']==s['function'] and t['entry_id']==s['entry_id']
            for t,s in zip(tx,req['steps'])),'G6 calibration minimal-call identity or business effects differ')
        require(raw['objects_before']==raw['objects_after']==[],
                'G6 calibration business result differs')
        require(all(t['service_end_ns']>t['service_start_ns'] for t in tx),'G6 calibration invalid service interval')
        import e07_r06_timing as timing
        require(sha(directory/'timer/manifest.json')==manifest['timer_manifest_sha256'],'G6 timer identity changed')
        timer=timing.verify(side,[t['service_end_ns']-t['service_start_ns'] for t in tx[3:]])
        observations=read(side/'host.json')
        for observed in observations.values():check_snapshot(plan['host'],observed)
        rows.append(dict(job=job,median_ns=statistics.median(t['service_end_ns']-t['service_start_ns'] for t in tx[3:]),
                         timer=timer,projection=legacy.projection(raw)))
    by_key = {(r['job']['block'], r['job']['arm']): r for r in rows}
    deltas, percent = [], []
    formal = manifest['profile'] == 'paper'
    for block in range(10 if formal else 1):
        clean, reuse = (by_key[block, arm] for arm in ARMS)
        require(clean['projection'] == reuse['projection'], 'G6 clean calibration semantics/gas differ')
        a, b = clean['median_ns'], reuse['median_ns']
        deltas.append(b - a)
        percent.append(100 * (b / a - 1))
    delta = paired(deltas, formal)
    ci = delta['ci95']
    status = 'DEVELOPMENT_ONLY' if ci is None else ('PASS' if ci[0] <= 0 <= ci[1] else 'HOLD')
    comparisons = [dict(group='clean-reuse', delta_ns=delta, percent=paired(percent, formal), status=status)]
    if manifest['profile']=='paper' and 'calibration_policy' in plan:
        return dict(schema='txplane.g6.calibration-result.v2',
                    **calibration_policy.assess(comparisons, plan['calibration_policy']))
    return dict(schema='txplane.g6.calibration-result.v1',status='PASS' if all(c['status']=='PASS' for c in comparisons)
                else 'HOLD' if any(c['status']=='HOLD' for c in comparisons) else 'DEVELOPMENT_ONLY',comparisons=comparisons,
                interpretation='Non-significance is not equivalence; HOLD requires attribution. No calibration samples are treatment TPS.')


def verify(directory,*,functional_only=False):
    directory=Path(directory).resolve();manifest=read(directory/'manifest.json')
    require(manifest['schema']=='txplane.e07-g6.build.v3','G6 closeout requires current-source build')
    source=verify_provenance(directory/'source')
    require(sha(directory/'source/source.json')==manifest['source_sha256'],'G6 source provenance changed')
    require(sha(directory/'fixture/manifest.json')==manifest['fixture_manifest_sha256'],'G6 fixture provenance changed')
    if 'reuse_sha256' in manifest:
        require(sha(directory/'reuse.json')==manifest['reuse_sha256'],'G6 reuse receipt changed')
        reused=read(directory/'reuse.json')
        from source_applicability import verify as verify_applicability
        verify_applicability(reused['source_applicability'],reused['original_source'],source,'e07-g6-build')
        require(reused['fixture_manifest_sha256']==manifest['fixture_manifest_sha256'],'G6 reused fixture binding changed')
    for variant in (*legacy.VARIANTS,'clean'):check_host(directory/'build'/variant,variant)
    result=legacy.collect(directory,save=False,functional_only=functional_only)
    control=verify_calibration(directory)
    native_result=verify_native(directory)
    sampling_qualified = (result.get('formal_sampling_eligible',True) and manifest['profile'] == 'paper' and not functional_only and
                          source['dirty'] is False and result['status'] == 'PASS' and
                          native_result['status'] == 'PASS' and control['status'] == 'PASS')
    return dict(schema='txplane.g6.closeout.v1',code='PASS',functional=result['status'],calibration=control,
        native=native_result,
        formal_sampling='COMPLETED_PENDING_RELEASE_REVIEW' if sampling_qualified else 'NOT_ADMITTED',
        formal_sampling_qualified=sampling_qualified,
        archive='NOT_YET_REGISTERED',source_dirty=source['dirty'],
        note='Development/controls do not qualify final clean PAPER_BASE; use R06 admission and R00 retrieval receipts.')
