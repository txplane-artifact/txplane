"""Pair the production driver with same-source reclaim-off on three G5 workloads."""
from pathlib import Path
import json
import shutil
import statistics
import calibration_policy

import e07_r06_build as build
import e07_r06_timing as timing
from e05_experiment import read, require, write
from e07_build import sha
from e07_g5_workload import make_request, verify_output
from e07_stats import paired
from execution_protocol import execution_environment
from performance_host import selected_cpu, topology, snapshot, check_snapshot

ARMS=('clean','reclaim-off')
WORK=(('minimal',0,'minimal-N0-D1'),('fib10',10,'fib10-N0-D1'),('G5',8,'N8-N8-D2'))


def jobs(profile):
    require(profile in ('quick','paper'),'G5 calibration profile invalid')
    return [dict(id=f'gate-calibration-b{block:02}-{slug}-{arm}',group='gate-calibration',block=block,workload=work,
                 argument=argument,slug=slug,arm=arm,steady=100 if profile=='paper' else 8)
        for block in range(10 if profile=='paper' else 1)
        for work,argument,slug in WORK for arm in (ARMS if block%2==0 else ARMS[::-1])]


def prepare(directory):
    directory=Path(directory).resolve();out=directory/'calibration-build';out.mkdir()
    common=read(directory/'reclaim-off/artifacts.json')
    for arm in ARMS:
        side=out/arm
        if arm=='reclaim-off':
            side.mkdir();shutil.copy2(directory/arm/'driver',side/'driver')
            shutil.copy2(directory/arm/'build.json',side/'build.json')
        else:build.host(side,['software-mmu-only'])
        write(side/'artifacts.json',common|dict(driver=dict(path=str(side/'driver'),sha256=sha(side/'driver'))))
    build.fixture(out/'controls','contract-examples/txplane_frame_reuse_p5_controls',('root_a',),kernel=directory/'p2/kernel.elf')
    shutil.copy2(out/'controls/guest.bpa',out/'controls/minimal-fib.bpa')
    objdump=read(out/'controls/toolchains.json')['linker']['objdump']['path']
    from t6_scan import manifest_from_abi
    from e07_g5_control_code import audit
    shutil.copy2(out/'controls/work/modules/root_a/out/package.abi',out/'controls/package.abi')
    metadata=manifest_from_abi(out/'controls/package.abi')
    proof=audit((out/'controls/root_a.so').read_bytes(),metadata)
    for symbol in ('g5_p5_fibonacci',proof['entry']['rva_symbol']):
        build.command(out/'controls',symbol,[objdump,'-d','--disassemble='+symbol,out/'controls/root_a.so'])
    write(out/'controls/workload-admission.json',proof)
    timing.prepare(out/'timer')
    write(out/'manifest.json',dict(source_sha256=sha(directory/'source/source.json'),
        calibration_policy=calibration_policy.policy(report_only=True),
        files={p.relative_to(out).as_posix():sha(p) for p in out.rglob('*') if p.is_file()
               and 'work' not in p.relative_to(out).parts},
        interpretation='production clean and reclaim-off use the same source, guest, Kernel and runtime configuration'))


def request(directory,job):
    out=directory/'calibration-build';work=job['workload']
    req=make_request(out,job['arm'],'r06-g5-control-'+job['slug'],job['argument'],diagnostic=False,
        control=(out/'controls',work) if work!='G5' else None,repetitions=103)
    req['steps']=req['steps'][:3+job['steady']]
    return req


def execute(directory,profile='quick'):
    directory=Path(directory).resolve();out=directory/('calibration-'+profile);out.mkdir();cpu=selected_cpu()
    manifest=read(directory/'calibration-build/manifest.json')
    write(out/'plan.json',dict(jobs=jobs(profile),profile=profile,cpu=cpu,host=topology(cpu),
        **({'calibration_policy':manifest['calibration_policy']} if 'calibration_policy' in manifest else {})))
    for job in jobs(profile):
        side=out/job['id'];side.mkdir();req=request(directory,job)
        (side/'request.json').write_text(json.dumps(req,sort_keys=True,separators=(',',':'))+'\n')
        timing.execute(directory/'calibration-build/timer',side,cpu)
        before=snapshot(cpu)
        build.command(side,'execute',['taskset','-c',str(cpu),directory/'calibration-build'/job['arm']/'driver',
            '--workload-sequence',side/'request.json',side/'output.json'],env=execution_environment(),inherit=False)
        write(side/'host.json',dict(before=before,after=snapshot(cpu)))
    result=verify(directory,profile);write(out/'verification.json',result);return result


def verify(directory,profile='quick',*,original_directory=None,artifact_resolver=Path):
    directory=Path(directory).resolve();out=directory/('calibration-'+profile);builddir=directory/'calibration-build'
    original=directory if original_directory is None else Path(original_directory)
    require(original.is_absolute() and '..' not in original.parts,'invalid G5 original run location')
    manifest=read(builddir/'manifest.json')
    require(sha(directory/'source/source.json')==manifest['source_sha256'],'G5 calibration source identity differs')
    require(all(sha(builddir/n)==h for n,h in manifest['files'].items()),'G5 calibration artifact changed')
    for arm in ARMS:
        artifacts=read(builddir/arm/'artifacts.json')
        require(set(artifacts)=={'bpa','kernel','driver','guard'} and all(
            sha(artifact_resolver(item['path']))==item['sha256'] for item in artifacts.values()),
            'G5 calibrated runtime input changed')
        require(artifacts['driver']==dict(path=str(original/'calibration-build'/arm/'driver'),
                    sha256=sha(builddir/arm/'driver')), 'G5 calibrated driver differs from build')
    from t6_scan import manifest_from_abi
    from e07_g5_control_code import audit
    require(audit((builddir/'controls/root_a.so').read_bytes(),manifest_from_abi(builddir/'controls/package.abi'))==
            read(builddir/'controls/workload-admission.json'),'G5 runtime arithmetic proof differs from linked ELF/ABI')
    plan=read(out/'plan.json');require(plan['jobs']==jobs(profile),'G5 control population changed')
    require(plan.get('calibration_policy')==manifest.get('calibration_policy'),'G5 calibration policy changed')
    if 'calibration_policy' in plan:
        calibration_policy.validate(plan['calibration_policy'])
    rows=[];instances=set();inputs={};semantics={}
    for job in jobs(profile):
        side=out/job['id'];req=read(side/'request.json');expected=request(directory,job)
        if job['workload']!='G5':
            expected['bpa']=str(original/'calibration-build/controls/minimal-fib.bpa')
        require(req==expected,'G5 calibration request differs from declared workload')
        for key,argv in (
            ('clock',['taskset','-c',str(plan['cpu']),str(original/'calibration-build/timer/clock')]),
            ('execute',['taskset','-c',str(plan['cpu']),str(original/'calibration-build'/job['arm']/'driver'),
                '--workload-sequence',str(original/out.name/job['id']/'request.json'),str(original/out.name/job['id']/'output.json')])):
            command=read(side/(key+'.command.json'))
            require(command['argv']==argv and command['exit_code']==0 and command['outcome']=='finished',
                    'G5 calibrated invocation or timer command differs')
        checked=verify_output(side,builddir,job['arm'],diagnostic=False,control=job['workload'] if job['workload']!='G5' else None)
        raw=checked['raw'];pid=raw['process_instance_id'];require(pid not in instances,'G5 calibration process reused');instances.add(pid)
        key=job['workload'];require(inputs.setdefault(key,sha(side/'request.json'))==sha(side/'request.json'),'G5 calibration bytes vary by arm/block')
        require(semantics.setdefault(key,checked['projections'])==checked['projections'],'G5 current-control semantics/Gas/Fee differ')
        require(len(checked['services'])==3+job['steady'],'G5 calibration population differs')
        steady=checked['services'][3:];timer=timing.verify(side,steady)
        for state in read(side/'host.json').values():check_snapshot(plan['host'],state)
        rows.append(dict(job=job,median_ns=statistics.median(steady),projection=checked['projections'],timer=timer))
    result=dict(status='DEVELOPMENT_ONLY',sequences=len(rows))
    if profile=='paper':
        result.update(analyze_calibration(rows, plan['calibration_policy']))
    return dict(result,source_scope=manifest['interpretation'],formal_sampling=False)


def analyze_calibration(rows, policy):
    by_id = {row['job']['id']: row for row in rows}
    expected = jobs('paper')
    require(len(rows) == len(expected) and set(by_id) == {job['id'] for job in expected},
            'G5 requires all paired same-source calibration sequences')
    by_cell = {(r['job']['workload'], r['job']['block'], r['job']['arm']): r for r in rows}
    comparisons = []
    for workload, _, _ in WORK:
        pairs = []
        for block in range(10):
            clean, reclaim = (by_cell[workload, block, arm] for arm in ARMS)
            require(clean['projection'] == reclaim['projection'], 'G5 calibration semantic/Gas mismatch')
            a, b = clean['median_ns'], reclaim['median_ns']
            pairs.append(dict(block=block, baseline_ns=a, candidate_ns=b, delta_ns=b-a, percent=100*(b/a-1)))
        delta = paired([p['delta_ns'] for p in pairs], True)
        low, high = delta['ci95']
        comparisons.append(dict(group='gate-calibration', workload=workload, pairs=pairs,
            delta_ns=delta, percent=paired([p['percent'] for p in pairs], True),
            status='PASS' if low <= 0 <= high else 'HOLD'))
    return dict(calibration_policy.assess(comparisons, policy),
                calibration_transactions=sum(3 + r['job']['steady'] for r in rows), formal_treatment_samples=0)
