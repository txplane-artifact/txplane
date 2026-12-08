"""Same-source G7 production and transaction-VM calibration on seven workloads."""
from pathlib import Path
import shutil
import statistics
import time
import calibration_policy

import e07_r06_build as build
from e05_experiment import read, require, write
from e07_build import sha
from e07_stats import paired
from e07_g7_contract import scenes
from e07_g7_oracle import BOUND_REQUEST, semantic_projection
from e07_g7_build import RECIPE, expected_compiled, check_build
from e07_oracle import verify_sequence
from execution_protocol import execution_environment
from performance_host import selected_cpu, topology, snapshot
from process_budget import run

SCHEMA = 'txplane.r06.g7-calibration.v4'
PREVIOUS_SCHEMA = 'txplane.r06.g7-calibration.v3'
# The private-reset receipt encodes T-off as dirty-off.
ARMS = ('clean', 'dirty-off')
WORKLOADS = (('minimal','store',0), ('fib10','store',0),
             ('private-reset','resident',16), ('private-reset','store',16),
             ('scale-1','organization',0), ('scale-64','organization',0), ('depth-4','organization',0))


def jobs(profile):
    require(profile in ('quick','paper'), 'G7 unknown calibration profile')
    paper = profile == 'paper'
    return [dict(id=f'{workload}-{path}-{block:02}-{arm}', group='calibration',
                 variant=arm, block=block, workload=workload, path=path, business_pages=pages,
                 scenario='normal', warmup_transactions=2 if paper else 0, measured_transactions=100 if paper else 1)
            for workload,path,pages in WORKLOADS for block in range(12 if paper else 1)
            for arm in (ARMS if block % 2 == 0 else ARMS[::-1])]


def statistics_for(samples):
    by_id = {s['job']['id']: s for s in samples}
    expected = jobs('paper')
    require(len(samples) == len(expected) and set(by_id) == {j['id'] for j in expected},
            'G7 calibration missing or duplicate paired blocks')
    results = []
    for workload, path, _ in WORKLOADS:
        pairs = []
        for block in range(12):
            clean, treatment = (by_id[f'{workload}-{path}-{block:02}-{arm}'] for arm in ARMS)
            def median(sample, clock):
                return statistics.median(r[clock] for r in sample['transactions'] if r['role']=='measure')
            a, b = (median(s, 'service_ns') for s in (clean, treatment))
            ac, bc = (median(s, 'thread_cpu_ns') for s in (clean, treatment))
            pairs.append(dict(block=block, baseline_ns=a, candidate_ns=b, delta_ns=b-a,
                              change_percent=100*(b/a-1), thread_cpu_delta_ns=bc-ac,
                              thread_cpu_change_percent=100*(bc/ac-1)))
        row = dict(workload=workload, path=path, group='gate-calibration', baseline=ARMS[0],
                   candidate=ARMS[1], pairs=pairs)
        for key in ('delta_ns','change_percent','thread_cpu_delta_ns','thread_cpu_change_percent'):
            row[key] = paired([p[key] for p in pairs], True, expected_blocks=12)
        low, high = row['delta_ns']['ci95']
        row['status'] = 'PASS' if low <= 0 <= high else 'HOLD'
        results.append(row)
    return results


def prepare(directory,release,profile='quick'):
    directory=Path(directory).resolve();release=Path(release).resolve();directory.mkdir()
    require(check_build(release)['schema']==RECIPE, 'G7 source calibration needs the current registered-type release')
    build.fixture(directory/'fixture','contract-examples/txplane_private_reset',('private_reset','reset_driver'),
                  kernel=release/'kernel/kernel.elf')
    for name,origin in (('clean',release/'clean-off/driver'),('dirty-off',release/'T-off/driver')):
        (directory/name).mkdir();shutil.copy2(origin,directory/name/'driver')
    shutil.copy2(release/'guest/guest.bpa',directory/'organization.bpa')
    cpu=selected_cpu()
    write(directory/'plan.json',dict(schema=SCHEMA,profile=profile,jobs=jobs(profile),cpu=cpu,
        calibration_policy=calibration_policy.policy(report_only=True),
        host=dict(topology=topology(cpu)),release_manifest_sha256=sha(release/'manifest.json'),
        drivers={arm:sha(directory/arm/'driver') for arm in ARMS},
        interpretation='production clean and T-off share their source, Kernel and guest artifacts',
        artifacts={name:sha(directory/name) for name in ('organization.bpa','fixture/kernel.elf','fixture/guest.bpa')}))


def request(directory,job,plan):
    def artifact(name):return dict(path=str(directory/name),sha256=plan['artifacts'][name])
    common=dict(sequence_id=job['id'],kernel=artifact('fixture/kernel.elf'),scenario='normal',
        warmup_transactions=job['warmup_transactions'],measured_transactions=job['measured_transactions'])
    if job['path']=='organization':
        scene=next(s for s in scenes() if s['id']==job['workload'])
        require(scene['semantic']=='ro' and scene['write_pages']==0, 'G7 calibration requires a read-only organization control')
        return dict(common,schema=BOUND_REQUEST,bpa=artifact('organization.bpa'),
                    diagnostics=False,grant_boundary=0,**{k:v for k,v in scene.items() if k!='id'})
    return dict(common,schema='txplane.private-reset.request.v1',bpa=artifact('fixture/guest.bpa'),
                **{k:job[k] for k in ('path','workload','business_pages')})


def execute(directory, *, release=None):
    directory=Path(directory).resolve();plan=read(directory/'plan.json');cpu=plan['cpu']
    for job in plan['jobs']:
        side=directory/'raw'/job['id'];side.mkdir(parents=True)
        req=request(directory,job,plan);write(side/'request.json',req);driver=directory/job['variant']/'driver'
        require(sha(driver)==plan['drivers'][job['variant']],'G7 calibration driver changed')
        argv=list(map(str,['taskset','-c',cpu,'prlimit','--as=4294967296',driver,
            '--execution-organization-sequence' if job['path']=='organization' else '--private-reset-sequence',
            side/'request.json',side/'result.json']))
        before=snapshot(cpu);start=time.monotonic_ns()
        with (side/'stdout.log').open('x') as out,(side/'stderr.log').open('x') as err:
            code,seconds,outcome=run(argv,cwd=build.ROOT,env=execution_environment(),stdout=out,stderr=err,timeout=300)
        write(side/'attempt.json',dict(job=job,argv=argv,cpu=cpu,driver_sha256=sha(driver),exit_code=code,
            outcome=outcome,seconds=seconds,elapsed_ns=time.monotonic_ns()-start,host_before=before,host_after=snapshot(cpu)))
        require(code==0 and outcome=='finished','G7 calibration execution failed; retain run')
    result=verify(directory,release=release);write(directory/'verification.json',result);return result


def verify(directory, *, release=None):
    from performance_host import check_snapshot
    directory=Path(directory).resolve();plan=read(directory/'plan.json')
    require(plan['schema'] in (SCHEMA, PREVIOUS_SCHEMA),'unknown G7 calibration schema')
    require(plan['calibration_policy'] == calibration_policy.policy(report_only=plan['schema'] == SCHEMA),
            'G7 frozen calibration policy differs')
    require(plan['jobs']==jobs(plan['profile']),'G7 R06 calibration population differs')
    require(set(plan['drivers']) == set(ARMS) and
            set(plan['artifacts']) == {'organization.bpa','fixture/kernel.elf','fixture/guest.bpa'},
            'G7 calibration artifact or driver set differs')
    require(all(sha(directory/name)==h for name,h in plan['artifacts'].items()),'G7 calibration guest changed')
    if release is not None:
        release=Path(release)
        manifest=check_build(release)
        require(sha(release/'manifest.json')==plan['release_manifest_sha256'] and
                manifest['variants']['clean-off']['sha256']==plan['drivers']['clean'] and
                manifest['variants']['T-off']['sha256']==plan['drivers']['dirty-off'] and
                manifest['components']['guest']['artifacts']['guest.bpa']==plan['artifacts']['organization.bpa'] and
                manifest['components']['kernel']['artifacts']['kernel.elf']==plan['artifacts']['fixture/kernel.elf'],
                'G7 calibration binaries or workload differ from the supplied release')
    current_fixture=read(directory/'fixture/manifest.json')
    require(current_fixture['project']=='contract-examples/txplane_private_reset' and
            current_fixture['members']==['private_reset','reset_driver'] and
            current_fixture['artifacts']['kernel.elf']==plan['artifacts']['fixture/kernel.elf'] and
            current_fixture['artifacts']['guest.bpa']==plan['artifacts']['fixture/guest.bpa'] and
            all(sha(directory/'fixture'/n)==h for n,h in current_fixture['artifacts'].items()) and
            sha(directory/'fixture/source/source.json')==current_fixture['source_sha256'],
            'G7 private-reset calibration fixture differs')
    if release is not None:
        require(current_fixture['source_sha256']==sha(release/'provenance/source.json'),
                'G7 private-reset fixture and release source differ')
    samples=[];business={};instances=set()
    for job in plan['jobs']:
        side=directory/'raw'/job['id'];req=read(side/'request.json');raw=read(side/'result.json');attempt=read(side/'attempt.json')
        # Paths are historical request bytes; relocation checks use bundle-local artifacts.
        expected=request(directory,job,plan)
        for key in ('bpa','kernel'):expected[key]['path']=req[key]['path']
        require(req==expected,'G7 calibration request differs from frozen workload')
        driver=directory/job['variant']/'driver'
        require(raw['request_sha256']==sha(side/'request.json') and raw['driver_sha256']==sha(driver)==plan['drivers'][job['variant']],
                'G7 calibration source/driver/request mismatch')
        for key in ('host_before','host_after'):check_snapshot(plan['host']['topology'],attempt[key])
        require(attempt['exit_code']==0 and attempt['outcome']=='finished','G7 calibration failed')
        require(attempt['job']==job and attempt['cpu']==plan['cpu'] and attempt['driver_sha256']==sha(driver),
                'G7 calibration attempt identity differs')
        instance = raw.get('process_instance_id')
        require(instance and instance not in instances, 'G7 calibration missing or repeated process identity')
        instances.add(instance)
        clock=raw['measurement']['calibration'];steady=[r for r in raw['transactions'] if r['role']=='measure']
        require(clock['samples']==128 and all(len(clock[k])==128 and all(type(v) is int and v>=0 for v in clock[k])
            for k in ('wall_bracket_ns','thread_cpu_bracket_ns','empty_loop_ns')), 'G7 incomplete clock calibration')
        require(len(steady)==job['measured_transactions'] and all(type(r[k]) is int and r[k]>0 for r in steady
            for k in ('service_ns','thread_cpu_ns')), 'G7 invalid steady clock population')
        require(max(statistics.median(clock['wall_bracket_ns'])/min(r['service_ns'] for r in steady),
            statistics.median(clock['thread_cpu_bracket_ns'])/min(r['thread_cpu_ns'] for r in steady))<=.1,
            'G7 calibration below original clock qualification threshold')
        if job['path']=='organization':
            mode='T' if job['variant']=='dirty-off' else 'clean'
            require(raw['compiled']==expected_compiled(mode,'off') and all(raw[k+'_sha256']==req[k]['sha256'] for k in ('bpa','kernel')),
                    'G7 calibration compiled identity differs')
            canonical=semantic_projection(raw,req,require_type_capacity=True)
            sample=dict(job=job,**{k:raw[k] for k in ('transactions','measurement','process_memory')})
        else:
            binding=dict(variants={job['variant']:dict(sha256=sha(driver))},files={
                'guest/private-reset.bpa':req['bpa']['sha256'],'guest/kernel.elf':req['kernel']['sha256']})
            sample=verify_sequence(side,job,binding,plan);canonical=[r['semantics'] for r in sample['transactions']]
        key=job['workload'],job['path'],job['block']
        require(business.setdefault(key,canonical)==canonical,'G7 clean/T business or gas changed')
        samples.append(sample)
    result=dict(status='DEVELOPMENT_ONLY', comparisons=[], sequences=len(samples),
                process_identity=dict(supervised_launches=len(samples),raw_nonces=len(instances)),
                interpretation=plan['interpretation'])
    if plan['profile']=='paper':
        result.update(calibration_policy.assess(statistics_for(samples), plan['calibration_policy']))
    return result
