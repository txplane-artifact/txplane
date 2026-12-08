"""Release G7 semantic matrix, including real Coin lifetimes and final CHECK.

Uses the same frozen drivers as the main matrix. This gate does not qualify
performance, clean calibration, physical resource accounting or paper evidence.
"""
from configured_build import environment as configured_environment
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

from build_storage import record_source, seal_inputs, source_identity, verify_inputs, verify_provenance
from build_workspace import prepare_guest
from e05_experiment import inventory, read, require, write
from e07_g7_build import Components, check_build, preflight, sha
from e07_g7_contract import MODES, PROBES, compiled
from e07_g7_experiment import copy_build, replay_inputs
from e07_g7_lifecycle import semantic_projection as lifecycle_projection
from e07_g7_oracle import BOUND_REQUEST, BOUND_SEQUENCE, invocation_counts, request_schema, semantic_projection
from e07_r06_contract import grant_calls
from e07_g7_resources import verify_resource_sequence
from execution_protocol import execution_environment
from g7_capacity import cases
from performance_host import check_snapshot, exclusive, selected_cpu, snapshot, topology
from process_budget import run

PROJECT = 'contract-examples/txplane_execution_lifecycle'
GUARD = 'contract-examples/txplane_perf_sensitive/security-modules'
SEMANTIC_CONTRACT = 'txplane.e07.g7.semantic-coverage.v3'
REQUIRED_COVERAGE = {'defining-writer-32': ('organization', 'rw-max-32'), 'illegal-jump': ('lifecycle', 11), 'call-enter-deny': ('lifecycle', 12)}


def prepare_fixture(root, directory, kernel, *, lease=None):
    root, directory, kernel = Path(root).resolve(), Path(directory).resolve(), Path(kernel).resolve()
    directory.mkdir()
    report = preflight(root)
    context = Components(root, report)
    compiler = root/'target/g7-release-compiler'
    metadata = report['toolchains']['metadata']
    env = os.environ | dict(CARGO_NET_OFFLINE='true', RUSTUP_AUTO_INSTALL='0', GEN_CONTRACT_META_NO_INSTALL='1', GEN_CONTRACT_META_LOCKED='1', RISCV_TOOLCHAIN_MODE='check',
        GEN_CONTRACT_META_RUSTC=metadata['rustc']['path'], GEN_CONTRACT_META_CARGO=metadata['cargo']['path'],
        GEN_CONTRACT_META_BUILD_TARGET_DIR=str(compiler/'metadata'),
        RUST_BPA_PACK_BUILD_TARGET_DIR=str(compiler/'packer'))
    commands = []
    def command(argv, cwd=root):
        argv = list(map(str, argv)); name = f'build-{len(commands):02}.log'
        with (directory/name).open('x') as stream:
            code, seconds, outcome = run(argv, cwd=cwd, env=configured_environment(root, argv, env, cwd=cwd), stdout=stream,
                stderr=subprocess.STDOUT, timeout=1800)
        commands.append(dict(argv=argv, cwd=str(cwd), log=name, code=code, seconds=seconds, outcome=outcome))
        write(directory/'commands.json', commands)
        require(code == 0 and outcome == 'finished', 'G7 lifecycle fixture build failed: '+name)
    def produce():
        workspace = prepare_guest(root, root/PROJECT, directory/'work')
        members = ('g7_lifecycle_a', 'g7_lifecycle_b', 'g7_lifecycle_c')
        for member in members:
            module = workspace/'modules'/member
            command(['make','-f',root/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',
                f'PROJECT_NAME={member}',f'SDK_ROOT={root}/sdk-and-tools',f'MAKEFILE_DIR={module}/',
                'CARGO_FLAGS=--offline --locked','artifacts'],module)
        pack = root/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh'
        command(['sh',pack,'pack',*[a for member in members for a in ('--module',workspace/'modules'/member)],
            '-o',directory/'guest.bpa'])
        command(['sh',pack,'verify','-i',directory/'guest.bpa'])
        target = compiler/'guards'
        command(['cargo','+nightly-2025-11-25','build','--release','--locked','--offline','--target',
            '.platform/riscv32im-unknown-linux-musl.json','--target-dir',target,'-p','cost_guard'],root/GUARD)
        shutil.copy2(target/'riscv32im-unknown-linux-musl/release/libcost_guard.so',directory/'cost_guard.elf')
        command(['cargo','run','--offline','--locked','--quiet','--manifest-path',root/'sdk-and-tools/Cargo.toml',
            '--target-dir',compiler/'module-packer','-p','txplane-kernel-module','--bin','txplane-security-pack',
            '--','pack','--input',directory/'cost_guard.elf','--output',directory/'effect_guard.txar',
            '--module-id','49','--hook-mask','4','--stack-budget','1024','--error-code','77',
            '--config-hex','00000000','--target-profile','stable-v1','--kernel',kernel],root/'sdk-and-tools')
        command(['cargo','run','--offline','--locked','--quiet','--manifest-path',root/'sdk-and-tools/Cargo.toml',
            '--target-dir',compiler/'module-packer','-p','txplane-kernel-module','--bin','txplane-security-pack',
            '--','pack','--input',directory/'cost_guard.elf','--output',directory/'call_guard.txar',
            '--module-id','49','--hook-mask','1','--stack-budget','1024','--error-code','77',
            '--config-hex','01000000','--target-profile','stable-v1','--kernel',kernel],root/'sdk-and-tools')
    manifests = [PROJECT+'/Cargo.toml', GUARD+'/Cargo.toml',
        'sdk-and-tools/tools/source/gen_contract_meta/Cargo.toml',
        'sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml',
        'sdk-and-tools/crates/txplane-kernel-module/Cargo.toml']
    extra = (PROJECT, GUARD, 'contract-examples/txplane_foundation_acceptance/',
        'kernel/kernel_abi/src/l2/',
        'experiments/support/runner/e07_g7_semantics.py', 'experiments/support/runner/build_workspace.py',
        'experiments/support/runner/build_storage.py', 'experiments/support/runner/process_budget.py',
        'scripts/txplane_build_cache/', 'scripts/build_tools/check-build-toolchains.py')
    options = dict(kernel_sha256=sha(kernel), toolchains=report)
    names = ('guest.bpa','cost_guard.elf','effect_guard.txar','call_guard.txar','commands.json',
             *(f'build-{n:02}.log' for n in range(8)))
    key, inputs = context.identity('guest-g7-lifecycle-release', manifests, options, extra)
    with exclusive(lease=lease):
        context.acquire('guest-g7-lifecycle-release',manifests,options,
            {n:directory/n for n in names},produce,extra)
    write(directory/'manifest.json',dict(build_key=key,inputs=inputs,
        artifacts={n:sha(directory/n) for n in names},cache_records=context.records))


def jobs():
    return [dict(id=f'{family}-{case}-{mode}-{probe}',family=family,case=case,mode=mode,probe=probe)
        for probe in PROBES for mode in MODES for family, names in
        [('organization',[name for name,_ in cases()]),('lifecycle',list(range(13)))] for case in names]


def required_coverage(checks):
    """Derive coverage from verified jobs, never from a producer's PASS/count."""
    covered = {}
    for name, (family, case) in REQUIRED_COVERAGE.items():
        actual = sorted((c['job']['mode'], c['job']['probe']) for c in checks
                        if (c['job']['family'], c['job']['case']) == (family, case))
        require(actual == sorted((m, p) for m in MODES for p in PROBES),
                'G7 required semantic coverage missing or duplicated: ' + name)
        covered[name] = [m + '-' + p for m, p in actual]
    return covered


def require_semantic_coverage(semantic):
    require(semantic.get('status') == 'PASS' and semantic.get('semantic_matrix_pass') is True and
            semantic.get('semantic_contract') == SEMANTIC_CONTRACT and
            semantic.get('tested_sequences') == len(jobs()) and
            len(semantic.get('checks', [])) == len(jobs()), 'G7 semantic coverage contract incomplete')
    coverage = required_coverage(semantic['checks'])
    require(semantic.get('required_coverage') == coverage, 'G7 semantic coverage declaration differs')
    return coverage


def request_for(directory, job):
    directory = Path(directory).resolve()
    recorded = Path(read(directory/'run.json')['recorded_directory'])
    kernel = directory/'build/kernel/kernel.elf'
    kernel_path = str(recorded/'build/kernel/kernel.elf')
    if job['family'] == 'lifecycle':
        guest = directory/'fixture/guest.bpa'
        req = dict(schema='txplane.execution-lifecycle.request.v1', sequence_id='lifecycle-'+str(job['case']),
            bpa=str(recorded/'fixture/guest.bpa'),bpa_sha256=sha(guest),kernel=kernel_path,kernel_sha256=sha(kernel),
            scenario=job['case'],diagnostics=False)
        if job['case'] == 10:
            guard = directory/'fixture/effect_guard.txar'
            req['effect_guard'] = dict(path=str(recorded/'fixture/effect_guard.txar'),sha256=sha(guard))
        if job['case'] == 12:
            guard = directory/'fixture/call_guard.txar'
            req['call_guard'] = dict(path=str(recorded/'fixture/call_guard.txar'),sha256=sha(guard))
        return req
    guest = directory/'build/guest/guest.bpa'
    return dict(schema=request_schema(read(directory/'build/manifest.json')),sequence_id=job['case'],
        bpa=dict(path=str(recorded/'build/guest/guest.bpa'),sha256=sha(guest)),
        kernel=dict(path=kernel_path,sha256=sha(kernel)),
        semantic='ro',size=4096,calls=1,depth=2,write_pages=0,scenario='normal',
        warmup_transactions=0,measured_transactions=1,diagnostics=False,grant_boundary=0) | dict(cases())[job['case']]


def prepare(root, directory, build):
    root,directory = Path(root).resolve(),Path(directory).resolve()
    directory.mkdir(parents=True,exist_ok=False)
    source = record_source(root,directory)
    replay = seal_inputs(root,directory/'replay',replay_inputs(source['files']),source['files'])
    copy_build(build,directory/'build')
    prepare_fixture(root,directory/'fixture',directory/'build/kernel/kernel.elf')
    cpu = selected_cpu()
    metadata = dict(schema='txplane.e07.g7.semantic-run.v4',jobs=jobs(),cpu=cpu,topology=topology(cpu),
        organization_schema=BOUND_SEQUENCE,
        replay_inputs=replay,machine_id=sha(Path('/etc/machine-id')),recorded_directory=str(directory))
    write(directory/'run.json',metadata)
    names = ('source.json','source.patch','run.json','build/manifest.json','fixture/manifest.json')
    write(directory/'prepare.json',{n:sha(directory/n) for n in names})
    prepared(directory)


def prepared(directory):
    directory = Path(directory).resolve()
    seal = read(directory/'prepare.json')
    require(set(seal)=={'source.json','source.patch','run.json','build/manifest.json','fixture/manifest.json'} and
            all(sha(directory/n)==h for n,h in seal.items()),'G7 semantic preparation changed')
    source = verify_provenance(directory)
    metadata = read(directory/'run.json')
    require(metadata['schema'] == 'txplane.e07.g7.semantic-run.v4' and metadata['jobs'] == jobs(),
            'G7 semantic job inventory changed; use the archived oracle for historical jobs')
    require(metadata['organization_schema'] == BOUND_SEQUENCE, 'G7 deployed writer schema differs')
    require(Path(metadata['recorded_directory']).is_absolute(),'G7 invalid semantic run location')
    require(metadata['replay_inputs']==replay_inputs(source['files']),'G7 semantic replay inventory changed')
    verify_inputs(directory/'replay',metadata['replay_inputs'])
    manifest = check_build(directory/'build')
    require(set(manifest['variants'])=={'clean-off'}|{m+'-'+p for m in MODES for p in PROBES},
            'G7 semantic gate needs all 13 compiled artifacts')
    fixture = read(directory/'fixture/manifest.json')
    for component in [*manifest['components'].values(),fixture]:
        require(all(source['files'].get(n)==h for n,h in component['inputs']['files'].items()),
                'G7 semantic compilation source differs')
    require(fixture['inputs']['options']['kernel_sha256']==sha(directory/'build/kernel/kernel.elf') and
        all(sha(directory/'fixture'/n)==h for n,h in fixture['artifacts'].items()),'G7 lifecycle fixture changed')
    return metadata


def validate_activations(result, request, job):
    """Require actual USER admission counts, including rejection-before-target.

    Counts are replayed independently from trace events by the resource oracle.
    This additional workload check prevents a self-consistent resource trace
    from admitting a target that should have failed CALL_ENTER first.
    """
    if job['probe']=='off':return
    for row in result['transactions']:
        if row['role']=='deploy':continue
        if job['family']=='lifecycle':
            expected=2 if row['role']=='failure' and job['case'] in (*range(1,7),11,12) else 3
        elif row['role']=='failure':
            expected={'unauthorized':1,'frame-limit':65,
                      'grant-limit':grant_calls(request['grant_boundary'] + 1)
                      if request['grant_boundary'] else 0}.get(request['scenario'], 3 if request.get('schema') == BOUND_REQUEST and request.get('semantic') == 'rw' else 2)
        else:
            expected=invocation_counts(request,row['role'])[0]+1
        require(row['execution_resources']['counts'].get('frame.activate')==expected,
                'G7 USER activation count or admission timing differs: '+job['id']+'/'+row['role'])


def validate_result(directory, job):
    directory = Path(directory).resolve(); raw = directory/'raw'/job['id']
    req = read(raw/'request.json'); result = read(raw/'result.json')
    require(req==request_for(directory,job),'G7 semantic request changed')
    build = read(directory/'build/manifest.json')
    variant = build['variants'][job['mode']+'-'+job['probe']]
    require(result['compiled']==compiled(job['mode'],job['probe']) and
            result['driver_sha256']==variant['sha256'] and result['request_sha256']==sha(raw/'request.json'),
            'G7 semantic compiled/request binding differs')
    guest_hash = req['bpa_sha256'] if job['family']=='lifecycle' else req['bpa']['sha256']
    require(result['bpa_sha256']==guest_hash and result['kernel_sha256']==sha(directory/'build/kernel/kernel.elf'),
            'G7 semantic guest/Kernel differs')
    projection = lifecycle_projection(result,req) if job['family']=='lifecycle' else semantic_projection(
        result,req,require_type_capacity=True)
    resources = verify_resource_sequence(result,job['mode'],job['probe'])
    validate_activations(result,req,job)
    if job['probe'] != 'off':
        resources['count_signature'] = [dict(role=r['role'],counts=r['execution_resources']['counts'],
            peak=r['execution_resources']['peak']) for r in result['transactions'] if r['role']!='deploy']
        if build['schema'] not in ('txplane.e07.g7.build.v1','txplane.e07.g7.build.v2') and job['mode']=='T':
            require(all(not name.startswith('pool.') for row in resources['count_signature']
                        for name in row['counts']), 'G7 T executed a USER resource pool')
    return projection,resources


def compare(job, projection, resources, references):
    key = 'business',job['family'],job['case']
    if key in references:
        require(references[key]==projection,'G7 canonical semantic mismatch: '+job['id'])
    else:
        references[key] = projection
    if job['probe'] != 'off':
        key = 'counts',job['mode'],job['family'],job['case']
        signature = resources['count_signature']
        if key in references:
            require(references[key]==signature,'G7 count/trace resource mismatch: '+job['id'])
        else:
            references[key] = signature


def execute(root, directory):
    root,directory = Path(root).resolve(),Path(directory).resolve(); metadata = prepared(directory)
    require(str(directory)==metadata['recorded_directory'],'G7 semantic execution relocation requires fresh preparation')
    require(sha(Path('/etc/machine-id'))==metadata['machine_id'],'G7 semantic host differs')
    source = verify_provenance(directory)
    require(all(sha(root/n)==h for n,h in metadata['replay_inputs'].items()),'G7 verifier changed after prepare')
    artifacts = read(directory/'build/manifest.json')
    fixture = read(directory/'fixture/manifest.json')
    require(all(sha(root/n)==h for c in [*artifacts['components'].values(),fixture]
                for n,h in c['inputs']['files'].items()),'G7 semantic compiler inputs changed')
    references = {}
    with exclusive():
        for job in metadata['jobs']:
            raw = directory/'raw'/job['id']; record = directory/'records'/(job['id']+'.json')
            if record.exists():
                saved = read(record)
                require(saved['error'] is None and saved['files']==inventory(raw),
                        'G7 failed/modified semantic attempt retained; use a fresh run ID')
            else:
                raw.mkdir(parents=True,exist_ok=False);write(raw/'request.json',request_for(directory,job))
                driver = directory/'build'/artifacts['variants'][job['mode']+'-'+job['probe']]['driver']
                cpu = metadata['cpu']; before = snapshot(cpu);check_snapshot(metadata['topology'],before)
                argv = ['taskset','-c',str(cpu),'prlimit','--as=4294967296',str(driver),
                    '--execution-'+job['family']+'-sequence',str(raw/'request.json'),str(raw/'result.json')]
                print('G7 SEMANTIC',job['id'],flush=True)
                with (raw/'stdout.log').open('x') as stdout,(raw/'stderr.log').open('x') as stderr:
                    code,seconds,outcome = run(argv,cwd=root,env=execution_environment(),
                        stdout=stdout,stderr=stderr,timeout=300)
                after = snapshot(cpu)
                write(raw/'attempt.json',dict(job=job,argv=argv,code=code,seconds=seconds,outcome=outcome,
                    host_before=before,host_after=after))
                error = None
                try:
                    require(code==0 and outcome=='finished','G7 semantic execution failed')
                    check_snapshot(metadata['topology'],after)
                    validate_result(directory,job)
                except Exception as exc:
                    error = str(exc)
                write(record,dict(error=error,files=inventory(raw)))
                require(error is None,'G7 semantic failure retained: '+str(error))
            projection,resources = validate_result(directory,job)
            compare(job,projection,resources,references)
    require(source==verify_provenance(directory),'G7 semantic source binding changed')
    return verify(directory)


def verify(directory):
    directory = Path(directory).resolve();metadata = prepared(directory);references = {};checks = []
    require({p.name for p in (directory/'raw').iterdir()}=={j['id'] for j in metadata['jobs']} and
        {p.name for p in (directory/'records').iterdir()}=={j['id']+'.json' for j in metadata['jobs']},
        'G7 semantic matrix incomplete')
    for job in metadata['jobs']:
        raw = directory/'raw'/job['id']; record = read(directory/'records'/(job['id']+'.json'))
        require(record['error'] is None and record['files']==inventory(raw),'G7 semantic raw modified or failed')
        attempt = read(raw/'attempt.json')
        require(attempt['job']==job and attempt['code']==0 and attempt['outcome']=='finished',
                'G7 semantic attempt failed or relabelled')
        for when in ('host_before','host_after'):
            check_snapshot(metadata['topology'],attempt[when])
        projection,resources = validate_result(directory,job)
        compare(job,projection,resources,references)
        checks.append(dict(job=job,resources=resources,raw_sha256=sha(raw/'result.json')))
    return dict(schema='txplane.e07.g7.semantic-checks.v2',status='PASS',checks=checks,
        semantic_contract=SEMANTIC_CONTRACT,required_coverage=required_coverage(checks),
        tested_sequences=len(checks),semantic_matrix_pass=True,semantic_accepted=False,
        performance_accepted=False,
        pending=['component permission/isolation evidence binding','clean calibration','physical resource accounting'])


if __name__=='__main__':
    parser = argparse.ArgumentParser();parser.add_argument('action',choices=['prepare','run','verify'])
    parser.add_argument('directory',type=Path);parser.add_argument('--build',type=Path)
    args = parser.parse_args();root = Path(__file__).resolve().parents[3]
    if args.action=='prepare':
        require(args.build is not None,'G7 semantic prepare requires --build')
        prepare(root,args.directory,args.build)
    else:
        result = execute(root,args.directory) if args.action=='run' else verify(args.directory)
        write(args.directory/'checks.json',result)
        print(json.dumps({k:v for k,v in result.items() if k!='checks'},indent=2))
