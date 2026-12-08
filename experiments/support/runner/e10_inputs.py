"""Source-built E10 guests and frozen inputs; generation is real serial execution.

This stage holds the common activity lock. It prepares training and measurement
inputs, never admits performance or substitutes a generator receipt for the
later serial/parallel and independent workload predicates.
"""
import json
import os
from pathlib import Path
import shutil

from build_storage import record_source, source_identity, source_layout, verify_provenance
from configured_build import options
from e07_build import HOST_PROFILE_ARGS, _check_compiler_settings
from e07_r06_build import fixture, command
from e10_contract import require
from e10_equivalence import cases, legacy
from e10_native import invoke, write, physical_cpus
from e10_provenance import sha, read
from performance_host import exclusive

FIXTURES={
    'minimal':('txplane_perf_sensitive',('bench','state','depth0','depth1','depth2','depth3')),
    'update':('txplane_perf_sensitive',('parallel_update',)),
    'foundation':('txplane_foundation_acceptance',('root_a','worker_b')),
    'fib':('txplane_fib_entry1',('fib',)),
    'create':('txplane_t7_object_effect_probe',('object_effect_probe',)),
}
OBJECT_BYTES=4096
HOT_OBJECTS=4


def fixture_for(workload):
    if workload.startswith('foundation'):return 'foundation'
    if workload=='fib10':return 'fib'
    if workload.startswith('create'):return 'create'
    if workload.startswith('transfer') or workload in ('minimal','ipc-forward','callback-failure'):return 'minimal'
    return 'update'


def schedule(root,profile):
    require(profile in ('quick','paper'),'unknown E10 input profile')
    count=16 if profile=='quick' else 2000
    jobs=[]
    for workload in ('minimal','object-update'):
        jobs.append(dict(id='train-'+workload,purpose='training',workload=workload,count=2000,seed=1847,
                         conflict_rate='0',version_mode='ordered-version',shared_gas='false'))
    for label,workload,rate in [('minimal-p0','minimal','0'),*[('object-update-p'+p,'object-update',p) for p in ('0','0.25','0.5','0.75','1')]]:
        jobs.append(dict(id=label,purpose='measurement',workload=workload,count=count,seed=42,
                         conflict_rate=rate,version_mode='ordered-version',shared_gas='false'))
    regular=legacy(root,'acceptance');processes=legacy(root,'process-acceptance')
    for name in cases(root):
        overrides=dict(zip(regular.CASES.get(name,[])[::2],regular.CASES.get(name,[])[1::2]))
        overrides.update(processes.CASES.get(name,{}))
        value=dict(workload=name,count=12,seed=43,conflict_rate='0.5',version_mode='ordered-version',shared_gas='false')
        if name=='minimal':value['conflict_rate']='0'
        for flag,item in overrides.items():value[flag[2:].replace('-','_')]=item
        if name in ('single-hotspot','shared-version'):value['hot_objects']=1
        jobs.append(dict(id='semantic-'+name,purpose='semantic',case=name,**value))
    return jobs


def generator_command():
    return ['cargo','build',*HOST_PROFILE_ARGS,'-vv','--release','--offline','--locked',
          '-p','txplane-chain','--no-default-features','--features','software-mmu-only',
          '--bin','txplane-parallel-bench','--message-format=json-render-diagnostics']


def build_generator(root,out):
    target=root/'target/e10-input-generator'
    env=dict(CARGO_TARGET_DIR=str(target),CARGO_NET_OFFLINE='true',RUSTUP_AUTO_INSTALL='0')
    argv=generator_command()
    from component_reuse import acquire
    out.mkdir(parents=True,exist_ok=True)
    def produce():
        command(out,'build',argv,root=root,env=env)
        records=[json.loads(line) for line in (out/'build.stdout').read_text().splitlines() if line.startswith('{')]
        executable=[r['executable'] for r in records if r.get('reason')=='compiler-artifact'
                    and r['target']['name']=='txplane-parallel-bench' and r.get('executable')]
        require(len(executable)==1,'one generator executable required')
        shutil.copy2(executable[0],out/'driver')
    acquire(root,'e10-input-generator',['chain/txplane-chain/Cargo.toml'],dict(argv=argv),
        {n:out/n for n in ('driver','build.stdout','build.stderr','build.command.json')},produce,
        compiler_target=target,receipt=out/'reuse.json')
    records=[json.loads(line) for line in (out/'build.stdout').read_text().splitlines() if line.startswith('{')]
    artifacts=[r for r in records if r.get('reason')=='compiler-artifact']
    actual={r['target']['name']:r['features'] for r in artifacts if r['target']['name'] in ('txplane_chain','riscv32_vm','txplane_abi')}
    from performance.quick_perf_driver import check_features
    check_features(actual,memory_backend='software-mmu')
    _check_compiler_settings(out/'build.stderr',{'txplane_chain','riscv32_vm','txplane_parallel_bench'})
    executable=[r['executable'] for r in artifacts if r['target']['name']=='txplane-parallel-bench' and r.get('executable')]
    require(len(executable)==1,'one generator executable required')
    write(out/'build.json',dict(features=actual,binary_sha256=sha(out/'driver'),options=options(root,dict(pgo=False))))
    return out/'driver'


def prepare(root,out,profile):
    root,out=Path(root).resolve(),Path(out).resolve()
    require(not out.exists() and out.is_relative_to(root),'fresh local E10 input destination required')
    with exclusive():
        out.mkdir(parents=True);source=record_source(root,out/'source')
        from txplane_config.integration import project
        runtime=project(root);write(out/'runtime.json',runtime)
        jobs=schedule(root,profile);write(out/'schedule.json',dict(profile=profile,jobs=jobs))
        artifacts=out/'fixtures';artifacts.mkdir()
        kernel=None
        for name,(project_name,members) in FIXTURES.items():
            fixture(artifacts/name,'contract-examples/'+project_name,members,kernel=kernel)
            if kernel is None:kernel=artifacts/name/'kernel.elf'
        binary=build_generator(root,out/'generator');cpu=physical_cpus(1)[0]['cpu'];rows=[]
        for job in jobs:
            folder=out/'inputs'/job['id'];input_path=folder/'input.json'
            selected=artifacts/fixture_for(job['workload'])/'guest.bpa'
            argv=['generate','--input',input_path,'--kernel',kernel,'--bpa',selected,
                  '--object-bytes',str(OBJECT_BYTES),'--hot-objects',str(job.get('hot_objects',HOT_OBJECTS))]
            for field in ('workload','count','seed','conflict_rate','version_mode','shared_gas'):
                argv+=['--'+field.replace('_','-'),str(job[field])]
            from component_reuse import acquire
            acquire(root,'e10-frozen-input',[],
                dict(job=job,generator=sha(binary),kernel=sha(kernel),bpa=sha(selected),
                     runtime=sha(out/'runtime.json'),object_bytes=OBJECT_BYTES),
                {n:folder/n for n in ('input.json','command.json','stdout.log','stderr.log','exit.json','process.json','host.json')},
                lambda:invoke(root,binary,argv,folder,[cpu],runtime=out/'runtime.json',timeout=3600),
                report={'toolchains':{},'linker':{}},receipt=folder/'reuse.json')
            frozen=read(input_path)
            require(frozen['manifest']['schema']=='ENG-002/defined-writers-v3','generated input schema differs')
            rows.append(dict(job=job,file=str(input_path.relative_to(out)),sha256=sha(input_path),
                             kernel_sha256=sha(kernel),bpa_sha256=sha(selected)))
            write(out/'inputs.json',rows)
            print('E10 input',job['id'],flush=True)
        require(source_identity(root)==source['files'] and source_layout(root)==source['layout'],
                'E10 input source changed')
        write(out/'complete.json',dict(status='PASS',profile=profile,inputs=len(rows),formal_sampling=False))
        return verify(out,source)


def verify(out,source, *, root=None):
    out=Path(out);observed=verify_provenance(out/'source')
    from source_applicability import require_applicable, ROOT
    root=ROOT if root is None else Path(root)
    applicability=require_applicable(observed,source,'e10-inputs',root=root)
    for name,(project_name,members) in FIXTURES.items():
        folder=out/'fixtures'/name;manifest=read(folder/'manifest.json')
        fixture_source=verify_provenance(folder/'source')
        require(fixture_source['files']==observed['files'] and fixture_source['layout']==observed['layout']
                and sha(folder/'source/source.json')==manifest['source_sha256'],
                'guest fixture source differs')
        require(manifest['project']=='contract-examples/'+project_name and manifest['members']==list(members),
                'guest fixture member selection differs')
        for name,digest in manifest['artifacts'].items():
            require('/' not in name and sha(folder/name)==digest,'guest artifact changed')
        for record in folder.glob('*.command.json'):
            row=read(record);require(row['exit_code']==0 and row['outcome']=='finished','guest build failed')
    generator=read(out/'generator/build.json')
    require(sha(out/'generator/driver')==generator['binary_sha256'],'input generator changed')
    command=read(out/'generator/build.command.json')
    require(command['argv']==generator_command() and command['exit_code']==0 and command['outcome']=='finished',
            'input generator compiler recipe differs or failed')
    index=read(out/'inputs.json');plan=read(out/'schedule.json')
    require(plan['jobs']==schedule(root,plan['profile']), 'input generation protocol/parameters/seeds differ')
    require([row['job'] for row in index]==plan['jobs'],'input plan incomplete or reordered')
    for row in index:
        file=Path(row['file']);require(not file.is_absolute() and '..' not in file.parts,'invalid input path')
        path=out/file;frozen=read(path)
        require(sha(path)==row['sha256'],'frozen input bytes changed')
        manifest=frozen['manifest'];cfg=manifest['config'];job=row['job']
        require(len(frozen['ordered_transactions'])==job['count']==cfg['count'] and cfg['workload']==job['workload']
                and cfg['seed']==job['seed'] and cfg['object_bytes']==OBJECT_BYTES and cfg['hot_objects']==job.get('hot_objects',HOT_OBJECTS)
                and cfg['conflict_rate']==float(job['conflict_rate'])
                and cfg['shared_gas']==(job['shared_gas']=='true') and cfg['version_mode']==job['version_mode'],
                'input condition differs from schedule')
        require(manifest['kernel_sha256']==row['kernel_sha256']==sha(out/'fixtures/minimal/kernel.elf')
                and manifest['bpa_sha256']==row['bpa_sha256']==sha(out/'fixtures'/fixture_for(job['workload'])/'guest.bpa'),
                'guest artifact input identity differs')
        require(read(path.parent/'exit.json')['returncode']==0 and
                read(path.parent/'command.json')['binary_sha256']==generator['binary_sha256'],'input generator failed or changed')
    result=dict(status='PASS',inputs=len(index),scope='source-built and frozen generation only; native differential gates pending')
    if any(observed[k]!=source[k] for k in ('files','layout','base_commit')):
        result['source_applicability']=applicability
    return result
