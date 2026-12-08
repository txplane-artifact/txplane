"""Frozen, diagnostic-only Host artifact overrides; no production fallback."""
import json
from pathlib import Path
import shutil
from build_storage import verify_provenance, source_identity
from e05_experiment import read, require, write
from e07_build import sha, HOST_PROFILE_ARGS
from e07_r06_build import command
from e08_group_build import selection
from e08_group_contract import plan
from e07_g7_build import cargo_evidence
from e07_g7_contract import features, compiled
from execution_protocol import execution_environment

def affected(job):
    return job['backend']=='host-mmu' and job['probe'] in ('count','trace') and job['family'] in ('lifetime','lifecycle')

def key(job):
    return job['group']+'-'+job['variant']+'-'+job['probe']

def prepare(root, checkout, out):
    destination=out/'build/host-observers';destination.mkdir()
    source=verify_provenance(out/'host-observer-source')
    require(source_identity(checkout)==source['files'],'Host observer source changed')
    jobs=[j for j in plan()['jobs'] if affected(j)]
    representatives={key(j):j for j in jobs};drivers={}
    require(len(jobs)==20 and len(representatives)==12,'Host correction population changed')
    for name,job in sorted(representatives.items()):
        side=destination/name;side.mkdir()
        requested=(['host-mmu-only','e07-lifetime-'+job['variant'],'workload-measurement','e07-probe-'+job['probe']]
                   if job['family']=='lifetime' else features(job['variant'],job['probe'],backend='host-mmu'))
        argv=['cargo','build',*HOST_PROFILE_ARGS,'--release','--offline','--locked',
              '--no-default-features','--features',','.join(requested),'-p','txplane-chain',
              '--bin','txplane-contract-runner','--message-format=json-render-diagnostics']
        command(side,'build',argv,root=checkout,env=dict(CARGO_TARGET_DIR=str(root/'experiments/results/compiler-cache/r08-representatives/chain'),CARGO_NET_OFFLINE='true'))
        resolved,executable=selection(side/'build.stdout','txplane-contract-runner','host-mmu')
        shutil.copy2(executable,side/'driver')
        if job['family']=='lifecycle':
            cargo_evidence(side/'build.stdout',job['variant'],job['probe'],include_api=True,split_api=True,split_boundaries=True,backend='host-mmu')
            command(side,'capabilities',[side/'driver','--execution-organization-sequence','--capabilities'],root=checkout,env=execution_environment(),inherit=False)
            require(read(side/'capabilities.stdout')['compiled']==compiled(job['variant'],job['probe'],backend='host-mmu'),'Host organization capabilities differ')
        info=dict(features=requested,resolved=resolved,driver_sha256=sha(side/'driver'),source_commit=source['base_commit'],family=job['family'],variant=job['variant'],probe=job['probe'])
        write(side/'manifest.json',info);drivers[name]=info
        write(out/'build-progress.json',dict(completed=len(drivers),total=12,last=name))
    write(destination/'manifest.json',dict(schema='txplane.e08.host-observers.v1',source_commit=source['base_commit'],drivers=drivers,jobs={j['id']:key(j) for j in jobs}))
    require(source_identity(checkout)==source['files'],'Host observer source changed during build')
    return verify(out)

def verify(out):
    out=Path(out);base=verify_provenance(out);source=verify_provenance(out/'host-observer-source')
    proof=read(out/'host-observer-source-correction.json')
    require(proof['base_commit']==base['base_commit'] and proof['source_commit']==source['base_commit'] and
            not source['dirty'] and proof['production_runtime_changed'] is False and proof['experiment_diagnostic_code_changed'] is True,
            'Host observation source scope differs')
    expected=dict(base['files'])
    names={'chain/txplane-chain/src/vm/backends/txplane_rv32/interpreter.rs','vm/riscv32_vm/src/core/memory_view.rs','vm/riscv32_vm/src/core/vm_state.rs'}
    require(set(proof['changed_files'])==names and sha(out/'host-observer-source.patch')==proof['patch_sha256'],'Host observation patch scope differs')
    for name,item in proof['changed_files'].items():
        require(expected[name]==item['before_sha256'],'Host observation base differs');expected[name]=item['after_sha256']
    require(source['files']==expected and source['layout']==base['layout'],'Host observer source escaped diagnostic files')
    manifest=read(out/'build/host-observers/manifest.json');jobs=[j for j in plan()['jobs'] if affected(j)]
    require(manifest['jobs']=={j['id']:key(j) for j in jobs} and len(manifest['drivers'])==12 and manifest['source_commit']==source['base_commit'],'Host override population differs')
    for name,info in manifest['drivers'].items():
        side=out/'build/host-observers'/name
        require(read(side/'manifest.json')==info and sha(side/'driver')==info['driver_sha256'] and info['source_commit']==source['base_commit'],'Host override artifact changed')
        resolved,_=selection(side/'build.stdout','txplane-contract-runner','host-mmu')
        require(resolved==info['resolved'] and read(side/'build.command.json')['exit_code']==0,'Host override compiler selection differs')
        expected_features=(['host-mmu-only','e07-lifetime-'+info['variant'],'workload-measurement','e07-probe-'+info['probe']]
            if info['family']=='lifetime' else features(info['variant'],info['probe'],backend='host-mmu'))
        require(info['features']==expected_features,'Host override feature budget differs')
        if info['family']=='lifecycle':
            cargo_evidence(side/'build.stdout',info['variant'],info['probe'],include_api=True,split_api=True,split_boundaries=True,backend='host-mmu')
            require(read(side/'capabilities.stdout')['compiled']==compiled(info['variant'],info['probe'],backend='host-mmu'),'Host override mode differs')
    return dict(status='PASS',source_commit=source['base_commit'],runtime_base=base['base_commit'],drivers=12,affected_jobs=20,production_runtime_changed=False,scope='Host count/trace diagnostics only; original production and performance artifacts retained')
