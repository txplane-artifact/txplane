"""Independent master65 G5 engineering admission. Never a performance sampler.

Old budgets, protocols, raw records and source/artifact locks are read-only.
Freeze sources before building, artifacts and every request before executing.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess

from e07_g5_historical import frames
from e07_g5_p0 import ROOT, GAS_LIMIT, command, request, sha, write
from e07_g5_oracle import ranges
from e07_g5_p2 import NAMES
from e07_g5_p3 import make_request as effect_request
from e07_g5_p3_oracle import verify_row as effect_check
from e07_g5_p4 import (TERMINALS, make_request, verify_cell, reset_check)
from e07_g5_scenarios import SCENES, scene, validate_scene, coverage
from performance_host import exclusive
from sensitive_workloads import symbol_range
from t6_scan import require

CASE = ROOT/'experiments/e07-conditional-sharing/cases/lifetime-decoupling'
RECORD = CASE/'master65-acceptance-v2'
BUILD = ROOT/'target/e07-g5-master65/build-v2'
IDENTITIES = [scene(a.to_bytes(4,'little').hex()) for a in SCENES]
CONTEXT = scene('03000000')
RUN = ROOT/'experiments/results/E07/quick'/('e07-g5-master65-v2-'+ '_'.join(s['slug'] for s in IDENTITIES))
PURPOSES = ['fresh ledger/Factory master65 real guest admission',
            'repeat same actual scene on continuous ledger/Factory to check lease, baseline and terminal reclaim']


def read(path):
    return json.loads(Path(path).read_text())


def freeze_sources():
    paths = subprocess.check_output(['git','ls-files','-z'],cwd=ROOT).decode().split('\0')
    prefixes = ('chain/','vm/riscv32_vm/','common/','kernel/','sdk-and-tools/',
                'scripts/','experiments/support/runner/','contract-examples/txplane_frame_reuse',
                'contract-examples/txplane_perf_sensitive/','contract-examples/txplane_foundation_acceptance/')
    selected = {p for p in paths if p and (p.startswith(prefixes) or p in ('Cargo.toml','Cargo.lock','rust-toolchain.toml'))}
    selected.add(str(Path(__file__).resolve().relative_to(ROOT)))
    selected.add('experiments/support/runner/e07_g5_historical.py')
    selected.add('experiments/support/runner/tests/test_e07_g5_master65.py')
    return {p:sha(ROOT/p) for p in sorted(selected) if (ROOT/p).is_file()}


def check_sources():
    frozen=read(RECORD/'source-lock.json')
    for p,h in frozen['files'].items(): require(sha(ROOT/p)==h,'source changed after freeze: '+p)


def check_wire(obs,budget,*,physical_trap=False):
    """Check exact selected master ABI, not just decoder compatibility.

    Physical fail-stop before final publication has no FrameHistory to invent.
    Grant is only stamped before successful stage; check it on committed rows.
    """
    require((budget['frame_history_capacity'],budget['frame_history_version'],budget['grant_snapshot_version'],
             budget['dirty_set_snapshot_version'])==(65,1,1,2),'not frozen master65 ABI')
    raw=bytes.fromhex(obs['frame_history_hex'])
    require(len(raw)==1108 and struct.unpack_from('<I',raw,4)[0]==1,'not master65 frame history wire')
    history=frames(obs,physical_trap=physical_trap)
    require(len(history)<=65,'master65 history capacity exceeded')
    return history


def build_guest(kind):
    project=ROOT/('contract-examples/txplane_frame_reuse_'+kind)
    dest=BUILD/kind;dest.mkdir()
    shared=dict(guest_sha256=sha(project/'guest.rs'),linker_sha256=sha(project/'.platform/txplane-domain.ld'))
    for name in ('frame_b','frame_c','root_a'):
        module=project/'modules'/name
        require(read(module/('g5-'+kind+'-inputs.json'))==shared,'tracked guest cache inputs are stale')
        command(dest,name+'-build',['make','-f',ROOT/'contract-examples/txplane_foundation_acceptance/module_artifacts.mk',
            f'PROJECT_NAME={name}',f'SDK_ROOT={ROOT/"sdk-and-tools"}',f'MAKEFILE_DIR={module}/',
            'RISCV_TOOLCHAIN_MODE=check','CARGO_FLAGS=--offline --locked','artifacts'],module)
        source=module/'out'/(name+'.so');shutil.copyfile(source,dest/source.name)
        prov=Path(str(source)+'.provenance.json')
        require(read(prov)['artifact_sha256']==sha(source),'guest provenance differs')
        shutil.copyfile(prov,dest/prov.name)
    args=['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','pack']
    for name in ('frame_b','frame_c','root_a'):args+=['--module',project/'modules'/name]
    command(dest,'pack',args+['-o',dest/'guest.bpa'])
    write(dest/'shared-inputs.json',shared);write(dest/'data-ranges.json',ranges(project))
    if kind!='p3':
        guards={}
        for name in NAMES:
            path=dest/(name+'.so');guards[name]={k:symbol_range(path.read_bytes(),s,kind=1) for k,s in
                [('data','G5_P2_DATA_GUARD'),('bss','G5_P2_BSS_GUARD')]}
            guards[name]['elf_sha256']=sha(path)
        write(dest/'guard-ranges.json',guards)


def pack_guard(dest,elf,decision):
    command(dest,decision+'-guard-pack',[ROOT/'sdk-and-tools/target/debug/txplane-security-pack','pack',
        '--input',elf,'--output',dest/(decision+'.txar'),'--module-id','49','--hook-mask','4',
        '--stack-budget','1024','--error-code','77','--config-hex',('01000000' if decision=='allow' else '00000000'),
        '--target-profile','stable-v1','--kernel',BUILD/'kernel.elf'])


def artifact(path):
    return dict(path=str(path),sha256=sha(path))


def prepare():
    require(not BUILD.exists() and not RECORD.exists() and not RUN.exists(),'refuse overwrite of an earlier attempt')
    RECORD.mkdir();BUILD.mkdir(parents=True)
    # The old budget is copied as a new identity, never edited in place.
    old_budget=CASE/'common-budget.json';budget=read(old_budget)
    budget.update(schema='txplane.e07.g5.master65-budget.v1',status='FROZEN_FOR_MASTER65_ENGINEERING',
        frame_history_capacity=65,frame_history_version=1,grant_snapshot_version=1,dirty_set_snapshot_version=2,
        frame_history_offset=0x180,frame_history_bytes=1108,grant_snapshot_offset=0x600,dirty_set_snapshot_offset=0xc20,
        max_call_bindings=64,artifact_input_sha256=None,address_profile_source_sha256=None,
        provenance='master65 independent engineering cohort; original80 budget unchanged',
        artifact_binding='artifacts-lock.json, frozen after build and before any guest execution',
        cache_admission_contract={**budget['cache_admission_contract'],'implementation_status':'retain/reclaim implemented; master65 revalidation pending'})
    write(RECORD/'common-budget.json',budget)
    protocol=dict(schema='txplane.e07.g5.master65-protocol.v1',status='FROZEN_BEFORE_BUILD',base_commit=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
        scenes=IDENTITIES,build=str(BUILD.relative_to(ROOT)),raw=str(RUN.relative_to(ROOT)),
        quick=dict(policies=['retain','reclaim'],purposes=PURPOSES,cells=10,business_transactions=20),
        effects=dict(scene=CONTEXT,decisions=['allow','deny'],purposes=PURPOSES,cells=4,business_transactions=8),
        terminals=dict(scene=CONTEXT,classes=list(TERMINALS),purposes=['warmup to issue real Factory leases','target terminal after full B/C/B','same-ledger/Factory recovery after terminal'],cells=8,business_transactions=24,oog_gas_limit=700000),
        feature_policy='software-mmu-only,workload-measurement,e07-lifetime-{retain|reclaim},e07-probe-count; fixed at compilation',
        boundary='real N64 must publish exactly 65 rows; native next-frame rejection without truncation; no N65 guest added',
        isolation='real 16-page work/canaries, distinct View/epoch, retained bytes/unique owners; native stale View/handle/Grant/write-permit and candidate failure negatives',
        acceptance='all scheduled cells; exact paired semantics, Gas/Fee, whole business commit/rejection, zero reset counters and leases',
        failure_policy='retain every build, execution, partial output and rejection; never retry a started cell or tune budgets; halt on first failed check',
        source_lock='source-lock.json frozen before build; artifacts-lock.json and all requests frozen before guest',
        formal_performance_sampling=False,paper_sampling_qualified=False,science_pass=False,
        historical_budget=dict(path=str(old_budget.relative_to(ROOT)),sha256=sha(old_budget)))
    write(RECORD/'protocol.json',protocol)
    patch=subprocess.check_output(['git','diff','--binary'],cwd=ROOT);(RECORD/'prebuild-working.patch').write_bytes(patch)
    write(RECORD/'source-lock.json',dict(schema='txplane.e07.g5.master65-source-lock.v1',base_commit=protocol['base_commit'],
        files=freeze_sources(),protocol_sha256=sha(RECORD/'protocol.json'),budget_sha256=sha(RECORD/'common-budget.json'),
        working_patch_sha256=sha(RECORD/'prebuild-working.patch'),formal_sampling_authorized=False))
    # The working diff covers tracked changes; preserve new control sources too.
    for name in ('e07_g5_master65.py','e07_g5_historical.py','tests/test_e07_g5_master65.py'):
        target=RECORD/'source-inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(ROOT/'experiments/support/runner'/name,target)
    command(BUILD,'host-toolchain',['rustc','--version','--verbose'])
    command(BUILD,'security-packer-build',['cargo','build','--manifest-path',ROOT/'sdk-and-tools/Cargo.toml','-p','txplane-kernel-module','--bin','txplane-security-pack','--offline','--locked'])
    command(BUILD,'kernel-build',['make','-C',ROOT/'kernel',f'KERNEL_ELF={BUILD/"kernel.elf"}','all'])
    for kind in ('p2','p3','p4'):build_guest(kind)
    guard_project=ROOT/'contract-examples/txplane_perf_sensitive/security-modules'
    command(BUILD,'cost-guard-build',['cargo','build','--release','--offline','--locked','-p','cost_guard','--target','.platform/riscv32im-unknown-linux-musl.json'],guard_project)
    cost=guard_project/'target/riscv32im-unknown-linux-musl/release/libcost_guard.so'
    shutil.copyfile(cost,BUILD/'cost_guard.so')
    for kind in ('p2','p4'):
        pack_guard(BUILD/kind,BUILD/'cost_guard.so','allow')
    pack_guard(BUILD/'p4',BUILD/'cost_guard.so','deny')
    effect_project=ROOT/'contract-examples/txplane_frame_reuse_p3/security-modules'
    command(BUILD,'lineage-guard-build',['cargo','build','--release','--offline','--locked','-p','g5_lineage_guard','--target','.platform/riscv32im-unknown-linux-musl.json'],effect_project)
    shutil.copyfile(effect_project/'target/riscv32im-unknown-linux-musl/release/libg5_lineage_guard.so',BUILD/'lineage_guard.so')
    for decision in ('allow','deny'):pack_guard(BUILD/'p3',BUILD/'lineage_guard.so',decision)
    for policy in ('retain','reclaim'):
        dest=BUILD/policy;dest.mkdir();features=['software-mmu-only','workload-measurement','e07-lifetime-'+policy,'e07-probe-count']
        command(dest,'build',['cargo','build','-p','txplane-chain','--bin','txplane-contract-runner','--offline','--locked','--message-format=json','--features',','.join(features)])
        driver=dest/'txplane-contract-runner';shutil.copyfile(ROOT/'target/debug/txplane-contract-runner',driver);driver.chmod(0o755)
        command(dest,'build-info',[driver,'--g5-build-info']);info=read(dest/'build-info.log')
        require(info['policy']==policy and info['probe']=='count' and info['software_only'],'wrong compile-fixed policy')
        messages=[json.loads(l) for l in (dest/'build.log').read_text().splitlines() if l.startswith('{')]
        resolved={m['target']['name']:m['features'] for m in messages if m.get('reason')=='compiler-artifact' and m['target']['name'] in ('txplane_chain','riscv32_vm')}
        for fs in resolved.values():require('e07-lifetime-'+policy in fs and 'e07-lifetime-'+('reclaim' if policy=='retain' else 'retain') not in fs,'mixed compile strategy')
        require(set(resolved)=={'txplane_chain','riscv32_vm'},'missing resolved cfg evidence')
        write(dest/'build-fingerprint.json',dict(info=info,requested_features=features,resolved_features=resolved,driver_sha256=sha(driver)))
        base=dict(driver=artifact(driver),kernel=artifact(BUILD/'kernel.elf'))
        for filename,kind,decision in [('artifacts.json','p2','allow'),('terminal-artifacts.json','p4','allow'),('final-deny-artifacts.json','p4','deny'),('effect-allow.json','p3','allow'),('effect-deny.json','p3','deny')]:
            write(dest/filename,dict(**base,bpa=artifact(BUILD/kind/'guest.bpa'),guard=artifact(BUILD/kind/(decision+'.txar'))))
    check_sources()
    files={str(p.relative_to(ROOT)):sha(p) for p in sorted(BUILD.rglob('*')) if p.is_file()}
    write(RECORD/'artifacts-lock.json',dict(schema='txplane.e07.g5.master65-artifacts-lock.v1',files=files,
        source_lock_sha256=sha(RECORD/'source-lock.json'),common_budget_sha256=sha(RECORD/'common-budget.json'),
        common_kernel_sha256=sha(BUILD/'kernel.elf'),policy_variation='driver feature only; all guest/kernel/guards common per workload',formal_performance_sampling=False))
    plan_requests()
    print('MASTER65 SOURCES/ARTIFACTS/ALL REQUESTS FROZEN',flush=True)


def plan_requests():
    RUN.mkdir(parents=True,exist_ok=False)
    shutil.copyfile(RECORD/'common-budget.json',RUN/'budget.json')
    for dirname,kind in [('quick-sidecars','p2'),('terminal-'+CONTEXT['slug'],'p4'),('effect-sidecars','p3')]:
        dest=RUN/dirname;dest.mkdir()
        for filename in ('data-ranges.json','shared-inputs.json')+(() if kind=='p3' else ('guard-ranges.json',)):
            shutil.copyfile(BUILD/kind/filename,dest/filename)
    cells=[]
    for policy in ('retain','reclaim'):
        for group,identities in [('quick',IDENTITIES),('effects',[CONTEXT]),('terminals',[CONTEXT])]:
            options=[None] if group=='quick' else ['allow','deny'] if group=='effects' else list(TERMINALS)
            for identity in identities:
                for option in options:
                    name=identity['slug']+'-'+policy+'-'+(option or 'quick');side=RUN/name;side.mkdir()
                    filename=('effect-'+option+'.json' if group=='effects' else 'final-deny-artifacts.json' if option=='Deny77' else 'terminal-artifacts.json' if group=='terminals' else 'artifacts.json')
                    a=read(BUILD/policy/filename)
                    req=effect_request(a,name,option) if group=='effects' else make_request(a,name,identity['argument'],option)
                    purposes=PURPOSES if group!='terminals' else ['warmup to issue real Factory leases',option+' after full '+identity['name'],'repeat '+identity['name']+' to verify same-ledger/Factory recovery after '+option]
                    require(all(scene(s['payload_hex'])==identity for s in req['steps']),'actual full N/D differs from plan')
                    write(side/'artifacts.json',a);write(side/'request.json',req)
                    write(side/'cell-plan.json',dict(scene=scene(req['steps'][0]['payload_hex']),policy=policy,terminal=option if group=='terminals' else None,group=group,decision=option if group=='effects' else None,purposes=purposes))
                    cells.append(name)
    frozen={str(p.relative_to(RUN)):sha(p) for p in sorted(RUN.rglob('*.json'))}
    plan=dict(schema='txplane.e07.g5.master65-run.v1',build=str(BUILD),cells=cells,scenes=IDENTITIES,
        frozen_files=frozen,budget_sha256=sha(RECORD/'common-budget.json'),protocol_sha256=sha(RECORD/'protocol.json'),
        source_lock_sha256=sha(RECORD/'source-lock.json'),artifacts_lock_sha256=sha(RECORD/'artifacts-lock.json'),formal_performance_sampling=False)
    write(RUN/'plan.json',plan);write(RECORD/'run-plan-lock.json',dict(path=str(RUN.relative_to(ROOT)),plan_sha256=sha(RUN/'plan.json')))


def check_frozen():
    check_sources();plan=read(RUN/'plan.json')
    require(sha(RUN/'plan.json')==read(RECORD/'run-plan-lock.json')['plan_sha256'],'run plan changed')
    for name,key in [('common-budget.json','budget_sha256'),('protocol.json','protocol_sha256'),('source-lock.json','source_lock_sha256'),('artifacts-lock.json','artifacts_lock_sha256')]:
        require(sha(RECORD/name)==plan[key],'frozen admission input changed: '+name)
    for p,h in read(RECORD/'artifacts-lock.json')['files'].items():require(sha(ROOT/p)==h,'artifact/build provenance changed: '+p)
    for p,h in plan['frozen_files'].items():require(sha(RUN/p)==h,'frozen request/sidecar changed: '+p)
    return plan


def verify_one(side,plan):
    info=read(side/'cell-plan.json');budget=read(RECORD/'common-budget.json');req=read(side/'request.json');seq=read(side/'output.json');a=read(side/'artifacts.json')
    require(seq['request_sha256']==sha(side/'request.json') and seq['driver_sha256']==a['driver']['sha256'] and seq['kernel_sha256']==a['kernel']['sha256'] and seq['bpa_sha256']==a['bpa']['sha256'],'producer differs from frozen inputs')
    if info['group']!='effects':
        results,_=verify_cell(side,plan,budget=budget)
    else:
        require(seq['terminal_status']=='completed' and seq['backend']=='TxPlaneRv32' and seq['fallback_count']==0 and seq['configuration']==req['execution']['configuration'],'wrong backend/config/terminal')
        require(seq['transactions'][0]['receipt']['status']=='Committed' and len(seq['transactions'])==3,'missing deploy/repeat')
        require(seq['activation']['active_hex']==seq['activation']['final_hex'],'policy changed')
        symbols=read(RUN/'effect-sidecars/data-ranges.json')
        results=[effect_check(seq,row,step,symbols,budget,info['policy'],info['decision'],purpose,historical=True) for row,step,purpose in zip(seq['transactions'][1:],req['steps'],info['purposes'])]
        reset_check(seq,info['policy'])
        write(side/'verification.json',dict(status='PASS',results=results,output_sha256=sha(side/'output.json')))
    rows=seq['transactions'][1:]
    require(all(l['gas_after']==r['gas_before'] and l['objects_after']==r['objects_before'] for l,r in zip(rows,rows[1:])),'not continuous ledger/Factory')
    for row,step,result in zip(rows,req['steps'],results):
        obs=row['receipt']['workload_observation']
        if obs['frame_history_hex'] is not None:
            history=check_wire(obs,budget,physical_trap=step['expected']=='UserTrap');require(validate_scene(step,row['receipt'],history)==info['scene'],'actual scene differs')
            if info['scene']['N']==64: require(len(history)==65,'N64 did not reach exact capacity')
        result['group']=info['group']
    return results,seq


def verify_all():
    plan=check_frozen();results=[];pairs={}
    for name in plan['cells']:
        side=RUN/name
        require(read(side/(name+'-execute.command.json'))['exit_code']==0,'failed/partial process is not accepted')
        rows,seq=verify_one(side,plan);results+=rows
        info=read(side/'cell-plan.json');key=(info['scene']['slug'],info['group'],info['decision'],info['terminal']);pairs.setdefault(key,{})[info['policy']]=seq
    for key,pair in pairs.items():
        require(set(pair)=={'retain','reclaim'},'missing paired policy')
        for l,r in zip(pair['retain']['transactions'],pair['reclaim']['transactions']):
            for field in ('status','raw_status','failure','gas_consumed','cross_domain_calls','changed_objects','created_objects','deleted_objects','events','returned_hex'):
                require(l['receipt'][field]==r['receipt'][field],'paired semantics/Gas differ: '+str(key)+':'+field)
            require(l['fee_settlement']==r['fee_settlement'] and l['objects_before']==r['objects_before'] and l['objects_after']==r['objects_after'],'paired Fee/whole ledger differ')
    cov={g:{p:coverage([x for x in results if x['group']==g and x['policy']==p]) for p in ('retain','reclaim')} for g in ('quick','effects','terminals')}
    write(RUN/'verification.json',dict(status='PASS',results=results,coverage=cov,processes=len(plan['cells']),business_transactions=len(results),
        expected_rejected_transactions=12,formal_performance_sampling=False,paper_sampling_qualified=False,science_pass=False))
    return read(RUN/'verification.json')


def run():
    plan=check_frozen()
    # The complete matrix already exists. No overwrite, automatic retry or resample.
    for name in plan['cells']:
        side=RUN/name
        require(not (side/(name+'-execute.command.json')).exists() and not (side/(name+'-execute.log')).exists() and not (side/'output.json').exists(),'refuse replay of a started cell')
        a=read(side/'artifacts.json');print('EXECUTE',name,flush=True)
        command(side,name+'-execute',[a['driver']['path'],'--workload-sequence',side/'request.json',side/'output.json'])
        verify_one(side,plan)
    result=verify_all();print('MASTER65 REAL GUEST PASS',result['processes'],result['business_transactions'],flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['prepare','run','verify']);a=p.parse_args()
    if a.action=='verify':verify_all()
    else:
        with exclusive(): (prepare if a.action=='prepare' else run)()


if __name__=='__main__':main()
