"""R05 build recipes. Import/materialize do not invoke compilers or transactions.

prepare() is called only under the resource gate and shared activity lease.
All generated workspaces and compiler products stay in this checkout.
"""
import json
import os
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[3]
WORKLOAD = ROOT/'experiments/workloads/w-synthetic-function-v1'


def materialize(output):
    from e07_g3_synthetic import workspace
    out=Path(output).resolve()
    if not out.is_relative_to(ROOT): raise ValueError('R05 output must be in this checkout')
    synthetic=out/'workspace-function'
    members=workspace(synthetic,1024,False,mixed=True,function=True)
    shutil.copyfile(WORKLOAD/'guest.rs',synthetic/'guest.rs')
    for i,member in enumerate(members):
        p=member/'Cargo.toml';text=p.read_text().replace('61449','61451')
        if i==0: text=text.replace(json.dumps(['u32']*68),json.dumps(['u32']*70))
        text=text.replace('returns=["u32"]','returns=["u32","u32","u32","u32"]')
        p.write_text(text)
        source=member/'src/lib.rs'
        source.write_text(source.read_text().replace('const PAYLOAD_BYTES:usize=1024;\n',''))
    cross=out/'workspace-coin-cross'
    template=ROOT/'contract-examples/txplane_foundation_acceptance'
    cross.mkdir(parents=True)
    for name in ('.cargo','.platform'): shutil.copytree(template/name,cross/name)
    shutil.copyfile(template/'rust-toolchain.toml',cross/'rust-toolchain.toml')
    shutil.copyfile(WORKLOAD/'coin_guest.rs',cross/'guest.rs')
    names=('g4_coin_a','g4_coin_b')
    (cross/'Cargo.toml').write_text('[workspace]\nresolver="2"\nmembers='+json.dumps(['modules/'+n for n in names])+'''
[profile.release]
panic="abort"
opt-level=3
lto=true
codegen-units=1
''')
    def slot(prefix, direction, policy):
        return f'''\n[[{prefix}.object_slots]]
position=0
direction="{direction}"
policy_id={policy}
source="sender_provided"
bound_state_key=0
object_type_id=1129250817
layout_ref=1
'''
    for role,name in enumerate(names):
        member=cross/'modules'/name;(member/'src').mkdir(parents=True)
        text=f'''[package]
name="{name}"
version="0.1.0"
edition="2021"
[lib]
crate-type=["rlib","cdylib"]
[dependencies]
txplane-runtime={{path="{ROOT}/sdk-and-tools/crates/txplane-runtime"}}
[build-dependencies]
txplane-build={{path="{ROOT}/sdk-and-tools/crates/txplane-build"}}
[package.metadata.txplane]
collect=true
[package.metadata.txplane.dependencies]
txplane-runtime="0x1"
[package.metadata.txplane.contract_manifest]
schema=1
member="{name}"
member_index=0
domain_id={305+role}
creatable_object_types=[]
heap_size=65536
stack_size=65536
instruction_budget=50000000
dependencies=[]
[[package.metadata.txplane.contract_manifest.entries]]
name="run"
entry_id=0
rva_symbol="__txplane_domain_entry"
parameters={json.dumps(['u32']*(3 if role==0 else 2))}
returns={json.dumps(['u32'] if role==0 else [])}
'''+slot('package.metadata.txplane.contract_manifest.entries','input',2)
        if role:
            text+=slot('package.metadata.txplane.contract_manifest.entries','return',2)
        else:
            text+='''\n[[package.metadata.txplane.contract_manifest.call_imports]]
import_id=0
target_contract="self::g4_coin_b"
target_entry_id=0
parameters=["u32","u32"]
returns=[]
'''+slot('package.metadata.txplane.contract_manifest.call_imports','input',2)+slot('package.metadata.txplane.contract_manifest.call_imports','return',2)
        (member/'Cargo.toml').write_text(text)
        (member/'src/lib.rs').write_text(f'#![no_std]\n#![no_main]\nconst ROLE:u32={role};\nmod {name} {{ #[txplane_runtime::entry(module={name})] pub fn run(_:u32)->u32 {{0}} }}\ninclude!("../../../guest.rs");\n')
        shutil.copyfile(members[0]/'build.rs',member/'build.rs')
    from e07_g3_build_profile import workspace as compiler_workspace
    compiler_workspace(cross)
    return synthetic,cross


def module_workspace(out, name, probe):
    from e07_g3_build_profile import workspace as compiler_workspace
    destination=out/('workspace-'+name)
    destination.mkdir()
    template=ROOT/'sdk-and-tools/crates/system-bpa/coin-service'
    for entry in ('.cargo','.platform'):shutil.copytree(template/entry,destination/entry)
    shutil.copyfile(ROOT/'contract-examples/txplane_t8_function_kcall/rust-toolchain.toml',destination/'rust-toolchain.toml')
    source=template/'src/lib.rs' if name=='coin-function' else destination/'lib.rs'
    symbol='tx_coin_bind' if name=='coin-function' else 'synthetic_function'
    if name!='coin-function':
        source.write_text(f'''#![no_std]
// The shared model also contains entry points for the native Host adapter.
#[allow(dead_code)]
mod model {{ include!("{WORKLOAD}/core.rs"); }}
include!("{WORKLOAD}/module.rs");
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>)->! {{loop {{core::hint::spin_loop();}}}}
''')
    config=destination/'.cargo/config.toml'
    config.write_text(config.read_text().replace('tx_coin_bind',symbol))
    linker=destination/'module.ld'
    linker.write_text((ROOT/'contract-examples/txplane_t8_function_kcall/.platform/txplane-function.ld').read_text().replace('merkle_verify',symbol))
    (destination/'Cargo.toml').write_text(f'''[package]
name="r05-{name}"
version="0.1.0"
edition="2021"
[workspace]
[lib]
path="{source}"
crate-type=["cdylib"]
[dependencies]
txplane-function-sdk={{path="{ROOT}/sdk-and-tools/crates/txplane-function-sdk"}}
txplane-coin={{path="{ROOT}/common/txplane_coin"}}
txplane_abi={{path="{ROOT}/common/txplane_abi",default-features=false}}
[profile.release]
panic="abort"
opt-level=3
lto=true
codegen-units=1
[features]
default={json.dumps(['e07-stage-trace'] if probe=='trace' else [])}
e07-stage-trace=[]
''')
    (destination/'build.rs').write_text('fn main(){println!("cargo:rustc-link-arg=-T'+str(linker)+'");}')
    compiler_workspace(destination)
    return destination


def local_coin_workspace(out):
    from build_workspace import prepare_guest
    from e07_g3_build_profile import workspace
    local = prepare_guest(ROOT, ROOT/'contract-examples/txplane_coin_acceptance', out/'workspace-coin')
    workspace(local)
    return local


def pack_guest(cmd, cache, out, workspace, modules, target, *, logs=None):
    logs = out if logs is None else logs
    template=ROOT/'contract-examples/txplane_foundation_acceptance'
    cmd(['cargo','generate-lockfile','--offline'],workspace)
    from component_reuse import acquire, record_commands
    def produce():
        for name in modules:
            member=workspace/'modules'/name
            cmd(['make','-f',template/'module_artifacts.mk',f'PROJECT_NAME={name}',
                f'SDK_ROOT={ROOT/"sdk-and-tools"}',f'MAKEFILE_DIR={member}/',
                f'CARGO_TARGET_DIR={cache/"guest"}','CARGO_FLAGS=--offline --locked','artifacts'],member)
        cmd(['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','pack',
            *[arg for name in modules for arg in ('--module',workspace/'modules'/name)],'-o',out/target])
    audit=target+'-compiler.json'
    def recorded():
        record_commands(logs,audit,produce)
        if logs != out:
            shutil.copy2(logs/audit,out/audit)
    acquire(ROOT,'g4-generated-guest',['sdk-and-tools/crates/txplane-runtime/Cargo.toml',
        'sdk-and-tools/crates/txplane-build/Cargo.toml','sdk-and-tools/tools/source/gen_contract_meta/Cargo.toml',
        'sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml'],dict(target=target,members=list(modules)),
        {'guest.bpa':out/target,'compiler.json':out/audit},recorded,
        compiler_target=cache/'guest',extra=('experiments/support/runner/e07_g4_build.py',
        'experiments/support/runner/e07_g3_synthetic.py','experiments/support/runner/e07_g3_build_profile.py',
        'experiments/workloads/w-synthetic-function-v1','contract-examples/txplane_coin_acceptance',
        'contract-examples/txplane_foundation_acceptance'),receipt=out/(target+'-reuse.json'))


def prepare(output, probe='off', *, lease=None):
    from build_storage import source_identity, record_source
    from configured_build import options
    from e05_build import reject_build_overrides
    from e05_comp import command, write
    from e07_security import sha
    from e07_g3_build_profile import ENV, llvm_tool
    from e07_g3_trace_build import kernel_features, audit_kernel_probes
    from e07_g4_catalog import ROUTES
    if probe not in ('off','count','trace'): raise ValueError('invalid probe')
    reject_build_overrides()
    out=Path(output).resolve()
    if not out.is_relative_to(ROOT): raise ValueError('R05 build must stay in this checkout')
    out.mkdir(parents=True,exist_ok=False)
    source=source_identity(ROOT)
    build_options=options(ROOT,dict(recipe='g4-r05-defined-writer',probe=probe,compiler_profile=ENV))
    if build_options['configuration']['projections']['kernel']['kernel.function_location']!='kernel-builtin':
        raise ValueError('R05 default/builtin calibration requires the public Coin default to be kernel-builtin; review the recipe for a changed default')
    from e07_g4_model import resource_preflight,coin_preflight
    from e07_g4_catalog import DIAGNOSTICS
    abi=build_options['configuration']['projections']['abi']
    # Freeze predictions before any transaction; the real endpoint runs still
    # must prove the exact rejection boundary and subsequent recovery.
    write(out/'capacity-plan.json',dict(
        synthetic=[dict(S=s,R=r,N=n,**resource_preflight(abi,s,r,n))
            for s,r,n in (*DIAGNOSTICS,(1024,1,50),(1024,1,51))],
        coin=[dict(operation=op,N=n,**coin_preflight(abi,op,n))
            for op in ('transfer','split','merge') for n in (1,8,64)]))
    if abi['protocol.objects.grant_history_rows']!=256:
        raise ValueError('R05 N50/N51 boundary recipe requires review for this common Grant capacity; never override the budget')
    cache=ROOT/'experiments/results/compiler-cache/r05-v1'
    env=dict(CARGO_NET_OFFLINE='true',GEN_CONTRACT_META_NO_INSTALL='1',
        GEN_CONTRACT_META_LOCKED='1',RISCV_TOOLCHAIN_MODE='check',
        GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache/'metadata'),
        RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache/'packer'),**ENV)
    def cmd(argv,cwd=ROOT,extra=None):return command(argv,cwd,out,env|(extra or {}))
    cmd([sys.executable,'-B',ROOT/'scripts/build_tools/check-build-toolchains.py','--output',out/'toolchains.json'])
    tools=json.loads((out/'toolchains.json').read_text())['toolchains']
    meta=tools['metadata'];env.update(GEN_CONTRACT_META_RUSTC=meta['rustc']['path'],GEN_CONTRACT_META_CARGO=meta['cargo']['path'])
    nm=llvm_tool(tools,'llvm-nm')
    # Generate shared immutable workspaces once, then give each independent
    # component its own Cargo targets and command ledger. No concurrent append.
    synthetic,cross=materialize(out)
    local=local_coin_workspace(out)
    tasks=[('module',name,None) for name in ('coin-function','synthetic-function')]
    tasks += [('kernel',family+'-'+route,(family,route,place))
              for family in ('coin','function') for route,place in ROUTES.items()]
    tasks += [('guest',target,(workspace,modules,target)) for workspace,modules,target in
              ((synthetic,('e07_a','e07_b1'),'function.bpa'),
               (cross,('g4_coin_a','g4_coin_b'),'coin-cross.bpa'),(local,('basic_probe',),'coin.bpa'))]
    tasks += [('coin-driver','coin-diagnostic-driver' if diagnostic else 'coin-driver',diagnostic)
              for diagnostic in (False,True)]
    if probe=='off':tasks.append(('default','default',None))
    def component(task):
        kind,name,data=task
        logs=out/'jobs'/name;logs.mkdir(parents=True)
        private=cache/probe/name
        local_env=dict(env,GEN_CONTRACT_META_BUILD_TARGET_DIR=str(private/'metadata'),
                       RUST_BPA_PACK_BUILD_TARGET_DIR=str(private/'packer'))
        def run(argv,cwd=ROOT,extra=None):return command(argv,cwd,logs,local_env|(extra or {}))
        if kind=='module':
            workspace=module_workspace(out,name,probe)
            run(['cargo','generate-lockfile','--offline'],workspace)
            from component_reuse import acquire, record_commands
            def produce():
                run(['cargo','build','--release','--offline','--locked','--target',workspace/'.platform/riscv32im-unknown-linux-musl.json',
                     '--target-dir',private/'functions'],workspace)
                library=private/'functions/riscv32im-unknown-linux-musl/release'/('libr05_'+name.replace('-','_')+'.so')
                run(['cargo','run','--offline','--locked','--quiet','--manifest-path',ROOT/'sdk-and-tools/Cargo.toml',
                     '--target-dir',private/'package','-p','txplane-kernel-module','--example',name,'--',library,out/(name+'.txar')])
            audit=name+'-compiler.json'
            def recorded():
                record_commands(logs,audit,produce)
                shutil.copy2(logs/audit,out/audit)
            acquire(ROOT,'g4-generated-function',['sdk-and-tools/crates/txplane-function-sdk/Cargo.toml',
                'common/txplane_coin/Cargo.toml','sdk-and-tools/crates/txplane-kernel-module/Cargo.toml'],
                dict(name=name,probe=probe,profile=ENV),{'module.txar':out/(name+'.txar'),'compiler.json':out/audit},
                recorded,compiler_target=private/'functions',
                extra=('experiments/support/runner/e07_g4_build.py','experiments/support/runner/e07_g3_build_profile.py',
                       'experiments/workloads/w-synthetic-function-v1','sdk-and-tools/crates/system-bpa/coin-service',
                       'contract-examples/txplane_t8_function_kcall',
                       'sdk-and-tools/crates/txplane-kernel-module/examples'),receipt=out/(name+'-reuse.json'))
        elif kind=='kernel':
            family,route,place=data
            feature= '' if family=='coin' or route=='C' else 'e07-function-'+('builtin' if route=='A' else 'host')
            features=kernel_features(feature or 'e07-reference-paths',probe)
            run(['make','-C',ROOT/'kernel','ABI_SUITE=7','FUNCTION_LOCATION='+place if family=='coin' else 'FUNCTION_LOCATION=kernel-builtin',
                 'FEATURES='+features,f'CARGO_TARGET_DIR={private/"kernel"}',f'KERNEL_ELF={out/(name+".elf")}','all'])
            log=run([nm,'-S','-C',out/(name+'.elf.symbols.elf')])
            shutil.copyfile(log,out/(name+'-symbols.txt'))
            if family=='function':
                feature='e07-function'+('-builtin' if route=='A' else '-host' if route=='B' else '')
                run(['cargo','build','--offline','--locked','--release','--manifest-path',ROOT/'experiments/support/transaction-driver/Cargo.toml',
                     '--target-dir',private/'native','--features',f'e07-sec-{probe},{feature}','--bin','txplane-control-driver'])
                shutil.copy2(private/'native/release/txplane-control-driver',out/(name+'-driver'))
        elif kind=='guest':
            workspace,modules,target=data
            pack_guest(run,private,out,workspace,modules,target,logs=logs)
        elif kind=='coin-driver':
            features='software-mmu-only,coin-lifecycle-acceptance'+(',workload-measurement' if data else '')
            run(['cargo','build','--offline','--locked','--release','--manifest-path',ROOT/'Cargo.toml',
                 '--target-dir',private/'native','-p','txplane-chain','--features',features,'--bin','txplane-contract-runner'])
            shutil.copy2(private/'native/release/txplane-contract-runner',out/name)
        else:
            run(['make','-C',ROOT/'kernel','ABI_SUITE=7','FUNCTION_LOCATION=kernel-builtin','FEATURES=',
                 f'CARGO_TARGET_DIR={private/"kernel"}',f'KERNEL_ELF={out/"default.elf"}','all'])
        return name
    from intra_execution import parallel_map
    parallel_map('G4-components',tasks,component,phase='build',out=out)
    # Publish one deterministic parent ledger after all component writers exit.
    commands=json.loads((out/'commands.json').read_text())
    for _,name,_ in tasks:
        ledger=out/'jobs'/name/'commands.json'
        if ledger.exists():
            for entry in json.loads(ledger.read_text()):
                for key in ('log','stderr'):
                    if entry.get(key):entry[key]='jobs/'+name+'/'+entry[key]
                commands.append(entry)
    write(out/'commands.json',commands)
    from e07_g7_semantics import prepare_fixture
    prepare_fixture(ROOT,out/'legacy-cross',out/'coin-A.elf',lease=lease)
    audit_kernel_probes(out,probe)
    if source_identity(ROOT)!=source: raise ValueError('source changed during build; preserve and start a new build identity')
    if options(ROOT,{k:v for k,v in build_options.items() if k!='configuration'})!=build_options:
        raise ValueError('common configuration changed during build')
    write(out/'build-options.json',build_options);record_source(ROOT,out,source)
    write(out/'resolved.json',dict(schema='txplane.e07.g4-build.v2',source=source,compiled_probe=probe,
        placements=ROUTES,implementation=dict(scan='G3-aligned-u32-sum-v1',compute='G3-scalar-v1',
            host_transport='kernel-SFN1-current-object-bulk-prefix',result='controlled-object-WRITE-16B'),
        formal_timing_eligible=False,files={p.relative_to(out).as_posix():sha(p)
            for p in [*out.iterdir(),*[out/'legacy-cross'/name for name in
                ('guest.bpa','effect_guard.txar','call_guard.txar','manifest.json')]] if p.is_file()}))
    return out


def refresh_drivers(output, parent):
    """Rebuild only the control drivers for development, with explicit ancestry.

    Only control.rs, the compile-gated host observer and R05 replay Python may
    change. Other VM, Kernel, ABI, module, guest, toolchain or configuration
    changes require prepare(). This build is ineligible for formal sampling.
    """
    from build_storage import source_identity, record_source, verify_provenance, tool_identity
    from configured_build import options
    from e05_build import reject_build_overrides
    from e05_comp import command, write
    from e07_security import sha
    from e07_g3_build_profile import ENV
    from e07_g4_catalog import ROUTES
    from e07_g4_run import build_manifest
    import re
    reject_build_overrides()
    parent=Path(parent).resolve();out=Path(output).resolve()
    if not out.is_relative_to(ROOT) or not parent.is_relative_to(ROOT):
        raise ValueError('R05 development artifacts must stay in this checkout')
    manifest=build_manifest(parent)
    provenance=verify_provenance(parent)
    if provenance['files']!=manifest['source']:
        raise ValueError('parent source inventories disagree')
    source=source_identity(ROOT)
    changed=sorted(name for name in source.keys()|manifest['source'].keys()
        if source.get(name)!=manifest['source'].get(name))
    def allowed(name):
        return name in ('experiments/support/transaction-driver/src/control.rs',
            'vm/riscv32_vm/src/core/workload_observation.rs') or (
            name.startswith(('experiments/support/runner/e07_g4','experiments/support/runner/tests/test_e07_g4')) and name.endswith('.py'))
    if any(not allowed(name) for name in changed):
        raise ValueError('complete build required for changed source: '+str([n for n in changed if not allowed(n)]))
    previous=json.loads((parent/'build-options.json').read_text())
    build_options=options(ROOT,{k:v for k,v in previous.items() if k!='configuration'})
    from configured_build import compiler_options
    if build_options!=compiler_options(previous):raise ValueError('complete build required for changed common configuration')
    out.mkdir(parents=True,exist_ok=False)
    env=dict(CARGO_NET_OFFLINE='true',**ENV)
    def cmd(argv):return command(argv,ROOT,out,env)
    cmd([sys.executable,'-B',ROOT/'scripts/build_tools/check-build-toolchains.py','--output',out/'toolchains.json'])
    if tool_identity(json.loads((out/'toolchains.json').read_text()))!=tool_identity(json.loads((parent/'toolchains.json').read_text())):
        raise ValueError('complete build required for changed toolchain')
    reused={}
    regenerated={'source.json','source.patch','toolchains.json','build-options.json','commands.json','capacity-plan.json'}
    for name,digest in manifest['files'].items():
        if name in regenerated or name.startswith('command-') or name in ('function-A-driver','function-B-driver','function-C-driver','coin-diagnostic-driver'):
            continue
        target=out/name;target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(parent/name,target)
        if sha(target)!=digest:raise ValueError('copied artifact changed: '+name)
        reused[name]=digest
    guest=Path('workspace-function/guest.rs')
    if sha(parent/guest)!=source['experiments/workloads/w-synthetic-function-v1/guest.rs']:
        raise ValueError('parent generated guest differs from frozen source')
    (out/guest).parent.mkdir(parents=True,exist_ok=True)
    shutil.copy2(parent/guest,out/guest);reused[str(guest)]=sha(out/guest)
    cache=ROOT/'experiments/results/compiler-cache/r05-v1/native'
    base=['cargo','test','--offline','--locked','--release','--manifest-path',
        ROOT/'experiments/support/transaction-driver/Cargo.toml','--target-dir',cache,
        '--features','e07-sec-'+manifest['compiled_probe']+',e07-function-builtin','--bin','txplane-control-driver']
    for name in ('r05_fixed_result_keeps_logical_length_and_page_capacity_distinct','g3_experiment_types_are_explicit_and_closed'):
        log=cmd(base+[name,'--','--test-threads=1'])
        if not re.search(r'test result: ok\. 1 passed; 0 failed;',log.read_text()):
            raise ValueError('required driver regression did not run: '+name)
    for route in ROUTES:
        feature='e07-function'+('-builtin' if route=='A' else '-host' if route=='B' else '')
        cmd(['cargo','build','--offline','--locked','--release','--manifest-path',ROOT/'experiments/support/transaction-driver/Cargo.toml',
            '--target-dir',cache,'--features',f'e07-sec-{manifest["compiled_probe"]},{feature}','--bin','txplane-control-driver'])
        shutil.copy2(cache/'release/txplane-control-driver',out/f'function-{route}-driver')
    coin_cache=ROOT/'experiments/results/compiler-cache/r05-v1/coin-native'
    cmd(['cargo','build','--offline','--locked','--release','--manifest-path',ROOT/'Cargo.toml',
        '--target-dir',coin_cache,'-p','txplane-chain','--features',
        'software-mmu-only,coin-lifecycle-acceptance,workload-measurement','--bin','txplane-contract-runner'])
    shutil.copy2(coin_cache/'release/txplane-contract-runner',out/'coin-diagnostic-driver')
    if source_identity(ROOT)!=source or options(ROOT,{k:v for k,v in previous.items() if k!='configuration'})!=build_options:
        raise ValueError('source/configuration changed during driver refresh')
    write(out/'build-options.json',build_options);record_source(ROOT,out,source)
    from e07_g4_model import resource_preflight,coin_preflight
    from e07_g4_catalog import DIAGNOSTICS
    abi=build_options['configuration']['projections']['abi']
    write(out/'capacity-plan.json',dict(
        synthetic=[dict(S=s,R=r,N=n,**resource_preflight(abi,s,r,n)) for s,r,n in (*DIAGNOSTICS,(1024,1,50),(1024,1,51))],
        coin=[dict(operation=op,N=n,**coin_preflight(abi,op,n)) for op in ('transfer','split','merge') for n in (1,8,64)]))
    write(out/'resolved.json',dict(schema=manifest['schema'],source=source,
        compiled_probe=manifest['compiled_probe'],placements=ROUTES,implementation=manifest['implementation'],
        formal_timing_eligible=False,development_derivation=dict(parent=str(parent),
            parent_manifest_sha256=sha(parent/'resolved.json'),changed_files=changed,reused_artifacts=reused,
            scope='development-only control and diagnostic driver rebuild; complete clean build required for formal sampling'),
        files={p.relative_to(out).as_posix():sha(p) for p in
            [*out.iterdir(),*[out/name for name in reused if '/' in name]] if p.is_file()}))
    return out
