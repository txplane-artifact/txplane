"""G3-C/E SyntheticGuard build-fixed placements and adjustable functional inputs.

Reuses common BPA producer, control-sequence driver, manifest and oracle helpers.
This functional command does not claim X5 formal sampling or attribution.
"""
import argparse,json,shutil,sys
from pathlib import Path
from e07_g3_build_profile import ENV as G3_PROFILE, workspace as g3_workspace, target as g3_target, record as g3_record
from e05_comp import command,write
from e05_build import reject_build_overrides
from e07_security import ROOT,sha
from build_storage import source_identity,record_source
from configured_build import options as configured_options
from e07_g3_matrix import PLACEMENTS,synthetic_inputs,encode_synthetic_root,Scenario

FEATURES=dict(zip(PLACEMENTS,('e07-synth-builtin','e07-synth-module','e07-synth-host','e07-synth-static')))

def parameters(s,root):
    if type(s) is not int or not 64<=s<=8192 or s%4:raise ValueError('S must be a multiple of 4 in 64..8192')
    return ['u32']*(16 if root else 6)+['bytes256']*(s//256)+['u32']*((s%256)//4)

def slot(prefix):
    return f'\n[[{prefix}.object_slots]]\nposition=0\ndirection="input"\npolicy_id=2\nsource="sender_provided"\nbound_state_key=0\nobject_type_id=61449\nlayout_ref=1\n'

def workspace(work,s,static,mixed=False,*,function=False):
    parameters(s,True);work.mkdir(parents=True,exist_ok=True)
    template=ROOT/'contract-examples/txplane_foundation_acceptance'
    for n in ('.cargo','.platform'):shutil.copytree(template/n,work/n,dirs_exist_ok=True)
    shutil.copyfile(template/'rust-toolchain.toml',work/'rust-toolchain.toml')
    workload='w-mixed-state-guard-v2' if mixed else 'w-synthetic-guard-v1'
    for n in (('guest.rs','rule.rs','material.rs','compute.rs') if mixed else ('guest.rs','rule.rs')):shutil.copyfile(ROOT/'experiments/workloads'/workload/n,work/n)
    (work/'Cargo.toml').write_text('[workspace]\nresolver="2"\nmembers=["modules/e07_a","modules/e07_b1"]\n[profile.release]\npanic="abort"\nopt-level="z"\nlto=false\ncodegen-units=1\n')
    members=[]
    for role,name in enumerate(('e07_a','e07_b1')):
        m=work/'modules'/name;(m/'src').mkdir(parents=True,exist_ok=True);members.append(m)
        text=f'''[package]
name="{name}"
version="0.1.0"
edition="2021"
[lib]
crate-type=["rlib","cdylib"]
[features]
default={json.dumps(['static-rule'] if static else [])}
static-rule=[]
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
domain_id={300+role}
creatable_object_types=[]
heap_size=65536
stack_size=65536
instruction_budget=100000000
dependencies=[]
[[package.metadata.txplane.contract_manifest.entries]]
name="run"
entry_id=0
rva_symbol="__txplane_domain_entry"
parameters={json.dumps(['u32']*(68 if role==0 else 7) if mixed else parameters(s,role==0))}
returns=["u32"]
'''
        def slots(prefix):
            if not mixed:return slot(prefix)
            return ''.join(f'\n[[{prefix}.object_slots]]\nposition={i}\ndirection="input"\npolicy_id={2 if i==4 else 1}\nsource="sender_provided"\nbound_state_key=0\nobject_type_id={61449 if i==4 else 61450}\nlayout_ref=1\n' for i in range(5))
        prefix='package.metadata.txplane.contract_manifest'
        if mixed:
            counter = 61451 if function else 61449
            local_types=sorted((61450,counter))
            text=text.replace('creatable_object_types=[]','creatable_object_types='+json.dumps(local_types if role else []),1)
            if role==0:
                imports=''.join(f'[[{prefix}.object_type_imports]]\nlocal_type_id={ty}\ndefining_contract="self::e07_b1"\ndefining_type_id={ty}\n' for ty in local_types)
                text=text.replace(f'[[{prefix}.entries]]',imports+f'[[{prefix}.entries]]',1)
        text+=slots(prefix+'.entries')
        if role==0:
            text+='\n[[package.metadata.txplane.contract_manifest.call_imports]]\nimport_id=0\ntarget_contract="self::e07_b1"\ntarget_entry_id=0\nparameters='+json.dumps(['u32']*7 if mixed else parameters(s,False))+'\nreturns=["u32"]\n'+slots('package.metadata.txplane.contract_manifest.call_imports')
        typed_stub=''
        if mixed and not function:
            kind='entries' if role else 'call_imports'
            target=('name="preupdate"\nentry_id=1\nrva_symbol="__txplane_domain_entry"' if role else
                    'import_id=1\ntarget_contract="self::e07_b1"\ntarget_entry_id=1')
            text+=f'\n[[{prefix}.{kind}]]\n{target}\nparameters=[]\nreturns=["u32"]\n'+slot(f'{prefix}.{kind}')
            if role:
                typed_stub=f'#[txplane_runtime::entry(module={name})]\npub fn preupdate()->u32 {{0}}\n'
        (m/'Cargo.toml').write_text(text)
        (m/'src/lib.rs').write_text(f'#![no_std]\n#![no_main]\nconst ROLE:u32={role};\nconst PAYLOAD_BYTES:usize={s};\nmod {name} {{\n#[txplane_runtime::entry(module={name})]\npub fn run(_:u32)->u32 {{0}}\n}}\ninclude!("../../../guest.rs");\n')
        if mixed:
            if typed_stub:
                src=m/'src/lib.rs'
                src.write_text(src.read_text().replace('\n}\ninclude!', '\n'+typed_stub+'}\ninclude!',1))
            for name in ('rule.rs', 'material.rs', 'compute.rs'):shutil.copyfile(work/name,m/'src'/name)
        (m/'build.rs').write_text('fn main(){txplane_build::emit_build_script_from_manifest().unwrap();txplane_build::emit_stable_dylib_soname(&std::env::var("CARGO_PKG_NAME").unwrap());if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a|a=="riscv32"){println!("cargo:rustc-link-arg=-T{}/../../.platform/txplane-domain.ld",std::env::var("CARGO_MANIFEST_DIR").unwrap());}}')
    g3_workspace(work)
    return members

def bind_child(member,bound,module_id=94):
    p=member/'out/package.abi';abi=json.loads(p.read_text())
    for row in abi[0]['metadata']:
        if bytes(row['key'])==b'txplane.contract-manifest.v1':
            envelope=json.loads(bytes(row['value']))
            for entry in envelope['manifest']['entries']:
                entry['security_bindings']=[dict(binding_id=0,module_id=module_id,hook_mask=1,config=[])] if bound and entry['entry_id']==0 else []
            row['value']=list(json.dumps(envelope,separators=(',',':')).encode())
    p.write_text(json.dumps(abi))

from e07_g3_providers import serialized_preparation

@serialized_preparation(ROOT)
def prepare(out,s=1024,probe=None,borrowed_v4=False,mixed=False,resume=False,e06_module_only=False):
    if not borrowed_v4:raise ValueError("New placement builds require --borrowed-v4; historical V3 must use frozen source/artifacts")
    if borrowed_v4 and probe is None:raise ValueError('V4 requires a separate explicit off/count/trace build')
    if probe not in (None,'off','count','trace'):raise ValueError('invalid compile probe')
    parameters(s,True);reject_build_overrides();initial_source=source_identity(ROOT);out=Path(out).resolve()
    build_options = configured_options(ROOT, dict(recipe='g3-r04-defined-writer' if mixed else 'g3-r04-v1', mixed=mixed,
        probe=probe, compiler_profile=G3_PROFILE, security_abi=4))
    if e06_module_only:
        build_options['placements'] = ['kernel-module']
    if resume and (not (out/'commands.json').is_file() or any((out/n).exists() for n in ('resolved.json','source.json','source.patch'))):
        raise ValueError('resume requires an unsealed failed build directory; sealed evidence is immutable')
    out.mkdir(parents=True,exist_ok=resume)
    cache=ROOT/'experiments/results/compiler-cache'/('e07-g3-mixed' if mixed else 'e07-g3-synthetic')/str(probe);template=ROOT/'contract-examples/txplane_foundation_acceptance'
    env=dict(CARGO_NET_OFFLINE='true',GEN_CONTRACT_META_NO_INSTALL='1',GEN_CONTRACT_META_LOCKED='1',RISCV_TOOLCHAIN_MODE='check',GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache/'metadata'),RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache/'packer'))
    env.update(G3_PROFILE)
    def cmd(args,cwd=ROOT,extra=None):return command(args,cwd,out,env|(extra or {}))
    cmd([sys.executable,'-B',ROOT/'scripts/build_tools/check-build-toolchains.py','--output',out/'toolchains.json'])
    toolchains=json.loads((out/'toolchains.json').read_text())['toolchains']
    meta=toolchains['metadata'];env.update(GEN_CONTRACT_META_RUSTC=meta['rustc']['path'],GEN_CONTRACT_META_CARGO=meta['cargo']['path'])
    from e07_g3_build_profile import llvm_tool
    nm=llvm_tool(toolchains,'llvm-nm')
    guest_variants=(('plain',False),) if e06_module_only else (('plain',False),('static',True))
    for tag,static in guest_variants:
        work=out/('workspace-'+tag);members=workspace(work,s,static,mixed)
        from e07_g3_trace_build import guest_markers
        guest_markers(ROOT,work,borrowed_v4 and probe=='trace')
        shutil.copyfile(ROOT/'experiments/workloads/w-security-placement-v1'/('static.lock' if static else 'plain.lock'),work/'Cargo.lock')
        cmd(['cargo','generate-lockfile','--offline'],work)
        from component_reuse import acquire, record_commands
        def produce_guest():
            for member in members:cmd(['make','-f',template/'module_artifacts.mk',f'PROJECT_NAME={member.name}',f'SDK_ROOT={ROOT/"sdk-and-tools"}',f'MAKEFILE_DIR={member}/',f'CARGO_TARGET_DIR={cache/"guest"}','CARGO_FLAGS=--offline --locked','artifacts'],member)
            bind_child(members[1],not static,95 if mixed else 94)
            cmd(['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','pack',*[x for m in members for x in ('--module',m)],'-o',out/(tag+'.bpa')])
        audit=tag+'-guest-compiler.json'
        acquire(ROOT,'g3-generated-guest',[
            'sdk-and-tools/crates/txplane-runtime/Cargo.toml','sdk-and-tools/crates/txplane-build/Cargo.toml',
            'sdk-and-tools/tools/source/gen_contract_meta/Cargo.toml','sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml'],
            dict(s=s,static=static,mixed=mixed,probe=probe,borrowed_v4=borrowed_v4,profile=G3_PROFILE),
            {'guest.bpa':out/(tag+'.bpa'),'compiler.json':out/audit},
            lambda:record_commands(out,audit,produce_guest),compiler_target=cache/'guest',
            extra=('experiments/support/runner/e07_g3_synthetic.py','experiments/support/runner/e07_g3_trace_build.py',
                   'experiments/support/runner/e07_g3_build_profile.py','experiments/workloads/w-security-placement-v1',
                   'experiments/workloads/w-mixed-state-guard-v2','experiments/workloads/w-synthetic-guard-v1',
                   'contract-examples/txplane_foundation_acceptance'),receipt=out/(tag+'-guest-reuse.json'))
    guard=out/'guard-workspace';guard.mkdir(exist_ok=resume);t=ROOT/'contract-examples/txplane_t9_serial_callback'
    shutil.copytree(t/'.cargo',guard/'.cargo',dirs_exist_ok=resume);shutil.copyfile(t/'rust-toolchain.toml',guard/'rust-toolchain.toml')
    (guard/'Cargo.toml').write_text(f'''[package]
name="e07-synthetic-guard"
version="0.1.0"
edition="2021"
[workspace]
[lib]
path="{ROOT}/experiments/workloads/{'w-mixed-state-guard-v2/guard.rs' if mixed else 'w-synthetic-guard-v1/guard_v4.rs'}"
crate-type=["cdylib"]
[dependencies]
txplane-security-sdk={{path="{ROOT}/sdk-and-tools/crates/txplane-security-sdk"}}
[profile.release]
panic="abort"
opt-level="z"
lto=true
codegen-units=1
''')
    from e07_g3_trace_build import sdk_markers
    sdk_markers(guard/'Cargo.toml',borrowed_v4 and probe=='trace')
    from e07_g3_trace_build import guard_linker
    linker=guard_linker(ROOT,guard,borrowed_v4)
    (guard/'build.rs').write_text('fn main(){println!("cargo:rustc-link-arg=-T'+str(linker)+'");println!("cargo:rustc-link-arg=-Wl,-e,security_hook_entry");println!("cargo:rustc-link-arg=-Wl,-soname,libe07_synthetic_guard.so");}')
    cmd(['cargo','generate-lockfile','--offline'],guard)
    guard_target=g3_target(guard,ROOT/'contract-examples/txplane_t7_reentry_pair/.platform/riscv32im-unknown-linux-musl.json')
    g3_workspace(guard)
    def produce_guard():
        cmd(['cargo','build','--release','--offline','--locked','--target',guard_target,'--target-dir',cache/'guards'],guard)
        cmd(['cargo','run','--offline','--locked','--quiet','--manifest-path',ROOT/'sdk-and-tools/Cargo.toml','--target-dir',cache/'pack','-p','txplane-kernel-module','--bin','txplane-security-pack','--','pack','--input',cache/'guards/riscv32im-unknown-linux-musl/release/libe07_synthetic_guard.so','--output',out/('mixed.txar' if mixed else 'synthetic.txar'),'--module-id','95' if mixed else '94','--hook-mask','1','--stack-budget','1024','--error-code','77',*(['--abi-version','4'] if borrowed_v4 else [])],ROOT/'sdk-and-tools')
    acquire(ROOT,'g3-generated-guard',['sdk-and-tools/crates/txplane-security-sdk/Cargo.toml',
        'sdk-and-tools/crates/txplane-kernel-module/Cargo.toml'],
        dict(mixed=mixed,probe=probe,borrowed_v4=borrowed_v4,profile=G3_PROFILE),
        {'guard.txar':out/('mixed.txar' if mixed else 'synthetic.txar'),'compiler.json':out/'guard-compiler.json'},
        lambda:record_commands(out,'guard-compiler.json',produce_guard),compiler_target=cache/'guards',
        extra=('experiments/support/runner/e07_g3_synthetic.py','experiments/support/runner/e07_g3_trace_build.py',
               'experiments/support/runner/e07_g3_build_profile.py','experiments/workloads/w-mixed-state-guard-v2',
               'experiments/workloads/w-synthetic-guard-v1','contract-examples/txplane_t9_serial_callback',
               'contract-examples/txplane_t7_reentry_pair/.platform'),receipt=out/'guard-reuse.json')
    from e07_g3_trace_build import kernel_features, audit_kernel_probes
    features={p:f.replace('synth','mixed') for p,f in FEATURES.items()} if mixed else FEATURES
    if e06_module_only:features={'kernel-module':features['kernel-module']}
    for place,feature in features.items():
        cmd(['make','-C',ROOT/'kernel','ABI_SUITE=7','FEATURES='+kernel_features(feature,probe),f'CARGO_TARGET_DIR={cache/"kernel"}',f'KERNEL_ELF={out/(place+".elf")}','all'])
        if e06_module_only:
            shutil.copyfile(out/(place+'.elf.symbols.elf'),out/'kernel-module-symbols.elf')
        log=cmd([nm,'-S','-C',out/(place+'.elf.symbols.elf')]);shutil.copyfile(log,out/(place+'-symbols.txt'))
    audit_kernel_probes(out,probe)
    native_placements = (False, True)
    if e06_module_only:
        native_placements = (False,) if probe == 'trace' else ()
    for host in native_placements:
        for selected_probe in ((probe,) if probe else ('off','count','trace')):
            tag=('host' if host else 'plain')+'-'+selected_probe
            from e07_g3_providers import native_driver_lock, validate_native_driver
            native_target=cache/'native'/tag
            with native_driver_lock(ROOT,native_target):
                cmd(['cargo','build','--offline','--locked','--release','--manifest-path',ROOT/'experiments/support/transaction-driver/Cargo.toml','--features','e07-sec-'+selected_probe+((',e07-mixed-host' if mixed else ',e07-synth-host') if host else ''),'--bin','txplane-control-driver'],extra={'CARGO_TARGET_DIR':str(native_target),'CARGO_PROFILE_RELEASE_LTO':'true','CARGO_PROFILE_RELEASE_CODEGEN_UNITS':'1'})
                shutil.copy2(native_target/'release/txplane-control-driver',out/(tag+'-driver'))
                validate_native_driver(out/(tag+'-driver'), selected_probe, [('MixedStateScanV2' if mixed else 'SyntheticGuard')] if host else [])
    g3_record(out)
    if configured_options(ROOT, {k:v for k,v in build_options.items() if k!='configuration'}) != build_options:
        raise ValueError('configuration changed during G3 build; preserve failed batch')
    write(out/'build-options.json', build_options)
    if source_identity(ROOT)!=initial_source:raise ValueError('source changed during build; discard this batch')
    record_source(ROOT,out,initial_source)
    implementation = dict(host_transport='kernel-canonical-request-v1',
                          scan='aligned-u32-sum-v1', codec='canonical-uleb128-material-v1',
                          kernel_buffer='demand-zero-bss-written-prefix-only',
                          max_requested_protected_calls=64, actual_calls_per_protected_step=2,
                          capacity_certificate='defined-writer-frame-history-v2') if mixed else None
    write(out/'resolved.json',dict(schema='txplane.e07.g3-mixed-build.v5' if mixed else 'txplane.e07.g3-synthetic-build.v1',implementation=implementation,compiled_probe=probe,security_abi=4 if borrowed_v4 else 3,provider_dispatch='formal-v2' if borrowed_v4 else 'historical-module',s=None if mixed else s,placements=list(features),probes=[probe] if probe else ['off','count','trace'],features=features,formal_timing_eligible=False,source=source_identity(ROOT),files={p.name:sha(p) for p in out.iterdir() if p.is_file()}))
    return out

def make_request(build,placement,r=64,n=1,seed=0,probe='off',negative=False):
    build=Path(build);manifest=json.loads((build/'resolved.json').read_text());s=manifest['s']
    if manifest['schema']!='txplane.e07.g3-synthetic-build.v1' or placement not in PLACEMENTS or probe not in ('off','count','trace'):raise ValueError('invalid build/location/probe')
    calls=synthetic_inputs(s,r,n,seed=seed)
    if negative:calls[-1]['expected_token']^=1
    payload=encode_synthetic_root(calls,bytes(24))[24:]
    def item(name):return dict(path=str(build/name),sha256=sha(build/name))
    artifacts=dict(kernel=item(placement+'.elf'),symbols=item(placement+'-symbols.txt'),guest_bpa=item('static.bpa' if placement=='contract-static' else 'plain.bpa'),security_modules=[])
    if placement!='contract-static':artifacts['security_modules']=[dict(artifact_id=59024,input=item('synthetic.txar'),error_codes=[77],kcall_ids=[],system_hooks=[])]
    from e07_g3_providers import is_v4, provider_artifacts
    if is_v4(manifest):artifacts.update(provider_artifacts(build,placement,'SyntheticGuard'))
    step=dict(role='negative' if negative else 'sample',module='e07_a',function='run',payload_hex=payload.hex(),objects=[dict(id=101,access='write')],limit=100000000,transaction_id=1000)
    steps=[step]
    if negative:
        recovery=dict(step,role='recovery',transaction_id=1001,payload_hex=encode_synthetic_root(synthetic_inputs(s,r,n,transaction_index=1,seed=seed),bytes(24))[24:].hex())
        steps.append(recovery)
    req=dict(schema='txplane.control-sequence.request.v1',run_id='synthetic-'+placement,seed=seed,artifacts=artifacts,profile='quick',genesis=dict(objects=[dict(id=101,version=1,owner=42,type_id=61449,data_hex=(10).to_bytes(4,'little').hex())],gas=dict(id=90,version=1,owner=42,balance=1000000000000),caller=42),runner_config=dict(max_resource_limit=100000000,block_height=100,epoch=1,timestamp=1),vectors=[dict(id='synthetic',family='e07-g3-synthetic',case_ids=['E07-SEMANTIC-PLACEMENT-SEC'],path_targets=[],probe=probe,trace_scope='full',setup='history',recipe=dict(steps=steps,parameters=dict(S=s,R=r,N=n,state_object_id=101)))],contract_id='w-synthetic-guard-v1',contract_sha256=sha(build/'workspace-plain/guest.rs'),plan_sha256=sha(Path(__file__)))
    meta=dict(rule='SyntheticGuard',placement=placement,s=s,r=r,n=n,seed=seed,probe=probe,negative_token=negative,calls=calls,expected_final=10 if negative else 10+n,formal_timing_eligible=False)
    return req,meta

def run(build,out,r=64,n=1,seed=0,probe='off',negative=False):
    build=Path(build).resolve();out=Path(out).resolve();manifest=json.loads((build/'resolved.json').read_text())
    for name,digest in manifest['files'].items():
        if sha(build/name)!=digest:raise ValueError('changed artifact '+name)
    out.mkdir(parents=True,exist_ok=False)
    write(out/'build-reference.json',dict(path=str(build),sha256=sha(build/'resolved.json')))
    for placement in PLACEMENTS:
        directory=out/placement;directory.mkdir();req,meta=make_request(build,placement,r,n,seed,probe,negative)
        write(directory/'request.json',req);write(directory/'metadata.json',meta)
        driver=build/(('host' if placement=='host-reference' else 'plain')+'-'+probe+'-driver')
        command([driver,'--control-sequence',directory/'request.json',directory/'raw.jsonl'],ROOT,directory,timeout=1800)
        from e07_g3_synthetic_oracle import verify
        write(directory/'verification.json',verify(directory))
    return out

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('prepare','run'));p.add_argument('--output',required=True);p.add_argument('--build');p.add_argument('--size',type=int,default=1024);p.add_argument('--rounds',type=int,default=64);p.add_argument('--calls',type=int,default=1);p.add_argument('--seed',type=int,default=0);p.add_argument('--probe',choices=('off','count','trace'),default='off');p.add_argument('--negative-token',action='store_true');p.add_argument('--borrowed-v4',action='store_true');a=p.parse_args()
    if a.action=='prepare':print(prepare(a.output,a.size,a.probe,a.borrowed_v4))
    elif not a.build:p.error('--build required')
    else:print(run(a.build,a.output,a.rounds,a.calls,a.seed,a.probe,a.negative_token))
