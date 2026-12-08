"""Real ABI/capacity execution fixture. Mandatory-path evidence, not four-placement GS evidence."""
import argparse,json,os,shutil,sys
from pathlib import Path
from e05_comp import command,write
from e07_security import ROOT,sha

ENTRIES=(('run',64),('small',16),('return64',64),('tiny',2),
         ('root5',5),('root64',64),('root_interleaved64',64),('depth',0))

def slots(prefix,k,direction='input',interleaved=False):
    return ''.join(f'''\n[[{prefix}.object_slots]]
position={2*i+1 if interleaved else i}
direction="{direction}"
policy_id={2 if i<k//2 else 1}
source="sender_provided"
bound_state_key=0
object_type_id=61447
layout_ref=1
''' for i in range(k))

def prepare(out,resume=False,memory_backend='software-mmu',kernel=None,symbol_elf=None):
    out.mkdir(parents=True,exist_ok=resume)
    cache=ROOT/'experiments/results/compiler-cache/opt009'
    env=dict(CARGO_NET_OFFLINE='true',GEN_CONTRACT_META_NO_INSTALL='1',GEN_CONTRACT_META_LOCKED='1',RISCV_TOOLCHAIN_MODE='check',GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache/'metadata'),RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache/'packer'))
    command([sys.executable,ROOT/'scripts/build_tools/check-build-toolchains.py','--output',out/'toolchains.json'],ROOT,out)
    meta=json.loads((out/'toolchains.json').read_text())['toolchains']['metadata']
    env.update(GEN_CONTRACT_META_RUSTC=meta['rustc']['path'],GEN_CONTRACT_META_CARGO=meta['cargo']['path'])
    template=ROOT/'contract-examples/txplane_foundation_acceptance'
    if not resume:
        work=out/'workspace';work.mkdir()
        template=ROOT/'contract-examples/txplane_foundation_acceptance'
        for n in ('.platform','.cargo'):shutil.copytree(template/n,work/n)
        shutil.copyfile(template/'rust-toolchain.toml',work/'rust-toolchain.toml')
        shutil.copyfile(ROOT/'experiments/workloads/w-opt009-capacity-v1/guest.rs',work/'guest.rs')
        (work/'Cargo.toml').write_text('[workspace]\nresolver="2"\nmembers=["modules/e07_a","modules/e07_b1"]\n[profile.release]\npanic="abort"\nopt-level="z"\nlto=false\ncodegen-units=1\n')
        members=[]
        for role,name in enumerate(('e07_a','e07_b1')):
            m=work/'modules'/name; (m/'src').mkdir(parents=True);members.append(m)
            text=f'''[package]
    name="{name}"
    version="0.1.0"
    edition="2021"
    [lib]
    crate-type=["rlib","cdylib"]
    [features]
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
    creatable_object_types={[61447] if role == 1 else []}
    heap_size=65536
    stack_size=65536
    instruction_budget=100000000
    dependencies=[]
    '''
            for entry,(function,k) in enumerate(ENTRIES):
                prefix='package.metadata.txplane.contract_manifest.entries'
                objects_returned=4<=entry<=6 or role==1 and entry==2
                ordinary_returns=['u32']*64 if entry==6 else ([] if objects_returned else ['u32'])
                text+=f'\n[[{prefix}]]\nname="{function}"\nentry_id={entry}\nrva_symbol="__txplane_domain_entry"\nparameters=["u32"]\nreturns={json.dumps(ordinary_returns)}\n'+slots(prefix,k)
                if objects_returned:text+=slots(prefix,k,'return',entry==6)
            if role in (0,1):
                for entry,(_,k) in enumerate(ENTRIES):
                    if role==1 and entry!=7:continue
                    prefix='package.metadata.txplane.contract_manifest.call_imports'
                    target='e07_b1' if role==0 else 'e07_a'
                    ordinary_returns=['u32']*64 if entry==6 else ([] if entry==2 or 4<=entry<=6 else ['u32'])
                    text+=f'\n[[{prefix}]]\nimport_id={entry if role==0 else 0}\ntarget_contract="self::{target}"\ntarget_entry_id={entry}\nparameters=["u32"]\nreturns={json.dumps(ordinary_returns)}\n'+slots(prefix,k)
                    if entry==2 or 4<=entry<=6:text+=slots(prefix,k,'return',entry==6)
            (m/'Cargo.toml').write_text(text)
            declarations=[]
            for entry,(function,_) in enumerate(ENTRIES):
                result='->('+','.join(['u32']*64)+') {('+','.join(['0']*64)+')}' if entry==6 else (' {}' if 4<=entry<=6 or role==1 and entry==2 else '->u32 {0}')
                declarations.append(f'#[txplane_runtime::entry(module={name})]\npub fn {function}(_:u32){result}\n')
            (m/'src/lib.rs').write_text(f'#![no_std]\n#![no_main]\nconst ROLE:u32={role};\nmod {name} {{\n'+''.join(declarations)+'}\ninclude!("../../../guest.rs");\n')
            (m/'build.rs').write_text('fn main(){txplane_build::emit_build_script_from_manifest().unwrap();txplane_build::emit_stable_dylib_soname(&std::env::var("CARGO_PKG_NAME").unwrap());if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a|a=="riscv32"){println!("cargo:rustc-link-arg=-T{}/../../.platform/txplane-domain.ld",std::env::var("CARGO_MANIFEST_DIR").unwrap());}}')
    else:
        work=out/'workspace'
        members=[work/'modules'/n for n in ('e07_a','e07_b1')]
    shutil.copyfile(ROOT/'experiments/workloads/w-opt009-capacity-v1/guest.rs',work/'guest.rs')
    for m in members:
        command(['make','-f',template/'module_artifacts.mk',f'PROJECT_NAME={m.name}',f'SDK_ROOT={ROOT/"sdk-and-tools"}',f'MAKEFILE_DIR={m}/',f'CARGO_TARGET_DIR={cache/"guest"}','CARGO_FLAGS=--offline','artifacts'],m,out,env)
    command(['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','pack',*[x for m in members for x in ('--module',m)],'-o',out/'capacity.bpa'],ROOT,out,env)
    if kernel is None:command(['make','-C',ROOT/'kernel','FEATURES=security-evidence,capacity-observation','all'],ROOT,out,env)
    shutil.copyfile(kernel or ROOT/'kernel/kernel.elf',out/'kernel.elf')
    backends=('software-mmu','host-mmu') if memory_backend=='both' else (memory_backend,)
    for backend in backends:
        host_cache=cache/'host'/backend
        features=f'capacity-trace,txplane-chain/{backend}-only'
        command(['cargo','build','--offline','--manifest-path',ROOT/'experiments/support/transaction-driver/Cargo.toml','--features',features,'--bin','txplane-control-driver'],ROOT,out,env|{'CARGO_TARGET_DIR':str(host_cache)})
        shutil.copy2(host_cache/'debug/txplane-control-driver',out/f'driver-{backend}')
    # Reuse the established symbol-only PT_LOAD comparison. Symbols are only
    # valid for the exact executable bytes, addresses, lengths and permissions.
    from e07_bc_breakdown import loads
    symbol_elf=symbol_elf or ROOT/'kernel/target/riscv32im-unknown-none-elf/release-lto/minikernel'
    if not loads(out/'kernel.elf') or loads(out/'kernel.elf')!=loads(symbol_elf):
        raise ValueError('symbol ELF PT_LOAD differs from executed Kernel')
    shutil.copyfile(symbol_elf,out/'kernel-symbols.elf')
    command(['llvm-nm','-S','-C',out/'kernel-symbols.elf'],ROOT,out)
    # command's stdout is the symbol artifact.
    shutil.copyfile(sorted(out.glob('command-*.log'))[-1],out/'symbols.txt')
    write(out/'resolved.json',dict(schema='txplane.opt010.capacity-build.v4',memory_backends=list(backends),guest_sha256=sha(ROOT/'experiments/workloads/w-opt009-capacity-v1/guest.rs'),files={p.name:sha(p) for p in out.iterdir() if p.is_file() and p.name!='resolved.json'}))

def run(build,out,memory_backend='software-mmu'):
    # Fail before reading artifacts or executing the driver when assertions
    # required by the independent acceptance oracle have been disabled.
    from opt009_oracle import verify
    manifest=json.loads((build/'resolved.json').read_text())
    if manifest.get('schema')!='txplane.opt010.capacity-build.v4':
        raise ValueError('activation cases require a freshly prepared capacity v4 build')
    if memory_backend not in manifest['memory_backends']:
        raise ValueError('requested memory backend was not prepared')
    required={'kernel.elf','kernel-symbols.elf','symbols.txt','capacity.bpa',f'driver-{memory_backend}'}
    if not required<=manifest['files'].keys():
        raise ValueError('prepared artifact inventory is incomplete')
    for name,digest in manifest['files'].items():
        if Path(name).name!=name or sha(build/name)!=digest:
            raise ValueError(f'prepared artifact changed: {name}')
    from e07_bc_breakdown import loads
    if not loads(build/'kernel.elf') or loads(build/'kernel.elf')!=loads(build/'kernel-symbols.elf'):
        raise ValueError('prepared symbol ELF PT_LOAD differs from executed Kernel')
    out.mkdir(parents=True,exist_ok=False)
    def item(name):return dict(path=str(build/name),sha256=sha(build/name))
    vectors=[]
    for name,k,op in [(name,k,8 if name=='small' else 1) for name,k in ENTRIES if name!='depth']:
        step=dict(role='sample',module='e07_a',function=name,payload_hex=op.to_bytes(4,'little').hex(),objects=[dict(id=101+i,access='write' if i<k//2 else 'read') for i in range(k)],limit=100000000,transaction_id=1000)
        vectors.append(dict(id=name,family='opt009-capacity',case_ids=['OPT009-CAPACITY'],path_targets=[],probe='trace',trace_scope='full',setup='history',recipe=dict(steps=[step])))
    steps=[]
    for index,(name,k,op) in enumerate((('root5',5,1),('root_interleaved64',64,1),
                                     ('root5',5,1),('root_interleaved64',64,2),('root5',5,1))):
        steps.append(dict(role='sample' if op==2 else 'recovery',module='e07_a',function=name,
                          payload_hex=op.to_bytes(4,'little').hex(),
                          objects=[dict(id=101+i,access='write' if i<k//2 else 'read') for i in range(k)],
                          limit=100000000,transaction_id=2000+index))
    vectors.append(dict(id='root_projection_recovery',family='opt010-root-projection',case_ids=['OPT010-ROOT-PROJECTION'],
                        path_targets=[],probe='trace',trace_scope='full',setup='history',recipe=dict(steps=steps)))
    for count in (64,65):
        steps=[]
        for index,op in enumerate((count,1)):
            steps.append(dict(role='sample' if index==0 else 'recovery',module='e07_a',function='tiny',
                              payload_hex=op.to_bytes(4,'little').hex(),objects=[dict(id=101,access='write'),dict(id=102,access='read')],
                              limit=100000000,transaction_id=3000+index))
        vectors.append(dict(id=f'frames{count}',family='opt010-frame-history',case_ids=['OPT010-FRAME-HISTORY'],
                            path_targets=[],probe='trace',trace_scope='full',setup='history',recipe=dict(steps=steps)))
    for depth in (6,16,31,32):
        steps=[dict(role='sample' if index==0 else 'recovery',module='e07_a',function='depth',
                    payload_hex=value.to_bytes(4,'little').hex(),objects=[],limit=100000000,
                    transaction_id=4000+depth*2+index) for index,value in enumerate((depth,3))]
        vectors.append(dict(id=f'depth{depth}',family='opt010-activation',case_ids=['OPT010-ACTIVATION'],
                            path_targets=[],probe='trace',trace_scope='full',setup='history',recipe=dict(steps=steps)))
    request=dict(schema='txplane.control-sequence.request.v1',run_id='opt010-capacity-v4',seed=0,artifacts=dict(kernel=item('kernel.elf'),symbols=item('symbols.txt'),guest_bpa=item('capacity.bpa'),security_modules=[]),profile='quick',genesis=dict(objects=[dict(id=101+i,version=1,owner=42,type_id=61447,data_hex=(10).to_bytes(4,'little').hex()) for i in range(64)],gas=dict(id=90,version=1,owner=42,balance=1000000000000),caller=42),runner_config=dict(max_resource_limit=100000000,block_height=100,epoch=1,timestamp=1),vectors=vectors,contract_id='w-opt010-capacity-v4',contract_sha256=manifest['guest_sha256'],plan_sha256=sha(Path(__file__)))
    write(out/'request.json',request)
    write(out/'build-reference.json',dict(path=str(build/'resolved.json'),sha256=sha(build/'resolved.json'),memory_backend=memory_backend,driver=item(f'driver-{memory_backend}')))
    # Build locators and recipes are already bound to the compiled artifacts.
    # Runtime manifests, node overrides and unknown execution controls must
    # still reach the driver's strict rejection check.
    build_only=('TXPLANE_CACHE_ROOT','TXPLANE_ACCEPTANCE_CACHE_ROOT','TXPLANE_CONFIG_RECIPES','TXPLANE_PREPARED_ABI',
                'TXPLANE_PREPARED_VM','TXPLANE_PREPARED_SDK','TXPLANE_PREPARED_KERNEL')
    write(out/'execution-environment.json',dict(
        schema='txplane.capacity-execution-environment.v1',
        removed_build_locators={name:os.environ[name] for name in build_only if name in os.environ},
        retained_override_names=sorted(name for name in os.environ
            if (name.startswith('TXPLANE_') or name=='RISCV_ITEXT') and name not in build_only),
        policy='All retained overrides must be rejected by the frozen driver before input execution.'))
    command(['env',*[arg for name in build_only for arg in ('-u',name)],
             build/f'driver-{memory_backend}','--control-sequence',out/'request.json',out/'raw.jsonl'],ROOT,out,timeout=1800)
    write(out/'verification.json',verify(out))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['prepare','run'],nargs='?',default='prepare');p.add_argument('--resume',action='store_true');p.add_argument('--output',required=True);p.add_argument('--build');p.add_argument('--kernel');p.add_argument('--symbol-elf');p.add_argument('--memory-backend',choices=['software-mmu','host-mmu','both'],default='software-mmu');a=p.parse_args()
    if a.action=='prepare':prepare(Path(a.output).resolve(),a.resume,a.memory_backend,Path(a.kernel).resolve() if a.kernel else None,Path(a.symbol_elf).resolve() if a.symbol_elf else None)
    else:
        if not a.build:p.error('--build required')
        if a.memory_backend=='both':p.error('run selects one memory backend at a time')
        run(Path(a.build).resolve(),Path(a.output).resolve(),a.memory_backend)
