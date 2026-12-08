"""L05 real Rust/BPA/config fixtures, using the existing SDK artifact pipeline.

No load plan is synthesized here: counts below are expectations which the
chain tests compare with production preflight and real execution separately.
"""
import argparse
import json
import shutil
import sys
from pathlib import Path
from e05_comp import command, write
from e07_security import ROOT, sha


def prepare(out, kernel=None, resume=False):
    out.mkdir(parents=True, exist_ok=resume)
    work = out / 'workspace'
    template = ROOT / 'contract-examples/txplane_foundation_acceptance'
    cache = out / 'build-cache'
    env = dict(CARGO_NET_OFFLINE='true', GEN_CONTRACT_META_NO_INSTALL='1', GEN_CONTRACT_META_LOCKED='1',
               RISCV_TOOLCHAIN_MODE='check',
               GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache / 'metadata'),
               RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache / 'packer'))
    command([sys.executable, ROOT/'scripts/build_tools/check-build-toolchains.py', '--output', out/'toolchains.json'], ROOT, out)
    meta = json.loads((out/'toolchains.json').read_text())['toolchains']['metadata']
    env.update(GEN_CONTRACT_META_RUSTC=meta['rustc']['path'], GEN_CONTRACT_META_CARGO=meta['cargo']['path'])
    if not resume:
        work.mkdir()
        for name in ('.platform', '.cargo'):
            shutil.copytree(template/name, work/name)
        shutil.copyfile(template/'rust-toolchain.toml', work/'rust-toolchain.toml')
    members = []
    cases = []
    security_cases = []

    def member(name, entries, imports=(), domain=None, group_extra=False, group_only=False, security_count=0, deny_last=False):
        m = work/'modules'/name
        (m/'src').mkdir(parents=True, exist_ok=True)
        members.append(m)
        features = ',features=["t6-group"]' if group_extra or group_only else ''
        manifest = f'''[package]
name="{name}"
version="0.1.0"
edition="2021"
[lib]
crate-type=["rlib","cdylib"]
[dependencies]
txplane-runtime={{path="{ROOT}/sdk-and-tools/crates/txplane-runtime"{features}}}
[build-dependencies]
txplane-build={{path="{ROOT}/sdk-and-tools/crates/txplane-build"}}
[package.metadata.txplane]
collect=true
[package.metadata.txplane.dependencies]
txplane-runtime="0x1"
[package.metadata.txplane.contract_manifest]
heap_size=65536
stack_size=65536
instruction_budget=100000000
'''
        if domain is not None:
            manifest += f'domain_id={domain}\n'
        if security_count:
            bindings = ','.join(
                '{binding_id='+str(i)+',module_id=64,hook_mask=1,config='+
                ('[0,0,0,0]' if deny_last and i == security_count-1 else '[255,255,255,255]')+'}'
                for i in range(security_count))
            manifest += 'entries=[{name="run",visibility="public",security_bindings=['+bindings+']}]\n'
        for i, target, entry in imports:
            manifest += f'''[[package.metadata.txplane.contract_manifest.call_imports]]
import_id={i}
target_contract="self::{target}"
target_entry_id={entry}
parameters=[]
returns=["u32"]
'''
        functions = []
        dispatch = []
        for index, (function, body) in enumerate(entries):
            functions.append(f'#[txplane_runtime::entry(module={name})]\nfn {function}()->u32{{{body}}}')
            dispatch.append(f'{index}=>{function}(),')
        group = '#[txplane_runtime::group_export(module=loading_extra)] pub fn identity(argument:u32)->u32{argument}' if group_only else ''
        # The additional same-domain zero-entry member is an actual import;
        # it is only used in the 65-member rejected closure.
        if group_extra:
            functions[0] = functions[0].replace('let mut sum=0;', 'let mut sum=txplane_runtime::group_call!(loading_extra::identity(0));')
        invoke = '''fn invoke(id:u32)->u32{let mut out=[0u8;4]; match txplane_runtime::call::invoke(id,&[],&mut out){Ok(4)=>u32::from_le_bytes(out),_=>txplane_runtime::fail(0xCB01,b"loading call")}}'''
        entry = f'txplane_runtime::txplane_domain_entry!(module="{name}",entries{{{"".join(dispatch)}}});' if entries else ''
        (m/'src/lib.rs').write_text(f'#![no_std]\n#![no_main]\nmod {name}{{\n'+ '\n'.join(functions)+group+invoke+entry+'}\n')
        (m/'Cargo.toml').write_text(manifest)
        (m/'build.rs').write_text('fn main(){txplane_build::emit_build_script_from_manifest().unwrap();txplane_build::emit_stable_dylib_soname(&std::env::var("CARGO_PKG_NAME").unwrap());if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a|a=="riscv32"){println!("cargo:rustc-link-arg=-T{}/../../.platform/txplane-domain.ld",std::env::var("CARGO_MANIFEST_DIR").unwrap());}}')

    # Workspace position is the declared group index. Only these two share 700.
    member('loading_extra', [], domain=700, group_only=True)
    for count in (2, 31, 32, 33, 64, 65):
        name = f'loading_members_{count}'
        leaves = min(count-1, 63)
        body = f'let mut sum=0;for i in 0..{leaves}{{sum+=invoke(i);}}if sum!={leaves*(leaves+1)//2}{{txplane_runtime::fail(0xCB02,b"sum");}}sum'
        member(name, [('run', body)], [(i, f'loading_leaf_{i+1}', 0) for i in range(leaves)], domain=700 if count==65 else None, group_extra=count==65)
        cases.append(dict(module=name, members=count, entries=min(count,64), domains=min(count,64), bindings=leaves, result=leaves*(leaves+1)//2, accepts=count<=64))
    for i in range(1,64):
        member(f'loading_leaf_{i}', [('value',str(i))])
    for n in (32,33):
        member(f'loading_bank_{n}', [(f'value{i}',str(i)) for i in range(n)])
        name=f'loading_entries_{n+32}'
        member(name, [('run', 'invoke(0)')]+[(f'spare{i}',str(i)) for i in range(1,32)], [(0,f'loading_bank_{n}',n-1)])
        cases.append(dict(module=name,members=2,entries=n+32,domains=2,bindings=1,result=n-1,accepts=n==32))
    for n in (256,257):
        name=f'loading_bindings_{n}'
        member(name,[('run',f'invoke({n-1})')],[(i,'loading_leaf_1',0) for i in range(n)])
        cases.append(dict(module=name,members=2,entries=2,domains=2,bindings=n,result=1,accepts=n==256))
    for count, deny_last in ((256, False), (256, True), (257, False)):
        name=f'loading_security_{count}_{"deny" if deny_last else "allow"}'
        member(name, [('run', str(count)), ('spare1', '1')], security_count=count, deny_last=deny_last)
        security_cases.append(dict(module=name,bindings=count,deny_last=deny_last))
    (work/'Cargo.toml').write_text('[workspace]\nresolver="2"\nmembers='+json.dumps([f'modules/{m.name}' for m in members])+'\n[profile.release]\npanic="abort"\nopt-level="z"\nlto=false\ncodegen-units=1\n')
    for m in members:
        command(['make','-f',template/'module_artifacts.mk',f'PROJECT_NAME={m.name}',f'SDK_ROOT={ROOT/"sdk-and-tools"}',f'MAKEFILE_DIR={m}/',f'CARGO_TARGET_DIR={cache/"guest"}','CARGO_FLAGS=--offline','artifacts'],m,out,env)
    command(['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','pack',*[v for m in members for v in ('--module',m)],'-o',out/'loading.bpa'],ROOT,out,env)
    command(['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','verify','-i',out/'loading.bpa','--target-profile','stable-v1'],ROOT,out,env)
    for case in security_cases:
        module=work/'modules'/case['module']
        case['files']={name:sha(module/name) for name in ('Cargo.toml','src/lib.rs',f'out/{module.name}.so','out/package.abi')}

    security=out/'security'
    original=ROOT/'contract-examples/txplane_perf_sensitive/security-modules'
    # A resumed Guest build may not have reached this later phase yet.
    security.mkdir(exist_ok=True)
    for name in ('.cargo','.platform'):
        if not (security/name).exists():
            shutil.copytree(original/name,security/name)
    shutil.copyfile(original.parent/'.platform/txplane-security.ld',security/'.platform/txplane-security.ld')
    if not (security/'rust-toolchain.toml').exists():
        shutil.copyfile(original.parent/'rust-toolchain.toml',security/'rust-toolchain.toml')
    (security/'guard/src').mkdir(parents=True,exist_ok=True)
    shutil.copyfile(ROOT/'experiments/workloads/w-opt010-loading-v1/security.rs',security/'guard/src/lib.rs')
    (security/'Cargo.toml').write_text('[workspace]\nmembers=["guard"]\nresolver="2"\n[profile.release]\npanic="abort"\nstrip=true\nopt-level="z"\nlto=true\ncodegen-units=1\n')
    (security/'guard/Cargo.toml').write_text(f'[package]\nname="loading_guard"\nversion="0.1.0"\nedition="2021"\n[lib]\ncrate-type=["cdylib"]\n[dependencies]\ntxplane-security-sdk={{path="{ROOT}/sdk-and-tools/crates/txplane-security-sdk"}}\n')
    (security/'guard/build.rs').write_text('fn main(){if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a|a=="riscv32"){println!("cargo:rustc-link-arg=-T{}/../.platform/txplane-security.ld",std::env::var("CARGO_MANIFEST_DIR").unwrap());println!("cargo:rustc-link-arg=-Wl,-soname,libloading_guard.so");}}')
    command([sys.executable,ROOT/'sdk-and-tools/crates/txplane-build/scripts/cargo_module.py','--artifact-name','loading_guard','--output',out/'loading_guard.elf','--','cargo','build','--release','--target','.platform/riscv32im-unknown-linux-musl.json','-p','loading_guard'],security,out,env|{'CARGO_TARGET_DIR':str(cache/'security')})
    if kernel is None:
        write(out/'guest-build.json',dict(schema='txplane.opt010.loading-guest-build.v1',status='PENDING_KERNEL_BINDING',cases=cases,security_cases=security_cases,files={p.name:sha(p) for p in out.iterdir() if p.is_file()}))
        return
    command(['cargo','build','--offline','--manifest-path',ROOT/'sdk-and-tools/Cargo.toml','-p','txplane-kernel-module','--bin','txplane-security-pack'],ROOT,out,env|{'CARGO_TARGET_DIR':str(cache/'security-pack')})
    pack=cache/'security-pack/debug/txplane-security-pack'
    for size in (4,516,16380):
        for deny in (False,True):
            config=b'\xff'*size
            if deny: config=config[:-4]+bytes(4)
            dest=out/f'config-{size}-{"deny" if deny else "allow"}.txar'
            command([pack,'pack','--input',out/'loading_guard.elf','--output',dest,'--module-id','64','--hook-mask','1','--stack-budget','1024','--error-code','77','--config-hex',config.hex(),'--target-profile','stable-v1','--kernel',kernel],ROOT,out,env)
            command([pack,'verify',dest,'--target-profile','stable-v1','--kernel',kernel],ROOT,out,env)
    write(out/'resolved.json',dict(schema='txplane.opt010.loading.v1',cases=cases,security_cases=security_cases,kernel=dict(path=str(kernel),sha256=sha(kernel)),files={p.name:sha(p) for p in out.iterdir() if p.is_file() and p.name!='resolved.json'}))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',required=True,type=Path);p.add_argument('--kernel',type=Path);p.add_argument('--resume',action='store_true');a=p.parse_args()
    prepare(a.output.resolve(),a.kernel.resolve() if a.kernel else None,a.resume)
