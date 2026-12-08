"""Source-built L06-L10 object/type fixtures; never fabricates VM authority."""
import argparse, json, shutil, sys
from pathlib import Path
from e05_comp import command, write
from e07_security import ROOT, sha

TYPE_IDS = [7, 65] + [1000 + 17*i for i in range(63)]
def object_slot(prefix, direction, position=0, policy=2, object_type=7):
    return f'''\n[[{prefix}.object_slots]]
position={position}
direction="{direction}"
policy_id={policy}
source="sender_provided"
bound_state_key=0
object_type_id={object_type}
layout_ref=1
'''
def prepare(out, kernel, resume=False, type_counts=(4,17,64), coin=False, policies=False, functions=False):
    if functions and (coin or policies or tuple(type_counts) != (4,)):
        raise ValueError("FUNCTION fixture requires four types without Coin/policy variants")
    if policies and (coin or tuple(type_counts) != (4,)):
        raise ValueError("policy fixture requires --type-counts 4 without --coin")
    if coin and tuple(type_counts) != (4,):
        raise ValueError("mixed Coin fixture requires --type-counts 4")
    out.mkdir(parents=True, exist_ok=resume)
    template=ROOT/'contract-examples/txplane_foundation_acceptance'
    cache=ROOT/'experiments/results/compiler-cache/opt010-objects'
    env=dict(CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='4', GEN_CONTRACT_META_NO_INSTALL='1',
             GEN_CONTRACT_META_LOCKED='1', RISCV_TOOLCHAIN_MODE='check',
             GEN_CONTRACT_META_BUILD_TARGET_DIR=str(cache/'metadata'), RUST_BPA_PACK_BUILD_TARGET_DIR=str(cache/'packer'))
    command([sys.executable,ROOT/'scripts/build_tools/check-build-toolchains.py','--output',out/'toolchains.json'],ROOT,out)
    meta=json.loads((out/'toolchains.json').read_text())['toolchains']['metadata']
    env.update(GEN_CONTRACT_META_RUSTC=meta['rustc']['path'],GEN_CONTRACT_META_CARGO=meta['cargo']['path'])
    work=out/'workspace'; work.mkdir(exist_ok=resume)
    for name in ('.platform','.cargo'):
        if not (work/name).exists(): shutil.copytree(template/name,work/name)
    shutil.copyfile(template/'rust-toolchain.toml',work/'rust-toolchain.toml')
    shutil.copyfile(ROOT/'experiments/workloads/w-opt010-objects-v1/guest.rs',work/'guest.rs')
    (work/'Cargo.toml').write_text('[workspace]\nresolver="2"\nmembers=["modules/objects_root","modules/objects_child"]\n[profile.release]\npanic="abort"\nopt-level="z"\nlto=false\ncodegen-units=1\n')
    for count in type_counts:
        members=[]
        for role,name in enumerate(('objects_root','objects_child')):
            m=work/'modules'/name; (m/'src').mkdir(parents=True,exist_ok=True);members.append(m)
            allowed=TYPE_IDS[:count] if role==0 else []
            # Coin services create Kernel-namespace types. Calling those
            # services does not grant generic USER CREATE authority for them.
            manifest=f'''[package]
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
event_types={json.dumps([1]+list(range(3,66)))}
domain_id={800+role}
creatable_object_types={json.dumps(allowed)}
heap_size=65536
stack_size=65536
instruction_budget=100000000
'''
            if role==1:
                for local in TYPE_IDS[:count]:
                    manifest+=f'\n[[package.metadata.txplane.contract_manifest.object_type_imports]]\nlocal_type_id={local}\ndefining_contract="self::objects_root"\ndefining_type_id={local}\n'
            entries=[('lifecycle',['u32']*3),('imported',['u32']),('type_probe',['u32']),('epochs',['u32'])] if role==0 else [('touch',['u32']),('type_probe',['u32']),('epoch_step',['u32'])]
            entries += [(name,['u32']) for name in ('borrow_chain','borrow_one','read_chain','read_one')]
            if role==0:
                entries.append(('grant_history',['u32']))
                entries.append(('events',['u32']*4))
                if coin: entries.append(('mixed_coin',['u32']*2))
                if functions: entries.append(('function_request',['u32']*2))
            if not coin and not policies and role==1: entries.append(('events',['u32']*4))
            if coin and role==1: entries.append(("coin_touch",["u32"]))
            if policies: entries.append(("policy_root" if role==0 else "policy_child", ["u32"]*(2 if role==0 else 1)))
            writer_base=11 if coin or policies or functions else 10
            if role==0: entries += [('write_one',['u32'])]
            declarations=[]
            for index,(function,params) in enumerate(entries):
                prefix='package.metadata.txplane.contract_manifest.entries'
                manifest+=f'\n[[{prefix}]]\nname="{function}"\nentry_id={index}\nrva_symbol="__txplane_domain_entry"\nparameters={json.dumps(params)}\nreturns=["u32"]\n'
                if function.startswith('policy_'):
                    manifest+='security_bindings=[{binding_id=0,module_id=97,hook_mask=4,config=[]}]\n'
                if function in ('imported','touch'): manifest+=object_slot(prefix,'input')
                if function=='coin_touch':
                    manifest+=object_slot(prefix,'input',object_type=0x434f0001)+object_slot(prefix,'return',object_type=0x434f0001)
                if function=='touch': manifest+=object_slot(prefix,'return')
                if function in ('epochs','epoch_step'):
                    for position in range(8 if function=='epochs' else 1): manifest+=object_slot(prefix,'input',position)
                if function=='write_one': manifest+=object_slot(prefix,'input')
                if function in ('borrow_chain','borrow_one','read_chain','read_one','grant_history'):
                    for position in range(1 if function.endswith('_one') else 64):
                        manifest+=object_slot(prefix,'input',position,2 if function.startswith('borrow') and position<32 else 1)
                declarations.append(f'#[txplane_runtime::entry(module={name})]\nfn {function}('+','.join(f'_a{i}:u32' for i in range(len(params)))+')->u32{0}\n')
            if role==0:
                prefix='package.metadata.txplane.contract_manifest.call_imports'
                manifest+=f'\n[[{prefix}]]\nimport_id=0\ntarget_contract="self::objects_child"\ntarget_entry_id=0\nparameters=["u32"]\nreturns=["u32"]\n'+object_slot(prefix,'input')+object_slot(prefix,'return')
                manifest+=f'\n[[{prefix}]]\nimport_id=1\ntarget_contract="self::objects_child"\ntarget_entry_id=2\nparameters=["u32"]\nreturns=["u32"]\n'
                manifest+=object_slot(prefix,'input')
            prefix='package.metadata.txplane.contract_manifest.call_imports'
            for index,function in enumerate(('borrow_chain','borrow_one','read_chain','read_one')):
                target='objects_child' if role==0 else 'objects_root'
                entry=(3 if role==0 else 4)+index
                manifest+=f'\n[[{prefix}]]\nimport_id={(2 if role==0 else 0)+index}\ntarget_contract="self::{target}"\ntarget_entry_id={entry}\nparameters=["u32"]\nreturns=["u32"]\n'
                for position in range(1 if function.endswith('_one') else 64):
                    manifest+=object_slot(prefix,'input',position,2 if function.startswith('borrow') and position<32 else 1)
            if not policies and not coin and role==0:
                manifest+='\n[[package.metadata.txplane.contract_manifest.call_imports]]\nimport_id=6\ntarget_contract="self::objects_child"\ntarget_entry_id=7\nparameters=["u32","u32","u32","u32"]\nreturns=["u32"]\n'
            if policies and role==0:
                manifest+='\n[[package.metadata.txplane.contract_manifest.call_imports]]\nimport_id=6\ntarget_contract="self::objects_child"\ntarget_entry_id=7\nparameters=["u32"]\nreturns=["u32"]\n'
            if coin and role==0:
                prefix='package.metadata.txplane.contract_manifest.call_imports'
                manifest+='\n[['+prefix+']]\nimport_id=6\ntarget_contract="self::objects_child"\ntarget_entry_id=7\nparameters=["u32"]\nreturns=["u32"]\n'
                manifest+=object_slot(prefix,'input',object_type=0x434f0001)+object_slot(prefix,'return',object_type=0x434f0001)
            if role==1:
                for index,slots in enumerate((1,)):
                    prefix='package.metadata.txplane.contract_manifest.call_imports'
                    manifest+=f'\n[[{prefix}]]\nimport_id={4+index}\ntarget_contract="self::objects_root"\ntarget_entry_id={writer_base+index}\nparameters=["u32"]\nreturns=["u32"]\n'
                    for position in range(slots): manifest+=object_slot(prefix,'input',position)
            (m/'Cargo.toml').write_text(manifest)
            cells=''.join(f'txplane_runtime::declare_object_type!(type_{local}, {local});\n' for local in TYPE_IDS[:count])
            binding='fn bound_type(local:u32)->u32 {match local {'+''.join(f'{local}=>type_{local}(),' for local in TYPE_IDS[:count])+'_=>local}}\n'
            (m/'src/lib.rs').write_text(f'#![no_std]\n#![no_main]\nconst ROLE:u32={role};\nconst WRITER_BASE:u32={writer_base};\nconst COIN_FIXTURE:bool={str(coin).lower()};\nconst POLICY_FIXTURE:bool={str(policies).lower()};\nconst FUNCTION_FIXTURE:bool={str(functions).lower()};\n'+cells+binding+f'mod {name}{{'+''.join(declarations)+'}\ninclude!("../../../guest.rs");\n')
            (m/'build.rs').write_text('fn main(){txplane_build::emit_build_script_from_manifest().unwrap();txplane_build::emit_stable_dylib_soname(&std::env::var("CARGO_PKG_NAME").unwrap());if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a|a=="riscv32"){println!("cargo:rustc-link-arg=-T{}/../../.platform/txplane-domain.ld",std::env::var("CARGO_MANIFEST_DIR").unwrap());}}')
        for m in members:
            command(['make','-f',template/'module_artifacts.mk',f'PROJECT_NAME={m.name}',f'SDK_ROOT={ROOT/"sdk-and-tools"}',f'MAKEFILE_DIR={m}/',f'CARGO_TARGET_DIR={cache/"guest"}','CARGO_FLAGS=--offline','artifacts'],m,out,env)
        command(['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','pack',*[v for m in members for v in ('--module',m)],'-o',out/f'objects-{count}.bpa'],ROOT,out,env)
        command(['sh',ROOT/'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh','verify','-i',out/f'objects-{count}.bpa','--target-profile','stable-v1'],ROOT,out,env)
    write(out/'resolved.json',dict(schema='txplane.opt010.objects.v1',coin=coin,policies=policies,functions=functions,type_counts=list(type_counts),type_ids=TYPE_IDS,kernel=dict(path=str(kernel),sha256=sha(kernel)),guest_sha256=sha(work/'guest.rs'),files={p.name:sha(p) for p in out.glob('*.bpa')}))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',required=True,type=Path);p.add_argument('--kernel',required=True,type=Path);p.add_argument('--resume',action='store_true');p.add_argument('--coin',action='store_true');p.add_argument('--type-counts',type=int,nargs='+',choices=(4,17,64),default=[4,17,64]);a=p.parse_args()
    prepare(a.output.resolve(),a.kernel.resolve(),a.resume,a.type_counts,a.coin)
