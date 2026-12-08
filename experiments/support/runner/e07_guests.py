"""Frozen G3 business, independent contract domains; only static-rule glue differs."""
import json
from pathlib import Path
import shutil
NAMES=('e07_a','e07_b1','e07_b2','e07_b3','e07_b4')
def materialize(root, output, static=False, version="v1", fault=None):
    root,output=Path(root),Path(output)
    output.mkdir(parents=True)
    template=root/'contract-examples/txplane_foundation_acceptance'
    for n in ('.cargo','.platform'):shutil.copytree(template/n,output/n)
    shutil.copyfile(template/'rust-toolchain.toml',output/'rust-toolchain.toml')
    for n in ('guest.rs','rule.rs'):shutil.copyfile(root/('experiments/workloads/w-security-placement-'+version)/n,output/n)
    (output/'Cargo.toml').write_text('[workspace]\nresolver="2"\nmembers='+json.dumps(['modules/'+n for n in NAMES])+ '\n[profile.release]\npanic="abort"\nopt-level="z"\nlto=false\ncodegen-units=1\n')
    for role,name in enumerate(NAMES):
        p=output/'modules'/name;(p/'src').mkdir(parents=True)
        sdk=root/'sdk-and-tools/crates'
        text=f'''[package]
name="{name}"
version="0.1.0"
edition="2021"
[lib]
crate-type=["rlib","cdylib"]
[features]
default={(['static-rule'] if static else []) + ([fault] if fault else [])}
static-rule=[]
forge-target=[]
bypass-rule=[]
[dependencies]
txplane-runtime={{path="{sdk}/txplane-runtime"}}
[build-dependencies]
txplane-build={{path="{sdk}/txplane-build"}}
[package.metadata.txplane]
collect=true
[package.metadata.txplane.dependencies]
txplane-runtime="0x1"
[package.metadata.txplane.contract_manifest]
schema=1
member="{name}"
member_index=0
domain_id={300+role}
creatable_object_types={[61447] if role == 0 else []}
heap_size=65536
stack_size=65536
instruction_budget=8000000
dependencies=[]
[[package.metadata.txplane.contract_manifest.entries]]
name="run"
entry_id=0
rva_symbol="__txplane_domain_entry"
parameters=["u32"]
returns=["u32"]
'''
        for i,target in enumerate(NAMES[1:] if role==0 else NAMES[:1]):
            text+=f'''[[package.metadata.txplane.contract_manifest.call_imports]]
import_id={i}
target_contract="self::{target}"
target_entry_id=0
parameters=["u32"]
returns=["u32"]
'''
        (p/'Cargo.toml').write_text(text)
        (p/'src/lib.rs').write_text(f'''#![no_std]
#![no_main]
const ROLE:u32={role};
mod {name} {{
#[txplane_runtime::entry(module={name})]
pub fn run(_:u32)->u32 {{0}}
}}
include!("../../../guest.rs");
''')
        (p/'build.rs').write_text('''fn main(){
 txplane_build::emit_build_script_from_manifest().unwrap();
 txplane_build::emit_stable_dylib_soname(&std::env::var("CARGO_PKG_NAME").unwrap());
 if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a|a=="riscv32") {
 let script=std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../.platform/txplane-domain.ld");
 println!("cargo:rustc-link-arg=-T{}",script.display());
 }
}
''')
    return [output/'modules'/n for n in NAMES]

def bind(members,bound):
    for p in members:
        file=p/'out/package.abi';abi=json.loads(file.read_text())
        for record in abi[0]['metadata']:
            if bytes(record['key'])==b'txplane.contract-manifest.v1':
                envelope=json.loads(bytes(record['value']))
                for entry in envelope['manifest']['entries']:
                    entry['security_bindings']=[dict(binding_id=0,module_id=91,hook_mask=1,config=[1,0,0,0,2,0,0,0])] if bound else []
                record['value']=list(json.dumps(envelope,separators=(',',':')).encode())
        file.write_text(json.dumps(abi))
