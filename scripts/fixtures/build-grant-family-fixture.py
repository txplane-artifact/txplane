#!/usr/bin/env python3
"""Build real family-revocation guests using the existing pinned BPA pipeline."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments/support/runner"))
from e05_comp import command
from opt010_objects import object_slot

def slot(prefix, direction, policy):
    text = object_slot(prefix, direction, policy=policy)
    if direction == "return":
        return text.replace("bound_state_key=0\n", "")
    return text.replace("bound_state_key=0", "bound_state_key=42") if policy==3 else text

def prepare(out):
    out.mkdir(parents=True, exist_ok=True)
    work = out / "workspace"
    work.mkdir(exist_ok=True)
    template = ROOT / "contract-examples/txplane_foundation_acceptance"
    for name in (".platform", ".cargo"):
        shutil.copytree(template / name, work / name, dirs_exist_ok=True)
    shutil.copyfile(template / "rust-toolchain.toml", work / "rust-toolchain.toml")
    shutil.copyfile(ROOT / "kernel/tests/guests/grant_family.rs", work / "guest.rs")
    guest_hash = hashlib.sha256((work / "guest.rs").read_bytes()).hexdigest()
    names = ("family_owner", "family_borrower")
    (work / "Cargo.toml").write_text('[workspace]\nresolver="2"\nmembers=["modules/family_owner","modules/family_borrower"]\n[profile.release]\npanic="abort"\nopt-level="z"\nlto=false\ncodegen-units=1\n')
    env = dict(CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="4", GEN_CONTRACT_META_NO_INSTALL="1",
               GEN_CONTRACT_META_LOCKED="1", RISCV_TOOLCHAIN_MODE="check")
    command([sys.executable, ROOT/"scripts/build_tools/check-build-toolchains.py", "--output", out/"toolchains.json"], ROOT, out)
    meta = json.loads((out/"toolchains.json").read_text())["toolchains"]["metadata"]
    env.update(GEN_CONTRACT_META_RUSTC=meta["rustc"]["path"], GEN_CONTRACT_META_CARGO=meta["cargo"]["path"])
    members = []
    for role, name in enumerate(names):
        m = work/"modules"/name
        (m/"src").mkdir(parents=True, exist_ok=True)
        members.append(m)
        manifest = f'''[package]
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
domain_id={900+role}
creatable_object_types={"[7]" if role == 0 else "[]"}
heap_size=65536
stack_size=65536
instruction_budget=100000000
'''
        entries = [("run",1,0),("callback",2,0),("read_leaf",1,1),("return_owner",1,0),
            ("write_leaf",1,2),("make_owner",1,0)] if role==0 else [("read_loan",1,1),("write_loan",1,2),("receive",1,3),("return_loan",1,1),("read_aliases",1,1),
            ("make_owner",1,0),("echo_owner",1,3),("forged_owner",1,1),
            ("duplicate_owner",1,0),("bad_return_batch",1,0),("callback_owner",1,1)]
        declarations=[]
        def append_signature(prefix, function, index, params, policy, returning=False):
            text=f'\n[[{prefix}]]\nname="{function}"\nentry_id={index}\nrva_symbol="__txplane_domain_entry"\nparameters={json.dumps(["u32"]*params)}\nreturns=["u32"]\n'
            if policy: text += slot(prefix, "input", policy)
            if returning: text += object_slot(prefix, "return", policy=1)
            return text
        prefix="package.metadata.txplane.contract_manifest.entries"
        for i,(function,params,policy) in enumerate(entries):
            manifest += append_signature(prefix,function,i,params,policy,role==1 and i==3)
            if role==1 and i==4: manifest += object_slot(prefix,"input",position=1,policy=1)
            if (role==0 and i in (3,5)) or (role==1 and i>=5):
                manifest += slot(prefix,"return",3)
            if role==1 and i in (8,9):
                manifest += object_slot(prefix,"return",position=1,policy=3).replace("bound_state_key=0\n", "")
            declarations.append(f'#[txplane_runtime::entry(module={name})]\nfn {function}('+','.join(f'_a{i}:u32' for i in range(params))+')->u32{0}\n')
        imports = [(1,0,1,1),(1,1,1,2),(1,2,1,3),(1,3,1,1),(1,4,1,1),
            (1,5,1,0),(1,6,1,3),(1,7,1,1),(1,8,1,0),(1,9,1,0),(1,10,1,1)] if role==0 else [(0,1,2,0),(0,2,1,1),(0,3,1,0),(0,4,1,2),(0,5,1,0)]
        prefix="package.metadata.txplane.contract_manifest.call_imports"
        for i,(target,entry,params,policy) in enumerate(imports):
            manifest += f'\n[[{prefix}]]\nimport_id={i}\ntarget_contract="self::{names[target]}"\ntarget_entry_id={entry}\nparameters={json.dumps(["u32"]*params)}\nreturns=["u32"]\n'
            if policy: manifest += slot(prefix,"input",policy)
            if role==0 and i==4: manifest += object_slot(prefix,"input",position=1,policy=1)
            if role==0 and i==3: manifest += object_slot(prefix,"return",policy=1)
            if (role==0 and i>=5) or (role==1 and i in (2,4)):
                manifest += slot(prefix,"return",3)
            if role==0 and i in (8,9):
                manifest += object_slot(prefix,"return",position=1,policy=3).replace("bound_state_key=0\n", "")
        (m/"Cargo.toml").write_text(manifest)
        (m/"src/lib.rs").write_text(f'#![no_std]\n#![no_main]\n// fixture-sha256: {guest_hash}\nconst ROLE:u32={role};\nmod {name}{{'+''.join(declarations)+'}\ninclude!("../../../guest.rs");\n')
        (m/"build.rs").write_text('fn main(){txplane_build::emit_build_script_from_manifest().unwrap();txplane_build::emit_stable_dylib_soname(&std::env::var("CARGO_PKG_NAME").unwrap());if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a|a=="riscv32"){println!("cargo:rustc-link-arg=-T{}/../../.platform/txplane-domain.ld",std::env::var("CARGO_MANIFEST_DIR").unwrap());}}')
    for m in members:
        command(["make","-f",template/"module_artifacts.mk",f"PROJECT_NAME={m.name}",f"SDK_ROOT={ROOT/'sdk-and-tools'}",f"MAKEFILE_DIR={m}/",f"CARGO_TARGET_DIR={out/'guest-target'}","CARGO_FLAGS=--offline","artifacts"],m,out,env)
    command(["sh",ROOT/"sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh","pack",*[v for m in members for v in ("--module",m)],"-o",out/"grant-family.bpa"],ROOT,out,env)
    command(["sh",ROOT/"sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh","verify","-i",out/"grant-family.bpa","--target-profile","stable-v1"],ROOT,out,env)

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,default=ROOT/"target/grant-family-fixture")
    prepare(parser.parse_args().output.resolve())
