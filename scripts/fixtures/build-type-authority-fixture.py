#!/usr/bin/env python3
"""D01: A -> B -> A callback; B cannot claim A's type by redeclaring local 7."""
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


def object_spec(prefix, direction, policy):
    text = object_slot(prefix, direction, policy=policy)
    if direction == "return":
        return text.replace("bound_state_key=0\n", "")
    return text.replace("bound_state_key=0", "bound_state_key=42") if policy == 3 else text


def prepare(out, relay_writer):
    out.mkdir(parents=True, exist_ok=True)
    work = out / "workspace"
    work.mkdir(exist_ok=True)
    template = ROOT / "contract-examples/txplane_foundation_acceptance"
    for name in (".platform", ".cargo"):
        shutil.copytree(template / name, work / name, dirs_exist_ok=True)
    shutil.copyfile(template / "rust-toolchain.toml", work / "rust-toolchain.toml")
    shutil.copyfile(ROOT / "kernel/tests/guests/type_authority.rs", work / "guest.rs")
    guest_hash = hashlib.sha256((work / "guest.rs").read_bytes()).hexdigest()
    names = ("type_owner", "type_relay")
    (work / "Cargo.toml").write_text('[workspace]\nresolver="2"\nmembers=' + json.dumps([f"modules/{n}" for n in names]) + '\n[profile.release]\npanic="abort"\nopt-level="z"\nlto=false\ncodegen-units=1\n')
    env = dict(CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="4", GEN_CONTRACT_META_NO_INSTALL="1",
               GEN_CONTRACT_META_LOCKED="1", RISCV_TOOLCHAIN_MODE="check")
    command([sys.executable, ROOT/"scripts/build_tools/check-build-toolchains.py", "--output", out/"toolchains.json"], ROOT, out)
    meta = json.loads((out/"toolchains.json").read_text())["toolchains"]["metadata"]
    env.update(GEN_CONTRACT_META_RUSTC=meta["rustc"]["path"], GEN_CONTRACT_META_CARGO=meta["cargo"]["path"])
    members = []
    for role, name in enumerate(names):
        m = work / "modules" / name
        (m / "src").mkdir(parents=True, exist_ok=True)
        members.append(m)
        types = [7] if role == 0 or relay_writer else []
        alias = 8 if role == 1 and relay_writer else 7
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
domain_id={800+role}
creatable_object_types={json.dumps(types)}
heap_size=65536
stack_size=65536
instruction_budget=100000000
'''
        if role == 1:
            manifest += f'''\n[[package.metadata.txplane.contract_manifest.object_type_imports]]
local_type_id={alias}
defining_contract="self::type_owner"
defining_type_id=7
'''
        entries = ([("run", 0)] if role == 0 else []) + [("borrow", 2), ("read", 1), ("own", 3), ("make", 0)]
        declarations = []
        prefix = "package.metadata.txplane.contract_manifest.entries"
        for i, (fn, policy) in enumerate(entries):
            manifest += f'\n[[{prefix}]]\nname="{fn}"\nentry_id={i}\nrva_symbol="__txplane_domain_entry"\nparameters=["u32"]\nreturns=["u32"]\n'
            if policy: manifest += object_spec(prefix, "input", policy).replace("object_type_id=7", f"object_type_id={alias}")
            if fn in ("own", "make"): manifest += object_spec(prefix, "return", 3).replace("object_type_id=7", f"object_type_id={alias}")
            declarations.append(f'#[txplane_runtime::entry(module={name})]\nfn {fn}(_a:u32)->u32{{0}}\n')
        if role in (0, 1):
            prefix = "package.metadata.txplane.contract_manifest.call_imports"
            for i, policy in enumerate((2, 1, 3, 0)):
                manifest += f'\n[[{prefix}]]\nimport_id={i}\ntarget_contract="self::{names[1-role]}"\ntarget_entry_id={i+role}\nparameters=["u32"]\nreturns=["u32"]\n'
                if policy: manifest += object_spec(prefix, "input", policy).replace("object_type_id=7", f"object_type_id={alias}")
                if i >= 2: manifest += object_spec(prefix, "return", 3).replace("object_type_id=7", f"object_type_id={alias}")
        (m / "Cargo.toml").write_text(manifest)
        (m / "src/lib.rs").write_text(f'#![no_std]\n#![no_main]\n// fixture-sha256: {guest_hash}\nconst ROLE:u32={role};\nmod {name}{{'+''.join(declarations)+'}\ninclude!("../../../guest.rs");\n')
        (m / "build.rs").write_text('fn main(){txplane_build::emit_build_script_from_manifest().unwrap();txplane_build::emit_stable_dylib_soname(&std::env::var("CARGO_PKG_NAME").unwrap());if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a|a=="riscv32"){println!("cargo:rustc-link-arg=-T{}/../../.platform/txplane-domain.ld",std::env::var("CARGO_MANIFEST_DIR").unwrap());}}')
    for m in members:
        command(["make", "-f", template/"module_artifacts.mk", f"PROJECT_NAME={m.name}", f"SDK_ROOT={ROOT/'sdk-and-tools'}", f"MAKEFILE_DIR={m}/", f"CARGO_TARGET_DIR={out/'guest-target'}", "CARGO_FLAGS=--offline", "artifacts"], m, out, env)
    command(["sh", ROOT/"sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh", "pack", *[v for m in members for v in ("--module", m)], "-o", out/"type-authority.bpa"], ROOT, out, env)
    command(["sh", ROOT/"sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh", "verify", "-i", out/"type-authority.bpa", "--target-profile", "stable-v1"], ROOT, out, env)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--relay-writer", action="store_true")
    args = parser.parse_args()
    prepare(args.output.resolve(), args.relay_writer)
