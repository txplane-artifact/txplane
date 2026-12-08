#!/usr/bin/env python3
"""Build a formal two-domain BPA for cross-view watches and stable load identity."""
import argparse, json, shutil, subprocess
from pathlib import Path
parser = argparse.ArgumentParser()
parser.add_argument('--output', required=True)
output = Path(parser.parse_args().output).resolve()
output.mkdir(parents=True, exist_ok=False)
source = Path(__file__).resolve().parent
root = source.parents[1]
sdk = root/'sdk-and-tools'
for name in ('.platform', '.cargo'):
    shutil.copytree(source/name, output/name)
for name in ('Cargo.lock', 'rust-toolchain.toml'):
    shutil.copyfile(source/name, output/name)
(output/'Cargo.toml').write_text((source/'Cargo.toml').read_text().replace('"modules/cache_probe"', '"modules/root_probe", "modules/worker_probe"'))
for index, (name, rust, entry) in enumerate([('root_probe','cross-root.rs','cross_write'), ('worker_probe','cross-worker.rs','write_view')]):
    module = output/'modules'/name
    (module/'src').mkdir(parents=True)
    shutil.copyfile(source/rust, module/'src/lib.rs')
    shutil.copyfile(source/'modules/cache_probe/build.rs', module/'build.rs')
    manifest = f'''[package]
name = "{name}"
version = "0.1.0"
edition = "2021"
[lib]
crate-type = ["rlib", "cdylib"]
[dependencies]
txplane-runtime = {{ path = {json.dumps(str(sdk/'crates/txplane-runtime'))} }}
[build-dependencies]
txplane-build = {{ path = {json.dumps(str(sdk/'crates/txplane-build'))} }}
[package.metadata.txplane]
collect = true
[package.metadata.txplane.dependencies]
txplane-runtime = "0x1"
[package.metadata.txplane.contract_manifest]
member = "{name}"
member_index = 0
domain_id = {10 + index}
'''
    if index == 1:
        manifest += 'creatable_object_types = [1]\n'
    else:
        manifest += '''[[package.metadata.txplane.contract_manifest.object_type_imports]]
local_type_id = 1
defining_contract = "self::worker_probe"
defining_type_id = 1
'''
    if index == 0:
        manifest += '''[[package.metadata.txplane.contract_manifest.bound_objects]]
object_id = 1000
bound_state_key = 1
access = "write"
[[package.metadata.txplane.contract_manifest.call_imports]]
import_id = 0
target_contract = "self::worker_probe"
target_entry_id = 0
parameters = ["u32"]
returns = ["u32"]
[[package.metadata.txplane.contract_manifest.call_imports.object_slots]]
position = 0
direction = "input"
policy_id = 2
source = "sender_provided"
bound_state_key = 0
object_type_id = 1
layout_ref = 1
'''
    manifest += f'''[[package.metadata.txplane.contract_manifest.entries]]
name = "{entry}"
entry_id = 0
rva_symbol = "__txplane_domain_entry"
parameters = ["u32"]
returns = ["u32"]
[[package.metadata.txplane.contract_manifest.entries.object_slots]]
position = 0
direction = "input"
policy_id = {4294967295 if index == 0 else 2}
source = "{'domain_bound' if index == 0 else 'sender_provided'}"
bound_state_key = {1 if index == 0 else 0}
object_type_id = 1
layout_ref = 1
'''
    if index == 1:
        manifest += '''[[package.metadata.txplane.contract_manifest.entries]]
name = "standalone"
entry_id = 1
rva_symbol = "__txplane_domain_entry"
parameters = ["u32"]
returns = ["u32"]
'''
    (module/'Cargo.toml').write_text(manifest)
    (module/'makefile').write_text(f'PROJECT_NAME = {name}\ninclude {root}/contract-examples/txplane_fib_entry/module_artifacts.mk\n')
for name in ('root_probe', 'worker_probe'):
    subprocess.run(['make', '-C', str(output/'modules'/name), 'artifacts', f'SDK_ROOT={sdk}'], check=True)
packer = ['sh', str(sdk/'tools/source/rust_bpa_pack/run-in-tree.sh')]
subprocess.run(packer+['pack', '--module', str(output/'modules/root_probe'), '--module', str(output/'modules/worker_probe'), '-o', str(output/'cross.bpa')],check=True)
subprocess.run(packer+['verify','-i',str(output/'cross.bpa')],check=True)
