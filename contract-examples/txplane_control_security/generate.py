"""Materialize E04 guest adapters in an output directory, using live sources."""
import json
from pathlib import Path
import shutil
import struct

GRAPHS = {
    "core": ["e04_root", "e04_worker"],
    "swap": ["e04_router", "e04_oracle", "e04_pool_a", "e04_pool_b", "e04_fee_vault"],
    "liquidation": ["e04_keeper", "e04_market", "e04_oracle", "e04_collateral_vault", "e04_liquidation_adapter", "e04_dex_pool"],
}
ATTACK_HCALLS = [0x80000000,0x80000001,0x80000002,0x81000001,0x81000002,0x81000003,
    *range(0x81000101,0x81000109),0x82000001,0x83000001,0x83000002,0x83000101,0x83000102,
    0x84000001,0x84000002,0x84000003,0xffffffff]
BINDINGS = ["mandatory", "selected", "without_topology", "without_reentry", "without_shape",
            "without_effect", "reverse_order", "invalid_return"]


# Each input has one defining code identity. These are fixture declarations,
# independently checked against the frozen contract by the detached oracle.
DEFINERS = {"core": [0, 1, 0, 0, 0], "swap": [0, 2, 3, 4, 1],
            "liquidation": [1, 3, 5, 1, 2]}


def object_types(artifact):
    result = {}
    for role in range(len(GRAPHS[artifact])):
        for index, owner in enumerate(DEFINERS[artifact]):
            if owner == role:
                result[index] = 0x80000000 + len(result)
    return result


def rights(artifact, role, entry, index):
    if artifact == "core" and role == 1 and entry == 1:
        return 1
    if artifact == "liquidation" and index == 3 and role in (0, 4, 5):
        return 1
    return 3


def entries(artifact, role):
    if artifact == "liquidation" and role == 0:
        return ["run", "direct_adapter"]
    if artifact == "core" and role == 0:
        return ["run", "widen"]
    if artifact == "core" and role == 1:
        return ["run", "borrow"]
    if artifact == "liquidation" and role == 1:
        return ["run", "callback", "relay"]
    if artifact == "liquidation" and role in (2,3):
        return ["run", "resource_probe"]
    if (artifact, role) in (("swap", 3), ("liquidation", 5)):
        return ["run", "restricted"]
    return ["run"]


def entry_slots(artifact, role, entry=0):
    # Stable V1 permits four types including scalar parameters. Object domains
    # own their state; only the liquidation settlement Grant is forwarded.
    if artifact == "core":
        if role == 1 and entry == 1:
            return [(0, False)]
        return [(0, False)] if role == 0 else [(1, True)]
    if artifact == "swap":
        return [([0, 4, 1, 2, 3][role], role != 0)]
    if role == 0 and entry == 1:
        # The wrong-caller probe must reach Adapter's actual topology guard.
        # Keeper can only forward an explicitly supplied READ settlement view.
        return [(3, False)]
    if role == 1 and entry == 1:
        return [(0, True), (3, True)]
    if role in (2,3) and entry == 1:
        return []
    return [[], [(0, True), (3, True)], [(4, True)], [(1, True)], [(3, False)], [(2, True), (3, False)]][role]


def call_targets(artifact, role):
    if artifact == "liquidation":
        # The normal path still peaks at five live slots. A separate objectless
        # Oracle/Vault entry cycle reaches the configured slot boundary without
        # an ancestor writable Grant or optional reentry guard masking it.
        return [[(1,0),(4,0),(1,2)], [(2,0),(3,0),(4,0),(2,1)], [(3,1)], [(2,1)],
                [(5,0),(1,1),(5,1)], [(1,1),(1,0)]][role]
    if artifact == "swap":
        return [[(1,0),(3,0),(2,0)], [(2,0)], [(3,0),(3,1)], [(4,0),(2,0)], []][role]
    # CALL imports always cross domains. B's readonly borrow may attempt to
    # regrant RW to A's defining-domain entry; the parent Grant must stop it.
    return [(1,0),(1,1)] if role == 0 else [(0,1)]


def slots(prefix, selected, artifact, role, entry):
    return "".join(f'''\n[[{prefix}.object_slots]]
position = {i}
direction = "input"
policy_id = {4294967295 if bound else 1 if rights(artifact, role, entry, object_index) == 1 else 2}
source = "{'domain_bound' if bound else 'sender_provided'}"
bound_state_key = {object_index+1 if bound else 0}
object_type_id = {61447 + object_index}
layout_ref = 1
''' for i,(object_index,bound) in enumerate(selected))


def materialize(root, output, artifact="core"):
    root, output = Path(root).resolve(), Path(output).resolve()
    if artifact not in GRAPHS or output.exists():
        raise ValueError("unknown E04 topology or nonempty output workspace")
    if output == root or root.is_relative_to(output):
        raise ValueError("E04 output overlaps source root")
    template = root / "contract-examples/txplane_foundation_acceptance"
    output.mkdir(parents=True)
    for name in (".platform", ".cargo"):
        shutil.copytree(template / name, output / name)
    shutil.copyfile(template / "rust-toolchain.toml", output / "rust-toolchain.toml")
    (output / "business.rs").symlink_to(root / "contract-examples/txplane_control_security/business.rs")
    names = GRAPHS[artifact]
    (output / "Cargo.toml").write_text('[workspace]\nresolver = "2"\nmembers = ' + json.dumps(["modules/"+n for n in names]) +
        '\n[profile.release]\npanic = "abort"\nstrip = false\nopt-level = "z"\nlto = false\ncodegen-units = 1\n')
    for role, name in enumerate(names):
        module = output / "modules" / name
        (module / "src").mkdir(parents=True)
        sdk = root / "sdk-and-tools/crates"
        manifest = f'''[package]
name = "{name}"
version = "0.1.0"
edition = "2021"
[lib]
crate-type = ["rlib", "cdylib"]
[dependencies]
txplane-runtime = {{ path = "{sdk}/txplane-runtime" }}
[build-dependencies]
txplane-build = {{ path = "{sdk}/txplane-build" }}
[package.metadata.txplane]
collect = true
[package.metadata.txplane.dependencies]
txplane-runtime = "0x1"
[package.metadata.txplane.contract_manifest]
event_types = [3, 16]
schema = 1
member = "{name}"
member_index = 0
domain_id = {200 + role}
creatable_object_types = {[61447 + index for index, defining in enumerate(DEFINERS[artifact]) if defining == role]}
heap_size = 65536
stack_size = 65536
instruction_budget = 8000000
dependencies = []
'''
        for index, defining in enumerate(DEFINERS[artifact]):
            if defining != role:
                manifest += f'\n[[package.metadata.txplane.contract_manifest.object_type_imports]]\nlocal_type_id = {61447+index}\ndefining_contract = "self::{names[defining]}"\ndefining_type_id = {61447+index}\n'
        functions = entries(artifact, role)
        for entry, function in enumerate(functions):
            manifest += f'''\n[[package.metadata.txplane.contract_manifest.entries]]
name = "{function}"
entry_id = {entry}
rva_symbol = "__txplane_domain_entry"
parameters = ["u32"]
returns = ["u32"]
''' + slots("package.metadata.txplane.contract_manifest.entries", entry_slots(artifact,role,entry), artifact, role, entry)
        for object_index,bound in entry_slots(artifact,role):
            if bound:
                manifest += f'''\n[[package.metadata.txplane.contract_manifest.bound_objects]]
object_id = {101+object_index}
bound_state_key = {1+object_index}
access = "write"
'''
        targets = call_targets(artifact,role)
        for import_id,(target_role,target_entry) in enumerate(targets):
            manifest += f'''\n[[package.metadata.txplane.contract_manifest.call_imports]]
import_id = {import_id}
target_contract = "self::{names[target_role]}"
target_entry_id = {target_entry}
parameters = ["u32"]
returns = ["u32"]
''' + slots("package.metadata.txplane.contract_manifest.call_imports", entry_slots(artifact,target_role,target_entry), artifact, target_role, target_entry)
        (module / "Cargo.toml").write_text(manifest)
        rust_slots = lambda rows: '&[' + ','.join(f'({i},{str(b).lower()})' for i,b in rows) + ']'
        source = f'#![no_std]\n#![no_main]\nconst FLAVOR: u32 = {list(GRAPHS).index(artifact)};\nconst ROLE: u32 = {role};\nconst NAME: &str = "{name}";\n'
        source += 'const ATTACK_HCALLS: &[u32] = &'+str(ATTACK_HCALLS)+';\n'
        source += f'const SLOTS: &[(usize,bool)] = {rust_slots(entry_slots(artifact,role))};\n'
        source += f'const CALLBACK_SLOTS: &[(usize,bool)] = {rust_slots(entry_slots(artifact,role,1))};\n'
        source += 'const SLOT_RIGHTS: &[u32] = &'+str([rights(artifact,role,0,i) for i,_ in entry_slots(artifact,role)])+';\n'
        source += 'const CALLBACK_RIGHTS: &[u32] = &'+str([rights(artifact,role,1,i) for i,_ in entry_slots(artifact,role,1)])+';\n'
        following_rights = ','.join('&'+str([rights(artifact,r,e,i) for i,_ in entry_slots(artifact,r,e)]) for r,e in targets)
        source += 'const NEXT_RIGHTS: &[&[u32]] = &['+following_rights+'];\n'
        source += 'const ENTRIES: &[&str] = &'+json.dumps(functions)+';\n'
        following = ','.join(rust_slots(entry_slots(artifact,r,e)) for r,e in targets)
        source += f'const NEXT_SLOTS: &[&[(usize,bool)]] = &[{following}];\nmod {name} {{\n'
        for function in functions:
            source += f'#[txplane_runtime::entry(module = {name})]\npub fn {function}(_mode: u32) -> u32 {{ txplane_runtime::fail(0xe401, b"missing object views") }}\n'
        source += '}\ninclude!("../../../business.rs");\n'
        (module / "src/lib.rs").write_text(source)
        (module / "build.rs").write_text('''fn main() {
    txplane_build::emit_build_script_from_manifest().expect("E04 metadata");
    let package = std::env::var("CARGO_PKG_NAME").unwrap();
    txplane_build::emit_stable_dylib_soname(&package);
    if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a| a == "riscv32") {
        let script = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../.platform/txplane-domain.ld");
        println!("cargo:rerun-if-changed={}", script.display());
        println!("cargo:rustc-link-arg=-T{}", script.display());
    }
}
''')
    composition = dict(schema="txplane.control-composition.v1", workload=artifact, root=names[0],
                       modules=names, normal_modes=[0],
                       entry_slots={name:{str(e):entry_slots(artifact,i,e) for e in range(len(entries(artifact,i)))}
                                    for i,name in enumerate(names)}, object_types=[61447+i for i in range(5)], defining_members=DEFINERS[artifact], business_semantics="deterministic-skeleton")
    (output / "composition.json").write_text(json.dumps(composition, indent=2)+"\n")
    return [output / "modules" / name for name in names]


def words(*values):
    return list(struct.pack("<" + "I"*len(values), *values))


def bind_guards(workspace, destination, artifact, mode="selected"):
    """Production metadata bindings, independently repacked without recompiling."""
    if artifact not in GRAPHS or mode not in BINDINGS:
        raise ValueError("unknown E04 binding configuration")
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=False)
    members = []
    for index, name in enumerate(GRAPHS[artifact]):
        original, member = Path(workspace) / "modules" / name, destination / name
        (member / "out").mkdir(parents=True)
        for relative in ("Cargo.toml", f"out/{name}.so", f"out/{name}.so.provenance.json",
                         f"out/{name}_struct_layouts.yaml"):
            shutil.copyfile(original / relative, member / relative)
        abi = json.loads((original / "out/package.abi").read_text())
        manifests = [record for unit in abi for record in unit["metadata"]
                     if bytes(record["key"]) == b"txplane.contract-manifest.v1"]
        if len(manifests) != 1:
            raise ValueError("E04 requires exactly one manifest per module")
        record = manifests[0]
        envelope = json.loads(bytes(record["value"]))
        for entry in envelope["manifest"]["entries"]:
            bindings = []
            if mode != "mandatory":
                shape=entry_slots(artifact,index,entry["entry_id"])
                # object_table::load_input mints domain-bound Grants before
                # root arguments; CALL_ENTER preserves that order.
                shape = [(1, True), (0, False)] if artifact == "core" and index == 0 and entry["entry_id"] == 0 else shape
                shape_count = len(shape)
                protected = artifact == "core" or (artifact == "swap" and index in (2,3)) or (artifact == "liquidation" and index in (1,5))
                if protected:
                    if entry["entry_id"] == 0:
                        bindings.append(dict(binding_id=len(bindings), module_id=91, hook_mask=1, config=words(1, 3)))
                    restricted = entry["name"] == "restricted"
                    bindings.append(dict(binding_id=len(bindings), module_id=93, hook_mask=1,
                        config=words(2, shape_count, *[word for obj,_ in shape for word in (object_types(artifact)[obj], 1 if restricted else rights(artifact,index,entry["entry_id"],obj))])))
                effect_root = 1 if artifact == "liquidation" else 0
                if index == effect_root and entry["entry_id"] == 0:
                    bindings.append(dict(binding_id=len(bindings), module_id=94, hook_mask=4,
                        config=words(1,5,7 if artifact == "liquidation" else (5 if artifact == "swap" else 2),
                                     *[w for i in range(5) for w in (i,2)])))
                if artifact == "liquidation" and ((index == 1 and entry["entry_id"] == 1) or index == 4):
                    caller = "e04_dex_pool" if index == 1 else "e04_market"
                    bindings.append(dict(binding_id=len(bindings),module_id=92,hook_mask=1,config=words(1,5,0,0,0,0,0,5),
                        config_refs=dict(version=1, rows=[
                            dict(offset=8,kind="contract_handle",target="self::"+caller),
                            dict(offset=16,kind="domain_id",target="self::"+caller),
                            dict(offset=20,kind="contract_handle",target="self::e04_market")])) )
                if artifact == "swap" and index == 3:
                    bindings.append(dict(binding_id=len(bindings),module_id=92,hook_mask=1,config=words(1,5,0,0,0,0,0,5),
                        config_refs=dict(version=1, rows=[
                            dict(offset=8,kind="contract_handle",target="self::e04_pool_a"),
                            dict(offset=16,kind="domain_id",target="self::e04_pool_a"),
                            dict(offset=20,kind="contract_handle",target="self::e04_oracle")])) )
                removed = {"without_reentry":91,"without_topology":92,"without_shape":93,"without_effect":94,
                           "invalid_return":91}.get(mode)
                bindings = [b for b in bindings if b["module_id"] != removed]
                if mode == "reverse_order":
                    bindings.reverse()
                if mode == "invalid_return" and ((artifact == "swap" and index == 2)
                        or (artifact == "liquidation" and index == 1)) and entry["entry_id"] == 0:
                    bindings.append(dict(module_id=95,hook_mask=1,config=[]))
                for binding_id, binding in enumerate(bindings):
                    binding["binding_id"] = binding_id
            entry["security_bindings"] = bindings
        record["value"] = list(json.dumps(envelope,separators=(",", ":")).encode())
        (member / "out/package.abi").write_text(json.dumps(abi,separators=(",", ":")))
        members.append(member)
    return members
