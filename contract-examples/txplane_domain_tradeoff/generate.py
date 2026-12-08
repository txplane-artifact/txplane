"""Materialize reviewed deployment adapters; business.rs is shared verbatim.

Generated workspaces belong to the isolated build, never to the source tree.
No generated metadata, ELF, or expected outcomes are accepted as source.
"""
from pathlib import Path
import hashlib
import json
import os
import re
import shutil


def object_slot(prefix, policy=1):
    return f'''\n[[{prefix}.object_slots]]
position = 0
direction = "input"
policy_id = {policy}
source = "sender_provided"
bound_state_key = 0
object_type_id = 1
layout_ref = 1
'''


def materialize(root, output, variant, size, flavor="full", *, business_only=False):
    if variant not in ("separate", "group", "static") or size not in (3, 4, 8) or flavor not in ("full", "internal"):
        raise ValueError("unknown E03 deployment")
    root, output = Path(root), Path(output)
    output.mkdir(parents=True, exist_ok=False)
    template = root / "contract-examples/txplane_trust_group"
    for name in (".platform", ".cargo"):
        shutil.copytree(template / name, output / name)
    config = output / ".cargo/config.toml"
    config.write_text(config.read_text().replace('    "-C", "link-arg=-Wl,--strip-all",\n', ''))
    shutil.copy2(template / "rust-toolchain.toml", output / "rust-toolchain.toml")
    shutil.copy2(root / "contract-examples/txplane_domain_tradeoff/business.rs", output / "business.rs")
    logical = ["a", "b", "c"] + [f"idle{i}" for i in range(3, size)]
    members = (["a"] if variant == "static" else logical) + (["x"] if flavor == "full" else [])
    names = {m: f"e03_{m}" for m in members}
    workspace = '[workspace]\nresolver = "2"\nmembers = ' + json.dumps([f"modules/{names[m]}" for m in members])
    # Explicit per-member domains also allow the external member in this BPA.
    workspace += '\n[profile.release]\npanic = "abort"\nstrip = false\nopt-level = "z"\nlto = false\ncodegen-units = 1\n'
    (output / "Cargo.toml").write_text(workspace)
    (output / "composition.json").write_text(json.dumps({
        "schema": "txplane.domain-composition.v1", "variant": variant, "flavor": flavor,
        **({"case_scope": "business"} if business_only else {}),
        "logical_members": logical, "outside_member": "x" if flavor == "full" else None, "physical_modules": members,
        "inactive_logical_members": logical[3:],
        "static_elimination_candidates": logical[3:] if variant == "static" else [],
        "static_required_business_symbols": ["a", "b", "c"] if variant == "static" else [],
        "selection": "BPA size selects logical prefix; inactive static functions may be eliminated",
    }, indent=2) + "\n")
    for index, member in enumerate(members):
        name = names[member]
        module = output / "modules" / name
        (module / "src").mkdir(parents=True)
        sdk = os.path.relpath(root / "sdk-and-tools/crates", module)
        manifest = f'''[package]
name = "{name}"
version = "0.1.0"
edition = "2021"
[lib]
path = "src/lib.rs"
crate-type = ["rlib", "dylib"]
[dependencies]
txplane-runtime = {{ path = "{sdk}/txplane-runtime", features = ["t6-group"] }}
txplane_abi = {{ path = "{os.path.relpath(root / 'common/txplane_abi', module)}", features = ["stable-v1"] }}
[build-dependencies]
txplane-build = {{ path = "{sdk}/txplane-build" }}
[package.metadata.txplane]
collect = true
[package.metadata.txplane.dependencies]
txplane-runtime = "0x1"
[package.metadata.txplane.contract_manifest]
event_types = {[3, 4] if member == 'a' and flavor == 'full' else [3]}
domain_id = {200 + (index if variant == 'separate' else 0) if member != 'x' else 220}
member_index = {index if variant == 'group' and member != 'x' else 0}
heap_size = 65536
stack_size = 65536
dependencies = []
'''
        if member == "a":
            manifest += 'creatable_object_types = [1]\n'
        elif not member.startswith("idle"):
            manifest += '''\n[[package.metadata.txplane.contract_manifest.object_type_imports]]
local_type_id = 1
defining_contract = "self::e03_a"
defining_type_id = 1
'''
        imports = []
        # Cyclic call closures are valid. The source collector derives group
        # imports from these ordinary group_call! sites, not handwritten IDs.
        route = 'fn route(target: u32, context: &business::Context) -> u32 { match target {\n'
        for target, destination in enumerate(("a", "b", "c", "x") if flavor == "full" else ("a", "b", "c")):
            actual = "a" if variant == "static" and destination != "x" else destination
            if actual == member:
                route += f'{target} => business::{destination}(context, route),\n'
            elif variant == "group" and member != "x" and actual != "x":
                route += f'{target} => txplane_runtime::group_call!(e03_{actual}::piece(context.as_ptr() as u32)),\n'
            else:
                import_id = len(imports)
                imports.append((actual, 0 if flavor == "internal" else 1, True))
                if flavor == "internal":
                    # A shares entry0 between root and callback. The private
                    # fixture bit selects its business role, not object rights;
                    # cross() still requests only GRANT_READ for every child.
                    route += (f'{target} => {{ let mut next = *context; next[0] |= 1 << 19; '
                              f'business::cross({import_id}, &next) }},\n')
                elif variant == "static" and actual == "a":
                    # A/B/C share one physical entry but keep logical target
                    # identity when X crosses back to the combined artifact.
                    route += (f'{target} => {{ let mut next = *context; '
                              f'next[0] = (next[0] & !(3 << 20)) | ({target} << 20); '
                              f'business::cross({import_id}, &next) }},\n')
                else:
                    route += f'{target} => business::cross({import_id}, context),\n'
        route += '_ => txplane_runtime::fail(0xe301, b"unknown member"), } }\n'
        if member == "a" and flavor == "full":
            if variant == "group":
                probe = 'txplane_runtime::group_call!(e03_b::probe(encoded))'
            elif variant == "static":
                probe = 'business::pointer_probe(encoded)'
            elif not business_only:
                probe = f'business::invoke({len(imports)}, &encoded.to_le_bytes())'
                imports.append(("b", 2, False))
            if not business_only:
                outside_probe = len(imports)
                imports.append(("x", 2, False))
                outside_address = len(imports)
                imports.append(("x", 3, False))
        # Idle members carry real loadable images but add no hidden business
        # calls. Keep their own root entry and no imports/closure edges.
        idle = member.startswith("idle")
        if idle:
            imports = []
            route = ''
        for import_id, (destination, entry, has_object) in enumerate(imports):
            manifest += f'''\n[[package.metadata.txplane.contract_manifest.call_imports]]
import_id = {import_id}
target_contract = "self::e03_{destination}"
target_entry_id = {entry}
parameters = ["u32"]
returns = ["u32"]
'''
            if has_object:
                policy = 2 if flavor == "internal" and destination == "a" else 1
                manifest += object_slot("package.metadata.txplane.contract_manifest.call_imports", policy)
        source = '#![no_std]\n#![no_main]\nextern crate alloc;\n'
        source += f'pub mod {name} {{\nuse crate::{name} as business;\ninclude!("../../../business.rs");\n' + route
        if variant == "static" and member == "a":
            # These are real source members with the same identity body as
            # the independently deployed idle entries. They are intentionally
            # unreachable in this workload, so ordinary static elimination is
            # a measured property, not fabricated mapped group membership.
            for idle_member in logical[3:]:
                source += f'#[allow(dead_code)]\n#[inline(never)]\nfn {idle_member}(value: u32) -> u32 {{ value }}\n'
        if idle:
            source += f'#[txplane_runtime::entry(module = {name})]\npub fn run(value: u32) -> u32 {{ value }}\n'
            source += f'txplane_runtime::txplane_domain_entry!(module = "{name}", entries {{ 0 => run(u32), }});\n}}\n'
        elif flavor == "internal":
            manifest += '\n[[package.metadata.txplane.contract_manifest.entries]]\nname = "run"\n'
            manifest += object_slot("package.metadata.txplane.contract_manifest.entries", 2 if member == "a" else 1)
            source += f'''#[txplane_runtime::entry(module = {name})]
pub fn run(_word: u32) -> u32 {{ txplane_runtime::fail(0xe301, b"missing view") }}
'''
            if variant == "group":
                source += f'''#[txplane_runtime::group_export(module = {name})]
pub fn piece(pointer: u32) -> u32 {{
    business::{member}(unsafe {{ &*(pointer as *const business::Context) }}, route)
}}
'''
            body = f'business::{member}(&[word, grant, address, length], route)'
            if member == "a":
                body = ('if word & (1 << 19) == 0 { business::root(&[word, grant, address, length], route) } '
                        'else { business::a(&[word, grant, address, length], route) }')
            source += f'''fn run_view(word: u32, grant: u32, address: u32, length: u32) -> ! {{
    txplane_runtime::call::return_entry({body})
}}
txplane_runtime::txplane_domain_entry!(module = "{name}", entries {{
    0 => run(txplane_runtime::object_view!(u32 => run_view)),
}});
}}\n'''
        else:
            manifest += '\n[[package.metadata.txplane.contract_manifest.entries]]\nname = "run"\n'
            manifest += object_slot("package.metadata.txplane.contract_manifest.entries", 2)
            manifest += '\n[[package.metadata.txplane.contract_manifest.entries]]\nname = "enter"\n'
            manifest += object_slot("package.metadata.txplane.contract_manifest.entries")
            dispatch = f'business::{member}(&[word, grant, address, length], route)'
            if variant == "static" and member == "a":
                dispatch = '''match (word >> 20) & 3 {
        0 => business::a(&[word, grant, address, length], route),
        1 => business::b(&[word, grant, address, length], route),
        2 => business::c(&[word, grant, address, length], route),
        _ => txplane_runtime::fail(0xe301, b"invalid static logical target"),
    }'''
            source += f'''#[txplane_runtime::entry(module = {name})]
pub fn run(_word: u32) -> u32 {{ txplane_runtime::fail(0xe301, b"missing root view") }}
#[txplane_runtime::entry(module = {name})]
pub fn enter(_word: u32) -> u32 {{ txplane_runtime::fail(0xe301, b"missing callee view") }}
fn enter_view(word: u32, grant: u32, address: u32, length: u32) -> ! {{
    txplane_runtime::call::return_entry({dispatch})
}}
'''
            if variant == "group" and member != "x":
                source += f'''#[txplane_runtime::group_export(module = {name})]
pub fn piece(pointer: u32) -> u32 {{
    business::{member}(unsafe {{ &*(pointer as *const business::Context) }}, route)
}}
#[txplane_runtime::group_export(module = {name})]
pub fn probe(encoded: u32) -> u32 {{ business::pointer_probe(encoded) }}
'''
            pointer_entry = not business_only and (member == "x" or (variant == "separate" and member == "b"))
            if pointer_entry:
                source += f'#[txplane_runtime::entry(module = {name})]\npub fn pointer(encoded: u32) -> u32 {{ business::pointer_probe(encoded) }}\n'
            if member == "x" and pointer_entry:
                source += f'#[txplane_runtime::entry(module = {name})]\npub fn code_pointer(_word: u32) -> u32 {{ pointer as *const () as u32 }}\n'
            if member == "a" and business_only and variant in ("group", "static"):
                source += sharing_source(probe)
                body = 'if (2..=7).contains(&(word & 255)) { sharing(word) } else { business::root(&[word, grant, address, length], route) }'
            elif member == "a" and not business_only:
                source += sharing_source(probe)
                source += fault_source(outside_probe, outside_address)
                body = 'if word & 255 >= 8 { fault(word) } else if word & 255 >= 2 { sharing(word) } else { business::root(&[word, grant, address, length], route) }'
            else:
                body = 'business::root(&[word, grant, address, length], route)'
            source += f'''fn run_view(word: u32, grant: u32, address: u32, length: u32) -> ! {{
    txplane_runtime::call::return_entry({body})
}}
txplane_runtime::txplane_domain_entry!(module = "{name}", entries {{
    0 => run(txplane_runtime::object_view!(u32 => run_view)),
    1 => enter(txplane_runtime::object_view!(u32 => enter_view)),
'''
            if pointer_entry:
                source += '    2 => pointer(u32),\n'
            if member == "x" and pointer_entry:
                source += '    3 => code_pointer(u32),\n'
            source += '});\n}\n'
        (module / "Cargo.toml").write_text(manifest)
        (module / "src/lib.rs").write_text(source)
        shutil.copy2(template / "modules/group_caller/build.rs", module / "build.rs")
        build = module / "build.rs"
        build.write_text(build.read_text().replace('println!("cargo:rustc-link-arg=-T{}", script.display());',
            'println!("cargo:rustc-link-arg=-T{}", script.display());\n'
            '        println!("cargo:rustc-link-arg=-Wl,-Map={}/link.map", std::env::var("CARGO_MANIFEST_DIR").unwrap());'))
        # Reuse the production build recipe, with the generated workspace's
        # module directory explicit (the include itself lives in the repo).
        (module / "makefile").write_text(f'PROJECT_NAME := {name}\nMAKEFILE_DIR := $(dir $(abspath $(firstword $(MAKEFILE_LIST))))\nSDK_ROOT := {root}/sdk-and-tools\ninclude {template}/module_artifacts.mk\n')
    return [output / "modules" / names[m] for m in members]


def freeze_package_members(root, workspace, staging, variant, size, declared, run, metadata_tool=None):
    """Produce one exact declaration using the production metadata collector.

    ``run(command, cwd)`` belongs to the build recorder. Only the generated A
    Cargo manifest changes; its already compiled ELF must remain identical.
    The returned A snapshot is immutable, allowing the next declaration to
    reuse the compiler/metadata workspace without rewriting prior evidence.
    """
    if variant not in ("separate", "group", "static") or size not in (3, 4, 8):
        raise ValueError("unknown E03 deployment")
    if declared not in (3, 4, 8) or declared > size or (variant != "group" and declared != size):
        raise ValueError("invalid E03 declaration")
    root, workspace, staging = Path(root), Path(workspace), Path(staging)
    composition = json.loads((workspace / "composition.json").read_text())
    if composition["variant"] != variant or len(composition["logical_members"]) < size:
        raise ValueError("deployment does not match the source pool")
    staging.mkdir(parents=True, exist_ok=False)
    module = workspace / "modules/e03_a"
    manifest = module / "Cargo.toml"
    before_elf = hashlib.sha256((module / "out/e03_a.so").read_bytes()).hexdigest()
    dependencies = [f"e03_idle{i}" for i in range(3, declared)] if variant != "static" else []
    content, count = re.subn(r"^dependencies = \[[^\n]*\]$", "dependencies = " + json.dumps(dependencies),
                             manifest.read_text(), flags=re.MULTILINE)
    if count != 1:
        raise ValueError("generated declaration marker is missing or ambiguous")
    manifest.write_text(content)
    # A cache hit restores out/ only. A partial dependency mirror can also
    # survive an interrupted build. Regenerate it from this workspace's SDK.
    runtime_deps = module / "deps/0x1"
    if runtime_deps.exists():
        shutil.rmtree(runtime_deps)
    run(["make", "abi-sync-runtime"], module)
    tool = ([str(metadata_tool)] if metadata_tool is not None else
            ["sh", str(root / "sdk-and-tools/tools/source/gen_contract_meta/run-in-tree.sh")])
    command = tool + ["--dir", str(module), "--toolchain", "rustc_contract_meta",
                      "--target", "riscv32im-unknown-none-elf", "--des", "both"]
    run(command, module)
    after_elf = hashlib.sha256((module / "out/e03_a.so").read_bytes()).hexdigest()
    if before_elf != after_elf:
        raise ValueError("declaration metadata changed executable bytes")
    frozen_a = staging / "e03_a"
    frozen_a.mkdir()
    for name in ("Cargo.toml", "build.rs"):
        shutil.copy2(module / name, frozen_a / name)
    for name in ("src", "out"):
        shutil.copytree(module / name, frozen_a / name)
    flavor = composition.get("flavor", "full")
    record = dict(schema="txplane.domain-declaration.v1", variant=variant, flavor=flavor,
                  deployed_logical_members=size, declared_logical_members=declared,
                  root_metadata_dependencies=dependencies, root_elf_sha256=after_elf,
                  root_cargo_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest(),
                  root_abi_sha256=hashlib.sha256((frozen_a / "out/package.abi").read_bytes()).hexdigest(),
                  declaration_scope="exact static manifest closure; unused static members may be eliminated",
                  source_pool_composition=composition)
    (staging / "declaration.json").write_text(json.dumps(record, indent=2) + "\n")
    names = ([] if variant == "static" else ["b", "c"] + [f"idle{i}" for i in range(3, size)])
    if flavor == "full":
        names.append("x")
    return [frozen_a] + [workspace / "modules" / f"e03_{name}" for name in names]


def sharing_source(probe):
    return '''static mut DATA: u32 = 0x13572468;
// The loader initializes this anchor for every member, including singletons.
// Sharing/fault entries read it before their first group call can save a live
// stack pointer. This gives the exact initial SP, independent of frame size.
fn initial_stack_top() -> u32 {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(txplane_runtime::call::__txplane_member_runtime_v1.saved_sp)) }
}
fn sharing(word: u32) -> u32 {
    let mode = word & 255;
    let mut stack = 0x13572468u32;
    // The SDK bump allocator uses a BSS arena. Exercise the actual declared
    // member heap here, not a Box that would silently test data pages twice.
    // The prefix belongs to inbound call envelopes; leave it untouched. This
    // fixture owns one aligned word after that prefix for the transaction.
    use txplane_abi::suite::stable_v1::trust_group::{MEMBER_ENVELOPE_CAPACITY_V1, MEMBER_ENVELOPE_ALIGNMENT_V1};
    let prefix = (MEMBER_ENVELOPE_CAPACITY_V1 + MEMBER_ENVELOPE_ALIGNMENT_V1 - 1)
        & !(MEMBER_ENVELOPE_ALIGNMENT_V1 - 1);
    let heap = (initial_stack_top() - 65536 - 4096 - 65536 + prefix) as *mut u32;
    if matches!(mode, 4 | 5) {
        unsafe { core::ptr::write_volatile(heap, 0x13572468); }
    }
    let pointer = match mode {
        2 | 3 => core::ptr::addr_of_mut!(DATA),
        4 | 5 => heap,
        6 | 7 => &mut stack as *mut u32,
        _ => txplane_runtime::fail(0xe301, b"unknown probe"),
    };
    let encoded = pointer as u32 | (mode & 1);
    let before = ''' + probe + ''';
    let after = unsafe { core::ptr::read_volatile(pointer) };
    if before != 0x13572468 || after != before + (mode & 1) * 9 {
        txplane_runtime::fail(0xe305, b"shared buffer mismatch");
    }
    let record = [mode, pointer as u32, before, after];
    let bytes = unsafe { core::slice::from_raw_parts(record.as_ptr() as *const u8, 16) };
    txplane_runtime::call::emit_event(4, &[], bytes)
        .unwrap_or_else(|_| txplane_runtime::fail(0xe305, b"sharing event failed"));
    after
}
'''


def fault_source(outside_probe, outside_address):
    return '''#[inline(never)]
fn indirect_jump(target: u32) -> u32 {
    // Keep the invalid destination a runtime value. A known text-to-data jump
    // is correctly rejected at publication, before this execution test runs.
    let target = unsafe { core::ptr::read_volatile(&target) };
    let jump: fn(u32) -> u32 = unsafe { core::mem::transmute(target) };
    jump(0)
}
fn fault(word: u32) -> u32 {
    use txplane_abi::suite::stable_v1::layout::{ADDRESS_SPACE_PROFILE_V1, KERNEL_BASE};
    let local = 0x12345678u32;
    let stack_address = &local as *const u32 as u32;
    let slot_base = stack_address & !(ADDRESS_SPACE_PROFILE_V1.slot_span - 1);
    let mode = word & 255;
    if mode == 8 {
        // X executes while A's private data is still live in its parent slot.
        return business::invoke(OUTSIDE_PROBE, &(core::ptr::addr_of!(DATA) as u32).to_le_bytes());
    }
    if mode == 15 {
        let target = business::invoke(OUTSIDE_ADDRESS, &0u32.to_le_bytes());
        return indirect_jump(target);
    }
    let address = match mode {
        9 => KERNEL_BASE,
        10 => slot_base + ADDRESS_SPACE_PROFILE_V1.slot_span - 4096,
        // Frozen 64 KiB member stack; exact loader initialized stack anchor.
        11 => initial_stack_top() - 65536 - 4096,
        12 => business::pointer_probe as *const () as u32,
        13 => slot_base,
        14 => core::ptr::addr_of!(DATA) as u32,
        // The host oracle must locate this address in the frozen full member
        // directory and prove that its owning member was not loaded.
        16 => slot_base + 8 * 1024 * 1024,
        _ => txplane_runtime::fail(0xe301, b"unknown boundary"),
    };
    if matches!(mode, 12 | 13) {
        unsafe { core::ptr::write_volatile(address as *mut u32, 0x12345678); }
    } else if mode == 14 {
        return indirect_jump(address);
    } else {
        return unsafe { core::ptr::read_volatile(address as *const u32) };
    }
    txplane_runtime::fail(0xe306, b"forbidden access unexpectedly succeeded")
}
'''.replace("OUTSIDE_PROBE", str(outside_probe)).replace("OUTSIDE_ADDRESS", str(outside_address))
