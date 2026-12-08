//! T7 contract-fixture acceptance.
//!
//! These checks keep the independently built probe BPAs aligned with the
//! frozen call graph that the RV32 execution tests consume.

use std::{collections::BTreeMap, path::PathBuf};

use txplane_chain::bpa::{VerifiedBpaModule, VerifiedBpaPackage, read_verified_package};

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contract-examples")
        .join(name)
        .join("out")
        .join(format!("{name}.bpa"))
}

fn fixture_package(name: &str) -> VerifiedBpaPackage {
    let path = fixture_path(name);
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|error| panic!("read T7 fixture {}: {error}", path.display()));
    read_verified_package(&bytes)
        .unwrap_or_else(|error| panic!("verify T7 fixture {}: {error}", path.display()))
}

fn modules(package: &VerifiedBpaPackage) -> BTreeMap<&str, &VerifiedBpaModule> {
    package
        .modules
        .iter()
        .map(|module| (module.name.as_str(), module))
        .collect()
}

fn entry_names(module: &VerifiedBpaModule) -> Vec<&str> {
    module
        .contract_manifest
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect()
}

#[test]
fn tech_point_7_call_router_freezes_entryprobe_imports_by_actual_entry_id() {
    let package = fixture_package("txplane_t7_call_router");
    let modules = modules(&package);
    let manifest = &modules["call_router"].contract_manifest;
    assert_eq!(manifest.domain_id, 21);
    assert_eq!(
        manifest
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        [
            "call_add_one",
            "call_caller_set",
            "call_capability",
            "call_effect",
            "call_guarded",
            "call_public",
            "call_public_twice",
            "call_root_only",
        ]
    );

    // Suite 4 freezes EntryProbe IDs in its explicit domain-entry order.
    let imports = &manifest.call_imports;
    assert_eq!(imports.len(), 8);
    assert_eq!(
        imports
            .iter()
            .map(|import| (import.import_id, import.target_entry_id))
            .collect::<Vec<_>>(),
        [
            (0, 0),
            (1, 1),
            (2, 2),
            (3, 3),
            (4, 4),
            (5, 5),
            (6, 6),
            (7, 7),
        ]
    );
    assert!(
        imports
            .iter()
            .all(|import| { import.target_contract == "self::entryprobe" })
    );
    assert_eq!(imports[5].object_slots.len(), 1);
    assert_eq!(imports[5].object_slots[0].object_type_id, 1);
    assert_eq!(imports[5].object_slots[0].policy_id, 1);
    let capability_entry = manifest
        .entries
        .iter()
        .find(|entry| entry.name == "call_capability")
        .expect("call_capability entry");
    assert_eq!(capability_entry.object_slots.len(), 1);
    assert_eq!(capability_entry.object_slots[0].object_type_id, 1);
}

#[test]
fn tech_point_7_reentry_pair_freezes_cross_domain_a_b_a_cycle() {
    let package = fixture_package("txplane_t7_reentry_pair");
    let modules = modules(&package);
    let a = modules["reentry_a"];
    let b = modules["reentry_b"];
    assert_eq!(
        (a.contract_manifest.domain_id, b.contract_manifest.domain_id),
        (31, 32)
    );
    assert_eq!(entry_names(a), ["start", "callback"]);
    assert_eq!(entry_names(b), ["bounce"]);

    let a_to_b = &a.contract_manifest.call_imports[0];
    assert_eq!(
        (a_to_b.target_contract.as_str(), a_to_b.target_entry_id),
        ("self::reentry_b", 0)
    );
    let b_to_a = &b.contract_manifest.call_imports[0];
    assert_eq!(
        (b_to_a.target_contract.as_str(), b_to_a.target_entry_id),
        ("self::reentry_a", 0)
    );
}

#[test]
fn tech_point_7_object_effect_probe_exposes_complete_lifecycle_matrix() {
    let package = fixture_package("txplane_t7_object_effect_probe");
    let module = &package.modules[0];
    assert_eq!(module.contract_manifest.domain_id, 41);
    assert_eq!(module.contract_manifest.creatable_object_types, [7]);
    assert_eq!(
        entry_names(module),
        [
            "create_object",
            "update_object",
            "delete_object",
            "transfer_object",
            "mixed_effects",
            "bulk_update",
            "create_then_fail"
        ]
    );
}

#[test]
fn tech_point_7_kcall_probe_exposes_one_entry_per_kcall_family() {
    let package = fixture_package("txplane_t7_kcall_probe");
    let module = &package.modules[0];
    assert_eq!(module.contract_manifest.domain_id, 51);
    assert_eq!(module.contract_manifest.creatable_object_types, [7]);
    assert_eq!(
        entry_names(module),
        [
            "emit_event",
            "create_object",
            "delete_object",
            "transfer_object",
            "lookup_object"
        ]
    );
}

#[test]
fn tech_point_7_trust_group_pair_keeps_direct_and_ipc_routes_distinct() {
    let package = fixture_package("txplane_t7_trust_group_pair");
    let modules = modules(&package);
    let direct = modules["direct_callee"];
    let caller = modules["trust_group_caller"];
    let ipc = modules["ipc_callee"];

    assert_eq!(direct.contract_manifest.domain_id, 70);
    assert_eq!(caller.contract_manifest.domain_id, 70);
    assert_eq!(ipc.contract_manifest.domain_id, 71);
    assert_eq!(direct.contract_manifest.group_exports.len(), 1);
    assert_eq!(caller.contract_manifest.group_imports.len(), 1);
    assert_eq!(caller.contract_manifest.call_imports.len(), 1);
    assert_eq!(
        caller.contract_manifest.group_imports[0].target_member,
        "direct_callee"
    );
    assert_eq!(
        caller.contract_manifest.call_imports[0].target_contract,
        "self::ipc_callee"
    );
}

#[path = "support/chain_fixtures.rs"]
mod chain_fixtures;

#[test]
fn source_built_chain_fixtures_are_distinct_elf_images() {
    let mut images = std::collections::BTreeSet::new();
    for name in [
        "kcall_handler.elf",
        "security_hook_allow_all.elf",
        "security_hook_fib_n_max_20.elf",
        "security_hook_invalid_decision.elf",
        "security_hook_invalid_error_code.elf",
        "security_hook_stack_overflow.elf",
    ] {
        let image = chain_fixtures::read_asset(name);
        assert!(image.starts_with(b"\x7fELF"), "{name}");
        assert!(images.insert(image), "duplicate image: {name}");
    }
}
