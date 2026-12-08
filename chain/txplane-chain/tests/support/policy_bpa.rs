//! Source-assembled POLICY probe members, packaged by the production BPA tool.
//! These are test declarations, not a second wire encoder or deployment path.
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs,
    process::Command,
    sync::{Mutex, OnceLock},
};

pub fn package(policy_id: u32, cross_domain: bool) -> Vec<u8> {
    static CACHE: OnceLock<Mutex<BTreeMap<(u32, bool), Vec<u8>>>> = OnceLock::new();
    let mut cache = CACHE.get_or_init(Default::default).lock().unwrap();
    cache.entry((policy_id, cross_domain)).or_insert_with(|| {
        // fixture() also serializes the source assembly step across test threads.
        let root_elf = super::fixture(if cross_domain { "root-1.elf" } else { "root-0.elf" });
        let dir = super::root().join(format!("target/suite4-policy/bpa-{}-{policy_id}-{cross_domain}", std::process::id()));
        let mut pack = Command::new("bash");
        pack.arg(super::root().join("sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh")).arg("pack");
        for (index, name) in ["policy_root", "policy_child"].into_iter().enumerate() {
            if index == 1 && !cross_domain { break; }
            let module = dir.join(name);
            fs::create_dir_all(module.join("out")).unwrap();
            fs::write(module.join("Cargo.toml"), format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n")).unwrap();
            fs::write(module.join(format!("out/{name}.so")), if index == 0 { root_elf.clone() } else { super::fixture("root-0.elf") }).unwrap();
            // These ELF bytes were assembled from source by fixture() in this
            // process; bind the new artifact to the current ABI/SDK identity.
            let provenance = Command::new("bash")
                .arg(super::root().join("scripts/build_tools/write-txplane-provenance.sh"))
                .arg(module.join(format!("out/{name}.so")))
                .output()
                .expect("stamp source-built POLICY member");
            assert!(provenance.status.success(), "POLICY member provenance failed: {}", String::from_utf8_lossy(&provenance.stderr));
            fs::write(module.join(format!("out/{name}_struct_layouts.yaml")), "{}\n").unwrap();
            let slots = |id| json!([{
                "position": 0, "direction": "input", "policy_id": id,
                "source": "sender_provided", "bound_state_key": 0,
                "object_type_id": 7, "layout_ref": 1
            }]);
            let mut manifest = json!({
                "schema": 1, "member": name, "member_index": 0, "domain_id": index + 1,
                "creatable_object_types": if index == 0 { vec![7] } else { vec![] },
                "heap_size": txplane_abi::suite::stable_v1::trust_group::MEMBER_ENVELOPE_CAPACITY_V1.next_multiple_of(4096), "stack_size": 4096, "instruction_budget": 8_000_000,
                "entries": [{"name": "root", "entry_id": 0, "rva_symbol": "_start",
                    "parameters": [], "returns": [], "object_slots": slots(if index == 0 { policy_id } else { 16 })}]
            });
            if index == 0 {
                manifest["creatable_object_types"] = json!([7]);
            } else {
                manifest["object_type_imports"] = json!([{
                    "local_type_id": 7, "defining_contract": "self::policy_root", "defining_type_id": 7
                }]);
            }
            if index == 0 && cross_domain {
                manifest["dependencies"] = json!(["policy_child"]);
                manifest["call_imports"] = json!([{"import_id": 0, "target_contract": "self::policy_child",
                    "target_entry_id": 0, "parameters": [], "returns": [], "object_slots": slots(16)}]);
            }
            let envelope = json!({"schema": 1, "package": name, "manifest": manifest});
            let abi = json!([{
                "self_module_handle_idx": 0, "module_handles": [{"address": 0, "name": 0}],
                "address_identifiers": ["0000000000000000000000000000000000000000000000000000000000000000"],
                "identifiers": [name],
                "metadata": [{"key": txplane_artifact::CONTRACT_MANIFEST_METADATA_KEY,
                    "value": serde_json::to_vec(&envelope).unwrap()}]
            }]);
            fs::write(module.join("out/package.abi"), serde_json::to_vec(&abi).unwrap()).unwrap();
            pack.arg("--module").arg(module);
        }
        let output = dir.join("policy.bpa");
        let result = pack.arg("-o").arg(&output).output().expect("production BPA packer");
        assert!(result.status.success(), "BPA pack failed: {}", String::from_utf8_lossy(&result.stderr));
        fs::read(output).unwrap()
    }).clone()
}

pub fn child_id() -> u64 {
    let bytes = package(1, true);
    let package = txplane_chain::bpa::read_verified_package(&bytes).unwrap();
    txplane_chain::bpa_artifact_ids(&package, 10).unwrap()["policy_child"]
}
