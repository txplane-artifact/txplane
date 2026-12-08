use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;

use crate::artifacts::{
    derive_link_binding_report, derive_link_bindings, detect_abi_encoding,
    extract_local_type_declarations, format_link_binding_report, read_group_interface,
    read_immediate_dependencies, validate_entry_security_metadata, GroupExportView,
    GroupImportView, GroupInterfaceView,
};
use crate::bundle::{assemble_module_blob, read_bundle, verify_bundle};
use crate::format::{AbiEncoding, DatatypeKind, LayoutEncoding, ModuleBuildInput, BPA_VERSION_V2};
use crate::packing::pack;
use crate::provenance::{provenance_path, write_artifact_provenance};

use txplane_artifact::{
    ContractManifestEnvelopeV1, ContractManifestV1, EntrySecurityBindingV1, EntryV1,
    EntryVisibilityV1,
};

const DEPEND_COMPILE_ID: &str = env!("TXPLANE_DEPEND_COMPILE_ID");

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("rust_bpa_pack_{label}_{nanos}"))
}

fn abi_for(module_name: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!([{
        "self_module_handle_idx": 0,
        "module_handles": [{ "name": 0 }],
        "identifiers": [module_name],
    }]))
    .unwrap()
}

fn write_module_fixture(
    root: &Path,
    package_name: &str,
    cargo_toml: &str,
    abi_bytes: &[u8],
    yaml: &str,
    elf_bytes: &[u8],
) -> Result<()> {
    fs::create_dir_all(root.join("out"))?;
    fs::write(root.join("Cargo.toml"), cargo_toml)?;
    fs::write(root.join("out").join("package.abi"), abi_bytes)?;
    fs::write(
        root.join("out")
            .join(format!("{package_name}_struct_layouts.yaml")),
        yaml,
    )?;
    let elf_path = root.join("out").join(format!("{package_name}.so"));
    fs::write(&elf_path, elf_bytes)?;
    write_artifact_provenance(&elf_path, DEPEND_COMPILE_ID)?;
    Ok(())
}

fn minimal_self_contained_elf() -> Vec<u8> {
    const ELF_HEADER: usize = 52;
    const PROGRAM_HEADER: usize = 32;
    const DYNAMIC_OFFSET: usize = ELF_HEADER + 2 * PROGRAM_HEADER;
    const STRING_OFFSET: usize = DYNAMIC_OFFSET + 3 * 8;
    const BASE_VADDR: u32 = 0x1000;

    let mut elf = vec![0; STRING_OFFSET + 1];
    let elf_size = elf.len() as u32;
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4] = 1;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&3u16.to_le_bytes());
    elf[18..20].copy_from_slice(&243u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[28..32].copy_from_slice(&(ELF_HEADER as u32).to_le_bytes());
    elf[42..44].copy_from_slice(&(PROGRAM_HEADER as u16).to_le_bytes());
    elf[44..46].copy_from_slice(&2u16.to_le_bytes());

    let load = ELF_HEADER;
    elf[load..load + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[load + 8..load + 12].copy_from_slice(&BASE_VADDR.to_le_bytes());
    elf[load + 16..load + 20].copy_from_slice(&elf_size.to_le_bytes());
    elf[load + 20..load + 24].copy_from_slice(&elf_size.to_le_bytes());
    elf[load + 28..load + 32].copy_from_slice(&4u32.to_le_bytes());

    let dynamic = ELF_HEADER + PROGRAM_HEADER;
    elf[dynamic..dynamic + 4].copy_from_slice(&2u32.to_le_bytes());
    elf[dynamic + 4..dynamic + 8].copy_from_slice(&(DYNAMIC_OFFSET as u32).to_le_bytes());
    elf[dynamic + 8..dynamic + 12]
        .copy_from_slice(&(BASE_VADDR + DYNAMIC_OFFSET as u32).to_le_bytes());
    elf[dynamic + 16..dynamic + 20].copy_from_slice(&24u32.to_le_bytes());
    elf[dynamic + 20..dynamic + 24].copy_from_slice(&24u32.to_le_bytes());
    elf[dynamic + 28..dynamic + 32].copy_from_slice(&4u32.to_le_bytes());

    elf[DYNAMIC_OFFSET..DYNAMIC_OFFSET + 4].copy_from_slice(&5u32.to_le_bytes());
    elf[DYNAMIC_OFFSET + 4..DYNAMIC_OFFSET + 8]
        .copy_from_slice(&(BASE_VADDR + STRING_OFFSET as u32).to_le_bytes());
    elf[DYNAMIC_OFFSET + 8..DYNAMIC_OFFSET + 12].copy_from_slice(&10u32.to_le_bytes());
    elf[DYNAMIC_OFFSET + 12..DYNAMIC_OFFSET + 16].copy_from_slice(&1u32.to_le_bytes());
    elf
}

fn external_entry_elf() -> Vec<u8> {
    let mut elf = minimal_self_contained_elf();
    elf.resize(1024, 0);
    // One RX PT_LOAD, two defined global functions and a dynamic string table.
    elf[52 + 16..52 + 20].copy_from_slice(&1024u32.to_le_bytes());
    elf[52 + 20..52 + 24].copy_from_slice(&1024u32.to_le_bytes());
    elf[52 + 24..52 + 28].copy_from_slice(&5u32.to_le_bytes());
    elf[32..36].copy_from_slice(&256u32.to_le_bytes());
    elf[46..48].copy_from_slice(&40u16.to_le_bytes());
    elf[48..50].copy_from_slice(&3u16.to_le_bytes());
    let strings = b"\0__txplane_entry_probe_sum\0__txplane_domain_entry\0";
    elf[512..512 + strings.len()].copy_from_slice(strings);
    let strtab = 296;
    elf[strtab + 4..strtab + 8].copy_from_slice(&3u32.to_le_bytes());
    elf[strtab + 16..strtab + 20].copy_from_slice(&512u32.to_le_bytes());
    elf[strtab + 20..strtab + 24].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    let dynsym = 336;
    for (off, value) in [(4, 11u32), (16, 768), (20, 48), (24, 1), (36, 16)] {
        elf[dynsym + off..dynsym + off + 4].copy_from_slice(&value.to_le_bytes());
    }
    for (index, name_offset) in [
        (1, 1u32),
        (2, b"\0__txplane_entry_probe_sum\0".len() as u32),
    ] {
        let off = 768 + index * 16;
        elf[off..off + 4].copy_from_slice(&name_offset.to_le_bytes());
        elf[off + 4..off + 8].copy_from_slice(&0x10A0u32.to_le_bytes());
        elf[off + 8..off + 12].copy_from_slice(&4u32.to_le_bytes());
        elf[off + 12] = 0x12;
        elf[off + 14..off + 16].copy_from_slice(&1u16.to_le_bytes());
    }
    elf[160..164].copy_from_slice(&0x00008067u32.to_le_bytes()); // RV32 ret
    elf
}

#[test]
fn external_entries_accept_both_modes_and_reject_bad_rva_rx_and_missing_symbols() {
    use crate::artifacts::validate_external_entry_symbol as validate;
    let elf = external_entry_elf();
    let symbol = "__txplane_entry_probe_sum";
    assert_eq!(validate(&elf, symbol).unwrap(), 0x10A0);
    assert_eq!(validate(&elf, "__txplane_domain_entry").unwrap(), 0x10A0);
    let error = validate(&elf, "__txplane_entry_probe_missing").unwrap_err();
    assert!(error.to_string().contains("missing external entry symbol")); // shared symbol exists, no fallback
    for address in [0x10A2u32, 0x9000, 0x13FE] {
        let mut bad = elf.clone();
        bad[788..792].copy_from_slice(&address.to_le_bytes());
        assert!(validate(&bad, symbol).is_err(), "bad RVA {address:#x}");
    }
    for flags in [4u32, 6, 7, 1] {
        let mut bad = elf.clone();
        bad[76..80].copy_from_slice(&flags.to_le_bytes());
        assert!(validate(&bad, symbol).is_err(), "non RX flags {flags}");
    }
    let mut non_instruction = elf.clone();
    non_instruction[160..164].fill(0);
    assert!(validate(&non_instruction, symbol)
        .unwrap_err()
        .to_string()
        .contains("instruction boundary"));
    let mut not_file_backed = elf.clone();
    not_file_backed[68..72].copy_from_slice(&160u32.to_le_bytes());
    assert!(validate(&not_file_backed, symbol).is_err());
}

#[test]
fn extract_local_types_filters_zero_address() {
    let yaml = serde_yaml::from_str(
        r#"
0000000000000000000000000000000000000000000000000000000000000000::m1::Foo:
  STRUCT:
    - x: U64
0000000000000000000000000000000000000000000000000000000000000000::m1::Status:
  ENUM:
    0:
      Ready: UNIT
0000000000000000000000000000000000000000000000000000000000000002::object::UID:
  STRUCT:
    - id: U64
AccountAddress:
  NEWTYPESTRUCT:
    TUPLEARRAY:
      CONTENT: U8
      SIZE: 32
"#,
    )
    .unwrap();

    let types = extract_local_type_declarations(&yaml, 7, 0).unwrap();
    assert_eq!(types.len(), 2);
    assert_eq!(types[0].owner_unit_index, 7);
    assert_eq!(types[0].logic_module_name, "m1");
    assert_eq!(types[0].datatype_name, "Foo");
    assert_eq!(types[0].kind, DatatypeKind::Struct);
    assert_eq!(types[1].datatype_name, "Status");
    assert_eq!(types[1].kind, DatatypeKind::Enum);

    let reserved_types = extract_local_type_declarations(&yaml, 9, 2).unwrap();
    assert_eq!(reserved_types.len(), 1);
    assert_eq!(reserved_types[0].owner_unit_index, 9);
    assert_eq!(reserved_types[0].logic_module_name, "object");
    assert_eq!(reserved_types[0].datatype_name, "UID");
}

#[test]
fn detect_json_abi() {
    let bytes = abi_for("module_a");
    let encoding = detect_abi_encoding(&bytes).unwrap();
    assert_eq!(encoding, AbiEncoding::JsonUtf8);
}

#[test]
fn bpa_header_rejects_non_sequential_dependency_identity() -> Result<()> {
    let root = unique_temp_dir("non_sequential_dependency");
    fs::create_dir_all(&root)?;
    fs::write(
        root.join("Cargo.toml"),
        r#"
[package]
name = "module_a"
version = "0.1.0"
edition = "2021"

[package.metadata.txplane.dependencies]
legacy_object = "0x11000000000000000000000000000000000000000000000000000000000000e0"
"#,
    )?;
    let error = read_immediate_dependencies(&root.join("Cargo.toml"))
        .expect_err("BPA dependencies must be ledger PackageIds");
    assert!(error.to_string().contains("sequential u64 PackageId"));

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn pack_and_verify_roundtrip() -> Result<()> {
    let root = unique_temp_dir("roundtrip");
    let module1 = root.join("module1");
    let module2 = root.join("module2");
    let output = root.join("bundle.bpa");

    let cargo1 = r#"
[package]
name = "module_a"
version = "0.1.0"
edition = "2021"

[package.metadata.txplane.dependencies]
system_runtime = "0x1"
dep_a = "00000000000000000000000000000000000000000000000000000000000000e2"
"#;
    let cargo2 = r#"
[package]
name = "module_b"
version = "0.1.0"
edition = "2021"
"#;
    let abi_a = abi_for("module_a");
    let abi_b = abi_for("module_b");

    let yaml1 = r#"
0000000000000000000000000000000000000000000000000000000000000000::module_a::Foo:
  STRUCT:
    - x: U64
"#;
    let yaml2 = r#"
0000000000000000000000000000000000000000000000000000000000000000::module_b::State:
  ENUM:
    0:
      Ready: UNIT
"#;
    let elf = minimal_self_contained_elf();

    write_module_fixture(&module1, "module_a", cargo1, &abi_a, yaml1, &elf)?;
    write_module_fixture(&module2, "module_b", cargo2, &abi_b, yaml2, &elf)?;

    pack(
        vec![module1.clone(), module2.clone()],
        output.clone(),
        0,
        false,
        0,
    )?;
    let stamped: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(provenance_path(&output))?)?;
    assert_eq!(stamped["schema"], 2);
    assert_eq!(stamped["depend_compile_id"], DEPEND_COMPILE_ID);

    let bytes = fs::read(&output)?;
    let view = read_bundle(&bytes)?;
    verify_bundle(&view, &bytes)?;

    assert_eq!(view.dependencies.len(), 2);
    assert_eq!(view.dependencies[0][31], 1);
    assert_eq!(view.dependencies[1][31], 0xe2);
    assert_eq!(view.local_types.len(), 2);
    assert_eq!(view.modules.len(), 2);
    assert_eq!(view.modules[0].module_name, "module_a");
    assert_eq!(view.modules[1].module_name, "module_b");

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn pack_dedup_assets_roundtrip_is_smaller() -> Result<()> {
    let root = unique_temp_dir("dedup_roundtrip");
    let module1 = root.join("module1");
    let module2 = root.join("module2");
    let output_v1 = root.join("bundle-v1.bpa");
    let output_v2 = root.join("bundle-v2.bpa");

    let cargo1 = r#"
[package]
name = "module_a"
version = "0.1.0"
edition = "2021"
"#;
    let cargo2 = r#"
[package]
name = "module_b"
version = "0.1.0"
edition = "2021"
"#;
    let abi_a = abi_for("module_a");
    let abi_b = abi_for("module_b");

    let shared_yaml = r#"
0000000000000000000000000000000000000000000000000000000000000000::shared::Foo:
  STRUCT:
    - x: U64
"#;
    let shared_elf = minimal_self_contained_elf();

    write_module_fixture(
        &module1,
        "module_a",
        cargo1,
        &abi_a,
        shared_yaml,
        &shared_elf,
    )?;
    write_module_fixture(
        &module2,
        "module_b",
        cargo2,
        &abi_b,
        shared_yaml,
        &shared_elf,
    )?;

    pack(
        vec![module1.clone(), module2.clone()],
        output_v1.clone(),
        0,
        false,
        0,
    )?;
    pack(vec![module1, module2], output_v2.clone(), 0, true, 0)?;

    let bytes_v1 = fs::read(&output_v1)?;
    let bytes_v2 = fs::read(&output_v2)?;
    let view_v2 = read_bundle(&bytes_v2)?;
    verify_bundle(&view_v2, &bytes_v2)?;

    assert_eq!(view_v2.header.version, BPA_VERSION_V2);
    assert!(
        bytes_v2.len() < bytes_v1.len(),
        "dedup v2 should be smaller: v1={} v2={}",
        bytes_v1.len(),
        bytes_v2.len()
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn dedup_packs_are_reproducible_across_independent_outputs() -> Result<()> {
    let root = unique_temp_dir("reproducible");
    let mut modules = Vec::new();
    for index in 0..6 {
        let name = format!("member_{index}");
        let module = root.join(&name);
        let mut elf = minimal_self_contained_elf();
        elf.extend(vec![0; (index / 2) * 16]);
        write_module_fixture(
            &module,
            &name,
            &format!("[package]\nname = '{name}'\nversion = '0.1.0'\n"),
            &abi_for(&name),
            "{}\n",
            &elf,
        )?;
        modules.push(module);
    }
    let mut expected = None;
    for attempt in 0..16 {
        let output = root.join(format!("bundle-{attempt}.bpa"));
        pack(modules.clone(), output.clone(), 0, true, 0)?;
        let bytes = fs::read(output)?;
        verify_bundle(&read_bundle(&bytes)?, &bytes)?;
        if let Some(expected) = &expected {
            assert_eq!(&bytes, expected);
        } else {
            expected = Some(bytes);
        }
    }
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn provenance_publish_failure_preserves_existing_bundle() -> Result<()> {
    let root = unique_temp_dir("publish_failure");
    let module = root.join("member");
    write_module_fixture(
        &module,
        "member",
        "[package]\nname='member'\nversion='0.1.0'\n",
        &abi_for("member"),
        "{}\n",
        &minimal_self_contained_elf(),
    )?;
    for dedup in [false, true] {
        let output = root.join(format!("bundle-{dedup}.bpa"));
        fs::write(&output, b"previous bundle")?;
        fs::create_dir(provenance_path(&output))?;
        assert!(pack(vec![module.clone()], output.clone(), 0, dedup, 0).is_err());
        assert_eq!(fs::read(&output)?, b"previous bundle");
    }
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn packing_compacts_json_preserving_unknown_fields_strings_and_values() -> Result<()> {
    let root = unique_temp_dir("compact_json");
    let module = root.join("member");
    let mut value: serde_json::Value = serde_json::from_slice(&abi_for("member"))?;
    value[0]["extension"] = serde_json::json!({
        "text": " spaces\tand\nnewlines \u{4e2d}\u{6587} \\\" quotes \\\\ ",
        "numbers": [0, -3, 1.25, 18446744073709551615u64],
        "nested": [{"flag": true, "empty": null}],
    });
    let pretty = serde_json::to_vec_pretty(&value)?;
    write_module_fixture(
        &module,
        "member",
        "[package]\nname='member'\nversion='0.1.0'\n",
        &pretty,
        "{}\n",
        &minimal_self_contained_elf(),
    )?;
    for dedup in [false, true] {
        let output = root.join(format!("bundle-{dedup}.bpa"));
        pack(vec![module.clone()], output.clone(), 0, dedup, 0)?;
        let bundle = rust_bpa_pack::reader::read_verified(&fs::read(output)?)?;
        let packed = &bundle.members[0].abi_bytes;
        assert!(packed.len() < pretty.len());
        assert_eq!(serde_json::from_slice::<serde_json::Value>(packed)?, value);
        assert_eq!(*packed, serde_json::to_vec(&value)?);
    }
    assert_eq!(fs::read(module.join("out/package.abi"))?, pretty);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn cache_reuses_unchanged_output_and_revalidates_changed_inputs_and_output() -> Result<()> {
    let root = unique_temp_dir("cache");
    let module = root.join("member");
    write_module_fixture(
        &module,
        "member",
        "[package]\nname='member'\nversion='0.1.0'\n",
        &abi_for("member"),
        "{}\n",
        &minimal_self_contained_elf(),
    )?;
    let output = root.join("bundle.bpa");
    let sidecar = provenance_path(&output);
    pack(vec![module.clone()], output.clone(), 0, false, 0)?;
    let first = fs::read(&output)?;
    let stamp = UNIX_EPOCH + std::time::Duration::from_secs(1000);
    for path in [&output, &sidecar] {
        fs::File::open(path)?.set_times(fs::FileTimes::new().set_modified(stamp))?;
    }
    pack(vec![module.clone()], output.clone(), 0, false, 0)?;
    assert_eq!(fs::metadata(&output)?.modified()?, stamp);
    assert_eq!(fs::metadata(&sidecar)?.modified()?, stamp);

    let mut abi: serde_json::Value = serde_json::from_slice(&abi_for("member"))?;
    abi[0]["extension"] = serde_json::json!("changed");
    fs::write(module.join("out/package.abi"), serde_json::to_vec(&abi)?)?;
    pack(vec![module.clone()], output.clone(), 0, false, 0)?;
    let updated = fs::read(&output)?;
    assert_ne!(updated, first);
    fs::write(&output, b"corrupt output")?;
    pack(vec![module.clone()], output.clone(), 0, false, 0)?;
    assert_eq!(fs::read(&output)?, updated);

    // A valid old output cannot authorize an ELF with stale provenance.
    fs::write(module.join("out/member.so"), b"tampered input")?;
    assert!(pack(vec![module], output.clone(), 0, false, 0).is_err());
    assert_eq!(fs::read(&output)?, updated);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn validation_uses_the_fingerprinted_input_snapshot() -> Result<()> {
    let root = unique_temp_dir("snapshot");
    let module = root.join("member");
    let elf = minimal_self_contained_elf();
    write_module_fixture(
        &module,
        "member",
        "[package]\nname='member'\nversion='0.1.0'\n",
        &abi_for("member"),
        "{}\n",
        &elf,
    )?;
    let source = crate::artifacts::discover_module_source(&module)?;
    for name in ["member.so", "package.abi", "member_struct_layouts.yaml"] {
        fs::write(module.join("out").join(name), b"changed after discovery")?;
    }
    fs::write(module.join("Cargo.toml"), b"changed after discovery")?;
    let validated = crate::artifacts::build_input_and_logic_name(source, 0, 0)?;
    assert_eq!(validated.input.elf_bytes, elf);
    assert_eq!(validated.input.abi_bytes, abi_for("member"));
    assert_eq!(validated.logic_names, ["member"]);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn pack_rejects_module_without_provenance() {
    let root = unique_temp_dir("missing-provenance");
    let module1 = root.join("module1");
    let output = root.join("bundle.bpa");
    let cargo1 = r#"
[package]
name = "module_a"
version = "0.1.0"
edition = "2021"
"#;
    let abi = abi_for("module_a");
    let yaml = r#"
0000000000000000000000000000000000000000000000000000000000000000::module_a::Foo:
  STRUCT:
    - x: U64
"#;
    write_module_fixture(
        &module1,
        "module_a",
        cargo1,
        &abi,
        yaml,
        &minimal_self_contained_elf(),
    )
    .unwrap();
    fs::remove_file(provenance_path(&module1.join("out").join("module_a.so"))).unwrap();

    let err = pack(vec![module1], output, 0, false, 0).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("missing provenance sidecar"),
        "unexpected error: {msg}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn pack_records_the_shared_member_depend_compile_id() {
    let root = unique_temp_dir("shared-source-id");
    let module1 = root.join("module1");
    let output = root.join("bundle.bpa");
    let member_id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let cargo1 = r#"
[package]
name = "module_a"
version = "0.1.0"
edition = "2021"
"#;
    let abi = abi_for("module_a");
    let yaml = r#"
0000000000000000000000000000000000000000000000000000000000000000::module_a::Foo:
  STRUCT:
    - x: U64
"#;
    write_module_fixture(
        &module1,
        "module_a",
        cargo1,
        &abi,
        yaml,
        &minimal_self_contained_elf(),
    )
    .unwrap();
    write_artifact_provenance(&module1.join("out").join("module_a.so"), member_id).unwrap();

    pack(vec![module1], output.clone(), 0, false, 0).unwrap();
    let stamped: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(provenance_path(&output)).unwrap()).unwrap();
    assert_eq!(stamped["depend_compile_id"], member_id);
    assert_ne!(member_id, DEPEND_COMPILE_ID);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn pack_rejects_members_with_different_depend_compile_ids() {
    let root = unique_temp_dir("mixed-source-id");
    let module1 = root.join("module1");
    let module2 = root.join("module2");
    let output = root.join("bundle.bpa");
    let cargo = |name: &str| {
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
    };
    let yaml = |name: &str| {
        format!(
            "0000000000000000000000000000000000000000000000000000000000000000::{name}::Foo:\n  STRUCT:\n    - x: U64\n"
        )
    };
    write_module_fixture(
        &module1,
        "module_a",
        &cargo("module_a"),
        &abi_for("module_a"),
        &yaml("module_a"),
        &minimal_self_contained_elf(),
    )
    .unwrap();
    write_module_fixture(
        &module2,
        "module_b",
        &cargo("module_b"),
        &abi_for("module_b"),
        &yaml("module_b"),
        &minimal_self_contained_elf(),
    )
    .unwrap();
    write_artifact_provenance(
        &module2.join("out").join("module_b.so"),
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    )
    .unwrap();

    let err = pack(vec![module1, module2], output, 0, false, 0).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("do not share one depend_compile_id"),
        "unexpected error: {msg}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn pack_rejects_package_logic_name_mismatch() {
    let root = unique_temp_dir("name_mismatch");
    let module1 = root.join("module1");
    let output = root.join("bundle.bpa");

    let cargo1 = r#"
[package]
name = "module1"
version = "0.1.0"
edition = "2021"
"#;
    let abi = abi_for("same_name");

    let yaml1 = r#"
0000000000000000000000000000000000000000000000000000000000000000::same_name::Foo:
  STRUCT:
    - x: U64
"#;
    let elf = minimal_self_contained_elf();

    write_module_fixture(&module1, "module1", cargo1, &abi, yaml1, &elf).unwrap();

    let err = pack(vec![module1], output, 0, false, 0).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("package.name must match the ABI logical module name"),
        "unexpected error: {msg}"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn module_hash_ignores_unit_index() -> Result<()> {
    let abi_bytes = abi_for("module_same");
    let layout_bytes = b"layout".to_vec();
    let elf_bytes = b"\x7fELFsame".to_vec();

    let base = ModuleBuildInput {
        unit_index: 0,
        module_name: "module_same".to_string(),
        immediate_dependencies: vec![],
        local_types: vec![],
        abi_encoding: AbiEncoding::JsonUtf8,
        abi_bytes: abi_bytes.clone(),
        layout_encoding: LayoutEncoding::MsgpackZlib,
        layout_bytes: layout_bytes.clone(),
        elf_bytes: elf_bytes.clone(),
    };
    let other = ModuleBuildInput {
        unit_index: 42,
        module_name: "module_same".to_string(),
        immediate_dependencies: vec![],
        local_types: vec![],
        abi_encoding: AbiEncoding::JsonUtf8,
        abi_bytes,
        layout_encoding: LayoutEncoding::MsgpackZlib,
        layout_bytes,
        elf_bytes,
    };

    let blob_a = assemble_module_blob(base, "module_same".to_string())?;
    let blob_b = assemble_module_blob(other, "module_same".to_string())?;

    assert_eq!(blob_a.entry.hash, blob_b.entry.hash);
    assert_ne!(blob_a.blob_bytes, blob_b.blob_bytes);
    Ok(())
}

fn group_interface(
    member_index: u32,
    domain_id: u32,
    exports: &[(u32, &str, &[&str], &[&str])],
    imports: &[(u32, &str, u32, &[&str], &[&str])],
) -> GroupInterfaceView {
    GroupInterfaceView {
        member_index,
        domain_id,
        exports: exports
            .iter()
            .map(
                |(group_export_id, name, parameters, returns)| GroupExportView {
                    abi_version: 1,
                    name: (*name).to_owned(),
                    group_export_id: *group_export_id,
                    rva_symbol: format!("group_member_{name}"),
                    parameters: parameters.iter().map(|value| (*value).to_owned()).collect(),
                    returns: returns.iter().map(|value| (*value).to_owned()).collect(),
                },
            )
            .collect(),
        imports: imports
            .iter()
            .map(
                |(import_id, target_member, group_export_id, parameters, returns)| {
                    GroupImportView {
                    abi_version: 1,
                        import_id: *import_id,
                        target_member: (*target_member).to_owned(),
                        group_export_id: *group_export_id,
                        parameters: parameters.iter().map(|value| (*value).to_owned()).collect(),
                        returns: returns.iter().map(|value| (*value).to_owned()).collect(),
                    }
                },
            )
            .collect(),
    }
}

#[test]
fn derives_link_bindings_in_frozen_member_order() -> Result<()> {
    // Insert in reverse lexical order to prove member_index, rather than the
    // Cargo package-name ordering of the map, controls the chain table.
    let mut interfaces = BTreeMap::new();
    interfaces.insert(
        "caller".to_owned(),
        group_interface(1, 70, &[], &[(0, "callee", 0, &["u32"], &["u32"])]),
    );
    interfaces.insert(
        "callee".to_owned(),
        group_interface(0, 70, &[(0, "add_one", &["u32"], &["u32"])], &[]),
    );

    let bindings = derive_link_bindings(&interfaces)?;
    assert_eq!(
        bindings,
        vec![txplane_abi::suite::stable_v1::trust_group::LinkBindingV1 {
            caller_member_index: 1,
            import_id: 0,
            callee_member_index: 0,
            group_export_id: 0,
        }]
    );
    Ok(())
}

#[test]
fn reports_link_bindings_with_stable_domain_and_member_names() -> Result<()> {
    let mut interfaces = BTreeMap::new();
    interfaces.insert(
        "caller".to_owned(),
        group_interface(1, 70, &[], &[(0, "callee", 0, &["u32"], &["u32"])]),
    );
    interfaces.insert(
        "callee".to_owned(),
        group_interface(0, 70, &[(0, "add_one", &["u32"], &["u32"])], &[]),
    );

    let reports = derive_link_binding_report(&interfaces)?;
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].domain_id, 70);
    assert_eq!(
        reports[0].members,
        vec![("callee".to_owned(), 0), ("caller".to_owned(), 1)]
    );
    assert_eq!(reports[0].bindings.len(), 1);
    assert_eq!(reports[0].bindings[0].caller_member, "caller");
    assert_eq!(reports[0].bindings[0].callee_member, "callee");
    assert_eq!(reports[0].bindings[0].export_name, "add_one");

    let text = format_link_binding_report(&reports);
    assert_eq!(
        text,
        concat!(
            "group link bindings: generated 1 LinkBindingV1 row(s) across 1 protection domain(s)\n",
            "  domain=70 members=[callee#0, caller#1]\n",
            "    binding[0] caller=caller#1 import=0 -> callee=callee#0 export=0 add_one (u32) -> (u32)\n",
        )
    );
    Ok(())
}

#[test]
fn keeps_member_indices_local_to_each_domain() -> Result<()> {
    let mut interfaces = BTreeMap::new();
    interfaces.insert(
        "domain_a_caller".to_owned(),
        group_interface(1, 70, &[], &[(0, "domain_a_callee", 0, &["u32"], &["u32"])]),
    );
    interfaces.insert(
        "domain_a_callee".to_owned(),
        group_interface(0, 70, &[(0, "add_one", &["u32"], &["u32"])], &[]),
    );
    interfaces.insert(
        "domain_b_caller".to_owned(),
        group_interface(1, 71, &[], &[(0, "domain_b_callee", 0, &["u32"], &["u32"])]),
    );
    interfaces.insert(
        "domain_b_callee".to_owned(),
        group_interface(0, 71, &[(0, "add_one", &["u32"], &["u32"])], &[]),
    );

    let bindings = derive_link_bindings(&interfaces)?;
    assert_eq!(bindings.len(), 2);
    assert_eq!(bindings[0].caller_member_index, 1);
    assert_eq!(bindings[0].callee_member_index, 0);
    assert_eq!(bindings[1].caller_member_index, 1);
    assert_eq!(bindings[1].callee_member_index, 0);

    let reports = derive_link_binding_report(&interfaces)?;
    assert_eq!(
        reports
            .iter()
            .map(|report| report.domain_id)
            .collect::<Vec<_>>(),
        vec![70, 71]
    );
    Ok(())
}

#[test]
fn requires_zero_member_index_in_single_member_domains() -> Result<()> {
    let mut interfaces = BTreeMap::new();
    interfaces.insert("isolated".to_owned(), group_interface(0, 8, &[], &[]));
    assert!(derive_link_bindings(&interfaces)?.is_empty());
    // Units in separate domains have different BPA ordinals but each has domain-local member index zero.
    interfaces.insert("another".to_owned(), group_interface(0, 9, &[], &[]));
    assert!(derive_link_bindings(&interfaces)?.is_empty());
    for index in [1, 2, u32::MAX] {
        interfaces.insert("isolated".to_owned(), group_interface(index, 8, &[], &[]));
        let error = derive_link_bindings(&interfaces).expect_err("a single-member domain must reject the BPA unit index");
        assert!(format!("{error:#}").contains("expected dense index 0"));
    }
    // Bypass pack and construct a hash-valid container with an invalid index. The reader must reject it.
    for index in [0, 1, 2] {
        let envelope = ContractManifestEnvelopeV1 {
            schema: 1,
            package: "isolated".into(),
            manifest: ContractManifestV1 {
                schema: 1,
                member: "isolated".into(),
                domain_id: 8,
                member_index: index,
                ..ContractManifestV1::default()
            },
        };
        let input = ModuleBuildInput {
            unit_index: 0,
            module_name: "isolated".into(),
            immediate_dependencies: vec![],
            local_types: vec![],
            abi_encoding: AbiEncoding::JsonUtf8,
            abi_bytes: abi_with_manifest(&envelope),
            layout_encoding: LayoutEncoding::MsgpackZlib,
            layout_bytes: crate::artifacts::encode_layout_msgpack_zlib(&serde_yaml::from_str(
                "{}",
            )?)?,
            elf_bytes: minimal_self_contained_elf(),
        };
        let blob = assemble_module_blob(input, "isolated".into())?;
        let view = crate::format::BundleView {
            header: crate::format::FileHeaderV1 {
                magic: crate::format::BPA_MAGIC,
                version: 1,
                header_size: 40,
                dependency_count: 0,
                type_count: 0,
                module_count: 1,
                dependency_offset: 0,
                type_offset: 0,
                directory_offset: 0,
                module_data_offset: 0,
            },
            dependencies: vec![],
            local_types: vec![],
            modules: vec![blob.entry],
        };
        let result = verify_bundle(&view, &blob.blob_bytes);
        if index == 0 {
            result?;
        } else {
            assert!(
                format!("{:#}", result.expect_err("an existing container must also reject the wrong index"))
                    .contains("expected dense index 0")
            );
        }
    }
    Ok(())
}

#[test]
fn rejects_sparse_or_duplicate_member_indices_before_link_generation() {
    let mut sparse = BTreeMap::new();
    sparse.insert("member_a".to_owned(), group_interface(1, 7, &[], &[]));
    sparse.insert("member_b".to_owned(), group_interface(2, 7, &[], &[]));
    let error = derive_link_bindings(&sparse).expect_err("member indices must be dense");
    assert!(format!("{error:#}").contains("expected dense index 0"));

    let mut duplicate = BTreeMap::new();
    duplicate.insert("member_a".to_owned(), group_interface(0, 7, &[], &[]));
    duplicate.insert("member_b".to_owned(), group_interface(0, 7, &[], &[]));
    let error = derive_link_bindings(&duplicate).expect_err("duplicate member indices are invalid");
    assert!(format!("{error:#}").contains("expected dense index 1"));
}

#[test]
fn rejects_link_binding_abi_mismatch() {
    let mut interfaces = BTreeMap::new();
    interfaces.insert(
        "caller".to_owned(),
        group_interface(0, 70, &[], &[(0, "callee", 0, &["u64"], &["u32"])]),
    );
    interfaces.insert(
        "callee".to_owned(),
        group_interface(1, 70, &[(0, "add_one", &["u32"], &["u32"])], &[]),
    );

    let error = derive_link_bindings(&interfaces).expect_err("group ABI must match");
    assert!(format!("{error:#}").contains("ABI does not match"));
}

#[test]
fn rejects_missing_member_and_export_in_link_bindings() {
    let mut missing_member = BTreeMap::new();
    missing_member.insert(
        "caller".to_owned(),
        group_interface(0, 70, &[], &[(0, "missing", 0, &["u32"], &["u32"])]),
    );
    let error = derive_link_bindings(&missing_member).expect_err("missing callee must fail");
    assert!(format!("{error:#}").contains("names missing member 'missing'"));

    let mut missing_export = BTreeMap::new();
    missing_export.insert(
        "caller".to_owned(),
        group_interface(0, 70, &[], &[(0, "callee", 7, &["u32"], &["u32"])]),
    );
    missing_export.insert(
        "callee".to_owned(),
        group_interface(1, 70, &[(0, "add_one", &["u32"], &["u32"])], &[]),
    );
    let error = derive_link_bindings(&missing_export).expect_err("missing export must fail");
    assert!(format!("{error:#}").contains("missing GroupExportID 7"));
}

#[test]
fn rejects_cross_domain_group_import() {
    let mut interfaces = BTreeMap::new();
    interfaces.insert(
        "caller".to_owned(),
        group_interface(0, 70, &[], &[(0, "callee", 0, &["u32"], &["u32"])]),
    );
    interfaces.insert(
        "callee".to_owned(),
        group_interface(1, 71, &[(0, "add_one", &["u32"], &["u32"])], &[]),
    );
    let error = derive_link_bindings(&interfaces).expect_err("cross-domain call must fail");
    assert!(format!("{error:#}").contains("crosses protection domains"));
}

#[test]
fn rejects_noncanonical_group_import_and_export_order() {
    let mut imports = BTreeMap::new();
    imports.insert(
        "caller".to_owned(),
        group_interface(
            0,
            70,
            &[],
            &[
                (1, "callee", 0, &["u32"], &["u32"]),
                (0, "callee", 0, &["u32"], &["u32"]),
            ],
        ),
    );
    imports.insert(
        "callee".to_owned(),
        group_interface(1, 70, &[(0, "add_one", &["u32"], &["u32"])], &[]),
    );
    let error = derive_link_bindings(&imports).expect_err("import order must be canonical");
    assert!(format!("{error:#}").contains("ImportIDs must be dense and ordered"));

    let mut exports = BTreeMap::new();
    exports.insert(
        "callee".to_owned(),
        group_interface(
            0,
            70,
            &[
                (1, "first", &["u32"], &["u32"]),
                (0, "second", &["u32"], &["u32"]),
            ],
            &[],
        ),
    );
    let error = derive_link_bindings(&exports).expect_err("export order must be canonical");
    assert!(format!("{error:#}").contains("GroupExportIDs must be dense and ordered"));
}

fn abi_with_manifest(envelope: &ContractManifestEnvelopeV1) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!([{
        "self_module_handle_idx": 0,
        "module_handles": [{ "name": 0 }],
        "identifiers": [&envelope.package],
        "metadata": [{
            "key": txplane_artifact::CONTRACT_MANIFEST_METADATA_KEY,
            "value": serde_json::to_vec(envelope).unwrap()
        }]
    }]))
    .unwrap()
}

#[test]
fn stable_target_pack_allows_nine_published_members_without_claiming_transaction_capacity(
) -> Result<()> {
    let root = unique_temp_dir("nine_stable_members");
    let mut modules = Vec::new();
    for index in 0..9 {
        let name = format!("member_{index}");
        let module = root.join(&name);
        let envelope = ContractManifestEnvelopeV1 {
            schema: 1,
            package: name.clone(),
            manifest: ContractManifestV1 {
                schema: 1,
                member: name.clone(),
                domain_id: index + 1,
                member_index: 0,
                entries: vec![EntryV1 {
                    name: "run".into(),
                    rva_symbol: "__txplane_domain_entry".into(),
                    parameters: vec!["u32".into()],
                    returns: vec!["u32".into()],
                    entry_id: 0,
                    object_slots: Vec::new(),
                    visibility: EntryVisibilityV1::Public,
                    caller_contracts: Vec::new(),
                    security_bindings: Vec::new(),
                }],
                ..ContractManifestV1::default()
            },
        };
        write_module_fixture(
            &module,
            &name,
            &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n"),
            &abi_with_manifest(&envelope),
            "{}",
            &external_entry_elf(),
        )?;
        rust_bpa_pack::preflight::check_module(&module)?;
        modules.push(module);
    }
    let output = root.join("nine.bpa");
    pack(modules, output.clone(), 0, false, 0)?;
    let reports = rust_bpa_pack::preflight::check_bundle(&output)?;
    assert_eq!(reports.len(), 9);
    for report in reports {
        assert_eq!(report.transaction_capacity, "REQUIRES_RESOLVED_TRANSACTION");
        assert_eq!(report.execution, "NOT_RUN");
    }
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn format_only_pack_preserves_incompatible_negative_fixture() -> Result<()> {
    let root = unique_temp_dir("format_only_target_negative");
    let module = root.join("negative");
    let envelope = ContractManifestEnvelopeV1 {
        schema: 1,
        package: "negative".into(),
        manifest: ContractManifestV1 {
            schema: 1,
            member: "negative".into(),
            domain_id: 1,
            member_index: 0,
            entries: vec![EntryV1 {
                name: "wide".into(),
                entry_id: 0,
                rva_symbol: "__txplane_domain_entry".into(),
                parameters: vec!["u64".into()],
                returns: vec![],
                object_slots: vec![],
                visibility: EntryVisibilityV1::Public,
                caller_contracts: vec![],
                security_bindings: vec![],
            }],
            ..ContractManifestV1::default()
        },
    };
    write_module_fixture(
        &module,
        "negative",
        "[package]\nname = \"negative\"\nversion = \"0.1.0\"\n",
        &abi_with_manifest(&envelope),
        "{}",
        &external_entry_elf(),
    )?;
    let output = root.join("negative.bpa");
    pack(vec![module], output.clone(), 0, false, 0)?;
    let bytes = fs::read(&output)?;
    assert_eq!(
        rust_bpa_pack::reader::read_verified(&bytes)?.members.len(),
        1
    );
    let error = rust_bpa_pack::preflight::check_bundle(&output).unwrap_err();
    assert!(error.to_string().contains("negative::wide"));
    assert!(error.to_string().contains("u64"));
    fs::remove_dir_all(root)?;
    Ok(())
}

fn t7_entry(visibility: EntryVisibilityV1) -> EntryV1 {
    EntryV1 {
        name: "probe".into(),
        entry_id: 0,
        rva_symbol: "entry_probe_probe".into(),
        parameters: vec!["u32".into()],
        returns: vec!["u32".into()],
        object_slots: Vec::new(),
        visibility,
        caller_contracts: Vec::new(),
        security_bindings: vec![EntrySecurityBindingV1 {
            config_refs: None,
            binding_id: 0,
            module_id: 16,
            hook_mask: 1,
            config: Vec::new(),
        }],
    }
}

#[test]
fn packer_validates_t7_entry_metadata_from_package_abi() {
    let mut manifest = ContractManifestV1 {
        schema: 1,
        member: "probe".into(),
        entries: vec![t7_entry(EntryVisibilityV1::Public)],
        ..ContractManifestV1::default()
    };
    let envelope = ContractManifestEnvelopeV1 {
        schema: 1,
        package: "probe".into(),
        manifest: manifest.clone(),
    };
    validate_entry_security_metadata(&abi_with_manifest(&envelope), "probe")
        .expect("valid T7 entry metadata");

    manifest.entries[0].visibility = EntryVisibilityV1::CallerSet;
    let envelope = ContractManifestEnvelopeV1 {
        schema: 1,
        package: "probe".into(),
        manifest,
    };
    let error = validate_entry_security_metadata(&abi_with_manifest(&envelope), "probe")
        .expect_err("caller_set without callers must be rejected");
    assert!(format!("{error:#}").contains("caller_set has no callers"));
}

#[cfg(feature = "t9-validation")]
#[test]
fn packer_accepts_binding_ids_dense_from_zero() {
    let mut first = t7_entry(EntryVisibilityV1::Public);
    let mut second = first.security_bindings[0].clone();
    second.binding_id = 1;
    second.module_id = 17;
    first.security_bindings.push(second);
    let envelope = ContractManifestEnvelopeV1 {
        schema: 1,
        package: "probe".into(),
        manifest: ContractManifestV1 {
            schema: 1,
            member: "probe".into(),
            entries: vec![first],
            ..ContractManifestV1::default()
        },
    };
    validate_entry_security_metadata(&abi_with_manifest(&envelope), "probe")
        .expect("binding IDs 0,1 are canonical");
}

#[cfg(feature = "t9-validation")]
#[test]
fn packer_rejects_zero_module_id() {
    let mut value = t7_entry(EntryVisibilityV1::Public);
    value.security_bindings[0].module_id = 0;
    let envelope = ContractManifestEnvelopeV1 {
        schema: 1,
        package: "probe".into(),
        manifest: ContractManifestV1 {
            schema: 1,
            member: "probe".into(),
            entries: vec![value],
            ..ContractManifestV1::default()
        },
    };
    let error = validate_entry_security_metadata(&abi_with_manifest(&envelope), "probe")
        .expect_err("module ID zero must not produce an executable binding");
    assert!(format!("{error:#}").contains("invalid security binding"));
}

#[cfg(feature = "t9-validation")]
#[test]
fn packer_rejects_duplicate_binding_id() {
    let mut value = t7_entry(EntryVisibilityV1::Public);
    value
        .security_bindings
        .push(value.security_bindings[0].clone());
    let envelope = ContractManifestEnvelopeV1 {
        schema: 1,
        package: "probe".into(),
        manifest: ContractManifestV1 {
            schema: 1,
            member: "probe".into(),
            entries: vec![value],
            ..ContractManifestV1::default()
        },
    };
    let error = validate_entry_security_metadata(&abi_with_manifest(&envelope), "probe")
        .expect_err("duplicate BindingID must be rejected");
    assert!(format!("{error:#}").contains("dense from zero"));
}

#[cfg(feature = "t9-validation")]
#[test]
fn packer_rejects_binding_id_gap() {
    let mut value = t7_entry(EntryVisibilityV1::Public);
    let mut second = value.security_bindings[0].clone();
    second.binding_id = 2;
    second.module_id = 17;
    value.security_bindings.push(second);
    let envelope = ContractManifestEnvelopeV1 {
        schema: 1,
        package: "probe".into(),
        manifest: ContractManifestV1 {
            schema: 1,
            member: "probe".into(),
            entries: vec![value],
            ..ContractManifestV1::default()
        },
    };
    let error = validate_entry_security_metadata(&abi_with_manifest(&envelope), "probe")
        .expect_err("a BindingID gap must be rejected");
    assert!(format!("{error:#}").contains("dense from zero"));
}

#[cfg(feature = "t9-validation")]
#[test]
fn packer_rejects_invalid_binding_id_sentinel() {
    let mut value = t7_entry(EntryVisibilityV1::Public);
    value.security_bindings[0].binding_id = u32::MAX;
    let envelope = ContractManifestEnvelopeV1 {
        schema: 1,
        package: "probe".into(),
        manifest: ContractManifestV1 {
            schema: 1,
            member: "probe".into(),
            entries: vec![value],
            ..ContractManifestV1::default()
        },
    };
    let error = validate_entry_security_metadata(&abi_with_manifest(&envelope), "probe")
        .expect_err("the invalid BindingID sentinel must be rejected");
    assert!(format!("{error:#}").contains("dense from zero"));
}

#[cfg(feature = "t9-validation")]
#[test]
fn config_references_require_versioned_canonical_placeholders() {
    use txplane_artifact::config_refs::{IdentityKind, ReferenceV1, ReferencesV1};
    let mut entry = t7_entry(EntryVisibilityV1::Public);
    entry.security_bindings[0].config = vec![0; 8];
    entry.security_bindings[0].config_refs = Some(ReferencesV1 {
        version: 1,
        rows: vec![ReferenceV1 {
            offset: 4,
            kind: IdentityKind::ContractHandle,
            target: "self::probe".to_string(),
        }],
    });
    let envelope = ContractManifestEnvelopeV1 {
        schema: 1,
        package: "probe".into(),
        manifest: ContractManifestV1 {
            schema: 1,
            member: "probe".into(),
            entries: vec![entry],
            ..Default::default()
        },
    };
    validate_entry_security_metadata(&abi_with_manifest(&envelope), "probe").unwrap();
    for variant in 0..4 {
        let mut bad = envelope.clone();
        let binding = &mut bad.manifest.entries[0].security_bindings[0];
        match variant {
            0 => binding.config[4] = 1,
            1 => binding.config_refs.as_mut().unwrap().version = 2,
            2 => binding.config_refs.as_mut().unwrap().rows[0].target = "probe".into(),
            _ => binding.config_refs.as_mut().unwrap().rows[0].offset = 8,
        }
        assert!(validate_entry_security_metadata(&abi_with_manifest(&bad), "probe").is_err());
    }
}

#[test]
fn rejects_group_manifest_for_a_different_package() {
    let envelope = ContractManifestEnvelopeV1 {
        schema: 1,
        package: "callee".into(),
        manifest: ContractManifestV1 {
            schema: 1,
            member: "callee".into(),
            member_index: 0,
            domain_id: 70,
            ..ContractManifestV1::default()
        },
    };
    let error = read_group_interface(&abi_with_manifest(&envelope), "caller")
        .expect_err("manifest must belong to the module being packed");
    assert!(format!("{error:#}").contains("does not match module 'caller'"));
}

#[test]
fn compiled_depend_compile_id_is_a_digest() {
    assert_eq!(DEPEND_COMPILE_ID.len(), 64);
    assert!(DEPEND_COMPILE_ID.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
}
