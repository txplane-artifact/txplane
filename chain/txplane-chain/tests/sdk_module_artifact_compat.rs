//! Cross-component admission guard for SDK-produced Suite 4 TXAR objects.

use txplane_abi::suite::stable_v1::artifact as wire;
use txplane_chain::{
    abi::{Artifact, ArtifactFormat, ArtifactKind},
    chain::ledger::MemoryLedger,
};
use txplane_kernel_module::{
    FunctionKCallAbiV1, FunctionModuleArtifactManifestV1, HCallRequirementV1, KernelModuleKindV1,
    ModuleAbiRequirementV1, ModuleExportArtifactV1, SecurityModuleArtifactManifestV1,
    encode_function_artifact, encode_security_artifact,
};

fn rv32_et_dyn(entry_offset: u32) -> Vec<u8> {
    // The valid control needs complete segments and provable code in addition to ELF magic.
    let code_len = entry_offset + 4;
    let mut bytes = vec![0u8; 128 + code_len as usize];
    bytes[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&243u16.to_le_bytes());
    for (offset, value) in [
        (20, 1),
        (24, entry_offset),
        (28, 52),
        (52, 1),
        (56, 128),
        (68, code_len),
        (72, code_len),
        (76, 5),
        (80, 4),
    ] {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes[40..42].copy_from_slice(&52u16.to_le_bytes());
    bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
    bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
    let entry = 128 + entry_offset as usize;
    bytes[entry..entry + 4].copy_from_slice(&0x00008067u32.to_le_bytes()); // ret
    bytes
}

fn abi_requirement(hook_abi: u32) -> ModuleAbiRequirementV1 {
    let version = |minor: u16| (1u32 << 16) | u32::from(minor);
    ModuleAbiRequirementV1 {
        txplane_abi: version(txplane_abi::suite::stable_v1::SUITE_ID as u16),
        kcall_abi: version(txplane_abi::suite::stable_v1::KCALL_VERSION),
        hcall_abi: version(txplane_abi::suite::stable_v1::HCALL_VERSION),
        hook_abi,
        kernel_module_abi: version(txplane_abi::suite::stable_v1::KERNEL_MODULE_VERSION),
    }
}

fn reject_incomplete_elf_header(bytes: &[u8], kind: ArtifactKind) {
    let header = wire::ArtifactObjectHeaderV1::from_le_bytes(bytes).unwrap();
    let mut invalid = bytes.to_vec();
    let offset = header.payload_offset as usize + 40;
    invalid[offset..offset + 2].copy_from_slice(&0u16.to_le_bytes());
    // The wire encoding remains valid. The chain must reject an ELF without the required static proof.
    wire::validate_module_artifact(&invalid).expect("wire-valid malformed ELF fixture");
    let mut ledger = MemoryLedger::new();
    let error = ledger
        .register_artifact(Artifact::new(
            799,
            kind,
            ArtifactFormat::TxPlaneArtifactV1,
            invalid,
        ))
        .expect_err("incomplete ELF must not bypass static admission");
    assert!(
        error
            .to_string()
            .contains("expected complete ELF32 V1 header"),
        "{error}"
    );
    assert!(ledger.artifact(799).is_err());
}

#[test]
fn sdk_security_txar_passes_common_and_chain_admission() {
    let elf = rv32_et_dyn(0x100);
    let bytes = encode_security_artifact(
        &SecurityModuleArtifactManifestV1 {
            metadata_version: 2,
            module_id: 16,
            module_kind: KernelModuleKindV1::Security,
            primary_export_id: 0,
            abi_requirement: abi_requirement(
                (1 << 16) | u32::from(txplane_abi::suite::stable_v1::HOOK_VERSION),
            ),
            security_hook_mask: 1,
            stack_budget: 1024,
            trace_requirement: wire::TRACE_REQUIREMENT_EFFECT_V1,
            flags: 0,
            exports: vec![ModuleExportArtifactV1 {
                export_id: 0,
                entry_offset: 0x100,
                abi_ref: 0,
                flags: 0,
            }],
            required_hcalls: Vec::new(),
            config_table: Vec::new(),
            config_bytes: Vec::new(),
        },
        &elf,
    )
    .expect("SDK security encoder");

    let metadata = wire::validate_module_artifact(&bytes).expect("common validator");
    assert_eq!(metadata.module_kind, wire::MODULE_KIND_SECURITY_V1);
    reject_incomplete_elf_header(&bytes, ArtifactKind::SecurityModule);
    MemoryLedger::new()
        .register_artifact(Artifact::new(
            700,
            ArtifactKind::SecurityModule,
            ArtifactFormat::TxPlaneArtifactV1,
            bytes,
        ))
        .expect("chain security admission");
}

#[test]
fn sdk_function_txar_passes_common_and_chain_admission() {
    let elf = rv32_et_dyn(0x100);
    let bytes = encode_function_artifact(
        &FunctionModuleArtifactManifestV1 {
            required_services: Vec::new(),
            metadata_version: 2,
            module_id: 32,
            module_kind: KernelModuleKindV1::Function,
            primary_export_id: 0,
            abi_requirement: abi_requirement(0),
            stack_budget: 1024,
            trace_requirement: wire::TRACE_REQUIREMENT_EFFECT_V1,
            flags: 0,
            exports: vec![ModuleExportArtifactV1 {
                export_id: 0,
                entry_offset: 0x100,
                abi_ref: 1,
                flags: 0,
            }],
            function_kcall_abis: vec![FunctionKCallAbiV1 {
                request_layout_ref: 1,
                result_layout_ref: 2,
                max_request_bytes: 96,
                max_result_bytes: 1,
                error_list_first: 0,
                error_list_count: 2,
            }],
            required_hcalls: vec![HCallRequirementV1 {
                hcall_id: 0x8300_0001,
                hcall_abi: 1,
            }],
            error_codes: vec![0x8301, 0x8302],
            config_table: Vec::new(),
            config_bytes: Vec::new(),
        },
        &elf,
    )
    .expect("SDK function encoder");

    let metadata = wire::validate_module_artifact(&bytes).expect("common validator");
    assert_eq!(metadata.module_kind, wire::MODULE_KIND_FUNCTION_V1);
    reject_incomplete_elf_header(&bytes, ArtifactKind::Service);
    MemoryLedger::new()
        .register_artifact(Artifact::new(
            701,
            ArtifactKind::Service,
            ArtifactFormat::TxPlaneArtifactV1,
            bytes,
        ))
        .expect("chain function admission");
}
