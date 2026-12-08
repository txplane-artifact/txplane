//! ELF/TXAR adapter exposing the shared stable_abi conditional contract to chain admission and other consumers.
//!
//! POLICY entry premises come from `kernel/src/policy/module.rs`:
//! `invoke_grant_policy` writes the complete context/decision records, and
//! enters on the separate module stack. These are not ELF-provided claims.
//! FUNCTION variable capacities are established by path facts, not manifest
//! maxima. SECURITY now supports a conditional selected-image helper proof,
//! caller memory invalidation and actual guest peak composition. Production
//! entry/table provenance and actual Kernel/dispatcher installation binding
//! remain caller obligations; a standalone result is not an admission token.

use crate::{artifact::SecurityArtifactError, validate_suite4_module_elf};
use txplane_abi::support::{
    rv32_module::{
        analyze_stable_module, ConditionalHelperProof, ConditionalHelperSet, ModuleAnalysis,
        ModuleInput, ReadOnlyRegion, StableHelperBinding as HelperBinding, StableModuleRole,
    },
    rv32_verify::{ExecutableRegion, MAX_EXECUTABLE_REGIONS},
};

/// Analyze the canonical POLICY entry under its fixed ABI. Unknown callees,
/// unknown memory aliases and HCALLs still fail closed. A successful result is
/// conditional on the documented host premises, not an elision capability.
pub fn analyze_policy_module_elf(
    elf: &[u8],
    declared_stack: u32,
) -> Result<ModuleAnalysis, SecurityArtifactError> {
    analyze_fixed_entry(elf, declared_stack, StableModuleRole::Policy, None, &[])
}

/// When registering raw TXAR, derive the canonical role, budget and complete export list again. Successful SDK
/// encoding alone is insufficient.
pub fn analyze_policy_artifact(artifact: &[u8]) -> Result<ModuleAnalysis, SecurityArtifactError> {
    let (budget, entries, elf) = crate::artifact::decode_policy_analysis_input(artifact)?;
    analyze_fixed_entry(elf, budget, StableModuleRole::Policy, None, &entries)
}

/// Fixed common prefix of the typed SECURITY ABI. Event-specific fields remain
/// unknown; helper table contents cannot become targets merely by being read.
/// Actual helper execution still requires a selected-kernel closure proof.
pub fn analyze_security_module_elf(
    elf: &[u8],
    declared_stack: u32,
) -> Result<ModuleAnalysis, SecurityArtifactError> {
    analyze_security_module_elf_with_helper(elf, declared_stack, None)
}

/// Conditional selected-image helper integration. Not a production admission
/// certificate: the runtime adapter must bind the same Kernel and dispatcher.
pub fn analyze_security_module_elf_with_helper(
    elf: &[u8],
    declared_stack: u32,
    helper: Option<&ConditionalHelperProof<'_>>,
) -> Result<ModuleAnalysis, SecurityArtifactError> {
    analyze_security_entries(elf, declared_stack, helper.map(HelperBinding::Single), &[])
}

/// Prove multiple helper conditions against the same selected Kernel. The result grants no production installation
/// rights.
pub fn analyze_security_module_elf_with_helpers(
    elf: &[u8],
    declared_stack: u32,
    helpers: &ConditionalHelperSet<'_>,
) -> Result<ModuleAnalysis, SecurityArtifactError> {
    analyze_security_entries(elf, declared_stack, Some(HelperBinding::Set(helpers)), &[])
}

/// Decode every SECURITY export from canonical TXAR. Dense IDs are a JSON manifest requirement. The result is
/// conditional on the entry ABI and selected helpers. Admission and installation must bind their provenance.
pub fn analyze_security_artifact_with_helper(
    artifact: &[u8],
    helper: Option<&ConditionalHelperProof<'_>>,
) -> Result<ModuleAnalysis, SecurityArtifactError> {
    analyze_security_artifact_bound(artifact, helper.map(HelperBinding::Single))
}

/// All SECURITY exports share one helper set from the same Kernel.
pub fn analyze_security_artifact_with_helpers(
    artifact: &[u8],
    helpers: &ConditionalHelperSet<'_>,
) -> Result<ModuleAnalysis, SecurityArtifactError> {
    analyze_security_artifact_bound(artifact, Some(HelperBinding::Set(helpers)))
}

/// Preflight the specified final Kernel ELF conditionally. The ledger must resolve the immutable reference to its
/// active version. CLI success alone establishes neither admission nor the actual Host binding.
pub fn analyze_security_artifact_for_kernel(
    artifact: &[u8],
    kernel: &[u8],
) -> Result<ModuleAnalysis, SecurityArtifactError> {
    analyze_security_artifact_for_kernel_impl(artifact, kernel, true)
}

/// Analyze the complete module with the actual Kernel helper closure, avoiding a redundant helper-free analysis.
/// Validate the Kernel layout, construct helper proofs, decode canonical TXAR and analyze every export. The
/// resulting proof remains conditional.
pub fn analyze_security_artifact_with_kernel_helpers(
    artifact: &[u8],
    kernel: &[u8],
) -> Result<ModuleAnalysis, SecurityArtifactError> {
    analyze_security_artifact_for_kernel_impl(artifact, kernel, false)
}

fn analyze_security_artifact_for_kernel_impl(
    artifact: &[u8],
    kernel: &[u8],
    try_without_helpers: bool,
) -> Result<ModuleAnalysis, SecurityArtifactError> {
    use riscv32_vm::core::{elf_loader::ElfParser, txplane_loader};
    use txplane_abi::suite::stable_v1::layout::{ADDRESS_SPACE_PROFILE_V1, KERNEL_IMAGE_LAYOUT_V1};
    if kernel.len() > txplane_abi::support::rv32_verify::MAX_EXECUTABLE_BYTES as usize {
        return Err(SecurityArtifactError::TooLarge);
    }
    let elf = ElfParser::parse_data(kernel)
        .map_err(|error| SecurityArtifactError::Protocol(format!("Kernel ELF: {error}")))?;
    txplane_loader::validate_kernel_artifact(
        &ADDRESS_SPACE_PROFILE_V1,
        &KERNEL_IMAGE_LAYOUT_V1,
        &elf,
    )
    .map_err(|error| SecurityArtifactError::Protocol(format!("Kernel layout: {error:?}")))?;
    if try_without_helpers {
        if let Ok(analysis) = analyze_security_artifact_with_helper(artifact, None) {
            return Ok(analysis);
        }
    }
    txplane_loader::with_kernel_helper_proofs(&elf, |proof| {
        analyze_security_artifact_with_helpers(artifact, proof).map_err(|error| error.to_string())
    })
    .map_err(SecurityArtifactError::Protocol)
}

fn analyze_security_artifact_bound(
    artifact: &[u8],
    helper: Option<HelperBinding<'_>>,
) -> Result<ModuleAnalysis, SecurityArtifactError> {
    let (budget, entries, elf) = crate::artifact::decode_security_analysis_input(artifact)?;
    analyze_security_entries(elf, budget, helper, &entries)
}

fn analyze_security_entries(
    elf: &[u8],
    declared_stack: u32,
    helper: Option<HelperBinding<'_>>,
    entries: &[u32],
) -> Result<ModuleAnalysis, SecurityArtifactError> {
    analyze_fixed_entry(
        elf,
        declared_stack,
        StableModuleRole::Security,
        helper,
        entries,
    )
}

fn analyze_fixed_entry(
    elf: &[u8],
    declared_stack: u32,
    role: StableModuleRole,
    helper: Option<HelperBinding<'_>>,
    exported_entries: &[u32],
) -> Result<ModuleAnalysis, SecurityArtifactError> {
    let entry = validate_suite4_module_elf(elf, exported_entries)?;
    let mut entries = vec![entry];
    entries.extend_from_slice(exported_entries);
    entries.sort_unstable();
    entries.dedup();
    // Header/file ranges have already been checked by the canonical parser.
    let word = |offset: usize| u32::from_le_bytes(elf[offset..offset + 4].try_into().unwrap());
    let phoff = word(28) as usize;
    let count = u16::from_le_bytes([elf[44], elf[45]]) as usize;
    if count > MAX_EXECUTABLE_REGIONS {
        return Err(SecurityArtifactError::InvalidPayload(
            "module segment analysis limit exceeded",
        ));
    }
    let mut executable = Vec::new();
    let mut readonly = Vec::new();
    for index in 0..count {
        let at = phoff + index * 32;
        if word(at) != 1 || word(at + 20) == 0 {
            continue;
        }
        let offset = word(at + 4) as usize;
        let size = word(at + 16) as usize;
        let bytes = &elf[offset..offset + size];
        let address = word(at + 8);
        if word(at + 24) & 1 != 0 {
            executable.push(ExecutableRegion {
                address,
                bytes,
                memory_size: word(at + 20),
            });
        } else {
            // Only file-backed immutable bytes are treated as known values;
            // omitted BSS remains unknown, never a supplied target whitelist.
            readonly.push(ReadOnlyRegion { address, bytes });
        }
    }
    let input = ModuleInput {
        executable: &executable,
        readonly: &readonly,
        entries: &entries,
        declared_stack,
    };
    analyze_stable_module(input, role, helper)
        .map_err(|error| SecurityArtifactError::Protocol(format!("module proof: {error:?}")))
}

/// FUNCTION ABI lengths are runtime arguments, not manifest maxima. The core
/// must derive a sufficient lower bound on each writing path before accepting
/// a result-buffer store. This API binds the canonical stable-v1 host surface.
pub fn analyze_function_module_elf(
    elf: &[u8],
    declared_stack: u32,
) -> Result<ModuleAnalysis, SecurityArtifactError> {
    analyze_function_entries(elf, declared_stack, &[])
}

/// Decode every FUNCTION export from canonical TXAR and analyze each entry. Canonical preflight enforces ELF link
/// rules. Chain admission and runtime construction bind the installed identity. Analysis alone cannot authorize
/// installation.
pub fn analyze_function_artifact(artifact: &[u8]) -> Result<ModuleAnalysis, SecurityArtifactError> {
    let (budget, entries, elf) = crate::artifact::decode_function_analysis_input(artifact)?;
    let metadata = txplane_abi::suite::stable_v1::artifact::validate_module_artifact(artifact)
        .map_err(|e| SecurityArtifactError::Protocol(format!("{e:?}")))?;
    let role = if metadata.service_requirement_table.count == 0 {
        StableModuleRole::Function
    } else {
        StableModuleRole::FunctionServices
    };
    let proof = analyze_fixed_entry(elf, budget, role, None, &entries)?;
    for id in &proof.required_services {
        if !(0..metadata.service_requirement_table.count).any(|i| {
            txplane_abi::suite::stable_v1::artifact::module_service_import_at(artifact, metadata, i)
                .is_some_and(|row| row.import_id == *id)
        }) {
            return Err(SecurityArtifactError::Protocol(
                "reachable service call lacks a frozen import".into(),
            ));
        }
    }
    Ok(proof)
}

fn analyze_function_entries(
    elf: &[u8],
    declared_stack: u32,
    entries: &[u32],
) -> Result<ModuleAnalysis, SecurityArtifactError> {
    analyze_fixed_entry(
        elf,
        declared_stack,
        StableModuleRole::Function,
        None,
        entries,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use txplane_artifact::{
        FunctionKCallAbiV1, FunctionModuleArtifactManifestV1, KernelModuleKindV1,
        ModuleAbiRequirementV1, ModuleExportArtifactV1, SecurityModuleArtifactManifestV1,
    };

    fn exports() -> Vec<ModuleExportArtifactV1> {
        (0..2)
            .map(|id| ModuleExportArtifactV1 {
                export_id: id,
                entry_offset: id * 4,
                abi_ref: 0,
                flags: 0,
            })
            .collect()
    }

    fn abi(hook_abi: u32) -> ModuleAbiRequirementV1 {
        ModuleAbiRequirementV1 {
            txplane_abi: 1,
            kcall_abi: 1,
            hcall_abi: 1,
            hook_abi,
            kernel_module_abi: 1,
        }
    }

    #[test]
    fn security_txar_checks_secondary_export_in_addition_to_main_entry() {
        let manifest = SecurityModuleArtifactManifestV1 {
            metadata_version: 2,
            module_id: 16,
            module_kind: KernelModuleKindV1::Security,
            primary_export_id: 0,
            abi_requirement: abi(1),
            security_hook_mask: 1,
            stack_budget: 16,
            trace_requirement: 1,
            flags: 0,
            exports: exports(),
            required_hcalls: vec![],
            config_table: vec![],
            config_bytes: vec![],
        };
        let good = elf(&[0x00008067, 0x0005a023, 0x00008067]);
        let artifact = crate::artifact::encode_security_artifact(&manifest, &good).unwrap();
        let proof = analyze_security_artifact_with_helper(&artifact, None).unwrap();
        assert!(proof.functions.iter().any(|function| function.entry == 4));
        // Both Kernel entry points must reject an invalid Kernel even for a helper-free module. The direct helper
        // path always validates layout regardless of caller claims.
        for kernel in [&[][..], good.as_slice()] {
            assert!(analyze_security_artifact_for_kernel(&artifact, kernel).is_err());
            assert!(analyze_security_artifact_with_kernel_helpers(&artifact, kernel).is_err());
        }
        // A safe main entry cannot establish safety of an unknown indirect target in the second export.
        let bad = elf(&[0x00008067, 0x00068067]);
        assert!(analyze_security_module_elf(&bad, 16).is_ok());
        let artifact = crate::artifact::encode_security_artifact(&manifest, &bad).unwrap();
        assert!(analyze_security_artifact_with_helper(&artifact, None).is_err());
        // Check all canonical TXAR exports for POLICY too, including entries other than the main ELF entry.
        use txplane_abi::suite::stable_v1::artifact as wire;
        for (image, accepted) in [(&good, true), (&bad, false)] {
            let mut policy = crate::artifact::encode_security_artifact(&manifest, image).unwrap();
            let header = wire::ArtifactObjectHeaderV1::from_le_bytes(&policy).unwrap();
            let mut metadata = wire::validate_module_artifact(&policy).unwrap();
            metadata.module_kind = wire::MODULE_KIND_POLICY_V1;
            metadata.policy_id = 16;
            metadata.security_hook_mask = 0;
            metadata.abi_requirement.hook_abi = 0;
            let start = header.metadata_offset as usize;
            policy[start..start + wire::ModuleArtifactMetadataV2::BYTE_LEN]
                .copy_from_slice(&metadata.to_le_bytes());
            wire::validate_module_artifact(&policy).unwrap();
            assert!(analyze_policy_module_elf(image, 16).is_ok());
            assert_eq!(analyze_policy_artifact(&policy).is_ok(), accepted);
        }
    }

    #[test]
    fn security_txar_secondary_export_consumes_a_same_image_helper_set() {
        use txplane_abi::{
            suite::stable_v1::{hook::*, layout::KERNEL_BASE},
            support::rv32_module::{prove_security_helpers, KernelHostProfile},
        };
        let entries = [
            KERNEL_BASE + SECURITY_HELPER_REF_LEN_OFFSET_V2,
            KERNEL_BASE + SECURITY_HELPER_REF_READ_OFFSET_V2,
        ];
        let ret = 0x00008067u32.to_le_bytes();
        let regions: Vec<_> = entries
            .iter()
            .map(|&address| ExecutableRegion {
                address,
                bytes: &ret,
                memory_size: 4,
            })
            .collect();
        let image = ModuleInput {
            executable: &regions,
            readonly: &[],
            entries: &entries,
            declared_stack: 1024,
        };
        let helpers =
            prove_security_helpers(image, &[], &entries, KernelHostProfile::StableV1Production)
                .unwrap();
        // The main entry only returns. Validate the second export, which calls both helpers.
        let mut words = vec![0x00008067, 0xfe010113, 0x00112e23];
        for (index, &entry) in entries.iter().enumerate() {
            words.push(if index == 0 { 0x00010613 } else { 0x00010693 });
            words.extend([
                (entry & 0xfffff000) | (5 << 7) | 0x37,
                ((entry & 0xfff) << 20) | (5 << 15) | (5 << 7) | 0x13,
                0x000280e7,
            ]);
        }
        words.extend([0x01c12083, 0x02010113, 0x00008067]);
        let payload = elf(&words);
        let manifest = SecurityModuleArtifactManifestV1 {
            metadata_version: 2,
            module_id: 16,
            module_kind: KernelModuleKindV1::Security,
            primary_export_id: 0,
            abi_requirement: abi(1),
            security_hook_mask: 1,
            stack_budget: 32,
            trace_requirement: 1,
            flags: 0,
            exports: exports(),
            required_hcalls: vec![],
            config_table: vec![],
            config_bytes: vec![],
        };
        let artifact = crate::artifact::encode_security_artifact(&manifest, &payload).unwrap();
        let proof = analyze_security_artifact_with_helpers(&artifact, &helpers).unwrap();
        assert_eq!(
            proof
                .functions
                .iter()
                .find(|f| f.entry == 4)
                .unwrap()
                .peak_stack,
            32
        );
        for entry in entries {
            assert!(proof.calls.iter().any(|call| call.target == entry));
        }
        assert!(analyze_security_artifact_with_helper(&artifact, None).is_err());
        let partial = prove_security_helpers(
            image,
            &[],
            &entries[..1],
            KernelHostProfile::StableV1Production,
        )
        .unwrap();
        assert!(analyze_security_artifact_with_helpers(&artifact, &partial).is_err());
    }

    #[test]
    fn function_txar_checks_secondary_export_capacity_and_role() {
        let mut exports = exports();
        for export in &mut exports {
            export.abi_ref = 1;
        }
        let manifest = FunctionModuleArtifactManifestV1 {
            required_services: Vec::new(),
            metadata_version: 2,
            module_id: 32,
            module_kind: KernelModuleKindV1::Function,
            primary_export_id: 0,
            abi_requirement: abi(0),
            stack_budget: 16,
            trace_requirement: 1,
            flags: 0,
            exports,
            function_kcall_abis: vec![FunctionKCallAbiV1 {
                request_layout_ref: 1,
                result_layout_ref: 2,
                max_request_bytes: 64,
                max_result_bytes: 1,
                error_list_first: 0,
                error_list_count: 0,
            }],
            required_hcalls: vec![],
            error_codes: vec![],
            config_table: vec![],
            config_bytes: vec![],
        };
        let good = elf(&[0x00008067, 0x00008067]);
        let artifact = crate::artifact::encode_function_artifact(&manifest, &good).unwrap();
        let proof = analyze_function_artifact(&artifact).unwrap();
        assert!(proof.functions.iter().any(|function| function.entry == 4));
        assert!(analyze_security_artifact_with_helper(&artifact, None).is_err());
        // The maximum manifest capacity does not guarantee the writable length of an individual call.
        let bad = elf(&[0x00008067, 0x00060023, 0x00008067]);
        assert!(analyze_function_module_elf(&bad, 16).is_ok());
        let artifact = crate::artifact::encode_function_artifact(&manifest, &bad).unwrap();
        assert!(analyze_function_artifact(&artifact).is_err());
    }

    fn elf(words: &[u32]) -> Vec<u8> {
        let size = words.len() * 4;
        let mut bytes = vec![0; 128 + size];
        bytes[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&243u16.to_le_bytes());
        for (at, word) in [
            (20, 1),
            (28, 52),
            (52, 1),
            (56, 128),
            (68, size as u32),
            (72, size as u32),
            (76, 5),
        ] {
            bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[40..46].copy_from_slice(&[52, 0, 32, 0, 1, 0]);
        for (index, word) in words.iter().enumerate() {
            bytes[128 + index * 4..132 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn policy_encoding_and_raw_txar_analysis_reject_unknown_calls() {
        let manifest = txplane_artifact::PolicyModuleArtifactManifestV1 {
            module_id: 7,
            policy_id: 16,
            primary_export_id: 0,
            abi_requirement: abi(0),
            stack_budget: 16,
            trace_requirement: 1,
            required_hcalls: vec![],
            error_codes: vec![],
        };
        let valid_elf = elf(&[0x00008067, 0x00008067]);
        let mut bytes = crate::artifact::encode_policy_artifact(&manifest, &valid_elf).unwrap();
        analyze_policy_artifact(&bytes).unwrap();
        let bad_elf = elf(&[0x000680e7, 0x00008067]);
        assert!(crate::artifact::encode_policy_artifact(&manifest, &bad_elf)
            .unwrap_err()
            .contains("static proof"));
        // Replace the ELF with one of equal length without using the SDK encoder. A valid protocol container does
        // not establish machine-code safety.
        let header =
            txplane_abi::suite::stable_v1::artifact::ArtifactObjectHeaderV1::from_le_bytes(&bytes)
                .unwrap();
        let start = header.payload_offset as usize;
        bytes[start..start + bad_elf.len()].copy_from_slice(&bad_elf);
        txplane_abi::suite::stable_v1::artifact::validate_module_artifact(&bytes).unwrap();
        assert!(analyze_policy_artifact(&bytes)
            .unwrap_err()
            .to_string()
            .contains("module proof"));
    }

    #[test]
    fn policy_and_security_adapters_preserve_distinct_output_bounds() {
        // sw zero,8(a1); ret: legal POLICY output, outside SECURITY output.
        let image = elf(&[0x0005a423, 0x00008067]);
        assert!(analyze_policy_module_elf(&image, 16).is_ok());
        assert!(analyze_security_module_elf(&image, 16).is_err());
        let image = elf(&[0x0005a023, 0x00008067]);
        assert!(analyze_security_module_elf(&image, 16).is_ok());
        // sw zero,0(a0): never make the immutable input writable.
        let image = elf(&[0x00052023, 0x00008067]);
        assert!(analyze_policy_module_elf(&image, 16).is_err());
        assert!(analyze_security_module_elf(&image, 16).is_err());
        // lw t0,0(a2); jalr zero,t0: a table location is not target proof.
        let image = elf(&[0x00062283, 0x00028067]);
        assert!(analyze_security_module_elf(&image, 16).is_err());
    }

    #[test]
    fn function_capacity_is_a_path_fact_not_a_declared_maximum() {
        // Real merkle_verify's snez/snez/and/beqz guard shape. Only the
        // fallthrough proves one writable byte; entry capacity may be zero.
        let image = elf(&[
            0x00d036b3, 0x00c037b3, 0x00d7f6b3, 0x00068663, 0x00060023, 0x00008067, 0x00008067,
        ]);
        assert!(analyze_function_module_elf(&image, 16).is_ok());
        assert!(analyze_function_module_elf(&elf(&[0x00060023, 0x00008067]), 16).is_err());
        // The same guard cannot justify writing four bytes or offset +1.
        for store in [0x00062023, 0x000600a3] {
            let image = elf(&[
                0x00d036b3, 0x00c037b3, 0x00d7f6b3, 0x00068663, store, 0x00008067, 0x00008067,
            ]);
            assert!(analyze_function_module_elf(&image, 16).is_err());
        }
        // Unassigned HCALLs terminate under the frozen profile; assigned SHA
        // with an unknown write buffer must still be analyzed and rejected.
        assert!(analyze_function_module_elf(&elf(&[0x850008b7, 0xffe88893, 0x73, 0]), 16).is_ok());
        assert!(analyze_function_module_elf(&elf(&[0x830008b7, 0x00188893, 0x73, 0]), 16).is_err());
    }
}
