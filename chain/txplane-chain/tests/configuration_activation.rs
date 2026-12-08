//! Suite 4 chain acceptance covers persistent artifact references, configuration timelines, block-start snapshots
//! and execution package handoff.

#[path = "support/configuration_identity.rs"]
mod configuration_identity;

use chain_vm_mock::{FakeVmFactory, Recorder, Recording};
use txplane_abi::suite::stable_v1::{
    artifact::{
        ARTIFACT_FORMAT_VERSION_V1, ARTIFACT_INVALID_ID_V1, ARTIFACT_KIND_KERNEL_RELEASE_V1,
        ARTIFACT_KIND_MODULE_V1, ARTIFACT_OBJECT_HEADER_V1_SIZE, ARTIFACT_OBJECT_MAGIC,
        ArtifactObjectHeaderV1, ArtifactRefV1, ArtifactSpanRefV1, ArtifactTableRefV1,
        KernelReleaseCompatibilityV1, KernelReleaseMetadataV1, KernelReleaseRefV1,
        ModuleAbiRequirementV1, ModuleArtifactMetadataV2, ModuleExportEntryV1, ModuleRefV1,
    },
    kernel_config::{ActivatedErrorCodeV1, FunctionKCallBindingV1, TRACE_LEVEL_LINEAGE_V1},
    kernel_module::{FunctionKCallAbiV1, KERNEL_MODULE_KIND_FUNCTION, TRACE_REQUIREMENT_EFFECT},
    layout::KernelImageLayoutV1,
};
use txplane_chain::{
    RunnerConfig, TransactionRunner,
    abi::{
        Artifact, ArtifactFormat, ArtifactKind, ContractManifest, ExecutionProfile, LedgerObject,
        ObjectTransferPolicy, ObjectType, OwnerIdentity, ReceiptStatus, decode_execution_package,
        encode_execution_package,
    },
    chain::ledger::{GovernanceCapability, FunctionModuleRegistration, KernelConfigGenesis},
    sdk::TransactionBuilder,
};

const CONTRACT_ID: u64 = 10;
const BASE_KERNEL_ID: u64 = 20;
const NEXT_KERNEL_ID: u64 = 21;
const FUNCTION_ID: u64 = 22;
const COST_ID: u64 = 30;
const LIMITS_ID: u64 = 31;
const TYPES_ID: u64 = 32;
const CONFIG_ID: u64 = 40;
const CONFIG_TYPE: u32 = 7;
const GOVERNANCE: GovernanceCapability = GovernanceCapability { id: 77 };

fn kernel_artifact(id: u64, abi_minor: u16) -> Artifact {
    let version = 0x0001_0000 | u32::from(abi_minor);
    let payload = configuration_identity::kernel_elf();
    let payload_length = payload.len() as u32;
    let total_size = (96 + payload_length + 3) & !3;
    let header = ArtifactObjectHeaderV1 {
        magic: ARTIFACT_OBJECT_MAGIC,
        format_version: ARTIFACT_FORMAT_VERSION_V1,
        artifact_kind: ARTIFACT_KIND_KERNEL_RELEASE_V1,
        header_size: ARTIFACT_OBJECT_HEADER_V1_SIZE as u32,
        total_size,
        metadata_offset: 40,
        metadata_length: KernelReleaseMetadataV1::BYTE_LEN as u32,
        payload_offset: 96,
        payload_length,
        flags: 0,
    };
    let metadata = KernelReleaseMetadataV1 {
        metadata_version: KernelReleaseMetadataV1::VERSION,
        compatibility: KernelReleaseCompatibilityV1 {
            txplane_abi: version,
            kcall_abi: version,
            hcall_abi: version,
            hook_abi: version,
            kernel_module_abi: version,
        },
        image_layout: KernelImageLayoutV1 {
            version: KernelImageLayoutV1::VERSION,
            kernel_span: 0x5000,
            entry_offset: 0x2000,
            stack_base_offset: 0x1000,
            stack_size: 0x1000,
            control_page_offset: 0x3000,
            control_page_size: 0x1000,
            reserved: 0,
        },
    };
    let mut bytes = vec![0; total_size as usize];
    bytes[..40].copy_from_slice(&header.to_le_bytes());
    bytes[40..96].copy_from_slice(&metadata.to_le_bytes());
    bytes[96..96 + payload.len()].copy_from_slice(&payload);
    Artifact::new(
        id,
        ArtifactKind::KernelImage,
        ArtifactFormat::TxPlaneArtifactV1,
        bytes,
    )
}

fn function_artifact(id: u64, abi_minor: u16, declared_error: Option<u32>) -> Artifact {
    function_artifact_errors(
        id,
        abi_minor,
        &declared_error.into_iter().collect::<Vec<_>>(),
    )
}

fn function_artifact_errors(id: u64, abi_minor: u16, errors: &[u32]) -> Artifact {
    // Minimal valid ET_DYN with a return instruction in its sole read/execute PT_LOAD. ELF magic alone is
    // insufficient.
    let mut payload = vec![0; 132];
    payload[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    payload[16..18].copy_from_slice(&3u16.to_le_bytes());
    payload[18..20].copy_from_slice(&243u16.to_le_bytes());
    payload[40..46].copy_from_slice(&[52, 0, 32, 0, 1, 0]);
    for (offset, value) in [
        (20, 1u32),
        (28, 52),
        (52, 1),
        (56, 128),
        (68, 4),
        (72, 4),
        (76, 5),
        (128, 0x00008067),
    ] {
        payload[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    const EXPORT_OFFSET: u32 = MODULE_EXPORT_BEGIN as u32;
    const ABI_OFFSET: u32 = MODULE_ABI_BEGIN as u32;
    const ERROR_OFFSET: u32 = MODULE_ERROR_BEGIN as u32;
    let payload_offset = ERROR_OFFSET + errors.len() as u32 * 4;
    let version = 0x0001_0000 | u32::from(abi_minor);
    let header = ArtifactObjectHeaderV1 {
        magic: ARTIFACT_OBJECT_MAGIC,
        format_version: ARTIFACT_FORMAT_VERSION_V1,
        artifact_kind: ARTIFACT_KIND_MODULE_V1,
        header_size: ARTIFACT_OBJECT_HEADER_V1_SIZE as u32,
        total_size: payload_offset + payload.len() as u32,
        metadata_offset: 40,
        metadata_length: payload_offset - 40,
        payload_offset,
        payload_length: payload.len() as u32,
        flags: 0,
    };
    let metadata = ModuleArtifactMetadataV2 {
        service_requirement_table:
            txplane_abi::suite::stable_v1::artifact::ArtifactTableRefV1::empty(),
        metadata_version: 2,
        module_id: 500,
        module_kind: KERNEL_MODULE_KIND_FUNCTION,
        primary_export_id: 1,
        abi_requirement: ModuleAbiRequirementV1 {
            txplane_abi: version,
            kcall_abi: version,
            hcall_abi: version,
            hook_abi: 0,
            kernel_module_abi: version,
        },
        policy_id: ARTIFACT_INVALID_ID_V1,
        security_hook_mask: 0,
        stack_budget: 256,
        trace_requirement: TRACE_REQUIREMENT_EFFECT,
        flags: 0,
        export_table: ArtifactTableRefV1 {
            offset: EXPORT_OFFSET,
            count: 1,
            entry_size: ModuleExportEntryV1::BYTE_LEN as u32,
        },
        function_kcall_abi_table: ArtifactTableRefV1 {
            offset: ABI_OFFSET,
            count: 1,
            entry_size: FunctionKCallAbiV1::BYTE_LEN as u32,
        },
        hcall_requirement_table: ArtifactTableRefV1::default(),
        error_code_table: if errors.is_empty() {
            ArtifactTableRefV1::default()
        } else {
            ArtifactTableRefV1 {
                offset: ERROR_OFFSET,
                count: errors.len() as u32,
                entry_size: 4,
            }
        },
        config_table: ArtifactTableRefV1::default(),
        config_bytes: ArtifactSpanRefV1::default(),
    };
    let export = ModuleExportEntryV1 {
        export_id: 1,
        entry_offset: 0,
        abi_ref: ABI_OFFSET,
        flags: 0,
    };
    let call_abi = FunctionKCallAbiV1 {
        error_list_count: errors.len() as u32,
        ..FunctionKCallAbiV1::default()
    };
    let mut bytes = vec![0; header.total_size as usize];
    bytes[..40].copy_from_slice(&header.to_le_bytes());
    bytes[40..MODULE_EXPORT_BEGIN].copy_from_slice(&metadata.to_le_bytes());
    bytes[MODULE_EXPORT_BEGIN..MODULE_ABI_BEGIN].copy_from_slice(&export.to_le_bytes());
    bytes[MODULE_ABI_BEGIN..MODULE_ERROR_BEGIN].copy_from_slice(&call_abi.to_le_bytes());
    for (index, error_code) in errors.iter().enumerate() {
        let offset = ERROR_OFFSET as usize + index * 4;
        bytes[offset..offset + 4].copy_from_slice(&error_code.to_le_bytes());
    }
    bytes[payload_offset as usize..].copy_from_slice(&payload);
    Artifact::new(
        id,
        ArtifactKind::Service,
        ArtifactFormat::TxPlaneArtifactV1,
        bytes,
    )
}

#[test]
fn suite4_security_updates_keep_empty_slices_canonical_after_bound_modules() {
    use txplane_abi::suite::stable_v1::{artifact, hook, kernel_config, kernel_module};
    use txplane_chain::chain::ledger::SecurityModuleRegistration;

    let (mut runner, _, _, next, function) = runner();
    runner
        .schedule_kernel_release(None, GOVERNANCE, 5, next)
        .unwrap();
    for id in 23..=25 {
        let mut module = function_artifact_errors(id, 4, if id == 23 { &[60001] } else { &[] });
        let mut metadata = artifact::validate_module_artifact(&module.content).unwrap();
        metadata.module_id = id as u32;
        metadata.module_kind = kernel_module::KERNEL_MODULE_KIND_SECURITY;
        metadata.security_hook_mask =
            hook::SECURITY_HOOK_CALL_ENTER | hook::SECURITY_HOOK_KCALL_REQUEST;
        metadata.abi_requirement.hook_abi = 0x10004;
        metadata.function_kcall_abi_table = ArtifactTableRefV1::default();
        module.content[40..MODULE_EXPORT_BEGIN].copy_from_slice(&metadata.to_le_bytes());
        module.content[MODULE_EXPORT_BEGIN..MODULE_ABI_BEGIN].copy_from_slice(
            &ModuleExportEntryV1 {
                export_id: 1,
                entry_offset: 0,
                abi_ref: 0,
                flags: 0,
            }
            .to_le_bytes(),
        );
        module.content[MODULE_ABI_BEGIN..MODULE_ERROR_BEGIN].fill(0);
        runner
            .register_artifact(Artifact::new(
                id,
                ArtifactKind::SecurityModule,
                module.format,
                module.content,
            ))
            .unwrap();
    }
    let kcall = kernel_config::KCallSecurityBindingV1 {
        kcall_id: txplane_abi::suite::stable_v1::kcall::KCALL_RETURN,
        security_module_index: 0,
        module_config_index: 0,
    };
    let update = |id| SecurityModuleRegistration {
        module_ref: ModuleRefV1::new(id, 1),
        contract_selectable: true,
        kcall_security_bindings: vec![],
        system_hook_bindings: vec![],
        error_codes: vec![],
    };
    let before = runner.encode_kernel_artifact_config().unwrap();
    for binding in [
        kernel_config::KCallSecurityBindingV1 {
            security_module_index: 1,
            ..kcall
        },
        kernel_config::KCallSecurityBindingV1 {
            module_config_index: 1,
            ..kcall
        },
        kernel_config::KCallSecurityBindingV1 {
            kcall_id: 0x8000_0001,
            ..kcall
        },
    ] {
        runner
            .schedule_security_module(
                None,
                GOVERNANCE,
                10,
                SecurityModuleRegistration {
                    kcall_security_bindings: vec![binding],
                    ..update(24)
                },
            )
            .expect_err("invalid module index, config reference or KCALL must fail closed");
        assert_eq!(runner.encode_kernel_artifact_config().unwrap(), before);
    }
    runner
        .schedule_security_module(
            None,
            GOVERNANCE,
            10,
            SecurityModuleRegistration {
                kcall_security_bindings: vec![kcall],
                system_hook_bindings: vec![kernel_config::SystemHookBindingV1 {
                    event_kind: kernel_config::SYSTEM_HOOK_CALL_ENTER_V1,
                    security_module_index: 0,
                    module_config_index: 0,
                }],
                error_codes: vec![ActivatedErrorCodeV1 {
                    error_code: 60001,
                    error_class: 1,
                    message_ref: 0,
                }],
                ..update(23)
            },
        )
        .unwrap();
    let prefix = runner.kernel_artifact_config().unwrap().clone();
    runner
        .schedule_security_module(None, GOVERNANCE, 20, update(24))
        .expect("entry-only module after populated binding and error tables");
    runner
        .schedule_security_module(
            None,
            GOVERNANCE,
            15,
            SecurityModuleRegistration {
                contract_selectable: false,
                kcall_security_bindings: vec![kcall],
                ..update(25)
            },
        )
        .expect("KCALL-only module inserted before the entry-only activation");
    runner
        .schedule_function_module(
            None,
            GOVERNANCE,
            25,
            FunctionModuleRegistration {
                module_ref: function,
                kcall_bindings: vec![FunctionKCallBindingV1 {
                    kcall_id: 100,
                    handler_export_id: 1,
                }],
                kcall_security_bindings: vec![],
                error_codes: vec![],
            },
        )
        .expect("function without additional security bindings or errors");
    let config = runner.kernel_artifact_config().unwrap();
    assert!(
        config
            .scheduled_updates
            .starts_with(&prefix.scheduled_updates)
    );
    assert_eq!(config.system_hooks, prefix.system_hooks);
    assert_eq!(config.error_codes, prefix.error_codes);
    assert_eq!(config.kcall_security[1].security_module_index, 2);
    for row in &config.scheduled_updates[2..] {
        for (first, count) in [
            (row.kcall_security_first, row.kcall_security_count),
            (row.system_hook_first, row.system_hook_count),
            (row.error_first, row.error_count),
        ] {
            if count == 0 {
                assert_eq!(first, 0);
            }
        }
    }
    kernel_config::KernelDomainConfigV2::decode_and_validate(
        &runner.encode_kernel_artifact_config().unwrap(),
    )
    .expect("canonical fixed-capacity encoding");
}

#[test]
fn suite4_governance_rejects_unexecutable_module_stack_before_commit() {
    use txplane_abi::suite::stable_v1::{artifact, hook, kernel_module};
    use txplane_chain::{chain::ledger::SecurityModuleRegistration, error::ErrorCode};

    // Canonical logical export ID 1 remains valid. A valid container cannot admit an unknown machine-code target.
    let valid = function_artifact(23, 4, None);
    let mut bytes = valid.content.clone();
    let header = ArtifactObjectHeaderV1::from_le_bytes(&bytes).unwrap();
    let instruction = header.payload_offset as usize + 128;
    bytes[instruction..instruction + 4].copy_from_slice(&0x00068067u32.to_le_bytes());
    artifact::validate_module_artifact(&bytes).unwrap();
    let mut ledger = txplane_chain::chain::ledger::MemoryLedger::new();
    let error = ledger
        .register_artifact(Artifact::new(valid.id, valid.kind, valid.format, bytes))
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::DeploymentVerificationFailed);
    assert!(error.message.contains("FUNCTION static proof"));
    assert!(ledger.artifact(valid.id).is_err());
    ledger.register_artifact(valid).unwrap();

    for security in [false, true] {
        for stack_budget in [1024, 1025, u32::MAX] {
            let (mut runner, _, _, _, _) = runner();
            let mut module = function_artifact(23, 4, None);
            let header = ArtifactObjectHeaderV1::from_le_bytes(&module.content).unwrap();
            let mut metadata = artifact::validate_module_artifact(&module.content).unwrap();
            metadata.stack_budget = stack_budget;
            if security {
                module.kind = ArtifactKind::SecurityModule;
                metadata.module_kind = kernel_module::KERNEL_MODULE_KIND_SECURITY;
                metadata.security_hook_mask = hook::SECURITY_HOOK_CALL_ENTER;
                metadata.abi_requirement.hook_abi = 0x10004;
                metadata.function_kcall_abi_table = ArtifactTableRefV1::default();
                let export = ModuleExportEntryV1 {
                    export_id: 1,
                    entry_offset: 0,
                    abi_ref: 0,
                    flags: 0,
                };
                module.content[MODULE_EXPORT_BEGIN..MODULE_ABI_BEGIN]
                    .copy_from_slice(&export.to_le_bytes());
                module.content[MODULE_ABI_BEGIN..header.payload_offset as usize].fill(0);
            }
            let start = header.metadata_offset as usize;
            module.content[start..start + ModuleArtifactMetadataV2::BYTE_LEN]
                .copy_from_slice(&metadata.to_le_bytes());
            let before = runner.encode_kernel_artifact_config().unwrap();
            let registration = runner.register_artifact(Artifact::new(
                module.id,
                module.kind,
                module.format,
                module.content,
            ));
            if stack_budget > 1024 {
                // Reject new deployments at admission before an invalid artifact can enter the ledger.
                let error =
                    registration.expect_err("module stack must be rejected at registration");
                assert_eq!(error.code, ErrorCode::DeploymentVerificationFailed);
                assert!(error.message.contains(if security {
                    "SECURITY static proof"
                } else {
                    "FUNCTION static proof"
                }));
                assert_eq!(runner.encode_kernel_artifact_config().unwrap(), before);
            } else {
                registration.unwrap();
            }
            let result = if security {
                runner.schedule_security_module(
                    None,
                    GOVERNANCE,
                    10,
                    SecurityModuleRegistration {
                        module_ref: ModuleRefV1::new(23, 1),
                        contract_selectable: true,
                        kcall_security_bindings: vec![],
                        system_hook_bindings: vec![],
                        error_codes: vec![],
                    },
                )
            } else {
                runner.schedule_function_module(
                    None,
                    GOVERNANCE,
                    10,
                    FunctionModuleRegistration {
                        module_ref: ModuleRefV1::new(23, 1),
                        kcall_bindings: vec![FunctionKCallBindingV1 {
                            kcall_id: 101,
                            handler_export_id: 1,
                        }],
                        kcall_security_bindings: vec![],
                        error_codes: vec![],
                    },
                )
            };
            if stack_budget == 1024 {
                result.expect("module at the runtime stack limit remains admissible");
            } else {
                let error = result.expect_err("unexecutable module must not enter the timeline");
                assert_eq!(error.code, ErrorCode::ArtifactNotFound);
                assert_eq!(runner.encode_kernel_artifact_config().unwrap(), before);
            }
        }
    }
}

// Build a minimal valid RV32IM ET_DYN with only the supplied instruction words in its executable PT_LOAD.
fn riscv_elf(words: &[u32]) -> Vec<u8> {
    let mut bytes = vec![0u8; 128 + words.len() * 4];
    bytes[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&243u16.to_le_bytes());
    bytes[40..46].copy_from_slice(&[52, 0, 32, 0, 1, 0]);
    for (offset, value) in [
        (20, 1u32),
        (28, 52),
        (52, 1),
        (56, 128),
        (68, (words.len() as u32) * 4),
        (72, (words.len() as u32) * 4),
        (76, 5),
    ] {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    for (index, word) in words.iter().enumerate() {
        bytes[128 + index * 4..132 + index * 4].copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

// FUNCTION artifact with a custom instruction sequence. The lowest SP determines peak stack usage.
fn function_artifact_with_code(id: u64, abi_minor: u16, words: &[u32]) -> Artifact {
    let payload = riscv_elf(words);
    const EXPORT_OFFSET: u32 = MODULE_EXPORT_BEGIN as u32;
    const ABI_OFFSET: u32 = MODULE_ABI_BEGIN as u32;
    const PAYLOAD_OFFSET: u32 = MODULE_ERROR_BEGIN as u32;
    let version = 0x0001_0000 | u32::from(abi_minor);
    let header = ArtifactObjectHeaderV1 {
        magic: ARTIFACT_OBJECT_MAGIC,
        format_version: ARTIFACT_FORMAT_VERSION_V1,
        artifact_kind: ARTIFACT_KIND_MODULE_V1,
        header_size: ARTIFACT_OBJECT_HEADER_V1_SIZE as u32,
        total_size: PAYLOAD_OFFSET + payload.len() as u32,
        metadata_offset: 40,
        metadata_length: PAYLOAD_OFFSET - 40,
        payload_offset: PAYLOAD_OFFSET,
        payload_length: payload.len() as u32,
        flags: 0,
    };
    let metadata = ModuleArtifactMetadataV2 {
        service_requirement_table:
            txplane_abi::suite::stable_v1::artifact::ArtifactTableRefV1::empty(),
        metadata_version: 2,
        module_id: 500,
        module_kind: KERNEL_MODULE_KIND_FUNCTION,
        primary_export_id: 1,
        abi_requirement: ModuleAbiRequirementV1 {
            txplane_abi: version,
            kcall_abi: version,
            hcall_abi: version,
            hook_abi: 0,
            kernel_module_abi: version,
        },
        policy_id: ARTIFACT_INVALID_ID_V1,
        security_hook_mask: 0,
        stack_budget: 1024,
        trace_requirement: TRACE_REQUIREMENT_EFFECT,
        flags: 0,
        export_table: ArtifactTableRefV1 {
            offset: EXPORT_OFFSET,
            count: 1,
            entry_size: ModuleExportEntryV1::BYTE_LEN as u32,
        },
        function_kcall_abi_table: ArtifactTableRefV1 {
            offset: ABI_OFFSET,
            count: 1,
            entry_size: FunctionKCallAbiV1::BYTE_LEN as u32,
        },
        hcall_requirement_table: ArtifactTableRefV1::default(),
        error_code_table: ArtifactTableRefV1::default(),
        config_table: ArtifactTableRefV1::default(),
        config_bytes: ArtifactSpanRefV1::default(),
    };
    let export = ModuleExportEntryV1 {
        export_id: 1,
        entry_offset: 0,
        abi_ref: ABI_OFFSET,
        flags: 0,
    };
    let call_abi = FunctionKCallAbiV1 {
        error_list_count: 0,
        ..FunctionKCallAbiV1::default()
    };
    let mut bytes = vec![0u8; header.total_size as usize];
    bytes[..40].copy_from_slice(&header.to_le_bytes());
    bytes[40..MODULE_EXPORT_BEGIN].copy_from_slice(&metadata.to_le_bytes());
    bytes[MODULE_EXPORT_BEGIN..MODULE_ABI_BEGIN].copy_from_slice(&export.to_le_bytes());
    bytes[MODULE_ABI_BEGIN..MODULE_ERROR_BEGIN].copy_from_slice(&call_abi.to_le_bytes());
    bytes[PAYLOAD_OFFSET as usize..].copy_from_slice(&payload);
    Artifact::new(
        id,
        ArtifactKind::Service,
        ArtifactFormat::TxPlaneArtifactV1,
        bytes,
    )
}

#[test]
fn suite4_function_static_proof_rejects_zero_and_exceeding_stack_budget() {
    use txplane_abi::suite::stable_v1::artifact;
    use txplane_chain::{chain::ledger::MemoryLedger, error::ErrorCode};

    // addi sp,sp,-32; addi sp,sp,32; ret uses a 32-byte frame and restores SP before returning.
    let module = function_artifact_with_code(23, 4, &[0xfe010113, 0x02010113, 0x00008067]);
    let header = ArtifactObjectHeaderV1::from_le_bytes(&module.content).unwrap();
    let start = header.metadata_offset as usize;

    // Zero budget fails container validation with InvalidMetadata. A budget below the 32-byte peak fails the peak
    // proof with Budget and reports "FUNCTION static proof". All three invalid cases must fail admission.
    for (stack_budget, marker) in [
        (0u32, "InvalidMetadata"),
        (16, "FUNCTION static proof"),
        (31, "FUNCTION static proof"),
    ] {
        let mut metadata = artifact::validate_module_artifact(&module.content).unwrap();
        metadata.stack_budget = stack_budget;
        let mut bytes = module.content.clone();
        bytes[start..start + ModuleArtifactMetadataV2::BYTE_LEN]
            .copy_from_slice(&metadata.to_le_bytes());
        let mut ledger = MemoryLedger::new();
        let error = ledger
            .register_artifact(Artifact::new(module.id, module.kind, module.format, bytes))
            .unwrap_err();
        assert_eq!(
            error.code,
            ErrorCode::DeploymentVerificationFailed,
            "budget {stack_budget}"
        );
        assert!(
            error.message.contains(marker),
            "budget {stack_budget}: {}",
            error.message
        );
    }

    // Admission succeeds when the budget covers peak usage.
    let mut metadata = artifact::validate_module_artifact(&module.content).unwrap();
    metadata.stack_budget = 1024;
    let mut bytes = module.content.clone();
    bytes[start..start + ModuleArtifactMetadataV2::BYTE_LEN]
        .copy_from_slice(&metadata.to_le_bytes());
    MemoryLedger::new()
        .register_artifact(Artifact::new(module.id, module.kind, module.format, bytes))
        .unwrap();
}

#[test]
fn suite4_policy_static_proof_rejects_zero_and_over_limit_stack_budget() {
    use txplane_abi::suite::stable_v1::artifact;
    use txplane_chain::{chain::ledger::MemoryLedger, error::ErrorCode};

    let requirement = txplane_abi::suite::stable_v1::MODULE_REQUIREMENT;
    let manifest = txplane_kernel_module::PolicyModuleArtifactManifestV1 {
        module_id: 700,
        policy_id: 16,
        primary_export_id: 0,
        abi_requirement: txplane_kernel_module::ModuleAbiRequirementV1 {
            txplane_abi: requirement.txplane_abi,
            kcall_abi: requirement.kcall_abi,
            hcall_abi: requirement.hcall_abi,
            hook_abi: 0,
            kernel_module_abi: requirement.kernel_module_abi,
        },
        stack_budget: 256,
        trace_requirement: 1,
        required_hcalls: vec![],
        error_codes: vec![],
    };
    // Minimal valid POLICY with a bare ret. Admission encoding succeeds.
    let encoded =
        txplane_kernel_module::encode_policy_artifact(&manifest, &riscv_elf(&[0x00008067]))
            .unwrap();
    let header = ArtifactObjectHeaderV1::from_le_bytes(&encoded).unwrap();
    let start = header.metadata_offset as usize;

    for (stack_budget, marker) in [
        (0u32, "InvalidMetadata"),
        (1025, "POLICY static proof"),
        (u32::MAX, "POLICY static proof"),
    ] {
        let mut metadata = artifact::validate_module_artifact(&encoded).unwrap();
        metadata.stack_budget = stack_budget;
        let mut bytes = encoded.clone();
        bytes[start..start + ModuleArtifactMetadataV2::BYTE_LEN]
            .copy_from_slice(&metadata.to_le_bytes());
        let mut ledger = MemoryLedger::new();
        let error = ledger
            .register_artifact(Artifact::new(
                23,
                ArtifactKind::PolicyModule,
                ArtifactFormat::TxPlaneArtifactV1,
                bytes,
            ))
            .unwrap_err();
        assert_eq!(
            error.code,
            ErrorCode::DeploymentVerificationFailed,
            "budget {stack_budget}"
        );
        assert!(
            error.message.contains(marker),
            "budget {stack_budget}: {}",
            error.message
        );
    }
}

#[test]
fn suite4_error_append_order_and_projection_are_checked_before_commit() {
    let (mut runner, _, _, next, function) = runner();
    runner
        .schedule_kernel_release(None, GOVERNANCE, 5, next)
        .unwrap();
    let multi = function_artifact_errors(23, 5, &[60001, 60003]);
    runner.register_artifact(multi).unwrap();
    let error_row = |error_code| ActivatedErrorCodeV1 {
        error_code,
        error_class: 1,
        message_ref: 0,
    };
    runner
        .schedule_function_module(
            None,
            GOVERNANCE,
            5,
            FunctionModuleRegistration {
                module_ref: ModuleRefV1::new(23, 1),
                kcall_bindings: vec![FunctionKCallBindingV1 {
                    kcall_id: 101,
                    handler_export_id: 1,
                }],
                kcall_security_bindings: vec![],
                error_codes: vec![error_row(60003), error_row(60001)],
            },
        )
        .expect("append order is not runtime lookup order");
    let before = runner.encode_kernel_artifact_config().unwrap();
    // The second module's own empty error slice is valid. Its new directory
    // row would split the first module's permitted errors after sorting.
    let mut second = function_artifact_errors(function.artifact_id + 2, 5, &[]);
    second.content[44..48].copy_from_slice(&501u32.to_le_bytes());
    let second = Artifact::new(second.id, second.kind, second.format, second.content);
    let second_ref = second.as_artifact_ref();
    runner.register_artifact(second).unwrap();
    let error = runner
        .schedule_function_module(
            None,
            GOVERNANCE,
            6,
            FunctionModuleRegistration {
                module_ref: ModuleRefV1::new(second_ref.artifact_id, second_ref.artifact_version),
                kcall_bindings: vec![FunctionKCallBindingV1 {
                    kcall_id: 102,
                    handler_export_id: 1,
                }],
                kcall_security_bindings: vec![],
                error_codes: vec![error_row(60002)],
            },
        )
        .expect_err("must reject an unrepresentable future slice before ledger mutation");
    assert!(
        error.message.contains("exact sorted Profile slice"),
        "{error}"
    );
    assert_eq!(runner.encode_kernel_artifact_config().unwrap(), before);
}

fn runner_with_function_error(
    declared_error: Option<u32>,
) -> (
    TransactionRunner<Recording<FakeVmFactory>>,
    Recorder,
    KernelReleaseRefV1,
    KernelReleaseRefV1,
    ModuleRefV1,
) {
    runner_with_governance(declared_error, false, false)
}

fn runner_with_governance(
    declared_error: Option<u32>,
    governance: bool,
    creatable: bool,
) -> (
    TransactionRunner<Recording<FakeVmFactory>>,
    Recorder,
    KernelReleaseRefV1,
    KernelReleaseRefV1,
    ModuleRefV1,
) {
    let recorder = Recorder::new();
    let mut runner = TransactionRunner::new(
        recorder.wrap(FakeVmFactory),
        RunnerConfig {
            max_resource_limit: 10_000,
            ..RunnerConfig::default()
        },
    )
    .expect("runner");
    runner
        .register_object_type(ObjectType {
            id: CONFIG_TYPE,
            layout_ref: 1,
            max_logical_length: 4096,
            transfer_policy: ObjectTransferPolicy::default(),
        })
        .expect("config object type");
    for (id, data) in [
        (COST_ID, b"cost".as_slice()),
        (LIMITS_ID, b"limits".as_slice()),
        (TYPES_ID, b"types".as_slice()),
    ] {
        runner
            .put_genesis_object(LedgerObject {
                id,
                version: 0,
                owner: OwnerIdentity::Account(1),
                object_type_id: CONFIG_TYPE,
                data: data.to_vec(),
            })
            .expect("persistent config object");
    }

    let base = kernel_artifact(BASE_KERNEL_ID, 4);
    let next = kernel_artifact(NEXT_KERNEL_ID, 5);
    let function = function_artifact(FUNCTION_ID, 5, declared_error);
    let base_artifact_ref = base.as_artifact_ref();
    let next_artifact_ref = next.as_artifact_ref();
    let function_artifact_ref = function.as_artifact_ref();
    let base_ref = KernelReleaseRefV1::new(
        base_artifact_ref.artifact_id,
        base_artifact_ref.artifact_version,
    );
    let next_ref = KernelReleaseRefV1::new(
        next_artifact_ref.artifact_id,
        next_artifact_ref.artifact_version,
    );
    let function_ref = ModuleRefV1::new(
        function_artifact_ref.artifact_id,
        function_artifact_ref.artifact_version,
    );
    for artifact in [base, next, function] {
        runner
            .register_artifact(artifact)
            .expect("artifact");
    }

    runner
        .register_artifact(Artifact::new(
            CONTRACT_ID,
            ArtifactKind::UserContract,
            ArtifactFormat::FakeBytesV1,
            b"contract".to_vec(),
        ))
        .expect("contract");
    runner
        .register_contract_manifest(ContractManifest {
            contract_artifact_id: CONTRACT_ID,
            creatable_object_types: if creatable {
                vec![CONFIG_TYPE]
            } else {
                Vec::new()
            },
            ..ContractManifest::default()
        })
        .expect("manifest");
    runner
        .register_profile(ExecutionProfile {
            id: 1,
            ..ExecutionProfile::default()
        })
        .expect("legacy transport profile");
    runner
        .activate_profile(1)
        .expect("activate transport profile");

    runner
        .initialize_kernel_config_genesis(KernelConfigGenesis {
            core_services: Vec::new(),
            object_id: CONFIG_ID,
            governance_capability: GOVERNANCE,
            governance_contract_id: governance.then_some(CONTRACT_ID),
            base_kernel_release: base_ref,
            cost_schedule: ArtifactRefV1::new(COST_ID, 0),
            resource_limits: ArtifactRefV1::new(LIMITS_ID, 0),
            object_type_directory: ArtifactRefV1::new(TYPES_ID, 0),
            trace_level: TRACE_LEVEL_LINEAGE_V1,
            policy_modules: Vec::new(),
            function_modules: Vec::new(),
            security_modules: Vec::new(),
            function_kcalls: Vec::new(),
            kcall_security: Vec::new(),
            system_hooks: Vec::new(),
            error_codes: Vec::new(),
        })
        .expect("genesis");
    (runner, recorder, base_ref, next_ref, function_ref)
}

#[test]
fn parallel_configuration_barriers_preserve_trusted_create_capability() {
    use txplane_chain::abi::{AccessMode, decode_transaction};
    use txplane_chain::chain::parallel_ledger::ParallelLedger;

    for (governance, creatable) in [(true, true), (false, true), (true, false)] {
        let (runner, _, _, _, _) = runner_with_governance(None, governance, creatable);
        let ledger = ParallelLedger::new(runner.snapshot(), 64).unwrap();
        let mut tx = TransactionBuilder::new(999, CONTRACT_ID)
            .caller(1)
            .resource_limit(1000);
        if !governance {
            tx = tx.object(CONFIG_ID, 1, AccessMode::Write);
        }
        let plan = ledger
            .resource_plan(&decode_transaction(&tx.encode().unwrap()).unwrap())
            .unwrap();
        assert!(plan.configuration_barrier);
        assert_eq!(plan.may_create, creatable);
    }
}

fn runner() -> (
    TransactionRunner<Recording<FakeVmFactory>>,
    Recorder,
    KernelReleaseRefV1,
    KernelReleaseRefV1,
    ModuleRefV1,
) {
    runner_with_function_error(None)
}

fn invoke(runner: &mut TransactionRunner<Recording<FakeVmFactory>>, id: u64) {
    let tx = TransactionBuilder::new(id, CONTRACT_ID)
        .caller(1)
        .resource_limit(100)
        .encode()
        .expect("transaction");
    runner.submit_transaction(&tx).expect("submit");
    let receipt = runner.run_next().expect("receipt");
    assert_eq!(receipt.status, ReceiptStatus::Committed);
}

#[test]
fn suite4_package_freezes_one_config_view_per_block_and_round_trips() {
    let (mut runner, recorder, base, next, _) = runner();
    runner
        .schedule_kernel_release(None, GOVERNANCE, 5, next)
        .expect("schedule compatible kernel");
    let parallel_initial = runner.snapshot();

    invoke(&mut runner, 1);
    let first = recorder.packages().pop().expect("first package");
    assert_eq!(first.abi_suite_id, txplane_abi::suite::stable_v1::SUITE_ID);
    let frozen = first.kernel_config.as_ref().expect("config");
    let config =
        txplane_abi::suite::stable_v1::kernel_config::KernelDomainConfigV2::decode_and_validate(
            &frozen.encoded,
        )
        .expect("canonical fixed-capacity config");
    assert_eq!(config.total_size as usize, frozen.encoded.len());
    assert_eq!(frozen.object_version, 1, "same block keeps genesis view");
    assert_eq!(frozen.block_height, 0);
    assert_eq!(frozen.referenced_objects.len(), 3);
    assert_eq!(
        first.kernel_artifact.as_ref().map(|item| item.id),
        Some(base.artifact_id),
        "execution must boot the release selected by the frozen config"
    );
    assert!(
        first
            .referenced_artifacts
            .iter()
            .any(|item| item.id == base.artifact_id)
    );
    assert!(
        !first
            .referenced_artifacts
            .iter()
            .any(|item| item.id == next.artifact_id)
    );
    // This capture uses the native FakeTest transport, not a TxPlane guest.
    // Its block-frozen configuration must not fabricate Stable Entry metadata.
    // The actual wire/sender handoff is checked by ledger_abi and Foundation.
    assert!(first.entry_metadata.is_empty());
    assert_eq!(
        decode_execution_package(&encode_execution_package(&first).unwrap()).unwrap(),
        first
    );

    runner.set_block_height(1).expect("next block");
    invoke(&mut runner, 2);
    let second = recorder.packages().last().cloned().expect("second package");
    let frozen = second
        .kernel_config
        .as_ref()
        .expect("config");
    assert_eq!(frozen.object_version, 2);
    assert_eq!(frozen.block_height, 1);
    assert_eq!(
        second.kernel_artifact.as_ref().map(|item| item.id),
        Some(base.artifact_id),
        "a future release must not activate early"
    );
    assert!(
        second
            .referenced_artifacts
            .iter()
            .any(|item| item.id == next.artifact_id)
    );
    let mut mismatched = second.clone();
    mismatched.kernel_artifact = mismatched
        .referenced_artifacts
        .iter()
        .find(|item| item.id == next.artifact_id)
        .cloned();
    assert!(
        encode_execution_package(&mismatched).is_err(),
        "a transport package must not substitute a future kernel release"
    );
    let mut tampered = second.clone();
    tampered
        .kernel_artifact
        .as_mut()
        .expect("selected kernel")
        .content[0] ^= 1;
    assert!(
        encode_execution_package(&tampered).is_err(),
        "a transport package must not alter the selected kernel bytes"
    );

    runner.set_block_height(5).expect("activation block");
    invoke(&mut runner, 3);
    let third = recorder.packages().last().cloned().expect("third package");
    assert_eq!(
        third.kernel_artifact.as_ref().map(|item| item.id),
        Some(next.artifact_id),
        "the scheduled release must become the execution kernel at its activation height"
    );
    // ENG-002: each worker must receive the same block-frozen view across an
    // actual scheduled release activation, including the older genesis view.
    let parallel_recorder = Recorder::new();
    let mut parallel = txplane_chain::ParallelTransactionRunner::new(
        parallel_initial,
        txplane_chain::ParallelRunnerConfig {
            workers: 2,
            execution: RunnerConfig {
                max_resource_limit: 10_000,
                ..Default::default()
            },
            ..txplane_chain::ParallelRunnerConfig::from_runtime(
                txplane_chain::chain::runtime_config::FrozenRuntimeConfig::project().unwrap(),
            )
        },
        |_| Ok(parallel_recorder.wrap(FakeVmFactory)),
    )
    .unwrap();
    for (height, kernel_id, config_version) in [
        (0, base.artifact_id, 1),
        (1, base.artifact_id, 2),
        (5, next.artifact_id, 2),
    ] {
        if height != 0 {
            parallel.set_block_height(height).unwrap();
        }
        let inputs: Vec<_> = (0..2)
            .map(|i| {
                TransactionBuilder::new(100 + height * 2 + i, CONTRACT_ID)
                    .caller(1)
                    .resource_limit(100)
                    .encode()
                    .unwrap()
            })
            .collect();
        assert!(
            parallel
                .run(&inputs)
                .unwrap()
                .receipts
                .iter()
                .all(|r| r.status == ReceiptStatus::Committed)
        );
        for package in parallel_recorder.packages().iter().rev().take(2) {
            assert_eq!(package.kernel_artifact.as_ref().unwrap().id, kernel_id);
            let frozen = package.kernel_config.as_ref().unwrap();
            assert_eq!(frozen.block_height, height);
            assert_eq!(frozen.object_version, config_version);
        }
    }
    assert!(runner.snapshot().durable_eq(&parallel.snapshot().unwrap()));
}

#[test]
fn suite4_future_compatibility_failure_is_atomic_then_same_height_upgrade_succeeds() {
    let (mut runner, _, _, next, function) = runner();
    let before = runner.encode_kernel_artifact_config().unwrap();
    let update = FunctionModuleRegistration {
        module_ref: function,
        kcall_bindings: vec![FunctionKCallBindingV1 {
            kcall_id: 100,
            handler_export_id: 1,
        }],
        kcall_security_bindings: Vec::new(),
        error_codes: Vec::new(),
    };
    let error = runner
        .schedule_function_module(None, GOVERNANCE, 5, update.clone())
        .expect_err("old kernel cannot satisfy future module ABI");
    assert_eq!(error.code, txplane_chain::ErrorCode::InvalidAbi);
    assert_eq!(runner.encode_kernel_artifact_config().unwrap(), before);
    assert_eq!(runner.kernel_artifact_config().unwrap().version, 1);

    let kernel_schedule = runner
        .schedule_kernel_release(None, GOVERNANCE, 5, next)
        .expect("future kernel update");
    let module_schedule = runner
        .schedule_function_module(None, GOVERNANCE, 5, update)
        .expect("same-height module update");
    assert_eq!(kernel_schedule.schedule_seq, 0);
    assert_eq!(module_schedule.schedule_seq, 1);
    assert_eq!(module_schedule.config_object_version, 3);
    txplane_abi::suite::stable_v1::kernel_config::KernelDomainConfigV2::decode_and_validate(
        &runner.encode_kernel_artifact_config().unwrap(),
    )
    .expect("canonical config wire");
}

#[test]
fn suite4_restore_preserves_the_older_block_start_view() {
    let (mut runner, recorder, _, next, _) = runner();
    runner
        .schedule_kernel_release(None, GOVERNANCE, 5, next)
        .expect("schedule");
    let snapshot = runner.snapshot();
    runner.set_block_height(1).expect("advance");
    runner.restore(&snapshot).expect("restore");
    invoke(&mut runner, 3);
    let package = recorder.packages().last().cloned().expect("package");
    let frozen = package.kernel_config.expect("config");
    assert_eq!(frozen.block_height, 0);
    assert_eq!(frozen.object_version, 1);
}

#[test]
fn suite4_module_errors_must_be_active_with_the_module() {
    const MODULE_ERROR: u32 = 9_001;
    let (mut runner, _, _, next, function) = runner_with_function_error(Some(MODULE_ERROR));
    runner
        .schedule_kernel_release(None, GOVERNANCE, 5, next)
        .expect("future kernel update");
    let before = runner.encode_kernel_artifact_config().unwrap();
    let update = FunctionModuleRegistration {
        module_ref: function,
        kcall_bindings: vec![FunctionKCallBindingV1 {
            kcall_id: 100,
            handler_export_id: 1,
        }],
        kcall_security_bindings: Vec::new(),
        error_codes: Vec::new(),
    };
    let error = runner
        .schedule_function_module(None, GOVERNANCE, 5, update.clone())
        .expect_err("module error must not activate without a catalogue row");
    assert_eq!(error.code, txplane_chain::ErrorCode::InvalidAbi);
    assert_eq!(runner.encode_kernel_artifact_config().unwrap(), before);

    runner
        .schedule_function_module(
            None,
            GOVERNANCE,
            5,
            FunctionModuleRegistration {
                error_codes: vec![ActivatedErrorCodeV1 {
                    error_code: MODULE_ERROR,
                    error_class: 1,
                    message_ref: 0,
                }],
                ..update
            },
        )
        .expect("module and its declared error activate atomically");
}

#[test]
fn external_package_cannot_inherit_cached_kernel_validation() {
    use txplane_chain::abi::{decode_artifact, encode_artifact};
    let (mut runner, recorder, _, _, _) = runner();
    invoke(&mut runner, 1);
    let package = recorder.packages().pop().unwrap();
    let kernel = package.kernel_artifact.as_ref().unwrap();
    kernel.content.checked_kernel_release().unwrap();
    let encoded = encode_execution_package(&package).unwrap();
    let standalone = encode_artifact(kernel).unwrap();
    // Standalone messages add a 4-byte magic and 2-byte version; the remaining
    // artifact record has the same encoding inside an execution package.
    let nested = &standalone[6..];
    let offset = encoded
        .windows(nested.len())
        .position(|w| w == nested)
        .unwrap();
    for (field, value) in [(40, 0u32), (28, 92), (32, u32::MAX), (36, 1)] {
        let mut content = kernel.content.to_vec();
        content[field..field + 4].copy_from_slice(&value.to_le_bytes());
        let forged = Artifact::new(kernel.id, kernel.kind, kernel.format, content);
        let forged_wire = encode_artifact(&forged).unwrap();
        assert!(decode_artifact(&forged_wire).unwrap().has_valid_digest());
        assert_eq!(forged_wire.len(), standalone.len());
        let mut wire = encoded.clone();
        wire[offset..offset + nested.len()].copy_from_slice(&forged_wire[6..]);
        assert!(decode_execution_package(&wire).is_err(), "field {field}");
    }
    assert_eq!(decode_execution_package(&encoded).unwrap(), package);
}

#[test]
fn process_package_restores_cached_kernel_before_canonical_validation() {
    use std::collections::BTreeMap;
    use txplane_chain::abi::{
        decode_process_execution_package, encode_artifact, encode_process_execution_package,
    };

    let (mut runner, recorder, _, _, _) = runner();
    invoke(&mut runner, 1);
    let package = recorder.packages().pop().unwrap();
    let kernel = package.kernel_artifact.as_ref().unwrap();
    kernel.content.checked_kernel_release().unwrap();
    let contents: BTreeMap<_, _> = package
        .kernel_artifact
        .iter()
        .chain(std::iter::once(&package.entry_artifact))
        .chain(&package.referenced_artifacts)
        .map(|artifact| (*artifact.content.sha256(), artifact.content.clone()))
        .collect();
    let hash = *kernel.content.sha256();
    let referenced = encode_process_execution_package(&package).unwrap();
    let canonical = encode_execution_package(&package).unwrap();

    // Repeated decoding retains the immutable cached byte carrier. The kernel
    // is already restored when the ordinary frozen-config checks inspect it.
    for _ in 0..2 {
        let decoded = decode_process_execution_package(&referenced, &contents).unwrap();
        assert_eq!(decoded, package);
        assert_eq!(
            decoded.kernel_artifact.as_ref().unwrap().content.as_ptr(),
            contents[&hash].as_ptr(),
        );
    }
    assert!(decode_execution_package(&referenced).is_err());
    assert!(decode_process_execution_package(&canonical, &contents).is_err());
    let mut missing = contents.clone();
    missing.remove(&hash);
    assert!(decode_process_execution_package(&referenced, &missing).is_err());
    let mut wrong_digest = contents.clone();
    wrong_digest.insert(hash, vec![9].into());
    assert!(decode_process_execution_package(&referenced, &wrong_digest).is_err());

    // A correct transport SHA and artifact digest do not authorize malformed
    // kernel bytes. Patch the private reference record while preserving the
    // original metadata/config identity, so the TXAR validator must reject it.
    let mut malformed = kernel.content.to_vec();
    malformed[40..44].copy_from_slice(&0_u32.to_le_bytes());
    let forged = Artifact::new(kernel.id, kernel.kind, kernel.format, malformed);
    assert!(forged.has_valid_digest());
    let forged_hash = *forged.content.sha256();
    let standalone = encode_artifact(kernel).unwrap();
    let forged_standalone = encode_artifact(&forged).unwrap();
    // Artifact prefix: ID (8), kind (1), format (1), digest (8); then EPAR SHA.
    let mut record = standalone[6..24].to_vec();
    record.extend_from_slice(&hash);
    let offset = referenced
        .windows(record.len())
        .position(|w| w == record)
        .unwrap();
    let mut forged_wire = referenced.clone();
    forged_wire[offset..offset + 18].copy_from_slice(&forged_standalone[6..24]);
    forged_wire[offset + 18..offset + 50].copy_from_slice(&forged_hash);
    let mut forged_contents = contents;
    forged_contents.insert(forged_hash, forged.content);
    let error = decode_process_execution_package(&forged_wire, &forged_contents).unwrap_err();
    assert!(
        error.message.contains("kernel artifact is invalid"),
        "{error}"
    );
}

// Candidate module metadata is an ABI SSOT; table positions follow its size.
const MODULE_EXPORT_BEGIN: usize =
    txplane_abi::suite::stable_v1::artifact::ArtifactObjectHeaderV1::BYTE_LEN
        + txplane_abi::suite::stable_v1::artifact::ModuleArtifactMetadataV2::BYTE_LEN;
const MODULE_ABI_BEGIN: usize =
    MODULE_EXPORT_BEGIN + txplane_abi::suite::stable_v1::artifact::ModuleExportEntryV1::BYTE_LEN;
const MODULE_ERROR_BEGIN: usize = MODULE_ABI_BEGIN
    + txplane_abi::suite::stable_v1::execution_profile::FunctionKCallAbiV1::BYTE_LEN;
