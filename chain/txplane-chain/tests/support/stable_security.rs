//! Test declarations enter the production TXAR encoder and governance path.
//! No host-side hook execution or legacy input conversion is used.
use txplane_abi::suite::stable_v1::{MODULE_REQUIREMENT, artifact::ModuleRefV1, kernel_config};
use txplane_chain::{
    TransactionRunner,
    abi::{
        Artifact, ArtifactFormat, ArtifactKind, KCallBinding, SystemHookBinding, SystemHookKind,
    },
    chain::ledger::{GovernanceCapability, SecurityModuleRegistration},
    runtime_bootstrap::GOVERNANCE_CAPABILITY_ID,
    vm::VmFactory,
};

pub fn artifact(id: u64, elf: &[u8]) -> Artifact {
    use txplane_kernel_module::*;
    validate_suite4_module_elf(elf, &[]).expect("source-built immutable SECURITY ELF");
    let module = encode_suite4_security_artifact(
        &SecurityModuleArtifactManifestV1 {
            metadata_version: 2,
            module_id: u32::try_from(id).unwrap(),
            module_kind: KernelModuleKindV1::Security,
            primary_export_id: 0,
            abi_requirement: ModuleAbiRequirementV1 {
                txplane_abi: MODULE_REQUIREMENT.txplane_abi,
                kcall_abi: MODULE_REQUIREMENT.kcall_abi,
                hcall_abi: MODULE_REQUIREMENT.hcall_abi,
                hook_abi: MODULE_REQUIREMENT.hook_abi,
                kernel_module_abi: MODULE_REQUIREMENT.kernel_module_abi,
            },
            security_hook_mask: 7,
            stack_budget: 512,
            trace_requirement: 2,
            flags: 0,
            exports: vec![ModuleExportArtifactV1 {
                export_id: 0,
                entry_offset: u32::from_le_bytes(elf[24..28].try_into().unwrap()),
                abi_ref: 0,
                flags: 0,
            }],
            required_hcalls: vec![],
            config_table: vec![],
            config_bytes: vec![],
        },
        &[1],
        elf,
    )
    .expect("production SECURITY TXAR encoder");
    Artifact::new(
        id,
        ArtifactKind::SecurityModule,
        ArtifactFormat::TxPlaneArtifactV1,
        module,
    )
}

pub fn activate_call_hooks<F: VmFactory>(
    runner: &mut TransactionRunner<F>,
    ids: &[u64],
    height: u64,
) {
    let hooks = ids
        .iter()
        .map(|&security_artifact_id| SystemHookBinding {
            hook_kind: SystemHookKind::CallEnter,
            security_artifact_id,
            handler_export_id: 0,
            abi_version: txplane_abi::suite::stable_v1::hook::SECURITY_HOOK_ABI_V3,
        })
        .collect::<Vec<_>>();
    activate(runner, ids, &hooks, &[], height);
}

pub fn activate<F: VmFactory>(
    runner: &mut TransactionRunner<F>,
    module_ids: &[u64],
    hooks: &[SystemHookBinding],
    kcalls: &[KCallBinding],
    height: u64,
) {
    // Stable has per-KCALL bindings, not the retired global request hook. A
    // transport fixture may describe both only when the per-call selection is
    // explicit; never silently omit a requested security check.
    for hook in hooks
        .iter()
        .filter(|row| row.hook_kind == SystemHookKind::KCallRequest)
    {
        assert!(
            kcalls
                .iter()
                .any(|row| row.security_module_ids.contains(&hook.security_artifact_id)),
            "KCALL_REQUEST requires an explicit stable per-KCALL binding"
        );
    }
    for &id in module_ids {
        let errors = if runner
            .kernel_artifact_config()
            .unwrap()
            .error_codes
            .iter()
            .any(|row| row.error_code == 1)
        {
            vec![]
        } else {
            vec![kernel_config::ActivatedErrorCodeV1 {
                error_code: 1,
                error_class: 1,
                message_ref: 0,
            }]
        };
        runner
            .schedule_security_module(
                None,
                GovernanceCapability {
                    id: GOVERNANCE_CAPABILITY_ID,
                },
                height,
                SecurityModuleRegistration {
                    module_ref: ModuleRefV1::new(id, 1),
                    contract_selectable: true,
                    kcall_security_bindings: kcalls
                        .iter()
                        .filter(|row| row.security_module_ids.contains(&id))
                        .map(|row| kernel_config::KCallSecurityBindingV1 {
                            kcall_id: row.kcall_id,
                            security_module_index: 0,
                            module_config_index: 0,
                        })
                        .collect(),
                    system_hook_bindings: hooks
                        .iter()
                        .filter(|row| row.security_artifact_id == id)
                        .filter(|row| row.hook_kind != SystemHookKind::KCallRequest)
                        .map(|row| kernel_config::SystemHookBindingV1 {
                            event_kind: match row.hook_kind {
                                SystemHookKind::CallEnter => {
                                    kernel_config::SYSTEM_HOOK_CALL_ENTER_V1
                                }
                                SystemHookKind::TxEffectCheck => {
                                    kernel_config::SYSTEM_HOOK_TX_EFFECT_CHECK_V1
                                }
                                _ => unreachable!(),
                            },
                            security_module_index: 0,
                            module_config_index: 0,
                        })
                        .collect(),
                    error_codes: errors,
                },
            )
            .expect("admit and schedule real SECURITY module");
    }
    runner
        .set_block_height(height)
        .expect("activate real SECURITY configuration");
}
