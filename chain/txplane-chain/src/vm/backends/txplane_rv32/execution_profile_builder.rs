//! Host derivation of the Stable V1 execution profile and module carrier.
//!
//! It publishes the immutable kernel, cost, resource and object-type
//! configuration together with active SECURITY and FUNCTION modules.

use riscv32_vm::core::{
    ValidatedStableRuntimeImage,
    elf_loader::{ElfFile, ElfParser, module_offset_is_executable},
    module_runtime::{MODULE_IMAGE_POOL_ADDRESS, MODULE_IMAGE_POOL_SIZE},
};
use txplane_abi::suite::stable_v1::{
    artifact::{
        self, ARTIFACT_INVALID_ID_V1, ArtifactObjectHeaderV1, ArtifactRefV1,
        ModuleArtifactMetadataV2, ModuleExportEntryV1, canonical_module_digest,
    },
    execution_profile::{
        ErrorCodeRuntimeEntryV1, FunctionKCallAbiV1, HostWorkCostEntryV1,
        KCallSecurityRuntimeEntryV1, KCallTableEntryV2, ModuleConfigRuntimeEntryV1,
        ObjectTypeRuntimeEntryV1, PolicyRuntimeEntryV1, ResourceLimitsV1, SystemHookRuntimeEntryV1,
    },
    hook::SecurityModuleHelperTableV2,
    kcall::{BUILTIN_KCALL_IDS, is_builtin_kcall},
    kernel_config::{self, ReplayPlanV1, ReplayTableCountsV1, ReplayTableKindV1},
    kernel_module::{
        KERNEL_MODULE_KIND_FUNCTION, KERNEL_MODULE_KIND_POLICY, KERNEL_MODULE_KIND_SECURITY,
        KernelModuleDescriptorV1, TRACE_REQUIREMENT_EFFECT,
    },
    layout::KERNEL_BASE,
};

use crate::{
    abi::{Artifact, ArtifactFormat, ArtifactKind, KernelConfigSnapshot},
    error::{ChainError, ErrorCode},
};

const FUNCTION_MODULE_ABI_V1: u32 = 1;
const FIXED_MODULE_ABI_V1: u32 = 1;

pub(super) fn fixed_module_abi_version(metadata: &ModuleArtifactMetadataV2) -> u32 {
    if metadata.module_kind == KERNEL_MODULE_KIND_SECURITY {
        if metadata.abi_requirement.hook_abi == (1 << 16) | 9 {
            4
        } else {
            txplane_abi::suite::stable_v1::SECURITY_MODULE_ABI
        }
    } else {
        FIXED_MODULE_ABI_V1
    }
}

#[derive(Clone)]
struct PreparedFunction {
    metadata: ModuleArtifactMetadataV2,
    image: std::sync::Arc<[u8]>,
    executable_pages: std::sync::Arc<[bool]>,
    image_offset: u32,
    primary_entry_offset: u32,
    exported_entries: std::sync::Arc<[u32]>,
    required_hcalls: std::sync::Arc<[artifact::HCallRequirementV1]>,
    required_services:
        std::sync::Arc<[txplane_abi::suite::stable_v1::context::object_services::ServiceImportV1]>,
    bindings: Vec<PreparedFunctionBinding>,
    digest: [u8; 32],
}

#[derive(Clone, Copy)]
struct PreparedFunctionBinding {
    kcall_id: u32,
    export: ModuleExportEntryV1,
    abi: FunctionKCallAbiV1,
}

#[derive(Clone)]
struct PreparedFixedModule {
    activation_index: u32,
    metadata: ModuleArtifactMetadataV2,
    image: std::sync::Arc<[u8]>,
    executable_pages: std::sync::Arc<[bool]>,
    image_offset: u32,
    primary_entry_offset: u32,
    exported_entries: std::sync::Arc<[u32]>,
    required_hcalls: std::sync::Arc<[artifact::HCallRequirementV1]>,
    required_services:
        std::sync::Arc<[txplane_abi::suite::stable_v1::context::object_services::ServiceImportV1]>,
    configs: Vec<Vec<u8>>,
    fact_mask: Option<u32>,
    digest: [u8; 32],
}

#[cfg(test)]
pub(super) fn derive_runtime_from_parts(
    snapshot: &KernelConfigSnapshot,
    kernel_artifact: &Artifact,
    referenced_artifacts: &[Artifact],
) -> Result<ValidatedStableRuntimeImage, ChainError> {
    derive_profile(snapshot, kernel_artifact, referenced_artifacts, None)
}

/// Construct and validate the immutable runtime without reopening raw admission.
#[cfg(test)]
pub(super) fn derive_profile(
    snapshot: &KernelConfigSnapshot,
    kernel_artifact: &Artifact,
    referenced_artifacts: &[Artifact],
    code_cache: Option<&super::execution_code::ModuleCodeCache>,
) -> Result<ValidatedStableRuntimeImage, ChainError> {
    derive_profile_reusing(
        snapshot,
        kernel_artifact,
        referenced_artifacts,
        code_cache,
        None,
    )
}

pub(super) fn derive_profile_reusing(
    snapshot: &KernelConfigSnapshot,
    kernel_artifact: &Artifact,
    referenced_artifacts: &[Artifact],
    code_cache: Option<&super::execution_code::ModuleCodeCache>,
    previous: Option<&ValidatedStableRuntimeImage>,
) -> Result<ValidatedStableRuntimeImage, ChainError> {
    let config = kernel_config::KernelDomainConfigV2::decode_and_validate(&snapshot.encoded)
        .map_err(|error| invalid(format!("invalid frozen Stable V1 kernel config: {error:?}")))?;
    if config.object_version() != snapshot.object_version {
        return Err(invalid(
            "Stable V1 config header version does not match the frozen chain object",
        ));
    }

    let updates = (0..config.scheduled_updates.count)
        .map(|index| {
            kernel_config::scheduled_update_at(&snapshot.encoded, config, index)
                .ok_or_else(|| invalid("Stable V1 scheduled-update table is not fully decodable"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let replay = ReplayPlanV1::new(
        &updates,
        snapshot.block_height,
        config.base_kernel_release_ref,
        ReplayTableCountsV1::from_config(&config),
    )
    .map_err(|error| invalid(format!("cannot derive Stable V1 active config: {error:?}")))?;
    if replay.kernel_release_ref().artifact_id != kernel_artifact.id {
        return Err(invalid(
            "Stable V1 active kernel reference does not match the frozen kernel artifact",
        ));
    }
    if kernel_artifact.kind != ArtifactKind::KernelImage
        || kernel_artifact.format != ArtifactFormat::TxPlaneArtifactV1
    {
        return Err(invalid(
            "active kernel must be an immutable TXAR kernel release",
        ));
    }
    let kernel_metadata = artifact::validate_kernel_release_artifact(&kernel_artifact.content)
        .map_err(|error| invalid(format!("invalid active Stable V1 kernel artifact: {error:?}")))?;
    validate_security_helpers_in_kernel_artifact(&kernel_artifact.content)?;
    let mut active_errors = active_error_rows(snapshot, config, replay)?;
    let builtins = config
        .security_builtins(&snapshot.encoded, snapshot.block_height)
        .map_err(|e| invalid(format!("{e:?}")))?
        .collect::<Vec<_>>();
    if !builtins.is_empty() {
        for builtin in &builtins {
            for error in builtin.error_codes() {
                active_errors.push(ErrorCodeRuntimeEntryV1 {
                    error_code: error.error_code,
                    error_class: error.error_class,
                    message_ref: error.message_ref,
                });
            }
        }
        active_errors.sort_by_key(|row| row.error_code);
        if active_errors
            .windows(2)
            .any(|p| p[0].error_code == p[1].error_code)
        {
            return Err(invalid("duplicate active error code"));
        }
    }

    let mut functions = prepare_functions(
        referenced_artifacts,
        snapshot,
        config,
        replay,
        kernel_metadata.compatibility,
        &active_errors,
        code_cache,
    )?;
    let mut security = prepare_fixed_modules(
        referenced_artifacts,
        snapshot,
        config,
        replay,
        kernel_metadata.compatibility,
        KERNEL_MODULE_KIND_SECURITY,
        code_cache,
    )?;
    let mut policies = prepare_fixed_modules(
        referenced_artifacts,
        snapshot,
        config,
        replay,
        kernel_metadata.compatibility,
        KERNEL_MODULE_KIND_POLICY,
        code_cache,
    )?;
    functions.sort_by_key(|module| module.metadata.module_id);
    security.sort_by_key(|module| module.metadata.module_id);
    policies.sort_by_key(|module| module.metadata.module_id);
    if functions
        .windows(2)
        .any(|pair| pair[0].metadata.module_id >= pair[1].metadata.module_id)
    {
        return Err(invalid("Stable V1 active FUNCTION ModuleIDs are not unique"));
    }
    if security
        .windows(2)
        .any(|pair| pair[0].metadata.module_id >= pair[1].metadata.module_id)
    {
        return Err(invalid("Stable V1 active SECURITY ModuleIDs are not unique"));
    }
    let mut module_ids = security
        .iter()
        .map(|module| module.metadata.module_id)
        .collect::<Vec<_>>();
    module_ids.extend(functions.iter().map(|module| module.metadata.module_id));
    module_ids.extend(policies.iter().map(|module| module.metadata.module_id));
    module_ids.sort_unstable();
    if module_ids.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(invalid("Stable V1 active ModuleIDs are not globally unique"));
    }
    let mut cursor = 0;
    for module in policies.iter_mut().chain(security.iter_mut()) {
        cursor = place_module_image(
            &module.image,
            &module.executable_pages,
            &mut module.image_offset,
            cursor,
        )?;
    }
    for module in &mut functions {
        cursor = place_module_image(
            &module.image,
            &module.executable_pages,
            &mut module.image_offset,
            cursor,
        )?;
    }

    let costs = referenced_bytes(snapshot, config.cost_schedule_ref)?;
    let resources = referenced_bytes(snapshot, config.resource_limits_ref)?;
    let object_types = referenced_bytes(snapshot, config.object_type_directory_ref)?;
    validate_rows(costs, HostWorkCostEntryV1::BYTE_LEN, "cost schedule")?;
    validate_rows(resources, ResourceLimitsV1::BYTE_LEN, "resource limits")?;
    if resources.len() != ResourceLimitsV1::BYTE_LEN {
        return Err(invalid(
            "Stable V1 resource-limits object must contain exactly one row",
        ));
    }
    validate_rows(
        object_types,
        ObjectTypeRuntimeEntryV1::BYTE_LEN,
        "object-type directory",
    )?;

    let kernel_digest = *kernel_artifact.content.sha256();
    let mut digests = Vec::with_capacity(policies.len() + security.len() + functions.len() + 1);
    digests.push(kernel_digest);
    digests.extend(security.iter().map(|module| module.digest));
    digests.extend(functions.iter().map(|module| module.digest));
    digests.extend(policies.iter().map(|module| module.digest));
    digests.sort_unstable();
    digests.dedup();

    let mut descriptors = Vec::with_capacity(policies.len() + security.len() + functions.len());
    for module in policies.iter().chain(security.iter()) {
        let primary_address = MODULE_IMAGE_POOL_ADDRESS
            .checked_add(module.image_offset)
            .and_then(|address| address.checked_add(module.primary_entry_offset))
            .ok_or_else(|| invalid("Stable V1 fixed module primary entry address wraps"))?;
        descriptors.push(KernelModuleDescriptorV1 {
            module_id: module.metadata.module_id,
            module_kind: module.metadata.module_kind,
            code_digest_ref: digest_ref(&digests, module.digest)?,
            abi_version: fixed_module_abi_version(&module.metadata),
            entry_offset: primary_address
                .checked_sub(KERNEL_BASE)
                .ok_or_else(|| invalid("Stable V1 fixed module entry precedes kernel base"))?,
            stack_budget: module.metadata.stack_budget,
            trace_requirement: module.metadata.trace_requirement,
        });
    }
    for module in &functions {
        let primary_address = MODULE_IMAGE_POOL_ADDRESS
            .checked_add(module.image_offset)
            .and_then(|address| address.checked_add(module.primary_entry_offset))
            .ok_or_else(|| invalid("Stable V1 FUNCTION primary entry address wraps"))?;
        descriptors.push(KernelModuleDescriptorV1 {
            module_id: module.metadata.module_id,
            module_kind: KERNEL_MODULE_KIND_FUNCTION,
            code_digest_ref: digest_ref(&digests, module.digest)?,
            abi_version: FUNCTION_MODULE_ABI_V1,
            entry_offset: primary_address
                .checked_sub(KERNEL_BASE)
                .ok_or_else(|| invalid("Stable V1 FUNCTION entry precedes kernel base"))?,
            stack_budget: module.metadata.stack_budget,
            trace_requirement: module.metadata.trace_requirement,
        });
    }
    descriptors.sort_by_key(|descriptor| descriptor.module_id);
    let mut policy_rows = policies
        .iter()
        .map(|module| {
            Ok(PolicyRuntimeEntryV1 {
                policy_id: module.metadata.policy_id,
                module_descriptor_ref: u32::try_from(
                    descriptors
                        .iter()
                        .position(|descriptor| descriptor.module_id == module.metadata.module_id)
                        .expect("placed POLICY descriptor")
                        + 1,
                )
                .map_err(|_| invalid("Stable V1 POLICY descriptor index overflows"))?,
                reserved: 0,
            })
        })
        .collect::<Result<Vec<_>, ChainError>>()?;
    policy_rows.sort_unstable_by_key(|row| row.policy_id);
    if policy_rows
        .windows(2)
        .any(|pair| pair[0].policy_id >= pair[1].policy_id)
    {
        return Err(invalid("Stable V1 POLICY IDs are not unique"));
    }

    let mut function_abis = Vec::new();
    let mut kcalls = BUILTIN_KCALL_IDS
        .into_iter()
        .map(|kcall_id| KCallTableEntryV2 {
            kcall_id,
            ..KCallTableEntryV2::default()
        })
        .collect::<Vec<_>>();
    // Use explicit persistent Core bindings, never infer activation from types.
    // R05 reference providers are separate compiler products. The module
    // product activates this same ID through ordinary FUNCTION governance.
    #[cfg(any(feature = "e07-function-builtin", feature = "e07-function-host"))]
    kcalls.push(KCallTableEntryV2 {
        kcall_id: 0x705,
        ..KCallTableEntryV2::default()
    });
    for index in 0..config.core_services.count {
        let binding = kernel_config::core_service_at(&snapshot.encoded, config, index)
            .ok_or_else(|| invalid("invalid Core service binding"))?;
        kcalls.push(KCallTableEntryV2 {
            kcall_id: binding.kcall_id,
            provider_kind: txplane_abi::suite::stable_v1::execution_profile::KCALL_PROVIDER_CORE,
            ..KCallTableEntryV2::default()
        });
    }
    for module in &functions {
        for binding in &module.bindings {
            let handler_address = MODULE_IMAGE_POOL_ADDRESS
                .checked_add(module.image_offset)
                .and_then(|address| address.checked_add(binding.export.entry_offset))
                .ok_or_else(|| invalid("Stable V1 FUNCTION handler address wraps"))?;
            function_abis.push(binding.abi);
            kcalls.push(KCallTableEntryV2 {
                kcall_id: binding.kcall_id,
                handler_entry_offset: handler_address
                    .checked_sub(KERNEL_BASE)
                    .ok_or_else(|| invalid("Stable V1 FUNCTION handler precedes kernel base"))?,
                function_abi_ref: u32::try_from(function_abis.len())
                    .map_err(|_| invalid("Stable V1 FUNCTION ABI count exceeds u32"))?,
                security_first: 0,
                security_count: 0,
                provider_kind:
                    txplane_abi::suite::stable_v1::execution_profile::KCALL_PROVIDER_FUNCTION,
            });
        }
    }
    kcalls.sort_by_key(|row| row.kcall_id);
    if kcalls
        .windows(2)
        .any(|pair| pair[0].kcall_id >= pair[1].kcall_id)
    {
        return Err(invalid("Stable V1 active KCALL IDs are not unique"));
    }
    let use_providers = !builtins.is_empty()
        || security
            .iter()
            .any(|m| fixed_module_abi_version(&m.metadata) == 4);
    let (kcall_security, system_hooks, module_configs, config_bytes, providers) = if use_providers {
        project_provider_runtime(
            snapshot,
            config,
            replay,
            &security,
            &descriptors,
            &mut kcalls,
            &builtins,
            &kernel_artifact.content,
        )?
    } else {
        let (a, b, c, d) = project_security_runtime(
            snapshot,
            config,
            replay,
            &security,
            &descriptors,
            &mut kcalls,
        )?;
        (a, b, c, d, Vec::new())
    };

    let helper = SecurityModuleHelperTableV2::canonical();

    let modules = policies
        .into_iter()
        .chain(security)
        .map(|module| super::execution_image::RuntimeModule {
            module_id: module.metadata.module_id,
            module_kind: module.metadata.module_kind,
            abi_version: fixed_module_abi_version(&module.metadata),
            image_offset: module.image_offset,
            entry_offset: module.primary_entry_offset,
            exported_entries: module.exported_entries,
            required_hcalls: module.required_hcalls,
            required_services: module.required_services,
            stack_budget: module.metadata.stack_budget,
            trace_requirement: module.metadata.trace_requirement,
            image: module.image,
            executable_pages: module.executable_pages,
        })
        .chain(
            functions
                .into_iter()
                .map(|module| super::execution_image::RuntimeModule {
                    module_id: module.metadata.module_id,
                    module_kind: KERNEL_MODULE_KIND_FUNCTION,
                    abi_version: FUNCTION_MODULE_ABI_V1,
                    image_offset: module.image_offset,
                    entry_offset: module.primary_entry_offset,
                    exported_entries: module.exported_entries,
                    required_hcalls: module.required_hcalls,
                    required_services: module.required_services,
                    stack_budget: module.metadata.stack_budget,
                    trace_requirement: module.metadata.trace_requirement,
                    image: module.image,
                    executable_pages: module.executable_pages,
                }),
        )
        .collect::<Vec<_>>()
        .into();
    super::execution_image::encode_profile(
        snapshot.object_version,
        config.trace_level,
        digest_ref(&digests, kernel_digest)?,
        &descriptors,
        &digests,
        &policy_rows,
        &kcalls,
        &function_abis,
        &kcall_security,
        &system_hooks,
        &active_errors,
        helper,
        costs,
        resources,
        object_types,
        &module_configs,
        &config_bytes,
        modules,
        &providers,
    )?
    .with_selected_kernel_reusing(&kernel_artifact.content, previous)
    .map_err(invalid)
}

fn active_error_rows(
    snapshot: &KernelConfigSnapshot,
    config: kernel_config::KernelDomainConfigV2,
    replay: ReplayPlanV1<'_>,
) -> Result<Vec<ErrorCodeRuntimeEntryV1>, ChainError> {
    let mut rows = Vec::new();
    for index in 0..config.error_codes.count {
        if !replay
            .row_is_active(ReplayTableKindV1::ErrorCodes, index)
            .map_err(|error| invalid(format!("cannot replay Stable V1 errors: {error:?}")))?
        {
            continue;
        }
        let row = kernel_config::activated_error_code_at(&snapshot.encoded, config, index)
            .ok_or_else(|| invalid("Stable V1 active error row cannot be decoded"))?;
        rows.push(ErrorCodeRuntimeEntryV1 {
            error_code: row.error_code,
            error_class: row.error_class,
            message_ref: row.message_ref,
        });
    }
    // The ledger is append-only; only the derived lookup table is canonical.
    rows.sort_unstable_by_key(|row| row.error_code);
    Ok(rows)
}

fn prepare_fixed_modules(
    referenced_artifacts: &[Artifact],
    snapshot: &KernelConfigSnapshot,
    config: kernel_config::KernelDomainConfigV2,
    replay: ReplayPlanV1<'_>,
    compatibility: artifact::KernelReleaseCompatibilityV1,
    kind: u32,
    code_cache: Option<&super::execution_code::ModuleCodeCache>,
) -> Result<Vec<PreparedFixedModule>, ChainError> {
    let mut modules = Vec::new();
    let policy = kind == KERNEL_MODULE_KIND_POLICY;
    let count = if policy {
        config.policy_modules.count
    } else {
        config.security_modules.count
    };
    for activation_index in 0..count {
        if !policy
            && !replay
                .row_is_active(ReplayTableKindV1::SecurityModules, activation_index)
                .map_err(|error| {
                    invalid(format!(
                        "cannot replay Stable V1 fixed module modules: {error:?}"
                    ))
                })?
        {
            continue;
        }
        let module_ref = if policy {
            kernel_config::policy_module_at(&snapshot.encoded, config, activation_index)
                .map(|row| row.module_ref)
        } else {
            kernel_config::security_module_at(&snapshot.encoded, config, activation_index)
                .map(|row| row.module_ref)
        }
        .ok_or_else(|| invalid("Stable V1 module activation cannot be decoded"))?;
        if module_ref.artifact_version != 1 {
            return Err(invalid(
                "Stable V1 fixed module ModuleRef must select immutable version 1",
            ));
        }
        let module_artifact = referenced_artifacts
            .iter()
            .find(|candidate| candidate.id == module_ref.artifact_id)
            .ok_or_else(|| {
                invalid("Stable V1 fixed module artifact is absent from the frozen package")
            })?;
        if module_artifact.kind
            != (if policy {
                ArtifactKind::PolicyModule
            } else {
                ArtifactKind::SecurityModule
            })
            || module_artifact.format != ArtifactFormat::TxPlaneArtifactV1
        {
            return Err(invalid(
                "Stable V1 fixed module ModuleRef resolved to the wrong artifact kind",
            ));
        }
        let metadata =
            artifact::validate_module_artifact(&module_artifact.content).map_err(|error| {
                invalid(format!("invalid Stable V1 fixed module artifact: {error:?}"))
            })?;
        crate::module_admission::validate_stack_budget(&metadata)?;
        if !txplane_abi::suite::stable_v1::accepts_module_requirement(
            metadata.abi_requirement,
            kind == KERNEL_MODULE_KIND_SECURITY,
        ) {
            return Err(invalid("module does not declare Stable ABI V1"));
        }
        if metadata.module_kind != kind
            || metadata.module_id == 0
            || metadata.module_id == ARTIFACT_INVALID_ID_V1
            || metadata.trace_requirement < TRACE_REQUIREMENT_EFFECT
            || metadata.trace_requirement > config.trace_level
            || !compatibility.supports(metadata.abi_requirement)
        {
            return Err(invalid(
                "Stable V1 fixed module metadata is not admitted by the active kernel",
            ));
        }
        let header = ArtifactObjectHeaderV1::from_le_bytes(&module_artifact.content)
            .ok_or_else(|| invalid("Stable V1 fixed module artifact header is absent"))?;
        let payload_end = header
            .payload_offset
            .checked_add(header.payload_length)
            .ok_or_else(|| invalid("Stable V1 fixed module payload range wraps"))?;
        let payload = module_artifact
            .content
            .get(header.payload_offset as usize..payload_end as usize)
            .ok_or_else(|| invalid("Stable V1 fixed module payload is out of range"))?;
        let linked = super::execution_code::load(payload, code_cache)?;
        let elf = &linked.elf;
        let image = std::sync::Arc::clone(&linked.image);
        let elf_entry = linked.entry;
        let primary = artifact::primary_module_export(&module_artifact.content, metadata)
            .ok_or_else(|| invalid("Stable V1 fixed module artifact has no primary export"))?;
        if primary.entry_offset != elf_entry
            || !module_offset_is_executable(&elf, primary.entry_offset)
        {
            return Err(invalid(
                "Stable V1 fixed module primary export is not the executable ELF entry",
            ));
        }
        modules.push(PreparedFixedModule {
            executable_pages: std::sync::Arc::clone(&linked.executable_pages),
            activation_index,
            metadata,
            digest: canonical_module_digest(&image, 0, &[]),
            image,
            image_offset: 0,
            primary_entry_offset: primary.entry_offset,
            exported_entries: collect_module_exports(&module_artifact.content, metadata, elf)?,
            required_hcalls: read_module_hcalls(&module_artifact.content, metadata)?,
            required_services: read_module_services(&module_artifact.content, metadata)?,
            configs: read_security_configs(&module_artifact.content, metadata)?,
            fact_mask: if kind == KERNEL_MODULE_KIND_SECURITY {
                txplane_kernel_module::security_exports::parse_module_fact_needs(
                    payload,
                    metadata.security_hook_mask,
                    fixed_module_abi_version(&metadata) == 4,
                )
                .map_err(invalid)?
            } else {
                None
            },
        });
    }
    Ok(modules)
}

/// Read all exports from the canonical metadata, including those outside the active hook/KCALL bindings.
fn collect_module_exports(
    bytes: &[u8],
    metadata: ModuleArtifactMetadataV2,
    elf: &ElfFile,
) -> Result<std::sync::Arc<[u32]>, ChainError> {
    if metadata.export_table.count as usize > txplane_abi::support::rv32_verify::MAX_ENTRIES {
        return Err(invalid("module export analysis limit exceeded"));
    }
    let mut entries = Vec::new();
    for index in 0..metadata.export_table.count {
        let export = artifact::module_export_at(bytes, metadata, index)
            .ok_or_else(|| invalid("module export cannot be decoded"))?;
        if !module_offset_is_executable(elf, export.entry_offset) {
            return Err(invalid("module export is outside executable code"));
        }
        entries.push(export.entry_offset);
    }
    entries.sort_unstable();
    entries.dedup();
    Ok(entries.into())
}

fn read_module_hcalls(
    bytes: &[u8],
    metadata: ModuleArtifactMetadataV2,
) -> Result<std::sync::Arc<[artifact::HCallRequirementV1]>, ChainError> {
    (0..metadata.hcall_requirement_table.count)
        .map(|index| {
            artifact::module_hcall_requirement_at(bytes, metadata, index)
                .ok_or_else(|| invalid("Stable V1 module HCALL requirement cannot be decoded"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Into::into)
}

fn read_security_configs(
    bytes: &[u8],
    metadata: ModuleArtifactMetadataV2,
) -> Result<Vec<Vec<u8>>, ChainError> {
    let mut configs = Vec::new();
    for index in 0..metadata.config_table.count {
        let row_offset = index
            .checked_mul(metadata.config_table.entry_size)
            .and_then(|offset| metadata.config_table.offset.checked_add(offset))
            .ok_or_else(|| invalid("Stable V1 SECURITY config-table offset wraps"))?;
        let row = artifact::ModuleConfigEntryV1::from_le_bytes(
            bytes
                .get(row_offset as usize..)
                .ok_or_else(|| invalid("Stable V1 SECURITY config row is out of range"))?,
        )
        .ok_or_else(|| invalid("Stable V1 SECURITY config row cannot be decoded"))?;
        let end = row
            .offset
            .checked_add(row.length)
            .ok_or_else(|| invalid("Stable V1 SECURITY config span wraps"))?;
        configs.push(
            bytes
                .get(row.offset as usize..end as usize)
                .ok_or_else(|| invalid("Stable V1 SECURITY config span is out of range"))?
                .to_vec(),
        );
    }
    Ok(configs)
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn project_provider_runtime(
    snapshot: &KernelConfigSnapshot,
    config: kernel_config::KernelDomainConfigV2,
    replay: ReplayPlanV1<'_>,
    modules: &[PreparedFixedModule],
    descriptors: &[KernelModuleDescriptorV1],
    kcalls: &mut [KCallTableEntryV2],
    builtins: &[kernel_config::SecurityBuiltinViewV4<'_>],
    kernel_artifact: &[u8],
) -> Result<
    (
        Vec<KCallSecurityRuntimeEntryV1>,
        Vec<SystemHookRuntimeEntryV1>,
        Vec<ModuleConfigRuntimeEntryV1>,
        Vec<u8>,
        Vec<txplane_abi::suite::stable_v1::hook::provider::SecurityProviderV1>,
    ),
    ChainError,
> {
    use txplane_abi::suite::stable_v1::hook::provider::*;
    let exports =
        super::security_providers::load_builtin_exports(kernel_artifact).map_err(invalid)?;
    let mut prepared = Vec::new();
    for module in modules {
        if fixed_module_abi_version(&module.metadata) != 4 {
            return Err(invalid("V6 providers cannot mix invocation ABI3 and ABI4"));
        }
        let activation =
            kernel_config::security_module_at(&snapshot.encoded, config, module.activation_index)
                .ok_or_else(|| invalid("missing SECURITY activation"))?;
        let mut values = vec![Vec::new()]; // config index zero is the declared empty configuration
        values.extend(module.configs.iter().cloned());
        prepared.push((
            SecurityProviderV1 {
                version: 1,
                row_size: 64,
                module_id: module.metadata.module_id,
                provider_kind: SECURITY_MODULE,
                module_descriptor_ref: security_descriptor_ref(
                    modules,
                    descriptors,
                    module.activation_index,
                )?,
                abi_version: 4,
                hook_mask: module.metadata.security_hook_mask,
                fact_mask: module
                    .fact_mask
                    .ok_or_else(|| invalid("ABI4 module has no facts declaration"))?,
                rule_contract_version: 1,
                contract_selectable: u32::from(activation.is_contract_selectable()),
                config_schema_version: 1,
                semantic_position: SEMANTIC_KERNEL_MODULE,
                ..Default::default()
            },
            values,
        ));
    }
    for builtin in builtins {
        let activation = builtin.activation;
        let export = exports
            .exports
            .iter()
            .find(|e| e.module_id == activation.module_id)
            .ok_or_else(|| invalid("builtin absent from selected KernelRelease"))?;
        if export.rule_contract_version != activation.rule_contract_version
            || activation.contract_selectable > export.contract_selectable
        {
            return Err(invalid(
                "builtin activation exceeds KernelRelease declaration",
            ));
        }
        let allowed_errors = exports
            .error_codes
            .get(
                export.error_code_first as usize
                    ..(export.error_code_first + export.error_code_count) as usize,
            )
            .ok_or_else(|| invalid("invalid builtin error range"))?;
        if builtin
            .error_codes()
            .any(|e| !allowed_errors.contains(&e.error_code))
            || allowed_errors
                .iter()
                .any(|code| !builtin.error_codes().any(|e| e.error_code == *code))
        {
            return Err(invalid(
                "builtin errors must match KernelRelease declaration",
            ));
        }
        let values = builtin.configs().map(|v| v.to_vec()).collect::<Vec<_>>();
        if values.iter().any(|v| {
            v.len() < export.config_min_bytes as usize || v.len() > export.config_max_bytes as usize
        }) {
            return Err(invalid(
                "builtin config violates KernelRelease schema bounds",
            ));
        }
        prepared.push((
            SecurityProviderV1 {
                version: 1,
                row_size: 64,
                module_id: activation.module_id,
                provider_kind: KERNEL_BUILTIN,
                module_descriptor_ref: 0,
                abi_version: 4,
                hook_mask: export.hook_mask,
                fact_mask: export.fact_mask,
                rule_contract_version: export.rule_contract_version,
                contract_selectable: activation.contract_selectable,
                config_schema_version: export.config_schema_version,
                semantic_position: export.semantic_position,
                ..Default::default()
            },
            values,
        ));
    }
    prepared.sort_by_key(|(p, _)| p.module_id);
    if prepared
        .windows(2)
        .any(|p| p[0].0.module_id == p[1].0.module_id)
    {
        return Err(invalid("duplicate SECURITY provider ModuleID"));
    }
    let mut providers = Vec::new();
    let mut config_rows = Vec::new();
    let mut config_bytes = Vec::new();
    for (mut provider, values) in prepared {
        provider.config_count = checked_count(values.len(), "provider config count")?;
        if !values.is_empty() {
            provider.config_first = checked_count(config_rows.len(), "provider config start")?;
            if config_bytes.is_empty() {
                config_bytes.resize(4, 0);
            }
        }
        for value in values {
            config_bytes.resize((config_bytes.len() + 3) & !3, 0);
            config_rows.push(ModuleConfigRuntimeEntryV1 {
                offset: checked_count(config_bytes.len(), "provider config offset")?,
                length: checked_count(value.len(), "provider config length")?,
            });
            config_bytes.extend(value);
        }
        providers.push(provider);
    }
    let resolve = |id: u32, local_config: u32| -> Result<(u32, u32), ChainError> {
        let index = providers
            .binary_search_by_key(&id, |p| p.module_id)
            .map_err(|_| invalid("binding selects absent provider"))?;
        let p = &providers[index];
        if local_config >= p.config_count {
            return Err(invalid("binding config outside provider directory"));
        }
        Ok((index as u32 + 1, p.config_first + local_config + 1))
    };
    let module_id = |activation_index: u32| -> Result<u32, ChainError> {
        modules
            .iter()
            .find(|m| m.activation_index == activation_index)
            .map(|m| m.metadata.module_id)
            .ok_or_else(|| invalid("binding selects inactive module"))
    };
    // Preserve global governance append order, including equal-height mixed
    // providers. Activation height filters rows; it does not reorder bindings.
    let updates: Vec<_> = config
        .ordered_security_updates(&snapshot.encoded, u64::MAX)
        .map_err(|e| invalid(format!("{e:?}")))?
        .collect();
    let rank = |index: u32, system: bool| -> usize {
        updates
            .iter()
            .position(|update| match update {
                kernel_config::SecurityConfigUpdateV4::Scheduled { update, .. } => {
                    let (first, count) = if system {
                        (update.system_hook_first, update.system_hook_count)
                    } else {
                        (update.kcall_security_first, update.kcall_security_count)
                    };
                    index >= first && index - first < count
                }
                _ => false,
            })
            .map_or(0, |i| i + 1)
    };
    let mut ranked_kcalls = Vec::new();
    let mut ranked_system = Vec::new();
    for index in 0..config.kcall_security.count {
        if !replay
            .row_is_active(ReplayTableKindV1::KCallSecurity, index)
            .map_err(|e| invalid(format!("{e:?}")))?
        {
            continue;
        }
        let b = kernel_config::kcall_security_at(&snapshot.encoded, config, index)
            .ok_or_else(|| invalid("invalid KCALL binding"))?;
        let (provider, config_ref) =
            resolve(module_id(b.security_module_index)?, b.module_config_index)?;
        ranked_kcalls.push((
            rank(index, false),
            b.kcall_id,
            KCallSecurityRuntimeEntryV1 {
                module_descriptor_ref: provider,
                module_config_ref: config_ref,
            },
        ));
    }
    for index in 0..config.system_hooks.count {
        if !replay
            .row_is_active(ReplayTableKindV1::SystemHooks, index)
            .map_err(|e| invalid(format!("{e:?}")))?
        {
            continue;
        }
        let b = kernel_config::system_hook_at(&snapshot.encoded, config, index)
            .ok_or_else(|| invalid("invalid system binding"))?;
        let (provider, config_ref) =
            resolve(module_id(b.security_module_index)?, b.module_config_index)?;
        ranked_system.push((
            rank(index, true),
            SystemHookRuntimeEntryV1 {
                event_kind: b.event_kind,
                module_descriptor_ref: provider,
                module_config_ref: config_ref,
            },
        ));
    }
    for (index, update) in updates.iter().enumerate() {
        let kernel_config::SecurityConfigUpdateV4::Builtin(builtin) = update else {
            continue;
        };
        if builtin.activate_at_height > snapshot.block_height {
            continue;
        }
        for b in builtin.kcall_bindings() {
            let (provider, config_ref) =
                resolve(builtin.activation.module_id, b.module_config_index)?;
            ranked_kcalls.push((
                index + 1,
                b.kcall_id,
                KCallSecurityRuntimeEntryV1 {
                    module_descriptor_ref: provider,
                    module_config_ref: config_ref,
                },
            ));
        }
        for b in builtin.system_hooks() {
            let (provider, config_ref) =
                resolve(builtin.activation.module_id, b.module_config_index)?;
            ranked_system.push((
                index + 1,
                SystemHookRuntimeEntryV1 {
                    event_kind: b.event_kind,
                    module_descriptor_ref: provider,
                    module_config_ref: config_ref,
                },
            ));
        }
    }
    // Stable sorting keeps wire order within each governance batch.
    ranked_kcalls.sort_by_key(|row| row.0);
    ranked_system.sort_by_key(|row| row.0);
    let pending_kcalls: Vec<_> = ranked_kcalls
        .into_iter()
        .map(|(_, id, row)| (id, row))
        .collect();
    let mut system: Vec<_> = ranked_system.into_iter().map(|(_, row)| row).collect();
    let mut security = Vec::new();
    for kcall in kcalls.iter_mut() {
        let first = security.len();
        security.extend(
            pending_kcalls
                .iter()
                .filter(|(id, _)| *id == kcall.kcall_id)
                .map(|(_, row)| *row),
        );
        let count = security.len() - first;
        if count > 0 {
            kcall.security_first = checked_count(first, "provider binding start")?;
            kcall.security_count = checked_count(count, "provider binding count")?;
        }
    }
    if security.len() != pending_kcalls.len() {
        return Err(invalid("provider binding targets absent KCALL"));
    }
    system.sort_by_key(|row| row.event_kind);
    Ok((security, system, config_rows, config_bytes, providers))
}

fn project_security_runtime(
    snapshot: &KernelConfigSnapshot,
    config: kernel_config::KernelDomainConfigV2,
    replay: ReplayPlanV1<'_>,
    modules: &[PreparedFixedModule],
    descriptors: &[KernelModuleDescriptorV1],
    kcalls: &mut [KCallTableEntryV2],
) -> Result<
    (
        Vec<KCallSecurityRuntimeEntryV1>,
        Vec<SystemHookRuntimeEntryV1>,
        Vec<ModuleConfigRuntimeEntryV1>,
        Vec<u8>,
    ),
    ChainError,
> {
    let mut security_rows = Vec::new();
    let mut config_keys = Vec::new();
    let mut config_rows = Vec::new();
    let mut config_bytes = vec![0; 4];
    let mut active_binding_count = 0usize;
    for kcall in kcalls {
        let first = security_rows.len();
        for index in 0..config.kcall_security.count {
            if !replay
                .row_is_active(ReplayTableKindV1::KCallSecurity, index)
                .map_err(|error| {
                    invalid(format!("cannot replay Stable V1 KCALL security: {error:?}"))
                })?
            {
                continue;
            }
            let binding = kernel_config::kcall_security_at(&snapshot.encoded, config, index)
                .ok_or_else(|| invalid("Stable V1 KCALL security row cannot be decoded"))?;
            if binding.kcall_id != kcall.kcall_id {
                continue;
            }
            active_binding_count += 1;
            security_rows.push(KCallSecurityRuntimeEntryV1 {
                module_descriptor_ref: security_descriptor_ref(
                    modules,
                    descriptors,
                    binding.security_module_index,
                )?,
                module_config_ref: project_module_config(
                    modules,
                    binding.security_module_index,
                    binding.module_config_index,
                    &mut config_keys,
                    &mut config_rows,
                    &mut config_bytes,
                )?,
            });
        }
        let count = security_rows.len() - first;
        if count != 0 {
            kcall.security_first = checked_count(first, "KCALL security offset")?;
            kcall.security_count = checked_count(count, "KCALL security slice")?;
        }
    }
    let expected_active = active_row_count(
        replay,
        ReplayTableKindV1::KCallSecurity,
        config.kcall_security.count,
    )?;
    if active_binding_count != expected_active {
        return Err(invalid(
            "Stable V1 active KCALL security binding targets no active KCALL",
        ));
    }

    let mut system_rows = Vec::new();
    for index in 0..config.system_hooks.count {
        if !replay
            .row_is_active(ReplayTableKindV1::SystemHooks, index)
            .map_err(|error| invalid(format!("cannot replay Stable V1 system hooks: {error:?}")))?
        {
            continue;
        }
        let binding = kernel_config::system_hook_at(&snapshot.encoded, config, index)
            .ok_or_else(|| invalid("Stable V1 system-hook row cannot be decoded"))?;
        system_rows.push(SystemHookRuntimeEntryV1 {
            event_kind: binding.event_kind,
            module_descriptor_ref: security_descriptor_ref(
                modules,
                descriptors,
                binding.security_module_index,
            )?,
            module_config_ref: project_module_config(
                modules,
                binding.security_module_index,
                binding.module_config_index,
                &mut config_keys,
                &mut config_rows,
                &mut config_bytes,
            )?,
        });
    }
    system_rows.sort_by_key(|row| row.event_kind);
    let aligned = config_bytes
        .len()
        .checked_add(3)
        .map(|length| length & !3)
        .ok_or_else(|| invalid("Stable V1 config span alignment wraps"))?;
    config_bytes.resize(aligned, 0);
    Ok((security_rows, system_rows, config_rows, config_bytes))
}

fn active_row_count(
    replay: ReplayPlanV1<'_>,
    table: ReplayTableKindV1,
    count: u32,
) -> Result<usize, ChainError> {
    let mut active = 0usize;
    for index in 0..count {
        if replay
            .row_is_active(table, index)
            .map_err(|error| invalid(format!("cannot replay Stable V1 table: {error:?}")))?
        {
            active += 1;
        }
    }
    Ok(active)
}

fn security_descriptor_ref(
    modules: &[PreparedFixedModule],
    descriptors: &[KernelModuleDescriptorV1],
    activation_index: u32,
) -> Result<u32, ChainError> {
    let module_id = modules
        .iter()
        .find(|module| module.activation_index == activation_index)
        .map(|module| module.metadata.module_id)
        .ok_or_else(|| invalid("Stable V1 security binding selects an inactive module"))?;
    let index = descriptors
        .binary_search_by_key(&module_id, |descriptor| descriptor.module_id)
        .map_err(|_| invalid("Stable V1 security descriptor is absent"))?;
    u32::try_from(index + 1).map_err(|_| invalid("Stable V1 descriptor reference exceeds u32"))
}

fn project_module_config(
    modules: &[PreparedFixedModule],
    activation_index: u32,
    config_index: u32,
    keys: &mut Vec<(u32, u32)>,
    rows: &mut Vec<ModuleConfigRuntimeEntryV1>,
    bytes: &mut Vec<u8>,
) -> Result<u32, ChainError> {
    if config_index == 0 {
        return Ok(0);
    }
    let key = (activation_index, config_index);
    if let Some(index) = keys.iter().position(|candidate| *candidate == key) {
        return u32::try_from(index + 1)
            .map_err(|_| invalid("Stable V1 module-config reference exceeds u32"));
    }
    let module = modules
        .iter()
        .find(|module| module.activation_index == activation_index)
        .ok_or_else(|| invalid("Stable V1 module config selects an inactive SECURITY module"))?;
    let config = module
        .configs
        .get((config_index - 1) as usize)
        .ok_or_else(|| invalid("Stable V1 module config index is out of range"))?;
    let aligned = bytes
        .len()
        .checked_add(3)
        .map(|length| length & !3)
        .ok_or_else(|| invalid("Stable V1 module config alignment wraps"))?;
    bytes.resize(aligned, 0);
    let offset = u32::try_from(bytes.len())
        .map_err(|_| invalid("Stable V1 module config offset exceeds u32"))?;
    let length = u32::try_from(config.len())
        .map_err(|_| invalid("Stable V1 module config length exceeds u32"))?;
    bytes.extend_from_slice(config);
    keys.push(key);
    rows.push(ModuleConfigRuntimeEntryV1 { offset, length });
    u32::try_from(rows.len()).map_err(|_| invalid("Stable V1 module-config count exceeds u32"))
}

fn prepare_functions(
    referenced_artifacts: &[Artifact],
    snapshot: &KernelConfigSnapshot,
    config: kernel_config::KernelDomainConfigV2,
    replay: ReplayPlanV1<'_>,
    compatibility: artifact::KernelReleaseCompatibilityV1,
    active_errors: &[ErrorCodeRuntimeEntryV1],
    code_cache: Option<&super::execution_code::ModuleCodeCache>,
) -> Result<Vec<PreparedFunction>, ChainError> {
    let mut modules = Vec::new();
    for module_index in 0..config.function_modules.count {
        if !replay
            .row_is_active(ReplayTableKindV1::FunctionModules, module_index)
            .map_err(|error| {
                invalid(format!("cannot replay Stable V1 FUNCTION modules: {error:?}"))
            })?
        {
            continue;
        }
        let activation = kernel_config::function_module_at(&snapshot.encoded, config, module_index)
            .ok_or_else(|| invalid("Stable V1 FUNCTION activation cannot be decoded"))?;
        if activation.module_ref.artifact_version != 1 {
            return Err(invalid(
                "Stable V1 FUNCTION ModuleRef must select immutable version 1",
            ));
        }
        let artifact = referenced_artifacts
            .iter()
            .find(|candidate| candidate.id == activation.module_ref.artifact_id)
            .ok_or_else(|| {
                invalid("Stable V1 FUNCTION artifact is absent from the frozen package")
            })?;
        if artifact.kind != ArtifactKind::Service
            || artifact.format != ArtifactFormat::TxPlaneArtifactV1
        {
            return Err(invalid(
                "Stable V1 FUNCTION ModuleRef resolved to the wrong artifact kind",
            ));
        }
        let metadata = artifact::validate_module_artifact(&artifact.content)
            .map_err(|error| invalid(format!("invalid Stable V1 FUNCTION artifact: {error:?}")))?;
        crate::module_admission::validate_stack_budget(&metadata)?;
        if metadata.module_kind != KERNEL_MODULE_KIND_FUNCTION
            || !txplane_abi::suite::stable_v1::accepts_module_requirement(
                metadata.abi_requirement,
                false,
            )
            || metadata.module_id == 0
            || metadata.module_id == ARTIFACT_INVALID_ID_V1
            || metadata.trace_requirement < TRACE_REQUIREMENT_EFFECT
            || metadata.trace_requirement > config.trace_level
            || !compatibility.supports(metadata.abi_requirement)
        {
            return Err(invalid(
                "Stable V1 FUNCTION metadata is not admitted by the active kernel",
            ));
        }
        let header = ArtifactObjectHeaderV1::from_le_bytes(&artifact.content)
            .ok_or_else(|| invalid("Stable V1 FUNCTION artifact header is absent"))?;
        let payload_end = header
            .payload_offset
            .checked_add(header.payload_length)
            .ok_or_else(|| invalid("Stable V1 FUNCTION payload range wraps"))?;
        let payload = artifact
            .content
            .get(header.payload_offset as usize..payload_end as usize)
            .ok_or_else(|| invalid("Stable V1 FUNCTION payload is out of range"))?;
        let linked = super::execution_code::load(payload, code_cache)?;
        let elf = &linked.elf;
        let image = std::sync::Arc::clone(&linked.image);
        let elf_entry = linked.entry;
        let primary = artifact::primary_module_export(&artifact.content, metadata)
            .ok_or_else(|| invalid("Stable V1 FUNCTION artifact has no primary export"))?;
        if primary.entry_offset != elf_entry
            || !module_offset_is_executable(&elf, primary.entry_offset)
        {
            return Err(invalid(
                "Stable V1 FUNCTION primary export is not the executable ELF entry",
            ));
        }

        let binding_end = activation
            .kcall_first
            .checked_add(activation.kcall_count)
            .ok_or_else(|| invalid("Stable V1 FUNCTION binding slice wraps"))?;
        if binding_end > config.function_kcalls.count {
            return Err(invalid("Stable V1 FUNCTION binding slice is out of range"));
        }
        let mut bindings = Vec::new();
        for binding_index in activation.kcall_first..binding_end {
            if !replay
                .row_is_active(ReplayTableKindV1::FunctionKCalls, binding_index)
                .map_err(|error| {
                    invalid(format!("cannot replay Stable V1 FUNCTION KCALLs: {error:?}"))
                })?
            {
                return Err(invalid(
                    "active Stable V1 FUNCTION owns an inactive KCALL binding",
                ));
            }
            let binding =
                kernel_config::function_kcall_at(&snapshot.encoded, config, binding_index)
                    .ok_or_else(|| invalid("Stable V1 FUNCTION KCALL binding cannot be decoded"))?;
            if is_builtin_kcall(binding.kcall_id) || binding.kcall_id & 0x8000_0000 != 0 {
                return Err(invalid(
                    "Stable V1 FUNCTION KCALL collides with a reserved call ID",
                ));
            }
            let export = (0..metadata.export_table.count)
                .filter_map(|index| artifact::module_export_at(&artifact.content, metadata, index))
                .find(|export| export.export_id == binding.handler_export_id)
                .filter(|export| export.abi_ref != 0)
                .ok_or_else(|| invalid("Stable V1 FUNCTION KCALL export is absent or untyped"))?;
            if !module_offset_is_executable(&elf, export.entry_offset) {
                return Err(invalid(
                    "Stable V1 FUNCTION KCALL export is outside executable code",
                ));
            }
            let abi = artifact::function_kcall_abi_for_export(&artifact.content, metadata, export)
                .ok_or_else(|| invalid("Stable V1 FUNCTION KCALL ABI cannot be decoded"))?;
            bindings.push(PreparedFunctionBinding {
                kcall_id: binding.kcall_id,
                export,
                abi: project_error_slice(&artifact.content, metadata, abi, active_errors)?,
            });
        }
        modules.push(PreparedFunction {
            executable_pages: std::sync::Arc::clone(&linked.executable_pages),
            metadata,
            digest: canonical_module_digest(&image, 0, &[]),
            image,
            image_offset: 0,
            primary_entry_offset: primary.entry_offset,
            exported_entries: collect_module_exports(&artifact.content, metadata, elf)?,
            required_hcalls: read_module_hcalls(&artifact.content, metadata)?,
            required_services: read_module_services(&artifact.content, metadata)?,
            bindings,
        });
    }
    Ok(modules)
}

fn project_error_slice(
    artifact_bytes: &[u8],
    metadata: ModuleArtifactMetadataV2,
    mut abi: FunctionKCallAbiV1,
    active_errors: &[ErrorCodeRuntimeEntryV1],
) -> Result<FunctionKCallAbiV1, ChainError> {
    if abi.error_list_count == 0 {
        abi.error_list_first = 0;
        return Ok(abi);
    }
    let end = abi
        .error_list_end()
        .ok_or_else(|| invalid("Stable V1 FUNCTION error slice wraps"))?;
    let mut codes = (abi.error_list_first..end)
        .map(|index| {
            artifact::module_error_code_at(artifact_bytes, metadata, index)
                .ok_or_else(|| invalid("Stable V1 FUNCTION error slice is out of range"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    codes.sort_unstable();
    let first = active_errors
        .iter()
        .position(|row| row.error_code == codes[0])
        .ok_or_else(|| invalid("Stable V1 FUNCTION error is not active"))?;
    if active_errors
        .get(first..first + codes.len())
        .is_none_or(|rows| {
            rows.iter()
                .map(|row| row.error_code)
                .ne(codes.iter().copied())
        })
    {
        return Err(invalid(
            "Stable V1 FUNCTION errors are not a contiguous active Profile slice",
        ));
    }
    abi.error_list_first =
        u32::try_from(first).map_err(|_| invalid("Stable V1 FUNCTION error index exceeds u32"))?;
    Ok(abi)
}

fn place_module_image(
    image: &[u8],
    executable_pages: &[bool],
    image_offset: &mut u32,
    cursor: u32,
) -> Result<u32, ChainError> {
    *image_offset = cursor;
    let next = cursor
        .checked_add(
            u32::try_from(image.len())
                .map_err(|_| invalid("Stable V1 module image length exceeds u32"))?,
        )
        .and_then(|end| end.checked_add(0xfff))
        .map(|end| end & !0xfff)
        .ok_or_else(|| invalid("Stable V1 module image placement wraps"))?;
    if next > MODULE_IMAGE_POOL_SIZE {
        return Err(invalid(
            "Stable V1 module images exceed the reserved module pool",
        ));
    }
    // Reserve a non-executable page after an executable tail. At the pool
    // boundary no following module can be placed; runtime CFI remains active.
    if next < MODULE_IMAGE_POOL_SIZE && executable_pages.last() == Some(&true) {
        Ok(next + 0x1000)
    } else {
        Ok(next)
    }
}

fn digest_ref(digests: &[[u8; 32]], digest: [u8; 32]) -> Result<u32, ChainError> {
    let index = digests
        .binary_search(&digest)
        .map_err(|_| invalid("Stable V1 code digest is absent from the canonical table"))?;
    u32::try_from(index + 1).map_err(|_| invalid("Stable V1 code digest reference exceeds u32"))
}

fn checked_count(count: usize, label: &str) -> Result<u32, ChainError> {
    u32::try_from(count).map_err(|_| invalid(format!("Stable V1 {label} count exceeds u32")))
}

pub(super) fn referenced_bytes(
    snapshot: &KernelConfigSnapshot,
    reference: ArtifactRefV1,
) -> Result<&[u8], ChainError> {
    let object = snapshot
        .referenced_objects
        .iter()
        .find(|object| object.object_id == reference.artifact_id)
        .ok_or_else(|| invalid("Stable V1 persistent configuration reference is not frozen"))?;
    if object.object_version != reference.artifact_version {
        return Err(invalid(
            "Stable V1 persistent configuration object version does not match its reference",
        ));
    }
    Ok(&object.data)
}

fn validate_rows(bytes: &[u8], row_size: usize, label: &str) -> Result<(), ChainError> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(row_size) {
        return Err(invalid(format!(
            "Stable V1 {label} object is not a non-empty fixed-row table"
        )));
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    pub(super) static KERNEL_PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn validate_security_helpers_in_kernel_artifact(kernel_artifact: &[u8]) -> Result<(), ChainError> {
    let header = ArtifactObjectHeaderV1::from_le_bytes(kernel_artifact)
        .ok_or_else(|| invalid("Stable V1 Kernel artifact header is absent"))?;
    let payload_end = header
        .payload_offset
        .checked_add(header.payload_length)
        .ok_or_else(|| invalid("Stable V1 Kernel ELF payload range wraps"))?;
    let kernel_elf = kernel_artifact
        .get(header.payload_offset as usize..payload_end as usize)
        .ok_or_else(|| invalid("Stable V1 Kernel ELF payload is out of range"))?;
    #[cfg(test)]
    KERNEL_PARSES.with(|count| count.set(count.get() + 1));
    // E06 cold attestation observes the real parse and helper validation, not
    // the enclosing profile preparation or a cached activation. Keep this
    // guard scoped across errors as well as successful validation.
    #[cfg(feature = "workload-measurement")]
    let _stage = crate::workload_stages::span("vm.kernel_validate_parse");
    let elf = ElfParser::parse_data(kernel_elf)
        .map_err(|error| invalid(format!("parse Stable V1 Kernel ELF: {error}")))?;
    let helper = SecurityModuleHelperTableV2::canonical();
    for offset in [
        helper.ref_len_offset,
        helper.ref_read_offset,
        helper.authority_lookup_offset,
        helper.observe_effect_writes_offset,
    ] {
        let target = KERNEL_BASE
            .checked_add(offset)
            .ok_or_else(|| invalid("Stable V1 helper target address overflows"))?;
        if !module_offset_is_executable(&elf, target) {
            return Err(invalid(format!(
                "Stable V1 helper target 0x{target:08X} is not executable in the active Kernel ELF"
            )));
        }
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> ChainError {
    ChainError::new(ErrorCode::InvalidAbi, message)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::abi::PersistentObjectSnapshot;
    use kernel_config::{
        ActivatedErrorCodeV1, ConfigTableRefV1, KernelDomainConfigV2, ScheduledConfigUpdateV1,
    };
    use txplane_abi::suite::stable_v1::execution_profile::OBJECT_DELETE_OWNER;

    pub(crate) fn candidate_fixture(
        errors: &[u32],
        scheduled: bool,
    ) -> chain_vm_api::RuntimeCandidate {
        // Candidate tests must bind the current source-built layout, never the
        // archived Kernel embedded before the incompatible OPT-009 migration.
        let kernel_path = std::env::var_os("TXPLANE_RISCV32_KERNEL")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../kernel/kernel.elf")
            });
        let kernel =
            std::fs::read(kernel_path).expect("build the current Kernel before candidate tests");
        let kernel_artifact =
            crate::runtime_bootstrap::kernel_release_artifact(20, &kernel).unwrap();
        let mut config = KernelDomainConfigV2 {
            base_kernel_release_ref: artifact::KernelReleaseRefV1::new(20, 1),
            cost_schedule_ref: artifact::ArtifactRefV1::new(30, 0),
            resource_limits_ref: artifact::ArtifactRefV1::new(31, 0),
            object_type_directory_ref: artifact::ArtifactRefV1::new(32, 0),
            ..Default::default()
        };
        let error_bytes = errors
            .iter()
            .flat_map(|&error_code| {
                ActivatedErrorCodeV1 {
                    error_code,
                    error_class: 1,
                    message_ref: 0,
                }
                .to_le_bytes()
            })
            .collect::<Vec<_>>();
        let mut schedules = Vec::new();
        let mut cursor = KernelDomainConfigV2::BYTE_LEN;
        if scheduled {
            let mut update = ScheduledConfigUpdateV1::with_height(10);
            update.error_count = errors.len() as u32;
            schedules.extend_from_slice(&update.to_le_bytes());
            config.scheduled_updates = ConfigTableRefV1::new(
                cursor as u32,
                1,
                1,
                ScheduledConfigUpdateV1::BYTE_LEN as u32,
            );
            cursor += schedules.len();
        }
        if !errors.is_empty() {
            config.error_codes = ConfigTableRefV1::new(
                cursor as u32,
                errors.len() as u32,
                errors.len() as u32,
                ActivatedErrorCodeV1::BYTE_LEN as u32,
            );
            cursor += error_bytes.len();
        }
        config.total_size = cursor as u32;
        let mut encoded = vec![0; cursor];
        config
            .encode_fixed(
                &mut encoded,
                [&[], &schedules, &[], &[], &[], &[], &[], &error_bytes, &[]],
            )
            .unwrap();
        KernelDomainConfigV2::decode_and_validate(&encoded).unwrap();
        let costs = HostWorkCostEntryV1 {
            cost_key: txplane_abi::suite::stable_v1::execution_profile::COST_KEY_EFFECT_OBSERVE_V1,
            base: 64,
            per_input_unit: 8,
            per_output_byte: 4,
        }
        .to_le_bytes()
        .to_vec();
        let types = ObjectTypeRuntimeEntryV1 {
            object_type_id: 7,
            object_layout_ref: 1,
            owner_access_rights: 3,
            transfer_flags: 0,
            delete_policy: OBJECT_DELETE_OWNER,
            effect_projection: 0,
            max_logical_length: 4096,
            capacity_length: 4096,
        }
        .to_le_bytes()
        .to_vec();
        let referenced_objects = [
            costs,
            ResourceLimitsV1::demo_limits().to_le_bytes().to_vec(),
            types,
        ]
        .into_iter()
        .enumerate()
        .map(|(i, data)| PersistentObjectSnapshot {
            object_id: 30 + i as u64,
            object_version: 0,
            object_type_id: 7,
            data,
        })
        .collect();
        chain_vm_api::RuntimeCandidate {
            activate_at_height: 9,
            config: KernelConfigSnapshot {
                object_id: 40,
                object_version: 0,
                block_height: 9,
                encoded,
                referenced_objects,
            },
            kernel_artifact,
            referenced_artifacts: Vec::new(),
        }
    }

    #[test]
    #[cfg(feature = "workload-measurement")]
    fn kernel_parse_probe_closes_on_invalid_elf() {
        use crate::workload_stages::{self as stages, Session};
        use std::time::Instant;

        let candidate = candidate_fixture(&[], false);
        let mut content = candidate.kernel_artifact.content.to_vec();
        let header = ArtifactObjectHeaderV1::from_le_bytes(&content).unwrap();
        content[header.payload_offset as usize] ^= 1;
        let session = Session::start();
        let clock = Instant::now();
        stages::begin(clock);
        {
            let _profile = stages::span("vm.profile_prepare");
            assert!(validate_security_helpers_in_kernel_artifact(&content).is_err());
        }
        stages::finish(1, 0, u64::try_from(clock.elapsed().as_nanos()).unwrap());
        let rows = serde_json::to_value(session.finish()).unwrap();
        assert!(rows[0]["error"].is_null());
        let spans = rows[0]["spans"].as_array().unwrap();
        let parse = spans
            .iter()
            .find(|s| s["name"] == "vm.kernel_validate_parse")
            .expect("failed parsing must retain a closed observation");
        assert_eq!(parse["parent_span_id"], 0);
        assert!(parse["end_ns"].as_u64().unwrap() >= parse["start_ns"].as_u64().unwrap());
    }

    #[test]
    fn module_placement_reserves_executable_tail_gaps_and_checks_capacity() {
        let mut offset = 0;
        for len in [8usize, 4096, 4097, 8192] {
            let image = vec![0; len];
            let pages = len.div_ceil(4096);
            assert_eq!(
                place_module_image(&image, &vec![true; pages], &mut offset, 0).unwrap(),
                (pages as u32 + 1) * 4096
            );
            assert_eq!(offset, 0);
        }
        assert_eq!(
            place_module_image(&vec![0; 8192], &[true, false], &mut offset, 0).unwrap(),
            8192
        );
        assert!(
            place_module_image(&[0; 8], &[true], &mut offset, MODULE_IMAGE_POOL_SIZE)
                .is_err()
        );
        assert_eq!(
            place_module_image(
                &[0; 4096],
                &[true],
                &mut offset,
                MODULE_IMAGE_POOL_SIZE - 4096
            )
            .unwrap(),
            MODULE_IMAGE_POOL_SIZE
        );
    }

    #[test]
    fn fixed_row_tables_reject_empty_and_partial_rows() {
        assert!(validate_rows(&[], 16, "cost schedule").is_err());
        assert!(validate_rows(&[0; 15], 16, "cost schedule").is_err());
        assert!(validate_rows(&[0; 16], 16, "cost schedule").is_ok());
    }

    #[test]
    fn runtime_errors_are_sorted_independently_of_ledger_append_order() {
        let derive = |codes: &[u32]| {
            let candidate = candidate_fixture(codes, false);
            derive_runtime_from_parts(&candidate.config, &candidate.kernel_artifact, &[]).unwrap()
        };
        assert_eq!(derive(&[60002, 60001]), derive(&[60001, 60002]));
        let mut candidate = candidate_fixture(&[60002, 60001], true);
        candidate.config.block_height = 10;
        assert_eq!(
            derive_runtime_from_parts(&candidate.config, &candidate.kernel_artifact, &[]).unwrap(),
            derive(&[60001, 60002])
        );
    }

    #[test]
    fn function_error_projection_rebases_sorted_slice_without_widening() {
        let metadata = ModuleArtifactMetadataV2 {
            error_code_table: artifact::ArtifactTableRefV1::new(4, 2, 4),
            ..Default::default()
        };
        let bytes = [0u32, 60002, 60001]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        let abi = FunctionKCallAbiV1 {
            error_list_count: 2,
            ..Default::default()
        };
        let rows = |codes: &[u32]| {
            codes
                .iter()
                .map(|&error_code| ErrorCodeRuntimeEntryV1 {
                    error_code,
                    error_class: 1,
                    message_ref: 0,
                })
                .collect::<Vec<_>>()
        };
        let projected =
            project_error_slice(&bytes, metadata, abi, &rows(&[50000, 60001, 60002])).unwrap();
        assert_eq!(projected.error_list_first, 1);
        assert_eq!(projected.error_list_count, 2);
        assert!(project_error_slice(&bytes, metadata, abi, &rows(&[60002])).is_err());
        let bytes = [0u32, 60003, 60001]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        assert!(project_error_slice(&bytes, metadata, abi, &rows(&[60001, 60002, 60003])).is_err());
    }
}

fn read_module_services(
    bytes: &[u8],
    metadata: artifact::ModuleArtifactMetadataV2,
) -> Result<
    std::sync::Arc<[txplane_abi::suite::stable_v1::context::object_services::ServiceImportV1]>,
    ChainError,
> {
    (0..metadata.service_requirement_table.count)
        .map(|i| {
            artifact::module_service_import_at(bytes, metadata, i)
                .ok_or_else(|| invalid("invalid Core import"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Into::into)
}
