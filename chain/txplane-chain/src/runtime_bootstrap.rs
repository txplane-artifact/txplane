//! Runtime bootstrap helpers used by the standalone demo runners.
//!
//! Production governance persists the same objects through normal chain
//! transactions.  The in-process runners have no genesis file, so they install
//! the minimum equivalent state explicitly before submitting acceptance traffic.

use crate::{
    TransactionRunner,
    abi::{Artifact, ArtifactFormat, ArtifactKind, LedgerObject, OwnerIdentity},
    chain::ledger::{
        GovernanceCapability, KERNEL_CONFIG_OBJECT_TYPE_ID, KernelConfigGenesis,
    },
    error::{ChainError, ErrorCode},
    vm::VmFactory,
};
use txplane_abi::suite::stable_v1::{
    self,
    artifact::{
        ARTIFACT_KIND_KERNEL_RELEASE_V1, ArtifactObjectHeaderV1, ArtifactRefV1,
        KernelReleaseCompatibilityV1, KernelReleaseMetadataV1, KernelReleaseRefV1,
    },
    execution_profile::{
        COST_KEY_EFFECT_OBSERVE_V1, HostWorkCostEntryV1, OBJECT_DELETE_OWNER,
        ObjectTypeRuntimeEntryV1, ResourceLimitsV1,
    },
    kernel_config::TRACE_LEVEL_LINEAGE_V1,
    layout::KERNEL_IMAGE_LAYOUT_V1,
    ledger::{GRANT_READ, GRANT_WRITE},
};

const KERNEL_METADATA_OFFSET: u32 = ArtifactObjectHeaderV1::BYTE_LEN as u32;
const KERNEL_PAYLOAD_OFFSET: u32 =
    KERNEL_METADATA_OFFSET + KernelReleaseMetadataV1::BYTE_LEN as u32;
const ABI_MAJOR_V1: u32 = 1;

/// Capability held by the standalone genesis fixture. Production
/// chains source this value from their persistent genesis configuration.
pub const GOVERNANCE_CAPABILITY_ID: u64 = 0x5355_4954_4534;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootstrapIds {
    pub kernel_artifact: u64,
    pub config_root: u64,
    pub cost_schedule: u64,
    pub resource_limits: u64,
    pub object_type_directory: u64,
}
impl BootstrapIds {
    pub const STANDALONE: Self = Self {
        kernel_artifact: 1,
        config_root: 91,
        cost_schedule: 92,
        resource_limits: 93,
        object_type_directory: 94,
    };
}

const fn abi_version(minor: u16) -> u32 {
    (ABI_MAJOR_V1 << 16) | minor as u32
}

/// Wrap an executable RV32 ELF in the immutable kernel-release object.
pub fn kernel_release_artifact(id: u64, elf: &[u8]) -> Result<Artifact, ChainError> {
    let mut compatibility = kernel_compatibility();
    compatibility.hook_abi = kernel_hook_abi_from_elf(elf, compatibility.hook_abi)?;
    kernel_release_artifact_with_compatibility(id, elf, compatibility)
}

/// Capability is part of the selected ELF, never inferred from module requests.
/// Historical test fixtures without ELF payload keep their explicit legacy ABI.
pub fn kernel_hook_abi_from_elf(elf: &[u8], legacy: u32) -> Result<u32, ChainError> {
    if !elf.starts_with(b"\x7fELF") {
        return Ok(legacy);
    }
    let section = txplane_kernel_module::security_exports::unique_metadata_section(
        elf,
        txplane_abi::suite::stable_v1::hook::provider::KERNEL_SECURITY_ABI_SECTION,
    )
    .map_err(|e| {
        ChainError::new(
            ErrorCode::InvalidAbi,
            format!("Kernel SECURITY ABI declaration: {e}"),
        )
    })?;
    match section {
        None => Ok(legacy),
        Some(bytes) if bytes == [4u32.to_le_bytes(), 0x0001_0009u32.to_le_bytes()].concat() => {
            Ok(0x0001_0009)
        }
        Some(_) => Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "unknown Kernel SECURITY ABI declaration",
        )),
    }
}

/// Wrap an executable RV32 ELF with an explicit compatibility declaration.
/// Used by governance admission tests; production callers normally use
/// [`kernel_release_artifact`].
pub fn kernel_release_artifact_with_compatibility(
    id: u64,
    elf: &[u8],
    compatibility: KernelReleaseCompatibilityV1,
) -> Result<Artifact, ChainError> {
    if elf.is_empty() {
        return Err(ChainError::new(
            ErrorCode::ArtifactNotFound,
            "kernel ELF is empty",
        ));
    }
    let payload_length = u32::try_from(elf.len()).map_err(|_| {
        ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            "kernel ELF exceeds the artifact size limit",
        )
    })?;
    let unaligned_total = KERNEL_PAYLOAD_OFFSET
        .checked_add(payload_length)
        .ok_or_else(|| {
            ChainError::new(
                ErrorCode::ResourceLimitExceeded,
                "kernel artifact size wraps",
            )
        })?;
    let total_size = unaligned_total
        .checked_add(3)
        .map(|size| size & !3)
        .ok_or_else(|| {
            ChainError::new(
                ErrorCode::ResourceLimitExceeded,
                "kernel artifact alignment wraps",
            )
        })?;
    let header = ArtifactObjectHeaderV1::new(
        ARTIFACT_KIND_KERNEL_RELEASE_V1,
        total_size,
        KERNEL_METADATA_OFFSET,
        KernelReleaseMetadataV1::BYTE_LEN as u32,
        KERNEL_PAYLOAD_OFFSET,
        payload_length,
    );
    let metadata = KernelReleaseMetadataV1 {
        metadata_version: KernelReleaseMetadataV1::VERSION,
        compatibility,
        image_layout: KERNEL_IMAGE_LAYOUT_V1,
    };
    let mut object = vec![0; total_size as usize];
    object[..ArtifactObjectHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
    object[KERNEL_METADATA_OFFSET as usize..KERNEL_PAYLOAD_OFFSET as usize]
        .copy_from_slice(&metadata.to_le_bytes());
    object[KERNEL_PAYLOAD_OFFSET as usize..unaligned_total as usize].copy_from_slice(elf);
    Ok(Artifact::new(
        id,
        ArtifactKind::KernelImage,
        ArtifactFormat::TxPlaneArtifactV1,
        object,
    ))
}

#[must_use]
pub const fn kernel_compatibility() -> KernelReleaseCompatibilityV1 {
    KernelReleaseCompatibilityV1 {
        txplane_abi: abi_version(stable_v1::SUITE_ID as u16),
        kcall_abi: abi_version(stable_v1::KCALL_VERSION),
        hcall_abi: abi_version(stable_v1::HCALL_VERSION),
        hook_abi: abi_version(stable_v1::HOOK_VERSION),
        kernel_module_abi: abi_version(stable_v1::KERNEL_MODULE_VERSION),
    }
}

/// Install the minimum persistent state from which the chain derives
/// execution packages. The transport `ExecutionProfile` must already be active.
pub fn install_kernel_domain<F: VmFactory>(
    runner: &mut TransactionRunner<F>,
    elf: &[u8],
    owner: u64,
    object_type_id: u32,
    ids: BootstrapIds,
) -> Result<(), ChainError> {
    install_kernel_domain_inner(
        runner,
        elf,
        owner,
        object_type_id,
        &[object_type_id],
        ids,
        GovernanceCapability {
            id: 0x5355_4954_4534,
        },
        None,
        TRACE_LEVEL_LINEAGE_V1,
        None,
        None,
    )
}

/// Install genesis with an explicit, canonical object-type directory.
///
/// `storage_object_type_id` is the already-registered Chain type used by the
/// bootstrap objects themselves. `object_type_ids` is the complete set whose
/// runtime delete policy is frozen into the transaction configuration.
pub fn install_kernel_domain_with_object_types<F: VmFactory>(
    runner: &mut TransactionRunner<F>,
    elf: &[u8],
    owner: u64,
    storage_object_type_id: u32,
    object_type_ids: &[u32],
    ids: BootstrapIds,
) -> Result<(), ChainError> {
    install_kernel_domain_inner(
        runner,
        elf,
        owner,
        storage_object_type_id,
        object_type_ids,
        ids,
        GovernanceCapability {
            id: GOVERNANCE_CAPABILITY_ID,
        },
        None,
        TRACE_LEVEL_LINEAGE_V1,
        None,
        None,
    )
}

/// Install genesis with an explicit trace level for acceptance cases
/// that compare EFFECT and LINEAGE semantics. Existing callers retain the
/// canonical LINEAGE default through [`install_kernel_domain_with_object_types`].
pub fn install_kernel_domain_with_object_types_and_trace_level<F: VmFactory>(
    runner: &mut TransactionRunner<F>,
    elf: &[u8],
    owner: u64,
    storage_object_type_id: u32,
    object_type_ids: &[u32],
    ids: BootstrapIds,
    trace_level: u32,
) -> Result<(), ChainError> {
    install_kernel_domain_inner(
        runner,
        elf,
        owner,
        storage_object_type_id,
        object_type_ids,
        ids,
        GovernanceCapability {
            id: GOVERNANCE_CAPABILITY_ID,
        },
        None,
        trace_level,
        None,
        None,
    )
}

/// Install genesis while reserving the immutable governance contract
/// identity that will claim the configuration state slot during deployment.
pub fn install_kernel_domain_with_governance<F: VmFactory>(
    runner: &mut TransactionRunner<F>,
    elf: &[u8],
    owner: u64,
    object_type_id: u32,
    ids: BootstrapIds,
    governance_capability: GovernanceCapability,
    governance_contract_id: u64,
) -> Result<(), ChainError> {
    let object_type_ids = governance_object_type_ids(object_type_id);
    install_kernel_domain_inner(
        runner,
        elf,
        owner,
        object_type_id,
        &object_type_ids,
        ids,
        governance_capability,
        Some(governance_contract_id),
        TRACE_LEVEL_LINEAGE_V1,
        None,
        None,
    )
}

/// Governance workloads freeze all imported types, including artifact bodies,
/// before execution, with explicit layouts and bounded capacities.
pub(crate) fn install_kernel_domain_with_governance_type_rules<F: VmFactory>(
    runner: &mut TransactionRunner<F>,
    elf: &[u8],
    owner: u64,
    storage_object_type_id: u32,
    rules: &[ObjectTypeRuntimeEntryV1],
    ids: BootstrapIds,
    governance_capability: GovernanceCapability,
    governance_contract_id: u64,
) -> Result<(), ChainError> {
    let object_type_ids = rules
        .iter()
        .map(|row| row.object_type_id)
        .collect::<Vec<_>>();
    if governance_object_type_ids(storage_object_type_id)
        .iter()
        .any(|id| !object_type_ids.contains(id))
    {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "missing governance bootstrap type",
        ));
    }
    install_kernel_domain_inner(
        runner,
        elf,
        owner,
        storage_object_type_id,
        &object_type_ids,
        ids,
        governance_capability,
        Some(governance_contract_id),
        TRACE_LEVEL_LINEAGE_V1,
        None,
        Some(rules),
    )
}

fn governance_object_type_ids(storage_object_type_id: u32) -> Vec<u32> {
    let mut ids = vec![storage_object_type_id];
    if storage_object_type_id != KERNEL_CONFIG_OBJECT_TYPE_ID {
        ids.push(KERNEL_CONFIG_OBJECT_TYPE_ID);
        ids.sort_unstable();
    }
    ids
}

/// Standalone workloads declare their layout and execution capacity before any
/// transaction runs. Keep the legacy default directory for other callers.
pub(crate) fn install_kernel_domain_with_type_rules<F: VmFactory>(
    runner: &mut TransactionRunner<F>,
    elf: &[u8],
    owner: u64,
    storage_object_type_id: u32,
    rules: &[ObjectTypeRuntimeEntryV1],
    ids: BootstrapIds,
    coin_function: Option<&[u8]>,
) -> Result<(), ChainError> {
    let object_type_ids = rules
        .iter()
        .map(|row| row.object_type_id)
        .collect::<Vec<_>>();
    install_kernel_domain_inner(
        runner,
        elf,
        owner,
        storage_object_type_id,
        &object_type_ids,
        ids,
        GovernanceCapability {
            id: GOVERNANCE_CAPABILITY_ID,
        },
        None,
        TRACE_LEVEL_LINEAGE_V1,
        coin_function,
        Some(rules),
    )
}

fn install_kernel_domain_inner<F: VmFactory>(
    runner: &mut TransactionRunner<F>,
    elf: &[u8],
    owner: u64,
    storage_object_type_id: u32,
    object_type_ids: &[u32],
    ids: BootstrapIds,
    governance_capability: GovernanceCapability,
    governance_contract_id: Option<u64>,
    trace_level: u32,
    coin_function: Option<&[u8]>,
    type_rules: Option<&[ObjectTypeRuntimeEntryV1]>,
) -> Result<(), ChainError> {
    let cost_schedule = HostWorkCostEntryV1 {
        cost_key: COST_KEY_EFFECT_OBSERVE_V1,
        base: 64,
        per_input_unit: 8,
        per_output_byte: 4,
    }
    .to_le_bytes();
    let resource_limits = ResourceLimitsV1::demo_limits().to_le_bytes();
    let mut object_type_directory = encode_object_type_directory(object_type_ids)?;
    if let Some(rules) = type_rules {
        if rules.len() != object_type_ids.len()
            || rules.iter().zip(object_type_ids).any(|(row, id)| {
                row.object_type_id != *id
                    || row.object_layout_ref == 0
                    || row.execution_capacity_for(1).is_none()
            })
        {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "invalid workload type rules",
            ));
        }
        object_type_directory = rules.iter().flat_map(|row| row.to_le_bytes()).collect();
    }
    for (id, data) in [
        (ids.cost_schedule, cost_schedule.as_slice()),
        (ids.resource_limits, resource_limits.as_slice()),
        (ids.object_type_directory, object_type_directory.as_slice()),
    ] {
        runner.put_genesis_object(LedgerObject {
            id,
            version: 0,
            owner: OwnerIdentity::Account(owner),
            object_type_id: storage_object_type_id,
            data: data.to_vec(),
        })?;
    }

    // The runner selects the ABI. Read the hook version from the kernel ELF for Stable V1.
    let compatibility = if runner.runtime_suite_id() == txplane_abi::suite::stable_v1::SUITE_ID {
        KernelReleaseCompatibilityV1 {
            txplane_abi: abi_version(txplane_abi::suite::stable_v1::SUITE_ID as u16),
            hook_abi: kernel_hook_abi_from_elf(
                elf,
                abi_version(txplane_abi::suite::stable_v1::HOOK_VERSION),
            )?,
            ..kernel_compatibility()
        }
    } else {
        kernel_compatibility()
    };
    let kernel =
        kernel_release_artifact_with_compatibility(ids.kernel_artifact, elf, compatibility)?;
    let kernel_ref = kernel.as_artifact_ref();
    runner.register_artifact(kernel)?;
    use txplane_abi::suite::stable_v1::{
        artifact,
        coin::basic,
        kernel_config::{ActivatedErrorCodeV1, FunctionKCallBindingV1, FunctionModuleActivationV1},
    };
    let mut function_modules = Vec::new();
    let mut function_kcalls = Vec::new();
    let mut error_codes = Vec::new();
    if let Some(bytes) = coin_function {
        let meta = artifact::validate_module_artifact(bytes).map_err(|error| {
            ChainError::new(ErrorCode::InvalidAbi, format!("Coin FUNCTION: {error:?}"))
        })?;
        for (export_index, service) in basic::SERVICES.into_iter().enumerate() {
            if !(0..meta.export_table.count)
                .filter_map(|i| artifact::module_export_at(bytes, meta, i))
                .any(|row| row.export_id == export_index as u32)
            {
                return Err(ChainError::new(
                    ErrorCode::InvalidAbi,
                    "Coin FUNCTION must export all ten services",
                ));
            }
            function_kcalls.push(FunctionKCallBindingV1 {
                kcall_id: service as u32,
                handler_export_id: export_index as u32,
            });
        }
        let module = Artifact::new(
            80,
            ArtifactKind::Service,
            ArtifactFormat::TxPlaneArtifactV1,
            bytes.to_vec(),
        );
        let reference = artifact::ModuleRefV1::new(module.id, 1);
        runner.register_artifact(module)?;
        function_modules.push(FunctionModuleActivationV1 {
            module_ref: reference,
            kcall_first: 0,
            kcall_count: 10,
        });
        for i in 0..meta.error_code_table.count {
            error_codes.push(ActivatedErrorCodeV1 {
                error_code: artifact::module_error_code_at(bytes, meta, i)
                    .ok_or_else(|| ChainError::new(ErrorCode::InvalidAbi, "invalid Coin error"))?,
                error_class: 1,
                message_ref: 0,
            });
        }
    }
    runner.initialize_kernel_config_genesis(KernelConfigGenesis {
        core_services: if [
            txplane_abi::suite::stable_v1::coin::TX_COIN_TYPE,
            txplane_abi::suite::stable_v1::coin::TREASURY_TYPE,
            txplane_abi::suite::stable_v1::coin::METADATA_TYPE,
            txplane_abi::suite::stable_v1::coin::CURRENCY_REGISTRY_TYPE,
        ]
        .iter()
        .all(|kind| object_type_ids.contains(kind))
        {
            let mut services = if coin_function.is_none() {
                txplane_abi::suite::stable_v1::coin::basic::SERVICES
                    .iter()
                    .map(|service| {
                        txplane_abi::suite::stable_v1::kernel_config::CoreServiceBindingV1::new(
                            *service as u32,
                        )
                    })
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            services.extend(
                txplane_abi::suite::stable_v1::context::services::IDS
                    .iter()
                    .map(|id| {
                        txplane_abi::suite::stable_v1::kernel_config::CoreServiceBindingV1::new(*id)
                    }),
            );
            services.sort_by_key(|row| row.kcall_id);
            services
        } else {
            Vec::new()
        },
        object_id: ids.config_root,
        governance_capability,
        governance_contract_id,
        base_kernel_release: KernelReleaseRefV1::new(
            kernel_ref.artifact_id,
            kernel_ref.artifact_version,
        ),
        cost_schedule: ArtifactRefV1::new(ids.cost_schedule, 0),
        resource_limits: ArtifactRefV1::new(ids.resource_limits, 0),
        object_type_directory: ArtifactRefV1::new(ids.object_type_directory, 0),
        trace_level,
        policy_modules: Vec::new(),
        function_modules,
        security_modules: Vec::new(),
        function_kcalls,
        kcall_security: Vec::new(),
        system_hooks: Vec::new(),
        error_codes,
    })
}

fn encode_object_type_directory(object_type_ids: &[u32]) -> Result<Vec<u8>, ChainError> {
    if object_type_ids.is_empty()
        || object_type_ids.len()
            > txplane_abi::suite::stable_v1::resource_budget::OBJECT_TYPES as usize
        || object_type_ids
            .iter()
            .any(|&object_type_id| object_type_id == 0)
        || object_type_ids.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "bootstrap object-type directory is not strictly increasing",
        ));
    }
    Ok(object_type_ids
        .iter()
        .flat_map(|&object_type_id| {
            ObjectTypeRuntimeEntryV1 {
                object_type_id,
                object_layout_ref: 1,
                owner_access_rights: GRANT_READ | GRANT_WRITE,
                transfer_flags: 0,
                delete_policy: OBJECT_DELETE_OWNER,
                effect_projection: 0,
                max_logical_length: if object_type_id == 1 {
                    64 * 1024
                } else {
                    txplane_abi::suite::stable_v1::core::PAGE_SIZE
                },
                capacity_length: if object_type_id == 1 {
                    64 * 1024
                } else {
                    txplane_abi::suite::stable_v1::core::PAGE_SIZE
                },
            }
            .to_le_bytes()
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_release_preserves_the_exact_elf_payload() {
        let elf = super::security_capability_tests::elf();
        let artifact = kernel_release_artifact(1, &elf).expect("kernel release");
        let header = ArtifactObjectHeaderV1::from_le_bytes(&artifact.content).expect("header");
        assert_eq!(header.payload_length, elf.len() as u32);
        assert_eq!(
            &artifact.content[header.payload_offset as usize
                ..(header.payload_offset + header.payload_length) as usize],
            elf
        );
        assert!(
            txplane_abi::suite::stable_v1::artifact::validate_kernel_release_artifact(
                &artifact.content
            )
            .is_ok()
        );
    }

    #[test]
    fn object_type_directory_is_complete_and_canonical() {
        let encoded = encode_object_type_directory(&[1, 7]).expect("object type directory");
        let rows = encoded
            .chunks_exact(ObjectTypeRuntimeEntryV1::BYTE_LEN)
            .map(|bytes| ObjectTypeRuntimeEntryV1::from_le_bytes(bytes).expect("object type row"))
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].object_type_id, 1);
        assert_eq!(rows[1].object_type_id, 7);
        assert_eq!(rows[0].max_logical_length, 65536);
        assert_eq!(rows[0].capacity_length, 65536);
        assert_eq!(rows[1].capacity_length, 4096);
        assert!(
            rows.iter()
                .all(|row| row.delete_policy == OBJECT_DELETE_OWNER)
        );

        for ids in [&[][..], &[0][..], &[7, 7][..], &[7, 1][..]] {
            assert!(encode_object_type_directory(ids).is_err(), "{ids:?}");
        }
        for count in [4u32, 17, 64, 65] {
            let ids: Vec<_> = (1..=count).map(|id| id * 31).collect();
            let encoded = encode_object_type_directory(&ids);
            if count <= 64 {
                assert_eq!(
                    encoded.unwrap().len(),
                    count as usize * ObjectTypeRuntimeEntryV1::BYTE_LEN
                );
            } else {
                assert!(encoded.is_err());
            }
        }
    }

    #[test]
    fn governance_directory_includes_the_bound_config_object_type() {
        let object_type_id = 7;
        let object_type_ids = governance_object_type_ids(object_type_id);
        let encoded =
            encode_object_type_directory(&object_type_ids).expect("object type directory");
        let rows = encoded
            .chunks_exact(ObjectTypeRuntimeEntryV1::BYTE_LEN)
            .map(|bytes| ObjectTypeRuntimeEntryV1::from_le_bytes(bytes).expect("object type row"))
            .collect::<Vec<_>>();
        assert_eq!(
            rows.iter()
                .map(|row| row.object_type_id)
                .collect::<Vec<_>>(),
            vec![object_type_id, KERNEL_CONFIG_OBJECT_TYPE_ID]
        );
        assert_eq!(
            governance_object_type_ids(KERNEL_CONFIG_OBJECT_TYPE_ID),
            vec![KERNEL_CONFIG_OBJECT_TYPE_ID]
        );
    }
}

/// Explicit genesis selection of the ten independent Coin FUNCTION exports.
/// Core Context services remain fixed; no Coin Core fallback is installed.
pub fn install_kernel_domain_with_coin_module<F: VmFactory>(
    runner: &mut TransactionRunner<F>,
    elf: &[u8],
    owner: u64,
    storage_type: u32,
    types: &[u32],
    ids: BootstrapIds,
    module: &[u8],
) -> Result<(), ChainError> {
    install_kernel_domain_inner(
        runner,
        elf,
        owner,
        storage_type,
        types,
        ids,
        GovernanceCapability {
            id: GOVERNANCE_CAPABILITY_ID,
        },
        None,
        TRACE_LEVEL_LINEAGE_V1,
        Some(module),
        None,
    )
}

#[cfg(test)]
mod security_capability_tests {
    use super::*;
    pub(super) fn elf() -> Vec<u8> {
        let mut b = vec![0; 320];
        b[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        b[18..20].copy_from_slice(&243u16.to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes());
        b[32..36].copy_from_slice(&128u32.to_le_bytes());
        b[46..48].copy_from_slice(&40u16.to_le_bytes());
        b[48..50].copy_from_slice(&3u16.to_le_bytes());
        b[50..52].copy_from_slice(&1u16.to_le_bytes());
        let names = b"\0.shstrtab\0.txplane.security_abi\0";
        b[52..52 + names.len()].copy_from_slice(names);
        for (offset, value) in [
            (168, 1u32),
            (172, 3),
            (184, 52),
            (188, names.len() as u32),
            (208, 11),
            (212, 1),
            (216, 2),
            (224, 96),
            (228, 8),
            (240, 4),
        ] {
            b[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        b[96..100].copy_from_slice(&4u32.to_le_bytes());
        b[100..104].copy_from_slice(&0x10009u32.to_le_bytes());
        b
    }
    #[test]
    fn explicit_elf_capability_only_and_ambiguous_rejected() {
        let original = elf();
        assert_eq!(
            kernel_hook_abi_from_elf(&original, 0x10008).unwrap(),
            0x10009
        );
        let mut old = original.clone();
        old[48..50].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(kernel_hook_abi_from_elf(&old, 0x10008).unwrap(), 0x10008);
        let mut bad = original.clone();
        bad[96..100].copy_from_slice(&3u32.to_le_bytes());
        assert!(kernel_hook_abi_from_elf(&bad, 0x10008).is_err());
        let mut duplicate = original.clone();
        duplicate[48..50].copy_from_slice(&4u16.to_le_bytes());
        duplicate[248..288].copy_from_slice(&original[208..248]);
        assert!(kernel_hook_abi_from_elf(&duplicate, 0x10008).is_err());
    }
}

#[cfg(test)]
pub(crate) fn configuration_identity_test_elf() -> Vec<u8> {
    let note = &txplane_abi::configuration::EXECUTION_CONFIG_NOTE;
    let mut elf = vec![0; 128 + note.len()];
    elf[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    for (offset, value) in [(16, 2u16), (18, 243), (40, 52), (42, 32), (44, 1)] {
        elf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    for (offset, value) in [
        (20, 1u32),
        (28, 52),
        (52, 1),
        (56, 128),
        (60, 0xfc001000),
        (68, note.len() as u32),
        (72, note.len() as u32),
        (76, 4),
    ] {
        elf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    elf[128..].copy_from_slice(note);
    elf
}
