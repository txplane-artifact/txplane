//! Host construction of the executable runtime image.
use crate::{
    abi::{Artifact, KernelConfigSnapshot},
    error::{ChainError, ErrorCode},
};
use std::sync::Arc;
use txplane_abi::suite::stable_v1::execution_profile::*;

pub use riscv32_vm::core::RuntimeModule;

/// Immutable prepared runtime. Validation survives candidate-cache and VM handoffs.
#[derive(Clone)]
pub struct PreparedRuntimeImage {
    runtime: Arc<riscv32_vm::core::ValidatedStableRuntimeImage>,
    /// Immutable table payload, independently leased from the per-source header.
    pub runtime_tables: Arc<[u8]>,
}

// Read-only access preserves existing profile/module inspection without allowing
// a caller to mutate bytes behind the cached validation result.
impl std::ops::Deref for PreparedRuntimeImage {
    type Target = riscv32_vm::core::ValidatedStableRuntimeImage;

    fn deref(&self) -> &Self::Target {
        &self.runtime
    }
}

impl PreparedRuntimeImage {
    pub fn vm_image(&self) -> Arc<riscv32_vm::core::ValidatedStableRuntimeImage> {
        Arc::clone(&self.runtime)
    }

    pub fn profile_seal_digest(&self) -> [u8; 32] {
        self.runtime.profile_seal_digest()
    }

    pub fn rebind(&self, version: u64) -> Result<Self, ChainError> {
        if self.runtime.config_version() == version {
            return Ok(self.clone());
        }
        let runtime = self
            .runtime
            .rebind_config_version(version)
            .map_err(invalid)?;
        Ok(Self {
            runtime: Arc::new(runtime),
            runtime_tables: Arc::clone(&self.runtime_tables),
        })
    }
}

#[cfg(test)]
pub fn derive_runtime(
    snapshot: &KernelConfigSnapshot,
    kernel_artifact: &Artifact,
    referenced_artifacts: &[Artifact],
) -> Result<PreparedRuntimeImage, ChainError> {
    derive_cached(snapshot, kernel_artifact, referenced_artifacts, None)
}

#[cfg(test)]
pub(super) fn derive_cached(
    snapshot: &KernelConfigSnapshot,
    kernel_artifact: &Artifact,
    referenced_artifacts: &[Artifact],
    cache: Option<&super::execution_code::ModuleCodeCache>,
) -> Result<PreparedRuntimeImage, ChainError> {
    derive_cached_reusing(snapshot, kernel_artifact, referenced_artifacts, cache, None)
}

pub(super) fn derive_cached_reusing(
    snapshot: &KernelConfigSnapshot,
    kernel_artifact: &Artifact,
    referenced_artifacts: &[Artifact],
    cache: Option<&super::execution_code::ModuleCodeCache>,
    previous: Option<&riscv32_vm::core::ValidatedStableRuntimeImage>,
) -> Result<PreparedRuntimeImage, ChainError> {
    let derived = super::execution_profile_builder::derive_profile_reusing(
        snapshot,
        kernel_artifact,
        referenced_artifacts,
        cache,
        previous,
    )?;
    let runtime_tables = Arc::from(&derived.profile[ExecutionProfileV5::BYTE_LEN..]);
    Ok(PreparedRuntimeImage {
        runtime: Arc::new(derived),
        runtime_tables,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encode_profile(
    version: u64,
    trace: u32,
    kernel_digest_ref: u32,
    descriptors: &[KernelModuleDescriptorV1],
    digests: &[[u8; 32]],
    policies: &[PolicyRuntimeEntryV1],
    kcalls: &[KCallTableEntryV2],
    functions: &[FunctionKCallAbiV1],
    security: &[KCallSecurityRuntimeEntryV1],
    system: &[SystemHookRuntimeEntryV1],
    errors: &[ErrorCodeRuntimeEntryV1],
    helper: SecurityModuleHelperTableV2,
    costs: &[u8],
    resources: &[u8],
    objects: &[u8],
    configs: &[ModuleConfigRuntimeEntryV1],
    config_bytes: &[u8],
    modules: Arc<[RuntimeModule]>,
    providers: &[txplane_abi::suite::stable_v1::hook::provider::SecurityProviderV1],
) -> Result<riscv32_vm::core::ValidatedStableRuntimeImage, ChainError> {
    let mut kcalls = kcalls.to_vec();
    let mut ordered_functions = Vec::new();
    for kcall in &mut kcalls {
        if kcall.function_abi_ref != 0 {
            let row = functions
                .get(kcall.function_abi_ref as usize - 1)
                .ok_or_else(|| invalid("missing function ABI row"))?;
            ordered_functions.push(*row);
            kcall.function_abi_ref = ordered_functions.len() as u32;
        }
    }
    let mut security = security.to_vec();
    let mut system = system.to_vec();
    let mut values: Vec<Vec<u8>> = Vec::new();
    if providers.is_empty() {
        for reference in security
            .iter_mut()
            .map(|row| &mut row.module_config_ref)
            .chain(system.iter_mut().map(|row| &mut row.module_config_ref))
        {
            if *reference == 0 {
                continue;
            }
            let row = configs
                .get(*reference as usize - 1)
                .ok_or_else(|| invalid("missing config row"))?;
            let end = row
                .offset
                .checked_add(row.length)
                .ok_or_else(|| invalid("config range overflow"))?;
            let value = config_bytes
                .get(row.offset as usize..end as usize)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| invalid("invalid config bytes"))?;
            let index = if let Some(index) = values.iter().position(|existing| existing == value) {
                index
            } else {
                values.push(value.to_vec());
                values.len() - 1
            };
            *reference = (index + 1) as u32;
        }
    }
    let mut compact = Vec::new();
    let mut config_rows = Vec::new();
    if !values.is_empty() {
        compact.resize(4, 0);
    }
    for value in values {
        compact.resize((compact.len() + 3) & !3, 0);
        config_rows.push(ModuleConfigRuntimeEntryV1 {
            offset: compact.len() as u32,
            length: value.len() as u32,
        });
        compact.extend_from_slice(&value);
    }
    if !providers.is_empty() {
        config_rows = configs.to_vec();
        compact = config_bytes.to_vec();
    }
    let mut service_rows = Vec::new();
    for (index, descriptor) in descriptors.iter().enumerate() {
        if let Some(module) = modules.iter().find(|m| {
            m.module_id == descriptor.module_id && m.module_kind == descriptor.module_kind
        }) {
            for import in module.required_services.iter() {
                service_rows.extend_from_slice(
                    &txplane_abi::suite::stable_v1::context::object_services::ServiceBindingV1 {
                        module_descriptor_ref: index as u32 + 1,
                        import: *import,
                    }
                    .to_le_bytes(),
                );
            }
        }
    }
    let tables: [Vec<u8>; 14] = [
        descriptors.iter().flat_map(|r| r.to_le_bytes()).collect(),
        digests.iter().flatten().copied().collect(),
        policies.iter().flat_map(|r| r.to_le_bytes()).collect(),
        kcalls.iter().flat_map(|r| r.to_le_bytes()).collect(),
        ordered_functions
            .iter()
            .flat_map(|r| r.to_le_bytes())
            .collect(),
        security.iter().flat_map(|r| r.to_le_bytes()).collect(),
        system.iter().flat_map(|r| r.to_le_bytes()).collect(),
        errors.iter().flat_map(|r| r.to_le_bytes()).collect(),
        helper.to_le_bytes().to_vec(),
        costs.to_vec(),
        resources.to_vec(),
        objects.to_vec(),
        config_rows.iter().flat_map(|r| r.to_le_bytes()).collect(),
        service_rows,
    ];
    riscv32_vm::core::ValidatedStableRuntimeImage::from_profile_parts_with_providers(
        &ExecutionProfilePartsV3 {
            config_object_version: version,
            trace_level: trace,
            kernel_release_digest_ref: kernel_digest_ref,
            tables: core::array::from_fn(|index| tables[index].as_slice()),
            config_bytes: &compact,
        },
        modules,
        providers,
    )
    .map_err(invalid)
}

fn invalid(message: impl std::fmt::Debug) -> ChainError {
    ChainError::new(
        ErrorCode::InvalidAbi,
        format!("Execution profile: {message:?}"),
    )
}

#[cfg(test)]
mod tests {
    use super::super::execution_profile_builder::tests::candidate_fixture;
    use super::*;
    use txplane_abi::suite::stable_v1::{
        artifact::{self, ModuleArtifactMetadataV2},
        kernel_module::KERNEL_MODULE_KIND_SECURITY,
    };
    #[test]
    fn stable_security_requires_explicit_v3_or_v4_and_rejects_historical_requirements() {
        let mut metadata = ModuleArtifactMetadataV2 {
            module_kind: KERNEL_MODULE_KIND_SECURITY,
            abi_requirement: txplane_abi::suite::stable_v1::MODULE_REQUIREMENT,
            ..Default::default()
        };
        assert!(txplane_abi::suite::stable_v1::accepts_module_requirement(
            metadata.abi_requirement,
            true
        ));
        assert_eq!(
            super::super::execution_profile_builder::fixed_module_abi_version(&metadata),
            3
        );
        for suite in 1..=6 {
            metadata.abi_requirement.txplane_abi = (1 << 16) | suite;
            assert!(!txplane_abi::suite::stable_v1::accepts_module_requirement(
                metadata.abi_requirement,
                true
            ));
        }
        metadata.abi_requirement = txplane_abi::suite::stable_v1::MODULE_REQUIREMENT;
        // Both owned V3 (8) and borrowed V4 (9) are admitted. Reject the
        // older families and the next family without rejecting either one.
        for hook in [0, 1, 2, 3, 4, 5, 6, 7, 10] {
            metadata.abi_requirement.hook_abi = (1 << 16) | hook;
            assert!(!txplane_abi::suite::stable_v1::accepts_module_requirement(
                metadata.abi_requirement,
                true
            ));
        }
        for (hook, invocation) in [(8, 3), (9, 4)] {
            metadata.abi_requirement.hook_abi = (1 << 16) | hook;
            assert!(txplane_abi::suite::stable_v1::accepts_module_requirement(
                metadata.abi_requirement,
                true
            ));
            assert_eq!(
                super::super::execution_profile_builder::fixed_module_abi_version(&metadata),
                invocation
            );
        }
    }

    #[test]
    fn source_version_reseal_equals_cold_build_and_reuses_code() {
        let mut candidate = candidate_fixture(&[60002, 60001], false);
        let first = derive_runtime(
            &candidate.config,
            &candidate.kernel_artifact,
            &candidate.referenced_artifacts,
        )
        .unwrap();
        let same = first.rebind(candidate.config.object_version).unwrap();
        assert!(Arc::ptr_eq(&first.vm_image(), &same.vm_image()));
        let kernel = first
            .selected_kernel()
            .expect("cold construction binds the selected Kernel");
        let header =
            artifact::ArtifactObjectHeaderV1::from_le_bytes(&candidate.kernel_artifact.content)
                .unwrap();
        assert_eq!(
            kernel.data(),
            &candidate.kernel_artifact.content[header.payload_offset as usize
                ..(header.payload_offset + header.payload_length) as usize]
        );
        let mut different = kernel.data().to_vec();
        different.extend_from_slice(&[0; 4]);
        let different = crate::runtime_bootstrap::kernel_release_artifact(
            candidate.kernel_artifact.id,
            &different,
        )
        .unwrap();
        artifact::validate_kernel_release_artifact(&different.content).unwrap();
        let different_header =
            artifact::ArtifactObjectHeaderV1::from_le_bytes(&different.content).unwrap();
        let wrong_kernel = &different.content[different_header.payload_offset as usize
            ..(different_header.payload_offset + different_header.payload_length) as usize];
        assert!(
            riscv32_vm::core::module_runtime::RuntimeImageRef::Validated(&first.vm_image())
                .validate_kernel_suite(wrong_kernel)
                .unwrap_err()
                .contains("bound Kernel image")
        );
        let detached_valid = riscv32_vm::core::ValidatedStableRuntimeImage::try_from(
            riscv32_vm::core::StableRuntimeImage {
                profile: first.profile.clone(),
                modules: Arc::clone(&first.modules),
            },
        )
        .unwrap();
        assert!(detached_valid.selected_kernel().is_none());
        assert!(
            detached_valid
                .clone()
                .with_selected_kernel(&different.content)
                .unwrap_err()
                .contains("Profile digest")
        );
        let rebound_kernel = detached_valid
            .with_selected_kernel(&candidate.kernel_artifact.content)
            .unwrap();
        assert_eq!(rebound_kernel.selected_kernel().unwrap(), kernel);
        // Mutating a detached raw carrier cannot alter the frozen cached image.
        let mut detached = riscv32_vm::core::StableRuntimeImage {
            profile: first.profile.clone(),
            modules: Arc::clone(&first.modules),
        };
        detached.profile[32] ^= 1;
        assert!(riscv32_vm::core::ValidatedStableRuntimeImage::try_from(detached).is_err());
        candidate.config.object_version += 1;
        let config =
            txplane_abi::suite::stable_v1::kernel_config::KernelDomainConfigV2::decode_and_validate(
                &candidate.config.encoded,
            )
            .unwrap()
            .with_object_version(candidate.config.object_version);
        candidate.config.encoded
            [..txplane_abi::suite::stable_v1::kernel_config::KernelDomainConfigV2::BYTE_LEN]
            .copy_from_slice(&config.to_le_bytes());
        let second = derive_runtime(
            &candidate.config,
            &candidate.kernel_artifact,
            &candidate.referenced_artifacts,
        )
        .unwrap();
        let rebound = first.rebind(candidate.config.object_version).unwrap();
        assert!(std::ptr::eq(
            first.selected_kernel().unwrap(),
            rebound.selected_kernel().unwrap()
        ));
        assert_eq!(rebound.profile, second.profile);
        assert_eq!(
            first.active_revision_digest(),
            second.active_revision_digest()
        );
        assert_ne!(first.profile_seal_digest(), second.profile_seal_digest());
        assert!(Arc::ptr_eq(&first.modules, &rebound.modules));
        assert!(Arc::ptr_eq(&first.runtime_tables, &rebound.runtime_tables));
        let mut legacy_magic = first.profile.clone();
        legacy_magic[..4].copy_from_slice(b"TFP1");
        assert!(txplane_abi::suite::stable_v1::execution_profile::ExecutionProfileV5::decode_and_validate_with_digest(&legacy_magic).is_err());
    }

    #[test]
    fn pending_schedule_excluded_but_activation_changes_digest() {
        let mut candidate = candidate_fixture(&[60001], true);
        let pending = derive_runtime(&candidate.config, &candidate.kernel_artifact, &[]).unwrap();
        candidate.config.block_height = 10;
        let active = derive_runtime(&candidate.config, &candidate.kernel_artifact, &[]).unwrap();
        assert_ne!(
            pending.active_revision_digest(),
            active.active_revision_digest()
        );
        candidate.config.block_height = 11;
        assert_eq!(
            active.profile,
            derive_runtime(&candidate.config, &candidate.kernel_artifact, &[])
                .unwrap()
                .profile
        );
    }
}
