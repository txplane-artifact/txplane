//! Kernel Module toolchain boundary.
//!
//! This crate is host-side admission metadata only. It does not link into a
//! user contract, does not provide a KCALL entry point, and does not turn a
//! module into a user BPA member. The final kernel image linker and the
//! chain-side module verifier consume this manifest before assigning the
//! current `EntryOffset`.

pub mod artifact;
pub mod capacity;
pub mod elf;
pub mod entry_metadata;
pub mod module_analysis;
pub use elf::validate_suite4_module_elf;

pub use artifact::{
    decode_function_artifact, decode_security_artifact, decode_suite4_security_artifact,
    encode_function_artifact, encode_policy_artifact, encode_security_artifact,
    encode_suite4_security_artifact, validate_function_manifest, validate_security_manifest,
    FunctionArtifactError, SecurityArtifactError, FUNCTION_METADATA_VERSION_V1,
    FUNCTION_MODULE_ERROR_V1, FUNCTION_MODULE_OK_V1,
};

pub use entry_metadata::{
    build_entry_metadata_bundle, validate_entry_metadata_bundle, EntryMetadataBuildError,
    EntryMetadataSpec, EntrySecurityBindingSpec,
};

pub use txplane_artifact::{
    FunctionKCallAbiV1, FunctionModuleArtifactManifestV1, HCallRequirementV1, KernelModuleExportV1,
    KernelModuleKindV1, KernelModuleManifestV1, ModuleAbiRequirementV1, ModuleArtifactManifestV1,
    ModuleConfigEntryV1, ModuleExportArtifactV1, PolicyModuleArtifactManifestV1,
    SecurityModuleArtifactManifestV1, TraceRequirementV1,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManifestError {
    Schema,
    EmptyModuleId,
    ZeroStackBudget,
    DuplicateImport,
    DuplicateExport,
    NonDenseExport,
}

pub fn validate_manifest(manifest: &KernelModuleManifestV1) -> Result<(), ManifestError> {
    if manifest.schema != 1 {
        return Err(ManifestError::Schema);
    }
    if manifest.module_id.is_empty() {
        return Err(ManifestError::EmptyModuleId);
    }
    if manifest.stack_budget == 0 {
        return Err(ManifestError::ZeroStackBudget);
    }
    let mut imports = manifest.imports.clone();
    imports.sort();
    if imports.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(ManifestError::DuplicateImport);
    }
    let mut export_ids = manifest
        .exports
        .iter()
        .map(|export| export.export_id)
        .collect::<Vec<_>>();
    export_ids.sort_unstable();
    if export_ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(ManifestError::DuplicateExport);
    }
    if export_ids
        .iter()
        .enumerate()
        .any(|(expected, actual)| *actual != expected as u32)
    {
        return Err(ManifestError::NonDenseExport);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_instruction_quota_is_not_an_accepted_manifest_field() {
        let value = manifest();
        let mut encoded = serde_json::to_value(&value).unwrap();
        assert!(encoded.get("instruction_budget").is_none());
        encoded["instruction_budget"] = 100.into();
        assert!(serde_json::from_value::<KernelModuleManifestV1>(encoded).is_err());
        let mut no_stack = value;
        no_stack.stack_budget = 0;
        assert_eq!(validate_manifest(&no_stack), Err(ManifestError::ZeroStackBudget));
    }

    fn manifest() -> KernelModuleManifestV1 {
        KernelModuleManifestV1 {
            schema: 1,
            module_id: "policy.default".into(),
            module_kind: KernelModuleKindV1::Policy,
            abi_version: 1,
            primary_export_id: 0,
            imports: vec!["txplane::state_read".into()],
            exports: vec![KernelModuleExportV1 {
                export_id: 0,
                name: "check".into(),
            }],
            required_hcalls: vec![],
            stack_budget: 4096,
            trace_requirement: TraceRequirementV1::Effect,
        }
    }

    #[test]
    fn accepts_a_dense_kernel_module_manifest() {
        assert_eq!(validate_manifest(&manifest()), Ok(()));
    }

    #[test]
    fn rejects_duplicate_or_sparse_exports() {
        let mut duplicate = manifest();
        duplicate.exports.push(KernelModuleExportV1 {
            export_id: 0,
            name: "other".into(),
        });
        assert_eq!(
            validate_manifest(&duplicate),
            Err(ManifestError::DuplicateExport)
        );

        let mut sparse = manifest();
        sparse.exports[0].export_id = 2;
        assert_eq!(
            validate_manifest(&sparse),
            Err(ManifestError::NonDenseExport)
        );
    }
}

pub mod security_exports;
