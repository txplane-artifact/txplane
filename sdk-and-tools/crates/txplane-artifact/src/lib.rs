//! Versioned metadata shared by the contract artifact toolchain.
//!
//! This crate is deliberately host/tooling-only.  It is not linked into a
//! user Logical Module and it does not contain KCALL implementations.  The
//! same serde model is used when metadata is embedded by `gen_contract_meta`
//! and when it is checked by `rust_bpa_pack`.

use serde::{Deserialize, Serialize};

pub mod parameters;
pub mod preflight;
pub use txplane_abi::suite::stable_v1::entry_abi;
/// Shared, versioned per-member event declaration count (not the numeric ID range).
pub use txplane_abi::suite::stable_v1::ledger::MAX_MEMBER_EVENT_DECLARATIONS;

/// Shared scalar position budget for source declarations and artifact metadata.
pub const MAX_SCALAR_POSITIONS: usize =
    txplane_abi::suite::stable_v1::resource_budget::ABI_POSITIONS_PER_DIRECTION as usize;

pub const CONTRACT_MANIFEST_SCHEMA: u32 = 1;
pub const CONTRACT_MANIFEST_METADATA_KEY: &[u8] = b"txplane.contract-manifest.v1";
pub const CONTRACT_MANIFEST_METADATA_KEY_TEXT: &str = "txplane.contract-manifest.v1";

/// Public container coordinates used by T7/T8 module artifacts.
pub const ARTIFACT_OBJECT_MAGIC: [u8; 4] = *b"TXAR";
pub const ARTIFACT_OBJECT_FORMAT_VERSION_V1: u32 = 1;
pub const ARTIFACT_KIND_MODULE_V1: u32 = 1;
pub const ARTIFACT_KIND_KERNEL_RELEASE_V1: u32 = 2;
pub const ARTIFACT_INVALID_ID_V1: u32 = u32::MAX;

/// ABI shape used by an external call import.  This is intentionally the
/// complete logical entry shape, rather than only value types: object source,
/// policy and layout are part of the binding contract.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EntryAbiSignatureV1 {
    #[serde(default)]
    pub parameters: Vec<String>,
    #[serde(default)]
    pub returns: Vec<String>,
    #[serde(default)]
    pub object_slots: Vec<ObjectSlotV1>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CallImportV1 {
    /// Dense caller-local index written into the KCALL request.
    pub import_id: u32,
    /// Canonical chain ContractRef, never a runtime ContractHandle or PC.
    pub target_contract: String,
    pub target_entry_id: u32,
    #[serde(default)]
    pub parameters: Vec<String>,
    #[serde(default)]
    pub returns: Vec<String>,
    #[serde(default)]
    pub object_slots: Vec<ObjectSlotV1>,
}

impl CallImportV1 {
    #[must_use]
    pub fn expected_entry_abi(&self) -> EntryAbiSignatureV1 {
        EntryAbiSignatureV1 {
            parameters: self.parameters.clone(),
            returns: self.returns.clone(),
            object_slots: self.object_slots.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectSlotV1 {
    pub position: u32,
    pub direction: ObjectDirectionV1,
    pub policy_id: u32,
    pub source: ObjectSourceV1,
    #[serde(default)]
    pub bound_state_key: u32,
    pub object_type_id: u32,
    pub layout_ref: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectDirectionV1 {
    Input,
    Return,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectSourceV1 {
    SenderProvided,
    DomainBound,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContractManifestV1 {
    pub schema: u32,
    pub member: String,
    pub member_index: u32,
    pub domain_id: u32,
    pub heap_size: u32,
    pub stack_size: u32,
    /// Deprecated USER metadata, retained only for schema-1 compatibility.
    /// This value does not impose an execution limit; transaction Gas is authoritative.
    #[serde(default, skip_serializing_if = "is_zero_budget")]
    pub instruction_budget: u64,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub creatable_object_types: Vec<u32>,
    /// Member-local aliases for types defined by another deployed member.
    /// These references confer no CREATE/direct-write qualification.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_type_imports: Vec<ObjectTypeImportV1>,
    #[serde(default)]
    pub event_types: Vec<u32>,
    #[serde(default)]
    pub bound_objects: Vec<BoundObjectV1>,
    #[serde(default)]
    pub group_exports: Vec<GroupExportV1>,
    #[serde(default)]
    pub group_imports: Vec<GroupImportV1>,
    #[serde(default)]
    pub call_imports: Vec<CallImportV1>,
    #[serde(default)]
    pub entries: Vec<EntryV1>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectTypeImportV1 {
    pub local_type_id: u32,
    /// `self::<member>` or a deployed decimal `ArtifactID`.
    pub defining_contract: String,
    pub defining_type_id: u32,
}

fn is_zero_budget(value: &u64) -> bool {
    *value == 0
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BoundObjectV1 {
    pub object_id: u64,
    pub bound_state_key: u32,
    pub access: AccessModeV1,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessModeV1 {
    Read,
    Write,
    WriteDelete,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GroupExportV1 {
    #[serde(default = "group_abi_v1", skip_serializing_if = "is_group_abi_v1")]
    pub abi_version: u32,
    pub name: String,
    pub group_export_id: u32,
    pub rva_symbol: String,
    #[serde(default)]
    pub parameters: Vec<String>,
    #[serde(default)]
    pub returns: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GroupImportV1 {
    #[serde(default = "group_abi_v1", skip_serializing_if = "is_group_abi_v1")]
    pub abi_version: u32,
    pub import_id: u32,
    pub target_member: String,
    pub group_export_id: u32,
    #[serde(default)]
    pub parameters: Vec<String>,
    #[serde(default)]
    pub returns: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EntryV1 {
    pub name: String,
    pub entry_id: u32,
    pub rva_symbol: String,
    #[serde(default)]
    pub parameters: Vec<String>,
    #[serde(default)]
    pub returns: Vec<String>,
    #[serde(default)]
    pub object_slots: Vec<ObjectSlotV1>,
    /// T7 entry visibility imported into `EntryMetadataRecordV1`.
    #[serde(default)]
    pub visibility: EntryVisibilityV1,
    /// Contract handles allowed by `CALLER_SET`; empty for PUBLIC/ROOT_ONLY.
    #[serde(default)]
    pub caller_contracts: Vec<String>,
    /// Contract-selected security hooks for this entry.
    #[serde(default)]
    pub security_bindings: Vec<EntrySecurityBindingV1>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryVisibilityV1 {
    #[default]
    Public,
    RootOnly,
    CallerSet,
}

/// JSON deployment projection of `EntrySecurityBindingImportV1`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EntrySecurityBindingV1 {
    pub binding_id: u32,
    pub module_id: u32,
    pub hook_mask: u32,
    /// Immutable module configuration. The chain places these bytes in the
    /// EntryMetadataBundle and derives the wire offset/length pair.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config: Vec<u8>,
    /// Deployment-only relocations; never passed to the security module as facts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_refs: Option<config_refs::ReferencesV1<String>>,
}

pub mod config_refs;

/// The five version requirements shared by ModuleArtifact and KernelReleaseArtifact.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleAbiRequirementV1 {
    pub txplane_abi: u32,
    pub kcall_abi: u32,
    pub hcall_abi: u32,
    /// Zero for non-security modules; non-zero for a SECURITY module.
    pub hook_abi: u32,
    pub kernel_module_abi: u32,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleExportArtifactV1 {
    pub export_id: u32,
    pub entry_offset: u32,
    /// Artifact-local FunctionKCallAbiV1 reference; zero for a security hook.
    pub abi_ref: u32,
    pub flags: u32,
}

/// V1 wire description of one function KCALL's request/result views.
///
/// The references are artifact-local metadata coordinates.  They are not
/// guest or host addresses and are resolved by the trusted loader when the
/// module is linked into a kernel-domain image.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionKCallAbiV1 {
    pub request_layout_ref: u32,
    pub result_layout_ref: u32,
    pub max_request_bytes: u32,
    pub max_result_bytes: u32,
    pub error_list_first: u32,
    pub error_list_count: u32,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HCallRequirementV1 {
    pub hcall_id: u32,
    pub hcall_abi: u32,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleConfigEntryV1 {
    /// Offset within the manifest's `config_bytes` area.
    pub offset: u32,
    pub length: u32,
}

/// T7 SECURITY ModuleArtifact metadata. The binary container is emitted by
/// `txplane-security-pack`; this model is also used for its deterministic JSON
/// manifest and for admission checks before the chain receives the object.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityModuleArtifactManifestV1 {
    pub metadata_version: u32,
    pub module_id: u32,
    pub module_kind: KernelModuleKindV1,
    pub primary_export_id: u32,
    pub abi_requirement: ModuleAbiRequirementV1,
    pub security_hook_mask: u32,
    pub stack_budget: u32,
    pub trace_requirement: u32,
    #[serde(default)]
    pub flags: u32,
    #[serde(default)]
    pub exports: Vec<ModuleExportArtifactV1>,
    #[serde(default)]
    pub required_hcalls: Vec<HCallRequirementV1>,
    #[serde(default)]
    pub config_table: Vec<ModuleConfigEntryV1>,
    #[serde(default)]
    pub config_bytes: Vec<u8>,
}

/// T8 FUNCTION `ModuleArtifact` metadata.
///
/// The binary TXAR envelope is emitted by `txplane-security-pack
/// pack-function`.  The JSON model intentionally mirrors the protocol
/// records for kernel modules: function exports reference
/// entries in `function_kcall_abis`, and the error/HCall tables are sorted
/// deterministic declarations consumed by deployment admission.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionModuleArtifactManifestV1 {
    pub metadata_version: u32,
    pub module_id: u32,
    pub module_kind: KernelModuleKindV1,
    pub primary_export_id: u32,
    pub abi_requirement: ModuleAbiRequirementV1,
    pub stack_budget: u32,
    pub trace_requirement: u32,
    #[serde(default)]
    pub flags: u32,
    #[serde(default)]
    pub exports: Vec<ModuleExportArtifactV1>,
    #[serde(default)]
    pub function_kcall_abis: Vec<FunctionKCallAbiV1>,
    #[serde(default)]
    pub required_hcalls: Vec<HCallRequirementV1>,
    #[serde(default)]
    pub error_codes: Vec<u32>,
    #[serde(default)]
    pub config_table: Vec<ModuleConfigEntryV1>,
    #[serde(default)]
    pub config_bytes: Vec<u8>,
    #[serde(default)]
    pub required_services: Vec<u32>,
}

/// Backward-compatible public spelling for the T7 security manifest.
///
/// T8 function artifacts use [`FunctionModuleArtifactManifestV1`] explicitly;
/// keeping this alias pointed at the security shape avoids silently changing
/// the metadata accepted by existing T7 callers.
pub type ModuleArtifactManifestV1 = SecurityModuleArtifactManifestV1;

/// Genesis-fixed POLICY build metadata; not a new wire protocol.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyModuleArtifactManifestV1 {
    pub module_id: u32,
    pub policy_id: u32,
    pub primary_export_id: u32,
    pub abi_requirement: ModuleAbiRequirementV1,
    pub stack_budget: u32,
    pub trace_requirement: u32,
    #[serde(default)]
    pub required_hcalls: Vec<HCallRequirementV1>,
    #[serde(default)]
    pub error_codes: Vec<u32>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContractManifestEnvelopeV1 {
    pub schema: u32,
    pub package: String,
    pub manifest: ContractManifestV1,
}

/// Kernel-module metadata is kept separate from `ContractManifestV1`: kernel
/// modules are trusted-domain artifacts and are never user contract members.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KernelModuleManifestV1 {
    pub schema: u32,
    pub module_id: String,
    pub module_kind: KernelModuleKindV1,
    pub abi_version: u32,
    pub primary_export_id: u32,
    #[serde(default)]
    pub imports: Vec<String>,
    #[serde(default)]
    pub exports: Vec<KernelModuleExportV1>,
    #[serde(default)]
    pub required_hcalls: Vec<u32>,
    pub stack_budget: u32,
    pub trace_requirement: TraceRequirementV1,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelModuleKindV1 {
    Policy,
    Security,
    Function,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KernelModuleExportV1 {
    pub export_id: u32,
    pub name: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceRequirementV1 {
    Effect,
    Lineage,
    Full,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_import_abi_is_complete_and_local() {
        let import = CallImportV1 {
            import_id: 0,
            target_contract: "self::worker_b".into(),
            target_entry_id: 3,
            parameters: vec!["u32".into()],
            returns: Vec::new(),
            object_slots: Vec::new(),
        };
        assert_eq!(import.expected_entry_abi().parameters, ["u32"]);
        assert_eq!(import.import_id, 0);
        assert_eq!(import.target_entry_id, 3);
    }

    #[test]
    fn manifest_has_a_separate_call_import_table() {
        let manifest = ContractManifestV1 {
            schema: CONTRACT_MANIFEST_SCHEMA,
            member: "root_a".into(),
            member_index: 0,
            domain_id: 1,
            heap_size: 4096,
            stack_size: 4096,
            instruction_budget: 1,
            call_imports: vec![CallImportV1 {
                import_id: 0,
                target_contract: "self::worker_b".into(),
                target_entry_id: 0,
                parameters: Vec::new(),
                returns: Vec::new(),
                object_slots: Vec::new(),
            }],
            ..ContractManifestV1::default()
        };
        assert_eq!(manifest.schema, CONTRACT_MANIFEST_SCHEMA);
        assert_eq!(manifest.call_imports.len(), 1);
        assert!(manifest.group_imports.is_empty());
    }
}

pub use txplane_abi::suite::stable_v1::entry_abi::ordinary_type_tag;
pub use txplane_abi::suite::stable_v1::resource_budget::RETURN_BYTES as MAX_ORDINARY_RETURN_BYTES;

/// Fixed byte positions bounded by both shared directional byte limits.
pub const MAX_FIXED_BYTE_POSITIONS: usize = {
    use txplane_abi::suite::stable_v1::resource_ledger::{MAX_CALL_DATA_BYTES, MAX_RETURN_BYTES};
    let bytes = if MAX_CALL_DATA_BYTES < MAX_RETURN_BYTES {
        MAX_CALL_DATA_BYTES
    } else {
        MAX_RETURN_BYTES
    };
    bytes as usize / 256
};

/// Default for legacy group interfaces without an explicit version field.
pub fn group_abi_v1() -> u32 {
    1
}

/// Validate explicit group ABI versions before linking independently built members.
pub fn validate_group_signature(
    version: u32,
    parameters: &[String],
    returns: &[String],
) -> Result<(), &'static str> {
    if version == 1 {
        if parameters.iter().any(|p| p != "u32") {
            return Err("legacy group ABI rejects new parameter types");
        }
        return Ok(());
    }
    if version != 2 {
        return Err("unknown group ABI version");
    }
    if returns != ["u32"] || parameters.len() > MAX_SCALAR_POSITIONS {
        return Err("invalid group result or position budget");
    }
    let mut record = entry_abi::EntryAbiRecordV1::default();
    record.param_type_count = parameters.len() as u32;
    record.return_type_count = 1;
    record.return_types[0] = entry_abi::ABI_TY_U32;
    for (i, p) in parameters.iter().enumerate() {
        record.param_types[i] =
            entry_abi::ordinary_type_tag(p).ok_or("unsupported group parameter")?;
    }
    let plan =
        entry_abi::EntryAbiAccessPlanV1::derive(&record).ok_or("invalid group parameter layout")?;
    if plan.param_exact_len.max(plan.param_max_len) as usize
        > txplane_abi::suite::stable_v1::trust_group::GROUP_PACKET_MAX_BYTES
            - txplane_abi::suite::stable_v1::trust_group::GROUP_PACKET_HEADER_BYTES
    {
        return Err("group packet byte budget exceeded");
    }
    Ok(())
}

fn is_group_abi_v1(value: &u32) -> bool {
    *value == 1
}

#[cfg(test)]
mod group_version_tests {
    use super::*;
    #[test]
    fn legacy_group_metadata_roundtrips_without_new_fields() {
        let value:GroupExportV1=serde_json::from_str(r#"{"name":"f","group_export_id":0,"rva_symbol":"group_m_f","parameters":["u32"],"returns":["u32"]}"#).unwrap();
        assert_eq!(value.abi_version, 1);
        assert!(serde_json::to_value(&value)
            .unwrap()
            .get("abi_version")
            .is_none());
        let mut new = value;
        new.abi_version = 2;
        assert_eq!(serde_json::to_value(new).unwrap()["abi_version"], 2);
    }
    #[test]
    fn group_schema_versions_and_payload_budget_fail_closed() {
        let scalar = vec!["u32".into()];
        let vector = vec!["vector<u32>".into()];
        assert!(validate_group_signature(1, &scalar, &scalar).is_ok());
        assert!(validate_group_signature(1, &vector, &scalar).is_err());
        assert!(validate_group_signature(2, &vector, &scalar).is_ok());
        assert!(validate_group_signature(3, &vector, &scalar).is_err());
        assert!(
            validate_group_signature(2, &["vector<u32>".into(), "u32".into()], &scalar).is_err()
        );
        let wide = format!(
            "struct_u32<1,1;{}>",
            (0..64)
                .map(|i| format!("f{i}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(validate_group_signature(2, &vec![wide; 64], &scalar).is_err());
        for ty in [
            "object_ref<7,1;struct_u32<11,1;price,quantity>>",
            "object_mut<7,1;struct_u32<11,1;price,quantity>>",
        ] {
            assert!(validate_group_signature(2, &[ty.into()], &scalar).is_err());
        }
    }
}
