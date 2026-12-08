//! Genesis POLICY, T7 SECURITY and T8 FUNCTION `ModuleArtifact` containers.
//!
//! JSON manifests are a user-facing build input only.  The emitted TXAR uses
//! the Stable V1 binary records from `txplane_abi`; this crate performs the
//! logical-ID/relative-offset to artifact-local-reference relocation and then
//! runs the shared protocol validator before returning any bytes.

use std::fmt;

use txplane_abi::suite::stable_v1::{
    artifact as wire, kernel_module::FunctionKCallAbiV1 as WireFunctionKCallAbiV1,
};
use txplane_artifact::{
    FunctionModuleArtifactManifestV1, KernelModuleKindV1, ModuleExportArtifactV1,
    SecurityModuleArtifactManifestV1,
};

pub const ARTIFACT_HEADER_LEN_V1: usize = wire::ArtifactObjectHeaderV1::BYTE_LEN;
pub const ARTIFACT_INVALID_ID_V1: u32 = wire::ARTIFACT_INVALID_ID_V1;
pub const SECURITY_METADATA_VERSION_V1: u32 = 2;
pub const SECURITY_HOOK_MASK_V1: u32 = 0b111;
pub const TRACE_REQUIREMENT_EFFECT_V1: u32 = wire::TRACE_REQUIREMENT_EFFECT_V1;
pub const TRACE_REQUIREMENT_LINEAGE_V1: u32 = wire::TRACE_REQUIREMENT_LINEAGE_V1;
/// Reserved by an older SDK draft; Stable V1 admits EFFECT or LINEAGE only.
pub const TRACE_REQUIREMENT_FULL_V1: u32 = 3;
pub const FUNCTION_METADATA_VERSION_V1: u32 = 2;
pub const FUNCTION_MODULE_OK_V1: u32 = 0;
pub const FUNCTION_MODULE_ERROR_V1: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecurityArtifactError {
    InvalidManifest(&'static str),
    InvalidPayload(&'static str),
    InvalidContainer(&'static str),
    Protocol(String),
    TooLarge,
}
impl fmt::Display for SecurityArtifactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidManifest(reason) => write!(f, "invalid security manifest: {reason}"),
            Self::InvalidPayload(reason) => write!(f, "invalid security ELF payload: {reason}"),
            Self::InvalidContainer(reason) => write!(f, "invalid TXAR container: {reason}"),
            Self::Protocol(reason) => write!(f, "invalid security artifact: {reason}"),
            Self::TooLarge => f.write_str("security artifact exceeds u32 size limit"),
        }
    }
}

impl std::error::Error for SecurityArtifactError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FunctionArtifactError {
    InvalidManifest(&'static str),
    InvalidPayload(&'static str),
    InvalidContainer(&'static str),
    Protocol(String),
    TooLarge,
}

impl fmt::Display for FunctionArtifactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidManifest(reason) => write!(f, "invalid function manifest: {reason}"),
            Self::InvalidPayload(reason) => write!(f, "invalid function ELF payload: {reason}"),
            Self::InvalidContainer(reason) => write!(f, "invalid TXAR container: {reason}"),
            Self::Protocol(reason) => write!(f, "invalid function artifact: {reason}"),
            Self::TooLarge => f.write_str("function artifact exceeds u32 size limit"),
        }
    }
}

impl std::error::Error for FunctionArtifactError {}

/// Validate and encode a SECURITY module artifact.
pub fn encode_security_artifact(
    manifest: &SecurityModuleArtifactManifestV1,
    elf: &[u8],
) -> Result<Vec<u8>, SecurityArtifactError> {
    encode_suite4_security_artifact(manifest, &[], elf)
}

/// Decode a SECURITY artifact without an error table.
///
/// Use [`decode_suite4_security_artifact`] for a lossless decode of artifacts
/// declaring errors. This restricted convenience API must never silently drop
/// protocol metadata when its result is re-encoded.
pub fn decode_security_artifact(
    bytes: &[u8],
) -> Result<(SecurityModuleArtifactManifestV1, &[u8]), SecurityArtifactError> {
    let (manifest, errors, payload) = decode_suite4_security_artifact(bytes)?;
    if !errors.is_empty() {
        return Err(SecurityArtifactError::InvalidContainer(
            "artifact declares errors; use decode_suite4_security_artifact to preserve them",
        ));
    }
    Ok((manifest, payload))
}

/// Losslessly decode SECURITY metadata, declared errors and ELF payload.
/// The tuple maps directly to [`encode_suite4_security_artifact`]'s arguments.
pub fn decode_suite4_security_artifact(
    bytes: &[u8],
) -> Result<(SecurityModuleArtifactManifestV1, Vec<u32>, &[u8]), SecurityArtifactError> {
    let decoded = decode_module_artifact(bytes, wire::MODULE_KIND_SECURITY_V1)
        .map_err(map_security_wire_error)?;
    let manifest = SecurityModuleArtifactManifestV1 {
        metadata_version: decoded.metadata.metadata_version,
        module_id: decoded.metadata.module_id,
        module_kind: KernelModuleKindV1::Security,
        primary_export_id: decoded.metadata.primary_export_id,
        abi_requirement: decoded.abi_requirement(),
        security_hook_mask: decoded.metadata.security_hook_mask,
        stack_budget: decoded.metadata.stack_budget,
        trace_requirement: decoded.metadata.trace_requirement,
        flags: decoded.metadata.flags,
        exports: decoded.exports,
        required_hcalls: decoded.required_hcalls,
        config_table: decoded.config_table,
        config_bytes: decoded.config_bytes,
    };
    validate_security_manifest(&manifest)?;
    let entry_offset = validate_rv32_elf(decoded.payload)?;
    validate_exports_against_entry(&manifest, entry_offset)?;
    Ok((manifest, decoded.error_codes, decoded.payload))
}

/// Validate and encode a SECURITY module artifact.
///
/// Both security encoders use the same fixed binary wire format. This full
/// interface also preserves the module's declared error-code table.
pub fn encode_suite4_security_artifact(
    manifest: &SecurityModuleArtifactManifestV1,
    error_codes: &[u32],
    elf: &[u8],
) -> Result<Vec<u8>, SecurityArtifactError> {
    let entry_offset = validate_rv32_elf(elf)?;
    let mut normalized = manifest.clone();
    if normalized.exports.is_empty() {
        normalized.exports.push(ModuleExportArtifactV1 {
            export_id: normalized.primary_export_id,
            entry_offset,
            abi_ref: 0,
            flags: 0,
        });
    }
    if normalized.exports.len() == 1 && normalized.exports[0].entry_offset == 0 {
        normalized.exports[0].entry_offset = entry_offset;
    }
    validate_security_manifest(&normalized)?;
    validate_exports_against_entry(&normalized, entry_offset)?;
    if error_codes.contains(&0) || error_codes.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(SecurityArtifactError::InvalidManifest(
            "error codes must be strictly ascending and non-zero",
        ));
    }
    encode_module_artifact(ModuleWireInput {
        module_id: normalized.module_id,
        policy_id: wire::ARTIFACT_INVALID_ID_V1,
        module_kind: wire::MODULE_KIND_SECURITY_V1,
        primary_export_id: normalized.primary_export_id,
        abi_requirement: normalized.abi_requirement,
        security_hook_mask: normalized.security_hook_mask,
        stack_budget: normalized.stack_budget,
        trace_requirement: normalized.trace_requirement,
        flags: normalized.flags,
        exports: &normalized.exports,
        function_kcall_abis: &[],
        required_hcalls: &normalized.required_hcalls,
        required_services: &[],
        error_codes,
        config_table: &normalized.config_table,
        config_bytes: &normalized.config_bytes,
        elf,
    })
    .map_err(map_security_wire_error)
}

/// Validate and encode a T8 FUNCTION module artifact.
///
/// This uses the same deterministic binary TXAR envelope as T7
/// SECURITY modules. Logical ABI references in the build manifest are
/// relocated to artifact-local table offsets.
pub fn encode_function_artifact(
    manifest: &FunctionModuleArtifactManifestV1,
    elf: &[u8],
) -> Result<Vec<u8>, FunctionArtifactError> {
    let entry_offset = validate_function_elf(elf)?;
    let mut normalized = manifest.clone();
    if normalized.exports.is_empty() {
        normalized.exports.push(ModuleExportArtifactV1 {
            export_id: normalized.primary_export_id,
            entry_offset,
            abi_ref: 1,
            flags: 0,
        });
    }
    if normalized.exports.len() == 1 && normalized.exports[0].entry_offset == 0 {
        normalized.exports[0].entry_offset = entry_offset;
    }
    validate_function_manifest(&normalized)?;
    validate_function_exports_against_entry(&normalized, entry_offset)?;
    encode_module_artifact(ModuleWireInput {
        module_id: normalized.module_id,
        policy_id: wire::ARTIFACT_INVALID_ID_V1,
        module_kind: wire::MODULE_KIND_FUNCTION_V1,
        primary_export_id: normalized.primary_export_id,
        abi_requirement: normalized.abi_requirement,
        security_hook_mask: 0,
        stack_budget: normalized.stack_budget,
        trace_requirement: normalized.trace_requirement,
        flags: normalized.flags,
        exports: &normalized.exports,
        function_kcall_abis: &normalized.function_kcall_abis,
        required_hcalls: &normalized.required_hcalls,
        required_services: &normalized.required_services,
        error_codes: &normalized.error_codes,
        config_table: &normalized.config_table,
        config_bytes: &normalized.config_bytes,
        elf,
    })
    .map_err(map_function_wire_error)
}

/// Decode, validate and borrow a T8 FUNCTION artifact.
pub fn decode_function_artifact(
    bytes: &[u8],
) -> Result<(FunctionModuleArtifactManifestV1, &[u8]), FunctionArtifactError> {
    decode_function_wire(bytes)
}

fn decode_function_wire(
    bytes: &[u8],
) -> Result<(FunctionModuleArtifactManifestV1, &[u8]), FunctionArtifactError> {
    let decoded = decode_module_artifact(bytes, wire::MODULE_KIND_FUNCTION_V1)
        .map_err(map_function_wire_error)?;
    let manifest = FunctionModuleArtifactManifestV1 {
        metadata_version: decoded.metadata.metadata_version,
        module_id: decoded.metadata.module_id,
        module_kind: KernelModuleKindV1::Function,
        primary_export_id: decoded.metadata.primary_export_id,
        abi_requirement: decoded.abi_requirement(),
        stack_budget: decoded.metadata.stack_budget,
        trace_requirement: decoded.metadata.trace_requirement,
        flags: decoded.metadata.flags,
        exports: decoded.exports,
        function_kcall_abis: decoded.function_kcall_abis,
        required_hcalls: decoded.required_hcalls,
        required_services: decoded.required_services,
        error_codes: decoded.error_codes,
        config_table: decoded.config_table,
        config_bytes: decoded.config_bytes,
    };
    validate_function_manifest(&manifest)?;
    let entry_offset = validate_function_elf(decoded.payload)?;
    validate_function_exports_against_entry(&manifest, entry_offset)?;
    Ok((manifest, decoded.payload))
}

#[derive(Debug)]
enum WireArtifactError {
    Invalid(&'static str),
    Protocol(wire::ArtifactError),
    TooLarge,
}

/// Encode a single-entry genesis POLICY using the same canonical TXAR encoder.
/// Policy configuration belongs to the invoking Entry ABI, not the module.
pub fn encode_policy_artifact(
    manifest: &txplane_artifact::PolicyModuleArtifactManifestV1,
    elf: &[u8],
) -> Result<Vec<u8>, String> {
    let entry_offset =
        crate::validate_suite4_module_elf(elf, &[]).map_err(|error| error.to_string())?;
    crate::module_analysis::analyze_policy_module_elf(elf, manifest.stack_budget)
        .map_err(|error| format!("POLICY static proof: {error}"))?;
    let exports = [ModuleExportArtifactV1 {
        export_id: manifest.primary_export_id,
        entry_offset,
        abi_ref: 0,
        flags: 0,
    }];
    encode_module_artifact(ModuleWireInput {
        module_id: manifest.module_id,
        module_kind: wire::MODULE_KIND_POLICY_V1,
        policy_id: manifest.policy_id,
        primary_export_id: manifest.primary_export_id,
        abi_requirement: manifest.abi_requirement,
        security_hook_mask: 0,
        stack_budget: manifest.stack_budget,
        trace_requirement: manifest.trace_requirement,
        flags: 0,
        exports: &exports,
        function_kcall_abis: &[],
        required_hcalls: &manifest.required_hcalls,
        required_services: &[],
        error_codes: &manifest.error_codes,
        config_table: &[],
        config_bytes: &[],
        elf,
    })
    .map_err(|error| format!("invalid POLICY artifact: {error:?}"))
}

/// Reuse canonical decoding so the shared analysis adapter can inspect every POLICY export.
pub(crate) fn decode_policy_analysis_input(
    bytes: &[u8],
) -> Result<(u32, Vec<u32>, &[u8]), SecurityArtifactError> {
    decode_analysis_input(bytes, wire::MODULE_KIND_POLICY_V1)
}

pub(crate) fn decode_function_analysis_input(
    bytes: &[u8],
) -> Result<(u32, Vec<u32>, &[u8]), SecurityArtifactError> {
    decode_analysis_input(bytes, wire::MODULE_KIND_FUNCTION_V1)
}

pub(crate) fn decode_security_analysis_input(
    bytes: &[u8],
) -> Result<(u32, Vec<u32>, &[u8]), SecurityArtifactError> {
    decode_analysis_input(bytes, wire::MODULE_KIND_SECURITY_V1)
}

/// Production analysis follows canonical TXAR constraints. Contiguous logical IDs are an SDK JSON manifest
/// requirement.
fn decode_analysis_input(
    bytes: &[u8],
    kind: u32,
) -> Result<(u32, Vec<u32>, &[u8]), SecurityArtifactError> {
    let metadata = wire::validate_module_artifact(bytes)
        .map_err(|error| map_security_wire_error(WireArtifactError::Protocol(error)))?;
    if metadata.module_kind != kind {
        return Err(SecurityArtifactError::InvalidContainer(
            "unexpected module kind",
        ));
    }
    if metadata.export_table.count as usize > txplane_abi::support::rv32_verify::MAX_ENTRIES {
        return Err(SecurityArtifactError::InvalidContainer(
            "module analysis entry limit exceeded",
        ));
    }
    let header = wire::ArtifactObjectHeaderV1::from_le_bytes(bytes)
        .ok_or(SecurityArtifactError::InvalidContainer("truncated header"))?;
    let end = header
        .payload_offset
        .checked_add(header.payload_length)
        .ok_or(SecurityArtifactError::TooLarge)?;
    let payload = bytes
        .get(header.payload_offset as usize..end as usize)
        .ok_or(SecurityArtifactError::InvalidContainer(
            "invalid payload range",
        ))?;
    let entries = (0..metadata.export_table.count)
        .map(|index| {
            wire::module_export_at(bytes, metadata, index)
                .map(|export| export.entry_offset)
                .ok_or(SecurityArtifactError::InvalidContainer(
                    "invalid export table",
                ))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((metadata.stack_budget, entries, payload))
}

struct ModuleWireInput<'a> {
    module_id: u32,
    policy_id: u32,
    module_kind: u32,
    primary_export_id: u32,
    abi_requirement: txplane_artifact::ModuleAbiRequirementV1,
    security_hook_mask: u32,
    stack_budget: u32,
    trace_requirement: u32,
    flags: u32,
    exports: &'a [ModuleExportArtifactV1],
    function_kcall_abis: &'a [txplane_artifact::FunctionKCallAbiV1],
    required_hcalls: &'a [txplane_artifact::HCallRequirementV1],
    required_services: &'a [u32],
    error_codes: &'a [u32],
    config_table: &'a [txplane_artifact::ModuleConfigEntryV1],
    config_bytes: &'a [u8],
    elf: &'a [u8],
}

struct DecodedModule<'a> {
    metadata: wire::ModuleArtifactMetadataV2,
    exports: Vec<ModuleExportArtifactV1>,
    function_kcall_abis: Vec<txplane_artifact::FunctionKCallAbiV1>,
    required_hcalls: Vec<txplane_artifact::HCallRequirementV1>,
    required_services: Vec<u32>,
    error_codes: Vec<u32>,
    config_table: Vec<txplane_artifact::ModuleConfigEntryV1>,
    config_bytes: Vec<u8>,
    payload: &'a [u8],
}

impl DecodedModule<'_> {
    fn abi_requirement(&self) -> txplane_artifact::ModuleAbiRequirementV1 {
        txplane_artifact::ModuleAbiRequirementV1 {
            txplane_abi: self.metadata.abi_requirement.txplane_abi,
            kcall_abi: self.metadata.abi_requirement.kcall_abi,
            hcall_abi: self.metadata.abi_requirement.hcall_abi,
            hook_abi: self.metadata.abi_requirement.hook_abi,
            kernel_module_abi: self.metadata.abi_requirement.kernel_module_abi,
        }
    }
}

fn map_security_wire_error(error: WireArtifactError) -> SecurityArtifactError {
    match error {
        WireArtifactError::Invalid(reason) => SecurityArtifactError::InvalidContainer(reason),
        WireArtifactError::Protocol(error) => SecurityArtifactError::Protocol(format!("{error:?}")),
        WireArtifactError::TooLarge => SecurityArtifactError::TooLarge,
    }
}

fn map_function_wire_error(error: WireArtifactError) -> FunctionArtifactError {
    match error {
        WireArtifactError::Invalid(reason) => FunctionArtifactError::InvalidContainer(reason),
        WireArtifactError::Protocol(error) => FunctionArtifactError::Protocol(format!("{error:?}")),
        WireArtifactError::TooLarge => FunctionArtifactError::TooLarge,
    }
}

fn encode_module_artifact(input: ModuleWireInput<'_>) -> Result<Vec<u8>, WireArtifactError> {
    let metadata_offset = ARTIFACT_HEADER_LEN_V1;
    let mut cursor = metadata_offset
        .checked_add(wire::ModuleArtifactMetadataV2::BYTE_LEN)
        .ok_or(WireArtifactError::TooLarge)?;

    let export_table = reserve_table(
        &mut cursor,
        input.exports.len(),
        wire::ModuleExportEntryV1::BYTE_LEN,
    )?;
    let function_table = reserve_table(
        &mut cursor,
        input.function_kcall_abis.len(),
        WireFunctionKCallAbiV1::BYTE_LEN,
    )?;
    let hcall_table = reserve_table(
        &mut cursor,
        input.required_hcalls.len(),
        wire::HCallRequirementV1::BYTE_LEN,
    )?;
    let service_table = reserve_table(&mut cursor, input.required_services.len(), 16)?;
    let error_table = reserve_table(&mut cursor, input.error_codes.len(), 4)?;
    let config_table = reserve_table(
        &mut cursor,
        input.config_table.len(),
        wire::ModuleConfigEntryV1::BYTE_LEN,
    )?;

    // Suite 4 V1 has no standalone layout-descriptor table. Store the SDK's
    // opaque logical layout tokens in the metadata config span and relocate
    // ABI references to those immutable four-byte cells.
    let config_span_start = cursor;
    let mut layout_refs = Vec::with_capacity(input.function_kcall_abis.len());
    let mut layout_cells = Vec::new();
    for abi in input.function_kcall_abis {
        let request = reserve_layout_cell(&mut cursor, abi.request_layout_ref, &mut layout_cells)?;
        let result = reserve_layout_cell(&mut cursor, abi.result_layout_ref, &mut layout_cells)?;
        layout_refs.push((request, result));
    }

    let mut wire_config_entries = Vec::with_capacity(input.config_table.len());
    let mut config_fragments = Vec::with_capacity(input.config_table.len());
    for entry in input.config_table {
        cursor = align4_wire(cursor)?;
        let start = usize::try_from(entry.offset).map_err(|_| WireArtifactError::TooLarge)?;
        let length = usize::try_from(entry.length).map_err(|_| WireArtifactError::TooLarge)?;
        let end = start
            .checked_add(length)
            .ok_or(WireArtifactError::TooLarge)?;
        let fragment = input
            .config_bytes
            .get(start..end)
            .ok_or(WireArtifactError::Invalid("configuration range is invalid"))?;
        wire_config_entries.push(wire::ModuleConfigEntryV1::new(
            checked_u32(cursor)?,
            entry.length,
        ));
        config_fragments.push((cursor, fragment));
        cursor = cursor
            .checked_add(fragment.len())
            .ok_or(WireArtifactError::TooLarge)?;
    }
    let config_span = if cursor == config_span_start {
        wire::ArtifactSpanRefV1::empty()
    } else {
        wire::ArtifactSpanRefV1 {
            offset: checked_u32(config_span_start)?,
            length: checked_u32(cursor - config_span_start)?,
        }
    };

    let payload_offset_usize = align4_wire(cursor)?;
    let payload_length = checked_u32(input.elf.len())?;
    let total_size_usize = align4_wire(
        payload_offset_usize
            .checked_add(input.elf.len())
            .ok_or(WireArtifactError::TooLarge)?,
    )?;
    let header = wire::ArtifactObjectHeaderV1::new(
        wire::ARTIFACT_KIND_MODULE_V1,
        checked_u32(total_size_usize)?,
        checked_u32(metadata_offset)?,
        checked_u32(payload_offset_usize - metadata_offset)?,
        checked_u32(payload_offset_usize)?,
        payload_length,
    );
    let metadata = wire::ModuleArtifactMetadataV2 {
        metadata_version: wire::ModuleArtifactMetadataV2::VERSION,
        module_id: input.module_id,
        module_kind: input.module_kind,
        primary_export_id: input.primary_export_id,
        abi_requirement: wire::ModuleAbiRequirementV1 {
            txplane_abi: input.abi_requirement.txplane_abi,
            kcall_abi: input.abi_requirement.kcall_abi,
            hcall_abi: input.abi_requirement.hcall_abi,
            hook_abi: input.abi_requirement.hook_abi,
            kernel_module_abi: input.abi_requirement.kernel_module_abi,
        },
        policy_id: input.policy_id,
        security_hook_mask: input.security_hook_mask,
        stack_budget: input.stack_budget,
        trace_requirement: input.trace_requirement,
        flags: input.flags,
        export_table,
        function_kcall_abi_table: function_table,
        hcall_requirement_table: hcall_table,
        error_code_table: error_table,
        config_table,
        config_bytes: config_span,
        service_requirement_table: service_table,
    };

    let mut bytes = vec![0u8; total_size_usize];
    write_at(&mut bytes, 0, &header.to_le_bytes())?;
    write_at(&mut bytes, metadata_offset, &metadata.to_le_bytes())?;
    for (index, export) in input.exports.iter().enumerate() {
        let abi_ref = if export.abi_ref == 0 {
            0
        } else {
            function_table
                .offset
                .checked_add(
                    (export.abi_ref - 1)
                        .checked_mul(WireFunctionKCallAbiV1::BYTE_LEN as u32)
                        .ok_or(WireArtifactError::TooLarge)?,
                )
                .ok_or(WireArtifactError::TooLarge)?
        };
        write_table_row(
            &mut bytes,
            export_table,
            index,
            &wire::ModuleExportEntryV1 {
                export_id: export.export_id,
                entry_offset: export.entry_offset,
                abi_ref,
                flags: export.flags,
            }
            .to_le_bytes(),
        )?;
    }
    for (index, abi) in input.function_kcall_abis.iter().enumerate() {
        let (request_layout_ref, result_layout_ref) = layout_refs[index];
        write_table_row(
            &mut bytes,
            function_table,
            index,
            &WireFunctionKCallAbiV1 {
                request_layout_ref,
                result_layout_ref,
                max_request_bytes: abi.max_request_bytes,
                max_result_bytes: abi.max_result_bytes,
                error_list_first: abi.error_list_first,
                error_list_count: abi.error_list_count,
            }
            .to_le_bytes(),
        )?;
    }
    for (index, requirement) in input.required_hcalls.iter().enumerate() {
        write_table_row(
            &mut bytes,
            hcall_table,
            index,
            &wire::HCallRequirementV1::new(requirement.hcall_id, requirement.hcall_abi)
                .to_le_bytes(),
        )?;
    }
    for (index, service) in input.required_services.iter().enumerate() {
        let row = txplane_abi::suite::stable_v1::context::object_services::ServiceImportV1::core(
            index as u32 + 1,
            *service,
        );
        write_table_row(&mut bytes, service_table, index, &row.to_le_bytes())?;
    }
    for (index, error_code) in input.error_codes.iter().enumerate() {
        write_table_row(&mut bytes, error_table, index, &error_code.to_le_bytes())?;
    }
    for (index, entry) in wire_config_entries.iter().enumerate() {
        write_table_row(&mut bytes, config_table, index, &entry.to_le_bytes())?;
    }
    for (offset, value) in layout_cells {
        write_at(&mut bytes, offset, &value.to_le_bytes())?;
    }
    for (offset, fragment) in config_fragments {
        write_at(&mut bytes, offset, fragment)?;
    }
    write_at(&mut bytes, payload_offset_usize, input.elf)?;
    wire::validate_module_artifact(&bytes).map_err(WireArtifactError::Protocol)?;
    Ok(bytes)
}

fn decode_module_artifact(
    bytes: &[u8],
    expected_kind: u32,
) -> Result<DecodedModule<'_>, WireArtifactError> {
    let metadata = wire::validate_module_artifact(bytes).map_err(WireArtifactError::Protocol)?;
    if metadata.module_kind != expected_kind {
        return Err(WireArtifactError::Invalid("unexpected module kind"));
    }
    let header = wire::ArtifactObjectHeaderV1::from_le_bytes(bytes)
        .ok_or(WireArtifactError::Invalid("truncated header"))?;
    let payload_start =
        usize::try_from(header.payload_offset).map_err(|_| WireArtifactError::TooLarge)?;
    let payload_length =
        usize::try_from(header.payload_length).map_err(|_| WireArtifactError::TooLarge)?;
    let payload_end = payload_start
        .checked_add(payload_length)
        .ok_or(WireArtifactError::TooLarge)?;
    let payload = bytes
        .get(payload_start..payload_end)
        .ok_or(WireArtifactError::Invalid("invalid payload range"))?;

    let mut exports = Vec::with_capacity(metadata.export_table.count as usize);
    for index in 0..metadata.export_table.count {
        let export = wire::module_export_at(bytes, metadata, index)
            .ok_or(WireArtifactError::Invalid("invalid export table"))?;
        let abi_ref = if export.abi_ref == 0 {
            0
        } else {
            export
                .abi_ref
                .checked_sub(metadata.function_kcall_abi_table.offset)
                .filter(|relative| *relative % WireFunctionKCallAbiV1::BYTE_LEN as u32 == 0)
                .map(|relative| relative / WireFunctionKCallAbiV1::BYTE_LEN as u32 + 1)
                .ok_or(WireArtifactError::Invalid("invalid function ABI reference"))?
        };
        exports.push(ModuleExportArtifactV1 {
            export_id: export.export_id,
            entry_offset: export.entry_offset,
            abi_ref,
            flags: export.flags,
        });
    }

    let mut function_kcall_abis =
        Vec::with_capacity(metadata.function_kcall_abi_table.count as usize);
    for index in 0..metadata.function_kcall_abi_table.count {
        let row = WireFunctionKCallAbiV1::from_le_bytes(table_row(
            bytes,
            metadata.function_kcall_abi_table,
            index,
        )?)
        .ok_or(WireArtifactError::Invalid("invalid function ABI table"))?;
        function_kcall_abis.push(txplane_artifact::FunctionKCallAbiV1 {
            request_layout_ref: decode_layout_cell(
                bytes,
                metadata.config_bytes,
                row.request_layout_ref,
            )?,
            result_layout_ref: decode_layout_cell(
                bytes,
                metadata.config_bytes,
                row.result_layout_ref,
            )?,
            max_request_bytes: row.max_request_bytes,
            max_result_bytes: row.max_result_bytes,
            error_list_first: row.error_list_first,
            error_list_count: row.error_list_count,
        });
    }

    let mut required_hcalls = Vec::with_capacity(metadata.hcall_requirement_table.count as usize);
    for index in 0..metadata.hcall_requirement_table.count {
        let row = wire::HCallRequirementV1::from_le_bytes(table_row(
            bytes,
            metadata.hcall_requirement_table,
            index,
        )?)
        .ok_or(WireArtifactError::Invalid("invalid HCALL table"))?;
        required_hcalls.push(txplane_artifact::HCallRequirementV1 {
            hcall_id: row.hcall_id,
            hcall_abi: row.hcall_abi,
        });
    }

    let mut error_codes = Vec::with_capacity(metadata.error_code_table.count as usize);
    for index in 0..metadata.error_code_table.count {
        error_codes.push(
            wire::module_error_code_at(bytes, metadata, index)
                .ok_or(WireArtifactError::Invalid("invalid error table"))?,
        );
    }

    let mut config_table = Vec::with_capacity(metadata.config_table.count as usize);
    let mut config_bytes = Vec::new();
    for index in 0..metadata.config_table.count {
        let row = wire::ModuleConfigEntryV1::from_le_bytes(table_row(
            bytes,
            metadata.config_table,
            index,
        )?)
        .ok_or(WireArtifactError::Invalid("invalid configuration table"))?;
        let start = usize::try_from(row.offset).map_err(|_| WireArtifactError::TooLarge)?;
        let length = usize::try_from(row.length).map_err(|_| WireArtifactError::TooLarge)?;
        let end = start
            .checked_add(length)
            .ok_or(WireArtifactError::TooLarge)?;
        let fragment = bytes
            .get(start..end)
            .ok_or(WireArtifactError::Invalid("invalid configuration range"))?;
        config_table.push(txplane_artifact::ModuleConfigEntryV1 {
            offset: checked_u32(config_bytes.len())?,
            length: row.length,
        });
        config_bytes.extend_from_slice(fragment);
    }

    Ok(DecodedModule {
        metadata,
        exports,
        function_kcall_abis,
        required_hcalls,
        required_services: (0..metadata.service_requirement_table.count)
            .map(|i| {
                wire::module_service_import_at(bytes, metadata, i)
                    .map(|row| row.service_id)
                    .ok_or(WireArtifactError::Invalid("invalid Core import"))
            })
            .collect::<Result<Vec<_>, _>>()?,
        error_codes,
        config_table,
        config_bytes,
        payload,
    })
}

fn reserve_table(
    cursor: &mut usize,
    count: usize,
    entry_size: usize,
) -> Result<wire::ArtifactTableRefV1, WireArtifactError> {
    if count == 0 {
        return Ok(wire::ArtifactTableRefV1::empty());
    }
    let offset = checked_u32(*cursor)?;
    let byte_len = count
        .checked_mul(entry_size)
        .ok_or(WireArtifactError::TooLarge)?;
    *cursor = cursor
        .checked_add(byte_len)
        .ok_or(WireArtifactError::TooLarge)?;
    Ok(wire::ArtifactTableRefV1::new(
        offset,
        checked_u32(count)?,
        checked_u32(entry_size)?,
    ))
}

fn reserve_layout_cell(
    cursor: &mut usize,
    logical_ref: u32,
    cells: &mut Vec<(usize, u32)>,
) -> Result<u32, WireArtifactError> {
    if logical_ref == 0 {
        return Ok(0);
    }
    let offset = checked_u32(*cursor)?;
    cells.push((*cursor, logical_ref));
    *cursor = cursor.checked_add(4).ok_or(WireArtifactError::TooLarge)?;
    Ok(offset)
}

fn decode_layout_cell(
    bytes: &[u8],
    span: wire::ArtifactSpanRefV1,
    offset: u32,
) -> Result<u32, WireArtifactError> {
    if offset == 0 {
        return Ok(0);
    }
    let span_end = span
        .offset
        .checked_add(span.length)
        .ok_or(WireArtifactError::TooLarge)?;
    if span.is_empty()
        || offset < span.offset
        || offset.checked_add(4).is_none_or(|end| end > span_end)
    {
        return Err(WireArtifactError::Invalid(
            "layout reference is outside metadata span",
        ));
    }
    let start = usize::try_from(offset).map_err(|_| WireArtifactError::TooLarge)?;
    let value = bytes
        .get(start..start + 4)
        .ok_or(WireArtifactError::Invalid("invalid layout reference"))?;
    Ok(u32::from_le_bytes(value.try_into().map_err(|_| {
        WireArtifactError::Invalid("invalid layout reference")
    })?))
}

fn table_row(
    bytes: &[u8],
    table: wire::ArtifactTableRefV1,
    index: u32,
) -> Result<&[u8], WireArtifactError> {
    if index >= table.count {
        return Err(WireArtifactError::Invalid("table index is out of range"));
    }
    let start = table
        .offset
        .checked_add(
            index
                .checked_mul(table.entry_size)
                .ok_or(WireArtifactError::TooLarge)?,
        )
        .ok_or(WireArtifactError::TooLarge)?;
    let end = start
        .checked_add(table.entry_size)
        .ok_or(WireArtifactError::TooLarge)?;
    bytes
        .get(start as usize..end as usize)
        .ok_or(WireArtifactError::Invalid("table range is invalid"))
}

fn write_table_row(
    bytes: &mut [u8],
    table: wire::ArtifactTableRefV1,
    index: usize,
    row: &[u8],
) -> Result<(), WireArtifactError> {
    if row.len() != table.entry_size as usize || index >= table.count as usize {
        return Err(WireArtifactError::Invalid("invalid table row"));
    }
    let offset = usize::try_from(table.offset)
        .map_err(|_| WireArtifactError::TooLarge)?
        .checked_add(
            index
                .checked_mul(row.len())
                .ok_or(WireArtifactError::TooLarge)?,
        )
        .ok_or(WireArtifactError::TooLarge)?;
    write_at(bytes, offset, row)
}

fn write_at(bytes: &mut [u8], offset: usize, value: &[u8]) -> Result<(), WireArtifactError> {
    let end = offset
        .checked_add(value.len())
        .ok_or(WireArtifactError::TooLarge)?;
    bytes
        .get_mut(offset..end)
        .ok_or(WireArtifactError::Invalid("artifact range is invalid"))?
        .copy_from_slice(value);
    Ok(())
}

fn checked_u32(value: usize) -> Result<u32, WireArtifactError> {
    u32::try_from(value).map_err(|_| WireArtifactError::TooLarge)
}

fn align4_wire(value: usize) -> Result<usize, WireArtifactError> {
    value
        .checked_add(3)
        .map(|aligned| aligned & !3)
        .ok_or(WireArtifactError::TooLarge)
}

pub fn validate_function_manifest(
    manifest: &FunctionModuleArtifactManifestV1,
) -> Result<(), FunctionArtifactError> {
    if manifest.metadata_version != FUNCTION_METADATA_VERSION_V1 {
        return Err(FunctionArtifactError::InvalidManifest(
            "metadata_version must be 2",
        ));
    }
    if manifest.required_services.len() > 16
        || manifest.required_services.windows(2).any(|p| p[0] >= p[1])
        || manifest
            .required_services
            .iter()
            .any(|id| !txplane_abi::suite::stable_v1::context::object_services::known(*id))
    {
        return Err(FunctionArtifactError::InvalidManifest(
            "invalid or unordered Core service imports",
        ));
    }
    if manifest.module_id == 0 || manifest.module_id == ARTIFACT_INVALID_ID_V1 {
        return Err(FunctionArtifactError::InvalidManifest(
            "module_id must be non-zero",
        ));
    }
    if manifest.module_kind != KernelModuleKindV1::Function {
        return Err(FunctionArtifactError::InvalidManifest(
            "module_kind must be function",
        ));
    }
    if manifest.primary_export_id == ARTIFACT_INVALID_ID_V1 {
        return Err(FunctionArtifactError::InvalidManifest(
            "primary_export_id is invalid",
        ));
    }
    if manifest.abi_requirement.txplane_abi == 0
        || manifest.abi_requirement.kcall_abi == 0
        || manifest.abi_requirement.hcall_abi == 0
        || manifest.abi_requirement.kernel_module_abi == 0
        || manifest.abi_requirement.hook_abi != 0
    {
        return Err(FunctionArtifactError::InvalidManifest(
            "function ABI requirements must be non-zero except hook_abi",
        ));
    }
    if manifest.stack_budget == 0 {
        return Err(FunctionArtifactError::InvalidManifest(
            "stack_budget must be non-zero",
        ));
    }
    if !matches!(
        manifest.trace_requirement,
        TRACE_REQUIREMENT_EFFECT_V1 | TRACE_REQUIREMENT_LINEAGE_V1 | TRACE_REQUIREMENT_FULL_V1
    ) {
        return Err(FunctionArtifactError::InvalidManifest(
            "invalid trace_requirement",
        ));
    }
    if manifest.flags != 0 {
        return Err(FunctionArtifactError::InvalidManifest(
            "flags must be zero in V1",
        ));
    }
    if manifest.exports.is_empty()
        || manifest
            .exports
            .iter()
            .enumerate()
            .any(|(expected, export)| export.export_id != expected as u32)
    {
        return Err(FunctionArtifactError::InvalidManifest(
            "exports must be in dense ascending order",
        ));
    }
    if manifest.primary_export_id as usize >= manifest.exports.len() {
        return Err(FunctionArtifactError::InvalidManifest(
            "primary export is not declared",
        ));
    }
    if manifest.function_kcall_abis.is_empty() {
        return Err(FunctionArtifactError::InvalidManifest(
            "function KCALL ABI table must not be empty",
        ));
    }
    let mut referenced_abis = vec![false; manifest.function_kcall_abis.len()];
    for export in &manifest.exports {
        if export.flags != 0 {
            return Err(FunctionArtifactError::InvalidManifest(
                "function export flags must be zero",
            ));
        }
        if export.abi_ref != 0 {
            let index = usize::try_from(export.abi_ref - 1)
                .map_err(|_| FunctionArtifactError::InvalidManifest("invalid ABI reference"))?;
            if index >= referenced_abis.len() {
                return Err(FunctionArtifactError::InvalidManifest(
                    "export ABI reference is outside the ABI table",
                ));
            }
            referenced_abis[index] = true;
        }
    }
    let primary_export = &manifest.exports[manifest.primary_export_id as usize];
    if primary_export.abi_ref == 0 {
        return Err(FunctionArtifactError::InvalidManifest(
            "primary function export requires an ABI reference",
        ));
    }
    if referenced_abis.iter().any(|used| !used) {
        return Err(FunctionArtifactError::InvalidManifest(
            "every function ABI record must be referenced by an export",
        ));
    }
    if manifest
        .error_codes
        .windows(2)
        .any(|pair| pair[0] >= pair[1])
        || manifest.error_codes.contains(&0)
    {
        return Err(FunctionArtifactError::InvalidManifest(
            "error codes must be strictly ascending and non-zero",
        ));
    }
    for abi in &manifest.function_kcall_abis {
        if abi.request_layout_ref == 0 && abi.max_request_bytes != 0
            || abi.result_layout_ref == 0 && abi.max_result_bytes != 0
        {
            return Err(FunctionArtifactError::InvalidManifest(
                "empty layouts must have zero maximum length",
            ));
        }
        if abi
            .error_list_first
            .checked_add(abi.error_list_count)
            .is_none_or(|end| {
                usize::try_from(end).map_or(true, |end| end > manifest.error_codes.len())
            })
        {
            return Err(FunctionArtifactError::InvalidManifest(
                "function ABI error range is invalid",
            ));
        }
    }
    let hcall_ids = manifest
        .required_hcalls
        .iter()
        .map(|requirement| requirement.hcall_id)
        .collect::<Vec<_>>();
    if manifest
        .required_hcalls
        .iter()
        .any(|requirement| requirement.hcall_abi == 0)
        || hcall_ids.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(FunctionArtifactError::InvalidManifest(
            "required HCALLs must have non-zero ABI and ascending ids",
        ));
    }
    validate_function_config(manifest)
}

fn validate_function_config(
    manifest: &FunctionModuleArtifactManifestV1,
) -> Result<(), FunctionArtifactError> {
    let config_len =
        u32::try_from(manifest.config_bytes.len()).map_err(|_| FunctionArtifactError::TooLarge)?;
    if manifest.config_table.is_empty() && !manifest.config_bytes.is_empty() {
        return Err(FunctionArtifactError::InvalidManifest(
            "configuration bytes require a configuration table",
        ));
    }
    let mut previous_end = 0u32;
    for entry in &manifest.config_table {
        if entry.length == 0 || entry.offset != previous_end {
            return Err(FunctionArtifactError::InvalidManifest(
                "configuration ranges must be contiguous and non-empty",
            ));
        }
        let end = entry
            .offset
            .checked_add(entry.length)
            .ok_or(FunctionArtifactError::TooLarge)?;
        if end > config_len {
            return Err(FunctionArtifactError::InvalidManifest(
                "configuration range is invalid",
            ));
        }
        previous_end = end;
    }
    if previous_end != config_len {
        return Err(FunctionArtifactError::InvalidManifest(
            "configuration table must cover all configuration bytes",
        ));
    }
    Ok(())
}

fn validate_function_exports_against_entry(
    manifest: &FunctionModuleArtifactManifestV1,
    elf_entry_offset: u32,
) -> Result<(), FunctionArtifactError> {
    if manifest
        .exports
        .iter()
        .find(|export| export.export_id == manifest.primary_export_id)
        .is_none_or(|export| export.entry_offset != elf_entry_offset)
    {
        return Err(FunctionArtifactError::InvalidManifest(
            "primary export entry offset does not match ELF entry",
        ));
    }
    Ok(())
}

fn validate_function_elf(elf: &[u8]) -> Result<u32, FunctionArtifactError> {
    validate_rv32_elf(elf).map_err(|error| match error {
        SecurityArtifactError::InvalidPayload(reason) => {
            FunctionArtifactError::InvalidPayload(reason)
        }
        SecurityArtifactError::TooLarge => FunctionArtifactError::TooLarge,
        _ => FunctionArtifactError::InvalidPayload("invalid RV32 ELF"),
    })
}

pub fn validate_security_manifest(
    manifest: &SecurityModuleArtifactManifestV1,
) -> Result<(), SecurityArtifactError> {
    if manifest.metadata_version != SECURITY_METADATA_VERSION_V1 {
        return Err(SecurityArtifactError::InvalidManifest(
            "metadata_version must be 2",
        ));
    }
    if manifest.module_id == ARTIFACT_INVALID_ID_V1 || manifest.module_id == 0 {
        return Err(SecurityArtifactError::InvalidManifest(
            "module_id must be non-zero",
        ));
    }
    if !matches!(
        manifest.module_kind,
        txplane_artifact::KernelModuleKindV1::Security
    ) {
        return Err(SecurityArtifactError::InvalidManifest(
            "module_kind must be security",
        ));
    }
    if manifest.primary_export_id == ARTIFACT_INVALID_ID_V1 {
        return Err(SecurityArtifactError::InvalidManifest(
            "primary_export_id is invalid",
        ));
    }
    if manifest.abi_requirement.txplane_abi == 0
        || manifest.abi_requirement.kcall_abi == 0
        || manifest.abi_requirement.hcall_abi == 0
        || manifest.abi_requirement.hook_abi == 0
        || manifest.abi_requirement.kernel_module_abi == 0
    {
        return Err(SecurityArtifactError::InvalidManifest(
            "ABI requirements must be non-zero",
        ));
    }
    if manifest.security_hook_mask == 0 || manifest.security_hook_mask & !SECURITY_HOOK_MASK_V1 != 0
    {
        return Err(SecurityArtifactError::InvalidManifest(
            "invalid security_hook_mask",
        ));
    }
    if manifest.stack_budget == 0 {
        return Err(SecurityArtifactError::InvalidManifest(
            "stack_budget must be non-zero",
        ));
    }
    if !matches!(
        manifest.trace_requirement,
        TRACE_REQUIREMENT_EFFECT_V1 | TRACE_REQUIREMENT_LINEAGE_V1 | TRACE_REQUIREMENT_FULL_V1
    ) {
        return Err(SecurityArtifactError::InvalidManifest(
            "invalid trace_requirement",
        ));
    }
    if manifest.flags != 0 {
        return Err(SecurityArtifactError::InvalidManifest(
            "flags must be zero in V1",
        ));
    }
    if manifest.exports.is_empty()
        || manifest
            .exports
            .iter()
            .enumerate()
            .any(|(expected, export)| export.export_id != expected as u32)
    {
        return Err(SecurityArtifactError::InvalidManifest(
            "exports must be in dense ascending order",
        ));
    }
    let export_ids = manifest
        .exports
        .iter()
        .map(|export| export.export_id)
        .collect::<Vec<_>>();
    if manifest.primary_export_id as usize >= export_ids.len() {
        return Err(SecurityArtifactError::InvalidManifest(
            "primary export is not declared",
        ));
    }
    if manifest
        .exports
        .iter()
        .any(|export| export.abi_ref != 0 || export.flags != 0)
    {
        return Err(SecurityArtifactError::InvalidManifest(
            "security exports cannot carry KCALL ABI",
        ));
    }
    let hcall_ids = manifest
        .required_hcalls
        .iter()
        .map(|requirement| requirement.hcall_id)
        .collect::<Vec<_>>();
    if manifest
        .required_hcalls
        .iter()
        .any(|requirement| requirement.hcall_abi == 0)
    {
        return Err(SecurityArtifactError::InvalidManifest(
            "required HCALL ABI must be non-zero",
        ));
    }
    if hcall_ids.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(SecurityArtifactError::InvalidManifest(
            "required HCALL ids must be strictly ascending",
        ));
    }
    let config_len =
        u32::try_from(manifest.config_bytes.len()).map_err(|_| SecurityArtifactError::TooLarge)?;
    if manifest.config_table.is_empty() && !manifest.config_bytes.is_empty() {
        return Err(SecurityArtifactError::InvalidManifest(
            "configuration bytes require a configuration table",
        ));
    }
    let mut previous_end = 0u32;
    for entry in &manifest.config_table {
        if entry.length == 0 || entry.offset != previous_end {
            return Err(SecurityArtifactError::InvalidManifest(
                "configuration ranges must be contiguous and non-empty",
            ));
        }
        let end = entry
            .offset
            .checked_add(entry.length)
            .ok_or(SecurityArtifactError::TooLarge)?;
        if entry.offset < previous_end || end > config_len {
            return Err(SecurityArtifactError::InvalidManifest(
                "configuration range is invalid",
            ));
        }
        previous_end = end;
    }
    if previous_end != config_len {
        return Err(SecurityArtifactError::InvalidManifest(
            "configuration table must cover all configuration bytes",
        ));
    }
    Ok(())
}

fn validate_exports_against_entry(
    manifest: &SecurityModuleArtifactManifestV1,
    elf_entry_offset: u32,
) -> Result<(), SecurityArtifactError> {
    if manifest
        .exports
        .iter()
        .find(|export| export.export_id == manifest.primary_export_id)
        .is_none_or(|export| export.entry_offset != elf_entry_offset)
    {
        return Err(SecurityArtifactError::InvalidManifest(
            "primary export entry offset does not match ELF entry",
        ));
    }
    Ok(())
}

pub fn validate_rv32_elf(elf: &[u8]) -> Result<u32, SecurityArtifactError> {
    if elf.len() < 28 || &elf[..4] != b"\x7fELF" || elf[4] != 1 || elf[5] != 1 {
        return Err(SecurityArtifactError::InvalidPayload(
            "expected little-endian ELF32",
        ));
    }
    let elf_type = u16::from_le_bytes([elf[16], elf[17]]);
    if elf_type != 3 {
        return Err(SecurityArtifactError::InvalidPayload("expected ET_DYN"));
    }
    let machine = u16::from_le_bytes([elf[18], elf[19]]);
    if machine != 243 {
        return Err(SecurityArtifactError::InvalidPayload(
            "expected RISC-V machine",
        ));
    }
    Ok(u32::from_le_bytes([elf[24], elf[25], elf[26], elf[27]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use txplane_artifact::{
        FunctionKCallAbiV1, FunctionModuleArtifactManifestV1, HCallRequirementV1,
        KernelModuleKindV1, ModuleAbiRequirementV1, ModuleConfigEntryV1,
    };

    fn elf() -> Vec<u8> {
        let mut bytes = vec![0u8; 28];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 1;
        bytes[5] = 1;
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&243u16.to_le_bytes());
        bytes[24..28].copy_from_slice(&0x100u32.to_le_bytes());
        bytes
    }

    fn manifest() -> SecurityModuleArtifactManifestV1 {
        SecurityModuleArtifactManifestV1 {
            metadata_version: 2,
            module_id: 16,
            module_kind: KernelModuleKindV1::Security,
            primary_export_id: 0,
            abi_requirement: ModuleAbiRequirementV1 {
                txplane_abi: 1,
                kcall_abi: 1,
                hcall_abi: 1,
                hook_abi: 1,
                kernel_module_abi: 1,
            },
            security_hook_mask: 1,
            stack_budget: 4096,
            trace_requirement: TRACE_REQUIREMENT_EFFECT_V1,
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
        }
    }

    #[test]
    fn security_artifact_round_trips_metadata_and_elf() {
        let bytes = encode_security_artifact(&manifest(), &elf()).expect("encode");
        let (decoded, payload) = decode_security_artifact(&bytes).expect("decode");
        assert_eq!(decoded.module_id, 16);
        assert_eq!(decoded.security_hook_mask, 1);
        assert_eq!(payload, elf());
    }

    #[test]
    fn suite4_security_artifact_round_trips_through_shared_decoder() {
        let bytes = encode_suite4_security_artifact(&manifest(), &[0x8303], &elf())
            .expect("encode security artifact");
        let metadata = wire::validate_module_artifact(&bytes).expect("shared validation");
        assert_eq!(metadata.module_kind, wire::MODULE_KIND_SECURITY_V1);
        assert_eq!(metadata.error_code_table.count, 1);
        assert_eq!(
            wire::module_error_code_at(&bytes, metadata, 0),
            Some(0x8303)
        );
        let (decoded, errors, payload) =
            decode_suite4_security_artifact(&bytes).expect("SDK decode");
        assert_eq!(errors, [0x8303]);
        assert_eq!(
            encode_suite4_security_artifact(&decoded, &errors, payload).unwrap(),
            bytes
        );
        assert!(
            decode_security_artifact(&bytes).is_err(),
            "restricted decoder must not discard errors"
        );
        assert_eq!(decoded.module_id, 16);
        assert_eq!(decoded.security_hook_mask, 1);
        assert_eq!(payload, elf());
    }

    #[test]
    fn security_artifact_rejects_bad_hook_mask() {
        let mut value = manifest();
        value.security_hook_mask = 0x80;
        assert!(matches!(
            encode_security_artifact(&value, &elf()),
            Err(SecurityArtifactError::InvalidManifest(
                "invalid security_hook_mask"
            ))
        ));
    }

    #[test]
    fn security_round_trip_preserves_errors_hcalls_and_config_together() {
        let mut value = manifest();
        value.required_hcalls = vec![HCallRequirementV1 {
            hcall_id: 0x8300_0001,
            hcall_abi: 1,
        }];
        value.config_table = vec![ModuleConfigEntryV1 {
            offset: 0,
            length: 3,
        }];
        value.config_bytes = vec![5, 6, 7];
        let bytes = encode_suite4_security_artifact(&value, &[77, 33539], &elf()).unwrap();
        let (decoded, errors, payload) = decode_suite4_security_artifact(&bytes).unwrap();
        assert_eq!(decoded, value);
        assert_eq!(errors, [77, 33539]);
        assert_eq!(
            encode_suite4_security_artifact(&decoded, &errors, payload).unwrap(),
            bytes
        );
        for errors in [&[0][..], &[77, 77], &[78, 77]] {
            assert!(encode_suite4_security_artifact(&value, errors, payload).is_err());
        }
    }

    #[test]
    fn security_artifact_rejects_et_exec_payload() {
        let mut payload = elf();
        payload[16..18].copy_from_slice(&2u16.to_le_bytes());
        assert!(matches!(
            encode_security_artifact(&manifest(), &payload),
            Err(SecurityArtifactError::InvalidPayload("expected ET_DYN"))
        ));
    }

    #[test]
    fn security_artifact_rejects_zero_hcall_abi() {
        let mut value = manifest();
        value.required_hcalls.push(HCallRequirementV1 {
            hcall_id: 7,
            hcall_abi: 0,
        });
        assert!(matches!(
            encode_security_artifact(&value, &elf()),
            Err(SecurityArtifactError::InvalidManifest(
                "required HCALL ABI must be non-zero"
            ))
        ));
    }

    #[test]
    fn security_artifact_rejects_tampered_total_size() {
        let mut bytes = encode_security_artifact(&manifest(), &elf()).expect("encode");
        bytes[16..20].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            decode_security_artifact(&bytes),
            Err(SecurityArtifactError::Protocol(_))
        ));
    }

    #[test]
    fn security_artifact_rejects_json_metadata() {
        let metadata = serde_json::to_vec_pretty(&manifest()).expect("metadata");
        let payload = elf();
        let payload_offset = (ARTIFACT_HEADER_LEN_V1 + metadata.len() + 3) & !3;
        let total_size = (payload_offset + payload.len() + 3) & !3;
        let header = wire::ArtifactObjectHeaderV1::new(
            wire::ARTIFACT_KIND_MODULE_V1,
            total_size as u32,
            ARTIFACT_HEADER_LEN_V1 as u32,
            (payload_offset - ARTIFACT_HEADER_LEN_V1) as u32,
            payload_offset as u32,
            payload.len() as u32,
        );
        let mut bytes = vec![0; total_size];
        bytes[..ARTIFACT_HEADER_LEN_V1].copy_from_slice(&header.to_le_bytes());
        bytes[ARTIFACT_HEADER_LEN_V1..ARTIFACT_HEADER_LEN_V1 + metadata.len()]
            .copy_from_slice(&metadata);
        bytes[payload_offset..payload_offset + payload.len()].copy_from_slice(&payload);
        assert!(matches!(
            decode_security_artifact(&bytes),
            Err(SecurityArtifactError::Protocol(_))
        ));
    }

    #[test]
    fn security_artifact_rejects_reordered_exports_and_hcalls() {
        let mut value = manifest();
        value.exports.push(ModuleExportArtifactV1 {
            export_id: 1,
            entry_offset: 0x100,
            abi_ref: 0,
            flags: 0,
        });
        value.exports.swap(0, 1);
        assert!(matches!(
            encode_security_artifact(&value, &elf()),
            Err(SecurityArtifactError::InvalidManifest(
                "exports must be in dense ascending order"
            ))
        ));

        let mut value = manifest();
        value.required_hcalls = vec![
            HCallRequirementV1 {
                hcall_id: 2,
                hcall_abi: 1,
            },
            HCallRequirementV1 {
                hcall_id: 1,
                hcall_abi: 1,
            },
        ];
        assert!(matches!(
            encode_security_artifact(&value, &elf()),
            Err(SecurityArtifactError::InvalidManifest(
                "required HCALL ids must be strictly ascending"
            ))
        ));
    }

    #[test]
    fn security_artifact_requires_contiguous_config_bytes() {
        let mut value = manifest();
        value.config_table = vec![ModuleConfigEntryV1 {
            offset: 1,
            length: 1,
        }];
        value.config_bytes = vec![0, 9];
        assert!(matches!(
            encode_security_artifact(&value, &elf()),
            Err(SecurityArtifactError::InvalidManifest(
                "configuration ranges must be contiguous and non-empty"
            ))
        ));
    }

    fn function_manifest() -> FunctionModuleArtifactManifestV1 {
        FunctionModuleArtifactManifestV1 {
            required_services: Vec::new(),
            metadata_version: FUNCTION_METADATA_VERSION_V1,
            module_id: 32,
            module_kind: KernelModuleKindV1::Function,
            primary_export_id: 0,
            abi_requirement: ModuleAbiRequirementV1 {
                txplane_abi: 1,
                kcall_abi: 1,
                hcall_abi: 1,
                hook_abi: 0,
                kernel_module_abi: 1,
            },
            stack_budget: 2048,
            trace_requirement: TRACE_REQUIREMENT_EFFECT_V1,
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
                max_request_bytes: 64,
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
        }
    }

    #[test]
    fn function_artifact_round_trips_metadata_and_elf() {
        let manifest = function_manifest();
        let elf_payload = elf();
        let bytes = encode_function_artifact(&manifest, &elf_payload).expect("encode");
        assert_eq!(
            bytes,
            encode_function_artifact(&manifest, &elf_payload).unwrap()
        );
        let (decoded, decoded_payload) = decode_function_artifact(&bytes).expect("decode");
        assert_eq!(decoded.module_kind, KernelModuleKindV1::Function);
        assert_eq!(decoded.function_kcall_abis[0].max_request_bytes, 64);
        assert_eq!(decoded.error_codes, [0x8301, 0x8302]);
        assert_eq!(decoded_payload, elf_payload);
    }

    #[test]
    fn sdk_artifacts_pass_the_shared_suite4_validator() {
        let security = encode_security_artifact(&manifest(), &elf()).expect("security");
        let security_metadata =
            wire::validate_module_artifact(&security).expect("shared security validation");
        assert_eq!(security_metadata.module_kind, wire::MODULE_KIND_SECURITY_V1);

        let function = encode_function_artifact(&function_manifest(), &elf()).expect("function");
        let function_metadata =
            wire::validate_module_artifact(&function).expect("shared function validation");
        assert_eq!(function_metadata.module_kind, wire::MODULE_KIND_FUNCTION_V1);
    }

    #[test]
    fn function_artifact_rejects_unreferenced_abi() {
        let mut value = function_manifest();
        value.function_kcall_abis.push(FunctionKCallAbiV1 {
            request_layout_ref: 1,
            result_layout_ref: 2,
            max_request_bytes: 1,
            max_result_bytes: 1,
            error_list_first: 0,
            error_list_count: 0,
        });
        assert!(matches!(
            encode_function_artifact(&value, &elf()),
            Err(FunctionArtifactError::InvalidManifest(
                "every function ABI record must be referenced by an export"
            ))
        ));
    }

    #[test]
    fn function_artifact_rejects_unsorted_errors() {
        let mut value = function_manifest();
        value.error_codes = vec![0x8302, 0x8301];
        assert!(matches!(
            encode_function_artifact(&value, &elf()),
            Err(FunctionArtifactError::InvalidManifest(
                "error codes must be strictly ascending and non-zero"
            ))
        ));
    }
}
