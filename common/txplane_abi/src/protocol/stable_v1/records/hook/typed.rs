//! Fields shared by stable typed security events. Security V3 adds the type projection to the full CALL_ENTER
//! input. This V1 subrecord does not enable older module entries.

use core::mem::{offset_of, size_of};

use crate::protocol::stable_v1::records::contract_table::CONTRACT_HANDLE_INVALID;
use crate::protocol::stable_v1::records::kernel_module::INVALID_MODULE_ID;

pub type SecurityEventKindV1 = u32;
pub const SECURITY_EVENT_CALL_ENTER: SecurityEventKindV1 = 1;
pub const SECURITY_EVENT_KCALL_REQUEST: SecurityEventKindV1 = 2;
pub const SECURITY_EVENT_TX_EFFECT_CHECK: SecurityEventKindV1 = 3;

/// Chain-side hook point selector used while a Suite 3 deployment is encoded and
/// frozen into an execution package. This is not exported by Suite 1 or Suite 2.
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SystemHookKindV1 {
    CallEnter = 1,
    KCallRequest = 2,
    TxEffectCheck = 3,
}

/// Chain deployment descriptor for an entry-local typed security hook.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryHookBindingV1 {
    pub binding_id: u32,
    pub hook_kind: SystemHookKindV1,
    pub security_artifact_id: u64,
    pub handler_export_id: u32,
    pub abi_version: u32,
    pub config_ref: u32,
}

/// Suite 3 deployment descriptor for an entry-local effect guard.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectBindingV1 {
    pub binding_id: u32,
    pub security_artifact_id: u64,
    pub handler_export_id: u32,
    pub abi_version: u32,
    pub config_ref: u32,
    pub scope_root_frame_id: u32,
}

const _: [(); 32] = [(); size_of::<EntryHookBindingV1>()];
const _: [(); 32] = [(); size_of::<EffectBindingV1>()];

pub type SecurityHookMaskV1 = u32;
pub const SECURITY_HOOK_CALL_ENTER: SecurityHookMaskV1 = 1 << 0;
pub const SECURITY_HOOK_KCALL_REQUEST: SecurityHookMaskV1 = 1 << 1;
pub const SECURITY_HOOK_TX_EFFECT_CHECK: SecurityHookMaskV1 = 1 << 2;
pub const SECURITY_HOOK_MASK_V1: SecurityHookMaskV1 =
    SECURITY_HOOK_CALL_ENTER | SECURITY_HOOK_KCALL_REQUEST | SECURITY_HOOK_TX_EFFECT_CHECK;
pub const ENTRY_SECURITY_HOOK_MASK_V1: SecurityHookMaskV1 =
    SECURITY_HOOK_CALL_ENTER | SECURITY_HOOK_TX_EFFECT_CHECK;

pub type EntryVisibilityV1 = u32;
pub const ENTRY_VISIBILITY_PUBLIC: EntryVisibilityV1 = 1;
pub const ENTRY_VISIBILITY_ROOT_ONLY: EntryVisibilityV1 = 2;
pub const ENTRY_VISIBILITY_CALLER_SET: EntryVisibilityV1 = 3;

pub type SecurityDecisionV1 = u32;
pub const SECURITY_DECISION_ALLOW: SecurityDecisionV1 = 1;
pub const SECURITY_DECISION_DENY: SecurityDecisionV1 = 2;

/// No security binding. Binding index zero is valid.
pub const INVALID_BINDING_ID: u32 = u32::MAX;

pub type ProposedGrantSourceV1 = u32;
pub const PROPOSED_GRANT_ROOT_ARGUMENT: ProposedGrantSourceV1 = 1;
pub const PROPOSED_GRANT_DOMAIN_BOUND: ProposedGrantSourceV1 = 2;
pub const PROPOSED_GRANT_DERIVED: ProposedGrantSourceV1 = 3;

#[must_use]
pub const fn security_event_kind_is_valid(kind: SecurityEventKindV1) -> bool {
    matches!(
        kind,
        SECURITY_EVENT_CALL_ENTER | SECURITY_EVENT_KCALL_REQUEST | SECURITY_EVENT_TX_EFFECT_CHECK
    )
}

#[must_use]
pub const fn security_hook_mask_is_valid(mask: SecurityHookMaskV1) -> bool {
    mask != 0 && mask & !SECURITY_HOOK_MASK_V1 == 0
}

#[must_use]
pub const fn entry_security_hook_mask_is_valid(mask: SecurityHookMaskV1) -> bool {
    mask != 0 && mask & !ENTRY_SECURITY_HOOK_MASK_V1 == 0
}

#[must_use]
pub const fn entry_visibility_is_valid(visibility: EntryVisibilityV1) -> bool {
    matches!(
        visibility,
        ENTRY_VISIBILITY_PUBLIC | ENTRY_VISIBILITY_ROOT_ONLY | ENTRY_VISIBILITY_CALLER_SET
    )
}

/// Applies the frozen entry-visibility rule before a candidate frame is
/// published. `caller_handles` must be the deployment-validated, strictly
/// increasing slice from the entry metadata bundle.
#[must_use]
pub fn entry_visibility_allows(
    visibility: EntryVisibilityV1,
    caller_contract_handle: u32,
    caller_is_transaction_root: bool,
    caller_handles: &[u32],
) -> bool {
    match visibility {
        ENTRY_VISIBILITY_PUBLIC => caller_handles.is_empty(),
        ENTRY_VISIBILITY_ROOT_ONLY => caller_is_transaction_root && caller_handles.is_empty(),
        ENTRY_VISIBILITY_CALLER_SET => {
            !caller_handles.is_empty()
                && caller_handles
                    .binary_search(&caller_contract_handle)
                    .is_ok()
        }
        _ => false,
    }
}

#[must_use]
pub const fn security_decision_is_valid(decision: SecurityDecisionV1) -> bool {
    matches!(decision, SECURITY_DECISION_ALLOW | SECURITY_DECISION_DENY)
}

#[must_use]
pub const fn proposed_grant_source_is_valid(source: ProposedGrantSourceV1) -> bool {
    matches!(
        source,
        PROPOSED_GRANT_ROOT_ARGUMENT | PROPOSED_GRANT_DOMAIN_BOUND | PROPOSED_GRANT_DERIVED
    )
}

/// Header of the transaction's canonical entry-metadata bundle.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EntryMetadataBundleHeaderV1 {
    pub header_size: u32,
    pub total_size: u32,
    pub entry_records_offset: u32,
    pub entry_record_count: u32,
    pub bindings_offset: u32,
    pub binding_count: u32,
    pub caller_handles_offset: u32,
    pub caller_handle_count: u32,
}

/// One external entry record.  Its owning `ContractHandle` comes from the
/// `ContractImportV1.entry_first` slice and is intentionally not repeated.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EntryMetadataRecordV1 {
    pub entry_id: u32,
    pub external_entry_offset: u32,
    pub visibility: u32,
    pub caller_first: u32,
    pub caller_count: u32,
    pub entry_abi_offset: u32,
    pub entry_abi_length: u32,
    pub access_plan_offset: u32,
    pub access_plan_length: u32,
    pub binding_first: u32,
    pub binding_count: u32,
    pub reserved: u32,
}

/// Deployment-selected security binding for one external entry.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EntrySecurityBindingImportV1 {
    pub binding_id: u32,
    pub module_id: u32,
    pub hook_mask: u32,
    pub config_offset: u32,
    pub config_length: u32,
    pub reserved: u32,
}

/// Common input header passed in `a0` to every Security Module invocation.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecurityHookInputHeaderV1 {
    pub event_kind: u32,
    pub binding_id: u32,
    pub current_frame_id: u32,
    pub scope_root_frame_id: u32,
    pub payload_offset: u32,
    pub payload_length: u32,
    pub metadata_base: u32,
    pub config_ref: u32,
    pub config_length: u32,
    pub total_length: u32,
    pub reserved: u32,
}

/// Cleared output passed in `a1`; the function return in `a0` only reports ABI
/// success or fault and is not the allow/deny decision.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecurityHookOutputV1 {
    pub decision: u32,
    pub error_code: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityHookInvocationError {
    InvalidEventKind,
    InvalidBinding,
    InvalidFrameScope,
    InvalidPayload,
    InvalidMetadata,
    InvalidConfig,
    InvalidTotalLength,
    NonZeroReserved,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallEnterPayloadV1 {
    pub source_domain_id: u32,
    pub destination_domain_id: u32,
    pub caller_contract_handle: u32,
    pub callee_contract_handle: u32,
    pub entry_id: u32,
    pub entry_visibility: u32,
    pub entry_abi_ref: u32,
    pub entry_abi_length: u32,
    pub argument_offset: u32,
    pub argument_length: u32,
    pub ancestors_offset: u32,
    pub ancestor_count: u32,
    pub proposed_grants_offset: u32,
    pub proposed_grant_count: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallAncestorViewV1 {
    pub frame_id: u32,
    pub domain_id: u32,
    pub entry_contract_handle: u32,
    pub entry_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProposedGrantViewV1 {
    pub source_kind: u32,
    pub effective_grant_id: u32,
    pub parent_grant_id: u32,
    pub object_id: u32,
    pub rights: u32,
    pub receiver_scope: u32,
    pub parent_action: u32,
    pub policy_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KCallRequestPayloadV1 {
    pub caller_domain_id: u32,
    pub caller_contract_handle: u32,
    pub kcall_id: u32,
    pub kcall_abi_ref: u32,
    pub kcall_abi_length: u32,
    pub input_offset: u32,
    pub input_length: u32,
    pub candidate_offset: u32,
    pub candidate_length: u32,
    pub output_capacity: u32,
}

/// The effect bytes referenced here are the existing T4
/// `EffectStageRequestV1`; this family does not define a second effect format.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxEffectCheckPayloadV1 {
    pub effect_material_offset: u32,
    pub effect_material_length: u32,
    pub frame_history_offset: u32,
    pub frame_history_count: u32,
    pub grant_history_offset: u32,
    pub grant_history_count: u32,
    pub flags: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameHistoryViewV1 {
    pub parent_frame_id: u32,
    pub domain_id: u32,
    pub entry_contract_handle: u32,
    pub entry_id: u32,
    pub final_state: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrantHistoryViewV1 {
    pub parent_grant_id: u32,
    pub object_id: u32,
    pub subject_kind: u32,
    pub subject_id: u32,
    pub rights: u32,
    pub policy_id: u32,
    pub issued_by_frame_id: u32,
    pub parent_action: u32,
}

macro_rules! impl_u32_wire {
    ($name:ident, $byte_len:expr, $( $field:ident ),+ $(,)?) => {
        impl $name {
            pub const BYTE_LEN: usize = $byte_len;

            #[must_use]
            pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
                let mut bytes = [0u8; Self::BYTE_LEN];
                // Expand the fixed fields so size-optimized RV32IM code
                // needs no bounds-panic metadata or runtime relocation in
                // immutable SECURITY modules. The size assertion below fixes
                // the number of u32 fields to the wire length.
                let mut offset = 0;
                $({
                    let word = self.$field.to_le_bytes();
                    bytes[offset] = word[0];
                    bytes[offset + 1] = word[1];
                    bytes[offset + 2] = word[2];
                    bytes[offset + 3] = word[3];
                    offset += 4;
                })+
                let _ = offset;
                bytes
            }

            #[must_use]
            pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
                if bytes.len() != Self::BYTE_LEN {
                    return None;
                }
                let mut offset = 0usize;
                let value = Self {
                    $($field: {
                        let word = read_u32(bytes, offset)?;
                        offset += 4;
                        word
                    }),+
                };
                debug_assert_eq!(offset, Self::BYTE_LEN);
                Some(value)
            }
        }

        const _: [(); $byte_len] = [(); size_of::<$name>()];
    };
}

impl_u32_wire!(
    EntryMetadataBundleHeaderV1,
    32,
    header_size,
    total_size,
    entry_records_offset,
    entry_record_count,
    bindings_offset,
    binding_count,
    caller_handles_offset,
    caller_handle_count,
);
impl_u32_wire!(
    EntryMetadataRecordV1,
    48,
    entry_id,
    external_entry_offset,
    visibility,
    caller_first,
    caller_count,
    entry_abi_offset,
    entry_abi_length,
    access_plan_offset,
    access_plan_length,
    binding_first,
    binding_count,
    reserved,
);
impl_u32_wire!(
    EntrySecurityBindingImportV1,
    24,
    binding_id,
    module_id,
    hook_mask,
    config_offset,
    config_length,
    reserved,
);
impl_u32_wire!(
    SecurityHookInputHeaderV1,
    44,
    event_kind,
    binding_id,
    current_frame_id,
    scope_root_frame_id,
    payload_offset,
    payload_length,
    metadata_base,
    config_ref,
    config_length,
    total_length,
    reserved,
);
impl_u32_wire!(SecurityHookOutputV1, 8, decision, error_code);
impl_u32_wire!(
    CallEnterPayloadV1,
    56,
    source_domain_id,
    destination_domain_id,
    caller_contract_handle,
    callee_contract_handle,
    entry_id,
    entry_visibility,
    entry_abi_ref,
    entry_abi_length,
    argument_offset,
    argument_length,
    ancestors_offset,
    ancestor_count,
    proposed_grants_offset,
    proposed_grant_count,
);
impl_u32_wire!(
    CallAncestorViewV1,
    16,
    frame_id,
    domain_id,
    entry_contract_handle,
    entry_id,
);
impl_u32_wire!(
    ProposedGrantViewV1,
    32,
    source_kind,
    effective_grant_id,
    parent_grant_id,
    object_id,
    rights,
    receiver_scope,
    parent_action,
    policy_id,
);
impl_u32_wire!(
    KCallRequestPayloadV1,
    40,
    caller_domain_id,
    caller_contract_handle,
    kcall_id,
    kcall_abi_ref,
    kcall_abi_length,
    input_offset,
    input_length,
    candidate_offset,
    candidate_length,
    output_capacity,
);
impl_u32_wire!(
    TxEffectCheckPayloadV1,
    32,
    effect_material_offset,
    effect_material_length,
    frame_history_offset,
    frame_history_count,
    grant_history_offset,
    grant_history_count,
    flags,
    reserved,
);
impl_u32_wire!(
    FrameHistoryViewV1,
    20,
    parent_frame_id,
    domain_id,
    entry_contract_handle,
    entry_id,
    final_state,
);
impl_u32_wire!(
    GrantHistoryViewV1,
    32,
    parent_grant_id,
    object_id,
    subject_kind,
    subject_id,
    rights,
    policy_id,
    issued_by_frame_id,
    parent_action,
);

macro_rules! assert_offsets {
    ($ty:ty, $( $field:ident = $offset:expr ),+ $(,)?) => {
        $(const _: () = assert!(offset_of!($ty, $field) == $offset);)+
    };
}

assert_offsets!(
    EntryMetadataBundleHeaderV1,
    header_size = 0,
    total_size = 4,
    entry_records_offset = 8,
    entry_record_count = 12,
    bindings_offset = 16,
    binding_count = 20,
    caller_handles_offset = 24,
    caller_handle_count = 28,
);
assert_offsets!(
    EntryMetadataRecordV1,
    entry_id = 0,
    external_entry_offset = 4,
    visibility = 8,
    caller_first = 12,
    caller_count = 16,
    entry_abi_offset = 20,
    entry_abi_length = 24,
    access_plan_offset = 28,
    access_plan_length = 32,
    binding_first = 36,
    binding_count = 40,
    reserved = 44,
);
assert_offsets!(
    EntrySecurityBindingImportV1,
    binding_id = 0,
    module_id = 4,
    hook_mask = 8,
    config_offset = 12,
    config_length = 16,
    reserved = 20,
);
assert_offsets!(
    SecurityHookInputHeaderV1,
    event_kind = 0,
    binding_id = 4,
    current_frame_id = 8,
    scope_root_frame_id = 12,
    payload_offset = 16,
    payload_length = 20,
    metadata_base = 24,
    config_ref = 28,
    config_length = 32,
    total_length = 36,
    reserved = 40,
);
assert_offsets!(SecurityHookOutputV1, decision = 0, error_code = 4);
assert_offsets!(
    CallEnterPayloadV1,
    source_domain_id = 0,
    destination_domain_id = 4,
    caller_contract_handle = 8,
    callee_contract_handle = 12,
    entry_id = 16,
    entry_visibility = 20,
    entry_abi_ref = 24,
    entry_abi_length = 28,
    argument_offset = 32,
    argument_length = 36,
    ancestors_offset = 40,
    ancestor_count = 44,
    proposed_grants_offset = 48,
    proposed_grant_count = 52,
);
assert_offsets!(
    CallAncestorViewV1,
    frame_id = 0,
    domain_id = 4,
    entry_contract_handle = 8,
    entry_id = 12,
);
assert_offsets!(
    ProposedGrantViewV1,
    source_kind = 0,
    effective_grant_id = 4,
    parent_grant_id = 8,
    object_id = 12,
    rights = 16,
    receiver_scope = 20,
    parent_action = 24,
    policy_id = 28,
);
assert_offsets!(
    KCallRequestPayloadV1,
    caller_domain_id = 0,
    caller_contract_handle = 4,
    kcall_id = 8,
    kcall_abi_ref = 12,
    kcall_abi_length = 16,
    input_offset = 20,
    input_length = 24,
    candidate_offset = 28,
    candidate_length = 32,
    output_capacity = 36,
);
assert_offsets!(
    TxEffectCheckPayloadV1,
    effect_material_offset = 0,
    effect_material_length = 4,
    frame_history_offset = 8,
    frame_history_count = 12,
    grant_history_offset = 16,
    grant_history_count = 20,
    flags = 24,
    reserved = 28,
);
assert_offsets!(
    FrameHistoryViewV1,
    parent_frame_id = 0,
    domain_id = 4,
    entry_contract_handle = 8,
    entry_id = 12,
    final_state = 16,
);
assert_offsets!(
    GrantHistoryViewV1,
    parent_grant_id = 0,
    object_id = 4,
    subject_kind = 8,
    subject_id = 12,
    rights = 16,
    policy_id = 20,
    issued_by_frame_id = 24,
    parent_action = 28,
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryMetadataError {
    ResourceLimitExceeded,
    Truncated,
    InvalidHeader,
    NonCanonicalFixedArray,
    ArithmeticOverflow,
    InvalidEntry,
    InvalidVisibility,
    InvalidCallerSlice,
    InvalidBindingSlice,
    InvalidBinding,
    InvalidVariableReference,
    NonCanonicalVariableLayout,
    NonZeroPadding,
    TrailingBytes,
}

/// Validates the self-contained layout and local ordering rules of an entry
/// metadata bundle.  Cross-record ownership (`ContractImportV1.entry_first`),
/// executable ranges, ABI contents and module admission are intentionally
/// validated by the consumer that owns those authority tables.
pub fn validate_entry_metadata_bundle_layout(
    bytes: &[u8],
) -> Result<EntryMetadataBundleHeaderV1, EntryMetadataError> {
    validate_entry_metadata_bundle_layout_with_extra_configs(bytes, &[])
}

/// Entry-family migration helper for validating canonical config blobs that
/// are referenced by the semantic Entry ABI rather than security bindings.
///
/// This remains crate-private so adding Entry ABI v2 does not expand the
/// frozen Hook v3 protocol surface.
pub(crate) fn validate_entry_metadata_bundle_layout_with_extra_configs(
    bytes: &[u8],
    extra_configs: &[(u32, u32)],
) -> Result<EntryMetadataBundleHeaderV1, EntryMetadataError> {
    let header_bytes = bytes
        .get(..EntryMetadataBundleHeaderV1::BYTE_LEN)
        .ok_or(EntryMetadataError::Truncated)?;
    let header = EntryMetadataBundleHeaderV1::from_le_bytes(header_bytes)
        .ok_or(EntryMetadataError::Truncated)?;
    if header.header_size != EntryMetadataBundleHeaderV1::BYTE_LEN as u32
        || usize::try_from(header.total_size).ok() != Some(bytes.len())
    {
        return Err(EntryMetadataError::InvalidHeader);
    }

    if header.total_size > super::super::resource_budget::ENTRY_METADATA_BYTES
        || header.entry_record_count > super::super::resource_budget::EXTERNAL_ENTRIES
        || header.binding_count > super::super::resource_budget::ENTRY_SECURITY_BINDINGS
    {
        return Err(EntryMetadataError::ResourceLimitExceeded);
    }

    let mut fixed_end = EntryMetadataBundleHeaderV1::BYTE_LEN as u32;
    fixed_end = validate_canonical_array(
        header.entry_records_offset,
        header.entry_record_count,
        EntryMetadataRecordV1::BYTE_LEN as u32,
        fixed_end,
        header.total_size,
    )?;
    fixed_end = validate_canonical_array(
        header.bindings_offset,
        header.binding_count,
        EntrySecurityBindingImportV1::BYTE_LEN as u32,
        fixed_end,
        header.total_size,
    )?;
    fixed_end = validate_canonical_array(
        header.caller_handles_offset,
        header.caller_handle_count,
        4,
        fixed_end,
        header.total_size,
    )?;

    let mut expected_binding_first = 0u32;
    let mut expected_caller_first = 0u32;
    for entry_index in 0..header.entry_record_count {
        let entry = decode_record::<EntryMetadataRecordV1>(
            bytes,
            header.entry_records_offset,
            entry_index,
            EntryMetadataRecordV1::BYTE_LEN,
            EntryMetadataRecordV1::from_le_bytes,
        )?;
        if entry.reserved != 0 || entry.external_entry_offset % 4 != 0 {
            return Err(EntryMetadataError::InvalidEntry);
        }
        if !entry_visibility_is_valid(entry.visibility) {
            return Err(EntryMetadataError::InvalidVisibility);
        }
        if entry.binding_first != expected_binding_first {
            return Err(EntryMetadataError::InvalidBindingSlice);
        }
        expected_binding_first = expected_binding_first
            .checked_add(entry.binding_count)
            .ok_or(EntryMetadataError::ArithmeticOverflow)?;

        match entry.visibility {
            ENTRY_VISIBILITY_PUBLIC | ENTRY_VISIBILITY_ROOT_ONLY => {
                if entry.caller_first != 0 || entry.caller_count != 0 {
                    return Err(EntryMetadataError::InvalidCallerSlice);
                }
            }
            ENTRY_VISIBILITY_CALLER_SET => {
                if entry.caller_count == 0 || entry.caller_first != expected_caller_first {
                    return Err(EntryMetadataError::InvalidCallerSlice);
                }
                validate_caller_slice(bytes, &header, entry.caller_first, entry.caller_count)?;
                expected_caller_first = expected_caller_first
                    .checked_add(entry.caller_count)
                    .ok_or(EntryMetadataError::ArithmeticOverflow)?;
            }
            _ => return Err(EntryMetadataError::InvalidVisibility),
        }

        validate_binding_slice(
            bytes,
            &header,
            entry.binding_first,
            entry.binding_count,
            fixed_end,
        )?;
    }
    if expected_binding_first != header.binding_count
        || expected_caller_first != header.caller_handle_count
    {
        return Err(EntryMetadataError::InvalidHeader);
    }

    let variable_end = validate_entry_blob_section(bytes, &header, fixed_end, true)?;
    let variable_end = validate_entry_blob_section(bytes, &header, variable_end, false)?;
    let mut variable_end = validate_binding_config_section(bytes, &header, variable_end)?;
    for (index, &(offset, length)) in extra_configs.iter().enumerate() {
        if length == 0 {
            if offset != 0 {
                return Err(EntryMetadataError::InvalidVariableReference);
            }
            continue;
        }
        let shared = extra_configs[..index]
            .iter()
            .any(|&(prior_offset, prior_length)| prior_offset == offset && prior_length == length);
        if !shared {
            variable_end =
                validate_next_blob(bytes, variable_end, offset, length, header.total_size)?;
        }
    }
    if variable_end != header.total_size {
        return Err(EntryMetadataError::TrailingBytes);
    }
    Ok(header)
}

/// Validates either the entry-ABI or access-plan region in entry order.
fn validate_entry_blob_section(
    bytes: &[u8],
    header: &EntryMetadataBundleHeaderV1,
    mut cursor: u32,
    entry_abi: bool,
) -> Result<u32, EntryMetadataError> {
    for entry_index in 0..header.entry_record_count {
        let entry = decode_record::<EntryMetadataRecordV1>(
            bytes,
            header.entry_records_offset,
            entry_index,
            EntryMetadataRecordV1::BYTE_LEN,
            EntryMetadataRecordV1::from_le_bytes,
        )?;
        let (offset, length) = if entry_abi {
            (entry.entry_abi_offset, entry.entry_abi_length)
        } else {
            (entry.access_plan_offset, entry.access_plan_length)
        };
        cursor = validate_next_blob(bytes, cursor, offset, length, header.total_size)?;
    }
    Ok(cursor)
}

/// Validates the final config region in binding order. Reusing the exact
/// offset/length pair of an earlier binding is the only canonical sharing form.
fn validate_binding_config_section(
    bytes: &[u8],
    header: &EntryMetadataBundleHeaderV1,
    mut cursor: u32,
) -> Result<u32, EntryMetadataError> {
    for binding_index in 0..header.binding_count {
        let binding = decode_record::<EntrySecurityBindingImportV1>(
            bytes,
            header.bindings_offset,
            binding_index,
            EntrySecurityBindingImportV1::BYTE_LEN,
            EntrySecurityBindingImportV1::from_le_bytes,
        )?;
        if binding.config_length == 0 {
            if binding.config_offset != 0 {
                return Err(EntryMetadataError::InvalidVariableReference);
            }
            continue;
        }

        let mut shared = false;
        for earlier_index in 0..binding_index {
            let earlier = decode_record::<EntrySecurityBindingImportV1>(
                bytes,
                header.bindings_offset,
                earlier_index,
                EntrySecurityBindingImportV1::BYTE_LEN,
                EntrySecurityBindingImportV1::from_le_bytes,
            )?;
            if earlier.config_offset == binding.config_offset {
                if earlier.config_length != binding.config_length {
                    return Err(EntryMetadataError::InvalidVariableReference);
                }
                shared = true;
                break;
            }
        }
        if !shared {
            cursor = validate_next_blob(
                bytes,
                cursor,
                binding.config_offset,
                binding.config_length,
                header.total_size,
            )?;
        }
    }
    Ok(cursor)
}

fn validate_next_blob(
    bytes: &[u8],
    cursor: u32,
    offset: u32,
    length: u32,
    total_size: u32,
) -> Result<u32, EntryMetadataError> {
    if length == 0 {
        return Err(EntryMetadataError::InvalidVariableReference);
    }
    let expected_offset = align4(cursor)?;
    if offset != expected_offset {
        return Err(EntryMetadataError::NonCanonicalVariableLayout);
    }
    let padding_start =
        usize::try_from(cursor).map_err(|_| EntryMetadataError::ArithmeticOverflow)?;
    let padding_end =
        usize::try_from(expected_offset).map_err(|_| EntryMetadataError::ArithmeticOverflow)?;
    if bytes
        .get(padding_start..padding_end)
        .ok_or(EntryMetadataError::Truncated)?
        .iter()
        .any(|&byte| byte != 0)
    {
        return Err(EntryMetadataError::NonZeroPadding);
    }
    let end = offset
        .checked_add(length)
        .ok_or(EntryMetadataError::ArithmeticOverflow)?;
    if end > total_size {
        return Err(EntryMetadataError::InvalidVariableReference);
    }
    Ok(end)
}

fn align4(value: u32) -> Result<u32, EntryMetadataError> {
    value
        .checked_add(3)
        .map(|rounded| rounded & !3)
        .ok_or(EntryMetadataError::ArithmeticOverflow)
}

fn validate_canonical_array(
    offset: u32,
    count: u32,
    entry_size: u32,
    expected_offset: u32,
    total_size: u32,
) -> Result<u32, EntryMetadataError> {
    if count == 0 {
        if offset != 0 {
            return Err(EntryMetadataError::NonCanonicalFixedArray);
        }
        return Ok(expected_offset);
    }
    if offset != expected_offset || offset % 4 != 0 {
        return Err(EntryMetadataError::NonCanonicalFixedArray);
    }
    let length = count
        .checked_mul(entry_size)
        .ok_or(EntryMetadataError::ArithmeticOverflow)?;
    let end = offset
        .checked_add(length)
        .ok_or(EntryMetadataError::ArithmeticOverflow)?;
    if end > total_size {
        return Err(EntryMetadataError::Truncated);
    }
    Ok(end)
}

fn validate_variable_ref(
    offset: u32,
    length: u32,
    fixed_end: u32,
    total_size: u32,
    allow_empty: bool,
) -> Result<(), EntryMetadataError> {
    if length == 0 {
        return if allow_empty && offset == 0 {
            Ok(())
        } else {
            Err(EntryMetadataError::InvalidVariableReference)
        };
    }
    let end = offset
        .checked_add(length)
        .ok_or(EntryMetadataError::ArithmeticOverflow)?;
    if offset < fixed_end || offset % 4 != 0 || end > total_size {
        return Err(EntryMetadataError::InvalidVariableReference);
    }
    Ok(())
}

fn validate_binding_slice(
    bytes: &[u8],
    header: &EntryMetadataBundleHeaderV1,
    first: u32,
    count: u32,
    fixed_end: u32,
) -> Result<(), EntryMetadataError> {
    let end = first
        .checked_add(count)
        .ok_or(EntryMetadataError::ArithmeticOverflow)?;
    if end > header.binding_count {
        return Err(EntryMetadataError::InvalidBindingSlice);
    }
    let mut previous = None;
    for relative in 0..count {
        let index = first
            .checked_add(relative)
            .ok_or(EntryMetadataError::ArithmeticOverflow)?;
        let binding = decode_record::<EntrySecurityBindingImportV1>(
            bytes,
            header.bindings_offset,
            index,
            EntrySecurityBindingImportV1::BYTE_LEN,
            EntrySecurityBindingImportV1::from_le_bytes,
        )?;
        if binding.reserved != 0
            || binding.binding_id == INVALID_BINDING_ID
            || binding.module_id == INVALID_MODULE_ID
            || !entry_security_hook_mask_is_valid(binding.hook_mask)
            || previous.is_some_and(|binding_id| binding_id >= binding.binding_id)
        {
            return Err(EntryMetadataError::InvalidBinding);
        }
        validate_variable_ref(
            binding.config_offset,
            binding.config_length,
            fixed_end,
            header.total_size,
            true,
        )?;
        previous = Some(binding.binding_id);
    }
    Ok(())
}

fn validate_caller_slice(
    bytes: &[u8],
    header: &EntryMetadataBundleHeaderV1,
    first: u32,
    count: u32,
) -> Result<(), EntryMetadataError> {
    let end = first
        .checked_add(count)
        .ok_or(EntryMetadataError::ArithmeticOverflow)?;
    if end > header.caller_handle_count {
        return Err(EntryMetadataError::InvalidCallerSlice);
    }
    let mut previous = None;
    for relative in 0..count {
        let index = first
            .checked_add(relative)
            .ok_or(EntryMetadataError::ArithmeticOverflow)?;
        let byte_offset = header
            .caller_handles_offset
            .checked_add(
                index
                    .checked_mul(4)
                    .ok_or(EntryMetadataError::ArithmeticOverflow)?,
            )
            .ok_or(EntryMetadataError::ArithmeticOverflow)?;
        let handle = read_u32(
            bytes,
            usize::try_from(byte_offset).map_err(|_| EntryMetadataError::ArithmeticOverflow)?,
        )
        .ok_or(EntryMetadataError::Truncated)?;
        if handle == CONTRACT_HANDLE_INVALID || previous.is_some_and(|value| value >= handle) {
            return Err(EntryMetadataError::InvalidCallerSlice);
        }
        previous = Some(handle);
    }
    Ok(())
}

fn decode_record<T>(
    bytes: &[u8],
    base: u32,
    index: u32,
    byte_len: usize,
    decode: fn(&[u8]) -> Option<T>,
) -> Result<T, EntryMetadataError> {
    let offset = base
        .checked_add(
            index
                .checked_mul(
                    u32::try_from(byte_len).map_err(|_| EntryMetadataError::ArithmeticOverflow)?,
                )
                .ok_or(EntryMetadataError::ArithmeticOverflow)?,
        )
        .ok_or(EntryMetadataError::ArithmeticOverflow)?;
    let start = usize::try_from(offset).map_err(|_| EntryMetadataError::ArithmeticOverflow)?;
    let end = start
        .checked_add(byte_len)
        .ok_or(EntryMetadataError::ArithmeticOverflow)?;
    decode(bytes.get(start..end).ok_or(EntryMetadataError::Truncated)?)
        .ok_or(EntryMetadataError::Truncated)
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_numbers_and_record_layouts_match_hook_spec() {
        assert_eq!(SECURITY_EVENT_CALL_ENTER, 1);
        assert_eq!(SECURITY_EVENT_KCALL_REQUEST, 2);
        assert_eq!(SECURITY_EVENT_TX_EFFECT_CHECK, 3);
        assert_eq!(ENTRY_SECURITY_HOOK_MASK_V1, 0b101);
        assert_eq!(SECURITY_DECISION_ALLOW, 1);
        assert_eq!(SECURITY_DECISION_DENY, 2);

        assert_eq!(size_of::<EntryMetadataBundleHeaderV1>(), 32);
        assert_eq!(size_of::<EntryMetadataRecordV1>(), 48);
        assert_eq!(size_of::<EntrySecurityBindingImportV1>(), 24);
        assert_eq!(size_of::<SecurityHookInputHeaderV1>(), 44);
        assert_eq!(size_of::<SecurityHookOutputV1>(), 8);
        assert_eq!(size_of::<CallEnterPayloadV1>(), 56);
        assert_eq!(size_of::<CallAncestorViewV1>(), 16);
        assert_eq!(size_of::<ProposedGrantViewV1>(), 32);
        assert_eq!(size_of::<KCallRequestPayloadV1>(), 40);
        assert_eq!(size_of::<TxEffectCheckPayloadV1>(), 32);
        assert_eq!(size_of::<FrameHistoryViewV1>(), 20);
        assert_eq!(size_of::<GrantHistoryViewV1>(), 32);
    }

    #[test]
    fn visibility_rules_fail_closed() {
        assert!(entry_visibility_allows(
            ENTRY_VISIBILITY_PUBLIC,
            7,
            false,
            &[]
        ));
        assert!(!entry_visibility_allows(
            ENTRY_VISIBILITY_PUBLIC,
            7,
            false,
            &[7]
        ));
        assert!(entry_visibility_allows(
            ENTRY_VISIBILITY_ROOT_ONLY,
            7,
            true,
            &[]
        ));
        assert!(!entry_visibility_allows(
            ENTRY_VISIBILITY_ROOT_ONLY,
            7,
            false,
            &[]
        ));
        assert!(entry_visibility_allows(
            ENTRY_VISIBILITY_CALLER_SET,
            7,
            false,
            &[3, 7, 9]
        ));
        assert!(!entry_visibility_allows(
            ENTRY_VISIBILITY_CALLER_SET,
            8,
            false,
            &[3, 7, 9]
        ));
        assert!(!entry_visibility_allows(99, 7, true, &[7]));
    }

    #[test]
    fn typed_hook_input_requires_canonical_bounded_regions() {
        use super::super::validate_security_hook_input;
        let valid = SecurityHookInputHeaderV1 {
            event_kind: SECURITY_EVENT_KCALL_REQUEST,
            binding_id: 3,
            current_frame_id: 2,
            scope_root_frame_id: u32::MAX,
            payload_offset: SecurityHookInputHeaderV1::BYTE_LEN as u32,
            payload_length: KCallRequestPayloadV1::BYTE_LEN as u32,
            metadata_base: 0x9000_0000,
            config_ref: 84,
            config_length: 4,
            total_length: 88,
            reserved: 0,
        };
        assert_eq!(validate_security_hook_input(valid), Ok(()));

        assert_eq!(
            validate_security_hook_input(SecurityHookInputHeaderV1 {
                payload_length: u32::MAX,
                ..valid
            }),
            Err(SecurityHookInvocationError::InvalidPayload)
        );
        assert_eq!(
            validate_security_hook_input(SecurityHookInputHeaderV1 {
                config_ref: 0,
                ..valid
            }),
            Err(SecurityHookInvocationError::InvalidConfig)
        );
        assert_eq!(
            validate_security_hook_input(SecurityHookInputHeaderV1 {
                reserved: 1,
                ..valid
            }),
            Err(SecurityHookInvocationError::NonZeroReserved)
        );
    }

    #[test]
    fn security_input_header_has_stable_golden_bytes() {
        let header = SecurityHookInputHeaderV1 {
            event_kind: 1,
            binding_id: 2,
            current_frame_id: 3,
            scope_root_frame_id: 4,
            payload_offset: 44,
            payload_length: 56,
            metadata_base: 0x1122_3344,
            config_ref: 8,
            config_length: 12,
            total_length: 100,
            reserved: 0,
        };
        let bytes = header.to_le_bytes();
        assert_eq!(&bytes[0..4], &[1, 0, 0, 0]);
        assert_eq!(&bytes[16..20], &[44, 0, 0, 0]);
        assert_eq!(&bytes[24..28], &[0x44, 0x33, 0x22, 0x11]);
        assert_eq!(
            SecurityHookInputHeaderV1::from_le_bytes(&bytes),
            Some(header)
        );
    }

    #[test]
    fn security_hook_payloads_and_output_have_stable_golden_bytes() {
        let call_enter = CallEnterPayloadV1 {
            source_domain_id: 1,
            destination_domain_id: 2,
            caller_contract_handle: 3,
            callee_contract_handle: 4,
            entry_id: 5,
            entry_visibility: ENTRY_VISIBILITY_CALLER_SET,
            entry_abi_ref: 0x20,
            entry_abi_length: 0x24,
            argument_offset: 0x44,
            argument_length: 8,
            ancestors_offset: 0x4c,
            ancestor_count: 1,
            proposed_grants_offset: 0x5c,
            proposed_grant_count: 2,
        };
        assert_eq!(
            call_enter.to_le_bytes(),
            [
                1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 3, 0, 0, 0, 0x20, 0, 0,
                0, 0x24, 0, 0, 0, 0x44, 0, 0, 0, 8, 0, 0, 0, 0x4c, 0, 0, 0, 1, 0, 0, 0, 0x5c, 0, 0,
                0, 2, 0, 0, 0,
            ]
        );

        let kcall = KCallRequestPayloadV1 {
            caller_domain_id: 7,
            caller_contract_handle: 8,
            kcall_id: 0x100,
            kcall_abi_ref: 0x40,
            kcall_abi_length: 0x20,
            input_offset: 0x60,
            input_length: 12,
            candidate_offset: 0x6c,
            candidate_length: 16,
            output_capacity: 32,
        };
        assert_eq!(
            kcall.to_le_bytes(),
            [
                7, 0, 0, 0, 8, 0, 0, 0, 0, 1, 0, 0, 0x40, 0, 0, 0, 0x20, 0, 0, 0, 0x60, 0, 0, 0,
                12, 0, 0, 0, 0x6c, 0, 0, 0, 16, 0, 0, 0, 32, 0, 0, 0,
            ]
        );

        let effect = TxEffectCheckPayloadV1 {
            effect_material_offset: 0x80,
            effect_material_length: 0x30,
            frame_history_offset: 0xb0,
            frame_history_count: 2,
            grant_history_offset: 0xd8,
            grant_history_count: 3,
            flags: 1,
            reserved: 0,
        };
        assert_eq!(
            effect.to_le_bytes(),
            [
                0x80, 0, 0, 0, 0x30, 0, 0, 0, 0xb0, 0, 0, 0, 2, 0, 0, 0, 0xd8, 0, 0, 0, 3, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0,
            ]
        );

        let output = SecurityHookOutputV1 {
            decision: SECURITY_DECISION_DENY,
            error_code: 77,
        };
        assert_eq!(output.to_le_bytes(), [2, 0, 0, 0, 77, 0, 0, 0]);
    }

    #[test]
    fn canonical_entry_metadata_bundle_is_accepted() {
        let header = EntryMetadataBundleHeaderV1 {
            header_size: 32,
            total_size: 88,
            entry_records_offset: 32,
            entry_record_count: 1,
            bindings_offset: 0,
            binding_count: 0,
            caller_handles_offset: 0,
            caller_handle_count: 0,
        };
        let entry = EntryMetadataRecordV1 {
            entry_id: 7,
            external_entry_offset: 4,
            visibility: ENTRY_VISIBILITY_PUBLIC,
            caller_first: 0,
            caller_count: 0,
            entry_abi_offset: 80,
            entry_abi_length: 4,
            access_plan_offset: 84,
            access_plan_length: 4,
            binding_first: 0,
            binding_count: 0,
            reserved: 0,
        };
        let mut bytes = [0u8; 88];
        bytes[..32].copy_from_slice(&header.to_le_bytes());
        bytes[32..80].copy_from_slice(&entry.to_le_bytes());
        bytes[80..84].copy_from_slice(&1u32.to_le_bytes());
        bytes[84..88].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(validate_entry_metadata_bundle_layout(&bytes), Ok(header));

        let mut trailing = bytes.to_vec();
        trailing.push(0);
        let mut trailing_header = header;
        trailing_header.total_size = 89;
        trailing[..32].copy_from_slice(&trailing_header.to_le_bytes());
        assert_eq!(
            validate_entry_metadata_bundle_layout(&trailing),
            Err(EntryMetadataError::TrailingBytes)
        );

        bytes[32 + 44] = 1;
        assert_eq!(
            validate_entry_metadata_bundle_layout(&bytes),
            Err(EntryMetadataError::InvalidEntry)
        );

        // The public entry and security-binding budgets are independent. These
        // are complete canonical row arrays, not only forged count headers.
        for count in [31u32, 32, 33, 64, 65] {
            let fixed = 32 + count * EntryMetadataRecordV1::BYTE_LEN as u32;
            let h = EntryMetadataBundleHeaderV1 {
                total_size: fixed + count * 8,
                entry_record_count: count,
                ..header
            };
            let mut full = alloc::vec![0; h.total_size as usize];
            full[..32].copy_from_slice(&h.to_le_bytes());
            for index in 0..count {
                let row = EntryMetadataRecordV1 {
                    entry_id: index,
                    entry_abi_offset: fixed + index * 4,
                    access_plan_offset: fixed + count * 4 + index * 4,
                    ..entry
                };
                let offset = 32 + index as usize * EntryMetadataRecordV1::BYTE_LEN;
                full[offset..offset + EntryMetadataRecordV1::BYTE_LEN]
                    .copy_from_slice(&row.to_le_bytes());
            }
            for index in 0..count as usize {
                let abi = fixed as usize + index * 4;
                let plan = fixed as usize + count as usize * 4 + index * 4;
                full[abi..abi + 4].copy_from_slice(&1u32.to_le_bytes());
                full[plan..plan + 4].copy_from_slice(&2u32.to_le_bytes());
            }
            assert_eq!(
                validate_entry_metadata_bundle_layout(&full),
                if count <= 64 {
                    Ok(h)
                } else {
                    Err(EntryMetadataError::ResourceLimitExceeded)
                }
            );
        }
        for count in [255u32, 256, 257] {
            let fixed = 80 + count * EntrySecurityBindingImportV1::BYTE_LEN as u32;
            let h = EntryMetadataBundleHeaderV1 {
                total_size: fixed + 8,
                bindings_offset: 80,
                binding_count: count,
                ..header
            };
            let mut full = alloc::vec![0; h.total_size as usize];
            full[..32].copy_from_slice(&h.to_le_bytes());
            full[32..80].copy_from_slice(
                &EntryMetadataRecordV1 {
                    binding_count: count,
                    entry_abi_offset: fixed,
                    access_plan_offset: fixed + 4,
                    ..entry
                }
                .to_le_bytes(),
            );
            for index in 0..count {
                let row = EntrySecurityBindingImportV1 {
                    binding_id: index,
                    module_id: 1,
                    hook_mask: SECURITY_HOOK_CALL_ENTER,
                    ..Default::default()
                };
                let offset = 80 + index as usize * EntrySecurityBindingImportV1::BYTE_LEN;
                full[offset..offset + EntrySecurityBindingImportV1::BYTE_LEN]
                    .copy_from_slice(&row.to_le_bytes());
            }
            full[fixed as usize..fixed as usize + 4].copy_from_slice(&1u32.to_le_bytes());
            full[fixed as usize + 4..].copy_from_slice(&2u32.to_le_bytes());
            assert_eq!(
                validate_entry_metadata_bundle_layout(&full),
                if count <= 256 {
                    Ok(h)
                } else {
                    Err(EntryMetadataError::ResourceLimitExceeded)
                }
            );
        }
    }

    #[test]
    fn variable_sections_require_minimal_zero_padding() {
        let header = EntryMetadataBundleHeaderV1 {
            header_size: 32,
            total_size: 88,
            entry_records_offset: 32,
            entry_record_count: 1,
            bindings_offset: 0,
            binding_count: 0,
            caller_handles_offset: 0,
            caller_handle_count: 0,
        };
        let entry = EntryMetadataRecordV1 {
            entry_id: 7,
            external_entry_offset: 4,
            visibility: ENTRY_VISIBILITY_PUBLIC,
            caller_first: 0,
            caller_count: 0,
            entry_abi_offset: 80,
            entry_abi_length: 1,
            access_plan_offset: 84,
            access_plan_length: 4,
            binding_first: 0,
            binding_count: 0,
            reserved: 0,
        };
        let mut bytes = [0u8; 88];
        bytes[..32].copy_from_slice(&header.to_le_bytes());
        bytes[32..80].copy_from_slice(&entry.to_le_bytes());
        bytes[80] = 1;
        bytes[84..88].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(validate_entry_metadata_bundle_layout(&bytes), Ok(header));

        bytes[82] = 1;
        assert_eq!(
            validate_entry_metadata_bundle_layout(&bytes),
            Err(EntryMetadataError::NonZeroPadding)
        );
    }

    #[test]
    fn old_policy_mask_cannot_be_mistaken_for_effect_event_mask() {
        assert_eq!(SECURITY_HOOK_KCALL_REQUEST, 1 << 1);
        assert_eq!(SECURITY_HOOK_TX_EFFECT_CHECK, 1 << 2);
        assert!(!entry_security_hook_mask_is_valid(
            SECURITY_HOOK_KCALL_REQUEST
        ));
    }

    #[test]
    fn zero_module_id_is_valid_and_max_is_the_invalid_sentinel() {
        let header = EntryMetadataBundleHeaderV1 {
            header_size: 32,
            total_size: 112,
            entry_records_offset: 32,
            entry_record_count: 1,
            bindings_offset: 80,
            binding_count: 1,
            caller_handles_offset: 0,
            caller_handle_count: 0,
        };
        let entry = EntryMetadataRecordV1 {
            entry_id: 1,
            external_entry_offset: 4,
            visibility: ENTRY_VISIBILITY_PUBLIC,
            caller_first: 0,
            caller_count: 0,
            entry_abi_offset: 104,
            entry_abi_length: 4,
            access_plan_offset: 108,
            access_plan_length: 4,
            binding_first: 0,
            binding_count: 1,
            reserved: 0,
        };
        let mut binding = EntrySecurityBindingImportV1 {
            binding_id: 0,
            module_id: 0,
            hook_mask: SECURITY_HOOK_CALL_ENTER,
            config_offset: 0,
            config_length: 0,
            reserved: 0,
        };
        let mut bytes = [0u8; 112];
        bytes[..32].copy_from_slice(&header.to_le_bytes());
        bytes[32..80].copy_from_slice(&entry.to_le_bytes());
        bytes[80..104].copy_from_slice(&binding.to_le_bytes());
        bytes[104..108].copy_from_slice(&1u32.to_le_bytes());
        bytes[108..112].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(validate_entry_metadata_bundle_layout(&bytes), Ok(header));

        binding.module_id = INVALID_MODULE_ID;
        bytes[80..104].copy_from_slice(&binding.to_le_bytes());
        assert_eq!(
            validate_entry_metadata_bundle_layout(&bytes),
            Err(EntryMetadataError::InvalidBinding)
        );

        binding.module_id = 0;
        binding.binding_id = INVALID_BINDING_ID;
        bytes[80..104].copy_from_slice(&binding.to_le_bytes());
        assert_eq!(
            validate_entry_metadata_bundle_layout(&bytes),
            Err(EntryMetadataError::InvalidBinding)
        );
    }

    #[test]
    fn caller_set_rejects_the_root_caller_sentinel() {
        let bytes = CONTRACT_HANDLE_INVALID.to_le_bytes();
        let header = EntryMetadataBundleHeaderV1 {
            caller_handles_offset: 0,
            caller_handle_count: 1,
            ..EntryMetadataBundleHeaderV1::default()
        };
        assert_eq!(
            validate_caller_slice(&bytes, &header, 0, 1),
            Err(EntryMetadataError::InvalidCallerSlice)
        );
    }
}
