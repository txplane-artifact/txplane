//! Stable Ledger transaction input and effect validator, with 20 object imports and DirtySet V2.
mod rows;
pub use rows::*;

pub use crate::protocol::stable_v1::records::effect::validate_failure_material;
pub use crate::protocol::stable_v1::records::effect::{
    EFFECT_ALIGNMENT, EffectRecordError, EffectStageError, EffectStageRegion,
    EffectStageRequestHeaderV1, EffectStageRequestV1, EventMaterialV1, FAILURE_SEMANTIC_ERROR,
    FAILURE_USER_PANIC, FAILURE_USER_TRAP, FailureKindV1, FailureMaterialV1, INVALID_GRANT_ID,
    INVALID_OBJECT_ID, INVALID_OBJECT_TYPE_ID, LEDGER_CREATE, LEDGER_DELETE, LEDGER_UPDATE,
    LedgerOperationV1, ObjectMaterialV1, OwnershipMaterialV1, PAGE_SPAN_HANDLE_MAX,
    RECIPIENT_ADDRESS, RECIPIENT_ADDRESS_LEN, RECIPIENT_CONTRACT, RECIPIENT_CONTRACT_LEN,
    RECIPIENT_OBJECT, RecipientFormV1, RootObjectProjectionV1, RootResultMaterialV1,
    WriteEpochMaterialV1, encode_effect_stage_into, encode_effect_stage_with_ownership_into,
    validate_effect_stage_request,
};

use crate::protocol::stable_v1::records::contract_table::{
    CONTRACT_TABLE_MAX_ENTRIES, ContractTableEntryV1, ContractTableV1, ENTRY_ID_PRIMARY,
};
pub use crate::protocol::stable_v1::records::core::AddressV1;
use crate::protocol::stable_v1::records::core::{PAGE_SIZE, PAGE_SPAN_HANDLE_INVALID};
use crate::protocol::stable_v1::records::entry_abi::validate_entry_metadata_bundle_v2;
pub use crate::protocol::stable_v1::records::entry_abi::{
    GRANT_READ, GRANT_RIGHTS_MASK, GRANT_WRITE,
};
use crate::protocol::stable_v1::records::envelope::{
    CallEnvelopeRegs, CallEnvelopeV1, POOL_CALL_ENVELOPE_SLOT_OFFSET,
};
pub use crate::protocol::stable_v1::records::hcall::EffectObserveRegsV1;
use crate::protocol::stable_v1::records::hook::EntryMetadataBundleHeaderV1;
use crate::protocol::stable_v1::records::memory::MEMBER_ENVELOPE_ALIGNMENT_V1;
use crate::protocol::stable_v1::records::trust_group::MEMBER_ENVELOPE_CAPACITY_V1;

/// `HCALL_EFFECT_OBSERVE` wire id selected by Suite 4.
pub const HCALL_EFFECT_OBSERVE_V2: u32 =
    crate::protocol::stable_v1::records::hcall::HCALL_EFFECT_OBSERVE;
pub const EFFECT_OBSERVE_MAX_CANDIDATES_V1: u32 = super::super::resource_budget::EFFECT_CANDIDATES;
/// Suite 4's root-entry packet is staged in the member-owned heap prefix.  The
/// envelope family itself remains V1; this limit is the memory/profile contract
/// that makes the V1 packet usable for T6 member activation.
pub const SUITE4_CALL_ENVELOPE_MAX_BYTES: u32 = MEMBER_ENVELOPE_CAPACITY_V1;

/// Suite 4 owner access is an ordinary READ/WRITE Grant. Object deletion is
/// authorized separately by the Kernel's ownership and object-type policy.
pub const GRANT_CREATED_ROOT_RIGHTS: u32 = GRANT_READ | GRANT_WRITE;
/// Suite 4 Grant tables use dense zero-based IDs; all-ones is the absent ID.
pub const GRANT_ID_NONE: u32 = crate::protocol::stable_v1::records::entry_abi::INVALID_GRANT_ID;

/// Structural errors for the object-write observation request.  Membership in
/// the current EffectMaterialSet is checked by the VM/mini-kernel; this helper
/// only enforces the deterministic ABI constraints shared by both sides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectObserveValidationError {
    Count,
    Capacity,
    Alignment,
    Overlap,
    Ordering,
    AddressOverflow,
}

/// Validate the register tuple and its ObjectID ordering.  `object_ids` must
/// be the borrowed kernel array (or an empty slice when `object_count == 0`).
pub fn validate_effect_observe_request(
    regs: EffectObserveRegsV1,
    object_ids: &[u32],
    max_candidates: u32,
) -> Result<u32, EffectObserveValidationError> {
    if regs.object_count > max_candidates
        || regs.object_count > EFFECT_OBSERVE_MAX_CANDIDATES_V1
        || regs.object_count as usize != object_ids.len()
    {
        return Err(EffectObserveValidationError::Count);
    }
    let output_len = EffectObserveRegsV1::output_len(regs.object_count)
        .ok_or(EffectObserveValidationError::Count)?;
    if regs.dirty_bits_capacity < output_len {
        return Err(EffectObserveValidationError::Capacity);
    }
    if regs.object_count == 0 {
        if regs.object_ids_ptr != 0 || regs.dirty_bits_ptr != 0 || regs.dirty_bits_capacity != 0 {
            return Err(EffectObserveValidationError::AddressOverflow);
        }
        return Ok(0);
    }
    if regs.object_ids_ptr % 4 != 0
        || regs.dirty_bits_ptr % 4 != 0
        || regs.object_ids_ptr == 0
        || regs.dirty_bits_ptr == 0
    {
        return Err(EffectObserveValidationError::Alignment);
    }
    let input_bytes = regs
        .object_count
        .checked_mul(4)
        .ok_or(EffectObserveValidationError::AddressOverflow)?;
    let input_end = regs
        .object_ids_ptr
        .checked_add(input_bytes)
        .ok_or(EffectObserveValidationError::AddressOverflow)?;
    let output_end = regs
        .dirty_bits_ptr
        .checked_add(output_len)
        .ok_or(EffectObserveValidationError::AddressOverflow)?;
    if regs.object_ids_ptr < output_end && regs.dirty_bits_ptr < input_end {
        return Err(EffectObserveValidationError::Overlap);
    }
    if object_ids.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(EffectObserveValidationError::Ordering);
    }
    Ok(output_len)
}
use crate::protocol::stable_v1::records::slot::slot_allocator::{ROOT_SLOT_ID, slot_id_to_pid};

pub const TX_EXECUTION_INPUT_HEADER_V1_SIZE: usize = 80;
pub const CONTRACT_IMPORT_V1_SIZE: usize = 40;
pub const CALL_BINDING_IMPORT_V1_SIZE: usize = 8;
pub const OBJECT_MATERIAL_V1_SIZE: usize = ObjectMaterialV1::BYTE_LEN;
pub const OWNERSHIP_MATERIAL_V1_SIZE: usize = OwnershipMaterialV1::BYTE_LEN;
pub const WRITE_EPOCH_MATERIAL_V1_SIZE: usize = WriteEpochMaterialV1::BYTE_LEN;
pub const EVENT_MATERIAL_V1_SIZE: usize = EventMaterialV1::BYTE_LEN;
pub const ROOT_OBJECT_PROJECTION_V1_SIZE: usize = RootObjectProjectionV1::BYTE_LEN;
pub const ROOT_RESULT_MATERIAL_V1_SIZE: usize = RootResultMaterialV1::BYTE_LEN;
pub const EFFECT_STAGE_REQUEST_V1_SIZE: usize = EffectStageRequestHeaderV1::BYTE_LEN;
pub const FAILURE_MATERIAL_V1_SIZE: usize = FailureMaterialV1::BYTE_LEN;
pub const EMPTY_EFFECT_STAGE_BYTES: usize =
    EFFECT_STAGE_REQUEST_V1_SIZE + ROOT_RESULT_MATERIAL_V1_SIZE;

/// Suite 4 Grant rights are non-empty READ/WRITE subsets, and WRITE implies
/// READ. Object deletion is a lifecycle decision, not an imported access bit.
#[must_use]
pub const fn grant_rights_ok(rights: u32) -> bool {
    crate::protocol::stable_v1::records::entry_abi::rights_are_well_formed(rights)
}

fn sender_is_canonical(sender: &[u8]) -> bool {
    sender.is_empty() || AddressV1::from_bytes(sender).is_some()
}

fn validate_grant_frame(
    grant: GrantRecordV1,
    frame_id: u32,
    frame: FrameAuthorityV1,
) -> Result<(), EffectContextError> {
    if !frame.valid {
        return Err(EffectContextError::Frame);
    }
    match grant.subject_kind {
        GRANT_SUBJECT_FRAME if grant.subject_id == frame_id => {}
        GRANT_SUBJECT_DOMAIN if grant.subject_id == frame.domain_id => {}
        _ => return Err(EffectContextError::Frame),
    }
    if matches!(grant.status, GRANT_STATUS_PENDING | GRANT_STATUS_REVOKED) {
        return Err(EffectContextError::Grant);
    }
    Ok(())
}

fn authority(
    context: &impl EffectAuthorityContextV1,
    object_id: u32,
    grant_id: u32,
    frame_id: u32,
) -> Result<(GrantRecordV1, FrameAuthorityV1), EffectContextError> {
    if grant_id == GRANT_ID_NONE || grant_id == INVALID_GRANT_ID || frame_id == INVALID_FRAME_ID {
        return Err(EffectContextError::Grant);
    }
    let grant = context.grant(grant_id).ok_or(EffectContextError::Grant)?;
    if grant.object_id != object_id {
        return Err(EffectContextError::Object);
    }
    let frame = context.frame(frame_id).ok_or(EffectContextError::Frame)?;
    validate_grant_frame(grant, frame_id, frame)?;
    Ok((grant, frame))
}

/// Suite 4 contextual authority additionally resolves a transaction-local
/// contract handle to its frozen protection domain.
///
/// A T6 frame records the externally entered member, while a KCALL or event
/// can originate from any loaded member of the same closed domain. The host
/// must therefore validate member attribution against the immutable contract
/// directory instead of requiring equality with the frame's entry member.
pub trait EffectAuthorityContextV4: EffectAuthorityContextV1 {
    fn contract_domain(&self, contract_handle: u32) -> Option<u32>;

    /// Host-verified sender ownership and the selected root entry's by-value
    /// binding. Never infer this authority from guest effect material.
    fn root_ownership(&self, _object_id: u32) -> Option<RootOwnershipAuthority> {
        None
    }
}

/// Host-only contextual facts, not a new wire record. A borrowed root input or
/// a domain-bound input must not produce this authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootOwnershipAuthority {
    pub contract_handle: u32,
    pub bound_state_key: u32,
    pub rights: u32,
    pub logical_length: u32,
}

fn frame_contains_contract(
    context: &impl EffectAuthorityContextV4,
    frame: FrameAuthorityV1,
    contract_handle: u32,
) -> bool {
    frame.valid
        && (frame.contract_handle == contract_handle
            || context.contract_domain(contract_handle) == Some(frame.domain_id))
}

/// Recheck the Effect V2 40/8/8 material against host-authoritative Grant and
/// Frame observations.
///
/// Effect V2 no longer serializes a dirty-set handle, so the legacy
/// [`EffectAuthorityContextV1::dirty_set`] query is intentionally not used.
pub fn validate_effect_stage_context(
    request: &EffectStageRequestV1<'_>,
    context: &impl EffectAuthorityContextV4,
) -> Result<(), EffectContextError> {
    for material in request.object_materials() {
        for epoch in request.epochs_of(&material) {
            let (grant, _) = authority(
                context,
                material.object_id,
                epoch.grant_id,
                epoch.source_frame_id,
            )?;
            if grant.rights & GRANT_WRITE == 0 {
                return Err(EffectContextError::Rights);
            }
        }

        if let Some(ownership) = request.ownership_of(&material) {
            let (grant, frame) = authority(
                context,
                material.object_id,
                ownership.source_grant_id,
                ownership.source_frame_id,
            )?;
            match material.operation {
                LEDGER_CREATE => {
                    if grant.range_offset != 0 || grant.range_length != material.logical_length {
                        return Err(EffectContextError::GrantState);
                    }
                    match grant.status {
                        GRANT_STATUS_ACTIVE => {
                            let recipient = request.recipient_of(&ownership);
                            let recipient_handle = recipient
                                .try_into()
                                .map(u32::from_le_bytes)
                                .map_err(|_| EffectContextError::Recipient)?;
                            if ownership.recipient_form != RECIPIENT_CONTRACT
                                || recipient.len() != RECIPIENT_CONTRACT_LEN as usize
                                || !frame_contains_contract(context, frame, recipient_handle)
                            {
                                return Err(EffectContextError::Recipient);
                            }
                        }
                        GRANT_STATUS_CONSUMED => {}
                        _ => return Err(EffectContextError::GrantState),
                    }
                }
                LEDGER_UPDATE if grant.status == GRANT_STATUS_CONSUMED => {}
                LEDGER_UPDATE if grant.status == GRANT_STATUS_ACTIVE => {
                    let root = context
                        .root_ownership(material.object_id)
                        .ok_or(EffectContextError::GrantState)?;
                    if ownership.source_frame_id != crate::suite::stable_v1::core::FRAME_ID_ROOT
                        || frame.contract_handle != root.contract_handle
                        || context.contract_domain(root.contract_handle) != Some(frame.domain_id)
                        || grant.subject_kind != GRANT_SUBJECT_DOMAIN
                        || grant.subject_id != frame.domain_id
                        || grant.parent_grant_id != GRANT_ID_NONE
                        || grant.range_offset != 0
                        || grant.range_length != root.logical_length
                        || grant.rights != root.rights
                        || !grant_rights_ok(root.rights)
                    {
                        return Err(EffectContextError::GrantState);
                    }
                    if ownership.recipient_form != RECIPIENT_CONTRACT
                        || request.recipient_of(&ownership) != root.contract_handle.to_le_bytes()
                        || ownership.bound_state_key != root.bound_state_key
                    {
                        return Err(EffectContextError::Recipient);
                    }
                }
                _ => return Err(EffectContextError::GrantState),
            }
        }

        if material.operation == LEDGER_DELETE {
            let (grant, _) = authority(
                context,
                material.object_id,
                material.lifecycle_grant_id,
                material.lifecycle_frame_id,
            )?;
            if grant.status != GRANT_STATUS_CONSUMED {
                return Err(EffectContextError::GrantState);
            }
        }
    }

    for event in request.event_materials() {
        let frame = context
            .frame(event.source_frame_id)
            .ok_or(EffectContextError::Frame)?;
        if !frame_contains_contract(context, frame, event.emitter_contract_handle) {
            return Err(EffectContextError::Emitter);
        }
    }
    Ok(())
}

fn read_words<const N: usize>(bytes: &[u8]) -> Option<[u32; N]> {
    if bytes.len() < N * 4 {
        return None;
    }
    let mut words = [0u32; N];
    for (index, word) in words.iter_mut().enumerate() {
        let offset = index * 4;
        *word = u32::from_le_bytes(bytes[offset..offset + 4].try_into().ok()?);
    }
    Some(words)
}

fn write_words(words: &[u32], out: &mut [u8]) {
    for (index, word) in words.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
}

fn align4(value: u32) -> Option<u32> {
    value.checked_add(3).map(|aligned| aligned & !3)
}

fn range_ok(offset: u32, len: u32, total: u32) -> bool {
    offset.checked_add(len).is_some_and(|end| end <= total)
}

fn padding_zero(bytes: &[u8], from: u32, to: u32) -> bool {
    from <= to
        && bytes
            .get(from as usize..to as usize)
            .is_some_and(|padding| padding.iter().all(|byte| *byte == 0))
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxExecutionInputHeaderV1 {
    pub header_size: u32,
    pub total_size: u32,
    pub flags: u32,
    pub root_call_offset: u32,
    pub contract_imports_offset: u32,
    pub contract_import_count: u32,
    pub object_imports_offset: u32,
    pub object_import_count: u32,
    pub bound_state_access_offset: u32,
    pub bound_state_access_count: u32,
    pub root_argument_access_offset: u32,
    pub root_argument_access_count: u32,
    pub environment_offset: u32,
    pub environment_size: u32,
    pub entry_metadata_offset: u32,
    pub entry_metadata_size: u32,
    pub call_bindings_offset: u32,
    pub call_binding_count: u32,
    pub event_declarations_offset: u32,
    pub event_declaration_count: u32,
}

const _: () = assert!(core::mem::size_of::<TxExecutionInputHeaderV1>() == 80);

impl TxExecutionInputHeaderV1 {
    pub const BYTE_LEN: usize = TX_EXECUTION_INPUT_HEADER_V1_SIZE;

    pub fn to_le_bytes(self) -> [u8; TX_EXECUTION_INPUT_HEADER_V1_SIZE] {
        let mut bytes = [0u8; TX_EXECUTION_INPUT_HEADER_V1_SIZE];
        write_words(
            &[
                self.header_size,
                self.total_size,
                self.flags,
                self.root_call_offset,
                self.contract_imports_offset,
                self.contract_import_count,
                self.object_imports_offset,
                self.object_import_count,
                self.bound_state_access_offset,
                self.bound_state_access_count,
                self.root_argument_access_offset,
                self.root_argument_access_count,
                self.environment_offset,
                self.environment_size,
                self.entry_metadata_offset,
                self.entry_metadata_size,
                self.call_bindings_offset,
                self.call_binding_count,
                self.event_declarations_offset,
                self.event_declaration_count,
            ],
            &mut bytes,
        );
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<20>(bytes)?;
        Some(Self {
            header_size: words[0],
            total_size: words[1],
            flags: words[2],
            root_call_offset: words[3],
            contract_imports_offset: words[4],
            contract_import_count: words[5],
            object_imports_offset: words[6],
            object_import_count: words[7],
            bound_state_access_offset: words[8],
            bound_state_access_count: words[9],
            root_argument_access_offset: words[10],
            root_argument_access_count: words[11],
            environment_offset: words[12],
            environment_size: words[13],
            entry_metadata_offset: words[14],
            entry_metadata_size: words[15],
            call_bindings_offset: words[16],
            call_binding_count: words[17],
            event_declarations_offset: words[18],
            event_declaration_count: words[19],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContractImportV1 {
    pub host_contract_record_handle: u32,
    pub domain_id: u32,
    pub member_index: u32,
    pub domain_load_handle: u32,
    pub entry_first: u32,
    pub call_binding_first: u32,
    pub create_type_set_ref: u32,
    pub bound_state_key_set_ref: u32,
    pub member_base_offset: u32,
    pub initial_sp_offset: u32,
}

const _: () = assert!(core::mem::size_of::<ContractImportV1>() == CONTRACT_IMPORT_V1_SIZE);

impl ContractImportV1 {
    pub const BYTE_LEN: usize = CONTRACT_IMPORT_V1_SIZE;

    pub fn to_le_bytes(self) -> [u8; CONTRACT_IMPORT_V1_SIZE] {
        let mut bytes = [0u8; CONTRACT_IMPORT_V1_SIZE];
        write_words(
            &[
                self.host_contract_record_handle,
                self.domain_id,
                self.member_index,
                self.domain_load_handle,
                self.entry_first,
                self.call_binding_first,
                self.create_type_set_ref,
                self.bound_state_key_set_ref,
                self.member_base_offset,
                self.initial_sp_offset,
            ],
            &mut bytes,
        );
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<10>(bytes)?;
        Some(Self {
            host_contract_record_handle: words[0],
            domain_id: words[1],
            member_index: words[2],
            domain_load_handle: words[3],
            entry_first: words[4],
            call_binding_first: words[5],
            create_type_set_ref: words[6],
            bound_state_key_set_ref: words[7],
            member_base_offset: words[8],
            initial_sp_offset: words[9],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallBindingImportV1 {
    pub target_contract_handle: u32,
    pub entry_id: u32,
}

const _: () = assert!(core::mem::size_of::<CallBindingImportV1>() == CALL_BINDING_IMPORT_V1_SIZE);

impl CallBindingImportV1 {
    pub const BYTE_LEN: usize = CALL_BINDING_IMPORT_V1_SIZE;

    pub fn to_le_bytes(self) -> [u8; CALL_BINDING_IMPORT_V1_SIZE] {
        let mut bytes = [0u8; CALL_BINDING_IMPORT_V1_SIZE];
        write_words(&[self.target_contract_handle, self.entry_id], &mut bytes);
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<2>(bytes)?;
        Some(Self {
            target_contract_handle: words[0],
            entry_id: words[1],
        })
    }
}

/// Deployment-validated, member-local event declarations in strictly increasing (member, local_type) order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EventDeclarationV1 {
    pub contract_handle: u32,
    pub event_type: u32,
}
impl EventDeclarationV1 {
    pub fn to_le_bytes(self) -> [u8; 8] {
        let mut out = [0; 8];
        write_words(&[self.contract_handle, self.event_type], &mut out);
        out
    }
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<2>(bytes)?;
        Some(Self { contract_handle: words[0], event_type: words[1] })
    }
}
pub const MAX_MEMBER_EVENT_DECLARATIONS: u32 = crate::configuration::MEMBER_EVENT_DECLARATIONS;

#[cfg(test)]
#[test]
fn member_event_catalog_checks_count_not_numeric_id_and_rejects_malformed_rows() {
    use std::vec::Vec;
    let rows: Vec<_> = (2..=65).map(|event_type| EventDeclarationV1 { contract_handle: 0, event_type }).collect();
    assert_eq!(validate_event_declarations(rows.iter().copied(), 1), Ok(()));
    let mut both = rows.clone();
    both.push(EventDeclarationV1 { contract_handle: 1, event_type: 65 });
    assert_eq!(validate_event_declarations(both.iter().copied(), 2), Ok(()));
    assert!(validate_event_declarations(both.iter().copied(), 1).is_err());
    for id in [0, 65, 66] {
        let mut bad = rows.clone();
        bad.push(EventDeclarationV1 { contract_handle: 0, event_type: id });
        assert!(validate_event_declarations(bad, 1).is_err());
    }
    assert!(validate_event_declarations(rows.iter().rev().copied(), 1).is_err());
}

fn validate_event_declarations(
    rows: impl IntoIterator<Item = EventDeclarationV1>, contracts: u32,
) -> Result<(), LedgerLayoutError> {
    let mut previous = None;
    let mut count = 0;
    for row in rows {
        let key = (row.contract_handle, row.event_type);
        if row.contract_handle >= contracts || row.event_type == 0 {
            return Err(LedgerLayoutError::Index);
        }
        if previous.is_some_and(|p| p >= key) { return Err(LedgerLayoutError::Sort); }
        count = if previous.is_some_and(|p: (u32, u32)| p.0 == key.0) { count + 1 } else { 1 };
        if count > MAX_MEMBER_EVENT_DECLARATIONS { return Err(LedgerLayoutError::Range); }
        previous = Some(key);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub struct TxExecutionInputV1<'a> {
    bytes: &'a [u8],
    header: TxExecutionInputHeaderV1,
}

#[derive(Clone, Copy, Debug)]
pub struct TxExecutionInputPartsV1<'a> {
    pub root_contract_handle: u32,
    pub entry_id: u32,
    pub contract_imports: &'a [ContractImportV1],
    pub event_declarations: &'a [EventDeclarationV1],
    pub call_bindings: &'a [CallBindingImportV1],
    pub object_imports: &'a [ObjectImportV1],
    pub bound_state_access: &'a [BoundStateAccessV1],
    pub root_argument_access: &'a [RootArgumentAccessV1],
    pub block_height: u64,
    pub epoch: u64,
    pub timestamp: u64,
    pub entry_metadata: &'a [u8],
    pub root_arguments: &'a [u8],
    pub sender: &'a [u8],
    pub tx_identity: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
struct TxExecutionInputLayoutV1 {
    total_size: u32,
    contract_imports_offset: u32,
    call_bindings_offset: u32,
    event_declarations_offset: u32,
    object_imports_offset: u32,
    bound_state_access_offset: u32,
    root_argument_access_offset: u32,
    environment_offset: u32,
    entry_metadata_offset: u32,
    root_arguments_offset: u32,
    sender_offset: u32,
    tx_identity_offset: u32,
}

fn record_at<const N: usize, T>(
    bytes: &[u8],
    base: u32,
    count: u32,
    index: u32,
    parse: fn(&[u8]) -> Option<T>,
) -> Option<T> {
    if index >= count {
        return None;
    }
    let offset = (base as usize).checked_add(index as usize * N)?;
    parse(bytes.get(offset..offset + N)?)
}

fn segment(bytes: &[u8], offset: u32, length: u32) -> &[u8] {
    if length == 0 {
        &[]
    } else {
        &bytes[offset as usize..offset as usize + length as usize]
    }
}

impl<'a> TxExecutionInputV1<'a> {
    // Borrow the view so reading one field does not copy the entire input header.
    pub fn header(&self) -> TxExecutionInputHeaderV1 {
        self.header
    }

    pub fn root_call(&self) -> RootCallV1 {
        let offset = self.header.root_call_offset as usize;
        RootCallV1::from_le_bytes(&self.bytes[offset..offset + ROOT_CALL_V1_SIZE]).unwrap()
    }

    pub fn contract_import(&self, index: u32) -> Option<ContractImportV1> {
        record_at::<CONTRACT_IMPORT_V1_SIZE, _>(
            self.bytes,
            self.header.contract_imports_offset,
            self.header.contract_import_count,
            index,
            ContractImportV1::from_le_bytes,
        )
    }

    pub fn event_declaration(&self, index: u32) -> Option<EventDeclarationV1> {
        record_at::<8, _>(self.bytes, self.header.event_declarations_offset,
            self.header.event_declaration_count, index, EventDeclarationV1::from_le_bytes)
    }

    pub fn call_binding(&self, index: u32) -> Option<CallBindingImportV1> {
        record_at::<CALL_BINDING_IMPORT_V1_SIZE, _>(
            self.bytes,
            self.header.call_bindings_offset,
            self.header.call_binding_count,
            index,
            CallBindingImportV1::from_le_bytes,
        )
    }

    pub fn object_import(&self, index: u32) -> Option<ObjectImportV1> {
        record_at::<OBJECT_IMPORT_V1_SIZE, _>(
            self.bytes,
            self.header.object_imports_offset,
            self.header.object_import_count,
            index,
            ObjectImportV1::from_le_bytes,
        )
    }

    pub fn bound_state_access(&self, index: u32) -> Option<BoundStateAccessV1> {
        record_at::<BOUND_STATE_ACCESS_V1_SIZE, _>(
            self.bytes,
            self.header.bound_state_access_offset,
            self.header.bound_state_access_count,
            index,
            BoundStateAccessV1::from_le_bytes,
        )
    }

    pub fn root_argument_access(&self, index: u32) -> Option<RootArgumentAccessV1> {
        record_at::<ROOT_ARGUMENT_ACCESS_V1_SIZE, _>(
            self.bytes,
            self.header.root_argument_access_offset,
            self.header.root_argument_access_count,
            index,
            RootArgumentAccessV1::from_le_bytes,
        )
    }

    pub fn environment(&self) -> EnvironmentV1 {
        let offset = self.header.environment_offset as usize;
        EnvironmentV1::from_le_bytes(&self.bytes[offset..offset + ENVIRONMENT_V1_SIZE]).unwrap()
    }

    pub fn entry_metadata(&self) -> &'a [u8] {
        segment(
            self.bytes,
            self.header.entry_metadata_offset,
            self.header.entry_metadata_size,
        )
    }

    pub fn call_bindings_of(&self, contract_handle: u32) -> Option<&'a [u8]> {
        let import = self.contract_import(contract_handle)?;
        let end = if contract_handle + 1 < self.header.contract_import_count {
            self.contract_import(contract_handle + 1)?
                .call_binding_first
        } else {
            self.header.call_binding_count
        };
        let count = end.checked_sub(import.call_binding_first)?;
        let start = self.header.call_bindings_offset.checked_add(
            import
                .call_binding_first
                .checked_mul(CALL_BINDING_IMPORT_V1_SIZE as u32)?,
        )? as usize;
        let len = count.checked_mul(CALL_BINDING_IMPORT_V1_SIZE as u32)? as usize;
        self.bytes.get(start..start + len)
    }

    pub fn root_args(&self) -> &'a [u8] {
        let root = self.root_call();
        segment(self.bytes, root.args_offset, root.args_length)
    }

    pub fn root_arguments(&self) -> &'a [u8] {
        self.root_args()
    }

    pub fn sender(&self) -> &'a [u8] {
        let env = self.environment();
        segment(self.bytes, env.sender_offset, env.sender_length)
    }

    pub fn tx_identity(&self) -> &'a [u8] {
        let env = self.environment();
        segment(self.bytes, env.tx_identity_offset, env.tx_identity_length)
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

fn slice_len_u32<T>(slice: &[T]) -> Result<u32, LedgerLayoutError> {
    u32::try_from(slice.len()).map_err(|_| LedgerLayoutError::Range)
}

fn place_array_encode(
    cursor: &mut u32,
    count: u32,
    item_size: u32,
) -> Result<u32, LedgerLayoutError> {
    if count == 0 {
        return Ok(0);
    }
    let offset = align4(*cursor).ok_or(LedgerLayoutError::Range)?;
    *cursor = offset
        .checked_add(
            count
                .checked_mul(item_size)
                .ok_or(LedgerLayoutError::Range)?,
        )
        .ok_or(LedgerLayoutError::Range)?;
    Ok(offset)
}

fn place_bytes_encode(cursor: &mut u32, bytes: &[u8]) -> Result<u32, LedgerLayoutError> {
    if bytes.is_empty() {
        return Ok(0);
    }
    let offset = align4(*cursor).ok_or(LedgerLayoutError::Range)?;
    *cursor = offset
        .checked_add(slice_len_u32(bytes)?)
        .ok_or(LedgerLayoutError::Range)?;
    Ok(offset)
}

fn entry_metadata_header(bytes: &[u8]) -> Result<EntryMetadataBundleHeaderV1, LedgerLayoutError> {
    if bytes.is_empty() {
        return Err(LedgerLayoutError::EmptyArrayRule);
    }
    validate_entry_metadata_bundle_v2(bytes).map_err(|_| LedgerLayoutError::Kind)
}

fn validate_contracts_and_bindings(
    contracts: &[ContractImportV1],
    bindings: &[CallBindingImportV1],
    entry_count: u32,
) -> Result<(), LedgerLayoutError> {
    let contract_count = slice_len_u32(contracts)?;
    if contract_count == 0 {
        return Err(LedgerLayoutError::EmptyArrayRule);
    }
    if contracts[0].entry_first != 0 || contracts[0].call_binding_first != 0 {
        return Err(LedgerLayoutError::Sort);
    }
    let binding_count = slice_len_u32(bindings)?;
    let mut next_domain_id = 0u32;
    for (index, import) in contracts.iter().enumerate() {
        if import.host_contract_record_handle == 0
            || import.domain_load_handle == 0
            || import.member_base_offset % PAGE_SIZE != 0
            || import.initial_sp_offset % 16 != 0
            || import.initial_sp_offset <= import.member_base_offset
            || import.entry_first > entry_count
            || import.call_binding_first > binding_count
        {
            return Err(LedgerLayoutError::Index);
        }
        if index > 0 {
            let previous = contracts[index - 1];
            if import.entry_first < previous.entry_first
                || import.call_binding_first < previous.call_binding_first
            {
                return Err(LedgerLayoutError::Sort);
            }
        }
        let mut first_in_domain = true;
        for previous in &contracts[..index] {
            if previous.domain_id != import.domain_id {
                continue;
            }
            first_in_domain = false;
            if previous.member_index == import.member_index {
                return Err(LedgerLayoutError::Sort);
            }
            if previous.domain_load_handle != import.domain_load_handle
                || previous.create_type_set_ref != import.create_type_set_ref
                || previous.bound_state_key_set_ref != import.bound_state_key_set_ref
            {
                return Err(LedgerLayoutError::Kind);
            }
        }
        if first_in_domain {
            if import.domain_id != next_domain_id {
                return Err(LedgerLayoutError::Sort);
            }
            next_domain_id = next_domain_id
                .checked_add(1)
                .ok_or(LedgerLayoutError::Range)?;
        }

        let binding_end = contracts
            .get(index + 1)
            .map_or(binding_count, |next| next.call_binding_first);
        for binding in bindings
            .get(import.call_binding_first as usize..binding_end as usize)
            .ok_or(LedgerLayoutError::Index)?
        {
            let target = contracts
                .get(binding.target_contract_handle as usize)
                .ok_or(LedgerLayoutError::Index)?;
            if target.domain_id == import.domain_id {
                return Err(LedgerLayoutError::Kind);
            }
        }
    }
    Ok(())
}

/// Validate one domain's imported members against the trusted frozen
/// `MemberRefs[]` index set resolved from its `DomainLoadHandle`.
///
/// The ordinary transaction codec deliberately does *not* infer this set from
/// the number of rows: ContractImports are canonical-ordered globally and a
/// sparse member-index set can be a valid intermediate projection until the
/// host resolves the load plan.  Callers that possess the trusted expected set
/// must invoke this helper before publishing the view; missing, duplicate or
/// unknown indices fail closed.
pub fn validate_contract_member_set(
    contracts: &[ContractImportV1],
    domain_id: u32,
    expected_member_indices: &[u32],
) -> Result<(), LedgerLayoutError> {
    if expected_member_indices
        .windows(2)
        .any(|pair| pair[0] >= pair[1])
    {
        return Err(LedgerLayoutError::Sort);
    }
    let actual_count = contracts
        .iter()
        .filter(|contract| contract.domain_id == domain_id)
        .count();
    if actual_count != expected_member_indices.len() {
        return Err(LedgerLayoutError::Sort);
    }
    for expected in expected_member_indices {
        let mut matches = contracts.iter().filter(|contract| {
            contract.domain_id == domain_id && contract.member_index == *expected
        });
        if matches.next().is_none() || matches.next().is_some() {
            return Err(LedgerLayoutError::Sort);
        }
    }
    Ok(())
}

fn validate_parts(parts: &TxExecutionInputPartsV1<'_>) -> Result<(), LedgerLayoutError> {
    let contract_count = slice_len_u32(parts.contract_imports)?;
    let object_count = slice_len_u32(parts.object_imports)?;
    if parts.root_contract_handle >= contract_count {
        return Err(LedgerLayoutError::Index);
    }
    let metadata = entry_metadata_header(parts.entry_metadata)?;
    validate_contracts_and_bindings(
        parts.contract_imports,
        parts.call_bindings,
        metadata.entry_record_count,
    )?;
    for import in parts.object_imports {
        if import.host_object_handle == 0 || import.page_span_handle > PAGE_SPAN_HANDLE_MAX {
            return Err(LedgerLayoutError::Index);
        }
    }
    let mut previous_bound = None;
    for access in parts.bound_state_access {
        if access.object_import_ref >= object_count
            || access.contract_handle >= contract_count
            || access.bound_state_key == BOUND_STATE_KEY_NONE
        {
            return Err(LedgerLayoutError::Index);
        }
        if !grant_rights_ok(access.rights) {
            return Err(LedgerLayoutError::Rights);
        }
        let key = (
            parts.contract_imports[access.contract_handle as usize].domain_id,
            access.bound_state_key,
        );
        if previous_bound.is_some_and(|previous| previous >= key) {
            return Err(LedgerLayoutError::Sort);
        }
        previous_bound = Some(key);
    }
    let mut previous_path = None;
    for access in parts.root_argument_access {
        if access.object_import_ref >= object_count {
            return Err(LedgerLayoutError::Index);
        }
        if !grant_rights_ok(access.rights) {
            return Err(LedgerLayoutError::Rights);
        }
        if previous_path.is_some_and(|previous| previous >= access.value_path_id) {
            return Err(LedgerLayoutError::Sort);
        }
        previous_path = Some(access.value_path_id);
    }
    slice_len_u32(parts.root_arguments)?;
    slice_len_u32(parts.sender)?;
    slice_len_u32(parts.tx_identity)?;
    if !sender_is_canonical(parts.sender) {
        return Err(LedgerLayoutError::Kind);
    }
    Ok(())
}

fn tx_execution_input_layout(
    parts: &TxExecutionInputPartsV1<'_>,
) -> Result<TxExecutionInputLayoutV1, LedgerLayoutError> {
    validate_parts(parts)?;
    validate_event_declarations(parts.event_declarations.iter().copied(), slice_len_u32(parts.contract_imports)?)?;
    let mut cursor = (TX_EXECUTION_INPUT_HEADER_V1_SIZE + ROOT_CALL_V1_SIZE) as u32;
    let contract_imports_offset = place_array_encode(
        &mut cursor,
        slice_len_u32(parts.contract_imports)?,
        CONTRACT_IMPORT_V1_SIZE as u32,
    )?;
    let call_bindings_offset = place_array_encode(
        &mut cursor,
        slice_len_u32(parts.call_bindings)?,
        CALL_BINDING_IMPORT_V1_SIZE as u32,
    )?;
    let event_declarations_offset = place_array_encode(&mut cursor, slice_len_u32(parts.event_declarations)?, 8)?;
    let object_imports_offset = place_array_encode(
        &mut cursor,
        slice_len_u32(parts.object_imports)?,
        OBJECT_IMPORT_V1_SIZE as u32,
    )?;
    let bound_state_access_offset = place_array_encode(
        &mut cursor,
        slice_len_u32(parts.bound_state_access)?,
        BOUND_STATE_ACCESS_V1_SIZE as u32,
    )?;
    let root_argument_access_offset = place_array_encode(
        &mut cursor,
        slice_len_u32(parts.root_argument_access)?,
        ROOT_ARGUMENT_ACCESS_V1_SIZE as u32,
    )?;
    let environment_offset = align4(cursor).ok_or(LedgerLayoutError::Range)?;
    cursor = environment_offset
        .checked_add(ENVIRONMENT_V1_SIZE as u32)
        .ok_or(LedgerLayoutError::Range)?;
    let entry_metadata_offset = place_bytes_encode(&mut cursor, parts.entry_metadata)?;
    let root_arguments_offset = place_bytes_encode(&mut cursor, parts.root_arguments)?;
    let sender_offset = place_bytes_encode(&mut cursor, parts.sender)?;
    let tx_identity_offset = place_bytes_encode(&mut cursor, parts.tx_identity)?;
    Ok(TxExecutionInputLayoutV1 {
        total_size: cursor,
        contract_imports_offset,
        call_bindings_offset,
        event_declarations_offset,
        object_imports_offset,
        bound_state_access_offset,
        root_argument_access_offset,
        environment_offset,
        entry_metadata_offset,
        root_arguments_offset,
        sender_offset,
        tx_identity_offset,
    })
}

pub fn tx_execution_input_encoded_len(
    parts: &TxExecutionInputPartsV1<'_>,
) -> Result<u32, LedgerLayoutError> {
    Ok(tx_execution_input_layout(parts)?.total_size)
}

fn copy_records<T, const N: usize>(
    out: &mut [u8],
    offset: u32,
    records: &[T],
    encode: impl Fn(&T) -> [u8; N],
) {
    let mut cursor = offset as usize;
    for record in records {
        out[cursor..cursor + N].copy_from_slice(&encode(record));
        cursor += N;
    }
}

pub fn encode_tx_execution_input_into(
    out: &mut [u8],
    parts: &TxExecutionInputPartsV1<'_>,
) -> Result<u32, LedgerLayoutError> {
    let layout = tx_execution_input_layout(parts)?;
    let total = layout.total_size as usize;
    if total > out.len() {
        return Err(LedgerLayoutError::Range);
    }
    let header = TxExecutionInputHeaderV1 {
        header_size: TX_EXECUTION_INPUT_HEADER_V1_SIZE as u32,
        total_size: layout.total_size,
        flags: 0,
        root_call_offset: TX_EXECUTION_INPUT_HEADER_V1_SIZE as u32,
        contract_imports_offset: layout.contract_imports_offset,
        contract_import_count: slice_len_u32(parts.contract_imports)?,
        object_imports_offset: layout.object_imports_offset,
        object_import_count: slice_len_u32(parts.object_imports)?,
        bound_state_access_offset: layout.bound_state_access_offset,
        bound_state_access_count: slice_len_u32(parts.bound_state_access)?,
        root_argument_access_offset: layout.root_argument_access_offset,
        root_argument_access_count: slice_len_u32(parts.root_argument_access)?,
        environment_offset: layout.environment_offset,
        environment_size: ENVIRONMENT_V1_SIZE as u32,
        entry_metadata_offset: layout.entry_metadata_offset,
        entry_metadata_size: slice_len_u32(parts.entry_metadata)?,
        call_bindings_offset: layout.call_bindings_offset,
        call_binding_count: slice_len_u32(parts.call_bindings)?,
        event_declarations_offset: layout.event_declarations_offset,
        event_declaration_count: slice_len_u32(parts.event_declarations)?,
    };
    let root = RootCallV1 {
        root_contract_handle: parts.root_contract_handle,
        entry_id: parts.entry_id,
        args_offset: layout.root_arguments_offset,
        args_length: slice_len_u32(parts.root_arguments)?,
    };
    let environment = EnvironmentV1 {
        block_height_lo: parts.block_height as u32,
        block_height_hi: (parts.block_height >> 32) as u32,
        epoch_lo: parts.epoch as u32,
        epoch_hi: (parts.epoch >> 32) as u32,
        timestamp_lo: parts.timestamp as u32,
        timestamp_hi: (parts.timestamp >> 32) as u32,
        sender_offset: layout.sender_offset,
        sender_length: slice_len_u32(parts.sender)?,
        tx_identity_offset: layout.tx_identity_offset,
        tx_identity_length: slice_len_u32(parts.tx_identity)?,
        flags: 0,
        reserved: 0,
    };

    // All checks above precede the first write, preserving the no-partial-write rule.
    out[..total].fill(0);
    out[..TX_EXECUTION_INPUT_HEADER_V1_SIZE].copy_from_slice(&header.to_le_bytes());
    out[TX_EXECUTION_INPUT_HEADER_V1_SIZE..TX_EXECUTION_INPUT_HEADER_V1_SIZE + ROOT_CALL_V1_SIZE]
        .copy_from_slice(&root.to_le_bytes());
    copy_records(
        out,
        layout.contract_imports_offset,
        parts.contract_imports,
        |record| record.to_le_bytes(),
    );
    copy_records(
        out,
        layout.call_bindings_offset,
        parts.call_bindings,
        |record| record.to_le_bytes(),
    );
    copy_records(
        out,
        layout.object_imports_offset,
        parts.object_imports,
        |record| record.to_le_bytes(),
    );
    copy_records(
        out,
        layout.bound_state_access_offset,
        parts.bound_state_access,
        |record| record.to_le_bytes(),
    );
    copy_records(
        out,
        layout.root_argument_access_offset,
        parts.root_argument_access,
        |record| record.to_le_bytes(),
    );
    copy_records(out, layout.event_declarations_offset, parts.event_declarations, |row| row.to_le_bytes());
    let environment_offset = layout.environment_offset as usize;
    out[environment_offset..environment_offset + ENVIRONMENT_V1_SIZE]
        .copy_from_slice(&environment.to_le_bytes());
    for (offset, bytes) in [
        (layout.entry_metadata_offset, parts.entry_metadata),
        (layout.root_arguments_offset, parts.root_arguments),
        (layout.sender_offset, parts.sender),
        (layout.tx_identity_offset, parts.tx_identity),
    ] {
        if !bytes.is_empty() {
            let start = offset as usize;
            out[start..start + bytes.len()].copy_from_slice(bytes);
        }
    }
    Ok(layout.total_size)
}

fn place_array(
    bytes: &[u8],
    cursor: u32,
    offset: u32,
    count: u32,
    item_size: u32,
    total: u32,
) -> Result<u32, LedgerLayoutError> {
    if count == 0 {
        return if offset == 0 {
            Ok(cursor)
        } else {
            Err(LedgerLayoutError::EmptyArrayRule)
        };
    }
    let expected = align4(cursor).ok_or(LedgerLayoutError::Range)?;
    if offset == 0 || offset % 4 != 0 {
        return Err(LedgerLayoutError::Alignment);
    }
    if offset != expected {
        return Err(LedgerLayoutError::OverlapOrOrder);
    }
    let size = count
        .checked_mul(item_size)
        .ok_or(LedgerLayoutError::Range)?;
    if !range_ok(offset, size, total) {
        return Err(LedgerLayoutError::Range);
    }
    if !padding_zero(bytes, cursor, offset) {
        return Err(LedgerLayoutError::Padding);
    }
    offset.checked_add(size).ok_or(LedgerLayoutError::Range)
}

fn place_bytes(
    bytes: &[u8],
    cursor: u32,
    offset: u32,
    len: u32,
    total: u32,
) -> Result<u32, LedgerLayoutError> {
    if len == 0 {
        return if offset == 0 {
            Ok(cursor)
        } else {
            Err(LedgerLayoutError::EmptyArrayRule)
        };
    }
    let expected = align4(cursor).ok_or(LedgerLayoutError::Range)?;
    if offset == 0 || offset % 4 != 0 {
        return Err(LedgerLayoutError::Alignment);
    }
    if offset != expected {
        return Err(LedgerLayoutError::OverlapOrOrder);
    }
    if !range_ok(offset, len, total) {
        return Err(LedgerLayoutError::Range);
    }
    if !padding_zero(bytes, cursor, offset) {
        return Err(LedgerLayoutError::Padding);
    }
    offset.checked_add(len).ok_or(LedgerLayoutError::Range)
}

#[inline]
pub fn validate_tx_execution_input(
    bytes: &[u8],
) -> Result<TxExecutionInputV1<'_>, LedgerLayoutError> {
    if bytes.len() < TX_EXECUTION_INPUT_HEADER_V1_SIZE {
        return Err(LedgerLayoutError::Truncated);
    }
    let header =
        TxExecutionInputHeaderV1::from_le_bytes(bytes).ok_or(LedgerLayoutError::Truncated)?;
    let view = TxExecutionInputV1 { bytes, header };
    validate_tx_execution_input_view(&view)?;
    Ok(view)
}

// Validate the borrowed decoded view and return status. This avoids unaligned aggregate copies of the enlarged view
// when Result branches merge. All structural, identity and ordering checks still apply.
#[inline(never)]
fn validate_tx_execution_input_view(view: &TxExecutionInputV1<'_>) -> Result<(), LedgerLayoutError> {
    let bytes = view.bytes;
    let header = &view.header;
    if header.total_size as usize != bytes.len() {
        return if (header.total_size as usize) < bytes.len() {
            Err(LedgerLayoutError::Trailing)
        } else {
            Err(LedgerLayoutError::Truncated)
        };
    }
    if header.header_size != TX_EXECUTION_INPUT_HEADER_V1_SIZE as u32
        || header.flags != 0
        || header.root_call_offset != TX_EXECUTION_INPUT_HEADER_V1_SIZE as u32
        || header.environment_size != ENVIRONMENT_V1_SIZE as u32
    {
        return Err(LedgerLayoutError::Header);
    }
    if header.total_size > TX_EXECUTION_INPUT_CAPACITY
        || header.contract_import_count as usize > CONTRACT_TABLE_MAX_ENTRIES
        || header.call_binding_count as usize > MAX_CALL_BINDINGS
    {
        return Err(LedgerLayoutError::Range);
    }
    let total = header.total_size;
    let mut cursor = header
        .root_call_offset
        .checked_add(ROOT_CALL_V1_SIZE as u32)
        .ok_or(LedgerLayoutError::Range)?;
    if !range_ok(header.root_call_offset, ROOT_CALL_V1_SIZE as u32, total) {
        return Err(LedgerLayoutError::Range);
    }
    cursor = place_array(
        bytes,
        cursor,
        header.contract_imports_offset,
        header.contract_import_count,
        CONTRACT_IMPORT_V1_SIZE as u32,
        total,
    )?;
    cursor = place_array(
        bytes,
        cursor,
        header.call_bindings_offset,
        header.call_binding_count,
        CALL_BINDING_IMPORT_V1_SIZE as u32,
        total,
    )?;
    cursor = place_array(bytes, cursor, header.event_declarations_offset, header.event_declaration_count, 8, total)?;
    cursor = place_array(
        bytes,
        cursor,
        header.object_imports_offset,
        header.object_import_count,
        OBJECT_IMPORT_V1_SIZE as u32,
        total,
    )?;
    cursor = place_array(
        bytes,
        cursor,
        header.bound_state_access_offset,
        header.bound_state_access_count,
        BOUND_STATE_ACCESS_V1_SIZE as u32,
        total,
    )?;
    cursor = place_array(
        bytes,
        cursor,
        header.root_argument_access_offset,
        header.root_argument_access_count,
        ROOT_ARGUMENT_ACCESS_V1_SIZE as u32,
        total,
    )?;
    let environment_offset = align4(cursor).ok_or(LedgerLayoutError::Range)?;
    if header.environment_offset != environment_offset
        || !range_ok(environment_offset, ENVIRONMENT_V1_SIZE as u32, total)
    {
        return Err(LedgerLayoutError::OverlapOrOrder);
    }
    if !padding_zero(bytes, cursor, environment_offset) {
        return Err(LedgerLayoutError::Padding);
    }
    cursor = environment_offset + ENVIRONMENT_V1_SIZE as u32;
    cursor = place_bytes(
        bytes,
        cursor,
        header.entry_metadata_offset,
        header.entry_metadata_size,
        total,
    )?;

    let root = RootCallV1::from_le_bytes(
        &bytes[header.root_call_offset as usize
            ..header.root_call_offset as usize + ROOT_CALL_V1_SIZE],
    )
    .ok_or(LedgerLayoutError::Truncated)?;
    if root.root_contract_handle >= header.contract_import_count {
        return Err(LedgerLayoutError::Index);
    }
    cursor = place_bytes(bytes, cursor, root.args_offset, root.args_length, total)?;
    let environment = EnvironmentV1::from_le_bytes(
        &bytes[environment_offset as usize..environment_offset as usize + ENVIRONMENT_V1_SIZE],
    )
    .ok_or(LedgerLayoutError::Truncated)?;
    if environment.flags != 0 || environment.reserved != 0 {
        return Err(LedgerLayoutError::Reserved);
    }
    cursor = place_bytes(
        bytes,
        cursor,
        environment.sender_offset,
        environment.sender_length,
        total,
    )?;
    cursor = place_bytes(
        bytes,
        cursor,
        environment.tx_identity_offset,
        environment.tx_identity_length,
        total,
    )?;
    if cursor != total {
        return Err(LedgerLayoutError::Trailing);
    }
    validate_event_declarations(
        (0..header.event_declaration_count).map(|i| view.event_declaration(i).unwrap()),
        header.contract_import_count,
    )?;
    if !sender_is_canonical(view.sender()) {
        return Err(LedgerLayoutError::Kind);
    }
    let metadata = entry_metadata_header(view.entry_metadata())?;

    // Keep only the current row on the fixed Kernel service stack. The input
    // is immutable; actual rows can be decoded without a maximum-sized copy.
    let first = view
        .contract_import(0)
        .ok_or(LedgerLayoutError::EmptyArrayRule)?;
    if first.entry_first != 0 || first.call_binding_first != 0 {
        return Err(LedgerLayoutError::Sort);
    }
    let mut next_domain_id = 0u32;
    for index in 0..header.contract_import_count {
        let import = view
            .contract_import(index)
            .ok_or(LedgerLayoutError::Truncated)?;
        let entry_end = if index + 1 < header.contract_import_count {
            view.contract_import(index + 1)
                .ok_or(LedgerLayoutError::Truncated)?
                .entry_first
        } else {
            metadata.entry_record_count
        };
        let binding_end = if index + 1 < header.contract_import_count {
            view.contract_import(index + 1)
                .ok_or(LedgerLayoutError::Truncated)?
                .call_binding_first
        } else {
            header.call_binding_count
        };
        if import.host_contract_record_handle == 0
            || import.domain_load_handle == 0
            || import.member_base_offset % PAGE_SIZE != 0
            || import.initial_sp_offset % 16 != 0
            || import.initial_sp_offset <= import.member_base_offset
            || import.entry_first > entry_end
            || entry_end > metadata.entry_record_count
            || import.call_binding_first > binding_end
            || binding_end > header.call_binding_count
        {
            return Err(LedgerLayoutError::Index);
        }
        let mut first_in_domain = true;
        for previous_index in 0..index {
            let previous = view
                .contract_import(previous_index)
                .ok_or(LedgerLayoutError::Truncated)?;
            if previous.domain_id == import.domain_id {
                first_in_domain = false;
                if previous.member_index == import.member_index {
                    return Err(LedgerLayoutError::Sort);
                }
                if previous.domain_load_handle != import.domain_load_handle
                    || previous.create_type_set_ref != import.create_type_set_ref
                    || previous.bound_state_key_set_ref != import.bound_state_key_set_ref
                {
                    return Err(LedgerLayoutError::Kind);
                }
            }
        }
        if first_in_domain {
            if import.domain_id != next_domain_id {
                return Err(LedgerLayoutError::Sort);
            }
            next_domain_id += 1;
        }
        for binding_index in import.call_binding_first..binding_end {
            let binding = view
                .call_binding(binding_index)
                .ok_or(LedgerLayoutError::Truncated)?;
            let target = view
                .contract_import(binding.target_contract_handle)
                .ok_or(LedgerLayoutError::Index)?;
            if target.domain_id == import.domain_id {
                return Err(LedgerLayoutError::Kind);
            }
        }
    }
    for index in 0..header.bound_state_access_count {
        let access = view
            .bound_state_access(index)
            .ok_or(LedgerLayoutError::Truncated)?;
        if access.object_import_ref >= header.object_import_count
            || access.contract_handle >= header.contract_import_count
            || access.bound_state_key == BOUND_STATE_KEY_NONE
        {
            return Err(LedgerLayoutError::Index);
        }
        if !grant_rights_ok(access.rights) {
            return Err(LedgerLayoutError::Rights);
        }
        if index > 0 {
            let previous = view.bound_state_access(index - 1).unwrap();
            let previous_key = (
                view.contract_import(previous.contract_handle)
                    .ok_or(LedgerLayoutError::Index)?
                    .domain_id,
                previous.bound_state_key,
            );
            let key = (
                view.contract_import(access.contract_handle)
                    .ok_or(LedgerLayoutError::Index)?
                    .domain_id,
                access.bound_state_key,
            );
            if previous_key >= key {
                return Err(LedgerLayoutError::Sort);
            }
        }
    }
    for index in 0..header.root_argument_access_count {
        let access = view
            .root_argument_access(index)
            .ok_or(LedgerLayoutError::Truncated)?;
        if access.object_import_ref >= header.object_import_count {
            return Err(LedgerLayoutError::Index);
        }
        if !grant_rights_ok(access.rights) {
            return Err(LedgerLayoutError::Rights);
        }
        if index > 0
            && view.root_argument_access(index - 1).unwrap().value_path_id >= access.value_path_id
        {
            return Err(LedgerLayoutError::Sort);
        }
    }
    Ok(())
}

pub fn validate_tx_execution_input_ready(
    bytes: &[u8],
) -> Result<TxExecutionInputV1<'_>, LedgerLayoutError> {
    let view = validate_tx_execution_input(bytes)?;
    for index in 0..view.header.object_import_count {
        if view
            .object_import(index)
            .ok_or(LedgerLayoutError::Truncated)?
            .page_span_handle
            == PAGE_SPAN_HANDLE_INVALID
        {
            return Err(LedgerLayoutError::Index);
        }
    }
    Ok(view)
}

pub fn bind_object_import_page_span(
    bytes: &mut [u8],
    index: u32,
    page_span_handle: u32,
) -> Result<(), LedgerLayoutError> {
    if page_span_handle == PAGE_SPAN_HANDLE_INVALID || page_span_handle > PAGE_SPAN_HANDLE_MAX {
        return Err(LedgerLayoutError::Index);
    }
    let view = validate_tx_execution_input(bytes)?;
    let header = view.header();
    if view
        .object_import(index)
        .ok_or(LedgerLayoutError::Index)?
        .page_span_handle
        != PAGE_SPAN_HANDLE_INVALID
    {
        return Err(LedgerLayoutError::Conflict);
    }
    let field_offset = header
        .object_imports_offset
        .checked_add(
            index
                .checked_mul(OBJECT_IMPORT_V1_SIZE as u32)
                .ok_or(LedgerLayoutError::Range)?,
        )
        .and_then(|offset| offset.checked_add(4))
        .ok_or(LedgerLayoutError::Range)? as usize;
    bytes[field_offset..field_offset + 4].copy_from_slice(&page_span_handle.to_le_bytes());
    Ok(())
}

pub fn contract_table_from_tx_input(
    input: &TxExecutionInputV1<'_>,
) -> Result<ContractTableV1, LedgerLayoutError> {
    let count = input.header().contract_import_count;
    if count == 0 || count as usize > CONTRACT_TABLE_MAX_ENTRIES {
        return Err(LedgerLayoutError::Range);
    }
    let root = input.root_call();
    let mut rows = [ContractTableEntryV1::default(); CONTRACT_TABLE_MAX_ENTRIES];
    for index in 0..count {
        let import = input
            .contract_import(index)
            .ok_or(LedgerLayoutError::Truncated)?;
        rows[index as usize] = ContractTableEntryV1 {
            contract_handle: index,
            entry_id: if index == root.root_contract_handle {
                root.entry_id
            } else {
                ENTRY_ID_PRIMARY
            },
            // The host record handle is the unique runtime member identity. A
            // DomainLoadHandle is shared by all loaded members and must never be
            // substituted here.
            target_id: import.host_contract_record_handle,
            domain_id: import.domain_id,
            deploy_pid: if index == root.root_contract_handle {
                slot_id_to_pid(ROOT_SLOT_ID)
            } else {
                0
            },
            member_index: import.member_index,
        };
    }
    Ok(ContractTableV1::from_entries(
        root.root_contract_handle,
        &rows[..count as usize],
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootEnterPlan {
    pub table: ContractTableV1,
    pub root_pid: u32,
    pub root_domain_id: u32,
    pub root_domain_load_handle: u32,
    pub member_index: u32,
    pub member_base_offset: u32,
    pub initial_sp_offset: u32,
    pub entry_id: u32,
    pub args_length: u32,
}

pub fn plan_root_enter(input: &TxExecutionInputV1<'_>) -> Result<RootEnterPlan, LedgerLayoutError> {
    let table = contract_table_from_tx_input(input)?;
    let root = input.root_call();
    let import = input
        .contract_import(root.root_contract_handle)
        .ok_or(LedgerLayoutError::Index)?;
    let packet = CallEnvelopeV1::BYTE_LEN
        .checked_add(root.args_length)
        .ok_or(LedgerLayoutError::Range)?;
    if packet > SUITE4_CALL_ENVELOPE_MAX_BYTES {
        return Err(LedgerLayoutError::Range);
    }
    Ok(RootEnterPlan {
        table,
        root_pid: slot_id_to_pid(ROOT_SLOT_ID),
        root_domain_id: import.domain_id,
        root_domain_load_handle: import.domain_load_handle,
        member_index: import.member_index,
        member_base_offset: import.member_base_offset,
        initial_sp_offset: import.initial_sp_offset,
        entry_id: root.entry_id,
        args_length: root.args_length,
    })
}

/// Historical slot-window helper retained for source compatibility while the
/// Kernel consumer migrates to [`root_envelope_regs_at_region`].  It is not a
/// trusted Suite 4 region selector; callers must validate the member region
/// returned by `MemoryTxnResponseV3` before constructing entry registers.
#[deprecated(note = "use root_envelope_regs_at_region with the host-derived MemberEnvelopeRegion")]
pub fn root_envelope_regs(slot_base: u32, plan: &RootEnterPlan) -> CallEnvelopeRegs {
    CallEnvelopeRegs::packet(
        slot_base.wrapping_add(POOL_CALL_ENVELOPE_SLOT_OFFSET),
        CallEnvelopeV1::BYTE_LEN.saturating_add(plan.args_length),
        plan.member_index,
        plan.entry_id,
    )
}

/// Build the root-entry register tuple for a Suite 4 member envelope region.
///
/// The region base comes from the host's validated `MemoryTxnResponseV3`, not
/// from guest input.  Returning `None` makes arithmetic overflow, alignment,
/// and packets larger than the frozen 260-byte prefix fail closed before a
/// context is installed.  The legacy [`root_envelope_regs`] helper remains
/// available for V1 callers that still use the historical slot window.
pub fn root_envelope_regs_at_region(
    envelope_base: u32,
    plan: &RootEnterPlan,
) -> Option<CallEnvelopeRegs> {
    let packet_len = CallEnvelopeV1::BYTE_LEN.checked_add(plan.args_length)?;
    let region_end = envelope_base.checked_add(SUITE4_CALL_ENVELOPE_MAX_BYTES)?;
    let packet_end = envelope_base.checked_add(packet_len)?;
    if envelope_base == 0
        || envelope_base % MEMBER_ENVELOPE_ALIGNMENT_V1 != 0
        || packet_len > SUITE4_CALL_ENVELOPE_MAX_BYTES
        || packet_end > region_end
    {
        return None;
    }
    Some(CallEnvelopeRegs::packet(
        envelope_base,
        packet_len,
        plan.member_index,
        plan.entry_id,
    ))
}

#[cfg(test)]
mod tests {
    use std::{vec, vec::Vec};

    use super::*;

    fn root_metadata() -> Vec<u8> {
        use crate::protocol::stable_v1::records::entry_abi::{
            EntryAbiAccessPlanV1, EntryAbiRecordV1,
        };
        use crate::protocol::stable_v1::records::hook::{
            ENTRY_VISIBILITY_PUBLIC, EntryMetadataRecordV1,
        };

        let records_offset = EntryMetadataBundleHeaderV1::BYTE_LEN as u32;
        let abi_offset = records_offset + EntryMetadataRecordV1::BYTE_LEN as u32;
        let plan_offset = abi_offset + EntryAbiRecordV1::BYTE_LEN;
        let total_size = plan_offset + EntryAbiAccessPlanV1::BYTE_LEN;
        let header = EntryMetadataBundleHeaderV1 {
            header_size: 32,
            total_size,
            entry_records_offset: records_offset,
            entry_record_count: 1,
            bindings_offset: 0,
            binding_count: 0,
            caller_handles_offset: 0,
            caller_handle_count: 0,
        };
        let abi = EntryAbiRecordV1::demo_u32_in_u32_out(0, 0);
        let plan = EntryAbiAccessPlanV1::derive(&abi).expect("valid demo ABI");
        let record = EntryMetadataRecordV1 {
            entry_id: 0,
            external_entry_offset: 4,
            visibility: ENTRY_VISIBILITY_PUBLIC,
            caller_first: 0,
            caller_count: 0,
            entry_abi_offset: abi_offset,
            entry_abi_length: EntryAbiRecordV1::BYTE_LEN,
            access_plan_offset: plan_offset,
            access_plan_length: EntryAbiAccessPlanV1::BYTE_LEN,
            binding_first: 0,
            binding_count: 0,
            reserved: 0,
        };
        let mut bytes = vec![0; total_size as usize];
        bytes[..EntryMetadataBundleHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        bytes[records_offset as usize..abi_offset as usize].copy_from_slice(&record.to_le_bytes());
        bytes[abi_offset as usize..plan_offset as usize].copy_from_slice(&abi.to_le_bytes());
        bytes[plan_offset as usize..].copy_from_slice(&plan.to_le_bytes());
        bytes
    }

    fn contract(domain: u32, member: u32, load: u32, call_first: u32) -> ContractImportV1 {
        ContractImportV1 {
            host_contract_record_handle: member + 10,
            domain_id: domain,
            member_index: member,
            domain_load_handle: load,
            entry_first: 0,
            call_binding_first: call_first,
            create_type_set_ref: domain + 20,
            bound_state_key_set_ref: domain + 30,
            member_base_offset: member * PAGE_SIZE,
            initial_sp_offset: (member + 1) * PAGE_SIZE,
        }
    }

    #[test]
    fn v4_fixed_records_match_documented_layout() {
        assert_eq!(core::mem::size_of::<TxExecutionInputHeaderV1>(), 80);
        assert_eq!(core::mem::size_of::<ContractImportV1>(), 40);
        assert_eq!(core::mem::size_of::<CallBindingImportV1>(), 8);
        assert_eq!(OBJECT_MATERIAL_V1_SIZE, 40);
        assert_eq!(WRITE_EPOCH_MATERIAL_V1_SIZE, 8);
        assert_eq!(ROOT_OBJECT_PROJECTION_V1_SIZE, 8);
        let import = contract(2, 3, 4, 5);
        assert_eq!(&import.to_le_bytes()[12..16], &4u32.to_le_bytes());
        assert_eq!(&import.to_le_bytes()[20..24], &5u32.to_le_bytes());
        assert_eq!(
            ContractImportV1::from_le_bytes(&import.to_le_bytes()),
            Some(import)
        );
    }

    #[test]
    fn v4_uses_effect_v2_and_entry_v2_rights() {
        assert_eq!(
            core::any::TypeId::of::<ObjectMaterialV1>(),
            core::any::TypeId::of::<crate::protocol::stable_v1::records::effect::ObjectMaterialV1>(
            )
        );
        assert!(grant_rights_ok(GRANT_READ));
        assert!(grant_rights_ok(GRANT_READ | GRANT_WRITE));
        assert_eq!(GRANT_CREATED_ROOT_RIGHTS, GRANT_READ | GRANT_WRITE);
        assert_eq!(GRANT_ID_NONE, u32::MAX);
        assert!(!grant_rights_ok(0));
        assert!(!grant_rights_ok(GRANT_WRITE));
        assert!(!grant_rights_ok(1 << 2));
    }

    #[test]
    fn v4_sender_is_empty_or_one_exact_address() {
        let bytes: [u8; AddressV1::BYTE_LEN] = core::array::from_fn(|index| index as u8);
        assert!(sender_is_canonical(&[]));
        assert!(sender_is_canonical(&bytes));
        assert!(!sender_is_canonical(&bytes[..AddressV1::BYTE_LEN - 1]));
    }

    #[test]
    fn v4_rejects_same_domain_external_binding() {
        let contracts = [contract(0, 0, 7, 0), contract(0, 1, 7, 1)];
        let bindings = [CallBindingImportV1 {
            target_contract_handle: 1,
            entry_id: 9,
        }];
        assert_eq!(
            validate_contracts_and_bindings(&contracts, &bindings, 0),
            Err(LedgerLayoutError::Kind)
        );
    }

    #[test]
    fn v4_generic_codec_defers_sparse_member_set_resolution() {
        // MemberIndex is a deployment-time MemberRefs[] index.  Generic wire
        // validation cannot know the trusted LoadMemberSet(D), so a sparse
        // {0,2} set is structurally valid until the caller supplies that set.
        let contracts = [contract(0, 0, 7, 0), contract(0, 2, 7, 0)];
        assert_eq!(validate_contracts_and_bindings(&contracts, &[], 0), Ok(()));
        assert_eq!(
            validate_contract_member_set(&contracts, 0, &[0, 1]),
            Err(LedgerLayoutError::Sort)
        );
        assert_eq!(validate_contract_member_set(&contracts, 0, &[0, 2]), Ok(()));
        assert_eq!(
            validate_contract_member_set(&contracts, 0, &[2, 0]),
            Err(LedgerLayoutError::Sort)
        );

        let unknown = [contract(0, 0, 7, 0), contract(0, 3, 7, 0)];
        assert_eq!(
            validate_contract_member_set(&unknown, 0, &[0, 2]),
            Err(LedgerLayoutError::Sort)
        );

        let duplicate = [contract(0, 0, 7, 0), contract(0, 0, 7, 0)];
        assert_eq!(
            validate_contract_member_set(&duplicate, 0, &[0, 1]),
            Err(LedgerLayoutError::Sort)
        );
    }

    #[test]
    fn v4_member_set_check_allows_global_contract_order_interleaving() {
        // ContractImports are globally canonical-ordered, independently of
        // each domain's frozen MemberIndex.  Domain 0 may therefore reappear
        // after the first row of domain 1, as long as its local set is {0,1}.
        let contracts = [
            contract(0, 0, 7, 0),
            contract(1, 0, 8, 0),
            contract(0, 1, 7, 0),
        ];
        assert_eq!(validate_contracts_and_bindings(&contracts, &[], 0), Ok(()));
    }

    #[test]
    fn v4_encodes_and_decodes_call_binding_slices() {
        let metadata = root_metadata();
        let contracts = [contract(0, 0, 7, 0), contract(1, 0, 8, 1)];
        let bindings = [CallBindingImportV1 {
            target_contract_handle: 1,
            entry_id: 9,
        }];
        let parts = TxExecutionInputPartsV1 {
            event_declarations: &[],
            root_contract_handle: 0,
            entry_id: 0,
            contract_imports: &contracts,
            call_bindings: &bindings,
            object_imports: &[],
            bound_state_access: &[],
            root_argument_access: &[],
            block_height: 1,
            epoch: 2,
            timestamp: 3,
            entry_metadata: &metadata,
            root_arguments: &[],
            sender: &[],
            tx_identity: &[],
        };
        let len = tx_execution_input_encoded_len(&parts).unwrap();
        let mut bytes = vec![0xa5; len as usize];
        encode_tx_execution_input_into(&mut bytes, &parts).unwrap();
        let view = validate_tx_execution_input(&bytes[..len as usize]).unwrap();
        assert_eq!(view.header().call_binding_count, 1);
        assert_eq!(view.call_binding(0), Some(bindings[0]));
        assert_eq!(view.contract_import(0), Some(contracts[0]));
    }

    #[test]
    fn v4_encoder_does_not_modify_short_output() {
        let metadata = root_metadata();
        let contracts = [contract(0, 0, 7, 0)];
        let parts = TxExecutionInputPartsV1 {
            event_declarations: &[],
            root_contract_handle: 0,
            entry_id: 0,
            contract_imports: &contracts,
            call_bindings: &[],
            object_imports: &[],
            bound_state_access: &[],
            root_argument_access: &[],
            block_height: 0,
            epoch: 0,
            timestamp: 0,
            entry_metadata: &metadata,
            root_arguments: &[],
            sender: &[],
            tx_identity: &[],
        };
        let mut output = [0xa5; 8];
        assert_eq!(
            encode_tx_execution_input_into(&mut output, &parts),
            Err(LedgerLayoutError::Range)
        );
        assert_eq!(output, [0xa5; 8]);
    }

    #[test]
    fn observe_requires_sorted_candidates_and_reports_bitmap_length() {
        let regs = EffectObserveRegsV1 {
            object_ids_ptr: 0x1000,
            object_count: 3,
            dirty_bits_ptr: 0x2000,
            dirty_bits_capacity: 1,
        };
        assert_eq!(validate_effect_observe_request(regs, &[2, 7, 9], 20), Ok(1));
        assert_eq!(
            validate_effect_observe_request(regs, &[2, 2, 9], 20),
            Err(EffectObserveValidationError::Ordering)
        );
    }

    #[test]
    fn zero_candidate_observe_uses_zero_registers() {
        let regs = EffectObserveRegsV1::default();
        assert_eq!(validate_effect_observe_request(regs, &[], 20), Ok(0));
    }

    #[test]
    fn suite4_root_envelope_uses_the_member_region_and_260_byte_limit() {
        let metadata = root_metadata();
        let contracts = [contract(0, 0, 7, 0)];
        let parts = TxExecutionInputPartsV1 {
            event_declarations: &[],
            root_contract_handle: 0,
            entry_id: 3,
            contract_imports: &contracts,
            call_bindings: &[],
            object_imports: &[],
            bound_state_access: &[],
            root_argument_access: &[],
            block_height: 0,
            epoch: 0,
            timestamp: 0,
            entry_metadata: &metadata,
            root_arguments: &[0; 256],
            sender: &[],
            tx_identity: &[],
        };
        let len = tx_execution_input_encoded_len(&parts).unwrap();
        let mut bytes = [0u8; TX_EXECUTION_INPUT_CAPACITY as usize];
        encode_tx_execution_input_into(&mut bytes, &parts).unwrap();
        let input = validate_tx_execution_input(&bytes[..len as usize]).unwrap();
        let plan = plan_root_enter(&input).unwrap();
        let regs = root_envelope_regs_at_region(0x10_000, &plan).unwrap();
        assert_eq!(regs.ptr, 0x10_000);
        assert_eq!(regs.len, 260);
        assert_eq!(regs.member_index, 0);
        assert_eq!(regs.entry_id, 3);
        assert!(root_envelope_regs_at_region(0x10_004, &plan).is_none());
    }

    #[test]
    fn suite4_root_envelope_rejects_packet_overflow_and_region_overrun() {
        let metadata = root_metadata();
        let contracts = [contract(0, 0, 7, 0)];
        let parts = TxExecutionInputPartsV1 {
            event_declarations: &[],
            root_contract_handle: 0,
            entry_id: 0,
            contract_imports: &contracts,
            call_bindings: &[],
            object_imports: &[],
            bound_state_access: &[],
            root_argument_access: &[],
            block_height: 0,
            epoch: 0,
            timestamp: 0,
            entry_metadata: &metadata,
            root_arguments: &[0; 16385],
            sender: &[],
            tx_identity: &[],
        };
        let len = tx_execution_input_encoded_len(&parts).unwrap();
        let mut bytes = [0u8; TX_EXECUTION_INPUT_CAPACITY as usize];
        encode_tx_execution_input_into(&mut bytes, &parts).unwrap();
        let input = validate_tx_execution_input(&bytes[..len as usize]).unwrap();
        assert_eq!(plan_root_enter(&input), Err(LedgerLayoutError::Range));

        let short_plan_parts = TxExecutionInputPartsV1 {
            event_declarations: &[],
            root_arguments: &[0; 4],
            ..parts
        };
        let short_len = tx_execution_input_encoded_len(&short_plan_parts).unwrap();
        encode_tx_execution_input_into(&mut bytes, &short_plan_parts).unwrap();
        let short_input = validate_tx_execution_input(&bytes[..short_len as usize]).unwrap();
        let plan = plan_root_enter(&short_input).unwrap();
        assert!(root_envelope_regs_at_region(u32::MAX - 15, &plan).is_none());
    }
}

pub const MAX_IMPORTED_OBJECTS: usize =
    super::super::resource_budget::DISTINCT_OBJECTS_PER_TX as usize;
pub const DIRTY_SET_AUTHORITY_SNAPSHOT_CAPACITY: usize =
    crate::configuration::WRITE_EPOCHS as usize;
// Version 3 belongs to the historical G5/80 layout; expanded snapshots use 4.
pub const DIRTY_SET_AUTHORITY_SNAPSHOT_VERSION: u32 = 5;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirtySetAuthoritySnapshotV5 {
    pub magic: u32,
    pub version: u32,
    pub record_count: u32,
    pub byte_len: u32,
    pub records: [DirtySetAuthorityRecordV1; DIRTY_SET_AUTHORITY_SNAPSHOT_CAPACITY],
}

impl DirtySetAuthoritySnapshotV5 {
    pub const BYTE_LEN: usize = 16 + 16 * DIRTY_SET_AUTHORITY_SNAPSHOT_CAPACITY;
    pub const fn encoded_len(count: u32) -> Option<u32> {
        if count > DIRTY_SET_AUTHORITY_SNAPSHOT_CAPACITY as u32 {
            return None;
        }
        Some(16 + count * 16)
    }
    pub fn header_count(bytes: &[u8]) -> Option<u32> {
        let word = |i: usize| {
            Some(u32::from_le_bytes(
                bytes.get(i * 4..i * 4 + 4)?.try_into().ok()?,
            ))
        };
        let count = word(2)?;
        (word(0)? == DIRTY_SET_AUTHORITY_SNAPSHOT_MAGIC
            && word(1)? == DIRTY_SET_AUTHORITY_SNAPSHOT_VERSION
            && word(3)? == Self::encoded_len(count)?)
        .then_some(count)
    }
    pub const fn empty() -> Self {
        Self {
            magic: DIRTY_SET_AUTHORITY_SNAPSHOT_MAGIC,
            version: DIRTY_SET_AUTHORITY_SNAPSHOT_VERSION,
            record_count: 0,
            byte_len: 16,
            records: [DirtySetAuthorityRecordV1 {
                dirty_set_handle: 0,
                object_id: 0,
                grant_id: 0,
                source_frame_id: 0,
            }; DIRTY_SET_AUTHORITY_SNAPSHOT_CAPACITY],
        }
    }
    pub const fn metadata_page_address() -> u32 {
        crate::protocol::stable_v1::records::layout::gate::KERNEL_METADATA_PAGE_VA
            + DIRTY_SET_AUTHORITY_SNAPSHOT_PAGE_OFFSET
    }
    pub const fn control_page_address() -> u32 {
        Self::metadata_page_address()
    }
    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0; Self::BYTE_LEN];
        for (i, word) in [
            self.magic,
            self.version,
            self.record_count,
            Self::encoded_len(self.record_count).expect("bounded dirty snapshot"),
        ]
        .into_iter()
        .enumerate()
        {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        for (i, row) in self.records[..self.record_count as usize]
            .iter()
            .enumerate()
        {
            for (j, word) in [
                row.dirty_set_handle,
                row.object_id,
                row.grant_id,
                row.source_frame_id,
            ]
            .into_iter()
            .enumerate()
            {
                let at = 16 + i * 16 + j * 4;
                out[at..at + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        out
    }
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 16 {
            return None;
        }
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let mut value = Self::empty();
        value.magic = word(0);
        value.version = word(4);
        value.record_count = word(8);
        value.byte_len = word(12);
        if value.magic != DIRTY_SET_AUTHORITY_SNAPSHOT_MAGIC
            || value.version != DIRTY_SET_AUTHORITY_SNAPSHOT_VERSION
            || value.byte_len != Self::encoded_len(value.record_count)?
            || value.record_count as usize > DIRTY_SET_AUTHORITY_SNAPSHOT_CAPACITY
        {
            return None;
        }
        if bytes.len() != value.byte_len as usize {
            return None;
        }
        for (i, row) in value.records[..value.record_count as usize]
            .iter_mut()
            .enumerate()
        {
            let at = 16 + i * 16;
            *row = DirtySetAuthorityRecordV1 {
                dirty_set_handle: word(at),
                object_id: word(at + 4),
                grant_id: word(at + 8),
                source_frame_id: word(at + 12),
            };
        }
        for i in 0..value.record_count as usize {
            let handle = value.records[i].dirty_set_handle;
            if handle == 0
                || value.records[..i]
                    .iter()
                    .any(|row| row.dirty_set_handle == handle)
            {
                return None;
            }
        }
        Some(value)
    }
}

const _: () = assert!(
    core::mem::size_of::<DirtySetAuthoritySnapshotV5>() == DirtySetAuthoritySnapshotV5::BYTE_LEN
);
const _: () = assert!(
    DIRTY_SET_AUTHORITY_SNAPSHOT_PAGE_OFFSET as usize + DirtySetAuthoritySnapshotV5::BYTE_LEN
        <= crate::protocol::stable_v1::records::layout::gate::KERNEL_METADATA_PAGE_SIZE as usize
);
const _: () = assert!(
    GRANT_AUTHORITY_SNAPSHOT_PAGE_OFFSET as usize + GrantAuthoritySnapshotV4::BYTE_LEN
        <= DIRTY_SET_AUTHORITY_SNAPSHOT_PAGE_OFFSET as usize
);

#[cfg(test)]
mod authority_tests {
    use super::*;
    #[test]
    fn authority_v3_has_distinct_version_and_canonical_little_endian_layout() {
        use core::mem::{offset_of, size_of};
        assert_eq!(size_of::<DirtySetAuthoritySnapshotV5>(), 4112);
        assert_eq!(offset_of!(DirtySetAuthoritySnapshotV5, records), 16);
        assert_eq!(offset_of!(DirtySetAuthoritySnapshotV5, record_count), 8);
        let mut value = DirtySetAuthoritySnapshotV5::empty();
        value.record_count = 20;
        value.byte_len = 336;
        for i in 0..20 {
            value.records[i] = DirtySetAuthorityRecordV1 {
                dirty_set_handle: i as u32 + 1,
                object_id: i as u32,
                grant_id: 0x12345678,
                source_frame_id: 1,
            };
        }
        let bytes = value.to_le_bytes();
        assert_eq!(&bytes[4..12], &[5, 0, 0, 0, 20, 0, 0, 0]);
        assert_eq!(&bytes[24..28], &[0x78, 0x56, 0x34, 0x12]);
        assert_eq!(
            DirtySetAuthoritySnapshotV5::from_le_bytes(&bytes[..336]),
            Some(value)
        );
        for (at, byte) in [(4, 2), (8, 33), (12, 1)] {
            let mut bad = bytes;
            bad[at] = byte;
            assert!(DirtySetAuthoritySnapshotV5::from_le_bytes(&bad[..336]).is_none());
        }
        assert!(DirtySetAuthoritySnapshotV5::from_le_bytes(&bytes[..272]).is_none());
        assert!(DirtySetAuthoritySnapshotV5::from_le_bytes(&bytes).is_none()); // trailing capacity
        let mut duplicate = value;
        duplicate.records[1].dirty_set_handle = duplicate.records[0].dirty_set_handle;
        assert!(
            DirtySetAuthoritySnapshotV5::from_le_bytes(&duplicate.to_le_bytes()[..336]).is_none()
        );
        let mut zero = value;
        zero.records[0].dirty_set_handle = 0;
        assert!(DirtySetAuthoritySnapshotV5::from_le_bytes(&zero.to_le_bytes()[..336]).is_none());
    }
}
