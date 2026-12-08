//! Stable V1 entry-metadata facade.
//!
//! Every public wire record comes directly from the shared Hook V4 family.
//! This module retains only a borrowed Kernel-side view used while importing a
//! validated transaction input.

use crate::selected_suite::entry_abi::{
    EntryAbiAccessPlanV1, EntryAbiRecordV1, EntryMetadataAbiError, validate_entry_metadata_bundle_v2,
};
pub use crate::selected_suite::hook::*;

pub const ENTRY_METADATA_BUNDLE_HEADER_V1_SIZE: usize = EntryMetadataBundleHeaderV1::BYTE_LEN;
pub const ENTRY_METADATA_RECORD_V1_SIZE: usize = EntryMetadataRecordV1::BYTE_LEN;
pub const ENTRY_SECURITY_BINDING_IMPORT_V1_SIZE: usize = EntrySecurityBindingImportV1::BYTE_LEN;
pub const SECURITY_HOOK_INPUT_HEADER_V1_SIZE: usize = SecurityHookInputHeaderV1::BYTE_LEN;
pub const SECURITY_HOOK_OUTPUT_V1_SIZE: usize = SecurityHookOutputV1::BYTE_LEN;
pub const CALL_ENTER_PAYLOAD_V1_SIZE: usize = CallEnterPayloadV1::BYTE_LEN;
pub const CALL_ANCESTOR_VIEW_V1_SIZE: usize = CallAncestorViewV1::BYTE_LEN;
pub const PROPOSED_GRANT_VIEW_V1_SIZE: usize = ProposedGrantViewV1::BYTE_LEN;
pub const KCALL_REQUEST_PAYLOAD_V1_SIZE: usize = KCallRequestPayloadV1::BYTE_LEN;
pub const TX_EFFECT_CHECK_PAYLOAD_V1_SIZE: usize = TxEffectCheckPayloadV1::BYTE_LEN;
pub const FRAME_HISTORY_VIEW_V1_SIZE: usize = FrameHistoryViewV1::BYTE_LEN;
pub const GRANT_HISTORY_VIEW_V1_SIZE: usize = GrantHistoryViewV1::BYTE_LEN;
pub const ENTRY_SECURITY_HOOK_MASK: u32 = ENTRY_SECURITY_HOOK_MASK_V1;
pub const CONTRACT_HANDLE_INVALID: u32 = crate::selected_suite::contract_table::CONTRACT_HANDLE_INVALID;

/// Kernel construction check layered on the shared Stable V1 Hook validator.
#[inline]
pub fn security_hook_input_is_well_formed(header: SecurityHookInputHeaderV1) -> bool {
    validate_security_hook_input(header).is_ok()
}

#[inline]
pub const fn proposed_grant_is_well_formed(grant: ProposedGrantViewV1) -> bool {
    use crate::gate::{
        ledger::GRANT_ID_NONE,
        ledger_runtime::{
            GRANT_PARENT_CONSUME, GRANT_PARENT_KEEP, GRANT_PARENT_NONE, GRANT_PARENT_SUSPEND, GRANT_SUBJECT_DOMAIN,
            GRANT_SUBJECT_FRAME, POLICY_ID_NONE,
        },
    };

    if !proposed_grant_source_is_valid(grant.source_kind)
        || grant.effective_grant_id == GRANT_ID_NONE
        || grant.rights == 0
        || !crate::gate::ledger::grant_rights_ok(grant.rights)
        || !matches!(grant.receiver_scope, GRANT_SUBJECT_FRAME | GRANT_SUBJECT_DOMAIN)
    {
        return false;
    }
    match grant.source_kind {
        PROPOSED_GRANT_ROOT_ARGUMENT => {
            grant.parent_grant_id == GRANT_ID_NONE
                && grant.parent_action == GRANT_PARENT_NONE
                && grant.policy_id == POLICY_ID_NONE
        }
        PROPOSED_GRANT_DOMAIN_BOUND => {
            grant.parent_grant_id == GRANT_ID_NONE
                && grant.receiver_scope == GRANT_SUBJECT_DOMAIN
                && grant.parent_action == GRANT_PARENT_NONE
                && grant.policy_id == POLICY_ID_NONE
        }
        PROPOSED_GRANT_DERIVED => {
            grant.parent_grant_id != GRANT_ID_NONE
                && grant.policy_id != POLICY_ID_NONE
                && matches!(
                    grant.parent_action,
                    GRANT_PARENT_KEEP | GRANT_PARENT_SUSPEND | GRANT_PARENT_CONSUME
                )
        }
        _ => false,
    }
}

#[inline]
pub const fn grant_history_is_well_formed(grant: GrantHistoryViewV1) -> bool {
    use crate::gate::{
        ledger::GRANT_ID_NONE,
        ledger_runtime::{
            GRANT_PARENT_CONSUME, GRANT_PARENT_KEEP, GRANT_PARENT_NONE, GRANT_PARENT_SUSPEND, GRANT_SUBJECT_DOMAIN,
            GRANT_SUBJECT_FRAME,
        },
    };

    let action_ok = matches!(
        grant.parent_action,
        GRANT_PARENT_NONE | GRANT_PARENT_KEEP | GRANT_PARENT_SUSPEND | GRANT_PARENT_CONSUME
    );
    matches!(grant.subject_kind, GRANT_SUBJECT_FRAME | GRANT_SUBJECT_DOMAIN)
        && grant.rights != 0
        && crate::gate::ledger::grant_rights_ok(grant.rights)
        && action_ok
        && ((grant.parent_grant_id == GRANT_ID_NONE) == (grant.parent_action == GRANT_PARENT_NONE))
}

#[inline]
pub fn call_enter_projection_ranges_well_formed(payload: CallEnterPayloadV1, total_length: u32) -> bool {
    let fixed_end = (SecurityHookInputHeaderV1::BYTE_LEN + CallEnterPayloadV1::BYTE_LEN) as u32;
    range_pair_ok(
        payload.argument_offset,
        payload.argument_length,
        1,
        fixed_end,
        total_length,
    ) && range_pair_ok(
        payload.ancestors_offset,
        payload.ancestor_count,
        CallAncestorViewV1::BYTE_LEN as u32,
        fixed_end,
        total_length,
    ) && range_pair_ok(
        payload.proposed_grants_offset,
        payload.proposed_grant_count,
        ProposedGrantViewV1::BYTE_LEN as u32,
        fixed_end,
        total_length,
    )
}

/// Logical V3 envelope end, excluding alignment padding in private scratch.
/// The shared decoder still rejects overlap, bad offsets and trailing bytes.
pub fn typed_call_enter_projection_len(payload: CallEnterPayloadV2) -> Option<u32> {
    let mut cursor = (SecurityHookInputHeaderV1::BYTE_LEN + CallEnterPayloadV2::BYTE_LEN) as u32;
    for (offset, count, stride) in [
        (payload.call.argument_offset, payload.call.argument_length, 1),
        (
            payload.call.ancestors_offset,
            payload.call.ancestor_count,
            CallAncestorViewV1::BYTE_LEN as u32,
        ),
        (
            payload.call.proposed_grants_offset,
            payload.call.proposed_grant_count,
            ProposedGrantViewV2::BYTE_LEN as u32,
        ),
    ] {
        if count == 0 {
            if offset != 0 {
                return None;
            }
            continue;
        }
        if offset & 3 != 0 || offset < cursor {
            return None;
        }
        cursor = offset.checked_add(count.checked_mul(stride)?)?;
    }
    Some(cursor)
}

#[inline]
pub const fn kcall_request_metadata_ref_is_well_formed(payload: KCallRequestPayloadV1) -> bool {
    payload.kcall_abi_ref != 0 && payload.kcall_abi_ref & 3 == 0 && payload.kcall_abi_length != 0
}

#[inline]
pub fn kcall_request_projection_ranges_well_formed(payload: KCallRequestPayloadV1, total_length: u32) -> bool {
    let fixed_end = (SecurityHookInputHeaderV1::BYTE_LEN + KCallRequestPayloadV1::BYTE_LEN) as u32;
    range_pair_ok(payload.input_offset, payload.input_length, 1, fixed_end, total_length)
        && range_pair_ok(
            payload.candidate_offset,
            payload.candidate_length,
            1,
            fixed_end,
            total_length,
        )
}

#[inline]
pub fn effect_check_projection_ranges_well_formed(payload: TxEffectCheckPayloadV1, total_length: u32) -> bool {
    let fixed_end = (SecurityHookInputHeaderV1::BYTE_LEN + TxEffectCheckPayloadV1::BYTE_LEN) as u32;
    payload.flags == 0
        && payload.reserved == 0
        && payload.effect_material_length != 0
        && payload.frame_history_count != 0
        && range_pair_ok(
            payload.effect_material_offset,
            payload.effect_material_length,
            1,
            fixed_end,
            total_length,
        )
        && range_pair_ok(
            payload.frame_history_offset,
            payload.frame_history_count,
            FrameHistoryViewV1::BYTE_LEN as u32,
            fixed_end,
            total_length,
        )
        && range_pair_ok(
            payload.grant_history_offset,
            payload.grant_history_count,
            GrantHistoryViewV1::BYTE_LEN as u32,
            fixed_end,
            total_length,
        )
}

fn range_pair_ok(offset: u32, count_or_length: u32, stride: u32, fixed_end: u32, total_length: u32) -> bool {
    if count_or_length == 0 {
        return offset == 0;
    }
    if offset < fixed_end || offset & 3 != 0 {
        return false;
    }
    count_or_length
        .checked_mul(stride)
        .and_then(|bytes| offset.checked_add(bytes))
        .is_some_and(|end| end <= total_length)
}

/// Validated read-only view of one shared Stable V1 metadata bundle.
#[derive(Clone, Copy, Debug)]
pub struct EntryMetadataBundleV1<'a> {
    bytes: &'a [u8],
    header: EntryMetadataBundleHeaderV1,
}

/// One decoded directory row tied to the read-only bundle that supplied it.
///
/// The private fields prevent pairing a caller-provided record or offset with
/// another bundle. This is a local decoding view, not new admission evidence:
/// ABI and access-plan payloads retain their normal bounded decoders.
#[derive(Debug)]
pub struct EntryMetadataEntryViewV1<'a> {
    bytes: &'a [u8],
    record: EntryMetadataRecordV1,
}

impl<'a> EntryMetadataEntryViewV1<'a> {
    pub fn abi_wire(&self) -> Option<crate::entry_abi::EntryAbiWireView<'a>> {
        let start = self.record.entry_abi_offset as usize;
        crate::entry_abi::EntryAbiWireView::from_validated(
            self.bytes
                .get(start..start.checked_add(self.record.entry_abi_length as usize)?)?,
        )
    }

    #[inline]
    pub const fn record(&self) -> &EntryMetadataRecordV1 {
        &self.record
    }

    #[inline]
    pub fn abi(&self) -> Option<EntryAbiRecordV1> {
        decode_at(
            self.bytes,
            self.record.entry_abi_offset,
            self.record.entry_abi_length as usize,
            EntryAbiRecordV1::from_le_bytes,
        )
    }

    /// Read only the identity used by directory-membership checks. Require the
    /// complete directory-declared ABI extent before decoding its first two words.
    /// This is not standalone ABI admission: the bundle validator and importer
    /// retain full ABI/plan checks, and callers retain contextual owner, entry,
    /// and binding association checks.
    #[inline]
    pub fn abi_identity(&self) -> Option<(u32, u32)> {
        let start = self.record.entry_abi_offset as usize;
        let bytes = self
            .bytes
            .get(start..start.checked_add(self.record.entry_abi_length as usize)?)?;
        let bytes = bytes.get(..8)?;
        Some((
            u32::from_le_bytes(bytes[..4].try_into().ok()?),
            u32::from_le_bytes(bytes[4..8].try_into().ok()?),
        ))
    }

    #[inline]
    pub fn access_plan(&self) -> Option<EntryAbiAccessPlanV1> {
        decode_at(
            self.bytes,
            self.record.access_plan_offset,
            self.record.access_plan_length as usize,
            EntryAbiAccessPlanV1::from_le_bytes,
        )
    }
}

impl<'a> EntryMetadataBundleV1<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, EntryMetadataAbiError> {
        let header = validate_entry_metadata_bundle_v2(bytes)?;
        Ok(Self { bytes, header })
    }

    /// Reuse the metadata validation performed when the transaction input was
    /// admitted. `TxExecutionInputV1` has private fields and can only be obtained
    /// through its full validator, including validation of this exact bundle.
    /// The shared borrow keeps the checked bytes unchanged for this view's life.
    /// Raw bytes must still enter through `parse`; contextual Kernel bindings
    /// and permissions are checked separately by the importer.
    pub fn from_tx_input(input: crate::wire::ledger::TxExecutionInputV1<'a>) -> Result<Self, EntryMetadataAbiError> {
        let bytes = input.entry_metadata();
        let header = bytes
            .get(..EntryMetadataBundleHeaderV1::BYTE_LEN)
            .and_then(EntryMetadataBundleHeaderV1::from_le_bytes)
            .ok_or(EntryMetadataAbiError::Layout)?;
        Ok(Self { bytes, header })
    }

    #[inline]
    pub const fn header(self) -> EntryMetadataBundleHeaderV1 {
        self.header
    }

    pub fn entry_record(self, index: u32) -> Option<EntryMetadataRecordV1> {
        decode_record(
            self.bytes,
            self.header.entry_records_offset,
            index,
            EntryMetadataRecordV1::BYTE_LEN,
            EntryMetadataRecordV1::from_le_bytes,
        )
    }

    /// Decode the directory row once for consumers that also need its ABI or
    /// access plan. The view cannot outlive this exact immutable bundle input.
    #[inline]
    pub fn entry_view(self, index: u32) -> Option<EntryMetadataEntryViewV1<'a>> {
        if index >= self.header.entry_record_count {
            return None;
        }
        Some(EntryMetadataEntryViewV1 {
            bytes: self.bytes,
            record: self.entry_record(index)?,
        })
    }

    pub fn entry_abi(self, index: u32) -> Option<EntryAbiRecordV1> {
        let record = self.entry_record(index)?;
        decode_at(
            self.bytes,
            record.entry_abi_offset,
            record.entry_abi_length as usize,
            EntryAbiRecordV1::from_le_bytes,
        )
    }

    pub fn entry_access_plan(self, index: u32) -> Option<EntryAbiAccessPlanV1> {
        let record = self.entry_record(index)?;
        decode_at(
            self.bytes,
            record.access_plan_offset,
            record.access_plan_length as usize,
            EntryAbiAccessPlanV1::from_le_bytes,
        )
    }

    pub fn binding(self, index: u32) -> Option<EntrySecurityBindingImportV1> {
        decode_record(
            self.bytes,
            self.header.bindings_offset,
            index,
            EntrySecurityBindingImportV1::BYTE_LEN,
            EntrySecurityBindingImportV1::from_le_bytes,
        )
    }

    pub fn binding_config(self, index: u32) -> Option<&'a [u8]> {
        let binding = self.binding(index)?;
        self.config(binding.config_offset, binding.config_length)
    }

    pub fn policy_config(self, entry_index: u32, slot_index: u32) -> Option<&'a [u8]> {
        let reference = self
            .entry_view(entry_index)?
            .abi_wire()?
            .policy_config(slot_index as usize)?;
        self.config(reference.config_offset, reference.config_length)
    }

    pub fn caller_handle(self, index: u32) -> Option<u32> {
        let offset = self.header.caller_handles_offset.checked_add(index.checked_mul(4)?)? as usize;
        Some(u32::from_le_bytes(
            self.bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
        ))
    }

    fn config(self, offset: u32, length: u32) -> Option<&'a [u8]> {
        if length == 0 {
            return (offset == 0).then_some(&self.bytes[0..0]);
        }
        let start = offset as usize;
        self.bytes.get(start..start.checked_add(length as usize)?)
    }
}

fn decode_record<T>(bytes: &[u8], base: u32, index: u32, byte_len: usize, decode: fn(&[u8]) -> Option<T>) -> Option<T> {
    let offset = base.checked_add(index.checked_mul(byte_len as u32)?)?;
    decode_at(bytes, offset, byte_len, decode)
}

fn decode_at<T>(bytes: &[u8], offset: u32, byte_len: usize, decode: fn(&[u8]) -> Option<T>) -> Option<T> {
    let start = offset as usize;
    decode(bytes.get(start..start.checked_add(byte_len)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_identity_projection_retains_full_abi_bounds_and_little_endian_words() {
        let abi = EntryAbiRecordV1::demo_u32_in_u32_out(0x1234_abcd, 0x8070_6050);
        let mut bytes = [0u8; 8 + EntryAbiRecordV1::BYTE_LEN as usize];
        bytes[8..].copy_from_slice(&abi.to_le_bytes());
        // Private construction is only for decoder boundary tests: public
        // callers obtain views exclusively from validated bundle instances.
        for length in [0, 8, 12, 16, bytes.len() - 1, bytes.len()] {
            let entry = EntryMetadataEntryViewV1 {
                bytes: &bytes[..length],
                record: EntryMetadataRecordV1 {
                    entry_abi_offset: 8,
                    entry_abi_length: EntryAbiRecordV1::BYTE_LEN,
                    ..EntryMetadataRecordV1::default()
                },
            };
            assert_eq!(
                entry.abi_identity(),
                entry.abi().map(|full| (full.contract_handle, full.entry_id))
            );
            assert_eq!(
                entry.abi_identity(),
                (length == bytes.len()).then_some((abi.contract_handle, abi.entry_id))
            );
        }
        for offset in [u32::MAX - 3, u32::MAX] {
            let entry = EntryMetadataEntryViewV1 {
                bytes: &bytes,
                record: EntryMetadataRecordV1 {
                    entry_abi_offset: offset,
                    entry_abi_length: EntryAbiRecordV1::BYTE_LEN,
                    ..EntryMetadataRecordV1::default()
                },
            };
            assert_eq!(entry.abi_identity(), None);
            assert_eq!(entry.abi(), None);
        }
        for declared_length in [0, 4, 7] {
            let entry = EntryMetadataEntryViewV1 {
                bytes: &bytes,
                record: EntryMetadataRecordV1 {
                    entry_abi_offset: 8,
                    entry_abi_length: declared_length,
                    ..EntryMetadataRecordV1::default()
                },
            };
            assert_eq!(entry.abi_identity(), None);
            assert_eq!(entry.abi(), None);
        }
    }
}
