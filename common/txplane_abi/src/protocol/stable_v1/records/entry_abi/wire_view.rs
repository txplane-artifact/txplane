//! Borrowed canonical wire validation with bounded stack storage.

use super::*;
use gkostd::bytes::{BorrowedPrefix, is_zero as zero};

#[derive(Clone, Copy, Debug)]
pub struct EntryAbiWireView<'a> {
    pub dynamic_kind: u32,
    bytes: &'a [u8],
    compact: bool,
    pub contract_handle: u32,
    pub entry_id: u32,
    pub param_type_count: u32,
    pub return_type_count: u32,
    pub param_exact_len: u32,
    pub param_max_len: u32,
    pub return_exact_len: u32,
    pub return_min_len: u32,
    pub param_rule_count: u32,
    pub return_rule_count: u32,
    pub object_slot_count: u32,
}

fn word(bytes: &[u8], index: usize) -> u32 {
    u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap())
}
const TYPES: usize = ENTRY_ABI_MAX_TYPES;
const SLOTS: usize = ENTRY_ABI_MAX_OBJECT_SLOTS;
const BINDINGS: usize = 4 + 2 * TYPES;

impl<'a> EntryAbiWireView<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        Self::read(bytes, true)
    }
    /// Decode a record whose canonical padding was already admitted by the
    /// bundle validator. This is a decoding view, not standalone admission.
    pub fn from_validated(bytes: &'a [u8]) -> Option<Self> {
        Self::read(bytes, false)
    }
    fn read(bytes: &'a [u8], check_padding: bool) -> Option<Self> {
        bytes.get(..16)?;
        let compact = word(bytes, 2) == ENTRY_ABI_COMPACT_TAG;
        let (pn, rn, declared_objects, bytes) = if compact {
            bytes.get(..COMPACT_ABI_HEADER_BYTES)?;
            let pn = word(bytes, 3) as usize;
            let rn = word(bytes, 4) as usize;
            let objects = word(bytes, 5) as usize;
            if pn > TYPES
                || rn > TYPES
                || objects > SLOTS
                || bytes.len() != COMPACT_ABI_HEADER_BYTES + (pn + rn) * 4 + objects * 24
            {
                return None;
            }
            (pn, rn, objects, bytes)
        } else {
            (
                word(bytes, 2) as usize,
                word(bytes, 3) as usize,
                0,
                bytes.get(..EntryAbiRecordV1::BYTE_LEN as usize)?,
            )
        };
        if pn > TYPES || rn > TYPES {
            return None;
        }
        if check_padding
            && !compact
            && (!zero(&bytes[(4 + pn) * 4..(4 + TYPES) * 4])
                || !zero(&bytes[(4 + TYPES + rn) * 4..BINDINGS * 4]))
        {
            return None;
        }
        let mut view = Self {
            dynamic_kind: 0,
            bytes,
            compact,
            contract_handle: word(bytes, 0),
            entry_id: word(bytes, 1),
            param_type_count: pn as u32,
            return_type_count: rn as u32,
            param_exact_len: 0,
            param_max_len: 0,
            return_exact_len: 0,
            return_min_len: 0,
            param_rule_count: 0,
            return_rule_count: 0,
            object_slot_count: declared_objects as u32,
        };
        let chain = pn == 1 && view.type_at(OBJECT_DIR_INPUT, 0) == ABI_TY_U32_CHAIN;
        let mut lengths = [0u32; 2];
        let mut tails = [0u32; 2];
        let mut rules = [0u32; 2];
        let mut dynamic = [false; 2];
        let mut count = 0usize;
        for (direction, n) in [pn, rn].into_iter().enumerate() {
            let mut objects = 0;
            for i in 0..n {
                let ty = view.type_at(
                    if direction == 0 {
                        OBJECT_DIR_INPUT
                    } else {
                        OBJECT_DIR_RETURN
                    },
                    i,
                );
                if direction == 0 && chain {
                    continue;
                }
                let size = if let Some((min, _)) = dynamic_ordinary_size(ty) {
                    if direction != 0 || i + 1 != n || dynamic[0] {
                        return None;
                    }
                    min
                } else {
                    EntryAbiRecordV1::type_size(ty)?
                };
                let aligned = value_layout::align_value(lengths[direction])?;
                if aligned != lengths[direction] {
                    rules[direction] += 1;
                }
                lengths[direction] = aligned;
                if type_kind(ty) == ABI_TY_BYTES {
                    rules[direction] += 1;
                    dynamic[direction] = true;
                    tails[direction] = tails[direction].checked_add(type_parameter(ty))?;
                }
                if ty == ABI_TY_OBJECT {
                    objects += 1;
                    if objects > ENTRY_ABI_MAX_OBJECTS_PER_DIRECTION {
                        return None;
                    }
                    if compact && count >= declared_objects {
                        return None;
                    }
                    let pid = view.binding_word(count, 0);
                    let source = view.binding_word(count, 1);
                    let key = view.binding_word(count, 2);
                    let offset = view.binding_word(count, 4);
                    let length = view.binding_word(count, 5);
                    match source {
                        OBJECT_SOURCE_SENDER_PROVIDED => {
                            if !is_layout_object_policy(pid)
                                || (offset == 0) != (length == 0)
                                || offset & 3 != 0
                            {
                                return None;
                            }
                        }
                        OBJECT_SOURCE_DOMAIN_BOUND => {
                            if direction != 0
                                || key == 0
                                || pid != OBJECT_POLICY_NONE
                                || offset != 0
                                || length != 0
                            {
                                return None;
                            }
                        }
                        _ => return None,
                    }
                    if direction == 1 && key != 0 {
                        return None;
                    }
                    count += 1;
                }
                lengths[direction] = lengths[direction].checked_add(size)?;
            }
        }
        if lengths[0] > MAX_CALL_DATA_BYTES || lengths[1] > MAX_RETURN_BYTES {
            return None;
        }
        if compact && count != declared_objects {
            return None;
        }
        if check_padding && !compact {
            for array in 0..4 {
                if !zero(
                    &bytes[(BINDINGS + array * SLOTS + count) * 4
                        ..(BINDINGS + (array + 1) * SLOTS) * 4],
                ) {
                    return None;
                }
            }
            if !zero(&bytes[(BINDINGS + 4 * SLOTS + 2 * count) * 4..]) {
                return None;
            }
        }
        view.param_exact_len = lengths[0];
        view.param_max_len = if chain {
            H1_HANDLE_CHAIN_MAX_BYTES
        } else if dynamic[0] {
            lengths[0].checked_add(tails[0])?.min(MAX_CALL_DATA_BYTES)
        } else {
            0
        };
        view.return_min_len = lengths[1];
        view.return_exact_len = lengths[1].checked_add(tails[1])?.min(MAX_RETURN_BYTES);
        view.param_rule_count = rules[0];
        view.return_rule_count = rules[1];
        if pn > 0 {
            let tag = view.type_at(OBJECT_DIR_INPUT, pn - 1);
            if let Some((min, max)) = dynamic_ordinary_size(tag) {
                view.dynamic_kind = ordinary_dynamic_kind(tag);
                view.param_max_len = lengths[0].checked_sub(min)?.checked_add(max)?;
                if view.param_max_len > MAX_CALL_DATA_BYTES {
                    return None;
                }
            }
        }
        view.object_slot_count = count as u32;
        Some(view)
    }
    pub fn is_compact(&self) -> bool {
        self.compact
    }
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub fn policy_config(&self, index: usize) -> Option<PolicyConfigRefV1> {
        if index >= self.object_slot_count as usize {
            return None;
        }
        Some(PolicyConfigRefV1 {
            config_offset: self.binding_word(index, 4),
            config_length: self.binding_word(index, 5),
        })
    }
    pub(super) fn type_at(&self, direction: u32, index: usize) -> u32 {
        let first = if self.compact { 6 } else { 4 };
        let stride = if self.compact {
            self.param_type_count as usize
        } else {
            TYPES
        };
        word(
            self.bytes,
            first
                + if direction == OBJECT_DIR_INPUT {
                    0
                } else {
                    stride
                }
                + index,
        )
    }
    pub(super) fn binding_word(&self, index: usize, field: usize) -> u32 {
        let offset = if self.compact {
            6 + self.param_type_count as usize + self.return_type_count as usize + 6 * index + field
        } else if field < 4 {
            BINDINGS + field * SLOTS + index
        } else {
            BINDINGS + 4 * SLOTS + index * 2 + field - 4
        };
        word(self.bytes, offset)
    }
    /// A single signature walk; ValuePath is not the object ordinal.
    pub fn for_each_object_slot(&self, mut f: impl FnMut(u32, ObjectSlotPlanV1)) {
        let mut index = 0;
        for (direction, count) in [
            (OBJECT_DIR_INPUT, self.param_type_count),
            (OBJECT_DIR_RETURN, self.return_type_count),
        ] {
            let mut offset = 0;
            for path in 0..count as usize {
                let ty = self.type_at(direction, path);
                offset = value_layout::align_value(offset).expect("admitted fixed head");
                if ty == ABI_TY_OBJECT {
                    f(
                        path as u32,
                        ObjectSlotPlanV1 {
                            direction,
                            offset,
                            policy_id: self.binding_word(index, 0),
                            source: self.binding_word(index, 1),
                            bound_state_key: self.binding_word(index, 2),
                            layout_constraint_ref: self.binding_word(index, 3),
                            policy_config_ref: PolicyConfigRefV1 {
                                config_offset: self.binding_word(index, 4),
                                config_length: self.binding_word(index, 5),
                            },
                        },
                    );
                    index += 1;
                }
                offset += EntryAbiRecordV1::type_size(ty).unwrap_or(0);
            }
        }
    }
    /// Visit the occupied wire segments in increasing offset order. Copying
    /// them into a zeroed record reconstructs the complete canonical image.
    pub fn for_each_occupied_segment(&self, mut write: impl FnMut(usize, &[u8])) {
        if self.compact {
            write(0, self.bytes);
            return;
        }
        write(0, &self.bytes[..16]);
        for (start, length) in [
            (16, self.param_type_count as usize * 4),
            (16 + TYPES * 4, self.return_type_count as usize * 4),
        ] {
            if length != 0 {
                write(start, &self.bytes[start..start + length]);
            }
        }
        for array in 0..5 {
            let start = BINDINGS * 4 + array * SLOTS * 4;
            let length = self.object_slot_count as usize * if array == 4 { 8 } else { 4 };
            if length != 0 {
                write(start, &self.bytes[start..start + length]);
            }
        }
    }
    pub fn param_type(&self, index: usize) -> u32 {
        assert!(index < self.param_type_count as usize);
        self.type_at(OBJECT_DIR_INPUT, index)
    }
    pub fn object_slot(&self, index: usize) -> Option<ObjectSlotPlanV1> {
        if index >= self.object_slot_count as usize {
            return None;
        }
        let mut seen = 0;
        for (direction, n) in [
            (OBJECT_DIR_INPUT, self.param_type_count),
            (OBJECT_DIR_RETURN, self.return_type_count),
        ] {
            let mut offset = 0;
            for i in 0..n as usize {
                let ty = self.type_at(direction, i);
                offset = value_layout::align_value(offset).expect("admitted fixed head");
                if ty == ABI_TY_OBJECT {
                    if seen == index {
                        return Some(ObjectSlotPlanV1 {
                            direction,
                            offset,
                            policy_id: self.binding_word(index, 0),
                            source: self.binding_word(index, 1),
                            bound_state_key: self.binding_word(index, 2),
                            layout_constraint_ref: self.binding_word(index, 3),
                            policy_config_ref: PolicyConfigRefV1 {
                                config_offset: self.binding_word(index, 4),
                                config_length: self.binding_word(index, 5),
                            },
                        });
                    }
                    seen += 1;
                }
                // The only variable input kind is a sole chain, with no objects.
                offset += EntryAbiRecordV1::type_size(ty).unwrap_or(0);
            }
        }
        None
    }
    /// Materialize only actual canonical-padding and dynamic-span rules at
    /// admission. Runtime consumers retain these rows, not this signature walk.
    pub fn for_each_value_rule(&self, mut f: impl FnMut(u32, ValueLayoutRule)) {
        for (direction, count) in [
            (OBJECT_DIR_INPUT, self.param_type_count),
            (OBJECT_DIR_RETURN, self.return_type_count),
        ] {
            let mut offset = 0u32;
            for i in 0..count as usize {
                let ty = self.type_at(direction, i);
                let aligned = value_layout::align_value(offset).expect("admitted fixed head");
                if aligned != offset {
                    f(
                        direction,
                        value_layout::padding_rule(offset, aligned - offset),
                    );
                }
                if type_kind(ty) == ABI_TY_BYTES {
                    f(
                        direction,
                        ValueLayoutRule {
                            offset: aligned,
                            type_word: ty,
                        },
                    );
                }
                offset = aligned
                    + dynamic_ordinary_size(ty)
                        .map(|(min, _)| min)
                        .or_else(|| EntryAbiRecordV1::type_size(ty))
                        .expect("admitted type");
            }
        }
    }
    pub fn plan_matches(&self, bytes: &[u8]) -> bool {
        if self.compact {
            if EntryAbiPlanWireView::from_validated(bytes).is_none() {
                return false;
            }
            let mut matches = true;
            self.write_compact_plan(|offset, expected| {
                matches &= bytes.get(offset..offset + expected.len()) == Some(expected);
            });
            return matches;
        }
        if self.dynamic_kind == 2 && self.param_rule_count == 0 && self.return_rule_count == 0 {
            return EntryAbiAccessPlanV1::from_le_bytes(bytes).is_some_and(|plan| {
                EntryAbiAccessPlanV1::derive(&self.to_record())
                    .is_some_and(|expected| plan == expected)
            });
        }
        if self.param_rule_count != 0 || self.return_rule_count != 0 {
            return false;
        }
        if bytes.get(8..12) == Some(&ENTRY_PLAN_COMPACT_TAG.to_le_bytes()) {
            return false;
        }
        let Some(bytes) = bytes.get(..EntryAbiAccessPlanV1::BYTE_LEN as usize) else {
            return false;
        };
        let header = [
            self.contract_handle,
            self.entry_id,
            self.param_exact_len,
            self.param_max_len,
            self.return_min_len,
            self.return_exact_len,
            self.object_slot_count,
        ];
        if header.iter().enumerate().any(|(i, v)| word(bytes, i) != *v) {
            return false;
        }
        for i in 0..self.object_slot_count as usize {
            let s = self.object_slot(i).unwrap();
            let expected = [
                s.direction,
                s.offset,
                s.policy_id,
                s.source,
                s.bound_state_key,
                s.layout_constraint_ref,
                s.policy_config_ref.config_offset,
                s.policy_config_ref.config_length,
            ];
            if expected
                .iter()
                .enumerate()
                .any(|(j, v)| word(bytes, 7 + 8 * i + j) != *v)
            {
                return false;
            }
        }
        zero(&bytes[(7 + 8 * self.object_slot_count as usize) * 4..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_scan_handles_alignment_tails_and_every_nonzero_byte() {
        let mut bytes = [0u8; 144];
        for offset in 0..4 {
            for length in 0..137 {
                assert!(zero(&bytes[offset..offset + length]));
                for index in offset..offset + length {
                    bytes[index] = 0x80;
                    assert!(!zero(&bytes[offset..offset + length]));
                    bytes[index] = 0;
                }
            }
        }
    }

    fn compare(bytes: &[u8]) {
        let expected = EntryAbiRecordV1::from_le_bytes(bytes)
            .and_then(|record| EntryAbiAccessPlanV1::derive(&record));
        let actual = EntryAbiWireView::parse(bytes);
        assert_eq!(actual.is_some(), expected.is_some());
        if let (Some(view), Some(plan)) = (actual, expected) {
            assert!(view.plan_matches(&plan.to_le_bytes()));
            let mut reconstructed = [0u8; EntryAbiRecordV1::BYTE_LEN as usize];
            view.for_each_occupied_segment(|offset, segment| {
                reconstructed[offset..offset + segment.len()].copy_from_slice(segment);
            });
            assert_eq!(&reconstructed[..], bytes);

            for i in 0..plan.object_slot_count as usize {
                assert_eq!(view.object_slot(i), Some(plan.object_slots[i]));
            }
            assert_eq!(view.object_slot(plan.object_slot_count as usize), None);
        }
    }

    #[test]
    fn borrowed_validation_matches_owned_derivation_including_64_each_direction() {
        let mut objects = EntryAbiRecordV1::default();
        objects.param_type_count = 128;
        objects.return_type_count = 128;
        for i in 0..128 {
            objects.param_types[i] = if i % 2 == 0 {
                ABI_TY_OBJECT
            } else {
                ABI_TY_U32
            };
            objects.return_types[i] = if i % 2 == 0 {
                ABI_TY_U32
            } else {
                ABI_TY_OBJECT
            };
            objects.object_sources[i] = OBJECT_SOURCE_SENDER_PROVIDED;
            objects.object_policy_ids[i] = OBJECT_POLICY_READ_ONLY;
        }
        let mut chain = EntryAbiRecordV1::demo_u32_in_u32_out(1, 0);
        chain.param_types[0] = ABI_TY_U32_CHAIN;
        let mut boundary = EntryAbiRecordV1::demo_u32_in_u32_out(1, 0);
        boundary.param_types[0] = ABI_TY_BYTES256;
        boundary.param_type_count = 2;
        boundary.param_types[1] = ABI_TY_U32;
        let mut bound = EntryAbiRecordV1::object_in_u32_out(1, 0, OBJECT_POLICY_NONE);
        bound.object_sources[0] = OBJECT_SOURCE_DOMAIN_BOUND;
        bound.object_bound_state_keys[0] = 7;
        for record in [
            objects,
            chain,
            boundary,
            bound,
            EntryAbiRecordV1::demo_u32_in_u32_out(1, 0),
        ] {
            let mut bytes = record.to_le_bytes();
            compare(&bytes);
            // Independent owned derivation is the oracle, including mutations
            // of counts, type tags, bindings, and all canonical padding bytes.
            for index in 0..bytes.len() {
                bytes[index] ^= 0xff;
                compare(&bytes);
                bytes[index] ^= 0xff;
            }
            let plan = EntryAbiAccessPlanV1::derive(&record).unwrap();
            let mut plan_bytes = plan.to_le_bytes();
            let view = EntryAbiWireView::parse(&bytes).unwrap();
            for index in 0..plan_bytes.len() {
                plan_bytes[index] ^= 1;
                assert!(!view.plan_matches(&plan_bytes));
                plan_bytes[index] ^= 1;
            }
            let mut unaligned = [0u8; EntryAbiRecordV1::BYTE_LEN as usize + 4];
            for offset in 0..4 {
                unaligned[offset..offset + bytes.len()].copy_from_slice(&bytes);
                compare(&unaligned[offset..offset + bytes.len()]);
            }
            assert!(EntryAbiWireView::parse(&bytes[..bytes.len() - 1]).is_none());
        }
    }
}

/// Validate configuration ranges without zero-initializing the maximum-capacity
/// scratch array on every transaction. The physical stack bound is unchanged.
#[inline(never)]
pub(super) fn validate_metadata_layout(
    bytes: &[u8],
) -> Result<
    crate::protocol::stable_v1::records::hook::EntryMetadataBundleHeaderV1,
    EntryMetadataAbiError,
> {
    use crate::protocol::stable_v1::records::hook::{
        EntryMetadataRecordV1, validate_entry_metadata_bundle_layout_with_extra_configs,
    };
    // PolicyConfigRef belongs to the Suite 4 semantic Entry ABI record, not
    // the historical security-binding directory. Gather those ranges before
    // physical validation so the shared validator can consume the canonical
    // config tail without weakening the no-extra-bytes rule for other suites.
    let prelim = crate::protocol::stable_v1::records::hook::EntryMetadataBundleHeaderV1::from_le_bytes(
        bytes
            .get(..crate::protocol::stable_v1::records::hook::EntryMetadataBundleHeaderV1::BYTE_LEN)
            .ok_or(EntryMetadataAbiError::Layout)?,
    )
    .ok_or(EntryMetadataAbiError::Layout)?;
    if prelim.entry_record_count as usize > ENTRY_METADATA_MAX_ENTRIES {
        return Err(EntryMetadataAbiError::Layout);
    }
    const MAX_CONFIGS: usize = ENTRY_METADATA_MAX_ENTRIES * ENTRY_ABI_MAX_OBJECT_SLOTS;
    let mut storage = [core::mem::MaybeUninit::<(u32, u32)>::uninit(); MAX_CONFIGS];
    let mut extra_configs = BorrowedPrefix::new(&mut storage);
    for index in 0..prelim.entry_record_count {
        let record_offset = prelim
            .entry_records_offset
            .checked_add(
                index
                    .checked_mul(EntryMetadataRecordV1::BYTE_LEN as u32)
                    .ok_or(EntryMetadataAbiError::Record)?,
            )
            .ok_or(EntryMetadataAbiError::Record)? as usize;
        let record_end = record_offset
            .checked_add(EntryMetadataRecordV1::BYTE_LEN)
            .ok_or(EntryMetadataAbiError::Record)?;
        let record = EntryMetadataRecordV1::from_le_bytes(
            bytes
                .get(record_offset..record_end)
                .ok_or(EntryMetadataAbiError::Record)?,
        )
        .ok_or(EntryMetadataAbiError::Record)?;
        let abi_start = record.entry_abi_offset as usize;
        let compact = abi_start
            .checked_add(8)
            .and_then(|start| start.checked_add(4).and_then(|end| bytes.get(start..end)))
            == Some(&ENTRY_ABI_COMPACT_TAG.to_le_bytes());
        let abi_end = abi_start
            .checked_add(if compact {
                record.entry_abi_length as usize
            } else {
                EntryAbiRecordV1::BYTE_LEN as usize
            })
            .ok_or(EntryMetadataAbiError::Record)?;
        let abi_bytes = bytes
            .get(abi_start..abi_end)
            .ok_or(EntryMetadataAbiError::Record)?;
        if abi_bytes.get(8..12) == Some(&ENTRY_ABI_COMPACT_TAG.to_le_bytes()) {
            let view = EntryAbiWireView::parse(abi_bytes)
                .ok_or(EntryMetadataAbiError::DerivedPlanMismatch)?;
            for i in 0..view.object_slot_count as usize {
                let offset = view.binding_word(i, 4);
                let length = view.binding_word(i, 5);
                if length != 0 {
                    if !extra_configs.try_push((offset, length)) {
                        return Err(EntryMetadataAbiError::Layout);
                    }
                }
            }
            continue;
        }
        let abi_bytes = abi_bytes
            .get(..EntryAbiRecordV1::BYTE_LEN as usize)
            .ok_or(EntryMetadataAbiError::Record)?;
        let refs_start = 16 + ENTRY_ABI_MAX_TYPES * 8 + ENTRY_ABI_MAX_OBJECT_SLOTS * 16;
        // Most entries have no object-policy configuration. An all-zero
        // directory contributes no ranges; check it in aligned words instead
        // of decoding every reserved offset/length pair. Nonzero directories
        // retain the full walk and its original validation/error ordering.
        if zero(&abi_bytes[refs_start..]) {
            continue;
        }
        for pair in abi_bytes[refs_start..].chunks_exact(8) {
            let offset = u32::from_le_bytes(pair[..4].try_into().unwrap());
            let length = u32::from_le_bytes(pair[4..].try_into().unwrap());
            if length != 0 {
                if !extra_configs.try_push((offset, length)) {
                    return Err(EntryMetadataAbiError::Layout);
                }
            }
        }
    }
    validate_entry_metadata_bundle_layout_with_extra_configs(bytes, extra_configs.as_slice())
        .map_err(|_| EntryMetadataAbiError::Layout)
}
