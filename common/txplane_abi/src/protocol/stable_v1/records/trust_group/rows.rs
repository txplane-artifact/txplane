//! Closed trust-group ABI frozen for Suite 3.
//!
//! This family owns only the T6-specific bridge between deployment binding,
//! the trusted loader and generated group-call stubs.  Identity, entry, page,
//! grant and effect records remain owned by their T1-T5 families.  In
//! particular, `DomainBindingRecord` is chain-native, `DomainLoadPlan` is host
//! private and the SDK-only group return frame is deliberately absent here.

use core::mem::{offset_of, size_of};

/// One canonical deployment-time binding for a member-local group import.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkBindingV1 {
    pub caller_member_index: u32,
    pub import_id: u32,
    pub callee_member_index: u32,
    pub group_export_id: u32,
}

impl LinkBindingV1 {
    pub const BYTE_LEN: usize = 16;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        encode_words_into(
            &[
                self.caller_member_index,
                self.import_id,
                self.callee_member_index,
                self.group_export_id,
            ],
            &mut bytes,
        );
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let [
            caller_member_index,
            import_id,
            callee_member_index,
            group_export_id,
        ] = decode_words(bytes)?;
        Some(Self {
            caller_member_index,
            import_id,
            callee_member_index,
            group_export_id,
        })
    }
}

/// One member-local group-call export.  This is not an external `EntryID`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberGroupExportV1 {
    pub group_export_id: u32,
    pub group_entry_offset: u32,
}

impl MemberGroupExportV1 {
    pub const BYTE_LEN: usize = 8;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        encode_words_into(&[self.group_export_id, self.group_entry_offset], &mut bytes);
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let [group_export_id, group_entry_offset] = decode_words(bytes)?;
        Some(Self {
            group_export_id,
            group_entry_offset,
        })
    }
}

/// Loader-initialized writable state consumed by generated group-call stubs.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberRuntimeV1 {
    pub group_link_base: u32,
    pub first_link: u32,
    pub saved_sp: u32,
}

impl MemberRuntimeV1 {
    pub const BYTE_LEN: usize = 12;
    pub const SAVED_SP_OFFSET: u32 = offset_of!(Self, saved_sp) as u32;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        encode_words_into(
            &[self.group_link_base, self.first_link, self.saved_sp],
            &mut bytes,
        );
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let [group_link_base, first_link, saved_sp] = decode_words(bytes)?;
        Some(Self {
            group_link_base,
            first_link,
            saved_sp,
        })
    }
}

/// Slot-relative link-table row resolved before a USER view is published.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupLinkEntryV1 {
    pub target_pc: u32,
    pub target_sp_cell: u32,
}

impl GroupLinkEntryV1 {
    pub const BYTE_LEN: usize = 8;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        encode_words_into(&[self.target_pc, self.target_sp_cell], &mut bytes);
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let [target_pc, target_sp_cell] = decode_words(bytes)?;
        Some(Self {
            target_pc,
            target_sp_cell,
        })
    }
}

/// Deterministically derived placement of one member inside a slot.
///
/// This is a calculation result, not a separately serialized deployment record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberPlacementV1 {
    pub member_base_offset: u32,
    pub initial_sp_offset: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustGroupError {
    EmptyMemberGroup,
    ArithmeticOverflow,
    MemberOutOfRange,
    InvalidMemberLayout,
    DomainExceedsSlot,
    LinkBindingCountMismatch,
    LinkBindingOrderOrCoverage,
    CalleeMemberOutOfRange,
    LoadMemberSetLengthMismatch,
    LoadMemberSetNotClosed,
    GroupExportOrder,
    GroupExportTargetUnaligned,
    MemberOffsetsNotCanonical,
    TrapPcOutsideDomain,
}

/// Prefix sum that fixes the first link-table row owned by `member_index`.
pub fn first_link(member_import_counts: &[u32], member_index: u32) -> Result<u32, TrustGroupError> {
    let index = usize::try_from(member_index).map_err(|_| TrustGroupError::MemberOutOfRange)?;
    if index >= member_import_counts.len() {
        return Err(TrustGroupError::MemberOutOfRange);
    }
    checked_sum(&member_import_counts[..index])
}

/// Total number of rows in the group's read-only link table.
pub fn link_entry_count(member_import_counts: &[u32]) -> Result<u32, TrustGroupError> {
    checked_sum(member_import_counts)
}

/// Enforces strict `(caller_member_index, import_id)` order and complete
/// `0..import_count` coverage for every member.
pub fn validate_link_bindings(
    member_import_counts: &[u32],
    bindings: &[LinkBindingV1],
) -> Result<(), TrustGroupError> {
    if member_import_counts.is_empty() {
        return Err(TrustGroupError::EmptyMemberGroup);
    }
    let total = link_entry_count(member_import_counts)?;
    if usize::try_from(total).ok() != Some(bindings.len()) {
        return Err(TrustGroupError::LinkBindingCountMismatch);
    }

    let mut cursor = 0usize;
    for (caller, &import_count) in member_import_counts.iter().enumerate() {
        let caller = u32::try_from(caller).map_err(|_| TrustGroupError::ArithmeticOverflow)?;
        for import_id in 0..import_count {
            let binding = bindings
                .get(cursor)
                .ok_or(TrustGroupError::LinkBindingCountMismatch)?;
            if binding.caller_member_index != caller || binding.import_id != import_id {
                return Err(TrustGroupError::LinkBindingOrderOrCoverage);
            }
            if usize::try_from(binding.callee_member_index)
                .ok()
                .is_none_or(|index| index >= member_import_counts.len())
            {
                return Err(TrustGroupError::CalleeMemberOutOfRange);
            }
            cursor += 1;
        }
    }
    Ok(())
}

/// Checks that selecting a caller also selects every member reached by its
/// group-import bindings.  The set itself remains host-private.
pub fn validate_load_member_set(
    member_import_counts: &[u32],
    loaded_members: &[bool],
    bindings: &[LinkBindingV1],
) -> Result<(), TrustGroupError> {
    if loaded_members.len() != member_import_counts.len() {
        return Err(TrustGroupError::LoadMemberSetLengthMismatch);
    }
    validate_link_bindings(member_import_counts, bindings)?;
    for binding in bindings {
        let caller = usize::try_from(binding.caller_member_index)
            .map_err(|_| TrustGroupError::LoadMemberSetLengthMismatch)?;
        let callee = usize::try_from(binding.callee_member_index)
            .map_err(|_| TrustGroupError::LoadMemberSetLengthMismatch)?;
        if caller >= loaded_members.len() || callee >= loaded_members.len() {
            return Err(TrustGroupError::LoadMemberSetLengthMismatch);
        }
        if loaded_members[caller] && !loaded_members[callee] {
            return Err(TrustGroupError::LoadMemberSetNotClosed);
        }
    }
    Ok(())
}

/// Validates a member's group-export table and its executable-relative targets.
pub fn validate_group_exports(
    exports: &[MemberGroupExportV1],
    code_size: u32,
) -> Result<(), TrustGroupError> {
    let mut previous = None;
    for export in exports {
        if previous.is_some_and(|id| id >= export.group_export_id) {
            return Err(TrustGroupError::GroupExportOrder);
        }
        if export.group_entry_offset % 4 != 0 || export.group_entry_offset >= code_size {
            return Err(TrustGroupError::GroupExportTargetUnaligned);
        }
        previous = Some(export.group_export_id);
    }
    Ok(())
}

/// Resolves one deployment binding to the two absolute values consumed by the
/// generated group-call stub.  All additions are checked before publication.
pub fn resolve_group_link_entry(
    slot_base: u32,
    callee_member_offset: u32,
    group_entry_offset: u32,
    runtime_data_offset: u32,
) -> Result<GroupLinkEntryV1, TrustGroupError> {
    if group_entry_offset % 4 != 0 || runtime_data_offset % 4 != 0 {
        return Err(TrustGroupError::GroupExportTargetUnaligned);
    }
    let member_base = slot_base
        .checked_add(callee_member_offset)
        .ok_or(TrustGroupError::ArithmeticOverflow)?;
    let target_pc = member_base
        .checked_add(group_entry_offset)
        .ok_or(TrustGroupError::ArithmeticOverflow)?;
    let target_sp_cell = member_base
        .checked_add(runtime_data_offset)
        .and_then(|value| value.checked_add(MemberRuntimeV1::SAVED_SP_OFFSET))
        .ok_or(TrustGroupError::ArithmeticOverflow)?;
    Ok(GroupLinkEntryV1 {
        target_pc,
        target_sp_cell,
    })
}

/// Resolves the current member from trusted `trap_pc` and canonical member
/// bases.  The caller must first prove that `trap_pc` is on a U+X page of the
/// active view; this helper deliberately does not replace that MMU check.
pub fn member_index_for_trap_pc(
    member_bases: &[u32],
    domain_end: u32,
    trap_pc: u32,
) -> Result<u32, TrustGroupError> {
    if member_bases.is_empty() || trap_pc >= domain_end {
        return Err(TrustGroupError::TrapPcOutsideDomain);
    }
    for pair in member_bases.windows(2) {
        if pair[0] >= pair[1] {
            return Err(TrustGroupError::MemberOffsetsNotCanonical);
        }
    }
    if member_bases.last().is_some_and(|&base| base >= domain_end) {
        return Err(TrustGroupError::MemberOffsetsNotCanonical);
    }
    if trap_pc < member_bases[0] {
        return Err(TrustGroupError::TrapPcOutsideDomain);
    }
    let index = member_bases.partition_point(|&base| base <= trap_pc) - 1;
    u32::try_from(index).map_err(|_| TrustGroupError::ArithmeticOverflow)
}

fn checked_sum(values: &[u32]) -> Result<u32, TrustGroupError> {
    values.iter().try_fold(0u32, |sum, &value| {
        sum.checked_add(value)
            .ok_or(TrustGroupError::ArithmeticOverflow)
    })
}

fn encode_words_into(words: &[u32], bytes: &mut [u8]) {
    debug_assert_eq!(bytes.len(), words.len() * 4);
    for (index, word) in words.iter().enumerate() {
        bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
}

fn decode_words<const N: usize>(bytes: &[u8]) -> Option<[u32; N]> {
    if bytes.len() != N * 4 {
        return None;
    }
    let mut words = [0u32; N];
    for (index, word) in words.iter_mut().enumerate() {
        *word = u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().ok()?);
    }
    Some(words)
}

const _: [(); LinkBindingV1::BYTE_LEN] = [(); size_of::<LinkBindingV1>()];
const _: [(); MemberGroupExportV1::BYTE_LEN] = [(); size_of::<MemberGroupExportV1>()];
const _: [(); MemberRuntimeV1::BYTE_LEN] = [(); size_of::<MemberRuntimeV1>()];
const _: [(); GroupLinkEntryV1::BYTE_LEN] = [(); size_of::<GroupLinkEntryV1>()];
const _: () = assert!(offset_of!(LinkBindingV1, caller_member_index) == 0);
const _: () = assert!(offset_of!(LinkBindingV1, import_id) == 4);
const _: () = assert!(offset_of!(LinkBindingV1, callee_member_index) == 8);
const _: () = assert!(offset_of!(LinkBindingV1, group_export_id) == 12);
const _: () = assert!(offset_of!(MemberGroupExportV1, group_export_id) == 0);
const _: () = assert!(offset_of!(MemberGroupExportV1, group_entry_offset) == 4);
const _: () = assert!(offset_of!(MemberRuntimeV1, group_link_base) == 0);
const _: () = assert!(offset_of!(MemberRuntimeV1, first_link) == 4);
const _: () = assert!(MemberRuntimeV1::SAVED_SP_OFFSET == 8);
const _: () = assert!(offset_of!(GroupLinkEntryV1, target_pc) == 0);
const _: () = assert!(offset_of!(GroupLinkEntryV1, target_sp_cell) == 4);

#[cfg(test)]
mod tests {
    use super::super::{domain_end_offset, link_span, member_placement};
    use super::*;
    use crate::protocol::stable_v1::records::domain_image::DOMAIN_LAYOUT_VERSION_V1;
    use crate::protocol::stable_v1::records::{core::PAGE_SIZE, domain_image::DomainLayoutV1};

    fn layout(code_size: u32) -> DomainLayoutV1 {
        DomainLayoutV1 {
            version: DOMAIN_LAYOUT_VERSION_V1,
            code_size,
            rodata_size: 1,
            data_size: 1,
            heap_size: 16388,
            stack_size: 1,
        }
    }

    #[test]
    fn frozen_record_layout_and_golden_bytes() {
        let binding = LinkBindingV1 {
            caller_member_index: 1,
            import_id: 2,
            callee_member_index: 3,
            group_export_id: 4,
        };
        assert_eq!(
            binding.to_le_bytes(),
            [1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0]
        );
        assert_eq!(
            LinkBindingV1::from_le_bytes(&binding.to_le_bytes()),
            Some(binding)
        );
        assert_eq!(offset_of!(LinkBindingV1, import_id), 4);
        assert_eq!(offset_of!(MemberRuntimeV1, saved_sp), 8);
        assert_eq!(offset_of!(GroupLinkEntryV1, target_sp_cell), 4);
    }

    #[test]
    fn binding_order_coverage_and_load_closure_are_enforced() {
        let bindings = [
            LinkBindingV1 {
                caller_member_index: 0,
                import_id: 0,
                callee_member_index: 1,
                group_export_id: 7,
            },
            LinkBindingV1 {
                caller_member_index: 0,
                import_id: 1,
                callee_member_index: 2,
                group_export_id: 9,
            },
        ];
        assert_eq!(validate_link_bindings(&[2, 0, 0], &bindings), Ok(()));
        assert_eq!(first_link(&[2, 0, 0], 1), Ok(2));
        assert_eq!(link_span(&[2, 0, 0]), Ok(PAGE_SIZE));
        assert_eq!(
            validate_load_member_set(&[2, 0, 0], &[true, true, false], &bindings),
            Err(TrustGroupError::LoadMemberSetNotClosed)
        );
        assert_eq!(
            validate_load_member_set(&[2, 0, 0], &[true, true, true], &bindings),
            Ok(())
        );
        assert_eq!(
            validate_load_member_set(&[2, 0, 0], &[true, true], &bindings),
            Err(TrustGroupError::LoadMemberSetLengthMismatch)
        );

        let mut unordered = bindings;
        unordered.swap(0, 1);
        assert_eq!(
            validate_link_bindings(&[2, 0, 0], &unordered),
            Err(TrustGroupError::LinkBindingOrderOrCoverage)
        );
    }

    #[test]
    fn placement_link_resolution_and_member_attribution_are_checked() {
        let layouts = [layout(1), layout(1)];
        let first = member_placement(&[1, 0], &layouts, 0x20_000, 0).unwrap();
        let second = member_placement(&[1, 0], &layouts, 0x20_000, 1).unwrap();
        assert_eq!(first.member_base_offset, PAGE_SIZE);
        assert_eq!(second.member_base_offset, first.initial_sp_offset);

        let link =
            resolve_group_link_entry(0x1000_0000, second.member_base_offset, 4, 0x2000).unwrap();
        assert_eq!(link.target_pc, 0x1000_0000 + second.member_base_offset + 4);
        assert_eq!(
            link.target_sp_cell,
            0x1000_0000 + second.member_base_offset + 0x2000 + 8
        );

        let bases = [0x1000, 0x5000, 0x9000];
        assert_eq!(member_index_for_trap_pc(&bases, 0xD000, 0x8FFC), Ok(1));
        assert_eq!(
            member_index_for_trap_pc(&bases, 0xD000, 0xD000),
            Err(TrustGroupError::TrapPcOutsideDomain)
        );
    }

    #[test]
    fn zero_import_group_has_no_link_page() {
        assert_eq!(link_entry_count(&[0, 0]), Ok(0));
        assert_eq!(link_span(&[0, 0]), Ok(0));
        assert_eq!(
            validate_link_bindings(&[], &[]),
            Err(TrustGroupError::EmptyMemberGroup)
        );
        assert_eq!(
            domain_end_offset(&[], &[] as &[DomainLayoutV1], PAGE_SIZE),
            Err(TrustGroupError::EmptyMemberGroup)
        );
    }

    #[test]
    fn trap_attribution_rejects_domain_end_before_last_member() {
        assert_eq!(
            member_index_for_trap_pc(&[0x1000, 0x5000], 0x3000, 0x2000),
            Err(TrustGroupError::MemberOffsetsNotCanonical)
        );
    }
}
