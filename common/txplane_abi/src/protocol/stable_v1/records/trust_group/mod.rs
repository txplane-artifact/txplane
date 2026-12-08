//! Suite 4 closed-trust-group layout.
//!
//! The T6/T8 decision explicitly removes the historical slot boot-prefix
//! reservation. The immutable group-link table starts at `SlotBase` and its
//! span is `AlignP(LinkEntryCount * 8)` (zero when there are no imports). Call
//! envelopes are not part of this prefix: each member owns a 260-byte inbound
//! region at the beginning of its private heap.

mod rows;
pub use crate::protocol::stable_v1::records::artifact::MemberLayoutV1;
use crate::protocol::stable_v1::records::core::PAGE_SIZE;
use crate::protocol::stable_v1::records::domain_image::DomainLayoutV1;

pub use self::rows::{
    GroupLinkEntryV1, LinkBindingV1, MemberGroupExportV1, MemberPlacementV1, MemberRuntimeV1,
    TrustGroupError, first_link, link_entry_count, member_index_for_trap_pc,
    resolve_group_link_entry, validate_group_exports, validate_link_bindings,
    validate_load_member_set,
};

/// Historical compatibility spelling. Suite 4 no longer reserves a boot page.
/// New code must use [`link_span`] (the offset is plan-dependent).
#[deprecated(note = "use link_span(plan) to obtain the first member offset")]
pub const DOMAIN_BOOT_PREFIX_SPAN: u32 = 0;
/// The immutable link table starts at the slot base. [`link_span`] determines
/// its length and therefore the first member's offset, not its own start.
pub const GROUP_LINK_TABLE_OFFSET: u32 = 0;

/// Fixed inbound call-envelope capacity reserved in every member heap.
pub const MEMBER_ENVELOPE_CAPACITY_V1: u32 = crate::protocol::stable_v1::records::resource_ledger::MAX_CALL_DATA_BYTES + 4;
pub const MEMBER_ENVELOPE_ALIGNMENT_V1: u32 = 16;

/// Accepted layout inputs for the Suite 4 placement helpers.
///
/// `MemberLayoutV1` is the normative artifact-owned type.  The legacy
/// `DomainLayoutV1` implementation is accepted only as an explicit, lossless
/// migration bridge so existing host/kernel callers can move to Suite 4
/// without changing every call site at once.
pub trait MemberLayoutLike {
    fn as_member_layout(&self) -> MemberLayoutV1;
}

impl MemberLayoutLike for MemberLayoutV1 {
    #[inline]
    fn as_member_layout(&self) -> MemberLayoutV1 {
        *self
    }
}

impl MemberLayoutLike for DomainLayoutV1 {
    #[inline]
    fn as_member_layout(&self) -> MemberLayoutV1 {
        (*self).into()
    }
}

/// A member's heap/stack span after enforcing the Suite 4 envelope prefix.
pub fn member_span<L: MemberLayoutLike>(layout: &L) -> Result<u32, TrustGroupError> {
    let layout = layout.as_member_layout();
    if layout.heap_size < MEMBER_ENVELOPE_CAPACITY_V1 {
        return Err(TrustGroupError::InvalidMemberLayout);
    }
    let span = layout.slot_footprint();
    if span == u32::MAX {
        return Err(TrustGroupError::InvalidMemberLayout);
    }
    // The prefix itself is inside `heap_size`; the user allocator starts at an
    // aligned address after it and must still leave room before the guard page.
    let code_span = align_page(layout.code_size)?;
    let rodata_span = align_page(layout.rodata_size)?;
    let data_span = align_page(layout.data_size)?;
    let heap_base = code_span
        .checked_add(rodata_span)
        .and_then(|value| value.checked_add(data_span))
        .ok_or(TrustGroupError::ArithmeticOverflow)?;
    let envelope_end = heap_base
        .checked_add(MEMBER_ENVELOPE_CAPACITY_V1)
        .ok_or(TrustGroupError::ArithmeticOverflow)?;
    let user_heap_base = align_up(envelope_end, MEMBER_ENVELOPE_ALIGNMENT_V1)?;
    let heap_end = heap_base
        .checked_add(align_page(layout.heap_size)?)
        .ok_or(TrustGroupError::ArithmeticOverflow)?;
    if user_heap_base > heap_end {
        return Err(TrustGroupError::InvalidMemberLayout);
    }
    Ok(span)
}

/// Member-relative offset of a member's envelope region.
///
/// The returned value is relative to the member base, not to `SlotBase`.
/// Use [`member_envelope_base_offset_at`] when a slot-relative address is
/// required.  Keeping that distinction explicit prevents a caller from
/// accidentally treating a member-local offset as an absolute slot address.
pub fn member_envelope_base_offset<L: MemberLayoutLike>(
    layout: &L,
) -> Result<u32, TrustGroupError> {
    let _ = member_span(layout)?;
    let layout = layout.as_member_layout();
    let code_span = align_page(layout.code_size)?;
    let rodata_span = align_page(layout.rodata_size)?;
    let data_span = align_page(layout.data_size)?;
    code_span
        .checked_add(rodata_span)
        .and_then(|value| value.checked_add(data_span))
        .ok_or(TrustGroupError::ArithmeticOverflow)
}

/// Member-relative offset at which the member's ordinary allocator may begin.
/// Use [`member_user_heap_base_offset_at`] to add a checked member base.
pub fn member_user_heap_base_offset<L: MemberLayoutLike>(
    layout: &L,
) -> Result<u32, TrustGroupError> {
    let envelope = member_envelope_base_offset(layout)?;
    let envelope_end = envelope
        .checked_add(MEMBER_ENVELOPE_CAPACITY_V1)
        .ok_or(TrustGroupError::ArithmeticOverflow)?;
    align_up(envelope_end, MEMBER_ENVELOPE_ALIGNMENT_V1)
}

/// Checked slot-relative envelope offset for a member placed at
/// `member_base_offset`.
pub fn member_envelope_base_offset_at<L: MemberLayoutLike>(
    member_base_offset: u32,
    layout: &L,
) -> Result<u32, TrustGroupError> {
    if member_base_offset % PAGE_SIZE != 0 {
        return Err(TrustGroupError::InvalidMemberLayout);
    }
    member_base_offset
        .checked_add(member_envelope_base_offset(layout)?)
        .ok_or(TrustGroupError::ArithmeticOverflow)
}

/// Checked slot-relative user-heap offset for a member placed at
/// `member_base_offset`.
pub fn member_user_heap_base_offset_at<L: MemberLayoutLike>(
    member_base_offset: u32,
    layout: &L,
) -> Result<u32, TrustGroupError> {
    if member_base_offset % PAGE_SIZE != 0 {
        return Err(TrustGroupError::InvalidMemberLayout);
    }
    member_base_offset
        .checked_add(member_user_heap_base_offset(layout)?)
        .ok_or(TrustGroupError::ArithmeticOverflow)
}

/// Page-aligned span occupied by the immutable group-link table. No imports
/// consume no bytes, and there is no mandatory boot page in Suite 4.
pub fn link_span(member_import_counts: &[u32]) -> Result<u32, TrustGroupError> {
    let entries = link_entry_count(member_import_counts)?;
    if entries == 0 {
        return Ok(0);
    }
    let link_bytes = entries
        .checked_mul(GroupLinkEntryV1::BYTE_LEN as u32)
        .ok_or(TrustGroupError::ArithmeticOverflow)?;
    align_page(link_bytes)
}

/// Checked spelling of the fixed link-table start. The counts are accepted so
/// callers can validate the same plan before deriving row addresses.
#[inline]
pub fn group_link_table_offset(member_import_counts: &[u32]) -> Result<u32, TrustGroupError> {
    let _ = link_entry_count(member_import_counts)?;
    Ok(GROUP_LINK_TABLE_OFFSET)
}

/// Computes one member placement while proving the complete group fits.
pub fn member_placement<L: MemberLayoutLike>(
    member_import_counts: &[u32],
    member_layouts: &[L],
    slot_span: u32,
    member_index: u32,
) -> Result<MemberPlacementV1, TrustGroupError> {
    if member_import_counts.len() != member_layouts.len() {
        return Err(TrustGroupError::LinkBindingCountMismatch);
    }
    let selected = usize::try_from(member_index).map_err(|_| TrustGroupError::MemberOutOfRange)?;
    if selected >= member_layouts.len() {
        return Err(TrustGroupError::MemberOutOfRange);
    }

    let mut cursor = link_span(member_import_counts)?;
    let mut placement = None;
    for (index, layout) in member_layouts.iter().enumerate() {
        let footprint = member_span(layout)?;
        let end = cursor
            .checked_add(footprint)
            .ok_or(TrustGroupError::ArithmeticOverflow)?;
        if index == selected {
            placement = Some(MemberPlacementV1 {
                member_base_offset: cursor,
                initial_sp_offset: end,
            });
        }
        cursor = end;
    }
    if cursor > slot_span {
        return Err(TrustGroupError::DomainExceedsSlot);
    }
    placement.ok_or(TrustGroupError::MemberOutOfRange)
}

/// Slot-relative end of the complete domain, including its link-table span.
pub fn domain_end_offset<L: MemberLayoutLike>(
    member_import_counts: &[u32],
    member_layouts: &[L],
    slot_span: u32,
) -> Result<u32, TrustGroupError> {
    if member_layouts.is_empty() {
        return Err(TrustGroupError::EmptyMemberGroup);
    }
    if member_import_counts.len() != member_layouts.len() {
        return Err(TrustGroupError::LinkBindingCountMismatch);
    }
    let mut cursor = link_span(member_import_counts)?;
    for layout in member_layouts {
        let footprint = member_span(layout)?;
        cursor = cursor
            .checked_add(footprint)
            .ok_or(TrustGroupError::ArithmeticOverflow)?;
    }
    if cursor > slot_span {
        return Err(TrustGroupError::DomainExceedsSlot);
    }
    Ok(cursor)
}

fn align_page(value: u32) -> Result<u32, TrustGroupError> {
    value
        .checked_add(PAGE_SIZE - 1)
        .map(|rounded| rounded & !(PAGE_SIZE - 1))
        .ok_or(TrustGroupError::ArithmeticOverflow)
}

fn align_up(value: u32, alignment: u32) -> Result<u32, TrustGroupError> {
    value
        .checked_add(alignment - 1)
        .map(|rounded| rounded & !(alignment - 1))
        .ok_or(TrustGroupError::ArithmeticOverflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_domain_must_fit_the_16_mib_slot_including_links_and_guards() {
        use crate::protocol::stable_v1::records::layout::ADDRESS_SPACE_PROFILE_V1;

        let span = ADDRESS_SPACE_PROFILE_V1.slot_span;
        assert_eq!(span, 16 * 1024 * 1024);
        let mut layouts = [MemberLayoutV1 {
            version: MemberLayoutV1::VERSION,
            code_size: PAGE_SIZE,
            rodata_size: 0,
            data_size: 0,
            heap_size: PAGE_SIZE * 8,
            stack_size: PAGE_SIZE,
        }; 2];
        let imports = [1, 0];
        let fixed = link_span(&imports).unwrap()
            + layouts.iter().map(MemberLayoutV1::slot_footprint).sum::<u32>();
        layouts[1].data_size = span - fixed;
        assert_eq!(domain_end_offset(&imports, &layouts, span), Ok(span));
        let last = member_placement(&imports, &layouts, span, 1).unwrap();
        assert_eq!(last.initial_sp_offset, span);

        // Both members still fit alone, but the group's combined footprint does
        // not. In particular, one byte over the boundary consumes another page.
        layouts[1].data_size += 1;
        for layout in layouts {
            assert!(layout.fits_slot(span, 0));
        }
        assert_eq!(
            domain_end_offset(&imports, &layouts, span),
            Err(TrustGroupError::DomainExceedsSlot)
        );
        assert_eq!(
            member_placement(&imports, &layouts, span, 0),
            Err(TrustGroupError::DomainExceedsSlot)
        );
    }

    #[test]
    fn links_start_at_slot_base_without_a_boot_prefix() {
        assert_eq!(link_span(&[0, 0]), Ok(0));
        assert_eq!(link_span(&[1, 1]), Ok(PAGE_SIZE));
        let layout = DomainLayoutV1 {
            version: crate::protocol::stable_v1::records::domain_image::DOMAIN_LAYOUT_VERSION_V1,
            code_size: PAGE_SIZE,
            rodata_size: 0,
            data_size: PAGE_SIZE,
            heap_size: PAGE_SIZE * 8,
            stack_size: PAGE_SIZE,
        };
        assert_eq!(
            member_placement(&[0], &[layout], PAGE_SIZE * 16, 0)
                .unwrap()
                .member_base_offset,
            0
        );
        assert_eq!(member_envelope_base_offset(&layout), Ok(PAGE_SIZE * 2));
        assert_eq!(
            member_envelope_base_offset_at(PAGE_SIZE * 3, &layout),
            Ok(PAGE_SIZE * 5)
        );
        assert_eq!(
            member_user_heap_base_offset(&layout),
            Ok(PAGE_SIZE * 2 + 16400)
        );
        assert_eq!(
            member_user_heap_base_offset_at(PAGE_SIZE * 3, &layout),
            Ok(PAGE_SIZE * 5 + 16400)
        );
        assert_eq!(
            member_envelope_base_offset_at(1, &layout),
            Err(TrustGroupError::InvalidMemberLayout)
        );
    }

    #[test]
    fn rejects_member_heap_without_the_260_byte_envelope() {
        let layout = DomainLayoutV1 {
            version: crate::protocol::stable_v1::records::domain_image::DOMAIN_LAYOUT_VERSION_V1,
            code_size: PAGE_SIZE,
            rodata_size: 0,
            data_size: PAGE_SIZE,
            heap_size: 259,
            stack_size: PAGE_SIZE,
        };
        assert_eq!(
            member_span(&layout),
            Err(TrustGroupError::InvalidMemberLayout)
        );
    }
}

mod packet;
pub use packet::*;
