//! Kernel-private state derived from the selected shared Ledger input.
//!
//! None of the records in this module cross the Host/VM/GK boundary.  They
//! intentionally have no magic, version, fixed address, or public wire codec.

pub use crate::wire::kernel_module::{
    GRANT_POLICY_PARENT_CONSUME as GRANT_PARENT_CONSUME, GRANT_POLICY_PARENT_KEEP as GRANT_PARENT_KEEP,
    GRANT_POLICY_PARENT_NONE as GRANT_PARENT_NONE, GRANT_POLICY_PARENT_SUSPEND as GRANT_PARENT_SUSPEND,
};
use crate::{gate::PAGE_SIZE, layout::ArenaRangeV1};

pub const POLICY_ID_NONE: u32 = u32::MAX;
pub const GRANT_RECORD_V1_SIZE: usize = 48;

// The Kernel Grant table uses frame/domain tags in this order.  The selected
// shared authority snapshot is populated through an explicit translation in
// `kernel/src/grant.rs`; these are not aliases for its wire tags.
pub const GRANT_SUBJECT_FRAME: u32 = 1;
pub const GRANT_SUBJECT_DOMAIN: u32 = 2;

pub const TRACE_LEVEL_EFFECT: u32 = 1;
pub const TRACE_LEVEL_LINEAGE: u32 = 2;
pub const TRACE_LEVEL_FULL: u32 = 3;

/// Kernel-private Grant row. Under EFFECT tracing, retirement clears both
/// `parent_grant_id` and its paired `parent_action`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrantRecordV1 {
    pub parent_grant_id: u32,
    pub object_id: u32,
    pub subject_kind: u32,
    pub subject_id: u32,
    pub reserved0: u32,
    pub reserved1: u32,
    pub rights: u32,
    pub status: u32,
    pub issued_by_frame_id: u32,
    pub policy_id: u32,
    pub parent_action: u32,
    pub reserved: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootUserContextV1 {
    pub next_pc: u32,
    pub user_sp: u32,
}

/// Derive the entry PC/SP from already validated member offsets.  The result
/// is Kernel context state, not an additional Ledger record.
pub fn plan_member_user_context(
    slot_base: u32,
    slot_span: u32,
    member_base_offset: u32,
    initial_sp_offset: u32,
    external_entry_offset: u32,
) -> Result<RootUserContextV1, crate::wire::ledger::LedgerLayoutError> {
    use crate::wire::ledger::LedgerLayoutError;

    if member_base_offset % PAGE_SIZE != 0
        || initial_sp_offset % 16 != 0
        || external_entry_offset % 4 != 0
        || member_base_offset >= slot_span
        || initial_sp_offset <= member_base_offset
        || initial_sp_offset > slot_span
    {
        return Err(LedgerLayoutError::Range);
    }
    let slot_end = slot_base.checked_add(slot_span).ok_or(LedgerLayoutError::Range)?;
    let member_base = slot_base
        .checked_add(member_base_offset)
        .ok_or(LedgerLayoutError::Range)?;
    let next_pc = member_base
        .checked_add(external_entry_offset)
        .ok_or(LedgerLayoutError::Range)?;
    let user_sp = slot_base
        .checked_add(initial_sp_offset)
        .ok_or(LedgerLayoutError::Range)?;
    if next_pc < member_base || next_pc >= slot_end || user_sp > slot_end {
        return Err(LedgerLayoutError::Range);
    }
    Ok(RootUserContextV1 { next_pc, user_sp })
}

pub const MAX_IMPORTED_OBJECTS: usize = crate::wire::ledger::MAX_IMPORTED_OBJECTS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectMaterializationV1 {
    pub object_id: u32,
    pub host_object_handle: u32,
    pub source_span: u32,
    pub arena: ArenaRangeV1,
    pub logical_length: u32,
    pub writable: bool,
}

impl ObjectMaterializationV1 {
    #[inline]
    pub fn page_count(self) -> u32 {
        self.arena.len / PAGE_SIZE
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectTablePlan {
    pub objects: [ObjectMaterializationV1; MAX_IMPORTED_OBJECTS],
    pub count: u32,
}

impl ObjectTablePlan {
    #[inline]
    pub fn get(self, object_id: u32) -> Option<ObjectMaterializationV1> {
        if object_id >= self.count {
            return None;
        }
        Some(self.objects[object_id as usize])
    }
}

#[inline]
pub const fn effective_trace_level(stamped: u32) -> u32 {
    if stamped == 0 { TRACE_LEVEL_LINEAGE } else { stamped }
}

#[inline]
pub const fn module_trace_admitted(tx_level: u32, requirement: u32) -> bool {
    requirement == 0 || requirement <= effective_trace_level(tx_level)
}

const _: () = assert!(size_of::<GrantRecordV1>() == GRANT_RECORD_V1_SIZE);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_grant_row_layout_and_tags_are_stable() {
        let row = GrantRecordV1 {
            parent_grant_id: u32::MAX,
            object_id: 7,
            subject_kind: GRANT_SUBJECT_FRAME,
            subject_id: 9,
            rights: 3,
            status: 1,
            issued_by_frame_id: 4,
            policy_id: POLICY_ID_NONE,
            parent_action: GRANT_PARENT_NONE,
            ..GrantRecordV1::default()
        };
        assert_eq!(size_of_val(&row), GRANT_RECORD_V1_SIZE);
        assert_eq!(GRANT_SUBJECT_FRAME, 1);
        assert_eq!(GRANT_SUBJECT_DOMAIN, 2);
    }

    #[test]
    fn member_context_rejects_unaligned_or_out_of_slot_coordinates() {
        assert_eq!(
            plan_member_user_context(0x0800_0000, 0x0800_0000, 0x1000, 0x4000, 0x20),
            Ok(RootUserContextV1 {
                next_pc: 0x0800_1020,
                user_sp: 0x0800_4000,
            })
        );
        assert!(plan_member_user_context(0, 0x10000, 1, 0x4000, 0x20).is_err());
        assert!(plan_member_user_context(0, 0x10000, 0x1000, 0x10001, 0x20).is_err());
    }

    #[test]
    fn private_object_plan_capacity_tracks_the_selected_ledger() {
        assert_eq!(MAX_IMPORTED_OBJECTS, crate::wire::ledger::MAX_IMPORTED_OBJECTS);
        assert!(module_trace_admitted(0, TRACE_LEVEL_LINEAGE));
        assert!(!module_trace_admitted(TRACE_LEVEL_EFFECT, TRACE_LEVEL_LINEAGE));
    }
}
