//! Versioned, actual-length Frame History wire V3 host-readable snapshot.
//!
//! Guest kernel stamps [`FrameHistoryV2`] on the kernel-owned metadata page before halt.
//! Smoke / host tooling can verify monotonic `FrameID`s and ancestry without
//! parsing guest BSS.

use crate::protocol::stable_v1::records::core::{FRAME_ID_NONE, FrameID};
use crate::protocol::stable_v1::records::layout::gate::KERNEL_METADATA_PAGE_VA;

/// Wire magic `"FRMH"` (LE).
pub const FRAME_HISTORY_MAGIC: u32 = u32::from_le_bytes(*b"FRMH");
/// Snapshot ABI version.
pub const FRAME_HISTORY_VERSION: u32 = 3;

/// Byte offset within the metadata page (after
/// [`TermSummaryV1`](crate::protocol::stable_v1::records::term::TermSummaryV1) @ `+0x100`).
pub const FRAME_HISTORY_PAGE_OFFSET: u32 = 0x180;

/// Cumulative published frames per transaction: root FrameID 0 plus 64 children.
/// Shared capacity for Profile resource limits, Kernel allocation/admission,
/// and host history. RETURN does not reclaim rows; same-domain direct calls do
/// not allocate FrameIDs. Simultaneous depth is admitted by the active-slot budget.
pub const FRAME_HISTORY_CAPACITY: usize = crate::configuration::FRAME_HISTORY_ROWS as usize;

/// Slot-bind array length: indices `0..=POOL_USER_PID_MAX` (`pid0` unused).
pub const FRAME_HISTORY_SLOT_CAP: usize =
    crate::protocol::stable_v1::records::resource_budget::ACTIVE_SLOTS as usize + 1;

/// Wire `final_state` for [`FrameHistoryEntryV1`].
pub const FRAME_STATE_UNFINISHED: u32 = 0;
pub const FRAME_STATE_RETURNED: u32 = 1;
pub const FRAME_STATE_FAILED: u32 = 2;

/// One append-only frame row (stable identity; no `SlotID`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHistoryEntryV1 {
    pub parent_frame_id: FrameID,
    /// Catalog `target_id` until Manifest `ContractHandle` is formalized.
    pub contract_handle: u32,
    pub entry_id: u32,
    pub final_state: u32,
}

impl FrameHistoryEntryV1 {
    pub const EMPTY: Self = Self {
        parent_frame_id: FRAME_ID_NONE,
        contract_handle: 0,
        entry_id: 0,
        final_state: FRAME_STATE_UNFINISHED,
    };
}

/// Metadata-page frame history block (`FrameHistoryV2`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHistoryV2 {
    pub magic: u32,
    pub version: u32,
    /// Number of frames ever published, including root (`0..=CAPACITY`).
    pub frame_count: u32,
    /// Next monotonic id (== `frame_count` when healthy).
    pub next_frame_id: u32,
    pub flags: u32,
    /// Exact published size, including slot bindings and only assigned rows.
    pub byte_len: u32,
    /// `slot_frame[pid]` residency bind; free / unbound = [`FRAME_ID_NONE`].
    pub slot_frame: [FrameID; FRAME_HISTORY_SLOT_CAP],
    pub entries: [FrameHistoryEntryV1; FRAME_HISTORY_CAPACITY],
}

impl FrameHistoryV2 {
    pub const BYTE_LEN: usize = core::mem::size_of::<Self>();
    pub const HEADER_LEN: usize = 24 + FRAME_HISTORY_SLOT_CAP * 4;

    pub const fn encoded_len(count: u32) -> Option<u32> {
        if count > FRAME_HISTORY_CAPACITY as u32 {
            return None;
        }
        Some(Self::HEADER_LEN as u32 + count * 16)
    }

    /// Validate the fixed prefix before any count-derived memory read.
    pub fn header_count(bytes: &[u8]) -> Option<u32> {
        let word = |i: usize| {
            Some(u32::from_le_bytes(
                bytes.get(i * 4..i * 4 + 4)?.try_into().ok()?,
            ))
        };
        let count = word(2)?;
        (word(0)? == FRAME_HISTORY_MAGIC
            && word(1)? == FRAME_HISTORY_VERSION
            && word(3)? == count
            && word(4)? == 0
            && word(5)? == Self::encoded_len(count)?)
        .then_some(count)
    }

    #[inline]
    pub const fn metadata_page_address() -> u32 {
        KERNEL_METADATA_PAGE_VA.wrapping_add(FRAME_HISTORY_PAGE_OFFSET)
    }

    /// Source spelling retained; the snapshot is never on the control page.
    pub const fn control_page_address() -> u32 {
        Self::metadata_page_address()
    }

    #[inline]
    pub const fn empty() -> Self {
        Self {
            magic: FRAME_HISTORY_MAGIC,
            version: FRAME_HISTORY_VERSION,
            frame_count: 0,
            next_frame_id: 0,
            flags: 0,
            byte_len: Self::HEADER_LEN as u32,
            entries: [FrameHistoryEntryV1::EMPTY; FRAME_HISTORY_CAPACITY],
            slot_frame: [FRAME_ID_NONE; FRAME_HISTORY_SLOT_CAP],
        }
    }
}

const _: () = assert!(core::mem::size_of::<FrameHistoryEntryV1>() == 16);
const _: () = assert!(FRAME_HISTORY_PAGE_OFFSET >= 0x118);
const _: () = assert!(
    FRAME_HISTORY_PAGE_OFFSET + FrameHistoryV2::BYTE_LEN as u32
        <= crate::protocol::stable_v1::records::ledger::GRANT_AUTHORITY_SNAPSHOT_PAGE_OFFSET
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_va() {
        assert_eq!(
            FrameHistoryV2::control_page_address(),
            KERNEL_METADATA_PAGE_VA + FRAME_HISTORY_PAGE_OFFSET
        );
        assert_eq!(FrameHistoryV2::BYTE_LEN, 1192);
        assert_eq!(core::mem::offset_of!(FrameHistoryV2, slot_frame), 24);
        assert_eq!(
            core::mem::offset_of!(FrameHistoryV2, entries),
            FrameHistoryV2::HEADER_LEN
        );
        let h = FrameHistoryV2::empty();
        assert_eq!(h.magic, FRAME_HISTORY_MAGIC);
        assert_eq!(h.slot_frame[1], FRAME_ID_NONE);
    }
}

#[cfg(test)]
mod placement_tests {
    use super::*;

    #[test]
    fn snapshot_lives_on_metadata_page() {
        assert_eq!(
            FrameHistoryV2::metadata_page_address(),
            KERNEL_METADATA_PAGE_VA + FRAME_HISTORY_PAGE_OFFSET
        );
    }
}
