//! Frozen Slot V1 control-page state observation wire.
//!
//! Guest stamps [`SlotFrameObserveV1`] beside [`crate::protocol::stable_v1::records::resource_ledger::ResourceLedgerV1`].
//! Host verifies: occupied SlotID bits match SlotState, and live binds match
//! RUNNING/SUSPENDED rows (no half-update: Running without a frame, or Free with
//! an Unfinished bind).

use crate::protocol::stable_v1::records::core::is_assigned_frame_id;
use crate::protocol::stable_v1::records::entry::GATE_CONTROL_PAGE_VA;
use crate::protocol::stable_v1::records::frame_history::{
    FRAME_HISTORY_MAGIC, FRAME_HISTORY_SLOT_CAP, FRAME_STATE_UNFINISHED, FrameHistoryV2,
};
use crate::protocol::stable_v1::records::resource_ledger::{
    RESOURCE_LEDGER_PAGE_OFFSET, ResourceLedgerV1, SlotStateV1,
};
use crate::protocol::stable_v1::records::slot::slot_allocator::pid_to_slot_id;

/// Wire magic `"SFO0"` (LE).
pub const SLOT_FRAME_OBSERVE_MAGIC: u32 = u32::from_le_bytes(*b"SFO0");
pub const SLOT_FRAME_OBSERVE_VERSION: u32 = 2;

/// Immediately after [`ResourceLedgerV1`] on the gate control page.
pub const SLOT_FRAME_OBSERVE_PAGE_OFFSET: u32 =
    RESOURCE_LEDGER_PAGE_OFFSET + ResourceLedgerV1::BYTE_LEN;

/// Control-page SlotState / occupancy snapshot (`SlotFrameObserveV1`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotFrameObserveV1 {
    pub magic: u32,
    pub version: u32,
    /// Paper SlotID bits from SlotState (`bit i` = pid `i+1` occupied).
    pub occupied_bits: u32,
    /// [`crate::protocol::stable_v1::records::slot::slot_allocator::SlotIdAllocator::occupied_bits`] mirror
    /// (`0` if unset).
    pub alloc_occupied_bits: u32,
    /// Per-pid SlotState (`slot_state[pid]`; pid 0 unused).
    pub slot_state: [u8; FRAME_HISTORY_SLOT_CAP],
    pub pad: [u8; 0],
}

impl SlotFrameObserveV1 {
    pub const BYTE_LEN: usize = core::mem::size_of::<Self>();

    #[inline]
    pub const fn control_page_address() -> u32 {
        GATE_CONTROL_PAGE_VA.wrapping_add(SLOT_FRAME_OBSERVE_PAGE_OFFSET)
    }

    #[inline]
    pub const fn empty() -> Self {
        Self {
            magic: SLOT_FRAME_OBSERVE_MAGIC,
            version: SLOT_FRAME_OBSERVE_VERSION,
            occupied_bits: 0,
            alloc_occupied_bits: 0,
            slot_state: [0; FRAME_HISTORY_SLOT_CAP],
            pad: [0; 0],
        }
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.magic == SLOT_FRAME_OBSERVE_MAGIC && self.version == SLOT_FRAME_OBSERVE_VERSION
    }
}

const _: () = assert!(SlotFrameObserveV1::BYTE_LEN == 48);
const _: () = assert!(FRAME_HISTORY_SLOT_CAP == 32);
const _: () = assert!(SLOT_FRAME_OBSERVE_PAGE_OFFSET == 0x328);
const _: () = assert!(SLOT_FRAME_OBSERVE_PAGE_OFFSET + SlotFrameObserveV1::BYTE_LEN as u32 <= 4096);

/// Occupied SlotID bitset from per-pid SlotState bytes.
#[inline]
pub fn occupied_bits_from_slot_states(slot_state: &[u8; FRAME_HISTORY_SLOT_CAP]) -> u32 {
    let mut bits = 0u32;
    let mut pid = 1u32;
    while pid < FRAME_HISTORY_SLOT_CAP as u32 {
        let st = SlotStateV1::from_u8(slot_state[pid as usize]).unwrap_or(SlotStateV1::Free);
        if st.is_occupied() {
            if let Some(slot) = pid_to_slot_id(pid) {
                if slot < 32 {
                    bits |= 1u32 << slot;
                }
            }
        }
        pid += 1;
    }
    bits
}

/// True when a Suite 2 Frame History snapshot and Slot observation form one
/// committed state: free slots have no live frame, occupied slots reference an
/// unfinished frame, and both occupancy bitsets agree.
pub fn committed_slot_frame_ok(hist: &FrameHistoryV2, obs: &SlotFrameObserveV1) -> bool {
    if hist.magic != FRAME_HISTORY_MAGIC || !obs.is_valid() {
        return false;
    }
    if occupied_bits_from_slot_states(&obs.slot_state) != obs.occupied_bits {
        return false;
    }
    if obs.alloc_occupied_bits != 0 && obs.alloc_occupied_bits != obs.occupied_bits {
        return false;
    }

    let frame_count = core::cmp::min(hist.frame_count as usize, hist.entries.len());
    let mut pid = 1usize;
    while pid < FRAME_HISTORY_SLOT_CAP {
        let state = SlotStateV1::from_u8(obs.slot_state[pid]).unwrap_or(SlotStateV1::Free);
        let frame_id = hist.slot_frame[pid];
        let bound = is_assigned_frame_id(frame_id);
        match state {
            SlotStateV1::Free => {
                if bound {
                    return false;
                }
            }
            SlotStateV1::Running | SlotStateV1::Suspended | SlotStateV1::Ready => {
                if !bound
                    || (frame_id as usize) >= frame_count
                    || hist.entries[frame_id as usize].final_state != FRAME_STATE_UNFINISHED
                {
                    return false;
                }
            }
            SlotStateV1::Preparing => {
                if bound
                    && ((frame_id as usize) >= frame_count
                        || hist.entries[frame_id as usize].final_state != FRAME_STATE_UNFINISHED)
                {
                    return false;
                }
            }
            SlotStateV1::Finalizing | SlotStateV1::Releasing => {
                if bound && (frame_id as usize) >= frame_count {
                    return false;
                }
            }
        }
        pid += 1;
    }
    true
}

const _: () = assert!(SlotFrameObserveV1::BYTE_LEN == 48);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::stable_v1::records::core::FRAME_ID_ROOT;
    use crate::protocol::stable_v1::records::frame_history::{
        FRAME_HISTORY_VERSION, FrameHistoryEntryV1,
    };

    #[test]
    fn accepts_a_committed_stable_root_snapshot() {
        let mut history = FrameHistoryV2::empty();
        history.magic = FRAME_HISTORY_MAGIC;
        history.version = FRAME_HISTORY_VERSION;
        history.frame_count = 1;
        history.next_frame_id = 1;
        history.entries[FRAME_ID_ROOT as usize] = FrameHistoryEntryV1 {
            parent_frame_id: u32::MAX,
            contract_handle: 1,
            entry_id: 0,
            final_state: FRAME_STATE_UNFINISHED,
        };
        history.slot_frame[1] = FRAME_ID_ROOT;

        let mut observe = SlotFrameObserveV1::empty();
        observe.slot_state[1] = SlotStateV1::Running as u8;
        observe.occupied_bits = 1;
        observe.alloc_occupied_bits = 1;

        assert!(committed_slot_frame_ok(&history, &observe));
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use crate::protocol::stable_v1::records::core::FRAME_ID_NONE;
    use crate::protocol::stable_v1::records::core::FRAME_ID_ROOT;
    use crate::protocol::stable_v1::records::frame_history::{
        FRAME_HISTORY_MAGIC, FRAME_HISTORY_VERSION, FRAME_STATE_RETURNED, FrameHistoryEntryV1,
    };
    use crate::protocol::stable_v1::records::slot_user_views::SLOT_USER_VIEWS_PAGE_OFFSET;

    fn hist_root_child_live() -> FrameHistoryV2 {
        let mut h = FrameHistoryV2::empty();
        h.magic = FRAME_HISTORY_MAGIC;
        h.version = FRAME_HISTORY_VERSION;
        h.frame_count = 2;
        h.next_frame_id = 2;
        h.entries[0] = FrameHistoryEntryV1 {
            parent_frame_id: FRAME_ID_NONE,
            contract_handle: 1,
            entry_id: 0,
            final_state: FRAME_STATE_UNFINISHED,
        };
        h.entries[1] = FrameHistoryEntryV1 {
            parent_frame_id: FRAME_ID_ROOT,
            contract_handle: 2,
            entry_id: 0,
            final_state: FRAME_STATE_UNFINISHED,
        };
        h.slot_frame[1] = FRAME_ID_ROOT;
        h.slot_frame[2] = 1;
        h
    }

    #[test]
    fn layout_and_va() {
        assert_eq!(
            SlotFrameObserveV1::control_page_address(),
            GATE_CONTROL_PAGE_VA + SLOT_FRAME_OBSERVE_PAGE_OFFSET
        );
        assert_eq!(SLOT_FRAME_OBSERVE_PAGE_OFFSET, 0x328);
        assert_eq!(
            SLOT_FRAME_OBSERVE_PAGE_OFFSET + SlotFrameObserveV1::BYTE_LEN as u32,
            SLOT_USER_VIEWS_PAGE_OFFSET,
            "SFO0 must end where SUVW starts (H2 magic clobber)"
        );
        let o = SlotFrameObserveV1::empty();
        assert!(o.is_valid());
    }

    #[test]
    fn activate_snapshot_ok() {
        let hist = hist_root_child_live();
        let mut obs = SlotFrameObserveV1::empty();
        obs.slot_state[1] = SlotStateV1::Suspended as u8;
        obs.slot_state[2] = SlotStateV1::Running as u8;
        obs.occupied_bits = occupied_bits_from_slot_states(&obs.slot_state);
        obs.alloc_occupied_bits = obs.occupied_bits;
        assert!(committed_slot_frame_ok(&hist, &obs));
        assert_eq!(obs.occupied_bits, 0b011);
    }

    #[test]
    fn half_update_running_without_bind_rejected() {
        let mut hist = hist_root_child_live();
        hist.slot_frame[2] = FRAME_ID_NONE;
        let mut obs = SlotFrameObserveV1::empty();
        obs.slot_state[1] = SlotStateV1::Suspended as u8;
        obs.slot_state[2] = SlotStateV1::Running as u8;
        obs.occupied_bits = occupied_bits_from_slot_states(&obs.slot_state);
        assert!(!committed_slot_frame_ok(&hist, &obs));
    }

    #[test]
    fn half_update_free_with_live_bind_rejected() {
        let hist = hist_root_child_live();
        let mut obs = SlotFrameObserveV1::empty();
        obs.slot_state[1] = SlotStateV1::Running as u8;
        obs.slot_state[2] = SlotStateV1::Free as u8;
        obs.occupied_bits = occupied_bits_from_slot_states(&obs.slot_state);
        assert!(!committed_slot_frame_ok(&hist, &obs));
    }

    #[test]
    fn root_finalizing_unbind_ok() {
        let mut hist = FrameHistoryV2::empty();
        hist.magic = FRAME_HISTORY_MAGIC;
        hist.version = FRAME_HISTORY_VERSION;
        hist.frame_count = 1;
        hist.next_frame_id = 1;
        hist.entries[0] = FrameHistoryEntryV1 {
            parent_frame_id: FRAME_ID_NONE,
            contract_handle: 1,
            entry_id: 0,
            final_state: FRAME_STATE_RETURNED,
        };
        let mut obs = SlotFrameObserveV1::empty();
        obs.slot_state[1] = SlotStateV1::Finalizing as u8;
        obs.occupied_bits = occupied_bits_from_slot_states(&obs.slot_state);
        obs.alloc_occupied_bits = obs.occupied_bits;
        assert!(committed_slot_frame_ok(&hist, &obs));
        assert_eq!(obs.occupied_bits, 0b001);
    }
}
