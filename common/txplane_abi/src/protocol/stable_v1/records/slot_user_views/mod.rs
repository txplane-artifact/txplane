//! Frozen Slot User Views V1 host-readable snapshot.
//!
//! The interpreter stamps this on every committed MEMORY bring-up / retire. After a child
//! RETURN, `view_id[SlotID]` is 0 and `last_destroyed_view_id` is the retired id
//! (never reused in-transaction). Host smoke reads this page; CONTEXT / MEMORY
//! against the retired id must fail while the interpreter table is still live.

use crate::protocol::stable_v1::records::layout::shared::POOL_PROCESS_SLOT_COUNT;
use crate::protocol::stable_v1::records::slot::slot_frame_observe::{
    SLOT_FRAME_OBSERVE_PAGE_OFFSET, SlotFrameObserveV1,
};

use crate::protocol::stable_v1::records::entry::GATE_CONTROL_PAGE_VA;

/// Wire magic `"SUVW"` (LE).
pub const SLOT_USER_VIEWS_MAGIC: u32 = u32::from_le_bytes(*b"SUVW");
/// Snapshot ABI version.
pub const SLOT_USER_VIEWS_VERSION: u32 = 2;

/// Immediately after [`SlotFrameObserveV1`] (`SFO0` @ ledger end `0x328`, 48 B → `0x358`).
/// Hardcoding `0x340` overlapped SFO0 and clobbered `"SUVW"` on root STAGE.
pub const SLOT_USER_VIEWS_PAGE_OFFSET: u32 =
    SLOT_FRAME_OBSERVE_PAGE_OFFSET + SlotFrameObserveV1::BYTE_LEN as u32;

/// One row per logical SlotID (`pid - 1` for the current GK pid mapping).
pub const SLOT_USER_VIEWS_CAP: usize = POOL_PROCESS_SLOT_COUNT as usize;

/// Control-page observation of committed interpreter views plus last G4 DESTROY.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotUserViewsV1 {
    pub magic: u32,
    pub version: u32,
    /// Most recent `DESTROY` view id (`0` if none this transaction).
    pub last_destroyed_view_id: u32,
    /// Pid whose view was last destroyed (`0` if none).
    pub last_destroyed_pid: u32,
    /// Live User view per slot index; `0` = none / released.
    pub view_id: [u32; SLOT_USER_VIEWS_CAP],
}

impl SlotUserViewsV1 {
    pub const BYTE_LEN: usize = core::mem::size_of::<Self>();

    #[inline]
    pub const fn control_page_address() -> u32 {
        GATE_CONTROL_PAGE_VA.wrapping_add(SLOT_USER_VIEWS_PAGE_OFFSET)
    }

    #[inline]
    pub const fn empty() -> Self {
        Self {
            magic: SLOT_USER_VIEWS_MAGIC,
            version: SLOT_USER_VIEWS_VERSION,
            last_destroyed_view_id: 0,
            last_destroyed_pid: 0,
            view_id: [0; SLOT_USER_VIEWS_CAP],
        }
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.magic == SLOT_USER_VIEWS_MAGIC && self.version == SLOT_USER_VIEWS_VERSION
    }

    /// View id for user `pid` (`1..`), or `0` if out of range / none.
    #[inline]
    pub const fn view_for_pid(self, pid: u32) -> u32 {
        if pid == 0 || (pid as usize) > SLOT_USER_VIEWS_CAP {
            return 0;
        }
        self.view_id[(pid as usize) - 1]
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN {
            return None;
        }
        let word = |offset: usize| {
            u32::from_le_bytes(
                bytes[offset..offset + 4]
                    .try_into()
                    .expect("word bounds checked"),
            )
        };
        let mut value = Self::empty();
        value.magic = word(0);
        value.version = word(4);
        value.last_destroyed_view_id = word(8);
        value.last_destroyed_pid = word(12);
        for (index, view) in value.view_id.iter_mut().enumerate() {
            *view = word(16 + index * 4);
        }
        value.is_valid().then_some(value)
    }

    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        for (index, value) in [
            self.magic,
            self.version,
            self.last_destroyed_view_id,
            self.last_destroyed_pid,
        ]
        .into_iter()
        .chain(self.view_id)
        .enumerate()
        {
            let offset = index * 4;
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }
}

const _: () = assert!(
    SLOT_USER_VIEWS_PAGE_OFFSET
        == SLOT_FRAME_OBSERVE_PAGE_OFFSET + SlotFrameObserveV1::BYTE_LEN as u32
);
const _: () = assert!(SLOT_USER_VIEWS_PAGE_OFFSET == 0x358);
const _: () = assert!(SLOT_USER_VIEWS_PAGE_OFFSET + SlotUserViewsV1::BYTE_LEN as u32 <= 4096);
const _: () = assert!(core::mem::size_of::<SlotUserViewsV1>() == 16 + 4 * SLOT_USER_VIEWS_CAP);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_pid_index() {
        assert_eq!(SLOT_USER_VIEWS_PAGE_OFFSET, 0x358);
        assert_eq!(
            SlotUserViewsV1::control_page_address(),
            GATE_CONTROL_PAGE_VA + SLOT_USER_VIEWS_PAGE_OFFSET
        );
        let mut s = SlotUserViewsV1::empty();
        assert!(s.is_valid());
        s.view_id[1] = 7;
        assert_eq!(s.view_for_pid(2), 7);
        assert_eq!(s.view_for_pid(0), 0);
    }
}
