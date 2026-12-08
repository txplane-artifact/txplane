//! Frozen Resource Ledger V1 + SlotState (T3 §8.2 / T3-5 / T3-R1).
//!
//! Observable counters for KernelState: active depth, frames, slots in use,
//! per-call caps, and cumulative copied bytes. Slot states follow paper
//! `FREE | PREPARING | READY | RUNNING | SUSPENDED | FINALIZING | RELEASING`.
//! TxPlane kernel CrossDomain hot path visits PREPARING and READY explicitly (T3-R1);
//! parent suspends at child activate (not at rent, so prepare can still return errno).

use crate::protocol::stable_v1::records::entry::GATE_CONTROL_PAGE_VA;
use crate::protocol::stable_v1::records::pool::pool_user_return::POOL_USER_RETURN_MAX_DEPTH;

/// Derived storage bound; this is not an independent CALL admission limit.
pub const MAX_CALL_DEPTH: u32 = POOL_USER_RETURN_MAX_DEPTH;
/// Cumulative frames including root (== FrameHistory/Profile capacity).
/// Returning a child releases its slot but does not refund this capacity.
pub const MAX_FRAMES: u32 = super::super::resource_budget::FRAME_HISTORY_ROWS;
/// Address-space process slots (paper MaxSlots).
pub const MAX_SLOTS: u32 =
    crate::protocol::stable_v1::records::slot::slot_allocator::TXPLANE_DEMO_MAX_SLOTS;
/// Single CALL args description area (also used by EntryAbi).
pub const MAX_CALL_DATA_BYTES: u32 = super::super::resource_budget::CALL_BYTES;
/// Single RETURN / result capacity.
pub const MAX_RETURN_BYTES: u32 = super::super::resource_budget::RETURN_BYTES;
/// Actual child CALL/RETURN value bytes plus the root STAGE result copy.
/// Root transaction input, the envelope header and unused return reservations
/// do not consume this budget (OPT-010 round 1, resource-ledger family 4).
pub const MAX_COPIED_BYTES: u32 = super::super::resource_budget::COPIED_BYTES_PER_TX; // 1 MiB

/// Control-page stamp after FrameHistory (`+0x180`).
pub const RESOURCE_LEDGER_PAGE_OFFSET: u32 = 0x300;
pub const RESOURCE_LEDGER_MAGIC: u32 = u32::from_le_bytes(*b"RLGR");
/// Version 4 admits depth through slot rental; the 40-byte layout is unchanged.
/// Root input remains excluded from copied_bytes.
pub const RESOURCE_LEDGER_VERSION: u32 = 4;

/// Paper / TxPlane kernel slot lifecycle (T3 §3.4).
///
/// TxPlane kernel R1 (T3-R1) hot-path transitions (child CrossDomain):
/// `FREE → PREPARING → READY → RUNNING → RELEASING → FREE`.
/// Parent: `RUNNING → SUSPENDED` at child activate; `SUSPENDED → RUNNING` on R1 return.
/// Root boot: `FREE → RUNNING`; root end: `RUNNING → FINALIZING`.
/// Parent is **not** suspended at rent (prepare may still return errno to caller).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotStateV1 {
    Free = 0,
    Preparing = 1,
    Ready = 2,
    Running = 3,
    Suspended = 4,
    Finalizing = 5,
    Releasing = 6,
}

impl SlotStateV1 {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Free),
            1 => Some(Self::Preparing),
            2 => Some(Self::Ready),
            3 => Some(Self::Running),
            4 => Some(Self::Suspended),
            5 => Some(Self::Finalizing),
            6 => Some(Self::Releasing),
            _ => None,
        }
    }

    #[inline]
    pub const fn is_occupied(self) -> bool {
        !matches!(self, Self::Free)
    }
}

/// Whether `from → to` is a legal TxPlane kernel SlotState edge (T3-R1).
///
/// Same-state is always allowed (idempotent). Used by GK `debug_assert` and unit tests.
#[inline]
pub const fn slot_state_transition_allowed(from: SlotStateV1, to: SlotStateV1) -> bool {
    use SlotStateV1::*;
    if from as u8 == to as u8 {
        return true;
    }
    match (from, to) {
        // CrossDomain child
        (Free, Preparing) => true,
        (Preparing, Ready) => true,
        (Ready, Running) => true,
        (Preparing, Releasing) | (Ready, Releasing) | (Running, Releasing) => true,
        (Releasing, Free) => true,
        // Parent / root
        (Free, Running) => true, // root boot
        (Running, Suspended) => true,
        (Suspended, Running) => true,
        (Running, Finalizing) => true,
        _ => false,
    }
}

/// Kernel-mediated resource counters (not interpreter `gas_left`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResourceLedgerV1 {
    pub magic: u32,
    pub version: u32,
    /// Active call depth (OPRS mirror).
    pub active_depth: u32,
    /// Frames published so far (`<= MaxFrames`).
    pub frames_allocated: u32,
    /// Non-FREE user slots currently bound (`<= MaxSlots`).
    pub slots_in_use: u32,
    /// Cumulative ordinary bytes copied (CALL args + RETURN payloads).
    pub copied_bytes: u32,
    /// Cumulative RETURN payload bytes (subset of / peer to copied).
    pub return_bytes: u32,
    /// Last CALL `args_len` accepted (observability).
    pub last_call_data_bytes: u32,
    pub flags: u32,
    pub reserved: u32,
}

impl ResourceLedgerV1 {
    pub const BYTE_LEN: u32 = 40;

    #[inline]
    pub const fn control_page_address() -> u32 {
        GATE_CONTROL_PAGE_VA.wrapping_add(RESOURCE_LEDGER_PAGE_OFFSET)
    }

    #[inline]
    pub const fn empty() -> Self {
        Self {
            magic: RESOURCE_LEDGER_MAGIC,
            version: RESOURCE_LEDGER_VERSION,
            active_depth: 0,
            frames_allocated: 0,
            slots_in_use: 0,
            copied_bytes: 0,
            return_bytes: 0,
            last_call_data_bytes: 0,
            flags: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.magic == RESOURCE_LEDGER_MAGIC && self.version == RESOURCE_LEDGER_VERSION
    }
}

/// Pure checks against profile caps (used by GK + unit tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceLimitError {
    CallDepth,
    Frames,
    Slots,
    CallDataBytes,
    ReturnBytes,
    CopiedBytes,
}

/// Pre-CALL reservation: frames/slots/call_data/return cap + projected copy.
/// Active depth is observational; a new child must rent a real free slot.
#[inline]
pub fn check_call_limits(
    ledger: &ResourceLedgerV1,
    args_len: u32,
    ret_cap: u32,
    need_new_slot: bool,
) -> Result<(), ResourceLimitError> {
    if ledger.frames_allocated >= MAX_FRAMES {
        return Err(ResourceLimitError::Frames);
    }
    if need_new_slot && ledger.slots_in_use >= MAX_SLOTS {
        return Err(ResourceLimitError::Slots);
    }
    if args_len > MAX_CALL_DATA_BYTES {
        return Err(ResourceLimitError::CallDataBytes);
    }
    if ret_cap > MAX_RETURN_BYTES {
        return Err(ResourceLimitError::ReturnBytes);
    }
    let add = args_len;
    if ledger.copied_bytes.saturating_add(add) > MAX_COPIED_BYTES {
        return Err(ResourceLimitError::CopiedBytes);
    }
    Ok(())
}

/// Pre-RETURN: result length + projected cumulative copy.
#[inline]
pub fn check_return_limits(
    ledger: &ResourceLedgerV1,
    result_len: u32,
) -> Result<(), ResourceLimitError> {
    if result_len > MAX_RETURN_BYTES {
        return Err(ResourceLimitError::ReturnBytes);
    }
    if ledger.copied_bytes.saturating_add(result_len) > MAX_COPIED_BYTES {
        return Err(ResourceLimitError::CopiedBytes);
    }
    Ok(())
}

const _: () = assert!(core::mem::size_of::<ResourceLedgerV1>() == 40);
const _: () = assert!(RESOURCE_LEDGER_PAGE_OFFSET >= 0x180);
const _: () = assert!(RESOURCE_LEDGER_PAGE_OFFSET + ResourceLedgerV1::BYTE_LEN <= 4096);
const _: () = assert!(MAX_CALL_DEPTH > 0);
const _: () = assert!(MAX_FRAMES > 0);
const _: () = assert!(MAX_SLOTS > 0);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_limits_hit_caps() {
        let mut l = ResourceLedgerV1::empty();
        assert_eq!(l.version, 4);
        assert!(l.is_valid());
        for version in [0, 1, 2, 3, 5, u32::MAX] {
            assert!(!ResourceLedgerV1 { version, ..l }.is_valid());
        }
        assert!(!ResourceLedgerV1 { magic: 0, ..l }.is_valid());
        assert_eq!(
            MAX_FRAMES,
            crate::suite::stable_v1::frame_history::FRAME_HISTORY_CAPACITY as u32
        );
        assert!(check_call_limits(&l, 4, 4, true).is_ok());

        l.active_depth = MAX_CALL_DEPTH;
        assert!(check_call_limits(&l, 4, 4, true).is_ok());
        l.slots_in_use = MAX_SLOTS;
        assert_eq!(
            check_call_limits(&l, 4, 4, true),
            Err(ResourceLimitError::Slots)
        );
        l.slots_in_use = 0;
        l.active_depth = 0;

        l.frames_allocated = MAX_FRAMES - 1;
        assert!(check_call_limits(&l, 4, 4, true).is_ok());
        l.frames_allocated = MAX_FRAMES;
        assert_eq!(
            check_call_limits(&l, 4, 4, true),
            Err(ResourceLimitError::Frames)
        );
        l.frames_allocated = 0;

        l.slots_in_use = MAX_SLOTS;
        assert_eq!(
            check_call_limits(&l, 4, 4, true),
            Err(ResourceLimitError::Slots)
        );
        assert!(check_call_limits(&l, 4, 4, false).is_ok());
        l.slots_in_use = 0;

        assert_eq!(
            check_call_limits(&l, MAX_CALL_DATA_BYTES + 1, 4, true),
            Err(ResourceLimitError::CallDataBytes)
        );
        assert_eq!(
            check_call_limits(&l, 4, MAX_RETURN_BYTES + 1, true),
            Err(ResourceLimitError::ReturnBytes)
        );

        l.copied_bytes = MAX_COPIED_BYTES;
        assert_eq!(
            check_call_limits(&l, 4, 4, true),
            Err(ResourceLimitError::CopiedBytes)
        );
    }

    #[test]
    fn return_limits_hit_caps() {
        let mut l = ResourceLedgerV1::empty();
        assert!(check_return_limits(&l, 4).is_ok());
        assert_eq!(
            check_return_limits(&l, MAX_RETURN_BYTES + 1),
            Err(ResourceLimitError::ReturnBytes)
        );
        l.copied_bytes = MAX_COPIED_BYTES - 2;
        assert_eq!(
            check_return_limits(&l, 4),
            Err(ResourceLimitError::CopiedBytes)
        );
    }

    #[test]
    fn slot_state_occupied() {
        assert!(!SlotStateV1::Free.is_occupied());
        assert!(SlotStateV1::Running.is_occupied());
        assert!(SlotStateV1::Suspended.is_occupied());
        assert!(SlotStateV1::Releasing.is_occupied());
        assert_eq!(SlotStateV1::from_u8(3), Some(SlotStateV1::Running));
        assert_eq!(SlotStateV1::from_u8(99), None);
    }

    /// T3-R1: CrossDomain child path and parent suspend/resume edges.
    #[test]
    fn slot_state_cross_domain_path() {
        use SlotStateV1::*;
        assert!(slot_state_transition_allowed(Free, Preparing));
        assert!(slot_state_transition_allowed(Preparing, Ready));
        assert!(slot_state_transition_allowed(Ready, Running));
        assert!(slot_state_transition_allowed(Running, Releasing));
        assert!(slot_state_transition_allowed(Releasing, Free));
        assert!(slot_state_transition_allowed(Preparing, Releasing));
        assert!(slot_state_transition_allowed(Ready, Releasing));
        assert!(slot_state_transition_allowed(Running, Suspended));
        assert!(slot_state_transition_allowed(Suspended, Running));
        assert!(slot_state_transition_allowed(Free, Running));
        assert!(slot_state_transition_allowed(Running, Finalizing));
        // Illegal skips / backwards
        assert!(!slot_state_transition_allowed(Free, Ready));
        assert!(!slot_state_transition_allowed(Preparing, Running));
        assert!(!slot_state_transition_allowed(Free, Releasing));
        assert!(!slot_state_transition_allowed(Suspended, Free));
        assert!(!slot_state_transition_allowed(Finalizing, Running));
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;

    #[test]
    fn slot_limit_matches_the_active_demo_profile() {
        assert_eq!(MAX_SLOTS, 31);
        let mut ledger = ResourceLedgerV1::empty();
        ledger.slots_in_use = MAX_SLOTS;
        assert_eq!(
            check_call_limits(&ledger, 0, 0, true),
            Err(ResourceLimitError::Slots)
        );
        assert!(check_call_limits(&ledger, 0, 0, false).is_ok());
    }
}
