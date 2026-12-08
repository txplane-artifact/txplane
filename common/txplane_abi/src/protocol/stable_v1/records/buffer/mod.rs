//! Frozen Buffer V1 top-level range checks for TxPlane kernel (T1 → 2).
//!
//! Levels:
//! - **Wrap-only** ([`valid_range`]): no `ptr+len` wrap; `len==0` does not dereference.
//! - **C1 TxPlane kernel** ([`txplane_top_level_buffers_ok`]): wrap + buffer fully inside the
//!   PC-derived logical user slot **or** the ABI reservation.
//! - **C2 / tech point 2**: when `active_memory_view ≠ 0`, interpreter consults the
//!   MemoryView span table (R/W). Table ops live in [`crate::protocol::stable_v1::records::view`] + simulator
//!   `cycle/memory_view.rs` (Phase D0–D1). Access-path enforcement is D2+.

use crate::protocol::stable_v1::records::layout::{
    GK_PROCESS_SLOT_BASE, GK_PROCESS_SLOT_END_EXCLUSIVE, POOL_ABI_RESERVATION_BASE,
    POOL_ABI_RESERVATION_END_EXCLUSIVE, POOL_PROCESS_SLOT_STRIDE,
};

/// Returns whether `[ptr, ptr+len)` is a non-wrapping half-open range.
///
/// Permission / mapping checks are **not** done here. TxPlane kernel adds C1 slot/ABI
/// heuristics via [`txplane_top_level_buffers_ok`]; full ValidRange is tech point 2.
#[inline]
pub const fn valid_range(ptr: u32, len: u32) -> bool {
    if len == 0 {
        return true;
    }
    match ptr.checked_add(len) {
        Some(end) => end >= ptr,
        None => false,
    }
}

/// Returns whether `[ptr, ptr+len)` lies entirely in `[win_lo, win_hi)`.
#[inline]
pub const fn range_fully_in(ptr: u32, len: u32, win_lo: u32, win_hi: u32) -> bool {
    if len == 0 {
        return true;
    }
    let Some(end) = ptr.checked_add(len) else {
        return false;
    };
    ptr >= win_lo && end <= win_hi && win_lo < win_hi
}

/// PC-derived GkSpawn slot window `[lo, hi)`, or `None` if `pc` is outside user slots.
#[inline]
pub const fn txplane_active_slot_window(pc: u32) -> Option<(u32, u32)> {
    if pc < GK_PROCESS_SLOT_BASE || pc >= GK_PROCESS_SLOT_END_EXCLUSIVE {
        return None;
    }
    let off = pc - GK_PROCESS_SLOT_BASE;
    let idx = off / POOL_PROCESS_SLOT_STRIDE;
    let lo = GK_PROCESS_SLOT_BASE + idx * POOL_PROCESS_SLOT_STRIDE;
    let hi = lo + POOL_PROCESS_SLOT_STRIDE;
    Some((lo, hi))
}

/// C1: non-empty buffer must sit in the active logical slot (from `pc`) or ABI reservation.
///
/// When `pc` is not in the user-slot region, only the ABI reservation is accepted
/// (no cross-slot guess). Wrap safety is required first.
#[inline]
pub const fn txplane_buffer_region_ok(pc: u32, ptr: u32, len: u32) -> bool {
    if len == 0 {
        return true;
    }
    if !valid_range(ptr, len) {
        return false;
    }
    if range_fully_in(
        ptr,
        len,
        POOL_ABI_RESERVATION_BASE,
        POOL_ABI_RESERVATION_END_EXCLUSIVE,
    ) {
        return true;
    }
    if let Some((lo, hi)) = txplane_active_slot_window(pc) {
        return range_fully_in(ptr, len, lo, hi);
    }
    false
}

/// TxPlane kernel top-level `(A0,A1)` + `(A2,A3)` check: wrap + C1 slot/ABI heuristic.
#[inline]
pub const fn txplane_top_level_buffers_ok(pc: u32, a0: u32, a1: u32, a2: u32, a3: u32) -> bool {
    txplane_buffer_region_ok(pc, a0, a1) && txplane_buffer_region_ok(pc, a2, a3)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_rejected() {
        assert!(valid_range(0, 0));
        assert!(valid_range(100, 10));
        assert!(!valid_range(u32::MAX - 4, 16));
    }

    #[test]
    fn active_slot_from_pc() {
        assert_eq!(
            txplane_active_slot_window(0x0001_0000),
            Some((0x0000_0000, 0x0100_0000))
        );
        assert_eq!(
            txplane_active_slot_window(0x0100_0100),
            Some((0x0100_0000, 0x0200_0000))
        );
        assert_eq!(txplane_active_slot_window(0xFC00_2000), None); // SoftTrap / kernel
        assert_eq!(txplane_active_slot_window(0xF800_0000), None); // object arena
    }

    #[test]
    fn buffer_cannot_cross_the_new_slot_boundary() {
        let pc = 0x0001_0000;
        assert!(txplane_buffer_region_ok(pc, 0x00FF_FFFC, 4));
        assert!(!txplane_buffer_region_ok(pc, 0x00FF_FFFC, 5));
        assert!(!txplane_buffer_region_ok(pc, 0x0100_0000, 1));
        assert_eq!(
            txplane_active_slot_window(0x0100_0000),
            Some((0x0100_0000, 0x0200_0000))
        );
        assert_eq!(
            txplane_active_slot_window(0x0A00_0000),
            Some((0x0A00_0000, 0x0B00_0000))
        );
        assert_eq!(
            txplane_active_slot_window(0x1EFF_FFFF),
            Some((0x1E00_0000, 0x1F00_0000))
        );
        assert_eq!(txplane_active_slot_window(0x1F00_0000), None);
    }

    #[test]
    fn c1_allows_active_slot_and_abi() {
        let pc = 0x0001_0100;
        // Current slot stack / I/O-ish
        assert!(txplane_buffer_region_ok(pc, 0x00FF_F000, 0x100));
        // ABI reservation (PCB / seal)
        assert!(txplane_buffer_region_ok(
            pc,
            POOL_ABI_RESERVATION_BASE + 0x1000,
            0x40
        ));
        // Other user slot — reject
        assert!(!txplane_buffer_region_ok(pc, 0x0100_1000, 0x40));
        // Kernel SoftTrap (outside ABI) — reject
        assert!(!txplane_buffer_region_ok(pc, 0xFC00_2000, 0x40));
        // Wrap — reject
        assert!(!txplane_buffer_region_ok(pc, u32::MAX - 8, 32));
        // Empty always ok
        assert!(txplane_buffer_region_ok(pc, 0, 0));
    }

    #[test]
    fn c1_pc_outside_slots_only_abi() {
        let pc = 0xFC00_2000; // SoftTrap / no slot
        assert!(txplane_buffer_region_ok(pc, POOL_ABI_RESERVATION_BASE, 16));
        assert!(!txplane_buffer_region_ok(pc, 0x0001_1000, 16));
    }

    #[test]
    fn top_level_pair() {
        let pc = 0x0001_0000;
        assert!(txplane_top_level_buffers_ok(
            pc,
            0x0001_1000,
            64,
            0x00FF_E000,
            32
        ));
        assert!(!txplane_top_level_buffers_ok(
            pc,
            0x0001_1000,
            64,
            0x0100_1000, // child slot
            32
        ));
    }
}
