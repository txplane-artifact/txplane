//! Frozen Layout V1 TxPlane slot geography.
//!
//! Every address derives from the frozen [`ADDRESS_SPACE_PROFILE_V1`]: slots tile
//! the user arena at `user_arena_base + slot_index * slot_span` (T2 §5.4), and
//! a slot spans exactly `slot_span` bytes so `stack_top = S + slot_span` (§4.2).
//!
//! This profile carries no absolute literal of its own. The `GkSpawn` and
//! `ClassicDl` profiles keep the pool platform's geography untouched.

use super::gate::{
    ADDRESS_SPACE_PROFILE_V1, TXPLANE_SLOT_IMAGE_OFFSET, txplane_slot_end, txplane_slot_image_base,
    txplane_slot_initial_sp,
};

use super::shared::{POOL_PROCESS_SLOT_COUNT, is_valid_user_pid, user_pid_to_slot_index};

/// First slot of the user arena (`pid` 1).
pub const TXPLANE_PROCESS_SLOT_BASE: u32 = ADDRESS_SPACE_PROFILE_V1.user_arena_base;
/// Exclusive end of the slots this profile hands out.
pub const TXPLANE_PROCESS_SLOT_END_EXCLUSIVE: u32 =
    TXPLANE_PROCESS_SLOT_BASE + POOL_PROCESS_SLOT_COUNT * ADDRESS_SPACE_PROFILE_V1.slot_span;

/// Per-slot I/O plane, one page below the slot top (orch GET/PUT staging).
pub const TXPLANE_SLOT_IO_SIZE: u32 = 0x0000_1000;
pub const TXPLANE_SLOT_IO_OFFSET: u32 =
    ADDRESS_SPACE_PROFILE_V1.slot_span - 2 * TXPLANE_SLOT_IO_SIZE;

const _: () = assert!(POOL_PROCESS_SLOT_COUNT <= ADDRESS_SPACE_PROFILE_V1.max_slots());
const _: () =
    assert!(TXPLANE_PROCESS_SLOT_END_EXCLUSIVE <= ADDRESS_SPACE_PROFILE_V1.object_arena_base);
const _: () = assert!(TXPLANE_SLOT_IO_OFFSET > TXPLANE_SLOT_IMAGE_OFFSET);

/// Base VA of the slot for `pid` (`1` .. [`POOL_PROCESS_SLOT_COUNT`]).
#[inline]
pub const fn txplane_process_slot_base(pid: u32) -> u32 {
    match ADDRESS_SPACE_PROFILE_V1.slot_base(user_pid_to_slot_index(pid)) {
        Some(base) => base,
        None => TXPLANE_PROCESS_SLOT_BASE,
    }
}

/// ELF / `.text` load base inside the slot for `pid`.
#[inline]
pub const fn txplane_image_base(pid: u32) -> u32 {
    match txplane_slot_image_base(user_pid_to_slot_index(pid)) {
        Some(base) => base,
        None => TXPLANE_PROCESS_SLOT_BASE + TXPLANE_SLOT_IMAGE_OFFSET,
    }
}

/// Exclusive end of the slot for `pid`, which is also its `stack_top`.
#[inline]
pub const fn txplane_slot_end_of(pid: u32) -> u32 {
    match txplane_slot_end(user_pid_to_slot_index(pid)) {
        Some(end) => end,
        None => TXPLANE_PROCESS_SLOT_BASE + ADDRESS_SPACE_PROFILE_V1.slot_span,
    }
}

/// Initial user stack pointer at the top of the slot for `pid`.
#[inline]
pub const fn txplane_initial_sp(pid: u32) -> u32 {
    match txplane_slot_initial_sp(user_pid_to_slot_index(pid)) {
        Some(sp) => sp,
        None => TXPLANE_PROCESS_SLOT_BASE,
    }
}

/// Per-slot I/O plane base for `pid`.
#[inline]
pub const fn txplane_slot_io_base(pid: u32) -> u32 {
    txplane_process_slot_base(pid) + TXPLANE_SLOT_IO_OFFSET
}

/// Whether `entry` lies inside the slot for `pid`.
#[inline]
pub const fn txplane_entry_in_slot(pid: u32, entry: u32) -> bool {
    if !is_valid_user_pid(pid) {
        return false;
    }
    entry >= txplane_process_slot_base(pid) && entry < txplane_slot_end_of(pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Slots must tile the arena with no gap or overlap, and the mask CFI must
    /// accept exactly one slot per base.
    #[test]
    fn slots_tile_the_user_arena() {
        let span = ADDRESS_SPACE_PROFILE_V1.slot_span;
        assert_eq!(txplane_process_slot_base(1), TXPLANE_PROCESS_SLOT_BASE);
        for pid in 1..=POOL_PROCESS_SLOT_COUNT {
            let base = txplane_process_slot_base(pid);
            assert_eq!(base & ADDRESS_SPACE_PROFILE_V1.slot_mask(), 0);
            assert_eq!(txplane_slot_end_of(pid), base + span);
            assert_eq!(txplane_image_base(pid), base + TXPLANE_SLOT_IMAGE_OFFSET);
            assert!(txplane_entry_in_slot(pid, txplane_image_base(pid)));
            assert!(!txplane_entry_in_slot(pid, base + span));
            assert!(txplane_initial_sp(pid) < base + span);
            assert_eq!(txplane_initial_sp(pid) % 16, 0);
            let io = txplane_slot_io_base(pid);
            assert!(io >= txplane_image_base(pid) && io + TXPLANE_SLOT_IO_SIZE < base + span);
        }
        // Adjacent slots meet exactly.
        assert_eq!(txplane_slot_end_of(1), txplane_process_slot_base(2));
    }
}
