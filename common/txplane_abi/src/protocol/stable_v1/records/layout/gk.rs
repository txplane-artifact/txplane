//! Frozen Layout V1 GkSpawn virtual-address layout (T2-ASP paper slots @ `0`).

use super::shared::{
    POOL_PROCESS_SLOT_COUNT, POOL_PROCESS_SLOT_STRIDE, POOL_SLOT_IMAGE_OFFSET,
    POOL_SLOT_INITIAL_SP_DELTA, is_valid_user_pid, user_pid_to_slot_index,
};

/// First GkSpawn process slot (`pid` 1) — paper `user_arena_base`.
pub const GK_PROCESS_SLOT_BASE: u32 = 0x0000_0000;
/// Exclusive end of the TxPlane kernel **published** pid table window (`POOL_PROCESS_SLOT_COUNT` slots).
///
/// Paper `object_arena_base` may be higher (unused VA between table depth and MaxSlots).
pub const GK_PROCESS_SLOT_END_EXCLUSIVE: u32 =
    GK_PROCESS_SLOT_BASE + POOL_PROCESS_SLOT_COUNT * POOL_PROCESS_SLOT_STRIDE;

/// Base VA of the GkSpawn slot for `pid` (`1` .. `31`).
#[inline]
pub const fn gk_process_slot_base(pid: u32) -> u32 {
    GK_PROCESS_SLOT_BASE + user_pid_to_slot_index(pid).saturating_mul(POOL_PROCESS_SLOT_STRIDE)
}

/// ELF / `.text` load base inside a GkSpawn process slot.
#[inline]
pub const fn gk_slot_image_base(pid: u32) -> u32 {
    gk_process_slot_base(pid).saturating_add(POOL_SLOT_IMAGE_OFFSET)
}

/// Exclusive end of the GkSpawn slot for `pid`.
#[inline]
pub const fn gk_slot_end(pid: u32) -> u32 {
    gk_process_slot_base(pid).saturating_add(POOL_PROCESS_SLOT_STRIDE)
}

/// Initial user stack pointer at the top of the GkSpawn slot.
#[inline]
pub const fn gk_initial_sp_for_slot(pid: u32) -> u32 {
    gk_slot_end(pid).saturating_sub(POOL_SLOT_INITIAL_SP_DELTA)
}

/// Returns whether `entry` lies in the canonical GkSpawn slot for `pid`.
#[inline]
pub const fn gk_entry_in_slot(pid: u32, entry: u32) -> bool {
    if !is_valid_user_pid(pid) {
        return false;
    }
    let start = gk_process_slot_base(pid);
    entry >= start && entry < gk_slot_end(pid)
}

/// Returns whether `base` lies in the published GkSpawn process slot region.
#[inline]
pub const fn gk_is_user_lib_base(base: u64) -> bool {
    if base > u32::MAX as u64 {
        return false;
    }
    let base = base as u32;
    base >= GK_PROCESS_SLOT_BASE && base < GK_PROCESS_SLOT_END_EXCLUSIVE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gk_process_slots_at_zero() {
        assert_eq!(gk_process_slot_base(1), 0x0000_0000);
        assert_eq!(gk_process_slot_base(2), 0x0100_0000);
        assert_eq!(gk_process_slot_base(3), 0x0200_0000);
        assert_eq!(gk_process_slot_base(10), 0x0900_0000);
        assert_eq!(gk_process_slot_base(31), 0x1E00_0000);
        assert_eq!(gk_slot_end(31), 0x1F00_0000);
        assert_eq!(gk_slot_end(31), GK_PROCESS_SLOT_END_EXCLUSIVE);
        assert_eq!(gk_slot_image_base(1), 0x0001_0000);
        assert_eq!(
            gk_initial_sp_for_slot(1),
            POOL_PROCESS_SLOT_STRIDE - POOL_SLOT_INITIAL_SP_DELTA
        );
    }

    #[test]
    fn gk_slot_region_bounds() {
        assert!(gk_entry_in_slot(1, gk_slot_image_base(1)));
        assert!(gk_entry_in_slot(31, gk_slot_end(31) - 1));
        assert!(!gk_entry_in_slot(32, gk_slot_image_base(32)));
        assert!(!gk_is_user_lib_base(GK_PROCESS_SLOT_END_EXCLUSIVE as u64));
        assert!(gk_is_user_lib_base(0x0001_0000));
        assert!(!gk_is_user_lib_base(0xF800_0000)); // object arena
        assert!(!gk_is_user_lib_base(0xFC00_0000)); // kernel
    }
}
