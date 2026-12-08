//! Frozen Pool V1 aliases over the active Layout V1 geometry.
//!
//! The former ClassicDl/prelink address map has no executable implementation. Its wire
//! discriminant is decoded by [`PoolLayoutProfile`] only as a rejected tombstone.

pub use crate::protocol::stable_v1::records::layout::{
    GK_PROCESS_SLOT_BASE, GK_PROCESS_SLOT_END_EXCLUSIVE, PoolLayoutProfile,
    abi_boot_flags_for_profile, abi_boot_layout_flags, active_slot_image_base,
    entry_in_slot_for_profile, gk_entry_in_slot, gk_initial_sp_for_slot, gk_is_user_lib_base,
    gk_process_slot_base, gk_slot_end, gk_slot_image_base, initial_sp_for_profile,
    process_slot_base_for_profile, process_slot_region_base_for_profile,
    process_slot_region_end_for_profile, profile_from_abi_boot_flags,
    resident_pid_from_slot_image_base, slot_end_for_profile, slot_image_base_for_profile,
};

pub use crate::protocol::stable_v1::records::layout::shared::{
    POOL_ABI_RESERVATION_BASE, POOL_ABI_RESERVATION_END_EXCLUSIVE, POOL_ABI_RESERVATION_SIZE,
    POOL_KERNEL_BASE, POOL_KERNEL_END_EXCLUSIVE, POOL_KERNEL_ENTRY, POOL_KERNEL_ENTRY_OFFSET,
    POOL_KERNEL_RESERVE, POOL_PROCESS_SLOT_COUNT, POOL_PROCESS_SLOT_STRIDE, POOL_SLOT_BOOT_SIZE,
    POOL_SLOT_IMAGE_OFFSET, POOL_SLOT_INITIAL_SP_DELTA, POOL_SLOT_IO_OFFSET, POOL_SLOT_IO_SIZE,
    POOL_USER_PID_INIT, POOL_USER_PID_MAX, POOL_USER_PID_MIN, PoolLayoutError,
    check_dso_base_allowed, check_pt_load_allowed, is_valid_user_pid,
    kernel_region_end_exclusive_u64, overlaps_kernel_region, user_pid_to_slot_index,
    validate_library_slot,
};

pub const POOL_PROCESS_SLOT_BASE: u32 = GK_PROCESS_SLOT_BASE;
pub const POOL_PROCESS_SLOT_END_EXCLUSIVE: u32 = GK_PROCESS_SLOT_END_EXCLUSIVE;

#[inline]
pub const fn slot_image_base(pid: u32) -> u32 {
    gk_slot_image_base(pid)
}

#[inline]
pub const fn slot_end(pid: u32) -> u32 {
    gk_slot_end(pid)
}

#[inline]
pub const fn initial_sp_for_slot(pid: u32) -> u32 {
    gk_initial_sp_for_slot(pid)
}

#[inline]
pub const fn entry_in_process_slot(pid: u32, entry: u32) -> bool {
    gk_entry_in_slot(pid, entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_use_gk_spawn_layout() {
        assert_eq!(gk_process_slot_base(1), 0x0000_0000);
        assert_eq!(slot_image_base(1), 0x0001_0000);
        assert_eq!(POOL_PROCESS_SLOT_BASE, 0x0000_0000);
        assert_eq!(
            slot_image_base_for_profile(PoolLayoutProfile::GkSpawn, 1),
            slot_image_base(1)
        );
    }

    #[test]
    fn classic_dl_tombstone_has_no_addresses() {
        assert_eq!(
            slot_image_base_for_profile(PoolLayoutProfile::ClassicDl, 1),
            0
        );
        assert_eq!(
            process_slot_base_for_profile(PoolLayoutProfile::ClassicDl, 1),
            0
        );
        assert!(!entry_in_slot_for_profile(
            PoolLayoutProfile::ClassicDl,
            1,
            0x7801_0000
        ));
    }
}
