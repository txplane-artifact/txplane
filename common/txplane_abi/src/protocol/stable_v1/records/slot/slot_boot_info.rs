//! Frozen Slot V1 per-process boot block.
//!
//! Distinct from [`crate::protocol::stable_v1::records::abi_image::AbiBootInfoV1`] at the ABI reservation base
//! and from process **pcb**
//! ([`crate::protocol::stable_v1::records::pool::pool_process::PoolProcessPcb`]).

use crate::protocol::stable_v1::records::layout::PoolLayoutProfile;
use crate::protocol::stable_v1::records::pool::pool_layout::{
    POOL_SLOT_BOOT_SIZE, POOL_USER_PID_MIN, initial_sp_for_profile, process_slot_base_for_profile,
    slot_image_base_for_profile,
};
use crate::protocol::stable_v1::records::pool::pool_process::POOL_PARENT_PID_ROOT;

/// Wire magic for [`SlotBootInfo`]. On-guest tag `"PBI0"` (little-endian).
pub const POOL_SLOT_BOOT_MAGIC: u32 = u32::from_le_bytes(*b"PBI0");
pub const POOL_SLOT_BOOT_WIRE_VERSION: u32 = 1;

/// Per-process boot parameters in the first 64 KiB of each process slot.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotBootInfo {
    pub magic: u32,
    pub version: u32,
    pub pid: u32,
    pub parent_pid: u32,
    pub entry_pc: u32,
    pub initial_sp: u32,
    pub image_base: u32,
    pub shared_addr: u32,
    pub shared_len: u32,
    /// [`crate::protocol::stable_v1::records::pool::pool_soft_syscall::SHARED_PERM_READ`] /
    /// [`crate::protocol::stable_v1::records::pool::pool_soft_syscall::SHARED_PERM_WRITE`] when set by shared spawn.
    pub shared_permissions: u32,
    pub reserved: [u32; 53],
}

const _: () = assert!(core::mem::size_of::<SlotBootInfo>() <= POOL_SLOT_BOOT_SIZE as usize);

impl Default for SlotBootInfo {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            pid: 0,
            parent_pid: 0,
            entry_pc: 0,
            initial_sp: 0,
            image_base: 0,
            shared_addr: 0,
            shared_len: 0,
            shared_permissions: 0,
            reserved: [0; 53],
        }
    }
}

impl SlotBootInfo {
    /// Address of this process's slot boot block for the given layout profile.
    pub const fn address_for_profile(profile: PoolLayoutProfile, pid: u32) -> u32 {
        process_slot_base_for_profile(profile, pid)
    }

    /// Address when the slot base is already known.
    pub const fn address_at_slot(slot_base: u32) -> u32 {
        slot_base
    }
}

/// Returns whether `info` is a stamped slot boot block.
#[inline]
pub const fn is_valid_slot_boot_info(info: &SlotBootInfo) -> bool {
    info.magic == POOL_SLOT_BOOT_MAGIC && info.version == POOL_SLOT_BOOT_WIRE_VERSION
}

/// Builds a placeholder slot boot block (spawn path will overwrite before user entry).
pub const fn default_slot_boot_info(
    profile: PoolLayoutProfile,
    pid: u32,
    entry_pc: u32,
) -> SlotBootInfo {
    let parent_pid = if pid == POOL_USER_PID_MIN {
        POOL_PARENT_PID_ROOT
    } else if pid > POOL_USER_PID_MIN {
        pid - 1
    } else {
        POOL_PARENT_PID_ROOT
    };
    SlotBootInfo {
        magic: POOL_SLOT_BOOT_MAGIC,
        version: POOL_SLOT_BOOT_WIRE_VERSION,
        pid,
        parent_pid,
        entry_pc,
        initial_sp: initial_sp_for_profile(profile, pid),
        image_base: slot_image_base_for_profile(profile, pid),
        shared_addr: 0,
        shared_len: 0,
        shared_permissions: 0,
        reserved: [0; 53],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::stable_v1::records::layout::PoolLayoutProfile;
    use crate::protocol::stable_v1::records::pool::pool_layout::{
        POOL_SLOT_IMAGE_OFFSET, gk_process_slot_base, initial_sp_for_profile,
        slot_image_base_for_profile,
    };

    #[test]
    fn slot_boot_info_fits_in_slot_prefix() {
        assert!(core::mem::size_of::<SlotBootInfo>() <= POOL_SLOT_BOOT_SIZE as usize);
        assert_eq!(POOL_SLOT_IMAGE_OFFSET, POOL_SLOT_BOOT_SIZE);
    }

    #[test]
    fn default_boot_info_addresses_gk_spawn() {
        let info = default_slot_boot_info(PoolLayoutProfile::GkSpawn, 1, 0x4001_0100);
        assert!(is_valid_slot_boot_info(&info));
        assert_eq!(
            info.image_base,
            slot_image_base_for_profile(PoolLayoutProfile::GkSpawn, 1)
        );
        assert_eq!(
            info.initial_sp,
            initial_sp_for_profile(PoolLayoutProfile::GkSpawn, 1)
        );
        assert_eq!(
            info.image_base,
            gk_process_slot_base(1) + POOL_SLOT_IMAGE_OFFSET
        );
    }
}
