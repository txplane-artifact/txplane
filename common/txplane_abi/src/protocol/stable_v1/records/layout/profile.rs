//! Frozen Layout V1 profile selection and derived address helpers.
//!
//! `GkSpawn` remains for the guest-kernel bootstrap geography; `TxPlane` derives every
//! address from [`super::gate::ADDRESS_SPACE_PROFILE_V1`]. The retired ClassicDl wire
//! discriminant remains a non-executable tombstone.

use super::{gk::*, shared::*, txplane::*};

/// Returns whether `slot_index` is in `0..POOL_PROCESS_SLOT_COUNT` (0-based index).
#[inline]
pub const fn is_valid_slot_index(slot_index: u32) -> bool {
    slot_index < POOL_PROCESS_SLOT_COUNT
}

/// 0-based slot index → GkSpawn region base VA (`0` == pid 1 @ [`GK_PROCESS_SLOT_BASE`]).
#[inline]
pub const fn pool_slot_base(slot_index: u32) -> u32 {
    GK_PROCESS_SLOT_BASE.saturating_add(slot_index.saturating_mul(POOL_PROCESS_SLOT_STRIDE))
}

/// Exclusive end VA for a 0-based slot index.
#[inline]
pub const fn pool_slot_end(slot_index: u32) -> u32 {
    pool_slot_base(slot_index).saturating_add(POOL_PROCESS_SLOT_STRIDE)
}

/// Memory layout profile for the 4 GiB execution pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum PoolLayoutProfile {
    /// Retired ClassicDl discriminant. Decoding is retained; address helpers reject it.
    ClassicDl = 0,
    /// Guest-kernel spawn: slots @ `0x4000`, no system-lib mapping on the GK path.
    GkSpawn = 1,
    /// TxPlane: slots tile the frozen profile's user arena; no pool literals.
    TxPlane = 2,
}

/// `AbiBootInfoV1.abi_boot_flags` layout profile bits.
pub mod abi_boot_layout_flags {
    pub const POOL_LAYOUT_PROFILE_MASK: u32 = 0x0000_000F;
    pub const POOL_LAYOUT_CLASSIC_DL: u32 = 0;
    pub const POOL_LAYOUT_GK_SPAWN: u32 = 1;
    pub const POOL_LAYOUT_TXPLANE: u32 = 2;
    /// Plan B: disk-backed path registry; dependency slots empty at deploy; load on spawn.
    pub const POOL_LAYOUT_DYNAMIC_ON_DEMAND: u32 = 1 << 4;
}

/// Returns true when deploy used dynamic on-demand loading (Plan B).
#[inline]
pub const fn is_dynamic_on_demand(flags: u32) -> bool {
    (flags & abi_boot_layout_flags::POOL_LAYOUT_DYNAMIC_ON_DEMAND) != 0
}

/// Parses [`PoolLayoutProfile`] from guest boot flags.
#[inline]
pub const fn profile_from_abi_boot_flags(flags: u32) -> PoolLayoutProfile {
    match flags & abi_boot_layout_flags::POOL_LAYOUT_PROFILE_MASK {
        abi_boot_layout_flags::POOL_LAYOUT_GK_SPAWN => PoolLayoutProfile::GkSpawn,
        abi_boot_layout_flags::POOL_LAYOUT_TXPLANE => PoolLayoutProfile::TxPlane,
        _ => PoolLayoutProfile::ClassicDl,
    }
}

/// Encodes [`PoolLayoutProfile`] into `AbiBootInfoV1.abi_boot_flags`.
#[inline]
pub const fn abi_boot_flags_for_profile(profile: PoolLayoutProfile) -> u32 {
    match profile {
        PoolLayoutProfile::ClassicDl => abi_boot_layout_flags::POOL_LAYOUT_CLASSIC_DL,
        PoolLayoutProfile::GkSpawn => abi_boot_layout_flags::POOL_LAYOUT_GK_SPAWN,
        PoolLayoutProfile::TxPlane => abi_boot_layout_flags::POOL_LAYOUT_TXPLANE,
    }
}

/// Profile-dispatch: ELF load base for `pid`.
#[inline]
pub const fn slot_image_base_for_profile(profile: PoolLayoutProfile, pid: u32) -> u32 {
    match profile {
        PoolLayoutProfile::ClassicDl => 0,
        PoolLayoutProfile::GkSpawn => gk_slot_image_base(pid),
        PoolLayoutProfile::TxPlane => txplane_image_base(pid),
    }
}

/// Profile-dispatch load base (alias for [`slot_image_base_for_profile`]).
#[inline]
pub const fn active_slot_image_base(profile: PoolLayoutProfile, pid: u32) -> u32 {
    slot_image_base_for_profile(profile, pid)
}

/// O(1) reverse map from canonical slot image base to resident pid (no PCB read).
#[inline]
pub const fn resident_pid_from_slot_image_base(
    profile: PoolLayoutProfile,
    image_base: u32,
) -> Option<u32> {
    let region_base = process_slot_region_base_for_profile(profile);
    let region_end = process_slot_region_end_for_profile(profile);
    if image_base < region_base.wrapping_add(POOL_SLOT_IMAGE_OFFSET) || image_base >= region_end {
        return None;
    }
    let offset = image_base
        .wrapping_sub(region_base)
        .wrapping_sub(POOL_SLOT_IMAGE_OFFSET);
    if offset % POOL_PROCESS_SLOT_STRIDE != 0 {
        return None;
    }
    let slot_index = offset / POOL_PROCESS_SLOT_STRIDE;
    let pid = slot_index.saturating_add(POOL_USER_PID_INIT);
    if !is_valid_user_pid(pid) {
        return None;
    }
    if slot_image_base_for_profile(profile, pid) != image_base {
        return None;
    }
    Some(pid)
}

/// Deprecated alias for [`slot_image_base_for_profile`].
#[deprecated(note = "use slot_image_base_for_profile")]
#[inline]
pub const fn target_slot_image_base(profile: PoolLayoutProfile, pid: u32) -> u32 {
    slot_image_base_for_profile(profile, pid)
}

/// Profile-dispatch: process slot base VA.
#[inline]
pub const fn process_slot_base_for_profile(profile: PoolLayoutProfile, pid: u32) -> u32 {
    match profile {
        PoolLayoutProfile::ClassicDl => 0,
        PoolLayoutProfile::GkSpawn => gk_process_slot_base(pid),
        PoolLayoutProfile::TxPlane => txplane_process_slot_base(pid),
    }
}

/// Profile-dispatch: exclusive slot end VA.
#[inline]
pub const fn slot_end_for_profile(profile: PoolLayoutProfile, pid: u32) -> u32 {
    match profile {
        PoolLayoutProfile::ClassicDl => 0,
        PoolLayoutProfile::GkSpawn => gk_slot_end(pid),
        PoolLayoutProfile::TxPlane => txplane_slot_end_of(pid),
    }
}

/// Profile-dispatch: initial user stack pointer for `pid`.
#[inline]
pub const fn initial_sp_for_profile(profile: PoolLayoutProfile, pid: u32) -> u32 {
    match profile {
        PoolLayoutProfile::ClassicDl => 0,
        PoolLayoutProfile::GkSpawn => gk_initial_sp_for_slot(pid),
        PoolLayoutProfile::TxPlane => txplane_initial_sp(pid),
    }
}

/// Returns whether `entry` lies in the profile slot window for `pid`.
#[inline]
pub const fn entry_in_slot_for_profile(profile: PoolLayoutProfile, pid: u32, entry: u32) -> bool {
    match profile {
        PoolLayoutProfile::ClassicDl => false,
        PoolLayoutProfile::GkSpawn => gk_entry_in_slot(pid, entry),
        PoolLayoutProfile::TxPlane => txplane_entry_in_slot(pid, entry),
    }
}

/// Exclusive end of the profile process-slot region (all pids).
#[inline]
pub const fn process_slot_region_end_for_profile(profile: PoolLayoutProfile) -> u32 {
    match profile {
        PoolLayoutProfile::ClassicDl => 0,
        PoolLayoutProfile::GkSpawn => GK_PROCESS_SLOT_END_EXCLUSIVE,
        PoolLayoutProfile::TxPlane => TXPLANE_PROCESS_SLOT_END_EXCLUSIVE,
    }
}

/// Base of the profile process-slot region (pid 1 slot base).
#[inline]
pub const fn process_slot_region_base_for_profile(profile: PoolLayoutProfile) -> u32 {
    match profile {
        PoolLayoutProfile::ClassicDl => 0,
        PoolLayoutProfile::GkSpawn => GK_PROCESS_SLOT_BASE,
        PoolLayoutProfile::TxPlane => TXPLANE_PROCESS_SLOT_BASE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_on_demand_seal_bit_defined() {
        let dynamic = abi_boot_layout_flags::POOL_LAYOUT_DYNAMIC_ON_DEMAND;
        assert_ne!(dynamic, 0);
        assert_eq!(
            dynamic & abi_boot_layout_flags::POOL_LAYOUT_PROFILE_MASK,
            0,
            "dynamic-on-demand must not overlap profile mask"
        );
        let flags = abi_boot_flags_for_profile(PoolLayoutProfile::GkSpawn) | dynamic;
        assert!(super::is_dynamic_on_demand(flags));
        assert!(!super::is_dynamic_on_demand(abi_boot_flags_for_profile(
            PoolLayoutProfile::GkSpawn
        )));
    }

    #[test]
    fn abi_boot_layout_flags_roundtrip() {
        assert_eq!(
            profile_from_abi_boot_flags(abi_boot_flags_for_profile(PoolLayoutProfile::GkSpawn)),
            PoolLayoutProfile::GkSpawn
        );
        assert_eq!(profile_from_abi_boot_flags(1), PoolLayoutProfile::GkSpawn);
        assert_eq!(profile_from_abi_boot_flags(0), PoolLayoutProfile::ClassicDl);
    }

    #[test]
    fn gk_spawn_load_bases_paper_asp() {
        assert_eq!(
            slot_image_base_for_profile(PoolLayoutProfile::GkSpawn, 1),
            0x0001_0000
        );
        assert_eq!(
            slot_image_base_for_profile(PoolLayoutProfile::GkSpawn, 2),
            0x0101_0000
        );
        assert_eq!(
            slot_image_base_for_profile(PoolLayoutProfile::GkSpawn, 3),
            0x0201_0000
        );
        assert_eq!(
            slot_image_base_for_profile(PoolLayoutProfile::ClassicDl, 1),
            0
        );
    }

    #[test]
    fn resident_pid_from_gk_slot_image_base() {
        assert_eq!(
            resident_pid_from_slot_image_base(PoolLayoutProfile::GkSpawn, 0x0101_0000),
            Some(2)
        );
        assert_eq!(
            resident_pid_from_slot_image_base(PoolLayoutProfile::GkSpawn, 0xF801_0000),
            None
        );
        assert_eq!(
            resident_pid_from_slot_image_base(PoolLayoutProfile::ClassicDl, 0x7801_0000),
            None
        );
    }

    #[test]
    fn profile_dispatch_slot_bounds() {
        assert_eq!(
            process_slot_base_for_profile(PoolLayoutProfile::GkSpawn, 1),
            0x0000_0000
        );
        assert_eq!(
            process_slot_region_end_for_profile(PoolLayoutProfile::GkSpawn),
            GK_PROCESS_SLOT_END_EXCLUSIVE
        );
        assert_eq!(
            process_slot_base_for_profile(PoolLayoutProfile::ClassicDl, 1),
            0
        );
    }
}
