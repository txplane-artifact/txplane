//! Frozen Pool V1 copy-spawn parameter wire.

use crate::protocol::stable_v1::records::layout::PoolLayoutProfile;
use crate::protocol::stable_v1::records::pool::pool_layout::process_slot_base_for_profile;

/// Wire magic for [`PoolSpawnArgs`]. On-guest tag `"PAS0"` (little-endian).
pub const POOL_SPAWN_ARGS_MAGIC: u32 = u32::from_le_bytes(*b"PAS0");

/// Guest kernel copies parent args to `process_slot_base_for_profile(child) + offset`.
pub const POOL_SPAWN_ARGS_SLOT_OFFSET: u32 = 0x80;

/// Size of [`PoolSpawnArgs`] for range checks.
pub const POOL_SPAWN_ARGS_SIZE: u32 = core::mem::size_of::<PoolSpawnArgs>() as u32;

/// Parameter-passing payload (Copy spawn; no shared-memory IPC).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolSpawnArgs {
    pub magic: u32,
    pub addend: u32,
    pub reserved: [u32; 6],
}

impl PoolSpawnArgs {
    pub const fn new(addend: u32) -> Self {
        Self {
            magic: POOL_SPAWN_ARGS_MAGIC,
            addend,
            reserved: [0; 6],
        }
    }

    pub const fn is_valid(self) -> bool {
        self.magic == POOL_SPAWN_ARGS_MAGIC
    }
}

/// Destination VA for copied spawn args in `child_pid`'s slot.
#[inline]
pub const fn spawn_args_address_for_profile(profile: PoolLayoutProfile, child_pid: u32) -> u32 {
    process_slot_base_for_profile(profile, child_pid).wrapping_add(POOL_SPAWN_ARGS_SLOT_OFFSET)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::stable_v1::records::layout::PoolLayoutProfile;
    use crate::protocol::stable_v1::records::pool::pool_layout::{
        gk_process_slot_base, slot_image_base_for_profile,
    };

    #[test]
    fn spawn_args_layout_and_slot_address() {
        assert_eq!(POOL_SPAWN_ARGS_SIZE, 32);
        assert_eq!(
            spawn_args_address_for_profile(PoolLayoutProfile::GkSpawn, 2),
            gk_process_slot_base(2) + POOL_SPAWN_ARGS_SLOT_OFFSET
        );
        let args = PoolSpawnArgs::new(10);
        assert!(args.is_valid());
        let _ = slot_image_base_for_profile(PoolLayoutProfile::GkSpawn, 1);
    }
}
