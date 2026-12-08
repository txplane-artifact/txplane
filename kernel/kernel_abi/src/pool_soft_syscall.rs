// SPDX-License-Identifier: MPL-2.0

//! Retired F2Pre numbers retained as inert kernel-internal tags.
//!
//! There is deliberately no guest `ecall` API in this compatibility crate.
//! USER code enters TxPlane kernel through formal KCALLs; these values are only stable
//! performance tags, trusted metadata permission bits, and internal error codes.

/// Historical copy-spawn tag used by kernel performance records.
pub const SYS_SPAWN: u32 = 0;
/// Historical shared-spawn tag used by kernel performance records.
pub const SYS_SPAWN_SHARED: u32 = 1;
/// Historical return tag used by kernel performance records.
pub const SYS_EXIT: u32 = 2;

/// Stable `ENOENT` value for an unknown trusted catalog entry.
pub const POOL_SYSCALL_ENOENT: i32 = -2;
/// Stable `EBUSY` value for an active slot.
pub const POOL_SYSCALL_EBUSY: i32 = -16;
/// Stable `EINVAL` value for invalid trusted slot metadata.
pub const POOL_SYSCALL_EINVAL: i32 = -22;
/// Stable `ENOSPC` value for deterministic slot exhaustion.
pub const POOL_SYSCALL_ENOSPC: i32 = -28;

/// Shared-region read permission bit stored in trusted metadata.
pub const SHARED_PERM_READ: u32 = 1;
/// Shared-region write permission bit stored in trusted metadata.
pub const SHARED_PERM_WRITE: u32 = 2;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_numbers_are_data_tags_only() {
        assert_eq!((SYS_SPAWN, SYS_SPAWN_SHARED, SYS_EXIT), (0, 1, 2));
        assert_eq!((SHARED_PERM_READ, SHARED_PERM_WRITE), (1, 2));
    }
}
