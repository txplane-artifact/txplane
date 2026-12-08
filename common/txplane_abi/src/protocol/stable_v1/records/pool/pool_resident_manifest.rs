//! Frozen Pool V1 resident-id → deploy-pid manifest.

use crate::protocol::stable_v1::records::pool::pool_layout::POOL_ABI_RESERVATION_BASE;

/// Wire magic for [`PoolResidentManifest`]. On-guest tag `"PRM0"` (little-endian).
pub const POOL_RESIDENT_MANIFEST_MAGIC: u32 = u32::from_le_bytes(*b"PRM0");
pub const POOL_RESIDENT_MANIFEST_WIRE_VERSION: u32 = 0;
/// Below user-return frame stack (`0x240` + 5×32); see
/// [`crate::protocol::stable_v1::records::pool::pool_user_return`].
pub const POOL_RESIDENT_MANIFEST_OFFSET: u32 = 0x300;
pub const POOL_RESIDENT_MANIFEST_MAX_ENTRIES: usize = 16;

/// One row: FNV-1a hash of `resident_id` → deploy pid or contract id.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolResidentManifestEntry {
    pub id_hash: u32,
    /// Static bare deploy: resident **pid** (2..N).
    /// Dynamic on-demand (Plan B): logical **contract_id** for `SYS_SPAWN_BY_ID`.
    pub deploy_pid: u32,
}

/// Guest-visible manifest written by the host before GK boot.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolResidentManifest {
    pub magic: u32,
    pub version: u32,
    pub entry_count: u32,
    pub root_pid: u32,
    pub entries: [PoolResidentManifestEntry; POOL_RESIDENT_MANIFEST_MAX_ENTRIES],
}

impl Default for PoolResidentManifest {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            entry_count: 0,
            root_pid: 0,
            entries: [PoolResidentManifestEntry::default(); POOL_RESIDENT_MANIFEST_MAX_ENTRIES],
        }
    }
}

impl PoolResidentManifest {
    /// Returns the fixed VA of the manifest in the ABI reservation.
    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE + POOL_RESIDENT_MANIFEST_OFFSET
    }

    /// Returns whether `magic` / `version` / `entry_count` are in range.
    #[inline]
    pub const fn is_valid(self) -> bool {
        self.magic == POOL_RESIDENT_MANIFEST_MAGIC
            && self.version == POOL_RESIDENT_MANIFEST_WIRE_VERSION
            && self.entry_count as usize <= POOL_RESIDENT_MANIFEST_MAX_ENTRIES
    }

    /// Looks up deploy pid by `resident_id` string (FNV-1a); trusts host-stamped table.
    #[inline]
    pub fn deploy_pid_for_id(self, resident_id: &str) -> Option<u32> {
        self.deploy_pid_for_hash(fnv1a_resident_id(resident_id))
    }

    /// Looks up deploy pid by precomputed FNV-1a `id_hash`.
    #[inline]
    pub fn deploy_pid_for_hash(self, id_hash: u32) -> Option<u32> {
        let count = (self.entry_count as usize).min(POOL_RESIDENT_MANIFEST_MAX_ENTRIES);
        for index in 0..count {
            let entry = self.entries[index];
            if entry.id_hash == id_hash {
                return Some(entry.deploy_pid);
            }
        }
        None
    }
}

/// FNV-1a 32-bit over UTF-8 bytes (host + contract + orch catalog must share this).
#[inline]
pub const fn fnv1a_bytes(bytes: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    let mut index = 0usize;
    while index < bytes.len() {
        hash ^= bytes[index] as u32;
        hash = hash.wrapping_mul(0x0100_0193);
        index += 1;
    }
    hash
}

/// FNV-1a 32-bit over UTF-8 `resident_id` (host + contract must share this).
#[inline]
pub const fn fnv1a_resident_id(resident_id: &str) -> u32 {
    fnv1a_bytes(resident_id.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a_micro_ids_stable() {
        assert_eq!(fnv1a_resident_id("micro_a"), fnv1a_resident_id("micro_a"));
        assert_ne!(fnv1a_resident_id("micro_a"), fnv1a_resident_id("micro_b"));
    }

    #[test]
    fn manifest_lookup_roundtrip() {
        let mut manifest = PoolResidentManifest::default();
        manifest.magic = POOL_RESIDENT_MANIFEST_MAGIC;
        manifest.version = POOL_RESIDENT_MANIFEST_WIRE_VERSION;
        manifest.entry_count = 2;
        manifest.entries[0] = PoolResidentManifestEntry {
            id_hash: fnv1a_resident_id("micro_b"),
            deploy_pid: 2,
        };
        manifest.entries[1] = PoolResidentManifestEntry {
            id_hash: fnv1a_resident_id("micro_d"),
            deploy_pid: 4,
        };
        assert_eq!(manifest.deploy_pid_for_id("micro_b"), Some(2));
        assert_eq!(manifest.deploy_pid_for_id("micro_d"), Some(4));
        assert_eq!(manifest.deploy_pid_for_id("micro_c"), None);
    }
}
