//! Frozen Pool V1 contract-path registry (Plan B dynamic on-demand).
//!
//! Lives in **Host process memory** only; not mapped into the guest pool.
//! Phase 0 freezes wire layout; Phase 1 populates from `*.map.yaml` / env / dir scan.

/// Maximum path-registry rows (Phase 0 wire freeze).
pub const POOL_CONTRACT_PATH_REGISTRY_MAX_ENTRIES: usize = 128;

/// Empty / invalid `contract_id` sentinel.
pub const POOL_CONTRACT_ID_EMPTY: u32 = 0xFFFF_FFFF;

/// One registry row: logical contract identity and static load target pid.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolContractPathEntry {
    /// Logical contract id (`0` = root harness contract when used).
    pub contract_id: u32,
    /// FNV-1a of UTF-8 resident name (e.g. `"micro_b"`); `0` when unused.
    pub resident_name_hash: u32,
    /// Static `*.pool.elf` must load to this pid (`2`..`10` for dependencies).
    pub fixed_pid: u32,
}

/// Host path table for pool contracts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolContractPathRegistry {
    pub entry_count: u32,
    pub entries: [PoolContractPathEntry; POOL_CONTRACT_PATH_REGISTRY_MAX_ENTRIES],
}

impl Default for PoolContractPathRegistry {
    fn default() -> Self {
        Self {
            entry_count: 0,
            entries: [PoolContractPathEntry::default(); POOL_CONTRACT_PATH_REGISTRY_MAX_ENTRIES],
        }
    }
}

impl PoolContractPathRegistry {
    /// Returns `fixed_pid` for `contract_id`, if present.
    #[inline]
    pub fn fixed_pid_for_contract(self, contract_id: u32) -> Option<u32> {
        let count = (self.entry_count as usize).min(POOL_CONTRACT_PATH_REGISTRY_MAX_ENTRIES);
        for index in 0..count {
            let row = self.entries[index];
            if row.contract_id == contract_id && row.fixed_pid != 0 {
                return Some(row.fixed_pid);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    #[test]
    fn registry_wire_layout() {
        assert_eq!(size_of::<PoolContractPathEntry>(), 12);
        assert_eq!(align_of::<PoolContractPathEntry>(), 4);
        assert!(
            size_of::<PoolContractPathRegistry>()
                >= POOL_CONTRACT_PATH_REGISTRY_MAX_ENTRIES * size_of::<PoolContractPathEntry>()
        );
        let registry = PoolContractPathRegistry::default();
        assert_eq!(registry.entry_count, 0);
        assert_eq!(registry.fixed_pid_for_contract(1), None);
    }

    #[test]
    fn registry_fixed_pid_lookup() {
        let mut registry = PoolContractPathRegistry::default();
        registry.entry_count = 1;
        registry.entries[0] = PoolContractPathEntry {
            contract_id: 1,
            resident_name_hash: 0x1234,
            fixed_pid: 2,
        };
        assert_eq!(registry.fixed_pid_for_contract(1), Some(2));
        assert_eq!(registry.fixed_pid_for_contract(2), None);
    }
}
