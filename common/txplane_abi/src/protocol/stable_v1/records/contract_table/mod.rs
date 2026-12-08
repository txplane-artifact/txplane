//! The stable suite's single ContractTable retains 24-byte member rows and zero-based DomainIDs.
use crate::protocol::stable_v1::records::domain::domain_catalog::DOMAIN_CATALOG_MAX_ENTRIES;
/// Wire magic `"CTT0"` (little-endian).
pub const CONTRACT_TABLE_MAGIC: u32 = u32::from_le_bytes(*b"CTT0");
pub const CONTRACT_TABLE_VERSION: u32 = 1;

/// Separate from the active-slot PCB and handoff arrays.
pub const CONTRACT_TABLE_OFFSET: u32 =
    crate::protocol::stable_v1::records::layout::shared::CONTRACT_DIRECTORY_OFFSET;

/// Max rows (matches DomainCatalog capacity for the thin 1:1 mapping).
pub const CONTRACT_TABLE_MAX_ENTRIES: usize = DOMAIN_CATALOG_MAX_ENTRIES;

/// Primary / default export [`EntryID`] for a contract handle (paper ExportTable row 0).
pub const ENTRY_ID_PRIMARY: u32 = 0;

/// Invalid / absent contract handle (paper `INVALID_CONTRACT_HANDLE`).
pub const CONTRACT_HANDLE_INVALID: u32 = 0xffff_ffff;

/// Returns whether `handle` is the paper invalid sentinel.
#[inline]
pub const fn is_invalid_contract_handle(handle: u32) -> bool {
    handle == CONTRACT_HANDLE_INVALID
}

/// One stamped contract row (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContractTableEntryV1 {
    /// User-visible transaction-local handle.
    pub contract_handle: u32,
    /// User-visible entry id for this row (`0` = primary).
    pub entry_id: u32,
    /// Internal DomainCatalog key (legacy `target_id`); not a user CALL address.
    pub target_id: u32,
    pub domain_id: u32,
    pub deploy_pid: u32,
    pub member_index: u32,
}

impl ContractTableEntryV1 {
    pub const BYTE_LEN: u32 = 24;
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContractTableV1 {
    pub magic: u32,
    pub version: u32,
    pub entry_count: u32,
    pub root_contract_handle: u32,
    pub entries: [ContractTableEntryV1; CONTRACT_TABLE_MAX_ENTRIES],
}

impl Default for ContractTableV1 {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            entry_count: 0,
            root_contract_handle: 0,
            entries: [ContractTableEntryV1::default(); CONTRACT_TABLE_MAX_ENTRIES],
        }
    }
}

impl ContractTableV1 {
    pub const BYTE_LEN: u32 =
        16 + ContractTableEntryV1::BYTE_LEN * CONTRACT_TABLE_MAX_ENTRIES as u32;

    #[inline]
    pub const fn reservation_address() -> u32 {
        crate::protocol::stable_v1::records::layout::shared::POOL_ABI_RESERVATION_BASE
            + CONTRACT_TABLE_OFFSET
    }

    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.magic == CONTRACT_TABLE_MAGIC
            && self.version == CONTRACT_TABLE_VERSION
            && (self.entry_count as usize) <= CONTRACT_TABLE_MAX_ENTRIES
            && self.entry_count > 0
    }

    pub fn from_entries(root_contract_handle: u32, entries: &[ContractTableEntryV1]) -> Self {
        let mut out = Self::default();
        if entries.is_empty() || entries.len() > CONTRACT_TABLE_MAX_ENTRIES {
            return out;
        }
        out.magic = CONTRACT_TABLE_MAGIC;
        out.version = CONTRACT_TABLE_VERSION;
        out.root_contract_handle = root_contract_handle;
        let count = entries.len().min(CONTRACT_TABLE_MAX_ENTRIES);
        out.entry_count = count as u32;
        out.entries[..count].copy_from_slice(&entries[..count]);
        out
    }

    pub fn from_domain_catalog(
        catalog: &crate::protocol::stable_v1::records::domain::domain_catalog::DomainCatalogV1,
    ) -> Self {
        if !catalog.is_valid() {
            return Self::default();
        }
        let count = (catalog.entry_count as usize).min(CONTRACT_TABLE_MAX_ENTRIES);
        let mut rows = [ContractTableEntryV1::default(); CONTRACT_TABLE_MAX_ENTRIES];
        for (index, row) in catalog.entries.iter().take(count).copied().enumerate() {
            rows[index] = ContractTableEntryV1 {
                contract_handle: row.target_id,
                entry_id: ENTRY_ID_PRIMARY,
                target_id: row.target_id,
                domain_id: row.domain_id,
                deploy_pid: row.deploy_pid,
                member_index: index as u32,
            };
        }
        Self::from_entries(catalog.root_target_id, &rows[..count])
    }

    #[inline]
    pub fn resolve(&self, contract_handle: u32, entry_id: u32) -> Option<ContractTableEntryV1> {
        if contract_handle == CONTRACT_HANDLE_INVALID || !self.is_valid() {
            return None;
        }
        let count = (self.entry_count as usize).min(CONTRACT_TABLE_MAX_ENTRIES);
        self.entries[..count]
            .iter()
            .copied()
            .find(|entry| entry.contract_handle == contract_handle && entry.entry_id == entry_id)
    }

    #[inline]
    pub fn target_id_for(&self, contract_handle: u32, entry_id: u32) -> Option<u32> {
        self.resolve(contract_handle, entry_id)
            .map(|entry| entry.target_id)
    }

    #[inline]
    pub fn row_for_target(&self, target_id: u32) -> Option<ContractTableEntryV1> {
        if !self.is_valid() || target_id == 0 {
            return None;
        }
        let count = (self.entry_count as usize).min(CONTRACT_TABLE_MAX_ENTRIES);
        self.entries[..count]
            .iter()
            .copied()
            .find(|entry| entry.target_id == target_id)
    }

    #[inline]
    pub fn domain_id_for_target(&self, target_id: u32) -> Option<u32> {
        self.row_for_target(target_id).map(|entry| entry.domain_id)
    }

    #[inline]
    pub fn deploy_pid_for_target(&self, target_id: u32) -> Option<u32> {
        self.row_for_target(target_id)
            .map(|entry| entry.deploy_pid)
            .filter(|pid| *pid != 0)
    }

    #[inline]
    pub fn domain_id_for_deploy_pid(&self, deploy_pid: u32) -> Option<u32> {
        if !self.is_valid() || deploy_pid == 0 {
            return None;
        }
        let count = (self.entry_count as usize).min(CONTRACT_TABLE_MAX_ENTRIES);
        self.entries[..count]
            .iter()
            .find(|entry| entry.deploy_pid == deploy_pid)
            .map(|entry| entry.domain_id)
    }
}

const _: () =
    assert!(core::mem::size_of::<ContractTableV1>() == 16 + 24 * CONTRACT_TABLE_MAX_ENTRIES);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_based_domain_id_is_not_treated_as_absent() {
        let table = ContractTableV1::from_entries(
            7,
            &[ContractTableEntryV1 {
                contract_handle: 7,
                entry_id: 0,
                target_id: 7,
                domain_id: 0,
                deploy_pid: 1,
                member_index: 0,
            }],
        );
        assert_eq!(table.domain_id_for_target(7), Some(0));
        assert_eq!(table.domain_id_for_deploy_pid(1), Some(0));
    }
}

#[cfg(test)]
mod catalog_tests {
    use super::*;
    use crate::protocol::stable_v1::records::domain::domain_catalog::{
        DOMAIN_CATALOG_FLAG_PRIMARY, DomainCatalogEntryV1, DomainCatalogV1,
    };
    use crate::support::demo::target_catalog::target_id_for_name;

    #[test]
    fn from_catalog_resolve_primary() {
        let tid_a = target_id_for_name(b"micro_a");
        let tid_b = target_id_for_name(b"micro_b");
        let cat = DomainCatalogV1::from_entries(
            tid_a,
            &[
                DomainCatalogEntryV1 {
                    target_id: tid_a,
                    domain_id: 1,
                    deploy_pid: 1,
                    entry_rva: 0,
                    flags: DOMAIN_CATALOG_FLAG_PRIMARY,
                },
                DomainCatalogEntryV1 {
                    target_id: tid_b,
                    domain_id: 2,
                    deploy_pid: 2,
                    entry_rva: 0,
                    flags: DOMAIN_CATALOG_FLAG_PRIMARY,
                },
            ],
        );
        let ct = ContractTableV1::from_domain_catalog(&cat);
        assert!(ct.is_valid());
        assert_eq!(ct.root_contract_handle, tid_a);
        let b = ct.resolve(tid_b, ENTRY_ID_PRIMARY).expect("micro_b");
        assert_eq!(b.target_id, tid_b);
        assert_eq!(b.domain_id, 2);
        assert_eq!(b.member_index, 1);
        assert_eq!(ct.domain_id_for_target(tid_b), Some(2));
        assert_eq!(ct.deploy_pid_for_target(tid_b), Some(2));
        assert_eq!(ct.domain_id_for_deploy_pid(1), Some(1));
        assert!(ct.resolve(tid_b, 99).is_none());
        assert!(ct.resolve(0, ENTRY_ID_PRIMARY).is_none());
    }
}
