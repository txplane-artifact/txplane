//! ContractTable (T3-2) — transaction-local user identity
//! `<ContractHandle, EntryID>`.
//!
//! One row per callable export. `target_id` is an internal transaction-local
//! member identity; callers must not treat it as a user-visible CALL address.
//!
//! Wire placement and capacity follow the selected shared ContractTable.

use crate::layout::shared::POOL_ABI_RESERVATION_BASE;

/// Wire magic `"CTT0"` (little-endian).
pub const CONTRACT_TABLE_MAGIC: u32 = crate::selected_suite::contract_table::CONTRACT_TABLE_MAGIC;
pub const CONTRACT_TABLE_VERSION: u32 = crate::selected_suite::contract_table::CONTRACT_TABLE_VERSION;

/// The shared directory reservation, separate from active-slot state.
pub const CONTRACT_TABLE_OFFSET: u32 = crate::selected_suite::contract_table::CONTRACT_TABLE_OFFSET;

/// Max transaction-local contract/export rows.
pub const CONTRACT_TABLE_MAX_ENTRIES: usize = crate::selected_suite::contract_table::CONTRACT_TABLE_MAX_ENTRIES;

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
    /// Internal member identity; not a user CALL address.
    pub target_id: u32,
    pub domain_id: u32,
    pub deploy_pid: u32,
    pub member_index: u32,
}

impl ContractTableEntryV1 {
    pub const BYTE_LEN: u32 = crate::selected_suite::contract_table::ContractTableEntryV1::BYTE_LEN;
}

/// Guest-visible ContractTable written by the host before GK boot.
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
    pub const BYTE_LEN: u32 = 16 + ContractTableEntryV1::BYTE_LEN * CONTRACT_TABLE_MAX_ENTRIES as u32;

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE + CONTRACT_TABLE_OFFSET
    }

    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.magic == CONTRACT_TABLE_MAGIC
            && self.version == CONTRACT_TABLE_VERSION
            && (self.entry_count as usize) <= CONTRACT_TABLE_MAX_ENTRIES
            && self.entry_count > 0
    }

    /// Build from host rows, rejecting an empty or over-capacity directory.
    pub fn from_entries(root_contract_handle: u32, entries: &[ContractTableEntryV1]) -> Self {
        let mut out = Self::default();
        if entries.is_empty() || entries.len() > CONTRACT_TABLE_MAX_ENTRIES {
            return out;
        }
        out.magic = CONTRACT_TABLE_MAGIC;
        out.version = CONTRACT_TABLE_VERSION;
        out.root_contract_handle = root_contract_handle;
        let n = entries.len();
        out.entry_count = n as u32;
        for (i, e) in entries.iter().take(n).enumerate() {
            out.entries[i] = *e;
        }
        out
    }

    /// Whether any row uses this handle (any `entry_id`). Borrow the candidate
    /// so each Entry/caller lookup does not copy the entire fixed-capacity table.
    #[inline]
    pub fn has_contract_handle(&self, contract_handle: u32) -> bool {
        if contract_handle == CONTRACT_HANDLE_INVALID || !self.is_valid() {
            return false;
        }
        let count = (self.entry_count as usize).min(CONTRACT_TABLE_MAX_ENTRIES);
        self.entries[..count]
            .iter()
            .any(|e| e.contract_handle == contract_handle)
    }

    /// Resolve `<handle, entry_id>` → table row.
    #[inline]
    pub fn resolve(&self, contract_handle: u32, entry_id: u32) -> Option<ContractTableEntryV1> {
        if contract_handle == CONTRACT_HANDLE_INVALID || !self.is_valid() {
            return None;
        }
        let count = (self.entry_count as usize).min(CONTRACT_TABLE_MAX_ENTRIES);
        self.entries[..count]
            .iter()
            .copied()
            .find(|e| e.contract_handle == contract_handle && e.entry_id == entry_id)
    }

    #[inline]
    pub fn target_id_for(&self, contract_handle: u32, entry_id: u32) -> Option<u32> {
        self.resolve(contract_handle, entry_id).map(|e| e.target_id)
    }

    /// Internal catalog key → row (TxPlane `target_id` is often the image handle / pid).
    #[inline]
    pub fn row_for_target(&self, target_id: u32) -> Option<ContractTableEntryV1> {
        if !self.is_valid() || target_id == 0 {
            return None;
        }
        let count = (self.entry_count as usize).min(CONTRACT_TABLE_MAX_ENTRIES);
        self.entries[..count].iter().copied().find(|e| e.target_id == target_id)
    }

    #[inline]
    pub fn domain_id_for_target(&self, target_id: u32) -> Option<u32> {
        self.row_for_target(target_id).map(|e| e.domain_id).filter(|d| *d != 0)
    }

    #[inline]
    pub fn deploy_pid_for_target(&self, target_id: u32) -> Option<u32> {
        self.row_for_target(target_id).map(|e| e.deploy_pid).filter(|p| *p != 0)
    }

    #[inline]
    pub fn domain_id_for_deploy_pid(&self, deploy_pid: u32) -> Option<u32> {
        if !self.is_valid() || deploy_pid == 0 {
            return None;
        }
        let count = (self.entry_count as usize).min(CONTRACT_TABLE_MAX_ENTRIES);
        self.entries[..count]
            .iter()
            .copied()
            .find(|e| e.deploy_pid == deploy_pid)
            .map(|e| e.domain_id)
            .filter(|d| *d != 0)
    }
}

const _: () = assert!(size_of::<ContractTableEntryV1>() == 24);
const _: () = assert!(
    size_of::<ContractTableEntryV1>() == size_of::<crate::selected_suite::contract_table::ContractTableEntryV1>()
);
const _: () = assert!(size_of::<ContractTableV1>() == 16 + 24 * CONTRACT_TABLE_MAX_ENTRIES);
const _: () = assert!(ContractTableV1::BYTE_LEN == crate::selected_suite::contract_table::ContractTableV1::BYTE_LEN);
const _: () = assert!(
    ContractTableV1::reservation_address()
        == crate::selected_suite::contract_table::ContractTableV1::reservation_address()
);
const _: () =
    assert!(CONTRACT_TABLE_OFFSET + ContractTableV1::BYTE_LEN <= crate::layout::shared::DOMAIN_DIRECTORY_OFFSET);
