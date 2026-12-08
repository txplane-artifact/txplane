//! Frozen Domain V1 host-stamped transaction catalog (DCT0).
//!
//! Wire lives in the ABI reservation below the PCB array. Host stamps a table
//! before GK boot; GK looks it up. When the stamp is absent or invalid, lookups
//! fail closed (Unknown / ENOENT) — there is no static `DOMAIN_CATALOG`
//! fallback (D2).

use crate::protocol::stable_v1::records::domain::domain::CallRoute;
use crate::protocol::stable_v1::records::pool::pool_layout::POOL_ABI_RESERVATION_BASE;

/// Wire magic `"DCT0"` (little-endian).
pub const DOMAIN_CATALOG_MAGIC: u32 = u32::from_le_bytes(*b"DCT0");
/// Structure-local version for [`DomainCatalogV1`].
pub const DOMAIN_CATALOG_VERSION: u32 = 1;

/// Before PCB (`0x1000`).
pub const DOMAIN_CATALOG_OFFSET: u32 = 0x900;
/// Max rows in the guest-visible stamp.
pub const DOMAIN_CATALOG_MAX_ENTRIES: usize =
    crate::suite::stable_v1::resource_budget::LOADED_MEMBERS as usize;

/// Entry flag: primary `_start` for the deploy image.
pub const DOMAIN_CATALOG_FLAG_PRIMARY: u32 = 1 << 0;

/// One stamped catalog row (20 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainCatalogEntryV1 {
    pub target_id: u32,
    pub domain_id: u32,
    /// Load / image anchor only (D3): CrossDomain rents `min FREE` (claim preload /
    /// else load-or-clone); this field is never the per-CALL activation SlotID.
    pub deploy_pid: u32,
    /// Image-relative entry; `0` = slot image base.
    pub entry_rva: u32,
    pub flags: u32,
}

impl DomainCatalogEntryV1 {
    pub const BYTE_LEN: u32 = 20;
}

/// Guest-visible domain packing table written by the host before GK boot.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainCatalogV1 {
    pub magic: u32,
    pub version: u32,
    pub entry_count: u32,
    pub root_target_id: u32,
    pub entries: [DomainCatalogEntryV1; DOMAIN_CATALOG_MAX_ENTRIES],
}

impl Default for DomainCatalogV1 {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            entry_count: 0,
            root_target_id: 0,
            entries: [DomainCatalogEntryV1::default(); DOMAIN_CATALOG_MAX_ENTRIES],
        }
    }
}

impl DomainCatalogV1 {
    /// Encode borrowed live rows without constructing the fixed-capacity wire table.
    /// Returns `false` before any write for inputs rejected by `from_entries`.
    /// The destination must be an already zeroed, unpublished reservation.
    pub fn try_encode_entries<E>(
        root_target_id: u32,
        entries: &[DomainCatalogEntryV1],
        mut write: impl FnMut(u32, &[u8]) -> Result<(), E>,
    ) -> Result<bool, E> {
        if entries.is_empty() || entries.len() > DOMAIN_CATALOG_MAX_ENTRIES {
            return Ok(false);
        }
        let mut header = [0u8; 16];
        for (index, word) in [
            DOMAIN_CATALOG_MAGIC,
            DOMAIN_CATALOG_VERSION,
            entries.len() as u32,
            root_target_id,
        ]
        .into_iter()
        .enumerate()
        {
            header[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        write(0, &header)?;
        for (index, row) in entries.iter().enumerate() {
            let mut encoded = [0u8; 20];
            for (column, word) in [
                row.target_id,
                row.domain_id,
                row.deploy_pid,
                row.entry_rva,
                row.flags,
            ]
            .into_iter()
            .enumerate()
            {
                encoded[column * 4..column * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
            write(16 + index as u32 * 20, &encoded)?;
        }
        Ok(true)
    }
    /// Publish only the live prefix into an already zeroed reservation.
    /// The caller must validate the table and revoke/clear an older publication
    /// before reuse; omitted unused rows are not an implicit clearing operation.
    pub fn try_for_each_encoded_slice<E>(
        &self,
        mut write: impl FnMut(u32, &[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut header = [0u8; 16];
        for (index, word) in [
            self.magic,
            self.version,
            self.entry_count,
            self.root_target_id,
        ]
        .into_iter()
        .enumerate()
        {
            header[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        write(0, &header)?;
        for (index, row) in self.entries[..self.entry_count as usize].iter().enumerate() {
            let mut encoded = [0u8; 20];
            for (column, word) in [
                row.target_id,
                row.domain_id,
                row.deploy_pid,
                row.entry_rva,
                row.flags,
            ]
            .into_iter()
            .enumerate()
            {
                encoded[column * 4..column * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
            write(16 + index as u32 * 20, &encoded)?;
        }
        Ok(())
    }

    pub const BYTE_LEN: u32 =
        16 + DomainCatalogEntryV1::BYTE_LEN * DOMAIN_CATALOG_MAX_ENTRIES as u32;

    /// Fixed VA in the ABI reservation.
    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE + DOMAIN_CATALOG_OFFSET
    }

    /// Whether magic / version / count are in range.
    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.magic == DOMAIN_CATALOG_MAGIC
            && self.version == DOMAIN_CATALOG_VERSION
            && (self.entry_count as usize) <= DOMAIN_CATALOG_MAX_ENTRIES
            && self.entry_count > 0
    }

    /// Build a complete catalog; invalid or excessive input stays unpublished.
    pub fn from_entries(root_target_id: u32, entries: &[DomainCatalogEntryV1]) -> Self {
        let mut out = Self::default();
        if entries.is_empty() || entries.len() > DOMAIN_CATALOG_MAX_ENTRIES {
            return out;
        }
        out.magic = DOMAIN_CATALOG_MAGIC;
        out.version = DOMAIN_CATALOG_VERSION;
        out.root_target_id = root_target_id;
        let n = entries.len().min(DOMAIN_CATALOG_MAX_ENTRIES);
        out.entry_count = n as u32;
        for (i, e) in entries.iter().take(n).enumerate() {
            out.entries[i] = *e;
        }
        out
    }

    #[inline]
    pub fn entry_for_target(&self, target_id: u32) -> Option<DomainCatalogEntryV1> {
        let count = (self.entry_count as usize).min(DOMAIN_CATALOG_MAX_ENTRIES);
        self.entries[..count]
            .iter()
            .copied()
            .find(|e| e.target_id == target_id)
    }

    #[inline]
    pub fn domain_id_for_target(&self, target_id: u32) -> Option<u32> {
        self.entry_for_target(target_id).map(|e| e.domain_id)
    }

    #[inline]
    pub fn deploy_pid_for_target(&self, target_id: u32) -> Option<u32> {
        self.entry_for_target(target_id).map(|e| e.deploy_pid)
    }

    #[inline]
    pub fn entry_rva_for_target(&self, target_id: u32) -> Option<u32> {
        self.entry_for_target(target_id).map(|e| e.entry_rva)
    }

    /// Domain owning `deploy_pid` / slot (first matching row).
    #[inline]
    pub fn domain_id_for_deploy_pid(&self, deploy_pid: u32) -> Option<u32> {
        let count = (self.entry_count as usize).min(DOMAIN_CATALOG_MAX_ENTRIES);
        self.entries[..count]
            .iter()
            .find(|e| e.deploy_pid == deploy_pid)
            .map(|e| e.domain_id)
    }

    /// Classify CALL using this catalog.
    #[inline]
    pub fn classify_call(&self, caller_slot: u32, callee_target_id: u32) -> CallRoute {
        if !self.is_valid() {
            return CallRoute::Unknown;
        }
        let Some(caller) = self.domain_id_for_deploy_pid(caller_slot) else {
            return CallRoute::Unknown;
        };
        let Some(callee) = self.domain_id_for_target(callee_target_id) else {
            return CallRoute::Unknown;
        };
        if caller != callee {
            CallRoute::CrossDomain
        } else {
            CallRoute::SameDomain
        }
    }
}

/// Prefer a valid host stamp; otherwise return an empty (invalid) catalog (D2 fail-closed).
#[inline]
pub fn resolve_domain_catalog(stamped: Option<&DomainCatalogV1>) -> DomainCatalogV1 {
    match stamped {
        Some(c) if c.is_valid() => *c,
        _ => DomainCatalogV1::default(),
    }
}

const _: () = assert!(core::mem::size_of::<DomainCatalogEntryV1>() == 20);
const _: () =
    assert!(core::mem::size_of::<DomainCatalogV1>() == 16 + 20 * DOMAIN_CATALOG_MAX_ENTRIES);
const _: () = assert!(DOMAIN_CATALOG_OFFSET + DomainCatalogV1::BYTE_LEN <= 0x1000);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::demo::target_catalog::target_id_for_name;

    #[test]
    fn from_entries_roundtrip() {
        for count in [1usize, 31, 32, 33, DOMAIN_CATALOG_MAX_ENTRIES] {
            let rows: alloc::vec::Vec<_> = (0..count)
                .map(|index| DomainCatalogEntryV1 {
                    target_id: index as u32 + 1,
                    domain_id: index as u32,
                    deploy_pid: 0,
                    entry_rva: 4,
                    flags: DOMAIN_CATALOG_FLAG_PRIMARY,
                })
                .collect();
            let table = DomainCatalogV1::from_entries(1, &rows);
            assert!(table.is_valid());
            assert_eq!(table.entry_for_target(count as u32), rows.last().copied());
            let mut copied = 0;
            table
                .try_for_each_encoded_slice(|_, bytes| {
                    copied += bytes.len();
                    Ok::<_, ()>(())
                })
                .unwrap();
            assert_eq!(copied, 16 + count * 20);
            let mut original = alloc::vec![0; DomainCatalogV1::BYTE_LEN as usize];
            table
                .try_for_each_encoded_slice(|offset, bytes| {
                    original[offset as usize..offset as usize + bytes.len()].copy_from_slice(bytes);
                    Ok::<_, ()>(())
                })
                .unwrap();
            let mut borrowed = alloc::vec![0; DomainCatalogV1::BYTE_LEN as usize];
            assert!(
                DomainCatalogV1::try_encode_entries(1, &rows, |offset, bytes| {
                    borrowed[offset as usize..offset as usize + bytes.len()].copy_from_slice(bytes);
                    Ok::<_, ()>(())
                })
                .unwrap()
            );
            assert_eq!(borrowed, original);
        }
        assert!(
            !DomainCatalogV1::from_entries(
                1,
                &[DomainCatalogEntryV1::default(); DOMAIN_CATALOG_MAX_ENTRIES + 1]
            )
            .is_valid()
        );
        for rows in [
            &[][..],
            &[DomainCatalogEntryV1::default(); DOMAIN_CATALOG_MAX_ENTRIES + 1][..],
        ] {
            assert!(
                !DomainCatalogV1::try_encode_entries::<()>(1, rows, |_, _| panic!(
                    "invalid catalog wrote bytes"
                ))
                .unwrap()
            );
        }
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
        assert!(cat.is_valid());
        assert_eq!(cat.classify_call(1, tid_b), CallRoute::CrossDomain);
        assert_eq!(cat.classify_call(2, tid_b), CallRoute::SameDomain);
    }

    #[test]
    fn resolve_fails_closed_when_invalid() {
        let bad = DomainCatalogV1::default();
        let cat = resolve_domain_catalog(Some(&bad));
        assert!(!cat.is_valid());
        assert_eq!(
            cat.classify_call(1, target_id_for_name(b"micro_b")),
            CallRoute::Unknown
        );
    }
}
