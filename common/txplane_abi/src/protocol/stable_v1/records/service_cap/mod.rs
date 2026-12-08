//! Host-stamped per-domain service capabilities (`CAP0`).
//!
//! This wire is consumed by both the T1-T5 execution path and the later typed-hook
//! path.  It is therefore an independently versioned family rather than a member of
//! either Hook family version.

use core::mem::size_of;

use crate::protocol::stable_v1::records::domain::domain_catalog::DOMAIN_CATALOG_MAX_ENTRIES;
use crate::protocol::stable_v1::records::layout::shared::POOL_ABI_RESERVATION_BASE;

/// Host-stamped table offset in the ABI reservation.
pub const SERVICE_CAP_TABLE_OFFSET: u32 =
    crate::protocol::stable_v1::records::layout::shared::SERVICE_CAP_DIRECTORY_OFFSET;
pub const SERVICE_CAP_MAX_ENTRIES: usize = DOMAIN_CATALOG_MAX_ENTRIES;

/// Wire magic `"CAP0"` (little-endian).
pub const SERVICE_CAP_TABLE_MAGIC: u32 = u32::from_le_bytes(*b"CAP0");
pub const SERVICE_CAP_TABLE_VERSION: u32 = 1;

/// Domain may request COMPUTE-family outbound HCALLs.
pub const SERVICE_CAP_COMPUTE: u32 = 1 << 0;
/// Domain may request ledger `HCALL_STATE_READ`.
pub const SERVICE_CAP_LEDGER: u32 = 1 << 1;
pub const SERVICE_CAP_KNOWN_BITS: u32 = SERVICE_CAP_COMPUTE | SERVICE_CAP_LEDGER;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServiceCapEntryV1 {
    pub domain_id: u32,
    pub capability_bits: u32,
    pub reserved0: u32,
    pub reserved1: u32,
}

impl ServiceCapEntryV1 {
    pub const BYTE_LEN: u32 = 16;

    #[inline]
    pub const fn new(domain_id: u32, capability_bits: u32) -> Self {
        Self {
            domain_id,
            capability_bits,
            reserved0: 0,
            reserved1: 0,
        }
    }

    #[inline]
    pub const fn compute(domain_id: u32) -> Self {
        Self::new(domain_id, SERVICE_CAP_COMPUTE)
    }

    #[inline]
    pub const fn ledger(domain_id: u32) -> Self {
        Self::new(domain_id, SERVICE_CAP_LEDGER)
    }

    #[inline]
    pub const fn has(self, bits: u32) -> bool {
        self.capability_bits & bits == bits
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceCapTableV1 {
    pub magic: u32,
    pub version: u32,
    pub entry_count: u32,
    /// The kernel increments this after dispatch; the host must stamp zero.
    pub dispatch_count: u32,
    pub entries: [ServiceCapEntryV1; SERVICE_CAP_MAX_ENTRIES],
}

impl Default for ServiceCapTableV1 {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            entry_count: 0,
            dispatch_count: 0,
            entries: [ServiceCapEntryV1::default(); SERVICE_CAP_MAX_ENTRIES],
        }
    }
}

impl ServiceCapTableV1 {
    /// Encode borrowed live rows into a zeroed reservation, applying the same
    /// checks as `from_entries(...).is_canonical()` before the first write.
    pub fn try_encode_entries<E>(
        entries: &[ServiceCapEntryV1],
        mut write: impl FnMut(u32, &[u8]) -> Result<(), E>,
    ) -> Result<bool, E> {
        if entries.len() > SERVICE_CAP_MAX_ENTRIES {
            return Ok(false);
        }
        for (index, row) in entries.iter().enumerate() {
            if row.capability_bits == 0
                || row.capability_bits & !SERVICE_CAP_KNOWN_BITS != 0
                || row.reserved0 != 0
                || row.reserved1 != 0
                || (index != 0 && entries[index - 1].domain_id >= row.domain_id)
            {
                return Ok(false);
            }
        }
        let mut header = [0u8; 16];
        for (index, word) in [
            SERVICE_CAP_TABLE_MAGIC,
            SERVICE_CAP_TABLE_VERSION,
            entries.len() as u32,
            0,
        ]
        .into_iter()
        .enumerate()
        {
            header[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        write(0, &header)?;
        for (index, row) in entries.iter().enumerate() {
            let mut encoded = [0u8; 16];
            for (column, word) in [
                row.domain_id,
                row.capability_bits,
                row.reserved0,
                row.reserved1,
            ]
            .into_iter()
            .enumerate()
            {
                encoded[column * 4..column * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
            write(16 + index as u32 * 16, &encoded)?;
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
            self.dispatch_count,
        ]
        .into_iter()
        .enumerate()
        {
            header[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        write(0, &header)?;
        for (index, row) in self.entries[..self.entry_count as usize].iter().enumerate() {
            let mut encoded = [0u8; 16];
            for (column, word) in [
                row.domain_id,
                row.capability_bits,
                row.reserved0,
                row.reserved1,
            ]
            .into_iter()
            .enumerate()
            {
                encoded[column * 4..column * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
            write(16 + index as u32 * 16, &encoded)?;
        }
        Ok(())
    }

    pub const BYTE_LEN: u32 = 16 + ServiceCapEntryV1::BYTE_LEN * SERVICE_CAP_MAX_ENTRIES as u32;

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(SERVICE_CAP_TABLE_OFFSET)
    }

    #[inline]
    pub const fn empty_active() -> Self {
        Self {
            magic: SERVICE_CAP_TABLE_MAGIC,
            version: SERVICE_CAP_TABLE_VERSION,
            entry_count: 0,
            dispatch_count: 0,
            entries: [ServiceCapEntryV1 {
                domain_id: 0,
                capability_bits: 0,
                reserved0: 0,
                reserved1: 0,
            }; SERVICE_CAP_MAX_ENTRIES],
        }
    }

    #[must_use]
    pub fn from_entries(rows: &[ServiceCapEntryV1]) -> Self {
        if rows.len() > SERVICE_CAP_MAX_ENTRIES {
            return Self::default();
        }
        let mut out = Self::empty_active();
        let count = rows.len();
        out.entry_count = count as u32;
        out.entries[..count].copy_from_slice(&rows[..count]);
        out
    }

    #[inline]
    pub const fn is_active(&self) -> bool {
        self.magic == SERVICE_CAP_TABLE_MAGIC
            && self.version == SERVICE_CAP_TABLE_VERSION
            && (self.entry_count as usize) <= SERVICE_CAP_MAX_ENTRIES
    }

    /// Canonical host stamp: sorted unique rows, known non-zero bits, zero reserves.
    #[must_use]
    pub fn is_canonical(&self) -> bool {
        if !self.is_active() || self.dispatch_count != 0 {
            return false;
        }
        let count = self.entry_count as usize;
        for index in 0..count {
            let row = self.entries[index];
            if row.capability_bits == 0
                || row.capability_bits & !SERVICE_CAP_KNOWN_BITS != 0
                || row.reserved0 != 0
                || row.reserved1 != 0
                || (index != 0 && self.entries[index - 1].domain_id >= row.domain_id)
            {
                return false;
            }
        }
        true
    }

    #[inline]
    pub fn lookup(&self, domain_id: u32) -> Option<ServiceCapEntryV1> {
        if !self.is_active() {
            return None;
        }
        self.entries[..self.entry_count as usize]
            .iter()
            .copied()
            .find(|row| row.domain_id == domain_id)
    }

    #[inline]
    pub fn domain_has(&self, domain_id: u32, bits: u32) -> bool {
        self.lookup(domain_id).is_some_and(|row| row.has(bits))
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN as usize] {
        let mut bytes = [0u8; Self::BYTE_LEN as usize];
        let mut cursor = 0usize;
        for word in [
            self.magic,
            self.version,
            self.entry_count,
            self.dispatch_count,
        ] {
            put_word(&mut bytes, &mut cursor, word);
        }
        for row in self.entries {
            for word in [
                row.domain_id,
                row.capability_bits,
                row.reserved0,
                row.reserved1,
            ] {
                put_word(&mut bytes, &mut cursor, word);
            }
        }
        bytes
    }
}

fn put_word(output: &mut [u8], cursor: &mut usize, word: u32) {
    output[*cursor..*cursor + 4].copy_from_slice(&word.to_le_bytes());
    *cursor += 4;
}

const _: [(); 16] = [(); size_of::<ServiceCapEntryV1>()];
const _: [(); 16 + 16 * SERVICE_CAP_MAX_ENTRIES] = [(); size_of::<ServiceCapTableV1>()];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_based_domains_are_canonical_and_encode_little_endian() {
        for count in [0usize, 31, 32, 33, SERVICE_CAP_MAX_ENTRIES] {
            let rows: alloc::vec::Vec<_> = (0..count)
                .map(|i| ServiceCapEntryV1::compute(i as u32))
                .collect();
            let table = ServiceCapTableV1::from_entries(&rows);
            assert!(table.is_canonical());
            let mut encoded = [0u8; ServiceCapTableV1::BYTE_LEN as usize];
            let mut written = 0;
            table
                .try_for_each_encoded_slice(|offset, bytes| {
                    encoded[offset as usize..offset as usize + bytes.len()].copy_from_slice(bytes);
                    written += bytes.len();
                    Ok::<_, ()>(())
                })
                .unwrap();
            assert_eq!(encoded, table.to_le_bytes());
            let mut borrowed = [0u8; ServiceCapTableV1::BYTE_LEN as usize];
            assert!(
                ServiceCapTableV1::try_encode_entries(&rows, |offset, bytes| {
                    borrowed[offset as usize..offset as usize + bytes.len()].copy_from_slice(bytes);
                    Ok::<_, ()>(())
                })
                .unwrap()
            );
            assert_eq!(borrowed, encoded);

            assert_eq!(written, 16 + count * 16);
        }
        assert!(
            !ServiceCapTableV1::from_entries(
                &[ServiceCapEntryV1::compute(0); SERVICE_CAP_MAX_ENTRIES + 1]
            )
            .is_active()
        );
        for rows in [
            alloc::vec![ServiceCapEntryV1::compute(0); SERVICE_CAP_MAX_ENTRIES + 1],
            alloc::vec![ServiceCapEntryV1::compute(1), ServiceCapEntryV1::compute(1)],
            alloc::vec![ServiceCapEntryV1::new(1, 0)],
            alloc::vec![ServiceCapEntryV1 {
                reserved1: 1,
                ..ServiceCapEntryV1::compute(1)
            }],
        ] {
            assert!(
                !ServiceCapTableV1::try_encode_entries::<()>(&rows, |_, _| panic!(
                    "invalid CAP wrote bytes"
                ))
                .unwrap()
            );
        }
        let table = ServiceCapTableV1::from_entries(&[
            ServiceCapEntryV1::new(0, SERVICE_CAP_COMPUTE | SERVICE_CAP_LEDGER),
            ServiceCapEntryV1::ledger(2),
        ]);
        assert!(table.is_canonical());
        assert!(table.domain_has(0, SERVICE_CAP_COMPUTE));
        assert!(!table.domain_has(2, SERVICE_CAP_COMPUTE));
        let bytes = table.to_le_bytes();
        assert_eq!(&bytes[0..4], &SERVICE_CAP_TABLE_MAGIC.to_le_bytes());
        assert_eq!(&bytes[16..20], &0u32.to_le_bytes());
    }

    #[test]
    fn malformed_rows_are_not_canonical() {
        assert!(
            !ServiceCapTableV1::from_entries(&[
                ServiceCapEntryV1::compute(1),
                ServiceCapEntryV1::ledger(1),
            ])
            .is_canonical()
        );
        assert!(
            !ServiceCapTableV1::from_entries(&[ServiceCapEntryV1::new(1, 1 << 31)]).is_canonical()
        );
        let mut table = ServiceCapTableV1::empty_active();
        table.dispatch_count = 1;
        assert!(!table.is_canonical());
    }
}
