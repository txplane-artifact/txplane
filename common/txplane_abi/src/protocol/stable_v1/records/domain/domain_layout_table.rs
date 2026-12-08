//! Frozen Domain V1 `DomainLayoutV1` sidecar (`DLT0`).
//!
//! T2 §4.1 has the kernel take the `DomainLayoutV1` of the DomainID it is
//! about to load and derive the slot regions itself (steps 1–2), before the one
//! atomic `HCALL_MEMORY_BATCH` that installs the image and publishes the view.
//! That was not reachable from the guest: the layout lives in the TXDI header and
//! GK deliberately does not parse TXDI, so instead the kernel asked the host to
//! stamp the child PCB first and read the regions back out of it. That extra
//! round trip is what forced the load / batch / load sequence and broke the
//! transaction's atomicity — see `docs/ABI-CONFORMANCE.md` D1.
//!
//! This table hands the guest the same five sizes the host already validated at
//! deployment, keyed by the handle of the imported `DomainImageV1` — the same key
//! `MemoryTxnRequestV1.domain_image_handle` carries and the host loader resolves —
//! so the derivation can happen where the paper puts it. Not keyed by DomainID:
//! T2 §4.1 step 1 goes DomainID → image handle → layout, and the two differ
//! (H1's userF is DomainID 6 under image handle 10). It is a *sidecar*, not a second source of truth: the host fills it
//! from the very `DomainLayoutV1` it stamps into the PCB, and
//! [`crate::protocol::stable_v1::records::layout::regions_from_pcb`] still recomputes the same regions, so the
//! two paths can be asserted equal.
//!
//! Wire lives after the full public Entry ABI table reservation. Its location
//! is derived from that declared extent, independently of actual live rows.

use crate::protocol::stable_v1::records::domain::domain_catalog::DOMAIN_CATALOG_MAX_ENTRIES;
use crate::protocol::stable_v1::records::domain_image::{DOMAIN_LAYOUT_VERSION, DomainLayoutV1};
use crate::protocol::stable_v1::records::entry_abi::{ENTRY_ABI_TABLE_OFFSET, EntryAbiTableV1};
use crate::protocol::stable_v1::records::layout::canonical_layout::LayoutSizesV1;
use crate::protocol::stable_v1::records::layout::shared::POOL_ABI_RESERVATION_BASE;

/// Wire magic `"DLT0"` (little-endian).
pub const DOMAIN_LAYOUT_TABLE_MAGIC: u32 = u32::from_le_bytes(*b"DLT0");
pub const DOMAIN_LAYOUT_TABLE_VERSION: u32 = 1;

/// The selected Kernel imports EntryMetadataBundle through TX input. Reserve
/// the full public entry-table extent here as well, so alternate producers
/// cannot make its declared range overlap the domain directory. Layout v2
/// deliberately relocates both directories outside the enlarged input window.
pub const DOMAIN_LAYOUT_TABLE_OFFSET: u32 =
    (ENTRY_ABI_TABLE_OFFSET + RESERVED_ENTRY_DIRECTORY_BYTES + 15) & !15;

const RESERVED_ENTRY_DIRECTORY_BYTES: u32 = EntryAbiTableV1::BYTE_LEN;

/// Max rows (one per DomainCatalog row).
pub const DOMAIN_LAYOUT_TABLE_MAX_ENTRIES: usize = DOMAIN_CATALOG_MAX_ENTRIES;

/// One stamped layout row (28 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainLayoutEntryV1 {
    /// Handle of the imported `DomainImageV1`. `0` = empty row.
    pub domain_image_handle: u32,
    pub layout: DomainLayoutV1,
}

impl DomainLayoutEntryV1 {
    pub const BYTE_LEN: u32 = 4 + DomainLayoutV1::BYTE_LEN as u32;
}

/// Guest-visible DomainLayout table written by the host before GK boot.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainLayoutTableV1 {
    pub magic: u32,
    pub version: u32,
    pub entry_count: u32,
    pub reserved: u32,
    pub entries: [DomainLayoutEntryV1; DOMAIN_LAYOUT_TABLE_MAX_ENTRIES],
}

impl Default for DomainLayoutTableV1 {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            entry_count: 0,
            reserved: 0,
            entries: [DomainLayoutEntryV1::default(); DOMAIN_LAYOUT_TABLE_MAX_ENTRIES],
        }
    }
}

impl DomainLayoutTableV1 {
    /// Encode borrowed live rows into a zeroed reservation. The validation is
    /// equivalent to `from_entries(...).is_valid()`, with no fixed-table copy.
    /// Invalid input returns `false` before invoking the writer.
    pub fn try_encode_entries<E>(
        entries: &[DomainLayoutEntryV1],
        mut write: impl FnMut(u32, &[u8]) -> Result<(), E>,
    ) -> Result<bool, E> {
        if entries.is_empty() || entries.len() > DOMAIN_LAYOUT_TABLE_MAX_ENTRIES {
            return Ok(false);
        }
        for (index, row) in entries.iter().enumerate() {
            if row.domain_image_handle == 0
                || row.layout.version != DOMAIN_LAYOUT_VERSION
                || row.layout.code_size == 0
                || entries[..index]
                    .iter()
                    .any(|prior| prior.domain_image_handle == row.domain_image_handle)
            {
                return Ok(false);
            }
        }
        let mut header = [0u8; 16];
        for (index, word) in [
            DOMAIN_LAYOUT_TABLE_MAGIC,
            DOMAIN_LAYOUT_TABLE_VERSION,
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
            let mut encoded = [0u8; 28];
            encoded[..4].copy_from_slice(&row.domain_image_handle.to_le_bytes());
            encoded[4..].copy_from_slice(&row.layout.to_le_bytes());
            write(16 + index as u32 * 28, &encoded)?;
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
        for (index, word) in [self.magic, self.version, self.entry_count, self.reserved]
            .into_iter()
            .enumerate()
        {
            header[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        write(0, &header)?;
        for (index, row) in self.entries[..self.entry_count as usize].iter().enumerate() {
            let mut encoded = [0u8; 28];
            encoded[..4].copy_from_slice(&row.domain_image_handle.to_le_bytes());
            encoded[4..].copy_from_slice(&row.layout.to_le_bytes());
            write(16 + index as u32 * 28, &encoded)?;
        }
        Ok(())
    }

    pub const BYTE_LEN: u32 =
        16 + DomainLayoutEntryV1::BYTE_LEN * DOMAIN_LAYOUT_TABLE_MAX_ENTRIES as u32;

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE + DOMAIN_LAYOUT_TABLE_OFFSET
    }

    pub fn is_valid(&self) -> bool {
        if self.magic != DOMAIN_LAYOUT_TABLE_MAGIC
            || self.version != DOMAIN_LAYOUT_TABLE_VERSION
            || self.reserved != 0
            || self.entry_count == 0
            || self.entry_count as usize > DOMAIN_LAYOUT_TABLE_MAX_ENTRIES
        {
            return false;
        }
        let count = self.entry_count as usize;
        for i in 0..count {
            let row = self.entries[i];
            if row.domain_image_handle == 0
                || row.layout.version != DOMAIN_LAYOUT_VERSION
                || row.layout.code_size == 0
            {
                return false;
            }
            for prior in &self.entries[..i] {
                if prior.domain_image_handle == row.domain_image_handle {
                    return false;
                }
            }
        }
        self.entries[count..]
            .iter()
            .all(|row| *row == DomainLayoutEntryV1::default())
    }

    /// Build from host rows. Invalid or over-capacity input stays unstamped so a
    /// producer cannot silently publish a partial deployment catalogue.
    pub fn from_entries(entries: &[DomainLayoutEntryV1]) -> Self {
        if entries.is_empty() || entries.len() > DOMAIN_LAYOUT_TABLE_MAX_ENTRIES {
            return Self::default();
        }
        let mut out = Self::default();
        out.magic = DOMAIN_LAYOUT_TABLE_MAGIC;
        out.version = DOMAIN_LAYOUT_TABLE_VERSION;
        out.entry_count = entries.len() as u32;
        for (i, e) in entries.iter().enumerate() {
            out.entries[i] = *e;
        }
        if out.is_valid() { out } else { Self::default() }
    }

    /// Canonical little-endian representation used by the trusted bootstrap.
    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN as usize] {
        let mut bytes = [0u8; Self::BYTE_LEN as usize];
        for (index, word) in [self.magic, self.version, self.entry_count, self.reserved]
            .into_iter()
            .enumerate()
        {
            let offset = index * 4;
            bytes[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
        }
        for (index, row) in self.entries.iter().enumerate() {
            let offset = 16 + index * DomainLayoutEntryV1::BYTE_LEN as usize;
            bytes[offset..offset + 4].copy_from_slice(&row.domain_image_handle.to_le_bytes());
            bytes[offset + 4..offset + 4 + DomainLayoutV1::BYTE_LEN]
                .copy_from_slice(&row.layout.to_le_bytes());
        }
        bytes
    }

    /// Layout stamped for `domain_image_handle`, if any.
    ///
    /// A row whose `code_size` is zero is treated as absent: a domain with no
    /// code cannot be entered, so returning it would only push the failure into
    /// the region derivation with a worse error.
    #[inline]
    pub fn layout_for_image(&self, domain_image_handle: u32) -> Option<DomainLayoutV1> {
        if !self.is_valid() || domain_image_handle == 0 {
            return None;
        }
        let count = (self.entry_count as usize).min(DOMAIN_LAYOUT_TABLE_MAX_ENTRIES);
        self.entries[..count]
            .iter()
            .copied()
            .find(|e| e.domain_image_handle == domain_image_handle)
            .map(|e| e.layout)
            .filter(|l| l.code_size != 0)
    }

    /// Same lookup, already shaped for [`crate::protocol::stable_v1::records::layout::canonical_layout`].
    #[inline]
    pub fn sizes_for_image(&self, domain_image_handle: u32) -> Option<LayoutSizesV1> {
        self.layout_for_image(domain_image_handle)
            .map(|l| LayoutSizesV1 {
                code_size: l.code_size,
                rodata_size: l.rodata_size,
                data_size: l.data_size,
                heap_size: l.heap_size,
                stack_size: l.stack_size,
            })
    }
}

const _: () = assert!(core::mem::size_of::<DomainLayoutEntryV1>() == 28);
const _: () = assert!(
    core::mem::size_of::<DomainLayoutTableV1>() == 16 + 28 * DOMAIN_LAYOUT_TABLE_MAX_ENTRIES
);
const _: () =
    assert!(DOMAIN_LAYOUT_TABLE_OFFSET >= ENTRY_ABI_TABLE_OFFSET + RESERVED_ENTRY_DIRECTORY_BYTES);
const _: () = assert!(
    DOMAIN_LAYOUT_TABLE_OFFSET + DomainLayoutTableV1::BYTE_LEN
        <= crate::protocol::stable_v1::records::layout::shared::POOL_ABI_RESERVATION_SIZE
);

#[cfg(test)]
mod tests {
    use super::*;

    fn row(domain_image_handle: u32, code: u32) -> DomainLayoutEntryV1 {
        DomainLayoutEntryV1 {
            domain_image_handle,
            layout: DomainLayoutV1 {
                version: crate::protocol::stable_v1::records::domain_image::DOMAIN_LAYOUT_VERSION,
                code_size: code,
                rodata_size: 0x100,
                data_size: 0x200,
                heap_size: 0x1000,
                stack_size: 0x1000,
            },
        }
    }

    #[test]
    fn default_table_is_not_valid() {
        assert!(!DomainLayoutTableV1::default().is_valid());
        assert_eq!(
            DomainLayoutTableV1::default().layout_for_image(1),
            None,
            "an unstamped table must not answer lookups"
        );
    }

    #[test]
    fn lookup_finds_the_stamped_row() {
        for count in [1usize, 31, 32, 33, DOMAIN_LAYOUT_TABLE_MAX_ENTRIES] {
            let rows: alloc::vec::Vec<_> = (0..count).map(|i| row(i as u32 + 1, 0x800)).collect();
            let table = DomainLayoutTableV1::from_entries(&rows);
            assert!(table.is_valid());
            let mut encoded = [0u8; DomainLayoutTableV1::BYTE_LEN as usize];
            let mut written = 0;
            table
                .try_for_each_encoded_slice(|offset, bytes| {
                    encoded[offset as usize..offset as usize + bytes.len()].copy_from_slice(bytes);
                    written += bytes.len();
                    Ok::<_, ()>(())
                })
                .unwrap();
            assert_eq!(encoded, table.to_le_bytes());
            let mut borrowed = [0u8; DomainLayoutTableV1::BYTE_LEN as usize];
            assert!(
                DomainLayoutTableV1::try_encode_entries(&rows, |offset, bytes| {
                    borrowed[offset as usize..offset as usize + bytes.len()].copy_from_slice(bytes);
                    Ok::<_, ()>(())
                })
                .unwrap()
            );
            assert_eq!(borrowed, encoded);

            assert_eq!(written, 16 + count * 28);
            assert_eq!(
                table.layout_for_image(count as u32),
                Some(rows[count - 1].layout)
            );
        }
        assert!(
            !DomainLayoutTableV1::from_entries(
                &[row(1, 0x800); DOMAIN_LAYOUT_TABLE_MAX_ENTRIES + 1]
            )
            .is_valid()
        );
        for rows in [
            alloc::vec![],
            alloc::vec![row(1, 0x800); DOMAIN_LAYOUT_TABLE_MAX_ENTRIES + 1],
            alloc::vec![row(1, 0x800), row(1, 0x900)],
            alloc::vec![row(0, 0x800)],
            alloc::vec![row(1, 0)],
        ] {
            assert!(
                !DomainLayoutTableV1::try_encode_entries::<()>(&rows, |_, _| panic!(
                    "invalid DLT wrote bytes"
                ))
                .unwrap()
            );
        }
        let t = DomainLayoutTableV1::from_entries(&[row(7, 0x800), row(9, 0x900)]);
        assert!(t.is_valid());
        assert_eq!(t.layout_for_image(7).unwrap().code_size, 0x800);
        assert_eq!(t.layout_for_image(9).unwrap().code_size, 0x900);
        assert_eq!(t.layout_for_image(8), None);
        assert_eq!(t.layout_for_image(0), None);
    }

    #[test]
    fn codeless_row_reads_as_absent() {
        let t = DomainLayoutTableV1::from_entries(&[row(7, 0)]);
        assert_eq!(t.layout_for_image(7), None);
        assert_eq!(t.sizes_for_image(7), None);
    }

    #[test]
    fn sizes_view_matches_the_row() {
        let t = DomainLayoutTableV1::from_entries(&[row(7, 0x800)]);
        let s = t.sizes_for_image(7).unwrap();
        assert_eq!(s.code_size, 0x800);
        assert_eq!(s.rodata_size, 0x100);
        assert_eq!(s.data_size, 0x200);
        assert_eq!(s.heap_size, 0x1000);
        assert_eq!(s.stack_size, 0x1000);
    }

    /// The whole point of the table: deriving from the sidecar must land on the
    /// same regions as reading them back out of a host-stamped PCB.
    ///
    /// If this ever diverges, the kernel would build the batch for one geometry
    /// while the host stamped another, and nothing downstream would notice —
    /// the ops would be internally consistent, just aimed at the wrong pages.
    #[test]
    fn sidecar_derivation_equals_the_host_pcb_stamp() {
        use crate::protocol::stable_v1::records::domain_image::apply_domain_layout_to_pcb;
        use crate::protocol::stable_v1::records::layout::{
            canonical_slot_regions_gk, gk_process_slot_base, gk_slot_end, gk_slot_image_base,
            regions_from_pcb,
        };
        use crate::protocol::stable_v1::records::pool::pool_process::PoolProcessPcb;

        for pid in [1u32, 2, 3, 4] {
            for (code, rodata, data, heap, stack) in [
                (0x800u32, 0x100u32, 0x200u32, 0x1000u32, 0x1000u32),
                (0x1_0000, 0x0, 0x0, 0x2_0000, 0x4000),
                (0x1234, 0x1, 0x4321, 0x1000, 0x8000),
            ] {
                let layout = DomainLayoutV1 {
                    version:
                        crate::protocol::stable_v1::records::domain_image::DOMAIN_LAYOUT_VERSION,
                    code_size: code,
                    rodata_size: rodata,
                    data_size: data,
                    heap_size: heap,
                    stack_size: stack,
                };
                let table = DomainLayoutTableV1::from_entries(&[DomainLayoutEntryV1 {
                    domain_image_handle: pid,
                    layout,
                }]);

                let slot_base = gk_process_slot_base(pid);
                let slot_span = gk_slot_end(pid) - slot_base;
                let sizes = table.sizes_for_image(pid).expect("stamped row");
                let from_sidecar = canonical_slot_regions_gk(slot_base, slot_span, &sizes)
                    .expect("kernel-side derivation");

                let mut pcb = PoolProcessPcb::default();
                pcb.pid = pid;
                pcb.addr_start = slot_base;
                pcb.addr_end = gk_slot_end(pid);
                apply_domain_layout_to_pcb(&mut pcb, &layout, gk_slot_image_base(pid))
                    .expect("host-side stamp");
                let from_pcb = regions_from_pcb(&pcb).expect("host-side read-back");

                assert_eq!(
                    from_sidecar, from_pcb,
                    "pid {pid} layout {layout:?}: sidecar and PCB derivations must agree"
                );
            }
        }
    }

    /// Overlapping a neighbour here is invisible at runtime: every table in the
    /// reservation fails closed to "unstamped", so a collision reads as a missing
    /// feature, not as corruption. The first draft of this module overlapped EAB0
    /// exactly and every test still passed.
    #[test]
    fn table_overlaps_no_neighbour_and_fits_the_reservation() {
        use crate::protocol::stable_v1::records::contract_table::{
            CONTRACT_TABLE_OFFSET, ContractTableV1,
        };

        let start = DOMAIN_LAYOUT_TABLE_OFFSET;
        let end = start + DomainLayoutTableV1::BYTE_LEN;
        for (name, other_start, other_len) in [
            ("CTT0", CONTRACT_TABLE_OFFSET, ContractTableV1::BYTE_LEN),
            (
                "public entry table reservation",
                ENTRY_ABI_TABLE_OFFSET,
                RESERVED_ENTRY_DIRECTORY_BYTES,
            ),
        ] {
            let other_end = other_start + other_len;
            assert!(
                end <= other_start || start >= other_end,
                "DLT0 [{start:#x},{end:#x}) overlaps {name} [{other_start:#x},{other_end:#x})"
            );
        }
        use crate::protocol::stable_v1::records::{layout::shared, resource_budget};
        assert_eq!(
            start,
            (ENTRY_ABI_TABLE_OFFSET + RESERVED_ENTRY_DIRECTORY_BYTES + 15) & !15
        );
        assert_eq!(end - start, 16 + 64 * 28);
        assert!(
            end <= shared::POOL_ABI_RESERVATION_SIZE,
            "complete DLT0 exceeds ABI reservation"
        );
        for (other_start, other_len) in [
            (
                shared::EXECUTION_INPUT_OFFSET,
                resource_budget::EXECUTION_INPUT_BYTES,
            ),
            (
                shared::ACTIVE_PROFILE_BLOB_OFFSET,
                resource_budget::PROFILE_BYTES,
            ),
            (
                shared::DOMAIN_DIRECTORY_OFFSET,
                super::super::super::domain_table::DomainTableV1::BYTE_LEN,
            ),
            (
                shared::SERVICE_CAP_DIRECTORY_OFFSET,
                super::super::super::service_cap::ServiceCapTableV1::BYTE_LEN,
            ),
        ] {
            let other_end = other_start.checked_add(other_len).unwrap();
            assert!(end <= other_start || start >= other_end);
        }
        assert_eq!(start % 16, 0);
    }
}
