//! Frozen Slot V1 FREE bitmap and deterministic selection state machine.
//!
//! Paper: root occupies `SlotID=0`. Nested first-touch still looks like lowest-free
//! (all unused slots have [`INVALID_DOMAIN_ID`]). After RETURN, FREE slots keep
//! [`LastDomainID`](select_slot); the next CALL prefers affinity, then virgin,
//! then foreign min — not “any FREE → lowest”.
//! TxPlane kernel maps `SlotID s` ↔ deploy pid `s + 1` ([`slot_id_to_pid`] / [`pid_to_slot_id`]).
//!
//! Host may stamp [`SlotFreeBitmapV1`] (`SFB0`) beside DCT0 so GK boots from a
//! deploy-time FREE snapshot (templates pinned) instead of re-deriving pins.

use crate::protocol::stable_v1::records::domain::domain_catalog::{
    DOMAIN_CATALOG_OFFSET, DomainCatalogV1,
};
use crate::protocol::stable_v1::records::layout::shared::{
    POOL_ABI_RESERVATION_BASE, POOL_PROCESS_SLOT_COUNT, POOL_USER_PID_INIT,
};

/// Root slot in the paper address-space model (always occupied while a tx runs).
pub const ROOT_SLOT_ID: u32 = 0;

/// Paper `INVALID_DOMAIN_ID`: slot never successfully loaded a domain this tx.
pub const INVALID_DOMAIN_ID: u32 = 0;

/// `LastDomainID` table length (matches 32-bit FREE bitmap).
pub const LAST_DOMAIN_SLOT_CAP: usize = 32;

/// TxPlane demo ExecutionProfile slot cap (active ASP geometry MaxSlots is 248).
///
/// Hot-path [`SlotIdAllocator::max_slots`] and stamped [`SlotFreeBitmapV1::max_slots`]
/// must equal this value; geometric `layout::max_slots(ASP)` must be `>=` it.
pub const TXPLANE_DEMO_MAX_SLOTS: u32 =
    crate::protocol::stable_v1::records::resource_budget::ACTIVE_SLOTS;

/// Preserve the sealed image handle. Images are Host-owned and do not occupy
/// activation slots; a handle must never be converted into a warehouse PID.
#[inline]
pub const fn txplane_demo_image_anchor_pid(domain_image_handle: u32) -> u32 {
    domain_image_handle
}

/// Non-root activation PIDs must not be treated as clone-source storage.
#[inline]
pub const fn is_txplane_demo_forbidden_template_pid(pid: u32) -> bool {
    match pid_to_slot_id(pid) {
        Some(slot) => slot >= 1 && slot < TXPLANE_DEMO_MAX_SLOTS,
        None => false,
    }
}

/// Wire magic `"SFB0"` (little-endian) — initial FREE / template pin snapshot.
pub const SLOT_FREE_BITMAP_MAGIC: u32 = u32::from_le_bytes(*b"SFB0");
pub const SLOT_FREE_BITMAP_VERSION: u32 = 2;
/// Immediately after [`DomainCatalogV1`] in the ABI reservation (16-byte aligned).
pub const SLOT_FREE_BITMAP_OFFSET: u32 =
    (DOMAIN_CATALOG_OFFSET + DomainCatalogV1::BYTE_LEN + 15) & !15;

const _: () = assert!(SLOT_FREE_BITMAP_OFFSET + 20 <= 0x1000);

/// Host-stamped initial free-slot bitmap (D3 deploy seal).
///
/// - `free_bits`: bit `i` set ⇒ paper `SlotID i` is free for CrossDomain rent
/// - `template_bits`: bit `i` set ⇒ image-anchor / must not be freed on EXIT
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotFreeBitmapV1 {
    pub magic: u32,
    pub version: u32,
    pub max_slots: u32,
    pub free_bits: u32,
    pub template_bits: u32,
}

impl SlotFreeBitmapV1 {
    pub const BYTE_LEN: u32 = 20;

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE + SLOT_FREE_BITMAP_OFFSET
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.magic == SLOT_FREE_BITMAP_MAGIC
            && self.version == SLOT_FREE_BITMAP_VERSION
            && self.max_slots > 0
            && self.max_slots <= 32
            && ((self.free_bits | self.template_bits) & !slot_mask(self.max_slots)) == 0
            && (self.free_bits & self.template_bits) == 0
            && (self.free_bits & 1) == 0
            && (self.template_bits & 1) != 0
    }

    /// Build from catalog image-anchor pids: root + templates occupied, rest free.
    pub fn from_template_pids(template_pids: &[u32], max_slots: u32) -> Self {
        let max = if max_slots == 0 {
            0
        } else if max_slots > 32 {
            32
        } else {
            max_slots
        };
        let mut a = SlotIdAllocator::new_with_root_reserved(max);
        let mut template_bits = 0u32;
        // Root is always an anchor while the tx runs.
        if max > 0 {
            template_bits |= 1u32 << ROOT_SLOT_ID;
        }
        for &pid in template_pids {
            if let Some(slot_id) = pid_to_slot_id(pid) {
                let _ = a.mark_occupied(slot_id);
                if slot_id < max {
                    template_bits |= 1u32 << slot_id;
                }
            }
        }
        Self {
            magic: SLOT_FREE_BITMAP_MAGIC,
            version: SLOT_FREE_BITMAP_VERSION,
            max_slots: max,
            free_bits: a.free_bits(),
            template_bits,
        }
    }

    /// Convenience: collect unique `deploy_pid`s from a valid catalog.
    pub fn from_domain_catalog(catalog: &DomainCatalogV1) -> Self {
        let mut snapshot = Self::from_template_pids(&[], POOL_PROCESS_SLOT_COUNT);
        if catalog.is_valid() {
            let count = (catalog.entry_count as usize).min(catalog.entries.len());
            for e in catalog.entries[..count].iter() {
                if let Some(slot) = pid_to_slot_id(e.deploy_pid) {
                    if slot < snapshot.max_slots {
                        snapshot.template_bits |= 1 << slot;
                        snapshot.free_bits &= !(1 << slot);
                    }
                }
            }
        }
        snapshot
    }

    /// TxPlane demo SFB0: pin paper Slot0 / pid 1 only, [`TXPLANE_DEMO_MAX_SLOTS`].
    pub fn txplane_demo_root_only() -> Self {
        Self::from_template_pids(&[POOL_USER_PID_INIT], TXPLANE_DEMO_MAX_SLOTS)
    }

    /// Valid production stamp: exactly 31 slots and only the root pinned.
    #[inline]
    pub const fn is_txplane_demo_root_only(self) -> bool {
        self.is_valid()
            && self.max_slots == TXPLANE_DEMO_MAX_SLOTS
            && (self.template_bits & !1u32) == 0
            && (self.template_bits & 1u32) != 0
    }

    /// Reconstruct a live allocator from this stamp.
    #[inline]
    pub fn to_allocator(self) -> Option<SlotIdAllocator> {
        if !self.is_valid() {
            return None;
        }
        Some(SlotIdAllocator::from_free_bits(
            self.free_bits,
            self.max_slots,
        ))
    }
}

/// Guest occupancy log (`SOCC`) — TxPlane nested e2e samples occupied SlotID bits.
pub const SLOT_OCCUPANCY_LOG_MAGIC: u32 = u32::from_le_bytes(*b"SOCC");
pub const SLOT_OCCUPANCY_LOG_VERSION: u32 = 2;
/// Independent bounded diagnostic reservation, before the Profile blob.
pub const SLOT_OCCUPANCY_LOG_OFFSET: u32 = 0x0002_4000;
pub const SLOT_OCCUPANCY_LOG_CAP: usize = 64;

const fn slot_mask(max_slots: u32) -> u32 {
    if max_slots >= 32 {
        u32::MAX
    } else {
        (1u32 << max_slots) - 1
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotOccupancyLogV1 {
    pub magic: u32,
    pub version: u32,
    pub count: u32,
    pub reserved: u32,
    pub occupied_bits: [u32; SLOT_OCCUPANCY_LOG_CAP],
}

impl SlotOccupancyLogV1 {
    pub const BYTE_LEN: u32 = 16 + 4 * SLOT_OCCUPANCY_LOG_CAP as u32;

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE + SLOT_OCCUPANCY_LOG_OFFSET
    }

    #[inline]
    pub const fn empty() -> Self {
        Self {
            magic: SLOT_OCCUPANCY_LOG_MAGIC,
            version: SLOT_OCCUPANCY_LOG_VERSION,
            count: 0,
            reserved: 0,
            occupied_bits: [0; SLOT_OCCUPANCY_LOG_CAP],
        }
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.magic == SLOT_OCCUPANCY_LOG_MAGIC
            && self.version == SLOT_OCCUPANCY_LOG_VERSION
            && (self.count as usize) <= SLOT_OCCUPANCY_LOG_CAP
    }

    /// Append one occupied-bit sample (`bit i` = paper SlotID `i` in use).
    #[inline]
    pub fn push(&mut self, occupied_bits: u32) -> bool {
        if !self.is_valid() {
            *self = Self::empty();
        }
        let i = self.count as usize;
        if i >= SLOT_OCCUPANCY_LOG_CAP {
            return false;
        }
        self.occupied_bits[i] = occupied_bits;
        self.count = self.count.saturating_add(1);
        true
    }
}

/// Bitset free-list: bit `i` set ⇒ `SlotID i` is free.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotIdAllocator {
    /// Bits `[0, max_slots)` : 1 = free, 0 = occupied.
    free_bits: u32,
    max_slots: u32,
}

impl SlotIdAllocator {
    /// Fresh allocator: all slots free, then mark [`ROOT_SLOT_ID`] occupied.
    pub const fn new_with_root_reserved(max_slots: u32) -> Self {
        let max = if max_slots == 0 {
            0
        } else if max_slots > 32 {
            32
        } else {
            max_slots
        };
        let mut free_bits = if max == 0 {
            0
        } else if max == 32 {
            u32::MAX
        } else {
            (1u32 << max) - 1
        };
        // Root occupied.
        if max > 0 {
            free_bits &= !1u32;
        }
        Self {
            free_bits,
            max_slots: max,
        }
    }

    /// TxPlane kernel default: [`POOL_PROCESS_SLOT_COUNT`] slots, root reserved.
    pub const fn txplane_default() -> Self {
        Self::new_with_root_reserved(POOL_PROCESS_SLOT_COUNT)
    }

    /// TxPlane demo: [`TXPLANE_DEMO_MAX_SLOTS`], root reserved, no extra pins.
    pub const fn txplane_demo_default() -> Self {
        Self::new_with_root_reserved(TXPLANE_DEMO_MAX_SLOTS)
    }

    /// Restore from a stamped / saved bitset (D3 SFB0).
    pub const fn from_free_bits(free_bits: u32, max_slots: u32) -> Self {
        let max = if max_slots == 0 {
            0
        } else if max_slots > 32 {
            32
        } else {
            max_slots
        };
        let mask = if max == 0 {
            0
        } else if max == 32 {
            u32::MAX
        } else {
            (1u32 << max) - 1
        };
        Self {
            free_bits: free_bits & mask,
            max_slots: max,
        }
    }

    #[inline]
    pub const fn max_slots(&self) -> u32 {
        self.max_slots
    }

    #[inline]
    pub const fn free_bits(&self) -> u32 {
        self.free_bits
    }

    /// Occupied mask in `[0, max_slots)` (`1` = in use).
    #[inline]
    pub const fn occupied_bits(&self) -> u32 {
        let max = self.max_slots;
        let all = if max == 0 {
            0
        } else if max >= 32 {
            u32::MAX
        } else {
            (1u32 << max) - 1
        };
        all & !self.free_bits
    }

    /// Whether `slot_id` is currently free.
    #[inline]
    pub const fn is_free(&self, slot_id: u32) -> bool {
        if slot_id >= self.max_slots {
            return false;
        }
        (self.free_bits & (1u32 << slot_id)) != 0
    }

    /// Whether `slot_id` is occupied.
    #[inline]
    pub const fn is_occupied(&self, slot_id: u32) -> bool {
        slot_id < self.max_slots && !self.is_free(slot_id)
    }

    /// Allocate the lowest free `SlotID`, or `None` if exhausted.
    ///
    /// Nested first-touch / exhaust still use this shape. CrossDomain CALL on
    /// GK uses [`select_slot`] so RETURN affinity is not clobbered.
    pub fn alloc_lowest(&mut self) -> Option<u32> {
        if self.free_bits == 0 {
            return None;
        }
        let id = self.free_bits.trailing_zeros();
        if id >= self.max_slots {
            return None;
        }
        self.free_bits &= !(1u32 << id);
        Some(id)
    }

    /// Return `slot_id` to the free set. Refusing to free the root keeps §11.1 shape.
    pub fn free(&mut self, slot_id: u32) -> bool {
        if slot_id == ROOT_SLOT_ID || slot_id >= self.max_slots {
            return false;
        }
        self.free_bits |= 1u32 << slot_id;
        true
    }

    /// Mark occupied without allocating (e.g. pin a template / image anchor).
    pub fn mark_occupied(&mut self, slot_id: u32) -> bool {
        if slot_id >= self.max_slots {
            return false;
        }
        self.free_bits &= !(1u32 << slot_id);
        true
    }

    /// Occupy the slot chosen by [`select_slot`], or `None` if exhausted.
    pub fn alloc_select(&mut self, last_domain: &[u32], domain_id: u32) -> Option<u32> {
        let id = select_slot(self, last_domain, domain_id)?;
        if !self.mark_occupied(id) {
            return None;
        }
        Some(id)
    }
}

/// T3 §3.5 `SelectSlot(d)` over currently FREE slots (occupied never selected).
///
/// ```text
/// 1. min { s | FREE(s) and LastDomainID(s) == d }
/// 2. min { s | FREE(s) and LastDomainID(s) == INVALID }
/// 3. min { s | FREE(s) and LastDomainID(s) != d and != INVALID }
/// 4. SlotExhausted
/// ```
///
/// `last_domain[s]` is the domain last **successfully** loaded in `s` this
/// transaction (`INVALID_DOMAIN_ID` if never). Missing entries read as invalid.
#[inline]
pub fn select_slot(alloc: &SlotIdAllocator, last_domain: &[u32], domain_id: u32) -> Option<u32> {
    let max = alloc.max_slots();
    let mut virgin = None;
    let mut foreign = None;
    let mut s = 0u32;
    while s < max {
        if alloc.is_free(s) {
            let last = last_domain
                .get(s as usize)
                .copied()
                .unwrap_or(INVALID_DOMAIN_ID);
            if domain_id != INVALID_DOMAIN_ID && last == domain_id {
                return Some(s);
            }
            if last == INVALID_DOMAIN_ID {
                if virgin.is_none() {
                    virgin = Some(s);
                }
            } else if last != domain_id && foreign.is_none() {
                foreign = Some(s);
            }
        }
        s += 1;
    }
    virgin.or(foreign)
}

/// TxPlane kernel: paper `SlotID` → deploy pid (`1..=max`).
#[inline]
pub const fn slot_id_to_pid(slot_id: u32) -> u32 {
    slot_id.saturating_add(1)
}

/// TxPlane kernel: deploy pid → paper `SlotID`.
#[inline]
pub const fn pid_to_slot_id(pid: u32) -> Option<u32> {
    if pid == 0 {
        return None;
    }
    Some(pid.saturating_sub(1))
}

/// CrossDomain EXIT releases the child view (T2-N / N4).
///
/// Historically `is_same_slot_nest=true` skipped release; T3-policy P-B removed nest,
/// so callers always pass `false`.
#[inline]
pub const fn release_view_on_exit(is_same_slot_nest: bool) -> bool {
    !is_same_slot_nest
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::stable_v1::records::domain::domain_catalog::DomainCatalogEntryV1;

    #[test]
    fn root_reserved_lowest_free_sequence() {
        let mut a = SlotIdAllocator::new_with_root_reserved(5);
        assert!(a.is_occupied(ROOT_SLOT_ID));
        assert_eq!(a.alloc_lowest(), Some(1));
        assert_eq!(a.alloc_lowest(), Some(2));
        assert_eq!(a.alloc_lowest(), Some(3));
        assert!(a.free(2));
        // §11.1: after free(2), next activation re-picks lowest free — not 4.
        assert_eq!(a.alloc_lowest(), Some(2));
        assert_eq!(a.alloc_lowest(), Some(4));
        assert!(a.alloc_lowest().is_none());
    }

    #[test]
    fn cannot_free_root() {
        let mut a = SlotIdAllocator::txplane_default();
        assert!(!a.free(ROOT_SLOT_ID));
        assert!(a.is_occupied(ROOT_SLOT_ID));
    }

    #[test]
    fn txplane_pid_slot_bijection() {
        assert_eq!(slot_id_to_pid(0), 1);
        assert_eq!(pid_to_slot_id(1), Some(0));
        assert_eq!(pid_to_slot_id(0), None);
    }

    #[test]
    fn n4_release_policy() {
        assert!(release_view_on_exit(false)); // CrossDomain EXIT
        assert!(!release_view_on_exit(true)); // same-slot nest
    }

    #[test]
    fn sfb0_from_catalog_pins_templates() {
        let cat = DomainCatalogV1::from_entries(
            1,
            &[
                DomainCatalogEntryV1 {
                    target_id: 1,
                    domain_id: 1,
                    deploy_pid: 1,
                    entry_rva: 0,
                    flags: 0,
                },
                DomainCatalogEntryV1 {
                    target_id: 2,
                    domain_id: 2,
                    deploy_pid: 2,
                    entry_rva: 0,
                    flags: 0,
                },
                DomainCatalogEntryV1 {
                    target_id: 4,
                    domain_id: 3,
                    deploy_pid: 4,
                    entry_rva: 0,
                    flags: 0,
                },
            ],
        );
        let sfb = SlotFreeBitmapV1::from_domain_catalog(&cat);
        assert!(sfb.is_valid());
        let mut a = sfb.to_allocator().expect("alloc");
        // pids 1,2,4 → slot_ids 0,1,3 pinned; lowest free = 2 → pid 3.
        assert_eq!(a.alloc_lowest(), Some(2));
        assert!(sfb.template_bits & (1 << 1) != 0); // pid2
        assert!(sfb.template_bits & (1 << 3) != 0); // pid4
    }

    #[test]
    fn txplane_demo_sfb_pins_root_only_max_slots_31() {
        let sfb = SlotFreeBitmapV1::txplane_demo_root_only();
        assert!(sfb.is_valid());
        assert!(sfb.is_txplane_demo_root_only());
        assert_eq!(sfb.max_slots, TXPLANE_DEMO_MAX_SLOTS);
        assert_eq!(sfb.template_bits, 1u32 << ROOT_SLOT_ID);
        let mut a = sfb.to_allocator().expect("alloc");
        assert_eq!(a.max_slots(), TXPLANE_DEMO_MAX_SLOTS);
        // Nested 3: {0} → {0,1} → {0,1,2} → {0,1}
        assert_eq!(a.alloc_lowest(), Some(1));
        assert_eq!(a.alloc_lowest(), Some(2));
        assert!(a.is_occupied(0) && a.is_occupied(1) && a.is_occupied(2));
        assert!(a.free(2));
        assert!(!a.is_occupied(2));
        assert!(a.is_occupied(0) && a.is_occupied(1));
        // Exhaust every admitted slot; geometric SlotID 31 remains unavailable.
        for slot in 2..TXPLANE_DEMO_MAX_SLOTS {
            assert_eq!(a.alloc_lowest(), Some(slot));
        }
        assert_eq!(a.occupied_bits(), 0x7fff_ffff);
        assert!(!a.mark_occupied(31));
        assert!(a.alloc_lowest().is_none());
        assert!(
            SlotIdAllocator::txplane_demo_default()
                .alloc_lowest()
                .is_some()
        );
    }

    #[test]
    fn txplane_demo_images_do_not_consume_activation_slots() {
        assert_eq!(txplane_demo_image_anchor_pid(1), 1);
        assert_eq!(txplane_demo_image_anchor_pid(2), 2);
        assert_eq!(txplane_demo_image_anchor_pid(3), 3);
        assert_eq!(txplane_demo_image_anchor_pid(6), 6);
        assert!(is_txplane_demo_forbidden_template_pid(2));
        assert!(!is_txplane_demo_forbidden_template_pid(1));
        assert!(is_txplane_demo_forbidden_template_pid(31));
        assert!(!is_txplane_demo_forbidden_template_pid(32));
    }

    #[test]
    fn production_stamp_rejects_unadmitted_and_conflicting_bits() {
        let root = SlotFreeBitmapV1::txplane_demo_root_only();
        assert_eq!(root.free_bits, 0x7fff_fffe);
        for bad in [
            SlotFreeBitmapV1 {
                free_bits: root.free_bits | (1 << 31),
                ..root
            },
            SlotFreeBitmapV1 {
                template_bits: root.template_bits | (1 << 31),
                ..root
            },
            SlotFreeBitmapV1 {
                free_bits: root.free_bits | 1,
                ..root
            },
            SlotFreeBitmapV1 {
                template_bits: root.template_bits | 2,
                ..root
            },
            SlotFreeBitmapV1 { version: 1, ..root },
        ] {
            assert!(!bad.is_valid());
            assert!(bad.to_allocator().is_none());
            assert!(!bad.is_txplane_demo_root_only());
        }
        assert!(
            !SlotFreeBitmapV1 {
                max_slots: 32,
                ..root
            }
            .is_txplane_demo_root_only()
        );
    }

    /// Paper T3 §3.5: `A → B → return → C → return → B` (S0 root occupied).
    #[test]
    fn select_slot_affinity_then_virgin_then_foreign() {
        let mut a = SlotIdAllocator::new_with_root_reserved(5);
        let mut last = [INVALID_DOMAIN_ID; LAST_DOMAIN_SLOT_CAP];
        last[0] = 1; // root A, occupied — ignored by SelectSlot
        const B: u32 = 2;
        const C: u32 = 3;
        const F: u32 = 10;

        assert_eq!(a.alloc_select(&last, B), Some(1));
        last[1] = B;
        assert!(a.free(1));
        // C must not clobber B's FREE affinity; take virgin S2.
        assert_eq!(a.alloc_select(&last, C), Some(2));
        last[2] = C;
        assert!(a.free(2));
        assert_eq!(select_slot(&a, &last, B), Some(1));
        assert_eq!(a.alloc_select(&last, B), Some(1));
        assert!(a.free(1));

        // Fill 1–4 with B,C,D,E affinities then F is foreign min=1.
        last[1] = B;
        last[2] = C;
        last[3] = 4;
        last[4] = 5;
        assert_eq!(select_slot(&a, &last, F), Some(1));
        assert_eq!(a.alloc_select(&last, F), Some(1));
        assert!(a.is_occupied(1));
        assert!(a.is_free(2));
    }

    #[test]
    fn select_slot_two_slots_foreign_replace() {
        let mut a = SlotIdAllocator::new_with_root_reserved(2);
        let mut last = [INVALID_DOMAIN_ID; LAST_DOMAIN_SLOT_CAP];
        last[0] = 1;
        const B: u32 = 2;
        const C: u32 = 3;
        assert_eq!(a.alloc_select(&last, B), Some(1));
        last[1] = B;
        assert!(a.free(1));
        assert_eq!(select_slot(&a, &last, C), Some(1));
        assert_eq!(a.alloc_select(&last, C), Some(1));
    }

    #[test]
    fn select_slot_skips_occupied_same_domain() {
        let mut a = SlotIdAllocator::new_with_root_reserved(5);
        let mut last = [INVALID_DOMAIN_ID; LAST_DOMAIN_SLOT_CAP];
        last[0] = 1;
        const A: u32 = 1;
        assert_eq!(a.alloc_select(&last, A), Some(1));
        last[1] = A;
        // Nested re-enter A: S0 occupied (root) and S1 occupied — new virgin S2.
        assert_eq!(select_slot(&a, &last, A), Some(2));
        assert_eq!(a.alloc_select(&last, A), Some(2));
    }

    #[test]
    fn select_slot_nested_first_touch_matches_lowest() {
        let mut a = SlotIdAllocator::txplane_demo_default();
        let last = [INVALID_DOMAIN_ID; LAST_DOMAIN_SLOT_CAP];
        for slot in 1..TXPLANE_DEMO_MAX_SLOTS {
            assert_eq!(a.alloc_select(&last, slot + 1), Some(slot));
        }
        assert!(a.alloc_select(&last, 32).is_none());
    }

    #[test]
    fn select_slot_abort_does_not_need_last_domain_write() {
        let mut a = SlotIdAllocator::new_with_root_reserved(5);
        let last = [INVALID_DOMAIN_ID; LAST_DOMAIN_SLOT_CAP];
        let s = a.alloc_select(&last, 2).expect("virgin");
        assert_eq!(s, 1);
        assert!(a.free(s));
        // No LastDomain commit → still virgin S1, not affinity.
        assert_eq!(select_slot(&a, &last, 2), Some(1));
        assert_eq!(select_slot(&a, &last, 3), Some(1));
    }
}
