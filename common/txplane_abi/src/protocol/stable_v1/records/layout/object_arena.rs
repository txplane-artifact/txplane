//! Frozen Layout V1 object-arena reserve and deterministic allocator.
//!
//! Tech point 2 §2.3: objects occupy page-aligned ranges in
//! `[object_arena_base, object_arena_end)` that do not move or recycle within a
//! transaction. **Grant state machine / fees / KCALL validation** belong to
//! tech point 5 — this module only reserves VA and hands out ranges.
//!
//! Tech point 2 PTE reservation (G5): interpreter `memory_view` may BIND the
//! allocated object VPN into the shared GlobalMap and publish per-view
//! `SET_VIEW_PERM` / `CLEAR_VIEW_PERM` (R → RW handoff). Do not fold Grant
//! logic into `HCALL_MEMORY_BATCH`.
//!
//! Paper: `ObjectArenaReserve = kernel_base - object_arena_base`.

use crate::protocol::stable_v1::records::layout::address_space::{
    AddressSpaceProfileV1, KERNEL_SPAWN_ADDRESS_SPACE_V1, TXPLANE_OBJECT_ARENA_RESERVE_PAPER,
    object_arena_reserve_paper,
};
use crate::protocol::stable_v1::records::layout::shared::POOL_USER_PAGE_SIZE;

/// TxPlane kernel shared-object VA capacity (64 MiB) — alias of paper reserve.
pub const TXPLANE_OBJECT_ARENA_RESERVE: u32 = TXPLANE_OBJECT_ARENA_RESERVE_PAPER;

/// Half-open virtual range for one imported object (`[base, base+len)`).
///
/// `len` is the page-aligned span (`AlignP(LogicalLength)`); trailing bytes
/// beyond the logical length are zeroed at materialization (T5), not here.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArenaRangeV1 {
    pub base: u32,
    pub len: u32,
}

impl ArenaRangeV1 {
    pub const BYTE_LEN: u32 = 8;

    #[inline]
    pub const fn end(self) -> u32 {
        self.base.saturating_add(self.len)
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// Why an object-arena allocation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectArenaError {
    /// `logical_len == 0`.
    EmptyObject,
    /// Next aligned range would leave `[object_arena_base, object_arena_end)`.
    Exhausted,
    /// Profile has no published reserve (should not happen for TxPlane kernel V1).
    NoReserve,
}

#[inline]
const fn align_up_page(x: u32) -> u32 {
    (x.saturating_add(POOL_USER_PAGE_SIZE - 1)) & !(POOL_USER_PAGE_SIZE - 1)
}

/// Exclusive end of the TxPlane kernel object-arena VA window.
#[inline]
pub const fn object_arena_end(profile: &AddressSpaceProfileV1) -> u32 {
    profile
        .object_arena_base
        .saturating_add(object_arena_reserve(profile))
}

/// Published VA capacity for the shared object arena.
///
/// Paper profiles: `kernel_base - object_arena_base`. Active TxPlane kernel matches
/// [`TXPLANE_OBJECT_ARENA_RESERVE`].
#[inline]
pub const fn object_arena_reserve(profile: &AddressSpaceProfileV1) -> u32 {
    if profile.kernel_base > profile.object_arena_base {
        object_arena_reserve_paper(profile)
    } else {
        0
    }
}

/// Whether `[va, va+len)` lies entirely in the object-arena VA reserve.
#[inline]
pub const fn va_in_object_arena(profile: &AddressSpaceProfileV1, va: u32, len: u32) -> bool {
    if len == 0 {
        return true;
    }
    let end = object_arena_end(profile);
    let Some(range_end) = va.checked_add(len) else {
        return false;
    };
    va >= profile.object_arena_base && range_end <= end
}

/// Monotonic page-aligned allocator for [`ArenaRangeV1`] (T2 §2.3).
///
/// Does **not** touch MemoryView / PTE / Grant. Ranges are never recycled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectArenaAllocator {
    next: u32,
    end: u32,
    base: u32,
}

impl ObjectArenaAllocator {
    /// Fresh allocator covering the profile's object-arena VA window.
    pub const fn new(profile: &AddressSpaceProfileV1) -> Self {
        let reserve = object_arena_reserve(profile);
        let base = profile.object_arena_base;
        Self {
            next: base,
            end: base.saturating_add(reserve),
            base,
        }
    }

    /// Bytes still available (not page-rounded).
    #[inline]
    pub const fn remaining(&self) -> u32 {
        self.end.saturating_sub(self.next)
    }

    /// Allocate a page-aligned range for an object of `logical_len` bytes.
    pub fn alloc(&mut self, logical_len: u32) -> Result<ArenaRangeV1, ObjectArenaError> {
        if logical_len == 0 {
            return Err(ObjectArenaError::EmptyObject);
        }
        if self.end <= self.base {
            return Err(ObjectArenaError::NoReserve);
        }
        let base = align_up_page(self.next);
        let span = align_up_page(logical_len);
        let Some(obj_end) = base.checked_add(span) else {
            return Err(ObjectArenaError::Exhausted);
        };
        if obj_end > self.end || base < self.base {
            return Err(ObjectArenaError::Exhausted);
        }
        self.next = obj_end;
        Ok(ArenaRangeV1 { base, len: span })
    }
}

const _: () = assert!(core::mem::size_of::<ArenaRangeV1>() == 8);
const _: () = assert!(TXPLANE_OBJECT_ARENA_RESERVE % POOL_USER_PAGE_SIZE == 0);
const _: () =
    assert!(object_arena_reserve(&KERNEL_SPAWN_ADDRESS_SPACE_V1) == TXPLANE_OBJECT_ARENA_RESERVE);
const _: () = assert!(
    object_arena_end(&KERNEL_SPAWN_ADDRESS_SPACE_V1)
        == KERNEL_SPAWN_ADDRESS_SPACE_V1.kernel_base
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txplane_reserve_meets_kernel_base() {
        let p = KERNEL_SPAWN_ADDRESS_SPACE_V1;
        assert_eq!(p.object_arena_base, 0xF800_0000);
        assert_eq!(object_arena_reserve(&p), 0x0400_0000);
        assert_eq!(object_arena_end(&p), 0xFC00_0000);
        assert!(va_in_object_arena(&p, 0xF800_0000, 4096));
        assert!(!va_in_object_arena(&p, 0xF7FF_F000, 4096));
        assert!(!va_in_object_arena(&p, 0xFC00_0000, 1));
    }

    #[test]
    fn allocator_is_monotonic_and_page_aligned() {
        let mut a = ObjectArenaAllocator::new(&KERNEL_SPAWN_ADDRESS_SPACE_V1);
        let r0 = a.alloc(1).unwrap();
        assert_eq!(r0.base, 0xF800_0000);
        assert_eq!(r0.len, 4096);
        let r1 = a.alloc(4097).unwrap();
        assert_eq!(r1.base, 0xF800_1000);
        assert_eq!(r1.len, 8192);
        assert!(r1.base >= r0.end());
    }

    #[test]
    fn allocator_exhausts_deterministically() {
        let mut a = ObjectArenaAllocator::new(&KERNEL_SPAWN_ADDRESS_SPACE_V1);
        assert_eq!(
            a.alloc(TXPLANE_OBJECT_ARENA_RESERVE + 1),
            Err(ObjectArenaError::Exhausted)
        );
        let _ = a.alloc(TXPLANE_OBJECT_ARENA_RESERVE).unwrap();
        assert_eq!(a.alloc(1), Err(ObjectArenaError::Exhausted));
    }

    #[test]
    fn rejects_empty_object() {
        let mut a = ObjectArenaAllocator::new(&KERNEL_SPAWN_ADDRESS_SPACE_V1);
        assert_eq!(a.alloc(0), Err(ObjectArenaError::EmptyObject));
    }
}
