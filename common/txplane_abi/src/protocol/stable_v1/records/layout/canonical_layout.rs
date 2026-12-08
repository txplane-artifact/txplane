//! Frozen Layout V1 canonical slot-region algorithm (T2 / T2-H / G7).
//!
//! Pure function: `(SlotBase, slot_span, layout sizes) →` page-aligned regions.
//! Host and kernel must not invent alternate segment bases.
//!
//! ## TxPlane kernel (authoritative for F2)
//!
//! Domain content starts at `image_base = slot_base + POOL_SLOT_IMAGE_OFFSET`
//! (boot prefix `[slot_base, image_base)` is outside [`DomainLayout`](crate::protocol::stable_v1::records::domain_image::DomainLayoutV1)).
//! Use [`canonical_slot_regions_at_image`]. Equivalent paper rewrite:
//! `code_base = S + IMAGE_OFFSET` (see design §3.2 TxPlane kernel footnote / G7).
//!
//! ## Paper ideal
//!
//! Layouts with `code_base = SlotBase` use [`canonical_slot_regions`] only as a
//! reference; TxPlane kernel does **not** migrate to that geometry (G7 option B declined).

use crate::protocol::stable_v1::records::core::PAGE_SIZE;
use crate::protocol::stable_v1::records::layout::shared::{
    POOL_SLOT_IMAGE_OFFSET, POOL_SLOT_INITIAL_SP_DELTA,
};

/// Sizes consumed by the canonical algorithm (mirrors `DomainLayoutV1` fields).
///
/// Kept here (not importing `domain_image`) to avoid a `layout` ↔ `domain_image` cycle.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LayoutSizesV1 {
    pub code_size: u32,
    pub rodata_size: u32,
    pub data_size: u32,
    pub heap_size: u32,
    pub stack_size: u32,
}

/// Half-open VA window `[base, end)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VaRangeV1 {
    pub base: u32,
    pub end: u32,
}

impl VaRangeV1 {
    #[inline]
    pub const fn len(self) -> u32 {
        self.end.saturating_sub(self.base)
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.end <= self.base
    }
}

/// Page-mapped regions inside one slot (gaps / guard stay unmapped).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanonicalSlotRegionsV1 {
    pub slot_base: u32,
    pub slot_end: u32,
    /// TxPlane kernel boot prefix; empty when code starts at `slot_base`.
    pub boot: VaRangeV1,
    pub code: VaRangeV1,
    pub rodata: VaRangeV1,
    pub data: VaRangeV1,
    pub heap: VaRangeV1,
    /// Unmapped guard page immediately below [`Self::stack`].
    pub stack_guard: VaRangeV1,
    pub stack: VaRangeV1,
}

impl CanonicalSlotRegionsV1 {
    /// Exclusive end of RX code (alias of `code.end`).
    #[inline]
    pub const fn code_end(self) -> u32 {
        self.code.end
    }

    /// First byte of the contiguous RW private area after code+rodata, if any.
    #[inline]
    pub const fn data_start(self) -> u32 {
        if !self.data.is_empty() {
            self.data.base
        } else if !self.heap.is_empty() {
            self.heap.base
        } else {
            self.stack.base
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonicalLayoutError {
    /// `code_size` or `stack_size` is zero (design §3.5).
    EmptyRequiredRegion,
    /// Slot geometry invalid (span, alignment, or image_base).
    BadSlotGeometry,
    /// Intermediate add/align overflowed or wrapped outside the slot.
    ArithmeticBounds,
    /// `heap_end > stack_guard_base` (regions collide / overflow slot).
    RegionsOverlap,
}

#[inline]
const fn align_up_page_u64(x: u64) -> Option<u64> {
    let p = PAGE_SIZE as u64;
    let sum = match x.checked_add(p - 1) {
        Some(v) => v,
        None => return None,
    };
    Some(sum & !(p - 1))
}

#[inline]
fn u32_in_slot(v: u64, slot_base: u32, slot_end: u32) -> Option<u32> {
    if v < u64::from(slot_base) || v > u64::from(slot_end) {
        return None;
    }
    u32::try_from(v).ok()
}

/// Design §3.2: `code_base = S`, `stack_top = S + slot_span`.
pub fn canonical_slot_regions(
    slot_base: u32,
    slot_span: u32,
    sizes: &LayoutSizesV1,
) -> Result<CanonicalSlotRegionsV1, CanonicalLayoutError> {
    canonical_slot_regions_at_image(slot_base, slot_span, slot_base, sizes)
}

/// TxPlane kernel / general: domain code at `image_base`; stack tops at `slot_base + slot_span`.
///
/// `image_base` must satisfy `slot_base ≤ image_base < slot_end` and be page-aligned.
/// Boot `[slot_base, image_base)` is recorded but not sized by `sizes`.
pub fn canonical_slot_regions_at_image(
    slot_base: u32,
    slot_span: u32,
    image_base: u32,
    sizes: &LayoutSizesV1,
) -> Result<CanonicalSlotRegionsV1, CanonicalLayoutError> {
    if sizes.code_size == 0 || sizes.stack_size == 0 {
        return Err(CanonicalLayoutError::EmptyRequiredRegion);
    }
    if slot_span < PAGE_SIZE || slot_span % PAGE_SIZE != 0 {
        return Err(CanonicalLayoutError::BadSlotGeometry);
    }
    if slot_base % PAGE_SIZE != 0 || image_base % PAGE_SIZE != 0 {
        return Err(CanonicalLayoutError::BadSlotGeometry);
    }
    let slot_end_u64 = u64::from(slot_base)
        .checked_add(u64::from(slot_span))
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    if slot_end_u64 > u64::from(u32::MAX) {
        return Err(CanonicalLayoutError::ArithmeticBounds);
    }
    let slot_end = slot_end_u64 as u32;
    if image_base < slot_base || image_base >= slot_end {
        return Err(CanonicalLayoutError::BadSlotGeometry);
    }

    let s = u64::from(image_base);
    let code_span = align_up_page_u64(u64::from(sizes.code_size))
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    let code_base = s;
    let code_end = code_base
        .checked_add(code_span)
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;

    let rodata_base = code_end;
    let rodata_end_raw = rodata_base
        .checked_add(u64::from(sizes.rodata_size))
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    let data_base =
        align_up_page_u64(rodata_end_raw).ok_or(CanonicalLayoutError::ArithmeticBounds)?;

    let data_end_raw = data_base
        .checked_add(u64::from(sizes.data_size))
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    let heap_base =
        align_up_page_u64(data_end_raw).ok_or(CanonicalLayoutError::ArithmeticBounds)?;

    let heap_span = align_up_page_u64(u64::from(sizes.heap_size))
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    let heap_end = heap_base
        .checked_add(heap_span)
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;

    let stack_top = slot_end_u64;
    let stack_span = align_up_page_u64(u64::from(sizes.stack_size))
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    if stack_span > stack_top {
        return Err(CanonicalLayoutError::ArithmeticBounds);
    }
    let stack_base = stack_top - stack_span;
    if stack_base < u64::from(PAGE_SIZE) {
        return Err(CanonicalLayoutError::ArithmeticBounds);
    }
    let stack_guard_base = stack_base - u64::from(PAGE_SIZE);

    if heap_end > stack_guard_base {
        return Err(CanonicalLayoutError::RegionsOverlap);
    }

    // All endpoints must lie in `[slot_base, slot_end]` without wrap.
    let code_base_u = u32_in_slot(code_base, slot_base, slot_end)
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    let code_end_u =
        u32_in_slot(code_end, slot_base, slot_end).ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    let rodata_base_u = u32_in_slot(rodata_base, slot_base, slot_end)
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    // Mapped rodata pages: [rodata_base, data_base) when rodata_size > 0.
    let rodata_map_end_u = u32_in_slot(data_base, slot_base, slot_end)
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    let data_base_u = u32_in_slot(data_base, slot_base, slot_end)
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    let data_map_end_u = u32_in_slot(heap_base, slot_base, slot_end)
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    let heap_base_u = u32_in_slot(heap_base, slot_base, slot_end)
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    let heap_end_u =
        u32_in_slot(heap_end, slot_base, slot_end).ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    let stack_guard_base_u = u32_in_slot(stack_guard_base, slot_base, slot_end)
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    let stack_base_u = u32_in_slot(stack_base, slot_base, slot_end)
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;
    let stack_top_u = u32_in_slot(stack_top, slot_base, slot_end)
        .ok_or(CanonicalLayoutError::ArithmeticBounds)?;

    let rodata = if sizes.rodata_size == 0 {
        VaRangeV1 {
            base: rodata_base_u,
            end: rodata_base_u,
        }
    } else {
        VaRangeV1 {
            base: rodata_base_u,
            end: rodata_map_end_u,
        }
    };
    let data = if sizes.data_size == 0 {
        VaRangeV1 {
            base: data_base_u,
            end: data_base_u,
        }
    } else {
        VaRangeV1 {
            base: data_base_u,
            end: data_map_end_u,
        }
    };
    let heap = if sizes.heap_size == 0 {
        VaRangeV1 {
            base: heap_base_u,
            end: heap_base_u,
        }
    } else {
        VaRangeV1 {
            base: heap_base_u,
            end: heap_end_u,
        }
    };

    Ok(CanonicalSlotRegionsV1 {
        slot_base,
        slot_end,
        boot: VaRangeV1 {
            base: slot_base,
            end: image_base,
        },
        code: VaRangeV1 {
            base: code_base_u,
            end: code_end_u,
        },
        rodata,
        data,
        heap,
        stack_guard: VaRangeV1 {
            base: stack_guard_base_u,
            end: stack_base_u,
        },
        stack: VaRangeV1 {
            base: stack_base_u,
            end: stack_top_u,
        },
    })
}

/// GkSpawn helper: `image_base = slot_base + POOL_SLOT_IMAGE_OFFSET`.
#[inline]
pub fn canonical_slot_regions_gk(
    slot_base: u32,
    slot_span: u32,
    sizes: &LayoutSizesV1,
) -> Result<CanonicalSlotRegionsV1, CanonicalLayoutError> {
    let image_base = slot_base
        .checked_add(POOL_SLOT_IMAGE_OFFSET)
        .ok_or(CanonicalLayoutError::BadSlotGeometry)?;
    canonical_slot_regions_at_image(slot_base, slot_span, image_base, sizes)
}

/// G7 Option A: `next_pc = SlotBase + IMAGE_OFFSET + domain_entry_offset` (4-byte aligned).
#[inline]
pub const fn g7_user_entry_pc(slot_base: u32, domain_entry_offset: u32) -> Option<u32> {
    let image = match slot_base.checked_add(POOL_SLOT_IMAGE_OFFSET) {
        Some(v) => v,
        None => return None,
    };
    let pc = match image.checked_add(domain_entry_offset) {
        Some(v) => v,
        None => return None,
    };
    if pc & 3 != 0 {
        return None;
    }
    Some(pc)
}

/// Paper / T2 §4.2 first-enter `sp = SlotBase + slot_span - 16` (16-byte aligned).
#[inline]
pub const fn paper_user_stack_top(slot_base: u32, slot_span: u32) -> Option<u32> {
    let end = match slot_base.checked_add(slot_span) {
        Some(v) => v,
        None => return None,
    };
    let sp = match end.checked_sub(POOL_SLOT_INITIAL_SP_DELTA) {
        Some(v) => v,
        None => return None,
    };
    if sp & 0xf != 0 {
        return None;
    }
    Some(sp)
}

/// Fill a gap between `heap_end` and `stack_guard` by growing `data_size` (TxPlane kernel ELF bridge).
///
/// Keeps micro RVA-0 ELFs working when only RX extent is known: private RW covers
/// `[data_base, stack_guard)` so post-text data remains mapped. Returns `None` if the
/// base layout already fails.
pub fn layout_sizes_fill_data_to_stack_guard(
    slot_base: u32,
    slot_span: u32,
    image_base: u32,
    mut sizes: LayoutSizesV1,
) -> Option<LayoutSizesV1> {
    sizes.data_size = 0;
    sizes.heap_size = 0;
    let probe = canonical_slot_regions_at_image(slot_base, slot_span, image_base, &sizes).ok()?;
    let fill = probe.stack_guard.base.saturating_sub(probe.data.base);
    sizes.data_size = fill;
    // Confirm the filled layout is valid.
    canonical_slot_regions_at_image(slot_base, slot_span, image_base, &sizes).ok()?;
    Some(sizes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::stable_v1::records::layout::address_space::KERNEL_SPAWN_ADDRESS_SPACE_V1;
    use crate::protocol::stable_v1::records::layout::gk::{
        gk_initial_sp_for_slot, gk_process_slot_base, gk_slot_end, gk_slot_image_base,
    };
    use crate::protocol::stable_v1::records::layout::shared::{
        POOL_PROCESS_SLOT_STRIDE, POOL_SLOT_IMAGE_OFFSET,
    };

    fn micro_sizes(code: u32) -> LayoutSizesV1 {
        LayoutSizesV1 {
            code_size: code,
            rodata_size: 0,
            data_size: 0,
            heap_size: 0,
            stack_size: 0x0004_0000,
        }
    }

    #[test]
    fn design_order_and_determinism() {
        let s = 0x4000_0000u32;
        let span = 0x0100_0000u32; // 16 MiB toy span
        let sizes = LayoutSizesV1 {
            code_size: 0x1000 + 100,
            rodata_size: 100,
            data_size: 0x1800,
            heap_size: 0x2000,
            stack_size: 0x3000,
        };
        let a = canonical_slot_regions(s, span, &sizes).expect("a");
        let b = canonical_slot_regions(s, span, &sizes).expect("b");
        assert_eq!(a, b);
        assert_eq!(a.code.base, s);
        assert_eq!(a.code.end, s + 0x2000); // AlignP(0x1100+100? code=0x1000+100=0x1164 → 0x2000)
        assert_eq!(a.rodata.base, a.code.end);
        assert!(a.data.base >= a.rodata.end || a.rodata.is_empty());
        assert_eq!(a.stack.end, s + span);
        assert_eq!(a.stack_guard.len(), PAGE_SIZE);
        assert_eq!(a.stack_guard.end, a.stack.base);
        assert!(a.heap.end <= a.stack_guard.base);
        assert!(a.boot.is_empty());
    }

    #[test]
    fn txplane_gk_image_base_and_boot() {
        let pid = 2u32;
        let slot_base = gk_process_slot_base(pid);
        let image = gk_slot_image_base(pid);
        let sizes = micro_sizes(0x2074);
        let r = canonical_slot_regions_gk(slot_base, POOL_PROCESS_SLOT_STRIDE, &sizes).expect("gk");
        assert_eq!(r.boot.end, image);
        assert_eq!(r.boot.len(), POOL_SLOT_IMAGE_OFFSET);
        assert_eq!(r.code.base, image);
        assert_eq!(r.code.end, image + 0x3000);
        assert_eq!(r.slot_end, gk_slot_end(pid));
        assert_eq!(r.stack.end, r.slot_end);
        // Same-slot nest RVAs stay in RX.
        assert!(image + 0x1000 < r.code.end);
        assert!(image + 0x2000 < r.code.end);
    }

    #[test]
    fn same_profile_layout_slot_same_va() {
        let p = KERNEL_SPAWN_ADDRESS_SPACE_V1;
        let sizes = LayoutSizesV1 {
            code_size: 0x5000,
            rodata_size: 0x100,
            data_size: 0x2000,
            heap_size: 0x1000,
            stack_size: 0x8000,
        };
        let r0 = canonical_slot_regions_at_image(
            p.user_arena_base,
            p.slot_span,
            p.user_arena_base + POOL_SLOT_IMAGE_OFFSET,
            &sizes,
        )
        .unwrap();
        let r1 = canonical_slot_regions_at_image(
            p.user_arena_base,
            p.slot_span,
            p.user_arena_base + POOL_SLOT_IMAGE_OFFSET,
            &sizes,
        )
        .unwrap();
        assert_eq!(r0, r1);
    }

    #[test]
    fn rejects_overlap_when_heap_hits_stack() {
        let s = 0x4000_0000u32;
        let span = 0x20_0000u32; // 2 MiB
        // code 4KiB + heap ~2MiB leaves no room for stack+guard.
        let sizes = LayoutSizesV1 {
            code_size: 0x1000,
            rodata_size: 0,
            data_size: 0,
            heap_size: 0x1F_0000,
            stack_size: 0x10_000,
        };
        assert_eq!(
            canonical_slot_regions(s, span, &sizes),
            Err(CanonicalLayoutError::RegionsOverlap)
        );
    }

    #[test]
    fn rejects_empty_code_or_stack() {
        let s = 0x4000_0000u32;
        let span = 0x0100_0000u32;
        assert_eq!(
            canonical_slot_regions(s, span, &micro_sizes(0)),
            Err(CanonicalLayoutError::EmptyRequiredRegion)
        );
        let mut z = micro_sizes(0x1000);
        z.stack_size = 0;
        assert_eq!(
            canonical_slot_regions(s, span, &z),
            Err(CanonicalLayoutError::EmptyRequiredRegion)
        );
    }

    #[test]
    fn elf_bridge_fill_keeps_post_text_mapped() {
        let pid = 1u32;
        let slot_base = gk_process_slot_base(pid);
        let image = gk_slot_image_base(pid);
        let base = micro_sizes(0x2074);
        let filled =
            layout_sizes_fill_data_to_stack_guard(slot_base, POOL_PROCESS_SLOT_STRIDE, image, base)
                .expect("fill");
        assert!(filled.data_size > 0);
        let r =
            canonical_slot_regions_at_image(slot_base, POOL_PROCESS_SLOT_STRIDE, image, &filled)
                .unwrap();
        assert_eq!(r.data.end, r.stack_guard.base);
        assert!(r.heap.is_empty());
    }

    #[test]
    fn g7_root_pc_and_paper_sp() {
        use crate::protocol::stable_v1::records::layout::shared::POOL_SLOT_INITIAL_SP_DELTA;
        assert_eq!(g7_user_entry_pc(0, 0), Some(POOL_SLOT_IMAGE_OFFSET));
        assert_eq!(g7_user_entry_pc(0, 4), Some(POOL_SLOT_IMAGE_OFFSET + 4));
        assert_eq!(g7_user_entry_pc(0, 1), None);
        assert_eq!(
            paper_user_stack_top(0, POOL_PROCESS_SLOT_STRIDE),
            Some(POOL_PROCESS_SLOT_STRIDE - POOL_SLOT_INITIAL_SP_DELTA)
        );
        assert_eq!(
            paper_user_stack_top(gk_process_slot_base(1), POOL_PROCESS_SLOT_STRIDE),
            Some(gk_initial_sp_for_slot(1))
        );
    }
}
