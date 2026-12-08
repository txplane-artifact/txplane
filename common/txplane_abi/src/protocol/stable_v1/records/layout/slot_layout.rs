//! Frozen Layout V1 [`SlotLayoutV1`] and PCB → canonical regions.
//!
//! **Migration (T2-H):** Prefer [`regions_from_pcb`] / [`canonical_slot_regions_gk`].
//! [`SlotLayoutV1`] remains a coarse boot/RX/RW summary for scrub and older call sites;
//! it is derived from [`CanonicalSlotRegionsV1`] when PCB boundaries were stamped by
//! the canonical algorithm (`apply_domain_layout_to_pcb`).

use crate::protocol::stable_v1::records::core::PAGE_SIZE;
use crate::protocol::stable_v1::records::layout::canonical_layout::{
    CanonicalSlotRegionsV1, LayoutSizesV1, canonical_slot_regions_at_image,
};
use crate::protocol::stable_v1::records::layout::gk::{
    gk_process_slot_base, gk_slot_end, gk_slot_image_base,
};
use crate::protocol::stable_v1::records::layout::shared::is_valid_user_pid;
use crate::protocol::stable_v1::records::pool::pool_process::PoolProcessPcb;

/// Per-slot virtual layout summary for MemoryView bring-up / scrub.
///
/// ```text
/// [slot_base, image_base)  boot / spawn-args     → USER R|W
/// [image_base, code_end)   executable text       → USER R|X  (no W)
/// [data_start, slot_end)   coarse RW tail hint   → (see canonical regions)
/// ```
///
/// Fine-grained data/heap/stack/guard come from [`CanonicalSlotRegionsV1`].
/// `data_start` equals `code_end` for the legacy coarse window; when PCB carries
/// a filled data region, scrub still uses the stack/IO tail near `slot_end`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotLayoutV1 {
    pub slot_base: u32,
    pub slot_end: u32,
    pub image_base: u32,
    /// Exclusive end of RX code (`[image_base, code_end)`).
    pub code_end: u32,
    /// Start of RW data/stack/IO (`[data_start, slot_end)`); equals [`Self::code_end`]
    /// in the coarse summary derived from canonical regions.
    pub data_start: u32,
}

impl SlotLayoutV1 {
    /// Byte length of the RX code window.
    #[inline]
    pub const fn code_len(self) -> u32 {
        self.code_end.saturating_sub(self.image_base)
    }

    /// Byte length of the boot prefix before the image.
    #[inline]
    pub const fn boot_len(self) -> u32 {
        self.image_base.saturating_sub(self.slot_base)
    }

    /// Byte length of the RW data/stack/IO window.
    #[inline]
    pub const fn data_len(self) -> u32 {
        self.slot_end.saturating_sub(self.data_start)
    }
}

#[inline]
const fn align_up_page(x: u32) -> u32 {
    (x.saturating_add(PAGE_SIZE - 1)) & !(PAGE_SIZE - 1)
}

/// Coarse [`SlotLayoutV1`] from canonical regions (code RX; `data_start = code_end`).
pub fn slot_layout_from_regions(r: &CanonicalSlotRegionsV1) -> SlotLayoutV1 {
    SlotLayoutV1 {
        slot_base: r.slot_base,
        slot_end: r.slot_end,
        image_base: r.code.base,
        code_end: r.code.end,
        data_start: r.code.end,
    }
}

/// Build a GkSpawn [`SlotLayoutV1`] from `pid` and half-open `text_end` (legacy).
///
/// Prefer [`regions_from_pcb`] when PCB boundaries were stamped canonically.
pub fn slot_layout_gk(pid: u32, text_end: u32) -> Option<SlotLayoutV1> {
    if !is_valid_user_pid(pid) {
        return None;
    }
    let slot_base = gk_process_slot_base(pid);
    let slot_end = gk_slot_end(pid);
    let image_base = gk_slot_image_base(pid);
    if image_base < slot_base || image_base >= slot_end {
        return None;
    }
    if text_end <= image_base || text_end > slot_end {
        return None;
    }
    let code_end = align_up_page(text_end);
    if code_end <= image_base || code_end > slot_end {
        return None;
    }
    Some(SlotLayoutV1 {
        slot_base,
        slot_end,
        image_base,
        code_end,
        data_start: code_end,
    })
}

/// Layout from a host-stamped PCB (`boundaries.text_end`) — legacy coarse path.
pub fn slot_layout_from_pcb(pcb: &PoolProcessPcb) -> Option<SlotLayoutV1> {
    if let Some(regions) = regions_from_pcb(pcb) {
        return Some(slot_layout_from_regions(&regions));
    }
    if pcb.pid == 0 {
        return None;
    }
    slot_layout_gk(pcb.pid, pcb.boundaries.text_end)
}

/// Recover mapped sizes from PCB boundaries stamped by [`crate::protocol::stable_v1::records::domain_image::apply_domain_layout_to_pcb`].
///
/// Stamp contract:
/// - `text_end` = code.end
/// - `rodata_end` = data.base (= exclusive end of rodata map)
/// - `data_end` = heap.base
/// - `heap_top` = heap.end
/// - `stack_bottom` = stack.base
fn layout_sizes_from_pcb_boundaries(
    pcb: &PoolProcessPcb,
    image_base: u32,
) -> Option<LayoutSizesV1> {
    let b = &pcb.boundaries;
    if b.text_end <= image_base || b.text_end > pcb.addr_end {
        return None;
    }
    if b.rodata_end < b.text_end || b.data_end < b.rodata_end || b.heap_top < b.data_end {
        return None;
    }
    if b.stack_bottom >= pcb.addr_end || b.stack_bottom < b.heap_top {
        return None;
    }
    // Guard page between heap_top and stack_bottom.
    if b.stack_bottom.saturating_sub(b.heap_top) < PAGE_SIZE {
        return None;
    }
    let code_size = b.text_end.saturating_sub(image_base);
    let rodata_size = b.rodata_end.saturating_sub(b.text_end);
    let data_size = b.data_end.saturating_sub(b.rodata_end);
    let heap_size = b.heap_top.saturating_sub(b.data_end);
    let stack_size = pcb.addr_end.saturating_sub(b.stack_bottom);
    if code_size == 0 || stack_size == 0 {
        return None;
    }
    Some(LayoutSizesV1 {
        code_size,
        rodata_size,
        data_size,
        heap_size,
        stack_size,
    })
}

/// Canonical regions from a host-stamped PCB (T2-H).
///
/// Re-runs the unique algorithm from recovered sizes and requires PCB boundaries to
/// match exactly (host must not self-select segment bases).
pub fn regions_from_pcb(pcb: &PoolProcessPcb) -> Option<CanonicalSlotRegionsV1> {
    if pcb.pid == 0 || !is_valid_user_pid(pcb.pid) {
        return None;
    }
    let slot_base = pcb.addr_start;
    let slot_end = pcb.addr_end;
    if slot_end <= slot_base {
        return None;
    }
    let slot_span = slot_end.saturating_sub(slot_base);
    let image_base = gk_slot_image_base(pcb.pid);
    if image_base < slot_base || image_base >= slot_end {
        return None;
    }
    if gk_process_slot_base(pcb.pid) != slot_base {
        return None;
    }

    let sizes = layout_sizes_from_pcb_boundaries(pcb, image_base)?;
    let regions = canonical_slot_regions_at_image(slot_base, slot_span, image_base, &sizes).ok()?;

    let b = &pcb.boundaries;
    if regions.code.end != b.text_end
        || regions.data.base != b.rodata_end
        || regions.heap.base != b.data_end
        || regions.heap.end != b.heap_top
        || regions.stack.base != b.stack_bottom
    {
        return None;
    }
    Some(regions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::stable_v1::records::domain_image::{
        DOMAIN_LAYOUT_VERSION, DomainLayoutV1, apply_domain_layout_to_pcb,
    };
    use crate::protocol::stable_v1::records::layout::PoolLayoutProfile;
    use crate::protocol::stable_v1::records::layout::canonical_layout::layout_sizes_fill_data_to_stack_guard;
    use crate::protocol::stable_v1::records::layout::shared::POOL_SLOT_BOOT_SIZE;
    use crate::protocol::stable_v1::records::pool::pool_process::default_pcb_for_slot;

    #[test]
    fn micro_b_style_text_covers_nest_rvas() {
        let pid = 2u32;
        let image = gk_slot_image_base(pid);
        let text_end = image + 0x2074;
        let layout = slot_layout_gk(pid, text_end).expect("layout");
        assert_eq!(layout.image_base, image);
        assert_eq!(layout.code_end, image + 0x3000);
        assert_eq!(layout.data_start, layout.code_end);
        assert!(image + 0x1000 < layout.code_end);
        assert!(image + 0x2000 < layout.code_end);
        assert_eq!(layout.boot_len(), POOL_SLOT_BOOT_SIZE);
        assert!(layout.data_len() > 0);
        assert_eq!(layout.code_end, layout.data_start);
    }

    #[test]
    fn rejects_text_end_before_image() {
        let pid = 1u32;
        let image = gk_slot_image_base(pid);
        assert!(slot_layout_gk(pid, image).is_none());
        assert!(slot_layout_gk(pid, image.saturating_sub(1)).is_none());
    }

    #[test]
    fn regions_from_pcb_roundtrip_apply() {
        let pid = 1u32;
        let mut pcb = default_pcb_for_slot(PoolLayoutProfile::GkSpawn, pid, 0x4001_0000);
        let layout = DomainLayoutV1 {
            version: DOMAIN_LAYOUT_VERSION,
            code_size: 0x2074,
            rodata_size: 0,
            data_size: 0x1000,
            heap_size: 0,
            stack_size: 0x0004_0000,
        };
        apply_domain_layout_to_pcb(&mut pcb, &layout, gk_slot_image_base(pid)).expect("apply");
        let regions = regions_from_pcb(&pcb).expect("regions");
        assert_eq!(regions.code.end, pcb.boundaries.text_end);
        assert_eq!(regions.stack.base, pcb.boundaries.stack_bottom);
        let coarse = slot_layout_from_regions(&regions);
        assert_eq!(coarse.code_end, regions.code.end);
    }

    #[test]
    fn elf_bridge_pcb_yields_regions() {
        let pid = 2u32;
        let mut pcb = default_pcb_for_slot(PoolLayoutProfile::GkSpawn, pid, 0x4601_0000);
        let image = gk_slot_image_base(pid);
        let sizes = layout_sizes_fill_data_to_stack_guard(
            pcb.addr_start,
            pcb.addr_end - pcb.addr_start,
            image,
            LayoutSizesV1 {
                code_size: 0x2074,
                rodata_size: 0,
                data_size: 0,
                heap_size: 0,
                stack_size: 0x0004_0000,
            },
        )
        .unwrap();
        let dl = DomainLayoutV1 {
            version: DOMAIN_LAYOUT_VERSION,
            code_size: sizes.code_size,
            rodata_size: sizes.rodata_size,
            data_size: sizes.data_size,
            heap_size: sizes.heap_size,
            stack_size: sizes.stack_size,
        };
        apply_domain_layout_to_pcb(&mut pcb, &dl, image).unwrap();
        assert!(regions_from_pcb(&pcb).is_some());
    }
}
