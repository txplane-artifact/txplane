//! Pool software-PMP implementation support; not a wire protocol.
//!
//! Models **read/write only** (W^X write side). Instruction control is HRAC (`jalr`) and the
//! host fetch path, not [`SlotAccessKind`].
//!
//! A `slot_access` module carried a second `SlotAccessKind`, a second
//! `KERNEL_PRIVATE_BASE` and a second body of the overlap check until 2026-08-19;
//! it had no consumers, so the copy that drifted would have been the one nobody
//! compiled. Its two unique items live here now.

use crate::suite::stable_v1::pool::pool_layout::{
    POOL_KERNEL_BASE, POOL_KERNEL_RESERVE, overlaps_kernel_region,
};
use crate::suite::stable_v1::pool::pool_process::PoolProcessPcb;

/// Start of GK / kernel-private VA (T2-ASP high-kernel).
pub const KERNEL_PRIVATE_BASE: u32 = POOL_KERNEL_BASE;
/// Size of kernel-private VA (`KernelReserve`).
pub const KERNEL_PRIVATE_RESERVE: u32 = POOL_KERNEL_RESERVE;

/// Access kind for software PMP checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotAccessKind {
    Read,
    Write,
}

/// Software PMP validation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolPmpFault {
    Fault,
}

/// Returns whether `[addr, addr+len)` overlaps kernel-private VA.
#[inline]
pub fn overlaps_kernel_private_region(addr: u64, len: u64) -> bool {
    if addr > u32::MAX as u64 {
        return true;
    }
    let start = addr as u32;
    if len > u32::MAX as u64 {
        return true;
    }
    overlaps_kernel_region(start, len as u32)
}

/// Half-open `[ptr, ptr+len)` lies entirely in `[pcb.addr_start, pcb.addr_end)`.
pub fn pcb_contains_range(pcb: &PoolProcessPcb, ptr: u64, len: u64) -> bool {
    let slot_start = u64::from(pcb.addr_start);
    let slot_end = u64::from(pcb.addr_end);
    if len == 0 {
        return ptr >= slot_start && ptr < slot_end;
    }
    let end = match ptr.checked_add(len) {
        Some(value) => value,
        None => return false,
    };
    ptr >= slot_start && end <= slot_end
}

/// Half-open `[ptr, ptr+len)` lies entirely in the text window `[addr_start, text_end)`.
pub fn pcb_span_in_text_window(pcb: &PoolProcessPcb, ptr: u64, len: u64) -> bool {
    if len == 0 {
        return true;
    }
    let text_end = u64::from(pcb.boundaries.text_end);
    let slot_start = u64::from(pcb.addr_start);
    let end = match ptr.checked_add(len) {
        Some(value) => value,
        None => return false,
    };
    ptr >= slot_start && end <= text_end && pcb_contains_range(pcb, ptr, len)
}

/// Half-open `[ptr, ptr+len)` lies entirely in the data window `[text_end, addr_end)`.
pub fn pcb_span_in_data_window(pcb: &PoolProcessPcb, ptr: u64, len: u64) -> bool {
    if len == 0 {
        return true;
    }
    let text_end = u64::from(pcb.boundaries.text_end);
    let slot_end = u64::from(pcb.addr_end);
    let end = match ptr.checked_add(len) {
        Some(value) => value,
        None => return false,
    };
    ptr >= text_end && end <= slot_end && pcb_contains_range(pcb, ptr, len)
}

/// Validates an access against PCB segment rows:
/// - text `[addr_start, text_end)`: R, no W
/// - data `[text_end, addr_end)`: R+W
pub fn validate_against_pcb(
    pcb: &PoolProcessPcb,
    addr: u64,
    len: u64,
    kind: SlotAccessKind,
) -> Result<(), PoolPmpFault> {
    if overlaps_kernel_private_region(addr, len) {
        return Err(PoolPmpFault::Fault);
    }
    if !pcb_contains_range(pcb, addr, len) {
        return Err(PoolPmpFault::Fault);
    }
    if len == 0 {
        return Ok(());
    }
    match kind {
        SlotAccessKind::Write if !pcb_span_in_data_window(pcb, addr, len) => {
            Err(PoolPmpFault::Fault)
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suite::stable_v1::layout::PoolLayoutProfile;
    use crate::suite::stable_v1::pool::pool_layout::{
        POOL_KERNEL_BASE, POOL_PROCESS_SLOT_STRIDE, gk_process_slot_base, slot_end_for_profile,
        slot_image_base_for_profile,
    };
    use crate::suite::stable_v1::pool::pool_process::default_pcb_for_slot;

    #[test]
    fn kernel_private_overlap_edges() {
        assert!(!overlaps_kernel_private_region(0x0001_0000, 0));
        assert!(overlaps_kernel_private_region(
            u64::from(POOL_KERNEL_BASE),
            0
        ));
        assert!(overlaps_kernel_private_region(
            u64::from(POOL_KERNEL_BASE),
            0x1000
        ));
        assert!(overlaps_kernel_private_region(
            u64::from(POOL_KERNEL_BASE) - 8,
            16
        ));
        assert!(!overlaps_kernel_private_region(0x0800_0000, 0x1000));
        assert!(!overlaps_kernel_private_region(0x1000, 0x1000));
        assert!(!overlaps_kernel_private_region(0x4800_0000, 0x1000));
    }

    #[test]
    fn default_pcb_wx_split_at_text_end() {
        let entry = slot_image_base_for_profile(PoolLayoutProfile::GkSpawn, 1);
        let pcb = default_pcb_for_slot(PoolLayoutProfile::GkSpawn, 1, entry);
        let text_last = u64::from(pcb.boundaries.text_end) - 1;
        let data_first = u64::from(pcb.boundaries.text_end);
        assert!(pcb_span_in_text_window(&pcb, u64::from(pcb.addr_start), 1));
        assert!(pcb_span_in_text_window(&pcb, text_last, 1));
        assert!(!pcb_span_in_text_window(&pcb, text_last, 2));
        assert!(pcb_span_in_data_window(&pcb, data_first, 1));
        assert!(!pcb_span_in_data_window(&pcb, text_last, 1));
    }

    #[test]
    fn pcb_contains_range_respects_addr_end_exclusive() {
        let entry = slot_image_base_for_profile(PoolLayoutProfile::GkSpawn, 1);
        let pcb = default_pcb_for_slot(PoolLayoutProfile::GkSpawn, 1, entry);
        let slot_start = u64::from(gk_process_slot_base(1));
        let slot_end_exclusive = u64::from(slot_end_for_profile(PoolLayoutProfile::GkSpawn, 1));
        assert!(pcb_contains_range(&pcb, slot_start, 1));
        assert!(pcb_contains_range(&pcb, slot_end_exclusive - 1, 1));
        assert!(!pcb_contains_range(&pcb, slot_end_exclusive, 1));
        assert_eq!(
            u64::from(pcb.boundaries.text_end),
            u64::from(entry) + u64::from(POOL_PROCESS_SLOT_STRIDE / 4)
        );
    }

    #[test]
    fn kernel_private_denied_for_pcb_validation() {
        let pcb = default_pcb_for_slot(
            PoolLayoutProfile::GkSpawn,
            1,
            slot_image_base_for_profile(PoolLayoutProfile::GkSpawn, 1),
        );
        assert_eq!(
            validate_against_pcb(
                &pcb,
                u64::from(POOL_KERNEL_BASE) + 0x1000,
                4,
                SlotAccessKind::Read
            ),
            Err(PoolPmpFault::Fault)
        );
        // Text window is R-only: write to image VA fails W^X.
        assert_eq!(
            validate_against_pcb(&pcb, 0x0001_1000, 4, SlotAccessKind::Write),
            Err(PoolPmpFault::Fault)
        );
    }

    #[test]
    fn gk_spawn_pid1_text_data_wx_rows() {
        let entry = slot_image_base_for_profile(PoolLayoutProfile::GkSpawn, 1);
        let pcb = default_pcb_for_slot(PoolLayoutProfile::GkSpawn, 1, entry);
        assert_eq!(pcb.addr_start, 0x0000_0000);
        assert_eq!(pcb.addr_end, POOL_PROCESS_SLOT_STRIDE);
        assert_eq!(
            pcb.boundaries.text_end,
            entry + POOL_PROCESS_SLOT_STRIDE / 4
        );

        let text = u64::from(pcb.addr_start) + 0x1000;
        let data = u64::from(pcb.boundaries.text_end) + 0x1000;

        assert!(validate_against_pcb(&pcb, text, 1, SlotAccessKind::Read).is_ok());
        assert_eq!(
            validate_against_pcb(&pcb, text, 1, SlotAccessKind::Write),
            Err(PoolPmpFault::Fault)
        );

        assert!(validate_against_pcb(&pcb, data, 1, SlotAccessKind::Read).is_ok());
        assert!(validate_against_pcb(&pcb, data, 1, SlotAccessKind::Write).is_ok());
    }
}
