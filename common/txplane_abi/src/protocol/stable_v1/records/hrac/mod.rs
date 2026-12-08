//! Frozen HRAC V1 — software SSOT for U-mode indirect-jump checks (T2-L).
//!
//! The active HRAC range bounds U-mode indirect jump targets.
//! Failures map to ABI `TRAP_BAD_JUMP` (`0x14`) via `InstructionAddressMisaligned`.
//! TxPlane kernel uses [`HracRangeMode::SlotCompare`] (span not pow2); paper mask is [`HracRangeMode::TextMask`].

use crate::protocol::stable_v1::records::pool::pool_process::PoolProcessPcb;

/// How [`HracRange`] interprets `base` / `length`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HracRangeMode {
    /// Half-open slot window: `base <= target < base + length`.
    SlotCompare,
    /// HRAC mask: `length` is `2^N`, `base` aligned to `length`, `(target & !(length-1)) == base`.
    TextMask,
}

/// Active jalr allowed range (simulates hardware `range_base` / `range_length` CSRs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HracRange {
    pub base: u32,
    pub length: u32,
    pub mode: HracRangeMode,
}

impl HracRange {
    /// Disabled range (`length == 0`): all jalr targets pass.
    pub const DISABLED: Self = Self {
        base: 0,
        length: 0,
        mode: HracRangeMode::SlotCompare,
    };

    #[inline]
    pub const fn is_enabled(self) -> bool {
        self.length != 0
    }
}

/// RV32 `jalr` target: `(rs1 + imm) & ~1`.
#[inline]
pub const fn normalize_jalr_target(rs1: u32, imm: u32) -> u32 {
    rs1.wrapping_add(imm) & !1
}

/// Whole process slot from PCB `[addr_start, addr_end)`.
#[inline]
pub const fn slot_range_from_pcb(pcb: &PoolProcessPcb) -> HracRange {
    HracRange {
        base: pcb.addr_start,
        length: pcb.addr_end.wrapping_sub(pcb.addr_start),
        mode: HracRangeMode::SlotCompare,
    }
}

/// Smallest power of two `>= value` (minimum 1).
#[inline]
pub const fn next_pow2(value: u32) -> u32 {
    if value <= 1 {
        return 1;
    }
    let mut bits = value - 1;
    bits |= bits >> 1;
    bits |= bits >> 2;
    bits |= bits >> 4;
    bits |= bits >> 8;
    bits |= bits >> 16;
    bits + 1
}

/// Align `value` down to `alignment` (must be power of two when used with HRAC text range).
#[inline]
pub const fn align_down(value: u32, alignment: u32) -> u32 {
    if alignment == 0 {
        return value;
    }
    value & !(alignment.wrapping_sub(1))
}

#[inline]
pub const fn is_pow2(value: u32) -> bool {
    value != 0 && (value & value.wrapping_sub(1)) == 0
}

/// PCB text phase: `[addr_start, text_end)` expanded to next power-of-two mask range.
pub fn text_range_from_pcb(pcb: &PoolProcessPcb) -> HracRange {
    let span = pcb.boundaries.text_end.saturating_sub(pcb.addr_start);
    let orig_len = if span < 4 { 4 } else { span };
    let length = next_pow2(orig_len);
    let base = align_down(pcb.addr_start, length);
    HracRange {
        base,
        length,
        mode: HracRangeMode::TextMask,
    }
}

/// Returns whether `target` is allowed for the given HRAC range.
#[inline]
pub fn check_jalr_target(target: u32, range: &HracRange) -> bool {
    if !range.is_enabled() {
        return true;
    }
    match range.mode {
        HracRangeMode::SlotCompare => {
            let end = range.base.wrapping_add(range.length);
            range.base <= target && target < end
        }
        HracRangeMode::TextMask => {
            if !is_pow2(range.length) {
                return false;
            }
            let mask = range.length.wrapping_sub(1);
            (target & !mask) == range.base
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_jalr_target_clears_lsb() {
        assert_eq!(normalize_jalr_target(0x4000_0101, 0), 0x4000_0100);
        assert_eq!(normalize_jalr_target(0x4000_0100, 1), 0x4000_0100);
    }

    #[test]
    fn disabled_range_allows_all() {
        assert!(check_jalr_target(0xDEAD_BEEF, &HracRange::DISABLED));
    }
}
