//! Frozen Pool V1 OPRS nest-depth guard wire.
//!
//! TxPlane kernel uses OPRS only for nest / copy-spawn / shared-spawn **depth** and
//! per-slot `magic`/`active` handoff guards. Kernel→user is always
//! `HCALL_CONTEXT`; root halt is `KCALL_RETURN` → `sys_exit` — there is no
//! host `0xF0A` → `return_pc` path.

use crate::protocol::stable_v1::records::pool::pool_layout::POOL_ABI_RESERVATION_BASE;

/// Wire magic for [`PoolUserReturnFrame`] nest guard. On-guest tag `"OPRT"` (little-endian).
pub const POOL_USER_RETURN_MAGIC: u32 = u32::from_le_bytes(*b"OPRT");

/// Wire magic for [`PoolUserReturnStackHeader`]. On-guest tag `"OPRS"` (little-endian).
pub const POOL_USER_RETURN_STACK_MAGIC: u32 = u32::from_le_bytes(*b"OPRS");

/// Return-stack header immediately below the frame array (after dispatch @ `0x200`).
pub const POOL_USER_RETURN_STACK_OFFSET: u32 = 0x230;

/// First handoff-guard slot, after the PCB array and before CTT0.
pub const POOL_USER_RETURN_FRAME_OFFSET: u32 = 0x3000;

/// Bytes per stacked guard slot (legacy 28-byte struct + padding).
pub const POOL_USER_RETURN_FRAME_STRIDE: u32 = 32;

/// Storage bound for handoff guards; CALL admission is governed by free slots.
pub const POOL_USER_RETURN_MAX_DEPTH: u32 =
    crate::protocol::stable_v1::records::resource_budget::ACTIVE_SLOTS;

/// Nest handoff guard at one OPRS depth slot.
///
/// Only [`Self::magic`] / [`Self::active`] are live. The former
/// `kernel_sp` / `gp` / `tp` / `return_pc` / `kernel_ra` fields are **deprecated**
/// layout padding (no host resume); do not stamp or consume them.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolUserReturnFrame {
    pub magic: u32,
    pub active: u32,
    /// Deprecated layout padding (was kernel `sp`).
    pub _deprecated_kernel_sp: u32,
    /// Deprecated layout padding (was kernel `gp`).
    pub _deprecated_kernel_gp: u32,
    /// Deprecated layout padding (was kernel `tp`).
    pub _deprecated_kernel_tp: u32,
    /// Deprecated layout padding (was `0xF0A` resume PC).
    pub _deprecated_return_pc: u32,
    /// Deprecated layout padding (was kernel `ra`).
    pub _deprecated_kernel_ra: u32,
}

/// Stack header: `depth` counts active nest guards (`0` .. [`POOL_USER_RETURN_MAX_DEPTH`]).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolUserReturnStackHeader {
    pub magic: u32,
    pub depth: u32,
}

impl PoolUserReturnFrame {
    /// Address of frame slot `0` (legacy [`reservation_address`]).
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE + POOL_USER_RETURN_FRAME_OFFSET
    }
}

impl PoolUserReturnStackHeader {
    pub const fn header_address() -> u32 {
        POOL_ABI_RESERVATION_BASE + POOL_USER_RETURN_STACK_OFFSET
    }
}

/// Returns the VA of nest-guard slot `index` (`0` = base @ `0x3000`).
#[inline]
pub const fn user_return_frame_address(index: u32) -> u32 {
    PoolUserReturnFrame::reservation_address()
        .saturating_add(index.saturating_mul(POOL_USER_RETURN_FRAME_STRIDE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_frames_do_not_overlap_dispatch() {
        assert_eq!(
            PoolUserReturnStackHeader::header_address(),
            POOL_ABI_RESERVATION_BASE + POOL_USER_RETURN_STACK_OFFSET
        );
        assert_eq!(
            PoolUserReturnFrame::reservation_address(),
            POOL_ABI_RESERVATION_BASE + POOL_USER_RETURN_FRAME_OFFSET
        );
        assert_eq!(
            user_return_frame_address(4),
            POOL_ABI_RESERVATION_BASE + POOL_USER_RETURN_FRAME_OFFSET + 4 * 32
        );
        assert!(
            user_return_frame_address(4)
                < POOL_ABI_RESERVATION_BASE + POOL_USER_RETURN_FRAME_OFFSET + 0xC0
        );
    }
}
