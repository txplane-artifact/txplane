// SPDX-License-Identifier: MPL-2.0

//! RV32 flat boot for the TxPlane kernel (prelink, no satp).

use core::arch::global_asm;

use crate::boot::start_kernel;

global_asm!(include_str!("bsp_boot_prelink.S"), kernel_stack_bytes = const crate::configuration::KERNEL_STACK_BYTES);

/// Rust entry from `bsp_boot_prelink.S`.
///
/// Host-stamped OPH at `POOL_ABI_RESERVATION_BASE+0x40` is outside the guest ELF
/// (`.bss` ends well below `0x0100_0000`); `init` only enables CPU features, so
/// seal validation in `main` can read OPH live.
///
/// # Safety
///
/// Called exactly once from the boot assembly.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn riscv_boot() -> ! {
    // SAFETY: BSP entry; single-hart pool guest.
    unsafe { start_kernel() }
}
