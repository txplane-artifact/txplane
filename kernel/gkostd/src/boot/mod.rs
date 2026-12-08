// SPDX-License-Identifier: MPL-2.0

//! Boot handoff from assembly to the guest `#[gkostd::main]` entry.

/// Starts the guest kernel after minimal BSP setup.
///
/// # Safety
///
/// Called exactly once from `arch::riscv32::boot::riscv_boot`.
pub(crate) unsafe fn start_kernel() -> ! {
    unsafe extern "Rust" {
        fn __gkostd_main() -> !;
    }

    crate::init();
    // SAFETY: `__gkostd_main` is emitted by `#[gkostd::main]` in the guest library.
    unsafe { __gkostd_main() }
}
