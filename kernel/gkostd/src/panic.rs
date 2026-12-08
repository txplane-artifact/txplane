// SPDX-License-Identifier: MPL-2.0

//! Panic support for the pool guest kernel.

/// Default panic handler (overridden by `#[gkostd::panic_handler]` in the guest).
#[linkage = "weak"]
// SAFETY: Weak symbol; guest may provide a strong `__gkostd_panic_handler`.
#[unsafe(no_mangle)]
pub fn __gkostd_panic_handler(_info: &core::panic::PanicInfo) -> ! {
    abort();
}

/// Halts the guest (pool interpreter ends the run on external `exit`).
pub fn abort() -> ! {
    loop {
        core::hint::spin_loop();
    }
}
