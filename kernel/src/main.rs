// SPDX-License-Identifier: MPL-2.0

//! Link shim: `#[panic_handler]` for the guest library.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![forbid(unsafe_code)]

extern crate minikernel;

#[panic_handler]
#[cfg(not(test))]
fn panic(info: &core::panic::PanicInfo) -> ! {
    gkostd::panic_dispatch(info)
}
