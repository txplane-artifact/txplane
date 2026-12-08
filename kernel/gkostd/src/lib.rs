// SPDX-License-Identifier: MPL-2.0

//! TxPlane RV32 kernel runtime.
//!
//! Provides boot asm, `#[gkostd::main]`, stub global allocators, and panic wiring
//! for [`minikernel`].

#![no_std]
#![cfg_attr(feature = "kernel-runtime", feature(alloc_error_handler, allocator_api, linkage))]
#![deny(unsafe_op_in_unsafe_fn)]

mod shared;
pub use shared::{bytes, pool_floor, reservations, wire_words};

#[cfg(feature = "kernel-runtime")]
/// Configured Guest mapping limits and boot stack extent.
pub mod configuration {
    include!(concat!(env!("OUT_DIR"), "/gkostd_config.rs"));
}

#[cfg(feature = "kernel-runtime")]
extern crate alloc;

#[cfg(feature = "kernel-runtime")]
mod arch;
#[cfg(feature = "kernel-runtime")]
mod boot;
#[cfg(feature = "kernel-runtime")]
pub mod cell;
#[cfg(feature = "kernel-runtime")]
pub mod cpu;
#[cfg(feature = "kernel-runtime")]
pub mod hcall;
#[cfg(feature = "kernel-runtime")]
pub mod hook_helper;
#[cfg(feature = "kernel-runtime")]
pub mod mm;
#[cfg(feature = "kernel-runtime")]
pub mod module;
#[cfg(feature = "kernel-runtime")]
mod panic;
#[cfg(feature = "kernel-runtime")]
pub mod rt;
#[cfg(feature = "kernel-runtime")]
pub mod trap;

#[cfg(feature = "kernel-runtime")]
pub use gkostd_macros::{
    exported, exported_fn, global_frame_allocator, global_heap_allocator, global_heap_allocator_slot_map, link_section,
    link_section_fn, linker_address, main, panic_handler,
};

/// Initializes gkostd on the pool BSP (single-hart, no MM bring-up).
#[cfg(feature = "kernel-runtime")]
fn init() {
    arch::enable_cpu_features();
}

/// Dispatches to the guest override or the gkostd default panic handler.
#[cfg(feature = "kernel-runtime")]
pub fn panic_dispatch(info: &core::panic::PanicInfo) -> ! {
    panic::__gkostd_panic_handler(info)
}

/// G3 experiment diagnostic scopes; erased unless explicitly enabled.
#[cfg(feature = "kernel-runtime")]
pub mod measurement;
