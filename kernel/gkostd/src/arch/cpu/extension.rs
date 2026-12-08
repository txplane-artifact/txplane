// SPDX-License-Identifier: MPL-2.0

//! Static RV32IM extensions for the pool interpreter.
//!
//! Single-hart boot: plain static init (no `spin::Once` / atomics — Prelink has no RV32A).

use core::cell::UnsafeCell;

use bitflags::bitflags;

bitflags! {
    pub struct IsaExtensions: u32 {
        const I = 1 << 0;
        const M = 1 << 1;
    }
}

struct IsaExtensionsCell(UnsafeCell<IsaExtensions>);

// SAFETY: Written once in [`init`] on the BSP before any concurrent readers.
unsafe impl Sync for IsaExtensionsCell {}

static GLOBAL_ISA_EXTENSIONS: IsaExtensionsCell = IsaExtensionsCell(UnsafeCell::new(IsaExtensions::empty()));

/// Called exactly once from `arch::init` on the BSP before Rust `main`.
pub fn init() {
    // SAFETY: BSP-only; single writer, no concurrent readers yet.
    unsafe {
        *GLOBAL_ISA_EXTENSIONS.0.get() = IsaExtensions::I | IsaExtensions::M;
    }
}
