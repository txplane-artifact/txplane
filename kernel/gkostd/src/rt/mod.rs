// SPDX-License-Identifier: MPL-2.0

//! Compiler runtime implementations built for the guest ISA.

// Host tests exercise the RV32 libcall implementation with ordinary host
// allocations.  Production builds still include it only for the guest ISA.
#[cfg(any(target_arch = "riscv32", test))]
pub mod mem;
