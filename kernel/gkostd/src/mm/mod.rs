// SPDX-License-Identifier: MPL-2.0

//! Minimal memory types for pool guest alloc stubs.

pub type Paddr = usize;

pub mod frame;
pub mod guest;
pub mod heap;
