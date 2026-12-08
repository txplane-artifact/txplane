// SPDX-License-Identifier: MPL-2.0

//! Global physical frame allocator trait (stubbed in the pool guest).

use core::alloc::Layout;

use super::Paddr;

/// Trait implemented by the guest's `#[global_frame_allocator]` static.
pub trait GlobalFrameAllocator: Sync {
    fn alloc(&self, layout: Layout) -> Option<Paddr>;
    fn dealloc(&self, addr: Paddr, size: usize);
    fn add_free_memory(&self, addr: Paddr, size: usize);
}
