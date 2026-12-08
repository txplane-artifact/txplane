// SPDX-License-Identifier: MPL-2.0

//! No-op global allocators for the TxPlane kernel (no heap / frame pool).

use core::alloc::{AllocError, Layout};

use gkostd::{
    global_frame_allocator, global_heap_allocator, global_heap_allocator_slot_map,
    mm::{
        Paddr,
        frame::GlobalFrameAllocator,
        heap::{GlobalHeapAllocator, HeapSlot, SlotInfo},
    },
};

struct PoolStubFrameAllocator;

impl GlobalFrameAllocator for PoolStubFrameAllocator {
    fn alloc(&self, _layout: Layout) -> Option<Paddr> {
        None
    }

    fn dealloc(&self, _addr: Paddr, _size: usize) {}

    fn add_free_memory(&self, _addr: Paddr, _size: usize) {}
}

#[global_frame_allocator]
static FRAME_ALLOCATOR: PoolStubFrameAllocator = PoolStubFrameAllocator;

struct PoolStubHeapAllocator;

impl GlobalHeapAllocator for PoolStubHeapAllocator {
    fn alloc(&self, _layout: Layout) -> Result<HeapSlot, AllocError> {
        Err(AllocError)
    }

    fn dealloc(&self, _slot: HeapSlot) -> Result<(), AllocError> {
        Err(AllocError)
    }
}

#[global_heap_allocator]
static HEAP_ALLOCATOR: PoolStubHeapAllocator = PoolStubHeapAllocator;

const fn stub_heap_slot_info_from_layout(_layout: Layout) -> Option<SlotInfo> {
    None
}

#[global_heap_allocator_slot_map]
const fn heap_slot_info_from_layout(layout: Layout) -> Option<SlotInfo> {
    stub_heap_slot_info_from_layout(layout)
}
