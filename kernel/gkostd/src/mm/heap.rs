// SPDX-License-Identifier: MPL-2.0

//! Global heap dispatcher wired to guest stub allocators.

use core::{
    alloc::{AllocError, GlobalAlloc, Layout},
    ptr::NonNull,
};

/// Trait implemented by the guest's `#[global_heap_allocator]` static.
pub trait GlobalHeapAllocator: Sync {
    fn alloc(&self, layout: Layout) -> Result<HeapSlot, AllocError>;
    fn dealloc(&self, slot: HeapSlot) -> Result<(), AllocError>;
}

/// A heap allocation slot (minimal surface for the dispatcher).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SlotInfo {
    SlabSlot(usize),
    LargeSlot(usize),
}

impl SlotInfo {
    pub fn size(&self) -> usize {
        match self {
            Self::SlabSlot(size) | Self::LargeSlot(size) => *size,
        }
    }
}

pub struct HeapSlot {
    addr: NonNull<u8>,
    info: SlotInfo,
}

impl HeapSlot {
    /// # Safety
    ///
    /// `addr` must point to `info.size()` bytes valid for the allocation.
    pub(super) unsafe fn new(addr: NonNull<u8>, info: SlotInfo) -> Self {
        Self { addr, info }
    }

    pub fn size(&self) -> usize {
        self.info.size()
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.addr.as_ptr()
    }
}

unsafe extern "Rust" {
    static __GLOBAL_HEAP_ALLOCATOR_REF: &'static dyn GlobalHeapAllocator;
    fn __global_heap_slot_info_from_layout(layout: Layout) -> Option<SlotInfo>;
}

fn get_global_heap_allocator() -> &'static dyn GlobalHeapAllocator {
    // SAFETY: Registered by `#[global_heap_allocator]` in the guest.
    unsafe { __GLOBAL_HEAP_ALLOCATOR_REF }
}

fn slot_size_from_layout(layout: Layout) -> Option<SlotInfo> {
    // SAFETY: Registered by `#[global_heap_allocator_slot_map]` in the guest.
    unsafe { __global_heap_slot_info_from_layout(layout) }
}

#[cfg_attr(target_arch = "riscv32", alloc_error_handler)]
fn handle_alloc_error(_layout: Layout) -> ! {
    crate::panic::abort();
}

#[cfg_attr(target_arch = "riscv32", global_allocator)]
static HEAP_ALLOCATOR: AllocDispatch = AllocDispatch;

struct AllocDispatch;

unsafe impl GlobalAlloc for AllocDispatch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some(required_slot) = slot_size_from_layout(layout) else {
            crate::panic::abort();
        };

        let Ok(slot) = get_global_heap_allocator().alloc(layout) else {
            return core::ptr::null_mut();
        };

        if required_slot.size() != slot.size()
            || slot.size() < layout.size()
            || !(slot.as_ptr() as usize).is_multiple_of(layout.align())
        {
            crate::panic::abort();
        }

        slot.as_ptr()
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let Some(required_slot) = slot_size_from_layout(layout) else {
            crate::panic::abort();
        };

        // SAFETY: `ptr` came from a prior `alloc` with the same layout.
        let slot = unsafe { HeapSlot::new(NonNull::new_unchecked(ptr), required_slot) };
        if get_global_heap_allocator().dealloc(slot).is_err() {
            crate::panic::abort();
        }
    }
}
