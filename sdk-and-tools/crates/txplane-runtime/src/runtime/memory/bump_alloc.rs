// #![cfg_attr(not(test), no_std)]

use core::alloc::{GlobalAlloc, Layout};
use core::cell::RefCell;

const ALIGNMENT: usize = 4;
/// Linear (bump) allocator: O(1) allocation, no per-block free;
/// Capacity limits cumulative allocations between safe resets, not live bytes.
/// External entry initializes the arena; group entry initializes it only once
/// per member activation. Never reset while any arena allocation remains live.
///
/// Design goals:
/// - Tiny footprint, constant-time allocation;
/// - Allocation trace depends only on the call path (deterministic, ZK-friendly);
/// - Threading: contract runtime is typically single-threaded/single-context; Sync only to satisfy `#[global_allocator]`.
pub struct Bump {
    start: RefCell<usize>,
    end: RefCell<usize>,
    cur: RefCell<usize>,
}

unsafe impl Sync for Bump {}

impl Bump {
    pub const fn new() -> Self {
        Self {
            start: RefCell::new(0),
            end: RefCell::new(0),
            cur: RefCell::new(0),
        }
    }

    /// Initialize the allocator with linear memory [start, start+size).
    ///
    /// # Safety
    /// Caller must ensure this memory:
    /// - is exclusively managed by this allocator and unused elsewhere;
    /// - is aligned for general allocation needs (usually guaranteed by the linker script).
    pub fn init(&self, start: usize, size: usize) {
        // Ensure start address is aligned to ALIGNMENT
        let aligned_start = align_up(start, ALIGNMENT);
        let size_loss = aligned_start - start;
        let adjusted_size = size.saturating_sub(size_loss);

        *self.start.borrow_mut() = aligned_start;
        *self.end.borrow_mut() = aligned_start.saturating_add(adjusted_size);
        *self.cur.borrow_mut() = aligned_start;
    }

    #[cfg(feature = "custom_allocator")]
    fn is_initialized(&self) -> bool {
        *self.end.borrow() != 0
    }

    /// Reset the bump pointer only after all allocations and borrows are dead.
    ///
    /// This "frees" all objects allocated during this call (without running per-block destructors).
    pub fn reset(&self) {
        *self.cur.borrow_mut() = *self.start.borrow();
    }
}

#[inline(always)]
fn align_up(addr: usize, align: usize) -> usize {
    debug_assert!(align.is_power_of_two());
    (addr + (align - 1)) & !(align - 1)
}

#[cfg(feature = "custom_allocator")]
#[global_allocator]
pub static GLOBAL_ARENA: Bump = Bump::new();

/// Loader-owned bounds for the ordinary member heap, excluding its envelope.
/// Deployment normalization converts this zeroed ELF anchor into two ordinary
/// member-base relocations. Private-page restoration reapplies those relocations.
#[cfg(target_os = "linux")]
#[no_mangle]
#[used]
#[link_section = ".data.txplane_heap_bounds"]
pub static mut __txplane_heap_bounds_v1: [u32; 2] = [0; 2];

// Bare-metal / link.x builds: linker script provides _sheap/_eheap
#[cfg(not(target_os = "linux"))]
unsafe extern "C" {
    static _sheap: u8;
    static _eheap: u8;
}

/// Call once at call/transaction entry.
///
/// # Safety
/// Only after runtime start, and only when there is no concurrent use.
pub fn arena_init() {
    #[cfg(feature = "custom_allocator")]
    let (heap_start, size) = {
        #[cfg(target_os = "linux")]
        {
            // Volatile reads prevent zero-initialized ELF contents from being
            // constant-folded before the trusted loader applies relocations.
            let bounds = core::ptr::addr_of!(__txplane_heap_bounds_v1).cast::<u32>();
            let start = unsafe { bounds.read_volatile() } as usize;
            let end = unsafe { bounds.add(1).read_volatile() } as usize;
            assert!(
                start != 0 && end >= start,
                "member heap bounds were not initialized by the loader"
            );
            (start, end - start)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let start = core::ptr::addr_of!(_sheap) as usize;
            let end = core::ptr::addr_of!(_eheap) as usize;
            (start, end.saturating_sub(start))
        }
    };
    #[cfg(feature = "custom_allocator")]
    GLOBAL_ARENA.init(heap_start, size);
}

/// Initialize this member's allocator on its first direct group entry.
///
/// External entries initialize their allocator in `txplane_domain_entry!`.
/// A member reached only through a T6 group link has no external-entry
/// prologue, so its independently linked allocator is still zeroed.
pub fn arena_init_if_needed() {
    #[cfg(feature = "custom_allocator")]
    if !GLOBAL_ARENA.is_initialized() {
        arena_init();
    }
}

/// Explicitly reclaim temporary allocations after their complete lifetime.
/// Ordinary activation teardown restores the member's private data; group
/// returns must not reset an arena containing objects that remain live.
///
/// # Safety
/// Ensure no further access to allocated objects (typical contract entry/exit timing satisfies this).
pub fn arena_reset() {
    #[cfg(feature = "custom_allocator")]
    GLOBAL_ARENA.reset();
}

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let cur = *self.cur.borrow();
        let end = *self.end.borrow();
        // Conservative alignment to reduce fragmentation
        let size = layout.size().max(core::mem::size_of::<usize>());
        // Enforce minimum alignment of ALIGNMENT
        let align = layout.align().max(ALIGNMENT);
        let Some(ptr) = cur.checked_add(align - 1).map(|v| v & !(align - 1)) else {
            return core::ptr::null_mut();
        };
        let Some(aligned_next) = ptr
            .checked_add(size)
            .and_then(|v| v.checked_add(ALIGNMENT - 1))
            .map(|v| v & !(ALIGNMENT - 1))
        else {
            return core::ptr::null_mut();
        };
        if cur == 0 || aligned_next > end {
            return core::ptr::null_mut();
        }

        *self.cur.borrow_mut() = aligned_next;

        ptr as *mut u8
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        // Linear allocator does not free per block; arena_reset() reclaims all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_capacity_alignment_and_cumulative_lifetime() {
        let mut storage = [0u8; 128];
        let arena = Bump::new();
        let layout = Layout::from_size_align(32, 16).unwrap();
        assert!(unsafe { arena.alloc(layout) }.is_null());
        // Reserve the first 32 bytes, as the loader reserves an inbound envelope.
        let start = storage.as_mut_ptr() as usize + 32;
        arena.init(start, 64);
        let first = unsafe { arena.alloc(layout) };
        assert!(!first.is_null());
        assert_eq!(first as usize % 16, 0);
        assert!(first as usize >= start);
        unsafe { arena.dealloc(first, layout) };
        let second = unsafe { arena.alloc(layout) };
        // Padding can make the second allocation fail; free must never rewind.
        assert!(second.is_null() || second as usize >= first as usize + 32);
        assert!(unsafe { arena.alloc(layout) }.is_null());
        arena.reset();
        assert_eq!(unsafe { arena.alloc(layout) }, first);
        assert_eq!(&storage[..32], &[0; 32]);
        arena.init(start, 16);
        assert!(unsafe { arena.alloc(layout) }.is_null());
    }

    #[test]
    fn arithmetic_overflow_fails_closed() {
        let arena = Bump::new();
        arena.init(usize::MAX - 7, 7);
        assert!(unsafe { arena.alloc(Layout::from_size_align(8, 16).unwrap()) }.is_null());
    }
}
