use super::std;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

#[derive(Clone, Copy, Debug)]
pub struct Counts {
    pub allocs: usize,
    pub reallocs: usize,
    pub deallocs: usize,
    pub bytes_requested: usize,
    capture_len: usize,
    pub captured: bool,
    wire: [u8; 64],
}

impl Counts {
    pub fn wire(&self) -> &[u8] {
        assert!(self.captured, "request allocation was not observed");
        &self.wire[..self.capture_len]
    }
}

impl Default for Counts {
    fn default() -> Self {
        Self {
            allocs: 0,
            reallocs: 0,
            deallocs: 0,
            bytes_requested: 0,
            capture_len: 0,
            captured: false,
            wire: [0; 64],
        }
    }
}

std::thread_local! {
    static COUNTS: Cell<Option<Counts>> = const { Cell::new(None) };
}

struct CountingAllocator;

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNTS.try_with(|state| {
            if let Some(mut counts) = state.get() {
                counts.allocs += 1;
                counts.bytes_requested += layout.size();
                state.set(Some(counts));
            }
        });
        // Keep the entire allocation initialized so capturing a broken
        // encoder's unwritten tail is still a well-defined test failure.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = COUNTS.try_with(|state| {
            if let Some(mut counts) = state.get() {
                counts.reallocs += 1;
                counts.bytes_requested += new_size;
                state.set(Some(counts));
            }
        });
        let resized = unsafe { System.realloc(ptr, layout, new_size) };
        if !resized.is_null() && new_size > layout.size() {
            unsafe {
                resized
                    .add(layout.size())
                    .write_bytes(0, new_size - layout.size());
            }
        }
        resized
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let _ = COUNTS.try_with(|state| {
            if let Some(mut counts) = state.get() {
                counts.deallocs += 1;
                if counts.capture_len != 0 && layout.size() >= counts.capture_len {
                    // Only request tests enable capture. They supply the
                    // expected wire length; allocations are initialized above
                    // even when a regression leaves some bytes unwritten.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            ptr,
                            counts.wire.as_mut_ptr(),
                            counts.capture_len,
                        );
                    }
                    counts.captured = true;
                }
                state.set(Some(counts));
            }
        });
        unsafe { System.dealloc(ptr, layout) }
    }
}

pub fn measure<T>(capture_len: usize, operation: impl FnOnce() -> T) -> (T, Counts) {
    assert!(capture_len <= 64);
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            COUNTS.with(|state| state.set(None));
        }
    }
    COUNTS.with(|state| {
        assert!(state.get().is_none(), "allocation measurement cannot nest");
        state.set(Some(Counts {
            capture_len,
            ..Counts::default()
        }));
    });
    let reset = Reset;
    let result = operation();
    let counts = COUNTS.with(|state| state.get().unwrap());
    drop(reset);
    (result, counts)
}
