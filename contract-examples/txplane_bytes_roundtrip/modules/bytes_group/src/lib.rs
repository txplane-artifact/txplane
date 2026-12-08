#![no_std]
#![no_main]
extern crate alloc;
pub mod bytes_group {
    static mut PREVIOUS: *const u8 = core::ptr::null();
    static mut TAG: u8 = 0;
    #[txplane_runtime::group_export(module = bytes_group)]
    pub fn allocate_pattern(value: u32) -> u32 {
        unsafe {
            if !PREVIOUS.is_null() {
                for i in 0..4096 {
                    txplane_runtime::gr_assert!(
                        *PREVIOUS.add(i) == TAG,
                        "group allocation remains live"
                    );
                }
            }
        }
        let allocation = alloc::vec![value as u8;4096];
        unsafe {
            if !PREVIOUS.is_null() {
                for i in 0..4096 {
                    txplane_runtime::gr_assert!(
                        *PREVIOUS.add(i) == TAG,
                        "new group allocation must not overwrite live bytes"
                    );
                }
            }
            PREVIOUS = allocation.as_ptr();
            TAG = value as u8;
        }
        core::mem::forget(allocation);
        value
    }
    #[txplane_runtime::entry(module = bytes_group)]
    pub fn inspect() -> u32 {
        0
    }
    txplane_runtime::txplane_domain_entry!(module = "bytes_group", entries { 0 => inspect() });
}
