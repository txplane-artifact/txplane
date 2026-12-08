#![no_std]
#![no_main]

extern crate alloc;

#[no_mangle]
pub extern "C" fn main() {
    txplane_runtime::call::return_value(&[]);
}
