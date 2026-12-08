#![no_std]
#![no_main]
const ROLE: u32 = 1;
const NAME: &[u8] = b"g7_lifecycle_b\0";
mod g7_lifecycle_b {
    #[txplane_runtime::entry(module = g7_lifecycle_b)]
    pub fn split(_scenario: u32) {
        txplane_runtime::call::panic(0xe780, b"raw entry required")
    }
}
include!("../../../guest.rs");
