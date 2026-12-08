#![no_std]
#![no_main]
const ROLE: u32 = 2;
const NAME: &[u8] = b"g7_lifecycle_c\0";
mod g7_lifecycle_c {
    #[txplane_runtime::entry(module = g7_lifecycle_c)]
    pub fn merge(_scenario: u32) {
        txplane_runtime::call::panic(0xe780, b"raw entry required")
    }
    #[txplane_runtime::entry(module = g7_lifecycle_c)]
    pub fn denied_merge(_scenario: u32) {
        txplane_runtime::call::panic(0xe78c, b"denied entry executed")
    }
}
include!("../../../guest.rs");
