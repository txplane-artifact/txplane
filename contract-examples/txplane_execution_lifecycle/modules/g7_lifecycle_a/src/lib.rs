#![no_std]
#![no_main]
const ROLE: u32 = 0;
const NAME: &[u8] = b"g7_lifecycle_a\0";
mod g7_lifecycle_a {
    #[txplane_runtime::entry(module = g7_lifecycle_a)]
    pub fn run(_scenario: u32) -> u32 {
        txplane_runtime::call::panic(0xe780, b"raw entry required")
    }
}
include!("../../../guest.rs");
