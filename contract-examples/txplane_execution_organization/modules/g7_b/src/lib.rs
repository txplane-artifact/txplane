#![no_std]
#![no_main]
const ROLE: u32 = 1;
const NAME: &[u8] = b"g7_b\0";
mod g7_b {
    #[txplane_runtime::entry(module = g7_b)]
    pub fn ro(_version: u32, _calls: u32, _control: u32) -> u32 {
        txplane_runtime::call::panic(0xe770, b"raw entry required")
    }
    #[txplane_runtime::entry(module = g7_b)]
    pub fn rw(_version: u32, _calls: u32, _control: u32) -> u32 {
        txplane_runtime::call::panic(0xe770, b"raw entry required")
    }
    #[txplane_runtime::entry(module = g7_b)]
    pub fn grants() -> u32 {
        txplane_runtime::call::panic(0xe770, b"raw entry required")
    }
    #[txplane_runtime::entry(module = g7_b)]
    pub fn grants_partial() -> u32 {
        txplane_runtime::call::panic(0xe770, b"raw entry required")
    }
}
include!("../../../guest.rs");
