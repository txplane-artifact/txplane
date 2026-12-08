#![no_std]
#![no_main]
const ROLE: u32 = 2;
const NAME: &[u8] = b"g7_c\0";
mod g7_c {
    #[txplane_runtime::entry(module = g7_c)]
    pub fn ro(_version: u32, _calls: u32, _control: u32) -> u32 {
        txplane_runtime::call::panic(0xe770, b"raw entry required")
    }
    #[txplane_runtime::entry(module = g7_c)]
    pub fn rw(_version: u32, _calls: u32, _control: u32) -> u32 {
        txplane_runtime::call::panic(0xe770, b"raw entry required")
    }
}
include!("../../../guest.rs");
