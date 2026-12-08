#![no_std]
#![no_main]
const ROLE: u32 = 0;
const NAME: &[u8] = b"g7_a\0";
mod g7_a {
    #[txplane_runtime::entry(module = g7_a)]
    pub fn ro(_version: u32, _calls: u32, _control: u32) -> u32 {
        txplane_runtime::call::panic(0xe770, b"raw entry required")
    }
    #[txplane_runtime::entry(module = g7_a)]
    pub fn rw(_version: u32, _calls: u32, _control: u32) -> u32 {
        txplane_runtime::call::panic(0xe770, b"raw entry required")
    }
    #[txplane_runtime::entry(module = g7_a)]
    pub fn grants() -> u32 {
        txplane_runtime::call::panic(0xe770, b"raw entry required")
    }
    #[txplane_runtime::entry(module = g7_a)]
    pub fn grants_partial() -> u32 {
        txplane_runtime::call::panic(0xe770, b"raw entry required")
    }
    #[txplane_runtime::entry(module = g7_a)]
    pub fn grants_limit() -> u32 {
        txplane_runtime::call::panic(0xe770, b"raw entry required")
    }
    #[txplane_runtime::entry(module = g7_a)]
    pub fn grants_small() -> u32 {
        txplane_runtime::call::panic(0xe770, b"raw entry required")
    }
    #[txplane_runtime::entry(module = g7_a)]
    pub fn write_owned(_pages: u32, _step: u32, _rollback: u32) -> u32 {
        txplane_runtime::call::panic(0xe770, b"raw entry required")
    }
}
include!("../../../guest.rs");
