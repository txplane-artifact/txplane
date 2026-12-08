#![no_std]
#![no_main]
const ROLE: u32 = 1;
mod g4_coin_b {
    #[txplane_runtime::entry(module=g4_coin_b)]
    pub fn run(_: u32) -> u32 {
        0
    }
}
include!("../../../guest.rs");
