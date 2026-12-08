#![no_std]
#![no_main]
const ROLE: u32 = 0;
mod g4_coin_a {
    #[txplane_runtime::entry(module=g4_coin_a)]
    pub fn run(_: u32) -> u32 {
        0
    }
}
include!("../../../guest.rs");
