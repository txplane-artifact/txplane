#![no_std]
#![no_main]
const ROLE: u32 = 0;
include!("../../../guest.rs");
mod root_a {
    #[txplane_runtime::entry(module = root_a)]
    pub fn run(argument: u32) -> u32 { super::run_frame(argument) }
    txplane_runtime::txplane_domain_entry!(module = "root_a", entries { 0 => run(u32) });
}
