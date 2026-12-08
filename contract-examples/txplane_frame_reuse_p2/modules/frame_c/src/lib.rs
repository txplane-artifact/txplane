#![no_std]
#![no_main]
const ROLE: u32 = 2;
include!("../../../guest.rs");
mod frame_c {
    #[txplane_runtime::entry(module = frame_c)]
    pub fn run(argument: u32) -> u32 { super::run_frame(argument) }
    txplane_runtime::txplane_domain_entry!(module = "frame_c", entries { 0 => run(u32) });
}
