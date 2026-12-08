#![no_std]
#![no_main]
const ROLE: u32 = 1;
include!("../../../guest.rs");
mod frame_b {
    #[txplane_runtime::entry(module = frame_b)]
    pub fn run(argument: u32) -> u32 { super::run_frame(argument) }
    txplane_runtime::txplane_domain_entry!(module = "frame_b", entries { 0 => run(u32) });
}
