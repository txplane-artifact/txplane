#![no_std]
#![no_main]
include!("../../../guest.rs");
mod frame_c {
    #[txplane_runtime::entry(module = frame_c)]
    pub fn run(argument: u32) -> u32 {
        if argument != 0 { txplane_runtime::call::panic(0xe779,b"plain C argument"); }
        super::touch_private_pages()
    }
    txplane_runtime::txplane_domain_entry!(module = "frame_c", entries { 0 => run(u32) });
}
