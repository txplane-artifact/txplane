#![no_std]
#![no_main]
include!("../../../guest.rs");
mod frame_b {
    #[txplane_runtime::entry(module = frame_b)]
    pub fn run(argument: u32) -> u32 {
        if argument != 0 { txplane_runtime::call::panic(0xe779,b"plain B argument"); }
        super::touch_private_pages()
    }
    #[txplane_runtime::entry(module = frame_b)]
    pub fn write_old(_argument: u32) -> u32 { txplane_runtime::call::panic(0xe77a,b"missing writer view") }
    fn write_view(argument: u32, grant: u32, address: u32, length: u32) -> ! {
        super::old_effect(argument,grant,address,length)
    }
    txplane_runtime::txplane_domain_entry!(module = "frame_b", entries {
        0 => run(u32), 1 => write_old(txplane_runtime::object_view!(u32 => write_view)),
    });
}
