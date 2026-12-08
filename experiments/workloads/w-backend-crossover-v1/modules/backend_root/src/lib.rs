#![no_std]
#![no_main]
mod backend_root {
    const CALLER: bool = true;
    const NAME: &[u8] = b"backend_root\0run\0";
    #[txplane_runtime::entry(module = backend_root)]
    pub fn run(_iterations: u32, _pages: u32, _partition: u32, _seed: u32) -> u32 {
        txplane_runtime::call::panic(0xe810, b"raw entry required")
    }
    include!("../../../guest.rs");
}
