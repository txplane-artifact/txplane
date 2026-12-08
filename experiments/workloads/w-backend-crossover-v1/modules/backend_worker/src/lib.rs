#![no_std]
#![no_main]
mod backend_worker {
    const CALLER: bool = false;
    const NAME: &[u8] = b"backend_worker\0run\0";
    #[txplane_runtime::entry(module = backend_worker)]
    pub fn run(_iterations: u32, _pages: u32, _partition: u32, _seed: u32) -> u32 {
        txplane_runtime::call::panic(0xe810, b"raw entry required")
    }
    txplane_runtime::declare_object_type!(backend_memory, 61447);
    include!("../../../guest.rs");
}
