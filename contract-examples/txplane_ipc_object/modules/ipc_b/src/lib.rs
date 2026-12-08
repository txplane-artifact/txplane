#![no_std]
#![no_main]
mod ipc_b {
    const CALLER: bool = false;
    const NAME: &[u8] = b"ipc_b\0";
    #[txplane_runtime::entry(module = ipc_b)]
    pub fn scale_ro(
        _size: u32,
        _calls: u32,
        _write_bytes: u32,
        _seed: u32,
        _tx: u32,
        _scenario: u32,
    ) -> u32 {
        txplane_runtime::call::panic(0xe720, b"raw entry required")
    }
    #[txplane_runtime::entry(module = ipc_b)]
    pub fn scale_rw(
        _size: u32,
        _calls: u32,
        _write_bytes: u32,
        _seed: u32,
        _tx: u32,
        _scenario: u32,
    ) -> u32 {
        txplane_runtime::call::panic(0xe720, b"raw entry required")
    }
    txplane_runtime::declare_object_type!(g2_object_type, 7);
    #[txplane_runtime::entry(module = ipc_b)]
    pub fn prepare(_size: u32, _seed: u32) -> u32 {
        txplane_runtime::call::panic(0xe720, b"raw entry required")
    }
    include!("object_scale.rs");
    include!("transport.rs");
}
