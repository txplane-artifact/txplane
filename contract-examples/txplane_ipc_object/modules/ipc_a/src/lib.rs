#![no_std]
#![no_main]
mod ipc_a {
    const CALLER: bool = true;
    const NAME: &[u8] = b"ipc_a\0";
    #[txplane_runtime::entry(module = ipc_a)]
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
    #[txplane_runtime::entry(module = ipc_a)]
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
    fn g2_object_type() -> u32 {
        txplane_runtime::call::panic(0xe720, b"only defining member creates")
    }
    include!("object_scale.rs");
    include!("transport.rs");
}
