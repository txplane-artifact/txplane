#![no_std]
#![no_main]
mod worker_probe {
    use txplane_runtime::{call, fail};
    #[txplane_runtime::entry(module = worker_probe)]
    pub fn write_view(value: u32) -> u32 { value }
    #[txplane_runtime::entry(module = worker_probe)]
    pub fn standalone(value: u32) -> u32 { value }
    unsafe fn decode_view(arguments: &[u8], handler: fn(u32) -> u32) -> u32 {
        let n = call::ObjectValueSlotV1::BYTE_LEN as usize;
        if arguments.len() != n + 4 { fail(0xa033, b"view length"); }
        let view = call::ObjectValueSlotV1::from_le_bytes(arguments[..n].try_into().unwrap());
        if !view.is_well_formed_view() || view.word2 == 0 || view.word3 < 4
            || view.word4 & call::GRANT_WRITE == 0 { fail(0xa034, b"view authority"); }
        let value = u32::from_le_bytes(arguments[n..].try_into().unwrap());
        unsafe { (view.word2 as *mut u32).write_volatile(value); }
        handler(value)
    }
    txplane_runtime::txplane_domain_entry!(module = "worker_probe", entries {
        0 => write_view { with: decode_view, parameters: (u32) },
        1 => standalone(u32),
    });
}
