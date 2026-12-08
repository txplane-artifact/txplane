//! Source shared by the six counted, source-built Observe BPA fixtures.
#![no_std]
#![no_main]
mod cache_probe {
    use txplane_runtime::object;
    #[txplane_runtime::entry(module = cache_probe)]
    pub fn observe_work(count: u32) -> u32 {
        let mut sum = 0;
        for key in 1..=count {
            let view = object::lookup_by_bound_state_key(key);
            let mut bytes = [0; 4];
            view.read_at(0, &mut bytes);
            sum += u32::from_le_bytes(bytes);
            // Alternating bits exercise byte boundaries and unused tail bits.
            if key % 2 == 1 { view.write(&key.to_le_bytes()); }
        }
        sum
    }
    // Entry V2 permits four values per entry: three views and the u32 count.
    // These callable entries declare the rest of the same domain's slots.
    #[txplane_runtime::entry(module = cache_probe)]
    pub fn slots_1(count: u32) -> u32 { observe_work(count) }
    #[txplane_runtime::entry(module = cache_probe)]
    pub fn slots_2(count: u32) -> u32 { observe_work(count) }
    #[txplane_runtime::entry(module = cache_probe)]
    pub fn slots_3(count: u32) -> u32 { observe_work(count) }
    #[txplane_runtime::entry(module = cache_probe)]
    pub fn slots_4(count: u32) -> u32 { observe_work(count) }
    #[txplane_runtime::entry(module = cache_probe)]
    pub fn slots_5(count: u32) -> u32 { observe_work(count) }
    #[txplane_runtime::entry(module = cache_probe)]
    pub fn slots_6(count: u32) -> u32 { observe_work(count) }
    unsafe fn decode_views(arguments: &[u8], handler: fn(u32) -> u32) -> u32 {
        use txplane_runtime::{call, fail};
        let Some(bytes) = arguments.last_chunk::<4>() else { fail(0xA020, b"count"); };
        let count = u32::from_le_bytes(*bytes) as usize;
        let size = call::ObjectValueSlotV1::BYTE_LEN as usize;
        let views_len = arguments.len() - 4;
        if count > 20 || views_len % size != 0 || views_len / size > 3 { fail(0xA021, b"views"); }
        for view in arguments[..views_len].chunks_exact(size) {
            let value = call::ObjectValueSlotV1::from_le_bytes(view.try_into().unwrap());
            if !value.is_well_formed_view() { fail(0xA022, b"invalid view"); }
        }
        handler(count as u32)
    }
    txplane_runtime::txplane_domain_entry!(module = "cache_probe", entries {
        0 => observe_work { with: decode_views, parameters: (u32) },
        1 => slots_1 { with: decode_views, parameters: (u32) },
        2 => slots_2 { with: decode_views, parameters: (u32) },
        3 => slots_3 { with: decode_views, parameters: (u32) },
        4 => slots_4 { with: decode_views, parameters: (u32) },
        5 => slots_5 { with: decode_views, parameters: (u32) },
        6 => slots_6 { with: decode_views, parameters: (u32) },
    });
}
