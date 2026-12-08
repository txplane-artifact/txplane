
    use txplane_runtime::{call, codec, fail, println, string::String, vector::Vec};
    #[txplane_runtime::entry_value(id = 1, version = 1)]
    struct Patch { price: u32, quantity: u32 }
    #[txplane_runtime::entry_value(id = 2, version = 1)]
    struct Order { id: u32, name: String }
    #[txplane_runtime::entry_value(id = 3, version = 1)]
    struct Batch { base: u32, values: Vec<u32> }

    fn invoke(import: u32, input: &[u8]) -> u32 {
        let mut output = [0u8; 4];
        for _ in 0..2 { match call::invoke(import, input, &mut output) { Ok(4) => {}, _ => fail(0xE202, b"struct call failed") } }
        u32::from_le_bytes(output)
    }
    #[txplane_runtime::entry(module = struct_caller)]
    fn patch(value: Patch) -> u32 { invoke(0, &codec::to_bytes(&value)) }
    #[txplane_runtime::entry(module = struct_caller)]
    fn order(value: Order) -> u32 { invoke(1, &codec::to_bytes(&value)) }
    #[txplane_runtime::entry(module = struct_caller)]
    fn text(value: String) -> u32 { invoke(2, &codec::to_bytes(&value)) }
    #[txplane_runtime::entry(module = struct_caller)]
    fn batch(value: Batch) -> u32 { invoke(3, &codec::to_bytes(&value)) }
    #[txplane_runtime::entry(module = struct_caller)]
    fn bad_text(which: u32) -> u32 {
        let input: &[u8] = match which { 0 => &[1,255], 1 => &[3,0xed,0xa0,0x80], 2 => &[128,0], 3 => &[1], _ => &[0,0] };
        let _ = invoke(2, input);
        fail(0xE203, b"invalid UTF8 accepted")
    }
    #[txplane_runtime::entry(module = struct_caller)]
    fn rollback(value: Patch) -> u32 {
        let _ = invoke(0, &codec::to_bytes(&value));
        println!("rollback struct marker");
        fail(0xE204, b"forced struct rollback")
    }
    txplane_runtime::txplane_domain_entry!(module = "struct_caller", entries {
        0 => patch(Patch), 1 => order(Order), 2 => text(String), 3 => batch(Batch), 4 => bad_text(u32), 5 => rollback(Patch),
    });
