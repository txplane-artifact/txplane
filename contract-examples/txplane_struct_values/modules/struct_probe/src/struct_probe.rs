
    use txplane_runtime::{call, codec, fail, println, string::String, vector::Vec};
    #[txplane_runtime::entry_value(id = 1, version = 1)]
    struct Patch { price: u32, quantity: u32 }
    #[txplane_runtime::entry_value(id = 2, version = 1)]
    struct Order { id: u32, name: String }
    #[txplane_runtime::entry_value(id = 3, version = 1)]
    struct Batch { base: u32, values: Vec<u32> }

    #[txplane_runtime::entry(module = struct_probe)]
    fn patch(value: Patch) -> u32 { println!("struct patch executed"); value.price.wrapping_add(value.quantity) }
    #[txplane_runtime::entry(module = struct_probe)]
    fn order(value: Order) -> u32 { value.id.wrapping_add(value.name.length() as u32) }
    #[txplane_runtime::entry(module = struct_probe)]
    fn text(value: String) -> u32 { value.length() as u32 }
    #[txplane_runtime::entry(module = struct_probe)]
    fn batch(value: Batch) -> u32 { value.values.iter().fold(value.base, |sum, v| sum.wrapping_add(*v)) }
    #[txplane_runtime::entry(module = struct_probe)]
    fn mixed(base: u32, left: Patch, right: Patch) -> u32 { base.wrapping_add(patch(left)).wrapping_add(patch(right)) }
    #[txplane_runtime::entry(module = struct_probe)]
    fn patch_text(value: Patch, name: String) -> u32 { patch(value).wrapping_add(name.length() as u32) }
    #[txplane_runtime::entry(module = struct_probe)]
    fn relay(value: Patch) -> u32 {
        let input = codec::to_bytes(&value);
        let mut output = [0u8; 4];
        match call::invoke(0, &input, &mut output) { Ok(4) => {}, _ => fail(0xE201, b"struct relay failed") }
        let result = u32::from_le_bytes(output);
        println!("struct relay result={}", result);
        result
    }
    #[txplane_runtime::entry_value(id=4,version=1)]
    struct Wide { f0:u32, f1:u32, f2:u32, f3:u32, f4:u32, f5:u32, f6:u32, f7:u32, f8:u32, f9:u32, f10:u32, f11:u32, f12:u32, f13:u32, f14:u32, f15:u32, f16:u32, f17:u32, f18:u32, f19:u32, f20:u32, f21:u32, f22:u32, f23:u32, f24:u32, f25:u32, f26:u32, f27:u32, f28:u32, f29:u32, f30:u32, f31:u32, f32:u32, f33:u32, f34:u32, f35:u32, f36:u32, f37:u32, f38:u32, f39:u32, f40:u32, f41:u32, f42:u32, f43:u32, f44:u32, f45:u32, f46:u32, f47:u32, f48:u32, f49:u32, f50:u32, f51:u32, f52:u32, f53:u32, f54:u32, f55:u32, f56:u32, f57:u32, f58:u32, f59:u32, f60:u32, f61:u32, f62:u32, f63:u32 }
    #[txplane_runtime::entry(module=struct_probe)]
    fn wide(value:Wide)->u32 { value.f0.wrapping_add(value.f1).wrapping_add(value.f2).wrapping_add(value.f3).wrapping_add(value.f4).wrapping_add(value.f5).wrapping_add(value.f6).wrapping_add(value.f7).wrapping_add(value.f8).wrapping_add(value.f9).wrapping_add(value.f10).wrapping_add(value.f11).wrapping_add(value.f12).wrapping_add(value.f13).wrapping_add(value.f14).wrapping_add(value.f15).wrapping_add(value.f16).wrapping_add(value.f17).wrapping_add(value.f18).wrapping_add(value.f19).wrapping_add(value.f20).wrapping_add(value.f21).wrapping_add(value.f22).wrapping_add(value.f23).wrapping_add(value.f24).wrapping_add(value.f25).wrapping_add(value.f26).wrapping_add(value.f27).wrapping_add(value.f28).wrapping_add(value.f29).wrapping_add(value.f30).wrapping_add(value.f31).wrapping_add(value.f32).wrapping_add(value.f33).wrapping_add(value.f34).wrapping_add(value.f35).wrapping_add(value.f36).wrapping_add(value.f37).wrapping_add(value.f38).wrapping_add(value.f39).wrapping_add(value.f40).wrapping_add(value.f41).wrapping_add(value.f42).wrapping_add(value.f43).wrapping_add(value.f44).wrapping_add(value.f45).wrapping_add(value.f46).wrapping_add(value.f47).wrapping_add(value.f48).wrapping_add(value.f49).wrapping_add(value.f50).wrapping_add(value.f51).wrapping_add(value.f52).wrapping_add(value.f53).wrapping_add(value.f54).wrapping_add(value.f55).wrapping_add(value.f56).wrapping_add(value.f57).wrapping_add(value.f58).wrapping_add(value.f59).wrapping_add(value.f60).wrapping_add(value.f61).wrapping_add(value.f62).wrapping_add(value.f63) }
    txplane_runtime::txplane_domain_entry!(module = "struct_probe", entries {
        0 => patch(Patch), 1 => order(Order), 2 => text(String), 3 => batch(Batch),
        4 => mixed(u32, Patch, Patch), 5 => patch_text(Patch, String), 6 => relay(Patch), 7 => wide(Wide),
    });
