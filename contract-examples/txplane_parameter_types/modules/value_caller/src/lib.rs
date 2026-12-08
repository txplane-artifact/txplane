#![no_std]
#![no_main]
mod value_caller {
    use txplane_runtime::{call, fail, println, vector::Vec};
    #[txplane_runtime::entry(module = value_caller)]
    fn nested_sum(values: Vec<u32>) -> u32 {
        let input = txplane_runtime::codec::to_bytes(&values);
        let mut output = [0; 4];
        for _ in 0..2 {
        match call::invoke(0, &input, &mut output) {
            Ok(4) => {},
            _ => fail(0xE101, b"nested vector failed"),
        }
        }
        let result = u32::from_le_bytes(output);
        println!("nested vector sum={}", result);
        result
    }
    #[txplane_runtime::entry(module = value_caller)]
    fn nested_invalid(which: u32) -> u32 {
        let input: &[u8] = match which {
            0 => &[128, 0],
            1 => &[1],
            2 => &[0, 0],
            3 => &[129, 8],
            _ => &[],
        };
        let mut output = [0u8; 4];
        if call::invoke(0, input, &mut output).is_ok() {
            fail(0xE103, b"invalid nested vector accepted");
        }
        println!("invalid nested vector rejected");
        1
    }
    txplane_runtime::txplane_domain_entry!(module = "value_caller", entries {
        0 => nested_sum(Vec<u32>),
        1 => nested_invalid(u32),
    });
}
