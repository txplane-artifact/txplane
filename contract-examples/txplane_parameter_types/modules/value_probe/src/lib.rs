#![no_std]
#![no_main]
mod value_probe {
    use txplane_runtime::{println, vector::Vec};
    #[txplane_runtime::entry(module = value_probe)]
    fn sum(values: Vec<u32>) -> u32 {
        let result = values.iter().fold(0u32, |sum, value| sum.wrapping_add(*value));
        println!("vector count={} sum={}", values.len(), result);
        result
    }
    #[txplane_runtime::entry(module = value_probe)]
    fn sum_with_base(base: u32, values: Vec<u32>) -> u32 {
        sum(values).wrapping_add(base)
    }
    #[txplane_runtime::entry(module = value_probe)]
    fn relay(values: Vec<u32>) -> u32 {
        let input = txplane_runtime::codec::to_bytes(&values);
        let mut output = [0u8; 4];
        match txplane_runtime::call::invoke(0, &input, &mut output) {
            Ok(4) => {},
            _ => txplane_runtime::fail(0xE102, b"relay failed"),
        }
        let result = u32::from_le_bytes(output);
        println!("relay vector sum={}", result);
        result
    }
    txplane_runtime::txplane_domain_entry!(module = "value_probe", entries {
        0 => sum(Vec<u32>),
        1 => sum_with_base(u32, Vec<u32>),
        2 => relay(Vec<u32>),
    });
}
