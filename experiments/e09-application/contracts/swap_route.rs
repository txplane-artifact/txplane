include!("business.rs");
include!("scalar_call.rs");
use txplane_runtime::{entry_adapter, object};

// Consecutive reserve pairs form a path. Each hop retains a 0.3% input fee.
fn path<const N: usize>(reserves: &mut [u64; N], amount: u32, execute: bool) -> u32 {
    let mut input = u64::from(amount);
    for pair in reserves.chunks_exact_mut(2) {
        let adjusted = mul(input, 997);
        let output = mul(pair[1], adjusted) / add(mul(pair[0], 1000), adjusted);
        pair[0] = add(pair[0], input);
        pair[1] -= output;
        if execute { event(2, input, output); }
        input = output;
    }
    u32::try_from(input).unwrap_or_else(|_| fail(1131, b"quote exceeds ABI range"))
}
