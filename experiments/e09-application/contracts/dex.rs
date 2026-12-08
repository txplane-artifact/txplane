include!("compose.rs");
use txplane_runtime::{
    entry_adapter::{self, object_input},
    object,
};
fn swap(value: u32, reverse: bool) -> u32 {
    let (_, amount, minimum) = request(value);
    let wallet = object_input(0);
    let pool = object::lookup_by_bound_state_key(1);
    let w = words::<2>(wallet);
    let mut p = words::<2>(pool);
    let a = if reverse { 1 } else { 0 };
    let b = 1 - a;
    if amount == 0 || w[a] < amount {
        fail(1080, b"swap funding");
    }
    let output = mul(p[b], amount) / add(p[a], amount);
    if output == 0 || output >= p[b] {
        fail(1080, b"swap liquidity");
    }
    p[a] = add(p[a], amount);
    p[b] -= output;
    store(pool, &p);
    if output > 0x3fff {
        fail(1080, b"bounded route output");
    }
    protocol(
        0,
        wallet,
        ((a as u32 + 1) << 28) | ((amount as u32) << 14) | output as u32,
    );
    event(2, amount, output);
    if output < minimum {
        fail(1081, b"swap minimum output");
    }
    output as u32
}
