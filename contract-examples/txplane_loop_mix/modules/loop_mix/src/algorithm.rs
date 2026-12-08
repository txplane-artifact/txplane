// Independent experimental algorithm with input-dependent control flow and wrapping 32-bit arithmetic. Fib remains
// a separate workload.

pub(super) fn mix(rounds: u32) -> u32 {
    let mut state = 0x1234_5678u32;
    for index in 0..rounds {
        state = if state & 1 == 0 {
            state.rotate_left(5).wrapping_add(index ^ 0x9e37_79b9)
        } else {
            state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223 ^ index)
        };
    }
    state
}
