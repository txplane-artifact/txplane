#![no_std]
#![no_main]
// Keep the actual arithmetic visible in the linked ELF. The driver freezes and
// independently verifies n=10; the function accepts runtime n to prevent folding.
#[no_mangle]
#[inline(never)]
pub extern "C" fn g5_p5_fibonacci(n: u32) -> u32 {
    let (mut a, mut b) = (0u32, 1u32);
    for _ in 0..n { (a, b) = (b, a.wrapping_add(b)); }
    a
}
mod root_a {
    #[txplane_runtime::entry(module = root_a)]
    pub fn minimal(_: u32) -> u32 { 7 }
    #[txplane_runtime::entry(module = root_a)]
    pub fn fib10(n: u32) -> u32 { super::g5_p5_fibonacci(n) }
    txplane_runtime::txplane_domain_entry!(module = "root_a", entries { 0 => minimal(u32), 1 => fib10(u32) });
}
