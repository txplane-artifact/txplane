#![no_std]
#![no_main]

mod orthogonal {
    /// Fixed-width, fixed-stack work. No allocation, logging, object access or
    /// HCALL inside the loop. The returned value keeps the work observable.
    #[txplane_runtime::entry(module = orthogonal)]
    fn compute(iterations: u32, seed: u32) -> u32 {
        if iterations > 65_536 {
            txplane_runtime::fail(0xF011, b"orthogonal iteration limit");
        }
        let mut value = seed;
        for index in 0..iterations {
            value = value.rotate_left(5).wrapping_mul(0x9E37_79B1) ^ index;
        }
        value
    }

    txplane_runtime::txplane_domain_entry!(
        module = "orthogonal",
        entries { 0 => compute(u32, u32), }
    );
}
