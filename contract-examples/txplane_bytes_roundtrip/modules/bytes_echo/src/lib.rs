#![no_std]
#![no_main]
mod bytes_echo {
    #[txplane_runtime::entry(module = bytes_echo)]
    fn echo(input: &[u8; 256]) -> [u8; 256] {
        let mut output = *input;
        for byte in &mut output {
            *byte ^= 0xa5;
        }
        output
    }
    #[txplane_runtime::entry(module = bytes_echo)]
    fn echo_max(input: &[[u8; 256]; 64]) -> [[u8; 256]; 64] {
        let mut output = *input;
        for byte in output.as_flattened_mut() {
            *byte ^= 0xa5;
        }
        output
    }

    #[txplane_runtime::entry(module = bytes_echo)]
    fn return_boundary(mode: u32) -> [[u8; 256]; 64] {
        if mode != 0 {
            // Fully mapped USER storage makes rejection a RETURN-length check,
            // rather than an accidental out-of-range pointer or stack fault.
            let bytes = [0x3d; 16385];
            let length = if mode == 1 { 16383 } else { 16385 };
            txplane_runtime::call::return_value(&bytes[..length]);
        }
        [[0x3d; 256]; 64]
    }

    txplane_runtime::txplane_domain_entry!(module = "bytes_echo", entries {
        0 => echo([u8; 256]),
        1 => echo_max([[u8; 256]; 64]),
        2 => return_boundary(u32),
    });
}
