//! Member B for the cross-domain `A -> B -> A` T7 reentry probe.

#![no_std]
#![no_main]

mod reentry_b {
    use txplane_runtime::{call, fail};

    const IMPORT_A_REENTRY: u32 = 0;
    const CALL_FAILED: u32 = 0x72B1;
    const BAD_RETURN: u32 = 0x72B2;

    #[txplane_runtime::entry(module = reentry_b)]
    pub fn bounce(depth: u32) -> u32 {
        txplane_runtime::println!("reentry B bounce depth={}", depth);
        let remaining = depth.saturating_sub(1);
        let mut output = [0u8; 16];
        let length = match call::invoke(IMPORT_A_REENTRY, &remaining.to_le_bytes(), &mut output) {
            Ok(length) => length,
            Err(_) => fail(CALL_FAILED, b"reentry_b calls a"),
        };
        match length {
            4 => u32::from_le_bytes([output[0], output[1], output[2], output[3]]),
            6 if output[0] == 1 && output[1] == 4 => {
                u32::from_le_bytes([output[2], output[3], output[4], output[5]])
            }
            _ => fail(BAD_RETURN, b"reentry_b return"),
        }
    }

    txplane_runtime::txplane_domain_entry!(
        module = "reentry_b",
        entries {
            0 => bounce(u32),
        }
    );
}
