//! Member A for the cross-domain `A -> B -> A` T7 reentry probe.

#![no_std]
#![no_main]

mod reentry_a {
    use txplane_runtime::{call, fail};

    const IMPORT_B_BOUNCE: u32 = 0;
    const CALL_FAILED: u32 = 0x7201;
    const BAD_RETURN: u32 = 0x7202;
    const A_TERMINAL: u32 = 0x72A0;

    fn call_b(depth: u32) -> u32 {
        let mut output = [0u8; 16];
        let length = match call::invoke(IMPORT_B_BOUNCE, &depth.to_le_bytes(), &mut output) {
            Ok(length) => length,
            Err(_) => fail(CALL_FAILED, b"reentry_a calls b"),
        };
        match length {
            4 => u32::from_le_bytes([output[0], output[1], output[2], output[3]]),
            6 if output[0] == 1 && output[1] == 4 => {
                u32::from_le_bytes([output[2], output[3], output[4], output[5]])
            }
            _ => fail(BAD_RETURN, b"reentry_a return"),
        }
    }

    /// `depth=1` produces A.start -> B.bounce -> A.start.
    /// Larger values continue alternating and exercise ancestor-frame checks.
    /// An alternate callback-shaped entry kept in the fixture metadata. The
    /// executable A -> B -> A cycle deliberately re-enters the selected root
    /// entry so the current runtime table can resolve the callback candidate.
    #[txplane_runtime::entry(module = reentry_a)]
    pub fn start(depth: u32) -> u32 {
        txplane_runtime::println!("reentry A start depth={}", depth);
        if depth == 0 {
            A_TERMINAL
        } else {
            call_b(depth)
        }
    }

    #[txplane_runtime::entry(module = reentry_a)]
    pub fn callback(remaining: u32) -> u32 {
        txplane_runtime::println!("reentry A callback remaining={}", remaining);
        if remaining == 0 {
            A_TERMINAL
        } else {
            call_b(remaining)
        }
    }

    txplane_runtime::txplane_domain_entry!(
        module = "reentry_a",
        entries {
            0 => start(u32),
            1 => callback(u32),
        }
    );
}
