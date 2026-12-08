//! Independent-domain entry for the T6 mixed-domain example.

#![no_std]
#![no_main]

mod liquidator {
    use txplane_runtime::{call, fail, gr_assert};

    const MARKET_IMPORT: u32 = 0;
    const CALLBACK_BIAS: u32 = 17;
    const SETTLEMENT_BIAS: u32 = 29;
    const CALL_FAILED: u32 = 0x6101;
    const BAD_RETURN: u32 = 0x6102;
    const BAD_RESULT: u32 = 0x6103;

    fn decode_u32(output: &[u8; 16], length: usize) -> u32 {
        match length {
            4 => u32::from_le_bytes([output[0], output[1], output[2], output[3]]),
            6 if output[0] == 1 && output[1] == 4 => {
                u32::from_le_bytes([output[2], output[3], output[4], output[5]])
            }
            _ => fail(BAD_RETURN, b"market liquidation quote return"),
        }
    }

    /// Domain 7 enters `market_front` in Domain 6 through KCALL_CALL. The
    /// target then performs the existing two same-domain group calls.
    #[txplane_runtime::entry(module = liquidator)]
    pub fn liquidate_demo(seed: u32) {
        let mut output = [0u8; 16];
        let length = match call::invoke(MARKET_IMPORT, &seed.to_le_bytes(), &mut output) {
            Ok(length) => length,
            Err(_) => fail(CALL_FAILED, b"liquidator calls market"),
        };
        let actual = decode_u32(&output, length);
        let expected = seed.wrapping_add(CALLBACK_BIAS + SETTLEMENT_BIAS);
        gr_assert!(actual == expected, BAD_RESULT);
        txplane_runtime::println!(
            "t6_mixed_domain cross_domain_calls=1 group_calls=2 result={}",
            actual
        );
    }

    txplane_runtime::txplane_domain_entry!(
        module = "liquidator",
        entries {
            0 => liquidate_demo(u32),
        }
    );
}
