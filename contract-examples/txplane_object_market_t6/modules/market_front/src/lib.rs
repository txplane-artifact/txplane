//! T6 root member for the real same-domain `A -> B -> A` acceptance path.

#![no_std]
#![no_main]

mod market_front {
    use txplane_runtime::gr_assert;

    const CALLBACK_BIAS: u32 = 17;
    const SETTLEMENT_BIAS: u32 = 29;

    fn run_group_path(seed: u32) -> u32 {
        let actual = txplane_runtime::group_call!(settlement_hub::settle_demo(seed));
        gr_assert!(
            actual == seed.wrapping_add(CALLBACK_BIAS + SETTLEMENT_BIAS),
            0x6001
        );
        actual
    }

    #[txplane_runtime::entry(module = market_front)]
    pub fn buy_demo(seed: u32) {
        let actual = run_group_path(seed);
        txplane_runtime::println!("t6_same_domain_path=A-B-A group_calls=2 result={}", actual);
    }

    /// Cross-domain target used by `liquidator`. Once Domain 6 is entered, the
    /// existing A -> B -> A path remains entirely inside the closed trust group.
    #[txplane_runtime::entry(module = market_front)]
    pub fn liquidation_quote(seed: u32) -> u32 {
        let actual = run_group_path(seed);
        txplane_runtime::println!("t6_mixed_inner group_calls=2 result={}", actual);
        actual
    }

    #[txplane_runtime::group_export(module = market_front)]
    pub fn market_callback(value: u32) -> u32 {
        value.wrapping_add(CALLBACK_BIAS)
    }

    txplane_runtime::txplane_domain_entry!(
        module = "market_front",
        entries {
            0 => buy_demo(u32),
            1 => liquidation_quote(u32),
        }
    );
}
