//! T6 worker member for the real same-domain `A -> B -> A` acceptance path.

#![no_std]
#![no_main]

mod settlement_hub {
    const SETTLEMENT_BIAS: u32 = 29;

    #[txplane_runtime::group_export(module = settlement_hub)]
    pub fn settle_demo(seed: u32) -> u32 {
        txplane_runtime::group_call!(market_front::market_callback(seed))
            .wrapping_add(SETTLEMENT_BIAS)
    }

    #[txplane_runtime::entry(module = settlement_hub)]
    pub fn settle_entry(seed: u32) {
        let _ = settle_demo(seed);
    }

    txplane_runtime::txplane_domain_entry!(
        module = "settlement_hub",
        entries {
            0 => settle_entry(u32),
        }
    );
}
