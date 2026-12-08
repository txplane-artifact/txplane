//! T6 worker member for the real same-domain `A -> B -> A` acceptance path.

#![no_std]
#![no_main]

mod settlement_hub {
    use txplane_runtime::call;

    const IMPORT_MARKET_CALLBACK: u32 = 0;
    const SETTLEMENT_BIAS: u32 = 29;

    #[export_name = "group_settlement_hub_settle_demo"]
    pub extern "C" fn settle_demo(seed: u32) -> u32 {
        call::invoke_group_u32(IMPORT_MARKET_CALLBACK, seed).wrapping_add(SETTLEMENT_BIAS)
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
