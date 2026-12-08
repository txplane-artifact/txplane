//! T6 root member for the real same-domain `A -> B -> A` acceptance path.

#![no_std]
#![no_main]

mod market_front {
    use txplane_runtime::{call, gr_assert};

    const IMPORT_SETTLEMENT: u32 = 0;
    const CALLBACK_BIAS: u32 = 17;
    const SETTLEMENT_BIAS: u32 = 29;

    #[txplane_runtime::entry(module = market_front)]
    pub fn buy_demo(seed: u32) {
        let actual = call::invoke_group_u32(IMPORT_SETTLEMENT, seed);
        gr_assert!(
            actual == seed.wrapping_add(CALLBACK_BIAS + SETTLEMENT_BIAS),
            0x6001
        );
        txplane_runtime::println!("t6_same_domain_path=A-B-A group_calls=2 result={}", actual);
    }

    #[export_name = "group_market_front_market_callback"]
    pub extern "C" fn market_callback(value: u32) -> u32 {
        value.wrapping_add(CALLBACK_BIAS)
    }

    txplane_runtime::txplane_domain_entry!(
        module = "market_front",
        entries {
            0 => buy_demo(u32),
        }
    );
}
