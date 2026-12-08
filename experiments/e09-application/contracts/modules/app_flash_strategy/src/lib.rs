//! Independent borrower callback. Each AMM owns its pool; repayment calls the lender again.
#![no_std]
#![no_main]
mod app_flash_strategy {
    include!("../../../compose.rs");
    use txplane_runtime::entry_adapter::{self, object_input};
    #[txplane_runtime::entry(module=app_flash_strategy)]
    pub fn run(value: u32) -> u32 {
        let (mode, amount, _) = request(value);
        let wallet = object_input(0);
        if mode == 5 {
            protocol(3, wallet, (1 << 28) | ((amount as u32) << 14));
        }
        let before = words::<2>(wallet)[1];
        protocol(0, wallet, (amount as u32) << 14);
        let quote = words::<2>(wallet)[1] - before;
        if quote > 0x3fff {
            fail(1075, b"bounded route quote");
        }
        protocol(
            1,
            wallet,
            ((quote as u32) << 14) | if mode == 6 { 0x3fff } else { 0 },
        );
        if mode != 2 {
            let due = add(amount, if mode == 3 { 0 } else { amount.div_ceil(100) });
            protocol(2, wallet, due as u32);
        }
        mode
    }
    txplane_runtime::txplane_domain_entry!(module="app_flash_strategy",entries {
        0=>run {with:entry_adapter::with_object_inputs_u32,parameters:(u32)},
    });
}
