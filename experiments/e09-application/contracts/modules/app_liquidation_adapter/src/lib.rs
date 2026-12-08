//! Independent fixed-price sale adapter. Buy collateral with its own cash, then call the market back to settle the
//! debt.
#![no_std]
#![no_main]
mod app_liquidation_adapter {
    include!("../../../business.rs");
    include!("../../../scalar_call.rs");
    use txplane_runtime::{entry_adapter, object};

    #[txplane_runtime::entry(module = app_liquidation_adapter)]
    pub fn execute_sale(lot: u32) -> u32 {
        let desk = object::lookup_by_bound_state_key(1);
        let [bid, cash, inventory] = words(desk);
        let paid = mul(bid, lot.into());
        let debt = invoke_u32(0, 0);
        if paid == 0 || paid > cash || paid > u64::from(debt) {
            fail(1176, b"sale exceeds liquidity or outstanding debt");
        }
        store(desk, &[bid, cash - paid, add(inventory, lot.into())]);
        event(1, lot.into(), paid);
        invoke_u32(1, paid as u32)
    }

    #[txplane_runtime::entry(module = app_liquidation_adapter)]
    pub fn inventory(_: u32) -> u32 {
        let [_, cash, purchased] = words::<3>(entry_adapter::object_input(0));
        event(5, cash, purchased);
        u32::try_from(purchased).unwrap_or_else(|_| fail(1177, b"inventory exceeds result ABI"))
    }

    txplane_runtime::txplane_domain_entry!(module = "app_liquidation_adapter", entries {
        0 => execute_sale(u32),
        1 => inventory { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
