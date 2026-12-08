//! Independent target application that claims instructions only from its bound inbox. A limit cannot fall below
//! current usage.
#![no_std]
#![no_main]
mod app_bridge_vault {
    include!("../../../business.rs");
    include!("../../../scalar_call.rs");
    use txplane_runtime::{entry_adapter, object, tx_context};

    #[txplane_runtime::entry(module = app_bridge_vault)]
    pub fn apply(_: u32) -> u32 {
        let limit = invoke_u32(0, 0);
        let vault = object::lookup_by_bound_state_key(1);
        let [_, used, count] = words::<3>(vault);
        if u64::from(limit) < used {
            fail(1105, b"limit below outstanding usage");
        }
        store(vault, &[limit.into(), used, add(count, 1)]);
        event(2, count + 1, limit.into());
        limit
    }
    #[txplane_runtime::entry(module = app_bridge_vault)]
    pub fn repay(amount: u32) -> u32 {
        let vault = object::lookup_by_bound_state_key(1);
        let [limit, used, count] = words::<3>(vault);
        let payment = u64::from(amount);
        if tx_context::sender() != account(42) || payment == 0 || payment > used {
            fail(1106, b"vault repayment");
        }
        store(vault, &[limit, used - payment, count]);
        event(4, payment, used - payment);
        amount
    }
    txplane_runtime::txplane_domain_entry!(module = "app_bridge_vault", entries {
        0 => apply(u32),
        1 => repay { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
