//! Independent two-hop X/Z and Z/Y venue. Quotes are read-only. Execution claims the authorized input amount from
//! the aggregator.
#![no_std]
#![no_main]
mod app_swap_via {
    include!("../../../swap_route.rs");

    #[txplane_runtime::entry(module = app_swap_via)]
    pub fn quote(amount: u32) -> u32 {
        let mut reserves = words::<4>(object::lookup_by_bound_state_key(1));
        path(&mut reserves, amount, false)
    }
    #[txplane_runtime::entry(module = app_swap_via)]
    pub fn swap(_: u32) -> u32 {
        let amount = invoke_u32(0, 2);
        let pool = object::lookup_by_bound_state_key(1);
        let mut reserves = words::<4>(pool);
        let output = path(&mut reserves, amount, true);
        store(pool, &reserves);
        output
    }
    #[txplane_runtime::entry(module = app_swap_via)]
    pub fn reserve(_: u32) -> u32 {
        words::<4>(object::lookup_by_bound_state_key(1))[0] as u32
    }
    txplane_runtime::txplane_domain_entry!(module = "app_swap_via", entries {
        0 => quote(u32),
        1 => swap(u32),
        2 => reserve { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
