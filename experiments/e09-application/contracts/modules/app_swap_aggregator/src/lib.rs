//! Choose the permitted venue with the largest output at on-chain reserves. Break ties in favor of direct swaps.
#![no_std]
#![no_main]
mod app_swap_aggregator {
    include!("../../../business.rs");
    include!("../../../scalar_call.rs");
    use txplane_runtime::{entry_adapter, object, tx_context};

    #[txplane_runtime::entry(module = app_swap_aggregator)]
    pub fn run(value: u32) -> u32 {
        let (allowed, amount, minimum) = request(value);
        let account_index = if tx_context::sender() == account(42) {
            0
        } else if tx_context::sender() == account(43) {
            2
        } else {
            fail(1130, b"swap account");
        };
        let ledger = object::lookup_by_bound_state_key(1);
        let mut balances = words::<6>(ledger); // X/Y per user, authorized route/amount
        if !(1..=3).contains(&allowed) || amount == 0 || balances[account_index] < amount {
            fail(1130, b"route mask or funding");
        }
        let mut best = 0;
        let mut chosen = 0;
        for route in 1..=2 {
            if allowed & route != 0 {
                let quote = invoke_u32(route - 1, amount as u32);
                if quote > best {
                    best = quote;
                    chosen = route;
                }
            }
        }
        if best == 0 {
            fail(1131, b"no liquid route");
        }
        balances[4] = chosen.into();
        balances[5] = amount;
        store(ledger, &balances);
        let received = invoke_u32(chosen + 1, 0);
        balances = words(ledger);
        if balances[4] != 0 || received != best || u64::from(received) < minimum {
            fail(1132, b"unsettled route or insufficient output");
        }
        balances[account_index] -= amount;
        balances[account_index + 1] = add(balances[account_index + 1], received.into());
        store(ledger, &balances);
        event(chosen.into(), amount, received.into());
        received
    }

    // Each venue supplies its own fixed route ID. Only run() opens this one-use
    // debit before calling the selected venue. An outer rejection rolls it back.
    #[txplane_runtime::entry(module = app_swap_aggregator)]
    pub fn authorize(route: u32) -> u32 {
        let ledger = object::lookup_by_bound_state_key(1);
        let mut balances = words::<6>(ledger);
        if balances[4] != u64::from(route) || balances[5] == 0 {
            fail(1133, b"no active swap");
        }
        let amount = balances[5] as u32;
        balances[4..].fill(0);
        store(ledger, &balances);
        amount
    }
    txplane_runtime::txplane_domain_entry!(module = "app_swap_aggregator", entries {
        0 => run { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
        1 => authorize(u32),
    });
}
