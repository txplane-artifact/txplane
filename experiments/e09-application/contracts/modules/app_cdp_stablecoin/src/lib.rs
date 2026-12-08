//! Single-position stablecoin issuance. Collateral units are hundredths of a coin. Stablecoin amounts and prices
//! are in cents.
#![no_std]
#![no_main]
mod app_cdp_stablecoin {
    include!("../../../business.rs");
    include!("../../../scalar_call.rs");
    use txplane_runtime::{entry_adapter, tx_context};

    const FEED: u32 = 7;

    fn collateral_value(quantity: u64) -> u64 {
        mul(quantity, invoke_u32(0, FEED).into()) / 100
    }

    #[txplane_runtime::entry(module = app_cdp_stablecoin)]
    pub fn run(command: u32) -> u32 {
        let (op, amount, spare) = request(command);
        if !(1..=6).contains(&op) || amount == 0 || spare != 0 {
            fail(1200, b"vault command");
        }
        let sender = tx_context::sender();
        let owner = sender == account(42);
        if (!owner && sender != account(43))
            || (matches!(op, 1 | 2 | 5) && !owner)
            || (op == 6 && owner)
        {
            fail(1201, b"vault participant");
        }
        let ledger = entry_adapter::object_input(0);
        let [mut free, mut locked, mut debt, mut alice, mut bob, mut seized, mut supply] =
            words(ledger);
        match op {
            1 => {
                if amount > free {
                    fail(1202, b"free collateral");
                }
                free -= amount;
                locked = add(locked, amount);
            }
            2 => {
                let next = add(debt, amount);
                if mul(next, 150) > mul(collateral_value(locked), 100) {
                    fail(1203, b"issuance collateral ratio");
                }
                debt = next;
                supply = add(supply, amount);
                alice = add(alice, amount);
            }
            3 => {
                let (from, to) = if owner {
                    (&mut alice, &mut bob)
                } else {
                    (&mut bob, &mut alice)
                };
                if amount > *from {
                    fail(1204, b"stablecoin balance");
                }
                *from -= amount;
                *to = add(*to, amount);
            }
            4 | 6 => {
                let payer = if owner { &mut alice } else { &mut bob };
                if amount > *payer || amount > debt {
                    fail(1204, b"repayment balance or debt");
                }
                if op == 6 {
                    let price = u64::from(invoke_u32(0, FEED));
                    if mul(mul(locked, price) / 100, 100) >= mul(debt, 125) {
                        fail(1205, b"healthy vault");
                    }
                    // 5% liquidation bonus, rounded down to collateral subunits.
                    let lot = mul(amount, 105) / price;
                    if lot == 0 || lot > locked {
                        fail(1206, b"liquidation lot");
                    }
                    locked -= lot;
                    seized = add(seized, lot);
                }
                *payer -= amount;
                debt -= amount;
                supply -= amount;
            }
            5 => {
                if amount > locked {
                    fail(1202, b"locked collateral");
                }
                let remaining = locked - amount;
                if debt != 0 && mul(debt, 150) > mul(collateral_value(remaining), 100) {
                    fail(1203, b"withdrawal collateral ratio");
                }
                locked = remaining;
                free = add(free, amount);
            }
            _ => unreachable!(),
        }
        store(ledger, &[free, locked, debt, alice, bob, seized, supply]);
        event(op.into(), amount, debt);
        debt as u32
    }

    #[txplane_runtime::entry(module = app_cdp_stablecoin)]
    pub fn quote(feed: u32) -> u32 {
        let price = invoke_u32(0, feed);
        event(8, feed.into(), price.into());
        price
    }
    txplane_runtime::txplane_domain_entry!(module = "app_cdp_stablecoin", entries {
        0 => run { with: entry_adapter::with_object_inputs_u32, parameters: (u32) }, 1 => quote(u32),
    });
}
