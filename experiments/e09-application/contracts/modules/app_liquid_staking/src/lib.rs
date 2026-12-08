//! E09-LIQUID-STAKING mints transferable shares at net asset value, distributes finite rewards, applies slashing
//! and burns shares on exit request. Lock the exit amount for two trusted epochs before claiming. This application
//! pool does not delegate to consensus validators.
#![no_std]
#![no_main]
mod app_liquid_staking {
    include!("../../../business.rs");
    use txplane_runtime::{
        entry_adapter::{self, object_input},
        tx_context,
    };
    #[txplane_runtime::entry(module = app_liquid_staking)]
    pub fn run(value: u32) -> u32 {
        let (op, amount, minimum) = request(value);
        let who = if tx_context::sender() == account(42) {
            0
        } else if tx_context::sender() == account(43) {
            1
        } else {
            fail(1050, b"staking account");
        };
        let wallet = object_input(0);
        let pool = object_input(1);
        let queue = object_input(2);
        let mut w = words::<1>(wallet);
        // active assets, share supply, reward reserve, last epoch, A shares, B shares, slashed assets
        let mut p = words::<7>(pool);
        let mut q = words::<4>(queue);
        let epoch = tx_context::epoch();
        // Settle the old holders' rewards before changing the exchange rate or share supply.
        if (op == 1 || op == 4 || op == 6) && epoch > p[3] {
            let reward = core::cmp::min(p[2], mul(p[0], epoch - p[3]) / 10);
            p[0] = add(p[0], reward);
            p[2] -= reward;
            p[3] = epoch;
            if reward != 0 {
                event(2, reward, epoch);
            }
        }
        match op {
            1 => {
                if amount == 0 || w[0] < amount {
                    fail(1051, b"stake funding");
                }
                let shares = if p[1] == 0 {
                    amount
                } else if p[0] == 0 {
                    fail(1052, b"insolvent pool");
                } else {
                    mul(amount, p[1]) / p[0]
                };
                if shares == 0 || shares < minimum {
                    fail(1052, b"minimum minted shares");
                }
                w[0] -= amount;
                p[0] = add(p[0], amount);
                p[1] = add(p[1], shares);
                p[4 + who] = add(p[4 + who], shares);
                event(1, amount, shares);
            }
            2 => {
                if epoch <= p[3] || p[0] == 0 || p[2] == 0 {
                    fail(1053, b"no new staking rewards");
                }
                let reward = core::cmp::min(p[2], mul(p[0], epoch - p[3]) / 10);
                p[0] = add(p[0], reward);
                p[2] -= reward;
                p[3] = epoch;
                event(2, reward, epoch);
            }
            3 => {
                if minimum != (43 - who) as u64 || amount == 0 || amount > p[4 + who] {
                    fail(1054, b"share transfer");
                }
                p[4 + who] -= amount;
                p[5 - who] = add(p[5 - who], amount);
                event(3, amount, minimum);
            }
            4 => {
                if amount == 0 || amount > p[4 + who] || q[2 * who] != 0 {
                    fail(1055, b"unstake shares or pending claim");
                }
                let assets = mul(amount, p[0]) / p[1];
                if assets == 0 {
                    fail(1055, b"zero redemption");
                }
                p[0] -= assets;
                p[1] -= amount;
                p[4 + who] -= amount;
                q[2 * who] = assets;
                q[2 * who + 1] = add(epoch, 2);
                store(pool, &p);
                store(queue, &q);
                event(4, assets, q[2 * who + 1]);
                if assets < minimum {
                    fail(1056, b"minimum unstake amount");
                }
            }
            5 => {
                if q[2 * who] == 0 || epoch < q[2 * who + 1] {
                    fail(1057, b"withdrawal not ready");
                }
                let assets = q[2 * who];
                w[0] = add(w[0], assets);
                q[2 * who..2 * who + 2].fill(0);
                event(5, assets, epoch);
            }
            6 => {
                if who != 0 {
                    fail(1058, b"slashing authority");
                }
                if amount == 0 || amount >= p[0] {
                    fail(1059, b"slash amount");
                }
                p[0] -= amount;
                p[6] = add(p[6], amount);
                event(6, amount, p[0]);
            }
            _ => fail(1059, b"staking operation"),
        }
        store(wallet, &w);
        store(pool, &p);
        store(queue, &q);
        op
    }
    txplane_runtime::txplane_domain_entry!(module = "app_liquid_staking", entries {
        0 => run { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
