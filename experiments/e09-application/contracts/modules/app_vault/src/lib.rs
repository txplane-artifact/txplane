//! E09-VAULT exchanges net assets for shares for two users. A finite reward pool supplies yield for automatic
//! reinvestment. Accrue by trusted epoch before deposits and withdrawals, once per epoch, so later depositors
//! cannot claim earlier yield. Test zero shares, inadequate balances, unauthorized wallets, two reinvestments,
//! rollback on post-write slippage, reward exhaustion and full exit. Earn simple interest across epochs at 10% of
//! principal per epoch. Harvest adds to principal for the next accrual. This single-strategy application ledger
//! calls no external lender, conserves rewards and accounts for gas separately.
#![no_std]
#![no_main]

mod app_vault {
    include!("../../../business.rs");
    use txplane_runtime::{
        entry_adapter::{self, object_input},
        tx_context,
    };

    // Wallet [balance, shares], vault [total shares], strategy [invested principal, remaining rewards, last accrual
    // epoch]. Operations: 1 deposit amount, 2 harvest and reinvest, 3 redeem amount shares. The low fourteen bits
    // encode minimum shares or minimum proceeds.
    #[txplane_runtime::entry(module = app_vault)]
    pub fn run(value: u32) -> u32 {
        let (op, amount, minimum) = request(value);
        let wallet = object_input(0);
        let vault = object_input(1);
        let strategy = object_input(2);
        let [mut cash, mut shares] = words(wallet);
        let [mut supply] = words(vault);
        let [mut invested, mut reserve, last] = words(strategy);
        let epoch = tx_context::epoch();
        if epoch < last || (supply == 0) != (invested == 0) {
            fail(1001, b"invalid vault accounting");
        }
        let reward = (mul(invested, epoch - last) / 10).min(reserve);
        invested = add(invested, reward);
        reserve -= reward;
        if reward > 0 {
            event(2, reward, epoch);
        }
        let received;
        match op {
            1 => {
                if amount == 0 || amount > cash {
                    fail(1002, b"deposit funding");
                }
                let minted = if supply == 0 {
                    amount
                } else {
                    mul(amount, supply) / invested
                };
                if minted == 0 {
                    fail(1002, b"deposit rounds to zero shares");
                }
                cash -= amount;
                shares = add(shares, minted);
                supply = add(supply, minted);
                invested = add(invested, amount);
                received = minted;
                event(1, amount, minted);
            }
            2 => {
                if amount != 0 || minimum != 0 || reward == 0 {
                    fail(1004, b"no harvestable rewards");
                }
                received = reward;
            }
            3 => {
                if amount == 0 || amount > shares || amount > supply {
                    fail(1003, b"redemption shares");
                }
                received = mul(amount, invested) / supply;
                if received == 0 {
                    fail(1003, b"redemption rounds to zero assets");
                }
                cash = add(cash, received);
                shares -= amount;
                supply -= amount;
                invested -= received;
                event(3, received, amount);
            }
            _ => fail(1006, b"unknown vault operation"),
        }
        store(wallet, &[cash, shares]);
        store(vault, &[supply]);
        store(strategy, &[invested, reserve, epoch]);
        // Check the quote after writes and events to verify rollback of reinvestment, shares and withdrawals
        // together.
        if received < minimum {
            fail(1005, b"vault minimum output");
        }
        op
    }

    txplane_runtime::txplane_domain_entry!(module = "app_vault", entries {
        0 => run { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
