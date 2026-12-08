//! Binary prediction market. Each YES/NO pair locks 100 units of collateral. Escrowed limit orders fill in shares.
#![no_std]
#![no_main]
mod app_prediction_market {
    include!("../../../business.rs");
    use txplane_runtime::{
        entry_adapter::{self, object_input},
        tx_context,
    };

    const PAYOUT: u64 = 100;
    fn trader() -> usize {
        let sender = tx_context::sender();
        if sender == account(42) {
            0
        } else if sender == account(43) {
            3
        } else {
            fail(1120, b"market participant")
        }
    }

    // Market: close epoch, result (0/open, 1/YES, 2/NO), collateral,
    // seller (1 or 2), outcome, escrowed quantity, limit price.
    fn release_order(m: &mut [u64; 7], balances: &mut [u64; 6]) {
        if m[3] != 0 {
            let token = (3 * (m[3] - 1) + m[4]) as usize;
            balances[token] = add(balances[token], m[5]);
            m[3..].fill(0);
        }
    }

    #[txplane_runtime::entry(module = app_prediction_market)]
    pub fn run(value: u32) -> u32 {
        let (op, qty, option) = request(value);
        let market = object_input(0);
        let accounts = object_input(1);
        let mut m = words::<7>(market);
        let mut b = words::<6>(accounts); // cash, YES, NO for each participant
        let now = tx_context::epoch();
        if op <= 4 && (now >= m[0] || m[1] != 0) {
            fail(1121, b"trading closed");
        }
        if qty == 0 && matches!(op, 1..=4 | 7) {
            fail(1122, b"empty quantity");
        }
        match op {
            1 | 2 => {
                let i = trader();
                let collateral = mul(qty, PAYOUT);
                if op == 1 {
                    if b[i] < collateral {
                        fail(1122, b"split funding");
                    }
                    b[i] -= collateral;
                    m[2] = add(m[2], collateral);
                    b[i + 1] = add(b[i + 1], qty);
                    b[i + 2] = add(b[i + 2], qty);
                } else {
                    if b[i + 1] < qty || b[i + 2] < qty {
                        fail(1122, b"incomplete set");
                    }
                    b[i + 1] -= qty;
                    b[i + 2] -= qty;
                    m[2] -= collateral;
                    b[i] = add(b[i], collateral);
                }
                event(op.into(), qty, collateral);
            }
            3 => {
                let i = trader();
                let (side, price) = (option / PAYOUT, option % PAYOUT);
                if m[3] != 0 || !(1..=2).contains(&side) || price == 0 || b[i + side as usize] < qty
                {
                    fail(1123, b"sell order");
                }
                b[i + side as usize] -= qty;
                m[3..].copy_from_slice(&[(i / 3 + 1) as u64, side, qty, price]);
                event(3, qty, option);
            }
            4 => {
                let buyer = trader();
                let payment = mul(qty, m[6]);
                if m[3] == 0
                    || m[3] == (buyer / 3 + 1) as u64
                    || qty > m[5]
                    || m[4] != option / PAYOUT
                    || option % PAYOUT < m[6]
                    || b[buyer] < payment
                {
                    fail(1124, b"order or price limit");
                }
                let seller = 3 * (m[3] as usize - 1);
                b[buyer] -= payment;
                b[seller] = add(b[seller], payment);
                b[buyer + m[4] as usize] = add(b[buyer + m[4] as usize], qty);
                m[5] -= qty;
                if m[5] == 0 {
                    m[3..].fill(0);
                }
                event(4, qty, payment);
            }
            5 => {
                if m[3] != (trader() / 3 + 1) as u64 {
                    fail(1125, b"cancel authority");
                }
                event(5, m[5], m[4]);
                release_order(&mut m, &mut b);
            }
            6 => {
                if tx_context::sender() != account(0)
                    || now < m[0]
                    || m[1] != 0
                    || !(1..=2).contains(&option)
                {
                    fail(1126, b"resolution authority, epoch or outcome");
                }
                release_order(&mut m, &mut b);
                m[1] = option;
                event(6, option, m[2]);
            }
            7 => {
                let i = trader();
                if m[1] == 0 || option != m[1] || b[i + option as usize] < qty {
                    fail(1127, b"winning claim required");
                }
                let payout = mul(qty, PAYOUT);
                b[i + option as usize] -= qty;
                b[i] = add(b[i], payout);
                m[2] -= payout;
                event(7, qty, payout);
            }
            _ => fail(1120, b"market operation"),
        }
        store(market, &m);
        store(accounts, &b);
        op
    }
    txplane_runtime::txplane_domain_entry!(module = "app_prediction_market", entries {
        0 => run { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
