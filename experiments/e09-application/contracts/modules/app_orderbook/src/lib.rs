//! E09-ORDERBOOK supports two-asset deposits, limit orders, price/time priority matching, partial fills,
//! cancellation and withdrawals. Two accounts share four order slots. Escrow full order funds, settle at the
//! maker's price and reject self-trades. Check a fill-or-kill buy at the end. Roll back all staged fills, balances
//! and events on failure.
#![no_std]
#![no_main]

mod app_orderbook {
    include!("../../../business.rs");
    use txplane_runtime::{
        entry_adapter::{self, object_input},
        tx_context,
    };

    #[txplane_runtime::entry(module = app_orderbook)]
    pub fn run(value: u32) -> u32 {
        let (op, amount, price) = request(value);
        let who = if tx_context::sender() == account(42) {
            0
        } else if tx_context::sender() == account(43) {
            1
        } else {
            fail(1040, b"exchange account");
        };
        let wallet = object_input(0);
        let balances = object_input(1);
        let book = object_input(2);
        let mut w = words::<2>(wallet);
        let mut b = words::<4>(balances);
        // [next order ID, four * (ID, owner index, side:1 ask/2 bid, price, remaining)]
        let mut q = words::<21>(book);
        if amount == 0 {
            fail(1041, b"zero amount");
        }
        match op {
            1..=4 => {
                let asset = ((op - 1) % 2) as usize;
                if op <= 2 {
                    if w[asset] < amount {
                        fail(1042, b"deposit funding");
                    }
                    w[asset] -= amount;
                    b[2 * who + asset] = add(b[2 * who + asset], amount);
                } else {
                    if b[2 * who + asset] < amount {
                        fail(1042, b"withdraw available balance");
                    }
                    b[2 * who + asset] -= amount;
                    w[asset] = add(w[asset], amount);
                }
                event(op.into(), amount, who as u64);
            }
            5 | 6 | 8 => {
                if price == 0 {
                    fail(1041, b"zero limit price");
                }
                let ask = op == 5;
                let reserved = if ask { amount } else { mul(amount, price) };
                let asset = if ask { 0 } else { 1 };
                if b[2 * who + asset] < reserved {
                    fail(1042, b"order funding");
                }
                b[2 * who + asset] -= reserved;
                let mut remaining = amount;
                while remaining != 0 {
                    let mut best = None;
                    for i in (1..21).step_by(5) {
                        if q[i] == 0 || q[i + 2] == if ask { 1 } else { 2 } {
                            continue;
                        }
                        if (ask && q[i + 3] < price) || (!ask && q[i + 3] > price) {
                            continue;
                        }
                        if best.map_or(true, |j: usize| {
                            (if ask {
                                q[i + 3] > q[j + 3]
                            } else {
                                q[i + 3] < q[j + 3]
                            }) || (q[i + 3] == q[j + 3] && q[i] < q[j])
                        }) {
                            best = Some(i);
                        }
                    }
                    let Some(i) = best else {
                        break;
                    };
                    let maker = q[i + 1] as usize;
                    if maker == who {
                        fail(1043, b"self trade");
                    }
                    let quantity = core::cmp::min(remaining, q[i + 4]);
                    let cost = mul(quantity, q[i + 3]);
                    if ask {
                        b[2 * who + 1] = add(b[2 * who + 1], cost);
                        b[2 * maker] = add(b[2 * maker], quantity);
                    } else {
                        b[2 * who] = add(b[2 * who], quantity);
                        b[2 * who + 1] = add(b[2 * who + 1], mul(quantity, price) - cost);
                        b[2 * maker + 1] = add(b[2 * maker + 1], cost);
                    }
                    event(9, q[i], quantity);
                    remaining -= quantity;
                    q[i + 4] -= quantity;
                    if q[i + 4] == 0 {
                        q[i..i + 5].fill(0);
                    }
                }
                if remaining > 0 && op != 8 {
                    let Some(i) = (1..21).step_by(5).find(|&i| q[i] == 0) else {
                        fail(1044, b"order capacity");
                    };
                    let id = q[0];
                    q[0] = add(id, 1);
                    q[i..i + 5].copy_from_slice(&[
                        id,
                        who as u64,
                        if ask { 1 } else { 2 },
                        price,
                        remaining,
                    ]);
                    event(op.into(), id, remaining);
                }
                store(balances, &b);
                store(book, &q);
                if op == 8 && remaining != 0 {
                    fail(1045, b"fill or kill incomplete");
                }
            }
            7 => {
                let Some(i) = (1..21).step_by(5).find(|&i| q[i] == amount) else {
                    fail(1046, b"missing order");
                };
                if q[i + 1] != who as u64 {
                    fail(1047, b"cancel owner");
                }
                let asset = if q[i + 2] == 1 { 0 } else { 1 };
                let refund = if asset == 0 {
                    q[i + 4]
                } else {
                    mul(q[i + 3], q[i + 4])
                };
                b[2 * who + asset] = add(b[2 * who + asset], refund);
                q[i..i + 5].fill(0);
                event(7, amount, refund);
            }
            _ => fail(1048, b"order operation"),
        }
        store(wallet, &w);
        store(balances, &b);
        store(book, &q);
        op
    }
    txplane_runtime::txplane_domain_entry!(module = "app_orderbook", entries {
        0 => run { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
