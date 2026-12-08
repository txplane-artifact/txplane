//! E09-CLMM swaps Y for X across two adjacent price ranges. An LP deposits 500 X and 600 Y in the first range. The
//! trader supplies 1,520 Y and crosses into the funded second range. Require at least 751 X first and verify
//! rollback, then execute at a minimum of 750 X. Check pool and wallet conservation, the price at the boundary,
//! rounding and fees of 10 Y and 7 Y. Only the LP may claim its 10 Y, withdraw the remaining 1,500 Y and close the
//! position.
#![no_std]
#![no_main]

mod app_clmm {
    include!("../../../common.rs");
    use txplane_runtime::{
        entry_adapter::{self, object_input},
        tx_context,
    };

    // Square-root prices are in thousandths. The second range starts at MID with existing liquidity.
    const Q: u64 = 1000;
    const LOW: u64 = 1000;
    const MID: u64 = 1500;
    const HIGH: u64 = 2000;
    const SEED_L: u64 = 6000;
    const FEE_DENOM: u64 = 100; // Charge 1% of gross input per range, rounding up.

    fn token_x(liquidity: u64, low: u64, high: u64, round_up: bool) -> u64 {
        let numerator = liquidity * Q * (high - low);
        let denominator = low * high;
        if round_up {
            numerator.div_ceil(denominator)
        } else {
            numerator / denominator
        }
    }

    // Wallet stores [X, Y], pool [X, Y, square-root price, second-range fees], position [liquidity, claimable Y].
    // From high to low, request packs a 4-bit opcode, 14-bit liquidity or input amount and 14-bit minimum received.
    #[txplane_runtime::entry(module = app_clmm)]
    pub fn run(request: u32) -> u32 {
        let wallet = object_input(0);
        let pool = object_input(1);
        let position = object_input(2);
        let [mut x, mut y] = words(wallet);
        let [mut rx, mut ry, mut price, mut seed_fee] = words(pool);
        let [mut liquidity, mut fees] = words(position);
        let op = request >> 28;
        let amount = u64::from((request >> 14) & 0x3fff);
        let minimum = u64::from(request & 0x3fff);
        if op != 2 && tx_context::sender() != account(42) {
            fail(990, b"position owner required");
        }
        let mut received = 0;
        match op {
            1 => {
                if liquidity != 0 || amount == 0 || !(LOW..MID).contains(&price) {
                    fail(991, b"invalid liquidity position");
                }
                let dx = token_x(amount, price, MID, true);
                let dy = (amount * (price - LOW)).div_ceil(Q);
                if x < dx || y < dy {
                    fail(992, b"liquidity funding");
                }
                x -= dx;
                y -= dy;
                rx += dx;
                ry += dy;
                liquidity = amount;
                event(1, dx, dy);
            }
            2 => {
                // Round the input needed to reach a boundary up and the output down. Allocate fees to the active
                // position in each range.
                if amount == 0 || amount > y {
                    fail(993, b"swap funding");
                }
                let mut remaining = amount;
                let mut out = 0;
                while remaining > 0 {
                    let below = price < MID;
                    let (active, boundary) = if below {
                        (liquidity, MID)
                    } else {
                        (SEED_L, HIGH)
                    };
                    if active == 0 || price >= boundary {
                        fail(994, b"range exhausted");
                    }
                    let net_to_tick = (active * (boundary - price)).div_ceil(Q);
                    let gross_to_tick = (net_to_tick * FEE_DENOM).div_ceil(FEE_DENOM - 1);
                    let gross = remaining.min(gross_to_tick);
                    let fee = gross.div_ceil(FEE_DENOM);
                    let net = gross - fee;
                    let next = if gross == gross_to_tick {
                        boundary
                    } else {
                        price + net * Q / active
                    };
                    if next == price {
                        fail(994, b"swap below price precision");
                    }
                    out += token_x(active, price, next, false);
                    if below {
                        fees += fee;
                    } else {
                        seed_fee += fee;
                    }
                    remaining -= gross;
                    price = next;
                }
                if out > rx {
                    fail(992, b"reserve funding");
                }
                received = out;
                x += out;
                y -= amount;
                rx -= out;
                ry += amount;
                event(2, out, price);
            }
            3 => {
                if fees == 0 || fees > ry {
                    fail(996, b"no collectable fees");
                }
                y += fees;
                ry -= fees;
                event(3, fees, 0);
                fees = 0;
            }
            4 => {
                if liquidity == 0 || fees != 0 {
                    fail(997, b"collect before closing position");
                }
                let current = price.clamp(LOW, MID);
                let dx = token_x(liquidity, current, MID, false);
                let dy = liquidity * (current - LOW) / Q;
                if rx < dx || ry < dy {
                    fail(992, b"reserve funding");
                }
                x += dx;
                y += dy;
                rx -= dx;
                ry -= dy;
                liquidity = 0;
                event(4, dx, dy);
            }
            _ => fail(998, b"unknown pool operation"),
        }
        write(wallet, &[x, y]);
        write(pool, &[rx, ry, price, seed_fee]);
        write(position, &[liquidity, fees]);
        // Check slippage after the event and all three object writes so the failure case exercises transaction-wide
        // rollback.
        if op == 2 && received < minimum {
            fail(995, b"minimum swap output");
        }
        op
    }

    txplane_runtime::txplane_domain_entry!(module = "app_clmm", entries {
        0 => run { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
