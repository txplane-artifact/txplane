//! Cash-settled linear perpetual market. Two fixed counterparties quote and trade, then close at the same index.
#![no_std]
#![no_main]
mod app_perps {
    include!("../../../business.rs");
    include!("../../../scalar_call.rs");
    use txplane_runtime::{entry_adapter, tx_context};

    const FEED: u32 = 7;

    // Margin and price are in cents; quantity is a whole number of contracts.
    // Limited liability applies equally to funding, losses and the counterparty's credit.
    fn pay(payer: &mut u64, recipient: &mut u64, due: u64) -> u64 {
        let paid = due.min(*payer);
        *payer -= paid;
        *recipient = add(*recipient, paid);
        paid
    }

    fn settle_pnl(long: &mut u64, short: &mut u64, size: u64, entry: u64, mark: u64) {
        if mark >= entry {
            pay(short, long, mul(size, mark - entry));
        } else {
            pay(long, short, mul(size, entry - mark));
        }
    }

    #[txplane_runtime::entry(module = app_perps)]
    pub fn run(command: u32) -> u32 {
        let (op, size, limit) = request(command);
        let market = entry_adapter::object_input(0);
        let [mut long, mut short, mut bid, mut cap, mut qty, mut entry, mut last_epoch] =
            words(market);
        let sender = tx_context::sender();
        let epoch = tx_context::epoch();
        match op {
            1 => {
                if sender != account(42) || size == 0 || limit == 0 || qty != 0 || bid != 0 {
                    fail(1210, b"long limit order");
                }
                bid = size;
                cap = limit;
                event(1, bid, cap);
            }
            2 => {
                if sender != account(43) || size == 0 || size != bid || limit == 0 {
                    fail(1211, b"short acceptance");
                }
                let mark = u64::from(invoke_u32(0, FEED));
                if mark > cap
                    || mark < limit
                    || mul(long.min(short), 100) < mul(mul(size, mark), 20)
                {
                    fail(1212, b"crossing price or initial margin");
                }
                qty = size;
                entry = mark;
                last_epoch = epoch;
                bid = 0;
                cap = 0;
                event(2, qty, mark);
            }
            3..=5 => {
                if qty == 0 || limit != 0 || (op != 4 && size != 0) {
                    fail(1213, b"position or settlement instruction");
                }
                if op == 4
                    && ((sender != account(42) && sender != account(43)) || size == 0 || size > qty)
                {
                    fail(1213, b"close quantity or owner");
                }
                if op == 3 && epoch <= last_epoch {
                    fail(1214, b"funding already settled");
                }
                let elapsed = epoch
                    .checked_sub(last_epoch)
                    .unwrap_or_else(|| fail(1214, b"funding clock"));
                // Fixed 1% of entry notional per epoch, rounded down once per period.
                let funding = (mul(qty, entry) / 100).saturating_mul(elapsed);
                let paid = pay(&mut long, &mut short, funding);
                last_epoch = epoch;
                if op == 3 {
                    event(3, paid, epoch);
                } else {
                    let mark = u64::from(invoke_u32(0, FEED));
                    let mut long_equity = long;
                    let mut short_equity = short;
                    settle_pnl(&mut long_equity, &mut short_equity, qty, entry, mark);
                    let below_maintenance =
                        mul(long_equity.min(short_equity), 100) < mul(mul(qty, mark), 10);
                    if op == 5 && !below_maintenance {
                        fail(1215, b"maintenance margin satisfied");
                    }
                    if op == 4 && below_maintenance && size != qty {
                        fail(1215, b"unhealthy position requires full close");
                    }
                    let closed = if op == 5 { qty } else { size };
                    settle_pnl(&mut long, &mut short, closed, entry, mark);
                    qty -= closed;
                    if qty == 0 {
                        entry = 0;
                        last_epoch = 0;
                    }
                    event(op.into(), closed, mark);
                }
            }
            6 if sender == account(42) && bid != 0 && size == 0 && limit == 0 => {
                event(6, bid, cap);
                bid = 0;
                cap = 0;
            }
            _ => fail(1210, b"market instruction"),
        }
        store(market, &[long, short, bid, cap, qty, entry, last_epoch]);
        qty as u32
    }

    #[txplane_runtime::entry(module = app_perps)]
    pub fn quote(feed: u32) -> u32 {
        let price = invoke_u32(0, feed);
        event(8, feed.into(), price.into());
        price
    }

    txplane_runtime::txplane_domain_entry!(module = "app_perps", entries {
        0 => run { with: entry_adapter::with_object_inputs_u32, parameters: (u32) }, 1 => quote(u32),
    });
}
