use txplane_runtime::println;

/// Record a purchase request through the SDK's event-backed output.
///
/// This standalone example does not settle a trade or call another member.
/// `lib.rs` declares the Suite 4 adapter for these two u32 arguments.
#[txplane_runtime::entry(module = market_front)]
pub fn buy_demo(price: u32, fee_bps: u32) {
    println!(
        "market_front: purchase request price={} fee_bps={}",
        price, fee_bps
    );
}
