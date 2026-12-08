//! Batch analytics over a stable private snapshot. Both backends run identical RV32.
//! Prices and list nodes are initialized inside every measured transaction.
#![no_std]
#![no_main]

pub mod bench {
    use txplane_runtime::fail;

    #[repr(C, align(4096))]
    pub struct Snapshot(pub [u32; 16 * 1024]);
    #[no_mangle]
    pub static mut STEADY_MEMORY: Snapshot = Snapshot([0; 16 * 1024]);

    /// Historical prices: 16 assets, 1024 timestamps each, asset-major storage.
    /// Each scenario values all assets at each timestamp and computes its maximum
    /// absolute drawdown. Return the sum of the scenarios' drawdowns (price units).
    #[inline(never)]
    #[no_mangle]
    pub extern "C" fn perf_portfolio_risk(scenarios: u32, seed: u32) -> u32 {
        let prices = core::ptr::addr_of_mut!(STEADY_MEMORY).cast::<u32>();
        for index in 0..16 * 1024 {
            // SAFETY: the entire snapshot is frame-private and in bounds.
            unsafe {
                prices
                    .add(index)
                    .write_volatile(100 + ((seed ^ index as u32) % 1000))
            };
        }
        let mut result = 0u32;
        for scenario in 0..scenarios {
            let mut peak = 0u32;
            let mut drawdown = 0u32;
            for timestamp in 0..1024 {
                let mut valuation = 0u32;
                for asset in 0..16 {
                    // SAFETY: asset-major matrix coordinates stay within 16384 words.
                    let price = unsafe { prices.add(asset * 1024 + timestamp).read_volatile() };
                    let holdings = 1 + ((scenario + asset as u32) & 15);
                    valuation += price * holdings;
                }
                peak = peak.max(valuation);
                drawdown = drawdown.max(peak - valuation);
            }
            result += drawdown;
        }
        result
    }

    #[txplane_runtime::entry(module = bench)]
    pub fn portfolio_risk(scenarios: u32, seed: u32) -> u32 {
        if scenarios == 0 || scenarios > 32 {
            fail(0x9490, b"portfolio scenarios");
        }
        perf_portfolio_risk(scenarios, seed)
    }

    /// A read-only ask-book snapshot: 4096 16-byte nodes in an allocation pool.
    /// Logical price order differs from physical allocation order. Each query
    /// quotes a market buy by walking next links and consuming level quantities,
    /// without mutating the book. Return a rolling checksum of exact notionals.
    #[inline(never)]
    #[no_mangle]
    pub extern "C" fn perf_orderbook_quote(queries: u32, seed: u32) -> u32 {
        let nodes = core::ptr::addr_of_mut!(STEADY_MEMORY).cast::<u32>();
        for rank in 0..4096u32 {
            let slot = (rank * 2053 + seed) & 4095;
            let next = if rank == 4095 {
                u32::MAX
            } else {
                ((rank + 1) * 2053 + seed) & 4095
            };
            // SAFETY: multiplication by an odd number permutes the 4096 slots.
            // Each node has next, price, quantity and a reserved word.
            unsafe {
                let ptr = nodes.add(slot as usize * 4);
                ptr.write_volatile(next);
                ptr.add(1).write_volatile(10000 + rank);
                ptr.add(2).write_volatile(1 + (rank & 31));
                ptr.add(3).write_volatile(0);
            }
        }
        let mut result = 0u32;
        for query in 0..queries {
            let mut remaining = 32768 + query * 257;
            let mut slot = seed & 4095;
            let mut notional = 0u32;
            while remaining != 0 {
                // No state transition or external call can change this private
                // snapshot. All links are initialized above; the total available
                // quantity exceeds every permitted query's demand.
                let (next, price, quantity) = unsafe {
                    let ptr = nodes.add(slot as usize * 4);
                    (
                        ptr.read_volatile(),
                        ptr.add(1).read_volatile(),
                        ptr.add(2).read_volatile(),
                    )
                };
                let filled = remaining.min(quantity);
                notional += price * filled;
                remaining -= filled;
                slot = next;
            }
            result = result.rotate_left(5) ^ notional;
        }
        result
    }

    #[txplane_runtime::entry(module = bench)]
    pub fn orderbook_quote(queries: u32, seed: u32) -> u32 {
        if queries == 0 || queries > 64 || seed > 4095 {
            fail(0x9491, b"orderbook parameters");
        }
        perf_orderbook_quote(queries, seed)
    }

    /// The market feed always supplies the same 32-asset, 1024-point snapshot.
    /// A request values `scenarios` portfolios holding the first `assets` names.
    /// Keep construction fixed while independently varying the active read set
    /// and the number of valuations served before the next snapshot update.
    #[repr(C, align(4096))]
    pub struct RiskSnapshot(pub [u32; 32 * 1024]);
    #[no_mangle]
    pub static mut RISK_SWEEP_MEMORY: RiskSnapshot = RiskSnapshot([0; 32 * 1024]);

    #[inline(never)]
    #[no_mangle]
    pub extern "C" fn perf_portfolio_risk_sweep(assets: u32, scenarios: u32, seed: u32) -> u32 {
        let prices = core::ptr::addr_of_mut!(RISK_SWEEP_MEMORY).cast::<u32>();
        for index in 0..32 * 1024 {
            // SAFETY: initialize every word in the fixed private feed snapshot.
            unsafe {
                prices
                    .add(index)
                    .write_volatile(100 + ((seed ^ index as u32) % 1000))
            };
        }
        let mut result = 0u32;
        for scenario in 0..scenarios {
            let mut peak = 0u32;
            let mut drawdown = 0u32;
            for timestamp in 0..1024 {
                let mut valuation = 0u32;
                for asset in 0..assets {
                    // SAFETY: entry bounds assets at 32; each asset owns one page.
                    let price = unsafe {
                        prices
                            .add(asset as usize * 1024 + timestamp)
                            .read_volatile()
                    };
                    let holdings = 1 + ((scenario + asset) & 15);
                    valuation += price * holdings;
                }
                peak = peak.max(valuation);
                drawdown = drawdown.max(peak - valuation);
            }
            result += drawdown;
        }
        result
    }

    #[txplane_runtime::entry(module = bench)]
    pub fn portfolio_risk_sweep(assets: u32, scenarios: u32, seed: u32) -> u32 {
        if assets == 0
            || assets > 32
            || !assets.is_power_of_two()
            || scenarios == 0
            || scenarios > 128
            || assets * scenarios > 512
        {
            fail(0x9492, b"portfolio sweep parameters");
        }
        perf_portfolio_risk_sweep(assets, scenarios, seed)
    }

    // Fixed-width transaction input: version, active assets, candidate count,
    // drawdown limit (basis points), then 32 candidate rows of 32 u32 weights.
    // All active weights are positive and each row sums to 10,000. The remaining
    // packet bytes are reserved. Prices below are a deterministic TEST fixture,
    // not an oracle, and their construction is included in the service time.
    fn packet_word(input: &[u8; 8192], word: usize) -> u32 {
        let offset = word * 4;
        u32::from_le_bytes(input[offset..offset + 4].try_into().unwrap())
    }

    /// Simulated normalized price history: correlated shocks plus per-asset
    /// bounded random walks. Every asset begins at the same index of 10,000.
    #[inline(never)]
    #[no_mangle]
    pub extern "C" fn perf_rebalance_batch(input: &[u8; 8192]) -> u32 {
        let assets = packet_word(input, 1) as usize;
        let candidates = packet_word(input, 2) as usize;
        let limit = packet_word(input, 3);
        let prices = core::ptr::addr_of_mut!(RISK_SWEEP_MEMORY).cast::<u32>();
        for asset in 0..32usize {
            let mut random = 7u32 ^ (asset as u32 + 1).wrapping_mul(2654435761);
            let mut price = 10000i32;
            for timestamp in 0..1024usize {
                if timestamp != 0 {
                    random = random.wrapping_mul(1664525).wrapping_add(1013904223);
                    let innovation = ((random >> 16) % 81) as i32 - 40;
                    let common = if timestamp % 128 < 16 { -10 } else { 2 };
                    price = (price + innovation + common + asset as i32 % 5 - 2)
                        .clamp(5000, 15000);
                }
                // Ordinary loads/stores: no volatile access or cache-busting.
                unsafe { prices.add(asset * 1024 + timestamp).write(price as u32) };
            }
        }
        let mut best = u32::MAX;
        let mut best_drawdown = u32::MAX;
        for candidate in 0..candidates {
            let mut weights = [0u32; 32];
            let mut sum = 0u32;
            for (asset, weight) in weights.iter_mut().enumerate() {
                *weight = packet_word(input, 4 + candidate * 32 + asset);
                if (asset < assets && (*weight == 0 || *weight > 10000))
                    || (asset >= assets && *weight != 0) {
                    fail(0x9494, b"rebalance weight");
                }
                sum += *weight;
            }
            if sum != 10000 { fail(0x9494, b"rebalance budget"); }
            let mut peak = 0u32;
            let mut worst = 0u32;
            for timestamp in 0..1024usize {
                let mut valuation = 0u32;
                for (asset, weight) in weights.iter().enumerate().take(assets) {
                    let price = unsafe { prices.add(asset * 1024 + timestamp).read() };
                    valuation += price * *weight;
                }
                // Normalize to index units first; all arithmetic remains u32.
                let value = valuation / 10000;
                peak = peak.max(value);
                let drawdown_bps = (peak - value) * 10000 / peak;
                worst = worst.max(drawdown_bps);
            }
            // Earliest candidate wins ties. u32::MAX means none met the limit.
            if worst <= limit && worst < best_drawdown {
                best_drawdown = worst;
                best = ((candidate as u32) << 16) | worst;
            }
        }
        best
    }

    /// Pre-trade risk screening for a vault's candidate allocations. Selection
    /// only: this entry neither trades nor updates a persistent vault balance.
    #[txplane_runtime::entry(module = bench)]
    pub fn rebalance_batch(input: &[u8; 8192]) -> u32 {
        let assets = packet_word(input, 1);
        let candidates = packet_word(input, 2);
        if packet_word(input, 0) != 1 || !matches!(assets, 2 | 4 | 8 | 16 | 32)
            || candidates == 0 || candidates > 32 || assets * candidates > 256
            || packet_word(input, 3) > 10000 {
            fail(0x9493, b"rebalance parameters");
        }
        perf_rebalance_batch(input)
    }

    txplane_runtime::txplane_domain_entry!(
        module = "bench",
        entries {
            0 => portfolio_risk(u32, u32),
            1 => orderbook_quote(u32, u32),
            2 => portfolio_risk_sweep(u32, u32, u32),
            3 => rebalance_batch([u8; 8192]),
        }
    );
}
