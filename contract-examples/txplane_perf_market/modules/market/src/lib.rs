//! Existing balance objects and a contract-owned position, not token issuance.
//! This is a deterministic application benchmark, not a production exchange.
#![no_std]
#![no_main]

mod market {
    txplane_runtime::declare_object_type!(object_type, 7);
    use txplane_runtime::{call, entry_adapter, fail, object::ObjectHandle};

    fn words<const N: usize>(object: &ObjectHandle) -> [u64; N] {
        if object.length() != (N * 8) as u32 {
            fail(78, b"market object layout");
        }
        let mut result = [0; N];
        for (i, value) in result.iter_mut().enumerate() {
            let mut bytes = [0; 8];
            object.read_at((i * 8) as u32, &mut bytes);
            *value = u64::from_le_bytes(bytes);
        }
        result
    }

    fn write_words(object: &ObjectHandle, values: &[u64]) {
        for (i, value) in values.iter().enumerate() {
            object.write_at((i * 8) as u32, &value.to_le_bytes());
        }
    }

    /// Balances are [BASE, QUOTE]; position is [QUOTE debt, BASE collateral,
    /// QUOTE/BASE price, accumulated swap fees]. Price is frozen test data.
    fn apply(amount: u32, liquidation: bool) -> u32 {
        let wallet = entry_adapter::object_input(0);
        let reserve = entry_adapter::object_input(1);
        let position = entry_adapter::object_input(2);
        let mut user = words::<2>(&wallet);
        let mut pool = words::<2>(&reserve);
        let mut book = words::<4>(&position);
        // Bounded integers keep all arithmetic exact and reproducible.
        if amount == 0
            || amount > 100
            || book[2] != 2
            || user
                .iter()
                .chain(pool.iter())
                .chain(book.iter())
                .any(|v| *v > 1_000_000)
            || book[1] > pool[0]
        {
            fail(78, b"market request rejected");
        }
        let (base, quote, fee) = if liquidation {
            // Maintenance collateral ratio is 150%; equality is healthy.
            if book[1] * book[2] * 2 >= book[0] * 3 {
                fail(78, b"position is healthy");
            }
            let repay = u64::from(amount);
            // Exact lot: 20 QUOTE repays debt and buys 10 BASE plus 1 BASE bonus.
            if repay % 20 != 0 || repay > book[0] {
                fail(78, b"liquidation lot");
            }
            let seized = repay / book[2] * 11 / 10;
            if seized > book[1] {
                fail(78, b"insufficient collateral");
            }
            book[0] -= repay;
            book[1] -= seized;
            (seized, repay, 0)
        } else {
            let base = u64::from(amount);
            let fee = 1;
            // Cannot sell collateral pledged to the outstanding position.
            if base > pool[0] - book[1] {
                fail(78, b"reserved collateral");
            }
            book[3] += fee;
            (base, base * book[2] + fee, fee)
        };
        if user[1] < quote || pool[0] < base {
            fail(78, b"insufficient market balance");
        }
        user[0] += base;
        user[1] -= quote;
        pool[0] -= base;
        pool[1] += quote;
        write_words(&wallet, &user);
        write_words(&reserve, &pool);
        write_words(&position, &book);
        let mut event = [0; 40];
        for (i, value) in [u64::from(liquidation), base, quote, fee, book[0]]
            .iter()
            .enumerate()
        {
            event[i * 8..i * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        if call::emit_event(2, &[], &event).is_err() {
            fail(79, b"market event");
        }
        base as u32
    }

    #[txplane_runtime::entry(module = market)]
    pub fn swap(base_amount: u32) -> u32 {
        apply(base_amount, false)
    }
    #[txplane_runtime::entry(module = market)]
    pub fn swap_then_abort(base_amount: u32) -> u32 {
        apply(base_amount, false);
        fail(77, b"market writes rollback")
    }
    #[txplane_runtime::entry(module = market)]
    pub fn liquidate(quote_repayment: u32) -> u32 {
        apply(quote_repayment, true)
    }
    #[txplane_runtime::entry(module = market)]
    pub fn liquidate_then_abort(quote_repayment: u32) -> u32 {
        apply(quote_repayment, true);
        fail(77, b"market writes rollback")
    }

    /// Zero-failure reference: exercise the same imports without changing the
    /// business prestate of the following four recovery transactions.
    #[txplane_runtime::entry(module = market)]
    pub fn observe(_unused: u32) -> u32 {
        words::<2>(&entry_adapter::object_input(0));
        words::<2>(&entry_adapter::object_input(1));
        words::<4>(&entry_adapter::object_input(2));
        0
    }

    /// Grow the ledger with a retained trade record, NOT newly issued assets.
    /// Record creation is part of the timed business operation in this variant.
    #[txplane_runtime::entry(module = market)]
    pub fn swap_and_record(base_amount: u32) -> u32 {
        let result = apply(base_amount, false);
        let mut bytes = [0u8; 8];
        bytes[..4].copy_from_slice(&base_amount.to_le_bytes());
        bytes[4..].copy_from_slice(&result.to_le_bytes());
        txplane_runtime::object::create_with_bytes(object_type(), &bytes);
        result
    }

    /// No business writes: exhaust at the leaf of three real external frames.
    /// The following swaps therefore start at the control's business prestate.
    #[txplane_runtime::entry(module = market)]
    pub fn deep_oog(remaining: u32) -> u32 {
        // Root accepts the same wallet/pool/position projections as control.
        observe(0);
        oog_callback(remaining)
    }

    #[txplane_runtime::entry(module = market)]
    pub fn oog_callback(remaining: u32) -> u32 {
        if remaining > 3 {
            fail(78, b"market OOG depth");
        }
        if remaining != 0 {
            let mut output = [0u8; 4];
            match call::invoke(0, &(remaining - 1).to_le_bytes(), &mut output) {
                Ok(4) => return u32::from_le_bytes(output),
                _ => fail(79, b"market OOG child failed"),
            }
        }
        market_oog_leaf(1)
    }

    #[no_mangle]
    #[inline(never)]
    pub extern "C" fn market_oog_leaf(mut value: u32) -> ! {
        loop {
            unsafe {
                let old = core::ptr::read_volatile(&value);
                core::ptr::write_volatile(&mut value, old.wrapping_mul(1664525).wrapping_add(1013904223));
            }
        }
    }

    txplane_runtime::txplane_domain_entry!(
        module = "market",
        entries {
            0 => swap { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
            1 => swap_then_abort { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
            2 => liquidate { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
            3 => liquidate_then_abort { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
            4 => observe { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
            5 => swap_and_record { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
            6 => deep_oog { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
            7 => oog_callback(u32),
        }
    );
}
