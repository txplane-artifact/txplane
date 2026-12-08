//! A single-position market sells one lot through a frozen cross-domain import and allows settlement only once in
//! the transaction.
#![no_std]
#![no_main]
mod app_liquidation_market {
    include!("../../../business.rs");
    include!("../../../scalar_call.rs");
    use txplane_runtime::{entry_adapter, object, tx_context};

    // collateral units, outstanding debt, repaid cash, mark price, pending sale lot.
    #[txplane_runtime::entry(module = app_liquidation_market)]
    pub fn liquidate(order: u32) -> u32 {
        let (_, lot, minimum) = request(order);
        let position = object::lookup_by_bound_state_key(1);
        let [collateral, debt, cash, mark, pending] = words(position);
        if order >> 28 != 0 || lot == 0 || lot > collateral || pending != 0 {
            fail(1170, b"liquidation lot");
        }
        if mul(debt, 4) <= mul(mul(collateral, mark), 3) {
            fail(1171, b"healthy position");
        }
        store(position, &[collateral, debt, cash, mark, lot]);
        let proceeds = invoke_u32(0, lot as u32);
        let settled = words::<5>(position);
        if settled[4] != 0
            || settled[2] != add(cash, proceeds.into())
            || u64::from(proceeds) < minimum
        {
            fail(1172, b"unacknowledged sale or minimum proceeds");
        }
        event(3, lot, proceeds.into());
        proceeds
    }

    #[txplane_runtime::entry(module = app_liquidation_market)]
    pub fn settle(proceeds: u32) -> u32 {
        let position = object::lookup_by_bound_state_key(1);
        let [collateral, debt, cash, mark, pending] = words(position);
        let paid = u64::from(proceeds);
        if pending == 0 || paid == 0 || paid > debt {
            fail(1173, b"no outstanding sale or invalid proceeds");
        }
        // Only liquidate opens this instruction and its sole synchronous callee is the bound adapter.
        store(
            position,
            &[collateral - pending, debt - paid, add(cash, paid), mark, 0],
        );
        event(2, paid, debt - paid);
        proceeds
    }

    #[txplane_runtime::entry(module = app_liquidation_market)]
    pub fn read_position(_: u32) -> u32 {
        let debt = words::<5>(object::lookup_by_bound_state_key(1))[1];
        u32::try_from(debt).unwrap_or_else(|_| fail(1174, b"debt exceeds quote ABI"))
    }

    #[txplane_runtime::entry(module = app_liquidation_market)]
    pub fn set_mark(price: u32) -> u32 {
        if tx_context::sender() != account(42) || price == 0 {
            fail(1175, b"market price authority or zero price");
        }
        let position = entry_adapter::object_input(0);
        let [collateral, debt, cash, _, pending] = words(position);
        store(position, &[collateral, debt, cash, price.into(), pending]);
        event(4, price.into(), debt);
        price
    }

    txplane_runtime::txplane_domain_entry!(module = "app_liquidation_market", entries {
        0 => liquidate(u32),
        1 => settle(u32),
        2 => read_position(u32),
        3 => set_mark { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
