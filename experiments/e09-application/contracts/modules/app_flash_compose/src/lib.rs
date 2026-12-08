//! E09-FLASH-COMPOSE spans four independent domains and three pool objects: loan pool, strategy, two AMMs and
//! callback to repay principal plus fee. Pool state prevents reentrant borrowing. Missing repayment, a short fee,
//! second-protocol failure or a failed final profit check must roll back the entire chain.
#![no_std]
#![no_main]
mod app_flash_compose {
    include!("../../../compose.rs");
    use txplane_runtime::{
        entry_adapter::{self, object_input},
        object,
    };
    #[txplane_runtime::entry(module = app_flash_compose)]
    pub fn run(value: u32) -> u32 {
        let (mode, amount, minimum) = request(value);
        let wallet = object_input(0);
        let pool = object::lookup_by_bound_state_key(1);
        let mut p = words::<3>(pool);
        let mut w = words::<2>(wallet);
        if p[1] != 0 {
            fail(1071, b"flash loan reentry");
        }
        if amount == 0 || amount > p[0] || !(1..=6).contains(&mode) {
            fail(1070, b"loan request or liquidity");
        }
        let before = w[0];
        let reserve = p[0];
        let fee = amount.div_ceil(100);
        p[0] -= amount;
        p[1] = add(amount, fee);
        w[0] = add(w[0], amount);
        store(pool, &p);
        store(wallet, &w);
        event(1, amount, fee);
        protocol(0, wallet, value);
        p = words(pool);
        w = words(wallet);
        if p[1] != 0 || p[0] != add(reserve, fee) {
            fail(1072, b"flash loan unpaid");
        }
        p[2] = add(p[2], fee);
        store(pool, &p);
        event(4, amount, fee);
        if w[0] < add(before, minimum) {
            fail(1074, b"minimum composition profit");
        }
        mode
    }
    #[txplane_runtime::entry(module = app_flash_compose)]
    pub fn repay(amount: u32) -> u32 {
        let wallet = object_input(0);
        let pool = object::lookup_by_bound_state_key(1);
        let mut p = words::<3>(pool);
        let mut w = words::<2>(wallet);
        if p[1] == 0 || u64::from(amount) != p[1] || w[0] < p[1] {
            fail(1073, b"repay principal and fee");
        }
        w[0] -= p[1];
        p[0] = add(p[0], p[1]);
        p[1] = 0;
        store(wallet, &w);
        store(pool, &p);
        event(3, amount.into(), 0);
        amount
    }
    // Only the asset's defining module mutates wallet bytes. A live loan is mandatory;
    // the fixed callback graph contains only the two authenticated AMM implementations.
    #[txplane_runtime::entry(module = app_flash_compose)]
    pub fn settle(value: u32) -> u32 {
        let (direction, amount, output) = request(value);
        let wallet = object_input(0);
        let pool = object::lookup_by_bound_state_key(1);
        if words::<3>(pool)[1] == 0 {
            fail(1076, b"settlement requires a live flash loan");
        }
        if direction != 1 && direction != 2 {
            fail(1076, b"settlement direction");
        }
        let mut w = words::<2>(wallet);
        let a = (direction - 1) as usize;
        if amount == 0 || w[a] < amount || output == 0 {
            fail(1076, b"settlement funding");
        }
        w[a] -= amount;
        w[1 - a] = add(w[1 - a], output);
        store(wallet, &w);
        direction
    }
    // Declares the lender's bound state; business entries resolve it from their own domain.
    #[txplane_runtime::entry(module = app_flash_compose)]
    pub fn inspect(_: u32) -> u32 {
        0
    }
    txplane_runtime::txplane_domain_entry!(module="app_flash_compose",entries {
        0=>run {with:entry_adapter::with_object_inputs_u32,parameters:(u32)},
        1=>repay {with:entry_adapter::with_object_inputs_u32,parameters:(u32)},
        2=>inspect {with:entry_adapter::with_object_inputs_u32,parameters:(u32)},
        3=>settle {with:entry_adapter::with_object_inputs_u32,parameters:(u32)},
    });
}
