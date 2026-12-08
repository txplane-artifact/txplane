//! Schedule consecutive application fee versions. After two epochs, any account may activate the next version.
#![no_std]
#![no_main]
mod app_versioned_config {
    include!("../../../business.rs");
    use txplane_runtime::{
        entry_adapter::{self, object_input},
        tx_context,
    };

    #[txplane_runtime::entry(module = app_versioned_config)]
    pub fn run(value: u32) -> u32 {
        let (op, number, bound) = request(value);
        let config = object_input(0);
        let [active, fee, pending, next_fee, activation] = words(config);
        let now = tx_context::epoch();
        match op {
            1 => {
                if tx_context::sender() != account(42) {
                    fail(1160, b"configuration administrator");
                }
                if pending != 0 || number != add(active, 1) || !(1..=100).contains(&bound) {
                    fail(1161, b"next configuration version or fee");
                }
                let eta = add(now, 2);
                store(config, &[active, fee, number, bound, eta]);
                event(1, number, eta);
            }
            2 => {
                if pending == 0 || number != pending || now < activation || bound != 0 {
                    fail(1162, b"pending version or activation epoch");
                }
                store(config, &[pending, next_fee, 0, 0, 0]);
                event(2, pending, next_fee);
            }
            3 => {
                let ledger = object_input(1);
                let [credit, earned, units] = words(ledger);
                let charge = mul(number, fee);
                if tx_context::sender() != account(43)
                    || number == 0
                    || charge > bound
                    || charge > credit
                {
                    fail(1163, b"service account, funds or maximum fee");
                }
                store(
                    ledger,
                    &[credit - charge, add(earned, charge), add(units, number)],
                );
                event(3, active, charge);
            }
            _ => fail(1164, b"unknown configuration operation"),
        }
        op
    }

    txplane_runtime::txplane_domain_entry!(module = "app_versioned_config", entries {
        0 => run { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
