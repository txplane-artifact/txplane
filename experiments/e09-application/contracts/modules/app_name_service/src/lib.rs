//! E09-NAME-SERVICE registers, renews, resolves, updates, transfers and releases names using trusted epochs. Encode
//! two base36 characters (1..1295, e.g. ab=371) with a fixed .demo suffix. Keep at most two active records. Rent is
//! 10 per epoch for terms of 1..10 epochs. Expiry is immediate and re-registration clears the old owner and
//! address. Test duplicates, unauthorized updates, renewal, rights after transfer, re-registration, capacity and
//! rent withdrawal. Wallets hold application balances and addresses are integer accounts. Full DNS/SuiNS
//! normalization, subdomains and reverse lookup are outside this model.
#![no_std]
#![no_main]

mod app_name_service {
    include!("../../../business.rs");
    use txplane_runtime::{
        entry_adapter::{self, object_input},
        tx_context,
    };

    // Wallet [balance], registry records [name, owner, address, expiry epoch], income [rent]. Operations: 1
    // register, 2 renew, 3 change address, 4 query, 5 transfer, 6 release, 7 admin withdrawal.
    #[txplane_runtime::entry(module = app_name_service)]
    pub fn run(value: u32) -> u32 {
        let (op, name, argument) = request(value);
        let wallet = object_input(0);
        let registry = object_input(1);
        let treasury = object_input(2);
        let [mut cash] = words(wallet);
        let mut records: [u64; 8] = words(registry);
        let [mut fees] = words(treasury);
        let epoch = tx_context::epoch();
        let sender = tx_context::sender();
        if op == 7 {
            if sender != account(42) {
                fail(1034, b"registrar required");
            }
            if name != 0 || argument == 0 || argument > fees {
                fail(1037, b"registration fee balance");
            }
            fees -= argument;
            cash = add(cash, argument);
            event(7, argument, fees);
        } else {
            if name == 0 || name >= 36 * 36 {
                fail(1030, b"invalid normalized name");
            }
            let existing = records.chunks_exact(4).position(|r| r[0] == name);
            let index = if op == 1 {
                existing
                    .or_else(|| {
                        records
                            .chunks_exact(4)
                            .position(|r| r[0] == 0 || r[3] <= epoch)
                    })
                    .unwrap_or_else(|| fail(1036, b"registration table full"))
            } else {
                existing.unwrap_or_else(|| fail(1032, b"name absent or expired"))
            };
            let record = &mut records[4 * index..4 * index + 4];
            if op == 1 {
                if record[0] != 0 && record[3] > epoch {
                    fail(1033, b"name already registered");
                }
            } else {
                if record[3] <= epoch {
                    fail(1032, b"name absent or expired");
                }
                if op != 4 && sender != account(record[1]) {
                    fail(1034, b"name owner required");
                }
            }
            match op {
                1 | 2 => {
                    if !(1..=10).contains(&argument) {
                        fail(1031, b"registration duration");
                    }
                    let charge = mul(argument, 10);
                    if cash < charge {
                        fail(1037, b"registration funding");
                    }
                    cash -= charge;
                    fees = add(fees, charge);
                    if op == 1 {
                        let owner = u64::from_le_bytes(sender.0[..8].try_into().unwrap());
                        if sender != account(owner) {
                            fail(1035, b"fixture address range");
                        }
                        record.copy_from_slice(&[name, owner, owner, add(epoch, argument)]);
                    } else {
                        record[3] = add(record[3], argument);
                    }
                    event(op.into(), name, record[3]);
                }
                3 | 5 => {
                    if argument == 0 {
                        fail(1035, b"zero address");
                    }
                    if op == 5 {
                        record[1] = argument;
                    }
                    record[2] = argument;
                    event(op.into(), name, argument);
                }
                4 => event(4, name, record[2]),
                6 => {
                    record.fill(0);
                    event(6, name, 0);
                }
                _ => fail(1038, b"unknown registry operation"),
            }
        }
        store(wallet, &[cash]);
        store(registry, &records);
        store(treasury, &[fees]);
        op
    }

    txplane_runtime::txplane_domain_entry!(module = "app_name_service", entries {
        0 => run { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
