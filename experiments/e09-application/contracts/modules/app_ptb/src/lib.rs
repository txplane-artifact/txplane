//! E09-PTB splits a coin, buys an item and delivers it to the final recipient in one transaction. Commands
//! reference earlier results, each consumable once. Test forward references, unconsumed results and failed final
//! delivery after payment and trade events are staged. Check rollback of seller revenue, buyer balance, item
//! ownership, listing and trade event. Account for gas separately. A successful retry pays the seller 100, leaves
//! the buyer 400 and gives the item to a third party. Only these three commands are implemented.
#![no_std]
#![no_main]

mod app_ptb {
    include!("../../../common.rs");
    use txplane_runtime::{
        coin::Coin,
        entry_adapter,
        object::{self, ID},
        transfer, tx_context,
        vector::Vec,
    };

    #[txplane_runtime::entry(module = app_ptb)]
    pub fn list(price: u32) -> u32 {
        let listing = entry_adapter::object_input(0);
        if tx_context::sender() != account(42) || words::<1>(listing)[0] != 0 || price == 0 {
            fail(970, b"listing unavailable");
        }
        write(listing, &[u64::from(price)]);
        price
    }

    // Each command occupies three u32 words: opcode, operand and immediate. A result ID is the zero-based index of
    // the producing command.
    #[txplane_runtime::entry(module = app_ptb)]
    pub fn execute(program: Vec<u32>) -> u32 {
        if program.is_empty() || program.len() > 24 || program.len() % 3 != 0 {
            fail(971, b"invalid command count");
        }
        let mut payments: [Option<Coin>; 8] = core::array::from_fn(|_| None);
        let mut items: [Option<ObjectHandle>; 8] = [None; 8];
        for (pc, cmd) in program.chunks_exact(3).enumerate() {
            let operand = cmd[1] as usize;
            match cmd[0] {
                1 if operand == 0 && cmd[2] != 0 => {
                    let mut wallet = Coin::load(ID::from_bytes(uid(0, 6)));
                    let mut ctx = tx_context::context_with_valid_sender();
                    payments[pc] = Some(wallet.split(cmd[2].into(), &mut ctx));
                }
                2 if operand < pc && cmd[2] == 0 => {
                    let Some(payment) = payments[operand].take() else {
                        fail(972, b"expected payment result");
                    };
                    let listing = object::lookup_by_bound_state_key(1);
                    let price = words::<1>(listing)[0];
                    if price == 0 || price != payment.value() {
                        fail(973, b"purchase price");
                    }
                    let item = object::lookup_by_bound_state_key(2);
                    transfer::public_transfer(payment, account(42));
                    write(listing, &[0]);
                    event(2, price, 42);
                    items[pc] = Some(item);
                }
                3 if operand < pc => {
                    let Some(item) = items[operand].take() else {
                        fail(974, b"expected item result");
                    };
                    if cmd[2] == 0 {
                        fail(975, b"invalid delivery recipient");
                    }
                    item.transfer_to_account(cmd[2].into());
                    event(3, u64::from(cmd[2]), 0);
                }
                _ => fail(976, b"invalid command or result reference"),
            };
        }
        if payments.iter().any(Option::is_some) || items.iter().any(Option::is_some) {
            fail(977, b"unconsumed command result");
        }
        (program.len() / 3) as u32
    }

    txplane_runtime::txplane_domain_entry!(module = "app_ptb", entries {
        0 => list { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
        1 => execute(Vec<u32>),
    });
}
