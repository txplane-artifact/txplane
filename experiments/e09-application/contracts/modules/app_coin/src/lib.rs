//! E09-COIN models payments and issuer supply management. pay merges the payer's two Coins, splits off the payment
//! and leaves change in the original Coin. Attempt to pay 161 from 160 and check both Coins survive failure, then
//! pay 120 from the same pair. Verify receipt of 120, change of 40 and consumption of the merged Coin. Check gas
//! separately. mint and burn test issuer authorization and conservation of circulating balances and total supply
//! after issuing and burning 50.
#![no_std]
#![no_main]

mod app_coin {
    include!("../../../common.rs");
    use txplane_runtime::{
        coin::{self, Coin, TreasuryCap},
        object::ID,
        transfer, tx_context,
    };

    #[txplane_runtime::entry(module = app_coin)]
    pub fn pay(amount: u32) -> u32 {
        let mut wallet = Coin::load(ID::from_bytes(uid(0, 6)));
        wallet.join(Coin::load(ID::from_bytes(uid(0, 7))));
        if amount == 0 || u64::from(amount) > wallet.value() {
            fail(961, b"insufficient payment after merge");
        }
        let mut ctx = tx_context::context_with_valid_sender();
        let payment = wallet.split(amount.into(), &mut ctx);
        transfer::public_transfer(payment, account(43));
        event(1, amount.into(), wallet.value());
        amount
    }

    #[txplane_runtime::entry(module = app_coin)]
    pub fn mint(amount: u32) -> u32 {
        let mut cap = TreasuryCap::load(ID::from_bytes(uid(0, 1)));
        let mut ctx = tx_context::context_with_valid_sender();
        transfer::public_transfer(coin::mint(&mut cap, amount.into(), &mut ctx), ctx.sender());
        event(2, amount.into(), cap.total_supply());
        amount
    }

    // The transaction supplies the minting transaction's identifier. The kernel resolves and consumes that Coin
    // under this transaction's object authorization.
    #[txplane_runtime::entry(module = app_coin)]
    pub fn burn(mint_tx: u32) -> u32 {
        let mut cap = TreasuryCap::load(ID::from_bytes(uid(0, 1)));
        let burned = coin::burn(&mut cap, Coin::load(ID::from_bytes(uid(mint_tx.into(), 1))));
        event(3, burned, cap.total_supply());
        burned as u32
    }

    txplane_runtime::txplane_domain_entry!(module = "app_coin", entries {
        0 => pay(u32), 1 => mint(u32), 2 => burn(u32),
    });
}
