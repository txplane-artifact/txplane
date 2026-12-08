//! E09-KIOSK uses shop-specific credentials to list or cancel an escrowed NFT and lets a buyer purchase it. The
//! seller owns credentials for two shops. Cancellation fails with the other credential and succeeds with the
//! correct one. Reject another account's use of the credential, underpayment and repeat purchase. Relist at 125 and
//! round the 5% royalty down: the creator gets 6 and the seller 119. Verify one NFT transfer, listing removal,
//! events and gas.
#![no_std]
#![no_main]

mod app_kiosk {
    include!("../../../common.rs");
    use txplane_runtime::{
        coin::Coin,
        entry_adapter::{self, object_input},
        object::{self, ID},
        transfer, tx_context,
    };

    // Zero price cancels the listing. A positive price lists the escrowed NFT.
    #[txplane_runtime::entry(module = app_kiosk)]
    pub fn manage(price: u32) -> u32 {
        let [cap_shop] = words(object_input(0));
        let listing = object_input(1);
        let [shop, old_price, royalty_bp] = words(listing);
        if cap_shop != shop {
            fail(980, b"capability belongs to another kiosk");
        }
        if (price == 0) == (old_price == 0) {
            fail(981, b"invalid listing transition");
        }
        write(listing, &[shop, price.into(), royalty_bp]);
        event(1, price.into(), shop);
        price
    }

    #[txplane_runtime::entry(module = app_kiosk)]
    pub fn buy(offered: u32) -> u32 {
        let listing = object::lookup_by_bound_state_key(1);
        let [shop, price, royalty_bp] = words(listing);
        if price == 0 || price != u64::from(offered) || royalty_bp > 10_000 {
            fail(982, b"listing price unavailable");
        }
        let mut buyer = Coin::load(ID::from_bytes(uid(0, 6)));
        let mut ctx = tx_context::context_with_valid_sender();
        let royalty = price * royalty_bp / 10_000;
        let mut payment = buyer.split(price, &mut ctx);
        if royalty > 0 {
            transfer::public_transfer(payment.split(royalty, &mut ctx), account(44));
        }
        transfer::public_transfer(payment, account(42));
        object::lookup_by_bound_state_key(2).transfer_to_address(&ctx.sender().0);
        write(listing, &[shop, 0, royalty_bp]);
        event(2, price - royalty, royalty);
        offered
    }

    txplane_runtime::txplane_domain_entry!(module = "app_kiosk", entries {
        0 => manage { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
        1 => buy(u32),
    });
}
