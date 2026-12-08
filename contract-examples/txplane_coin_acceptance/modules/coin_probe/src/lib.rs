#![no_std]
#![no_main]
mod coin_probe {

    #[txplane_runtime::entry(module = coin_probe)]
    pub fn resource_probe() {
        use txplane_runtime::{coin, option, tx_coin};
        let mut ctx = txplane_runtime::tx_context::context_with_valid_sender();
        let (mut cap, _) = coin::create_currency(
            tx_coin::TXCOIN,
            9,
            b"TX".to_vec(),
            b"Tx".to_vec(),
            b"".to_vec(),
            option::none(),
            &mut ctx,
        );
        let mut balance = cap.mint_balance(100);
        let part = balance.split(30);
        let cash = coin::take(&mut balance, 20, &mut ctx);
        txplane_runtime::gr_assert!(
            balance.value() == 50 && cash.value() == 20,
            "resource split"
        );
        coin::put(&mut balance, cash);
        balance.join(part);
        let mut cash = coin::from_balance(balance, &mut ctx);
        let part = cash.balance_mut().split(10);
        txplane_runtime::gr_assert!(cash.value() == 90, "mutable balance persisted");
        cash.balance_mut().join(part);
        let balance = cash.into_balance();
        txplane_runtime::gr_assert!(
            cap.supply_mut().decrease_supply(balance) == 100,
            "resource burn"
        );
        let mut supply = cap.treasury_into_supply();
        let balance = supply.increase_supply(50);
        let cash = coin::from_balance(balance, &mut ctx);
        let balance = cash.into_balance();
        txplane_runtime::gr_assert!(
            supply.decrease_supply(balance) == 50 && supply.supply_value() == 0,
            "converted supply"
        );
        txplane_runtime::gr_assert!(supply.destroy_supply() == 0, "retired supply");
        txplane_runtime::println!("TX resources PASS");
    }
    #[txplane_runtime::entry(module = coin_probe)]
    pub fn resource_cache_probe() {
        use txplane_runtime::bcs::{BcsDeserializable, BcsSerializable};
        use txplane_runtime::{coin, option, tx_coin};
        let mut ctx = txplane_runtime::tx_context::context_with_valid_sender();
        let (mut cap, _) = coin::create_currency(
            tx_coin::TXCOIN,
            9,
            b"TX".to_vec(),
            b"Tx".to_vec(),
            b"".to_vec(),
            option::none(),
            &mut ctx,
        );
        let balance = cap.mint_balance(10);
        let mut bytes = balance.to_bcs_bytes();
        bytes[..8].copy_from_slice(&999u64.to_le_bytes());
        let forged = txplane_runtime::balance::Balance::from_bcs_bytes(&bytes).unwrap();
        let cash = coin::from_balance(forged, &mut ctx);
        txplane_runtime::gr_assert!(
            cash.value() == 10 && cap.total_supply() == 10,
            "cache changed money"
        );
        coin::burn(&mut cap, cash);
        txplane_runtime::println!("TX resource cache PASS");
    }
    #[txplane_runtime::entry(module = coin_probe)]
    pub fn resource_replay_probe() {
        use txplane_runtime::bcs::{BcsDeserializable, BcsSerializable};
        use txplane_runtime::{coin, option, tx_coin};
        let mut ctx = txplane_runtime::tx_context::context_with_valid_sender();
        let (mut cap, _) = coin::create_currency(
            tx_coin::TXCOIN,
            9,
            b"TX".to_vec(),
            b"Tx".to_vec(),
            b"".to_vec(),
            option::none(),
            &mut ctx,
        );
        let balance = cap.mint_balance(10);
        let copy =
            txplane_runtime::balance::Balance::from_bcs_bytes(&balance.to_bcs_bytes()).unwrap();
        let _ = coin::from_balance(balance, &mut ctx);
        let _ = coin::from_balance(copy, &mut ctx);
    }
    #[txplane_runtime::entry(module = coin_probe)]
    pub fn supply_restore_probe() {
        use txplane_runtime::bcs::BcsSerializable;
        use txplane_runtime::{coin, option, tx_coin};
        let mut ctx = txplane_runtime::tx_context::context_with_valid_sender();
        let (cap, _) = coin::create_currency(
            tx_coin::TXCOIN,
            9,
            b"TX".to_vec(),
            b"Tx".to_vec(),
            b"".to_vec(),
            option::none(),
            &mut ctx,
        );
        let supply = cap.treasury_into_supply();
        let bytes = supply.to_bcs_bytes();
        let mut fake = coin::TreasuryCap::load(txplane_runtime::object::ID::from_bytes(
            bytes[8..40].try_into().unwrap(),
        ));
        let _ = coin::mint(&mut fake, 1, &mut ctx);
    }
    #[txplane_runtime::entry(module = coin_probe)]
    pub fn identity_probe() -> u32 {
        let mut ctx = txplane_runtime::tx_context::context_with_valid_sender();
        txplane_runtime::gr_assert!(ctx.digest().len() == 32, "invalid trusted digest");
        txplane_runtime::gr_assert!(ctx.epoch_timestamp_ms() > 0, "missing epoch start");
        txplane_runtime::gr_assert!(ctx.sponsor().is_none(), "unexpected sponsor");
        let first = txplane_runtime::object::new(&mut ctx);
        let second = txplane_runtime::object::new(&mut ctx);
        txplane_runtime::gr_assert!(first.to_inner() != second.to_inner(), "UID reused");
        txplane_runtime::gr_assert!(
            txplane_runtime::tx_context::ids_created() == 2,
            "UID counter not global"
        );
        txplane_runtime::println!("TX coin identity PASS");
        ctx.epoch() as u32
    }
    #[txplane_runtime::entry(module = coin_probe)]
    pub fn forged_cap_probe() {
        txplane_runtime::coin::TreasuryCap::load(txplane_runtime::object::ID::from_bytes(
            [0x99; 32],
        ));
    }

    #[txplane_runtime::entry(module = coin_probe)]
    pub fn money_probe() {
        use txplane_runtime::{coin, option, string, transfer, tx_coin};
        let mut ctx = txplane_runtime::tx_context::context_with_valid_sender();
        let (mut cap, mut metadata) = coin::create_currency(
            tx_coin::TXCOIN,
            9,
            b"TX".to_vec(),
            b"Tx Coin".to_vec(),
            b"acceptance".to_vec(),
            option::none(),
            &mut ctx,
        );
        coin::zero(&mut ctx).destroy_zero();
        let mut main = coin::mint(&mut cap, 100, &mut ctx);
        let part = main.split(30, &mut ctx);
        txplane_runtime::gr_assert!(main.value() == 70, "split remainder");
        main.join(part);
        txplane_runtime::gr_assert!(
            main.value() == 100 && cap.total_supply() == 100,
            "join/supply"
        );
        txplane_runtime::gr_assert!(
            coin::burn(&mut cap, main) == 100 && cap.total_supply() == 0,
            "burn/supply"
        );
        cap.update_name(&mut metadata, string::utf8(b"Tx Updated".to_vec()));
        let payment = coin::mint(&mut cap, 50, &mut ctx);
        transfer::public_transfer(payment, ctx.sender());
        txplane_runtime::gr_assert!(cap.total_supply() == 50, "final supply");
        txplane_runtime::println!("TX ordinary coin PASS");
    }
    #[txplane_runtime::entry(module = coin_probe)]
    pub fn frozen_metadata_probe() {
        use txplane_runtime::bcs::{BcsDeserializable, BcsSerializable};
        use txplane_runtime::{coin, option, string, transfer, tx_coin};
        let mut ctx = txplane_runtime::tx_context::context_with_valid_sender();
        let (cap, metadata) = coin::create_currency(
            tx_coin::TXCOIN,
            9,
            b"TX".to_vec(),
            b"Tx".to_vec(),
            b"".to_vec(),
            option::none(),
            &mut ctx,
        );
        let bytes = metadata.to_bcs_bytes();
        transfer::freeze_object(metadata);
        let mut forged = coin::CoinMetadata::from_bcs_bytes(&bytes).unwrap();
        cap.update_name(&mut forged, string::utf8(b"must reject".to_vec()));
    }

    #[txplane_runtime::entry(module = coin_probe)]
    pub fn raw_amount_write_probe() {
        use txplane_runtime::{coin, option, tx_coin};
        let mut ctx = txplane_runtime::tx_context::context_with_valid_sender();
        let (mut cap, _) = coin::create_currency(
            tx_coin::TXCOIN,
            9,
            b"TX".to_vec(),
            b"Tx".to_vec(),
            b"".to_vec(),
            option::none(),
            &mut ctx,
        );
        let cash = coin::mint(&mut cap, 10, &mut ctx);
        let view = cash.object_view();
        // Bypass the SDK's rights check. The actual USER mapping must reject it.
        unsafe {
            core::ptr::write_volatile((view.address() + 32) as *mut u32, 999);
        }
    }

    #[txplane_runtime::entry(module = coin_probe)]
    pub fn attached_balance_probe() {
        use txplane_runtime::{balance, coin, option, transfer, tx_coin};
        let mut ctx = txplane_runtime::tx_context::context_with_valid_sender();
        if ctx.epoch() == 1 {
            let (mut cap, _) = coin::create_currency(
                tx_coin::TXCOIN,
                9,
                b"TX".to_vec(),
                b"Tx".to_vec(),
                b"".to_vec(),
                option::none(),
                &mut ctx,
            );
            let parent = coin::mint(&mut cap, 0, &mut ctx);
            let mut view = parent.object_view();
            let _stored = cap.mint_balance(100).attach(&mut view);
            transfer::share_object(parent);
        } else if ctx.epoch() == 2 {
            let mut stored = balance::Balance::load({
                let mut uid = [0; 32];
                uid[..16].copy_from_slice(b"TxPlane/TXUID/v1");
                uid[16..24].copy_from_slice(&2u64.to_le_bytes());
                uid[24..].copy_from_slice(&5u64.to_le_bytes());
                txplane_runtime::object::ID::from_bytes(uid)
            });
            txplane_runtime::gr_assert!(stored.value() == 100, "attached resource reload");
            let cash = coin::from_balance(stored.split(20), &mut ctx);
            transfer::public_transfer(cash, ctx.sender());
        } else {
            let stored = balance::Balance::load({
                let mut uid = [0; 32];
                uid[..16].copy_from_slice(b"TxPlane/TXUID/v1");
                uid[16..24].copy_from_slice(&2u64.to_le_bytes());
                uid[24..].copy_from_slice(&5u64.to_le_bytes());
                txplane_runtime::object::ID::from_bytes(uid)
            });
            txplane_runtime::gr_assert!(stored.value() == 80, "attached resource persisted");
            let cash = coin::from_balance(stored, &mut ctx);
            let mut cap = coin::TreasuryCap::load({
                let mut uid = [0; 32];
                uid[..16].copy_from_slice(b"TxPlane/TXUID/v1");
                uid[16..24].copy_from_slice(&2u64.to_le_bytes());
                uid[24..].copy_from_slice(&1u64.to_le_bytes());
                txplane_runtime::object::ID::from_bytes(uid)
            });
            txplane_runtime::gr_assert!(coin::burn(&mut cap, cash) == 80, "attached resource burn");
        }
        txplane_runtime::println!("TX attached resource PASS");
    }
    txplane_runtime::txplane_domain_entry!(
        module = "coin_probe",
        entries { 0 => identity_probe(), 1 => forged_cap_probe(), 2 => money_probe(), 4 => frozen_metadata_probe(),8 => raw_amount_write_probe(),10 => resource_probe(),11 => resource_cache_probe(),12 => resource_replay_probe(),13 => supply_restore_probe(),14 => attached_balance_probe() }
    );
}
