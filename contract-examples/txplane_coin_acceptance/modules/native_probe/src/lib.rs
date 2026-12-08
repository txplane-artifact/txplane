#![no_std]
#![no_main]
mod native_probe {
    #[txplane_runtime::entry(module = native_probe)]
    pub fn native_coin_probe() {
        use txplane_runtime::{balance, coin, transfer};
        let mut ctx = txplane_runtime::tx_context::context_with_valid_sender();
        if ctx.epoch() == 1 {
            coin::zero(&mut ctx).destroy_zero();
        } else {
            let rebate = balance::create_staking_rewards(5, &ctx);
            balance::destroy_storage_rebates(rebate, &ctx);
            let reward = balance::create_staking_rewards(100, &ctx);
            let cash = coin::from_balance(reward, &mut ctx);
            txplane_runtime::gr_assert!(cash.value() == 100, "funded native reward");
            transfer::public_transfer(cash, ctx.sender());
        }
        txplane_runtime::println!("TX native funded coin PASS");
    }
    #[txplane_runtime::entry(module = native_probe)]
    pub fn native_unfunded_probe() {
        let ctx = txplane_runtime::tx_context::context_with_valid_sender();
        let _ = txplane_runtime::balance::create_staking_rewards(2_000_000_000, &ctx);
    }
    #[txplane_runtime::entry(module = native_probe)]
    pub fn native_authority_probe() {
        // Bypass the SDK sender check; Kernel must use its trusted environment.
        let mut request = [0u8; 128];
        request[..4].copy_from_slice(&0x31584354u32.to_le_bytes());
        request[4..8].copy_from_slice(&1u32.to_le_bytes());
        request[8..12].copy_from_slice(&34u32.to_le_bytes());
        request[80..88].copy_from_slice(&1u64.to_le_bytes());
        let _ = txplane_runtime::call::invoke_function_dynamic(0x434f494e, &request, &mut [0; 40]);
    }
    #[txplane_runtime::entry(module = native_probe)]
    pub fn shared_fields_probe() {
        use txplane_runtime::{coin, dynamic_field, option, transfer, tx_coin};
        let mut ctx = txplane_runtime::tx_context::context_with_valid_sender();
        let key = txplane_runtime::address::from_u64(42);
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
            let parent = coin::mint(&mut cap, 50, &mut ctx);
            let mut view = parent.object_view();
            dynamic_field::add(&mut view, key, 7);
            transfer::share_object(parent);
        } else {
            let parent = coin::Coin::load({
                let mut uid = [0; 32];
                uid[..16].copy_from_slice(b"TxPlane/TXUID/v1");
                uid[16..24].copy_from_slice(&2u64.to_le_bytes());
                uid[24..].copy_from_slice(&4u64.to_le_bytes());
                txplane_runtime::object::ID::from_bytes(uid)
            });
            let mut view = parent.object_view();
            if ctx.epoch() == 2 {
                txplane_runtime::gr_assert!(dynamic_field::borrow(&view, key) == 7, "field reload");
                dynamic_field::set(&mut view, key, 9);
            } else {
                txplane_runtime::gr_assert!(
                    dynamic_field::remove(&mut view, key) == 9,
                    "field update reload"
                );
                txplane_runtime::gr_assert!(!dynamic_field::exists(&view, key), "field removal");
            }
        }
        txplane_runtime::println!("TX shared fields PASS");
    }
    #[txplane_runtime::entry(module = native_probe)]
    pub fn frozen_coin_probe() {
        use txplane_runtime::{coin, option, transfer, tx_coin};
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
            transfer::freeze_object(coin::mint(&mut cap, 50, &mut ctx));
        } else {
            let parent = coin::Coin::load({
                let mut uid = [0; 32];
                uid[..16].copy_from_slice(b"TxPlane/TXUID/v1");
                uid[16..24].copy_from_slice(&2u64.to_le_bytes());
                uid[24..].copy_from_slice(&4u64.to_le_bytes());
                txplane_runtime::object::ID::from_bytes(uid)
            });
            txplane_runtime::gr_assert!(parent.value() == 50, "frozen coin reload");
        }
        txplane_runtime::println!("TX frozen coin PASS");
    }
    #[txplane_runtime::entry(module = native_probe)]
    pub fn frozen_coin_write_probe() {
        use txplane_runtime::{coin, option, transfer, tx_coin};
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
        transfer::freeze_object(coin::mint(&mut cap, 50, &mut ctx));
        let mut parent = coin::Coin::load({
            let mut uid = [0; 32];
            uid[..16].copy_from_slice(b"TxPlane/TXUID/v1");
            uid[16..24].copy_from_slice(&2u64.to_le_bytes());
            uid[24..].copy_from_slice(&4u64.to_le_bytes());
            txplane_runtime::object::ID::from_bytes(uid)
        });
        let _ = parent.split(1, &mut ctx);
    }
    #[txplane_runtime::entry(module = native_probe)]
    pub fn field_capacity_probe() {
        use txplane_runtime::{coin, dynamic_field, option, tx_coin};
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
        let parent = coin::mint(&mut cap, 50, &mut ctx);
        let mut view = parent.object_view();
        for key in 0..17 {
            dynamic_field::add(&mut view, txplane_runtime::address::from_u64(key), key);
        }
    }
    #[txplane_runtime::entry(module = native_probe)]
    pub fn attached_supply_probe() {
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
            let _stored = cap.treasury_into_supply().attach(&mut view);
            transfer::share_object(parent);
        } else {
            let mut uid = [0; 32];
            uid[..16].copy_from_slice(b"TxPlane/TXUID/v1");
            uid[16..24].copy_from_slice(&2u64.to_le_bytes());
            uid[24..].copy_from_slice(&5u64.to_le_bytes());
            let mut stored = balance::Supply::load(txplane_runtime::object::ID::from_bytes(uid));
            if ctx.epoch() == 2 {
                let cash = coin::from_balance(stored.increase_supply(50), &mut ctx);
                transfer::public_transfer(cash, ctx.sender());
            } else {
                txplane_runtime::gr_assert!(
                    stored.destroy_supply() == 50,
                    "attached supply retirement"
                );
            }
        }
        txplane_runtime::println!("TX attached supply PASS");
    }
    #[txplane_runtime::entry(module = native_probe)]
    pub fn frozen_resource_probe() {
        use txplane_runtime::{coin, option, transfer, tx_coin};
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
        let parent = coin::mint(&mut cap, 0, &mut ctx);
        let mut view = parent.object_view();
        let mut stored = cap.mint_balance(10).attach(&mut view);
        txplane_runtime::gr_assert!(stored.value() == 10, "derived loan before freezing");
        transfer::public_freeze_object(parent);
        txplane_runtime::gr_assert!(stored.value() == 10, "frozen resource remains readable");
        let _ = stored.split(1);
    }
    #[txplane_runtime::entry(module = native_probe)]
    pub fn native_storage_probe() {
        let mut ctx = txplane_runtime::tx_context::context_with_valid_sender();
        let cash = txplane_runtime::coin::zero(&mut ctx);
        txplane_runtime::transfer::public_transfer(cash, ctx.sender());
    }
    txplane_runtime::txplane_domain_entry!(module="native_probe",entries {0 => native_coin_probe(), 1 => native_unfunded_probe(), 2 => native_authority_probe(), 3 => shared_fields_probe(), 4 => frozen_coin_probe(), 5 => frozen_coin_write_probe(), 6 => field_capacity_probe(),7 => attached_supply_probe(),8 => frozen_resource_probe(),9 => native_storage_probe()});
}
