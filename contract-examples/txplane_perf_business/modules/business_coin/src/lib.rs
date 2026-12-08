//! Native TXCoin transaction sequence: whole-coin payment, three-coin batch, split with change and merge to pay.
//! Only the trusted Coin service changes balances and ownership. Initialize funds and gas once before deployment.
//! Run make CARGO_FLAGS="--offline --locked" in the workspace. Quick-perf invokes these through business-coin-*.
#![no_std]
#![no_main]

mod business_coin {
    use txplane_runtime::{address, call, coin::Coin, fail, object::ID, transfer, tx_context};

    // The RV32 memcpy copies aligned tags a word at a time. Keep the same
    // metered path when the linker reorders read-only data between builds.
    #[repr(align(4))]
    struct WordAlignedTag([u8; 16]);

    static UID_PREFIX: WordAlignedTag = WordAlignedTag(*b"TxPlane/TXUID/v1");
    static EVENT_TAG: WordAlignedTag = WordAlignedTag(*b"coin-business-v1");

    fn uid(ordinal: u64) -> [u8; 32] {
        // Public native-genesis UID: transaction zero, allocation ordinal.
        // This is only an object name; Kernel resolves the caller's real Grant.
        let mut value = [0; 32];
        value[..16].copy_from_slice(&UID_PREFIX.0);
        value[24..].copy_from_slice(&ordinal.to_le_bytes());
        value
    }

    fn account(account: u64) -> address::Address {
        // Match this chain's account_address_v1 adapter (u64 little endian).
        // SDK address::from_u64 is a different, generic big-endian conversion.
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&account.to_le_bytes());
        address::from_bytes(bytes)
    }

    fn caller(round: u32, alternate: bool) -> u64 {
        if round >= 8 {
            fail(940, b"native Coin round outside fixed sequence");
        }
        let expected = if alternate && round % 2 == 1 { 43 } else { 42 };
        if tx_context::sender() != account(expected) {
            fail(941, b"native Coin authenticated sender mismatch");
        }
        expected
    }

    fn event(kind: u32, round: u32, caller: u64, recipient: u64, amount: u64, remaining: u64) {
        let mut bytes = [0; 36];
        bytes[..4].copy_from_slice(&round.to_le_bytes());
        bytes[4..12].copy_from_slice(&caller.to_le_bytes());
        bytes[12..20].copy_from_slice(&recipient.to_le_bytes());
        bytes[20..28].copy_from_slice(&amount.to_le_bytes());
        bytes[28..].copy_from_slice(&remaining.to_le_bytes());
        if call::emit_event(kind, &EVENT_TAG.0, &bytes).is_err() {
            fail(942, b"native Coin event failed");
        }
    }

    fn transfer_existing(round: u32, count: u64, kind: u32) -> u32 {
        let sender = caller(round, true);
        let recipient = if sender == 42 { 43 } else { 42 };
        for slot in 0..count {
            let cash = Coin::load(ID::from_bytes(uid(6 + slot)));
            if cash.value() != 1200 / count {
                fail(943, b"native Coin payment amount");
            }
            transfer::public_transfer(cash, account(recipient));
        }
        event(kind, round, sender, recipient, 1200, 0);
        1200
    }

    fn pay(round: u32, merge: bool) -> u32 {
        let sender = caller(round, false);
        let mut wallet = Coin::load(ID::from_bytes(uid(6)));
        let expected_before = 10_000 - u64::from(round) * if merge { 80 } else { 120 };
        if wallet.value() != expected_before {
            fail(944, b"native Coin persistent wallet balance");
        }
        if merge {
            let dust = Coin::load(ID::from_bytes(uid(7 + u64::from(round))));
            if dust.value() != 40 {
                fail(945, b"native Coin merge source amount");
            }
            wallet.join(dust);
        }
        let mut ctx = tx_context::context_with_valid_sender();
        let payment = wallet.split(120, &mut ctx);
        let remaining = expected_before + if merge { 40 } else { 0 } - 120;
        if payment.value() != 120 || wallet.value() != remaining {
            fail(946, b"native Coin split conservation");
        }
        transfer::public_transfer(payment, account(43));
        event(if merge { 4 } else { 3 }, round, sender, 43, 120, remaining);
        120
    }

    #[txplane_runtime::entry(module = business_coin)]
    pub fn coin_transfer_1(round: u32) -> u32 {
        transfer_existing(round, 1, 1)
    }
    #[txplane_runtime::entry(module = business_coin)]
    pub fn coin_transfer_3(round: u32) -> u32 {
        transfer_existing(round, 3, 2)
    }
    #[txplane_runtime::entry(module = business_coin)]
    pub fn coin_pay_change(round: u32) -> u32 {
        pay(round, false)
    }
    #[txplane_runtime::entry(module = business_coin)]
    pub fn coin_merge_pay(round: u32) -> u32 {
        pay(round, true)
    }

    txplane_runtime::txplane_domain_entry!(
        module = "business_coin",
        entries {
            0 => coin_transfer_1(u32),
            1 => coin_transfer_3(u32),
            2 => coin_pay_change(u32),
            3 => coin_merge_pay(u32),
        }
    );
}
