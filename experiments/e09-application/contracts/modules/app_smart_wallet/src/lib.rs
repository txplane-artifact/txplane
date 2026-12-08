//! Relayed payments and key rotation share a sequential nonce. Any two of the three active holders sign the same
//! intent.
#![no_std]
#![no_main]
include!("../../../signed_quote_words.rs");

mod app_smart_wallet {
    include!("../../../business.rs");
    use txplane_runtime::{entry_adapter, object, tx_context, vector::Vec};

    const OWNERS: [[u8; 32]; 4] = [
        [
            183, 222, 11, 47, 167, 24, 181, 230, 198, 101, 40, 193, 68, 219, 109, 135, 24, 217, 79,
            154, 164, 191, 104, 40, 154, 156, 138, 136, 45, 21, 152, 243,
        ],
        [
            86, 62, 222, 100, 225, 28, 226, 239, 255, 14, 133, 127, 225, 107, 172, 240, 83, 13,
            156, 126, 171, 59, 92, 179, 126, 85, 218, 91, 99, 152, 64, 247,
        ],
        [
            246, 136, 117, 109, 89, 138, 206, 48, 194, 173, 115, 54, 35, 128, 146, 99, 222, 62, 2,
            207, 159, 124, 78, 8, 44, 33, 116, 239, 167, 248, 235, 254,
        ],
        [
            103, 184, 248, 72, 68, 64, 69, 64, 1, 163, 3, 61, 170, 105, 220, 37, 178, 113, 72, 32,
            96, 146, 163, 62, 142, 70, 60, 221, 221, 91, 147, 31,
        ],
    ];

    #[txplane_runtime::entry(module = app_smart_wallet)]
    pub fn execute(intent: Vec<u32>) -> u32 {
        if intent.len() != 40 {
            fail(1180, b"two signed approvals required");
        }
        let wallet = object::lookup_by_bound_state_key(1);
        let [instance, mut mask, last, mut treasury, mut alice, mut bob] = words(wallet);
        let nonce = u64::from(intent[1]);
        if u64::from(intent[0]) != instance
            || nonce != add(last, 1)
            || tx_context::epoch() > u64::from(intent[2])
        {
            fail(1181, b"wallet instance, nonce or expiry");
        }
        let (first, second) = (intent[6], intent[7]);
        if first == second
            || first >= 4
            || second >= 4
            || mask & (1 << first) == 0
            || mask & (1 << second) == 0
        {
            fail(1182, b"distinct active owners required");
        }
        for (index, sig) in [first, second].iter().zip(intent[8..].chunks_exact(16)) {
            if !super::verify_words(b"E09WLT01", &intent[..6], sig, &OWNERS[*index as usize]) {
                fail(1183, b"wallet intent signature");
            }
        }
        let (action, target, amount) = (intent[3], intent[4], u64::from(intent[5]));
        match action {
            1 => {
                if amount == 0 || amount > treasury {
                    fail(1184, b"payment exceeds funds or zero");
                }
                let credit = match target {
                    42 => &mut alice,
                    43 => &mut bob,
                    _ => fail(1184, b"wallet recipient"),
                };
                treasury -= amount;
                *credit = add(*credit, amount);
            }
            2 if target < 16
                && target.count_ones() == 3
                && u64::from(target) != mask
                && amount == 0 =>
            {
                mask = target.into();
            }
            _ => fail(1184, b"wallet action or replacement set"),
        }
        store(wallet, &[instance, mask, nonce, treasury, alice, bob]);
        event(
            action.into(),
            target.into(),
            if action == 1 { amount } else { nonce },
        );
        intent[1]
    }

    #[txplane_runtime::entry(module = app_smart_wallet)]
    pub fn audit(_: u32) -> u32 {
        let [_, mask, nonce, treasury, _, _] = words(entry_adapter::object_input(0));
        event(3, mask, treasury);
        nonce as u32
    }

    txplane_runtime::txplane_domain_entry!(module = "app_smart_wallet", entries {
        0 => execute(Vec<u32>),
        1 => audit { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
