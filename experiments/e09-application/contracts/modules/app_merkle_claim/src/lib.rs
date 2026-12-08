//! Two-leaf distribution tree. Leaves commit to allocation ID, beneficiary and amount. Leaf position determines
//! left/right order.
#![no_std]
#![no_main]
fn distribution_root(index: u32, sender: [u8; 32], amount: u32, sibling_words: &[u32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut leaf = Sha256::new();
    leaf.update(b"E09-MERKLE-CLAIM\0");
    leaf.update(index.to_le_bytes());
    leaf.update(sender);
    leaf.update(amount.to_le_bytes());
    let leaf = leaf.finalize();
    let mut sibling = [0; 32];
    for (bytes, word) in sibling.chunks_exact_mut(4).zip(sibling_words) {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    let mut parent = Sha256::new();
    if index == 0 {
        parent.update(leaf);
        parent.update(sibling);
    } else {
        parent.update(sibling);
        parent.update(leaf);
    }
    parent.finalize().into()
}

mod app_merkle_claim {
    include!("../../../business.rs");
    use txplane_runtime::{entry_adapter, object, tx_context, vector::Vec};

    // [leaf index, amount, sibling digest as eight little-endian u32s].
    #[txplane_runtime::entry(module = app_merkle_claim)]
    pub fn claim(proof: Vec<u32>) -> u32 {
        if proof.len() != 10 || proof[0] > 1 || proof[1] == 0 {
            fail(1150, b"claim proof shape");
        }
        let index = proof[0];
        let amount = proof[1];
        let sender = tx_context::sender();
        let beneficiary = if sender == account(42) {
            0
        } else if sender == account(43) {
            1
        } else {
            fail(1151, b"distribution participant");
        };
        let digest = super::distribution_root(index, sender.0, amount, &proof[2..]);
        let distribution = object::lookup_by_bound_state_key(1);
        let mut state = words::<6>(distribution); // root (four words), unclaimed funds, claimed mask
        for (chunk, word) in digest.chunks_exact(8).zip(&state[..4]) {
            if chunk != word.to_le_bytes() {
                fail(1152, b"distribution root mismatch");
            }
        }
        let bit = 1 << index;
        if state[5] & bit != 0 || state[4] < u64::from(amount) {
            fail(1153, b"claimed or unfunded allocation");
        }
        let payouts = object::lookup_by_bound_state_key(2);
        let mut balances = words::<2>(payouts);
        balances[beneficiary] = add(balances[beneficiary], amount.into());
        state[4] -= u64::from(amount);
        state[5] |= bit;
        store(distribution, &state);
        store(payouts, &balances);
        event(1, index.into(), amount.into());
        amount
    }

    #[txplane_runtime::entry(module = app_merkle_claim)]
    pub fn audit(_: u32) -> u32 {
        let state = words::<6>(entry_adapter::object_input(0));
        let balances = words::<2>(entry_adapter::object_input(1));
        event(2, state[4], add(balances[0], balances[1]));
        state[5] as u32
    }

    txplane_runtime::txplane_domain_entry!(module = "app_merkle_claim", entries {
        0 => claim(Vec<u32>),
        1 => audit { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
