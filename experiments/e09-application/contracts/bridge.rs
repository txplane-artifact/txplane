include!("business.rs");
include!("bridge_attestation.rs");
include!("bridge_message.rs");
use txplane_runtime::{object, tx_context, vector::Vec};

fn bridge_send(value: u32, source: bool) -> u32 {
    let (op, amount, recipient) = request(value);
    let sender = tx_context::sender();
    let who = if sender == account(42) {
        0
    } else if sender == account(43) {
        1
    } else {
        fail(1096, b"bridge sender");
    };
    if op != 1 || amount == 0 || !(42..=43).contains(&recipient) {
        fail(1096, b"bridge transfer");
    }
    let state = object::lookup_by_bound_state_key(1);
    let mut s = words::<5>(state);
    if s[who] < amount || s[3] >= 64 {
        fail(1095, b"bridge balance or nonce capacity");
    }
    s[who] -= amount;
    if source {
        s[2] = add(s[2], amount);
    } else {
        s[2] -= amount;
    }
    // Version, source domain, destination domain, asset ID, nonce, amount, recipient, source epoch.
    let message = [
        1,
        if source { 1 } else { 2 },
        if source { 2 } else { 1 },
        7,
        s[3],
        amount,
        recipient,
        tx_context::epoch(),
    ];
    s[3] += 1;
    store(state, &s);
    message_event(&message);
    op
}
fn bridge_receive(program: Vec<u32>, source: bool) -> u32 {
    let (m, data) = read_packet(&program);
    if m[0] != 1
        || m[1] != if source { 2 } else { 1 }
        || m[2] != if source { 1 } else { 2 }
        || m[3] != 7
        || m[4] == 0
        || m[4] >= 64
        || m[5] == 0
        || !(42..=43).contains(&m[6])
    {
        fail(1091, b"bridge domain asset or recipient");
    }
    verify_packet(b"E09-BR1\0", &data);
    if tx_context::epoch() < add(m[7], 2) {
        fail(1093, b"source finality delay");
    }
    let state = object::lookup_by_bound_state_key(1);
    let mut s = words::<5>(state);
    let bit = 1u64 << m[4];
    if s[4] & bit != 0 {
        fail(1094, b"message already consumed");
    }
    let who = (m[6] - 42) as usize;
    if source {
        if s[2] < m[5] {
            fail(1095, b"insufficient locked backing");
        }
        s[2] -= m[5];
    } else {
        s[2] = add(s[2], m[5]);
    }
    s[who] = add(s[who], m[5]);
    s[4] |= bit;
    store(state, &s);
    message_event(&m);
    2
}
