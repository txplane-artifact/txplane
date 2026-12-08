//! Verify relay signatures asynchronously and deliver in order. A one-shot instruction can be claimed only while
//! the vault's call frame is live.
#![no_std]
#![no_main]
mod app_bridge_inbox {
    include!("../../../business.rs");
    include!("../../../bridge_attestation.rs");
    include!("../../../bridge_call_message.rs");
    include!("../../../scalar_call.rs");
    use txplane_runtime::{entry_adapter, object, tx_context, vector::Vec};

    #[txplane_runtime::entry(module = app_bridge_inbox)]
    pub fn deliver(packet: Vec<u32>) -> u32 {
        let (message, bytes) = read_packet(&packet);
        let (nonce, limit, epoch) = (message[4], message[5], message[7]);
        if message != limit_message(nonce, limit, epoch) || !(1..=0x3fff).contains(&limit) {
            fail(1102, b"unregistered target or argument");
        }
        verify_packet(b"E09-GOV\0", &bytes);
        if tx_context::epoch() < add(epoch, 2) {
            fail(1093, b"message confirmation delay");
        }
        let inbox = object::lookup_by_bound_state_key(1);
        let [last, pending] = words::<2>(inbox);
        if nonce != add(last, 1) || pending != 0 {
            fail(1103, b"message sequence");
        }
        store(inbox, &[nonce, limit]);
        let applied = invoke_u32(0, 0);
        if u64::from(applied) != limit || words::<2>(inbox)[1] != 0 {
            fail(1104, b"missing application acknowledgement");
        }
        event(3, nonce, limit);
        applied
    }

    #[txplane_runtime::entry(module = app_bridge_inbox)]
    pub fn take(_: u32) -> u32 {
        let inbox = object::lookup_by_bound_state_key(1);
        let [nonce, pending] = words::<2>(inbox);
        if pending == 0 {
            fail(1104, b"no verified instruction");
        }
        store(inbox, &[nonce, 0]);
        pending as u32
    }
    #[txplane_runtime::entry(module = app_bridge_inbox)]
    pub fn last(_: u32) -> u32 {
        words::<2>(object::lookup_by_bound_state_key(1))[0] as u32
    }
    txplane_runtime::txplane_domain_entry!(module = "app_bridge_inbox", entries {
        0 => deliver(Vec<u32>),
        1 => take(u32),
        2 => last { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
