//! Two-member governance outbox. Propose and approve in separate transactions. Emit the vault limit message only
//! after approval.
#![no_std]
#![no_main]
mod app_bridge_call {
    include!("../../../business.rs");
    include!("../../../bridge_message.rs");
    include!("../../../bridge_call_message.rs");
    use txplane_runtime::{
        entry_adapter::{self, object_input},
        tx_context,
    };

    #[txplane_runtime::entry(module = app_bridge_call)]
    pub fn run(value: u32) -> u32 {
        let (op, limit, _) = request(value);
        let state = object_input(0);
        let [next, pending] = words::<2>(state);
        match op {
            1 if tx_context::sender() == account(42) && pending == 0 && limit > 0 => {
                store(state, &[next, limit]);
                event(1, next, limit);
            }
            2 if tx_context::sender() == account(43) && pending != 0 && limit == pending => {
                store(state, &[add(next, 1), 0]);
                message_event(&limit_message(next, pending, tx_context::epoch()));
            }
            _ => fail(1101, b"proposal or approval"),
        }
        op
    }
    txplane_runtime::txplane_domain_entry!(module = "app_bridge_call", entries {
        0 => run { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
