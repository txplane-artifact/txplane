#![no_std]

use txplane_security_sdk::{typed, TypedHookContext};

const KCALL_DENIED: u32 = 0x8402; // Declared in both KCALL TXAR error tables.

fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    // Deliberately supports CALL_ENTER too: the forbidden-entry fixture must
    // be rejected by ContractSelectable=false, not by an unsupported hook.
    if context.call_enter_payload().is_some() {
        return typed::allow();
    }
    if context.config_bytes().map(|bytes| bytes.len()) != Some(8) {
        return typed::deny(KCALL_DENIED);
    }
    match (
        context.config_u32(0),
        context.config_u32(4),
        context.kcall_request_payload(),
        context.kcall_request_input(),
    ) {
        (Some(id), Some(max), Some(request), Some(input))
            if id == request.kcall_id && input.len() <= max as usize =>
        {
            typed::allow()
        }
        _ => typed::deny(KCALL_DENIED),
    }
}

txplane_security_sdk::typed_security_module!(check);
