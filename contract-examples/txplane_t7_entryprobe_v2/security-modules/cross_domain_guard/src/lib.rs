#![no_std]

use txplane_security_sdk::{typed, TypedHookContext};

const DENY_ERROR: u32 = 78;

fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    let Some(payload) = context.call_enter_payload() else {
        return typed::deny(DENY_ERROR);
    };
    if payload.source_domain_id == u32::MAX {
        typed::allow()
    } else {
        typed::deny(DENY_ERROR)
    }
}

txplane_security_sdk::typed_security_module!(check);
