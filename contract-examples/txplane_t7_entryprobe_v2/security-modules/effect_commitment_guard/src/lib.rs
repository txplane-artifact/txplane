#![no_std]

use txplane_security_sdk::{typed, TypedHookContext};

const DENY_ERROR: u32 = 77;

fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    if context.config_bytes().map(|bytes| bytes.len()) != Some(4) {
        return typed::deny(DENY_ERROR);
    }
    let Some(max_events) = context.config_u32(0) else {
        return typed::deny(DENY_ERROR);
    };
    let Some(effect) = context.effect_stage() else {
        return typed::deny(DENY_ERROR);
    };
    if effect.header.event_material_count <= max_events {
        typed::allow()
    } else {
        typed::deny(DENY_ERROR)
    }
}

txplane_security_sdk::typed_security_module!(check);
