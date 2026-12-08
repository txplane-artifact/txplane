#![no_std]

use txplane_security_sdk::{typed, TypedHookContext};

const DENY_ERROR: u32 = 77;

fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    if context.config_bytes().map(|bytes| bytes.len()) != Some(8) {
        return typed::deny(DENY_ERROR);
    }
    let Some(minimum) = context.config_u32(0) else {
        return typed::deny(DENY_ERROR);
    };
    let Some(maximum) = context.config_u32(4) else {
        return typed::deny(DENY_ERROR);
    };
    match context.call_enter_argument_u32() {
        Some(value) if minimum <= value && value <= maximum => typed::allow(),
        _ => typed::deny(DENY_ERROR),
    }
}

txplane_security_sdk::typed_security_module!(check);
