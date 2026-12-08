#![no_std]

use txplane_security_sdk::{typed, TypedHookContext};

const RANGE_DENIED: u32 = 0x8401; // Declared in this fixture's TXAR error table.

fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    if context.config_bytes().map(|bytes| bytes.len()) != Some(8) {
        return typed::deny(RANGE_DENIED);
    }
    match (
        context.config_u32(0),
        context.config_u32(4),
        context.call_enter_argument_u32(),
    ) {
        (Some(min), Some(max), Some(value)) if min <= value && value <= max => typed::allow(),
        _ => typed::deny(RANGE_DENIED),
    }
}

txplane_security_sdk::typed_security_module!(check);
