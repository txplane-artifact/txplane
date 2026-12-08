#![no_std]

use txplane_security_sdk::{typed, TypedHookContext};

fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    // Configuration is exactly one u32, carried by the official Suite4 TXAR.
    if context.config_bytes().map(|c| c.len()) != Some(4) {
        return typed::deny(77);
    }
    let Some(limit) = context.config_u32(0) else {
        return typed::deny(77);
    };
    if let Some(entry) = context.call_enter_payload() {
        // Early workload: reject entry 1 (state::update). Recovery uses
        // bench::minimal entry 0 with THE SAME active configuration.
        return if entry.entry_id == limit {
            typed::deny(77)
        } else {
            typed::allow()
        };
    }
    if let Some(effect) = context.effect_stage() {
        // Late workload: count events only after real writes and candidate
        // effects exist. A no-event recovery commits without unbinding us.
        return if effect.header.event_material_count > limit {
            typed::deny(77)
        } else {
            typed::allow()
        };
    }
    typed::deny(77)
}

// The SDK owns the raw C entry signature and validates the Kernel's views.
// Keep that generated FFI boundary private to Rust callers; the business
// handler above only accepts the checked TypedHookContext.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
mod abi {
    txplane_security_sdk::typed_security_module!(super::check);
}
