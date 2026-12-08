#![no_std]
use txplane_security_sdk::{typed, TypedHookContext};

fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    let Some(entry) = context.call_enter_payload() else {
        return typed::deny(77);
    };
    let Some(config) = context.config_bytes() else {
        return typed::deny(77);
    };
    if !matches!(config.len(), 4 | 64 | 256) {
        return typed::deny(77);
    }
    // Every word is a real forbidden EntryID rule, not unused padding. Do not
    // short-circuit: the diagnostic oracle requires every configured byte read.
    let mut rejected = false;
    for word in config.chunks_exact(4) {
        let forbidden = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        rejected |= entry.entry_id == forbidden;
    }
    if rejected {
        typed::deny(77)
    } else {
        typed::allow()
    }
}

#[allow(clippy::not_unsafe_ptr_arg_deref)]
mod abi {
    txplane_security_sdk::typed_security_module!(super::check);
}
