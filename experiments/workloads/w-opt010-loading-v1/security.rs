//! L05 consumer: every config word is an enforced forbidden EntryID rule.
#![no_std]
use txplane_security_sdk::{TypedHookContext, typed};
fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    let (Some(entry), Some(config)) = (context.call_enter_payload(), context.config_bytes()) else {
        return typed::deny(77);
    };
    if config.is_empty() || config.len() > 16_380 || config.len() % 4 != 0 {
        return typed::deny(77);
    }
    let mut rejected = false;
    for word in config.chunks_exact(4) {
        rejected |= entry.entry_id == u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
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
