//! L11: consume the entire maximum EVENT request through typed KCALL facts.
#![no_std]
use txplane_security_sdk::{typed, TypedHookContext};

fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    let (Some(request), Some(input)) = (
        context.kcall_request_payload(),
        context.kcall_request_input(),
    ) else {
        return typed::deny(77);
    };
    if request.kcall_id != 4 || input.len() < 12 {
        return typed::deny(77);
    }
    let word = |offset: usize| u32::from_le_bytes(input[offset..offset + 4].try_into().unwrap());
    let topics = word(4) as usize;
    let payload = word(8) as usize;
    if word(0) != 1
        || !matches!(topics, 1 | 128)
        || payload > 16_384
        || input.len() != 12 + topics + payload
        || !input[12..12 + topics].iter().all(|v| *v == 0x3c)
        || !input[12 + topics..].iter().all(|v| *v == 0x6d)
    {
        typed::deny(77)
    } else {
        typed::allow()
    }
}
txplane_security_sdk::typed_security_module!(check);
