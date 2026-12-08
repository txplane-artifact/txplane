#![no_std]

use txplane_security_sdk::typed;
#[cfg(not(feature = "borrowed-function"))]
use txplane_security_sdk::TypedHookContext;

const DENY_ERROR: u32 = 77;

// Configuration: allowed KCALL ID and maximum input bytes, both LE u32.
// Selection/activation of the binding belongs to the chain, not this handler.
#[cfg(not(feature = "borrowed-function"))]
fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    if context.config_bytes().map(|bytes| bytes.len()) != Some(8) {
        return typed::deny(DENY_ERROR);
    }
    let (Some(allowed_id), Some(max_bytes)) = (context.config_u32(0), context.config_u32(4)) else {
        return typed::deny(DENY_ERROR);
    };
    let (Some(request), Some(input), Some(candidate)) = (
        context.kcall_request_payload(),
        context.kcall_request_input(),
        context.kcall_request_candidate(),
    ) else {
        return typed::deny(DENY_ERROR);
    };
    if request.kcall_id == allowed_id && input.len() <= max_bytes as usize && candidate.is_empty() {
        typed::allow()
    } else {
        typed::deny(DENY_ERROR)
    }
}

#[cfg(not(feature = "borrowed-function"))]
txplane_security_sdk::typed_security_module!(check);

// L15 FUNCTION hooks require the V6 provider carrier and ABI4 borrowed facts.
// They expose ABI + input only; requesting candidate facts is invalid.
#[cfg(feature = "borrowed-function")]
mod function_borrowed {
    use super::{typed, DENY_ERROR};
    use txplane_security_sdk::borrowed::{Context, Facts, FACT_KCALL_ABI, FACT_KCALL_INPUT};

    fn check(context: &Context<'_>) -> typed::SecurityHookOutputV1 {
        if context.config.len() != 8 {
            return typed::deny(DENY_ERROR);
        }
        let allowed_id = u32::from_le_bytes(context.config[..4].try_into().unwrap());
        let max_bytes = u32::from_le_bytes(context.config[4..].try_into().unwrap());
        let Facts::KCall(request) = &context.facts else {
            return typed::deny(DENY_ERROR);
        };
        let (Some(abi), Some(input)) = (request.abi, request.input) else {
            return typed::deny(DENY_ERROR);
        };
        if request.kcall_id == allowed_id
            && abi.len() == 24
            && input.len() <= max_bytes as usize
            && request.candidate.is_none()
        {
            typed::allow()
        } else {
            typed::deny(DENY_ERROR)
        }
    }

    txplane_security_sdk::borrowed_security_module!(
        check,
        typed::SECURITY_EVENT_KCALL_REQUEST,
        FACT_KCALL_ABI | FACT_KCALL_INPUT
    );
}
