#![no_std]

use txplane_security_sdk::{typed, TypedHookContext};

const CONFIG_MAGIC: u32 = 0x3443_4553; // "SEC4" as little-endian bytes.
const CONFIG_VERSION: u32 = 1;
const CONFIG_LEN: usize = 20;
const DENY_ERROR: u32 = 0x8401;

fn config_is_frozen(context: &TypedHookContext) -> bool {
    context.config_bytes().map(|bytes| bytes.len()) == Some(CONFIG_LEN)
        && context.config_u32(0) == Some(CONFIG_MAGIC)
        && context.config_u32(4) == Some(CONFIG_VERSION)
}

fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    if !config_is_frozen(context) {
        return typed::deny(DENY_ERROR);
    }

    let allowed = match context.header().event_kind {
        typed::SECURITY_EVENT_CALL_ENTER => context.call_enter_payload().is_some(),
        typed::SECURITY_EVENT_KCALL_REQUEST => {
            let Some(request) = context.kcall_request_payload() else {
                return typed::deny(DENY_ERROR);
            };
            let Some(input) = context.kcall_request_input() else {
                return typed::deny(DENY_ERROR);
            };
            let Some(candidate) = context.kcall_request_candidate() else {
                return typed::deny(DENY_ERROR);
            };
            request.kcall_id == context.config_u32(8).unwrap_or(0)
                && input.len() <= context.config_u32(12).unwrap_or(0) as usize
                && candidate.is_empty()
        }
        typed::SECURITY_EVENT_TX_EFFECT_CHECK => {
            let Some(effect) = context.effect_stage() else {
                return typed::deny(DENY_ERROR);
            };
            // Fib has no object writes, so the canonical frozen bitmap is empty.
            // This still crosses the real a2 trampoline and HCALL path while
            // avoiding any fabricated output storage.
            let mut observed = [];
            effect.header.event_material_count <= context.config_u32(16).unwrap_or(0)
                && context.observe_effect_writes(&mut observed).is_ok()
        }
        _ => false,
    };

    if allowed {
        typed::allow()
    } else {
        typed::deny(DENY_ERROR)
    }
}

txplane_security_sdk::typed_security_module!(check);
