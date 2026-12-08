//! Stable V1 reads the actual object type only from the kernel's Security V3 typed projection.
#![no_std]
include!("../../../fixture_codes.rs");
use txplane_security_sdk::TypedHookContext;
use txplane_security_sdk::typed;

enum Evaluation {
    Allow,
    ShapeDeny,
    TypeFactUnavailable,
    TypeMismatch,
}

/// Neither guest arguments nor a test ObjectID table can replace the authoritative host type.
fn candidate_object_type(
    context: &TypedHookContext,
    _grant: &typed::ProposedGrantViewV1,
    index: u32,
) -> Option<u32> {
    // Actual type is supplied only by the admitted V3 CALL_ENTER envelope.
    Some(context.call_enter_proposed_grant(index)?.object_type_id)
}

fn evaluate(context: &TypedHookContext) -> Option<Evaluation> {
    let bytes = context.config_bytes()?;
    let version = context.config_u32(0)?;
    let count = context.config_u32(4)?;
    let row_words = match version {
        1 => 1usize,
        2 => 2usize,
        _ => return None,
    };
    if count > 32 || bytes.len() != 8 + count as usize * row_words * 4 {
        return None;
    }
    let call = context.call_enter_payload()?;
    if call.proposed_grant_count != count {
        return Some(Evaluation::ShapeDeny);
    }
    for index in 0..count {
        let row = 8 + index as usize * row_words * 4;
        let (expected_type, allowed) = if version == 2 {
            (Some(context.config_u32(row)?), context.config_u32(row + 4)?)
        } else {
            (None, context.config_u32(row)?)
        };
        let grant = context.call_enter_proposed_grant(index)?;
        let grant = grant.grant;
        // READ=1, WRITE=2. Empty or unknown rights are never accepted.
        if allowed == 0 || allowed & !3 != 0 || grant.rights == 0 || grant.rights & !allowed != 0 {
            return Some(Evaluation::ShapeDeny);
        }
        if let Some(expected) = expected_type {
            if expected == 0 {
                return None;
            }
            let Some(actual) = candidate_object_type(context, &grant, index) else {
                return Some(Evaluation::TypeFactUnavailable);
            };
            if actual != expected {
                return Some(Evaluation::TypeMismatch);
            }
        }
    }
    Some(Evaluation::Allow)
}
fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    match evaluate(context) {
        Some(Evaluation::Allow) => typed::allow(),
        Some(Evaluation::TypeFactUnavailable) => {
            typed::deny(GuardError::GrantTypeFactUnavailable as u32)
        }
        Some(Evaluation::TypeMismatch) => typed::deny(GuardError::GrantTypeMismatch as u32),
        _ => typed::deny(GuardError::GrantShapeDenied as u32),
    }
}
txplane_security_sdk::typed_security_module!(check);
