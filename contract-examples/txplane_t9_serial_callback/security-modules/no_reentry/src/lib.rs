#![no_std]
include!("../../../fixture_codes.rs");
use t9_validation_contracts::{Frame, MAX_ANCESTORS};
use txplane_security_sdk::{typed, TypedHookContext};

fn evaluate(context: &TypedHookContext) -> Option<bool> {
    let payload = context.call_enter_payload()?;
    if payload.ancestor_count > MAX_ANCESTORS {
        return None;
    }
    let scope = t9_validation_contracts::Scope::decode(context.config_bytes()?).ok()?;
    let target = Frame {
        contract: payload.callee_contract_handle,
        entry: payload.entry_id,
        domain: payload.destination_domain_id,
    };
    // Stream trusted rows: a 64-row copy exceeds the production 1 KiB stack.
    for index in 0..payload.ancestor_count {
        let a = context.call_enter_ancestor(index)?;
        let row = Frame {
            contract: a.entry_contract_handle,
            entry: a.entry_id,
            domain: a.domain_id,
        };
        if !t9_validation_contracts::no_reentry(scope, target, &[row]) {
            return Some(false);
        }
    }
    Some(true)
}
fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    if evaluate(context) == Some(true) {
        typed::allow()
    } else {
        typed::deny(GuardError::PolicyDenied as u32)
    }
}
txplane_security_sdk::typed_security_module!(check);
