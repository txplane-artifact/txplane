#![no_std]
include!("../../../fixture_codes.rs");
use t9_validation_contracts::{CALLER_CONTRACT, CALLER_DOMAIN, CALLER_ENTRY, MAX_ANCESTORS};
use txplane_security_sdk::{typed, TypedHookContext};

fn evaluate(context: &TypedHookContext) -> Option<bool> {
    let payload = context.call_enter_payload()?;
    if payload.ancestor_count == 0 || payload.ancestor_count > MAX_ANCESTORS {
        return None;
    }
    let config = t9_validation_contracts::Topology::decode(context.config_bytes()?).ok()?;
    let parent = context.call_enter_ancestor(0)?;
    if payload.ancestor_count + 1 > config.max_depth
        || parent.domain_id != payload.source_domain_id
        || (config.mask & CALLER_CONTRACT != 0
            && payload.caller_contract_handle != config.caller_contract)
        || (config.mask & CALLER_ENTRY != 0
            && (parent.entry_contract_handle != config.caller_contract
                || parent.entry_id != config.caller_entry))
        || (config.mask & CALLER_DOMAIN != 0 && payload.source_domain_id != config.caller_domain)
    {
        return Some(false);
    }
    // Consume every row through the authoritative helper, without a large stack copy.
    let mut ancestor_found = false;
    for index in 0..payload.ancestor_count {
        let a = context.call_enter_ancestor(index)?;
        ancestor_found |= a.entry_contract_handle == config.ancestor_contract
            && a.entry_id == config.ancestor_entry;
    }
    Some(ancestor_found)
}
fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    if evaluate(context) == Some(true) {
        typed::allow()
    } else {
        typed::deny(GuardError::PolicyDenied as u32)
    }
}
txplane_security_sdk::typed_security_module!(check);
