#![no_std]
use txplane_security_sdk::{typed,TypedHookContext};
include!("rule.rs");
fn check(context:&TypedHookContext)->typed::SecurityHookOutputV1 {
    let Some(p)=context.call_enter_payload() else{return typed::deny(77)};
    if p.ancestor_count>64 {return typed::deny(77)}
    // Validate every row before passing identities to the shared rule core.
    for i in 0..p.ancestor_count {if context.call_enter_ancestor(i).is_none(){return typed::deny(77)}}
    if allows(p.callee_contract_handle,(0..p.ancestor_count).map(|i|context.call_enter_ancestor(i).unwrap().entry_contract_handle)) {
        typed::allow()
    } else {typed::deny(77)}
}
txplane_security_sdk::typed_security_module!(check);
