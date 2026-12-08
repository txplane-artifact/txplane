#![no_std]
use txplane_security_sdk::{typed,TypedHookContext};
include!("rule.rs");
fn check(c: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    let Some(p)=c.call_enter_payload() else{return typed::deny(77)};
    if gs_allows(p.entry_id,p.proposed_grant_count,|i| {
        let r=c.call_enter_proposed_grant(i)?;
        let g=r.grant;
        Some([g.source_kind,g.effective_grant_id,g.parent_grant_id,g.object_id,
            g.rights,g.receiver_scope,g.parent_action,g.policy_id,r.object_type_id])
    }) {typed::allow()} else {typed::deny(77)}
}
txplane_security_sdk::typed_security_module!(check);
