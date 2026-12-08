#![no_std]
use txplane_security_sdk::{borrowed::{Context, Facts}, typed};
include!("rule.rs");
fn check(context: &Context<'_>) -> typed::SecurityHookOutputV1 {
    let Facts::Call(call) = &context.facts else { return typed::deny(77) };
    let Some(mut candidates) = call.candidates() else { return typed::deny(77) };
    // The validated descriptor supplies the count; consume each real row once.
    let Some(count) = call.candidate_count() else { return typed::deny(77) };
    if txplane_security_sdk::measurement::StageGuard::<5>::measure(|| gs_allows(call.entry_id, count, |_| {
        let row = candidates.next()??;
        let g = row.grant;
        Some([g.source_kind,g.effective_grant_id,g.parent_grant_id,g.object_id,
              g.rights,g.receiver_scope,g.parent_action,g.policy_id,row.object_type_id])
    })) { typed::allow() } else { typed::deny(77) }
}
txplane_security_sdk::borrowed_security_module!(check, 1, txplane_security_sdk::borrowed::FACT_PROPOSED_GRANTS);
