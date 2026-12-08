#![no_std]
use txplane_security_sdk::{borrowed::{ArgumentSegment, Context, Facts}, typed};
include!("rule.rs");
fn check(context: &Context<'_>) -> typed::SecurityHookOutputV1 {
    let Facts::Call(call) = &context.facts else { return typed::deny(77) };
    let Some(args) = &call.arguments else { return typed::deny(77) };
    let mut segments = args.segments();
    // Exact fixture ABI: one normalized object slot then contiguous ordinary
    // arguments. Borrow the suffix directly; never materialize logical zeros.
    if !matches!(segments.next(), Some(ArgumentSegment::Zeros(24))) { return typed::deny(77) }
    let Some(ArgumentSegment::Bytes(payload)) = segments.next() else { return typed::deny(77) };
    if segments.next().is_some() { return typed::deny(77) }
    if txplane_security_sdk::measurement::StageGuard::<5>::measure(|| synthetic_guard(payload)) { typed::allow() } else { typed::deny(77) }
}
txplane_security_sdk::borrowed_security_module!(check, 1, txplane_security_sdk::borrowed::FACT_ARGUMENTS);
