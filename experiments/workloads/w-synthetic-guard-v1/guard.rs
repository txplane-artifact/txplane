#![no_std]
use txplane_security_sdk::{typed,TypedHookContext};
include!("rule.rs");
fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    let Some(args)=context.call_enter_arguments() else {return typed::deny(77)};
    if args.len()<24 || args[..24].iter().any(|&b|b!=0) {return typed::deny(77)}
    if synthetic_guard(&args[24..]) {typed::allow()} else {typed::deny(77)}
}
txplane_security_sdk::typed_security_module!(check);
