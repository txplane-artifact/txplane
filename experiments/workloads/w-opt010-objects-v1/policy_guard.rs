//! Each activation checks only its own subtree, including returned frames.
#![no_std]
use txplane_security_sdk::{typed, TypedHookContext};
fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    let Some(stage) = context.effect_stage() else { return typed::deny(77) };
    let mut count = 0;
    for event in stage.event_materials() {
        match context.effect_source_is_in_scope(event.source_frame_id) {
            Some(true) => count += 1,
            Some(false) => {},
            None => return typed::deny(77),
        }
    }
    if (context.header().scope_root_frame_id == 0 && count > 0 && count <= 64)
        || (context.header().scope_root_frame_id != 0 && count == 1) {
        typed::allow()
    } else { typed::deny(77) }
}
txplane_security_sdk::typed_security_module!(check);
