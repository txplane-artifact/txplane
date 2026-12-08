#![no_std]
use txplane_security_sdk::{typed, TypedHookContext};

// A fixture policy for documented Depth2 (N=3, D=2). The later B Frame has
// the same contract/domain but cannot replace Frame 1 as the effect source.
// Keep policy validation separate from ABI decoding so the bounded module
// proof can summarize the call instead of merging both control-flow graphs.
#[inline(never)]
fn valid_lineage(context: &TypedHookContext, update_type: u32, create_type: u32, expected_epochs: &[(u32, u32)]) -> Option<()> {
    let payload = context.effect_check_payload()?;
    if payload.frame_history_count != 4
        || payload.grant_history_count != 3
        || context.header().scope_root_frame_id != typed::FRAME_ID_ROOT
    {
        return None;
    }
    let history = [
        context.effect_frame_history(0)?,
        context.effect_frame_history(1)?,
        context.effect_frame_history(2)?,
        context.effect_frame_history(3)?,
    ];
    let [root, old, _, later] = history;
    for (frame, row) in history.iter().enumerate() {
        if row.final_state != 1 || (frame != 0 && row.parent_frame_id != 0) {
            return None;
        }
    }
    if root.parent_frame_id != u32::MAX
        || old.entry_id != 1
        || later.entry_id != 0
        || old.entry_contract_handle != later.entry_contract_handle
        || old.domain_id != later.domain_id
    {
        return None;
    }
    // This fixed fixture is the complete four-frame star rooted at Frame 0.
    // The checked root scope, root sentinel and three parent links prove the
    // same subtree membership as the SDK's general ancestry walk for every
    // source below (0 or 1). Decode each row once instead of reparsing the
    // whole projection for every epoch/event. Reject any other topology.
    let effect = context.effect_stage()?;
    if effect.header.object_material_count != 2 || effect.header.event_material_count != 2 {
        return None;
    }
    let update = effect
        .object_materials()
        .find(|o| o.operation == typed::effect::LEDGER_UPDATE)?;
    if update.object_type_id != update_type || update.logical_length != 4096 {
        return None;
    }
    let mut epochs = effect.epochs_of(&update);
    for &(grant, source) in expected_epochs {
        let epoch = epochs.next()?;
        if epoch.grant_id != grant || epoch.source_frame_id != source {
            return None;
        }
    }
    if epochs.next().is_some() {
        return None;
    }
    let create = effect
        .object_materials()
        .find(|o| o.operation == typed::effect::LEDGER_CREATE)?;
    if create.object_type_id != create_type || create.logical_length != 19 {
        return None;
    }
    let mut events = effect.event_materials();
    for (source, handle) in [
        (1, old.entry_contract_handle),
        (0, root.entry_contract_handle),
    ] {
        let event = events.next()?;
        if event.source_frame_id != source || event.emitter_contract_handle != handle {
            return None;
        }
    }
    Some(())
}

#[inline(never)]
fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    // Both configurations first consume and validate the SAME historical input.
    // Malformed attribution has a distinct failure, never the intended DENY77.
    if context.config_bytes().map(|c| c.len()) != Some(12) {
        return typed::deny(79);
    }
    let (Some(update_type), Some(create_type)) = (context.config_u32(4), context.config_u32(8)) else {
        return typed::deny(79);
    };
    if update_type < 0x8000_0000 || create_type < 0x8000_0000 || update_type == create_type
        || valid_lineage(context, update_type, create_type, &[(1, 1)]).is_none() {
        return typed::deny(79);
    }
    match context.config_u32(0) {
        Some(1) => typed::allow(),
        Some(0) => typed::deny(77),
        _ => typed::deny(79),
    }
}

#[cfg(not(test))]
mod abi {
    txplane_security_sdk::typed_security_module!(super::check);
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn input() -> Vec<u8> {
        // Real frozen Depth2 (N=3, D=2) final hook input; config memory is
        // deliberately not dereferenced by these historical-validation tests.
        include_str!("Depth2-N3-D2-input.hex")
            .trim()
            .as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }
    fn word(bytes: &[u8], at: usize) -> usize {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
    }
    fn valid(bytes: &[u8]) -> bool {
        let helpers = typed::SecurityModuleHelperTableV2::canonical().to_le_bytes();
        let context = unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) };
        context.is_some_and(|context| valid_lineage(&context, 7, 7, &[(0, 0), (1, 1), (0, 0)]).is_some())
    }
    #[test]
    fn real_old_lineage_passes_policy_validation() {
        assert!(valid(&input()));
    }
    #[test]
    fn later_same_contract_frame_cannot_replace_old_update_or_event() {
        for event in [false, true] {
            let mut bytes = input();
            let payload = word(&bytes, 16);
            let effect = word(&bytes, payload);
            let at = if event {
                effect + word(&bytes, effect + 32)
            } else {
                effect + word(&bytes, effect + 16) + 8 + 4
            };
            bytes[at..at + 4].copy_from_slice(&3u32.to_le_bytes());
            assert!(!valid(&bytes));
        }
    }
    #[test]
    fn policy_cannot_finalize_before_later_b_returns() {
        let mut bytes = input();
        let payload = word(&bytes, 16);
        let history = word(&bytes, payload + 8);
        let at = history + 3 * 20 + 16;
        bytes[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
        assert!(!valid(&bytes));
    }
    #[test]
    fn fixed_scope_cannot_authorize_a_parent_effect_from_a_child_binding() {
        assert!(valid(&input()));
        for scope in [1u32, 2, 3, 4, u32::MAX] {
            let mut bytes = input();
            bytes[12..16].copy_from_slice(&scope.to_le_bytes());
            assert!(!valid(&bytes));
        }
    }
    #[test]
    fn fixed_scope_requires_the_complete_returned_star() {
        for frame in 0..4 {
            for parent in [0u32, 1, 2, 3, 4, u32::MAX] {
                let mut bytes = input();
                let payload = word(&bytes, 16);
                let history = word(&bytes, payload + 8);
                let at = history + frame * 20;
                bytes[at..at + 4].copy_from_slice(&parent.to_le_bytes());
                assert_eq!(
                    valid(&bytes),
                    parent == if frame == 0 { u32::MAX } else { 0 }
                );
            }
            let mut bytes = input();
            let payload = word(&bytes, 16);
            let history = word(&bytes, payload + 8);
            let at = history + frame * 20 + 16;
            bytes[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
            assert!(!valid(&bytes));
        }
    }
}
