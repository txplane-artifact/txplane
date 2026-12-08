//! Suite 4 typed-effect allow-list used by the T9 composition fixture.
//!
//! Config V1 is little-endian u32 words:
//! `[version=1, row_count, max_events, object_id, operation, ...]`.
//! Every staged object material must match one configured pair. The config is
//! an upper-bound commitment: an allowed row need not appear in every path.
#![no_std]

include!("../../../fixture_codes.rs");
use txplane_security_sdk::{typed, TypedHookContext};

const CONFIG_VERSION_V1: u32 = 1;
const CONFIG_HEADER_BYTES: usize = 3 * core::mem::size_of::<u32>();
const CONFIG_ROW_BYTES: usize = 2 * core::mem::size_of::<u32>();
const MAX_COMMITMENT_ROWS: u32 = 32;
const KCALL_EVENT: u32 = 4;
const EVENT_TYPE_RESERVED_BY_PROFILE: u32 = 16;

enum Evaluation {
    Allow,
    Invalid,
    EventLimit,
    ObjectMismatch,
}

fn evaluate(context: &TypedHookContext) -> Evaluation {
    let Some(bytes) = context.config_bytes() else {
        return Evaluation::Invalid;
    };
    let Some(version) = context.config_u32(0) else {
        return Evaluation::Invalid;
    };
    if version != CONFIG_VERSION_V1 {
        return Evaluation::Invalid;
    }
    let Some(row_count) = context.config_u32(4) else {
        return Evaluation::Invalid;
    };
    let Some(max_events) = context.config_u32(8) else {
        return Evaluation::Invalid;
    };
    if row_count > MAX_COMMITMENT_ROWS
        || bytes.len() != CONFIG_HEADER_BYTES + row_count as usize * CONFIG_ROW_BYTES
    {
        return Evaluation::Invalid;
    }

    let Some(effect) = context.effect_stage() else {
        return Evaluation::Invalid;
    };
    // Call the production helper twice for the same frozen candidate. The
    // Kernel caches one physical HCALL per stage; both helper results must agree.
    let mut first_observation = [0u8; 3];
    let mut second_observation = [0u8; 3];
    let Ok(first_len) = context.observe_effect_writes(&mut first_observation) else {
        return Evaluation::Invalid;
    };
    let Ok(second_len) = context.observe_effect_writes(&mut second_observation) else {
        return Evaluation::Invalid;
    };
    if first_len != second_len || first_observation[..first_len] != second_observation[..second_len]
    {
        return Evaluation::Invalid;
    }
    // `event_material_count` covers the whole transaction. An entry binding
    // may only constrain the subtree rooted at its trusted ScopeRootFrameID,
    // so count Kernel-attributed event rows after validating FrameHistory.
    let mut scoped_event_count = 0u32;
    for event in effect.event_materials() {
        let Some(in_scope) = context.effect_source_is_in_scope(event.source_frame_id) else {
            return Evaluation::Invalid;
        };
        if in_scope {
            let Some(next) = scoped_event_count.checked_add(1) else {
                return Evaluation::Invalid;
            };
            scoped_event_count = next;
            if scoped_event_count > max_events {
                return Evaluation::EventLimit;
            }
        }
    }
    for material in effect.object_materials() {
        let mut matched = false;
        for index in 0..row_count {
            let offset = CONFIG_HEADER_BYTES + index as usize * CONFIG_ROW_BYTES;
            let Some(object_id) = context.config_u32(offset) else {
                return Evaluation::Invalid;
            };
            let Some(operation) = context.config_u32(offset + 4) else {
                return Evaluation::Invalid;
            };
            if object_id == material.object_id && operation == material.operation {
                matched = true;
                break;
            }
        }
        if !matched {
            return Evaluation::ObjectMismatch;
        }
    }
    Evaluation::Allow
}

fn check(context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    if context.header().event_kind == typed::SECURITY_EVENT_KCALL_REQUEST {
        // The same admitted image may guard EVENT before its Kernel handler.
        // This Profile binding has no entry-local effect config. Read the
        // validated, Kernel-copied request instead of a naked guest pointer.
        let Some(request) = context.kcall_request_payload() else {
            return typed::deny(GuardError::PolicyDenied as u32);
        };
        let Some(input) = context.kcall_request_input() else {
            return typed::deny(GuardError::PolicyDenied as u32);
        };
        if request.kcall_id != KCALL_EVENT || input.len() < 12 {
            return typed::deny(GuardError::PolicyDenied as u32);
        }
        let event_type = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
        return if event_type == EVENT_TYPE_RESERVED_BY_PROFILE {
            typed::deny(GuardError::PolicyDenied as u32)
        } else {
            typed::allow()
        };
    }
    match evaluate(context) {
        Evaluation::Allow => typed::allow(),
        Evaluation::Invalid => typed::deny(GuardError::EffectCommitmentDenied as u32),
        Evaluation::EventLimit => typed::deny(GuardError::EffectCommitmentEventLimit as u32),
        Evaluation::ObjectMismatch => {
            typed::deny(GuardError::EffectCommitmentObjectMismatch as u32)
        }
    }
}

txplane_security_sdk::typed_security_module!(check);
