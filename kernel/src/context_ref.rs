// SPDX-License-Identifier: MPL-2.0

//! Invocation-local, typed hook references.
//!
//! The public wire contains no GK address.  Resolution is bound to the current
//! transaction and hook invocation and uses checked row indices.  The inline
//! CALL_ENTER ancestor array and the fixed effect scratch remain implementation
//! storage; admitted consumers address them only through these capabilities.

use kernel_abi::{
    hook::{
        AncestorRefV1, AssetOutflowRecordV1, AssetPolicyEntryV1, CALL_ENTER_MAX_ANCESTORS, ContextRefV1,
        HOOK_HELPER_STATUS_BAD_REFERENCE, HOOK_HELPER_STATUS_OK,
    },
    kernel_module::{
        KERNEL_MODULE_DECISION_OFFSET, KERNEL_MODULE_DECISION_SIZE, KERNEL_MODULE_STACK_OFFSET,
        KERNEL_MODULE_STACK_SIZE,
    },
    layout::shared::POOL_ABI_RESERVATION_BASE,
};

const fn module_stack_top_address() -> u32 {
    POOL_ABI_RESERVATION_BASE
        .wrapping_add(KERNEL_MODULE_STACK_OFFSET)
        .wrapping_add(KERNEL_MODULE_STACK_SIZE)
}

const fn module_decision_address() -> u32 {
    POOL_ABI_RESERVATION_BASE.wrapping_add(KERNEL_MODULE_DECISION_OFFSET)
}

pub const OPAQUE_ANCESTORS: u32 = 0x4352_0001;
pub const OPAQUE_EFFECTS: u32 = 0x4352_0002;
pub const OPAQUE_AUTHORITY: u32 = 0x4352_0003;
pub const OPAQUE_INPUT_VIEW: u32 = 0x4352_0004;
pub const OPAQUE_OUTPUT_VIEW: u32 = 0x4352_0005;

const EMPTY_ANCESTOR: AncestorRefV1 = AncestorRefV1 {
    frame_id: 0,
    subject_id: 0,
    entry_id: 0,
    reserved: 0,
};
const EMPTY_AUTHORITY_POLICY: AssetPolicyEntryV1 = AssetPolicyEntryV1 {
    binding_id: 0,
    asset_event_type: 0,
    max_outflow: 0,
    allowed_recipient_id: 0,
    observed_outflow: 0,
    observed_record_count: 0,
    reserved0: 0,
    reserved1: 0,
};

struct ContextState {
    tx_generation: u32,
    invocation_generation: u32,
    ancestors: [AncestorRefV1; CALL_ENTER_MAX_ANCESTORS],
    authority_policy: AssetPolicyEntryV1,
    authority_policy_present: bool,
    bad_reference_seen: bool,
}

static STATE: gkostd::cell::SingleHartCell<ContextState> = gkostd::cell::SingleHartCell::new(ContextState {
    tx_generation: 0,
    invocation_generation: 0,
    ancestors: [EMPTY_ANCESTOR; CALL_ENTER_MAX_ANCESTORS],
    authority_policy: EMPTY_AUTHORITY_POLICY,
    authority_policy_present: false,
    bad_reference_seen: false,
});

#[inline]
fn next_nonzero(value: u32) -> u32 {
    let next = value.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

/// Starts a new transaction lifetime, scrubs private hook rows, and invalidates
/// every older reference.
///
/// Generation checks make stale capabilities fail closed.  The explicit scrub
/// is still required: kernel-private rows must not retain prior-transaction
/// material in memory that a later bug could accidentally expose.
pub fn begin_transaction() {
    STATE.with_mut(|state| {
        state.tx_generation = next_nonzero(state.tx_generation);
        state.invocation_generation = 0;
        state.ancestors.fill(EMPTY_ANCESTOR);
        state.authority_policy = EMPTY_AUTHORITY_POLICY;
        state.authority_policy_present = false;
        state.bad_reference_seen = false;
    });
}

/// Starts one hook invocation and invalidates refs from the preceding hook.
#[cfg(test)]
pub fn begin_invocation() -> (u32, u32) {
    STATE.with_mut(|state| {
        state.invocation_generation = next_nonzero(state.invocation_generation);
        state.authority_policy_present = false;
        (state.tx_generation, state.invocation_generation)
    })
}

#[cfg(test)]
pub fn write_ancestor(index: u32, row: AncestorRefV1) -> bool {
    if (index as usize) >= CALL_ENTER_MAX_ANCESTORS {
        return false;
    }
    STATE.with_mut(|state| state.ancestors[index as usize] = row);
    true
}

#[cfg(test)]
pub fn set_authority_policy(row: AssetPolicyEntryV1) {
    STATE.with_mut(|state| {
        state.authority_policy = row;
        state.authority_policy_present = true;
    });
}

#[inline]
#[cfg(test)]
pub const fn make_ref(
    kind: u32,
    tx_generation: u32,
    invocation_generation: u32,
    row_count: u32,
    opaque_id: u32,
) -> ContextRefV1 {
    ContextRefV1::new(kind, tx_generation, invocation_generation, row_count, opaque_id)
}

#[inline]
fn current() -> (u32, u32) {
    STATE.with(|state| (state.tx_generation, state.invocation_generation))
}

#[inline]
pub fn permits(reference: ContextRefV1, expected_kind: u32, index: u32, opaque: u32) -> bool {
    let (tx, invocation) = current();
    reference.opaque_id == opaque && reference.permits(expected_kind, tx, invocation, index)
}

pub fn read_ancestor(reference: ContextRefV1, index: u32) -> Option<AncestorRefV1> {
    if !permits(reference, ContextRefV1::KIND_ANCESTORS, index, OPAQUE_ANCESTORS) {
        return None;
    }
    Some(STATE.with(|state| state.ancestors[index as usize]))
}

pub fn read_effect(reference: ContextRefV1, index: u32) -> Option<AssetOutflowRecordV1> {
    if !permits(reference, ContextRefV1::KIND_EFFECTS, index, OPAQUE_EFFECTS) {
        return None;
    }
    let addr =
        AssetOutflowRecordV1::buffer_address().checked_add(index.checked_mul(AssetOutflowRecordV1::BYTE_LEN)?)?;
    Some(AssetOutflowRecordV1 {
        source_frame_id: gkostd::mm::guest::read_u32(addr),
        recipient_id: gkostd::mm::guest::read_u32(addr.wrapping_add(4)),
        amount: gkostd::mm::guest::read_u32(addr.wrapping_add(8)),
        reserved: gkostd::mm::guest::read_u32(addr.wrapping_add(12)),
    })
}

pub fn read_authority(reference: ContextRefV1, index: u32) -> Option<AssetPolicyEntryV1> {
    if !permits(reference, ContextRefV1::KIND_AUTHORITY, index, OPAQUE_AUTHORITY) || index != 0 {
        return None;
    }
    STATE.with(|state| state.authority_policy_present.then_some(state.authority_policy))
}

#[inline]
fn mark_bad_reference() -> u32 {
    STATE.with_mut(|state| state.bad_reference_seen = true);
    HOOK_HELPER_STATUS_BAD_REFERENCE
}

pub fn clear_helper_fault() {
    STATE.with_mut(|state| state.bad_reference_seen = false);
}

pub fn take_helper_fault() -> bool {
    STATE.with_mut(|state| core::mem::take(&mut state.bad_reference_seen))
}

fn read_wire_ref(reference_ptr: u32) -> Option<ContextRefV1> {
    if reference_ptr == 0 || reference_ptr & 3 != 0 {
        return None;
    }
    // ContextRef values may be copied onto the module stack, but never sourced
    // from arbitrary user memory.  The helper therefore accepts only the
    // current hook scratch or the dedicated module stack window.
    let hook_lo = kernel_abi::hook::CallEnterContext::reservation_address();
    let hook_hi = hook_lo.checked_add(core::cmp::max(
        kernel_abi::hook::TxEffectSealContext::BYTE_LEN,
        kernel_abi::hook::ServiceRequestContext::BYTE_LEN,
    ))?;
    let stack_hi = module_stack_top_address();
    let stack_lo = stack_hi.checked_sub(KERNEL_MODULE_STACK_SIZE)?;
    let end = reference_ptr.checked_add(ContextRefV1::BYTE_LEN)?;
    if !((reference_ptr >= hook_lo && end <= hook_hi) || (reference_ptr >= stack_lo && end <= stack_hi)) {
        return None;
    }
    Some(ContextRefV1 {
        kind: gkostd::mm::guest::read_u32(reference_ptr),
        tx_generation: gkostd::mm::guest::read_u32(reference_ptr.wrapping_add(4)),
        invocation_generation: gkostd::mm::guest::read_u32(reference_ptr.wrapping_add(8)),
        row_count: gkostd::mm::guest::read_u32(reference_ptr.wrapping_add(12)),
        opaque_id: gkostd::mm::guest::read_u32(reference_ptr.wrapping_add(16)),
    })
}

fn output_allowed(output_ptr: u32, output_len: u32) -> bool {
    let Some(end) = output_ptr.checked_add(output_len) else {
        return false;
    };
    let stack_hi = module_stack_top_address();
    let Some(stack_lo) = stack_hi.checked_sub(KERNEL_MODULE_STACK_SIZE) else {
        return false;
    };
    let decision_lo = module_decision_address();
    let Some(decision_hi) = decision_lo.checked_add(KERNEL_MODULE_DECISION_SIZE) else {
        return false;
    };
    (output_ptr >= stack_lo && end <= stack_hi) || (output_ptr >= decision_lo && end <= decision_hi)
}

pub fn helper_ref_len(reference_ptr: u32, expected_kind: u32, output_len_ptr: u32) -> u32 {
    let Some(reference) = read_wire_ref(reference_ptr) else {
        return mark_bad_reference();
    };
    let (tx, invocation) = current();
    let identity_ok = ContextRefV1::is_known_kind(expected_kind)
        && reference.kind == expected_kind
        && reference.opaque_id == opaque_for_kind(expected_kind)
        && reference.opaque_id != 0
        && reference.tx_generation == tx
        && reference.invocation_generation == invocation;
    if !identity_ok || !output_allowed(output_len_ptr, size_of::<u32>() as u32) {
        return mark_bad_reference();
    }
    gkostd::mm::guest::write_u32(output_len_ptr, reference.row_count);
    HOOK_HELPER_STATUS_OK
}

pub fn helper_ref_read(reference_ptr: u32, index: u32, expected_kind: u32, output_ptr: u32, output_len: u32) -> u32 {
    let Some(reference) = read_wire_ref(reference_ptr) else {
        return mark_bad_reference();
    };
    if !output_allowed(output_ptr, output_len) {
        return mark_bad_reference();
    }
    let copied = match expected_kind {
        ContextRefV1::KIND_ANCESTORS if output_len == AncestorRefV1::BYTE_LEN => read_ancestor(reference, index)
            .and_then(|row| {
                gkostd::mm::guest::write_words(output_ptr, &[row.frame_id, row.subject_id, row.entry_id, row.reserved])
                    .ok()
            }),
        ContextRefV1::KIND_EFFECTS if output_len == AssetOutflowRecordV1::BYTE_LEN => read_effect(reference, index)
            .and_then(|row| {
                gkostd::mm::guest::write_words(
                    output_ptr,
                    &[row.source_frame_id, row.recipient_id, row.amount, row.reserved],
                )
                .ok()
            }),
        _ => None,
    };
    if copied.is_none() {
        return mark_bad_reference();
    }
    HOOK_HELPER_STATUS_OK
}

pub fn helper_authority_lookup(reference_ptr: u32, index: u32, output_ptr: u32, output_len: u32) -> u32 {
    let Some(reference) = read_wire_ref(reference_ptr) else {
        return mark_bad_reference();
    };
    if output_len != AssetPolicyEntryV1::BYTE_LEN || !output_allowed(output_ptr, output_len) {
        return mark_bad_reference();
    }
    let Some(row) = read_authority(reference, index) else {
        return mark_bad_reference();
    };
    if gkostd::mm::guest::write_words(
        output_ptr,
        &[
            row.binding_id,
            row.asset_event_type,
            row.max_outflow,
            row.allowed_recipient_id,
            row.observed_outflow,
            row.observed_record_count,
            row.reserved0,
            row.reserved1,
        ],
    )
    .is_err()
    {
        return mark_bad_reference();
    }
    HOOK_HELPER_STATUS_OK
}

pub fn helper_observe_effect_writes(output_ptr: u32, output_capacity: u32) -> u64 {
    let range_valid = if output_capacity == 0 {
        output_ptr == 0
    } else {
        output_ptr != 0
            && output_ptr & 3 == 0
            && output_capacity <= kernel_abi::wire::ledger::EFFECT_OBSERVE_MAX_CANDIDATES_V1.div_ceil(8)
            && output_allowed(output_ptr, output_capacity)
    };
    if !range_valid {
        return u64::from(kernel_abi::gate::HCALL_OUT_OF_BOUNDS);
    }
    match crate::hcall::current_design::observe_effect_writes_candidate(output_ptr, output_capacity) {
        Ok(output_len) => (u64::from(output_len) << 32) | u64::from(HOOK_HELPER_STATUS_OK),
        Err(kernel_abi::gate::HCALL_OUT_OF_BOUNDS) => u64::from(kernel_abi::gate::HCALL_OUT_OF_BOUNDS),
        Err(_) => u64::from(mark_bad_reference()),
    }
}

#[inline]
const fn opaque_for_kind(kind: u32) -> u32 {
    match kind {
        ContextRefV1::KIND_ANCESTORS => OPAQUE_ANCESTORS,
        ContextRefV1::KIND_EFFECTS => OPAQUE_EFFECTS,
        ContextRefV1::KIND_AUTHORITY => OPAQUE_AUTHORITY,
        ContextRefV1::KIND_INPUT_VIEW => OPAQUE_INPUT_VIEW,
        ContextRefV1::KIND_OUTPUT_VIEW => OPAQUE_OUTPUT_VIEW,
        _ => 0,
    }
}

#[gkostd::exported_fn]
extern "C" fn hook_helper_ref_len_rust(reference_ptr: u32, expected_kind: u32, output_len_ptr: u32) -> u32 {
    helper_ref_len(reference_ptr, expected_kind, output_len_ptr)
}

#[gkostd::exported_fn]
extern "C" fn hook_helper_ref_read_rust(
    reference_ptr: u32,
    index: u32,
    expected_kind: u32,
    output_ptr: u32,
    output_len: u32,
) -> u32 {
    helper_ref_read(reference_ptr, index, expected_kind, output_ptr, output_len)
}

#[gkostd::exported_fn]
extern "C" fn hook_helper_authority_lookup_rust(
    reference_ptr: u32,
    index: u32,
    output_ptr: u32,
    output_len: u32,
) -> u32 {
    helper_authority_lookup(reference_ptr, index, output_ptr, output_len)
}

#[gkostd::exported_fn]
extern "C" fn hook_helper_observe_effect_writes_rust(output_ptr: u32, output_capacity: u32) -> u64 {
    helper_observe_effect_writes(output_ptr, output_capacity)
}

#[cfg(test)]
pub fn current_for_test() -> (u32, u32) {
    current()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observe_helper_admits_full_bitmap_capacity_before_generation_check() {
        begin_transaction();
        crate::hcall::current_design::end_effect_observe();
        let max_bytes = kernel_abi::wire::ledger::EFFECT_OBSERVE_MAX_CANDIDATES_V1.div_ceil(8);
        assert_eq!(max_bytes, 8);
        let stack_hi = module_stack_top_address();
        let stack_lo = stack_hi - KERNEL_MODULE_STACK_SIZE;
        // An inactive generation deliberately stops before Guest memory or an
        // HCALL. BAD_REFERENCE plus the fault flag proves these real helper
        // calls passed range admission, rather than failing early with OOB.
        for (ptr, capacity) in [
            (stack_lo, max_bytes),
            (stack_hi - max_bytes, max_bytes),
            (stack_hi - 4, 1),
            (stack_hi - 4, 2),
            (stack_hi - 4, 3),
            (stack_hi - 4, 4),
            (module_decision_address(), max_bytes.min(KERNEL_MODULE_DECISION_SIZE)),
            (0, 0),
        ] {
            clear_helper_fault();
            assert_eq!(
                helper_observe_effect_writes(ptr, capacity),
                u64::from(HOOK_HELPER_STATUS_BAD_REFERENCE),
                "valid output range must reach the generation check: ptr={ptr:#x}, capacity={capacity}"
            );
            assert!(take_helper_fault());
        }
    }

    #[test]
    fn observe_helper_rejects_oversize_unaligned_and_outside_outputs() {
        begin_transaction();
        crate::hcall::current_design::end_effect_observe();
        let max_bytes = kernel_abi::wire::ledger::EFFECT_OBSERVE_MAX_CANDIDATES_V1.div_ceil(8);
        let stack_hi = module_stack_top_address();
        let stack_lo = stack_hi - KERNEL_MODULE_STACK_SIZE;
        for (ptr, capacity) in [
            (stack_lo, max_bytes + 1),
            (stack_lo + 1, max_bytes),
            (stack_lo - 4, 4),
            (stack_hi - max_bytes + 4, max_bytes),
            (stack_hi, 1),
            (module_decision_address(), KERNEL_MODULE_DECISION_SIZE + 1),
            (module_decision_address(), KERNEL_MODULE_DECISION_SIZE),
            (0, max_bytes),
            (stack_lo, 0),
            (u32::MAX - 3, 4),
        ] {
            clear_helper_fault();
            assert_eq!(
                helper_observe_effect_writes(ptr, capacity),
                u64::from(kernel_abi::gate::HCALL_OUT_OF_BOUNDS),
                "invalid range must be rejected before generation lookup: ptr={ptr:#x}, capacity={capacity}"
            );
            assert!(!take_helper_fault());
        }
    }

    #[test]
    fn stale_kind_zero_and_bounds_fail_closed() {
        begin_transaction();
        let (tx, invocation) = begin_invocation();
        let good = make_ref(ContextRefV1::KIND_ANCESTORS, tx, invocation, 1, OPAQUE_ANCESTORS);
        assert!(permits(good, ContextRefV1::KIND_ANCESTORS, 0, OPAQUE_ANCESTORS));
        assert!(!permits(good, ContextRefV1::KIND_EFFECTS, 0, OPAQUE_ANCESTORS));
        assert!(!permits(good, ContextRefV1::KIND_ANCESTORS, 1, OPAQUE_ANCESTORS));
        assert!(!permits(
            ContextRefV1::default(),
            ContextRefV1::KIND_ANCESTORS,
            0,
            OPAQUE_ANCESTORS
        ));
        let _ = begin_invocation();
        assert!(!permits(good, ContextRefV1::KIND_ANCESTORS, 0, OPAQUE_ANCESTORS));
        begin_transaction();
        let (next_tx, next_invocation) = begin_invocation();
        assert_ne!(next_tx, tx, "each transaction gets a fresh generation");
        assert_eq!(next_invocation, 1, "invocation generation restarts per tx");
        assert!(!permits(good, ContextRefV1::KIND_ANCESTORS, 0, OPAQUE_ANCESTORS));
    }

    #[test]
    fn transaction_boundary_scrubs_private_hook_overlay() {
        begin_transaction();
        let (tx, invocation) = begin_invocation();
        let ancestor = AncestorRefV1 {
            frame_id: 7,
            subject_id: 8,
            entry_id: 9,
            reserved: 0,
        };
        assert!(write_ancestor(0, ancestor));
        set_authority_policy(AssetPolicyEntryV1 {
            binding_id: 11,
            asset_event_type: 12,
            max_outflow: 13,
            allowed_recipient_id: 14,
            observed_outflow: 15,
            observed_record_count: 16,
            reserved0: 0,
            reserved1: 0,
        });
        let old_ancestor = make_ref(ContextRefV1::KIND_ANCESTORS, tx, invocation, 1, OPAQUE_ANCESTORS);
        let old_authority = make_ref(ContextRefV1::KIND_AUTHORITY, tx, invocation, 1, OPAQUE_AUTHORITY);
        assert_eq!(read_ancestor(old_ancestor, 0), Some(ancestor));
        assert!(read_authority(old_authority, 0).is_some());
        assert!(mark_bad_reference() != HOOK_HELPER_STATUS_OK);

        begin_transaction();
        let (next_tx, next_invocation) = begin_invocation();
        let next_ancestor = make_ref(
            ContextRefV1::KIND_ANCESTORS,
            next_tx,
            next_invocation,
            1,
            OPAQUE_ANCESTORS,
        );
        let next_authority = make_ref(
            ContextRefV1::KIND_AUTHORITY,
            next_tx,
            next_invocation,
            1,
            OPAQUE_AUTHORITY,
        );
        assert_eq!(read_ancestor(next_ancestor, 0), Some(EMPTY_ANCESTOR));
        assert!(read_authority(next_authority, 0).is_none());
        assert!(!take_helper_fault());
        assert!(read_ancestor(old_ancestor, 0).is_none());
        assert!(read_authority(old_authority, 0).is_none());
    }
}
