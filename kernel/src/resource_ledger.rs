// SPDX-License-Identifier: MPL-2.0

//! # SlotState transition SSOT (TxPlane kernel)
//!
//! CrossDomain **child** (paper-aligned, parent suspend deferred until activate so
//! prepare errno paths need not restore the parent):
//!
//! | Event | Child | Parent |
//! |-------|-------|--------|
//! | `rent` success | FREE→PREPARING | (stays RUNNING) |
//! | frame publish + CALL_ENTER Allow | PREPARING→READY | — |
//! | activate + view + ledger bump | READY→RUNNING | RUNNING→SUSPENDED |
//! | R1 RETURN | RUNNING→RELEASING→FREE | SUSPENDED→RUNNING |
//! | candidate abort / R2 | →RELEASING→FREE | (tx halt; no resume) |
//! | root boot | FREE→RUNNING | — |
//! | root end | RUNNING→FINALIZING | — |
//!
//! Edges are checked by the Kernel-private `kernel_abi::slot_lifecycle` adapter.

pub use kernel_abi::resource_ledger::{
    ResourceLedgerV1, ResourceLimitError, SlotStateV1, check_call_limits, check_return_limits,
};
use kernel_abi::{pool_process::POOL_PID_MAX, slot_lifecycle::validate_slot_transition};

const SLOT_CAP: usize = (POOL_PID_MAX as usize) + 1;

static LEDGER: gkostd::cell::SingleHartCell<ResourceLedgerV1> =
    gkostd::cell::SingleHartCell::new(ResourceLedgerV1::empty());
static SLOT_STATE: gkostd::cell::LocalArray<u8, SLOT_CAP> = gkostd::cell::LocalArray::new([0; SLOT_CAP]);

#[inline]
fn load_ledger() -> ResourceLedgerV1 {
    LEDGER.get()
}

#[inline]
fn store_ledger(l: ResourceLedgerV1) {
    LEDGER.set(l);
}

/// Boot: root pid becomes RUNNING; frames/slots start at 1.
pub fn init_root(root_pid: u32) {
    let mut l = ResourceLedgerV1::empty();
    l.frames_allocated = 1;
    l.slots_in_use = 1;
    l.active_depth = 0;
    store_ledger(l);
    set_state(root_pid, SlotStateV1::Running);
}

#[inline]
pub fn state_of(pid: u32) -> SlotStateV1 {
    if pid as usize >= SLOT_CAP {
        return SlotStateV1::Free;
    }
    stored_state(pid).unwrap_or(SlotStateV1::Free)
}

#[inline]
fn stored_state(pid: u32) -> Option<SlotStateV1> {
    let v = SLOT_STATE.get(pid as usize);
    SlotStateV1::from_u8(v)
}

/// Write a legal slot state transition or fail closed before mutating state.
///
/// This enforces the T3-R1 state machine in release-lto too. The selected
/// Stable V1 bytes remain shared; only the Kernel-local transition admission is
/// implemented by `kernel_abi::slot_lifecycle`.
#[inline]
pub fn set_state(pid: u32, state: SlotStateV1) {
    if pid == 0 || (pid as usize) >= SLOT_CAP {
        crate::gate_error::terminate_internal(
            crate::gate_error::exit::RESOURCE_LIMIT,
            "PERF_TRACE_GK event=resource_slot_pid_invalid stage=GK·trap\n",
        );
    }
    let Some(prev) = stored_state(pid) else {
        crate::gate_error::terminate_internal(
            crate::gate_error::exit::RESOURCE_LIMIT,
            "PERF_TRACE_GK event=resource_slot_state_invalid stage=GK·trap\n",
        );
    };
    if validate_slot_transition(pid, prev, state).is_err() {
        crate::gate_error::terminate_internal(
            crate::gate_error::exit::RESOURCE_LIMIT,
            "PERF_TRACE_GK event=resource_slot_transition_invalid stage=GK·trap\n",
        );
    }
    SLOT_STATE.set(pid as usize, state as u8);
}

/// After CrossDomain `rent`: child FREE→PREPARING (pre-frame).
#[inline]
pub fn on_child_preparing(child_pid: u32) {
    set_state(child_pid, SlotStateV1::Preparing);
}

/// After frame publish + CALL_ENTER Allow: child PREPARING→READY.
#[inline]
pub fn on_candidate_ready(child_pid: u32) {
    set_state(child_pid, SlotStateV1::Ready);
}

/// Pre-CALL gate (CrossDomain always rents a new slot).
pub fn check_before_call(args_len: u32, ret_cap: u32) -> Result<(), ResourceLimitError> {
    let mut l = load_ledger();
    // Sync depth from OPRS (authority for active_depth).
    l.active_depth = crate::boot::oprs::depth();
    check_call_limits(&l, args_len, ret_cap, true)
}

/// After args staged: account CALL copy bytes.
pub fn on_call_args_copied(args_len: u32) {
    let mut l = load_ledger();
    l.copied_bytes = l.copied_bytes.checked_add(args_len).expect("CALL copy preflight");
    l.last_call_data_bytes = args_len;
    store_ledger(l);
}

/// Child READY→RUNNING; parent RUNNING→SUSPENDED; bump frames/slots.
pub fn on_cross_domain_activated(parent_pid: u32, child_pid: u32) {
    let mut l = load_ledger();
    l.frames_allocated = l.frames_allocated.saturating_add(1);
    l.slots_in_use = l.slots_in_use.saturating_add(1);
    // Child CONTEXT will bump OPRS immediately after; mirror post-enter depth.
    l.active_depth = crate::boot::oprs::depth().saturating_add(1);
    store_ledger(l);
    set_state(parent_pid, SlotStateV1::Suspended);
    set_state(child_pid, SlotStateV1::Running);
}

/// Pre-RETURN copy accounting check.
pub fn check_before_return(result_len: u32) -> Result<(), ResourceLimitError> {
    check_return_limits(&load_ledger(), result_len)
}

/// Root result passed to the canonical EFFECT staging copy (no capacity charge).
pub fn on_root_result_copied(result_len: u32) {
    let mut l = load_ledger();
    l.copied_bytes = l
        .copied_bytes
        .checked_add(result_len)
        .expect("root RETURN copy preflight");
    l.return_bytes = l
        .return_bytes
        .checked_add(result_len)
        .expect("root RETURN byte accounting");
    store_ledger(l);
}

/// Child returning: RELEASING → FREE; parent RUNNING; account return bytes.
pub fn on_child_return(parent_pid: u32, child_pid: u32, result_len: u32) {
    set_state(child_pid, SlotStateV1::Releasing);
    let mut l = load_ledger();
    l.copied_bytes = l.copied_bytes.checked_add(result_len).expect("RETURN copy preflight");
    l.return_bytes = l.return_bytes.checked_add(result_len).expect("RETURN byte accounting");
    l.slots_in_use = l.slots_in_use.saturating_sub(1);
    l.active_depth = crate::boot::oprs::depth().saturating_sub(1);
    store_ledger(l);
    set_state(child_pid, SlotStateV1::Free);
    set_state(parent_pid, SlotStateV1::Running);
}

/// Test-only zero of ledger + SlotState (wave K commit tests).
#[cfg(test)]
pub fn reset_for_test() {
    LEDGER.set(ResourceLedgerV1::empty());
    for pid in 0..SLOT_CAP {
        SLOT_STATE.set(pid, 0);
    }
}

/// Root entering FINALIZING (success halt).
pub fn on_root_finalizing(root_pid: u32) {
    set_state(root_pid, SlotStateV1::Finalizing);
    let mut l = load_ledger();
    l.active_depth = 0;
    store_ledger(l);
}

#[inline]
pub fn limit_fail_line(err: ResourceLimitError) -> &'static str {
    match err {
        ResourceLimitError::CallDepth => "PERF_TRACE_GK event=resource_depth stage=GK·trap\n",
        ResourceLimitError::Frames => "PERF_TRACE_GK event=resource_frames stage=GK·trap\n",
        ResourceLimitError::Slots => "PERF_TRACE_GK event=resource_slots stage=GK·trap\n",
        ResourceLimitError::CallDataBytes => "PERF_TRACE_GK event=resource_call_data stage=GK·trap\n",
        ResourceLimitError::ReturnBytes => "PERF_TRACE_GK event=resource_return stage=GK·trap\n",
        ResourceLimitError::CopiedBytes => "PERF_TRACE_GK event=resource_copied stage=GK·trap\n",
    }
}

#[cfg(test)]
mod tests {
    use kernel_abi::resource_ledger::{MAX_CALL_DATA_BYTES, MAX_COPIED_BYTES, MAX_RETURN_BYTES};

    use super::*;

    #[test]
    fn l02_child_transfers_charge_once_and_unused_return_capacity_is_free() {
        reset_for_test();
        init_root(1);
        for _ in 0..32 {
            check_before_call(MAX_CALL_DATA_BYTES, MAX_RETURN_BYTES).unwrap();
            on_child_preparing(2);
            on_candidate_ready(2);
            on_call_args_copied(MAX_CALL_DATA_BYTES);
            on_cross_domain_activated(1, 2);
            check_before_return(MAX_RETURN_BYTES).unwrap();
            on_child_return(1, 2, MAX_RETURN_BYTES);
        }
        let full = load_ledger();
        assert_eq!(full.copied_bytes, MAX_COPIED_BYTES);
        assert_eq!(full.return_bytes, MAX_COPIED_BYTES / 2);
        assert_eq!(full.frames_allocated, 33);
        assert_eq!(full.slots_in_use, 1);
        assert_eq!(check_before_call(1, 0), Err(ResourceLimitError::CopiedBytes));
        assert_eq!(check_before_return(1), Err(ResourceLimitError::CopiedBytes));
        assert_eq!(load_ledger(), full, "rejected transfers must not alter counters");
        check_before_return(0).unwrap();
        on_root_result_copied(0);
        assert_eq!(load_ledger(), full);

        reset_for_test();
        init_root(1);
        check_before_call(12, MAX_RETURN_BYTES).unwrap();
        assert_eq!(load_ledger().copied_bytes, 0, "ret_cap is only a reservation");
        on_call_args_copied(12);
        assert_eq!(load_ledger().copied_bytes, 12);
        reset_for_test();
    }

    #[test]
    fn l02_root_return_is_charged_and_failed_preflight_leaves_ledger_unchanged() {
        reset_for_test();
        init_root(1);
        let mut near = load_ledger();
        near.copied_bytes = MAX_COPIED_BYTES - MAX_RETURN_BYTES;
        store_ledger(near);
        check_before_return(MAX_RETURN_BYTES).unwrap();
        on_root_result_copied(MAX_RETURN_BYTES);
        assert_eq!(load_ledger().copied_bytes, MAX_COPIED_BYTES);
        assert_eq!(load_ledger().return_bytes, MAX_RETURN_BYTES);
        let full = load_ledger();
        assert_eq!(check_before_return(1), Err(ResourceLimitError::CopiedBytes));
        assert_eq!(load_ledger(), full);

        let mut overflow = full;
        overflow.copied_bytes = u32::MAX;
        store_ledger(overflow);
        assert_eq!(check_before_call(1, 0), Err(ResourceLimitError::CopiedBytes));
        assert_eq!(check_before_return(1), Err(ResourceLimitError::CopiedBytes));
        assert_eq!(load_ledger(), overflow);
        reset_for_test();
        init_root(1);
        assert_eq!(load_ledger().copied_bytes, 0);
        assert_eq!(load_ledger().return_bytes, 0);
        assert_eq!(
            check_before_call(MAX_CALL_DATA_BYTES + 1, 0),
            Err(ResourceLimitError::CallDataBytes)
        );
        assert_eq!(
            check_before_call(0, MAX_RETURN_BYTES + 1),
            Err(ResourceLimitError::ReturnBytes)
        );
        assert_eq!(
            check_before_return(MAX_RETURN_BYTES + 1),
            Err(ResourceLimitError::ReturnBytes)
        );
        reset_for_test();
    }
}
