// SPDX-License-Identifier: MPL-2.0

//! CrossDomain candidate-frame abort (T3-6 / T3 §6).
//!
//! Before the child obtains user control (`HCALL_CONTEXT`), any failure must:
//! 1. leave the child slot `FREE` (bitmap + SlotState),
//! 2. mark a published candidate frame `FAILED` (or never publish one),
//! 3. scrub any half-installed User MemoryView,
//! 4. not bump ResourceLedger activation counters,
//! 5. terminate the transaction (paper: no parent resume).
//!
//! [`call_enter_hook`] is the CALL_ENTER hang-point (T57 7a dispatcher + NoReentry).

use kernel_abi::{gate::is_assigned_frame_id, resource_ledger::SlotStateV1};

use crate::hook::CallEnterDecision;

/// Why a candidate activation was aborted (observability / tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CandidateAbortReason {
    /// FrameTable publish failed (no FrameID bound).
    FramePublish = 1,
    /// CALL_ENTER denied by the active security policy.
    #[cfg(test)]
    CallEnterDeny = 2,
    /// PMP / slot activate failed.
    Activate = 3,
    /// User MemoryView bring-up failed.
    MemoryView = 4,
    /// Pre-frame prepare (materialize / stage) failed — slot rented only.
    /// Orch paths use [`abort_pre_frame`] + errno return; exit code reserved for halt.
    #[cfg(test)]
    PreFrame = 6,
    /// Object-slot Grant bound / mint / publish failed after CALL_ENTER.
    GrantPrepare = 7,
    /// The admitted target image did not expose the requested entry after load.
    #[cfg(test)]
    EntryResolve = 8,
    /// The frozen ContractTable binding changed or became unreadable after load.
    BindingRecheck = 9,
}

impl CandidateAbortReason {
    #[inline]
    pub const fn perf_line(self) -> &'static str {
        match self {
            Self::FramePublish => "PERF_TRACE_GK event=candidate_abort_frame stage=GK·trap\n",
            #[cfg(test)]
            Self::CallEnterDeny => "PERF_TRACE_GK event=candidate_abort_call_enter stage=GK·trap\n",
            Self::Activate => "PERF_TRACE_GK event=candidate_abort_activate stage=GK·trap\n",
            Self::MemoryView => "PERF_TRACE_GK event=candidate_abort_view stage=GK·trap\n",
            #[cfg(test)]
            Self::PreFrame => "PERF_TRACE_GK event=candidate_abort_pre_frame stage=GK·trap\n",
            Self::GrantPrepare => "PERF_TRACE_GK event=candidate_abort_grant_prepare stage=GK·trap\n",
            #[cfg(test)]
            Self::EntryResolve => "PERF_TRACE_GK event=candidate_abort_entry_resolve stage=GK·trap\n",
            Self::BindingRecheck => "PERF_TRACE_GK event=candidate_abort_binding_recheck stage=GK·trap\n",
        }
    }

    #[inline]
    pub const fn exit_status(self) -> i32 {
        use crate::gate_error::exit;
        match self {
            Self::FramePublish => exit::FRAME_ANCESTRY,
            #[cfg(test)]
            Self::CallEnterDeny => exit::CALL_ENTER_DENY,
            Self::Activate => exit::ACTIVATE_FAIL,
            Self::MemoryView => exit::MEMORY_HCALL,
            #[cfg(test)]
            Self::PreFrame => exit::CANDIDATE_PREPARE,
            Self::GrantPrepare => exit::CANDIDATE_PREPARE,
            #[cfg(test)]
            Self::EntryResolve => exit::UNKNOWN_ENTRY,
            Self::BindingRecheck => exit::ENTRY_ABI,
        }
    }
}

/// TP7 CALL_ENTER after candidate frame bind, before CONTEXT.
///
/// Unbound entries stay Allow; bound `NoReentry` DENY walks FrameTable ancestors
/// for the same `<SubjectID, EntryID>`.
#[inline]
pub fn call_enter_hook(
    parent_pid: u32,
    child_pid: u32,
    plan: &crate::entry_abi::RuntimeEntryPlan,
) -> CallEnterDecision {
    crate::hook::dispatch_call_enter(parent_pid, child_pid, plan)
}

/// Release a rented slot that never received a FrameID (orch prepare failures).
#[inline]
pub fn abort_pre_frame(child_pid: u32) {
    crate::frame_table::discard_cross_domain_candidate();
    super::orch_trap::discard_pinned_call_args();
    crate::resource_ledger::set_state(child_pid, SlotStateV1::Releasing);
    crate::hcall::release_slot_user_view(child_pid);
    crate::slot_alloc::release(child_pid);
    crate::resource_ledger::set_state(child_pid, SlotStateV1::Free);
}

/// Unified candidate abort: FREE + FAILED + no half-map, then halt.
///
/// `frame_published` — `publish_cross_domain` succeeded (must `complete_failed`).
/// Does **not** decrement ResourceLedger `slots_in_use` (activation bump only happens
/// after this point on the success path).
pub fn abort_before_user_control(child_pid: u32, frame_published: bool, reason: CandidateAbortReason) -> ! {
    discard_before_user_control(child_pid, frame_published);
    crate::gate_error::terminate_internal(reason.exit_status(), reason.perf_line());
}

/// Roll back a rented/published CALL candidate without choosing its terminal
/// error class. Typed module faults use this before emitting their distinct
/// KernelFault status; policy DENY continues through [`abort_before_user_control`].
pub fn discard_before_user_control(child_pid: u32, frame_published: bool) {
    super::orch_trap::discard_pinned_call_args();
    crate::resource_ledger::set_state(child_pid, SlotStateV1::Releasing);
    let candidate_frame_id = crate::frame_table::slot_frame(child_pid);
    crate::active_tx_policy::discard_candidate(candidate_frame_id);
    if frame_published {
        let fid = crate::frame_table::complete_failed_on_slot(child_pid);
        debug_assert!(is_assigned_frame_id(fid) || fid == kernel_abi::gate::FRAME_ID_NONE);
    }
    crate::hcall::release_slot_user_view(child_pid);
    crate::slot_alloc::release(child_pid);
    crate::resource_ledger::set_state(child_pid, SlotStateV1::Free);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abort_reasons_are_distinct() {
        assert_ne!(
            CandidateAbortReason::Activate.exit_status(),
            CandidateAbortReason::MemoryView.exit_status()
        );
    }

    #[test]
    fn pre_frame_reason_maps_to_prepare_exit() {
        assert_eq!(
            CandidateAbortReason::PreFrame.exit_status(),
            crate::gate_error::exit::CANDIDATE_PREPARE
        );
    }

    /// Negative injection table: every post-frame reason maps to a distinct exit
    /// and CALL_ENTER Deny is wired to `CALL_ENTER_DENY` (unbound hook still Allow).
    #[test]
    fn failure_stage_exit_table() {
        use crate::gate_error::exit;
        let rows = [
            (CandidateAbortReason::FramePublish, exit::FRAME_ANCESTRY),
            (CandidateAbortReason::CallEnterDeny, exit::CALL_ENTER_DENY),
            (CandidateAbortReason::Activate, exit::ACTIVATE_FAIL),
            (CandidateAbortReason::MemoryView, exit::MEMORY_HCALL),
            (CandidateAbortReason::PreFrame, exit::CANDIDATE_PREPARE),
            (CandidateAbortReason::EntryResolve, exit::UNKNOWN_ENTRY),
            (CandidateAbortReason::BindingRecheck, exit::ENTRY_ABI),
        ];
        for (i, (r, e)) in rows.iter().enumerate() {
            assert_eq!(r.exit_status(), *e, "row {i}");
            for (j, (r2, e2)) in rows.iter().enumerate() {
                if i != j {
                    assert_ne!(e, e2, "exit collision {i} vs {j}");
                    assert_ne!(r, r2);
                }
            }
        }
        assert_eq!(CandidateAbortReason::CallEnterDeny.exit_status(), exit::CALL_ENTER_DENY);
    }
}
