//! Spawn/exit handoff helpers shared by orch handlers.
//!
//! SoftTrap unified entry is orch-only; this module keeps exit fast path and
//! CrossDomain enter used by [`super::orch_trap`].
//!
//! **T3-policy P-B:** SameSlot nest removed; same-domain `KCALL_CALL` terminates
//! in `orch_trap` before reaching this module.

use kernel_abi::{
    gate::{CallEnvelopeV1, is_assigned_frame_id},
    layout::gk::{gk_initial_sp_for_slot, gk_process_slot_base},
};

use super::spawn_handoff::CopySpawnGprs;
use crate::{
    boot::oprs,
    frame_table,
    hcall::{resume_parent_from_slot, resume_user_child},
    ipc, loader, pmp, pool_probe,
};

/// Terminal RETURN-candidate rollback before the child has been committed as
/// returned.  This is deliberately idempotent: some failure points occur
/// before a Grant/View exists, while others occur after Grant convergence or
/// result-copy preparation.  In every case the published child Frame becomes
/// FAILED, its USER projection is retired, and its rented slot becomes FREE
/// before the unified halt snapshot is stamped.
#[inline(never)]
pub(crate) fn abort_return_candidate(child_pid: u32, status: i32, reason: &'static str) -> ! {
    let _ = child_pid;
    // A terminal failure in C must also retire suspended B.  Walk every
    // non-root paper slot so no ancestor View/Frame survives merely because
    // it was not the currently executing child.
    let mut pid = kernel_abi::pool_process::POOL_PID_MAX;
    while pid > kernel_abi::pool_process::POOL_PID_INIT {
        if kernel_abi::resource_ledger::SlotStateV1::Free != crate::resource_ledger::state_of(pid) {
            crate::resource_ledger::set_state(pid, kernel_abi::resource_ledger::SlotStateV1::Releasing);
            let _ = frame_table::complete_failed_on_slot(pid);
            crate::hcall::release_slot_user_view(pid);
            crate::slot_alloc::release(pid);
            crate::resource_ledger::set_state(pid, kernel_abi::resource_ledger::SlotStateV1::Free);
        }
        pid -= 1;
    }
    crate::gate_error::terminate_internal(status, reason)
}

/// Exit-only fast path: PCB finish, IPC copy, parent `HCALL_CONTEXT` resume.
///
/// The checked result is passed by value (not via SoftTrap GPR
/// memory): release LTO was observed to drop the `write_exit_gprs` →
/// `read_copy_exit_gprs` round-trip, leaving empty IPC and micro_a exit 2000.
#[inline(never)]
pub(super) fn handle_exit_trap_fast(checked: super::checked_return::CheckedReturn) -> ! {
    // Every caller must supply a Kernel-created ABI proof for this exact child
    // and payload. An alternate exit cannot bypass validation with raw GPRs.
    let Some((child_pid, result_ptr, result_len, plan)) = checked.consume() else {
        abort_return_candidate(
            pmp::current_active_pid(),
            crate::gate_error::exit::FRAME_ANCESTRY,
            "PERF_TRACE_GK event=return_checked_frame_mismatch stage=GK·trap\n",
        );
    };

    let (parent_pid, parent_resume) = pool_probe::finish_copy_spawn_exit_pcb(child_pid);

    if !frame_table::ancestry_matches_pcb_parent(child_pid, parent_pid) {
        abort_return_candidate(
            child_pid,
            crate::gate_error::exit::FRAME_ANCESTRY,
            "PERF_TRACE_GK event=frame_ancestry_mismatch stage=GK·trap\n",
        );
    }
    let saved_return = crate::call_frame::take_return(child_pid, parent_pid);
    let Some(parent_ctx) = crate::slot_context::get(parent_pid) else {
        abort_return_candidate(
            child_pid,
            crate::gate_error::exit::FRAME_ANCESTRY,
            "PERF_TRACE_GK event=parent_saved_context_missing stage=GK·trap\n",
        );
    };
    let (parent_result_ptr, parent_result_cap) = parent_ctx.result_window();
    if result_len > parent_result_cap || (result_len != 0 && parent_result_ptr == 0) {
        abort_return_candidate(
            child_pid,
            crate::gate_error::exit::RESOURCE_LIMIT,
            "PERF_TRACE_GK event=return_capacity stage=GK·trap\n",
        );
    }

    let receiver = saved_return.as_ref().map(|saved| saved.caller_contract());
    if crate::grant::prepare_child_return_refs(child_pid, &plan, result_ptr, result_len, receiver).is_err() {
        abort_return_candidate(
            child_pid,
            crate::gate_error::exit::CANDIDATE_PREPARE,
            "PERF_TRACE_GK event=return_ref_invalid stage=GK·trap\n",
        );
    }

    if crate::grant::copy_prepared_return(child_pid, parent_pid, result_len).is_err() {
        abort_return_candidate(
            child_pid,
            crate::gate_error::exit::IPC_GRANT,
            "PERF_TRACE_GK event=return_copy_fail stage=GK·trap\n",
        );
    }
    // The parent result is private and the parent remains suspended. Commit the
    // Grant transition only after the complete transformed result copied; no
    // user instruction can observe bytes without their matching authority.
    if crate::grant::on_child_frame_return(child_pid).is_err() {
        abort_return_candidate(
            child_pid,
            crate::gate_error::exit::CANDIDATE_PREPARE,
            "PERF_TRACE_GK event=return_grant_fail stage=GK·trap\n",
        );
    }
    crate::slot_frame_commit::commit_child_return(parent_pid, child_pid, result_len);

    // T2-B/N: CrossDomain EXIT — scrub private pages + DESTROY child view.
    crate::hcall::release_slot_user_view(child_pid);
    // D3: return rented SlotID to the free bitmap (templates stay pinned).
    crate::slot_alloc::release(child_pid);

    oprs::pop_handoff();
    if pmp::activate(parent_pid).is_err() {
        abort_return_candidate(
            child_pid,
            crate::gate_error::exit::ACTIVATE_FAIL,
            "minikernel: activate parent failed\n",
        );
    }
    if let Some(context) = saved_return.and_then(|saved| saved.restore()) {
        crate::hcall::resume_verified_parent(context, 0, result_len);
    }
    if crate::grant::converge_parent_resume().is_err() {
        crate::gate_error::terminate_internal(
            crate::gate_error::exit::CANDIDATE_PREPARE,
            "PERF_TRACE_GK event=parent_grant_restore_failed stage=GK·trap\n",
        );
    }
    let _ = parent_resume;
    resume_parent_from_slot(parent_pid, 0, result_len);
}

/// Tiny child-enter payload so CONTEXT runs after the heavy prepare frame is popped.
#[derive(Clone, Copy)]
struct ChildContextEnter {
    entry_pc: u32,
    sp: u32,
    envelope: kernel_abi::gate::CallEnvelopeRegs,
}

/// PCB/IPC/PMP prepare for copy-spawn. Kept `inline(never)` so its large frame
/// is released before [`resume_user_child`] (4 KiB SoftTrap / boot stack).
///
/// T3-6: any failure before CONTEXT uses [`super::candidate::abort_before_user_control`]
/// so the child never holds a half-map and FrameHistory/`FREE` stay consistent.
#[inline(never)]
fn prepare_copy_spawn(
    active_pid: u32,
    handoff: &CopySpawnGprs,
    plan: &crate::entry_abi::RuntimeEntryPlan,
) -> ChildContextEnter {
    use super::candidate::{CandidateAbortReason, abort_before_user_control, call_enter_hook};

    let child_pid = handoff.child_pid;
    // D3: entry is image_base(rented) + RVA (staged by orch); fall back to image base.
    let entry_pc = handoff.entry_pc;
    let mut sp = if handoff.entry_sp != 0 {
        handoff.entry_sp
    } else {
        gk_initial_sp_for_slot(child_pid)
    };
    let envelope;

    // Phase 1: new FrameID for cross-domain enter; bind child before user runs.
    let fid = frame_table::publish_reserved_cross_domain(
        active_pid,
        child_pid,
        handoff.binding.contract_handle,
        handoff.binding.entry_id,
    );
    if !is_assigned_frame_id(fid) {
        // Slot rented but no frame — still FREE the slot; no FAILED row.
        abort_before_user_control(child_pid, false, CandidateAbortReason::FramePublish);
    }
    crate::call_frame::stage(active_pid, child_pid);
    // T3-6 / TP7 CALL_ENTER (7a dispatcher + NoReentry). Deny → FAILED + FREE, no CONTEXT.
    match call_enter_hook(active_pid, child_pid, plan) {
        crate::hook::CallEnterDecision::Allow => {}
        crate::hook::CallEnterDecision::Deny(error_code) => {
            super::candidate::discard_before_user_control(child_pid, true);
            crate::hcall::abort_semantic_error(error_code, fid, handoff.binding.contract_handle);
        }
    }
    // T3-R1: PREPARING → READY after frame bind + CALL_ENTER Allow.
    crate::resource_ledger::on_candidate_ready(child_pid);
    // T3-R2 / T3-R3: CALL_ENTER has allowed, so the target view may now be
    // materialized. Keep CurrentSlot on the parent while issuing the Host-backed
    // MEMORY transaction; switching it first would make the VM resolve the
    // request through a child view that does not exist yet.
    if crate::contract_table::domain_load_handle_for_contract(handoff.binding.contract_handle)
        .and_then(|handle| crate::hcall::try_ensure_slot_user_view_for_sealed_domain_load(child_pid, handle).ok())
        .is_none()
    {
        abort_before_user_control(child_pid, true, CandidateAbortReason::MemoryView);
    }
    {
        let slot_base = gk_process_slot_base(child_pid);
        let rebound = crate::abi_suite::entry_envelope_regs(
            child_pid,
            slot_base,
            sp,
            handoff.envelope.len,
            handoff.envelope.member_index,
            handoff.envelope.entry_id,
        )
        .and_then(|(resolved, resolved_sp)| {
            super::orch_trap::bind_pinned_call_envelope(child_pid, resolved).map_err(|_| ())?;
            Ok((resolved, resolved_sp))
        });
        match rebound {
            Ok((resolved, resolved_sp)) => {
                envelope = resolved;
                sp = resolved_sp;
            }
            Err(()) => abort_before_user_control(child_pid, true, CandidateAbortReason::MemoryView),
        }
    }
    // Commit slot affinity only after the MEMORY transaction publishes a
    // usable view. Recording LastDomainID earlier turns a genuinely cold slot
    // into a false RESTORE request and makes the VM reject missing backing.
    crate::slot_alloc::note_activation_domain(child_pid, handoff.binding.target_id);
    // The on-demand image is now resident in the child Slot.  Recheck the
    // admitted `<ContractHandle, EntryID>` binding after Host materialization
    // and before the first child CONTEXT. TXDI/ELF parsing remains a Host
    // deployment responsibility; GK consumes this frozen runtime table.
    if crate::contract_table::resolve(handoff.binding.contract_handle, handoff.binding.entry_id)
        != Some(handoff.binding)
    {
        abort_before_user_control(child_pid, true, CandidateAbortReason::BindingRecheck);
    }
    // Host image materialization may rewrite the child PCB. Publish the
    // parent/return handoff only after that transaction, so ancestry and the
    // saved parent context cannot be overwritten by a cold/replace load.
    pool_probe::patch_copy_spawn_handoff(active_pid, handoff);
    ipc::stamp_spawn_ipc(child_pid, handoff.spawn_ipc);
    loader::slot_cache::with_cache_mut(|cache| {
        cache.mark_active(child_pid);
        cache.mark_blocked(active_pid);
    });
    // G6: only after the view has been published may CurrentSlot move to the
    // child. Spawn args and IPC publication follow; CONTEXT remains last.
    if crate::grant::suspend_view(active_pid).is_err() {
        abort_before_user_control(child_pid, true, CandidateAbortReason::GrantPrepare);
    }
    if pmp::activate(child_pid).is_err() {
        abort_before_user_control(child_pid, true, CandidateAbortReason::Activate);
    }
    if super::orch_trap::publish_pinned_call_args(child_pid).is_err() {
        abort_before_user_control(child_pid, true, CandidateAbortReason::GrantPrepare);
    }
    if crate::grant::commit_staged_call(child_pid).is_err() {
        crate::grant::discard_staged();
        abort_before_user_control(child_pid, true, CandidateAbortReason::GrantPrepare);
    }
    // T57 5d: AvailableGrants(F3) = ActiveDomainGrants(A) + FRAME(F3).
    if crate::grant::converge_grant_view().is_err() {
        crate::grant::discard_staged();
        abort_before_user_control(child_pid, true, CandidateAbortReason::GrantPrepare);
    }
    if envelope.ptr != 0 {
        let args = envelope.ptr.wrapping_add(CallEnvelopeV1::BYTE_LEN);
        crate::grant::rewrite_pending_views(args);
    }
    // Stable V1 keeps the caller result window private to the suspended parent.
    // RETURN is mediated by M-mode: ordinary bytes are copied once and object
    // RETURN_REF slots are rewritten from Kernel Grant authority.  Projecting
    // the parent page into the child View would violate the frozen per-slot
    // geometry and create an unnecessary cross-slot write capability.
    crate::slot_frame_commit::commit_activate(active_pid, child_pid);
    crate::call_frame::commit(child_pid);
    ChildContextEnter { entry_pc, sp, envelope }
}

/// Copy-spawn enter: prepare then `HCALL_CONTEXT` with §6 user envelope GPRs. Does not return.
pub(crate) fn enter_copy_spawn(
    active_pid: u32,
    handoff: &CopySpawnGprs,
    plan: &crate::entry_abi::RuntimeEntryPlan,
) -> ! {
    let enter = prepare_copy_spawn(active_pid, handoff, plan);
    resume_user_child(enter.entry_pc, enter.sp, enter.envelope);
}
