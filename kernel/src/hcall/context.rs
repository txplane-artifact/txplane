//! `HCALL_CONTEXT` install of [`ContextRecordV1`] using the frozen direct wire.
//!
//! Kernel always builds a full 136 B [`ContextRecordV1`] and passes
//! `a0=&record, a1=136, a2=a3=0` without an intermediate envelope.
//!
//! Two fillers feed every resume path:
//! - [`context_from_new_slot`] — GPR zeroed, then ABI regs (`sp` + §6 envelope, optional `gp`/`tp`)
//! - [`context_from_saved_slot`] — full 32-GPR table (SoftTrap / PCB-derived)
//!
//! SoftTrap runs on a 4 KiB boot stack. Avoid stacking full [`ContextRecordV1`]
//! copies (136 B) on the spawn path — fill [`CTX_RECORD`] in place instead.

use kernel_abi::{
    gate::{
        CALL_ENVELOPE_GPR_ENTRY_ID, CALL_ENVELOPE_GPR_LEN, CALL_ENVELOPE_GPR_MEMBER_INDEX, CALL_ENVELOPE_GPR_PTR,
        CallEnvelopeRegs, ContextRecordV1, HCALL_CONTEXT, HCALL_INVALID_ARGUMENT, HCALL_OK, SavedUserContextV1,
        hcall_context_registers,
    },
    layout::{
        gk::{gk_process_slot_base, gk_slot_end},
        shared::is_valid_user_pid,
    },
    pool_user_return::{POOL_USER_RETURN_MAGIC, PoolUserReturnFrame, PoolUserReturnStackHeader},
};

use super::memory::active_user_view_id;
use crate::{kernel_state, pmp};

/// Local shallow-check failure (no ecall issued).
pub const CONTEXT_EXIT_LOCAL_REJECT: i32 = crate::gate_error::exit::CONTEXT_LOCAL;
/// Interpreter rejected CONTEXT (ecall returned).
pub const CONTEXT_EXIT_INTERPRETER_REJECT: i32 = crate::gate_error::exit::CONTEXT_INTERPRETER_REJECT;

/// Why context preparation rejected a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContextLocalReject {
    /// View id is not the active pid's brought-up User view.
    UnknownMemoryView,
    /// `next_pc` violates the selected Suite's address rule or RV32IM alignment.
    BadNextPc,
    /// `sp == 0`, not 16-byte aligned, or outside the active slot window.
    BadSp,
}

/// Static record (must remain readable while the interpreter loads it).
static CTX_RECORD: gkostd::cell::PinnedStorage<[u8; ContextRecordV1::BYTE_LEN as usize]> =
    gkostd::cell::PinnedStorage::new([0; ContextRecordV1::BYTE_LEN as usize]);

#[inline]
fn record_address(offset: u32) -> u32 {
    (CTX_RECORD.address() as u32).wrapping_add(offset)
}

/// Normalize + shallow-validate a context record before `HCALL_CONTEXT`.
///
/// - Forces `gpr[0] = 0` (silent; does not reject non-zero input).
/// - Requires `target_memory_view` to be the CurrentSlot pid's User view (non-zero).
/// - Requires `next_pc` 4-byte aligned. The current suites permit address zero
///   when it belongs to the active executable view.
/// - Requires `sp` non-zero, 16-byte aligned, and (when a user pid is active)
///   inside `[slot_base, slot_end)`.
#[inline]
#[cfg(test)]
pub(crate) fn prepare_context_record(mut record: ContextRecordV1) -> Result<ContextRecordV1, ContextLocalReject> {
    record.gpr[0] = 0;

    let active = active_user_view_id();
    if record.target_memory_view == 0 {
        record.target_memory_view = active;
    }
    if active == 0 || record.target_memory_view != active {
        return Err(ContextLocalReject::UnknownMemoryView);
    }
    if (record.next_pc & 3) != 0 {
        return Err(ContextLocalReject::BadNextPc);
    }
    if !sp_ok(record.gpr[ContextRecordV1::GPR_SP]) {
        return Err(ContextLocalReject::BadSp);
    }
    Ok(record)
}

#[inline]
fn sp_ok(sp: u32) -> bool {
    if sp == 0 || (sp & 0xf) != 0 {
        return false;
    }
    let pid = pmp::current_active_pid();
    if !is_valid_user_pid(pid) {
        return true;
    }
    let base = gk_process_slot_base(pid);
    let end = gk_slot_end(pid);
    sp >= base && sp < end
}

/// In-place shallow validate of [`CTX_RECORD`] (no 136-byte stack copy).
#[inline(always)]
fn prepare_ctx_record_in_place() -> Result<(), ContextLocalReject> {
    gkostd::mm::guest::write_u32(record_address(8), 0);
    let active = active_user_view_id();
    let mut target_memory_view = gkostd::mm::guest::read_u32(record_address(0));
    if target_memory_view == 0 {
        target_memory_view = active;
        gkostd::mm::guest::write_u32(record_address(0), active);
    }
    if active == 0 || target_memory_view != active {
        return Err(ContextLocalReject::UnknownMemoryView);
    }
    if gkostd::mm::guest::read_u32(record_address(4)) & 3 != 0 {
        return Err(ContextLocalReject::BadNextPc);
    }
    let sp_offset = 8 + (ContextRecordV1::GPR_SP as u32) * 4;
    if !sp_ok(gkostd::mm::guest::read_u32(record_address(sp_offset))) {
        return Err(ContextLocalReject::BadSp);
    }
    Ok(())
}

#[inline]
fn halt_local_reject(why: ContextLocalReject) -> ! {
    let msg = match why {
        ContextLocalReject::UnknownMemoryView => "minikernel: HCALL_CONTEXT local reject (memory_view)\n",
        ContextLocalReject::BadNextPc => "minikernel: HCALL_CONTEXT local reject (next_pc)\n",
        ContextLocalReject::BadSp => "minikernel: HCALL_CONTEXT local reject (sp)\n",
    };
    let _ = msg;
    crate::gate_error::terminate_internal(CONTEXT_EXIT_LOCAL_REJECT, msg)
}

/// Interpreter returned from `HCALL_CONTEXT` with [`HCallStatusV1`] in `a0`.
#[inline]
pub(crate) fn halt_interpreter_reject(status: u32) -> ! {
    let _ = status;
    let _ = HCALL_OK;
    let _ = HCALL_INVALID_ARGUMENT;
    // Status is HCallStatusV1; keep a single host exit code for TxPlane kernel.
    let reason = if status == HCALL_INVALID_ARGUMENT {
        "minikernel: HCALL_CONTEXT rejected (HCALL_INVALID_ARGUMENT)\n"
    } else {
        "minikernel: HCALL_CONTEXT rejected\n"
    };
    crate::gate_error::terminate_internal(CONTEXT_EXIT_INTERPRETER_REJECT, reason)
}

/// Issues `HCALL_CONTEXT` for a fully prepared [`CTX_RECORD`].
#[inline(never)]
fn ecall_context_installed() -> ! {
    if let Err(why) = prepare_ctx_record_in_place() {
        halt_local_reject(why);
    }
    ensure_current_grants();
    ecall_context_prepared();
}

#[inline]
fn ensure_current_grants() {
    // Includes ordinary KCALL returns after authority changes. A retained
    // mapping is never sufficient evidence that this frame may use it.
    if !crate::grant::current_view_is_converged() && crate::grant::converge_grant_view().is_err() {
        crate::gate_error::terminate_internal(
            crate::gate_error::exit::CANDIDATE_PREPARE,
            "minikernel: USER grant convergence failed\n",
        );
    }
}

/// Only the checked cold constructor or a consumed Kernel return proof can
/// reach this entry. The VM still verifies its own publication and Host state.
#[inline(never)]
fn ecall_context_prepared() -> ! {
    kernel_state::enter_user();
    let [_, a1, _, _] = hcall_context_registers(CTX_RECORD.address() as u32);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    let (status, _) = gkostd::hcall::invoke_storage_input(
        gkostd::hcall::Operation::from_abi(HCALL_CONTEXT).expect("frozen CONTEXT HCALL"),
        &CTX_RECORD,
        a1,
    );
    halt_interpreter_reject(status);
}

/// Fresh slot / child / boot enter: zero GPRs, then write ABI registers into [`CTX_RECORD`].
///
/// T2-K / design §4.2 / T3-3: new-slot CONTEXT never installs host `gp`/`tp` (entry stub owns
/// them). Only `sp` and the §6 envelope (`a0`–`a3`) are written after the zero fill.
#[inline]
fn context_from_new_slot(entry_pc: u32, sp: u32, envelope: CallEnvelopeRegs, _gp: u32, _tp: u32) {
    let view = active_user_view_id();
    if view == 0 {
        halt_local_reject(ContextLocalReject::UnknownMemoryView);
    }
    gkostd::mm::guest::zero(CTX_RECORD.address() as u32, ContextRecordV1::BYTE_LEN as u32)
        .unwrap_or_else(|_| halt_local_reject(ContextLocalReject::BadNextPc));
    gkostd::mm::guest::write_u32(record_address(0), view);
    gkostd::mm::guest::write_u32(record_address(4), entry_pc);
    let set_gpr = |index: usize, value| gkostd::mm::guest::write_u32(record_address(8 + index as u32 * 4), value);
    set_gpr(ContextRecordV1::GPR_SP, sp);
    set_gpr(3, 0);
    set_gpr(4, 0);
    set_gpr(CALL_ENVELOPE_GPR_PTR, envelope.ptr);
    set_gpr(CALL_ENVELOPE_GPR_LEN, envelope.len);
    set_gpr(CALL_ENVELOPE_GPR_MEMBER_INDEX, envelope.member_index);
    set_gpr(CALL_ENVELOPE_GPR_ENTRY_ID, envelope.entry_id);
}

/// Full-table restore into [`CTX_RECORD`] (SoftTrap snap / PCB-derived 32-GPR image).
#[inline]
fn context_from_saved_slot(next_pc: u32, gpr: &[u32; 32]) {
    let view = active_user_view_id();
    if view == 0 {
        halt_local_reject(ContextLocalReject::UnknownMemoryView);
    }
    gkostd::mm::guest::write_u32(record_address(0), view);
    gkostd::mm::guest::write_u32(record_address(4), next_pc);
    for (index, value) in gpr.iter().copied().enumerate() {
        gkostd::mm::guest::write_u32(record_address(8 + index as u32 * 4), if index == 0 { 0 } else { value });
    }
}

#[inline]
fn parent_return_context(parent_slot: u32, status: u32, result_len: u32) -> Option<SavedUserContextV1> {
    let ctx = crate::slot_context::get(parent_slot)?;
    Some(ctx.with_return_overlay(status, result_len))
}

/// Boot first enter: root §6 envelope (`caller=INVALID`), then CONTEXT (never returns).
///
/// T2-K: `user_gp` / `user_tp` are ignored; new-slot CONTEXT forces them to zero.
/// T3-3: caller must stage the root envelope into `envelope` before this call.
pub fn resume_boot_user(entry_pc: u32, user_sp: u32, _user_gp: u32, _user_tp: u32, envelope: CallEnvelopeRegs) -> ! {
    context_from_new_slot(entry_pc, user_sp, envelope, 0, 0);
    ecall_context_installed();
}

/// Cross-domain RETURN success: restore the full parent snapshot from SlotRecord state.
///
/// Only `a0=status` and `a1=result_len` are overlaid. PCB / OPRS compatibility
/// fields are deliberately not read on this formal path.
pub fn resume_parent_from_slot(parent_slot: u32, status: u32, result_len: u32) -> ! {
    let Some(ctx) = parent_return_context(parent_slot, status, result_len) else {
        crate::gate_error::terminate_internal(
            crate::gate_error::exit::FRAME_ANCESTRY,
            "PERF_TRACE_GK event=parent_saved_context_missing stage=GK·trap\n",
        );
    };
    context_from_saved_slot(ctx.next_pc, &ctx.gpr);
    ecall_context_installed();
}

#[inline(never)]
pub(crate) fn resume_verified_parent(
    context: crate::call_frame::VerifiedParentContext,
    status: u32,
    result_len: u32,
) -> ! {
    let context = context.into_context().with_return_overlay(status, result_len);
    context_from_saved_slot(context.next_pc, &context.gpr);
    ecall_context_prepared();
}

/// Copy-spawn / nest / shared child enter: OPRS guard + §6 envelope regs + CONTEXT.
pub fn resume_user_child(entry_pc: u32, user_sp: u32, envelope: CallEnvelopeRegs) -> ! {
    stamp_oprs_handoff_guard();
    context_from_new_slot(entry_pc, user_sp, envelope, 0, 0);
    ecall_context_installed();
}

/// SoftTrap normal return (GET/PUT / errno): restore snapshotted GPRs + status via CONTEXT.
///
/// Prefer per-slot [`SavedUserContextV1`] imported at SoftTrap capture (T1-A2). Fall back
/// to `SOFT_TRAP_RESUME_PC` + asm scratch only if the slot row is missing (should not
/// happen on formal TrapRecord delivery). Status / output_len overlay `a0`/`a1`.
pub(crate) fn resume_kcall_return(status: i32) -> ! {
    let out_len = crate::softtrap::take_output_len();

    if let Some(mut ctx) = crate::slot_context::get_current() {
        ctx.gpr[0] = 0;
        ctx.gpr[10] = status as u32;
        ctx.gpr[11] = out_len;
        context_from_saved_slot(ctx.next_pc, &ctx.gpr);
        // Ordinary handlers retain both checks before the shared prepared exit.
        // Keep the checks here: the installed helper adds another saved frame.
        if let Err(why) = prepare_ctx_record_in_place() {
            halt_local_reject(why);
        }
        ensure_current_grants();
        ecall_context_prepared();
    }

    // Fallback: capture-time resume PC + SoftTrap scratch (legacy / missing slot).
    let next_pc = gkostd::trap::resume_pc();
    let snap = gkostd::trap::snapshot();

    let mut gpr = [0u32; 32];
    gpr[1] = snap.ra;
    gpr[2] = snap.sp;
    gpr[3] = snap.gp;
    gpr[4] = snap.tp;
    gpr[5] = snap.temps[0];
    gpr[6] = snap.temps[1];
    gpr[7] = snap.temps[2];
    gpr[8] = snap.callee_saved[0];
    gpr[9] = snap.callee_saved[1];
    gpr[10] = status as u32;
    gpr[11] = out_len;
    gpr[12] = snap.a2;
    gpr[13] = snap.a3;
    gpr[14] = snap.a4;
    gpr[15] = snap.a5;
    gpr[16] = snap.a6;
    gpr[17] = snap.a7;
    for i in 0..10 {
        gpr[18 + i] = snap.callee_saved[2 + i];
    }
    gpr[28] = snap.temps[3];
    gpr[29] = snap.temps[4];
    gpr[30] = snap.temps[5];
    gpr[31] = snap.temps[6];

    context_from_saved_slot(next_pc, &gpr);
    ecall_context_installed();
}

/// Successful incremental KCALL: consume the handler's identity-bound result.
///
/// The completion can only be constructed after an audited operation and its
/// output succeed. Context geometry is still checked independently, and a stale
/// completion falls back to authorization convergence before entering USER.
pub(crate) fn resume_completed_kcall(completed: crate::kcall::CompletedKcall<'_>) -> ! {
    let Some(mut ctx) = crate::slot_context::get_current() else {
        // Missing saved state cannot use an incremental proof. Keep the legacy
        // snapshot fallback and its full checks, including the output overlay.
        resume_kcall_return(kernel_abi::gate::STATUS_OK);
    };
    ctx.gpr[0] = 0;
    ctx.gpr[10] = kernel_abi::gate::STATUS_OK as u32;
    ctx.gpr[11] = crate::softtrap::take_output_len();
    context_from_saved_slot(ctx.next_pc, &ctx.gpr);
    if let Err(why) = prepare_ctx_record_in_place() {
        halt_local_reject(why);
    }
    if completed.consume().is_err() {
        ensure_current_grants();
    }
    ecall_context_prepared();
}

/// Mirrors the OPRS bump previously done in `switch_to_user_copy_spawn_child` asm.
fn stamp_oprs_handoff_guard() {
    const HEADER_ADDR: u32 = PoolUserReturnStackHeader::header_address();
    const FRAME_BASE: u32 = PoolUserReturnFrame::reservation_address();
    let depth = gkostd::mm::guest::read_u32(HEADER_ADDR.wrapping_add(4));
    // Admission has already rented a real slot. This protects the fixed guard
    // storage against corrupted Kernel state; it is not a second depth quota.
    if depth >= kernel_abi::pool_user_return::POOL_USER_RETURN_MAX_DEPTH {
        crate::gate_error::terminate_internal(crate::gate_error::exit::NEST_OR_BOOT, "invalid handoff guard depth\n");
    }
    gkostd::mm::guest::write_u32(HEADER_ADDR.wrapping_add(4), depth + 1);
    let frame = FRAME_BASE.wrapping_add(depth.wrapping_mul(32));
    gkostd::mm::guest::write_u32(frame, POOL_USER_RETURN_MAGIC);
    gkostd::mm::guest::write_u32(frame.wrapping_add(4), 1);
    kernel_state::refresh_authorities();
}
