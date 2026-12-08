//! Phase E: user-error normalization, termination summary, and unified halt.
//!
//! First-paper rule: TrapCause user faults / illegal HCALL / unknown KCALL end the
//! VM run. Ordinary KCALL **business** errno (EINVAL from GET/PUT, etc.) still returns
//! to the caller via SoftTrap `HCALL_CONTEXT`. Policy hard reject (`STATUS_EPERM` /
//! [`FilterResult::Deny`](crate::policy::system::FilterResult)) also terminates (T1-C2).
//!
//! All terminal paths should call [`terminate_halt`] / [`terminate_user_error`] /
//! [`terminate_policy_deny`] / [`terminate_internal`] — not
//! issue ad-hoc terminal ecalls. Root success is `HCALL_EFFECT_STAGE`; user trap /
//! PANIC is `HCALL_EFFECT_ABORT`.

use kernel_abi::gate::{
    STATUS_EPERM, STATUS_UNKNOWN_KCALL, TERM_CAUSE_INTERNAL, TERM_CAUSE_POLICY_DENY, TERM_CAUSE_RETURN_FAIL, TrapCause,
    is_terminal_user_error_status,
};

/// Stop a trusted-kernel internal failure through the Gate's KernelFault path.
///
/// This is deliberately not a Linux or Pool exit call. `a7=0` is invalid in
/// KERNEL mode, so the VM owns the terminal transition and records KernelFault.
#[inline(never)]
fn kernel_fault_fail_stop(code: i32, reason: &'static str) -> ! {
    gkostd::cpu::kernel_fault(code, reason)
}

fn current_effect_source(trap_pc: Option<u32>) -> (u32, u32) {
    let pid = crate::pmp::current_active_pid();
    let frame_id = crate::frame_table::slot_frame(pid);
    let contract_handle = trap_pc
        .map(|pc| crate::contract_table::caller_contract_handle_for_trap(pid, pc))
        .unwrap_or_else(|| crate::frame_table::contract_handle_on_slot(pid));
    (frame_id, contract_handle)
}

/// Host-visible GK-internal exit codes (unified status table, Phase E).
pub mod exit {
    /// SoftTrap vector with non-ecall `mcause`.
    pub const SOFTTRAP_NON_ECALL: i32 = 23;
    /// PMP / slot activate failure.
    pub const ACTIVATE_FAIL: i32 = 24;
    /// Boot / run failure (was nest pop; P-B).
    pub const NEST_OR_BOOT: i32 = 26;
    /// Same-domain `KCALL_CALL` rejected (T3-policy P-B / paper SameDomainCall).
    pub const SAME_DOMAIN_KCALL: i32 = 31;
    /// EntryAbi length / layout / object-slot shape failure (T3-4).
    pub const ENTRY_ABI: i32 = 32;
    /// ResourceLedger cap exceeded (T3-5).
    pub const RESOURCE_LIMIT: i32 = 33;
    /// Candidate CALL_ENTER deny (T3-6 hang-point / TP7 stub).
    #[cfg(test)]
    pub const CALL_ENTER_DENY: i32 = 34;
    /// Candidate prepare failed after slot rent, before frame publish (T3-6).
    pub const CANDIDATE_PREPARE: i32 = 35;
    /// CONTEXT local reject / deploy seal.
    pub const CONTEXT_LOCAL: i32 = 27;
    /// CONTEXT interpreter reject.
    pub const CONTEXT_INTERPRETER_REJECT: i32 = 28;
    /// MEMORY HCALL / view bring-up failure.
    pub const MEMORY_HCALL: i32 = 29;
    /// IPC grant install failure on spawn.
    pub const IPC_GRANT: i32 = 22;
    /// FrameTable / slot↔frame ancestry inconsistency.
    pub const FRAME_ANCESTRY: i32 = 30;
    /// KernelEntryConfig SSOT mismatch (T1-B2 / G8).
    pub const ENTRY_CONFIG: i32 = 36;
    /// `HCALL_STATE_IMPORT_TX` / `TxExecutionInputV1` layout failure (T4 §4.1).
    pub const IMPORT_TX: i32 = 37;
    /// Effect HCALL returned (must not) or seal/stage helper failed (T4 §6).
    pub const EFFECT_HCALL: i32 = 38;
    /// ExecutionProfile bind mismatch, or a bound table changed mid-transaction (T57 7e).
    pub const EXECUTION_PROFILE: i32 = 41;
    /// Unknown `entry_id` on a known contract handle (6b fail-closed).
    pub const UNKNOWN_ENTRY: i32 = 42;
    /// A SECURITY PIC returned through the trampoline with non-canonical a0
    /// and/or decision-cell bytes (P4 frozen `MODULE_BAD_RETURN`).
    pub const MODULE_BAD_RETURN: i32 = 44;
    /// A typed module helper rejected a stale, forged, wrong-kind or out-of-range ContextRef.
    pub const MODULE_BAD_REFERENCE: i32 = 45;
    /// Guest panic.
    pub const PANIC: i32 = 99;
}

/// Maps interpreter [`TrapCause`] to a stable gate status (kernel-visible).
#[inline]
pub fn status_for_trap_cause(cause: TrapCause) -> i32 {
    cause.user_error_status()
}

/// Returns whether `status` is a terminal gate user-error (must not resume USER).
#[inline]
pub fn is_terminal_user_error(status: i32) -> bool {
    is_terminal_user_error_status(status)
}

/// Unified halt: protocol abort material or KernelFault fail-stop.
#[inline(never)]
fn terminate_halt_with_source(status: i32, cause: u32, source_trap_pc: Option<u32>, reason: &'static str) -> ! {
    if is_terminal_user_error(status) || cause == TERM_CAUSE_POLICY_DENY || cause == TERM_CAUSE_RETURN_FAIL {
        let (fid, handle) = current_effect_source(source_trap_pc);
        crate::hcall::abort_user_trap(status as u32, fid, handle);
    }
    kernel_fault_fail_stop(status, reason);
}

/// Unified halt for paths without a trusted USER trap PC.
#[inline(never)]
pub fn terminate_halt(status: i32, cause: u32, reason: &'static str) -> ! {
    terminate_halt_with_source(status, cause, None, reason)
}

/// Normalize + settle + terminate on a terminal **user-error** status.
pub fn terminate_user_error(status: i32, trap_pc: u32, reason: &'static str) -> ! {
    debug_assert!(is_terminal_user_error(status) || status == STATUS_UNKNOWN_KCALL);
    let cause = if status == kernel_abi::gate::STATUS_USER_PRIVILEGED_ECALL {
        TrapCause::UserPrivilegedEcall.as_u32()
    } else if status == kernel_abi::gate::STATUS_USER_FAULT {
        TrapCause::IllegalInstruction.as_u32() // generic physical; stamp may be more specific
    } else if status == STATUS_EPERM {
        TERM_CAUSE_POLICY_DENY
    } else {
        TrapCause::InvalidKcall.as_u32()
    };
    terminate_halt_with_source(status, cause, Some(trap_pc), reason)
}

/// Profile-owned KCALL hook DENY: charged protocol failure, not a physical USER trap.
pub fn terminate_kcall_policy_deny(trap_pc: u32, _reason: &'static str) -> ! {
    let (frame_id, contract_handle) = current_effect_source(Some(trap_pc));
    crate::hcall::abort_semantic_error(STATUS_EPERM as u32, frame_id, contract_handle)
}

/// Profile-authorized FUNCTION semantic error: charged protocol failure.
pub fn terminate_function_semantic_error(error_code: u32, trap_pc: u32) -> ! {
    let (frame_id, contract_handle) = current_effect_source(Some(trap_pc));
    crate::hcall::abort_semantic_error(error_code, frame_id, contract_handle)
}

/// Profile-declared Security Module denial: preserve its stable error code.
pub fn terminate_security_deny(error_code: u32, _reason: &'static str) -> ! {
    let (frame_id, contract_handle) = current_effect_source(None);
    crate::hcall::abort_semantic_error(error_code, frame_id, contract_handle)
}

/// L1/L2 [`FilterResult::Deny`](crate::policy::system::FilterResult) → whole-tx halt (T1-C2).
///
/// Exit status is always [`STATUS_EPERM`] (hook errno is audit-only). Real product
/// hooks = tech point 7; disposition stays terminate unless docs reopen errno-resume.
pub fn terminate_policy_deny(reason: &'static str) -> ! {
    let _ = reason;
    let (frame_id, contract_handle) = current_effect_source(None);
    crate::hcall::abort_semantic_error(STATUS_EPERM as u32, frame_id, contract_handle)
}

/// GK-internal abort (activate / nest / CONTEXT / MEMORY / …).
pub fn terminate_internal(status: i32, reason: &'static str) -> ! {
    terminate_halt(status, TERM_CAUSE_INTERNAL, reason)
}

/// Terminal path for a stamped [`TrapCause`] (non-Kcall).
pub fn halt_for_trap_cause(cause: TrapCause, trap_pc: u32) -> ! {
    debug_assert!(cause.is_terminal_user_error());
    let status = status_for_trap_cause(cause);
    let reason = match cause {
        TrapCause::UserPrivilegedEcall => "minikernel: UserPrivilegedEcall; halt\n",
        TrapCause::InvalidKcall => "minikernel: InvalidKcall; halt\n",
        TrapCause::IllegalInstruction => "minikernel: IllegalInstruction; halt\n",
        TrapCause::InstructionAccess => "minikernel: InstructionAccess; halt\n",
        TrapCause::LoadAccess => "minikernel: LoadAccess; halt\n",
        TrapCause::StoreAccess => "minikernel: StoreAccess; halt\n",
        TrapCause::BadJump => "minikernel: BadJump; halt\n",
        TrapCause::InvalidBuffer => "minikernel: InvalidBuffer; halt\n",
        TrapCause::Kcall => "minikernel: unexpected Kcall halt\n",
    };
    // A stamped USER TrapCause is authoritative. EFAULT can also be an
    // ordinary service errno, so status-only classification loses InvalidBuffer
    // and incorrectly turns a malicious guest buffer into KernelFault.
    if cause.is_terminal_user_error() {
        let (fid, handle) = current_effect_source(Some(trap_pc));
        crate::hcall::abort_user_trap(status as u32, fid, handle);
    }
    kernel_fault_fail_stop(status, reason)
}

#[cfg(test)]
mod tests {
    use kernel_abi::gate::{
        STATUS_EINVAL, STATUS_EPERM, STATUS_USER_FAULT, STATUS_USER_PRIVILEGED_ECALL, TRAP_BAD_JUMP,
        TRAP_USER_PRIVILEGED_ECALL,
    };

    use super::*;

    #[test]
    fn trap_cause_halt_mapping_table() {
        assert_eq!(
            status_for_trap_cause(TrapCause::UserPrivilegedEcall),
            STATUS_USER_PRIVILEGED_ECALL
        );
        assert_eq!(status_for_trap_cause(TrapCause::InvalidKcall), STATUS_UNKNOWN_KCALL);
        assert_eq!(status_for_trap_cause(TrapCause::LoadAccess), STATUS_USER_FAULT);
        assert_eq!(status_for_trap_cause(TrapCause::BadJump), STATUS_USER_FAULT);
        assert_eq!(TrapCause::UserPrivilegedEcall.as_u32(), TRAP_USER_PRIVILEGED_ECALL);
        assert_eq!(TrapCause::BadJump.as_u32(), TRAP_BAD_JUMP);
    }

    #[test]
    fn unknown_kcall_terminal_get_einval_not() {
        assert!(is_terminal_user_error(STATUS_UNKNOWN_KCALL));
        assert!(is_terminal_user_error(STATUS_EPERM));
        assert!(!is_terminal_user_error(STATUS_EINVAL));
    }

    #[test]
    fn invalid_buffer_is_a_terminal_trap_not_a_terminal_service_errno() {
        assert!(TrapCause::InvalidBuffer.is_terminal_user_error());
        assert_eq!(
            status_for_trap_cause(TrapCause::InvalidBuffer),
            kernel_abi::gate::STATUS_EFAULT
        );
        assert!(!is_terminal_user_error(kernel_abi::gate::STATUS_EFAULT));
    }
}
