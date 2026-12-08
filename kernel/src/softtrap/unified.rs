//! Unified kernel entry after SoftTrap asm (`entry_pc` @ `0x2000`).
//!
//! Pipeline: ecall check → L1 policy → [`TrapCause`] dispatch → KCallTable.
//! Call id is `gpr[A7]` (`trap_value` is 0 for KCALL per trap ABI); buffers are `A0`–`A3`.
//!
//! T1-B1: asm zeros `gp`/`tp` before this Rust path; do not use them for kernel addressing.
//! User `gp`/`tp` live only in the SoftTrap snapshot / TrapRecord / slot SavedUserContext.

use kernel_abi::gate::TrapCause;

use super::trap::SoftTrapView;
use crate::{
    gate_error::halt_for_trap_cause,
    policy::system::{FilterResult, SYSTEM_POLICY, SystemPolicy, enforce_filter},
};

/// RISC-V `mcause` exception codes for `ecall` (not interrupts).
const MCAUSE_ECALL_FROM_U: u32 = 8;
const MCAUSE_ECALL_FROM_M: u32 = 11;

#[inline]
fn is_ecall_mcause(mcause: u32) -> bool {
    matches!(mcause, MCAUSE_ECALL_FROM_U | MCAUSE_ECALL_FROM_M)
}

/// Handles one trap after [`super::entry::KERNEL_ENTRY`] saved GPRs.
///
/// Authority for registers / cause is TrapRecord when stamped; SoftTrapView
/// imports it. KCALL business logic is reached only through [`crate::kcall`].
/// Terminal user-errors halt the VM (Phase E); they do not CONTEXT-resume.
pub(crate) fn handle_unified_trap() -> i32 {
    // S3: sample logical role before marking SoftTrap service as Machine.
    let entry_privilege = crate::kernel_state::privilege();
    crate::kernel_state::enter_machine();
    super::clear_output_len();

    let view = SoftTrapView::capture();

    // SoftTrap shares `mtvec` with all exceptions. Non-ecall must not be KCALL.
    // Keep M-mode ecall (`11`): some pool entry paths still deliver it on this vector.
    //
    // The rule applies only when nothing stamped a `TrapRecordV1`. A stamped record is
    // the authority for the cause — `trap_cause != 0`, per [`SoftTrapView::capture`] —
    // and the unified entry reaches the kernel without writing `mcause` at all, so
    // judging that delivery by an unwritten CSR would reject every trap it makes.
    if view.trap_cause == 0 && !is_ecall_mcause(view.mcause) {
        crate::gate_error::terminate_internal(
            crate::gate_error::exit::SOFTTRAP_NON_ECALL,
            "minikernel: SoftTrap non-ecall mcause; abort\n",
        );
    }

    match SYSTEM_POLICY.pre_softtrap(&view, entry_privilege) {
        FilterResult::Allow => {}
        // T1-C2: L1 Deny → whole-tx terminate (not CONTEXT errno).
        deny @ FilterResult::Deny(_) => {
            enforce_filter(deny, "minikernel: L1 policy Deny; halt\n");
        }
    }

    let rc = dispatch_by_trap_cause(&view);

    // Normal SoftTrap epilogue installs user context via HCALL_CONTEXT.
    // Spawn/exit paths that never return (`-> !`) CONTEXT at their own handoff.
    rc
}

/// §9.2 unified entry: branch on [`TrapCause`], then KCallTable for KCALL.
fn dispatch_by_trap_cause(view: &SoftTrapView) -> i32 {
    match TrapCause::from_u32(view.trap_cause) {
        Some(TrapCause::Kcall) => dispatch_kcall(view),
        Some(
            cause @ (TrapCause::UserPrivilegedEcall
            | TrapCause::InvalidKcall
            | TrapCause::IllegalInstruction
            | TrapCause::InstructionAccess
            | TrapCause::LoadAccess
            | TrapCause::StoreAccess
            | TrapCause::BadJump
            | TrapCause::InvalidBuffer),
        ) => {
            // Phase E: normalize + terminate (no parent catch / no CONTEXT resume).
            halt_for_trap_cause(cause, view.trap_pc)
        }
        None => {
            // Phase A: no TrapRecord stamp → not a formal SoftTrap delivery.
            halt_for_trap_cause(TrapCause::InvalidKcall, view.trap_pc)
        }
    }
}

fn dispatch_kcall(view: &SoftTrapView) -> i32 {
    match SYSTEM_POLICY.pre_orch(view) {
        FilterResult::Allow => {}
        deny @ FilterResult::Deny(_) => {
            enforce_filter(deny, "minikernel: L1 pre_orch Deny; halt\n");
        }
    }
    // Formal wire: call id in `A7`; profile via [`crate::kcall::active_table`].
    let status = crate::kcall::active_table().dispatch(view, view.a7);
    crate::kcall::check_status(status, view.trap_pc);
    status
}
