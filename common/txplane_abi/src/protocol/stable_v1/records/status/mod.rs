//! Frozen Status V1 codes for gate returns and kernel error normalization.
//!
//! **KCALL / SoftTrap path:** signed errno-style codes below (`STATUS_*`).
//! **HCALL path:** use unsigned [`crate::protocol::stable_v1::records::core::HCallStatusV1`]
//! (`HCALL_OK` …).
//! Do not mix the two spaces on the same wire.
//!
//! ## Failure disposition (T1-C2 / G11)
//!
//! | Class | Examples | Disposition |
//! |-------|----------|-------------|
//! | Business / wire errno | `STATUS_EINVAL`, `ENOENT`, `EFAULT`, `ENOSPC`, `SCOPE_DEPTH` | CONTEXT resume |
//! | Trap / table miss | `UNKNOWN_KCALL`, `USER_PRIVILEGED_ECALL`, `USER_FAULT` | terminate |
//! | Policy hard reject | `STATUS_EPERM` (`FilterResult::Deny`) | terminate |
//!
//! A later check layer may refine *when* Deny fires; it does not reopen
//! “Deny → errno resume” without a written exception.

/// Success.
pub const STATUS_OK: i32 = 0;

/// Permission / admission denial (maps former orch EPERM).
///
/// **T1-C2:** terminal — policy hard reject ends the transaction (no CONTEXT errno).
pub const STATUS_EPERM: i32 = -1;
/// Unknown target / missing object (maps former orch ENOENT).
pub const STATUS_ENOENT: i32 = -2;
/// Bad guest pointer / range (maps former orch EFAULT).
pub const STATUS_EFAULT: i32 = -14;
/// Invalid arguments (maps former orch EINVAL).
pub const STATUS_EINVAL: i32 = -22;
/// No slot / capacity (maps former orch ENOSPC).
pub const STATUS_ENOSPC: i32 = -28;
/// Nested invoke exceeds return-stack depth.
pub const STATUS_SCOPE_DEPTH: i32 = -105;

/// KCallTable has no handler for this KCALL id (or InvalidKcall / A7==0).
pub const STATUS_UNKNOWN_KCALL: i32 = -1001;
/// USER issued an HCALL id (interpreter delivers UserPrivilegedEcall).
pub const STATUS_USER_PRIVILEGED_ECALL: i32 = -1002;
/// Interpreter OutOfGas (not a KernelFault).
pub const STATUS_OUT_OF_GAS: i32 = -1003;
/// Kernel/ABI mismatch; interpreter fail-stops (not returned as normal KCALL status).
pub const STATUS_KERNEL_FAULT: i32 = -1004;
/// USER physical fault (illegal insn / bad fetch / faulting load-store).
pub const STATUS_USER_FAULT: i32 = -1005;

/// How the gate must treat a SoftTrap / KCALL failure status (T1-C2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureDisposition {
    /// Return errno to the caller via SoftTrap `HCALL_CONTEXT` resume.
    ErrnoResume,
    /// End the VM run (`terminate_*` / `sys_exit`); no USER CONTEXT resume.
    Terminate,
}

/// The first-paper profile has no catchable child-call failure. Every signed
/// errno-style status terminates; positive GK-internal codes use another space.
#[inline]
pub const fn is_terminal_user_error_status(status: i32) -> bool {
    status < STATUS_OK
}

#[inline]
pub const fn failure_disposition(status: i32) -> FailureDisposition {
    if is_terminal_user_error_status(status) {
        FailureDisposition::Terminate
    } else {
        FailureDisposition::ErrnoResume
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_failures_terminate_without_mixing_status_spaces() {
        for status in [STATUS_OK, 1, 42, i32::MAX] {
            assert_eq!(failure_disposition(status), FailureDisposition::ErrnoResume);
        }
        for status in [
            STATUS_EINVAL,
            STATUS_ENOENT,
            STATUS_EFAULT,
            STATUS_ENOSPC,
            STATUS_SCOPE_DEPTH,
            STATUS_EPERM,
            STATUS_UNKNOWN_KCALL,
            STATUS_USER_PRIVILEGED_ECALL,
            STATUS_USER_FAULT,
            STATUS_OUT_OF_GAS,
            STATUS_KERNEL_FAULT,
        ] {
            assert_eq!(failure_disposition(status), FailureDisposition::Terminate);
        }
    }
}
