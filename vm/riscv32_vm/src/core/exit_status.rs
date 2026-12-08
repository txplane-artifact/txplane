//! Structured VM termination, mirroring the failure model of the technical
//! baseline (§10) and T1 §7.
//!
//! The interpreter distinguishes typed outcomes so the host can decide whether
//! candidate effects may be committed. Only a normal finish is committable;
//! every failure class discards the whole transaction.

use std::fmt;
use txplane_abi::suite::stable_v1::term::TermSummaryV1;

/// Marker that carries the [`VmExitClass::KernelFault`] class across the string
/// boundary. Producers use [`kernel_fault_error`], consumers [`VmExitStatus::from_error`].
pub const KERNEL_FAULT_PREFIX: &str = "KernelFault: ";

/// Marker that carries the [`VmExitClass::OutOfGas`] class across the string boundary.
///
/// A separate prefix rather than a substring search, because T1 §7.2 makes
/// exhaustion a *resource* failure that must never be recorded as a `KernelFault`,
/// and a diagnostic that merely mentions gas must not be able to claim the class.
pub const OUT_OF_GAS_PREFIX: &str = "OutOfGas: ";

/// Marker that carries an expected host-service failure across the legacy string
/// boundary until the interpreter can return a [`VmExitStatus`].
pub const HOST_SERVICE_ERROR_PREFIX: &str = "HostServiceError: ";

/// Marker that carries a host invariant or node-internal failure across the legacy
/// string boundary until the interpreter can return a [`VmExitStatus`].
pub const HOST_FAULT_PREFIX: &str = "HostFault: ";
/// Node-local allocator/I/O refusal, not a deterministic guest resource status.
pub const HOST_RESOURCE_FAILURE_PREFIX: &str = "HostResourceFailure: ";

pub fn host_resource_failure(message: impl AsRef<str>) -> String {
    format!("{HOST_RESOURCE_FAILURE_PREFIX}{}", message.as_ref())
}

/// Unforgeable-by-accident marker used only by the feature-gated acceptance
/// controller.  Keeping this private to the crate prevents ordinary guest or
/// host diagnostics from claiming [`VmExitClass::HostFault`] by convention.
#[cfg(feature = "test-support")]
const TEST_SUPPORT_HOST_FAULT_PREFIX: &str = "\u{1e}txplane:test-support:host-fault\u{1f}";

/// Tag a diagnostic as a trusted-code failure.
pub fn kernel_fault_error(message: impl AsRef<str>) -> String {
    format!("{KERNEL_FAULT_PREFIX}{}", message.as_ref())
}

/// Tag a diagnostic as budget exhaustion.
pub fn out_of_gas_error(message: impl AsRef<str>) -> String {
    format!("{OUT_OF_GAS_PREFIX}{}", message.as_ref())
}

/// Tag an expected failure returned by a legal host service.
pub fn host_service_error(message: impl AsRef<str>) -> String {
    format!("{HOST_SERVICE_ERROR_PREFIX}{}", message.as_ref())
}

/// Tag a host invariant violation or node-internal failure.
pub fn host_fault_error(message: impl AsRef<str>) -> String {
    format!("{HOST_FAULT_PREFIX}{}", message.as_ref())
}

/// Tag an error produced by a deliberately armed test-only host fault point.
///
/// This function and its decoder branch do not exist in production builds.
/// It is intentionally crate-private: only trusted, feature-gated test hooks
/// may manufacture this exit class.
#[cfg(feature = "test-support")]
pub(crate) fn test_support_host_fault_error(message: impl AsRef<str>) -> String {
    format!("{TEST_SUPPORT_HOST_FAULT_PREFIX}{}", message.as_ref())
}

/// Whether a legacy string result already carries a non-user exit class.
///
/// The instruction executor uses this before physical-fault translation. Otherwise
/// an HCALL host failure would be mistaken for an illegal guest `ecall` before
/// [`VmExitStatus::from_error`] gets a chance to decode it.
pub(crate) fn is_typed_exit_error(error: &str) -> bool {
    if [
        KERNEL_FAULT_PREFIX,
        OUT_OF_GAS_PREFIX,
        HOST_SERVICE_ERROR_PREFIX,
        HOST_FAULT_PREFIX,
        HOST_RESOURCE_FAILURE_PREFIX,
    ]
    .iter()
    .any(|prefix| error.starts_with(prefix))
    {
        return true;
    }
    #[cfg(feature = "test-support")]
    {
        return error.starts_with(TEST_SUPPORT_HOST_FAULT_PREFIX);
    }
    #[cfg(not(feature = "test-support"))]
    false
}

/// Add the faulting PC to an interpreter error without destroying its class.
///
/// Classification is prefix-based, so wrapping a classified failure in a sentence
/// would silently demote it to [`VmExitClass::UserError`] — the one class the
/// guest kernel is allowed to normalise.
pub fn with_pc_context(error: impl Into<String>, pc: u32) -> String {
    let error = error.into();
    #[cfg(feature = "test-support")]
    if let Some(rest) = error.strip_prefix(TEST_SUPPORT_HOST_FAULT_PREFIX) {
        return format!("{TEST_SUPPORT_HOST_FAULT_PREFIX}{rest} (at PC=0x{pc:08X})");
    }
    for prefix in [
        KERNEL_FAULT_PREFIX,
        OUT_OF_GAS_PREFIX,
        HOST_SERVICE_ERROR_PREFIX,
        HOST_FAULT_PREFIX,
        HOST_RESOURCE_FAILURE_PREFIX,
    ] {
        if let Some(rest) = error.strip_prefix(prefix) {
            return format!("{prefix}{rest} (at PC=0x{pc:08X})");
        }
    }
    format!("Failed to execute instruction at PC=0x{pc:08X}: {error}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmExitClass {
    /// The guest finished and its candidate effects may be sealed.
    Completed,
    /// Illegal instruction, out-of-bounds access, unknown KCALL, policy refusal.
    /// The kernel normalises it; the transaction still fails as a whole.
    UserError,
    /// Interpreter budget exhausted: a resource failure of the transaction, never a
    /// trusted-code fault, and never normalised by the guest kernel.
    OutOfGas,
    /// Trusted code or ABI mismatch. Never re-enters the kernel.
    KernelFault,
    /// Expected failure of a legal HCALL that the kernel chose not to absorb.
    HostServiceError,
    /// Host invariant violation or node-internal failure.
    HostFault,
    HostResourceFailure,
}

impl VmExitClass {
    /// Only a completed run may commit candidate effects.
    pub fn effects_are_committable(self) -> bool {
        matches!(self, VmExitClass::Completed)
    }

    /// Whether the guest kernel may still observe and normalise the failure.
    pub fn reaches_kernel(self) -> bool {
        matches!(self, VmExitClass::UserError)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            VmExitClass::Completed => "Completed",
            VmExitClass::UserError => "UserError",
            VmExitClass::OutOfGas => "OutOfGas",
            VmExitClass::KernelFault => "KernelFault",
            VmExitClass::HostServiceError => "HostServiceError",
            VmExitClass::HostFault => "HostFault",
            VmExitClass::HostResourceFailure => "HostResourceFailure",
        }
    }
}

/// A terminated VM run: the class plus the diagnostic the interpreter produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmExitStatus {
    pub class: VmExitClass,
    pub detail: String,
    /// Present when the trusted guest kernel ended through
    /// `HCALL_EFFECT_FAIL_STOP`. Keeping the decoded record avoids reducing a
    /// stable status/cause/flags tuple to an opaque `KernelFault` string.
    pub kernel_fail_stop: Option<TermSummaryV1>,
}

impl VmExitStatus {
    pub fn new(class: VmExitClass, detail: impl Into<String>) -> Self {
        Self {
            class,
            detail: detail.into(),
            kernel_fail_stop: None,
        }
    }

    /// Construct the typed result of `HCALL_EFFECT_FAIL_STOP`.
    pub fn from_kernel_fail_stop(summary: TermSummaryV1) -> Self {
        Self {
            class: VmExitClass::KernelFault,
            detail: format!(
                "kernel fail-stop: slot_id={} status={} (0x{:08X}) cause=0x{:08X} flags=0x{:08X}",
                summary.slot_id,
                summary.status as i32,
                summary.status,
                summary.cause,
                summary.flags,
            ),
            kernel_fail_stop: Some(summary),
        }
    }

    /// Classify an interpreter error that has not yet crossed a fully typed boundary.
    ///
    /// Producers tag non-user failures with one of the dedicated prefixes so their
    /// class survives the legacy string boundary until every path returns a typed
    /// status. Untagged errors remain guest-visible `UserError`s.
    pub fn from_error(error: impl Into<String>) -> Self {
        let detail = error.into();
        #[cfg(feature = "test-support")]
        if let Some(rest) = detail.strip_prefix(TEST_SUPPORT_HOST_FAULT_PREFIX) {
            return Self::new(VmExitClass::HostFault, rest);
        }
        if let Some(rest) = detail.strip_prefix(KERNEL_FAULT_PREFIX) {
            return Self::new(VmExitClass::KernelFault, rest);
        }
        if let Some(rest) = detail.strip_prefix(OUT_OF_GAS_PREFIX) {
            return Self::new(VmExitClass::OutOfGas, rest);
        }
        if let Some(rest) = detail.strip_prefix(HOST_SERVICE_ERROR_PREFIX) {
            return Self::new(VmExitClass::HostServiceError, rest);
        }
        if let Some(rest) = detail.strip_prefix(HOST_FAULT_PREFIX) {
            return Self::new(VmExitClass::HostFault, rest);
        }
        if let Some(rest) = detail.strip_prefix(HOST_RESOURCE_FAILURE_PREFIX) {
            return Self::new(VmExitClass::HostResourceFailure, rest);
        }
        Self::new(VmExitClass::UserError, detail)
    }

    pub fn effects_are_committable(&self) -> bool {
        self.class.effects_are_committable()
    }
}

impl fmt::Display for VmExitStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.class.as_str(), self.detail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_resource_failure_survives_pc_context_without_becoming_oog() {
        let message = host_resource_failure("response allocation capacity overflow");
        assert!(is_typed_exit_error(&message));
        let status = VmExitStatus::from_error(with_pc_context(message, 0x1000));
        assert_eq!(status.class, VmExitClass::HostResourceFailure);
        assert!(!status.class.effects_are_committable());
        assert!(!status.class.reaches_kernel());
    }

    #[test]
    fn only_a_completed_run_may_commit_effects() {
        assert!(VmExitClass::Completed.effects_are_committable());
        for class in [
            VmExitClass::UserError,
            VmExitClass::OutOfGas,
            VmExitClass::KernelFault,
            VmExitClass::HostServiceError,
            VmExitClass::HostFault,
        ] {
            assert!(
                !class.effects_are_committable(),
                "{} must discard candidate effects",
                class.as_str()
            );
        }
    }

    /// A kernel fault must never be normalised by the guest kernel.
    #[test]
    fn only_user_errors_reach_the_kernel() {
        assert!(VmExitClass::UserError.reaches_kernel());
        for class in [
            VmExitClass::OutOfGas,
            VmExitClass::KernelFault,
            VmExitClass::HostFault,
            VmExitClass::HostServiceError,
        ] {
            assert!(!class.reaches_kernel(), "{}", class.as_str());
        }
    }

    #[test]
    fn kernel_faults_keep_their_class_across_the_string_boundary() {
        let status = VmExitStatus::from_error("KernelFault: undefined HCALL 0x81000009");
        assert_eq!(status.class, VmExitClass::KernelFault);
        assert!(!status.effects_are_committable());
        assert_eq!(
            status.to_string(),
            "KernelFault: undefined HCALL 0x81000009"
        );

        let user = VmExitStatus::from_error("Failed to execute instruction at PC=0x00004100");
        assert_eq!(user.class, VmExitClass::UserError);
    }

    #[test]
    fn kernel_fail_stop_keeps_the_typed_summary_and_formats_it() {
        let summary = TermSummaryV1::new(2, 0xFFFF_0001, 36);
        let status = VmExitStatus::from_kernel_fail_stop(summary);

        assert_eq!(status.class, VmExitClass::KernelFault);
        assert_eq!(status.kernel_fail_stop, Some(summary));
        assert!(status.detail.contains("slot_id=2"), "{}", status.detail);
        assert!(status.detail.contains("status=36"), "{}", status.detail);
        assert!(
            status.detail.contains("cause=0xFFFF0001"),
            "{}",
            status.detail
        );
        assert!(
            status.detail.contains("flags=0x00000000"),
            "{}",
            status.detail
        );
    }

    /// Adding PC context must not demote a kernel fault to a user error.
    #[test]
    fn pc_context_preserves_the_kernel_fault_class() {
        let wrapped = with_pc_context(
            kernel_fault_error("kernel attempted KCALL 0x5"),
            0x00C0_2030,
        );
        let status = VmExitStatus::from_error(wrapped);
        assert_eq!(status.class, VmExitClass::KernelFault);
        assert_eq!(
            status.detail,
            "kernel attempted KCALL 0x5 (at PC=0x00C02030)"
        );

        let guest = with_pc_context("unsupported instruction 0x0000000F", 0x0040_0010);
        assert_eq!(
            VmExitStatus::from_error(guest).class,
            VmExitClass::UserError
        );
    }

    /// Exhaustion survives the same wrapping, and stays out of the two classes it
    /// must never be confused with: it is not a trusted-code fault (§7.2), and the
    /// kernel does not get to normalise it (§7.2 forbids re-entering the kernel).
    #[test]
    fn exhaustion_keeps_its_class_and_is_neither_a_fault_nor_a_user_error() {
        let wrapped = with_pc_context(out_of_gas_error("instruction costs 4, 1 left"), 0x1001_0004);
        let status = VmExitStatus::from_error(wrapped);
        assert_eq!(status.class, VmExitClass::OutOfGas);
        assert_eq!(
            status.detail,
            "instruction costs 4, 1 left (at PC=0x10010004)"
        );
        assert!(!status.effects_are_committable());
        assert!(!status.class.reaches_kernel());

        // Merely naming gas does not claim the class; the prefix does.
        assert_eq!(
            VmExitStatus::from_error("the guest read gas_left, somehow").class,
            VmExitClass::UserError
        );
    }

    #[test]
    fn host_failures_keep_their_class_and_pc_context() {
        for (error, expected_class, expected_detail) in [
            (
                host_service_error("service refused"),
                VmExitClass::HostServiceError,
                "service refused (at PC=0x00C02030)",
            ),
            (
                host_fault_error("backend unavailable"),
                VmExitClass::HostFault,
                "backend unavailable (at PC=0x00C02030)",
            ),
        ] {
            assert!(is_typed_exit_error(&error));
            let status = VmExitStatus::from_error(with_pc_context(error, 0x00C0_2030));
            assert_eq!(status.class, expected_class);
            assert_eq!(status.detail, expected_detail);
            assert!(!status.effects_are_committable());
            assert!(!status.class.reaches_kernel());
        }

        assert_eq!(
            VmExitStatus::from_error("guest mentions HostFault: but has no leading tag").class,
            VmExitClass::UserError
        );
    }

    /// The real interpreter adds PC context after an instruction/ECALL error.
    /// A feature-gated injected host fault must keep its trusted class across
    /// that same boundary instead of being demoted to a guest-visible error.
    #[cfg(feature = "test-support")]
    #[test]
    fn test_support_host_fault_keeps_its_class_with_pc_context() {
        let wrapped = with_pc_context(
            test_support_host_fault_error("injected before atomic publication"),
            0x00C0_2030,
        );
        let status = VmExitStatus::from_error(wrapped);

        assert_eq!(status.class, VmExitClass::HostFault);
        assert_eq!(
            status.detail,
            "injected before atomic publication (at PC=0x00C02030)"
        );
        assert!(!status.effects_are_committable());
        assert!(!status.class.reaches_kernel());
    }
}
