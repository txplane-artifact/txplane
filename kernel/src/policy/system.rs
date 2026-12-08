// SPDX-License-Identifier: MPL-2.0

//! L1 system policy (method A): compile-time hooks in `kernel.elf`.
//!
//! Pipeline invariants (ecall-only, orch-only `a0`) stay in SoftTrap/`unified`;
//! this module holds **configurable** deny-list extensions.
//!
//! The Stable V1 interpreter authenticates USER origin before installing the
//! immutable TrapRecord and entering this kernel. The software privilege field
//! remains bookkeeping only; it is not a second admission authority.

use kernel_abi::gate::STATUS_EPERM;

use crate::{
    kernel_state::{self, PrivilegeMode},
    softtrap::SoftTrapView,
};

/// Result of an L1 policy check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterResult {
    Allow,
    /// Policy hard reject (T1-C2): must **terminate** the transaction — not CONTEXT errno.
    ///
    /// Carried errno is audit/legacy; [`enforce_filter`] always halts with
    /// [`STATUS_EPERM`].
    Deny(i32),
}

/// Apply L1/L2 filter: [`FilterResult::Allow`] continues; [`FilterResult::Deny`] never returns.
#[inline]
pub fn enforce_filter(result: FilterResult, reason: &'static str) {
    match result {
        FilterResult::Allow => {}
        FilterResult::Deny(_errno) => crate::gate_error::terminate_policy_deny(reason),
    }
}

/// System-wide admission hooks (deny-list style for configurable rules).
pub trait SystemPolicy {
    /// After SoftTrap GPR capture and ecall invariant; before orch dispatch.
    ///
    /// `entry_privilege` is the logical role **before** `enter_machine()` (expected: User).
    fn pre_softtrap(&self, view: &SoftTrapView, entry_privilege: PrivilegeMode) -> FilterResult;

    /// Optional gate at orch handler entry (by `a0` class).
    fn pre_orch(&self, _view: &SoftTrapView) -> FilterResult {
        FilterResult::Allow
    }

    /// Optional gate immediately before a root terminal transition.
    fn pre_halt(&self, _code: u32) -> FilterResult {
        FilterResult::Allow
    }
}

/// Default L1 policy: S3 logical M/U gate; other deny-list rules unset.
pub struct DefaultSystemPolicy;

/// Process-wide L1 policy instance.
pub static SYSTEM_POLICY: DefaultSystemPolicy = DefaultSystemPolicy;

impl SystemPolicy for DefaultSystemPolicy {
    fn pre_softtrap(&self, _view: &SoftTrapView, entry_privilege: PrivilegeMode) -> FilterResult {
        let service = kernel_state::privilege();
        debug_assert_eq!(
            service,
            PrivilegeMode::Machine,
            "S3: SoftTrap service role must be Machine after enter_machine"
        );
        debug_assert_eq!(
            entry_privilege,
            PrivilegeMode::User,
            "S3: SoftTrap entry expected from logical User"
        );

        check_s3(entry_privilege, service)
    }
}

/// S3 admission (pure): SoftTrap entry from logical User, service as Machine.
#[inline]
pub(crate) fn check_s3(entry_privilege: PrivilegeMode, service_privilege: PrivilegeMode) -> FilterResult {
    if entry_privilege != PrivilegeMode::User {
        return FilterResult::Deny(STATUS_EPERM);
    }
    if service_privilege != PrivilegeMode::Machine {
        return FilterResult::Deny(STATUS_EPERM);
    }
    FilterResult::Allow
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s3_allows_user_entry_machine_service() {
        assert_eq!(
            check_s3(PrivilegeMode::User, PrivilegeMode::Machine),
            FilterResult::Allow
        );
    }

    #[test]
    fn s3_denies_machine_entry() {
        assert_eq!(
            check_s3(PrivilegeMode::Machine, PrivilegeMode::Machine),
            FilterResult::Deny(STATUS_EPERM)
        );
    }

    #[test]
    fn s3_denies_user_service() {
        assert_eq!(
            check_s3(PrivilegeMode::User, PrivilegeMode::User),
            FilterResult::Deny(STATUS_EPERM)
        );
    }

    #[test]
    fn filter_deny_is_policy_hard_reject_status() {
        // Disposition SSOT lives in kernel_abi; Deny always uses EPERM class.
        assert!(kernel_abi::gate::is_terminal_user_error_status(STATUS_EPERM));
        assert_eq!(
            kernel_abi::gate::failure_disposition(STATUS_EPERM),
            kernel_abi::gate::FailureDisposition::Terminate
        );
        assert_eq!(
            kernel_abi::gate::failure_disposition(kernel_abi::gate::STATUS_EINVAL),
            kernel_abi::gate::FailureDisposition::ErrnoResume
        );
    }
}
