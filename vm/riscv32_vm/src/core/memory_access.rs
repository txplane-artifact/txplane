//! Backend-neutral memory access result used at the execution boundary.

use super::exit_status::is_typed_exit_error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessFaultClass {
    GuestAccess,
    KernelFault,
    HostFault,
}

/// Host-only access identity. No field is added to the frozen Guest ABI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessRequest {
    pub user: bool,
    pub kind: super::memory_view::AccessKind,
    pub guest_address: u32,
    pub width: u32,
    pub source_pc: u32,
    pub target_pc: Option<u32>,
    pub publication_id: u64,
    pub engine_id: u64,
    pub authorization_revision: u64,
    pub canonical_generation: u64,
    pub view_id: u32,
    pub view_epoch: u64,
    pub window_id: usize,
    pub evidence_version: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveredAccess {
    pub signal: i32,
    pub si_code: i32,
    pub host_address: usize,
    pub host_pc: usize,
    pub recovery_pc: usize,
    pub sequence: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectedAccessFault {
    pub class: AccessFaultClass,
    pub request: AccessRequest,
    pub recovered: Option<RecoveredAccess>,
    pub detail: String,
}

/// A memory access that did not produce a value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccessFault {
    /// The current logical mapping rejected the guest access.  USER execution
    /// may convert this into the frozen physical-exception path.
    GuestAccess(String),
    /// A typed trusted/host termination already exists and must be propagated;
    /// it must never be reclassified as an instruction-access trap.
    Terminal(String),
    /// Scheme-2 faults are classified before reaching any legacy String API.
    Detected(DetectedAccessFault),
}

impl AccessFault {
    pub fn is_terminal(&self) -> bool {
        match self {
            Self::GuestAccess(_) => false,
            Self::Terminal(_) => true,
            Self::Detected(fault) => fault.class != AccessFaultClass::GuestAccess,
        }
    }
    #[must_use]
    pub fn from_legacy(error: String) -> Self {
        if is_typed_exit_error(&error) {
            Self::Terminal(error)
        } else {
            Self::GuestAccess(error)
        }
    }

    #[must_use]
    pub fn into_detail(self) -> String {
        match self {
            Self::GuestAccess(detail) | Self::Terminal(detail) => detail,
            Self::Detected(fault) => match fault.class {
                AccessFaultClass::GuestAccess => fault.detail,
                AccessFaultClass::KernelFault => {
                    super::exit_status::kernel_fault_error(fault.detail)
                }
                AccessFaultClass::HostFault => super::exit_status::host_fault_error(fault.detail),
            },
        }
    }
}

/// Common access result. More backend-specific structured fields can be added
/// without changing the instruction executor's Guest-versus-terminal decision.
pub type AccessOutcome<T> = Result<T, AccessFault>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::exit_status::host_fault_error;

    #[test]
    fn untyped_translation_error_remains_guest_access() {
        assert!(matches!(
            AccessFault::from_legacy("read denied".to_owned()),
            AccessFault::GuestAccess(_)
        ));
    }

    #[test]
    fn typed_host_fault_cannot_become_guest_access() {
        assert!(matches!(
            AccessFault::from_legacy(host_fault_error("stale execution mapping")),
            AccessFault::Terminal(_)
        ));
    }
}
