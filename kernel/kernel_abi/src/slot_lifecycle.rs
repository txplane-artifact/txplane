//! Kernel-private SlotState transition validation.
//!
//! The SlotState byte encoding and permitted edges remain selected shared
//! Stable V1 records.  This adapter adds only Kernel-local admission rules: pid
//! zero is reserved and an illegal edge is never silently accepted in a
//! release Kernel.  It is not a new wire format.

use crate::resource_ledger::{SlotStateV1, slot_state_transition_allowed};

/// Why a Kernel SlotState update is rejected before it mutates state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotTransitionError {
    ReservedPid,
    IllegalEdge,
}

/// Validates a single Kernel-local SlotState state-machine edge.
#[inline]
pub const fn validate_slot_transition(pid: u32, from: SlotStateV1, to: SlotStateV1) -> Result<(), SlotTransitionError> {
    if pid == 0 {
        return Err(SlotTransitionError::ReservedPid);
    }
    if !slot_state_transition_allowed(from, to) {
        return Err(SlotTransitionError::IllegalEdge);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{SlotTransitionError, validate_slot_transition};
    use crate::resource_ledger::SlotStateV1;

    #[test]
    fn valid_lifecycle_edges_accept_root_and_cross_domain_progression() {
        use SlotStateV1::{Free, Preparing, Ready, Running};

        assert_eq!(validate_slot_transition(1, Free, Running), Ok(()));
        assert_eq!(validate_slot_transition(2, Free, Preparing), Ok(()));
        assert_eq!(validate_slot_transition(2, Preparing, Ready), Ok(()));
        assert_eq!(validate_slot_transition(2, Ready, Running), Ok(()));
    }

    #[test]
    fn reserved_pid_and_illegal_edges_are_fail_closed() {
        use SlotStateV1::{Free, Ready, Running};

        assert_eq!(
            validate_slot_transition(0, Free, Running),
            Err(SlotTransitionError::ReservedPid)
        );
        assert_eq!(
            validate_slot_transition(2, Free, Ready),
            Err(SlotTransitionError::IllegalEdge)
        );
    }
}
