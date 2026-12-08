// SPDX-License-Identifier: MPL-2.0

//! SlotState and FrameTable commit in one Kernel-owned step (T3 complete frame correspondence).
//!
//! CALL activate, child RETURN, root finalize, and candidate abort all update
//! the slot lifecycle and the frame bind in the same function.

use kernel_abi::gate::is_assigned_frame_id;

/// CALL success: parent RUNNING→SUSPENDED and child READY→RUNNING together.
///
/// Child must already have an Unfinished FrameTable bind (`publish_cross_domain`).
#[inline]
pub fn commit_activate(parent_pid: u32, child_pid: u32) {
    let child_frame_id = crate::frame_table::slot_frame(child_pid);
    debug_assert!(is_assigned_frame_id(child_frame_id));
    debug_assert!(is_assigned_frame_id(crate::frame_table::slot_frame(parent_pid)));
    if crate::active_tx_policy::commit_candidate(child_frame_id).is_err() {
        crate::gate_error::terminate_internal(
            crate::gate_error::exit::EXECUTION_PROFILE,
            "txplane: effect policy candidate commit mismatch\n",
        );
    }
    crate::resource_ledger::on_cross_domain_activated(parent_pid, child_pid);
}

/// Child RETURN: mark frame Returned + unbind, then child FREE and parent RUNNING.
#[inline]
pub fn commit_child_return(parent_pid: u32, child_pid: u32, result_len: u32) {
    let _ = crate::frame_table::complete_returned_on_slot(child_pid);
    crate::resource_ledger::on_child_return(parent_pid, child_pid, result_len);
    crate::slot_context::invalidate(child_pid);
}

/// Root success RETURN: unbind root frame and enter SlotState FINALIZING.
#[inline]
pub fn commit_root_finalizing(root_pid: u32) {
    let _ = crate::frame_table::complete_returned_on_slot(root_pid);
    crate::resource_ledger::on_root_finalizing(root_pid);
}

#[cfg(test)]
mod tests {
    use kernel_abi::{
        gate::{FRAME_ID_NONE, FRAME_ID_ROOT},
        resource_ledger::SlotStateV1,
    };

    use super::*;
    use crate::{frame_table, resource_ledger};

    #[test]
    fn commit_activate_and_return_no_half_update() {
        frame_table::reset_for_test();
        resource_ledger::reset_for_test();
        assert!(frame_table::publish_root(1, 0xA, 0));
        resource_ledger::init_root(1);
        resource_ledger::on_child_preparing(2);
        let fid = frame_table::publish_cross_domain(1, 2, 0xB, 0);
        assert_ne!(fid, FRAME_ID_NONE);
        resource_ledger::on_candidate_ready(2);
        commit_activate(1, 2);

        assert_eq!(resource_ledger::state_of(1), SlotStateV1::Suspended);
        assert_eq!(resource_ledger::state_of(2), SlotStateV1::Running);
        assert_eq!(frame_table::slot_frame(1), FRAME_ID_ROOT);
        assert_eq!(frame_table::slot_frame(2), fid);

        commit_child_return(1, 2, 4);
        assert_eq!(resource_ledger::state_of(2), SlotStateV1::Free);
        assert_eq!(resource_ledger::state_of(1), SlotStateV1::Running);
        assert_eq!(frame_table::slot_frame(2), FRAME_ID_NONE);
        assert_eq!(frame_table::slot_frame(1), FRAME_ID_ROOT);
        let rec = frame_table::record(fid).unwrap();
        assert_eq!(rec.final_state, frame_table::FrameFinalState::Returned);
    }
}
