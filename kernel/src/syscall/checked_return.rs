//! Kernel-local proof of the callee return ABI check. Never a guest ABI token.
//!
//! Creation and consumption are on the same synchronous RETURN path, with only
//! the read-only resource-limit check between them. No user execution, policy
//! callback, frame mutation, or context switch may be inserted in that interval.
//! Entry ABI plans are immutable for the transaction. This is not a cache.

use kernel_abi::gate::FrameID;

use crate::{entry_abi, frame_table, pmp};

/// Private fields prevent unchecked construction or payload substitution. Moving
/// the value into the exit path consumes it; it deliberately is not Copy/Clone.
pub(super) struct CheckedReturn {
    slot: u32,
    frame: FrameID,
    plan: entry_abi::RuntimeEntryPlan,
    result_ptr: u32,
    result_len: u32,
}

impl CheckedReturn {
    /// The caller has already validated the child input window. This proof covers
    /// the return ABI only; resource, parent window and Grant checks still apply.
    pub(super) fn check(slot: u32, result_ptr: u32, result_len: u32) -> Result<Self, entry_abi::EntryAbiError> {
        let plan = entry_abi::check_return_on_slot(slot, result_len)?;
        Ok(Self {
            slot,
            frame: frame_table::slot_frame(slot),
            plan,
            result_ptr,
            result_len,
        })
    }

    /// Fail closed before PCB/IPC/Grant mutation if this handoff no longer refers
    /// to the active child. In particular, slot reuse does not reuse the proof.
    pub(super) fn consume(self) -> Option<(u32, u32, u32, entry_abi::RuntimeEntryPlan)> {
        if pmp::current_active_pid() != self.slot || frame_table::slot_frame(self.slot) != self.frame {
            return None;
        }
        Some((self.slot, self.result_ptr, self.result_len, self.plan))
    }
}
