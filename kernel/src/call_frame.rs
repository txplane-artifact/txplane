//! Derived, Kernel-private return facts attached to the existing FrameID.
//! FrameTable, SlotContext and GrantTable remain the authorities. No guest
//! token, extra call identity or independent object write lease is introduced.
use kernel_abi::{
    gate::{SavedUserContextV1, is_assigned_frame_id},
    layout::{
        POOL_USER_PID_MAX,
        gk::{gk_process_slot_base, gk_slot_end},
    },
};

use crate::{frame_table, grant, hcall, pmp, slot_context};

#[derive(Clone, Copy)]
struct CallFrame {
    parent: u32,
    caller_contract: u32,
    parent_frame: u32,
    child_frame: u32,
    parent_view: u32,
    context_generation: u32,
    grants: Option<grant::ResumeGrantFacts>,
    committed: bool,
}

static CALLS: gkostd::cell::SingleHartCell<[Option<CallFrame>; POOL_USER_PID_MAX as usize + 1]> =
    gkostd::cell::SingleHartCell::new([None; POOL_USER_PID_MAX as usize + 1]);

/// Prepare before any child Grant/materialization can mutate the parent facts.
pub(crate) fn stage(parent: u32, child: u32) {
    let candidate = (|| {
        let context = slot_context::get(parent)?;
        let parent_view = slot_context::source_view_id(parent);
        let parent_frame = frame_table::slot_frame(parent);
        let child_frame = frame_table::slot_frame(child);
        let sp = context.gpr[2];
        if !is_assigned_frame_id(parent_frame)
            || !is_assigned_frame_id(child_frame)
            || !frame_table::ancestry_matches_pcb_parent(child, parent)
            || parent_view == 0
            || parent_view != hcall::view_id_for_pid(parent)
            || context.next_pc & 3 != 0
            || context.gpr[0] != 0
            || sp == 0
            || sp & 15 != 0
            || sp < gk_process_slot_base(parent)
            || sp >= gk_slot_end(parent)
        {
            return None;
        }
        Some(CallFrame {
            parent,
            caller_contract: crate::syscall::orch_trap::pinned_call_caller_handle(),
            parent_frame,
            child_frame,
            parent_view,
            context_generation: slot_context::import_gen(parent),
            // CALL-site identity is required even when interval fast-resume
            // facts are unavailable. Ownership RETURN must not depend on a cache.
            grants: grant::resume_facts(parent, parent_view),
            committed: false,
        })
    })();
    CALLS.with_mut(|calls| {
        if let Some(row) = calls.get_mut(child as usize) {
            *row = candidate;
        }
    });
}

/// Publish only after the existing activation transaction committed.
pub(crate) fn commit(child: u32) {
    CALLS.with_mut(|calls| {
        if let Some(Some(row)) = calls.get_mut(child as usize) {
            row.committed = frame_table::slot_frame(child) == row.child_frame
                && frame_table::ancestry_matches_pcb_parent(child, row.parent);
        }
    });
}

/// Non-Copy proof: consumed once, before the child FrameID is retired.
pub(crate) struct SavedReturn(CallFrame);
pub(crate) struct VerifiedParentContext(SavedUserContextV1);

/// Borrow the saved call only after its live parent binding was checked. This
/// local proof cannot outlive the consumed SavedReturn or be constructed by a
/// Grant caller; it does not certify the mutable authorization epochs.
pub(crate) struct VerifiedParentIdentity<'a>(&'a CallFrame);

impl VerifiedParentIdentity<'_> {
    pub(crate) fn binding(&self) -> (u32, u32, u32) {
        (self.0.parent, self.0.parent_view, self.0.parent_frame)
    }
}

pub(crate) fn take_return(child: u32, parent: u32) -> Option<SavedReturn> {
    let frame = CALLS.with_mut(|calls| calls.get_mut(child as usize)?.take())?;
    if !frame.committed
        || frame.parent != parent
        || pmp::current_active_pid() != child
        || frame_table::slot_frame(child) != frame.child_frame
        || frame_table::slot_frame(parent) != frame.parent_frame
        || !frame_table::ancestry_matches_pcb_parent(child, parent)
    {
        return None;
    }
    Some(SavedReturn(frame))
}

impl SavedReturn {
    /// Actual CALL-site member, not the parent's entry member. Never supplied
    /// by the returning guest; retained across nested calls and callbacks.
    pub(crate) fn caller_contract(&self) -> u32 {
        self.0.caller_contract
    }

    /// Grant cleanup, result copy and parent activation precede this check.
    /// Mapping/Host generations are independently checked by the VM before
    /// USER publication. A changed Grant/projection uses the existing full
    /// convergence path, including callback restoration.
    pub(crate) fn restore(self) -> Option<VerifiedParentContext> {
        let f = self.0;
        if pmp::current_active_pid() != f.parent
            || frame_table::slot_frame(f.parent) != f.parent_frame
            || slot_context::import_gen(f.parent) != f.context_generation
            || slot_context::source_view_id(f.parent) != f.parent_view
            || hcall::active_user_view_id() != f.parent_view
        {
            return None;
        }
        // Discharge interval recovery before constructing a USER-ready proof.
        // Keep the existing single return aggregate; failure is terminal here
        // rather than wrapping/copying a whole GPR context in another Result.
        match grant::resume_verified_intervals(VerifiedParentIdentity(&f), f.grants.as_ref()?) {
            Ok(true) => {}
            Ok(false) => return None,
            Err(_) => crate::gate_error::terminate_internal(
                crate::gate_error::exit::CANDIDATE_PREPARE,
                "PERF_TRACE_GK event=parent_interval_restore_failed stage=GK·trap\n",
            ),
        }
        // SlotContext already owns the trusted suspended snapshot. The import
        // generation and source view above bind it to this exact call; a second
        // full register file in CallFrame only adds copies on every CALL/RETURN.
        // No USER or mutation runs between these checks and this read.
        Some(VerifiedParentContext(slot_context::get(f.parent)?))
    }
}

/// Grant unit tests exercise mutable authorization and interval failures. Live
/// identity admission is exercised through SavedReturn by the call-frame tests.
#[cfg(test)]
pub(crate) fn resume_intervals_for_test(
    pid: u32,
    view: u32,
    frame: u32,
    facts: &grant::ResumeGrantFacts,
) -> Result<bool, grant::GrantError> {
    let saved = CallFrame {
        parent: pid,
        caller_contract: 0,
        parent_view: view,
        parent_frame: frame,
        child_frame: frame,
        context_generation: 1,
        grants: Some(*facts),
        committed: true,
    };
    grant::resume_verified_intervals(VerifiedParentIdentity(&saved), facts)
}

impl VerifiedParentContext {
    pub(crate) fn into_context(self) -> SavedUserContextV1 {
        self.0
    }
}
