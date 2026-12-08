//! Experimental G7 execution boundaries. A handoff is never a terminal status.
//!
//! The transaction coordinator owns one step budget across every Kernel/USER
//! segment. Frame snapshots must not contain or replace this budget.

use super::call_gate::ExecutionHandoff;
use super::exit_status::VmExitStatus;

#[derive(Debug)]
pub enum ExecutionBoundary {
    Handoff(ExecutionHandoff),
    Terminated(VmExitStatus),
}

#[derive(Debug)]
pub struct ExecutionStepBudget {
    remaining: u32,
    consumed: u32,
    terminal: Option<VmExitStatus>,
}

impl ExecutionStepBudget {
    pub fn new(max_steps: u32) -> Self {
        Self {
            remaining: max_steps,
            consumed: 0,
            terminal: None,
        }
    }

    pub fn remaining(&self) -> u32 {
        self.remaining
    }
    pub fn consumed(&self) -> u32 {
        self.consumed
    }

    pub(crate) fn terminal(&self) -> Option<&VmExitStatus> {
        self.terminal.as_ref()
    }

    pub(crate) fn account(&mut self, steps: u32) {
        // The formal loop is bounded by remaining; this is a host invariant,
        // not another guest admission policy or a per-instruction charge.
        self.remaining = self
            .remaining
            .checked_sub(steps)
            .expect("bounded formal segment");
        self.consumed += steps;
    }

    pub(crate) fn terminate(&mut self, status: VmExitStatus) -> ExecutionBoundary {
        self.terminal = Some(status.clone());
        ExecutionBoundary::Terminated(status)
    }
}
