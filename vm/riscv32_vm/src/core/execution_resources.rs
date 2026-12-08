//! F/P/H USER resource ownership. T does not compile this module.
#[cfg(feature = "e07-execution-host-frames")]
use crate::core::base_vm::UserFrameContext;
use crate::core::base_vm::{BaseVMImpl, UserExecutionInstance};
use crate::core::call_gate::{ExecutionHandoff, UserTrapBoundary, ValidatedUserContext};
use crate::core::execution_boundary::{ExecutionBoundary, ExecutionStepBudget};
use crate::core::exit_status::{VmExitClass, VmExitStatus};
use crate::core::memory_view::MemoryViewMetadata;
use std::collections::BTreeMap;
use txplane_abi::suite::stable_v1::{
    kcall::{KCALL_CALL, KCALL_RETURN},
    trap::TRAP_KCALL,
};

use super::{Organization, ORGANIZATION};

/// Content identities are supplied by the verified common preparation path.
/// Backend, formal loop, ABI implementation and instruction Gas schedule are
/// frozen by this artifact; a pool never crosses builds or Factories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompatibilityKey {
    pub suite: u32,
    pub kernel_sha256: [u8; 32],
    pub profile_seal: [u8; 32],
    pub domain_load_keys: Vec<[u8; 32]>,
}

/// This pool is separate from the existing transaction-engine cache. Reclaimed
/// resources remain pending until the Chain has its final receipt outcome.
#[derive(Default)]
pub struct ExecutionPool {
    key: Option<CompatibilityKey>,
    idle: Vec<UserExecutionInstance>,
    pending: BTreeMap<u64, ExecutionSession>,
}

impl ExecutionPool {
    pub fn begin(&mut self, key: CompatibilityKey) -> ExecutionSession {
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        let _span = crate::e07_execution_probe::span("pool_begin_ns");
        if self.key.as_ref() != Some(&key) {
            self.idle.clear();
            self.key = Some(key.clone());
        }
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        {
            crate::e07_execution_probe::event("begin", "pool", 0, 0, self.idle.len() as u64);
            crate::e07_execution_probe::peak("idle_user_instances", self.idle.len());
        }
        ExecutionSession::new(key, std::mem::take(&mut self.idle))
    }

    pub fn stage_reclaimed(
        &mut self,
        transaction_id: u64,
        session: ExecutionSession,
    ) -> Result<(), String> {
        if !session.reclaimed || self.pending.contains_key(&transaction_id) {
            return Err("G7 resource release lacks unique reclaimed transaction ownership".into());
        }
        if matches!(
            ORGANIZATION,
            Organization::FramePool | Organization::HostFrames
        ) {
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            crate::e07_execution_probe::event("stage_pending", "pool", transaction_id, 0, 0);
            self.pending.insert(transaction_id, session);
        }
        Ok(())
    }

    pub fn finalize(&mut self, transaction_id: u64, committed: bool) {
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        let _span = crate::e07_execution_probe::span("pool_finalize_ns");
        let Some(mut session) = self.pending.remove(&transaction_id) else {
            return;
        };
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        crate::e07_execution_probe::event(
            "finalize",
            "pool",
            transaction_id,
            0,
            u64::from(committed),
        );
        if self.key.as_ref() != Some(&session.key) {
            return;
        }
        // Untouched inherited P resources were never exposed to this transaction.
        let mut reusable = std::mem::take(&mut session.untouched);
        if ORGANIZATION == Organization::FramePool && committed {
            reusable.append(&mut session.returned);
        }
        #[cfg(feature = "e07-execution-host-frames")]
        if !matches!(
            session.terminal,
            Some(
                VmExitClass::HostFault
                    | VmExitClass::HostResourceFailure
                    | VmExitClass::KernelFault
                    | VmExitClass::HostServiceError
            ) | None
        ) {
            if let Some(executor) = session.shared.take() {
                reusable.push(executor);
            }
        }
        let limit = if ORGANIZATION == Organization::HostFrames {
            1
        } else {
            session.max_idle
        };
        let room = limit.saturating_sub(self.idle.len());
        self.idle.extend(reusable.into_iter().take(room));
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        {
            crate::e07_execution_probe::peak("idle_user_instances", self.idle.len());
            for instance in &self.idle {
                crate::e07_execution_probe::event(
                    "published_idle",
                    "user",
                    instance.resource_id(),
                    0,
                    transaction_id,
                );
            }
        }
    }

    /// Called at the existing Factory invalidation/ledger-restore barrier.
    pub fn clear(&mut self) {
        self.idle.clear();
        self.pending.clear();
        self.key = None;
    }
}

struct Frame {
    view: u32,
    metadata: MemoryViewMetadata,
    #[cfg(not(feature = "e07-execution-host-frames"))]
    instance: UserExecutionInstance,
    #[cfg(feature = "e07-execution-host-frames")]
    context: UserFrameContext,
}

/// All resources touched by one transaction are held here until final outcome.
/// Only empty, sanitized full instances enter the P provisional sibling pool.
pub struct ExecutionSession {
    key: CompatibilityKey,
    frames: Vec<Frame>,
    untouched: Vec<UserExecutionInstance>,
    returned: Vec<UserExecutionInstance>,
    #[cfg(feature = "e07-execution-host-frames")]
    shared: Option<UserExecutionInstance>,
    terminal: Option<VmExitClass>,
    max_idle: usize,
    reclaimed: bool,
}

impl ExecutionSession {
    fn new(key: CompatibilityKey, idle: Vec<UserExecutionInstance>) -> Self {
        Self {
            key,
            frames: Vec::new(),
            untouched: idle,
            returned: Vec::new(),
            #[cfg(feature = "e07-execution-host-frames")]
            shared: None,
            terminal: None,
            max_idle: 0,
            reclaimed: false,
        }
    }

    pub fn run(&mut self, canonical: &mut BaseVMImpl, max_steps: u32) -> VmExitStatus {
        if self.terminal.is_some() || self.reclaimed {
            return VmExitStatus::new(VmExitClass::HostFault, "G7 session executed more than once");
        }
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        crate::e07_execution_probe::execution_start(canonical.g7_resource_id());
        self.max_idle = canonical.state.memory_views.config().max_slots as usize;
        let mut budget = ExecutionStepBudget::new(max_steps);
        let mut request: Option<UserTrapBoundary> = None;
        let status = loop {
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            let kernel_span = crate::e07_execution_probe::span("kernel_segment_ns");
            let boundary = canonical.run_until_execution_boundary(&mut budget);
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            drop(kernel_span);
            match boundary {
                ExecutionBoundary::Terminated(status) => break status,
                ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(_)) => {
                    break host_fault("G7 split path executed USER in the Kernel container");
                }
                ExecutionBoundary::Handoff(ExecutionHandoff::UserContext(context)) => {
                    if let Err(error) = self.select_context(&context, request.as_ref()) {
                        break host_fault(&error);
                    }
                    #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                    let user_span = crate::e07_execution_probe::span("user_segment_ns");
                    let frame = self.frames.last_mut().expect("selected frame");
                    #[cfg(not(feature = "e07-execution-host-frames"))]
                    let boundary = frame.instance.run(canonical, context, &mut budget);
                    #[cfg(feature = "e07-execution-host-frames")]
                    let boundary = self
                        .shared
                        .as_mut()
                        .expect("one H executor")
                        .run_with_frame(canonical, context, &mut budget, &mut frame.context);
                    #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                    drop(user_span);
                    match boundary {
                        ExecutionBoundary::Terminated(status) => break status,
                        ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(trap)) => {
                            if trap.view() != frame.view || trap.metadata() != Some(frame.metadata)
                            {
                                break host_fault(
                                    "G7 USER trap differs from the selected frame binding",
                                );
                            }
                            request = Some(trap);
                        }
                        ExecutionBoundary::Handoff(ExecutionHandoff::UserContext(_)) => {
                            break host_fault("G7 USER resource dispatched Kernel instructions");
                        }
                    }
                }
            }
        };
        self.terminal = Some(status.class);
        status
    }

    fn select_context(
        &mut self,
        context: &ValidatedUserContext,
        request: Option<&UserTrapBoundary>,
    ) -> Result<(), String> {
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        let _span = crate::e07_execution_probe::span("context_selection_ns");
        let view = context.record().target_memory_view;
        let metadata = context.metadata();
        if let Some(current) = self.frames.last() {
            let request = request.ok_or("G7 resumed without a USER request")?;
            if request.view() != current.view || request.metadata() != Some(current.metadata) {
                return Err("G7 request is not bound to the active frame".into());
            }
            if current.view == view {
                return if current.metadata == metadata {
                    Ok(())
                } else {
                    Err("G7 active frame generation changed".into())
                };
            }
            if request.record().cause != TRAP_KCALL {
                return Err("G7 fault resumed a different frame".into());
            }
            match request.record().gpr[17] {
                KCALL_CALL => {
                    if self.frames.iter().any(|frame| {
                        frame.view == view || frame.metadata.owner_slot == metadata.owner_slot
                    }) {
                        return Err(
                            "G7 child activation overlaps an active or suspended ancestor".into(),
                        );
                    }
                }
                KCALL_RETURN => {
                    let parent = self
                        .frames
                        .len()
                        .checked_sub(2)
                        .and_then(|i| self.frames.get(i))
                        .ok_or("G7 return has no parent")?;
                    if parent.view != view || parent.metadata != metadata {
                        return Err("G7 return does not select the immediate parent".into());
                    }
                    return self.return_child();
                }
                _ => return Err("G7 ordinary KCALL switched frames".into()),
            }
        } else if request.is_some() {
            return Err("G7 root activation followed an unowned USER request".into());
        }
        if self.frames.len() >= self.max_idle {
            return Err("G7 verified activation exceeds frozen slot geometry".into());
        }
        #[cfg(not(feature = "e07-execution-host-frames"))]
        let instance = if ORGANIZATION == Organization::FramePool {
            let (instance, hit) = if let Some(instance) = self.returned.pop() {
                (instance, "checkout_provisional")
            } else if let Some(instance) = self.untouched.pop() {
                (instance, "checkout_idle")
            } else {
                (UserExecutionInstance::new(), "miss")
            };
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            crate::e07_execution_probe::event(
                hit,
                "pool",
                instance.resource_id(),
                view,
                metadata.execution_epoch,
            );
            #[cfg(not(any(feature = "e07-probe-count", feature = "e07-probe-trace")))]
            let _ = hit;
            instance
        } else {
            UserExecutionInstance::new()
        };
        #[cfg(feature = "e07-execution-host-frames")]
        if self.shared.is_none() {
            let (instance, hit) = if let Some(instance) = self.untouched.pop() {
                (instance, "shared_checkout_idle")
            } else {
                (UserExecutionInstance::new(), "shared_miss")
            };
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            crate::e07_execution_probe::event(
                hit,
                "pool",
                instance.resource_id(),
                view,
                metadata.execution_epoch,
            );
            #[cfg(not(any(feature = "e07-probe-count", feature = "e07-probe-trace")))]
            let _ = hit;
            self.shared = Some(instance);
        }
        self.frames.push(Frame {
            view,
            metadata,
            #[cfg(not(feature = "e07-execution-host-frames"))]
            instance,
            #[cfg(feature = "e07-execution-host-frames")]
            context: UserFrameContext::new(context),
        });
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        {
            let frame = self.frames.last().expect("activated frame");
            #[cfg(not(feature = "e07-execution-host-frames"))]
            {
                crate::e07_execution_probe::event(
                    "activate",
                    "user",
                    frame.instance.resource_id(),
                    view,
                    metadata.execution_epoch,
                );
                crate::e07_execution_probe::peak("active_user_instances", self.frames.len());
            }
            #[cfg(feature = "e07-execution-host-frames")]
            {
                crate::e07_execution_probe::event(
                    "activate",
                    "context",
                    frame.context.resource_id(),
                    view,
                    metadata.execution_epoch,
                );
                crate::e07_execution_probe::event(
                    "context_executor",
                    "user",
                    self.shared.as_ref().expect("H executor").resource_id(),
                    view,
                    frame.context.resource_id(),
                );
                crate::e07_execution_probe::peak("active_user_instances", 1);
                crate::e07_execution_probe::peak("active_contexts", self.frames.len());
            }
        }
        Ok(())
    }

    fn return_child(&mut self) -> Result<(), String> {
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        let _span = crate::e07_execution_probe::span("frame_release_ns");
        #[cfg(not(feature = "e07-execution-host-frames"))]
        if ORGANIZATION == Organization::FramePool {
            self.frames
                .last_mut()
                .expect("returning child")
                .instance
                .sanitize()?;
        }
        let frame = self.frames.pop().expect("returning child");
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        {
            #[cfg(not(feature = "e07-execution-host-frames"))]
            crate::e07_execution_probe::event(
                "frame_release",
                "user",
                frame.instance.resource_id(),
                frame.view,
                frame.metadata.execution_epoch,
            );
            #[cfg(feature = "e07-execution-host-frames")]
            crate::e07_execution_probe::event(
                "frame_release",
                "context",
                frame.context.resource_id(),
                frame.view,
                frame.metadata.execution_epoch,
            );
        }
        #[cfg(not(feature = "e07-execution-host-frames"))]
        if ORGANIZATION == Organization::FramePool {
            self.returned.push(frame.instance);
        }
        #[cfg(feature = "e07-execution-host-frames")]
        drop(frame);
        Ok(())
    }

    /// This follows canonical reclaim, not merely the interpreter terminal.
    /// A partial failure retains all still-owned resources for retry/quarantine.
    pub fn reclaim(&mut self) -> Result<(), String> {
        if self.reclaimed {
            return Ok(());
        }
        while !self.frames.is_empty() {
            self.return_child()?;
        }
        #[cfg(feature = "e07-execution-host-frames")]
        if let Some(executor) = self.shared.as_mut() {
            executor.sanitize()?;
        }
        self.reclaimed = true;
        Ok(())
    }
}

fn host_fault(message: &str) -> VmExitStatus {
    VmExitStatus::new(VmExitClass::HostFault, message)
}

#[cfg(test)]
#[path = "execution_organization_tests.rs"]
mod tests;
