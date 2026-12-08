//! A real USER execution container with its own CPU, gate and selected mappings.
//! The canonical transaction retains its Kernel mappings and ledger authority.

use super::BaseVMImpl;
use crate::core::call_gate::{ExecutionHandoff, ExecutionMode, ValidatedUserContext};
use crate::core::execution_boundary::{ExecutionBoundary, ExecutionStepBudget};
use crate::core::exit_status::{VmExitClass, VmExitStatus};
use crate::core::memory_view::UserExecutionBinding;

/// Lightweight H frame state. It owns no VM, dispatcher, physical arena or
/// mapping table. Only a Kernel-validated context can bind/update its CPU image.
pub struct UserFrameContext {
    #[cfg(all(
        feature = "e07-execution",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    identity: crate::e07_execution_probe::Identity,
    view: u32,
    metadata: crate::core::memory_view::MemoryViewMetadata,
    pc: u32,
    registers: [u32; 32],
}

impl UserFrameContext {
    pub fn new(context: &ValidatedUserContext) -> Self {
        Self {
            #[cfg(all(
                feature = "e07-execution",
                any(feature = "e07-probe-count", feature = "e07-probe-trace")
            ))]
            identity: crate::e07_execution_probe::Identity::new(
                crate::e07_execution_probe::Kind::Context,
                std::mem::size_of::<Self>(),
            ),
            view: context.record().target_memory_view,
            metadata: context.metadata(),
            pc: context.record().next_pc,
            registers: context.record().gpr,
        }
    }

    #[cfg(all(
        feature = "e07-execution",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    pub(crate) fn resource_id(&self) -> u64 {
        self.identity.id
    }

    fn update(&mut self, context: &ValidatedUserContext) -> Result<(), &'static str> {
        if self.view != context.record().target_memory_view || self.metadata != context.metadata() {
            return Err("G7 frame context does not match the validated View/epoch");
        }
        self.pc = context.record().next_pc;
        self.registers = context.record().gpr;
        Ok(())
    }
}

/// Full execution resource owned per active F/P frame or shared by all H frames.
/// The organization module owns its activation and release lifecycle.
pub struct UserExecutionInstance {
    // P transfers this resource between the active frame, the transaction's
    // returned list and the factory pool. Keep its VM at one stable address.
    #[cfg(feature = "e07-execution-frame-pool")]
    vm: Box<BaseVMImpl>,
    #[cfg(not(feature = "e07-execution-frame-pool"))]
    vm: BaseVMImpl,
    binding: Option<UserExecutionBinding>,
}

impl Default for UserExecutionInstance {
    fn default() -> Self {
        Self::new()
    }
}

impl UserExecutionInstance {
    pub fn new() -> Self {
        #[cfg(all(
            feature = "e07-execution",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        let _span = crate::e07_execution_probe::span("user_construct_ns");
        let mut vm = BaseVMImpl::new_user_execution_container();
        // The physical transaction arena is supplied at activation. Do not
        // allocate and immediately discard a maximum-size memory/dirty bitmap.
        vm.state.preserve_guest_sp = true;
        #[cfg(all(
            feature = "e07-execution",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        vm.register_g7_resource(crate::e07_execution_probe::Kind::User);
        #[cfg(feature = "e07-execution-frame-pool")]
        let vm = Box::new(vm);
        Self { vm, binding: None }
    }

    #[cfg(all(
        feature = "e07-execution",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    pub(crate) fn resource_id(&self) -> u64 {
        self.vm
            .g7_resource_id()
            .expect("USER construction identity")
    }

    /// Execute an already verified USER context through the production formal
    /// loop, then return physical ownership, accounting and request proofs before
    /// any Kernel instruction resumes. All failures terminate the common budget.
    pub fn run(
        &mut self,
        canonical: &mut BaseVMImpl,
        context: ValidatedUserContext,
        budget: &mut ExecutionStepBudget,
    ) -> ExecutionBoundary {
        self.run_inner(canonical, context, budget, None)
    }

    /// H uses its selected frame's independent CPU storage to feed this one
    /// shared executor. A wrong View is rejected before overwriting the frame.
    pub fn run_with_frame(
        &mut self,
        canonical: &mut BaseVMImpl,
        context: ValidatedUserContext,
        budget: &mut ExecutionStepBudget,
        frame: &mut UserFrameContext,
    ) -> ExecutionBoundary {
        self.run_inner(canonical, context, budget, Some(frame))
    }

    /// Called only after a frame has returned, or after canonical transaction
    /// reclamation. It never releases physical bytes: the arena already returned.
    pub fn sanitize(&mut self) -> Result<(), String> {
        #[cfg(all(
            feature = "e07-execution",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        let _span = crate::e07_execution_probe::span("user_sanitize_ns");
        if self.vm.state.private_state().is_some()
            || self.vm.state.memory.logical_len() != 0
            || self.vm.state.ledger.is_some()
            || self.vm.state.reclaim_permit.is_some()
            || self.vm.state.execution_stopped()
        {
            return Err("G7 cannot release an attached USER instance".into());
        }
        self.vm
            .instruction_executor
            .release_user_execution_session()?;
        self.vm
            .state
            .memory_views
            .clear_user_execution()
            .map_err(|error| format!("G7 USER instance has unreturned evidence: {error:?}"))?;
        self.vm.state.pc = 0;
        self.vm.state.registers = [0; 32];
        self.binding = None;
        #[cfg(all(
            feature = "e07-execution",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        crate::e07_execution_probe::event("sanitize", "user", self.resource_id(), 0, 0);
        Ok(())
    }

    fn run_inner(
        &mut self,
        canonical: &mut BaseVMImpl,
        context: ValidatedUserContext,
        budget: &mut ExecutionStepBudget,
        mut frame: Option<&mut UserFrameContext>,
    ) -> ExecutionBoundary {
        if let Some(status) = budget.terminal() {
            return ExecutionBoundary::Terminated(status.clone());
        }
        let valid = canonical.state.private_state().is_some_and(|private| {
            private.mode() == ExecutionMode::User
                && private.active_memory_view() == context.record().target_memory_view
        }) && canonical.state.pc == context.record().next_pc
            && canonical.state.registers == context.record().gpr
            && self.vm.state.private_state().is_none()
            && self.vm.state.memory.logical_len() == 0
            && self.vm.state.ledger.is_none()
            && self.vm.state.reclaim_permit.is_none();
        if !valid {
            return host_fault(
                budget,
                "G7 context does not match the canonical execution session",
            );
        }
        #[cfg(all(
            feature = "e07-execution",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        let binding_span = crate::e07_execution_probe::span("user_bind_ns");
        let entry = match self
            .vm
            .instruction_executor
            .bind_user_execution_session(&canonical.instruction_executor)
        {
            Ok(entry) => entry,
            Err(error) => return host_fault(budget, &error),
        };
        self.binding = match self.vm.state.memory_views.bind_user_execution(
            &canonical.state.memory_views,
            &context,
            entry,
            self.binding.take(),
        ) {
            Ok(binding) => Some(binding),
            Err(error) => {
                return host_fault(budget, &format!("G7 execution mapping rejected: {error:?}"));
            }
        };
        let binding = self.binding.as_ref().expect("validated binding");
        debug_assert_eq!(binding.view(), context.record().target_memory_view);
        debug_assert_eq!(binding.metadata(), context.metadata());
        if let Some(frame) = frame.as_mut() {
            if let Err(error) = frame.update(&context) {
                return host_fault(budget, error);
            }
            self.vm.state.pc = frame.pc;
            self.vm.state.registers = frame.registers;
        } else {
            self.vm.state.pc = context.record().next_pc;
            self.vm.state.registers = context.record().gpr;
        }
        #[cfg(all(
            feature = "e07-execution",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        {
            crate::e07_execution_probe::event(
                "bind",
                "user",
                self.resource_id(),
                binding.view(),
                binding.metadata().execution_epoch,
            );
            drop(binding_span);
        }
        let loan = match UserArenaLoan::new(canonical, &mut self.vm, binding.view()) {
            Ok(loan) => loan,
            Err(error) => return host_fault(budget, &error),
        };
        let boundary = loan.execution.run_until_execution_boundary(budget);
        let evidence = loan
            .canonical
            .state
            .memory_views
            .absorb_user_execution_writes(&mut loan.execution.state.memory_views, binding);
        // Always restore the arena, Gas, CSR accounting, hooks and gate proof,
        // including OOG, USER faults and failed evidence validation.
        drop(loan);
        if let Err(error) = canonical.active_memory_backend() {
            return host_fault(budget, &error);
        }
        if let Err(error) = evidence {
            return host_fault(
                budget,
                &format!("G7 execution write evidence rejected: {error:?}"),
            );
        }
        // Instruction exhaustion bypasses Kernel execution. The USER container
        // deliberately has no ledger port, so publish the same direct terminal
        // notice only after returning the arena and metering to its sole owner.
        // The original CallGate has already zeroed Gas and set guest_termination;
        // do not resume, charge again or manufacture a successful terminal.
        if matches!(&boundary, ExecutionBoundary::Terminated(status)
            if status.class == VmExitClass::OutOfGas)
        {
            if let Some(ledger) = canonical.state.ledger.as_mut() {
                let _ = ledger.interpreter_out_of_gas();
            }
        }
        match &boundary {
            ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(trap)) => {
                // Keep this instance's suspended USER CPU image, not the Kernel
                // entry SP/PC installed in the common transaction after the trap.
                self.vm.state.pc = trap.record().trap_pc;
                self.vm.state.registers = trap.record().gpr;
                if let Some(frame) = frame.as_mut() {
                    frame.pc = trap.record().trap_pc;
                    frame.registers = trap.record().gpr;
                }
            }
            ExecutionBoundary::Handoff(ExecutionHandoff::UserContext(_)) => {
                return host_fault(
                    budget,
                    "G7 USER resource executed a Kernel context transition",
                );
            }
            ExecutionBoundary::Terminated(_) => {}
        }
        boundary
    }
}

fn host_fault(budget: &mut ExecutionStepBudget, message: &str) -> ExecutionBoundary {
    budget.terminate(VmExitStatus::new(VmExitClass::HostFault, message))
}

/// Restores the unique arena owner even on unwinding. Execution mappings stay
/// independently owned by the two VMs; no paused instance retains physical RW
/// aliases or an active private-state capability. Ledger/reclaim never move.
struct UserArenaLoan<'a> {
    canonical: &'a mut BaseVMImpl,
    execution: &'a mut BaseVMImpl,
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    host_publication: Option<crate::core::host_mmu::state::UserPublicationLoan>,
}

impl<'a> UserArenaLoan<'a> {
    fn new(
        canonical: &'a mut BaseVMImpl,
        execution: &'a mut BaseVMImpl,
        view: u32,
    ) -> Result<Self, String> {
        canonical.active_memory_backend()?;
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let host_publication = {
            if execution.state.host_mmu_runtime.is_some() {
                return Err("G7 USER already owns a Host arena".into());
            }
            canonical
                .state
                .host_mmu_runtime
                .as_mut()
                .map(|runtime| {
                    runtime.lend_user_publication(
                        &canonical.state.memory_views,
                        &mut execution.state.memory_views,
                        view,
                    )
                })
                .transpose()?
        };
        let _ = view;
        canonical.swap_user_backend_identity(execution);
        #[cfg(all(
            feature = "e07-execution",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        let _span = crate::e07_execution_probe::span("session_lend_ns");
        canonical
            .state
            .swap_user_execution_session(&mut execution.state);
        std::mem::swap(&mut canonical.metrics, &mut execution.metrics);
        #[cfg(feature = "workload-measurement")]
        {
            std::mem::swap(
                &mut canonical.execution_phase_classifier,
                &mut execution.execution_phase_classifier,
            );
            std::mem::swap(&mut canonical.caller_tracker, &mut execution.caller_tracker);
        }
        Ok(Self {
            canonical,
            execution,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            host_publication,
        })
    }
}

impl Drop for UserArenaLoan<'_> {
    fn drop(&mut self) {
        #[cfg(all(
            feature = "e07-execution",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        let _span = crate::e07_execution_probe::span("session_return_ns");
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if let Some(publication) = self.host_publication.take() {
            self.execution
                .state
                .host_mmu_runtime
                .as_mut()
                .expect("exclusive G7 Host runtime loan")
                .return_user_publication(publication);
        }
        self.canonical.swap_user_backend_identity(self.execution);
        self.canonical.state.pc = self.execution.state.pc;
        self.canonical.state.registers = self.execution.state.registers;
        self.canonical
            .state
            .swap_user_execution_session(&mut self.execution.state);
        std::mem::swap(&mut self.canonical.metrics, &mut self.execution.metrics);
        #[cfg(feature = "workload-measurement")]
        {
            std::mem::swap(
                &mut self.canonical.execution_phase_classifier,
                &mut self.execution.execution_phase_classifier,
            );
            std::mem::swap(
                &mut self.canonical.caller_tracker,
                &mut self.execution.caller_tracker,
            );
        }
        self.canonical
            .instruction_executor
            .return_user_execution_session(&mut self.execution.instruction_executor);
    }
}

#[cfg(test)]
#[path = "execution_resource_tests.rs"]
mod tests;
