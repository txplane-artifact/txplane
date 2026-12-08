use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::{
    abi::{ExecutionPackage, VmKind},
    error::{ChainError, ErrorCode},
};

mod backends;
#[cfg(all(feature = "riscv32-vm", target_os = "linux"))]
pub mod process_pool;
#[cfg(feature = "riscv32-vm")]
pub use backends::LedgerBridge;
#[cfg(feature = "riscv32-vm")]
pub use backends::PreparedRuntimeImage;
pub use backends::{TxPlaneRv32Factory, stub_rv32_elf};
#[cfg(feature = "foundation-e2e")]
pub use backends::{
    SharedImmutableRuntimeCache, TxPlaneRv32EffectStage, TxPlaneRv32GrantSnapshot,
    TxPlaneRv32HostEvent, TxPlaneRv32HostObservationKind, TxPlaneRv32ObservedEvent,
    TxPlaneRv32Observer, TxPlaneRv32TerminalStageRetry,
};
#[cfg(feature = "riscv32-vm")]
pub use backends::{encode_prelink_call_arguments, prelink_entry_symbol};
#[cfg(all(feature = "riscv32-vm", target_os = "linux"))]
pub use process_pool::ProcessVmFactory;
#[cfg(feature = "foundation-e2e")]
pub use riscv32_vm::core::test_support::{
    DiagnosticExecutionMode, TxPlaneExecutionEvent, TxPlaneFaultPoint, TxPlaneObservationKind,
    TxPlaneTestController,
};

/// The seam itself lives in `chain-vm-api`, so that a backend can be written against it
/// without depending on the chain. Re-exported here because everything in this crate
/// reaches the traits through `vm::`.
pub use chain_vm_api::{HostBackend, VmFactory, VmInstance};

/// Minimal first-stage router. Backends are registered explicitly; selecting
/// an unavailable backend produces a stable protocol error.
#[derive(Default)]
pub struct VmRouter {
    fake_test: Option<Box<dyn VmFactory>>,
    txplane_rv32: Option<Box<dyn VmFactory>>,
}

impl VmRouter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `factory` as the backend for `kind`. Retired kinds cannot be registered.
    #[must_use]
    pub fn with_backend(mut self, kind: VmKind, factory: impl VmFactory + 'static) -> Self {
        let slot = match kind {
            VmKind::FakeTest => &mut self.fake_test,
            VmKind::TxPlaneRv32 => &mut self.txplane_rv32,
            // Historical discriminants are tombstones. Keep decoding them, but do
            // not install an executable backend under those numbers.
            VmKind::Riscv32Vm
            | VmKind::Riscv32VmPool
            | VmKind::Riscv32VmPrelink
            | VmKind::Riscv32VmPrelinkMiniKernel => return self,
        };
        *slot = Some(Box::new(factory));
        self
    }
}

impl VmFactory for VmRouter {
    fn create_preloaded(
        &mut self,
        package: &ExecutionPackage,
        materials: chain_vm_api::PreparedExecutionMaterials,
    ) -> Result<Box<dyn VmInstance>, ChainError> {
        if package.profile.target.vm_kind != VmKind::TxPlaneRv32 {
            return Err(ChainError::new(
                ErrorCode::VmBackendUnavailable,
                "preload requires TxPlane RV32",
            ));
        }
        self.txplane_rv32
            .as_mut()
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::VmBackendUnavailable,
                    "TxPlane RV32 is not registered",
                )
            })?
            .create_preloaded(package, materials)
    }

    fn create(&mut self, package: &ExecutionPackage) -> Result<Box<dyn VmInstance>, ChainError> {
        let (kind, backend) = match package.profile.target.vm_kind {
            VmKind::FakeTest => (VmKind::FakeTest, self.fake_test.as_mut()),
            VmKind::TxPlaneRv32 => (VmKind::TxPlaneRv32, self.txplane_rv32.as_mut()),
            VmKind::Riscv32Vm
            | VmKind::Riscv32VmPool
            | VmKind::Riscv32VmPrelink
            | VmKind::Riscv32VmPrelinkMiniKernel => {
                return Err(ChainError::new(
                    ErrorCode::VmBackendUnavailable,
                    format!(
                        "retired VM backend {:?} cannot execute; deploy with VmKind::TxPlaneRv32",
                        package.profile.target.vm_kind
                    ),
                ));
            }
        };
        backend.map_or_else(
            || {
                Err(ChainError::new(
                    ErrorCode::VmBackendUnavailable,
                    format!("VM backend {kind:?} is not registered"),
                ))
            },
            |factory| factory.create(package),
        )
    }

    fn prepare_candidate(
        &mut self,
        suite_id: u32,
        candidate: chain_vm_api::RuntimeCandidate,
    ) -> Result<(), ChainError> {
        self.txplane_rv32
            .as_mut()
            .ok_or_else(|| {
                ChainError::new(ErrorCode::VmBackendUnavailable, "missing RV32 backend")
            })?
            .prepare_candidate(suite_id, candidate)
    }

    fn activate_candidate(
        &mut self,
        suite_id: u32,
        candidate: &chain_vm_api::RuntimeCandidate,
    ) -> Result<chain_vm_api::CandidateActivation, ChainError> {
        self.txplane_rv32
            .as_mut()
            .ok_or_else(|| {
                ChainError::new(ErrorCode::VmBackendUnavailable, "missing RV32 backend")
            })?
            .activate_candidate(suite_id, candidate)
    }

    #[cfg(all(
        feature = "e07-execution",
        not(feature = "e07-execution-transaction-vm")
    ))]
    fn finalize_transaction_resources(&mut self, transaction_id: u64, committed: bool) {
        if let Some(factory) = self.txplane_rv32.as_mut() {
            factory.finalize_transaction_resources(transaction_id, committed);
        }
    }

    fn clear_cached_materials(&mut self) {
        if let Some(factory) = self.txplane_rv32.as_mut() {
            factory.clear_cached_materials();
        }
    }

    fn cancel_candidate(&mut self) {
        if let Some(factory) = self.txplane_rv32.as_mut() {
            factory.cancel_candidate();
        }
    }
}

/// Ensures a VM crosses its reclaim barrier before its allocation is released.
pub(crate) struct VmSession {
    vm: Option<Box<dyn VmInstance>>,
    cleanup_succeeded: bool,
}

impl VmSession {
    pub(crate) fn new(vm: Box<dyn VmInstance>) -> Self {
        Self {
            vm: Some(vm),
            cleanup_succeeded: false,
        }
    }

    pub(crate) fn execute(
        &mut self,
        encoded_package: &[u8],
        host: &mut dyn HostBackend,
    ) -> Result<Vec<u8>, ChainError> {
        self.vm
            .as_mut()
            .expect("a live VM session retains its instance")
            .execute(encoded_package, host)
    }

    pub(crate) fn capacity_observation(&self) -> chain_vm_api::CapacityObservation {
        self.vm
            .as_ref()
            .expect("live VM session")
            .capacity_observation()
    }

    pub(crate) fn needs_encoded_package(&self) -> bool {
        self.vm
            .as_ref()
            .expect("a live VM session retains its instance")
            .needs_encoded_package()
    }

    pub(crate) fn cleanup(&mut self) -> Result<(), ChainError> {
        #[cfg(feature = "mmu-flow-profile")]
        let mut profile = riscv32_vm::core::mmu_flow_profile::begin(
            riscv32_vm::core::mmu_flow_profile::Phase::Cleanup,
        );
        if self.cleanup_succeeded {
            return Err(ChainError::new(
                ErrorCode::VmCleanupFailed,
                "VM cleanup was already completed",
            ));
        }
        let result = self
            .vm
            .as_mut()
            .expect("a live VM session retains its instance")
            .cleanup();
        if result.is_ok() {
            self.cleanup_succeeded = true;
        }
        #[cfg(feature = "mmu-flow-profile")]
        profile.finish(result.is_ok());
        result
    }
}

impl Drop for VmSession {
    fn drop(&mut self) {
        if self.cleanup_succeeded {
            return;
        }

        // Retry once when an explicit begin/finish injection failed. VMState keeps
        // the permit and reclaim phase precisely so this reaches the pending step.
        let cleanup = catch_unwind(AssertUnwindSafe(|| {
            self.vm
                .as_mut()
                .expect("an unreclaimed session retains its instance")
                .cleanup()
        }));
        if matches!(cleanup, Ok(Ok(()))) {
            self.cleanup_succeeded = true;
            return;
        }

        // A persistently unreclaimable VM must not be destroyed and return its
        // backing to a pool/allocator. Permanently quarantine it until process exit;
        // the caller already receives VmCleanupFailed from the explicit attempt.
        if let Some(vm) = self.vm.take() {
            let _quarantined = Box::leak(vm);
        }
    }
}

#[cfg(test)]
mod session_tests {
    use std::{cell::RefCell, rc::Rc};

    use chain_vm_api::{HostBackend, VmInstance};

    use super::*;

    #[derive(Debug, Default)]
    struct CleanupProbe {
        attempts: u32,
        drops: u32,
    }

    struct FailingCleanupVm {
        probe: Rc<RefCell<CleanupProbe>>,
        failures_left: u32,
    }

    impl Drop for FailingCleanupVm {
        fn drop(&mut self) {
            self.probe.borrow_mut().drops += 1;
        }
    }

    impl VmInstance for FailingCleanupVm {
        fn execute(
            &mut self,
            _encoded_package: &[u8],
            _host: &mut dyn HostBackend,
        ) -> Result<Vec<u8>, ChainError> {
            unreachable!("cleanup tests do not execute the VM")
        }

        fn cleanup(&mut self) -> Result<(), ChainError> {
            self.probe.borrow_mut().attempts += 1;
            if self.failures_left != 0 {
                self.failures_left -= 1;
                return Err(ChainError::new(
                    ErrorCode::VmCleanupFailed,
                    "injected cleanup failure",
                ));
            }
            Ok(())
        }
    }

    #[test]
    fn drop_retries_a_failed_cleanup_before_destroying_the_vm() {
        let probe = Rc::new(RefCell::new(CleanupProbe::default()));
        {
            let vm = FailingCleanupVm {
                probe: Rc::clone(&probe),
                failures_left: 1,
            };
            let mut session = VmSession::new(Box::new(vm));
            session
                .cleanup()
                .expect_err("first cleanup is injected to fail");
        }
        let probe = probe.borrow();
        assert_eq!(probe.attempts, 2);
        assert_eq!(probe.drops, 1, "VM drops only after the retry succeeds");
    }

    #[test]
    fn repeated_cleanup_is_rejected_without_replaying_the_barrier() {
        let probe = Rc::new(RefCell::new(CleanupProbe::default()));
        {
            let vm = FailingCleanupVm {
                probe: Rc::clone(&probe),
                failures_left: 0,
            };
            let mut session = VmSession::new(Box::new(vm));
            session.cleanup().expect("first cleanup succeeds");
            session.cleanup().expect_err("second cleanup is rejected");
        }
        let probe = probe.borrow();
        assert_eq!(probe.attempts, 1, "the barrier runs exactly once");
        assert_eq!(probe.drops, 1);
    }

    #[test]
    fn persistent_cleanup_failure_quarantines_instead_of_destroying_the_vm() {
        let probe = Rc::new(RefCell::new(CleanupProbe::default()));
        {
            let vm = FailingCleanupVm {
                probe: Rc::clone(&probe),
                failures_left: u32::MAX,
            };
            let mut session = VmSession::new(Box::new(vm));
            session.cleanup().expect_err("explicit cleanup fails");
        }
        let probe = probe.borrow();
        assert_eq!(probe.attempts, 2);
        assert_eq!(probe.drops, 0, "unreclaimed VM remains quarantined");
    }
}

pub(crate) use backends::load_builtin_security_exports;
