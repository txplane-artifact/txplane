use crate::{
    abi::{EffectAuthority, ExecutionPackage, VmKind},
    error::{ChainError, ErrorCode},
    vm::{VmFactory, VmInstance},
};

#[cfg(feature = "riscv32-vm")]
use crate::{
    abi::{ExecutionOutcome, ExecutionResult, FailureKind, NativeUnit, ResourceUsage, VmStatus},
    ledger_runtime::{LedgerHcallRuntime, TerminalResult},
};

#[cfg(feature = "foundation-e2e")]
use crate::abi::{EventMaterial, ObjectMaterial, RootObjectProjection};

use chain_vm_api::{CandidateActivation, RuntimeCandidate};
use riscv32_vm::core::MemoryBackendKind;

#[cfg(feature = "riscv32-vm")]
use riscv32_vm::core::backing_store::HostBackingStore;
#[cfg(feature = "foundation-e2e")]
use riscv32_vm::core::test_support::{
    TxPlaneExecutionEvent, TxPlaneExecutionObserver, TxPlaneFaultPoint, TxPlaneTestController,
};
#[cfg(feature = "foundation-e2e")]
use std::sync::MutexGuard;
#[cfg(feature = "foundation-e2e")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "riscv32-vm")]
use std::sync::{Arc, Mutex};

const VM_ABI_VERSION: u16 = 1;

pub struct TxPlaneRv32Factory {
    memory_backend: MemoryBackendKind,
    candidate_background: bool,
    #[cfg(feature = "riscv32-vm")]
    artifact_cache: super::interpreter::ReadonlyArtifactCache,
    #[cfg(feature = "riscv32-vm")]
    execution_candidate_cache: super::execution_candidate::RuntimeCandidateCache,
    #[cfg(feature = "riscv32-vm")]
    engine_pool: std::rc::Rc<std::cell::RefCell<super::interpreter::EnginePool>>,
    #[cfg(feature = "riscv32-vm")]
    retired_backing_reuse_policy: riscv32_vm::core::RetiredBackingReusePolicy,
    #[cfg(feature = "riscv32-vm")]
    backing_store: Arc<Mutex<HostBackingStore>>,
    #[cfg(feature = "foundation-e2e")]
    observer: Option<TxPlaneRv32Observer>,
    #[cfg(feature = "foundation-e2e")]
    controller: Option<TxPlaneTestController>,
}

impl Default for TxPlaneRv32Factory {
    fn default() -> Self {
        Self {
            memory_backend: MemoryBackendKind::default(),
            candidate_background: true,
            #[cfg(feature = "riscv32-vm")]
            artifact_cache: {
                let cache = Default::default();
                #[cfg(feature = "e07-artifact-cache")]
                super::interpreter::g6::register(Clone::clone(&cache));
                cache
            },
            #[cfg(feature = "riscv32-vm")]
            execution_candidate_cache: Default::default(),
            #[cfg(feature = "riscv32-vm")]
            engine_pool: Default::default(),
            #[cfg(feature = "riscv32-vm")]
            retired_backing_reuse_policy:
                riscv32_vm::core::RetiredBackingReusePolicy::RestoreResident,
            #[cfg(feature = "riscv32-vm")]
            backing_store: Arc::new(Mutex::new(HostBackingStore::new())),
            #[cfg(feature = "foundation-e2e")]
            observer: None,
            #[cfg(feature = "foundation-e2e")]
            controller: None,
        }
    }
}

impl TxPlaneRv32Factory {
    #[cfg(feature = "e07-artifact-cache")]
    pub(crate) fn g6_snapshot(clear: bool) -> serde_json::Value {
        super::interpreter::g6::snapshot(clear)
    }
    #[cfg(feature = "e07-artifact-cache")]
    pub(crate) fn g6_mode() -> &'static str {
        super::interpreter::g6::mode()
    }
    #[cfg(feature = "e07-artifact-cache")]
    pub(crate) fn g6_probe() -> &'static str {
        super::interpreter::g6::probe()
    }
    /// Silence Software progress output without enabling measurement features.
    /// Host retains its production bounded loop; neither path changes checks or Gas.
    #[cfg(feature = "riscv32-vm")]
    pub fn with_quiet_execution(self) -> Result<Self, String> {
        let label = if self.memory_backend == MemoryBackendKind::HostMmu {
            "host-bounded-segment"
        } else {
            "reference-with-step-quiet"
        };
        self.with_formal_loop(label)
    }

    /// Experimental OPT-001 path; production defaults remain full validation.
    #[cfg(feature = "workload-measurement")]
    pub(crate) fn with_static_validation(mut self, mode: &str) -> Result<Self, String> {
        self.artifact_cache.reuse_verified_identity = match mode {
            "full" => false,
            "verified-arc-identity" => true,
            _ => return Err("unsupported static validation mode; no fallback".into()),
        };
        Ok(self)
    }
    /// Explicit Host loop selection; does not enable observers or alter gas.
    #[cfg(feature = "riscv32-vm")]
    pub(crate) fn with_formal_loop(self, label: &str) -> Result<Self, String> {
        use riscv32_vm::core::base_vm::FormalLoop;
        let mode = match label {
            // Host's production entry already uses its quiet bounded loop.
            // ReferenceQuiet calls the per-step callback path and is not equivalent.
            "host-bounded-segment" if self.memory_backend == MemoryBackendKind::HostMmu => {
                FormalLoop::Reference
            }
            "reference-with-step" => FormalLoop::Reference,
            "reference-with-step-quiet" => FormalLoop::ReferenceQuiet,
            "formal-specialized-quiet" => FormalLoop::SpecializedQuiet,
            _ => return Err("unsupported formal interpreter loop; no fallback".to_owned()),
        };
        #[cfg(feature = "e07-execution")]
        if mode != FormalLoop::ReferenceQuiet {
            return Err("G7 requires reference-with-step-quiet".into());
        }
        self.engine_pool.borrow_mut().formal_loop = mode;
        Ok(self)
    }
    /// Read-only bounded observations; opt in only for untimed diagnostic sequences.
    #[cfg(feature = "workload-measurement")]
    pub(crate) fn with_workload_diagnostics(self) -> Self {
        self.engine_pool.borrow_mut().workload_diagnostics = true;
        self
    }
    /// Bounded authorization/effect evidence for E04, preserving independent Gas
    /// observations while omitting the full USER memory stream and span clocks.
    #[cfg(feature = "workload-measurement")]
    pub fn with_security_observations(self) -> Self {
        self.engine_pool.borrow_mut().workload_security_only = true;
        self
    }
    #[cfg(feature = "workload-measurement")]
    pub fn with_full_workload_observations(self) -> Self {
        self.with_workload_diagnostics()
    }
    #[cfg(feature = "workload-measurement")]
    pub fn with_control_counts(self) -> Self {
        self.with_workload_counts()
    }
    /// Keep reference interpreter semantics without per-instruction logging.
    #[cfg(feature = "workload-measurement")]
    pub fn with_control_reference_loop(self) -> Result<Self, String> {
        self.with_formal_loop("reference-with-step-quiet")
    }
    #[cfg(feature = "workload-measurement")]
    pub(crate) fn with_workload_counts(self) -> Self {
        self.engine_pool.borrow_mut().workload_counts = true;
        self
    }
    #[cfg(feature = "riscv32-vm")]
    pub(crate) fn interpreter_configuration() -> std::collections::BTreeMap<String, String> {
        super::interpreter::execution_configuration()
    }

    #[cfg(feature = "riscv32-vm")]
    pub(crate) fn interpreter_configuration_for_memory_backend(
        backend: MemoryBackendKind,
    ) -> std::collections::BTreeMap<String, String> {
        super::interpreter::execution_configuration_for_memory_backend(backend)
    }

    /// Actual engine allocations and successful idle-engine acquisitions.
    #[cfg(feature = "riscv32-vm")]
    pub fn engine_counts(&self) -> (u64, u64) {
        let pool = self.engine_pool.borrow();
        (pool.builds, pool.reuses)
    }

    /// Immutable page builds, private page copies, and actual page-materialization bytes.
    #[cfg(feature = "riscv32-vm")]
    pub fn image_page_counts(&self) -> (u64, u64, u64) {
        self.engine_pool.borrow().image_pages.counters()
    }

    #[cfg(feature = "riscv32-vm")]
    pub fn module_link_count(&self) -> u64 {
        self.execution_candidate_cache.total_module_links()
    }

    /// Host-side eviction/ablation between sessions; never changes protocol,
    /// authority, gas, or a live session's retained leases.
    #[cfg(feature = "riscv32-vm")]
    pub fn prepare_runtime_reuse_layers(
        &mut self,
        engine: bool,
        images: bool,
        backing: bool,
        staging: bool,
    ) {
        let mut pool = self.engine_pool.borrow_mut();
        if !engine {
            pool.idle = None;
        }
        if !images {
            pool.image_pages.clear();
            self.execution_candidate_cache.clear();
            self.artifact_cache.clear();
        }
        if !backing {
            self.backing_store = Arc::new(Mutex::new(HostBackingStore::new()));
        }
        pool.skip_initial_staging = !staging;
    }
    /// Chain-side immutable handoff for the preloaded VM. This prepares
    /// no USER views or kernel state and does not imply that execution is ready.
    #[cfg(feature = "riscv32-vm")]
    pub fn prepare_runtime(
        &mut self,
        package: &ExecutionPackage,
    ) -> Result<super::execution_image::PreparedRuntimeImage, ChainError> {
        if !txplane_abi::suite::stable_v1::accepts_suite(package.abi_suite_id) {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "preload handoff requires an explicit ABI compatibility ID",
            ));
        }
        let config = package.kernel_config.as_ref().ok_or_else(|| {
            ChainError::new(ErrorCode::InvalidAbi, "missing source config")
        })?;
        if config.block_height != package.environment.block_height {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                "source height differs from transaction height",
            ));
        }
        let candidate = super::execution_candidate::CandidateSource {
            activate_at_height: config.block_height,
            config,
            kernel_artifact: package.kernel_artifact.as_ref().ok_or_else(|| {
                ChainError::new(ErrorCode::ArtifactNotFound, "missing active kernel")
            })?,
            referenced_artifacts: &package.referenced_artifacts,
        };
        self.execution_candidate_cache
            .activate_source(candidate)
            .map(|(image, _)| image)
    }

    pub fn new() -> Result<Self, ChainError> {
        Ok(Self::default())
    }

    /// Acceptance/runner opt-in to TXPLANE_MEMORY_BACKEND. Ordinary Default/new
    /// keep their compiled default; explicit selectors keep precedence.
    pub fn from_environment() -> Result<Self, ChainError> {
        let backend = MemoryBackendKind::from_environment()
            .map_err(|error| ChainError::new(ErrorCode::VmBackendUnavailable, error))?;
        Self::new_with_memory_backend(backend)
    }

    /// Construct a factory that must use the requested physical memory backend.
    /// An unavailable implementation is rejected here instead of falling back.
    pub fn new_with_memory_backend(memory_backend: MemoryBackendKind) -> Result<Self, ChainError> {
        Self::default().with_memory_backend(memory_backend)
    }

    /// Select the node-local physical memory backend for all instances created
    /// by this factory, including preloaded and pooled interpreters.
    pub fn with_memory_backend(
        mut self,
        memory_backend: MemoryBackendKind,
    ) -> Result<Self, ChainError> {
        let memory_backend = MemoryBackendKind::resolve_requested(memory_backend)
            .map_err(|error| ChainError::new(ErrorCode::VmBackendUnavailable, error.to_string()))?;
        self.memory_backend = memory_backend;
        #[cfg(feature = "riscv32-vm")]
        {
            self.engine_pool = std::rc::Rc::new(std::cell::RefCell::new(
                super::interpreter::EnginePool::for_backend(memory_backend)?,
            ));
        }
        Ok(self)
    }

    /// Backend requested and actually constructible by this factory.
    #[must_use]
    pub const fn memory_backend_kind(&self) -> MemoryBackendKind {
        self.memory_backend
    }

    /// Disable speculative preparation while retaining the mandatory
    /// synchronous block-start barrier. This models node restart/recovery.
    #[must_use]
    pub fn without_candidate_background(mut self) -> Self {
        self.candidate_background = false;
        self
    }

    /// Attach a detached evidence sink to interpreter instances created by this
    /// factory. Available only to the strict foundation acceptance feature.
    #[cfg(feature = "foundation-e2e")]
    #[must_use]
    pub fn with_observer(mut self, observer: TxPlaneRv32Observer) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Attach explicit one-shot controls. Keeping this separate from the observer
    /// means a read-only evidence consumer cannot influence execution.
    #[cfg(feature = "foundation-e2e")]
    #[must_use]
    pub fn with_test_controller(mut self, controller: TxPlaneTestController) -> Self {
        self.controller = Some(controller);
        self
    }

    /// Serial callback sampling shares only validated, immutable candidate images.
    /// Each factory still owns its own VM, observer, ledger and transaction state.
    #[cfg(feature = "foundation-e2e")]
    #[must_use]
    pub fn with_shared_immutable_runtime_cache(
        mut self,
        shared: super::execution_candidate::SharedImmutableRuntimeCache,
    ) -> Self {
        self.execution_candidate_cache = self.execution_candidate_cache.with_shared_immutable(shared);
        self
    }

    /// Ask the VM to reclaim a retired private backing when the next RESTORE
    /// attempts to reuse it. This models a host memory-pressure policy while
    /// leaving guest authority and transaction semantics unchanged.
    #[cfg(feature = "riscv32-vm")]
    #[must_use]
    pub fn with_retired_backing_eviction(mut self) -> Self {
        self.retired_backing_reuse_policy =
            riscv32_vm::core::RetiredBackingReusePolicy::EvictBeforeReuse;
        self
    }
}

impl VmFactory for TxPlaneRv32Factory {
    fn create_preloaded(
        &mut self,
        package: &ExecutionPackage,
        materials: chain_vm_api::PreparedExecutionMaterials,
    ) -> Result<Box<dyn VmInstance>, ChainError> {
        if !txplane_abi::suite::stable_v1::accepts_suite(package.abi_suite_id) {
            return Err(ChainError::new(
                ErrorCode::VmBackendUnavailable,
                "preloaded execution requires real preloaded execution, not a fixture",
            ));
        }
        validate_target(package)?;
        #[cfg(feature = "foundation-e2e")]
        if let Some(observer) = &self.observer {
            recover_observer_lock(&observer.state).prepared_input = Some(package.clone());
        }
        #[cfg(feature = "riscv32-vm")]
        {
            #[cfg(feature = "workload-measurement")]
            if crate::workload_stages::cold_rebuild() {
                let _reset = crate::workload_stages::span("vm.cold_factory_reset");
                self.clear_cached_materials();
                let mut pool = self.engine_pool.borrow_mut();
                pool.idle = None;
                pool.image_pages = Default::default();
                pool.skip_initial_staging = false;
                // Preserve formal-loop/diagnostic settings and cumulative counters.
            }
            let prepared_runtime = {
                #[cfg(feature = "workload-measurement")]
                let _stage = crate::workload_stages::span("vm.profile_prepare");
                self.prepare_runtime(package)?
            };
            #[cfg(feature = "foundation-e2e")]
            if let Some(observer) = &self.observer {
                observer.record_with_material(
                    package.transaction_id,
                    TxPlaneRv32HostObservationKind::ActiveRevisionPrepared,
                    None,
                    Some(prepared_runtime.active_revision_digest()),
                );
                observer.record_with_material(
                    package.transaction_id,
                    TxPlaneRv32HostObservationKind::ProfileSealPrepared,
                    None,
                    Some(prepared_runtime.profile_seal_digest()),
                );
            }
            super::interpreter::create_preloaded(
                package,
                materials,
                prepared_runtime,
                self.artifact_cache.clone(),
                self.retired_backing_reuse_policy,
                Arc::clone(&self.backing_store),
                std::rc::Rc::clone(&self.engine_pool),
                self.memory_backend,
                #[cfg(feature = "foundation-e2e")]
                Some(super::interpreter::acceptance_test_support(
                    self.observer.clone(),
                    self.controller.clone(),
                )?),
            )
        }
        #[cfg(not(feature = "riscv32-vm"))]
        {
            let _ = materials;
            Err(ChainError::new(
                ErrorCode::VmBackendUnavailable,
                "preloaded execution requires riscv32-vm",
            ))
        }
    }

    fn create(&mut self, package: &ExecutionPackage) -> Result<Box<dyn VmInstance>, ChainError> {
        validate_target(package)?;
        Err(ChainError::new(
            ErrorCode::VmBackendUnavailable,
            "Stable ABI V1 requires an authorized preload lease; use create_preloaded",
        ))
    }

    fn prepare_candidate(
        &mut self,
        suite_id: u32,
        candidate: RuntimeCandidate,
    ) -> Result<(), ChainError> {
        #[cfg(not(feature = "riscv32-vm"))]
        let _ = candidate;
        match suite_id {
            #[cfg(feature = "riscv32-vm")]
            txplane_abi::suite::stable_v1::SUITE_ID => {
                if self.candidate_background {
                    self.execution_candidate_cache.prepare(candidate)
                } else {
                    Ok(())
                }
            }
            _ => Err(ChainError::new(
                ErrorCode::VmBackendUnavailable,
                "unsupported candidate suite",
            )),
        }
    }

    fn activate_candidate(
        &mut self,
        suite_id: u32,
        candidate: &RuntimeCandidate,
    ) -> Result<CandidateActivation, ChainError> {
        #[cfg(not(feature = "riscv32-vm"))]
        let _ = candidate;
        match suite_id {
            #[cfg(feature = "riscv32-vm")]
            txplane_abi::suite::stable_v1::SUITE_ID => {
                let (image, metrics) = self.execution_candidate_cache.activate(candidate)?;
                Ok(CandidateActivation {
                    supported: true,
                    background: metrics.background,
                    cache_hit: metrics.cache_hit,
                    invalidated_previous: metrics.invalidated_previous,
                    prepare_ns: metrics.prepare_ns,
                    overlap_ns: metrics.overlap_ns,
                    exposed_ns: metrics.exposed_ns,
                    activation_wait_ns: metrics.activation_wait_ns,
                    active_revision_digest: image.active_revision_digest(),
                })
            }
            _ => Err(ChainError::new(
                ErrorCode::VmBackendUnavailable,
                "unsupported candidate suite",
            )),
        }
    }

    #[cfg(all(
        feature = "e07-execution",
        not(feature = "e07-execution-transaction-vm")
    ))]
    fn finalize_transaction_resources(&mut self, transaction_id: u64, committed: bool) {
        self.engine_pool
            .borrow_mut()
            .user_execution
            .finalize(transaction_id, committed);
    }

    fn clear_cached_materials(&mut self) {
        #[cfg(all(
            feature = "e07-execution",
            not(feature = "e07-execution-transaction-vm")
        ))]
        self.engine_pool.borrow_mut().user_execution.clear();
        #[cfg(feature = "riscv32-vm")]
        {
            self.execution_candidate_cache.clear();
            self.artifact_cache.clear();
            self.backing_store = Arc::new(Mutex::new(HostBackingStore::new()));
        }
    }

    fn cancel_candidate(&mut self) {
        #[cfg(feature = "riscv32-vm")]
        {
            self.execution_candidate_cache.cancel();
        }
    }
}

#[cfg(test)]
mod memory_backend_tests {
    use super::*;

    #[test]
    fn environment_factory_selection_is_fail_closed() {
        const CHILD: &str = "TXPLANE_BACKEND_SELECTION_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let selected = MemoryBackendKind::from_environment();
            match selected {
                Ok(backend) if backend.ensure_available().is_ok() => {
                    assert_eq!(
                        TxPlaneRv32Factory::from_environment()
                            .unwrap()
                            .memory_backend_kind(),
                        backend
                    );
                }
                _ => {
                    let Err(error) = TxPlaneRv32Factory::from_environment() else {
                        panic!("invalid selection accepted")
                    };
                    assert_eq!(error.code, ErrorCode::VmBackendUnavailable);
                }
            }
            // Explicit APIs and compiled defaults are not changed by environment selection.
            assert_eq!(
                TxPlaneRv32Factory::default().memory_backend_kind(),
                MemoryBackendKind::compiled_default()
            );
            let software =
                TxPlaneRv32Factory::new_with_memory_backend(MemoryBackendKind::SoftwareMmu);
            if cfg!(feature = "host-mmu-only") {
                assert!(software.is_err());
            } else {
                assert_eq!(
                    software.unwrap().memory_backend_kind(),
                    MemoryBackendKind::SoftwareMmu
                );
            }
            return;
        }
        let name = concat!(
            module_path!(),
            "::environment_factory_selection_is_fail_closed"
        );
        for value in ["software-mmu", "host-mmu", "", "invalid"] {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    name.strip_prefix("txplane_chain::").unwrap(),
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env("TXPLANE_MEMORY_BACKEND", value)
                .status()
                .unwrap();
            assert!(status.success(), "backend selection {value:?}: {status}");
        }
    }

    #[test]
    fn default_factory_reports_the_feature_selected_backend() {
        let factory = TxPlaneRv32Factory::default();
        assert_eq!(factory.memory_backend_kind(), MemoryBackendKind::default());
    }

    #[test]
    fn host_factory_selection_checks_capability_without_fallback() {
        let result = TxPlaneRv32Factory::new_with_memory_backend(MemoryBackendKind::HostMmu);
        if MemoryBackendKind::HostMmu.ensure_available().is_ok() {
            assert_eq!(
                result.unwrap().memory_backend_kind(),
                MemoryBackendKind::HostMmu
            );
        } else {
            let Err(error) = result else {
                panic!("unavailable Host accepted")
            };
            assert_eq!(error.code, ErrorCode::VmBackendUnavailable);
        }
    }

    #[test]
    fn explicit_software_selection_obeys_compiled_policy() {
        let factory = TxPlaneRv32Factory::new_with_memory_backend(MemoryBackendKind::SoftwareMmu);
        if cfg!(feature = "host-mmu-only") {
            assert!(factory.is_err());
        } else {
            assert_eq!(
                factory.expect("software backend").memory_backend_kind(),
                MemoryBackendKind::SoftwareMmu
            );
        }
    }
}

/// Chain-owned checkpoints surrounding the interpreter. VM-internal checkpoints
/// are returned separately by [`TxPlaneRv32Observer::vm_events`].
#[cfg(feature = "foundation-e2e")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxPlaneRv32HostObservationKind {
    FactoryCreateBegin,
    FactoryCreateEnd,
    EngineReused,
    /// Digests of the actual runtime handed to the real VM, not test input.
    ActiveRevisionPrepared,
    ProfileSealPrepared,
    /// A deployment-verified immutable DomainImage was reused by digest.
    ReadonlyArtifactCacheHit,
    /// No verified immutable DomainImage existed for this digest yet.
    ReadonlyArtifactCacheMiss,
    LedgerImport,
    /// Reserved for the real ledger state-read port. The current VM stand-in
    /// deliberately does not emit this checkpoint.
    LedgerStateRead,
    WriteEpochOpened,
    GrantTransferred,
    GrantConverged,
    LedgerStage,
    LedgerAbort,
    LedgerReclaimBegin,
    LedgerDirectReclaimBegin,
    LedgerReclaimFinish,
    CleanupBegin,
    CleanupFinish,
    /// The chain has finished VM execution/cleanup and materialized the atomic
    /// ledger commit, but has not mutated the ledger yet.
    ChainCommitBegin,
    /// The atomic ledger commit completed successfully.
    ChainCommitFinish,
    /// The atomic ledger commit was attempted but rejected by the ledger.
    ChainCommitRejected,
    FaultInjected,
}

/// Detached chain-side evidence from one real interpreter instance.
#[cfg(feature = "foundation-e2e")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxPlaneRv32HostEvent {
    pub sequence: u64,
    pub transaction_id: u64,
    pub kind: TxPlaneRv32HostObservationKind,
    pub fault_point: Option<TxPlaneFaultPoint>,
    /// Digest of the exact sealed material accepted at this checkpoint.
    pub material_digest: Option<[u8; 32]>,
}

#[cfg(feature = "foundation-e2e")]
#[derive(Debug, Default)]
struct TxPlaneRv32ObserverState {
    prepared_input: Option<ExecutionPackage>,
    security_evidence: Vec<(u64, Vec<u8>)>,
    terminations: Vec<(u64, riscv32_vm::core::VmExitStatus, Option<u64>)>,
    #[cfg(feature = "workload-measurement")]
    terminal_workloads: Vec<(u64, serde_json::Value)>,
    failure_materials: Vec<(u64, Vec<u8>)>,
    grant_snapshots: Vec<TxPlaneRv32GrantSnapshot>,
    host_events: Vec<TxPlaneRv32HostEvent>,
    effect_stages: Vec<TxPlaneRv32EffectStage>,
    terminal_stage_retries: Vec<TxPlaneRv32TerminalStageRetry>,
    user_transfers: Vec<(u32, u32, u32, u32, u64)>,
}

/// A second Stage attempted on the same ledger runtime after a real guest
/// transaction ended in Stage. Only the feature-gated host adapter can record
/// this checkpoint; it never enters guest memory or changes the receipt.
#[cfg(feature = "foundation-e2e")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxPlaneRv32TerminalStageRetry {
    pub sequence: u64,
    pub transaction_id: u64,
    pub attempt: u32,
    pub error_code: ErrorCode,
    pub staged_request_digest: [u8; 32],
    pub gas_left_before: u64,
    pub gas_left_after: u64,
    pub gas_used_before: u64,
    pub gas_used_after: u64,
    pub service_gas_before: u64,
    pub service_gas_after: u64,
    pub copied_bytes_before: u64,
    pub copied_bytes_after: u64,
    pub read_calls: u32,
    pub materialize_calls: u32,
}

/// Final Kernel-owned authority, copied at EFFECT_STAGE only.
/// This proves terminal Grant state, not the instruction at which it changed.
#[cfg(feature = "foundation-e2e")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxPlaneRv32GrantSnapshot {
    pub sequence: u64,
    pub transaction_id: u64,
    /// Dense GrantID-indexed rows; read errors remain evidence failures.
    pub records: Result<Vec<txplane_abi::suite::stable_v1::ledger::GrantRecordV1>, String>,
    /// Nonzero Host-minted identities, independently checked against frozen
    /// Kernel provenance. An empty successful result is distinct from failure.
    pub dirty:
        Result<Vec<txplane_abi::suite::stable_v1::ledger::DirtySetAuthorityRecordV1>, String>,
    pub frames: Result<
        Vec<(
            txplane_abi::suite::stable_v1::frame_history::FrameHistoryEntryV1,
            u32,
        )>,
        String,
    >,
}

/// Canonical typed-effect material returned by trusted execution.
/// This read-only projection exists only in acceptance builds.
#[cfg(feature = "foundation-e2e")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxPlaneRv32EffectStage {
    pub transaction_id: u64,
    /// Trace level decoded from the immutable configuration snapshot
    /// that produced this effect stage, not from a test-supplied label.
    pub trace_level: u32,
    pub object_materials: Vec<ObjectMaterial>,
    pub event_materials: Vec<EventMaterial>,
    pub root_object_projections: Vec<RootObjectProjection>,
}

/// Read-only handle retained by foundation integration tests.
///
/// Event insertion is crate-private. Tests can clear and inspect evidence but
/// cannot self-certify a path by manufacturing trusted events.
#[cfg(feature = "foundation-e2e")]
#[derive(Debug, Clone)]
pub struct TxPlaneRv32Observer {
    vm: TxPlaneExecutionObserver,
    state: Arc<Mutex<TxPlaneRv32ObserverState>>,
    sequence: Arc<AtomicU64>,
}

#[cfg(feature = "foundation-e2e")]
impl Default for TxPlaneRv32Observer {
    fn default() -> Self {
        let sequence = Arc::new(AtomicU64::new(0));
        Self {
            vm: TxPlaneExecutionObserver::with_sequence_clock(Arc::clone(&sequence)),
            state: Arc::new(Mutex::new(TxPlaneRv32ObserverState::default())),
            sequence,
        }
    }
}

#[cfg(feature = "foundation-e2e")]
impl TxPlaneRv32Observer {
    /// Retired USER jal/jalr counters from the actual interpreter run.
    pub fn user_transfers(&self) -> Vec<(u32, u32, u32, u32, u64)> {
        recover_observer_lock(&self.state).user_transfers.clone()
    }

    #[cfg(feature = "workload-measurement")]
    pub(crate) fn record_user_transfers(&self, rows: Vec<(u32, u32, u32, u32, u64)>) {
        recover_observer_lock(&self.state).user_transfers = rows;
    }

    pub fn security_evidence(&self) -> Vec<(u64, Vec<u8>)> {
        recover_observer_lock(&self.state).security_evidence.clone()
    }
    pub(crate) fn record_security(&self, id: u64, bytes: Vec<u8>) {
        recover_observer_lock(&self.state)
            .security_evidence
            .push((id, bytes));
    }
    pub fn terminations(&self) -> Vec<(u64, riscv32_vm::core::VmExitStatus, Option<u64>)> {
        recover_observer_lock(&self.state).terminations.clone()
    }
    /// Raw measurement projection captured before any trusted-fault early return.
    #[cfg(feature = "workload-measurement")]
    pub fn terminal_workloads(&self) -> Vec<(u64, serde_json::Value)> {
        recover_observer_lock(&self.state)
            .terminal_workloads
            .clone()
    }
    #[cfg(feature = "workload-measurement")]
    pub(crate) fn record_terminal_workload(&self, id: u64, value: serde_json::Value) {
        recover_observer_lock(&self.state)
            .terminal_workloads
            .push((id, value));
    }
    pub fn failure_materials(&self) -> Vec<(u64, Vec<u8>)> {
        recover_observer_lock(&self.state).failure_materials.clone()
    }
    pub fn functional_evidence(
        &self,
    ) -> std::collections::BTreeMap<u64, riscv32_vm::core::test_support::FunctionalExecutionEvidence>
    {
        self.vm.functional_evidence()
    }
    pub(crate) fn record_termination(
        &self,
        id: u64,
        status: riscv32_vm::core::VmExitStatus,
        gas: Option<u64>,
    ) {
        recover_observer_lock(&self.state)
            .terminations
            .push((id, status, gas));
    }
    pub(crate) fn record_failure(&self, id: u64, bytes: Vec<u8>) {
        recover_observer_lock(&self.state)
            .failure_materials
            .push((id, bytes));
    }
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn vm_events(&self) -> Vec<TxPlaneExecutionEvent> {
        self.vm.snapshot()
    }

    pub fn kernel_stack_peak_bytes(&self) -> Option<u32> {
        self.vm.kernel_stack_peak_bytes()
    }

    #[must_use]
    pub fn host_events(&self) -> Vec<TxPlaneRv32HostEvent> {
        recover_observer_lock(&self.state).host_events.clone()
    }

    #[must_use]
    pub fn effect_stages(&self) -> Vec<TxPlaneRv32EffectStage> {
        recover_observer_lock(&self.state).effect_stages.clone()
    }

    pub fn terminal_stage_retries(&self) -> Vec<TxPlaneRv32TerminalStageRetry> {
        recover_observer_lock(&self.state)
            .terminal_stage_retries
            .clone()
    }

    pub(crate) fn record_terminal_stage_retry(&self, mut record: TxPlaneRv32TerminalStageRetry) {
        record.sequence = self
            .sequence
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        recover_observer_lock(&self.state)
            .terminal_stage_retries
            .push(record);
    }

    /// VM and chain checkpoints merged by the shared, monotonically increasing
    /// ordinal assigned at record time.
    #[must_use]
    pub fn ordered_events(&self) -> Vec<TxPlaneRv32ObservedEvent> {
        let mut events = self
            .vm_events()
            .into_iter()
            .map(TxPlaneRv32ObservedEvent::Vm)
            .chain(
                self.host_events()
                    .into_iter()
                    .map(TxPlaneRv32ObservedEvent::Host),
            )
            .collect::<Vec<_>>();
        events.sort_by_key(TxPlaneRv32ObservedEvent::sequence);
        events
    }

    pub fn clear(&self) {
        self.vm.clear();
        let mut state = recover_observer_lock(&self.state);
        state.host_events.clear();
        state.effect_stages.clear();
        state.terminal_stage_retries.clear();
        state.user_transfers.clear();
        state.grant_snapshots.clear();
        state.terminations.clear();
        #[cfg(feature = "workload-measurement")]
        state.terminal_workloads.clear();
        state.security_evidence.clear();
        state.failure_materials.clear();
        state.prepared_input = None;
    }

    /// Detached input at the real preload boundary, before any USER view exists.
    /// Observing this does not prove that VM creation or execution succeeded.
    /// Retain only the latest input, never an unbounded transaction history.
    pub fn prepared_input(&self) -> Option<ExecutionPackage> {
        recover_observer_lock(&self.state).prepared_input.clone()
    }

    pub fn grant_snapshots(&self) -> Vec<TxPlaneRv32GrantSnapshot> {
        recover_observer_lock(&self.state).grant_snapshots.clone()
    }

    pub(crate) fn record_grant_snapshot(
        &self,
        transaction_id: u64,
        records: Result<Vec<txplane_abi::suite::stable_v1::ledger::GrantRecordV1>, String>,
        dirty: Result<
            Vec<txplane_abi::suite::stable_v1::ledger::DirtySetAuthorityRecordV1>,
            String,
        >,
        frames: Result<
            Vec<(
                txplane_abi::suite::stable_v1::frame_history::FrameHistoryEntryV1,
                u32,
            )>,
            String,
        >,
    ) {
        let sequence = self
            .sequence
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        recover_observer_lock(&self.state)
            .grant_snapshots
            .push(TxPlaneRv32GrantSnapshot {
                sequence,
                transaction_id,
                records,
                dirty,
                frames,
            });
    }

    pub(super) fn vm_observer(&self) -> TxPlaneExecutionObserver {
        self.vm.clone()
    }

    pub(crate) fn record(
        &self,
        transaction_id: u64,
        kind: TxPlaneRv32HostObservationKind,
        fault_point: Option<TxPlaneFaultPoint>,
    ) {
        self.record_with_material(transaction_id, kind, fault_point, None);
    }

    pub(crate) fn record_with_material(
        &self,
        transaction_id: u64,
        kind: TxPlaneRv32HostObservationKind,
        fault_point: Option<TxPlaneFaultPoint>,
        material_digest: Option<[u8; 32]>,
    ) {
        let sequence = self
            .sequence
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        let mut state = recover_observer_lock(&self.state);
        state.host_events.push(TxPlaneRv32HostEvent {
            sequence,
            transaction_id,
            kind,
            fault_point,
            material_digest,
        });
    }

    pub(crate) fn record_effect_stage(
        &self,
        transaction_id: u64,
        trace_level: u32,
        object_materials: Vec<ObjectMaterial>,
        event_materials: Vec<EventMaterial>,
        root_object_projections: Vec<RootObjectProjection>,
    ) {
        recover_observer_lock(&self.state)
            .effect_stages
            .push(TxPlaneRv32EffectStage {
                transaction_id,
                trace_level,
                object_materials,
                event_materials,
                root_object_projections,
            });
    }
}

#[cfg(feature = "foundation-e2e")]
pub(super) fn authoritative_trace_level(package: &ExecutionPackage) -> u32 {
    let snapshot = package
        .kernel_config
        .as_ref()
        .expect("acceptance execution must retain its configuration snapshot");
    txplane_abi::suite::stable_v1::kernel_config::KernelDomainConfigV2::decode_and_validate(
        &snapshot.encoded,
    )
    .expect("execution cannot succeed with an invalid configuration snapshot")
    .trace_level
}

/// One checkpoint in the cross-layer total order.
#[cfg(feature = "foundation-e2e")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxPlaneRv32ObservedEvent {
    Vm(TxPlaneExecutionEvent),
    Host(TxPlaneRv32HostEvent),
}

#[cfg(feature = "foundation-e2e")]
impl TxPlaneRv32ObservedEvent {
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        match self {
            Self::Vm(event) => event.sequence,
            Self::Host(event) => event.sequence,
        }
    }
}

#[cfg(feature = "foundation-e2e")]
fn recover_observer_lock(
    mutex: &Mutex<TxPlaneRv32ObserverState>,
) -> MutexGuard<'_, TxPlaneRv32ObserverState> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(feature = "riscv32-vm")]
pub(super) fn terminal_result(
    runtime: &LedgerHcallRuntime,
    package: &ExecutionPackage,
    guest_memory_bytes: usize,
    native_instructions: u64,
    kcalls: u64,
    cross_domain_calls: u64,
) -> Result<ExecutionResult, ChainError> {
    match runtime.terminal_result() {
        Some(TerminalResult::Success(staged)) => {
            let (returned, projections) = match &staged.outcome {
                ExecutionOutcome::Return(root) => {
                    (root.bytes.clone(), root.object_projections.clone())
                }
                _ => (Vec::new(), Vec::new()),
            };
            Ok(ExecutionResult {
                transaction_id: package.transaction_id,
                status: VmStatus::Success,
                effect_authority: EffectAuthority::TxPlaneGuestSealed,
                effects_submitted: true,
                returned,
                events: staged
                    .events
                    .iter()
                    .map(|event| event.payload.clone())
                    .collect(),
                object_materials: staged.object_materials.clone(),
                event_materials: staged.events.clone(),
                failure: None,
                root_object_projections: projections,
                resource_usage: usage(
                    runtime,
                    guest_memory_bytes,
                    native_instructions,
                    kcalls,
                    cross_domain_calls,
                ),
                trace: vec!["txplane-rv32".to_owned(), "txplane-rv32:stage".to_owned()],
            })
        }
        Some(TerminalResult::Failure(failure)) => {
            let status = match failure.failure.kind {
                FailureKind::UserPanic | FailureKind::SemanticError => {
                    VmStatus::Failed(ErrorCode::InvalidEffect)
                }
                FailureKind::UserTrap => VmStatus::Failed(ErrorCode::VmExecutionFailed),
            };
            Ok(ExecutionResult {
                transaction_id: package.transaction_id,
                status,
                effect_authority: EffectAuthority::TxPlaneGuestSealed,
                effects_submitted: false,
                returned: Vec::new(),
                events: Vec::new(),
                object_materials: Vec::new(),
                event_materials: Vec::new(),
                failure: Some(failure.failure.clone()),
                root_object_projections: Vec::new(),
                resource_usage: usage(
                    runtime,
                    guest_memory_bytes,
                    native_instructions,
                    kcalls,
                    cross_domain_calls,
                ),
                trace: vec!["txplane-rv32".to_owned(), "txplane-rv32:abort".to_owned()],
            })
        }
        Some(TerminalResult::OutOfGas) => Ok(ExecutionResult {
            transaction_id: package.transaction_id,
            status: VmStatus::Failed(ErrorCode::ResourceExhausted),
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
            effects_submitted: false,
            returned: Vec::new(),
            events: Vec::new(),
            object_materials: Vec::new(),
            event_materials: Vec::new(),
            failure: None,
            root_object_projections: Vec::new(),
            resource_usage: usage(
                runtime,
                guest_memory_bytes,
                native_instructions,
                kcalls,
                cross_domain_calls,
            ),
            trace: vec![
                "txplane-rv32".to_owned(),
                "txplane-rv32:out-of-gas".to_owned(),
            ],
        }),
        None => Err(ChainError::new(
            ErrorCode::VmExecutionFailed,
            "TxPlane RV32 finished without a terminal result",
        )),
    }
    .map(|mut result| {
        result.resource_usage.gas_consumed = runtime.gas_used();
        result
    })
}

/// `native_instructions` comes from the engine: the scripted kernel retires none, and
/// the interpreter reports what it actually retired. It is therefore the field that says
/// which engine produced a receipt.
#[cfg(feature = "riscv32-vm")]
fn usage(
    runtime: &LedgerHcallRuntime,
    guest_memory_bytes: usize,
    native_instructions: u64,
    kcalls: u64,
    cross_domain_calls: u64,
) -> ResourceUsage {
    ResourceUsage {
        native_unit: NativeUnit::RiscvInstruction,
        native_instructions,
        gas_consumed: runtime.gas_used(),
        hcalls: runtime.hcalls(),
        kcalls,
        copied_bytes: runtime.copied_bytes(),
        cross_domain_calls,
        peak_memory_bytes: guest_memory_bytes as u64,
        ..ResourceUsage::default()
    }
}

fn validate_target(package: &ExecutionPackage) -> Result<(), ChainError> {
    if !txplane_abi::suite::stable_v1::accepts_suite(package.abi_suite_id)
        || package.kernel_config.is_none()
    {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "TxPlane requires ABI compatibility ID 7 and an authoritative Kernel configuration",
        ));
    }
    let valid = package.profile.target.vm_kind == VmKind::TxPlaneRv32
        && package.profile.target.vm_abi_version == VM_ABI_VERSION
        && package.profile.target.effect_authority == EffectAuthority::TxPlaneGuestSealed
        && package.profile.kernel_artifact_id.is_some();
    if valid {
        Ok(())
    } else {
        Err(ChainError::new(
            ErrorCode::InvalidTransaction,
            "package is not a TxPlane RV32 execution target",
        ))
    }
}
