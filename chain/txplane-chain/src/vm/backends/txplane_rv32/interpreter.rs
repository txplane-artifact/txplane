//! The `TxPlaneRv32` target, executed by the RV32 interpreter instead of scripted.
//!
//! The fixture engine proved the ledger HCALL protocol without a guest: it retires no
//! instruction and issues the three HCALLs from a script. This engine runs the real
//! mini-kernel image the package carries, which boots, claims the transaction through
//! `HCALL_STATE_IMPORT_TX`, prepares a slot for the deployed contract, enters user mode,
//! and ends the transaction with `HCALL_EFFECT_STAGE` or `HCALL_EFFECT_ABORT`. The
//! materials this crate commits therefore come from executed code.
//!
//! Nothing downstream changes: [`super::adapter::terminal_result`] converts the same
//! [`TerminalResult`](crate::ledger_runtime::TerminalResult), and the runner commits it
//! through the same atomic path. What the interpreter replaces is only *who issues the
//! HCALLs*.

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[cfg(feature = "e07-artifact-cache")]
pub(crate) mod g6;

#[cfg(all(
    feature = "e07-artifact-cache-bypass",
    feature = "e07-artifact-cache-reuse"
))]
compile_error!("G6 requires exactly one compiled artifact-cache policy");
#[cfg(all(
    feature = "e07-artifact-cache",
    not(any(
        feature = "e07-artifact-cache-bypass",
        feature = "e07-artifact-cache-reuse"
    ))
))]
compile_error!("G6 requires a compiled bypass or reuse policy");

#[cfg(all(
    feature = "e07-execution",
    not(feature = "e07-execution-transaction-vm")
))]
use riscv32_vm::core::execution_organization::{CompatibilityKey, ExecutionPool, ExecutionSession};
use riscv32_vm::core::txplane_boot::bootstrap_txplane_prepared_host as bootstrap_txplane_with;
use riscv32_vm::core::{
    BaseVM, BaseVMImpl, DeployedDomainLoadPlan, DeployedImage, DomainArtifact,
    DomainLoadMemberPlan, ExecutionStrategy, MemoryBackendKind, RetiredBackingReusePolicy,
    TXPLANE_GAS_SCHEDULE_V1, TransactionSource, backing_store::HostBackingStore,
};
use sha2::{Digest, Sha256};

use crate::{
    abi::{
        Artifact, ContractManifest, EntryRuntimeRecord, ExecutionPackage, ExecutionResult,
        ObjectSource, PrelinkEntrySignature, VmStatus,
    },
    error::{ChainError, ErrorCode},
    ledger_runtime::LedgerHcallRuntime,
    vm::{HostBackend, VmInstance},
};

use super::adapter::terminal_result;
#[cfg(feature = "foundation-e2e")]
use super::adapter::{
    TxPlaneRv32HostObservationKind, TxPlaneRv32ObservedEvent, TxPlaneRv32Observer,
    TxPlaneRv32TerminalStageRetry,
};
use super::ledger_bridge::LedgerBridge;
#[cfg(feature = "foundation-e2e")]
use riscv32_vm::core::test_support::TxPlaneTestController;
use txplane_abi::suite::stable_v1::entry_abi::{
    ABI_TY_OBJECT, ENTRY_ABI_MAX_OBJECT_SLOTS, ENTRY_ABI_MAX_TYPES, EntryAbiRecordV1,
    OBJECT_SOURCE_DOMAIN_BOUND, OBJECT_SOURCE_SENDER_PROVIDED,
};
use txplane_abi::suite::stable_v1::kcall::KCALL_SERVICE;
use txplane_abi::suite::stable_v1::service_cap::{SERVICE_CAP_COMPUTE, SERVICE_CAP_LEDGER};

/// Sparse address space for one transaction. `TxPlane` puts kernel memory at the top of
/// the 32-bit space, so the backing store has to reach it; the interpreter allocates
/// pages lazily, so the number is a bound rather than a reservation.
const ADDRESS_SPACE_BYTES: usize = 0x1_0000_0000;
const ENGINE_STRATEGY: ExecutionStrategy = ExecutionStrategy::ComplianceFocused;

/// Describes this backend's real run_to_exit_status path, not a requested label.
/// Keep the loop/memory labels aligned with new_engine and InterpreterInstance::run.
pub(super) fn execution_configuration() -> BTreeMap<String, String> {
    execution_configuration_for_memory_backend(MemoryBackendKind::compiled_default())
}

pub(super) fn execution_configuration_for_memory_backend(
    backend: MemoryBackendKind,
) -> BTreeMap<String, String> {
    [
        ("backend", "TxPlaneRv32".to_owned()),
        ("memory_backend", backend.to_string()),
        (
            "interpreter_loop",
            actual_loop_label(backend, riscv32_vm::core::FormalLoop::Reference).to_owned(),
        ),
        ("execution_strategy", format!("{ENGINE_STRATEGY:?}")),
        ("instruction_metrics", "formal-step-and-csr".to_owned()),
        (
            "vm_logging",
            if backend == MemoryBackendKind::HostMmu {
                "quiet"
            } else {
                "progress-stdout"
            }
            .to_owned(),
        ),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}

fn actual_loop_label(
    backend: MemoryBackendKind,
    mode: riscv32_vm::core::FormalLoop,
) -> &'static str {
    if backend == MemoryBackendKind::HostMmu && mode == riscv32_vm::core::FormalLoop::Reference {
        "host-bounded-segment"
    } else {
        mode.label()
    }
}

fn default_formal_loop() -> riscv32_vm::core::base_vm::FormalLoop {
    if cfg!(feature = "e07-execution") {
        riscv32_vm::core::base_vm::FormalLoop::ReferenceQuiet
    } else {
        Default::default()
    }
}

/// A single idle engine, never a live transaction or ledger lease. Failed
/// cleanup cannot return an engine to this pool. Concurrent sessions fall back
/// to a new engine instead of aliasing an active one.  A later successful
/// concurrent cleanup cannot overwrite that one-slot cache: the already
/// reclaimed newcomer is deliberately dropped after its release barrier.
pub(super) struct EnginePool {
    #[cfg(all(
        feature = "e07-execution",
        not(feature = "e07-execution-transaction-vm")
    ))]
    pub(super) user_execution: ExecutionPool,
    pub(super) formal_loop: riscv32_vm::core::base_vm::FormalLoop,
    #[cfg(feature = "workload-measurement")]
    pub(super) workload_diagnostics: bool,
    #[cfg(feature = "workload-measurement")]
    pub(super) workload_security_only: bool,
    #[cfg(feature = "workload-measurement")]
    pub(super) workload_counts: bool,
    pub(super) idle: Option<BaseVMImpl>,
    /// Count intentionally released reclaimed engines when the one-slot cache
    /// is already occupied. This is not a failed cleanup or a return to a
    /// reusable pool; it makes the bounded-cache eviction observable.
    #[cfg(feature = "host-mmu")]
    pub(super) discarded_reclaimed: u64,
    pub(super) skip_initial_staging: bool,
    pub(super) image_pages: riscv32_vm::core::txplane_loader::ImagePageCache,
    pub(super) builds: u64,
    pub(super) reuses: u64,
    #[cfg(feature = "host-mmu")]
    memory_backend: MemoryBackendKind,
}

impl Default for EnginePool {
    fn default() -> Self {
        Self::for_backend(MemoryBackendKind::default())
            .expect("the compiled default backend must be pool-admissible")
    }
}

impl EnginePool {
    /// Construct a pool only after the compiled artifact has admitted its
    /// identity. Pool reuse is therefore never an alternate route around the
    /// Factory's Host-only policy gate.
    pub(super) fn for_backend(memory_backend: MemoryBackendKind) -> Result<Self, ChainError> {
        let memory_backend = MemoryBackendKind::resolve_requested(memory_backend)
            .map_err(|error| ChainError::new(ErrorCode::VmBackendUnavailable, error.to_string()))?;
        #[cfg(not(feature = "host-mmu"))]
        let _ = memory_backend;
        Ok(Self {
            formal_loop: default_formal_loop(),
            #[cfg(all(
                feature = "e07-execution",
                not(feature = "e07-execution-transaction-vm")
            ))]
            user_execution: ExecutionPool::default(),
            #[cfg(feature = "workload-measurement")]
            workload_diagnostics: false,
            #[cfg(feature = "workload-measurement")]
            workload_security_only: false,
            #[cfg(feature = "workload-measurement")]
            workload_counts: false,
            idle: None,
            #[cfg(feature = "host-mmu")]
            discarded_reclaimed: 0,
            skip_initial_staging: false,
            image_pages: Default::default(),
            builds: 0,
            reuses: 0,
            #[cfg(feature = "host-mmu")]
            memory_backend,
        })
    }

    #[cfg(feature = "host-mmu")]
    fn acquire(&mut self) -> Result<BaseVMImpl, ChainError> {
        #[cfg(feature = "mmu-flow-profile")]
        let mut acquire_profile = riscv32_vm::core::mmu_flow_profile::begin(
            riscv32_vm::core::mmu_flow_profile::Phase::FactoryVmAcquire,
        );
        let mut vm = if let Some(mut vm) = self.idle.take() {
            if vm.memory_backend_kind() != self.memory_backend {
                return Err(ChainError::new(
                    ErrorCode::VmBackendUnavailable,
                    "pooled TxPlane engine memory backend differs from factory selection",
                ));
            }
            vm.prepare_reclaimed_engine()
                .map_err(|error| ChainError::new(ErrorCode::VmCleanupFailed, error))?;
            self.reuses += 1;
            #[cfg(feature = "mmu-flow-profile")]
            riscv32_vm::core::mmu_flow_profile::increment(
                riscv32_vm::core::mmu_flow_profile::Counter::FactoryVmPoolReuses,
            );
            vm
        } else {
            self.builds += 1;
            #[cfg(feature = "mmu-flow-profile")]
            riscv32_vm::core::mmu_flow_profile::increment(
                riscv32_vm::core::mmu_flow_profile::Counter::FactoryVmPoolBuilds,
            );
            new_engine(self.memory_backend)?
        };
        vm.get_state_mut().image_page_cache = Some(self.image_pages.clone());
        vm.get_state_mut().skip_initial_staging = self.skip_initial_staging;
        #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
        if self.workload_diagnostics {
            vm.get_state_mut().enable_workload_observation();
        } else if self.workload_counts {
            vm.get_state_mut().enable_workload_counts();
        }
        let result = Ok(vm);
        #[cfg(feature = "mmu-flow-profile")]
        acquire_profile.finish(result.is_ok());
        result
    }

    #[cfg(not(feature = "host-mmu"))]
    fn acquire(&mut self) -> BaseVMImpl {
        let mut vm = if let Some(vm) = self.idle.take() {
            #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
            let _stage = crate::workload_stages::span("vm.engine_reuse");
            self.reuses += 1;
            vm
        } else {
            #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
            let _stage = crate::workload_stages::span("vm.engine_build");
            self.builds += 1;
            new_engine()
        };
        vm.get_state_mut().image_page_cache = Some(self.image_pages.clone());
        vm.get_state_mut().skip_initial_staging = self.skip_initial_staging;
        #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
        if self.workload_security_only {
            vm.get_state_mut().enable_workload_security_observation();
        } else if self.workload_diagnostics {
            vm.get_state_mut().enable_workload_observation();
        } else if self.workload_counts {
            vm.get_state_mut().enable_workload_counts();
        }
        vm
    }

    /// Cache one engine only after the interpreter has completed both physical
    /// reclaim and `release_reclaimed_session`.  A concurrent transaction may
    /// have returned another safe engine first; retain that cache entry and
    /// drop the later, equally reclaimed instance instead of implicitly
    /// replacing it.
    #[cfg(feature = "host-mmu")]
    fn cache_reclaimed(&mut self, vm: BaseVMImpl) {
        debug_assert_eq!(
            vm.memory_backend_kind(),
            self.memory_backend,
            "a factory pool must not mix memory backends"
        );
        if self.idle.is_some() {
            self.discarded_reclaimed += 1;
            drop(vm);
            return;
        }
        self.idle = Some(vm);
    }
}

#[cfg(feature = "host-mmu")]
fn new_engine(memory_backend: MemoryBackendKind) -> Result<BaseVMImpl, ChainError> {
    #[cfg(feature = "mmu-flow-profile")]
    let mut init_profile = riscv32_vm::core::mmu_flow_profile::begin(
        riscv32_vm::core::mmu_flow_profile::Phase::FactoryVmInit,
    );
    let result = BaseVMImpl::try_new_with_memory_backend(
        "txplane-rv32".to_owned(),
        env!("CARGO_PKG_VERSION").to_owned(),
        "TxPlane transaction interpreter".to_owned(),
        ENGINE_STRATEGY,
        ADDRESS_SPACE_BYTES,
        memory_backend,
    )
    .map_err(|error| ChainError::new(ErrorCode::VmBackendUnavailable, error.to_string()))
    .and_then(|mut vm| {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if memory_backend == MemoryBackendKind::HostMmu {
            vm.get_state_mut()
                .enable_host_material_reuse()
                .map_err(|error| ChainError::new(ErrorCode::VmBackendUnavailable, error))?;
        }
        #[cfg(all(
            feature = "e07-execution",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        vm.register_g7_resource(riscv32_vm::e07_execution_probe::Kind::Kernel);
        Ok(vm)
    });
    #[cfg(feature = "mmu-flow-profile")]
    init_profile.finish(result.is_ok());
    result
}

#[cfg(not(feature = "host-mmu"))]
fn new_engine() -> BaseVMImpl {
    let vm = BaseVMImpl::new(
        "txplane-rv32".to_owned(),
        env!("CARGO_PKG_VERSION").to_owned(),
        "TxPlane transaction interpreter".to_owned(),
        ENGINE_STRATEGY,
        ADDRESS_SPACE_BYTES,
    );
    #[cfg(all(
        feature = "e07-execution",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    let vm = {
        let mut vm = vm;
        vm.register_g7_resource(riscv32_vm::e07_execution_probe::Kind::Kernel);
        vm
    };
    vm
}

/// Consume the bootstrap binding in the production VM. A token in a report alone proves nothing. It authenticates
/// the frozen host handler only and leaves all kernel, module and runtime checks in force.
fn require_canonical_host(
    vm: &BaseVMImpl,
    binding: Option<&riscv32_vm::core::call_gate::CanonicalDispatcherBinding>,
) -> Result<(), ChainError> {
    if binding.is_some_and(|binding| vm.validates_dispatcher_binding(binding)) {
        Ok(())
    } else {
        Err(ChainError::new(
            ErrorCode::VmExecutionFailed,
            "TxPlane execution requires the canonical dispatcher bound to this VM",
        ))
    }
}

#[cfg(test)]
mod host_binding_tests {
    use super::*;
    use riscv32_vm::core::{
        call_gate::{CallGateConfig, MemoryRange},
        memory_view::{MemoryBackendConfig, MemoryViewMetadata, bootstrap_identity_pages},
        txplane_boot::TxPlaneHost,
    };
    use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_W, PAGE_X};

    #[cfg(feature = "host-mmu")]
    fn test_new_engine() -> BaseVMImpl {
        new_engine(MemoryBackendKind::HostMmu).expect("create Host-MMU test engine")
    }

    #[cfg(not(feature = "host-mmu"))]
    fn test_new_engine() -> BaseVMImpl {
        new_engine()
    }

    fn enable(vm: &mut BaseVMImpl) -> Result<(), String> {
        let state = vm.get_state_mut();
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: 8,
            alloc_base_page: 8,
            alloc_limit_page: 8,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 1,
        });
        bootstrap_identity_pages(&mut state.memory_views, 0x1000, 1, PAGE_R | PAGE_X, None)
            .unwrap();
        bootstrap_identity_pages(&mut state.memory_views, 0x2000, 1, PAGE_R, None).unwrap();
        bootstrap_identity_pages(&mut state.memory_views, 0x3000, 1, PAGE_R | PAGE_W, None)
            .unwrap();
        state.memory_views.mark_kernel_code(0x1000, 1).unwrap();
        state.memory_views.mark_kernel_only(0x2000, 1).unwrap();
        state.memory_views.mark_kernel_only(0x3000, 1).unwrap();
        state.memory_views.seal_kernel_read_only(0x2000, 1).unwrap();
        let view = state
            .memory_views
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap();
        state.pc = 0x1000;
        install_gate(
            vm,
            CallGateConfig {
                kernel_entry: txplane_abi::suite::stable_v1::entry::KernelEntryConfigV1 {
                    abi_version: txplane_abi::suite::stable_v1::core::TXPLANE_ABI_V1,
                    entry_pc: 0x1000,
                    stack_top: 0x4000,
                    control_page_va: 0x2000,
                },
                initial_memory_view: view,
                user_slot_span: 0x4000,
                user_range: MemoryRange::new(0x4000, 0x8000),
                kernel_range: MemoryRange::new(0, 0x4000),
                initial_gas: 100,
            },
        )
    }

    #[cfg(feature = "host-mmu")]
    fn install_gate(vm: &mut BaseVMImpl, config: CallGateConfig) -> Result<(), String> {
        vm.enable_call_gate(config)
    }

    #[cfg(not(feature = "host-mmu"))]
    fn install_gate(vm: &mut BaseVMImpl, config: CallGateConfig) -> Result<(), String> {
        vm.enable_call_gate(config)
    }

    #[test]
    fn production_host_consumer_rejects_missing_foreign_custom_and_retired_bindings() {
        let mut first = test_new_engine();
        assert!(require_canonical_host(&first, None).is_err());
        enable(&mut first).unwrap();
        let binding = TxPlaneHost::canonical_dispatcher_binding(&first).unwrap();
        require_canonical_host(&first, Some(&binding)).unwrap();
        let mut other = test_new_engine();
        enable(&mut other).unwrap();
        assert!(require_canonical_host(&other, Some(&binding)).is_err());
        let own = TxPlaneHost::canonical_dispatcher_binding(&other).unwrap();
        require_canonical_host(&other, Some(&own)).unwrap();
        let mut custom = test_new_engine();
        custom
            .ecalls_mut()
            .unregister(txplane_abi::suite::stable_v1::hcall::HCALL_COMPUTE_SHA256)
            .unwrap();
        enable(&mut custom).unwrap();
        assert!(
            require_canonical_host(
                &custom,
                TxPlaneHost::canonical_dispatcher_binding(&custom).as_ref()
            )
            .is_err()
        );
        assert!(require_canonical_host(&custom, Some(&binding)).is_err());
        first.reclaim().unwrap();
        assert!(require_canonical_host(&first, Some(&binding)).is_err());
        #[cfg(feature = "host-mmu")]
        {
            assert!(enable(&mut first).is_err());
        }
        #[cfg(not(feature = "host-mmu"))]
        {
            enable(&mut first).unwrap();
            assert!(require_canonical_host(&first, Some(&binding)).is_err());
            require_canonical_host(
                &first,
                TxPlaneHost::canonical_dispatcher_binding(&first).as_ref(),
            )
            .unwrap();
        }
    }
}

/// The host loop must allow one more iteration than the maximum number of minimum-price
/// instructions the transaction can afford. That final iteration is where the VM's
/// pre-instruction charge observes an empty balance and publishes the typed OutOfGas
/// terminal. Stopping at exactly `gas_limit` would misclassify exact exhaustion as a
/// host step-limit fault.
fn execution_step_limit(gas_limit: u64) -> u32 {
    let minimum_instruction_price = u64::from(TXPLANE_GAS_SCHEDULE_V1.instruction);
    if minimum_instruction_price == 0 {
        return u32::MAX;
    }
    u32::try_from((gas_limit / minimum_instruction_price).saturating_add(1)).unwrap_or(u32::MAX)
}

/// Factory-owned cache of fully verified, immutable DomainImage artifacts.
///
/// Cached artifacts have no VM-local span handles. The engine also shares immutable
/// canonical pages; every transaction allocates fresh handles and private data.
#[derive(Clone, Default)]
pub(super) struct ReadonlyArtifactCache {
    artifacts: Arc<Mutex<ReadonlyArtifactCacheState>>,
    pub(super) reuse_verified_identity: bool,
}

impl ReadonlyArtifactCache {
    pub(super) fn clear(&mut self) {
        // Eviction invalidates proofs, not the explicitly selected algorithm.
        self.artifacts = Default::default();
    }
}

struct ReadonlyArtifactCacheState {
    entries: BTreeMap<[u8; 32], (DomainArtifact, usize)>,
    // A lookup accelerator only. `entries` retains the strong Arc, and every
    // lookup still checks Arc identity; an address is never a content proof.
    by_allocation: BTreeMap<usize, [u8; 32]>,
    insertion_order: VecDeque<[u8; 32]>,
    reserved_bytes: usize,
    max_bytes: usize,
    max_entries: usize,
}

impl Default for ReadonlyArtifactCacheState {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            by_allocation: BTreeMap::new(),
            insertion_order: VecDeque::new(),
            reserved_bytes: 0,
            // Host policy only, not guest resource limits or consensus inputs.
            max_bytes: 32 * 1024 * 1024,
            max_entries: 128,
        }
    }
}

impl ReadonlyArtifactCacheState {
    fn insert(&mut self, pending: &PendingReadonlyArtifact) {
        if self.entries.contains_key(&pending.key) || self.max_entries == 0 {
            return;
        }
        let Some(bytes) = readonly_artifact_reserved_bytes(&pending.artifact) else {
            return; // Arithmetic overflow disables caching, not execution.
        };
        if bytes > self.max_bytes {
            return; // Oversized materials remain transaction-owned, not resident.
        }
        // ponytail: FIFO is sufficient for this 128-entry host cache; add LRU
        // only if measured churn warrants it. Eviction drops our lease, never a
        // live transaction's Arc or its memory mappings.
        while self.entries.len() >= self.max_entries || self.reserved_bytes > self.max_bytes - bytes
        {
            let key = self.insertion_order.pop_front().expect("cache victim");
            let (victim, reserved) = self.entries.remove(&key).expect("cached victim");
            self.by_allocation
                .remove(&(Arc::as_ptr(&victim.bytes) as *const u8 as usize));
            self.reserved_bytes -= reserved;
        }
        self.by_allocation.insert(
            Arc::as_ptr(&pending.artifact.bytes) as *const u8 as usize,
            pending.key,
        );
        self.entries
            .insert(pending.key, (pending.artifact.clone(), bytes));
        self.insertion_order.push_back(pending.key);
        self.reserved_bytes += bytes;
    }
}

/// Reserve serialized bytes AND the full page-rounded template payload before
/// its OnceLock is populated. Lazy materialization cannot escape the budget.
/// Conservatively reserve templates even for older images that don't share
/// them. Fixed metadata is bounded by max_entries; this is not total VM RSS.
fn readonly_artifact_reserved_bytes(artifact: &DomainArtifact) -> Option<usize> {
    use riscv32_vm::core::memory_view::MEMORY_PAGE_SIZE;
    let layout = artifact.header.layout;
    let pages = [layout.code_size, layout.rodata_size, layout.data_size]
        .into_iter()
        .try_fold(0usize, |total, size| {
            total.checked_add((size as usize).div_ceil(MEMORY_PAGE_SIZE as usize))
        })?;
    let page_storage = MEMORY_PAGE_SIZE as usize + std::mem::size_of::<Arc<[u8; 4096]>>();
    artifact
        .bytes
        .len()
        .checked_add(pages.checked_mul(page_storage)?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArtifactCacheOutcome {
    Hit,
    VerifiedIdentityHit,
    Miss,
}

struct PendingReadonlyArtifact {
    key: [u8; 32],
    artifact: DomainArtifact,
}

#[derive(Default)]
struct ReadonlyCacheRunMetrics {
    hits: u32,
    identity_hits: u32,
    misses: u32,
    parse_ns: u64,
    prelink_ns: u64,
}

#[cfg(feature = "foundation-e2e")]
pub(super) struct InterpreterTestSupport {
    pub(super) observer: Option<TxPlaneRv32Observer>,
    pub(super) controller: Option<TxPlaneTestController>,
}

#[cfg(feature = "foundation-e2e")]
pub(super) fn acceptance_test_support(
    mut observer: Option<TxPlaneRv32Observer>,
    mut controller: Option<TxPlaneTestController>,
) -> Result<InterpreterTestSupport, ChainError> {
    let watchpoints = std::env::var("TXPLANE_ACCEPTANCE_KERNEL_WATCHPOINTS")
        .ok()
        .filter(|value| !value.is_empty());
    if let Some(watchpoints) = watchpoints {
        observer.get_or_insert_with(TxPlaneRv32Observer::new);
        let controller = controller.get_or_insert_with(TxPlaneTestController::new);
        for item in watchpoints.split(',') {
            let (address, tag) = item.split_once('@').ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "acceptance Kernel watchpoint must use ADDRESS@TAG",
                )
            })?;
            let address =
                u32::from_str_radix(address.trim_start_matches("0x"), 16).map_err(|_| {
                    ChainError::new(
                        ErrorCode::InvalidTransaction,
                        "acceptance Kernel watchpoint has an invalid address",
                    )
                })?;
            let tag = tag.parse::<u32>().map_err(|_| {
                ChainError::new(
                    ErrorCode::InvalidTransaction,
                    "acceptance Kernel watchpoint has an invalid tag",
                )
            })?;
            controller.watch_kernel_instruction(address, tag);
        }
    }
    Ok(InterpreterTestSupport {
        observer,
        controller,
    })
}

fn create_inner(
    package: &ExecutionPackage,
    cache: ReadonlyArtifactCache,
    residency_policy: RetiredBackingReusePolicy,
    backing_store: Arc<Mutex<HostBackingStore>>,
    prepared_runtime: super::execution_image::PreparedRuntimeImage,
    materials: Option<chain_vm_api::PreparedExecutionMaterials>,
    engine_pool: Option<Rc<RefCell<EnginePool>>>,
    memory_backend: MemoryBackendKind,
    #[cfg(feature = "foundation-e2e")] test_support: Option<InterpreterTestSupport>,
) -> Result<Box<dyn VmInstance>, ChainError> {
    #[cfg(feature = "host-mmu-lifecycle-profile")]
    let mut profile = riscv32_vm::core::host_mmu::lifecycle_profile::begin(
        riscv32_vm::core::host_mmu::lifecycle_profile::Phase::Factory,
    );
    let result = create_inner_unprofiled(
        package,
        cache,
        residency_policy,
        backing_store,
        prepared_runtime,
        materials,
        engine_pool,
        memory_backend,
        #[cfg(feature = "foundation-e2e")]
        test_support,
    );
    #[cfg(feature = "host-mmu-lifecycle-profile")]
    profile.finish(result.is_ok());
    result
}

fn create_inner_unprofiled(
    package: &ExecutionPackage,
    cache: ReadonlyArtifactCache,
    residency_policy: RetiredBackingReusePolicy,
    backing_store: Arc<Mutex<HostBackingStore>>,
    prepared_runtime: super::execution_image::PreparedRuntimeImage,
    mut materials: Option<chain_vm_api::PreparedExecutionMaterials>,
    engine_pool: Option<Rc<RefCell<EnginePool>>>,
    memory_backend: MemoryBackendKind,
    #[cfg(feature = "foundation-e2e")] test_support: Option<InterpreterTestSupport>,
) -> Result<Box<dyn VmInstance>, ChainError> {
    #[cfg(all(
        feature = "e07-execution",
        not(feature = "e07-execution-transaction-vm")
    ))]
    let execution_key = CompatibilityKey {
        suite: package.abi_suite_id,
        kernel_sha256: *package
            .kernel_artifact
            .as_ref()
            .ok_or_else(|| {
                ChainError::new(
                    ErrorCode::InvalidAbi,
                    "G7 requires the verified Kernel artifact",
                )
            })?
            .content
            .sha256(),
        profile_seal: prepared_runtime.profile_seal_digest(),
        domain_load_keys: package
            .domain_load_plans
            .iter()
            .map(|plan| plan.domain_load_key)
            .collect(),
    };
    // These are whole Factory sub-stages. They are intentionally outside the
    // HostLoop and run only once per transaction, so they fill the attribution
    // gap without adding clocks to execution instructions.
    #[cfg(feature = "mmu-flow-profile")]
    let mut package_assembly_profile = riscv32_vm::core::mmu_flow_profile::begin(
        riscv32_vm::core::mmu_flow_profile::Phase::FactoryPackageAssembly,
    );
    let runtime = Rc::new(RefCell::new(LedgerHcallRuntime::from_package(package)?));
    #[cfg(feature = "foundation-e2e")]
    if let Some(observer) = test_support
        .as_ref()
        .and_then(|support| support.observer.as_ref())
    {
        observer.record(
            package.transaction_id,
            TxPlaneRv32HostObservationKind::FactoryCreateBegin,
            None,
        );
    }
    // Right after construction the runtime's balance is the transaction's limit, and
    // that one number is what both sides meter against.
    let gas_limit = runtime.borrow().gas_left();
    let service_capability_bits = if package.profile.kcall_catalog.contains_key(&KCALL_SERVICE) {
        SERVICE_CAP_COMPUTE | SERVICE_CAP_LEDGER
    } else {
        0
    };

    // Candidate construction validates the release and parses this exact ELF.
    // Reuse that immutable result; a new VM still performs its own installation.
    let runtime_image = prepared_runtime.vm_image();
    // Factory preparation has already bound this image to the full immutable
    // source digest and active configuration. Do not revalidate raw TXAR here.
    let kernel = runtime_image.selected_host_kernel();
    let kernel = kernel.ok_or_else(|| {
        ChainError::new(
            ErrorCode::InvalidAbi,
            "prepared runtime is missing its selected Kernel binding",
        )
    })?;

    // One artifact per contract manifest, cached under the very handle the package's
    // `ContractImport` names — the interpreter has to resolve that handle, and this side
    // chose it when it built the package.
    // The package producer has already admitted the complete export set and
    // projected the transaction's actual runtime directory. Reuse that exact
    // selection: rebuilding only primary/CALL targets here would drop the dense
    // prefixes needed by imported image dispatch (for example rows 1..30 for 31).
    let mut images = Vec::with_capacity(package.contract_imports.len());
    let mut pending_readonly_artifacts = Vec::new();
    let mut cache_metrics = ReadonlyCacheRunMetrics::default();
    for (index, import) in package.contract_imports.iter().enumerate() {
        let manifest = package.contract_manifests.get(index).ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "a contract import names no manifest",
            )
        })?;
        let artifact = artifact_for(package, manifest.contract_artifact_id)?;
        let is_root = manifest.contract_artifact_id == package.entry_artifact.id;
        let prepared = materials
            .as_ref()
            .and_then(|batch| {
                batch
                    .domains
                    .iter()
                    .find(|domain| domain.domain_id == import.domain_id)
            })
            .and_then(|domain| {
                domain
                    .template
                    .member_images
                    .iter()
                    .find(|(i, _)| *i == import.member_index)
            })
            .map(|(_, bytes)| bytes);
        let (domain_artifact, cache_outcome, parse_ns, pending) =
            domain_artifact(artifact, &cache, prepared)?;
        cache_metrics.parse_ns = cache_metrics.parse_ns.saturating_add(parse_ns);
        match cache_outcome {
            ArtifactCacheOutcome::Hit | ArtifactCacheOutcome::VerifiedIdentityHit => {
                cache_metrics.hits = cache_metrics.hits.saturating_add(1);
                if cache_outcome == ArtifactCacheOutcome::VerifiedIdentityHit {
                    cache_metrics.identity_hits += 1;
                }
            }
            ArtifactCacheOutcome::Miss => {
                cache_metrics.misses = cache_metrics.misses.saturating_add(1);
            }
        }
        if let Some(pending) = pending {
            pending_readonly_artifacts.push(pending);
        }
        #[cfg(feature = "foundation-e2e")]
        if let Some(observer) = test_support
            .as_ref()
            .and_then(|support| support.observer.as_ref())
        {
            observer.record(
                package.transaction_id,
                match cache_outcome {
                    ArtifactCacheOutcome::Hit | ArtifactCacheOutcome::VerifiedIdentityHit => {
                        TxPlaneRv32HostObservationKind::ReadonlyArtifactCacheHit
                    }
                    ArtifactCacheOutcome::Miss => {
                        TxPlaneRv32HostObservationKind::ReadonlyArtifactCacheMiss
                    }
                },
                None,
            );
        }
        images.push((
            import.domain_id,
            import.host_contract_record_handle,
            import.domain_load_handle,
            import.member_index,
            import.member_base_offset,
            is_root,
            domain_artifact,
            // Keep the image and Kernel metadata on the same admitted rows,
            // including sparse root callbacks and dense imported prefixes.
            entry_abi_records(index, manifest, Some(&package.entry_runtime_records))?,
            manifest.creatable_object_types.clone(),
            service_capability_bits,
            format!("artifact {}", manifest.contract_artifact_id),
        ));
    }

    #[cfg(feature = "foundation-e2e")]
    if test_support
        .as_ref()
        .and_then(|s| s.controller.as_ref())
        .is_some_and(|c| c.functional_evidence_enabled())
        && engine_pool
            .as_ref()
            .is_some_and(|pool| pool.borrow().idle.is_some())
        && let Some(observer) = test_support.as_ref().and_then(|s| s.observer.as_ref())
    {
        observer.record(
            package.transaction_id,
            TxPlaneRv32HostObservationKind::EngineReused,
            None,
        );
    }
    #[cfg(feature = "mmu-flow-profile")]
    package_assembly_profile.finish(true);
    #[cfg(feature = "host-mmu")]
    let mut vm = match engine_pool.as_ref() {
        Some(pool) => pool.borrow_mut().acquire()?,
        None => new_engine(memory_backend)?,
    };
    #[cfg(not(feature = "host-mmu"))]
    let mut vm = match engine_pool.as_ref() {
        Some(pool) => pool.borrow_mut().acquire(),
        None => new_engine(),
    };
    #[cfg(feature = "host-mmu")]
    if vm.memory_backend_kind() != memory_backend {
        return Err(ChainError::new(
            ErrorCode::VmBackendUnavailable,
            "created TxPlane engine memory backend differs from factory selection",
        ));
    }
    #[cfg(feature = "foundation-e2e")]
    if let Some(support) = test_support.as_ref() {
        if support.observer.is_some() || support.controller.is_some() {
            vm.attach_test_support(
                package.transaction_id,
                support
                    .observer
                    .as_ref()
                    .map_or_else(Default::default, TxPlaneRv32Observer::vm_observer),
                support.controller.clone().unwrap_or_default(),
            );
        }
    }
    #[cfg(feature = "mmu-flow-profile")]
    let mut deployment_assembly_profile = riscv32_vm::core::mmu_flow_profile::begin(
        riscv32_vm::core::mmu_flow_profile::Phase::FactoryDeploymentAssembly,
    );
    let deployed: Vec<DeployedImage<'_>> = images
        .iter()
        .map(
            |(
                domain_id,
                handle,
                domain_load_handle,
                member_index,
                member_base_offset,
                is_root,
                artifact,
                entry_abi_records,
                creatable_types,
                service_capability_bits,
                label,
            )| {
                DeployedImage {
                    domain_id: *domain_id,
                    image_handle: *handle,
                    domain_load_handle: *domain_load_handle,
                    member_index: *member_index,
                    member_base_offset: *member_base_offset,
                    is_root: *is_root,
                    entry_abi_records,
                    creatable_object_types: creatable_types,
                    service_capability_bits: *service_capability_bits,
                    artifact: artifact.clone(),
                    label: label.clone(),
                }
            },
        )
        .collect();
    let deployed_domain_loads = package
        .domain_load_plans
        .iter()
        .map(|plan| {
            let members = plan
                .members
                .iter()
                .map(|member| {
                    let contract_index = package.contract_manifests.iter().position(|manifest| {
                        manifest.contract_artifact_id == member.contract_artifact_id
                    });
                    let image_handle = if let Some(contract_index) = contract_index {
                        package
                            .contract_imports
                            .get(contract_index)
                            .ok_or_else(|| {
                                ChainError::new(
                                    ErrorCode::InvalidTransaction,
                                    "domain load member has no contract import",
                                )
                            })?
                            .host_contract_record_handle
                    } else {
                        0
                    };
                    Ok(DomainLoadMemberPlan {
                        member_index: member.member_index,
                        image_handle,
                        package_id: member.package_id,
                        unit_index: member.unit_index,
                        contract_artifact_id: member.contract_artifact_id,
                        code_artifact_id: member.code_artifact_id,
                        domain_image_hash: member.domain_image_hash,
                        layout: member.layout,
                        runtime_data_offset: member.runtime_data_offset,
                        group_import_count: member.group_import_count,
                        group_exports: member.group_exports.clone(),
                        member_base_offset: member.member_base_offset,
                        initial_sp_offset: member.initial_sp_offset,
                    })
                })
                .collect::<Result<Vec<_>, ChainError>>()?;
            Ok(DeployedDomainLoadPlan {
                domain_id: plan.domain_id,
                domain_load_handle: plan.domain_load_handle,
                domain_load_key: plan.domain_load_key,
                domain_binding_id: plan.domain_binding_id,
                members,
                link_bindings: plan.link_bindings.clone(),
                load_member_set: plan.load_member_set.clone(),
                link_span: plan.link_span,
                domain_span: plan.domain_span,
            })
        })
        .collect::<Result<Vec<_>, ChainError>>()?;
    let ledger = LedgerBridge::new(
        Rc::clone(&runtime),
        package.transaction_id,
        gas_object_id(package),
    )
    .with_contract_domains(
        package
            .contract_imports
            .iter()
            .map(|contract| contract.domain_id)
            .collect(),
    );
    let ledger = if let Some(batch) = materials.as_mut() {
        ledger.with_prepared_objects(std::mem::take(&mut batch.objects))?
    } else {
        ledger
    };
    #[cfg(feature = "mmu-flow-profile")]
    deployment_assembly_profile.finish(true);
    #[cfg(feature = "foundation-e2e")]
    let ledger = ledger.with_observer(
        test_support
            .as_ref()
            .and_then(|support| support.observer.clone()),
    );
    #[cfg(feature = "mmu-flow-profile")]
    let mut bootstrap_profile = riscv32_vm::core::mmu_flow_profile::begin(
        riscv32_vm::core::mmu_flow_profile::Phase::FactoryBootstrap,
    );
    let prelink_started = Instant::now();
    #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
    let bootstrap_stage = crate::workload_stages::span("vm.bootstrap");
    vm.get_state_mut()
        .set_retired_backing_reuse_policy(residency_policy);
    vm.get_state_mut()
        .set_host_backing_store(Arc::clone(&backing_store));
    let boot_report = bootstrap_txplane_with(
        &mut vm,
        &kernel,
        TransactionSource::Ledger {
            images: &deployed,
            domain_loads: &deployed_domain_loads,
            module_runtime: Some(
                riscv32_vm::core::module_runtime::RuntimeImageRef::Validated(&runtime_image),
            ),
            ledger: Box::new(ledger),
            gas_limit,
        },
    )
    .map_err(|error| {
        ChainError::new(
            ErrorCode::VmExecutionFailed,
            format!("TxPlane bring-up failed: {error}"),
        )
    })?;
    require_canonical_host(&vm, boot_report.canonical_dispatcher.as_ref())?;
    cache_metrics.prelink_ns = elapsed_ns(prelink_started);
    #[cfg(feature="e06-sparse")]
    riscv32_vm::core::e06_sparse::bind(kernel);
    #[cfg(feature = "transaction-breakdown")]
    {
        let _stage = crate::workload_stages::span("debug.bind_kernel_symbols");
        vm.bind_transaction_breakdown(kernel.data());
    }
    #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
    vm.get_state_mut()
        .configure_failure_observation(kernel.data());
    #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
    vm.get_state_mut()
        .configure_guest_cost_observation(kernel.data())
        .map_err(|message| ChainError::new(ErrorCode::VmExecutionFailed, message))?;
    #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
    vm.configure_execution_phase_observation(kernel.data())
        .map_err(|message| ChainError::new(ErrorCode::VmExecutionFailed, message))?;
    #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
    drop(bootstrap_stage);
    #[cfg(feature = "host-mmu")]
    let actual = vm
        .active_memory_backend()
        .map_err(|error| ChainError::new(ErrorCode::VmBackendUnavailable, error))?;
    #[cfg(not(feature = "host-mmu"))]
    let actual = MemoryBackendKind::SoftwareMmu;
    #[cfg(feature = "host-mmu")]
    if actual != memory_backend {
        return Err(ChainError::new(
            ErrorCode::VmBackendUnavailable,
            "active backend differs from request",
        ));
    }
    #[cfg(feature = "mmu-flow-profile")]
    bootstrap_profile.finish(true);
    // Ordinary release is quiet, including Host-only production timing callers.
    // Identity logging is diagnostic or explicitly requested. The actual/requested
    // check above always runs, including when reporting is disabled.
    let report_backend = cfg!(any(
        feature = "foundation-e2e",
        feature = "host-mmu-lifecycle-counts"
    ));
    // Explicit 0 disables formatting and I/O, not the readiness/identity checks.
    // Timing callers record the compiled backend outside the service window and
    // reject unexpected output. Diagnostics can still explicitly request logging.
    let report_backend = match std::env::var_os("TXPLANE_REPORT_MEMORY_BACKEND") {
        Some(value) if value == "0" => false,
        Some(value) if value == "1" => true,
        _ => report_backend,
    };
    if report_backend {
        // Format first so each short record is written together. Worker
        // processes share stderr; incremental formatting can interleave fields
        // from different processes and corrupt backend identity evidence.
        use std::io::Write;
        let record = format!(
            "TXPLANE_MEMORY_BACKEND transaction_id={} requested={} actual={} ready=1 compiled_policy={} pid={}\n",
            package.transaction_id,
            memory_backend,
            actual,
            MemoryBackendKind::compiled_policy(),
            std::process::id(),
        );
        std::io::stderr()
            .write_all(record.as_bytes())
            .expect("write backend identity record");
    }

    #[cfg(feature = "foundation-e2e")]
    if let Some(observer) = test_support
        .as_ref()
        .and_then(|support| support.observer.as_ref())
    {
        observer.record(
            package.transaction_id,
            TxPlaneRv32HostObservationKind::FactoryCreateEnd,
            None,
        );
    }

    Ok(Box::new(InterpreterInstance {
        #[cfg(all(
            feature = "e07-execution",
            not(feature = "e07-execution-transaction-vm")
        ))]
        execution_key: Some(execution_key),
        #[cfg(all(
            feature = "e07-execution",
            not(feature = "e07-execution-transaction-vm")
        ))]
        execution_resources: None,
        engine_pool,
        vm: Some(vm),
        runtime,
        package: package.clone(),
        max_steps: execution_step_limit(package.resource_limit),
        executed: false,
        artifact_cache: cache,
        pending_readonly_artifacts,
        cache_metrics,
        _prepared_materials: materials,
        #[cfg(feature = "foundation-e2e")]
        controller: test_support
            .as_ref()
            .and_then(|support| support.controller.clone()),
        #[cfg(feature = "foundation-e2e")]
        observer: test_support.and_then(|support| support.observer),
    }))
}

pub(super) fn create_preloaded(
    package: &ExecutionPackage,
    materials: chain_vm_api::PreparedExecutionMaterials,
    runtime: super::execution_image::PreparedRuntimeImage,
    cache: ReadonlyArtifactCache,
    residency: RetiredBackingReusePolicy,
    backing_store: Arc<Mutex<HostBackingStore>>,
    engine_pool: Rc<RefCell<EnginePool>>,
    memory_backend: MemoryBackendKind,
    #[cfg(feature = "foundation-e2e")] test_support: Option<InterpreterTestSupport>,
) -> Result<Box<dyn VmInstance>, ChainError> {
    use chain_vm_api::PreparedObjectBacking;
    let invalid = || {
        ChainError::new(
            ErrorCode::InvalidAbi,
            "preload lease differs from authorized execution package",
        )
    };
    if !txplane_abi::suite::stable_v1::accepts_suite(package.abi_suite_id)
        || materials.abi_suite_id != package.abi_suite_id
        || materials.transaction_id != package.transaction_id
        || materials.domains.len() != package.domain_load_plans.len()
        || materials.objects.len() != package.object_inputs.len()
        || materials.objects.len() != package.object_imports.len()
    {
        return Err(invalid());
    }
    for ((prepared, input), import) in materials
        .objects
        .iter()
        .zip(&package.object_inputs)
        .zip(&package.object_imports)
    {
        let writable = crate::preload_batch::requires_private_backing(input.access_mode);
        if prepared.key.canonical_identity != input.id.to_le_bytes()
            || prepared.key.version != input.version
            || prepared.key.type_id != import.object_type_id
            || prepared.key.layout_ref != import.object_layout_ref
            || prepared.key.codec_version != 1
            || matches!(&prepared.backing, PreparedObjectBacking::Private(_)) != writable
        {
            return Err(invalid());
        }
    }
    for (prepared, plan) in materials.domains.iter().zip(&package.domain_load_plans) {
        let t = &prepared.template;
        let root = plan
            .members
            .iter()
            .any(|m| m.contract_artifact_id == package.entry_artifact.id);
        if prepared.domain_id != plan.domain_id
            || prepared.domain_load_handle != plan.domain_load_handle
            || prepared.prepare_initial_staging != root
            || t.domain_load_key != plan.domain_load_key
            || t.domain_binding_id != plan.domain_binding_id
            || t.members != plan.members
            || t.links != plan.link_bindings
            || t.load_member_set != plan.load_member_set
            || t.link_span != plan.link_span
            || t.domain_span != plan.domain_span
            || t.member_images
                .iter()
                .map(|(i, _)| *i)
                .ne(plan.load_member_set.iter().copied())
        {
            return Err(invalid());
        }
    }
    create_inner(
        package,
        cache,
        residency,
        backing_store,
        runtime,
        Some(materials),
        Some(engine_pool),
        memory_backend,
        #[cfg(feature = "foundation-e2e")]
        test_support,
    )
}

#[cfg(test)]
thread_local! {
    static MEMBER_STRUCTURE_CHECKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn validate_member_cache_source(bytes: &[u8]) -> Result<(), ChainError> {
    #[cfg(test)]
    MEMBER_STRUCTURE_CHECKS.with(|count| count.set(count.get() + 1));
    txplane_abi::suite::stable_v1::artifact::validate_member_image(bytes)
        .map(|_| ())
        .map_err(|e| ChainError::new(ErrorCode::InvalidAbi, format!("invalid TXMI: {e:?}")))
}

fn domain_artifact(
    artifact: &Artifact,
    cache: &ReadonlyArtifactCache,
    prepared: Option<&Arc<[u8]>>,
) -> Result<
    (
        DomainArtifact,
        ArtifactCacheOutcome,
        u64,
        Option<PendingReadonlyArtifact>,
    ),
    ChainError,
> {
    #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
    let _stage = crate::workload_stages::span("vm.domain_artifact");
    let started = Instant::now();
    if !matches!(
        artifact.format,
        crate::abi::ArtifactFormat::TxPlaneDomainImageV1
            | crate::abi::ArtifactFormat::TxPlaneMemberImageV1
    ) {
        return Err(ChainError::new(
            ErrorCode::InvalidTransaction,
            "TxPlane contract artifact is not a deployment-verified DomainImageV1",
        ));
    }
    let bytes = prepared.map_or(artifact.content.as_slice(), |bytes| bytes.as_ref());
    if bytes != artifact.content.as_slice() {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "prepared image differs from authorized deployment",
        ));
    }
    // OPT-001 experimental candidate: reuse structural validation only for the
    // SAME immutable Arc previously fully verified and published after execution.
    // The authorized package bytes comparison above is deliberately retained.
    // A new Arc, changed bytes, missing prepared lease or eviction takes the full
    // validation path. Never cache a raw pointer or a failed/uncommitted parse.
    #[cfg(feature = "e07-artifact-cache-count")]
    g6::lookup();
    #[cfg(not(feature = "e07-artifact-cache-bypass"))]
    if cache.reuse_verified_identity
        && artifact.format == crate::abi::ArtifactFormat::TxPlaneMemberImageV1
    {
        #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
        let _lookup = crate::workload_stages::span("vm.artifact_identity_lookup");
        if let Some(prepared) = prepared {
            let cached = cache
                .artifacts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let allocation = Arc::as_ptr(prepared) as *const u8 as usize;
            if let Some((existing, _)) = cached
                .by_allocation
                .get(&allocation)
                .and_then(|key| cached.entries.get(key))
                .filter(|(existing, _)| {
                    Arc::ptr_eq(&existing.bytes, prepared)
                        && existing.bytes.starts_with(
                            &txplane_abi::suite::stable_v1::artifact::MEMBER_IMAGE_MAGIC
                                .to_le_bytes(),
                        )
                })
            {
                return Ok((
                    existing.clone(),
                    ArtifactCacheOutcome::VerifiedIdentityHit,
                    elapsed_ns(started),
                    None,
                ));
            }
        }
    }
    #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
    let validation_stage = crate::workload_stages::span("vm.member_validate_header");
    let image_hash = if artifact.format == crate::abi::ArtifactFormat::TxPlaneMemberImageV1 {
        // Use the fixed header only to locate a candidate. A hit still binds all authorized bytes. Cold loads and
        // mismatches retain full structural validation and the original error classification.
        txplane_abi::suite::stable_v1::artifact::MemberImageHeaderV1::from_le_bytes(bytes)
            .ok_or_else(|| {
                validate_member_cache_source(bytes)
                    .err()
                    .unwrap_or_else(|| {
                        ChainError::new(ErrorCode::InvalidAbi, "invalid TXMI header")
                    })
            })?
            .image_hash
    } else {
        txplane_abi::suite::stable_v1::domain_image::parse_domain_image_header(bytes)
            .map_err(|error| {
                ChainError::new(
                    ErrorCode::InvalidTransaction,
                    format!("contract artifact has an invalid DomainImageV1 header: {error:?}"),
                )
            })?
            .image_hash
    };
    #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
    drop(validation_stage);
    #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
    let lookup_stage = crate::workload_stages::span("vm.artifact_cache_lookup");
    #[cfg(not(feature = "e07-artifact-cache-bypass"))]
    let cached = cache
        .artifacts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    #[cfg(not(feature = "e07-artifact-cache-bypass"))]
    if let Some((existing, _)) = cached.entries.get(&image_hash) {
        let expected_encoding =
            if artifact.format == crate::abi::ArtifactFormat::TxPlaneMemberImageV1 {
                riscv32_vm::core::domain_image::ArtifactEncoding::MemberImageV1
            } else {
                riscv32_vm::core::domain_image::ArtifactEncoding::DomainImageV1
            };
        if existing.encoding != expected_encoding
            || existing.bytes.as_ref() != artifact.content.as_slice()
        {
            if artifact.format == crate::abi::ArtifactFormat::TxPlaneMemberImageV1 {
                validate_member_cache_source(bytes)?;
            }
            return Err(ChainError::new(
                ErrorCode::InvalidTransaction,
                "DomainImage digest collision names different persisted bytes",
            ));
        }
        #[cfg(feature = "e07-artifact-cache-count")]
        g6::hit();
        return Ok((
            existing.clone(),
            ArtifactCacheOutcome::Hit,
            elapsed_ns(started),
            None,
        ));
    }
    #[cfg(not(feature = "e07-artifact-cache-bypass"))]
    drop(cached);
    #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
    drop(lookup_stage);
    #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
    let _parse_stage = crate::workload_stages::span("vm.domain_parse_verify");
    if artifact.format == crate::abi::ArtifactFormat::TxPlaneMemberImageV1 {
        validate_member_cache_source(bytes)?;
    }
    #[cfg(feature = "e07-artifact-cache-count")]
    g6::construct();
    let source: Arc<[u8]> = prepared.map_or_else(|| Arc::from(bytes), Arc::clone);
    let verified = (if artifact.format == crate::abi::ArtifactFormat::TxPlaneMemberImageV1 {
        DomainArtifact::from_member_bytes(source, &image_hash)
    } else {
        DomainArtifact::from_bytes(source, &image_hash)
    })
    .map_err(|error| {
        ChainError::new(
            ErrorCode::InvalidTransaction,
            format!("contract artifact is not a canonical DomainImageV1: {error}"),
        )
    })?;
    Ok((
        verified.clone(),
        ArtifactCacheOutcome::Miss,
        elapsed_ns(started),
        Some(PendingReadonlyArtifact {
            key: image_hash,
            artifact: verified,
        }),
    ))
}

fn elapsed_ns(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(not(feature = "e07-artifact-cache-bypass"))]
fn commit_readonly_artifacts(cache: &ReadonlyArtifactCache, pending: &[PendingReadonlyArtifact]) {
    #[cfg(feature = "e07-artifact-cache-count")]
    g6::published(pending);
    let mut cached = cache
        .artifacts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for artifact in pending {
        cached.insert(artifact);
    }
}

#[cfg(feature = "e07-artifact-cache-bypass")]
fn commit_readonly_artifacts(_cache: &ReadonlyArtifactCache, _pending: &[PendingReadonlyArtifact]) {
}

fn entry_abi_records(
    contract_handle: usize,
    manifest: &ContractManifest,
    selected_records: Option<&[EntryRuntimeRecord]>,
) -> Result<Vec<EntryAbiRecordV1>, ChainError> {
    let contract_handle = u32::try_from(contract_handle).map_err(|_| {
        ChainError::new(
            ErrorCode::ResourceLimitExceeded,
            "too many imported contracts for Entry ABI",
        )
    })?;
    let mut records = manifest
        .prelink_entry_signatures
        .iter()
        .filter(|signature| {
            selected_records.is_none_or(|records| {
                records.iter().any(|record| {
                    record.contract_artifact_id == manifest.contract_artifact_id
                        && record.entry_id == signature.entry_id
                })
            })
        })
        .map(|signature| entry_abi_record(contract_handle, signature))
        .collect::<Result<Vec<_>, _>>()?;
    records.sort_by_key(|record| record.entry_id);
    Ok(records)
}

fn entry_abi_record(
    contract_handle: u32,
    signature: &PrelinkEntrySignature,
) -> Result<EntryAbiRecordV1, ChainError> {
    let mut params = signature
        .params
        .iter()
        .map(|kind| kind.entry_type_word())
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidAbi,
                "invalid parameterized entry argument",
            )
        })?;
    insert_object_types(&mut params, &signature.access_plan.argument_object_paths)?;
    let mut returns = Vec::new();
    returns.extend(
        signature
            .returns
            .iter()
            .map(|kind| kind.entry_type_word())
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| {
                ChainError::new(ErrorCode::InvalidAbi, "invalid parameterized entry return")
            })?,
    );
    insert_object_types(&mut returns, &signature.access_plan.return_object_paths)?;
    if params.len() > ENTRY_ABI_MAX_TYPES || returns.len() > ENTRY_ABI_MAX_TYPES {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            format!(
                "prelink entry {}::{} exceeds the shared Entry ABI type capacity",
                signature.module, signature.function
            ),
        ));
    }
    let mut record = EntryAbiRecordV1 {
        contract_handle,
        entry_id: signature.entry_id,
        param_type_count: params.len() as u32,
        return_type_count: returns.len() as u32,
        ..EntryAbiRecordV1::default()
    };
    record.param_types[..params.len()].copy_from_slice(&params);
    record.return_types[..returns.len()].copy_from_slice(&returns);
    if signature.access_plan.object_bindings.len() > ENTRY_ABI_MAX_OBJECT_SLOTS {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "prelink entry exceeds the shared Entry ABI object-slot capacity",
        ));
    }
    for (index, binding) in signature.access_plan.object_bindings.iter().enumerate() {
        record.object_policy_ids[index] = binding.policy_id;
        record.object_sources[index] = match binding.source {
            ObjectSource::SenderProvided => OBJECT_SOURCE_SENDER_PROVIDED,
            ObjectSource::DomainBound => OBJECT_SOURCE_DOMAIN_BOUND,
        };
        record.object_bound_state_keys[index] = binding.bound_state_key;
        record.object_layout_constraint_refs[index] = binding.layout_constraint_ref;
    }
    txplane_abi::suite::stable_v1::entry_abi::EntryAbiWireView::parse(&record.to_le_bytes())
        .ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidAbi,
                format!(
                    "prelink entry {}::{} cannot form a shared Entry ABI plan",
                    signature.module, signature.function
                ),
            )
        })?;
    Ok(record)
}

fn insert_object_types(types: &mut Vec<u32>, object_paths: &[u32]) -> Result<(), ChainError> {
    for position in object_paths {
        let position = usize::try_from(*position).map_err(|_| {
            ChainError::new(
                ErrorCode::InvalidAbi,
                "object value path does not fit usize",
            )
        })?;
        if position > types.len() {
            return Err(ChainError::new(
                ErrorCode::InvalidAbi,
                format!(
                    "object value path {position} exceeds flattened entry type count {}",
                    types.len()
                ),
            ));
        }
        types.insert(position, ABI_TY_OBJECT);
    }
    Ok(())
}

fn artifact_for(package: &ExecutionPackage, id: u64) -> Result<&Artifact, ChainError> {
    if package.entry_artifact.id == id {
        return Ok(&package.entry_artifact);
    }
    package
        .referenced_artifacts
        .iter()
        .find(|artifact| artifact.id == id)
        .ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                format!("artifact {id} is imported but not in the package"),
            )
        })
}

fn gas_object_id(package: &ExecutionPackage) -> u64 {
    package
        .gas_payment
        .as_ref()
        .map_or(0, |payment| payment.gas_object_id)
}

#[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
fn published_frame_count(vm: &BaseVMImpl) -> Option<u32> {
    use txplane_abi::suite::stable_v1::frame_history::FrameHistoryV2;
    let mut header = [0u8; 24];
    for (i, word) in header.chunks_exact_mut(4).enumerate() {
        word.copy_from_slice(
            &vm.get_state()
                .load_word(FrameHistoryV2::metadata_page_address() + i as u32 * 4)
                .ok()?
                .to_le_bytes(),
        );
    }
    FrameHistoryV2::header_count(&header)
}

fn suite4_execution_observation(
    vm: &BaseVMImpl,
    package: &ExecutionPackage,
    result: &ExecutionResult,
) -> Result<String, &'static str> {
    use txplane_abi::suite::stable_v1::{
        core::SLOT_ID_ROOT,
        frame_history::FrameHistoryV2,
        layout::{ADDRESS_SPACE_PROFILE_V1, LayoutSizesV1, canonical_slot_regions},
    };

    if !crate::abi::uses_ledger_v4(package.abi_suite_id) {
        return Err("ledger-v4-required");
    }
    let root_plan = package
        .domain_load_plans
        .iter()
        .find(|plan| {
            plan.members
                .iter()
                .any(|member| member.contract_artifact_id == package.entry_artifact.id)
        })
        .ok_or("missing-root-domain-plan")?;
    let state = vm.get_state();
    if state
        .domain_images
        .resolve_load(root_plan.domain_load_handle)
        .is_none()
        && state
            .domain_images
            .resolve_prepared_load(root_plan.domain_load_handle)
            .is_none()
    {
        return Err("missing-domain-load");
    }

    let history_base = FrameHistoryV2::control_page_address();
    let mut history_header = [0u8; 24];
    for (i, word) in history_header.chunks_exact_mut(4).enumerate() {
        word.copy_from_slice(
            &state
                .load_word(history_base + i as u32 * 4)
                .map_err(|_| "unreadable-frame-history")?
                .to_le_bytes(),
        );
    }
    let frame_count =
        FrameHistoryV2::header_count(&history_header).ok_or("invalid-frame-history-header")?;
    // Suite 4 freezes the transaction root at logical slot 0. The Kernel clears
    // slot_frame during terminal teardown, so post-run evidence must not infer the
    // already-retired slot from that transient publication table.
    let root_slot = SLOT_ID_ROOT;
    let slot_base = ADDRESS_SPACE_PROFILE_V1
        .slot_base(root_slot)
        .ok_or("invalid-root-slot")?;

    let mut loaded_members = Vec::with_capacity(root_plan.load_member_set.len());
    let mut member_heaps = Vec::with_capacity(root_plan.load_member_set.len());
    let mut domain_members = Vec::with_capacity(root_plan.members.len());
    let mut member_bases = Vec::with_capacity(root_plan.members.len());
    let mut member_stacks = Vec::with_capacity(root_plan.members.len());
    for (position, member) in root_plan.members.iter().enumerate() {
        if member.member_index as usize != position {
            return Err("non-canonical-member-directory");
        }
        domain_members.push(member.member_index.to_string());
        member_bases.push(format!(
            "{}@{}",
            member.member_index, member.member_base_offset
        ));
        member_stacks.push(format!(
            "{}@{}",
            member.member_index, member.initial_sp_offset
        ));
    }
    for &member_index in &root_plan.load_member_set {
        let member = root_plan
            .members
            .get(member_index as usize)
            .ok_or("missing-loaded-member")?;
        let regions = canonical_slot_regions(
            0,
            member.layout.slot_footprint(),
            &LayoutSizesV1 {
                code_size: member.layout.code_size,
                rodata_size: member.layout.rodata_size,
                data_size: member.layout.data_size,
                heap_size: member.layout.heap_size,
                stack_size: member.layout.stack_size,
            },
        )
        .map_err(|_| "invalid-member-layout")?;
        let heap_base = slot_base
            .checked_add(member.member_base_offset)
            .and_then(|base| base.checked_add(regions.heap.base))
            .ok_or("member-heap-overflow")?;
        loaded_members.push(member_index.to_string());
        member_heaps.push(format!("{member_index}@{heap_base}"));
    }
    let returned = if result.returned.is_empty() {
        "-".to_owned()
    } else {
        result
            .returned
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    Ok(format!(
        "txplane-suite4-observation-v1;frame_count={frame_count};root_slot={root_slot};domain_load_handle={};domain_members={};loaded_members={};member_bases={};member_stacks={};member_heaps={};link_bindings={};domain_span={};returned={returned}",
        root_plan.domain_load_handle,
        domain_members.join(","),
        loaded_members.join(","),
        member_bases.join(","),
        member_stacks.join(","),
        member_heaps.join(","),
        root_plan.link_bindings.len(),
        root_plan.domain_span,
    ))
}

fn suite4_entry_binding_observation(package: &ExecutionPackage) -> Result<String, &'static str> {
    use txplane_abi::suite::stable_v1::{
        entry_abi::validate_entry_metadata_bundle_v2,
        hook::{
            EntryMetadataRecordV1, EntrySecurityBindingImportV1, SECURITY_HOOK_CALL_ENTER,
            SECURITY_HOOK_TX_EFFECT_CHECK,
        },
    };

    let bytes = package.entry_metadata.as_slice();
    let header = validate_entry_metadata_bundle_v2(bytes).map_err(|_| "invalid-entry-metadata")?;
    let checked_slice = |offset: u32, length: u32| -> Result<&[u8], &'static str> {
        let start = usize::try_from(offset).map_err(|_| "entry-offset-overflow")?;
        let len = usize::try_from(length).map_err(|_| "entry-length-overflow")?;
        let end = start.checked_add(len).ok_or("entry-range-overflow")?;
        bytes.get(start..end).ok_or("entry-range-out-of-bounds")
    };
    let digest = |chunks: &[&[u8]]| {
        let mut hash = Sha256::new();
        for chunk in chunks {
            hash.update(chunk);
        }
        hash.finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };

    let mut rows = Vec::new();
    for (contract_handle, import) in package.contract_imports.iter().enumerate() {
        let first = import.entry_first;
        let end = package
            .contract_imports
            .get(contract_handle + 1)
            .map_or(header.entry_record_count, |next| next.entry_first);
        for index in first..end {
            let record_offset = header
                .entry_records_offset
                .checked_add(
                    index
                        .checked_mul(EntryMetadataRecordV1::BYTE_LEN as u32)
                        .ok_or("entry-record-overflow")?,
                )
                .ok_or("entry-record-overflow")?;
            let record_bytes =
                checked_slice(record_offset, EntryMetadataRecordV1::BYTE_LEN as u32)?;
            let record =
                EntryMetadataRecordV1::from_le_bytes(record_bytes).ok_or("invalid-entry-record")?;
            let abi = checked_slice(record.entry_abi_offset, record.entry_abi_length)?;
            let access = checked_slice(record.access_plan_offset, record.access_plan_length)?;
            let caller_bytes = if record.caller_count == 0 {
                &[][..]
            } else {
                checked_slice(
                    header
                        .caller_handles_offset
                        .checked_add(
                            record
                                .caller_first
                                .checked_mul(4)
                                .ok_or("caller-overflow")?,
                        )
                        .ok_or("caller-overflow")?,
                    record
                        .caller_count
                        .checked_mul(4)
                        .ok_or("caller-overflow")?,
                )?
            };
            let binding_bytes = if record.binding_count == 0 {
                &[][..]
            } else {
                checked_slice(
                    header
                        .bindings_offset
                        .checked_add(
                            record
                                .binding_first
                                .checked_mul(EntrySecurityBindingImportV1::BYTE_LEN as u32)
                                .ok_or("binding-overflow")?,
                        )
                        .ok_or("binding-overflow")?,
                    record
                        .binding_count
                        .checked_mul(EntrySecurityBindingImportV1::BYTE_LEN as u32)
                        .ok_or("binding-overflow")?,
                )?
            };
            let mut call_hash = Sha256::new();
            let mut effect_hash = Sha256::new();
            for raw in binding_bytes.chunks_exact(EntrySecurityBindingImportV1::BYTE_LEN) {
                let binding = EntrySecurityBindingImportV1::from_le_bytes(raw)
                    .ok_or("invalid-entry-binding")?;
                let config = if binding.config_length == 0 {
                    &[][..]
                } else {
                    checked_slice(binding.config_offset, binding.config_length)?
                };
                if binding.hook_mask & SECURITY_HOOK_CALL_ENTER != 0 {
                    call_hash.update(raw);
                    call_hash.update(config);
                }
                if binding.hook_mask & SECURITY_HOOK_TX_EFFECT_CHECK != 0 {
                    effect_hash.update(raw);
                    effect_hash.update(config);
                }
            }
            let call_digest = call_hash
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let effect_digest = effect_hash
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            rows.push(format!(
                "{}@{}@{}@{}@{}@{}@{}@{}",
                contract_handle,
                import.domain_id,
                import.member_index,
                record.entry_id,
                digest(&[abi]),
                call_digest,
                effect_digest,
                digest(&[record_bytes, abi, access, caller_bytes, binding_bytes]),
            ));
        }
    }
    Ok(format!(
        "txplane-suite4-entry-bindings-v1;entries={}",
        rows.join(",")
    ))
}

#[cfg(feature = "foundation-e2e")]
pub(super) fn suite4_acceptance_observations(
    observer: &TxPlaneRv32Observer,
    package: &ExecutionPackage,
) -> Vec<String> {
    let transaction_id = package.transaction_id;
    let mut observations: Vec<String> = observer
        .ordered_events()
        .into_iter()
        .filter_map(|event| match event {
            TxPlaneRv32ObservedEvent::Vm(event) if event.transaction_id == transaction_id => {
                let attribution = event
                    .pc
                    .and_then(|pc| suite4_member_attribution(package, pc));
                Some(format!(
                    "txplane-suite4-observer-v1;transaction_id={transaction_id};sequence={};layer=vm;kind={:?};mode={};call_id={};status={};pc={};memory_view={};owner_slot={};request_selector={};fault={};contract_handle={};member_index={};contract_artifact_id={}",
                    event.sequence,
                    event.kind,
                    event
                        .mode
                        .map_or_else(|| "-".to_owned(), |value| format!("{value:?}")),
                    event.call_id.map_or_else(|| "-".to_owned(), |value| value.to_string()),
                    event.status.map_or_else(|| "-".to_owned(), |value| value.to_string()),
                    event.pc.map_or_else(|| "-".to_owned(), |value| format!("{value:08x}")),
                    event.memory_view.map_or_else(|| "-".to_owned(), |value| value.to_string()),
                    event.owner_slot.map_or_else(|| "-".to_owned(), |value| value.to_string()),
                    event.request_selector.map_or_else(|| "-".to_owned(), |value| value.to_string()),
                    event
                        .fault_point
                        .map_or_else(|| "-".to_owned(), |value| format!("{value:?}")),
                    attribution.map_or_else(|| "-".to_owned(), |value| value.0.to_string()),
                    attribution.map_or_else(|| "-".to_owned(), |value| value.1.to_string()),
                    attribution.map_or_else(|| "-".to_owned(), |value| value.2.to_string()),
                ))
            }
            TxPlaneRv32ObservedEvent::Host(event) if event.transaction_id == transaction_id => {
                // The v1 receipt records these two checkpoint names verbatim.
                let kind = match event.kind {
                    TxPlaneRv32HostObservationKind::ActiveRevisionPrepared => "Suite5ActiveRevisionPrepared".into(),
                    TxPlaneRv32HostObservationKind::ProfileSealPrepared => "Suite5ProfileSealPrepared".into(),
                    other => format!("{other:?}"),
                };
                Some(format!(
                    "txplane-suite4-observer-v1;transaction_id={transaction_id};sequence={};layer=host;kind={kind};mode=-;call_id=-;status=-;pc=-;memory_view=-;owner_slot=-;request_selector=-;fault={};material_digest={};contract_handle=-;member_index=-;contract_artifact_id=-",
                    event.sequence,
                    event
                        .fault_point
                        .map_or_else(|| "-".to_owned(), |value| format!("{value:?}")),
                    event.material_digest.map_or_else(
                        || "-".to_owned(),
                        |digest| digest.iter().map(|byte| format!("{byte:02x}")).collect(),
                    ),
                ))
            }
            _ => None,
        })
        .collect();
    if let Some(peak) = observer.kernel_stack_peak_bytes() {
        let capacity =
            txplane_abi::suite::stable_v1::layout::gate::KERNEL_IMAGE_LAYOUT_V1.stack_size;
        observations.push(format!(
            "txplane-k20-stack-v1;transaction_id={transaction_id};scope=observer;peak_bytes={peak};capacity={capacity}"
        ));
    }
    observations
}

#[cfg(feature = "foundation-e2e")]
fn suite4_member_attribution(package: &ExecutionPackage, trap_pc: u32) -> Option<(u32, u32, u64)> {
    use txplane_abi::suite::stable_v1::{
        core::SLOT_ID_ROOT, layout::ADDRESS_SPACE_PROFILE_V1, trust_group::member_index_for_trap_pc,
    };

    let root_plan = package.domain_load_plans.iter().find(|plan| {
        plan.members
            .iter()
            .any(|member| member.contract_artifact_id == package.entry_artifact.id)
    })?;
    let slot_base = ADDRESS_SPACE_PROFILE_V1.slot_base(SLOT_ID_ROOT)?;
    let member_bases = root_plan
        .members
        .iter()
        .map(|member| slot_base.checked_add(member.member_base_offset))
        .collect::<Option<Vec<_>>>()?;
    let domain_end = slot_base.checked_add(root_plan.domain_span)?;
    let member_index = member_index_for_trap_pc(&member_bases, domain_end, trap_pc).ok()?;
    if !root_plan.load_member_set.contains(&member_index) {
        return None;
    }
    let member = root_plan.members.get(member_index as usize)?;
    let contract_handle = package
        .contract_manifests
        .iter()
        .position(|manifest| manifest.contract_artifact_id == member.contract_artifact_id)
        .and_then(|handle| u32::try_from(handle).ok())?;
    Some((contract_handle, member_index, member.contract_artifact_id))
}

// Acceptance-only transport of the Kernel's diagnostic block. Both execution
// backends use this sink; it never becomes a transaction effect or receipt.
#[cfg(feature = "foundation-e2e")]
pub(super) fn emit_kernel_security_evidence(
    transaction_id: u64,
    evidence: Option<txplane_abi::suite::stable_v1::hook::SecurityExecutionEvidenceV1>,
) {
    if let Some(evidence) = evidence {
        let bytes = evidence
            .to_le_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        println!("TXPLANE_KERNEL_SECURITY_EVIDENCE transaction_id={transaction_id} bytes={bytes}");
    }
}

struct InterpreterInstance {
    #[cfg(all(
        feature = "e07-execution",
        not(feature = "e07-execution-transaction-vm")
    ))]
    execution_key: Option<CompatibilityKey>,
    #[cfg(all(
        feature = "e07-execution",
        not(feature = "e07-execution-transaction-vm")
    ))]
    execution_resources: Option<ExecutionSession>,
    engine_pool: Option<Rc<RefCell<EnginePool>>>,
    _prepared_materials: Option<chain_vm_api::PreparedExecutionMaterials>,
    /// `None` after cleanup, so a second execute cannot reach a reclaimed VM.
    vm: Option<BaseVMImpl>,
    runtime: Rc<RefCell<LedgerHcallRuntime>>,
    package: ExecutionPackage,
    max_steps: u32,
    executed: bool,
    artifact_cache: ReadonlyArtifactCache,
    pending_readonly_artifacts: Vec<PendingReadonlyArtifact>,
    cache_metrics: ReadonlyCacheRunMetrics,
    #[cfg(feature = "foundation-e2e")]
    observer: Option<TxPlaneRv32Observer>,
    #[cfg(feature = "foundation-e2e")]
    controller: Option<TxPlaneTestController>,
}

#[cfg(feature = "foundation-e2e")]
fn probe_terminal_stage_retries(
    runtime: &Rc<RefCell<LedgerHcallRuntime>>,
    observer: &TxPlaneRv32Observer,
    transaction_id: u64,
) -> Result<(), ChainError> {
    use crate::ledger_runtime::{HcallStatus, MaterializeError, TerminalResult};
    use std::cell::Cell;

    let mut runtime = runtime.borrow_mut();
    if !matches!(runtime.terminal_result(), Some(TerminalResult::Success(_))) {
        return Err(ChainError::new(
            ErrorCode::VmExecutionFailed,
            "terminal Stage probe lacked a successful real Stage",
        ));
    }
    let request = runtime.terminal_effect_request().ok_or_else(|| {
        ChainError::new(
            ErrorCode::VmExecutionFailed,
            "terminal Stage probe lacked accepted material",
        )
    })?;
    let digest: [u8; 32] = Sha256::digest(request).into();
    for attempt in 1..=2 {
        let before = (
            runtime.gas_left(),
            runtime.gas_used(),
            runtime.service_gas_used(),
            runtime.copied_bytes(),
        );
        let reads = Cell::new(0u32);
        let materializations = Cell::new(0u32);
        let result = runtime.stage_request(
            1,
            before.0,
            || {
                reads.set(reads.get() + 1);
                Err(HcallStatus::InvalidArgument)
            },
            |_, _| {
                materializations.set(materializations.get() + 1);
                Err(MaterializeError::Status(HcallStatus::InvalidArgument))
            },
        );
        let error = match result {
            Err(error) => error,
            Ok(_) => {
                return Err(ChainError::new(
                    ErrorCode::VmExecutionFailed,
                    "duplicate Stage was accepted after terminal Stage",
                ));
            }
        };
        let after = (
            runtime.gas_left(),
            runtime.gas_used(),
            runtime.service_gas_used(),
            runtime.copied_bytes(),
        );
        let same_material = runtime
            .terminal_effect_request()
            .is_some_and(|bytes| <[u8; 32]>::from(Sha256::digest(bytes)) == digest);
        if error.code != ErrorCode::VmExecutionFailed
            || error.message != "ledger HCALL issued after VM termination"
            || before != after
            || !same_material
            || reads.get() != 0
            || materializations.get() != 0
        {
            return Err(ChainError::new(
                ErrorCode::VmExecutionFailed,
                "duplicate Stage reached material or changed terminal accounting",
            ));
        }
        observer.record_terminal_stage_retry(TxPlaneRv32TerminalStageRetry {
            sequence: 0,
            transaction_id,
            attempt,
            error_code: error.code,
            staged_request_digest: digest,
            gas_left_before: before.0,
            gas_left_after: after.0,
            gas_used_before: before.1,
            gas_used_after: after.1,
            service_gas_before: before.2,
            service_gas_after: after.2,
            copied_bytes_before: before.3,
            copied_bytes_after: after.3,
            read_calls: reads.get(),
            materialize_calls: materializations.get(),
        });
    }
    Ok(())
}

/// Decode terminal diagnostics only after a matching Host terminal result.
/// This is deliberately separate from receipt/effect admission authority.
fn read_capacity_observation(
    boundary: Option<chain_vm_api::CapacityTerminalBoundary>,
    mut load: impl FnMut(u32) -> Option<u32>,
) -> chain_vm_api::CapacityObservation {
    use chain_vm_api::{CapacityObservation, CapacityObservationSource, CapacityTerminalBoundary};
    use txplane_abi::suite::stable_v1::{
        capacity_observation::{
            CAPACITY_BOUNDARY_ABORT, CAPACITY_BOUNDARY_STAGE, CapacityObservationV1,
        },
        frame_history::{
            FRAME_HISTORY_CAPACITY, FRAME_HISTORY_MAGIC, FRAME_HISTORY_VERSION, FrameHistoryV2,
        },
        ledger::{
            GRANT_AUTHORITY_SNAPSHOT_MAGIC, GRANT_AUTHORITY_SNAPSHOT_VERSION,
            GrantAuthoritySnapshotV4, MAX_GRANTS,
        },
    };
    let Some(boundary) = boundary else {
        return CapacityObservation::default();
    };
    let mut words = [0; CapacityObservationV1::WORD_COUNT];
    for (index, word) in words.iter_mut().enumerate() {
        let address = CapacityObservationV1::diagnostic_page_address() + index as u32 * 4;
        let Some(value) = load(address) else {
            return CapacityObservation::default();
        };
        *word = value;
    }
    if words != [0; CapacityObservationV1::WORD_COUNT] {
        let Some(snapshot) = CapacityObservationV1::from_words(words) else {
            return CapacityObservation::default();
        };
        let expected = match boundary {
            CapacityTerminalBoundary::Stage => CAPACITY_BOUNDARY_STAGE,
            CapacityTerminalBoundary::Abort => CAPACITY_BOUNDARY_ABORT,
        };
        if snapshot.terminal_boundary != expected {
            return CapacityObservation::default();
        }
        return CapacityObservation {
            frames: Some(snapshot.frames),
            grants: Some(snapshot.grants),
            write_epochs: Some(snapshot.write_epochs),
            events: Some(snapshot.events),
            event_bytes: Some(snapshot.event_bytes),
            terminal_boundary: Some(boundary),
            source: Some(CapacityObservationSource::GuestTerminalSnapshot),
        };
    }
    // A genuinely absent new record may come from an older Kernel. These
    // history counts do not establish completeness for epochs or event usage.
    let mut count = |address, magic, version, limit: usize| {
        if load(address)? != magic || load(address + 4)? != version {
            return None;
        }
        let value = load(address + 8)?;
        (value as usize <= limit).then_some(value)
    };
    let frames = count(
        FrameHistoryV2::metadata_page_address(),
        FRAME_HISTORY_MAGIC,
        FRAME_HISTORY_VERSION,
        FRAME_HISTORY_CAPACITY,
    );
    let grants = count(
        GrantAuthoritySnapshotV4::metadata_page_address(),
        GRANT_AUTHORITY_SNAPSHOT_MAGIC,
        GRANT_AUTHORITY_SNAPSHOT_VERSION,
        MAX_GRANTS,
    );
    CapacityObservation {
        frames,
        grants,
        source: (frames.is_some() || grants.is_some())
            .then_some(CapacityObservationSource::LegacyHistorySnapshots),
        ..CapacityObservation::default()
    }
}

#[cfg(test)]
mod capacity_observation_tests {
    use super::read_capacity_observation;
    use chain_vm_api::{CapacityObservation, CapacityObservationSource, CapacityTerminalBoundary};
    use txplane_abi::suite::stable_v1::{capacity_observation::*, frame_history::*};

    fn snapshot() -> [u32; 16] {
        [
            CAPACITY_OBSERVATION_MAGIC,
            CAPACITY_OBSERVATION_VERSION,
            CAPACITY_BOUNDARY_STAGE,
            3,
            2,
            4,
            1,
            8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]
    }
    fn decode(words: [u32; 16], boundary: CapacityTerminalBoundary) -> CapacityObservation {
        read_capacity_observation(Some(boundary), |address| {
            let index = address.checked_sub(CapacityObservationV1::diagnostic_page_address())? / 4;
            words.get(index as usize).copied()
        })
    }
    #[test]
    fn complete_stage_and_abort_report_allocations_and_pre_discard_events() {
        for (boundary, wire) in [
            (CapacityTerminalBoundary::Stage, CAPACITY_BOUNDARY_STAGE),
            (CapacityTerminalBoundary::Abort, CAPACITY_BOUNDARY_ABORT),
        ] {
            let mut words = snapshot();
            words[2] = wire;
            let observed = decode(words, boundary);
            assert_eq!(
                (observed.frames, observed.grants, observed.write_epochs),
                (Some(3), Some(2), Some(4))
            );
            assert_eq!((observed.events, observed.event_bytes), (Some(1), Some(8)));
            assert_eq!(observed.terminal_boundary, Some(boundary));
            assert_eq!(
                observed.source,
                Some(CapacityObservationSource::GuestTerminalSnapshot)
            );
        }
    }
    #[test]
    fn missing_reset_invalid_or_uncompleted_snapshots_never_become_zero_usage() {
        assert_eq!(
            read_capacity_observation(None, |_| panic!("OOG must not inspect stale bytes")),
            CapacityObservation::default()
        );
        assert_eq!(
            decode([0; 16], CapacityTerminalBoundary::Stage),
            CapacityObservation::default()
        );
        assert_eq!(
            read_capacity_observation(Some(CapacityTerminalBoundary::Stage), |_| None),
            CapacityObservation::default()
        );
        for (index, bad) in [
            (0, 1),
            (1, 2),
            (2, CAPACITY_BOUNDARY_ABORT),
            (3, FRAME_HISTORY_CAPACITY as u32 + 1),
            (
                4,
                txplane_abi::suite::stable_v1::ledger::MAX_GRANTS as u32 + 1,
            ),
            (5, WRITE_EPOCH_LIMIT + 1),
            (6, EVENT_COUNT_LIMIT + 1),
            (7, EVENT_BYTES_LIMIT + 1),
            (15, 1),
        ] {
            let mut words = snapshot();
            words[index] = bad;
            assert_eq!(
                decode(words, CapacityTerminalBoundary::Stage),
                CapacityObservation::default()
            );
        }
    }
    #[test]
    fn legacy_history_is_explicitly_partial_and_is_never_an_oom_fallback() {
        let load = |address: u32| {
            Some(
                match address.checked_sub(FrameHistoryV2::metadata_page_address()) {
                    Some(0) => FRAME_HISTORY_MAGIC,
                    Some(4) => FRAME_HISTORY_VERSION,
                    Some(8) => 3,
                    _ => 0,
                },
            )
        };
        let observed = read_capacity_observation(Some(CapacityTerminalBoundary::Stage), load);
        assert_eq!(observed.frames, Some(3));
        assert_eq!(observed.write_epochs, None);
        assert_eq!(observed.events, None);
        assert_eq!(observed.terminal_boundary, None);
        assert_eq!(
            observed.source,
            Some(CapacityObservationSource::LegacyHistorySnapshots)
        );
        assert_eq!(
            read_capacity_observation(None, load),
            CapacityObservation::default()
        );
    }
}

impl VmInstance for InterpreterInstance {
    fn needs_encoded_package(&self) -> bool {
        // create() has frozen the decoded package; execute() never reads bytes.
        // Both root and nested callers still run canonical counting validation.
        false
    }

    fn capacity_observation(&self) -> chain_vm_api::CapacityObservation {
        use crate::ledger_runtime::TerminalResult;
        use chain_vm_api::CapacityTerminalBoundary;

        let Some(vm) = self.vm.as_ref().filter(|_| self.executed) else {
            return chain_vm_api::CapacityObservation::default();
        };
        let boundary = match self.runtime.borrow().terminal_result() {
            Some(TerminalResult::Success(_)) => Some(CapacityTerminalBoundary::Stage),
            Some(TerminalResult::Failure(_)) => Some(CapacityTerminalBoundary::Abort),
            // A stamp written just before an OOG HCALL is not a completed
            // terminal observation; never return zeros or a prior snapshot.
            Some(TerminalResult::OutOfGas) | None => None,
        };
        read_capacity_observation(boundary, |address| vm.get_state().load_word(address).ok())
    }

    fn execute(
        &mut self,
        _encoded_package: &[u8],
        _host: &mut dyn HostBackend,
    ) -> Result<Vec<u8>, ChainError> {
        #[cfg(feature = "mmu-flow-profile")]
        let mut flow_profile = riscv32_vm::core::mmu_flow_profile::begin(
            riscv32_vm::core::mmu_flow_profile::Phase::Execute,
        );
        #[cfg(feature = "host-mmu-lifecycle-profile")]
        let mut profile = riscv32_vm::core::host_mmu::lifecycle_profile::begin(
            riscv32_vm::core::host_mmu::lifecycle_profile::Phase::Execute,
        );
        if self.executed {
            return Err(ChainError::new(
                ErrorCode::VmExecutionFailed,
                "a TxPlane instance serves exactly one transaction",
            ));
        }
        self.executed = true;
        #[cfg(all(
            feature = "e07-execution",
            not(feature = "e07-execution-transaction-vm")
        ))]
        {
            let key = self.execution_key.clone().ok_or_else(|| {
                ChainError::new(
                    ErrorCode::VmExecutionFailed,
                    "G7 execution lacks verified compatibility identity",
                )
            })?;
            self.execution_resources = Some(match self.engine_pool.as_ref() {
                Some(pool) => pool.borrow_mut().user_execution.begin(key),
                None => ExecutionPool::default().begin(key),
            });
        }
        let vm = self.vm.as_mut().ok_or_else(|| {
            ChainError::new(
                ErrorCode::VmCleanupFailed,
                "the TxPlane instance was already cleaned",
            )
        })?;

        // The guest ends the transaction itself, through an effect HCALL. A run that
        // stops for any other reason leaves no terminal result, which `terminal_result`
        // reports rather than papering over.
        #[cfg(feature = "host-mmu")]
        vm.active_memory_backend()
            .map_err(|error| ChainError::new(ErrorCode::VmExecutionFailed, error))?;
        let mut run = || {
            // Includes guest execution and its synchronous HCALLs, not result
            // projection, VM preparation or reclamation. Nested in vm_execute.
            #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
            let _stage = crate::workload_stages::span("vm.run_to_exit");
            let mode = self
                .engine_pool
                .as_ref()
                .map(|pool| pool.borrow().formal_loop)
                .unwrap_or_else(default_formal_loop);
            #[cfg(feature = "transaction-breakdown")]
            let _breakdown = riscv32_vm::core::transaction_breakdown::run(
                vm.memory_backend_kind().as_str(),
                actual_loop_label(vm.memory_backend_kind(), mode),
            );
            #[cfg(feature = "e07-execution")]
            {
                if mode != riscv32_vm::core::base_vm::FormalLoop::ReferenceQuiet {
                    return riscv32_vm::core::VmExitStatus::new(
                        riscv32_vm::core::VmExitClass::HostFault,
                        "G7 requires reference-with-step-quiet; no loop fallback",
                    );
                }
                #[cfg(feature = "e07-execution-transaction-vm")]
                {
                    riscv32_vm::core::execution_organization::run_transaction(vm, self.max_steps)
                }
                #[cfg(not(feature = "e07-execution-transaction-vm"))]
                {
                    self.execution_resources
                        .as_mut()
                        .expect("G7 session prepared")
                        .run(vm, self.max_steps)
                }
            }
            #[cfg(not(feature = "e07-execution"))]
            vm.run_to_exit_status_with_loop(self.max_steps, mode)
        };
        #[cfg(not(feature = "vm-execution-timing"))]
        let status = run();
        #[cfg(feature = "vm-execution-timing")]
        let status = crate::execution_timing::record(self.package.transaction_id, run);
        #[cfg(feature = "transaction-breakdown")]
        {
            let _stage = crate::workload_stages::span("debug.read_frame_history");
            crate::transaction_breakdown::terminal(
                vm.get_state(),
                &self.package,
                status.class,
                || {
                    serde_json::json!({
                        "hits":self.cache_metrics.hits,"identity_hits":self.cache_metrics.identity_hits,
                        "misses":self.cache_metrics.misses,"parse_ns":self.cache_metrics.parse_ns,"prelink_ns":self.cache_metrics.prelink_ns
                    })
                },
            );
        }
        #[cfg(feature = "e06-transport")]
        {
            // A terminal USER fault/OOG never publishes its outstanding receiver.
            // Ordinary ecall boundaries already wrote back through the same VM
            // transaction memory; the ledger remains the atomic commit authority.
            vm.get_state_mut().memory.transport_discard();
            riscv32_vm::core::e06_transport::record(
                self.package.transaction_id,
                vm.get_state().memory.transport_stats(),
            );
        }
        #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
        if status.class == riscv32_vm::core::exit_status::VmExitClass::OutOfGas {
            vm.get_state_mut()
                .observe_failure_terminal("vm.out_of_gas_terminal");
        }
        #[cfg(feature = "foundation-e2e")]
        if let Some(observer) = self.observer.as_ref() {
            observer.record_termination(
                self.package.transaction_id,
                status.clone(),
                vm.diagnostic_snapshot().map(|s| s.gas_left()),
            );
        }
        #[cfg(all(
            feature = "foundation-e2e",
            feature = "workload-measurement",
            not(feature = "g3-probe-off")
        ))]
        if let Some(observer) = self.observer.as_ref() {
            observer.record_terminal_workload(self.package.transaction_id, serde_json::json!({
                "schema": "txplane.vm-terminal-workload.v1",
                "native_instructions": vm.get_metrics().performance.base.instructions_executed,
                "security_invocations": vm.get_state().workload_observation().map(|o| serde_json::json!({
                    "schema": "txplane.security-invocations.v2", "error": o.error,
                    "calls": o.security_calls.iter().map(|call| serde_json::json!({
                        "module_id": call.module_id, "image_start": call.image_start, "entry_pc": call.entry_pc,
                        "input_hex": (call.invocation_abi == 3).then(|| call.input.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                        "borrowed": borrowed_security_observation(call),
                        "config_hex": call.config.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                        "config_byte_reads": call.config_byte_reads, "abi_status": call.abi_status,
                        "output_hex": call.output.as_ref().map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                        "candidate_present": call.candidate.is_some(),
                    })).collect::<Vec<_>>()
                })),
                "function_invocations": vm.get_state().workload_observation().map(|o| serde_json::json!({
                    "schema": "txplane.function-invocations.v1", "error": o.error,
                    "calls": o.function_calls.iter().map(|call| serde_json::json!({
                        "module_id": call.module_id, "kcall_id": call.kcall_id, "entry_pc": call.entry_pc,
                        "request_hex": call.request.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                        "status": call.status, "value": call.value,
                        "result_hex": call.result.as_ref().map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                        "sha256": call.sha256.iter().map(|(id, input, output)| serde_json::json!({
                            "hcall_id": id, "input_hex": input.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                            "output_hex": output.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                        })).collect::<Vec<_>>()
                    })).collect::<Vec<_>>()
                })),
            }));
        }
        #[cfg(feature = "mmu-flow-profile")]
        let mut execute_tail_profile = riscv32_vm::core::mmu_flow_profile::begin(
            riscv32_vm::core::mmu_flow_profile::Phase::ExecuteTail,
        );
        #[cfg(all(feature = "foundation-e2e", not(feature = "g3-probe-off")))]
        if crate::abi::uses_ledger_v4(self.package.abi_suite_id) {
            use txplane_abi::suite::stable_v1::hook::SecurityExecutionEvidenceV1;
            let mut bytes = Vec::with_capacity(SecurityExecutionEvidenceV1::BYTE_LEN);
            let read = vm.get_state_mut().load_bytes(
                &mut bytes,
                SecurityExecutionEvidenceV1::metadata_page_address(),
                SecurityExecutionEvidenceV1::BYTE_LEN as u32,
            );
            let evidence = read
                .as_ref()
                .ok()
                .and_then(|()| SecurityExecutionEvidenceV1::from_le_bytes(&bytes));
            if evidence.is_none() {
                eprintln!(
                    "TXPLANE_KERNEL_SECURITY_EVIDENCE_ERROR transaction_id={} read={read:?} header={:?}",
                    self.package.transaction_id,
                    bytes.get(..12)
                );
            }
            if let Some(observer) = self.observer.as_ref() {
                observer.record_security(self.package.transaction_id, bytes);
            }
            emit_kernel_security_evidence(self.package.transaction_id, evidence);
        }
        if self.runtime.borrow().terminal_result().is_none() {
            // The interpreter's own verdict says *why* the guest never reached a
            // terminal HCALL, which a missing terminal result alone would not.
            return Err(ChainError::new(
                ErrorCode::VmExecutionFailed,
                format!(
                    "the guest never ended the transaction: {:?} — {}",
                    status.class, status.detail
                ),
            ));
        }
        #[cfg(feature = "foundation-e2e")]
        if self
            .controller
            .as_ref()
            .is_some_and(TxPlaneTestController::terminal_stage_retry_armed)
        {
            let observer = self.observer.as_ref().ok_or_else(|| {
                ChainError::new(
                    ErrorCode::VmExecutionFailed,
                    "terminal Stage probe has no trusted observer",
                )
            })?;
            probe_terminal_stage_retries(&self.runtime, observer, self.package.transaction_id)?;
        }
        let peak = vm.get_state().memory.logical_len();
        let retired = vm.get_metrics().performance.base.instructions_executed;
        let kcalls = vm.get_state().user_kcalls();
        let cross_domain_calls = vm.get_state().cross_domain_calls();
        #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
        let projection_stage = crate::workload_stages::span("vm.terminal_projection");
        let mut result = terminal_result(
            &self.runtime.borrow(),
            &self.package,
            peak,
            retired,
            kcalls,
            cross_domain_calls,
        )?;
        #[cfg(feature = "foundation-e2e")]
        if let Some(observer) = self.observer.as_ref()
            && matches!(result.status, VmStatus::Success)
        {
            observer.record_effect_stage(
                self.package.transaction_id,
                super::adapter::authoritative_trace_level(&self.package),
                result.object_materials.clone(),
                result.event_materials.clone(),
                result.root_object_projections.clone(),
            );
        }
        if crate::abi::uses_ledger_v4(self.package.abi_suite_id) {
            let returned = if result.returned.is_empty() {
                "-".to_owned()
            } else {
                result
                    .returned
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            };
            result
                .trace
                .push(format!("txplane-suite4-result-v1;returned={returned}"));
            #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
            {
                let _cost_pause = riscv32_vm::core::host_cost::suspend();
                vm.get_state_mut().finish_workload_observation();
                #[cfg(feature = "foundation-e2e")]
                if let Some(observer) = self.observer.as_ref() {
                    let rows = vm
                        .get_state()
                        .workload_observation()
                        .map(|o| {
                            o.user_transfers
                                .iter()
                                .map(|(&(view, source, target, rd), &count)| {
                                    (view, source, target, rd, count)
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    observer.record_user_transfers(rows);
                }
                // Observe registered images, including legacy single-member
                // domains. Never echo the benchmark's expected member list.
                let mut loaded = Vec::new();
                let images = &vm.get_state().domain_images;
                for (import, manifest) in self
                    .package
                    .contract_imports
                    .iter()
                    .zip(&self.package.contract_manifests)
                {
                    if images
                        .resolve_load_image_handle(import.domain_load_handle, import.member_index)
                        .or_else(|| {
                            images
                                .resolve_load_alias(import.domain_load_handle)
                                .filter(|alias| alias.member_index == import.member_index)
                                .map(|alias| alias.image_handle)
                        })
                        .and_then(|handle| images.resolve(handle))
                        .is_some()
                    {
                        loaded.push(manifest.contract_artifact_id.to_string());
                    }
                }
                result.trace.push(format!(
                    "txplane-loaded-artifacts-v1;artifacts={}",
                    loaded.join(",")
                ));
                // Read the existing Kernel-single-writer records after execution.
                // Diagnostic bytes only: no new Kernel/VM API, guessed observations,
                // or guest effect. Included observation overhead is recorded by tools.
                use txplane_abi::suite::stable_v1::{
                    frame_history::FrameHistoryV2, hook::SecurityExecutionEvidenceV1,
                    ledger::GrantAuthoritySnapshotV4,
                };
                let snapshot = |address: u32, length: usize| -> Option<String> {
                    let mut bytes = Vec::with_capacity(length);
                    for offset in (0..length).step_by(4) {
                        bytes.extend(
                            vm.get_state()
                                .load_word(address.checked_add(offset as u32)?)
                                .ok()?
                                .to_le_bytes(),
                        );
                    }
                    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
                };
                let loop_mode = self
                    .engine_pool
                    .as_ref()
                    .map(|pool| pool.borrow().formal_loop)
                    .unwrap_or_else(default_formal_loop);
                let geometry = vm.get_state().memory_views.config();
                #[allow(unused_mut)]
                let mut authority_diagnostics = serde_json::json!({
                    "grant_authority_hex": (|| {
                        let address = GrantAuthoritySnapshotV4::metadata_page_address();
                        let mut header = [0u8; GrantAuthoritySnapshotV4::HEADER_LEN];
                        for (index, word) in header.chunks_exact_mut(4).enumerate() {
                            word.copy_from_slice(&vm.get_state().load_word(address + index as u32 * 4).ok()?.to_le_bytes());
                        }
                        let count = GrantAuthoritySnapshotV4::header_count(&header)?;
                        snapshot(address, GrantAuthoritySnapshotV4::encoded_len(count)? as usize)
                    })(),
                    "memory_backend_geometry": {
                        "backend_page_count": geometry.backend_page_count,
                        "alloc_base_page": geometry.alloc_base_page,
                        "alloc_limit_page": geometry.alloc_limit_page,
                        "max_slots": geometry.max_slots,
                        "slot_span": geometry.slot_span,
                    },
                });
                #[cfg(all(
                    any(feature = "e07-lifetime-retain", feature = "e07-lifetime-reclaim"),
                    any(feature = "e07-probe-count", feature = "e07-probe-trace")
                ))]
                {
                    authority_diagnostics["frame_storage"] = vm.get_state().lifetime_diagnostics();
                }
                let actual_loop = actual_loop_label(vm.memory_backend_kind(), loop_mode);
                let mut evidence = serde_json::json!({
                    "schema": "txplane.workload.observation.v1",
                    "trace_scope": vm.get_state().workload_observation().map(|o| o.trace_scope.as_str()),
                    "formal_loop": actual_loop,
                    "static_validation": if self.artifact_cache.reuse_verified_identity { "verified-arc-identity" } else { "full" },
                    "static_identity_hits": self.cache_metrics.identity_hits,
                    "failure_observation": vm.get_state().workload_observation().map(|o| serde_json::json!({
                        "schema": "txplane.failure-observation.v1", "error": o.failure.error,
                        "discard_labels": o.failure.discard_labels,
                        "markers": o.failure.markers.iter().map(|(name, pc, ns)| serde_json::json!({
                            "name": name, "pc": pc, "at_ns": ns})).collect::<Vec<_>>(),
                        "scope": "diagnostic clock; discard covers EventLog/EventArena and WriteEpoch only; not full rollback; not additive to service"
                    })),
                    "host_work": vm.get_state().workload_observation().map(|o| serde_json::json!({
                        "schema": "txplane.host-work.v1", "error": o.error,
                        "coin_kcalls":o.coin_kcalls.iter().map(|(id,(calls,ns))|serde_json::json!({"id":id,"returned_calls":calls,"inclusive_ns":ns})).collect::<Vec<_>>(),
                        "coin_native_body_ns":o.coin_native_body_ns,
                        "coin_kcall_incomplete":o.coin_kcall_incomplete(),
                        "coin_bind_views":o.coin_bind_views.iter().map(|(request,view)| serde_json::json!({
                            "request_hex":request.iter().map(|b|format!("{b:02x}")).collect::<String>(), "view_hex":view.iter().map(|b|format!("{b:02x}")).collect::<String>(),
                        })).collect::<Vec<_>>(),
                        "registered_security_images": o.registered_security_images().iter().map(|(start, id)|
                            serde_json::json!({"module_id": id, "image_start": start})).collect::<Vec<_>>(),
                        "boundary": "validated and charged HCALL handler only; CONTEXT, rejected preflight and USER KCALL excluded",
                        "timing": "diagnostic only; nested in vm.run_to_exit; never add to G3 exclusive costs",
                        "hcall_handlers": o.hcall_handlers.iter().map(|((id, origin), row)| serde_json::json!({
                            "id": id, "origin": origin, "calls": row.calls, "handler_errors": row.handler_errors,
                            "successful_returns": row.successful_returns, "input_bytes": row.input_bytes,
                            "output_capacity": row.output_capacity, "output_bytes": row.output_bytes, "handler_ns": row.handler_ns,
                        })).collect::<Vec<_>>(),
                        "memory_batches_committed": o.memory_batches_committed,
                        "views_created": o.views_created, "views_destroyed": o.views_destroyed,
                        "memory_ops": o.memory_ops.iter().map(|(opcode, row)| serde_json::json!({
                            "opcode": opcode, "committed_ops": row.committed_ops, "declared_pages": row.declared_pages,
                        })).collect::<Vec<_>>(),
                        "unavailable": ["resolved-copy-bytes", "physical-reclaimed-bytes", "internal-address-translation-cost", "static-verification-sha-cost"],
                    })),
                    "stage_observation": vm.get_state().workload_observation().map(|o| {
                        let stages = o.stages.borrow();
                        serde_json::json!({
                            "schema": "txplane.e06-stage-observation.v1",
                            "scope": "real VM boundary events and inclusive operation spans; records are diagnostic and not additive",
                            "error": stages.error,
                            "required": riscv32_vm::core::workload_observation::stages::REQUIRED,
                            "unobserved": riscv32_vm::core::workload_observation::stages::REQUIRED
                                .iter()
                                .filter(|name| !stages.records.contains_key(**name))
                                .copied()
                                .collect::<Vec<_>>(),
                            "records": stages.records.iter().map(|(name, row)| serde_json::json!({
                                "stage": name,
                                "calls": row.calls,
                                "completed": row.completed,
                                "failed": row.failed,
                                "span_samples": row.span_samples,
                                "total_ns": row.total_ns,
                                "min_ns": row.min_ns,
                                "max_ns": row.max_ns,
                                "bytes": row.bytes,
                                "pages": row.pages,
                                "cache_hits": row.cache_hits,
                                "cache_misses": row.cache_misses,
                            })).collect::<Vec<_>>(),
                            "unavailable": [
                                "exclusive guest wall time per stage",
                                "hardware PTE/TLB cycles",
                                "physical reclaimed bytes per transaction",
                            ],
                        })
                    }),
                    "instruction_mix": vm.get_state().workload_observation().map(|o| serde_json::json!({
                        "schema": "txplane.instruction-body-counts.v1", "error": o.error,
                        "boundary": "same as VM native step; faulting body included; preflight/OOG excluded",
                        "kernel_steps": o.kernel_steps, "user_steps_by_view": o.user_steps,
                        "classes": o.instruction_classes,
                    })),
                    "guest_cost": vm.get_state().workload_observation().filter(|o| o.guest.enabled).map(|o| serde_json::json!({
                        "schema": "txplane.guest-cost-counts.v1", "error": o.error,
                        "classification": "kernel-rx-symbol-exclusive-pc-v1",
                        "boundary": "instruction body entered; faulting body included; preflight/OOG excluded",
                        "scope": "diagnostic counts, not retired instructions or additive wall time; inlined callees belong to emitted caller",
                        "kernel_steps": o.kernel_steps, "unclassified_steps": o.guest.unclassified_steps,
                        "lookup_intervals": {
                            "schema": "txplane.lookup-intervals.v1",
                            "scope": "observed USER ecall through next USER instruction; same-view and PC+4 required; diagnostic Guest counts only",
                            "error": o.guest.lookup.error,
                            "pending": o.guest.lookup.pending,
                            "outside_kernel_steps": o.guest.lookup.outside_kernel_steps,
                            "rows": o.guest.lookup.rows.iter().map(|r| serde_json::json!({
                                "view": r.view, "request_pc": r.pc, "complete": r.complete,
                                "steps": r.count.steps, "loads": r.count.loads, "stores": r.count.stores,
                                "functions": r.functions,
                            })).collect::<Vec<_>>(),
                        },
                        "regions": o.guest.regions.iter().map(|r| serde_json::json!({
                            "start": r.start, "end": r.end, "symbol": r.symbol, "family": r.family, "steps": r.steps,
                            "entries": r.entries,
                            "steps_by_stage": riscv32_vm::core::workload_observation::guest::STAGES.iter()
                                .zip(r.steps_by_stage.iter()).map(|(stage, steps)| (*stage, *steps))
                                .collect::<std::collections::BTreeMap<_, _>>(),
                        })).collect::<Vec<_>>(),
                        "lifecycle": {
                            "schema": "txplane.guest-lifecycle-counts.v1",
                            "error": o.guest.lifecycle.error.or_else(||
                                [1, 2, 3, 4, 6].iter().any(|i| o.guest.lifecycle.phases[*i].entries == 0)
                                    .then_some("incomplete lifecycle: required interval not observed")),
                            "boundary": "root symbol-entry intervals and actual USER transitions; descendants inherit current phase; Profile includes caller glue until directory entry; final return starts at stage_root_success; earlier trap/KCALL dispatch is service",
                            "scope": "diagnostic instruction-body counts, not wall time, retired instructions, or reconstructed function calls",
                            "kernel_steps": o.kernel_steps,
                            "user_steps": o.user_steps.values().sum::<u64>(),
                            "anchors": o.guest.lifecycle.anchors.iter().map(|(symbol,start,end)| serde_json::json!({
                                "symbol": symbol, "start": start, "end": end,
                            })).collect::<Vec<_>>(),
                            "missing_anchors": o.guest.lifecycle.missing_anchors,
                            "phases": riscv32_vm::core::workload_observation::guest::STAGES.iter()
                                .zip(o.guest.lifecycle.phases.iter()).enumerate().map(|(index,(stage,count))| serde_json::json!({
                                    "stage": stage, "steps": count.steps, "entries": count.entries,
                                    "loads": count.loads, "stores": count.stores,
                                    "unclassified_steps": o.guest.lifecycle.unclassified_steps_by_stage[index],
                                })).collect::<Vec<_>>(),
                        },
                    })),
                    "security_evidence_hex": snapshot(SecurityExecutionEvidenceV1::metadata_page_address(), SecurityExecutionEvidenceV1::BYTE_LEN),
                    "frame_history_hex": published_frame_count(vm)
                        .and_then(FrameHistoryV2::encoded_len)
                        .and_then(|length| snapshot(FrameHistoryV2::control_page_address(), length as usize)),
                    "peak_allocator_reserved_bytes": vm.get_state().memory_views.observed_peak_allocator_bytes(),
                    "peak_allocator_scope": "committed allocator-owned extents per VM session; private/object/retired spans; excludes adopted kernel images, metadata and host caches; not RSS",
                    "terminal_trap_hex": vm.get_state().workload_observation().and_then(|_| snapshot(
                        txplane_abi::suite::stable_v1::layout::KERNEL_CONTROL_PAGE_VA,
                        txplane_abi::suite::stable_v1::trap::TrapRecordV1::BYTE_LEN)),
                    "contract_artifact_ids": self.package.contract_manifests.iter().map(|m| m.contract_artifact_id).collect::<Vec<_>>(),
                    "domain_layouts": vm.get_state().workload_observation().map(|_| self.package.domain_load_plans.iter().map(|plan| serde_json::json!({
                        "domain_id": plan.domain_id, "domain_load_handle": plan.domain_load_handle,
                        "domain_span": plan.domain_span, "link_span": plan.link_span,
                        "link_binding_count": plan.link_bindings.len(), "load_member_set": plan.load_member_set,
                        "members": plan.members.iter().map(|member| serde_json::json!({
                            "artifact_id": member.contract_artifact_id, "member_index": member.member_index,
                            "member_base_offset": member.member_base_offset,
                            "code_bytes": member.layout.code_size, "rodata_bytes": member.layout.rodata_size,
                            "data_bytes": member.layout.data_size, "heap_bytes": member.layout.heap_size,
                            "stack_bytes": member.layout.stack_size, "initial_sp_offset": member.initial_sp_offset,
                            "group_import_count": member.group_import_count,
                        })).collect::<Vec<_>>()
                    })).collect::<Vec<_>>()),
                    "user_control_transfers": vm.get_state().workload_observation().map(|o| serde_json::json!({
                        "schema": "txplane.user-control-transfers.v1", "error": o.error,
                        "boundary": "successful USER jal/jalr after control-flow validation; includes returns and tail calls",
                        "call_span_boundary": "trace only; retired link-register call through matching return PC in the same MemoryView; inclusive wall ns with probes; tail calls included in parent",
                        "call_spans": o.user_call_spans.iter().map(|((view, source, target), (count, total, max))|
                            serde_json::json!({"view_id":view,"source_pc":source,"target_pc":target,
                                "completed_count":count,"total_ns":total,"max_ns":max})).collect::<Vec<_>>(),
                        "rows": o.user_transfers.iter().map(|((view, source, target, rd), count)|
                            serde_json::json!({"view_id": view, "source_pc": source, "target_pc": target,
                                "rd": rd, "count": count})).collect::<Vec<_>>()
                    })),
                    "user_execution": vm.get_state().workload_observation().map(|o| serde_json::json!({
                        "schema": "txplane.user-execution.v1", "error": o.user.error,
                        "encoding": "zlib-le-u32x7-v1", "row_count": o.user.rows,
                        "memory_zlib_hex": o.user.compressed.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                        "oog": o.user.oog.map(|(user, view, pc)| serde_json::json!({"user": user, "view_id": view, "pc": pc})),
                        "views": o.user.views.values().map(|view| serde_json::json!({
                            "id": view.id, "slot_id": view.slot_id, "slot_base": view.slot_base,
                            "load_handle": view.load_handle, "epoch": view.epoch,
                            "initial_pte_count": view.initial_pte_count,
                            "members": self.package.contract_imports.iter().zip(&self.package.contract_manifests)
                                .filter(|(import, _)| import.domain_load_handle == view.load_handle)
                                .map(|(import, manifest)| serde_json::json!({
                                    "artifact_id": manifest.contract_artifact_id, "member_index": import.member_index,
                                    // Suite7 member images use canonical RVA zero, without the retired boot prefix.
                                    "image_base": view.slot_base.checked_add(import.member_base_offset),
                                })).collect::<Vec<_>>()
                        })).collect::<Vec<_>>()
                    })),
                    "security_invocations": vm.get_state().workload_observation().map(|o| serde_json::json!({
                        "schema": "txplane.security-invocations.v2", "error": o.error,
                        "calls": o.security_calls.iter().map(|call| serde_json::json!({
                            "module_id": call.module_id, "image_start": call.image_start, "entry_pc": call.entry_pc,
                            "input_hex": (call.invocation_abi == 3).then(|| call.input.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                        "borrowed": borrowed_security_observation(call),
                            "config_hex": call.config.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                            "config_byte_reads": call.config_byte_reads, "abi_status": call.abi_status,
                            "output_hex": call.output.as_ref().map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                            "candidate": call.candidate.as_ref().map(|c| serde_json::json!({
                                "stage_hex": c.stage.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                                "objects": c.objects.iter().map(|(base, data)| serde_json::json!({
                                    "physical_base": base, "data_hex": data.iter().map(|b| format!("{b:02x}")).collect::<String>()
                                })).collect::<Vec<_>>(),
                                "events": c.events.iter().map(|(topics, payload)| serde_json::json!({
                                    "topics_hex": topics.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                                    "payload_hex": payload.iter().map(|b| format!("{b:02x}")).collect::<String>()
                                })).collect::<Vec<_>>()
                            })),
                        })).collect::<Vec<_>>()
                    })),
                    "function_invocations": vm.get_state().workload_observation().map(|o| serde_json::json!({
                        "schema": "txplane.function-invocations.v1", "error": o.error,
                        "calls": o.function_calls.iter().map(|call| serde_json::json!({
                            "module_id": call.module_id, "kcall_id": call.kcall_id, "entry_pc": call.entry_pc,
                            "request_hex": call.request.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                            "status": call.status, "value": call.value,
                            "result_hex": call.result.as_ref().map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                            "sha256": call.sha256.iter().map(|(id, input, output)| serde_json::json!({
                                "hcall_id": id, "input_hex": input.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                                "output_hex": output.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                            })).collect::<Vec<_>>()
                        })).collect::<Vec<_>>()
                    })),
                });
                evidence["image_page_cache"] = vm.get_state().image_page_cache.as_ref().map(|cache| {
                    let (builds, copies, bytes) = cache.counters();
                    serde_json::json!({"template_builds": builds, "kernel_private_page_copies": copies,
                        "materialized_bytes": bytes,
                        "scope": "cumulative Factory cache; source templates plus Kernel private copies, excludes first-write allocation and transaction arena; not RSS"})
                }).unwrap_or(serde_json::Value::Null);
                evidence["authority_diagnostics"] = authority_diagnostics;
                result
                    .trace
                    .push(format!("txplane-workload-observation-v1;{evidence}"));
            }
            result.trace.push(format!(
                "txplane-suite4-cache-v1;cache_hits={};cache_misses={};parse_ns={};prelink_ns={}",
                self.cache_metrics.hits,
                self.cache_metrics.misses,
                self.cache_metrics.parse_ns,
                self.cache_metrics.prelink_ns,
            ));
            #[cfg(not(feature = "g3-probe-off"))]
            result.trace.push(
                suite4_execution_observation(vm, &self.package, &result)
                    .unwrap_or_else(|error| format!("txplane-suite4-observation-v1;error={error}")),
            );
            #[cfg(not(feature = "g3-probe-off"))]
            result.trace.push(
                suite4_entry_binding_observation(&self.package).unwrap_or_else(|error| {
                    format!("txplane-suite4-entry-bindings-v1;error={error}")
                }),
            );
            #[cfg(feature = "foundation-e2e")]
            if std::env::var_os("TXPLANE_ACCEPTANCE_KERNEL_WATCHPOINTS").is_some() {
                if let Some(observer) = self.observer.as_ref() {
                    result
                        .trace
                        .extend(suite4_acceptance_observations(observer, &self.package));
                }
            }
        }
        if matches!(result.status, VmStatus::Success) {
            commit_readonly_artifacts(&self.artifact_cache, &self.pending_readonly_artifacts);
        }
        #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
        drop(projection_stage);
        #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
        let _stage = crate::workload_stages::span("vm.result_encode");
        let encoded = crate::abi::encode_execution_result(&result);
        #[cfg(feature = "host-mmu-lifecycle-profile")]
        profile.finish(encoded.is_ok());
        #[cfg(feature = "mmu-flow-profile")]
        {
            execute_tail_profile.finish(encoded.is_ok());
            flow_profile.finish(encoded.is_ok());
        }
        encoded
    }

    fn cleanup(&mut self) -> Result<(), ChainError> {
        let Some(vm) = self.vm.as_mut() else {
            return Ok(());
        };
        #[cfg(feature = "foundation-e2e")]
        if let Some(observer) = self.observer.as_ref() {
            observer.record(
                self.package.transaction_id,
                TxPlaneRv32HostObservationKind::CleanupBegin,
                None,
            );
        }
        // The interpreter holds the reclaim permit an effect HCALL issued, so it is the
        // one that consumes it; T4 §7.3 lets reclamation begin only once every
        // borrowed material is host-owned and the VM has stopped.
        #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
        let reclaim_stage = crate::workload_stages::span("vm.reclaim");
        vm.reclaim().map_err(|fault| {
            ChainError::new(
                ErrorCode::VmCleanupFailed,
                format!("TxPlane reclamation failed: {fault}"),
            )
        })?;
        #[cfg(all(
            feature = "e07-execution",
            not(feature = "e07-execution-transaction-vm")
        ))]
        if let Some(resources) = self.execution_resources.as_mut() {
            resources
                .reclaim()
                .map_err(|error| ChainError::new(ErrorCode::VmCleanupFailed, error))?;
        }
        #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
        drop(reclaim_stage);
        #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
        riscv32_vm::core::workload_observation::reset::record(self.package.transaction_id, || {
            vm.e06_reset_counts()
        });
        #[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
        let _release_stage = crate::workload_stages::span("vm.release_session");
        // Retain the instance if release validation fails: VmSession's retry /
        // quarantine must not lose its last owner before cleanup has succeeded.
        vm.release_reclaimed_session()
            .map_err(|error| ChainError::new(ErrorCode::VmCleanupFailed, error))?;
        #[cfg(all(
            feature = "e07-execution",
            not(feature = "e07-execution-transaction-vm")
        ))]
        if let Some(resources) = self.execution_resources.take() {
            if let Some(pool) = self.engine_pool.as_ref() {
                pool.borrow_mut()
                    .user_execution
                    .stage_reclaimed(self.package.transaction_id, resources)
                    .map_err(|error| ChainError::new(ErrorCode::VmCleanupFailed, error))?;
            }
        }
        let reclaimed = self.vm.take().expect("reclaimed engine exists");
        if let Some(pool) = self.engine_pool.as_ref() {
            #[cfg(feature = "mmu-flow-profile")]
            let mut pool_profile = riscv32_vm::core::mmu_flow_profile::begin(
                riscv32_vm::core::mmu_flow_profile::Phase::CleanupPoolCache,
            );
            #[cfg(feature = "host-mmu")]
            pool.borrow_mut().cache_reclaimed(reclaimed);
            #[cfg(not(feature = "host-mmu"))]
            {
                pool.borrow_mut().idle = Some(reclaimed);
            }
            #[cfg(feature = "mmu-flow-profile")]
            pool_profile.finish(true);
        }
        self._prepared_materials = None;
        #[cfg(feature = "foundation-e2e")]
        if let Some(observer) = self.observer.as_ref() {
            observer.record(
                self.package.transaction_id,
                TxPlaneRv32HostObservationKind::CleanupFinish,
                None,
            );
            if std::env::var_os("TXPLANE_ACCEPTANCE_KERNEL_WATCHPOINTS").is_some() {
                for event in suite4_acceptance_observations(observer, &self.package) {
                    println!(
                        "TXPLANE_ACCEPTANCE_EVENT artifact_id={} {event}",
                        self.package.entry_artifact.id,
                    );
                }
            }
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "workload-measurement", feature = "host-mmu"))]
mod workload_pool_tests {
    use super::*;

    #[test]
    fn host_compiled_acquire_enables_lightweight_function_range_observation() {
        #[cfg(feature = "host-mmu-only")]
        let backends = [MemoryBackendKind::HostMmu];
        #[cfg(not(feature = "host-mmu-only"))]
        let backends = [MemoryBackendKind::SoftwareMmu, MemoryBackendKind::HostMmu];
        for backend in backends {
            for (counts, diagnostics) in [(false, false), (true, false), (true, true)] {
                let mut pool = EnginePool::for_backend(backend).unwrap();
                pool.workload_counts = counts;
                pool.workload_diagnostics = diagnostics;
                let vm = pool.acquire().unwrap();
                let observer = vm.get_state().workload_observation();
                if counts || diagnostics {
                    // The validated runtime publisher stores immutable FUNCTION
                    // ranges only when this observer already exists at bootstrap.
                    let observer = observer.expect("lightweight trace needs FUNCTION ranges");
                    assert_eq!(observer.counts_only, !diagnostics);
                } else {
                    assert!(observer.is_none());
                }
            }
        }
    }
}

#[cfg(test)]
mod t10_readonly_artifact_cache_tests {
    use super::*;
    use crate::abi::{ArtifactFormat, ArtifactKind};
    use txplane_abi::suite::stable_v1::artifact::*;

    fn member(tag: u32, data_size: u32) -> Artifact {
        let layout = MemberLayoutV1 {
            version: MemberLayoutV1::VERSION,
            code_size: 8,
            data_size,
            heap_size: MEMBER_ENVELOPE_CAPACITY_V1,
            stack_size: 4096,
            ..Default::default()
        };
        let code_offset = MemberImageHeaderV1::BYTE_LEN + 2 * MemberImageSectionV1::BYTE_LEN;
        let mut bytes = vec![0; code_offset + 8 + MEMBER_RUNTIME_V1_SIZE];
        let mut header = MemberImageHeaderV1::new(
            bytes.len() as u32,
            layout,
            MemberImageHeaderV1::BYTE_LEN as u32,
            2,
        );
        header.runtime_data_offset = 4096;
        bytes[..MemberImageHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        for (index, section) in [
            MemberImageSectionV1 {
                kind: MEMBER_SECTION_CODE_V1,
                file_offset: code_offset as u32,
                file_size: 8,
                memory_size: 8,
                alignment: 4,
                ..Default::default()
            },
            MemberImageSectionV1 {
                kind: MEMBER_SECTION_DATA_TEMPLATE_V1,
                file_offset: code_offset as u32 + 8,
                file_size: MEMBER_RUNTIME_V1_SIZE as u32,
                memory_size: data_size,
                alignment: 4,
                ..Default::default()
            },
        ]
        .iter()
        .enumerate()
        {
            let at = MemberImageHeaderV1::BYTE_LEN + index * MemberImageSectionV1::BYTE_LEN;
            bytes[at..at + MemberImageSectionV1::BYTE_LEN].copy_from_slice(&section.to_le_bytes());
        }
        bytes[code_offset..code_offset + 4]
            .copy_from_slice(&((tag << 20) | 0x513u32).to_le_bytes());
        bytes[code_offset + 4..code_offset + 8].copy_from_slice(&0x00008067u32.to_le_bytes());
        header.image_hash = Sha256::digest(&bytes).into();
        bytes[..MemberImageHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        Artifact::new(
            u64::from(tag),
            ArtifactKind::UserContract,
            ArtifactFormat::TxPlaneMemberImageV1,
            bytes,
        )
    }

    fn cache_member(cache: &ReadonlyArtifactCache, artifact: &Artifact) -> DomainArtifact {
        let (verified, outcome, _, pending) = domain_artifact(artifact, cache, None).unwrap();
        assert_eq!(outcome, ArtifactCacheOutcome::Miss);
        commit_readonly_artifacts(cache, &[pending.unwrap()]);
        verified
    }

    fn limited_cache(max_bytes: usize, max_entries: usize) -> ReadonlyArtifactCache {
        ReadonlyArtifactCache {
            reuse_verified_identity: false,
            artifacts: Arc::new(Mutex::new(ReadonlyArtifactCacheState {
                max_bytes,
                max_entries,
                ..Default::default()
            })),
        }
    }

    #[test]
    fn persisted_member_static_failure_never_enters_readonly_cache() {
        let cache = ReadonlyArtifactCache::default();
        let valid = member(1, 12);
        let first = cache_member(&cache, &valid);
        let (warm, outcome, _, pending) = domain_artifact(&valid, &cache, None).unwrap();
        assert_eq!(outcome, ArtifactCacheOutcome::Hit);
        assert!(pending.is_none());
        assert!(Arc::ptr_eq(&first.static_code, &warm.static_code));

        let mut bad = valid.clone();
        let mut header = MemberImageHeaderV1::from_le_bytes(&bad.content).unwrap();
        let offset = MemberImageHeaderV1::BYTE_LEN + 2 * MemberImageSectionV1::BYTE_LEN;
        bad.content[offset..offset + 4].copy_from_slice(&0x0080006fu32.to_le_bytes());
        header.image_hash = [0; 32];
        bad.content[..MemberImageHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        header.image_hash = Sha256::digest(&bad.content).into();
        bad.content[..MemberImageHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        validate_member_image_hash(&bad.content).unwrap();
        let error = domain_artifact(&bad, &cache, None).err().unwrap();
        assert!(error.message.contains("DirectEdge"), "{}", error.message);
        assert_eq!(cache.artifacts.lock().unwrap().entries.len(), 1);
    }

    #[test]
    fn warm_member_reuses_structure_only_for_identical_authorized_bytes() {
        let cache = ReadonlyArtifactCache::default();
        let valid = member(1, 12);
        cache_member(&cache, &valid);
        let checks = MEMBER_STRUCTURE_CHECKS.with(std::cell::Cell::get);
        for _ in 0..16 {
            let (warm, outcome, _, pending) = domain_artifact(&valid, &cache, None).unwrap();
            assert_eq!(outcome, ArtifactCacheOutcome::Hit);
            assert!(pending.is_none());
            warm.validate().unwrap();
        }
        assert_eq!(MEMBER_STRUCTURE_CHECKS.with(std::cell::Cell::get), checks);

        // Reusing the correct digest with modified instructions must miss the candidate cache.
        let mut changed = valid.clone();
        let code = MemberImageHeaderV1::BYTE_LEN + 2 * MemberImageSectionV1::BYTE_LEN;
        changed.content[code] ^= 0x10;
        assert!(
            domain_artifact(&changed, &cache, None)
                .err()
                .unwrap()
                .message
                .contains("digest collision")
        );
        // Malformed input must still yield InvalidAbi even with a matching lookup key.
        let mut malformed = valid.clone();
        let mut header = MemberImageHeaderV1::from_le_bytes(&malformed.content).unwrap();
        header.section_table_offset = u32::MAX;
        malformed.content[..MemberImageHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        let error = domain_artifact(&malformed, &cache, None).err().unwrap();
        assert_eq!(error.code, ErrorCode::InvalidAbi);
        assert!(error.message.contains("invalid TXMI"));
        let prepared: Arc<[u8]> = Arc::from(changed.content.as_slice());
        assert!(domain_artifact(&valid, &cache, Some(&prepared)).is_err());
        assert_eq!(
            domain_artifact(&valid, &cache, None).unwrap().1,
            ArtifactCacheOutcome::Hit
        );
        assert_eq!(cache.artifacts.lock().unwrap().entries.len(), 1);
        // Identical bytes cannot produce a warm hit when cached encoding metadata disagrees.
        {
            let mut cached = cache.artifacts.lock().unwrap();
            let (_, (entry, _)) = cached.entries.iter_mut().next().unwrap();
            entry.encoding = riscv32_vm::core::domain_image::ArtifactEncoding::DomainImageV1;
        }
        assert!(domain_artifact(&valid, &cache, None).is_err());
    }

    #[test]
    fn many_distinct_members_evict_old_artifacts() {
        let cache = ReadonlyArtifactCache::default();
        let first = member(0, 12);
        for tag in 0..129 {
            cache_member(&cache, &member(tag, 12));
            let state = cache.artifacts.lock().unwrap();
            assert!(state.entries.len() <= state.max_entries);
            assert_eq!(state.by_allocation.len(), state.entries.len());
            assert!(state.reserved_bytes <= state.max_bytes);
        }
        assert_eq!(
            domain_artifact(&first, &cache, None).unwrap().1,
            ArtifactCacheOutcome::Miss
        );
        assert_eq!(
            domain_artifact(&member(128, 12), &cache, None).unwrap().1,
            ArtifactCacheOutcome::Hit
        );
    }

    #[test]
    fn byte_budget_evicts_before_entry_limit_and_duplicate_commit_is_free() {
        let first = member(1, 12);
        let pending = domain_artifact(&first, &ReadonlyArtifactCache::default(), None)
            .unwrap()
            .3
            .unwrap();
        let bytes = readonly_artifact_reserved_bytes(&pending.artifact).unwrap();
        let cache = limited_cache(bytes, 128);
        commit_readonly_artifacts(&cache, std::slice::from_ref(&pending));
        commit_readonly_artifacts(&cache, std::slice::from_ref(&pending));
        {
            let state = cache.artifacts.lock().unwrap();
            assert_eq!(state.entries.len(), 1);
            assert_eq!(state.insertion_order.len(), 1);
            assert_eq!(state.reserved_bytes, bytes);
        }
        for tag in 2..10 {
            cache_member(&cache, &member(tag, 12));
            let state = cache.artifacts.lock().unwrap();
            assert_eq!(state.entries.len(), 1);
            assert_eq!(state.reserved_bytes, bytes);
        }
        assert_eq!(
            domain_artifact(&first, &cache, None).unwrap().1,
            ArtifactCacheOutcome::Miss
        );
    }

    #[test]
    fn oversized_and_disabled_cache_do_not_reject_execution_or_evict_useful_entries() {
        let small = member(1, 12);
        let verified = domain_artifact(&small, &ReadonlyArtifactCache::default(), None)
            .unwrap()
            .0;
        let bytes = readonly_artifact_reserved_bytes(&verified).unwrap();
        let large = member(2, 64 * 1024);
        assert_eq!(
            large.content.len(),
            small.content.len(),
            "BSS adds pages, not file bytes"
        );
        let cache = limited_cache(bytes, 128);
        cache_member(&cache, &small);
        cache_member(&cache, &large);
        assert_eq!(
            domain_artifact(&large, &cache, None).unwrap().1,
            ArtifactCacheOutcome::Miss
        );
        assert_eq!(
            domain_artifact(&small, &cache, None).unwrap().1,
            ArtifactCacheOutcome::Hit
        );
        for cache in [limited_cache(0, 128), limited_cache(usize::MAX, 0)] {
            cache_member(&cache, &small);
            let state = cache.artifacts.lock().unwrap();
            assert!(state.entries.is_empty());
            assert_eq!(state.reserved_bytes, 0);
        }
    }

    #[test]
    fn eviction_preserves_live_materialized_pages_and_cold_reload_matches() {
        use riscv32_vm::core::{
            domain_image::{DomainImageCache, materialize_artifacts},
            memory_view::MemoryBackendConfig,
            vm_state::VMState,
        };
        let cache = limited_cache(32 * 1024 * 1024, 1);
        let source = member(1, 4097);
        let live = cache_member(&cache, &source);
        assert!(live.page_templates.get().is_none());
        let reserved = cache.artifacts.lock().unwrap().reserved_bytes;
        assert!(reserved >= source.content.len() + 3 * 4096);
        let hot = domain_artifact(&source, &cache, None).unwrap().0;
        assert!(Arc::ptr_eq(&live.page_templates, &hot.page_templates));
        let weak_bytes = Arc::downgrade(&live.bytes);
        let weak_templates = Arc::downgrade(&live.page_templates);

        let mut images = DomainImageCache::new();
        let handle = images.insert(1, live.clone()).unwrap();
        let mut state = VMState::new(0x40 * 4096);
        state.memory = riscv32_vm::core::guest_memory::GuestMemory::new_sparse(0x40 * 4096);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: 0x40,
            alloc_base_page: 1,
            alloc_limit_page: 0x40,
            user_arena_base: 0x1000,
            slot_span: 0x1000,
            max_slots: 1,
        });
        materialize_artifacts(&mut images, &mut state).unwrap();
        assert!(live.page_templates.get().is_some());
        assert_eq!(cache.artifacts.lock().unwrap().reserved_bytes, reserved);
        let spans = images.resolve(handle).unwrap().spans;
        let code = state.memory_views.span_backend_page(spans.code).unwrap().0 * 4096;
        let data = state
            .memory_views
            .span_backend_page(spans.data_template)
            .unwrap()
            .0
            * 4096;
        let code_before = state.memory.read_bytes(code, 4096).unwrap();
        assert!(
            state
                .memory
                .read_bytes(data, 8192)
                .unwrap()
                .iter()
                .all(|b| *b == 0)
        );

        cache_member(&cache, &member(2, 12));
        assert_eq!(state.memory.read_bytes(code, 4096).unwrap(), code_before);
        assert!(
            state.memory.write_bytes(code, &[1]).is_err(),
            "eviction must not make shared pages writable"
        );
        let (cold, outcome, _, _) = domain_artifact(&source, &cache, None).unwrap();
        assert_eq!(outcome, ArtifactCacheOutcome::Miss);
        assert_eq!(cold.bytes, live.bytes);
        assert_eq!(cold.header, live.header);
        assert!(!Arc::ptr_eq(&cold.bytes, &live.bytes));
        drop((live, hot, images));
        assert!(
            weak_templates.upgrade().is_none(),
            "no hidden artifact retention after final lease"
        );
        assert!(weak_bytes.upgrade().is_none());
        // Memory still owns its mapped page lease even after every artifact is gone.
        assert_eq!(state.memory.read_bytes(code, 4096).unwrap(), code_before);
    }

    #[test]
    fn identity_candidate_requires_published_immutable_lease_and_authorized_bytes() {
        let mut cache = limited_cache(32 * 1024 * 1024, 1);
        cache.reuse_verified_identity = true;
        let source = member(1, 12);
        let prepared: Arc<[u8]> = Arc::from(source.content.to_vec());
        let (_, outcome, _, pending) = domain_artifact(&source, &cache, Some(&prepared)).unwrap();
        assert_eq!(outcome, ArtifactCacheOutcome::Miss);
        // A parsed but not published transaction is not an admissible proof.
        assert_eq!(
            domain_artifact(&source, &cache, Some(&prepared)).unwrap().1,
            ArtifactCacheOutcome::Miss
        );
        commit_readonly_artifacts(&cache, &[pending.unwrap()]);
        let (hit, outcome, _, pending) = domain_artifact(&source, &cache, Some(&prepared)).unwrap();
        assert_eq!(outcome, ArtifactCacheOutcome::VerifiedIdentityHit);
        assert!(pending.is_none());
        assert!(Arc::ptr_eq(&hit.bytes, &prepared));
        let different_arc: Arc<[u8]> = Arc::from(source.content.to_vec());
        assert_eq!(
            domain_artifact(&source, &cache, Some(&different_arc))
                .unwrap()
                .1,
            ArtifactCacheOutcome::Hit
        );
        assert_eq!(
            domain_artifact(&source, &cache, None).unwrap().1,
            ArtifactCacheOutcome::Hit
        );
        let mut changed = source.clone();
        *changed.content.last_mut().unwrap() ^= 1;
        assert!(domain_artifact(&changed, &cache, Some(&prepared)).is_err());
        assert!(
            domain_artifact(&changed, &cache, Some(&Arc::from(changed.content.to_vec()))).is_err()
        );
        changed = source.clone();
        changed.format = crate::abi::ArtifactFormat::TxPlaneDomainImageV1;
        assert!(domain_artifact(&changed, &cache, Some(&prepared)).is_err());
        cache_member(&cache, &member(2, 12));
        assert_eq!(
            domain_artifact(&source, &cache, Some(&prepared)).unwrap().1,
            ArtifactCacheOutcome::Miss
        );
        cache.clear();
        assert!(cache.reuse_verified_identity);
        assert!(cache.artifacts.lock().unwrap().entries.is_empty());
        assert!(cache.artifacts.lock().unwrap().by_allocation.is_empty());
    }

    #[test]
    fn cache_hits_still_reject_tampering_and_uncommitted_materials_do_not_publish() {
        let cache = ReadonlyArtifactCache::default();
        let source = member(1, 12);
        drop(domain_artifact(&source, &cache, None).unwrap());
        assert!(cache.artifacts.lock().unwrap().entries.is_empty());
        cache_member(&cache, &source);
        let mut bad = source.clone();
        let code_offset = MemberImageHeaderV1::BYTE_LEN + 2 * MemberImageSectionV1::BYTE_LEN;
        bad.content[code_offset] ^= 1;
        assert!(domain_artifact(&bad, &cache, None).is_err());
        assert!(
            domain_artifact(&source, &cache, Some(&Arc::from(bad.content.as_slice()))).is_err()
        );
        assert_eq!(cache.artifacts.lock().unwrap().entries.len(), 1);
    }

    #[cfg(feature = "e07-artifact-cache")]
    #[test]
    fn g6_compiled_policy_alternation_clear_tamper_and_unpublished_material() {
        let cache = ReadonlyArtifactCache::default();
        g6::register(cache.clone());
        let sources = [member(1, 12), member(2, 12)];
        drop(domain_artifact(&sources[0], &cache, None).unwrap());
        assert_eq!(g6::snapshot(false)["entries"], 0);
        for index in 0..6 {
            let (artifact, outcome, _, pending) =
                domain_artifact(&sources[index % 2], &cache, None).unwrap();
            let cold = index < 2 || cfg!(feature = "e07-artifact-cache-bypass");
            assert_eq!(
                outcome,
                if cold {
                    ArtifactCacheOutcome::Miss
                } else {
                    ArtifactCacheOutcome::Hit
                }
            );
            assert_eq!(
                artifact.bytes.as_ref(),
                sources[index % 2].content.as_slice()
            );
            if let Some(pending) = pending {
                commit_readonly_artifacts(&cache, &[pending]);
            }
        }
        assert_eq!(
            g6::snapshot(false)["entries"],
            if cfg!(feature = "e07-artifact-cache-bypass") {
                0
            } else {
                2
            }
        );
        let mut bad = sources[0].clone();
        let offset = MemberImageHeaderV1::BYTE_LEN + 2 * MemberImageSectionV1::BYTE_LEN;
        bad.content[offset] ^= 1;
        assert!(domain_artifact(&bad, &cache, None).is_err());
        assert!(
            domain_artifact(
                &sources[0],
                &cache,
                Some(&Arc::from(bad.content.as_slice()))
            )
            .is_err()
        );
        assert_eq!(g6::snapshot(true)["entries"], 0);
        assert_eq!(
            domain_artifact(&sources[0], &cache, None).unwrap().1,
            ArtifactCacheOutcome::Miss
        );
        assert!(!cache.reuse_verified_identity);
        #[cfg(feature = "e07-artifact-cache-trace")]
        println!("E08_G6_CACHE_TRACE {}", g6::snapshot(false));
    }
}

#[cfg(test)]
mod execution_limit_tests {
    use super::*;
    use crate::abi::PrelinkParamKind;
    use txplane_abi::suite::stable_v1::entry_abi::ABI_TY_U32;

    #[test]
    fn host_step_limit_leaves_room_for_the_out_of_gas_check() {
        assert_eq!(execution_step_limit(1), 2);
        assert_eq!(execution_step_limit(u64::from(u32::MAX)), u32::MAX);
        assert_eq!(execution_step_limit(u64::MAX), u32::MAX);
    }

    #[test]
    fn entry_abi_rows_follow_frozen_entry_ids() {
        let signature = |function: &str, entry_id| PrelinkEntrySignature {
            module: "member".into(),
            function: function.into(),
            entry_id,
            external_entry_offset: 0,
            visibility: Default::default(),
            caller_contract_artifact_ids: Vec::new(),
            security_bindings: Vec::new(),
            params: vec![PrelinkParamKind::U32],
            returns: Vec::new(),
            access_plan: Default::default(),
        };
        let manifest = ContractManifest {
            contract_artifact_id: 10,
            prelink_entry_signatures: vec![signature("alpha", 1), signature("zeta", 0)],
            ..Default::default()
        };

        let rows = entry_abi_records(1, &manifest, None).expect("Entry ABI rows");
        assert_eq!(
            rows.iter().map(|row| row.entry_id).collect::<Vec<_>>(),
            vec![0, 1]
        );

        let runtime_record = |contract_artifact_id, entry_id| EntryRuntimeRecord {
            contract_artifact_id,
            domain_id: 7,
            member_index: 0,
            entry_id,
            entry_abi_version: 2,
            entry_abi_table_handle: entry_id,
            call_hooks: Vec::new(),
            effect_bindings: Vec::new(),
        };
        let reachable = entry_abi_records(1, &manifest, Some(&[runtime_record(10, 1)]))
            .expect("reachable ABI rows");
        assert_eq!(
            reachable.iter().map(|row| row.entry_id).collect::<Vec<_>>(),
            vec![1]
        );

        // The transaction producer retains a dense prefix for imported target
        // 31. Image preparation must not shrink it back to primary + target.
        // An unrelated member's row must never authorize this member's suffix.
        let manifest = ContractManifest {
            contract_artifact_id: 10,
            prelink_entry_signatures: (0..=32).map(|id| signature("entry", id)).collect(),
            ..Default::default()
        };
        let mut selected = (0..=31)
            .map(|id| runtime_record(10, id))
            .collect::<Vec<_>>();
        selected.push(runtime_record(20, 32));
        let rows = entry_abi_records(1, &manifest, Some(&selected)).unwrap();
        assert_eq!(
            rows.iter().map(|row| row.entry_id).collect::<Vec<_>>(),
            (0..=31).collect::<Vec<_>>()
        );
        assert!(rows.iter().all(|row| row.contract_handle == 1
            && row.param_type_count == 1
            && row.param_types[0] == ABI_TY_U32));
        assert!(
            entry_abi_records(1, &manifest, Some(&[]))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn object_paths_are_inserted_in_flattened_order() {
        let mut types = vec![ABI_TY_U32, ABI_TY_U32];
        insert_object_types(&mut types, &[0, 2]).expect("valid object paths");
        assert_eq!(
            types,
            vec![ABI_TY_OBJECT, ABI_TY_U32, ABI_TY_OBJECT, ABI_TY_U32]
        );

        let mut object_only = Vec::new();
        insert_object_types(&mut object_only, &[0, 1, 2, 3]).expect("four object-only parameters");
        assert_eq!(object_only, vec![ABI_TY_OBJECT; 4]);
    }
}

#[cfg(all(
    test,
    feature = "host-mmu",
    feature = "foundation-e2e",
    target_os = "linux",
    target_arch = "x86_64"
))]
#[path = "host_effect_tests.rs"]
mod host_mmu_effect_tests;

#[cfg(test)]
mod reclaim_integration_tests {
    use ledger_interface::{
        Borrow, EffectOutcome, EffectSink, HcallStatus, MaterialResolver, SpanBorrow, Waterline,
    };
    use txplane_abi::suite::stable_v1::effect::RootResultMaterialV1;
    use txplane_abi::suite::stable_v1::ledger::encode_effect_stage_with_ownership_into;

    use super::*;
    use crate::{
        abi::{ArtifactFormat, ArtifactKind, Environment, ExecutionProfile},
        vm::VmSession,
    };
    use riscv32_vm::core::{TransactionTerminationV1, VmExitClass};

    struct EmptyResolver;

    impl MaterialResolver for EmptyResolver {
        fn resolve(&self, borrow: Borrow) -> Result<Vec<u8>, ledger_interface::MaterialError> {
            (borrow.length == 0)
                .then(Vec::new)
                .ok_or(HcallStatus::NotFound.into())
        }

        fn resolve_span(
            &self,
            borrow: SpanBorrow,
        ) -> Result<Vec<u8>, ledger_interface::MaterialError> {
            (borrow.length == 0)
                .then(Vec::new)
                .ok_or(HcallStatus::NotFound.into())
        }
    }

    fn empty_effect_request() -> Vec<u8> {
        let mut request = vec![0; 128];
        let written = encode_effect_stage_with_ownership_into(
            &mut request,
            &[],
            &[],
            &[],
            &[],
            &[],
            RootResultMaterialV1::default(),
            &[],
        )
        .expect("encode empty effect request");
        request.truncate(written as usize);
        request
    }

    fn empty_package() -> ExecutionPackage {
        ExecutionPackage {
            transaction_id: 1,
            caller: 1,
            abi_suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
            kernel_config: None,
            profile: ExecutionProfile::default(),
            kernel_artifact: None,
            entry_artifact: Artifact::new(
                1,
                ArtifactKind::UserContract,
                ArtifactFormat::FakeBytesV1,
                Vec::new(),
            ),
            referenced_artifacts: Vec::new(),
            domain_load_plans: Vec::new(),
            contract_manifests: Vec::new(),
            object_inputs: Vec::new(),
            contract_imports: Vec::new(),
            call_binding_imports: Vec::new(),
            entry_runtime_records: Vec::new(),
            entry_metadata: Vec::new(),
            object_imports: Vec::new(),
            bound_state_access: Vec::new(),
            root_argument_access: Vec::new(),
            environment: Environment::default(),
            gas_payment: None,
            arguments: Vec::new(),
            resource_limit: 1,
        }
    }

    fn session_with_reclaim_fault(
        fail_begin_once: bool,
        fail_finish_once: bool,
    ) -> (VmSession, Rc<RefCell<LedgerHcallRuntime>>) {
        let runtime = Rc::new(RefCell::new(LedgerHcallRuntime::new(Vec::new(), 10_000)));
        let mut bridge = LedgerBridge::new(Rc::clone(&runtime), 1, 9);
        let outcome = EffectSink::stage(
            &mut bridge,
            Waterline(10_000),
            &empty_effect_request(),
            &EmptyResolver,
        )
        .expect("stage through production ledger bridge");
        let (permit, receipt) = match outcome {
            EffectOutcome::Terminated {
                permit, receipt, ..
            } => (permit, receipt),
            other => panic!("empty stage must terminate, got {other:?}"),
        };
        bridge.inject_reclaim_failures(fail_begin_once, fail_finish_once);

        let mut vm = BaseVMImpl::new(
            "txplane-reclaim-test".to_owned(),
            "1".to_owned(),
            "production reclaim integration".to_owned(),
            ExecutionStrategy::ComplianceFocused,
            0x2000,
        );
        let state = vm.get_state_mut();
        state
            .memory
            .write_bytes(0, b"transaction secret")
            .expect("seed guest memory");
        state.guest_termination = Some(VmExitClass::Completed);
        state.termination = Some(TransactionTerminationV1 {
            class: VmExitClass::Completed,
            cause: 0,
            status: 0,
            material_bytes: 0,
            receipt,
            gas_spent: 1,
            reclaim_permitted: true,
        });
        state.reclaim_permit = Some(permit);
        state.ledger = Some(Box::new(bridge));

        let instance = InterpreterInstance {
            #[cfg(all(
                feature = "e07-execution",
                not(feature = "e07-execution-transaction-vm")
            ))]
            execution_key: None,
            #[cfg(all(
                feature = "e07-execution",
                not(feature = "e07-execution-transaction-vm")
            ))]
            execution_resources: None,
            engine_pool: None,
            _prepared_materials: None,
            vm: Some(vm),
            runtime: Rc::clone(&runtime),
            package: empty_package(),
            max_steps: 1,
            executed: true,
            artifact_cache: ReadonlyArtifactCache::default(),
            pending_readonly_artifacts: Vec::new(),
            cache_metrics: ReadonlyCacheRunMetrics::default(),
            #[cfg(feature = "foundation-e2e")]
            observer: None,
            #[cfg(feature = "foundation-e2e")]
            controller: None,
        };
        (VmSession::new(Box::new(instance)), runtime)
    }

    #[test]
    fn actual_session_retries_ledger_bridge_begin_failure_before_drop() {
        let (mut session, runtime) = session_with_reclaim_fault(true, false);
        let error = session.cleanup().expect_err("injected begin failure");
        assert_eq!(error.code, ErrorCode::VmCleanupFailed);

        drop(session);

        assert!(runtime.borrow().is_reusable_for_test());
    }

    #[test]
    fn actual_session_retries_ledger_bridge_finish_failure_before_drop() {
        let (mut session, runtime) = session_with_reclaim_fault(false, true);
        let error = session.cleanup().expect_err("injected finish failure");
        assert_eq!(error.code, ErrorCode::VmCleanupFailed);

        drop(session);

        assert!(runtime.borrow().is_reusable_for_test());
    }

    #[cfg(all(
        feature = "host-mmu",
        feature = "foundation-e2e",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    mod host_mmu_chain_lifecycle_tests {
        use super::*;
        use riscv32_vm::core::{
            CallGateConfig, MemoryBackendConfig, MemoryRange, MemoryViewMetadata,
            bootstrap_identity_pages, host_mmu,
        };
        use txplane_abi::suite::stable_v1::{
            core::{PAGE_R, PAGE_W, PAGE_X, TXPLANE_ABI_V1},
            entry::KernelEntryConfigV1,
        };

        type HostResourceSnapshot = (
            host_mmu::resources::ResourceUsage,
            host_mmu::resources::ResourceUsage,
        );

        fn host_reclaim_snapshot() -> HostResourceSnapshot {
            (
                host_mmu::resources::process_usage().unwrap(),
                host_mmu::state::process_empty_window_cache_usage(),
            )
        }

        fn assert_host_reclaim_boundary((before, cached_before): HostResourceSnapshot) {
            let after = host_mmu::resources::process_usage().unwrap();
            let cached_after = host_mmu::state::process_empty_window_cache_usage();
            assert_eq!(
                after.stores, before.stores,
                "canonical store escaped reclaim"
            );
            assert_eq!(after.pages, before.pages, "canonical page escaped reclaim");
            assert_eq!(after.aliases, before.aliases, "Host alias escaped reclaim");
            let expected_windows = before.windows + cached_after.windows - cached_before.windows;
            assert_eq!(
                after.windows, expected_windows,
                "only accounted empty Host-MMU windows may retain reservations"
            );
            let expected_reserved =
                before.reserved_bytes + cached_after.reserved_bytes - cached_before.reserved_bytes;
            assert_eq!(
                after.reserved_bytes, expected_reserved,
                "only accounted empty Host-MMU reservations may remain"
            );
        }

        fn child(name: &str) -> bool {
            const FLAG: &str = "TXPLANE_HOST_CHAIN_LIFECYCLE_CHILD";
            if std::env::var(FLAG).as_deref() == Ok(name) {
                return true;
            }
            let module = module_path!().strip_prefix("txplane_chain::").unwrap();
            let test = format!("{module}::{name}");
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &test, "--nocapture"])
                .env(FLAG, name)
                .status()
                .unwrap();
            assert!(status.success(), "{test}: {status}");
            false
        }

        fn pool() -> Rc<RefCell<EnginePool>> {
            Rc::new(RefCell::new(
                EnginePool::for_backend(MemoryBackendKind::HostMmu).expect("Host test pool"),
            ))
        }

        // Explicit synthetic RV32 fixture. Only initial activation is validation
        // gated; run, session cleanup, LedgerBridge and EnginePool are production.
        // This does not claim real ELF/Profile/factory admission coverage.
        fn session(
            pool: Rc<RefCell<EnginePool>>,
            seed: u32,
            stage: bool,
            fail_begin: bool,
            fail_finish: bool,
        ) -> (VmSession, Rc<RefCell<LedgerHcallRuntime>>) {
            let mut vm = if pool.borrow().idle.is_some() {
                let vm = pool.borrow_mut().acquire().unwrap();
                assert!(vm.get_state().ledger.is_none());
                assert_eq!(vm.get_state().pc, 0);
                assert!(!vm.get_state().memory_views.contains_view(1));
                assert_eq!(vm.get_state().memory.load_word(0x2300).unwrap(), 0);
                vm
            } else {
                BaseVMImpl::new(
                    "host-chain-fixture".into(),
                    "1".into(),
                    "production lifecycle with synthetic instructions".into(),
                    ExecutionStrategy::ComplianceFocused,
                    0x8000,
                )
            };
            let state = vm.get_state_mut();
            state.memory_views.configure(MemoryBackendConfig {
                backend_page_count: 8,
                alloc_base_page: 8,
                alloc_limit_page: 8,
                user_arena_base: 0x4000,
                slot_span: 0x4000,
                max_slots: 1,
            });
            bootstrap_identity_pages(&mut state.memory_views, 0x1000, 1, PAGE_R | PAGE_X, None)
                .unwrap();
            bootstrap_identity_pages(&mut state.memory_views, 0x2000, 1, PAGE_R | PAGE_W, None)
                .unwrap();
            bootstrap_identity_pages(&mut state.memory_views, 0x3000, 1, PAGE_R | PAGE_W, None)
                .unwrap();
            state.memory_views.mark_kernel_code(0x1000, 1).unwrap();
            state.memory_views.mark_kernel_only(0x2000, 1).unwrap();
            state.memory_views.mark_kernel_only(0x3000, 1).unwrap();
            state.memory_views.seal_kernel_read_only(0x3000, 1).unwrap();
            let view = state
                .memory_views
                .create_view(MemoryViewMetadata::kernel_boot())
                .unwrap();
            for (i, instruction) in [0x0003_2283u32, 0x0012_8293, 0x0053_2023]
                .into_iter()
                .enumerate()
            {
                state
                    .memory
                    .store_word(0x1000 + i as u32 * 4, instruction)
                    .unwrap();
            }
            state.memory.store_word(0x2300, seed).unwrap();
            state.pc = 0x1000;
            state.set_register(6, 0x2300);
            vm.activate_host_mmu_for_validation(CallGateConfig {
                kernel_entry: KernelEntryConfigV1 {
                    abi_version: TXPLANE_ABI_V1,
                    entry_pc: 0x1000,
                    stack_top: 0x3000,
                    control_page_va: 0x3000,
                },
                initial_memory_view: view,
                user_slot_span: 0x4000,
                user_range: MemoryRange::new(0x4000, 0x8000),
                kernel_range: MemoryRange::new(0, 0x4000),
                initial_gas: 1000,
            })
            .unwrap();
            assert_eq!(vm.memory_backend_kind(), MemoryBackendKind::HostMmu);
            vm.get_state_mut()
                .memory
                .store_word(0x2300, 0xDEAD_BEEF)
                .unwrap();

            let runtime = Rc::new(RefCell::new(LedgerHcallRuntime::new(Vec::new(), 10_000)));
            let mut bridge = LedgerBridge::new(Rc::clone(&runtime), 1, 9);
            if stage {
                vm.run_execution_loop_quiet(3).unwrap();
                assert_eq!(vm.get_state().load_word(0x2300).unwrap(), seed + 1);
                assert_eq!(
                    vm.get_state().memory.load_word(0x2300).unwrap(),
                    0xDEAD_BEEF
                );
                let EffectOutcome::Terminated {
                    permit, receipt, ..
                } = EffectSink::stage(
                    &mut bridge,
                    Waterline(10_000),
                    &empty_effect_request(),
                    &EmptyResolver,
                )
                .unwrap()
                else {
                    panic!("empty stage must terminate");
                };
                let state = vm.get_state_mut();
                state.guest_termination = Some(VmExitClass::Completed);
                state.termination = Some(TransactionTerminationV1 {
                    class: VmExitClass::Completed,
                    cause: 0,
                    status: 0,
                    material_bytes: 0,
                    receipt,
                    gas_spent: 3,
                    reclaim_permitted: true,
                });
                state.reclaim_permit = Some(permit);
            }
            bridge.inject_reclaim_failures(fail_begin, fail_finish);
            vm.get_state_mut().ledger = Some(Box::new(bridge));
            let instance = InterpreterInstance {
                #[cfg(all(
                    feature = "e07-execution",
                    not(feature = "e07-execution-transaction-vm")
                ))]
                execution_key: None,
                #[cfg(all(
                    feature = "e07-execution",
                    not(feature = "e07-execution-transaction-vm")
                ))]
                execution_resources: None,
                engine_pool: Some(pool),
                _prepared_materials: None,
                vm: Some(vm),
                runtime: Rc::clone(&runtime),
                package: empty_package(),
                max_steps: 3,
                executed: stage,
                artifact_cache: ReadonlyArtifactCache::default(),
                pending_readonly_artifacts: Vec::new(),
                cache_metrics: ReadonlyCacheRunMetrics::default(),
                observer: None,
                controller: None,
            };
            (VmSession::new(Box::new(instance)), runtime)
        }

        #[test]
        fn host_chain_pool_rebuilds_new_canonical_state_for_second_transaction() {
            if !child("host_chain_pool_rebuilds_new_canonical_state_for_second_transaction") {
                return;
            }
            let before = host_reclaim_snapshot();
            let pool = pool();
            for seed in [41, 83] {
                let (mut session, ledger) = session(Rc::clone(&pool), seed, true, false, false);
                assert!(host_mmu::unregister_execution_thread().is_err());
                session.cleanup().unwrap();
                assert!(ledger.borrow().is_reusable_for_test());
                assert!(pool.borrow().idle.is_some());
                drop(session);
                assert_host_reclaim_boundary(before);
            }
            assert_eq!(pool.borrow().reuses, 1);
        }

        #[test]
        fn host_chain_pool_keeps_first_reclaimed_engine_when_sibling_finishes_later() {
            if !child("host_chain_pool_keeps_first_reclaimed_engine_when_sibling_finishes_later") {
                return;
            }
            let before = host_reclaim_snapshot();
            let pool = pool();
            // Both sessions see an empty cache and therefore own independent
            // Host runtimes. This models two transaction workers finishing in
            // reverse order without allowing either live VM into the pool.
            let (mut first, first_ledger) = session(Rc::clone(&pool), 41, true, false, false);
            let (mut second, second_ledger) = session(Rc::clone(&pool), 83, true, false, false);

            first.cleanup().unwrap();
            assert!(first_ledger.borrow().is_reusable_for_test());
            assert!(pool.borrow().idle.is_some());
            assert_eq!(pool.borrow().discarded_reclaimed, 0);

            second.cleanup().unwrap();
            assert!(second_ledger.borrow().is_reusable_for_test());
            assert!(pool.borrow().idle.is_some());
            assert_eq!(
                pool.borrow().discarded_reclaimed,
                1,
                "the one-slot cache must deliberately retire, not overwrite, the later engine"
            );
            drop(first);
            drop(second);
            assert_host_reclaim_boundary(before);

            // A later transaction takes the retained safe engine and creates
            // a fresh Host canonical owner before executing.
            let (mut third, third_ledger) = session(Rc::clone(&pool), 127, true, false, false);
            third.cleanup().unwrap();
            assert!(third_ledger.borrow().is_reusable_for_test());
            assert_eq!(pool.borrow().reuses, 1);
            drop(third);
            assert_host_reclaim_boundary(before);
        }

        #[test]
        fn host_chain_thread_close_failure_blocks_finish_and_pool_until_drop_retry() {
            if !child("host_chain_thread_close_failure_blocks_finish_and_pool_until_drop_retry") {
                return;
            }
            let before = host_mmu::resources::process_usage().unwrap();
            let reclaim_before = host_reclaim_snapshot();
            let pool = pool();
            let (mut session, ledger) = session(Rc::clone(&pool), 41, true, false, false);
            host_mmu::fail_thread_close_for_validation(1);
            let error = session.cleanup().unwrap_err();
            assert_eq!(error.code, ErrorCode::VmCleanupFailed);
            assert!(!ledger.borrow().is_reusable_for_test());
            assert!(pool.borrow().idle.is_none());
            let retained = host_mmu::resources::process_usage().unwrap();
            let cached_after = host_mmu::state::process_empty_window_cache_usage();
            assert_eq!(retained.stores, before.stores);
            assert_eq!(retained.aliases, before.aliases);
            assert_eq!(
                retained.windows + reclaim_before.1.windows,
                before.windows + cached_after.windows + 1,
                "failed thread close retains one signal stack in addition to accounted empty windows"
            );
            assert!(host_mmu::register_execution_thread().is_err());
            drop(session);
            assert!(ledger.borrow().is_reusable_for_test());
            assert!(pool.borrow().idle.is_some());
            assert_host_reclaim_boundary(reclaim_before);
        }

        #[test]
        fn host_chain_begin_and_finish_failures_retry_without_double_reclaim() {
            if !child("host_chain_begin_and_finish_failures_retry_without_double_reclaim") {
                return;
            }
            let reclaim_before = host_reclaim_snapshot();
            for begin in [true, false] {
                let pool = pool();
                let (mut session, ledger) = session(Rc::clone(&pool), 41, true, begin, !begin);
                assert_eq!(
                    session.cleanup().unwrap_err().code,
                    ErrorCode::VmCleanupFailed
                );
                assert!(!ledger.borrow().is_reusable_for_test());
                assert!(pool.borrow().idle.is_none());
                if !begin {
                    assert_host_reclaim_boundary(reclaim_before);
                }
                drop(session);
                assert!(ledger.borrow().is_reusable_for_test());
                assert!(pool.borrow().idle.is_some());
                assert_host_reclaim_boundary(reclaim_before);
            }
        }

        #[test]
        fn host_chain_permanent_close_failure_quarantines_real_session_and_worker() {
            if !child("host_chain_permanent_close_failure_quarantines_real_session_and_worker") {
                return;
            }
            let before = host_mmu::resources::process_usage().unwrap();
            let cached_before = host_mmu::state::process_empty_window_cache_usage();
            let pool = pool();
            let (mut session, ledger) = session(Rc::clone(&pool), 41, true, false, false);
            host_mmu::fail_thread_close_for_validation(u32::MAX);
            assert_eq!(
                session.cleanup().unwrap_err().code,
                ErrorCode::VmCleanupFailed
            );
            drop(session);
            assert!(!ledger.borrow().is_reusable_for_test());
            assert!(pool.borrow().idle.is_none());
            assert!(host_mmu::register_execution_thread().is_err());
            assert!(host_mmu::unregister_execution_thread().is_err());
            let after = host_mmu::resources::process_usage().unwrap();
            let cached_after = host_mmu::state::process_empty_window_cache_usage();
            assert_eq!(
                after.windows + cached_before.windows,
                before.windows + cached_after.windows + 1,
                "permanent failed close retains one signal stack in addition to accounted empty windows"
            );
            assert_eq!(after.stores, before.stores);
            assert_eq!(after.aliases, before.aliases);
            // Deliberate retained worker resources: isolated process exit, not
            // a claim that persistent cleanup returned its budget successfully.
        }

        #[test]
        fn host_chain_drop_before_execute_runs_direct_reclaim() {
            if !child("host_chain_drop_before_execute_runs_direct_reclaim") {
                return;
            }
            let before = host_reclaim_snapshot();
            let pool = pool();
            let (session, ledger) = session(Rc::clone(&pool), 41, false, false, false);
            drop(session);
            assert!(ledger.borrow().is_reusable_for_test());
            assert!(pool.borrow().idle.is_some());
            assert_host_reclaim_boundary(before);
        }

        #[test]
        fn host_chain_sibling_sessions_keep_thread_stack_until_last_cleanup() {
            if !child("host_chain_sibling_sessions_keep_thread_stack_until_last_cleanup") {
                return;
            }
            let before = host_mmu::resources::process_usage().unwrap();
            let reclaim_before = host_reclaim_snapshot();
            let (mut first, first_ledger) = session(pool(), 41, true, false, false);
            let (mut second, second_ledger) = session(pool(), 83, true, false, false);
            first.cleanup().unwrap();
            assert!(first_ledger.borrow().is_reusable_for_test());
            assert!(!second_ledger.borrow().is_reusable_for_test());
            assert!(host_mmu::unregister_execution_thread().is_err());
            assert!(host_mmu::resources::process_usage().unwrap().windows > before.windows);
            second.cleanup().unwrap();
            assert!(second_ledger.borrow().is_reusable_for_test());
            assert_host_reclaim_boundary(reclaim_before);
        }
    }
}

#[cfg(all(feature = "workload-measurement", not(feature = "g3-probe-off")))]
fn borrowed_security_observation(
    call: &riscv32_vm::core::workload_observation::SecurityInvocation,
) -> serde_json::Value {
    if call.invocation_abi != 4 {
        return serde_json::Value::Null;
    }
    serde_json::json!({
        "invocation_abi": call.invocation_abi,
        "descriptor_hex": call.borrowed_descriptor.as_ref().map(|b| b.iter().map(|v| format!("{v:02x}")).collect::<String>()),
        "capture_scope": "diagnostic snapshots; not transport bytes",
        "ranges": call.borrowed_ranges.iter().map(|r| serde_json::json!({"kind": r.kind, "address": r.address, "bytes_hex": r.bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()})).collect::<Vec<_>>(),
    })
}
