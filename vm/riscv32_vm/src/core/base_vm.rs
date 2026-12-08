//! Base VM Module
//!
//! Common VM interface and base implementation

// Raw-pointer fetch in the hot loops; the crate denies `unsafe_code` everywhere else.
#![allow(unsafe_code)]

#[macro_use]
#[path = "formal_loop_body.rs"]
mod formal_loop_body;

#[cfg(feature = "e07-execution-boundaries")]
#[path = "user_execution.rs"]
mod user_execution;
#[cfg(feature = "e07-execution-boundaries")]
pub use user_execution::{UserExecutionInstance, UserFrameContext};

use super::call_gate::{CallGateConfig, MemoryRange};
use super::ecall::{EcallDispatcherEditor, EcallOutcome};
use super::elf_loader::{BaseElfLoader, ElfLoader};
use super::exit_status::{VmExitClass, VmExitStatus, with_pc_context};
use super::guest_memory::GuestMemory;
#[cfg(any(test, feature = "software-fetch-cache"))]
use super::guest_memory::SharedFetchPageCache;
use super::instruction_executor::{
    BaseInstructionExecutor, ExecutionStrategy, InstructionExecutor,
};
use super::itext::ITextMap;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::memory_access::{AccessFault, AccessOutcome};
use super::memory_backend::{MemoryBackendKind, MemoryBackendUnavailable};
use super::metrics_collector::MetricsCollector;
#[cfg(feature = "test-support")]
use super::test_support::{
    TxPlaneExecutionObserver, TxPlaneTestContext, TxPlaneTestController, VmDiagnosticSnapshot,
};
use super::vm_state::VMState;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use std::num::NonZeroU32;

/// Explicit formal-loop selection. Both quiet variants retain CallGate,
/// pre-instruction gas charging, CFI and typed guest termination. This never
/// selects the legacy dense/sparse performance executor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FormalLoop {
    #[default]
    Reference,
    ReferenceQuiet,
    SpecializedQuiet,
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
const HOST_BB_MAX_OPS: usize = 16;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
const HOST_BB_CACHE_SLOTS: usize = 4096;

/// Exact decode-fact key, not an authorization capability. Preserve all PC and
/// identity-tag bits; a cache hit still requires the current live block proof.
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CacheLookupKey(u64);

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
impl CacheLookupKey {
    // Real identity tags are nonzero, including at PC zero. One exact-key
    // comparison therefore rejects empty slots without an Option tag load.
    const EMPTY: Self = Self(0);

    #[inline(always)]
    const fn new(identity_tag: NonZeroU32, pc: u32) -> Self {
        Self(((pc as u64) << 32) | identity_tag.get() as u64)
    }

    #[cfg(any(test, not(feature = "test-support"), feature = "mmu-flow-profile"))]
    #[inline(always)]
    const fn pc(self) -> u32 {
        (self.0 >> 32) as u32
    }
}

/// Cached decode fact only. Authorization remains in the live Host scope and
/// its block-entry proof; this value is never sufficient to touch an alias.
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug)]
struct HostDecodedOp {
    key: CacheLookupKey,
    prepared: super::instruction_executor::PreparedHostCachedInstruction,
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
struct HostDecodeCache {
    identities: Vec<super::host_mmu::HostInstructionCacheIdentity>,
    active_identity: Option<(super::host_mmu::HostInstructionCacheIdentity, NonZeroU32)>,
    // The index mask proves the bound of this fixed-size allocation. Keeping
    // its length in the type avoids reloading/checking a Vec length per hit.
    slots: Box<[HostDecodedOp; HOST_BB_CACHE_SLOTS]>,
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
impl HostDecodeCache {
    fn new(executor: &BaseInstructionExecutor) -> Self {
        // Every payload is a valid Rust value. EMPTY can never match a lookup,
        // so this harmless decoded NOP is never exposed as a cache hit.
        let empty = HostDecodedOp {
            key: CacheLookupKey::EMPTY,
            prepared: executor.prepare_host_cached_instruction(0x0000_0013, false),
        };
        Self {
            identities: Vec::new(),
            active_identity: None,
            // Initialize on the heap before fixing the length; do not create
            // the entire cache as a temporary stack array.
            slots: vec![empty; HOST_BB_CACHE_SLOTS]
                .into_boxed_slice()
                .try_into()
                .unwrap_or_else(|_| unreachable!("fixed Host decode cache length")),
        }
    }

    #[inline(always)]
    fn index(pc: u32) -> usize {
        // This artifact implements RV32IM with IALIGN=32. Shifting by one
        // left every valid instruction on an even cache index and reduced the
        // 4,096-slot table to 2,048 effective slots. Compressed halfwords are
        // unsupported and may conservatively collide in the same word slot.
        (pc as usize >> 2) & (HOST_BB_CACHE_SLOTS - 1)
    }

    #[inline(always)]
    fn activate(&mut self, identity: super::host_mmu::HostInstructionCacheIdentity) -> NonZeroU32 {
        self.activate_with_tag_limit::<{ u32::MAX }>(identity)
    }

    // The small test limit exercises the same exhaustion/re-numbering path
    // without allocating billions of identities. No limit check enters get().
    #[inline(always)]
    fn activate_with_tag_limit<const MAX_TAG: u32>(
        &mut self,
        identity: super::host_mmu::HostInstructionCacheIdentity,
    ) -> NonZeroU32 {
        assert!(MAX_TAG > 0);
        if let Some((active, tag)) = self.active_identity
            && active == identity
        {
            return tag;
        }
        let tag = if let Some(index) = self
            .identities
            .iter()
            .position(|candidate| *candidate == identity)
        {
            // All resident identities were admitted with a representable,
            // nonzero index + 1. Preserve every tag bit rather than truncating.
            NonZeroU32::new(u32::try_from(index + 1).expect("resident Host decode identity tag"))
                .expect("nonzero resident Host decode identity tag")
        } else {
            let next_tag = self
                .identities
                .len()
                .checked_add(1)
                .and_then(|index| u32::try_from(index).ok())
                .and_then(NonZeroU32::new)
                .filter(|tag| tag.get() <= MAX_TAG);
            let tag = next_tag.unwrap_or_else(|| {
                // Invalidate every old decode fact before recycling any tag.
                // Payloads remain initialized, but cannot be returned by get().
                for op in self.slots.iter_mut() {
                    op.key = CacheLookupKey::EMPTY;
                }
                self.identities.clear();
                self.active_identity = None;
                NonZeroU32::MIN
            });
            self.identities.push(identity);
            tag
        };
        self.active_identity = Some((identity, tag));
        tag
    }

    #[inline(always)]
    fn get(&self, identity_tag: NonZeroU32, pc: u32) -> Option<&HostDecodedOp> {
        let key = CacheLookupKey::new(identity_tag, pc);
        let op = &self.slots[Self::index(pc)];
        #[cfg(feature = "mmu-flow-profile")]
        {
            use super::mmu_flow_profile::{Counter, increment};
            increment(Counter::HostBbLookupCalls);
            match op.key {
                CacheLookupKey::EMPTY => increment(Counter::HostBbLookupEmpty),
                _ if op.key.pc() != pc => increment(Counter::HostBbLookupPcConflict),
                _ if op.key != key => increment(Counter::HostBbLookupIdentityConflict),
                _ => {}
            }
        }
        // This borrow is only an immutable decode fact. It cannot survive a
        // cache mutation, and it never substitutes for the live block proof.
        (op.key == key).then_some(op)
    }

    #[inline(always)]
    #[cfg(any(test, not(feature = "test-support")))]
    fn insert(&mut self, op: HostDecodedOp) {
        self.slots[Self::index(op.key.pc())] = op;
    }
}

impl FormalLoop {
    pub fn label(self) -> &'static str {
        match self {
            Self::Reference => "reference-with-step",
            Self::ReferenceQuiet => "reference-with-step-quiet",
            Self::SpecializedQuiet => "formal-specialized-quiet",
        }
    }

    pub fn logging(self) -> &'static str {
        if self == Self::Reference {
            "progress-stdout"
        } else {
            "quiet"
        }
    }
}

/// Host build identity is separate from the Guest ABI. The reference retains redundant checks without changing
/// admission or runtime semantics.
pub const SECURITY_CFI_ELISION: bool =
    cfg!(feature = "security-cfi-elision") && !cfg!(feature = "full-module-cfi-checks");

/// Base VM trait that all VM implementations must implement
#[allow(dead_code)] // Trait methods are part of the public API
pub trait BaseVM {
    /// Get VM name
    fn name(&self) -> &str;

    /// Get VM version
    fn version(&self) -> &str;

    /// Get VM description
    fn description(&self) -> &str;

    /// Load an ELF file
    fn load_elf(&mut self, elf_file: &str) -> Result<(), String>;

    /// Run the VM
    fn run(&mut self) -> Result<(), String>;

    /// Get VM state
    fn get_state(&self) -> &VMState;

    /// Get mutable VM state
    fn get_state_mut(&mut self) -> &mut VMState;

    /// Get metrics
    fn get_metrics(&self) -> &MetricsCollector;

    /// Get mutable metrics
    fn get_metrics_mut(&mut self) -> &mut MetricsCollector;
}

/// Base VM implementation
#[allow(dead_code)] // Fields and methods are part of the public API
pub struct BaseVMImpl {
    #[cfg(all(
        feature = "e07-execution",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    g7_identity: Option<crate::e07_execution_probe::Identity>,
    /// VM state
    pub(crate) state: VMState,
    /// Metrics collector
    pub(crate) metrics: MetricsCollector,
    /// Instruction executor
    pub(crate) instruction_executor: BaseInstructionExecutor,
    /// ELF loader
    elf_loader: BaseElfLoader,
    /// Optional contiguous I-text mirrors (`RISCV_ITEXT=1`).
    pub(crate) itext: Option<ITextMap>,
    /// VM name
    name: String,
    /// VM version
    version: String,
    /// VM description
    description: String,
    /// Node-local physical memory implementation actually used by this VM.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    memory_backend: MemoryBackendKind,
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    host_thread: Option<super::host_mmu::ExecutionThreadLease>,
    #[cfg(feature = "transaction-breakdown")]
    breakdown_pc: Option<super::transaction_breakdown::PcProbe>,
    #[cfg(feature = "workload-measurement")]
    execution_phase_classifier: super::workload_observation::guest::ExecutionClassifier,
    #[cfg(feature = "workload-measurement")]
    caller_tracker: Option<Box<super::workload_observation::guest::caller::Tracker>>,
}

impl BaseVMImpl {
    /// Unattached G7 CPU/gate/mapping resource. It has no physical backend and
    /// cannot run before the canonical session is loaned by UserExecutionInstance.
    #[cfg(feature = "e07-execution-boundaries")]
    pub(crate) fn new_user_execution_container() -> Self {
        Self::with_executor(
            "g7-user".into(),
            env!("CARGO_PKG_VERSION").into(),
            "G7 independent USER execution resource".into(),
            0,
            BaseInstructionExecutor::new(ExecutionStrategy::ComplianceFocused),
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            MemoryBackendKind::compiled_default(),
        )
    }

    #[cfg(feature = "e07-execution-boundaries")]
    pub(crate) fn swap_user_backend_identity(&mut self, other: &mut Self) {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            std::mem::swap(&mut self.memory_backend, &mut other.memory_backend);
            std::mem::swap(&mut self.host_thread, &mut other.host_thread);
        }
        let _ = other;
    }

    /// Compatibility constructor using the compiled artifact default.  A
    /// `host-mmu-only` artifact therefore never constructs a Software VM via
    /// this legacy-shaped entry point.  Product entry points should still use
    /// `try_new_with_memory_backend` so unavailable Host resources are
    /// returned to their caller instead of panicking.
    pub fn new(
        name: String,
        version: String,
        description: String,
        strategy: ExecutionStrategy,
        memory_size: usize,
    ) -> Self {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            let strategy = if matches!(strategy, ExecutionStrategy::PerformanceOptimized) {
                // The legacy-shaped constructor predates explicit backend
                // selection. Host-MMU must still use the checked loop, so
                // preserve construction compatibility while keeping the
                // explicit constructor fail-closed for this mismatch.
                ExecutionStrategy::ComplianceFocused
            } else {
                strategy
            };
            Self::try_new_with_memory_backend(
                name,
                version,
                description,
                strategy,
                memory_size,
                MemoryBackendKind::compiled_default(),
            )
            .expect("the compiled default memory backend must be constructible")
        }
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        {
            Self::with_executor(
                name,
                version,
                description,
                memory_size,
                BaseInstructionExecutor::new(strategy),
            )
        }
    }

    /// Create a VM using the exact node-local backend requested by the host.
    pub fn try_new_with_memory_backend(
        name: String,
        version: String,
        description: String,
        strategy: ExecutionStrategy,
        memory_size: usize,
        memory_backend: MemoryBackendKind,
    ) -> Result<Self, MemoryBackendUnavailable> {
        memory_backend.ensure_available()?;
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        {
            return Ok(Self::with_executor(
                name,
                version,
                description,
                memory_size,
                BaseInstructionExecutor::new(strategy),
            ));
        }
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            if memory_backend == MemoryBackendKind::HostMmu
                && matches!(strategy, ExecutionStrategy::PerformanceOptimized)
            {
                return Err(MemoryBackendUnavailable {
                requested: memory_backend,
                reason: "Host-MMU requires the checked execution loop; the legacy raw-pointer performance loop is unsupported".into(),
            });
            }
            let mut vm = Self::with_executor(
                name,
                version,
                description,
                memory_size,
                BaseInstructionExecutor::new(strategy),
                memory_backend,
            );
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            if memory_backend == MemoryBackendKind::HostMmu {
                vm.state.initialize_host_mmu_runtime().map_err(|reason| {
                    MemoryBackendUnavailable {
                        requested: memory_backend,
                        reason,
                    }
                })?;
            }
            Ok(vm)
        }
    }

    /// Expose only the bounded diagnostic reset snapshot; execution state remains
    /// private and this is never part of the guest ABI or receipt.
    #[cfg(feature = "workload-measurement")]
    pub fn e06_reset_counts(&self) -> super::workload_observation::reset::Counts {
        self.state.e06_reset_counts()
    }

    fn with_executor(
        name: String,
        version: String,
        description: String,
        memory_size: usize,
        instruction_executor: BaseInstructionExecutor,
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        memory_backend: MemoryBackendKind,
    ) -> Self {
        Self {
            #[cfg(all(
                feature = "e07-execution",
                any(feature = "e07-probe-count", feature = "e07-probe-trace")
            ))]
            g7_identity: None,
            state: VMState::new(memory_size),
            metrics: MetricsCollector::new(),
            instruction_executor,
            elf_loader: BaseElfLoader,
            itext: None,
            name,
            version,
            description,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            memory_backend,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            host_thread: None,
            #[cfg(feature = "workload-measurement")]
            execution_phase_classifier: Default::default(),
            #[cfg(feature = "transaction-breakdown")]
            breakdown_pc: None,
            #[cfg(feature = "workload-measurement")]
            caller_tracker: None,
        }
    }

    #[cfg(all(
        feature = "e07-execution",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    pub fn register_g7_resource(&mut self, kind: crate::e07_execution_probe::Kind) {
        assert!(
            self.g7_identity.is_none(),
            "resource identity must be assigned only once at construction"
        );
        self.g7_identity = Some(crate::e07_execution_probe::Identity::new(
            kind,
            std::mem::size_of::<Self>(),
        ));
    }

    #[cfg(all(
        feature = "e07-execution",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    pub fn g7_resource_id(&self) -> Option<u64> {
        self.g7_identity.as_ref().map(|i| i.id)
    }

    #[cfg(feature = "transaction-breakdown")]
    pub fn bind_transaction_breakdown(&mut self, kernel: &[u8]) {
        self.breakdown_pc = super::transaction_breakdown::bind(kernel);
    }

    #[cfg(feature = "transaction-breakdown")]
    #[inline(always)]
    fn observe_breakdown_pc(&self) {
        if let Some(probe) = &self.breakdown_pc {
            probe.observe(self.state.pc, self.execution_mode_family());
        }
    }

    /// Bind timing classification to the exact executing Kernel image. Missing
    /// symbol sessions intentionally leave Kernel PCs unclassified. Count/off
    /// sessions skip validation and allocation because they have no phase clock.
    #[cfg(feature = "workload-measurement")]
    pub fn configure_execution_phase_observation(&mut self, kernel: &[u8]) -> Result<(), String> {
        self.execution_phase_classifier = Default::default();
        self.caller_tracker = None;
        if super::workload_stage::phase_enabled() {
            if super::workload_stage::caller_context_mode()
                == super::workload_stage::CallerContextMode::VerifiedCallsV1
            {
                self.execution_phase_classifier.configure_callers(kernel)?;
                self.caller_tracker = Some(Box::default());
            } else if super::workload_stage::context_enabled() {
                self.execution_phase_classifier.configure_context(kernel)?;
            } else {
                self.execution_phase_classifier.configure(kernel)?;
            }
        }
        Ok(())
    }

    #[cfg(feature = "workload-measurement")]
    fn execution_phase(&self) -> &'static str {
        self.execution_mode_family()
            .unwrap_or_else(|| self.execution_phase_classifier.classify(self.state.pc))
    }

    #[cfg(feature = "workload-measurement")]
    fn execution_identity(&self) -> super::workload_stage::ExecutionIdentity {
        match self.execution_mode_family() {
            Some(family) => super::workload_stage::ExecutionIdentity {
                family,
                symbol_id: None,
            },
            None => self.execution_phase_classifier.identity(self.state.pc),
        }
    }

    #[cfg(feature = "workload-measurement")]
    fn begin_caller_context(
        &mut self,
        phase: &Option<super::workload_stage::ExecutionPhase>,
    ) -> Result<bool, String> {
        self.invalidate_caller_context();
        let enabled = phase.as_ref().is_some_and(|phase| phase.observes_callers());
        if enabled && self.caller_tracker.is_none() {
            return Err(
                "verified caller context requires binding the executing Kernel image".into(),
            );
        }
        Ok(enabled)
    }

    #[cfg(feature = "workload-measurement")]
    fn invalidate_caller_context(&mut self) {
        if let Some(tracker) = self.caller_tracker.as_mut() {
            tracker.reset();
        }
    }

    #[cfg(feature = "workload-measurement")]
    fn caller_stamp(&self) -> super::workload_observation::guest::caller::Stamp {
        super::workload_observation::guest::caller::Stamp {
            domain: self.state.private_state().map(|p| {
                (
                    p.mode() as u8,
                    p.active_memory_view(),
                    p.nested_service_active(),
                )
            }),
            epoch: self.state.memory_views.current_execution_epoch(),
            revision: self.state.memory_views.access_revision(),
            priority: self.execution_mode_family(),
        }
    }

    #[cfg(feature = "workload-measurement")]
    fn observed_execution_identity(
        &mut self,
        callers: bool,
    ) -> super::workload_stage::ExecutionIdentity {
        if !callers {
            return self.execution_identity();
        }
        let stamp = self.caller_stamp();
        let symbol = stamp
            .priority
            .is_none()
            .then(|| self.execution_phase_classifier.symbol(self.state.pc))
            .flatten();
        let identity = self
            .caller_tracker
            .as_mut()
            .expect("bound caller tracker")
            .identity(self.state.pc, stamp, symbol);
        stamp.priority.map_or(identity, |family| {
            super::workload_stage::ExecutionIdentity {
                family,
                symbol_id: None,
            }
        })
    }

    #[cfg(feature = "workload-measurement")]
    fn caller_before_instruction(
        &mut self,
        instruction: u32,
        compressed: bool,
    ) -> super::workload_observation::guest::caller::Step {
        let stamp = self.caller_stamp();
        let mut symbol = stamp
            .priority
            .is_none()
            .then(|| self.execution_phase_classifier.symbol(self.state.pc))
            .flatten();
        if matches!(instruction & 0x7f, 0x63 | 0x67 | 0x6f)
            && !self
                .execution_phase_classifier
                .instruction_matches(self.state.pc, instruction)
        {
            symbol = None;
            self.invalidate_caller_context();
        }
        let rs1 = ((instruction >> 15) & 31) as usize;
        let value = if rs1 == 0 {
            0
        } else {
            self.state.registers[rs1]
        };
        self.caller_tracker
            .as_mut()
            .expect("bound caller tracker")
            .before(self.state.pc, instruction, compressed, value, stamp, symbol)
    }

    #[cfg(feature = "workload-measurement")]
    fn caller_after_instruction(
        &mut self,
        step: super::workload_observation::guest::caller::Step,
        success: bool,
        instruction: u32,
    ) {
        let stamp = self.caller_stamp();
        let symbol = stamp
            .priority
            .is_none()
            .then(|| self.execution_phase_classifier.symbol(self.state.pc))
            .flatten();
        let rd = ((instruction >> 7) & 31) as usize;
        let link = if rd == 0 { 0 } else { self.state.registers[rd] };
        self.caller_tracker
            .as_mut()
            .expect("bound caller tracker")
            .after(step, success, self.state.pc, link, stamp, symbol);
    }

    #[cfg(feature = "workload-measurement")]
    fn execution_mode_family(&self) -> Option<&'static str> {
        if self
            .state
            .private_state()
            .is_some_and(|p| p.mode() == super::call_gate::ExecutionMode::User)
        {
            Some("guest.execute")
        } else if self.state.security_module_is_executing() {
            Some("kernel.auth/security")
        } else if self
            .state
            .workload_observation
            .as_ref()
            .is_some_and(|observer| {
                // Registered by the validated runtime publisher, never inferred
                // from a module name, call count or unverified guest metadata.
                observer
                    .function_images
                    .iter()
                    .any(|image| (image.start..image.end).contains(&self.state.pc))
            })
        {
            Some("guest.execute")
        } else {
            None
        }
    }

    /// Return the implementation that this VM actually constructed.
    #[must_use]
    pub const fn memory_backend_kind(&self) -> MemoryBackendKind {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            self.memory_backend
        }
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        {
            MemoryBackendKind::SoftwareMmu
        }
    }

    /// Attest execution readiness, rather than echoing the requested enum.
    pub fn active_memory_backend(&self) -> Result<MemoryBackendKind, String> {
        self.instruction_executor.ensure_execution_ready()?;
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.memory_backend == MemoryBackendKind::HostMmu {
            if self.state.memory_backend_state()
                != super::memory_backend::MemoryBackendState::HostActive
            {
                return Err(super::exit_status::host_fault_error(
                    "Host backend is not active",
                ));
            }
            self.state.ensure_memory_backend_ready()?;
        }
        Ok(self.memory_backend_kind())
    }

    /// Build contiguous I-text windows from page-aligned `[lo, hi)` guest ranges.
    ///
    /// No-op unless `RISCV_ITEXT` is set in the environment.
    pub fn maybe_build_itext(&mut self, ranges: &[(u32, u32)]) {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.memory_backend == MemoryBackendKind::HostMmu {
            self.itext = None;
            return;
        }
        if !super::itext::itext_env_enabled() || ranges.is_empty() {
            self.itext = None;
            return;
        }
        self.itext = Some(ITextMap::from_memory(&self.state.memory, ranges));
    }

    /// Reclaim the complete machine, not only its guest-visible [`VMState`].
    ///
    /// Metrics, I-text mirrors and the frozen CallGate/dispatcher all belong to
    /// one transaction. They are reset after physical guest revocation but before
    /// the ledger's `finish_vm_reclaim` publishes `Reusable`.
    pub fn reclaim(&mut self) -> Result<(), String> {
        #[cfg(feature = "workload-measurement")]
        {
            self.execution_phase_classifier = Default::default();
            self.caller_tracker = None;
        }
        #[cfg(feature = "test-support")]
        let views = self.state.memory_views.diagnostic_views();
        // A session may be abandoned before its first instruction, but canonical
        // export during reclaim still needs the execution thread's signal stack.
        self.ensure_host_execution_thread()?;
        let metrics = &mut self.metrics;
        let instruction_executor = &mut self.instruction_executor;
        let itext = &mut self.itext;
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let host_thread = &mut self.host_thread;
        self.state.reclaim_with_finish_guard(
            || {
                *metrics = MetricsCollector::new();
                instruction_executor.reset_after_reclaim();
                *itext = None;
            },
            || {
                #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
                {
                    if let Some(lease) = host_thread.as_mut() {
                        lease.close().map_err(|error| {
                            super::exit_status::host_fault_error(error.to_string())
                        })?;
                    }
                    *host_thread = None;
                }
                Ok(())
            },
        )?;
        #[cfg(feature = "test-support")]
        self.state.observe_reclaimed(&views);
        Ok(())
    }

    fn ensure_host_execution_thread(&mut self) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.state.host_mmu_runtime().is_some() {
            if self.host_thread.is_none() {
                self.host_thread = Some(super::host_mmu::ExecutionThreadLease::acquire().map_err(
                    |error| {
                        if let Some(runtime) = self.state.host_mmu_runtime() {
                            runtime.quarantine();
                        }
                        super::exit_status::host_fault_error(error.to_string())
                    },
                )?);
            }
            if let Some(lease) = self.host_thread.as_ref() {
                lease.revalidate().map_err(|error| {
                    if let Some(runtime) = self.state.host_mmu_runtime() {
                        runtime.quarantine();
                    }
                    super::exit_status::host_fault_error(error.to_string())
                })?;
            }
        }
        Ok(())
    }

    /// Detach transaction-owned host leases only after successful reclamation.
    /// The empty interpreter/memory containers may then serve another session.
    pub fn release_reclaimed_session(&mut self) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.host_thread.is_some() {
            return Err("cannot recycle a session with a pending Host thread lease".into());
        }
        self.state.release_reclaimed_session()
    }

    /// Rebuild only an already released Host container; never reset a live or
    /// failed session. Pool hits must not revive old mappings or switch to software.
    pub fn prepare_reclaimed_engine(&mut self) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.memory_backend == MemoryBackendKind::HostMmu {
            if self.host_thread.is_some() {
                return Err("Host execution thread lease still belongs to prior session".into());
            }
            self.state.prepare_reclaimed_host_engine()?;
        }
        Ok(())
    }

    /// Explicit conformance staging, not a public backend selector. Publishes
    /// a loaded fixture through the production CallGate and candidate paths.
    /// No alternate interpreter/Guest semantics are used; real factory admission
    /// remains closed until the Host implementation gates are complete.
    #[cfg(all(
        feature = "test-support",
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    pub fn activate_host_mmu_for_validation(
        &mut self,
        config: CallGateConfig,
    ) -> Result<(), String> {
        self.state
            .ensure_bootstrap_memory("validation Host publication")?;
        if self.memory_backend == MemoryBackendKind::SoftwareMmu {
            #[cfg(feature = "host-mmu-only")]
            {
                return Err(
                    "host-mmu-only validation found a Software VM identity; refusing conversion"
                        .into(),
                );
            }
            #[cfg(not(feature = "host-mmu-only"))]
            {
                self.memory_backend = MemoryBackendKind::HostMmu;
                self.state.initialize_host_mmu_runtime()?;
            }
        }
        self.enable_call_gate(config)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn publish_host_bootstrap(&mut self) -> Result<(), String> {
        // Low-frequency factory attribution only. Include the transaction's
        // initial shadow-table construction in prepare, not in an unmeasured gap.
        #[cfg(feature = "mmu-flow-profile")]
        let profiling = super::mmu_flow_profile::is_active(
            super::mmu_flow_profile::Phase::FactoryHostBootstrapPublish,
        );
        #[cfg(feature = "mmu-flow-profile")]
        let mut prepare_profile = profiling.then(|| {
            super::mmu_flow_profile::begin(
                super::mmu_flow_profile::Phase::FactoryHostBootstrapPrepareTransaction,
            )
        });
        let transaction = super::memory_txn::MemoryTransaction::begin(&self.state.memory_views);
        let runtime = self
            .state
            .host_mmu_runtime
            .as_mut()
            .ok_or("Host owner is absent")?;
        let candidate = runtime.prepare_transaction(
            transaction,
            &mut self.state.memory_views,
            &self.state.memory,
            None,
        );
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = prepare_profile.as_mut() {
            profile.finish(candidate.is_ok());
        }
        let candidate = candidate.map_err(|error| {
            runtime.quarantine();
            super::exit_status::host_fault_error(error)
        })?;
        #[cfg(feature = "mmu-flow-profile")]
        let mut install_profile = profiling.then(|| {
            super::mmu_flow_profile::begin(
                super::mmu_flow_profile::Phase::FactoryHostBootstrapRuntimeInstall,
            )
        });
        let installed = runtime.install(candidate);
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = install_profile.as_mut() {
            profile.finish(installed.is_ok());
        }
        installed.map_err(|error| {
            runtime.quarantine();
            super::exit_status::host_fault_error(error.to_string())
        })
    }

    /// Install a sealed runtime in a synthetic boot fixture using the same
    /// admission/publication path as TxPlane bootstrap. This does not admit an
    /// ELF; public backend admission is handled by the production constructor.
    #[cfg(feature = "test-support")]
    pub fn publish_runtime_for_validation(
        &mut self,
        runtime: super::module_runtime::RuntimeImageRef<'_>,
    ) -> Result<(), String> {
        use super::module_runtime::{
            ACTIVE_PROFILE_ADDRESS, LOADED_MODULE_TABLE_ADDRESS, image_seal,
        };
        use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_W};
        self.state
            .ensure_bootstrap_memory("validation runtime publication")?;
        for address in [
            ACTIVE_PROFILE_ADDRESS,
            LOADED_MODULE_TABLE_ADDRESS,
            image_seal::ADDRESS,
        ] {
            if self.state.memory_views.global_binding(address).is_none() {
                super::memory_view::bootstrap_identity_pages(
                    &mut self.state.memory_views,
                    address,
                    1,
                    PAGE_R | PAGE_W,
                    None,
                )
                .map_err(|error| format!("validation runtime mapping: {error:?}"))?;
            }
        }
        super::module_runtime::publish_runtime(&mut self.state, runtime)
    }

    /// Register a formal HCALL implementation before gate activation.
    ///
    /// An enabled gate freezes the operation table. USER calls never dispatch
    /// through this host table: they enter the kernel as KCALLs.
    pub fn register_ecall<F>(&mut self, id: u32, handler: F) -> Result<(), String>
    where
        F: FnMut(&mut VMState) -> Result<EcallOutcome, String> + 'static,
    {
        self.instruction_executor.register_ecall(id, handler)
    }

    pub fn configure_nested_service_range(&mut self, range: MemoryRange) -> Result<(), String> {
        self.instruction_executor
            .configure_nested_service_range(range)
    }

    /// Register and remove handlers through the restricted view. The frozen dispatcher itself cannot be replaced.
    pub fn ecalls_mut(&mut self) -> EcallDispatcherEditor<'_> {
        self.instruction_executor.ecalls_mut()
    }

    pub(crate) fn canonical_dispatcher_binding(
        &self,
    ) -> Option<super::call_gate::CanonicalDispatcherBinding> {
        self.instruction_executor.canonical_dispatcher_binding()
    }

    /// Validate the Host-handler premise at an installation/binding boundary.
    /// A token from another VM or before reclaim is rejected. This is not a
    /// Kernel or module certificate and does not authorize removing checks.
    pub fn validates_dispatcher_binding(
        &self,
        binding: &super::call_gate::CanonicalDispatcherBinding,
    ) -> bool {
        self.instruction_executor
            .validates_dispatcher_binding(binding)
    }

    /// Enable the TxPlane logical USER/KERNEL call gate.
    ///
    /// The default VM is fail-closed until this configuration is installed.
    pub fn enable_call_gate(&mut self, config: CallGateConfig) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.memory_backend == MemoryBackendKind::HostMmu {
            if self.instruction_executor.is_performance_optimized() {
                return Err(super::exit_status::host_fault_error(
                    "Host backend cannot enter the legacy performance loop",
                ));
            }
            if self.state.memory_backend_state()
                != super::memory_backend::MemoryBackendState::HostBootstrap
            {
                return Err(super::exit_status::host_fault_error(
                    "Host gate requires bootstrap state",
                ));
            }
            // These spans are intentionally visible only beneath factory bootstrap's
            // low-frequency gate-enable span.  They do not alter call-gate ordering:
            // acquire/revalidate the execution lease, configure the gate, then publish
            // the prepared Host mapping as three separate fail-closed operations.
            #[cfg(feature = "mmu-flow-profile")]
            let mut thread_acquire_profile = super::mmu_flow_profile::is_active(
                super::mmu_flow_profile::Phase::FactoryBootstrapGateEnable,
            )
            .then(|| {
                super::mmu_flow_profile::begin(
                    super::mmu_flow_profile::Phase::FactoryGateThreadAcquire,
                )
            });
            let thread_acquire = self.ensure_host_execution_thread();
            #[cfg(feature = "mmu-flow-profile")]
            if let Some(profile) = thread_acquire_profile.as_mut() {
                profile.finish(thread_acquire.is_ok());
            }
            thread_acquire?;

            #[cfg(feature = "mmu-flow-profile")]
            let mut gate_configure_profile = super::mmu_flow_profile::is_active(
                super::mmu_flow_profile::Phase::FactoryBootstrapGateEnable,
            )
            .then(|| {
                super::mmu_flow_profile::begin(super::mmu_flow_profile::Phase::FactoryGateConfigure)
            });
            let gate_configure = self
                .instruction_executor
                .enable_call_gate(config, &mut self.state);
            #[cfg(feature = "mmu-flow-profile")]
            if let Some(profile) = gate_configure_profile.as_mut() {
                profile.finish(gate_configure.is_ok());
            }
            if let Err(error) = gate_configure {
                if let Some(runtime) = self.state.host_mmu_runtime() {
                    runtime.quarantine();
                }
                return Err(error);
            }

            #[cfg(feature = "mmu-flow-profile")]
            let mut host_bootstrap_publish_profile = super::mmu_flow_profile::is_active(
                super::mmu_flow_profile::Phase::FactoryBootstrapGateEnable,
            )
            .then(|| {
                super::mmu_flow_profile::begin(
                    super::mmu_flow_profile::Phase::FactoryHostBootstrapPublish,
                )
            });
            let host_bootstrap_publish = self.publish_host_bootstrap();
            #[cfg(feature = "mmu-flow-profile")]
            if let Some(profile) = host_bootstrap_publish_profile.as_mut() {
                profile.finish(host_bootstrap_publish.is_ok());
            }
            return host_bootstrap_publish;
        }
        self.instruction_executor
            .enable_call_gate(config, &mut self.state)
    }

    /// Return a detached, read-only snapshot for out-of-crate conformance probes.
    ///
    /// Available only with `test-support`; the interpreter-private state object itself
    /// remains crate-private and is never lent to the embedding host.
    #[cfg(feature = "test-support")]
    pub fn diagnostic_snapshot(&self) -> Option<VmDiagnosticSnapshot> {
        self.instruction_executor
            .private_state(&self.state)
            .map(|private| {
                VmDiagnosticSnapshot::new(
                    private.mode(),
                    private.active_memory_view(),
                    private.gas_left(),
                )
            })
    }

    /// Attach the detached foundation-test observer and its explicit one-shot
    /// controller. This API is absent unless `test-support` is enabled.
    #[cfg(feature = "test-support")]
    pub fn attach_test_support(
        &mut self,
        transaction_id: u64,
        observer: TxPlaneExecutionObserver,
        controller: TxPlaneTestController,
    ) {
        self.state.install_test_support(TxPlaneTestContext::new(
            transaction_id,
            observer,
            controller,
        ));
    }

    /// Corrupt one byte in the backend authoritative for this VM.
    /// This exists only for fail-closed acceptance tests.
    #[cfg(feature = "test-support")]
    pub fn corrupt_published_byte_for_test(&mut self, address: u32) -> Result<(), String> {
        let binding = self
            .state
            .memory_views
            .global_binding(address)
            .ok_or_else(|| format!("no published backing for 0x{address:08X}"))?;
        let backend = binding
            .backend_page
            .checked_mul(4096)
            .and_then(|page| page.checked_add(address % 4096))
            .ok_or_else(|| "published backing address overflow".to_string())?;

        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.state.requires_host_memory_routing() {
            let runtime = self
                .state
                .host_mmu_runtime
                .as_mut()
                .ok_or_else(|| "Host owner is absent".to_string())?;
            let original = runtime
                .canonical()
                .read::<1>(backend)
                .map_err(|error| error.to_string())?;
            return runtime
                .canonical_for_control()
                .ok_or_else(|| "Host canonical backing is not writable for testing".to_string())?
                .write(backend, &[original[0] ^ 1])
                .map_err(|error| error.to_string());
        }

        let original = self.state.memory.read_bytes(backend, 1)?[0];
        self.state.memory.write_bytes(backend, &[original ^ 1])
    }

    /// Run the guest and classify how it terminated.
    ///
    /// The host may only commit candidate effects when the returned class is
    /// [`VmExitClass::Completed`]; every other class discards the transaction.
    pub fn run_to_exit_status(&mut self, max_steps: u32) -> VmExitStatus {
        self.run_to_exit_status_with_loop(max_steps, FormalLoop::Reference)
    }

    /// Same terminal classification for all formal loops, with no fallback.
    pub fn run_to_exit_status_with_loop(
        &mut self,
        max_steps: u32,
        mode: FormalLoop,
    ) -> VmExitStatus {
        #[cfg(feature = "e06-sparse")]
        super::e06_sparse::loop_begin();
        let result = match mode {
            FormalLoop::Reference => self.run_execution_loop(max_steps),
            FormalLoop::ReferenceQuiet => {
                self.run_execution_loop_with_opts(max_steps, true, |_| Ok(()))
            }
            FormalLoop::SpecializedQuiet => self.run_formal_specialized_quiet(max_steps),
        };
        #[cfg(feature = "e06-sparse")]
        super::e06_sparse::loop_end();
        self.classify_execution_result(result)
    }

    fn classify_execution_result(&self, result: Result<(), String>) -> VmExitStatus {
        // Instruction exhaustion and other direct terminals may bypass the user trap.
        // At this point the VM has stopped and control has returned to its caller.
        #[cfg(feature = "e07-phase-timing")]
        if result.is_err() || self.state.guest_termination != Some(VmExitClass::Completed) {
            crate::e07_phase::leave_user();
        }
        match result {
            // A guest that ended the transaction itself already said which class it
            // is: staged materials may be sealed, aborted ones may not.
            Ok(()) => match self.state.guest_termination {
                Some(VmExitClass::Completed) => {
                    VmExitStatus::new(VmExitClass::Completed, "materials staged")
                }
                Some(VmExitClass::KernelFault) => self.state.kernel_fail_stop.map_or_else(
                    || VmExitStatus::new(VmExitClass::KernelFault, "guest aborted the transaction"),
                    VmExitStatus::from_kernel_fail_stop,
                ),
                Some(class) => VmExitStatus::new(class, "guest aborted the transaction"),
                // An instruction loop may also return because of a step limit,
                // zero-word sentinel, out-of-range PC, or early optimiser stop.
                // Only an explicit terminal HCALL makes effects committable.
                None => VmExitStatus::new(
                    VmExitClass::HostFault,
                    "execution stopped without a typed guest terminal",
                ),
            },
            Err(error) => VmExitStatus::from_error(error),
        }
    }

    /// G7's resumable reference-with-step-quiet entry. Only a CallGate-minted
    /// handoff can yield; every other stop uses the production terminal classifier.
    /// The caller keeps this one budget for the entire transaction, across VMs.
    #[cfg(feature = "e07-execution-boundaries")]
    pub fn run_until_execution_boundary(
        &mut self,
        budget: &mut super::execution_boundary::ExecutionStepBudget,
    ) -> super::execution_boundary::ExecutionBoundary {
        use super::execution_boundary::ExecutionBoundary;
        if let Some(status) = budget.terminal() {
            return ExecutionBoundary::Terminated(status.clone());
        }
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if let Err(error) = self.ensure_host_execution_thread() {
            return budget.terminate(VmExitStatus::from_error(error));
        }
        if let Err(error) = self.instruction_executor.begin_boundary_segment() {
            return budget.terminate(VmExitStatus::from_error(error));
        }
        let mut steps = 0;
        let result = if self.instruction_executor.uses_performance_metrics() {
            self.run_formal_loop_segment::<_, true, false>(
                budget.remaining(),
                true,
                |_| Ok(()),
                &mut steps,
            )
        } else {
            self.run_formal_loop_segment::<_, false, false>(
                budget.remaining(),
                true,
                |_| Ok(()),
                &mut steps,
            )
        };
        budget.account(steps);
        let handoff = self.instruction_executor.finish_boundary_segment();
        if result.is_ok() {
            if let Some(handoff) = handoff {
                return ExecutionBoundary::Handoff(handoff);
            }
        }
        budget.terminate(self.classify_execution_result(result))
    }

    /// Execute a single instruction
    pub fn execute_instruction(
        &mut self,
        instruction: u32,
        is_compressed: bool,
    ) -> Result<(), String> {
        #[cfg(feature = "workload-measurement")]
        let mut phase = super::workload_stage::ExecutionPhase::start();
        #[cfg(feature = "workload-measurement")]
        if phase.as_ref().is_some_and(|phase| phase.observes_callers()) {
            self.invalidate_caller_context();
            return Err("verified caller context requires a fetched execution loop, not injected single-step instructions".into());
        }
        #[cfg(feature = "workload-measurement")]
        if let Some(phase) = phase.as_mut() {
            if phase.observes_context() {
                phase.switch_to_identity(self.execution_identity());
            } else {
                phase.switch_to(self.execution_phase());
            }
        }
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        self.ensure_host_execution_thread()?;
        #[cfg(feature = "test-support")]
        {
            self.state.apply_kernel_state_fault()?;
            self.state.observe_kernel_watchpoint();
        }
        self.instruction_executor.execute_instruction(
            instruction,
            &mut self.state,
            &mut self.metrics,
            is_compressed,
        )
    }

    /// Run VM execution loop
    pub fn run_execution_loop(&mut self, max_steps: u32) -> Result<(), String> {
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        {
            return self.run_execution_loop_with_step(max_steps, |_| Ok(()));
        }
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            // Production callers use this no-callback entry. Once Host dispatch is
            // active it may use the bounded segment loop; the explicit per-step
            // callback entry below remains conservative because an arbitrary
            // callback is a Host boundary and must never inherit a mapping lease.
            if self.state.requires_host_memory_routing() {
                self.run_execution_loop_quiet(max_steps)?;
                self.metrics.calculate_instruction_throughput();
                return Ok(());
            }
            // Opt-in measurement output control, read once per execution, never per
            // instruction. Keep the existing Software callback-loop algorithm: do
            // not switch to the separately specialized quiet benchmark loop here.
            let quiet = std::env::var_os("TXPLANE_VM_QUIET").is_some_and(|v| v == "1");
            self.run_execution_loop_with_opts(max_steps, quiet, |_| Ok(()))
        }
    }

    /// Quiet run loop for frequency benches (no progress / SP banners in the timed window).
    pub fn run_execution_loop_quiet(&mut self, max_steps: u32) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            self.ensure_host_execution_thread()?;
            self.state.ensure_memory_backend_ready()?;
        }
        #[cfg(all(
            feature = "host-mmu",
            target_os = "linux",
            target_arch = "x86_64",
            not(feature = "test-support")
        ))]
        let charge_proof = if self.state.requires_host_memory_routing() {
            Some(self.instruction_executor.ensure_host_execution_ready()?)
        } else {
            self.instruction_executor.ensure_execution_ready()?;
            None
        };
        #[cfg(not(all(
            feature = "host-mmu",
            target_os = "linux",
            target_arch = "x86_64",
            not(feature = "test-support")
        )))]
        self.instruction_executor.ensure_execution_ready()?;
        if self.state.execution_stopped() {
            return Ok(());
        }
        if !self.state.preserve_guest_sp {
            self.state.set_register(2, 0x8000000);
        }
        // The dense/sparse performance loops dereference the legacy
        // GuestMemory container directly.  Once Host dispatch is selected,
        // canonical aliases and fault-driven authorization are authoritative,
        // so even a PerformanceOptimized VM must use the checked generic loop.
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        if self.instruction_executor.is_performance_optimized() {
            if self.state.memory.is_dense() {
                return self.run_dense_perf_loop(max_steps);
            }
            return self.run_sparse_perf_loop(max_steps);
        }
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.instruction_executor.is_performance_optimized()
            && !self.state.requires_host_memory_routing()
        {
            if self.state.memory.is_dense() {
                return self.run_dense_perf_loop(max_steps);
            }
            return self.run_sparse_perf_loop(max_steps);
        }

        // Host artifacts use a bounded mapping lease over ordinary instruction
        // segments. This branch is outside the Software per-instruction loop.
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.state.requires_host_memory_routing() {
            #[cfg(not(feature = "test-support"))]
            let charge_proof =
                charge_proof.expect("Host dispatch uses the proof from this invocation's entry");
            return if self.instruction_executor.uses_performance_metrics() {
                self.run_execution_loop_quiet_host_bb_generic::<true>(
                    max_steps,
                    #[cfg(not(feature = "test-support"))]
                    &charge_proof,
                )
            } else {
                self.run_execution_loop_quiet_host_bb_generic::<false>(
                    max_steps,
                    #[cfg(not(feature = "test-support"))]
                    &charge_proof,
                )
            };
        }

        self.run_formal_specialized_quiet(max_steps)
    }

    /// Host-only decoded-block candidate. Cache entries contain instruction
    /// facts, never authority: cached runs borrow the admitted lexical interval.
    /// Terminal faults leave that interval immediately; SYSTEM is never cached
    /// and always releases the interval before execution. Observer builds retain
    /// their original per-block validation and fetch/flush behavior.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn run_execution_loop_quiet_host_bb_generic<const PERF: bool>(
        &mut self,
        max_steps: u32,
        #[cfg(not(feature = "test-support"))]
        charge_proof: &super::call_gate::ActiveHostInstructionChargeProof,
    ) -> Result<(), String> {
        #[cfg(feature = "workload-measurement")]
        let mut execution_phase = super::workload_stage::ExecutionPhase::start();
        #[cfg(feature = "workload-measurement")]
        let track_callers = self.begin_caller_context(&execution_phase)?;
        #[cfg(feature = "mmu-flow-profile")]
        let mut profile = super::mmu_flow_profile::begin(super::mmu_flow_profile::Phase::HostLoop);
        // Observer builds retain their original fetch/flush cadence. Formal
        // Host execution has no scope instruction budget or periodic renewal.
        #[cfg(feature = "test-support")]
        const MAX_OBSERVER_SCOPE_STEPS: u8 = 64;

        #[cfg(feature = "mmu-flow-profile")]
        use super::mmu_flow_profile::{
            BbBlockSample, BbSampleSpan, BbStage, Counter, bb_sample_next, increment,
        };
        #[cfg(feature = "mmu-flow-profile")]
        increment(Counter::HostBbProfileRuns);
        #[cfg(feature = "mmu-flow-profile")]
        let (
            mut scope_ordinal,
            mut lookup_ordinal,
            mut block_ordinal,
            mut cold_ordinal,
            mut system_ordinal,
        ) = (0, 0, 0, 0, 0);
        #[cfg(feature = "mmu-flow-profile")]
        let mut scope_selected = false;
        #[cfg(feature = "mmu-flow-profile")]
        let mut boundary_ordinal = 0;

        let mut step_count = 0u32;
        #[cfg(feature = "test-support")]
        let mut scope_steps = 0u8;
        let mut pending_host_steps = 0u64;
        #[cfg(feature = "test-support")]
        let mut instruction_scope: Option<super::host_mmu::HostInstructionAccessScope> = None;
        #[cfg(not(feature = "test-support"))]
        let mut instruction_scope: Option<super::host_mmu::HostExecutionInterval> = None;
        let mut cache = HostDecodeCache::new(&self.instruction_executor);
        let mut cache_identity_tag = None;
        let mem_len = self.state.memory.logical_len();
        let full_4g = mem_len > u32::MAX as usize;

        while step_count < max_steps {
            if self.state.execution_stopped() {
                break;
            }

            #[cfg(feature = "transaction-breakdown")]
            self.observe_breakdown_pc();
            #[cfg(feature = "workload-measurement")]
            if let Some(phase) = execution_phase.as_mut() {
                if phase.observes_context() || track_callers {
                    phase.switch_to_identity(self.observed_execution_identity(track_callers));
                } else {
                    phase.switch_to(self.execution_phase());
                }
            }

            let may_continue = instruction_scope.as_ref().is_some_and(|scope| {
                #[cfg(feature = "test-support")]
                if scope_steps >= MAX_OBSERVER_SCOPE_STEPS {
                    return false;
                }
                self.state
                    .host_instruction_scope_matches_current_execution(scope)
                    && self
                        .instruction_executor
                        .host_fetch_preflight_is_valid(&self.state)
            });
            #[cfg(feature = "mmu-flow-profile")]
            if may_continue {
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::HostScopeFastSkips,
                );
            }
            if !may_continue {
                #[cfg(feature = "mmu-flow-profile")]
                let _boundary_selection = super::mmu_flow_profile::host_boundary_sampling(
                    bb_sample_next(&mut boundary_ordinal),
                );
                #[cfg(feature = "mmu-flow-profile")]
                let accounting_sample = super::mmu_flow_profile::host_boundary_probe(
                    Counter::HostLoopSegmentAccountingSamples,
                    Counter::HostLoopSegmentAccountingSampleNs,
                );
                #[cfg(feature = "mmu-flow-profile")]
                let mut close_sample = BbSampleSpan::new(
                    scope_selected && instruction_scope.is_some(),
                    BbStage::ScopeClose,
                );
                self.instruction_executor
                    .commit_deferred_host_steps::<PERF>(
                        &mut self.state,
                        &mut self.metrics,
                        &mut pending_host_steps,
                    );
                #[cfg(feature = "mmu-flow-profile")]
                drop(accounting_sample);
                #[cfg(all(feature = "mmu-flow-profile", feature = "test-support"))]
                if instruction_scope.is_some() && scope_steps >= MAX_OBSERVER_SCOPE_STEPS {
                    super::mmu_flow_profile::increment(
                        super::mmu_flow_profile::Counter::HostSegmentRollover,
                    );
                }
                #[cfg(feature = "mmu-flow-profile")]
                let close_detail = super::mmu_flow_profile::host_boundary_probe(
                    Counter::HostLoopSegmentCloseSamples,
                    Counter::HostLoopSegmentCloseSampleNs,
                );
                drop(instruction_scope.take());
                #[cfg(feature = "mmu-flow-profile")]
                drop(close_detail);
                cache_identity_tag = None;
                #[cfg(feature = "test-support")]
                {
                    scope_steps = 0;
                }
                #[cfg(feature = "mmu-flow-profile")]
                close_sample.finish();
                #[cfg(feature = "mmu-flow-profile")]
                {
                    scope_selected = bb_sample_next(&mut scope_ordinal);
                }
                #[cfg(not(feature = "test-support"))]
                let prepared_host_context = {
                    #[cfg(feature = "mmu-flow-profile")]
                    let _probe = super::mmu_flow_profile::host_boundary_probe(
                        Counter::HostLoopScopeContextSamples,
                        Counter::HostLoopScopeContextSampleNs,
                    );
                    self.state.validated_host_context_for_fetch()?
                };
                if {
                    #[cfg(feature = "mmu-flow-profile")]
                    let _sample = BbSampleSpan::new(scope_selected, BbStage::FetchPrepare);
                    #[cfg(feature = "test-support")]
                    {
                        self.instruction_executor
                            .prepare_instruction_fetch_active(&mut self.state)
                    }
                    #[cfg(not(feature = "test-support"))]
                    {
                        self.instruction_executor
                            .prepare_host_fetch_after_context_validation(&mut self.state)
                    }
                }? {
                    #[cfg(feature = "workload-measurement")]
                    self.invalidate_caller_context();
                    continue;
                }
                #[cfg(feature = "mmu-flow-profile")]
                let mut open_sample = BbSampleSpan::new(scope_selected, BbStage::ScopeOpen);
                #[cfg(feature = "mmu-flow-profile")]
                let open_detail = super::mmu_flow_profile::host_boundary_probe(
                    Counter::HostLoopScopeOpenSamples,
                    Counter::HostLoopScopeOpenSampleNs,
                );
                #[cfg(feature = "test-support")]
                {
                    instruction_scope = self.state.begin_host_instruction_scope()?;
                }
                #[cfg(not(feature = "test-support"))]
                {
                    instruction_scope = Some(
                        self.state
                            .begin_host_execution_interval_with_context(prepared_host_context)?,
                    );
                }
                #[cfg(feature = "mmu-flow-profile")]
                drop(open_detail);
                let scope = instruction_scope
                    .as_ref()
                    .ok_or("Host basic-block loop did not acquire an instruction scope")?;
                let identity = self.state.bound_host_instruction_cache_identity(scope)?;
                cache_identity_tag = Some(cache.activate(identity));
                #[cfg(feature = "mmu-flow-profile")]
                open_sample.finish();
                #[cfg(feature = "mmu-flow-profile")]
                super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostSegments);
            }

            let pc = self.state.pc;
            if (pc as usize) >= mem_len || (full_4g && pc == u32::MAX) {
                break;
            }

            let scope = instruction_scope
                .as_ref()
                .ok_or("Host basic-block loop did not acquire an instruction scope")?;
            let identity_tag = cache_identity_tag
                .ok_or("Host basic-block loop lost its instruction-cache identity")?;

            // Instrumented test-support builds must observe each real fetch.
            // Ordinary unit and product builds exercise the same cache path.
            let cached = if cfg!(feature = "test-support") {
                None
            } else {
                #[cfg(feature = "mmu-flow-profile")]
                let lookup_selected = bb_sample_next(&mut lookup_ordinal);
                #[cfg(feature = "mmu-flow-profile")]
                let _lookup_sample = super::mmu_flow_profile::sampled_probe(
                    lookup_selected,
                    Counter::HostBbLookupSamples,
                    Counter::HostBbLookupSampleNs,
                );
                #[cfg(feature = "mmu-flow-profile")]
                let _sample = BbSampleSpan::new(lookup_selected, BbStage::CacheLookup);
                #[cfg(feature = "mmu-flow-profile")]
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::HostBbCacheLookupOuterAttempts,
                );
                cache.get(identity_tag, pc)
            };
            if cached.is_some() {
                #[cfg(test)]
                if let Err(error) =
                    exit_classification_tests::inject_cached_proof_failure(self, step_count)
                {
                    #[cfg(feature = "workload-measurement")]
                    drop(execution_phase);
                    self.instruction_executor
                        .commit_deferred_host_steps::<PERF>(
                            &mut self.state,
                            &mut self.metrics,
                            &mut pending_host_steps,
                        );
                    return Err(error);
                }
                #[cfg(feature = "mmu-flow-profile")]
                let mut block_sample = BbBlockSample::new(&mut block_ordinal);
                #[cfg(not(feature = "test-support"))]
                let block_proof = {
                    #[cfg(feature = "mmu-flow-profile")]
                    let _sample = BbSampleSpan::new(block_sample.entry, BbStage::BlockProof);
                    // Admission checked this exact scope/VM once. P2 and all
                    // other terminal access paths return before another batch;
                    // no callback or table editor can run inside this interval.
                    // F-window liveness checks remain independent and intact.
                    scope.cached_block()
                };
                #[cfg(feature = "test-support")]
                let block_proof = match {
                    #[cfg(feature = "mmu-flow-profile")]
                    let _sample = BbSampleSpan::new(block_sample.entry, BbStage::BlockProof);
                    self.state.prove_bound_host_cached_block(scope)
                } {
                    Ok(proof) => proof,
                    Err(error) => {
                        #[cfg(feature = "workload-measurement")]
                        drop(execution_phase);
                        self.instruction_executor
                            .commit_deferred_host_steps::<PERF>(
                                &mut self.state,
                                &mut self.metrics,
                                &mut pending_host_steps,
                            );
                        return Err(error);
                    }
                };
                // Observers may inject executor replacement between blocks.
                // Formal execution instead borrows its entry-local capability;
                // no per-block enabled check or timing span remains there.
                #[cfg(feature = "test-support")]
                let charge_proof = match {
                    #[cfg(feature = "mmu-flow-profile")]
                    let _sample = BbSampleSpan::new(block_sample.entry, BbStage::ChargeProof);
                    self.instruction_executor
                        .prove_host_instruction_charging_active()
                } {
                    Ok(proof) => proof,
                    Err(error) => {
                        #[cfg(feature = "workload-measurement")]
                        drop(execution_phase);
                        self.instruction_executor
                            .commit_deferred_host_steps::<PERF>(
                                &mut self.state,
                                &mut self.metrics,
                                &mut pending_host_steps,
                            );
                        return Err(error);
                    }
                };
                #[cfg(feature = "test-support")]
                let charge_proof = &charge_proof;
                #[cfg(feature = "mmu-flow-profile")]
                super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostBbBlocks);

                let mut block_len = 0usize;
                #[cfg(feature = "test-support")]
                let block_limit =
                    HOST_BB_MAX_OPS.min(usize::from(MAX_OBSERVER_SCOPE_STEPS - scope_steps));
                #[cfg(not(feature = "test-support"))]
                let block_limit = HOST_BB_MAX_OPS.min((max_steps - step_count) as usize).min(
                    self.instruction_executor
                        .sequential_host_fetch_len(&self.state),
                );
                let mut block_error = None;
                while block_len < block_limit && !self.state.execution_stopped() {
                    #[cfg(feature = "test-support")]
                    if step_count >= max_steps {
                        break;
                    }
                    #[cfg(feature = "test-support")]
                    // Keep the current-PC continuation predicate. A rejected
                    // PC must leave the scope and use normal CallGate trap
                    // delivery; the block cache is never that authority.
                    if !self
                        .instruction_executor
                        .host_fetch_preflight_is_valid(&self.state)
                    {
                        break;
                    }
                    // A USER fault may enter KERNEL at the numerically next
                    // PC. The entry prefix remains valid only while the same
                    // scope execution context is active.
                    #[cfg(not(feature = "test-support"))]
                    if !self
                        .state
                        .host_instruction_scope_matches_current_execution(scope)
                    {
                        break;
                    }
                    let op_pc = self.state.pc;
                    #[cfg(feature = "mmu-flow-profile")]
                    let lookup_selected = block_sample.is_target(block_len);
                    #[cfg(feature = "mmu-flow-profile")]
                    super::mmu_flow_profile::increment(
                        super::mmu_flow_profile::Counter::HostBbCacheLookupInnerAttempts,
                    );
                    #[cfg(feature = "mmu-flow-profile")]
                    let cached_op = super::mmu_flow_profile::bb_sample_with(
                        lookup_selected,
                        BbStage::CacheLookup,
                        || cache.get(identity_tag, op_pc),
                    );
                    #[cfg(not(feature = "mmu-flow-profile"))]
                    let cached_op = cache.get(identity_tag, op_pc);
                    let Some(op) = cached_op else {
                        break;
                    };
                    #[cfg(feature = "transaction-breakdown")]
                    if block_len != 0 {
                        self.observe_breakdown_pc();
                    }
                    // The cache stores decode facts only. E06 follows each
                    // executed PC and call edge, never speculative block fill.
                    #[cfg(feature = "workload-measurement")]
                    if block_len != 0 {
                        if let Some(phase) = execution_phase.as_mut() {
                            if phase.observes_context() || track_callers {
                                phase.switch_to_identity(
                                    self.observed_execution_identity(track_callers),
                                );
                            } else {
                                phase.switch_to(self.execution_phase());
                            }
                        }
                    }
                    #[cfg(feature = "workload-measurement")]
                    let instruction = op.prepared.instruction();
                    #[cfg(feature = "workload-measurement")]
                    let caller_step = track_callers.then(|| {
                        self.caller_before_instruction(instruction, op.prepared.is_compressed())
                    });
                    #[cfg(feature = "mmu-flow-profile")]
                    super::mmu_flow_profile::increment(
                        super::mmu_flow_profile::Counter::HostBbCacheHits,
                    );
                    #[cfg(feature = "mmu-flow-profile")]
                    let selected_instruction = block_sample.take_target(block_len);
                    #[cfg(feature = "mmu-flow-profile")]
                    let execution = if selected_instruction {
                        self.instruction_executor
                            .execute_instruction_after_cached_block_profiled::<PERF>(
                                &op.prepared,
                                &mut self.state,
                                &mut self.metrics,
                                &block_proof,
                                charge_proof,
                                &mut pending_host_steps,
                            )
                    } else {
                        self.instruction_executor
                            .execute_instruction_after_cached_block_deferred::<PERF>(
                                &op.prepared,
                                &mut self.state,
                                &mut self.metrics,
                                &block_proof,
                                charge_proof,
                                &mut pending_host_steps,
                            )
                    };
                    #[cfg(not(feature = "mmu-flow-profile"))]
                    let execution = self
                        .instruction_executor
                        .execute_instruction_after_cached_block_deferred::<PERF>(
                            &op.prepared,
                            &mut self.state,
                            &mut self.metrics,
                            &block_proof,
                            charge_proof,
                            &mut pending_host_steps,
                        );
                    #[cfg(feature = "workload-measurement")]
                    if let Some(step) = caller_step {
                        self.caller_after_instruction(step, execution.is_ok(), instruction);
                    }
                    if let Err(error) = execution {
                        block_error = Some(with_pc_context(error, op_pc));
                        break;
                    }
                    #[cfg(feature = "mmu-flow-profile")]
                    super::mmu_flow_profile::increment(
                        super::mmu_flow_profile::Counter::HostRetiredSteps,
                    );
                    #[cfg(feature = "mmu-flow-profile")]
                    let ends_block = super::mmu_flow_profile::bb_sample_with(
                        selected_instruction,
                        BbStage::Retire,
                        || {
                            step_count += 1;
                            #[cfg(feature = "test-support")]
                            {
                                scope_steps += 1;
                            }
                            block_len += 1;
                            let sequential_pc =
                                op_pc.wrapping_add(if op.prepared.is_compressed() { 2 } else { 4 });
                            op.prepared.ends_block() || self.state.pc != sequential_pc
                        },
                    );
                    #[cfg(not(feature = "mmu-flow-profile"))]
                    let ends_block = {
                        step_count += 1;
                        #[cfg(feature = "test-support")]
                        {
                            scope_steps += 1;
                        }
                        block_len += 1;
                        let sequential_pc =
                            op_pc.wrapping_add(if op.prepared.is_compressed() { 2 } else { 4 });
                        op.prepared.ends_block() || self.state.pc != sequential_pc
                    };
                    if ends_block {
                        break;
                    }
                }
                if let Some(error) = block_error {
                    #[cfg(feature = "workload-measurement")]
                    drop(execution_phase);
                    self.instruction_executor
                        .commit_deferred_host_steps::<PERF>(
                            &mut self.state,
                            &mut self.metrics,
                            &mut pending_host_steps,
                        );
                    return Err(error);
                }
                continue;
            }

            #[cfg(feature = "mmu-flow-profile")]
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostBbCacheMisses);
            #[cfg(feature = "mmu-flow-profile")]
            super::mmu_flow_profile::increment(
                super::mmu_flow_profile::Counter::HostBbFetchCurrentAttempts,
            );
            #[cfg(feature = "mmu-flow-profile")]
            let cold_selected = bb_sample_next(&mut cold_ordinal);
            #[cfg(feature = "mmu-flow-profile")]
            let cold_fill_sample = super::mmu_flow_profile::sampled_probe(
                cold_selected,
                Counter::HostBbColdFillSamples,
                Counter::HostBbColdFillSampleNs,
            );
            let fetched = {
                #[cfg(feature = "mmu-flow-profile")]
                let _sample = BbSampleSpan::new(cold_selected, BbStage::ColdFetch);
                self.fetch_instruction_after_gate_bound(scope)
            };
            let (instruction, is_compressed) = match fetched {
                Ok(result) => result,
                Err(error) => {
                    #[cfg(feature = "workload-measurement")]
                    self.invalidate_caller_context();
                    self.instruction_executor
                        .commit_deferred_host_steps::<PERF>(
                            &mut self.state,
                            &mut self.metrics,
                            &mut pending_host_steps,
                        );
                    #[cfg(feature = "mmu-flow-profile")]
                    super::mmu_flow_profile::increment(
                        super::mmu_flow_profile::Counter::HostSegmentFetchFaults,
                    );
                    drop(instruction_scope.take());
                    cache_identity_tag = None;
                    #[cfg(feature = "test-support")]
                    {
                        scope_steps = 0;
                    }
                    if self
                        .instruction_executor
                        .handle_instruction_fetch_error(&mut self.state, error)?
                    {
                        continue;
                    }
                    unreachable!("formal fetch errors are handled above");
                }
            };
            if instruction == 0 && !self.instruction_executor.call_gate_enabled() {
                break;
            }

            let system_instruction = instruction & 0x7f == 0x73;
            #[cfg(feature = "workload-measurement")]
            let caller_step;
            let execution;
            if system_instruction {
                #[cfg(feature = "mmu-flow-profile")]
                drop(cold_fill_sample);
                #[cfg(feature = "mmu-flow-profile")]
                let _sample =
                    BbSampleSpan::new(bb_sample_next(&mut system_ordinal), BbStage::System);
                self.instruction_executor
                    .commit_deferred_host_steps::<PERF>(
                        &mut self.state,
                        &mut self.metrics,
                        &mut pending_host_steps,
                    );
                #[cfg(feature = "mmu-flow-profile")]
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::HostSegmentSystemDrops,
                );
                drop(instruction_scope.take());
                cache_identity_tag = None;
                #[cfg(feature = "test-support")]
                {
                    scope_steps = 0;
                }
                #[cfg(feature = "workload-measurement")]
                {
                    caller_step = track_callers
                        .then(|| self.caller_before_instruction(instruction, is_compressed));
                }
                execution = self
                    .instruction_executor
                    .execute_instruction_active::<PERF>(
                        instruction,
                        &mut self.state,
                        &mut self.metrics,
                        is_compressed,
                    );
            } else {
                #[cfg(feature = "test-support")]
                {
                    #[cfg(feature = "mmu-flow-profile")]
                    drop(cold_fill_sample);
                    let proof = self.state.prove_bound_host_instruction_fetch(scope, pc)?;
                    self.instruction_executor
                        .commit_deferred_host_steps::<PERF>(
                            &mut self.state,
                            &mut self.metrics,
                            &mut pending_host_steps,
                        );
                    {
                        self.state.apply_kernel_state_fault()?;
                        self.state.observe_kernel_watchpoint();
                    }
                    #[cfg(feature = "workload-measurement")]
                    {
                        caller_step = track_callers
                            .then(|| self.caller_before_instruction(instruction, is_compressed));
                    }
                    execution = self
                        .instruction_executor
                        .execute_instruction_after_bound_fetch_deferred::<PERF>(
                            instruction,
                            &mut self.state,
                            &mut self.metrics,
                            is_compressed,
                            &proof,
                            &mut pending_host_steps,
                        );
                }
                #[cfg(not(feature = "test-support"))]
                {
                    let prepared = {
                        #[cfg(feature = "mmu-flow-profile")]
                        let _sample = BbSampleSpan::new(cold_selected, BbStage::ColdDecode);
                        self.instruction_executor
                            .prepare_host_cached_instruction(instruction, is_compressed)
                    };
                    #[cfg(feature = "mmu-flow-profile")]
                    let mut insert_sample = BbSampleSpan::new(cold_selected, BbStage::ColdInsert);
                    cache.insert(HostDecodedOp {
                        key: CacheLookupKey::new(identity_tag, pc),
                        prepared,
                    });
                    #[cfg(feature = "mmu-flow-profile")]
                    insert_sample.finish();

                    // Fill the remaining straight-line block now, rather than
                    // requiring one complete interpreter trip per PC before the
                    // cache can become useful. Only GuestAccess may defer fault
                    // delivery until the PC is reached. Terminal environment or
                    // Kernel failures must not return to cached execution.
                    let mut assembled = 1usize;
                    let mut next_pc = pc.wrapping_add(if is_compressed { 2 } else { 4 });
                    while assembled < HOST_BB_MAX_OPS && !prepared.ends_block() {
                        if !self
                            .instruction_executor
                            .host_fetch_pc_preflight_is_valid(&self.state, next_pc)
                        {
                            break;
                        }
                        #[cfg(feature = "mmu-flow-profile")]
                        {
                            super::mmu_flow_profile::increment(
                                super::mmu_flow_profile::Counter::HostBbCacheLookupLookaheadAttempts,
                            );
                            // This diagnostic-only peek must not inflate the
                            // count of lookups performed by the product loop.
                            if cache.slots[HostDecodeCache::index(next_pc)].key
                                == CacheLookupKey::new(identity_tag, next_pc)
                            {
                                super::mmu_flow_profile::increment(
                                    super::mmu_flow_profile::Counter::HostBbLookaheadExistingRefetches,
                                );
                            }
                        }
                        #[cfg(feature = "mmu-flow-profile")]
                        super::mmu_flow_profile::increment(
                            super::mmu_flow_profile::Counter::HostBbFetchLookaheadAttempts,
                        );
                        let next_fetch = {
                            #[cfg(feature = "mmu-flow-profile")]
                            let _sample =
                                BbSampleSpan::new(cold_selected, BbStage::ColdLookaheadFetch);
                            #[cfg(test)]
                            let injected =
                                exit_classification_tests::inject_lookahead_failure(self, next_pc);
                            #[cfg(test)]
                            match injected {
                                Some(fault) => Err(fault),
                                None => self.state.fetch_instruction_at_bound(scope, next_pc, pc),
                            }
                            #[cfg(not(test))]
                            self.state.fetch_instruction_at_bound(scope, next_pc, pc)
                        };
                        let (next_instruction, next_compressed) = match next_fetch {
                            Ok(word) => word,
                            Err(fault) if !fault.is_terminal() => break,
                            Err(fault) => {
                                #[cfg(feature = "workload-measurement")]
                                drop(execution_phase);
                                self.instruction_executor
                                    .commit_deferred_host_steps::<PERF>(
                                        &mut self.state,
                                        &mut self.metrics,
                                        &mut pending_host_steps,
                                    );
                                drop(instruction_scope.take());
                                return Err(with_pc_context(fault.into_detail(), pc));
                            }
                        };
                        // SYSTEM always executes after dropping the lexical scope;
                        // it is a block boundary but never a cache entry.
                        if next_instruction & 0x7f == 0x73 {
                            break;
                        }
                        let next_prepared = {
                            #[cfg(feature = "mmu-flow-profile")]
                            let _sample = BbSampleSpan::new(cold_selected, BbStage::ColdDecode);
                            self.instruction_executor
                                .prepare_host_cached_instruction(next_instruction, next_compressed)
                        };
                        #[cfg(feature = "mmu-flow-profile")]
                        let mut insert_sample =
                            BbSampleSpan::new(cold_selected, BbStage::ColdInsert);
                        cache.insert(HostDecodedOp {
                            key: CacheLookupKey::new(identity_tag, next_pc),
                            prepared: next_prepared,
                        });
                        #[cfg(feature = "mmu-flow-profile")]
                        insert_sample.finish();
                        assembled += 1;
                        if next_prepared.ends_block() {
                            break;
                        }
                        next_pc = next_pc.wrapping_add(if next_compressed { 2 } else { 4 });
                    }
                    // The freshly assembled block is executed on the next loop
                    // trip under the admitted interval capability. No Guest step
                    // has retired yet.
                    continue;
                }
            }
            #[cfg(feature = "workload-measurement")]
            if let Some(step) = caller_step {
                self.caller_after_instruction(step, execution.is_ok(), instruction);
            }
            if let Err(error) = execution {
                #[cfg(feature = "workload-measurement")]
                drop(execution_phase);
                self.instruction_executor
                    .commit_deferred_host_steps::<PERF>(
                        &mut self.state,
                        &mut self.metrics,
                        &mut pending_host_steps,
                    );
                return Err(with_pc_context(error, pc));
            }
            #[cfg(feature = "mmu-flow-profile")]
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostRetiredSteps);
            step_count += 1;
            #[cfg(feature = "test-support")]
            if instruction_scope.is_some() {
                scope_steps += 1;
            }
        }

        #[cfg(feature = "workload-measurement")]
        drop(execution_phase);
        self.instruction_executor
            .commit_deferred_host_steps::<PERF>(
                &mut self.state,
                &mut self.metrics,
                &mut pending_host_steps,
            );
        if step_count >= max_steps && self.state.exit_code.is_none() {
            eprintln!(
                "Warning: Execution stopped at step limit ({max_steps} steps). Program may not have completed."
            );
        }
        #[cfg(feature = "mmu-flow-profile")]
        profile.finish(true);
        Ok(())
    }

    fn run_formal_specialized_quiet(&mut self, max_steps: u32) -> Result<(), String> {
        self.instruction_executor.ensure_execution_ready()?;
        if self.instruction_executor.is_performance_optimized() {
            return Err("formal loop cannot use a performance-only executor".to_owned());
        }
        if self.state.execution_stopped() {
            return Ok(());
        }
        if !self.state.preserve_guest_sp {
            self.state.set_register(2, 0x8000000);
        }

        // The strategy is immutable during a run. Specialize metrics only;
        // both variants retain the complete formal instruction pipeline.
        if self.instruction_executor.uses_performance_metrics() {
            self.run_execution_loop_quiet_generic::<true>(max_steps)
        } else {
            self.run_execution_loop_quiet_generic::<false>(max_steps)
        }
    }

    fn run_execution_loop_quiet_generic<const PERF: bool>(
        &mut self,
        max_steps: u32,
    ) -> Result<(), String> {
        self.run_formal_loop::<_, PERF, true>(max_steps, true, |_| Ok(()))
    }

    #[cfg(test)]
    #[inline(always)]
    fn fetch_software_instruction_after_gate(&self) -> Result<(u32, bool), String> {
        self.fetch_software_instruction_after_gate_inner(None)
    }

    #[inline(always)]
    fn fetch_prepared_software_instruction_after_gate(
        &self,
        prepared: super::call_gate::PreparedSoftwareFetch,
    ) -> Result<(u32, bool), String> {
        self.fetch_software_instruction_after_gate_inner(Some(prepared))
    }

    #[inline(always)]
    fn fetch_software_instruction_after_gate_inner(
        &self,
        prepared: Option<super::call_gate::PreparedSoftwareFetch>,
    ) -> Result<(u32, bool), String> {
        #[cfg(feature = "test-support")]
        if let Some(context) = self.state.test_support()
            && context.controller().instruction_fault_armed()
            && self
                .state
                .private_state()
                .is_some_and(|s| s.mode() == super::call_gate::ExecutionMode::User)
        {
            use super::test_support::{TxPlaneFaultPoint, TxPlaneObservationKind};
            let (original, _) = self.state.fetch_instruction()?;
            let view = self.state.private_state().unwrap().active_memory_view();
            let owner = self
                .state
                .memory_views
                .resolve_view(view)
                .ok_or("missing USER view")?
                .owner_slot;
            if context
                .controller()
                .take_fault_for_owner(TxPlaneFaultPoint::UserInstructionCorrupted, Some(owner))
            {
                let mut event = context.event(TxPlaneObservationKind::FaultInjected);
                event.fault_point = Some(TxPlaneFaultPoint::UserInstructionCorrupted);
                event.owner_slot = Some(owner);
                event.memory_view = Some(view);
                event.pc = Some(self.state.pc);
                event.checkpoint_a0 = Some(original);
                event.checkpoint_a1 = Some(u32::MAX);
                context.record(event);
                return Ok((u32::MAX, false));
            }
        }
        let physical = match prepared {
            Some(prepared) => Some(prepared.physical_for(&self.state)?),
            None => self
                .instruction_executor
                .validated_fetch_physical(&self.state),
        };
        if let Some(physical) = physical {
            let word = self.state.memory.load_instruction_word(physical)?;
            return Ok(if word & 3 != 3 {
                (word & 0xffff, true)
            } else {
                (word, false)
            });
        }
        self.state.fetch_instruction()
    }

    #[inline(always)]
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn fetch_instruction_after_gate(&self) -> AccessOutcome<(u32, bool)> {
        self.fetch_instruction_after_gate_inner(None)
    }

    #[inline(always)]
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn fetch_instruction_after_gate_bound(
        &self,
        scope: &super::host_mmu::HostInstructionAccessScope,
    ) -> AccessOutcome<(u32, bool)> {
        self.fetch_instruction_after_gate_inner(Some(scope))
    }

    #[inline(always)]
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn fetch_instruction_after_gate_inner(
        &self,
        scope: Option<&super::host_mmu::HostInstructionAccessScope>,
    ) -> AccessOutcome<(u32, bool)> {
        #[cfg(feature = "test-support")]
        if let Some(context) = self.state.test_support()
            && context.controller().instruction_fault_armed()
            && self
                .state
                .private_state()
                .is_some_and(|s| s.mode() == super::call_gate::ExecutionMode::User)
        {
            use super::test_support::{TxPlaneFaultPoint, TxPlaneObservationKind};
            // Permission checks precede the one-shot fault; the ordinary
            // decoder, TrapRecord and Kernel abort path still execute.
            let (original, _) = self
                .state
                .fetch_instruction()
                .map_err(AccessFault::from_legacy)?;
            let view = self.state.private_state().unwrap().active_memory_view();
            let owner = self
                .state
                .memory_views
                .resolve_view(view)
                .ok_or_else(|| AccessFault::from_legacy("missing USER view".to_owned()))?
                .owner_slot;
            if context
                .controller()
                .take_fault_for_owner(TxPlaneFaultPoint::UserInstructionCorrupted, Some(owner))
            {
                let mut event = context.event(TxPlaneObservationKind::FaultInjected);
                event.fault_point = Some(TxPlaneFaultPoint::UserInstructionCorrupted);
                event.owner_slot = Some(owner);
                event.memory_view = Some(view);
                event.pc = Some(self.state.pc);
                event.checkpoint_a0 = Some(original);
                event.checkpoint_a1 = Some(u32::MAX);
                context.record(event);
                return Ok((u32::MAX, false));
            }
        }
        if !self.state.requires_host_memory_routing()
            && let Some(physical) = self
                .instruction_executor
                .validated_fetch_physical(&self.state)
        {
            #[cfg(feature = "mmu-flow-profile")]
            {
                super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::Fetches);
                super::mmu_flow_profile::increment_by(
                    super::mmu_flow_profile::Counter::ScalarBytes,
                    4,
                );
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::SoftwareRoutes,
                );
            }
            let word = self
                .state
                .memory
                .load_instruction_word(physical)
                .map_err(AccessFault::from_legacy)?;
            if (word & 0x3) != 0x3 {
                return Ok((word & 0xFFFF, true));
            }
            return Ok((word, false));
        }
        if let Some(scope) = scope {
            self.state.fetch_instruction_at_bound(
                scope,
                self.state.pc,
                self.state.fetch_source_pc(),
            )
        } else {
            self.state
                .fetch_instruction_at(self.state.pc, self.state.fetch_source_pc())
        }
    }

    // Keep lifecycle regression coverage for the candidate that regressed in measurements. Production execution
    // uses the established path.
    #[cfg(any(test, feature = "software-fetch-cache"))]
    #[inline(always)]
    fn fetch_instruction_after_gate_cached(
        &self,
        cache: &mut SharedFetchPageCache,
    ) -> Result<(u32, bool), String> {
        if let Some(physical) = self
            .instruction_executor
            .validated_fetch_physical(&self.state)
        {
            let word = self
                .state
                .memory
                .load_instruction_word_cached(physical, cache)?;
            if (word & 0x3) != 0x3 {
                return Ok((word & 0xFFFF, true));
            }
            return Ok((word, false));
        }
        self.state.fetch_instruction()
    }

    /// Dense + PerformanceOptimized hot loop: direct fetch, no String on the common path,
    /// metrics counted once at the end of the timed window.
    fn run_dense_perf_loop(&mut self, max_steps: u32) -> Result<(), String> {
        #[cfg(feature = "workload-measurement")]
        if super::workload_stage::phase_enabled() {
            return Err("execution-phase timing is unsupported by performance-only loops".into());
        }
        let mem_len = self.state.memory.logical_len();
        let mem_ptr = self
            .state
            .memory
            .dense_ptr()
            .ok_or_else(|| "dense perf loop requires dense memory".to_string())?;

        let mut steps = 0u32;

        while steps < max_steps {
            if self.state.execution_stopped() {
                break;
            }

            let pc = self.state.pc as usize;
            if pc + 4 > mem_len {
                break;
            }

            // SAFETY: pc+4 <= mem_len; mem_ptr points at the dense Vec for this state.
            let instr = unsafe {
                let p = mem_ptr.add(pc);
                u32::from_le_bytes([*p, *p.add(1), *p.add(2), *p.add(3)])
            };

            if instr == 0 {
                break;
            }
            if (instr & 0x3) != 0x3 {
                return Err(format!(
                    "Unsupported compressed instruction 0x{:04X} at PC=0x{:08X}",
                    instr & 0xFFFF,
                    self.state.pc
                ));
            }

            steps += 1;
            let opcode = instr & 0x7F;
            match opcode {
                0x13 if fast_op_imm_encoding_is_valid(instr) => {
                    fast_op_imm(instr, &mut self.state.registers, &mut self.state.pc)
                }
                0x33 => {
                    if !fast_op_reg(instr, &mut self.state.registers, &mut self.state.pc) {
                        return Err(format!(
                            "Unsupported OP instruction 0x{instr:08X} at PC=0x{:08X}",
                            self.state.pc
                        ));
                    }
                }
                0x63 => fast_branch(instr, &mut self.state.registers, &mut self.state.pc),
                0x6F => fast_jal(instr, &mut self.state.registers, &mut self.state.pc),
                0x67 => fast_jalr(instr, &mut self.state.registers, &mut self.state.pc),
                0x37 => fast_lui(instr, &mut self.state.registers, &mut self.state.pc),
                0x17 => fast_auipc(instr, &mut self.state.registers, &mut self.state.pc),
                0x03 => {
                    // Rare on fib bench; reuse full load path without double-counting metrics.
                    self.instruction_executor
                        .execute_load_for_fast(instr, &mut self.state)?;
                }
                0x23 => {
                    self.instruction_executor
                        .execute_store_for_fast(instr, &mut self.state)?;
                }
                0x0F if ((instr >> 12) & 0x7) == 0 => {
                    self.state.pc = self.state.pc.wrapping_add(4);
                }
                0x73 => {
                    if !fast_system(
                        instr,
                        &mut self.instruction_executor,
                        &mut self.state,
                        &mut self.metrics,
                    )? {
                        break;
                    }
                }
                _ => {
                    // Fallback: full executor (also bumps perf metrics — compensate below).
                    let before = self.metrics.performance.base.instructions_executed;
                    let pc = self.state.pc;
                    self.execute_instruction(instr, false)
                        .map_err(|error| with_pc_context(error, pc))?;
                    // execute_instruction already counted 1; we also count in `steps`.
                    // Leave metrics as: we'll set absolute from `steps` at end, so undo the bump.
                    let _ = before;
                    self.metrics.performance.base.instructions_executed = self
                        .metrics
                        .performance
                        .base
                        .instructions_executed
                        .saturating_sub(1);
                    self.metrics.performance.base.cycles_used =
                        self.metrics.performance.base.cycles_used.saturating_sub(1);
                }
            }
        }

        self.metrics.performance.base.instructions_executed += u64::from(steps);
        self.metrics.performance.base.cycles_used += u64::from(steps);

        if steps >= max_steps && self.state.exit_code.is_none() {
            eprintln!(
                "Warning: Execution stopped at step limit ({max_steps} steps). Program may not have completed."
            );
        }
        Ok(())
    }

    /// Sparse + PerformanceOptimized: multi-page I-TLB, sticky D-TLB, fast dispatch.
    ///
    /// Page `Box` heap addresses are stable, so data stores do not drop the I-TLB.
    /// SoftTrap page hops reuse the multi-entry I-TLB; slot 0 is pinned to `mtvec`
    /// after the first trap. RVC is out of scope for this path (Pool No-C).
    ///
    /// With `RISCV_ITEXT=1` and [`Self::maybe_build_itext`], I-fetch uses a separate
    /// contiguous-window path (challenger; currently slower on Pool-Micro).
    fn run_sparse_perf_loop(&mut self, max_steps: u32) -> Result<(), String> {
        if self.itext.is_some() {
            // ITEXT challenger was slower; keep gate but reuse pages semantics if map present.
            self.run_sparse_perf_loop_pages(max_steps)
        } else {
            self.run_sparse_perf_loop_pages(max_steps)
        }
    }

    fn run_sparse_perf_loop_pages(&mut self, max_steps: u32) -> Result<(), String> {
        #[cfg(feature = "workload-measurement")]
        if super::workload_stage::phase_enabled() {
            return Err("execution-phase timing is unsupported by performance-only loops".into());
        }
        let mem_len = self.state.memory.logical_len();
        let full_4g = mem_len > u32::MAX as usize;
        let mut steps = 0u32;

        static ZERO_PAGE: [u8; GuestMemory::PAGE_SIZE] = [0u8; GuestMemory::PAGE_SIZE];
        const N_ITLB: usize = 8;
        let mut itlb_page = [u32::MAX; N_ITLB];
        let mut itlb_ptr = [ZERO_PAGE.as_ptr(); N_ITLB];
        // Slot 0 reserved for mtvec once SoftTrap has fired; victims cycle 1..7.
        let mut itlb_i = 1usize;
        let mut mtvec_pinned = false;
        let mut icache_page: u32 = u32::MAX;
        let mut icache_ptr: *const u8 = ZERO_PAGE.as_ptr();

        const N_DTLB: usize = 16;
        let mut dtlb_page = [u32::MAX; N_DTLB];
        let mut dtlb_ptr = [std::ptr::null_mut::<u8>(); N_DTLB];
        let mut dtlb_i = 0usize;
        let mut d_hot_page = u32::MAX;
        let mut d_hot_ptr = std::ptr::null_mut::<u8>();
        // Per-entry translation authorization generation.  Unlike the view
        // execution epoch, it changes when an existing mapping is revoked or
        // its permissions change. Zero means cache reuse is disabled.
        let mut dtlb_epoch = [0u64; N_DTLB];
        let mut d_hot_epoch = 0u64;
        // Mapping/projection changes occur through HCALL and leave this loop;
        // if its monotonic generation ever exhausts, use zero to disable the
        // local DTLB rather than reuse a stale authorization.
        let current_epoch = self.state.memory_views.access_revision();

        // Hard-wire x0 so `reg_get` can omit the zero check on the ALU hot path.
        self.state.registers[0] = 0;
        let mut regs = self.state.registers;
        let mut pc = self.state.pc;

        'outer: while steps < max_steps {
            // Full 4 GiB Pool: halt via exit_code / instr==0, not a per-step bounds check.
            if !full_4g && (pc as usize) >= mem_len {
                break;
            }

            let page = pc >> 12;
            if page != icache_page {
                icache_page = page;
                let slot = tlb_find(&itlb_page, page);
                if slot != usize::MAX {
                    icache_ptr = itlb_ptr[slot];
                } else {
                    let p = self
                        .state
                        .memory
                        .sparse_page_ptr(page)
                        .unwrap_or(ZERO_PAGE.as_ptr());
                    let slot = itlb_i;
                    itlb_page[slot] = page;
                    itlb_ptr[slot] = p;
                    itlb_i = if itlb_i >= N_ITLB - 1 { 1 } else { itlb_i + 1 };
                    icache_ptr = p;
                }
            }

            // Same-page inner loop: reuse I-page pointer until SoftTrap/branch leaves.
            let words = icache_ptr as *const u32;
            let mut word_idx = ((pc as usize) >> 2) & 0x3FF;

            loop {
                if steps >= max_steps {
                    break 'outer;
                }
                // SAFETY: 4KiB-aligned page; word_idx in 0..1024.
                let instr = unsafe { *words.add(word_idx) };
                if instr == 0 {
                    break 'outer;
                }

                steps += 1;
                let pc_before = pc;

                // Full frequency-ordered if/else cascade (no opcode jump-table): OP → OP-IMM →
                // LOAD → STORE → BRANCH → SYSTEM → JAL/JALR/LUI/AUIPC/FENCE → slow.
                let op = instr & 0x7F;
                if op == 0x13 && !fast_op_imm_encoding_is_valid(instr) {
                    // Malformed shift-immediate encodings must use the strict
                    // architectural decoder. The fast helpers intentionally
                    // omit reserved-bit checks on valid hot-path instructions.
                    self.state.registers = regs;
                    self.state.pc = pc;
                    self.execute_instruction(instr, false)
                        .map_err(|error| with_pc_context(error, pc_before))?;
                    regs = self.state.registers;
                    pc = self.state.pc;
                    self.metrics.performance.base.instructions_executed = self
                        .metrics
                        .performance
                        .base
                        .instructions_executed
                        .saturating_sub(1);
                    self.metrics.performance.base.cycles_used =
                        self.metrics.performance.base.cycles_used.saturating_sub(1);
                    if pc >> 12 != icache_page {
                        break;
                    }
                } else if op == 0x33 {
                    // Inline ADD (dominant) before general OP fuse helper.
                    let funct3 = (instr >> 12) & 0x7;
                    let funct7 = (instr >> 25) & 0x7F;
                    if funct3 == 0x0 && funct7 == 0x00 {
                        let rd = ((instr >> 7) & 0x1F) as usize;
                        let rs1 = ((instr >> 15) & 0x1F) as usize;
                        let rs2 = ((instr >> 20) & 0x1F) as usize;
                        pc = pc.wrapping_add(4);
                        if rd != 0 {
                            regs[rd] = regs[rs1].wrapping_add(regs[rs2]);
                        }
                        let next_idx = word_idx + 1;
                        if next_idx < 1024 {
                            let ninstr = unsafe { *words.add(next_idx) };
                            if ninstr & 0x7F == 0x33
                                && ((ninstr >> 12) & 0x7) == 0
                                && ((ninstr >> 25) & 0x7F) == 0
                            {
                                fast_exec_add(ninstr, &mut regs, &mut pc);
                                steps += 1;
                            }
                        }
                    } else {
                        match fast_op_reg_fuse(instr, &mut regs, &mut pc, words, word_idx, 1024) {
                            Some(n) => {
                                if n == 2 {
                                    steps += 1;
                                }
                            }
                            None => {
                                return Err(format!(
                                    "Unsupported OP instruction 0x{instr:08X} at PC=0x{pc_before:08X}"
                                ));
                            }
                        }
                    }
                } else if op == 0x13 {
                    // Peel dominant ADDI/SLLI (+ LI/MV) before the general OP-IMM helper.
                    let funct3 = (instr >> 12) & 0x7;
                    if funct3 == 0x0 || funct3 == 0x1 {
                        let rd = ((instr >> 7) & 0x1F) as usize;
                        let rs1 = ((instr >> 15) & 0x1F) as usize;
                        if funct3 == 0x0 {
                            let imm = ((instr as i32) >> 20) as u32;
                            pc = pc.wrapping_add(4);
                            if rd != 0 {
                                regs[rd] = if rs1 == 0 {
                                    imm
                                } else if imm == 0 {
                                    regs[rs1]
                                } else {
                                    regs[rs1].wrapping_add(imm)
                                };
                            }
                        } else {
                            let shamt = (instr >> 20) & 0x1F;
                            pc = pc.wrapping_add(4);
                            if rd != 0 {
                                regs[rd] = regs[rs1] << shamt;
                            }
                        }
                        let next_idx = word_idx + 1;
                        if next_idx < 1024 {
                            let ninstr = unsafe { *words.add(next_idx) };
                            if ninstr & 0x7F == 0x33
                                && ((ninstr >> 12) & 0x7) == 0
                                && ((ninstr >> 25) & 0x7F) == 0
                            {
                                fast_exec_add(ninstr, &mut regs, &mut pc);
                                steps += 1;
                            } else if ninstr & 0x7F == 0x13 && fast_op_imm_encoding_is_valid(ninstr)
                            {
                                fast_op_imm(ninstr, &mut regs, &mut pc);
                                steps += 1;
                            }
                        }
                    } else {
                        let n = fast_op_imm_fuse(instr, &mut regs, &mut pc, words, word_idx, 1024);
                        if n > 1 {
                            steps += n - 1;
                        }
                    }
                } else if op == 0x03 {
                    // Peel aligned LW (dominant load) before the general helper.
                    let funct3 = (instr >> 12) & 0x7;
                    if funct3 == 0x2 {
                        let rd = ((instr >> 7) & 0x1F) as usize;
                        let rs1 = ((instr >> 15) & 0x1F) as usize;
                        let imm = ((instr as i32) >> 20) as u32;
                        let addr = regs[rs1].wrapping_add(imm);
                        if (addr & 3) == 0 {
                            let page = addr >> 12;
                            let off = (addr as usize) & (GuestMemory::PAGE_SIZE - 1);
                            let page_ptr = if page == d_hot_page
                                && !d_hot_ptr.is_null()
                                && d_hot_epoch == current_epoch
                            {
                                d_hot_ptr
                            } else {
                                dtlb_resolve(
                                    &mut self.state.memory,
                                    &mut dtlb_page,
                                    &mut dtlb_ptr,
                                    &mut dtlb_i,
                                    &mut d_hot_page,
                                    &mut d_hot_ptr,
                                    &mut dtlb_epoch,
                                    &mut d_hot_epoch,
                                    page,
                                    ZERO_PAGE.as_ptr(),
                                    false,
                                    current_epoch,
                                )
                                .unwrap()
                            } as *const u8;
                            let value = unsafe { (page_ptr.add(off) as *const u32).read() };
                            pc = pc.wrapping_add(4);
                            if rd != 0 {
                                regs[rd] = value;
                            }
                        } else if !sparse_fast_load(
                            instr,
                            &mut regs,
                            &mut pc,
                            &mut self.state.memory,
                            &mut dtlb_page,
                            &mut dtlb_ptr,
                            &mut dtlb_i,
                            &mut d_hot_page,
                            &mut d_hot_ptr,
                            &mut dtlb_epoch,
                            &mut d_hot_epoch,
                            ZERO_PAGE.as_ptr(),
                            current_epoch,
                        ) {
                            self.state.registers = regs;
                            self.state.pc = pc;
                            self.instruction_executor
                                .execute_load_for_fast(instr, &mut self.state)?;
                            regs = self.state.registers;
                            pc = self.state.pc;
                        }
                    } else if !sparse_fast_load(
                        instr,
                        &mut regs,
                        &mut pc,
                        &mut self.state.memory,
                        &mut dtlb_page,
                        &mut dtlb_ptr,
                        &mut dtlb_i,
                        &mut d_hot_page,
                        &mut d_hot_ptr,
                        &mut dtlb_epoch,
                        &mut d_hot_epoch,
                        ZERO_PAGE.as_ptr(),
                        current_epoch,
                    ) {
                        self.state.registers = regs;
                        self.state.pc = pc;
                        self.instruction_executor
                            .execute_load_for_fast(instr, &mut self.state)?;
                        regs = self.state.registers;
                        pc = self.state.pc;
                    }
                } else if op == 0x23 {
                    // DTLB pointers are valid for loads only. Stores always use
                    // the authoritative path so view/epoch validation, whole-range
                    // atomicity and post-store evidence stay identical.
                    self.state.registers = regs;
                    self.state.pc = pc;
                    self.instruction_executor
                        .execute_store_for_fast(instr, &mut self.state)?;
                    regs = self.state.registers;
                    pc = self.state.pc;
                } else if op == 0x63 {
                    // Peel BEQ/BNE (dominant Pool branches).
                    let funct3 = (instr >> 12) & 0x7;
                    if funct3 <= 1 {
                        let rs1 = ((instr >> 15) & 0x1F) as usize;
                        let rs2 = ((instr >> 20) & 0x1F) as usize;
                        let b12 = (instr >> 31) & 1;
                        let b11 = (instr >> 7) & 1;
                        let b10_5 = (instr >> 25) & 0x3F;
                        let b4_1 = (instr >> 8) & 0xF;
                        let raw = (b12 << 12) | (b11 << 11) | (b10_5 << 5) | (b4_1 << 1);
                        let imm = ((raw as i32) << 19 >> 19) as u32;
                        let take = if funct3 == 0 {
                            regs[rs1] == regs[rs2]
                        } else {
                            regs[rs1] != regs[rs2]
                        };
                        pc = if take {
                            pc.wrapping_add(imm)
                        } else {
                            pc.wrapping_add(4)
                        };
                    } else {
                        fast_branch(instr, &mut regs, &mut pc);
                    }
                } else if op == 0x73 {
                    self.state.registers = regs;
                    self.state.pc = pc;
                    if !fast_system(
                        instr,
                        &mut self.instruction_executor,
                        &mut self.state,
                        &mut self.metrics,
                    )? {
                        regs = self.state.registers;
                        pc = self.state.pc;
                        break 'outer;
                    }
                    regs = self.state.registers;
                    pc = self.state.pc;
                    if self.state.execution_stopped() {
                        break 'outer;
                    }
                    if pc >> 12 != icache_page {
                        if !mtvec_pinned {
                            let mpage = self.state.csrs.mtvec >> 12;
                            let p = self
                                .state
                                .memory
                                .sparse_page_ptr(mpage)
                                .unwrap_or(ZERO_PAGE.as_ptr());
                            itlb_page[0] = mpage;
                            itlb_ptr[0] = p;
                            mtvec_pinned = true;
                        }
                        break;
                    }
                } else if op == 0x6F {
                    fast_jal(instr, &mut regs, &mut pc);
                } else if op == 0x67 {
                    fast_jalr(instr, &mut regs, &mut pc);
                } else if op == 0x37 {
                    fast_lui(instr, &mut regs, &mut pc);
                } else if op == 0x17 {
                    fast_auipc(instr, &mut regs, &mut pc);
                } else if op == 0x0F && ((instr >> 12) & 0x7) == 0 {
                    pc = pc.wrapping_add(4);
                } else {
                    if (instr & 0x3) != 0x3 {
                        return Err(format!(
                            "Unsupported compressed instruction 0x{:04X} at PC=0x{:08X}",
                            instr & 0xFFFF,
                            pc_before
                        ));
                    }
                    self.state.registers = regs;
                    self.state.pc = pc;
                    self.execute_instruction(instr, false)
                        .map_err(|error| with_pc_context(error, pc_before))?;
                    regs = self.state.registers;
                    pc = self.state.pc;
                    self.metrics.performance.base.instructions_executed = self
                        .metrics
                        .performance
                        .base
                        .instructions_executed
                        .saturating_sub(1);
                    self.metrics.performance.base.cycles_used =
                        self.metrics.performance.base.cycles_used.saturating_sub(1);
                    if pc >> 12 != icache_page {
                        break;
                    }
                }

                if pc >> 12 != icache_page {
                    break;
                }
                word_idx = ((pc as usize) >> 2) & 0x3FF;
            }
        }

        self.state.registers = regs;
        self.state.pc = pc;

        self.metrics.performance.base.instructions_executed += u64::from(steps);
        self.metrics.performance.base.cycles_used += u64::from(steps);

        if steps >= max_steps && self.state.exit_code.is_none() {
            eprintln!(
                "Warning: Execution stopped at step limit ({max_steps} steps). Program may not have completed."
            );
        }
        Ok(())
    }

    /// Extensible-only: single fetch/execute loop with core extension hook (Story 10.1 / D1).

    /// Run execution loop with optional per-step callback (Compliance comparator hook, Story 8.2).
    pub fn run_execution_loop_with_step<F>(
        &mut self,
        max_steps: u32,
        on_step: F,
    ) -> Result<(), String>
    where
        F: FnMut(u32) -> Result<(), String>,
    {
        self.run_execution_loop_with_opts(max_steps, false, on_step)
    }

    /// Run execution loop with quiet / verbose control.
    pub fn run_execution_loop_with_opts<F>(
        &mut self,
        max_steps: u32,
        quiet: bool,
        on_step: F,
    ) -> Result<(), String>
    where
        F: FnMut(u32) -> Result<(), String>,
    {
        // Strategy is immutable while this loop owns the VM. Specialize only
        // metrics; both variants execute the same formal instruction pipeline.
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            self.ensure_host_execution_thread()?;
            self.state.ensure_memory_backend_ready()?;
            self.instruction_executor.ensure_execution_ready()?;
            if self.state.execution_stopped() {
                return Ok(());
            }
        }
        // The execution strategy is immutable while this loop owns the VM.
        // Select the metrics specialization once so the Software hot path does
        // not repeat this policy branch for every retired instruction.
        if self.instruction_executor.uses_performance_metrics() {
            self.run_formal_loop::<F, true, false>(max_steps, quiet, on_step)
        } else {
            self.run_formal_loop::<F, false, false>(max_steps, quiet, on_step)
        }
    }

    // QUIET_ENTRY preserves the quiet entry's observation, error PC and cleanup behavior. Both entries share
    // production fetch and execution. Select the policy at compile time to avoid per-instruction dynamic dispatch.
    fn run_formal_loop<F, const PERF: bool, const QUIET_ENTRY: bool>(
        &mut self,
        max_steps: u32,
        quiet: bool,
        on_step: F,
    ) -> Result<(), String>
    where
        F: FnMut(u32) -> Result<(), String>,
    {
        // Without a bound origin, use the fully checked specialization for this run. It covers modules installed by
        // the Host mid-run without adding state to the instruction loop.
        let security_binding =
            SECURITY_CFI_ELISION && self.state.has_security_cfi_binding_source();
        #[cfg(feature = "test-support")]
        if std::env::var_os("TXPLANE_SECURITY_BINDING_DIAGNOSTIC").is_some() {
            self.state.observe(
                super::test_support::TxPlaneObservationKind::SecurityLoopSelected,
                None,
                Some(u32::from(security_binding)),
            );
        }
        if security_binding {
            self.run_formal_loop_bound::<F, PERF, QUIET_ENTRY, true>(max_steps, quiet, on_step)
        } else {
            self.run_formal_loop_bound::<F, PERF, QUIET_ENTRY, false>(max_steps, quiet, on_step)
        }
    }

    fn run_formal_loop_bound<
        F,
        const PERF: bool,
        const QUIET_ENTRY: bool,
        const SECURITY_BINDING: bool,
    >(
        &mut self,
        max_steps: u32,
        quiet: bool,
        mut on_step: F,
    ) -> Result<(), String>
    where
        F: FnMut(u32) -> Result<(), String>,
    {
        formal_loop_body!(self, max_steps, quiet, on_step, PERF, QUIET_ENTRY,
            SECURITY_BINDING, step_count, [let mut step_count = 0;], false)
    }

    #[cfg(feature = "e07-execution-boundaries")]
    fn run_formal_loop_segment<F, const PERF: bool, const QUIET_ENTRY: bool>(
        &mut self,
        max_steps: u32,
        quiet: bool,
        on_step: F,
        steps: &mut u32,
    ) -> Result<(), String>
    where
        F: FnMut(u32) -> Result<(), String>,
    {
        // Without a bound origin, use the fully checked specialization for this run. It covers modules installed by
        // the Host mid-run without adding state to the instruction loop.
        let security_binding =
            SECURITY_CFI_ELISION && self.state.has_security_cfi_binding_source();
        #[cfg(feature = "test-support")]
        if std::env::var_os("TXPLANE_SECURITY_BINDING_DIAGNOSTIC").is_some() {
            self.state.observe(
                super::test_support::TxPlaneObservationKind::SecurityLoopSelected,
                None,
                Some(u32::from(security_binding)),
            );
        }
        if security_binding {
            self.run_segment_loop_bound::<F, PERF, QUIET_ENTRY, true>(
                max_steps, quiet, on_step, steps,
            )
        } else {
            self.run_segment_loop_bound::<F, PERF, QUIET_ENTRY, false>(
                max_steps, quiet, on_step, steps,
            )
        }
    }

    #[cfg(feature = "e07-execution-boundaries")]
    fn run_segment_loop_bound<
        F,
        const PERF: bool,
        const QUIET_ENTRY: bool,
        const SECURITY_BINDING: bool,
    >(
        &mut self,
        max_steps: u32,
        quiet: bool,
        mut on_step: F,
        completed_steps: &mut u32,
    ) -> Result<(), String>
    where
        F: FnMut(u32) -> Result<(), String>,
    {
        // The guard reports once on every exit, including early errors and
        // unwind. It is absent from continuous/clean instantiations.
        struct SegmentSteps<'a> {
            value: u32,
            output: &'a mut u32,
        }
        impl Drop for SegmentSteps<'_> {
            fn drop(&mut self) {
                *self.output = self.value;
            }
        }
        formal_loop_body!(self, max_steps, quiet, on_step, PERF, QUIET_ENTRY,
            SECURITY_BINDING, steps.value,
            [let mut steps = SegmentSteps { value: 0, output: completed_steps };], true)
    }

    /// Print execution summary
    pub fn print_execution_summary(&self) {
        println!("VM execution completed:");
        println!(
            "  Total steps: {}",
            self.metrics.performance.base.instructions_executed
        );
        println!(
            "  Instructions executed: {}",
            self.metrics.performance.base.instructions_executed
        );
        println!(
            "  Cycles used: {}",
            self.metrics.performance.base.cycles_used
        );
        println!(
            "  Memory accesses: {}",
            self.metrics.performance.base.memory_accesses
        );
        println!("  Final PC: 0x{:08X}", self.state.pc);
        match self.state.exit_code {
            Some(code) => println!("  Exit code: {} (0x{:08X})", code, code),
            None => println!("  Exit code: (none — halted without exit syscall)"),
        }

        // Print final register state
        println!("Final register state:");
        for i in 0..32 {
            if self.state.get_register(i) != 0 {
                println!(
                    "  x{}: 0x{:08X} ({})",
                    i,
                    self.state.get_register(i),
                    self.state.get_register(i)
                );
            }
        }
    }

    /// Typed terminal status supplied by the kernel's EFFECT HCALL.
    pub fn exit_code(&self) -> Option<u32> {
        self.state.exit_code
    }
}

#[inline(always)]
pub(crate) fn tlb_find<const N: usize>(pages: &[u32; N], page: u32) -> usize {
    for i in 0..N {
        if pages[i] == page {
            return i;
        }
    }
    usize::MAX
}

#[inline(always)]
fn dtlb_get_dm<const N: usize>(
    pages: &[u32; N],
    ptrs: &[*mut u8; N],
    epochs: &[u64; N],
    page: u32,
) -> (*mut u8, u64) {
    let i = (page as usize) & (N - 1);
    if pages[i] == page {
        (ptrs[i], epochs[i])
    } else {
        (std::ptr::null_mut(), 0)
    }
}

#[inline(always)]
fn dtlb_put_dm<const N: usize>(
    pages: &mut [u32; N],
    ptrs: &mut [*mut u8; N],
    epochs: &mut [u64; N],
    page: u32,
    ptr: *mut u8,
    epoch: u64,
) {
    let i = (page as usize) & (N - 1);
    pages[i] = page;
    ptrs[i] = ptr;
    epochs[i] = epoch;
}

#[inline(always)]
fn dtlb_invalidate_dm<const N: usize>(
    pages: &mut [u32; N],
    ptrs: &mut [*mut u8; N],
    epochs: &mut [u64; N],
    page: u32,
) {
    let i = (page as usize) & (N - 1);
    pages[i] = u32::MAX;
    ptrs[i] = std::ptr::null_mut();
    epochs[i] = 0;
}

#[inline(always)]
pub(crate) fn dtlb_resolve<const N: usize>(
    memory: &mut GuestMemory,
    dtlb_page: &mut [u32; N],
    dtlb_ptr: &mut [*mut u8; N],
    _dtlb_i: &mut usize,
    d_hot_page: &mut u32,
    d_hot_ptr: &mut *mut u8,
    dtlb_epoch: &mut [u64; N],
    d_hot_epoch: &mut u64,
    page: u32,
    zero_page: *const u8,
    allocate: bool,
    backing_epoch: u64,
) -> Option<*mut u8> {
    // A prior read may have cached a const shared-page pointer. Never reuse it
    // for a store, even when the DTLB generation still matches.
    if allocate && memory.is_shared_page(page) {
        return None;
    }
    // T24 / US-5: check the hot cache epoch. On mismatch, invalidate and fall
    // through to re-resolve via the slow path.
    if backing_epoch != 0
        && page == *d_hot_page
        && !d_hot_ptr.is_null()
        && *d_hot_epoch == backing_epoch
    {
        return Some(*d_hot_ptr);
    }
    if page == *d_hot_page && !d_hot_ptr.is_null() {
        *d_hot_page = u32::MAX;
        *d_hot_ptr = std::ptr::null_mut();
        *d_hot_epoch = 0;
    }
    let (cached, cached_epoch) = dtlb_get_dm(dtlb_page, dtlb_ptr, dtlb_epoch, page);
    // T24: DTLB hit with matching epoch.
    if backing_epoch != 0 && !cached.is_null() && cached_epoch == backing_epoch {
        *d_hot_page = page;
        *d_hot_ptr = cached;
        *d_hot_epoch = cached_epoch;
        return Some(cached);
    }
    // T24: DTLB hit with stale epoch — invalidate the slot and fall through.
    if !cached.is_null() && cached_epoch != backing_epoch {
        dtlb_invalidate_dm(dtlb_page, dtlb_ptr, dtlb_epoch, page);
    }
    if allocate {
        let (p, _) = memory.sparse_page_mut_ptr(page);
        if p.is_null() {
            return None;
        }
        if backing_epoch != 0 {
            dtlb_put_dm(dtlb_page, dtlb_ptr, dtlb_epoch, page, p, backing_epoch);
            *d_hot_page = page;
            *d_hot_ptr = p;
            *d_hot_epoch = backing_epoch;
        }
        Some(p)
    } else if let Some(p) = memory.sparse_page_ptr(page) {
        let pm = p as *mut u8;
        if backing_epoch != 0 {
            dtlb_put_dm(dtlb_page, dtlb_ptr, dtlb_epoch, page, pm, backing_epoch);
            *d_hot_page = page;
            *d_hot_ptr = pm;
            *d_hot_epoch = backing_epoch;
        }
        Some(pm)
    } else {
        // Unmapped: read as zero, but do not cache ZERO_PAGE in the D-TLB.
        Some(zero_page as *mut u8)
    }
}

/// Aligned LW / common loads via D-TLB. Returns `true` if handled.
#[inline(always)]
pub(crate) fn sparse_fast_load<const N: usize>(
    instr: u32,
    regs: &mut [u32; 32],
    pc: &mut u32,
    memory: &mut GuestMemory,
    dtlb_page: &mut [u32; N],
    dtlb_ptr: &mut [*mut u8; N],
    dtlb_i: &mut usize,
    d_hot_page: &mut u32,
    d_hot_ptr: &mut *mut u8,
    dtlb_epoch: &mut [u64; N],
    d_hot_epoch: &mut u64,
    zero_page: *const u8,
    backing_epoch: u64,
) -> bool {
    let funct3 = (instr >> 12) & 0x7;
    // Pool-Micro loads are almost entirely aligned LW (funct3=2).
    if funct3 == 0x2 {
        let rd = ((instr >> 7) & 0x1F) as usize;
        let rs1 = ((instr >> 15) & 0x1F) as usize;
        let imm = ((instr as i32) >> 20) as u32;
        let addr = reg_get(regs, rs1).wrapping_add(imm);
        if (addr & 3) != 0 {
            return false;
        }
        let page = addr >> 12;
        let off = (addr as usize) & (GuestMemory::PAGE_SIZE - 1);
        if off > GuestMemory::PAGE_SIZE - 4 {
            return false;
        }
        let page_ptr = if backing_epoch != 0
            && page == *d_hot_page
            && !d_hot_ptr.is_null()
            && *d_hot_epoch == backing_epoch
        {
            *d_hot_ptr
        } else {
            dtlb_resolve(
                memory,
                dtlb_page,
                dtlb_ptr,
                dtlb_i,
                d_hot_page,
                d_hot_ptr,
                dtlb_epoch,
                d_hot_epoch,
                page,
                zero_page,
                false,
                backing_epoch,
            )
            .unwrap()
        } as *const u8;
        // addr is 4-byte aligned and within the page ⇒ aligned load.
        let value = unsafe { (page_ptr.add(off) as *const u32).read() };
        *pc = (*pc).wrapping_add(4);
        if rd != 0 {
            regs[rd] = value;
        }
        return true;
    }

    let rd = ((instr >> 7) & 0x1F) as usize;
    let rs1 = ((instr >> 15) & 0x1F) as usize;
    let imm = ((instr as i32) >> 20) as u32;
    let addr = reg_get(regs, rs1).wrapping_add(imm);
    let page = addr >> 12;
    let off = (addr as usize) & (GuestMemory::PAGE_SIZE - 1);
    let page_ptr = dtlb_resolve(
        memory,
        dtlb_page,
        dtlb_ptr,
        dtlb_i,
        d_hot_page,
        d_hot_ptr,
        dtlb_epoch,
        d_hot_epoch,
        page,
        zero_page,
        false,
        backing_epoch,
    )
    .unwrap() as *const u8;

    let value = match funct3 {
        0x0 => {
            let b = unsafe { *page_ptr.add(off) };
            b as i8 as i32 as u32
        }
        0x4 => unsafe { *page_ptr.add(off) as u32 },
        0x1 if (addr & 1) == 0 && off <= GuestMemory::PAGE_SIZE - 2 => {
            let h = unsafe {
                let p = page_ptr.add(off);
                u16::from_le_bytes([*p, *p.add(1)])
            };
            h as i16 as i32 as u32
        }
        0x5 if (addr & 1) == 0 && off <= GuestMemory::PAGE_SIZE - 2 => {
            let h = unsafe {
                let p = page_ptr.add(off);
                u16::from_le_bytes([*p, *p.add(1)])
            };
            h as u32
        }
        _ => return false,
    };

    reg_set(regs, rd, value);
    *pc = pc.wrapping_add(4);
    true
}

#[inline(never)]
pub(crate) fn fast_system(
    instr: u32,
    executor: &mut BaseInstructionExecutor,
    state: &mut VMState,
    metrics: &mut MetricsCollector,
) -> Result<bool, String> {
    let funct3 = (instr >> 12) & 0x7;
    if funct3 == 0 {
        let imm = instr >> 20;
        // ecall
        if imm == 0 {
            return match executor.handle_ecall(state)? {
                EcallOutcome::Halt => Ok(false),
                EcallOutcome::Continue => {
                    state.pc = state.pc.wrapping_add(4);
                    Ok(true)
                }
                EcallOutcome::Redirect => Ok(true),
            };
        }
        // MRET — SoftTrap return
        if imm == 0x302 {
            state.pc = state.csrs.mepc;
            return Ok(true);
        }
        // EBREAK
        if imm == 1 {
            state.exit_code = state.exit_code.or(Some(0));
            state.pc = state.halt_pc();
            return Ok(false);
        }
    } else if let Some(()) = fast_csr(instr, funct3, state) {
        return Ok(true);
    }

    executor.execute_instruction(instr, state, metrics, false)?;
    metrics.performance.base.instructions_executed = metrics
        .performance
        .base
        .instructions_executed
        .saturating_sub(1);
    metrics.performance.base.cycles_used = metrics.performance.base.cycles_used.saturating_sub(1);
    Ok(true)
}

/// Hot CSR path for trap-handler CSRs. Returns `None` to fall back to full executor.
#[inline(always)]
fn fast_csr(instr: u32, funct3: u32, state: &mut VMState) -> Option<()> {
    let rd = ((instr >> 7) & 0x1F) as usize;
    let rs1 = ((instr >> 15) & 0x1F) as usize;
    let csr = ((instr >> 20) & 0xFFF) as u16;

    let old = csr_read_hot(&state.csrs, csr)?;
    let (do_write, new_val) = match funct3 {
        0b001 => (true, reg_get(&state.registers, rs1)),
        0b010 => {
            let mask = reg_get(&state.registers, rs1);
            (rs1 != 0, old | mask)
        }
        0b011 => {
            let mask = reg_get(&state.registers, rs1);
            (rs1 != 0, old & !mask)
        }
        0b101 => (true, rs1 as u32),
        0b110 => {
            let mask = rs1 as u32;
            (rs1 != 0, old | mask)
        }
        0b111 => {
            let mask = rs1 as u32;
            (rs1 != 0, old & !mask)
        }
        _ => return None,
    };

    if do_write && !csr_write_hot(&mut state.csrs, csr, new_val) {
        return None;
    }
    reg_set(&mut state.registers, rd, old);
    state.pc = state.pc.wrapping_add(4);
    Some(())
}

#[inline(always)]
fn csr_read_hot(csrs: &super::csr::CsrFile, csr: u16) -> Option<u32> {
    use super::csr::addr;
    match csr {
        addr::MSTATUS => Some(csrs.mstatus),
        addr::MIE => Some(csrs.mie),
        addr::MTVEC => Some(csrs.mtvec),
        addr::MSCRATCH => Some(csrs.mscratch),
        addr::MEPC => Some(csrs.mepc),
        addr::MCAUSE => Some(csrs.mcause),
        addr::MTVAL => Some(csrs.mtval),
        addr::MIP => Some(csrs.mip),
        addr::MISA => Some((1 << 30) | (1 << 12) | (1 << 8)),
        _ => None,
    }
}

#[inline(always)]
fn csr_write_hot(csrs: &mut super::csr::CsrFile, csr: u16, new_val: u32) -> bool {
    use super::csr::addr;
    match csr {
        addr::MSTATUS => {
            csrs.mstatus = new_val;
            true
        }
        addr::MIE => {
            csrs.mie = new_val;
            true
        }
        addr::MTVEC => {
            let mut v = new_val & !0x2;
            if v & 0x3 > 1 {
                v &= !0x3;
            }
            csrs.mtvec = v;
            true
        }
        addr::MSCRATCH => {
            csrs.mscratch = new_val;
            true
        }
        addr::MEPC => {
            csrs.mepc = new_val & !0x3;
            true
        }
        addr::MCAUSE => {
            csrs.mcause = new_val;
            true
        }
        addr::MTVAL => {
            csrs.mtval = new_val;
            true
        }
        addr::MIP => {
            csrs.mip = new_val;
            true
        }
        _ => false,
    }
}

#[inline(always)]
fn reg_get(regs: &[u32; 32], i: usize) -> u32 {
    // x0 stays 0 via `reg_set`; avoid an extra zero-branch on the ALU path.
    regs[i]
}

#[inline(always)]
fn reg_set(regs: &mut [u32; 32], i: usize, v: u32) {
    if i != 0 {
        regs[i] = v;
    }
}

#[inline(always)]
pub(crate) fn fast_lui(instr: u32, regs: &mut [u32; 32], pc: &mut u32) {
    let rd = ((instr >> 7) & 0x1F) as usize;
    reg_set(regs, rd, instr & 0xFFFF_F000);
    *pc = pc.wrapping_add(4);
}

#[inline(always)]
pub(crate) fn fast_auipc(instr: u32, regs: &mut [u32; 32], pc: &mut u32) {
    let rd = ((instr >> 7) & 0x1F) as usize;
    let imm = instr & 0xFFFF_F000;
    reg_set(regs, rd, pc.wrapping_add(imm));
    *pc = pc.wrapping_add(4);
}

#[inline(always)]
pub(crate) fn fast_jal(instr: u32, regs: &mut [u32; 32], pc: &mut u32) {
    let rd = ((instr >> 7) & 0x1F) as usize;
    let imm20 = (instr >> 31) & 1;
    let imm10_1 = (instr >> 21) & 0x3FF;
    let imm11 = (instr >> 20) & 1;
    let imm19_12 = (instr >> 12) & 0xFF;
    let mut imm = (imm20 << 20) | (imm19_12 << 12) | (imm11 << 11) | (imm10_1 << 1);
    if imm20 != 0 {
        imm |= 0xFFE0_0000;
    }
    // Sparse Pool path: IALIGN=32 / No-C — J-imm is even from aligned PC.
    let target = pc.wrapping_add(imm);
    reg_set(regs, rd, pc.wrapping_add(4));
    *pc = target;
}

#[inline(always)]
pub(crate) fn fast_jalr(instr: u32, regs: &mut [u32; 32], pc: &mut u32) {
    let rd = ((instr >> 7) & 0x1F) as usize;
    let rs1 = ((instr >> 15) & 0x1F) as usize;
    let imm = ((instr as i32) >> 20) as u32;
    let target = reg_get(regs, rs1).wrapping_add(imm) & !1;
    reg_set(regs, rd, pc.wrapping_add(4));
    *pc = target;
}

#[inline(always)]
pub(crate) fn fast_branch(instr: u32, regs: &mut [u32; 32], pc: &mut u32) {
    let rs1 = ((instr >> 15) & 0x1F) as usize;
    let rs2 = ((instr >> 20) & 0x1F) as usize;
    let funct3 = (instr >> 12) & 0x7;
    let imm12 = (instr >> 31) & 1;
    let imm11 = (instr >> 7) & 1;
    let imm10_5 = (instr >> 25) & 0x3F;
    let imm4_1 = (instr >> 8) & 0xF;
    let mut imm = (imm12 << 12) | (imm11 << 11) | (imm10_5 << 5) | (imm4_1 << 1);
    if imm12 != 0 {
        imm |= 0xFFFF_E000;
    }
    let a = reg_get(regs, rs1);
    let b = reg_get(regs, rs2);
    // Pool-Micro branches are almost entirely BNE (funct3=1).
    // Sparse hot path is IALIGN=32 / No-C: B-imm is always even, so skip ialign traps.
    if funct3 == 0x1 {
        if a != b {
            *pc = pc.wrapping_add(imm);
        } else {
            *pc = pc.wrapping_add(4);
        }
        return;
    }
    let take = match funct3 {
        0x0 => a == b,
        0x4 => (a as i32) < (b as i32),
        0x5 => (a as i32) >= (b as i32),
        0x6 => a < b,
        0x7 => a >= b,
        _ => false,
    };
    if take {
        *pc = pc.wrapping_add(imm);
    } else {
        *pc = pc.wrapping_add(4);
    }
}

#[inline(always)]
pub(crate) fn fast_exec_add(instr: u32, regs: &mut [u32; 32], pc: &mut u32) {
    let rd = ((instr >> 7) & 0x1F) as usize;
    let rs1 = ((instr >> 15) & 0x1F) as usize;
    let rs2 = ((instr >> 20) & 0x1F) as usize;
    *pc = pc.wrapping_add(4);
    if rd != 0 {
        regs[rd] = reg_get(regs, rs1).wrapping_add(reg_get(regs, rs2));
    }
}

/// OP-IMM with OP-IMM→ADD fusion (dominant Pool-Micro sequential pair).
#[inline(always)]
pub(crate) fn fast_op_imm_fuse(
    instr: u32,
    regs: &mut [u32; 32],
    pc: &mut u32,
    words: *const u32,
    word_idx: usize,
    word_limit: usize,
) -> u32 {
    fast_op_imm(instr, regs, pc);
    let next_idx = word_idx + 1;
    if next_idx < word_limit {
        let ninstr = unsafe { *words.add(next_idx) };
        // ADD: opcode 0x33, funct3=0, funct7=0
        if ninstr & 0x7F == 0x33 && ((ninstr >> 12) & 0x7) == 0 && ((ninstr >> 25) & 0x7F) == 0 {
            fast_exec_add(ninstr, regs, pc);
            return 2;
        }
        // OP-IMM → OP-IMM (next hottest sequential pair after OP-IMM→ADD).
        if ninstr & 0x7F == 0x13 && fast_op_imm_encoding_is_valid(ninstr) {
            fast_op_imm(ninstr, regs, pc);
            return 2;
        }
    }
    1
}

#[inline(always)]
fn fast_op_imm_encoding_is_valid(instr: u32) -> bool {
    let funct3 = (instr >> 12) & 0x7;
    let funct7 = (instr >> 25) & 0x7F;
    match funct3 {
        0x1 | 0x5 => funct7 == 0x00 || (funct3 == 0x5 && funct7 == 0x20),
        _ => true,
    }
}

#[inline(always)]
pub(crate) fn fast_op_imm(instr: u32, regs: &mut [u32; 32], pc: &mut u32) {
    let rd = ((instr >> 7) & 0x1F) as usize;
    let rs1 = ((instr >> 15) & 0x1F) as usize;
    let funct3 = (instr >> 12) & 0x7;
    // Pool-Micro OP-IMM mix: SLLI ~12.5%, ADDI/XORI/ANDI ~6.25% each.
    if funct3 == 0x1 {
        let shamt = (instr >> 20) & 0x1F;
        *pc = pc.wrapping_add(4);
        if rd != 0 {
            regs[rd] = reg_get(regs, rs1) << shamt;
        }
        return;
    }
    if funct3 == 0x0 {
        *pc = pc.wrapping_add(4);
        if rd != 0 {
            let imm = ((instr as i32) >> 20) as u32;
            regs[rd] = if rs1 == 0 {
                imm
            } else if imm == 0 {
                reg_get(regs, rs1)
            } else {
                reg_get(regs, rs1).wrapping_add(imm)
            };
        }
        return;
    }
    if funct3 == 0x4 {
        let imm = ((instr as i32) >> 20) as u32;
        *pc = pc.wrapping_add(4);
        if rd != 0 {
            regs[rd] = reg_get(regs, rs1) ^ imm;
        }
        return;
    }
    if funct3 == 0x7 {
        let imm = ((instr as i32) >> 20) as u32;
        *pc = pc.wrapping_add(4);
        if rd != 0 {
            regs[rd] = reg_get(regs, rs1) & imm;
        }
        return;
    }
    let imm = ((instr as i32) >> 20) as u32;
    let shamt = (instr >> 20) & 0x1F;
    let rs1_val = reg_get(regs, rs1);
    let result = match funct3 {
        0x2 => ((rs1_val as i32) < (imm as i32)) as u32, // SLTI
        0x3 => (rs1_val < imm) as u32,                   // SLTIU
        0x6 => rs1_val | imm,                            // ORI
        0x5 => {
            if (instr >> 30) & 1 != 0 {
                ((rs1_val as i32) >> shamt) as u32 // SRAI
            } else {
                rs1_val >> shamt // SRLI
            }
        }
        _ => rs1_val,
    };
    reg_set(regs, rd, result);
    *pc = pc.wrapping_add(4);
}

/// OP helper with ADD–ADD fusion when the next same-page word is also ADD.
/// Returns `Some(n)` instructions retired (1 or 2), or `None` if unsupported.
#[inline(always)]
pub(crate) fn fast_op_reg_fuse(
    instr: u32,
    regs: &mut [u32; 32],
    pc: &mut u32,
    words: *const u32,
    word_idx: usize,
    word_limit: usize,
) -> Option<u32> {
    let rd = ((instr >> 7) & 0x1F) as usize;
    let rs1 = ((instr >> 15) & 0x1F) as usize;
    let rs2 = ((instr >> 20) & 0x1F) as usize;
    let funct3 = (instr >> 12) & 0x7;
    let funct7 = (instr >> 25) & 0x7F;
    // ADD is ~37.5% of all Pool-Micro instructions (f7=0, f3=0).
    // ~1/3 of those are followed by another ADD — fuse to skip outer-loop overhead.
    if funct3 == 0x0 && funct7 == 0x00 {
        *pc = pc.wrapping_add(4);
        if rd != 0 {
            regs[rd] = reg_get(regs, rs1).wrapping_add(reg_get(regs, rs2));
        }
        let next_idx = word_idx + 1;
        if next_idx < word_limit {
            let ninstr = unsafe { *words.add(next_idx) };
            if ninstr & 0x7F == 0x33 && ((ninstr >> 12) & 0x7) == 0 && ((ninstr >> 25) & 0x7F) == 0
            {
                fast_exec_add(ninstr, regs, pc);
                return Some(2);
            }
        }
        return Some(1);
    }
    if fast_op_reg_rest(instr, regs, pc, rd, rs1, rs2, funct3, funct7) {
        Some(1)
    } else {
        None
    }
}

#[inline(always)]
fn fast_op_reg(instr: u32, regs: &mut [u32; 32], pc: &mut u32) -> bool {
    let rd = ((instr >> 7) & 0x1F) as usize;
    let rs1 = ((instr >> 15) & 0x1F) as usize;
    let rs2 = ((instr >> 20) & 0x1F) as usize;
    let funct3 = (instr >> 12) & 0x7;
    let funct7 = (instr >> 25) & 0x7F;
    // ADD is ~37.5% of all Pool-Micro instructions (f7=0, f3=0).
    if funct3 == 0x0 && funct7 == 0x00 {
        *pc = pc.wrapping_add(4);
        if rd != 0 {
            regs[rd] = reg_get(regs, rs1).wrapping_add(reg_get(regs, rs2));
        }
        return true;
    }
    fast_op_reg_rest(instr, regs, pc, rd, rs1, rs2, funct3, funct7)
}

#[inline(always)]
fn fast_op_reg_rest(
    _instr: u32,
    regs: &mut [u32; 32],
    pc: &mut u32,
    rd: usize,
    rs1: usize,
    rs2: usize,
    funct3: u32,
    funct7: u32,
) -> bool {
    let a = reg_get(regs, rs1);
    let b = reg_get(regs, rs2);
    let result = match (funct3, funct7) {
        (0x0, 0x20) => a.wrapping_sub(b),
        (0x1, 0x00) => a << (b & 0x1F),
        (0x2, 0x00) => ((a as i32) < (b as i32)) as u32,
        (0x3, 0x00) => (a < b) as u32,
        (0x4, 0x00) => a ^ b,
        (0x5, 0x00) => a >> (b & 0x1F),
        (0x5, 0x20) => ((a as i32) >> (b & 0x1F)) as u32,
        (0x6, 0x00) => a | b,
        (0x7, 0x00) => a & b,
        // RV32M
        (0x0, 0x01) => ((a as i32).wrapping_mul(b as i32)) as u32,
        (0x1, 0x01) => {
            let r = (a as i32 as i64).wrapping_mul(b as i32 as i64);
            (r >> 32) as u32
        }
        (0x2, 0x01) => {
            let r = (a as i32 as i64).wrapping_mul(b as u64 as i64);
            (r >> 32) as u32
        }
        (0x3, 0x01) => {
            let r = (a as u64).wrapping_mul(b as u64);
            (r >> 32) as u32
        }
        (0x4, 0x01) => {
            if b == 0 {
                0xFFFF_FFFF
            } else if a == 0x8000_0000 && b == 0xFFFF_FFFF {
                0x8000_0000
            } else {
                ((a as i32).wrapping_div(b as i32)) as u32
            }
        }
        (0x5, 0x01) => {
            if b == 0 {
                0xFFFF_FFFF
            } else {
                a.wrapping_div(b)
            }
        }
        (0x6, 0x01) => {
            if b == 0 {
                a
            } else if a == 0x8000_0000 && b == 0xFFFF_FFFF {
                0
            } else {
                ((a as i32).wrapping_rem(b as i32)) as u32
            }
        }
        (0x7, 0x01) => {
            if b == 0 {
                a
            } else {
                a.wrapping_rem(b)
            }
        }
        _ => return false,
    };
    reg_set(regs, rd, result);
    *pc = pc.wrapping_add(4);
    true
}

#[allow(dead_code)] // Trait implementation methods are part of the public API
impl BaseVM for BaseVMImpl {
    fn name(&self) -> &str {
        &self.name
    }

    fn version(&self) -> &str {
        &self.version
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn load_elf(&mut self, elf_file: &str) -> Result<(), String> {
        #[cfg(feature = "workload-measurement")]
        {
            self.execution_phase_classifier = Default::default();
            self.caller_tracker = None;
        }
        self.elf_loader.load_elf(elf_file, &mut self.state)
    }

    fn run(&mut self) -> Result<(), String> {
        println!("Running VM...");
        // Increased max_steps to 10,000,000 to handle very complex programs
        // This allows for programs with up to 10M instructions before timeout
        self.run_execution_loop(10_000_000)?; // Prevent infinite loops
        self.print_execution_summary();
        Ok(())
    }

    fn get_state(&self) -> &VMState {
        &self.state
    }

    fn get_state_mut(&mut self) -> &mut VMState {
        &mut self.state
    }

    fn get_metrics(&self) -> &MetricsCollector {
        &self.metrics
    }

    fn get_metrics_mut(&mut self) -> &mut MetricsCollector {
        &mut self.metrics
    }
}

#[cfg(test)]
mod exit_classification_tests {
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    std::thread_local! {
        static CACHED_PROOF_FAILURE: std::cell::Cell<Option<u32>> = const {
            std::cell::Cell::new(None)
        };
        static LOOKAHEAD_FAILURE: std::cell::Cell<Option<(u32, u8)>> = const {
            std::cell::Cell::new(None)
        };
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(super) fn inject_lookahead_failure(
        vm: &super::BaseVMImpl,
        pc: u32,
    ) -> Option<super::super::memory_access::AccessFault> {
        LOOKAHEAD_FAILURE.with(|failure| {
            if let Some((at, class)) = failure.get()
                && at == pc
            {
                failure.set(None);
                match class {
                    0 => vm.state.host_mmu_runtime().unwrap().quarantine(),
                    1 => {
                        vm.state.host_mmu_runtime().unwrap().quarantine();
                        return Some(super::super::memory_access::AccessFault::Terminal(
                            super::super::exit_status::kernel_fault_error(
                                "injected classified lookahead KernelFault",
                            ),
                        ));
                    }
                    _ => {
                        return Some(super::super::memory_access::AccessFault::GuestAccess(
                            "injected lookahead GuestAccess".into(),
                        ));
                    }
                }
            }
            None
        })
    }

    // Unit-test-only deterministic block boundary fault. Absent whenever
    // cfg(test) is off, including test-support executables; no Guest callback.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(super) fn inject_cached_proof_failure(
        vm: &mut super::BaseVMImpl,
        step: u32,
    ) -> Result<(), String> {
        CACHED_PROOF_FAILURE.with(|failure| {
            if let Some(at) = failure.get()
                && step == at
            {
                failure.set(None);
                vm.state.host_mmu_runtime().unwrap().quarantine();
                return Err(super::super::exit_status::host_fault_error(
                    "injected terminal block-entry failure",
                ));
            }
            Ok(())
        })
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[cfg(not(feature = "test-support"))]
    fn assert_cached_proof_error_preserves_prefix() {
        for strategy in [
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::PerformanceOptimized,
        ] {
            let mut vm = formal_vm_with_strategy(strategy);
            for index in 0..32 {
                vm.state
                    .memory
                    .store_word(0x1000 + index * 4, 0x0012_8293)
                    .unwrap();
            }
            publish_host_runtime(&mut vm);
            let perf = vm.instruction_executor.uses_performance_metrics();
            let gas = vm.state.gas_left();
            let view = vm.state.private_state().unwrap().active_memory_view();
            let mode = vm.state.private_state().unwrap().mode();
            CACHED_PROOF_FAILURE.with(|failure| failure.set(Some(16)));
            let error = vm.run_execution_loop_quiet(32).unwrap_err();
            CACHED_PROOF_FAILURE.with(|failure| assert_eq!(failure.get(), None));
            assert!(error.contains("HostFault"), "{error}");
            assert_eq!(vm.state.pc, 0x1040);
            assert_eq!(vm.state.get_register(5), 16);
            assert_eq!(gas - vm.state.gas_left(), 16);
            assert_eq!(vm.state.private_state().unwrap().active_memory_view(), view);
            assert_eq!(vm.state.private_state().unwrap().mode(), mode);
            assert_eq!(vm.state.csrs.cycle, if perf { 0 } else { 16 });
            assert_eq!(vm.state.csrs.instret, if perf { 0 } else { 16 });
            let metrics = if perf {
                &vm.metrics.performance.base
            } else {
                &vm.metrics.compliance.base
            };
            assert_eq!(metrics.instructions_executed, 16);
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[cfg(not(feature = "test-support"))]
    #[test]
    fn cached_block_terminal_failure_flushes_completed_prefix() {
        assert_cached_proof_error_preserves_prefix();
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[cfg(not(feature = "test-support"))]
    #[test]
    fn host_charge_entry_rejects_reset_gate_before_zero_budget_or_stopped_return() {
        for steps in [0, 1] {
            for stopped in [false, true] {
                let mut vm = formal_vm();
                publish_host_runtime(&mut vm);
                vm.instruction_executor.reset_after_reclaim();
                vm.state.exit_code = stopped.then_some(0);
                let registers = vm.state.registers;
                let gas = vm.state.gas_left();
                let expected = vm
                    .instruction_executor
                    .ensure_execution_ready()
                    .unwrap_err();
                assert_eq!(vm.run_execution_loop_quiet(steps).unwrap_err(), expected);
                assert_eq!(vm.state.pc, 0x1000);
                assert_eq!(vm.state.registers, registers);
                assert_eq!(vm.state.gas_left(), gas);
                assert_eq!(vm.state.csrs.instret, 0);
            }
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[cfg(not(feature = "test-support"))]
    #[test]
    fn host_charge_entry_oog_preserves_first_and_cross_block_prefix() {
        for strategy in [
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::PerformanceOptimized,
        ] {
            for gas in [0, 1, 15, 16, 17, 65] {
                let mut actual = formal_vm_with_strategy(strategy.clone());
                let mut reference = formal_vm_with_strategy(strategy.clone());
                for vm in [&mut actual, &mut reference] {
                    for index in 0..80 {
                        vm.state
                            .memory
                            .store_word(0x1000 + index * 4, 0x0012_8293)
                            .unwrap();
                    }
                    let view = vm.state.private_state().unwrap().active_memory_view();
                    vm.state
                        .install_private_state(super::super::call_gate::VmPrivateStateV1::new(
                            gas, view,
                        ));
                    publish_host_runtime(vm);
                }
                assert_eq!(
                    actual.run_execution_loop_quiet(80),
                    reference.run_execution_loop_with_opts(80, true, |_| Ok(()))
                );
                assert_eq!(actual.state.pc, 0x1000 + gas as u32 * 4);
                assert_eq!(actual.state.get_register(5), gas as u32);
                assert_eq!(actual.state.registers, reference.state.registers);
                assert_eq!(actual.state.gas_left(), 0);
                assert_eq!(actual.state.gas_left(), reference.state.gas_left());
                assert_eq!(actual.state.csrs.instret, reference.state.csrs.instret);
                assert_eq!(actual.state.csrs.cycle, reference.state.csrs.cycle);
                assert_eq!(
                    actual.metrics.compliance.base.instructions_executed,
                    reference.metrics.compliance.base.instructions_executed
                );
                assert_eq!(
                    actual.metrics.performance.base.instructions_executed,
                    reference.metrics.performance.base.instructions_executed
                );
            }
        }
    }
    use super::*;
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    use crate::core::memory_txn::MemoryTransaction;
    use crate::core::memory_view::{
        MemoryBackendConfig, MemoryViewMetadata, MemoryViewTable, bootstrap_identity_pages,
    };
    use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_W, PAGE_X};

    fn formal_vm() -> BaseVMImpl {
        formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused)
    }

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn verified_calls_user_ecall_and_host_roundtrip_preserve_priority_and_state() {
        use super::super::workload_observation::guest::{SymbolSession, tests::symbol_fixture};
        use super::super::workload_stage::{CallerContextMode, ExecutionIdentity, Session};
        thread_local! {
            static EVENTS: std::cell::RefCell<Vec<Option<ExecutionIdentity>>> = const { std::cell::RefCell::new(Vec::new()) };
        }
        fn record(identity: Option<ExecutionIdentity>) {
            EVENTS.with_borrow_mut(|events| events.push(identity));
        }
        for mode in [
            FormalLoop::Reference,
            FormalLoop::ReferenceQuiet,
            FormalLoop::SpecializedQuiet,
        ] {
            let make_vm = || {
                canonical_user_vm_with_host_roundtrip(ExecutionStrategy::ComplianceFocused, true)
            };
            let mut plain = make_vm();
            let expected = plain.run_to_exit_status_with_loop(14, mode);
            let mut observed = make_vm();
            let mut bytes = symbol_fixture(&[("memcpy", 0x1000, 0x100)]);
            let code = u32::from_le_bytes(bytes[68..72].try_into().unwrap()) as usize;
            bytes[code..code + 0x100]
                .copy_from_slice(&observed.state.memory.read_bytes(0x1000, 0x100).unwrap());
            let _symbols = SymbolSession::start_with_symbol_timing(&bytes).unwrap();
            EVENTS.with_borrow_mut(Vec::clear);
            let _session = Session::start_with_context_mode(
                |_| None,
                |_| {},
                record,
                CallerContextMode::VerifiedCallsV1,
            );
            observed
                .configure_execution_phase_observation(&bytes)
                .unwrap();
            assert_eq!(observed.run_to_exit_status_with_loop(14, mode), expected);
            assert_eq!(observed.state.pc, plain.state.pc);
            assert_eq!(observed.state.registers, plain.state.registers);
            assert_eq!(observed.state.private_state(), plain.state.private_state());
            assert_eq!(observed.state.csrs.cycle, plain.state.csrs.cycle);
            assert_eq!(observed.state.csrs.instret, plain.state.csrs.instret);
            EVENTS.with_borrow(|events| {
                assert_eq!(
                    events.as_slice(),
                    &[
                        Some(ExecutionIdentity {
                            family: "guest.execute",
                            symbol_id: None
                        }),
                        Some(ExecutionIdentity {
                            family: "kernel.unclassified",
                            symbol_id: Some(0)
                        }),
                        Some(ExecutionIdentity {
                            family: "guest.execute",
                            symbol_id: None
                        }),
                        None,
                    ]
                )
            });
        }
    }

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn verified_calls_faults_and_rejected_edges_leave_no_inherited_scope() {
        use super::super::workload_observation::guest::{SymbolSession, tests::symbol_fixture};
        use super::super::workload_stage::{CallerContextMode, Session};
        for mode in [
            FormalLoop::Reference,
            FormalLoop::ReferenceQuiet,
            FormalLoop::SpecializedQuiet,
        ] {
            // Rejected alignment, OOG before the call, illegal helper body,
            // and ECALL exit all exercise actual executor outcomes.
            for variant in 0..4 {
                let call = if variant == 0 {
                    0x022000ef_u32
                } else {
                    0x020000ef
                };
                let body = if variant == 3 { 0x73_u32 } else { 0xffff_ffff };
                let mut bytes = symbol_fixture(&[
                    ("minikernel::softtrap::entry", 0x1000, 8),
                    ("memcpy", 0x1020, 8),
                ]);
                let code = u32::from_le_bytes(bytes[68..72].try_into().unwrap()) as usize;
                bytes[code..code + 4].copy_from_slice(&call.to_le_bytes());
                bytes[code + 32..code + 36].copy_from_slice(&body.to_le_bytes());
                let _symbols = SymbolSession::start_with_symbol_timing(&bytes).unwrap();
                let make_vm = || {
                    let mut vm = formal_vm();
                    vm.state.memory.store_word(0x1000, call).unwrap();
                    vm.state.memory.store_word(0x1020, body).unwrap();
                    if variant == 1 {
                        let view = vm.state.private_state().unwrap().active_memory_view();
                        vm.state.install_private_state(
                            super::super::call_gate::VmPrivateStateV1::new(0, view),
                        );
                    }
                    vm
                };
                let mut plain = make_vm();
                let expected = plain.run_to_exit_status_with_loop(3, mode);
                let mut observed = make_vm();
                let _session = Session::start_with_context_mode(
                    |_| None,
                    |_| {},
                    |_| {},
                    CallerContextMode::VerifiedCallsV1,
                );
                observed
                    .configure_execution_phase_observation(&bytes)
                    .unwrap();
                assert_eq!(observed.run_to_exit_status_with_loop(3, mode), expected);
                assert_eq!(observed.state.pc, plain.state.pc);
                assert_eq!(observed.state.registers, plain.state.registers);
                assert_eq!(observed.state.private_state(), plain.state.private_state());
                observed.state.pc = 0x1020;
                assert_eq!(
                    observed.observed_execution_identity(true).family,
                    "kernel.unclassified"
                );
            }
        }
    }

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn verified_calls_are_explicit_and_injected_steps_are_unsupported() {
        use super::super::workload_observation::guest::{SymbolSession, tests::symbol_fixture};
        use super::super::workload_stage::{CallerContextMode, Session};
        let bytes = symbol_fixture(&[("minikernel::grant::f", 0x1000, 8), ("memcpy", 0x1020, 8)]);
        let _symbols = SymbolSession::start_with_symbol_timing(&bytes).unwrap();
        let mut vm = formal_vm();
        vm.configure_execution_phase_observation(b"off need not parse")
            .unwrap();
        assert!(vm.caller_tracker.is_none());
        {
            let _session = Session::start(|_| None, |_| {});
            vm.configure_execution_phase_observation(b"count need not parse")
                .unwrap();
            assert!(vm.caller_tracker.is_none());
        }
        {
            let _session = Session::start_with_phase(|_| None, |_| {}, |_| {});
            vm.configure_execution_phase_observation(&bytes).unwrap();
            assert!(vm.caller_tracker.is_none());
            assert_eq!(vm.execution_identity().symbol_id, None);
        }
        let _session = Session::start_with_phase_mode(
            |_| None,
            |_| {},
            |_| {},
            CallerContextMode::VerifiedCallsV1,
        );
        assert!(vm.run_execution_loop(1).is_err());
        vm.configure_execution_phase_observation(&bytes).unwrap();
        let before = vm.state.registers;
        let pc = vm.state.pc;
        assert!(
            vm.execute_instruction(0x020000ef, false)
                .unwrap_err()
                .contains("fetched execution loop")
        );
        assert_eq!(vm.state.pc, pc);
        assert_eq!(vm.state.registers, before);
    }

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn verified_calls_real_loops_inherit_helpers_and_preserve_state() {
        use super::super::workload_observation::guest::{SymbolSession, tests::symbol_fixture};
        use super::super::workload_stage::{CallerContextMode, ExecutionIdentity, Session};
        thread_local! {
            static EVENTS: std::cell::RefCell<Vec<Option<ExecutionIdentity>>> = const { std::cell::RefCell::new(Vec::new()) };
        }
        fn record(identity: Option<ExecutionIdentity>) {
            EVENTS.with_borrow_mut(|events| events.push(identity));
        }
        fn phase(family: Option<&'static str>) {
            record(family.map(|family| ExecutionIdentity {
                family,
                symbol_id: None,
            }));
        }
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        let backends = [false];
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let backends = [false, true];
        let program = [
            (0x1000, 0x020000ef_u32),
            (0x1004, 0x00c0006f),
            (0x1010, 0x010000ef),
            (0x1014, 0x00128293),
            (0x1020, 0x00128293),
            (0x1024, 0x00008067),
        ];
        let mut bytes = symbol_fixture(&[
            ("minikernel::softtrap::entry", 0x1000, 8),
            ("minikernel::grant::auth", 0x1010, 8),
            ("memcpy", 0x1020, 8),
        ]);
        let code = u32::from_le_bytes(bytes[68..72].try_into().unwrap()) as usize;
        for &(pc, word) in &program {
            let at = code + (pc - 0x1000) as usize;
            bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
        let _symbols = SymbolSession::start_with_symbol_timing(&bytes).unwrap();
        for host in backends {
            for strategy in [
                ExecutionStrategy::ComplianceFocused,
                ExecutionStrategy::PerformanceOptimized,
            ] {
                for mode in [
                    FormalLoop::Reference,
                    FormalLoop::ReferenceQuiet,
                    FormalLoop::SpecializedQuiet,
                ] {
                    for detailed in [false, true] {
                        let make_vm = || {
                            let mut vm = formal_vm_with_strategy(strategy.clone());
                            for &(pc, word) in &program {
                                vm.state.memory.store_word(pc, word).unwrap();
                            }
                            #[cfg(all(
                                feature = "host-mmu",
                                target_os = "linux",
                                target_arch = "x86_64"
                            ))]
                            if host {
                                publish_host_runtime(&mut vm);
                                vm.ensure_host_execution_thread().unwrap();
                            }
                            let _ = host;
                            vm
                        };
                        let mut plain = make_vm();
                        let expected = plain.run_to_exit_status_with_loop(8, mode);
                        let mut observed = make_vm();
                        EVENTS.with_borrow_mut(Vec::clear);
                        let session = if detailed {
                            Session::start_with_context_mode(
                                |_| None,
                                |_| {},
                                record,
                                CallerContextMode::VerifiedCallsV1,
                            )
                        } else {
                            Session::start_with_phase_mode(
                                |_| None,
                                |_| {},
                                phase,
                                CallerContextMode::VerifiedCallsV1,
                            )
                        };
                        observed
                            .configure_execution_phase_observation(&bytes)
                            .unwrap();
                        assert_eq!(observed.run_to_exit_status_with_loop(8, mode), expected);
                        drop(session);
                        assert_eq!(observed.state.pc, plain.state.pc);
                        assert_eq!(observed.state.registers, plain.state.registers);
                        assert_eq!(observed.state.private_state(), plain.state.private_state());
                        assert_eq!(observed.state.csrs.cycle, plain.state.csrs.cycle);
                        assert_eq!(observed.state.csrs.instret, plain.state.csrs.instret);
                        EVENTS.with_borrow(|events| {
                            if detailed {
                                for family in ["kernel.entry", "kernel.auth"] {
                                    assert!(
                                        events.contains(&Some(ExecutionIdentity {
                                            family,
                                            symbol_id: Some(2)
                                        })),
                                        "{mode:?} {events:?}"
                                    );
                                }
                            } else {
                                assert_eq!(
                                    events.as_slice(),
                                    &[
                                        Some(ExecutionIdentity {
                                            family: "kernel.entry",
                                            symbol_id: None
                                        }),
                                        Some(ExecutionIdentity {
                                            family: "kernel.auth",
                                            symbol_id: None
                                        }),
                                        None
                                    ]
                                );
                            }
                        });
                    }
                }
            }
        }
    }

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn symbol_context_reaches_all_formal_loops_without_changing_state() {
        use super::super::workload_observation::guest::{SymbolSession, tests::symbol_fixture};
        use super::super::workload_stage::{ExecutionIdentity, Session};
        thread_local! {
            static EVENTS: std::cell::RefCell<Vec<Option<ExecutionIdentity>>> = const {
                std::cell::RefCell::new(Vec::new())
            };
        }
        fn record(identity: Option<ExecutionIdentity>) {
            EVENTS.with_borrow_mut(|events| events.push(identity));
        }
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        let backends = [false];
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let backends = [false, true];
        for host in backends {
            for strategy in [
                ExecutionStrategy::ComplianceFocused,
                ExecutionStrategy::PerformanceOptimized,
            ] {
                for mode in [
                    FormalLoop::Reference,
                    FormalLoop::ReferenceQuiet,
                    FormalLoop::SpecializedQuiet,
                ] {
                    for terminal in [0x00128293u32, 0xffff_ffff] {
                        let program = [0x00128293u32, 0x00128293, 0x00128293, terminal];
                        let mut bytes = symbol_fixture(&[
                            ("generic::a", 0x1000, 4),
                            ("generic::b", 0x1004, 4),
                            ("generic::c", 0x100c, 4),
                        ]);
                        let code = u32::from_le_bytes(bytes[68..72].try_into().unwrap()) as usize;
                        for (index, instruction) in program.iter().enumerate() {
                            bytes[code + index * 4..code + index * 4 + 4]
                                .copy_from_slice(&instruction.to_le_bytes());
                        }
                        let _symbols = SymbolSession::start_with_symbol_timing(&bytes).unwrap();
                        let make_vm = || {
                            let mut vm = formal_vm_with_strategy(strategy.clone());
                            for (index, instruction) in program.iter().enumerate() {
                                vm.state
                                    .memory
                                    .store_word(0x1000 + index as u32 * 4, *instruction)
                                    .unwrap();
                            }
                            #[cfg(all(
                                feature = "host-mmu",
                                target_os = "linux",
                                target_arch = "x86_64"
                            ))]
                            if host {
                                publish_host_runtime(&mut vm);
                                vm.ensure_host_execution_thread().unwrap();
                            }
                            let _ = host;
                            vm
                        };
                        let mut plain = make_vm();
                        let expected = plain.run_to_exit_status_with_loop(4, mode);
                        let mut observed = make_vm();
                        EVENTS.with_borrow_mut(Vec::clear);
                        let session = Session::start_with_context(|_| None, |_| {}, record);
                        observed
                            .configure_execution_phase_observation(&bytes)
                            .unwrap();
                        let actual = observed.run_to_exit_status_with_loop(4, mode);
                        drop(session);
                        assert_eq!(actual, expected);
                        assert_eq!(observed.state.pc, plain.state.pc);
                        assert_eq!(observed.state.registers, plain.state.registers);
                        assert_eq!(observed.state.private_state(), plain.state.private_state());
                        assert_eq!(observed.state.csrs.cycle, plain.state.csrs.cycle);
                        assert_eq!(observed.state.csrs.instret, plain.state.csrs.instret);
                        EVENTS.with_borrow(|events| {
                            assert_eq!(
                                events.as_slice(),
                                &[
                                    Some(ExecutionIdentity {
                                        family: "kernel.unclassified",
                                        symbol_id: Some(0)
                                    }),
                                    Some(ExecutionIdentity {
                                        family: "kernel.unclassified",
                                        symbol_id: Some(1)
                                    }),
                                    Some(ExecutionIdentity {
                                        family: "kernel.unclassified",
                                        symbol_id: None
                                    }),
                                    Some(ExecutionIdentity {
                                        family: "kernel.unclassified",
                                        symbol_id: Some(2)
                                    }),
                                    None,
                                ]
                            )
                        });
                    }
                }
            }
        }
    }

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn execution_phase_observer_preserves_formal_loop_state_and_error_exit() {
        use super::super::workload_stage::Session;
        thread_local! {
            static EVENTS: std::cell::RefCell<Vec<Option<&'static str>>> = const {
                std::cell::RefCell::new(Vec::new())
            };
        }
        fn record(phase: Option<&'static str>) {
            EVENTS.with_borrow_mut(|events| events.push(phase));
        }
        for mode in [
            FormalLoop::Reference,
            FormalLoop::ReferenceQuiet,
            FormalLoop::SpecializedQuiet,
        ] {
            for instruction in [0x00128293u32, 0xffff_ffff] {
                let make_vm = || {
                    let mut vm = formal_vm();
                    vm.state.memory.store_word(0x1000, instruction).unwrap();
                    vm
                };
                let mut plain = make_vm();
                let expected = plain.run_to_exit_status_with_loop(1, mode);
                let mut observed = make_vm();
                EVENTS.with_borrow_mut(Vec::clear);
                let session = Session::start_with_phase(|_| None, |_| {}, record);
                let actual = observed.run_to_exit_status_with_loop(1, mode);
                drop(session);
                assert_eq!(actual, expected);
                assert_eq!(observed.state.pc, plain.state.pc);
                assert_eq!(observed.state.registers, plain.state.registers);
                assert_eq!(
                    observed.state.private_state().unwrap().gas_left(),
                    plain.state.private_state().unwrap().gas_left()
                );
                assert_eq!(
                    observed.metrics.compliance.base.instructions_executed,
                    plain.metrics.compliance.base.instructions_executed
                );
                EVENTS.with_borrow(|events| {
                    assert_eq!(events.as_slice(), &[Some("kernel.unclassified"), None]);
                });
            }
        }
    }

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn execution_phase_tracks_real_user_kernel_hcall_return_and_oog() {
        use super::super::workload_stage::Session;
        thread_local! {
            static EVENTS: std::cell::RefCell<Vec<Option<&'static str>>> = const {
                std::cell::RefCell::new(Vec::new())
            };
        }
        fn record(phase: Option<&'static str>) {
            EVENTS.with_borrow_mut(|events| events.push(phase));
        }
        for mode in [
            FormalLoop::Reference,
            FormalLoop::ReferenceQuiet,
            FormalLoop::SpecializedQuiet,
        ] {
            let make_vm = || {
                canonical_user_vm_with_host_roundtrip(ExecutionStrategy::ComplianceFocused, true)
            };
            let mut plain = make_vm();
            let expected = plain.run_to_exit_status_with_loop(14, mode);
            let mut observed = make_vm();
            EVENTS.with_borrow_mut(Vec::clear);
            let session = Session::start_with_phase(|_| None, |_| {}, record);
            let actual = observed.run_to_exit_status_with_loop(14, mode);
            drop(session);
            assert_eq!(actual, expected);
            assert_eq!(observed.state.registers, plain.state.registers);
            assert_eq!(observed.state.private_state(), plain.state.private_state());
            assert_eq!(observed.state.csrs.cycle, plain.state.csrs.cycle);
            assert_eq!(observed.state.csrs.instret, plain.state.csrs.instret);
            assert_eq!(observed.state.memory.load_word(0x2200).unwrap(), 1);
            assert_eq!(
                observed.state.memory.read_bytes(0x2000, 0x200).unwrap(),
                plain.state.memory.read_bytes(0x2000, 0x200).unwrap()
            );
            EVENTS.with_borrow(|events| {
                assert_eq!(
                    events.as_slice(),
                    &[
                        Some("guest.execute"),
                        Some("kernel.unclassified"),
                        Some("guest.execute"),
                        None
                    ]
                );
            });

            let probe = canonical_user_vm(ExecutionStrategy::ComplianceFocused);
            let setup_gas = 1000 - probe.state.private_state().unwrap().gas_left();
            let make_oog = || {
                canonical_user_vm_with_program(
                    ExecutionStrategy::ComplianceFocused,
                    false,
                    None,
                    setup_gas + 1,
                )
            };
            let mut plain = make_oog();
            let expected = plain.run_to_exit_status_with_loop(3, mode);
            let mut observed = make_oog();
            EVENTS.with_borrow_mut(Vec::clear);
            let session = Session::start_with_phase(|_| None, |_| {}, record);
            let actual = observed.run_to_exit_status_with_loop(3, mode);
            drop(session);
            assert_eq!(actual, expected);
            assert_eq!(observed.state.registers, plain.state.registers);
            assert_eq!(observed.state.private_state(), plain.state.private_state());
            EVENTS.with_borrow(|events| {
                assert_eq!(events.first(), Some(&Some("guest.execute")));
                assert_eq!(events.last(), Some(&None));
            });
        }
    }

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn execution_phase_distinguishes_security_helpers_and_registered_function_code() {
        use super::super::workload_observation::FunctionImage;
        let mut vm = formal_vm();
        use super::super::workload_observation::guest::{SymbolSession, tests::symbol_fixture};
        let bytes = symbol_fixture(&[("memcpy", 0x1400, 0x100), ("memset", 0x1800, 0x100)]);
        let _symbols = SymbolSession::start_with_symbol_timing(&bytes).unwrap();
        vm.execution_phase_classifier
            .configure_callers(&bytes)
            .unwrap();
        vm.caller_tracker = Some(Box::default());
        vm.state
            .configure_security_module_cfi(
                vec![(0x1400, 0x1500, 256)],
                [0x1600, 0x1604, 0x1608, 0x160c],
            )
            .unwrap();
        vm.state.registers[1] = 0x1084;
        vm.state.registers[2] = 0x3000;
        vm.state
            .validate_security_control_flow(0x1080, 0x1400)
            .unwrap();
        vm.state.pc = 0x1400;
        assert_eq!(vm.execution_phase(), "kernel.auth/security");
        assert_eq!(
            vm.observed_execution_identity(true),
            super::super::workload_stage::ExecutionIdentity {
                family: "kernel.auth/security",
                symbol_id: None
            }
        );
        vm.state.registers[1] = 0x1444;
        vm.state
            .validate_security_control_flow(0x1440, 0x1600)
            .unwrap();
        vm.state.pc = 0x1600;
        assert_eq!(vm.execution_phase(), "kernel.unclassified");
        vm.state
            .validate_security_control_flow(0x1600, 0x1444)
            .unwrap();
        vm.state.pc = 0x1444;
        assert_eq!(vm.execution_phase(), "kernel.auth/security");
        assert_eq!(
            vm.observed_execution_identity(true),
            super::super::workload_stage::ExecutionIdentity {
                family: "kernel.auth/security",
                symbol_id: None
            }
        );
        vm.state
            .validate_security_control_flow(0x1444, 0x1084)
            .unwrap();
        vm.state.pc = 0x1800;
        assert_eq!(vm.execution_phase(), "kernel.unclassified");
        vm.state.enable_workload_observation();
        vm.state
            .workload_observation
            .as_mut()
            .unwrap()
            .function_images
            .push(FunctionImage {
                module_id: 1,
                start: 0x1800,
                end: 0x1900,
                entry: 0x1800,
            });
        assert_eq!(vm.execution_phase(), "guest.execute");
        assert_eq!(
            vm.observed_execution_identity(true),
            super::super::workload_stage::ExecutionIdentity {
                family: "guest.execute",
                symbol_id: None
            }
        );
        vm.state.pc = 0x1900;
        assert_eq!(vm.execution_phase(), "kernel.unclassified");
    }

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn execution_phase_lightweight_counts_keeps_function_ranges_exact() {
        use super::super::workload_observation::FunctionImage;
        let mut vm = formal_vm();
        vm.state.enable_workload_counts();
        vm.state.pc = 0x1800;
        assert_eq!(vm.execution_phase(), "kernel.unclassified");
        // A synthetic immutable registry isolates the classifier contract;
        // production ranges are installed by the validated runtime publisher.
        vm.state
            .workload_observation
            .as_mut()
            .unwrap()
            .function_images
            .push(FunctionImage {
                module_id: 1,
                start: 0x1800,
                end: 0x1900,
                entry: 0x1800,
            });
        for (pc, phase) in [
            (0x17fc, "kernel.unclassified"),
            (0x1800, "guest.execute"),
            (0x18fc, "guest.execute"),
            (0x1900, "kernel.unclassified"),
        ] {
            vm.state.pc = pc;
            assert_eq!(vm.execution_phase(), phase);
        }
        let observer = vm.state.workload_observation.as_ref().unwrap();
        assert!(observer.counts_only);
        assert!(observer.function_calls.is_empty());
    }

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn execution_phase_rejects_legacy_timing_but_keeps_count_and_off_loops() {
        use super::super::workload_stage::Session;
        for sparse in [false, true] {
            let run_legacy = |vm: &mut BaseVMImpl| {
                if sparse {
                    vm.run_sparse_perf_loop_pages(1)
                } else {
                    vm.run_dense_perf_loop(1)
                }
            };
            let make_vm = || {
                let mut vm = formal_vm_with_strategy(ExecutionStrategy::PerformanceOptimized);
                if sparse {
                    vm.state.memory = GuestMemory::new_sparse(0x8000);
                }
                vm.state.memory.store_word(0x1000, 0x00128293).unwrap();
                vm
            };
            run_legacy(&mut make_vm()).unwrap();
            {
                let _count = Session::start(|_| None, |_| {});
                let mut vm = make_vm();
                vm.configure_execution_phase_observation(b"not an ELF")
                    .unwrap();
                run_legacy(&mut vm).unwrap();
            }
            {
                let _timed = Session::start_with_phase(|_| None, |_| {}, |_| {});
                let mut vm = make_vm();
                assert!(run_legacy(&mut vm).unwrap_err().contains("unsupported"));
                assert_eq!(vm.state.pc, 0x1000);
                assert_eq!(vm.state.registers[5], 0);
            }
        }
    }

    fn formal_vm_with_strategy(strategy: ExecutionStrategy) -> BaseVMImpl {
        formal_vm_with_backend(strategy, MemoryBackendKind::SoftwareMmu)
    }

    fn formal_vm_with_backend(
        strategy: ExecutionStrategy,
        backend: MemoryBackendKind,
    ) -> BaseVMImpl {
        // Host-only product artifacts reject Software at every public
        // constructor. These unit tests still need an internal Software
        // reference machine for cross-route equivalence; the private test-only
        // constructor does not create a deployable selection path.
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let mut vm = if cfg!(feature = "host-mmu-only") && backend == MemoryBackendKind::SoftwareMmu
        {
            BaseVMImpl::with_executor(
                "exit-test".to_string(),
                "1".to_string(),
                "exit classification".to_string(),
                0x8000,
                BaseInstructionExecutor::new(strategy),
                backend,
            )
        } else {
            BaseVMImpl::try_new_with_memory_backend(
                "exit-test".to_string(),
                "1".to_string(),
                "exit classification".to_string(),
                strategy,
                0x8000,
                backend,
            )
            .unwrap()
        };
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        let mut vm = BaseVMImpl::try_new_with_memory_backend(
            "exit-test".to_string(),
            "1".to_string(),
            "exit classification".to_string(),
            strategy,
            0x8000,
            backend,
        )
        .unwrap();
        assert!(
            vm.active_memory_backend().is_err(),
            "construction is not activation"
        );
        enable_formal_vm(&mut vm);
        vm
    }

    fn enable_formal_vm(vm: &mut BaseVMImpl) {
        enable_formal_vm_with_slots(vm, 1);
    }

    fn enable_formal_vm_with_slots(vm: &mut BaseVMImpl, max_slots: u32) {
        let backend_pages = (vm.state.memory.logical_len() / GuestMemory::PAGE_SIZE) as u32;
        vm.state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: backend_pages,
            alloc_base_page: 8,
            alloc_limit_page: backend_pages,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots,
        });
        bootstrap_identity_pages(&mut vm.state.memory_views, 0x1000, 1, PAGE_R | PAGE_X, None)
            .unwrap();
        bootstrap_identity_pages(&mut vm.state.memory_views, 0x2000, 2, PAGE_R | PAGE_W, None)
            .unwrap();
        vm.state.memory_views.mark_kernel_code(0x1000, 1).unwrap();
        vm.state.memory_views.mark_kernel_only(0x2000, 2).unwrap();
        if vm.memory_backend_kind() == MemoryBackendKind::HostMmu {
            vm.state
                .memory_views
                .seal_kernel_read_only(0x2000, 1)
                .unwrap();
        }
        let view = vm
            .state
            .memory_views
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap();
        vm.state.pc = 0x1000;
        vm.enable_call_gate(CallGateConfig {
            kernel_entry: txplane_abi::suite::stable_v1::entry::KernelEntryConfigV1 {
                abi_version: txplane_abi::suite::stable_v1::core::TXPLANE_ABI_V1,
                entry_pc: 0x1000,
                stack_top: 0x4000,
                control_page_va: 0x2000,
            },
            initial_memory_view: view,
            user_slot_span: 0x4000,
            user_range: MemoryRange::new(0x4000, 0x4000 + max_slots * 0x4000),
            kernel_range: MemoryRange::new(0, 0x4000),
            initial_gas: 100,
        })
        .unwrap();
    }

    #[test]
    fn performance_loops_fall_back_for_reserved_shift_and_fence_i_encodings() {
        for sparse in [false, true] {
            for instruction in [
                0x0000_100Fu32, // FENCE.I is outside the frozen RV32IM profile.
                0x0200_1013,    // SLLI with reserved imm[11:5].
                0x0200_5013,    // SRLI with reserved imm[11:5].
                0x4200_5013,    // SRAI with an unsupported funct7.
            ] {
                let make_vm = |strategy| {
                    let mut vm = formal_vm_with_strategy(strategy);
                    if sparse {
                        vm.state.memory = GuestMemory::new_sparse(0x8000);
                    }
                    vm.state
                        .memory
                        .write_bytes(0x1000, &instruction.to_le_bytes())
                        .unwrap();
                    vm
                };

                let mut optimized = make_vm(ExecutionStrategy::PerformanceOptimized);
                let mut reference = make_vm(ExecutionStrategy::DevelopmentFriendly);
                let optimized_result = optimized.run_execution_loop_quiet(1);
                let reference_result = reference.run_execution_loop_quiet(1);

                assert_eq!(
                    optimized_result.is_ok(),
                    reference_result.is_ok(),
                    "execution result differs for {instruction:#010x}, sparse={sparse}"
                );
                assert_eq!(
                    optimized.state.pc, reference.state.pc,
                    "PC differs for {instruction:#010x}, sparse={sparse}"
                );
                assert_ne!(
                    optimized.state.pc, 0x1004,
                    "reserved encoding retired for {instruction:#010x}, sparse={sparse}"
                );
                assert_eq!(
                    optimized.state.registers, reference.state.registers,
                    "registers differ for {instruction:#010x}, sparse={sparse}"
                );
            }
        }
    }

    #[test]
    fn formal_shared_fetch_matches_private_backing_loop() {
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            for steps in [1, 8, 200] {
                let mut shared = formal_vm_with_strategy(strategy.clone());
                let mut reference = formal_vm_with_strategy(strategy.clone());
                let mut page = [0u8; 4096];
                // Repeated same-page dispatch with reads, writes and branches ends when gas runs out.
                for (i, word) in [
                    0x00100293u32,
                    0x00002337,
                    0x00532023,
                    0x00032383,
                    0xff9ff06f,
                ]
                .iter()
                .enumerate()
                {
                    page[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
                }
                shared.state.memory = GuestMemory::new_sparse(0x8000);
                shared
                    .state
                    .memory
                    .adopt_shared_page(1, std::sync::Arc::new(page))
                    .unwrap();
                reference.state.memory.write_bytes(0x1000, &page).unwrap();
                let actual = shared.run_execution_loop_quiet(steps);
                let expected = reference.run_execution_loop_quiet(steps);
                assert_eq!(actual, expected);
                assert_eq!(shared.state.pc, reference.state.pc);
                assert_eq!(shared.state.registers, reference.state.registers);
                assert_eq!(
                    shared.state.private_state(),
                    reference.state.private_state()
                );
                assert_eq!(
                    shared.state.guest_termination,
                    reference.state.guest_termination
                );
                assert_eq!(shared.state.csrs.cycle, reference.state.csrs.cycle);
                assert_eq!(shared.state.csrs.instret, reference.state.csrs.instret);
                assert_eq!(
                    shared.state.memory.load_word(0x2000),
                    reference.state.memory.load_word(0x2000)
                );
            }
        }
    }

    #[test]
    fn shared_fetch_rebinds_after_ecall_context_roundtrip_to_same_pc() {
        use crate::core::call_gate::{CONTEXT_RECORD_V1_SIZE, ExecutionMode, VmPrivateStateV1};
        use crate::core::syscall::HCALL_CONTEXT;
        use txplane_abi::suite::stable_v1::core::PAGE_U;

        fn install_context(vm: &mut BaseVMImpl, view: u32) {
            vm.state.store_word(0x2100, view).unwrap();
            vm.state.store_word(0x2104, 0x4000).unwrap();
            for index in 0..32 {
                vm.state
                    .store_word(0x2108 + index * 4, if index == 2 { 0x8000 } else { 0 })
                    .unwrap();
            }
            vm.state.set_register(10, 0x2100);
            vm.state.set_register(11, CONTEXT_RECORD_V1_SIZE);
            vm.state.set_register(12, 0);
            vm.state.set_register(13, 0);
            vm.state.set_register(17, HCALL_CONTEXT);
            vm.execute_instruction(0x73, false).unwrap();
        }

        for change in 0..3 {
            let mut vm = formal_vm();
            let boot = vm.state.private_state().unwrap().active_memory_view();
            vm.state
                .install_private_state(VmPrivateStateV1::new(100_000, boot));
            bootstrap_identity_pages(&mut vm.state.memory_views, 0x4000, 1, PAGE_R | PAGE_X, None)
                .unwrap();
            bootstrap_identity_pages(&mut vm.state.memory_views, 0x5000, 3, PAGE_R | PAGE_W, None)
                .unwrap();
            let view = vm.state.memory_views.create_slot_view(0).unwrap();
            vm.state
                .memory_views
                .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
                .unwrap();
            vm.state
                .memory_views
                .set_view_perm(view, 0x5000, 3, PAGE_U | PAGE_R | PAGE_W)
                .unwrap();
            vm.state
                .memory_views
                .publish_cold_backing(0, 1, view)
                .unwrap();
            vm.state.memory = GuestMemory::new_sparse(0x8000);
            let mut page = [0; 4096];
            page[..4].copy_from_slice(&0x73u32.to_le_bytes());
            vm.state
                .memory
                .adopt_shared_page(4, std::sync::Arc::new(page))
                .unwrap();
            install_context(&mut vm, view);
            assert_eq!(
                vm.state.private_state().unwrap().mode(),
                ExecutionMode::User
            );
            assert_eq!(vm.state.pc, 0x4000);
            let mut cache = SharedFetchPageCache::default();
            assert!(
                !vm.instruction_executor
                    .prepare_instruction_fetch_active(&mut vm.state)
                    .unwrap()
            );
            let fetched = vm.fetch_instruction_after_gate_cached(&mut cache).unwrap();
            assert_eq!(fetched, (0x73, false));
            vm.execute_instruction(fetched.0, fetched.1).unwrap();
            assert_eq!(
                vm.state.private_state().unwrap().mode(),
                ExecutionMode::Kernel
            );
            assert_eq!(vm.state.pc, 0x1000);

            if change == 1 {
                // Simulate the Host replacing physical storage at a boundary. The same VA and page number can now
                // refer to different code. Preserve the Kernel control page and private data. T8 tests deployment
                // and activation separately.
                let prefix = vm.state.memory.read_bytes(0, 0x4000).unwrap();
                let suffix = vm.state.memory.read_bytes(0x5000, 0x3000).unwrap();
                let mut replacement = GuestMemory::new_sparse(0x8000);
                replacement.write_bytes(0, &prefix).unwrap();
                replacement.write_bytes(0x5000, &suffix).unwrap();
                page[..4].copy_from_slice(&0x00700293u32.to_le_bytes());
                replacement
                    .adopt_shared_page(4, std::sync::Arc::new(page))
                    .unwrap();
                vm.state.memory = replacement;
            } else if change == 2 {
                vm.state
                    .memory_views
                    .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R)
                    .unwrap();
            }
            install_context(&mut vm, view);
            if change == 2 {
                assert_eq!(
                    vm.state.private_state().unwrap().mode(),
                    ExecutionMode::Kernel
                );
                assert_eq!(vm.state.pc, 0x1004);
                assert_ne!(vm.state.get_register(10), 0);
                continue;
            }
            assert_eq!(
                vm.state.private_state().unwrap().mode(),
                ExecutionMode::User
            );
            assert_eq!(vm.state.pc, 0x4000);
            assert!(
                !vm.instruction_executor
                    .prepare_instruction_fetch_active(&mut vm.state)
                    .unwrap()
            );
            let expected = if change == 1 { 0x00700293 } else { 0x73 };
            let actual = vm.fetch_instruction_after_gate_cached(&mut cache).unwrap();
            assert_eq!(actual, (expected, false));
            assert_eq!(actual, vm.state.fetch_instruction().unwrap());
            if change == 1 {
                vm.execute_instruction(actual.0, actual.1).unwrap();
                assert_eq!(vm.state.get_register(5), 7);
                assert_eq!(vm.state.pc, 0x4004);
            }
        }
    }

    #[test]
    fn warmed_shared_fetch_obeys_user_projection_revocation_and_view_switch() {
        use txplane_abi::suite::stable_v1::core::PAGE_U;
        for change in 0..3 {
            let mut vm = formal_vm();
            bootstrap_identity_pages(&mut vm.state.memory_views, 0x4000, 1, PAGE_R | PAGE_X, None)
                .unwrap();
            let view = vm.state.memory_views.create_slot_view(0).unwrap();
            vm.state
                .memory_views
                .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
                .unwrap();
            vm.state.memory_views.backing_id_for_slot(0).unwrap();
            vm.state
                .memory_views
                .publish_cold_backing(0, 1, view)
                .unwrap();
            vm.state.memory = GuestMemory::new_sparse(0x8000);
            vm.state
                .memory
                .adopt_shared_page(4, std::sync::Arc::new([0x13; 4096]))
                .unwrap();
            let private = vm.state.private_state_mut().unwrap();
            private.install_active_memory_view(view);
            private.enter_user_mode();
            vm.state.pc = 0x4000;
            let mut cache = SharedFetchPageCache::default();
            assert!(
                !vm.instruction_executor
                    .prepare_instruction_fetch_active(&mut vm.state)
                    .unwrap()
            );
            assert_eq!(
                vm.fetch_instruction_after_gate_cached(&mut cache).unwrap(),
                (0x13131313, false)
            );
            let before_gas = vm.state.private_state().unwrap().gas_left();
            // Warm VMState's alternate instruction translation cache too. Revocation must take effect on both fetch
            // paths.
            assert_eq!(vm.state.fetch_instruction().unwrap(), (0x13131313, false));
            let before_cycle = vm.state.csrs.cycle;
            match change {
                0 => {
                    vm.state
                        .memory_views
                        .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R)
                        .unwrap();
                }
                1 => {
                    vm.state
                        .memory_views
                        .clear_view_perm(view, 0x4000, 1)
                        .unwrap();
                }
                _ => {
                    let empty = vm.state.memory_views.create_slot_view(0).unwrap();
                    vm.state
                        .private_state_mut()
                        .unwrap()
                        .install_active_memory_view(empty);
                }
            }
            // The PC and physical page survive, but the previous authorization has expired.
            assert!(
                vm.instruction_executor
                    .validated_fetch_physical(&vm.state)
                    .is_none()
            );
            let original = vm.state.fetch_instruction();
            assert!(original.is_err());
            assert_eq!(vm.fetch_instruction_after_gate_cached(&mut cache), original);
            assert!(
                vm.instruction_executor
                    .prepare_instruction_fetch_active(&mut vm.state)
                    .unwrap()
            );
            assert_eq!(vm.state.pc, 0x1000);
            assert_eq!(
                vm.state.private_state().unwrap().mode(),
                super::super::call_gate::ExecutionMode::Kernel
            );
            assert_eq!(vm.state.private_state().unwrap().gas_left(), before_gas);
            assert_eq!(vm.state.csrs.cycle, before_cycle);
        }
    }

    #[test]
    fn warmed_shared_fetch_does_not_authorize_other_or_unaligned_addresses() {
        let mut vm = formal_vm();
        vm.state.memory = GuestMemory::new_sparse(0x8000);
        vm.state
            .memory
            .adopt_shared_page(1, std::sync::Arc::new([0x13; 4096]))
            .unwrap();
        let mut cache = SharedFetchPageCache::default();
        assert!(
            !vm.instruction_executor
                .prepare_instruction_fetch_active(&mut vm.state)
                .unwrap()
        );
        assert_eq!(
            vm.fetch_instruction_after_gate_cached(&mut cache).unwrap(),
            (0x13131313, false)
        );
        for pc in [0x1002, 0x2000, 0x4000] {
            vm.state.pc = pc;
            let cached = vm.fetch_instruction_after_gate_cached(&mut cache);
            let original = vm.state.fetch_instruction();
            assert!(original.is_err(), "invalid instruction fetch address {pc:#x}");
            assert_eq!(cached, original);
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_decode_cache_is_keyed_by_pc_and_complete_publication_identity() {
        // Static metadata must not enlarge the 4,096-entry hot table.
        assert_eq!(
            std::mem::size_of::<crate::core::instruction_executor::PreparedHostCachedInstruction>(),
            16
        );
        assert_eq!(std::mem::size_of::<HostDecodedOp>(), 24);
        let identity = super::super::host_mmu::HostInstructionCacheIdentity {
            engine_id: 1,
            publication_id: 2,
            authorization_revision: 3,
            canonical_generation: 4,
            kernel_mode: false,
            view_id: 5,
            execution_epoch: 6,
        };
        let pc = 0x1000;
        let executor = BaseInstructionExecutor::new(ExecutionStrategy::ComplianceFocused);
        let prepared = executor.prepare_host_cached_instruction(0x0010_8093, false);
        let mut cache = HostDecodeCache::new(&executor);
        let identity_tag = cache.activate(identity);
        let op = HostDecodedOp {
            key: CacheLookupKey::new(identity_tag, pc),
            prepared,
        };
        cache.insert(op);

        // A hit borrows the resident fact, rather than returning an aggregate
        // copy. No mutation is possible until this shared borrow ends.
        assert!(std::ptr::eq(
            cache.get(identity_tag, pc).unwrap(),
            &cache.slots[HostDecodeCache::index(pc)],
        ));
        assert_eq!(
            cache
                .get(identity_tag, pc)
                .map(|hit| hit.prepared.instruction()),
            Some(op.prepared.instruction())
        );
        let mut stale = identity;
        stale.canonical_generation += 1;
        let stale_tag = cache.activate(stale);
        assert!(cache.get(stale_tag, pc).is_none());
        stale = identity;
        stale.execution_epoch += 1;
        let stale_tag = cache.activate(stale);
        assert!(cache.get(stale_tag, pc).is_none());
        stale = identity;
        stale.view_id += 1;
        let stale_tag = cache.activate(stale);
        assert!(cache.get(stale_tag, pc).is_none());
        for stale in [
            super::super::host_mmu::HostInstructionCacheIdentity {
                engine_id: identity.engine_id + 1,
                ..identity
            },
            super::super::host_mmu::HostInstructionCacheIdentity {
                publication_id: identity.publication_id + 1,
                ..identity
            },
            super::super::host_mmu::HostInstructionCacheIdentity {
                authorization_revision: identity.authorization_revision + 1,
                ..identity
            },
            super::super::host_mmu::HostInstructionCacheIdentity {
                kernel_mode: !identity.kernel_mode,
                ..identity
            },
        ] {
            let stale_tag = cache.activate(stale);
            assert!(cache.get(stale_tag, pc).is_none());
        }
        assert_eq!(cache.activate(identity), identity_tag);
        assert!(cache.get(identity_tag, pc).is_some());

        let next_word_pc = pc + 4;
        cache.insert(HostDecodedOp {
            key: CacheLookupKey::new(identity_tag, next_word_pc),
            ..op
        });
        assert!(cache.get(identity_tag, pc).is_some());
        assert!(cache.get(identity_tag, next_word_pc).is_some());

        let colliding_pc = pc + (HOST_BB_CACHE_SLOTS as u32 * 4);
        cache.insert(HostDecodedOp {
            key: CacheLookupKey::new(identity_tag, colliding_pc),
            ..op
        });
        assert!(cache.get(identity_tag, pc).is_none());
        assert!(cache.get(identity_tag, colliding_pc).is_some());
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_decode_cache_exact_key_preserves_all_bits_and_slot_layout() {
        use super::super::instruction_executor::PreparedHostCachedInstruction;
        assert_eq!(std::mem::size_of::<PreparedHostCachedInstruction>(), 16);
        assert_eq!(std::mem::size_of::<HostDecodedOp>(), 24);
        assert!(NonZeroU32::new(0).is_none());
        let executor = BaseInstructionExecutor::new(ExecutionStrategy::ComplianceFocused);
        let prepared = executor.prepare_host_cached_instruction(0x0010_8093, false);
        for tag in [1, 0x8000_0000, u32::MAX] {
            let tag = NonZeroU32::new(tag).unwrap();
            for pc in [0, 4, 0x8000_0000, u32::MAX - 3, u32::MAX] {
                let mut cache = HostDecodeCache::new(&executor);
                let key = CacheLookupKey::new(tag, pc);
                assert_eq!(key.pc(), pc);
                assert_ne!(key, CacheLookupKey::EMPTY);
                assert!(cache.get(tag, pc).is_none());
                cache.insert(HostDecodedOp { key, prepared });
                assert!(cache.get(tag, pc).is_some());
                for bit in 0..32 {
                    if let Some(changed_tag) = NonZeroU32::new(tag.get() ^ (1 << bit)) {
                        assert_ne!(key, CacheLookupKey::new(changed_tag, pc));
                        assert!(cache.get(changed_tag, pc).is_none());
                    }
                    assert_ne!(key, CacheLookupKey::new(tag, pc ^ (1 << bit)));
                    assert!(cache.get(tag, pc ^ (1 << bit)).is_none());
                }
            }
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_decode_cache_tag_exhaustion_clears_before_reusing_tags() {
        let identity = super::super::host_mmu::HostInstructionCacheIdentity {
            engine_id: 1,
            publication_id: 2,
            authorization_revision: 3,
            canonical_generation: 4,
            kernel_mode: true,
            view_id: 5,
            execution_epoch: 6,
        };
        let second = super::super::host_mmu::HostInstructionCacheIdentity {
            publication_id: identity.publication_id + 1,
            ..identity
        };
        let third = super::super::host_mmu::HostInstructionCacheIdentity {
            execution_epoch: identity.execution_epoch + 1,
            ..identity
        };
        let executor = BaseInstructionExecutor::new(ExecutionStrategy::ComplianceFocused);
        let mut cache = HostDecodeCache::new(&executor);
        let first_tag = cache.activate_with_tag_limit::<2>(identity);
        let second_tag = cache.activate_with_tag_limit::<2>(second);
        assert_eq!(first_tag.get(), 1);
        assert_eq!(second_tag.get(), 2);
        cache.insert(HostDecodedOp {
            key: CacheLookupKey::new(first_tag, 0),
            prepared: executor.prepare_host_cached_instruction(0x0010_8093, false),
        });
        cache.insert(HostDecodedOp {
            key: CacheLookupKey::new(second_tag, 4),
            prepared: executor.prepare_host_cached_instruction(0x0020_8093, false),
        });
        // Existing identities still retain their exact tags at capacity.
        assert_eq!(cache.activate_with_tag_limit::<2>(identity), first_tag);
        assert!(cache.get(first_tag, 0).is_some());
        assert!(cache.get(second_tag, 4).is_some());

        let third_tag = cache.activate_with_tag_limit::<2>(third);
        assert_eq!(third_tag, first_tag);
        assert_eq!(cache.identities, vec![third]);
        assert!(cache.slots.iter().all(|op| op.key == CacheLookupKey::EMPTY));
        assert!(cache.get(third_tag, 0).is_none());
        assert!(cache.get(second_tag, 4).is_none());
        cache.insert(HostDecodedOp {
            key: CacheLookupKey::new(third_tag, 0),
            prepared: executor.prepare_host_cached_instruction(0x0030_8093, false),
        });
        assert_eq!(
            cache.get(third_tag, 0).unwrap().prepared.instruction(),
            0x0030_8093
        );
        let reactivated_first = cache.activate_with_tag_limit::<2>(identity);
        assert_eq!(reactivated_first.get(), 2);
        assert!(cache.get(reactivated_first, 0).is_none());
        // A second reset must also invalidate the newly populated generation.
        assert_eq!(cache.activate_with_tag_limit::<2>(second).get(), 1);
        assert!(cache.get(third_tag, 0).is_none());
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_decode_cache_ends_at_every_control_or_system_opcode() {
        let executor = BaseInstructionExecutor::new(ExecutionStrategy::ComplianceFocused);
        for opcode in [0x63, 0x67, 0x6f] {
            assert!(
                executor
                    .prepare_host_cached_instruction(opcode, false)
                    .ends_block()
            );
        }
        for opcode in [0x03, 0x13, 0x23, 0x33] {
            assert!(
                !executor
                    .prepare_host_cached_instruction(opcode, false)
                    .ends_block()
            );
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_runtime_boundary_constructor_accepts_performance_but_never_reopens_raw_execution() {
        let mut vm = formal_vm_with_backend(
            ExecutionStrategy::ComplianceFocused,
            MemoryBackendKind::HostMmu,
        );
        assert_eq!(
            vm.active_memory_backend().unwrap(),
            MemoryBackendKind::HostMmu
        );
        assert_eq!(
            vm.state.memory_backend_state(),
            super::super::memory_backend::MemoryBackendState::HostActive
        );
        assert!(
            vm.state
                .host_mmu_runtime()
                .unwrap()
                .kernel_windows()
                .is_some()
        );
        vm.reclaim().unwrap();
        vm.release_reclaimed_session().unwrap();
        assert!(vm.active_memory_backend().is_err());
        let unsupported = BaseVMImpl::try_new_with_memory_backend(
            "raw".into(),
            "1".into(),
            "unsupported".into(),
            ExecutionStrategy::PerformanceOptimized,
            0x8000,
            MemoryBackendKind::HostMmu,
        );
        assert!(unsupported.is_err());
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn publish_host_runtime(vm: &mut BaseVMImpl) {
        vm.state.initialize_host_mmu_runtime().unwrap();
        let transaction = MemoryTransaction::begin(&vm.state.memory_views);
        let runtime = vm.state.host_mmu_runtime.as_mut().unwrap();
        let prepared = runtime
            .prepare_transaction(
                transaction,
                &mut vm.state.memory_views,
                &vm.state.memory,
                None,
            )
            .unwrap();
        runtime.install(prepared).unwrap();
    }

    #[cfg(all(
        feature = "workload-measurement",
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn execution_phase_host_loops_preserve_canonical_store_and_gas() {
        use super::super::workload_stage::Session;
        thread_local! {
            static EVENTS: std::cell::RefCell<Vec<Option<&'static str>>> = const {
                std::cell::RefCell::new(Vec::new())
            };
        }
        fn record(phase: Option<&'static str>) {
            EVENTS.with_borrow_mut(|events| events.push(phase));
        }
        for strategy in [
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::PerformanceOptimized,
        ] {
            for mode in [
                FormalLoop::Reference,
                FormalLoop::ReferenceQuiet,
                FormalLoop::SpecializedQuiet,
            ] {
                let make_vm = || {
                    let mut vm = formal_vm_with_strategy(strategy.clone());
                    for (index, instruction) in [0x0003_2283u32, 0x0012_8293, 0x0053_2023]
                        .into_iter()
                        .enumerate()
                    {
                        vm.state
                            .memory
                            .store_word(0x1000 + index as u32 * 4, instruction)
                            .unwrap();
                    }
                    vm.state.memory.store_word(0x2300, 41).unwrap();
                    vm.state.set_register(6, 0x2300);
                    publish_host_runtime(&mut vm);
                    // Match the production bootstrap's retained thread lease;
                    // SpecializedQuiet assumes that its caller owns it.
                    vm.ensure_host_execution_thread().unwrap();
                    vm
                };
                let mut plain = make_vm();
                let expected = plain.run_to_exit_status_with_loop(3, mode);
                let mut observed = make_vm();
                EVENTS.with_borrow_mut(Vec::clear);
                let session = Session::start_with_phase(|_| None, |_| {}, record);
                let actual = observed.run_to_exit_status_with_loop(3, mode);
                drop(session);
                assert_eq!(actual, expected);
                assert_eq!(observed.state.registers, plain.state.registers);
                assert_eq!(observed.state.private_state(), plain.state.private_state());
                assert_eq!(observed.state.csrs.cycle, plain.state.csrs.cycle);
                assert_eq!(observed.state.csrs.instret, plain.state.csrs.instret);
                assert_eq!(
                    observed
                        .state
                        .host_mmu_runtime()
                        .unwrap()
                        .canonical()
                        .read::<4>(0x2300)
                        .map(u32::from_le_bytes)
                        .unwrap(),
                    42,
                    "{strategy:?} {mode:?} {actual:?}"
                );
                EVENTS.with_borrow(|events| {
                    assert_eq!(events.as_slice(), &[Some("kernel.unclassified"), None])
                });
            }
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_runtime_boundary_interpreter_fetch_load_and_store_use_host_windows() {
        for strategy in [
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::PerformanceOptimized,
        ] {
            let mut vm = formal_vm_with_strategy(strategy);
            // LW x5, 0(x6); ADDI x5, x5, 1; SW x5, 0(x6).
            for (index, instruction) in [0x0003_2283u32, 0x0012_8293, 0x0053_2023]
                .into_iter()
                .enumerate()
            {
                vm.state
                    .memory
                    .store_word(0x1000 + index as u32 * 4, instruction)
                    .unwrap();
            }
            vm.state.memory.store_word(0x2300, 41).unwrap();
            vm.state.set_register(6, 0x2300);
            publish_host_runtime(&mut vm);

            // Deliberately diverge the legacy container after publication.
            // Fetch and load must still observe canonical Host bytes, while
            // the final store must not maintain a second mutable GuestMemory
            // truth. PerformanceOptimized must not reopen its direct-memory
            // loop merely because it was selected before Host activation.
            vm.state.memory.store_word(0x1000, 0x0030_0293).unwrap();
            vm.state.memory.store_word(0x2300, 9).unwrap();

            vm.run_execution_loop_quiet(3).unwrap();

            assert_eq!(vm.state.get_register(5), 42);
            assert_eq!(vm.state.memory.load_word(0x2300).unwrap(), 9);
            assert_eq!(
                vm.state
                    .host_mmu_runtime()
                    .unwrap()
                    .canonical()
                    .read::<4>(0x2300)
                    .map(u32::from_le_bytes)
                    .unwrap(),
                42
            );
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn bb1_static_classification_preserves_illegal_encoding_and_gas_order() {
        for instruction in [
            0x0262_8333u32, // MUL x6,x5,x6, valid M class.
            0x0462_8333,    // Reserved register funct7.
            0x4012_9313,    // Reserved SLLI funct7.
            0x0000_100f,    // Unsupported FENCE.I.
            0x0002_b303,    // Unsupported load width.
            0x0062_b023,    // Unsupported store width.
        ] {
            for prefix in [0, 100] {
                let mut quiet = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
                let mut reference = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
                for vm in [&mut quiet, &mut reference] {
                    vm.state.set_register(5, 0x2300);
                    vm.state.set_register(6, 7);
                    for index in 0..prefix {
                        vm.state
                            .memory
                            .store_word(0x1000 + index * 4, 0x0000_0013)
                            .unwrap();
                    }
                    vm.state
                        .memory
                        .store_word(0x1000 + prefix * 4, instruction)
                        .unwrap();
                    publish_host_runtime(vm);
                }
                let actual = quiet.run_execution_loop_quiet(prefix + 1);
                let expected = reference.run_execution_loop_with_opts(prefix + 1, true, |_| Ok(()));
                assert_eq!(
                    actual, expected,
                    "word={instruction:#010x}, prefix={prefix}"
                );
                assert_eq!(quiet.state.registers, reference.state.registers);
                assert_eq!(quiet.state.pc, reference.state.pc);
                assert_eq!(quiet.state.private_state(), reference.state.private_state());
                assert_eq!(quiet.state.csrs.instret, reference.state.csrs.instret);
                if prefix == 100 {
                    assert_eq!(quiet.state.guest_termination, Some(VmExitClass::OutOfGas));
                    assert_eq!(quiet.state.get_register(6), 7);
                }
            }
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_default_block_path_preserves_system_and_jalr_boundaries() {
        let mut system = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
        for (index, instruction) in [
            0x0010_0293u32, // ADDI x5,x0,1.
            0x0010_0073,    // EBREAK: never cached or run under the scope.
            0x0090_0313,    // ADDI x6,x0,9: must not retire after halt.
        ]
        .into_iter()
        .enumerate()
        {
            system
                .state
                .memory
                .store_word(0x1000 + index as u32 * 4, instruction)
                .unwrap();
        }
        publish_host_runtime(&mut system);
        system.run_execution_loop_quiet(3).unwrap();
        assert_eq!(system.state.get_register(5), 1);
        assert_eq!(system.state.get_register(6), 0);
        assert_eq!(system.state.exit_code, Some(0));

        let mut jalr = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
        jalr.state.set_register(5, 0x1008);
        for (address, instruction) in [
            (0x1000, 0x0002_8067u32), // JALR x0,0(x5).
            (0x1004, 0x0070_0393),    // ADDI x7,x0,7: skipped.
            (0x1008, 0x0090_0313),    // ADDI x6,x0,9: target.
        ] {
            jalr.state.memory.store_word(address, instruction).unwrap();
        }
        publish_host_runtime(&mut jalr);
        jalr.run_execution_loop_quiet(2).unwrap();
        assert_eq!(jalr.state.get_register(6), 9);
        assert_eq!(jalr.state.get_register(7), 0);
        assert_eq!(jalr.state.pc, 0x100c);
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_scope_interval_preserves_long_step_limits_gas_metrics_and_csr_boundaries() {
        for strategy in [
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::PerformanceOptimized,
        ] {
            for limit in [63, 64, 65, 127, 128, 129, 255, 256, 257, 513] {
                let mut quiet = formal_vm_with_strategy(strategy.clone());
                let mut reference = formal_vm_with_strategy(strategy.clone());
                for vm in [&mut quiet, &mut reference] {
                    let view = vm.state.private_state().unwrap().active_memory_view();
                    vm.state
                        .install_private_state(super::super::call_gate::VmPrivateStateV1::new(
                            10_000, view,
                        ));
                    for index in 0..limit + 1 {
                        let instruction = match index {
                            59 => 0x0040_006f,       // Short block ends at the former scope=60.
                            65 | 130 => 0xc000_22f3, // CSRRS x5,cycle,x0.
                            _ => 0x0013_0313,        // ADDI x6,x6,1.
                        };
                        vm.state
                            .memory
                            .store_word(0x1000 + index * 4, instruction)
                            .unwrap();
                    }
                    publish_host_runtime(vm);
                }
                let actual = quiet.run_execution_loop_quiet(limit);
                let expected = reference.run_execution_loop_with_opts(limit, true, |_| Ok(()));
                assert_eq!(actual, expected, "limit={limit}");
                assert_eq!(quiet.state.pc, 0x1000 + limit * 4);
                assert_eq!(quiet.state.pc, reference.state.pc);
                assert_eq!(quiet.state.registers, reference.state.registers);
                assert_eq!(quiet.state.gas_left(), 10_000 - u64::from(limit));
                assert_eq!(quiet.state.gas_left(), reference.state.gas_left());
                assert_eq!(quiet.state.csrs.cycle, reference.state.csrs.cycle);
                assert_eq!(quiet.state.csrs.instret, reference.state.csrs.instret);
                assert_eq!(
                    quiet.metrics.performance.base.instructions_executed,
                    u64::from(limit)
                );
                assert_eq!(
                    quiet.metrics.performance.base.instructions_executed,
                    reference.metrics.performance.base.instructions_executed
                );
                assert_eq!(
                    quiet.metrics.compliance.base.instructions_executed,
                    reference.metrics.compliance.base.instructions_executed
                );
                quiet.run_execution_loop_quiet(1).unwrap();
            }
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_scope_interval_user_kernel_memory_fault_and_oog_match_eager() {
        use txplane_abi::suite::stable_v1::core::PAGE_U;
        for strategy in [
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::PerformanceOptimized,
        ] {
            for user in [false, true] {
                for prefix in [63u32, 64, 65, 127, 128, 129, 255, 256, 257] {
                    // Success, insufficient Gas for SW, unaligned Guest SW,
                    // and a real no-permission D-window access.
                    for failure in 0..4 {
                        let gas = if failure == 1 {
                            u64::from(prefix) + 2
                        } else {
                            10_000
                        };
                        let mut actual = formal_vm_with_strategy(strategy.clone());
                        let mut reference = formal_vm_with_strategy(strategy.clone());
                        let data = if user { 0x5000 } else { 0x3000 };
                        let pc = if user { 0x4000 } else { 0x1000 };
                        for vm in [&mut actual, &mut reference] {
                            let view = if user {
                                bootstrap_identity_pages(
                                    &mut vm.state.memory_views,
                                    0x4000,
                                    1,
                                    PAGE_R | PAGE_X,
                                    None,
                                )
                                .unwrap();
                                bootstrap_identity_pages(
                                    &mut vm.state.memory_views,
                                    0x5000,
                                    1,
                                    PAGE_R | PAGE_W,
                                    None,
                                )
                                .unwrap();
                                let view = vm
                                    .state
                                    .memory_views
                                    .create_view(MemoryViewMetadata::user_slot(
                                        0, 0x4000, 0x7000, 0x8000,
                                    ))
                                    .unwrap();
                                vm.state
                                    .memory_views
                                    .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
                                    .unwrap();
                                vm.state
                                    .memory_views
                                    .set_view_perm(view, 0x5000, 1, PAGE_U | PAGE_R | PAGE_W)
                                    .unwrap();
                                vm.state
                                    .memory_views
                                    .publish_cold_backing(0, 1, view)
                                    .unwrap();
                                view
                            } else {
                                vm.state.private_state().unwrap().active_memory_view()
                            };
                            for index in 0..prefix {
                                vm.state
                                    .memory
                                    .store_word(pc + index * 4, 0x0012_8293)
                                    .unwrap(); // ADDI x5,x5,1.
                            }
                            vm.state
                                .memory
                                .store_word(pc + prefix * 4, 0x0053_2023)
                                .unwrap(); // SW x5,0(x6).
                            vm.state
                                .memory
                                .store_word(pc + (prefix + 1) * 4, 0x0003_2383)
                                .unwrap(); // LW x7,0(x6).
                            vm.state.memory.store_word(data, 0x1122_3344).unwrap();
                            vm.state.set_register(
                                6,
                                data + match failure {
                                    2 => 1,
                                    3 => 0x1000,
                                    _ => 0,
                                },
                            );
                            vm.state.pc = pc;
                            vm.state.install_private_state(
                                super::super::call_gate::VmPrivateStateV1::new(gas, view),
                            );
                            if user {
                                vm.state.private_state_mut().unwrap().enter_user_mode();
                            }
                            vm.state
                                .memory_views
                                .seal_kernel_read_only(0x2000, 1)
                                .unwrap();
                            vm.state.initialize_host_mmu_runtime().unwrap();
                            vm.state.register_host_control_region(0x2000, 4096).unwrap();
                            let transaction = MemoryTransaction::begin(&vm.state.memory_views);
                            let runtime = vm.state.host_mmu_runtime.as_mut().unwrap();
                            let prepared = runtime
                                .prepare_transaction(
                                    transaction,
                                    &mut vm.state.memory_views,
                                    &vm.state.memory,
                                    None,
                                )
                                .unwrap();
                            runtime.install(prepared).unwrap();
                        }
                        let steps = prefix + if failure == 0 { 2 } else { 1 };
                        let result = actual.run_execution_loop_quiet(steps);
                        let expected =
                            reference.run_execution_loop_with_opts(steps, true, |_| Ok(()));
                        assert_eq!(
                            result, expected,
                            "user={user} prefix={prefix} failure={failure}"
                        );
                        assert_eq!(actual.state.pc, reference.state.pc);
                        assert_eq!(actual.state.registers, reference.state.registers);
                        assert_eq!(
                            actual.state.private_state(),
                            reference.state.private_state()
                        );
                        assert_eq!(
                            actual.state.guest_termination,
                            reference.state.guest_termination
                        );
                        assert_eq!(actual.state.csrs.cycle, reference.state.csrs.cycle);
                        assert_eq!(actual.state.csrs.instret, reference.state.csrs.instret);
                        assert_eq!(
                            actual.metrics.performance.base.instructions_executed,
                            reference.metrics.performance.base.instructions_executed
                        );
                        for vm in [&actual, &reference] {
                            assert_eq!(
                                vm.state
                                    .host_mmu_runtime()
                                    .unwrap()
                                    .canonical()
                                    .read::<4>(data)
                                    .map(u32::from_le_bytes)
                                    .unwrap(),
                                if failure == 0 { prefix } else { 0x1122_3344 }
                            );
                        }
                        if failure == 1 {
                            assert_eq!(actual.state.guest_termination, Some(VmExitClass::OutOfGas));
                        }
                    }
                }
            }
        }
    }

    #[cfg(all(
        feature = "host-mmu",
        not(feature = "test-support"),
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    mod cached_class_reuse_tests {
        use super::*;
        use txplane_abi::suite::stable_v1::core::PAGE_U;

        fn prepare(
            strategy: ExecutionStrategy,
            user: bool,
            instruction: u32,
            gas: u64,
        ) -> BaseVMImpl {
            let mut vm = formal_vm_with_strategy(strategy);
            let (pc, data, view) = if user {
                bootstrap_identity_pages(
                    &mut vm.state.memory_views,
                    0x4000,
                    1,
                    PAGE_R | PAGE_X,
                    None,
                )
                .unwrap();
                bootstrap_identity_pages(
                    &mut vm.state.memory_views,
                    0x5000,
                    1,
                    PAGE_R | PAGE_W,
                    None,
                )
                .unwrap();
                let view = vm
                    .state
                    .memory_views
                    .create_view(MemoryViewMetadata::user_slot(0, 0x4000, 0x7000, 0x8000))
                    .unwrap();
                vm.state
                    .memory_views
                    .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
                    .unwrap();
                vm.state
                    .memory_views
                    .set_view_perm(view, 0x5000, 1, PAGE_U | PAGE_R | PAGE_W)
                    .unwrap();
                vm.state
                    .memory_views
                    .publish_cold_backing(0, 1, view)
                    .unwrap();
                (0x4000, 0x5000, view)
            } else {
                (
                    0x1000,
                    0x3000,
                    vm.state.private_state().unwrap().active_memory_view(),
                )
            };
            vm.state.memory.store_word(pc, instruction).unwrap();
            vm.state.memory.store_word(pc + 4, 0x0012_8293).unwrap();
            vm.state.memory.store_word(data, 0x1122_3344).unwrap();
            vm.state.set_register(5, 0x1234_5678);
            vm.state.set_register(6, data);
            vm.state.pc = pc;
            vm.state
                .install_private_state(super::super::super::call_gate::VmPrivateStateV1::new(
                    gas, view,
                ));
            if user {
                vm.state.private_state_mut().unwrap().enter_user_mode();
            }
            vm.state
                .memory_views
                .seal_kernel_read_only(0x2000, 1)
                .unwrap();
            vm.state.initialize_host_mmu_runtime().unwrap();
            vm.state.register_host_control_region(0x2000, 4096).unwrap();
            let transaction = MemoryTransaction::begin(&vm.state.memory_views);
            let runtime = vm.state.host_mmu_runtime.as_mut().unwrap();
            let prepared = runtime
                .prepare_transaction(
                    transaction,
                    &mut vm.state.memory_views,
                    &vm.state.memory,
                    None,
                )
                .unwrap();
            runtime.install(prepared).unwrap();
            vm
        }

        #[test]
        fn cached_class_reuse_matches_stepwise_encoding_and_oog_order() {
            for strategy in [
                ExecutionStrategy::ComplianceFocused,
                ExecutionStrategy::PerformanceOptimized,
            ] {
                for user in [false, true] {
                    for gas in [0, 20] {
                        for instruction in [
                            0x0012_8293, // ADDI.
                            0x0203_1293, // Invalid SLLI encoding.
                            0x0262_8333, // MUL.
                            0x0462_8333, // Invalid register encoding.
                            0x0003_2283, // LW.
                            0x0003_3283, // Invalid LOAD width: still Memory.
                            0x0053_2023, // SW.
                            0x0053_3023, // Invalid STORE width: still Memory.
                            0x0040_006f, // JAL +4.
                            0x0000_2463, // Invalid branch condition.
                            0x0003_1067, // Invalid JALR encoding.
                            0x0000_000f, // FENCE.
                            0x0000_100f, // Unsupported FENCE.I.
                            0xffff_ffff, // Unknown opcode.
                        ] {
                            let mut actual = prepare(strategy.clone(), user, instruction, gas);
                            let mut reference = prepare(strategy.clone(), user, instruction, gas);
                            #[cfg(feature = "mmu-flow-profile")]
                            crate::core::mmu_flow_profile::reset();
                            let result = actual.run_execution_loop_quiet(1);
                            let expected =
                                reference.run_execution_loop_with_opts(1, true, |_| Ok(()));
                            let class = |result: Result<(), String>| {
                                result.map_err(|error| VmExitStatus::from_error(error).class)
                            };
                            assert_eq!(
                                class(result),
                                class(expected),
                                "{strategy:?}/{user}/{gas}/{instruction:08x}"
                            );
                            assert_eq!(actual.state.registers, reference.state.registers);
                            assert_eq!(actual.state.pc, reference.state.pc);
                            assert_eq!(actual.state.gas_left(), reference.state.gas_left());
                            assert_eq!(
                                actual.state.private_state(),
                                reference.state.private_state()
                            );
                            assert_eq!(
                                actual.state.guest_termination,
                                reference.state.guest_termination
                            );
                            assert_eq!(actual.state.csrs.cycle, reference.state.csrs.cycle);
                            assert_eq!(actual.state.csrs.instret, reference.state.csrs.instret);
                            assert_eq!(
                                actual.metrics.performance.base.instructions_executed,
                                reference.metrics.performance.base.instructions_executed
                            );
                            let data = if user { 0x5000 } else { 0x3000 };
                            for address in [
                                data, 0x2000, 0x2004, 0x2008, 0x200c, 0x2010, 0x2014, 0x2018,
                                0x201c,
                            ] {
                                let read = |vm: &BaseVMImpl| {
                                    vm.state
                                        .host_mmu_runtime()
                                        .unwrap()
                                        .canonical()
                                        .read::<4>(address)
                                        .unwrap()
                                };
                                assert_eq!(read(&actual), read(&reference));
                            }
                        }
                    }
                }
            }
        }

        #[test]
        fn cached_class_reuse_keeps_memory_guard_refusal_before_oog() {
            let _thread = crate::core::host_mmu::ExecutionThreadLease::acquire().unwrap();
            for instruction in [0x0003_3283, 0x0053_3023] {
                let mut owner =
                    prepare(ExecutionStrategy::ComplianceFocused, false, instruction, 0);
                let mut foreign =
                    prepare(ExecutionStrategy::ComplianceFocused, false, instruction, 0);
                let interval = owner
                    .state
                    .begin_host_execution_interval()
                    .unwrap()
                    .unwrap();
                let proof = interval.cached_block();
                let prepared = owner
                    .instruction_executor
                    .prepare_host_cached_instruction(instruction, false);
                let mut pending = 0;
                let charge = foreign
                    .instruction_executor
                    .ensure_host_execution_ready()
                    .unwrap();
                let result = foreign
                    .instruction_executor
                    .execute_instruction_after_cached_block_deferred::<false>(
                        &prepared,
                        &mut foreign.state,
                        &mut foreign.metrics,
                        &proof,
                        &charge,
                        &mut pending,
                    );
                assert_eq!(
                    VmExitStatus::from_error(result.unwrap_err()).class,
                    VmExitClass::HostFault
                );
                assert_eq!(foreign.state.gas_left(), 0);
                assert_eq!(pending, 0);
                assert_eq!(foreign.state.pc, 0x1000);

                let first = owner
                    .state
                    .begin_bound_host_cached_execution(&proof)
                    .unwrap();
                let charge = owner
                    .instruction_executor
                    .ensure_host_execution_ready()
                    .unwrap();
                let result = owner
                    .instruction_executor
                    .execute_instruction_after_cached_block_deferred::<false>(
                        &prepared,
                        &mut owner.state,
                        &mut owner.metrics,
                        &proof,
                        &charge,
                        &mut pending,
                    );
                assert_eq!(
                    VmExitStatus::from_error(result.unwrap_err()).class,
                    VmExitClass::HostFault
                );
                assert!(first.authorizes_pc(0x1000));
                assert_eq!(pending, 0);
                drop(first);
                let result = owner
                    .instruction_executor
                    .execute_instruction_after_cached_block_deferred::<false>(
                        &prepared,
                        &mut owner.state,
                        &mut owner.metrics,
                        &proof,
                        &charge,
                        &mut pending,
                    );
                assert_eq!(
                    VmExitStatus::from_error(result.unwrap_err()).class,
                    VmExitClass::OutOfGas
                );
                assert_eq!(pending, 0);
                assert_eq!(owner.state.pc, 0x1000);
                assert_eq!(owner.state.gas_left(), 0);
                // The OOG return also drops its guard rather than leaving the marker busy.
                assert!(
                    owner
                        .state
                        .begin_bound_host_cached_execution(&proof)
                        .is_ok()
                );
            }
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_default_block_path_reuses_preflight_branch_outcome() {
        for (rhs, expected_x7, expected_x8) in [(7, 0, 9), (8, 7, 0)] {
            let mut vm = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
            vm.state.set_register(5, 7);
            vm.state.set_register(6, rhs);
            for (address, instruction) in [
                (0x1000, 0x0062_8463u32), // BEQ x5,x6,+8.
                (0x1004, 0x0070_0393),    // ADDI x7,x0,7: fall-through.
                (0x1008, 0x0090_0413),    // ADDI x8,x0,9: taken target.
            ] {
                vm.state.memory.store_word(address, instruction).unwrap();
            }
            publish_host_runtime(&mut vm);
            let gas_before = vm.state.gas_left();

            vm.run_execution_loop_quiet(2).unwrap();

            assert_eq!(vm.state.get_register(7), expected_x7);
            assert_eq!(vm.state.get_register(8), expected_x8);
            assert_eq!(gas_before - vm.state.gas_left(), 2);
        }
    }

    #[cfg(all(
        feature = "host-mmu",
        not(feature = "test-support"),
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn host_scope_interval_short_block_does_not_force_a_proof_at_64() {
        let mut vm = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
        for index in 0..96u32 {
            vm.state
                .memory
                .store_word(
                    0x1000 + index * 4,
                    if index == 59 {
                        0x0040_006f
                    } else {
                        0x0012_8293
                    },
                )
                .unwrap();
        }
        publish_host_runtime(&mut vm);
        // Real block entries are 0,16,32,48,60,76. An extra proof at64
        // would consume this injection and return a HostFault.
        CACHED_PROOF_FAILURE.with(|s| s.set(Some(64)));
        let result = vm.run_execution_loop_quiet(80);
        let remaining = CACHED_PROOF_FAILURE.with(|s| s.take());
        assert_eq!(result, Ok(()));
        assert_eq!(remaining, Some(64));
        assert_eq!(vm.state.pc, 0x1140);
        assert_eq!(vm.state.csrs.instret, 80);
    }

    #[cfg(all(
        feature = "mmu-flow-profile",
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn host_default_block_path_prefills_a_cold_straight_line_block() {
        use crate::core::mmu_flow_profile::{self, Counter};

        let mut vm = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
        for index in 0..3u32 {
            vm.state
                .memory
                .store_word(0x1000 + index * 4, 0x0012_8293) // ADDI x5,x5,1.
                .unwrap();
        }
        publish_host_runtime(&mut vm);
        let gas_before = vm.state.gas_left();

        mmu_flow_profile::reset();
        vm.run_execution_loop_quiet(3).unwrap();
        let snapshot = mmu_flow_profile::snapshot();
        // Watchpoints must see each real fetch in test-support builds; that
        // configuration deliberately disables BB1 even for straight-line code.
        let cached = !cfg!(feature = "test-support");
        assert_eq!(
            snapshot.counter(Counter::HostBbCacheMisses),
            if cached { 1 } else { 3 }
        );
        assert_eq!(snapshot.counter(Counter::HostBbBlocks), u64::from(cached));
        assert_eq!(
            snapshot.counter(Counter::HostBbCacheHits),
            if cached { 3 } else { 0 }
        );
        assert_eq!(
            snapshot.counter(Counter::HostBbStraightFastOps),
            if cached { 3 } else { 0 }
        );
        assert_eq!(
            snapshot.counter(Counter::HostBbExecuteSamples),
            u64::from(cached)
        );
        assert_eq!(
            snapshot.counter(Counter::HostBbChargeSamples),
            u64::from(cached)
        );
        assert_eq!(
            snapshot.counter(Counter::HostBbClassifySamples),
            u64::from(cached)
        );
        assert_eq!(
            snapshot.counter(Counter::HostBbBodySamples),
            u64::from(cached)
        );
        assert_eq!(snapshot.counter(Counter::HostLoopScopeOpenSamples), 1);
        assert_eq!(snapshot.counter(Counter::HostLoopScopeContextSamples), 1);
        assert_eq!(
            snapshot.counter(Counter::HostLoopScopeLeaseAcquireSamples),
            1
        );
        assert!(!snapshot.overflowed);
        assert_eq!(
            snapshot.counter(Counter::HostBbCacheLookupOuterAttempts),
            if cached { 2 } else { 0 }
        );
        assert_eq!(
            snapshot.counter(Counter::HostBbCacheLookupInnerAttempts),
            if cached { 3 } else { 0 }
        );
        assert_eq!(gas_before - vm.state.gas_left(), 3);
        assert_eq!(vm.state.get_register(5), 3);
    }

    #[cfg(all(
        feature = "mmu-flow-profile",
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn host_cold_entry_profiles_refetch_of_an_existing_hot_successor() {
        use crate::core::mmu_flow_profile::{self, Counter};

        let mut vm = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
        for (address, instruction) in [
            (0x1000, 0x0014_0413u32), // A: ADDI x8,x8,1; initially cold.
            (0x1004, 0x0012_8293),    // B: ADDI x5,x5,1.
            (0x1008, 0x0013_0313),    // C: ADDI x6,x6,1.
            (0x100c, 0xff5f_f06f),    // D: JAL x0,-12 to A.
        ] {
            vm.state.memory.store_word(address, instruction).unwrap();
        }
        vm.state.pc = 0x1004;
        publish_host_runtime(&mut vm);

        mmu_flow_profile::reset();
        vm.run_execution_loop_quiet(4).unwrap();
        let snapshot = mmu_flow_profile::snapshot();
        let cached = !cfg!(feature = "test-support");

        assert_eq!(vm.state.get_register(5), 1);
        assert_eq!(vm.state.get_register(6), 1);
        assert_eq!(vm.state.get_register(8), 1);
        assert_eq!(
            snapshot.counter(Counter::HostBbCacheMisses),
            if cached { 2 } else { 4 }
        );
        assert_eq!(
            snapshot.counter(Counter::HostBbFetchCurrentAttempts),
            if cached { 2 } else { 4 }
        );
        assert_eq!(snapshot.counter(Counter::HostBbFetchJumpAttempts), 0);
        assert_eq!(
            snapshot.counter(Counter::HostBbFetchLookaheadAttempts),
            if cached { 5 } else { 0 }
        );
        assert_eq!(
            snapshot.counter(Counter::HostBbLookaheadExistingRefetches),
            if cached { 3 } else { 0 }
        );
        assert_eq!(snapshot.counter(Counter::HostBbLookaheadStopOnCached), 0);
        assert_eq!(
            snapshot.counter(Counter::Fetches),
            if cached { 7 } else { 4 }
        );
        assert_eq!(
            snapshot.counter(Counter::HostBbLookupCalls),
            snapshot.counter(Counter::HostBbCacheLookupOuterAttempts)
                + snapshot.counter(Counter::HostBbCacheLookupInnerAttempts),
            "diagnostic lookahead peeks must not count as product cache lookups"
        );
    }

    #[cfg(all(
        feature = "host-mmu",
        feature = "mmu-flow-profile",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn hm2_cached_data_population_preserves_user_kernel_and_oog_boundaries() {
        use crate::core::mmu_flow_profile::{self, Counter};
        let cached = !cfg!(feature = "test-support");
        use txplane_abi::suite::stable_v1::core::PAGE_U;

        fn prepare(user: bool, instruction: u32, address: u32, gas: u64) -> BaseVMImpl {
            let mut vm = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
            let (pc, data, view) = if user {
                bootstrap_identity_pages(
                    &mut vm.state.memory_views,
                    0x4000,
                    1,
                    PAGE_R | PAGE_X,
                    None,
                )
                .unwrap();
                bootstrap_identity_pages(
                    &mut vm.state.memory_views,
                    0x5000,
                    1,
                    PAGE_R | PAGE_W,
                    None,
                )
                .unwrap();
                let view = vm
                    .state
                    .memory_views
                    .create_view(MemoryViewMetadata::user_slot(0, 0x4000, 0x7000, 0x8000))
                    .unwrap();
                vm.state
                    .memory_views
                    .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
                    .unwrap();
                vm.state
                    .memory_views
                    .set_view_perm(view, 0x5000, 1, PAGE_U | PAGE_R | PAGE_W)
                    .unwrap();
                (0x4000, 0x5000, view)
            } else {
                (
                    0x1000,
                    0x3000,
                    vm.state.private_state().unwrap().active_memory_view(),
                )
            };
            if user {
                vm.state
                    .memory_views
                    .publish_cold_backing(0, 1, view)
                    .unwrap();
            }
            vm.state.memory.store_word(pc, instruction).unwrap();
            vm.state.memory.store_word(data, 0x89ab_80fe).unwrap();
            vm.state.set_register(5, 0x1234_5678);
            vm.state.set_register(6, address);
            vm.state.set_register(7, 0xdead_beef);
            vm.state.pc = pc;
            vm.state
                .install_private_state(super::super::call_gate::VmPrivateStateV1::new(gas, view));
            if user {
                vm.state.private_state_mut().unwrap().enter_user_mode();
            }
            vm.state
                .memory_views
                .seal_kernel_read_only(0x2000, 1)
                .unwrap();
            vm.state.initialize_host_mmu_runtime().unwrap();
            vm.state.register_host_control_region(0x2000, 4096).unwrap();
            let transaction = MemoryTransaction::begin(&vm.state.memory_views);
            let runtime = vm.state.host_mmu_runtime.as_mut().unwrap();
            let prepared = runtime
                .prepare_transaction(
                    transaction,
                    &mut vm.state.memory_views,
                    &vm.state.memory,
                    None,
                )
                .unwrap();
            runtime.install(prepared).unwrap();
            vm
        }

        for user in [false, true] {
            for store in [false, true] {
                for funct3 in 0..3 {
                    for gas in [2, 3, 20] {
                        for offset in [0, 1] {
                            let data = if user { 0x5000 } else { 0x3000 };
                            // LOAD must still access memory for x0, and rd=rs1
                            // must compute its address from the old rs1 value.
                            for rd in if store { &[5][..] } else { &[0, 5, 6][..] } {
                                let instruction = if store {
                                    (7 << 20) | (6 << 15) | (funct3 << 12) | 0x23
                                } else {
                                    (6 << 15) | (funct3 << 12) | (rd << 7) | 0x03
                                };
                                let mut actual = prepare(user, instruction, data + offset, gas);
                                let mut reference = prepare(user, instruction, data + offset, gas);
                                mmu_flow_profile::reset();
                                let result = actual.run_execution_loop_quiet(1);
                                let snapshot = mmu_flow_profile::snapshot();
                                assert_eq!(
                                    snapshot.counter(Counter::HostBbCacheHits),
                                    u64::from(cached)
                                );
                                assert_eq!(
                                    snapshot.counter(Counter::HostBbSampleTargets),
                                    u64::from(cached)
                                );
                                assert_eq!(snapshot.counter(Counter::HostBbSampleMisses), 0);
                                assert_eq!(
                                    snapshot.counter(Counter::HostBbInstructionSamples),
                                    u64::from(cached)
                                );
                                assert_eq!(
                                    snapshot.counter(Counter::HostBbExecutionGuardSamples),
                                    u64::from(cached)
                                );
                                assert_eq!(
                                    snapshot.counter(Counter::HostBbChargeSamples),
                                    u64::from(cached)
                                );
                                let expected =
                                    reference.run_execution_loop_with_opts(1, true, |_| Ok(()));
                                assert_eq!(result, expected);
                                assert_eq!(actual.state.registers, reference.state.registers);
                                assert_eq!(actual.state.pc, reference.state.pc);
                                assert_eq!(actual.state.gas_left(), reference.state.gas_left());
                                assert_eq!(
                                    actual.state.private_state().unwrap().mode(),
                                    reference.state.private_state().unwrap().mode()
                                );
                                assert_eq!(
                                    actual.state.private_state().unwrap().active_memory_view(),
                                    reference
                                        .state
                                        .private_state()
                                        .unwrap()
                                        .active_memory_view()
                                );
                                assert_eq!(
                                    actual.state.guest_termination,
                                    reference.state.guest_termination
                                );
                                assert_eq!(actual.state.csrs.cycle, reference.state.csrs.cycle);
                                assert_eq!(actual.state.csrs.instret, reference.state.csrs.instret);
                                assert_eq!(
                                    actual
                                        .state
                                        .host_mmu_runtime()
                                        .unwrap()
                                        .canonical()
                                        .read::<4>(data)
                                        .unwrap(),
                                    reference
                                        .state
                                        .host_mmu_runtime()
                                        .unwrap()
                                        .canonical()
                                        .read::<4>(data)
                                        .unwrap()
                                );
                                assert_eq!(
                                    actual
                                        .state
                                        .memory_views
                                        .dirty_backend_pages(0, &actual.state.memory),
                                    reference
                                        .state
                                        .memory_views
                                        .dirty_backend_pages(0, &reference.state.memory)
                                );
                                let (guard, charged, ok) = match (user, store) {
                                    (true, false) => (
                                        Counter::Hm2UserLoadGuards,
                                        Counter::Hm2UserLoadCharged,
                                        Counter::Hm2UserLoadBodyOk,
                                    ),
                                    (true, true) => (
                                        Counter::Hm2UserStoreGuards,
                                        Counter::Hm2UserStoreCharged,
                                        Counter::Hm2UserStoreBodyOk,
                                    ),
                                    (false, false) => (
                                        Counter::Hm2KernelLoadGuards,
                                        Counter::Hm2KernelLoadCharged,
                                        Counter::Hm2KernelLoadBodyOk,
                                    ),
                                    (false, true) => (
                                        Counter::Hm2KernelStoreGuards,
                                        Counter::Hm2KernelStoreCharged,
                                        Counter::Hm2KernelStoreBodyOk,
                                    ),
                                };
                                assert_eq!(snapshot.counter(guard), u64::from(cached));
                                assert_eq!(
                                    snapshot.counter(charged),
                                    u64::from(cached && gas >= 3)
                                );
                                if gas >= 3 && (offset == 0 || funct3 == 0) {
                                    assert_eq!(snapshot.counter(ok), u64::from(cached));
                                }
                                assert!(!snapshot.overflowed);
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(all(
        feature = "host-mmu",
        feature = "mmu-flow-profile",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn hp3_cached_user_store_attribution_preserves_eager_semantics() {
        use crate::core::mmu_flow_profile::{self, Counter};
        let cached = !cfg!(feature = "test-support");
        use txplane_abi::suite::stable_v1::core::PAGE_U;

        fn prepare(instruction: u32, address: u32, gas: u64) -> BaseVMImpl {
            let mut vm = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
            bootstrap_identity_pages(&mut vm.state.memory_views, 0x4000, 1, PAGE_R | PAGE_X, None)
                .unwrap();
            bootstrap_identity_pages(&mut vm.state.memory_views, 0x5000, 1, PAGE_R | PAGE_W, None)
                .unwrap();
            let view = vm
                .state
                .memory_views
                .create_view(MemoryViewMetadata::user_slot(0, 0x4000, 0x7000, 0x8000))
                .unwrap();
            vm.state
                .memory_views
                .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
                .unwrap();
            vm.state
                .memory_views
                .set_view_perm(view, 0x5000, 1, PAGE_U | PAGE_R | PAGE_W)
                .unwrap();
            vm.state
                .memory_views
                .publish_cold_backing(0, 1, view)
                .unwrap();
            vm.state.memory.store_word(0x4000, instruction).unwrap();
            vm.state.memory.store_word(0x5000, 0x89ab_80fe).unwrap();
            vm.state.set_register(5, 0xdead_beef);
            vm.state.set_register(6, address);
            vm.state.pc = 0x4000;
            vm.state
                .install_private_state(super::super::call_gate::VmPrivateStateV1::new(gas, view));
            vm.state.private_state_mut().unwrap().enter_user_mode();
            vm.state
                .memory_views
                .seal_kernel_read_only(0x2000, 1)
                .unwrap();
            vm.state.initialize_host_mmu_runtime().unwrap();
            vm.state.register_host_control_region(0x2000, 4096).unwrap();
            let transaction = MemoryTransaction::begin(&vm.state.memory_views);
            let runtime = vm.state.host_mmu_runtime.as_mut().unwrap();
            let prepared = runtime
                .prepare_transaction(
                    transaction,
                    &mut vm.state.memory_views,
                    &vm.state.memory,
                    None,
                )
                .unwrap();
            runtime.install(prepared).unwrap();
            vm
        }

        for (funct3, expected_word, width_counter) in [
            (0u32, 0x89ab_80ef, Counter::HostBbUserStore8Attempts),
            (1, 0x89ab_beef, Counter::HostBbUserStore16Attempts),
            (2, 0xdead_beef, Counter::HostBbUserStore32Attempts),
        ] {
            for (address, gas) in [
                (0x5000, 20),
                (0x5001, 20),
                (0x5ffc, 20),
                (0x6000, 20),
                (0x5000, 3),
                (0x5000, 2),
            ] {
                let instruction = (5 << 20) | (6 << 15) | (funct3 << 12) | 0x23;
                let mut actual = prepare(instruction, address, gas);
                let mut reference = prepare(instruction, address, gas);
                mmu_flow_profile::reset();
                let result = actual.run_execution_loop_quiet(1);
                let snapshot = mmu_flow_profile::snapshot();
                let expected = reference.run_execution_loop_with_opts(1, true, |_| Ok(()));
                assert_eq!(result, expected);
                assert_eq!(actual.state.registers, reference.state.registers);
                assert_eq!(actual.state.pc, reference.state.pc);
                assert_eq!(actual.state.gas_left(), reference.state.gas_left());
                assert_eq!(
                    actual.state.guest_termination,
                    reference.state.guest_termination
                );
                assert_eq!(actual.state.csrs.cycle, reference.state.csrs.cycle);
                assert_eq!(actual.state.csrs.instret, reference.state.csrs.instret);
                assert_eq!(
                    actual
                        .state
                        .memory_views
                        .dirty_backend_pages(0, &actual.state.memory),
                    reference
                        .state
                        .memory_views
                        .dirty_backend_pages(0, &reference.state.memory),
                );
                assert_eq!(
                    snapshot.counter(Counter::HostBbUserStoreAttempts),
                    u64::from(cached && gas >= 3)
                );
                assert_eq!(
                    snapshot.counter(width_counter),
                    u64::from(cached && gas >= 3)
                );
                assert_eq!(
                    snapshot.counter(Counter::HostBbUserStoreAttempts),
                    snapshot.counter(Counter::HostBbUserStore8Attempts)
                        + snapshot.counter(Counter::HostBbUserStore16Attempts)
                        + snapshot.counter(Counter::HostBbUserStore32Attempts),
                );
                let actual_word = actual
                    .state
                    .host_mmu_runtime()
                    .unwrap()
                    .canonical()
                    .read::<4>(0x5000)
                    .unwrap();
                let reference_word = reference
                    .state
                    .host_mmu_runtime()
                    .unwrap()
                    .canonical()
                    .read::<4>(0x5000)
                    .unwrap();
                assert_eq!(actual_word, reference_word);
                if (0x5000..0x6000).contains(&address) {
                    let word_address = address & !3;
                    assert_eq!(
                        actual
                            .state
                            .host_mmu_runtime()
                            .unwrap()
                            .canonical()
                            .read::<4>(word_address)
                            .unwrap(),
                        reference
                            .state
                            .host_mmu_runtime()
                            .unwrap()
                            .canonical()
                            .read::<4>(word_address)
                            .unwrap(),
                    );
                }
                if address == 0x5000 && gas >= 3 {
                    assert_eq!(u32::from_le_bytes(actual_word), expected_word);
                    assert_eq!(actual.state.pc, 0x4004);
                    assert_eq!(actual.state.gas_left(), gas - 3);
                }
            }
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_cold_block_prefetch_does_not_cross_page_boundary() {
        let mut vm = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
        // The final word of the executable 0x1000 page is valid, while the
        // following 0x2000 page is kernel data and therefore unavailable
        // through the F window. The page preflight prevents speculative
        // access to that page, so the current legal instruction must retire.
        vm.state
            .memory
            .store_word(0x1ffc, 0x0010_0293) // ADDI x5,x0,1.
            .unwrap();
        vm.state.pc = 0x1ffc;
        publish_host_runtime(&mut vm);

        let gas = vm.state.gas_left();
        vm.run_execution_loop_quiet(1).unwrap();
        assert_eq!(vm.state.get_register(5), 1);
        assert_eq!(vm.state.pc, 0x2000);
        assert_eq!(vm.state.gas_left(), gas - 1);
        assert_eq!(vm.state.exit_code, None);
    }

    #[cfg(all(
        feature = "host-mmu",
        not(feature = "test-support"),
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn host_cold_block_prefetch_host_fault_flushes_only_completed_prefix() {
        for class in [0, 1, 2] {
            for strategy in [
                ExecutionStrategy::ComplianceFocused,
                ExecutionStrategy::PerformanceOptimized,
            ] {
                let mut vm = formal_vm_with_strategy(strategy);
                for index in 0..40 {
                    vm.state
                        .memory
                        .store_word(0x1000 + index * 4, 0x0012_8293)
                        .unwrap();
                }
                publish_host_runtime(&mut vm);
                let gas = vm.state.gas_left();
                LOOKAHEAD_FAILURE.with(|failure| failure.set(Some((0x1044, class))));
                let result = vm.run_execution_loop_quiet(17);
                LOOKAHEAD_FAILURE.with(|failure| assert_eq!(failure.get(), None));
                let retired = if class == 2 { 17 } else { 16 };
                if class == 2 {
                    result.unwrap();
                } else {
                    let error = result.unwrap_err();
                    assert!(
                        error.contains(if class == 0 {
                            "HostFault"
                        } else {
                            "KernelFault"
                        }),
                        "{error}"
                    );
                }
                assert_eq!(vm.state.pc, 0x1000 + retired * 4);
                assert_eq!(vm.state.get_register(5), retired);
                assert_eq!(gas - vm.state.gas_left(), u64::from(retired));
                let perf = vm.instruction_executor.uses_performance_metrics();
                assert_eq!(
                    vm.state.csrs.instret,
                    if perf { 0 } else { u64::from(retired) }
                );
                let metrics = if perf {
                    &vm.metrics.performance.base
                } else {
                    &vm.metrics.compliance.base
                };
                assert_eq!(metrics.instructions_executed, u64::from(retired));
                assert_eq!(
                    vm.state.host_mmu_runtime().unwrap().state(),
                    if class == 2 {
                        super::super::memory_backend::MemoryBackendState::HostActive
                    } else {
                        super::super::memory_backend::MemoryBackendState::HostFaulted
                    }
                );
                if class != 2 {
                    assert!(vm.state.begin_host_instruction_scope().is_err());
                }
            }
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_cold_block_prefetch_guest_fault_does_not_preempt_current_instruction() {
        use txplane_abi::suite::stable_v1::core::PAGE_U;
        let mut vm = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
        bootstrap_identity_pages(&mut vm.state.memory_views, 0x4000, 1, PAGE_R | PAGE_X, None)
            .unwrap();
        bootstrap_identity_pages(&mut vm.state.memory_views, 0x5000, 1, PAGE_R | PAGE_W, None)
            .unwrap();
        let view = vm
            .state
            .memory_views
            .create_view(MemoryViewMetadata::user_slot(0, 0x4000, 0x7000, 0x8000))
            .unwrap();
        vm.state
            .memory_views
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        vm.state
            .memory_views
            .set_view_perm(view, 0x5000, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        vm.state
            .memory_views
            .publish_cold_backing(0, 1, view)
            .unwrap();
        vm.state.pc = 0x4ffc;
        vm.state.memory.store_word(0x4ffc, 0x0010_0293).unwrap();
        vm.state
            .install_private_state(super::super::call_gate::VmPrivateStateV1::new(100, view));
        vm.state.private_state_mut().unwrap().enter_user_mode();
        publish_host_runtime(&mut vm);
        vm.run_execution_loop_quiet(1).unwrap();
        assert_eq!(vm.state.get_register(5), 1);
        assert_eq!(vm.state.pc, 0x5000);
        assert_eq!(vm.state.gas_left(), 99);
        assert_eq!(
            vm.state.private_state().unwrap().mode(),
            super::super::call_gate::ExecutionMode::User
        );
        assert_eq!(
            vm.state.host_mmu_runtime().unwrap().state(),
            super::super::memory_backend::MemoryBackendState::HostActive
        );
        assert_eq!(vm.state.csrs.instret, 1);
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn p4_host_scalar_completion_preserves_old_and_current_step_boundaries() {
        for store_step in [31u32, 32, 33, 63, 64, 65] {
            let mut quiet = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
            let mut reference = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
            let mut code = vec![0x0012_8293; (store_step - 1) as usize]; // ADDI x5,x5,1.
            code.extend([0x0053_2023, 0x0003_2383, 0xc000_2473]); // SW; LW x7; CSRRS x8,cycle.
            for vm in [&mut quiet, &mut reference] {
                vm.state.set_register(5, 41);
                vm.state.set_register(6, 0x2300);
                for (index, instruction) in code.iter().enumerate() {
                    vm.state
                        .memory
                        .store_word(0x1000 + index as u32 * 4, *instruction)
                        .unwrap();
                }
                publish_host_runtime(vm);
            }
            let actual = quiet.run_execution_loop_quiet(code.len() as u32);
            let expected =
                reference.run_execution_loop_with_opts(code.len() as u32, true, |_| Ok(()));
            assert_eq!(actual, expected);
            assert_eq!(quiet.state.registers, reference.state.registers);
            assert_eq!(quiet.state.pc, reference.state.pc);
            assert_eq!(quiet.state.csrs.cycle, reference.state.csrs.cycle);
            assert_eq!(quiet.state.csrs.instret, reference.state.csrs.instret);
            assert_eq!(quiet.state.get_register(7), 41 + store_step - 1);
            for vm in [&quiet, &reference] {
                assert_eq!(
                    vm.state
                        .host_mmu_runtime()
                        .unwrap()
                        .canonical()
                        .read::<4>(0x2300)
                        .map(u32::from_le_bytes)
                        .unwrap(),
                    41 + store_step - 1
                );
            }
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_quiet_segment_batching_matches_eager_metrics_and_csr_visibility() {
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            let mut quiet = formal_vm_with_strategy(strategy.clone());
            let mut reference = formal_vm_with_strategy(strategy.clone());
            let mut code = vec![0x0013_0313u32; 40]; // ADDI x6, x6, 1.
            code.push(0xc000_22f3); // CSRRS x5, cycle, x0.
            code.push(0x0090_0393); // ADDI x7, x0, 9.

            for vm in [&mut quiet, &mut reference] {
                for (index, instruction) in code.iter().enumerate() {
                    vm.state
                        .memory
                        .store_word(0x1000 + index as u32 * 4, *instruction)
                        .unwrap();
                }
                publish_host_runtime(vm);
            }

            let actual = quiet.run_execution_loop_quiet(code.len() as u32);
            let expected =
                reference.run_execution_loop_with_opts(code.len() as u32, true, |_| Ok(()));
            assert_eq!(actual, expected);
            assert_eq!(quiet.state.pc, reference.state.pc);
            assert_eq!(quiet.state.registers, reference.state.registers);
            assert_eq!(quiet.state.csrs.cycle, reference.state.csrs.cycle);
            assert_eq!(quiet.state.csrs.instret, reference.state.csrs.instret);
            assert_eq!(quiet.state.get_register(6), 40);
            assert_eq!(quiet.state.get_register(7), 9);
            assert_eq!(
                quiet.state.get_register(5),
                if matches!(strategy, ExecutionStrategy::PerformanceOptimized) {
                    0
                } else {
                    41
                }
            );
            for (actual, expected) in [
                (
                    &quiet.metrics.performance.base,
                    &reference.metrics.performance.base,
                ),
                (
                    &quiet.metrics.compliance.base,
                    &reference.metrics.compliance.base,
                ),
                (
                    &quiet.metrics.development.base,
                    &reference.metrics.development.base,
                ),
                (
                    &quiet.metrics.extensible.base,
                    &reference.metrics.extensible.base,
                ),
            ] {
                assert_eq!(actual.instructions_executed, expected.instructions_executed);
                assert_eq!(actual.cycles_used, expected.cycles_used);
                assert_eq!(actual.memory_accesses, expected.memory_accesses);
            }
        }
    }

    #[cfg(all(
        feature = "mmu-flow-profile",
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn host_bootstrap_publish_profile_has_ordered_prepare_install() {
        use crate::core::mmu_flow_profile::{self, Phase};

        mmu_flow_profile::reset();
        let mut factory = mmu_flow_profile::begin(Phase::Factory);
        let mut gate = mmu_flow_profile::begin(Phase::FactoryBootstrapGateEnable);
        let mut vm = formal_vm_with_backend(
            ExecutionStrategy::ComplianceFocused,
            MemoryBackendKind::HostMmu,
        );
        gate.finish(true);
        factory.finish(true);
        let snapshot = mmu_flow_profile::snapshot();
        assert!(!snapshot.overflowed);
        let event = |phase| {
            let matching: Vec<_> = snapshot
                .events
                .iter()
                .filter(|e| e.phase == phase)
                .collect();
            assert_eq!(matching.len(), 1, "{phase:?}");
            assert!(matching[0].success);
            matching[0]
        };
        let publish = event(Phase::FactoryHostBootstrapPublish);
        let prepare = event(Phase::FactoryHostBootstrapPrepareTransaction);
        let install = event(Phase::FactoryHostBootstrapRuntimeInstall);
        assert_eq!(prepare.parent_id, Some(publish.id));
        assert_eq!(install.parent_id, Some(publish.id));
        assert!(publish.start_ns <= prepare.start_ns);
        assert!(prepare.start_ns + prepare.elapsed_ns <= install.start_ns);
        assert!(install.start_ns + install.elapsed_ns <= publish.start_ns + publish.elapsed_ns);
        assert_eq!(event(Phase::HostInstall).parent_id, Some(install.id));
        vm.reclaim().unwrap();
    }

    // Exercise the actual production decode-cache route, not test-support's
    // per-fetch observer route. Compare values, eager Gas and canonical bytes.
    #[cfg(all(
        feature = "host-mmu",
        not(feature = "test-support"),
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn bb1_kernel_scalar_widths_preserve_values_gas_and_scope_routing() {
        for (funct3, width, expected) in [
            (0u32, 1usize, 0xffff_ff80),
            (1, 2, 0xffff_8180),
            (2, 4, 0x8382_8180),
            (4, 1, 0x80),
            (5, 2, 0x8180),
        ] {
            let mut vm = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
            let load = (6 << 15) | (funct3 << 12) | (5 << 7) | 0x03;
            let store = (5 << 20) | (7 << 15) | ((funct3 & 3) << 12) | 0x23;
            vm.state.memory.store_word(0x1000, load).unwrap();
            vm.state.memory.store_word(0x1004, store).unwrap();
            vm.state.memory.store_word(0x2300, 0x8382_8180).unwrap();
            vm.state.memory.store_word(0x2310, 0x5555_5555).unwrap();
            vm.state.set_register(6, 0x2300);
            vm.state.set_register(7, 0x2310);
            publish_host_runtime(&mut vm);
            let gas_before = vm.state.gas_left();
            #[cfg(feature = "mmu-flow-profile")]
            crate::core::mmu_flow_profile::reset();
            vm.run_execution_loop_quiet(2).unwrap();
            assert_eq!(vm.state.get_register(5), expected);
            assert_eq!(gas_before - vm.state.gas_left(), 6);
            let mut bytes = [0x55; 4];
            bytes[..width].copy_from_slice(&expected.to_le_bytes()[..width]);
            assert_eq!(
                vm.state
                    .host_mmu_runtime()
                    .unwrap()
                    .canonical()
                    .read::<4>(0x2310)
                    .unwrap(),
                bytes
            );
            assert_eq!(
                vm.state.memory.load_word(0x2310).unwrap(),
                0x5555_5555,
                "Host writes must not use the legacy byte container"
            );
            #[cfg(feature = "mmu-flow-profile")]
            {
                use crate::core::mmu_flow_profile::{self, Counter};
                let p = mmu_flow_profile::snapshot();
                assert_eq!(p.counter(Counter::HostBbCacheHits), 2);
                assert_eq!(p.counter(Counter::HostBbKernelLoads), 1);
                assert_eq!(p.counter(Counter::HostBbKernelStores), 1);
                assert_eq!(p.counter(Counter::HostBbUserLoads), 0);
                assert_eq!(p.counter(Counter::HostBbUserStores), 0);
                assert_eq!(p.counter(Counter::HostScopedLoadAttempts), 1);
                assert_eq!(p.counter(Counter::HostScopedStoreAttempts), 1);
                assert_eq!(p.counter(Counter::HostScopedGuardReads), 1);
                assert_eq!(p.counter(Counter::HostScopedGuardWrites), 1);
                assert_eq!(p.counter(Counter::HostScopedShapeChecks), 2);
                assert_eq!(p.counter(Counter::HostScopedShapeFaults), 0);
                assert_eq!(p.counter(Counter::HostStaticScopeReadChecks), 0);
                assert_eq!(p.counter(Counter::HostStaticScopeWriteChecks), 0);
                assert_eq!(p.counter(Counter::SoftwareRoutes), 0);
                assert_eq!(p.counter(Counter::HostDynamicAccesses), 0);
            }
        }
    }

    #[cfg(all(
        feature = "host-mmu",
        not(feature = "test-support"),
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn bb1_kernel_denied_store_and_misaligned_load_preserve_state() {
        for (instruction, address, access) in [
            ((5 << 20) | (6 << 15) | (2 << 12) | 0x23, 0x1000, "store"),
            ((6 << 15) | (2 << 12) | (5 << 7) | 0x03, 0x2301, "load"),
        ] {
            let mut vm = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
            vm.state.memory.store_word(0x1000, instruction).unwrap();
            vm.state.set_register(6, address);
            vm.state.set_register(5, 42);
            publish_host_runtime(&mut vm);
            let gas_before = vm.state.gas_left();
            let error = vm.run_execution_loop_quiet(1).unwrap_err();
            assert_eq!(
                VmExitStatus::from_error(error).class,
                VmExitClass::KernelFault,
                "{access}"
            );
            assert_eq!(vm.state.get_register(5), 42);
            assert_eq!(gas_before - vm.state.gas_left(), 3);
            assert_eq!(
                vm.state
                    .host_mmu_runtime()
                    .unwrap()
                    .canonical()
                    .read::<4>(0x1000)
                    .map(u32::from_le_bytes)
                    .unwrap(),
                instruction
            );
            // A KERNEL fault is terminal. The execution guard and mapping
            // lease must still be dropped so whole-VM reclaim can complete.
            vm.reclaim().unwrap();
        }
    }

    /// Keep a small, reproducible HostLoop flow sample beside the routing
    /// proof.  This is attribution only: its counters guide optimization
    /// selection and must never become a release performance claim.
    #[cfg(all(
        feature = "mmu-flow-profile",
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn host_loop_flow_profile_reports_bound_scalar_routing() {
        use crate::core::mmu_flow_profile::{self, Counter};

        let mut vm = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
        // LW x5, 0(x6); ADDI x5, x5, 1; SW x5, 0(x6).
        for (index, instruction) in [0x0003_2283u32, 0x0012_8293, 0x0053_2023]
            .into_iter()
            .enumerate()
        {
            vm.state
                .memory
                .store_word(0x1000 + index as u32 * 4, instruction)
                .unwrap();
        }
        vm.state.memory.store_word(0x2300, 41).unwrap();
        vm.state.set_register(6, 0x2300);
        publish_host_runtime(&mut vm);

        mmu_flow_profile::reset();
        vm.run_execution_loop_quiet(3).unwrap();
        let snapshot = mmu_flow_profile::snapshot();
        assert!(
            !snapshot.overflowed,
            "profile sample overflowed: {snapshot:?}"
        );
        assert_eq!(snapshot.counter(Counter::HostRetiredSteps), 3);
        assert_eq!(
            snapshot.counter(Counter::BackendBoundFastChecks),
            0,
            "a successful bound fetch must replace the duplicate readiness gate: {snapshot:?}"
        );
        assert_eq!(
            snapshot.counter(Counter::BackendBoundFetchProofs)
                + snapshot.counter(Counter::HostBbCacheHits),
            3,
            "each ordinary instruction must consume a fetch or live block proof: {snapshot:?}"
        );
        assert_eq!(
            snapshot.counter(Counter::BackendFullChecks),
            0,
            "ordinary instructions must not repeat full publication validation: {snapshot:?}"
        );
        assert_eq!(
            snapshot.counter(Counter::BackendBoundFastRejects),
            0,
            "the live bound scope must remain usable: {snapshot:?}"
        );
        assert_eq!(
            snapshot.counter(Counter::BackendBoundFetchProofRejects),
            0,
            "the fetch proof must retain the same scope, VM and PC: {snapshot:?}"
        );
        assert_eq!(
            snapshot.counter(Counter::BackendBoundDataProofs),
            2,
            "LW/SW must consume the current instruction proof: {snapshot:?}"
        );
        assert_eq!(
            snapshot.counter(Counter::BackendBoundDataFallbacks),
            0,
            "ordinary bound data access must not repeat liveness: {snapshot:?}"
        );
        assert!(
            snapshot.counter(Counter::HostBoundAccesses) >= 5,
            "{snapshot:?}"
        );
        assert!(
            snapshot.counter(Counter::GuardedReadCalls) >= 4,
            "{snapshot:?}"
        );
        assert!(
            snapshot.counter(Counter::GuardedWriteCalls) >= 1,
            "{snapshot:?}"
        );
        assert!(snapshot.counter(Counter::HostSegments) >= 1, "{snapshot:?}");
        let cached = !cfg!(feature = "test-support");
        assert_eq!(
            snapshot.counter(Counter::HostBbCacheMisses),
            if cached { 1 } else { 3 }
        );
        assert_eq!(snapshot.counter(Counter::HostBbBlocks), u64::from(cached));
        assert_eq!(
            snapshot.counter(Counter::HostBbCacheHits),
            if cached { 3 } else { 0 }
        );
        assert_eq!(
            snapshot.counter(Counter::HostBbInstructionSamples),
            u64::from(cached)
        );
        assert_eq!(
            snapshot.counter(Counter::HostBbBodySamples),
            u64::from(cached)
        );
        assert_eq!(
            snapshot.counter(Counter::HostBbLoadBodySamples),
            u64::from(cached)
        );
        eprintln!("host-loop-flow-profile={snapshot:?}");
    }

    #[cfg(all(
        feature = "mmu-flow-profile",
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn bb_sparse_profile_rotates_across_alu_store_load_and_control_without_semantic_drift() {
        use crate::core::mmu_flow_profile::{self, Counter};
        let fixture = || {
            let mut vm = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
            for (index, instruction) in [0x0012_8293u32, 0x0053_2023, 0x0003_2383, 0xff5f_f06f]
                .into_iter()
                .enumerate()
            {
                vm.state
                    .memory
                    .store_word(0x1000 + index as u32 * 4, instruction)
                    .unwrap();
            }
            vm.state.set_register(6, 0x3000);
            let view = vm.state.private_state().unwrap().active_memory_view();
            vm.state
                .install_private_state(super::super::call_gate::VmPrivateStateV1::new(
                    100_000, view,
                ));
            publish_host_runtime(&mut vm);
            vm
        };
        let mut actual = fixture();
        let mut reference = fixture();
        mmu_flow_profile::reset();
        actual.run_execution_loop_quiet(8192).unwrap();
        let sampled = mmu_flow_profile::snapshot();
        reference
            .run_execution_loop_with_opts(8192, true, |_| Ok(()))
            .unwrap();
        assert!(!sampled.overflowed);
        let cached = !cfg!(feature = "test-support");
        assert_eq!(
            sampled.counter(Counter::HostBbInstructionSamples),
            if cached { 4 } else { 0 }
        );
        assert_eq!(sampled.counter(Counter::HostBbSampleMisses), 0);
        for category in [
            Counter::HostBbLoadBodySamples,
            Counter::HostBbStoreBodySamples,
            Counter::HostBbAluBodySamples,
            Counter::HostBbControlBodySamples,
        ] {
            assert_eq!(sampled.counter(category), u64::from(cached), "{category:?}");
        }
        assert_eq!(
            sampled.counter(Counter::HostBbBlockProofSamples),
            if cached { 4 } else { 0 }
        );
        assert_eq!(
            sampled.counter(Counter::HostBbChargeProofSamples),
            if cached && cfg!(feature = "test-support") {
                4
            } else {
                0
            }
        );
        for counter in [
            Counter::HostKernelLoadSuccessSamples,
            Counter::HostKernelStoreSuccessSamples,
        ] {
            assert_eq!(sampled.counter(counter), if cached { 4 } else { 0 });
        }
        assert_eq!(sampled.counter(Counter::HostKernelLoadFailedSamples), 0);
        assert_eq!(sampled.counter(Counter::HostKernelStoreFailedSamples), 0);
        assert_eq!(actual.state.registers, reference.state.registers);
        assert_eq!(actual.state.pc, reference.state.pc);
        assert_eq!(actual.state.gas_left(), reference.state.gas_left());
        assert_eq!(actual.state.csrs.cycle, reference.state.csrs.cycle);
        assert_eq!(actual.state.csrs.instret, reference.state.csrs.instret);
        assert_eq!(
            actual
                .state
                .host_mmu_runtime()
                .unwrap()
                .canonical()
                .read::<4>(0x3000)
                .unwrap(),
            reference
                .state
                .host_mmu_runtime()
                .unwrap()
                .canonical()
                .read::<4>(0x3000)
                .unwrap()
        );
    }

    #[cfg(all(
        feature = "mmu-flow-profile",
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn host_instruction_function_profile_records_non_overlapping_stage_chain() {
        use crate::core::mmu_flow_profile::{self, Counter};

        let mut vm = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
        publish_host_runtime(&mut vm);

        mmu_flow_profile::reset();
        let (result, sample) = vm
            .instruction_executor
            .execute_instruction_active_profiled::<false>(
                0x0010_0293, // ADDI x5, x0, 1
                &mut vm.state,
                &mut vm.metrics,
                false,
            );
        sample.record();
        result.unwrap();

        let snapshot = mmu_flow_profile::snapshot();
        for counter in [
            Counter::HostLoopBackendReadySamples,
            Counter::HostLoopInstructionChargeSamples,
            Counter::HostLoopUserPreflightSamples,
            Counter::HostLoopInstructionBodySamples,
        ] {
            assert_eq!(snapshot.counter(counter), 1, "{counter:?}: {snapshot:?}");
        }
        assert_eq!(snapshot.counter(Counter::BackendFullChecks), 1);
        assert_eq!(snapshot.counter(Counter::BackendBoundFastChecks), 0);
        assert_eq!(snapshot.counter(Counter::BackendBoundFastRejects), 0);
        assert_eq!(vm.state.get_register(5), 1);
    }

    #[cfg(all(
        feature = "mmu-flow-profile",
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn host_system_instruction_drops_scope_and_keeps_full_readiness_check() {
        use crate::core::mmu_flow_profile::{self, Counter};

        let mut vm = formal_vm_with_strategy(ExecutionStrategy::ComplianceFocused);
        vm.state
            .memory
            .store_word(0x1000, 0x0010_0073) // EBREAK
            .unwrap();
        publish_host_runtime(&mut vm);

        mmu_flow_profile::reset();
        vm.run_execution_loop_quiet(1).unwrap();
        let snapshot = mmu_flow_profile::snapshot();
        assert_eq!(snapshot.counter(Counter::HostSegmentSystemDrops), 1);
        assert_eq!(snapshot.counter(Counter::BackendFullChecks), 1);
        assert_eq!(snapshot.counter(Counter::BackendBoundFastChecks), 0);
        assert_eq!(snapshot.counter(Counter::BackendBoundFastRejects), 0);
        assert_eq!(vm.state.exit_code, Some(0));
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    mod host_routing_tests {
        use super::*;
        use crate::core::memory_backend::MemoryBackendState;

        fn assert_host_fault<T: std::fmt::Debug>(result: Result<T, String>) {
            let status =
                VmExitStatus::from_error(result.expect_err("Host routing must fail closed"));
            assert_eq!(status.class, VmExitClass::HostFault, "{status}");
            assert!(!status.effects_are_committable());
        }

        fn vm_with_host_bytes() -> BaseVMImpl {
            let mut vm = formal_vm();
            vm.state.memory.store_word(0x1000, 0x0010_0293).unwrap();
            vm.state.memory.store_word(0x2300, 41).unwrap();
            publish_host_runtime(&mut vm);
            // A fallback would now execute/read different, otherwise valid bytes.
            vm.state.memory.store_word(0x1000, 0x0030_0293).unwrap();
            vm.state.memory.store_word(0x2300, 0xa5a5_a5a5).unwrap();
            vm
        }

        #[test]
        fn host_fetch_split_preserves_words_permissions_and_source_attribution() {
            use crate::core::memory_access::AccessFaultClass;
            use crate::core::memory_view::AccessKind;

            for bound in [false, true] {
                for target in [0x1000, 0x1004, 0x1002, 0x2000, 0x3000, 0x4000] {
                    let mut vm = formal_vm();
                    vm.state.memory.store_word(0x1000, 0x0010_0293).unwrap();
                    vm.state.memory.store_word(0x1004, 0x1234_0001).unwrap();
                    // Keep 0x2000 as a hardware-protected hole inside the F
                    // envelope. Rebind the old data page at 0x3000 to the same
                    // immutable code backing; do not weaken W^X or relabel data.
                    let code = vm.state.memory_views.global_binding(0x1000).unwrap();
                    vm.state.memory_views.unbind_global(0x3000, 1).unwrap();
                    vm.state
                        .memory_views
                        .bind_global(0x3000, 1, code.span, code.span_page, PAGE_R | PAGE_X)
                        .unwrap();
                    vm.state.memory_views.mark_kernel_code(0x3000, 1).unwrap();
                    publish_host_runtime(&mut vm);
                    vm.state.memory.store_word(0x1000, 0x0030_0293).unwrap();
                    vm.state.memory.store_word(0x1004, 0xFFFF_FFFF).unwrap();
                    vm.ensure_host_execution_thread().unwrap();
                    let scope = if bound {
                        Some(vm.state.begin_host_instruction_scope().unwrap().unwrap())
                    } else {
                        None
                    };
                    let source = 0x1008;
                    let result = vm.state.fetch_instruction_at(target, source);
                    match target {
                        0x1000 | 0x3000 => assert_eq!(result.unwrap(), (0x0010_0293, false)),
                        0x1004 => assert_eq!(result.unwrap(), (1, true)),
                        _ => {
                            let AccessFault::Detected(fault) = result.unwrap_err() else {
                                panic!("Host fetch must retain structured fault attribution");
                            };
                            assert_eq!(fault.class, AccessFaultClass::KernelFault);
                            assert_eq!(fault.request.kind, AccessKind::Execute);
                            assert_eq!(fault.request.guest_address, target);
                            assert_eq!(fault.request.target_pc, Some(target));
                            assert_eq!(fault.request.source_pc, source);
                            assert_eq!(fault.request.width, 4);
                            assert_ne!(fault.request.publication_id, 0);
                            assert_eq!(fault.recovered.is_some(), target == 0x2000);
                            if target == 0x4000 {
                                assert!(
                                    fault.recovered.is_none(),
                                    "outside the compact F envelope, no Host address is accessed"
                                );
                            }
                        }
                    }
                    drop(scope);
                }
            }
        }

        #[test]
        fn host_fetch_split_quarantine_never_uses_software_bytes() {
            for bound in [false, true] {
                let mut vm = vm_with_host_bytes();
                vm.ensure_host_execution_thread().unwrap();
                let scope = if bound {
                    Some(vm.state.begin_host_instruction_scope().unwrap().unwrap())
                } else {
                    None
                };
                vm.state.host_mmu_runtime().unwrap().quarantine();
                let registers = vm.state.registers;
                let gas = vm.state.gas_left();
                let pc = vm.state.pc;
                assert_host_fault(
                    vm.state
                        .fetch_instruction_at(pc, 0x1010)
                        .map_err(AccessFault::into_detail),
                );
                assert_eq!(vm.state.registers, registers);
                assert_eq!(vm.state.gas_left(), gas);
                assert_eq!(vm.state.pc, pc);
                assert_eq!(vm.state.memory.load_word(0x1000).unwrap(), 0x0030_0293);
                drop(scope);
            }
        }

        #[cfg(feature = "mmu-flow-profile")]
        #[test]
        fn host_fetch_split_counts_each_selected_route_once() {
            use crate::core::mmu_flow_profile::{self, Counter};

            for (host, bound) in [(true, true), (true, false), (false, false)] {
                let mut vm = if host {
                    vm_with_host_bytes()
                } else {
                    formal_vm()
                };
                if !host {
                    vm.state.memory.store_word(0x1000, 0x0010_0293).unwrap();
                }
                vm.ensure_host_execution_thread().unwrap();
                let scope = if bound {
                    Some(vm.state.begin_host_instruction_scope().unwrap().unwrap())
                } else {
                    None
                };
                mmu_flow_profile::reset();
                assert_eq!(
                    vm.state.fetch_instruction_at(0x1000, 0x1008).unwrap(),
                    (0x0010_0293, false),
                );
                let profile = mmu_flow_profile::snapshot();
                assert_eq!(profile.counter(Counter::Fetches), 1);
                assert_eq!(profile.counter(Counter::ScalarBytes), 4);
                assert_eq!(profile.counter(Counter::HostRoutes), u64::from(host));
                assert_eq!(
                    profile.counter(Counter::HostBoundAccesses),
                    u64::from(bound)
                );
                assert_eq!(
                    profile.counter(Counter::HostDynamicAccesses),
                    u64::from(host && !bound),
                );
                assert_eq!(profile.counter(Counter::SoftwareRoutes), u64::from(!host));
                drop(scope);
            }
        }

        #[test]
        fn host_load_split_preserves_widths_boundaries_and_fault_attribution() {
            use crate::core::memory_access::AccessFaultClass;
            use crate::core::memory_view::AccessKind;

            fn check<const N: usize>() {
                let mut addresses = vec![0x2300, 0x3000 - N as u32, 0x4000];
                if N > 1 {
                    addresses.push(0x2301);
                }
                for (bound, proven) in [(false, false), (true, false), (true, true)] {
                    for &address in &addresses {
                        let mut vm = formal_vm();
                        // Keep the denied 0x4000 page inside D so this test
                        // still exercises real signal recovery after compaction.
                        bootstrap_identity_pages(
                            &mut vm.state.memory_views,
                            0x5000,
                            1,
                            PAGE_R,
                            None,
                        )
                        .unwrap();
                        vm.state.memory_views.mark_kernel_only(0x5000, 1).unwrap();
                        vm.state.memory.store_word(0x1000, 0x0010_0293).unwrap();
                        vm.state.memory.store_word(0x2300, 0xA1B2_C3D4).unwrap();
                        vm.state.memory.store_word(0x2ffc, 0x89AB_CDEF).unwrap();
                        publish_host_runtime(&mut vm);
                        // Host reads must not use these diverged legacy bytes.
                        vm.state.memory.store_word(0x2300, 0).unwrap();
                        vm.state.memory.store_word(0x2ffc, 0).unwrap();
                        vm.ensure_host_execution_thread().unwrap();
                        let scope = if bound {
                            Some(vm.state.begin_host_instruction_scope().unwrap().unwrap())
                        } else {
                            None
                        };
                        let proof = if proven {
                            vm.state
                                .fetch_instruction_at(vm.state.pc, vm.state.pc)
                                .unwrap();
                            Some(
                                vm.state
                                    .prove_bound_host_instruction_fetch(
                                        scope.as_ref().unwrap(),
                                        vm.state.pc,
                                    )
                                    .unwrap(),
                            )
                        } else {
                            None
                        };
                        let execution = proof
                            .as_ref()
                            .map(|proof| vm.state.begin_bound_host_fetch_execution(proof).unwrap());
                        let pc = vm.state.pc;
                        let registers = vm.state.registers;
                        let gas = vm.state.gas_left();
                        let result = vm.state.load_instruction_scalar::<N>(address);
                        if address == 0x2300
                            || address == 0x3000 - N as u32
                            || (!bound && address == 0x2301)
                        {
                            let expected = if address == 0x2300 {
                                0xA1B2_C3D4 & (u32::MAX >> ((4 - N) * 8))
                            } else if address == 0x2301 {
                                // The existing dynamic byte reader permits
                                // an unaligned read within one mapped page;
                                // the bound scalar token itself rejects such
                                // a range. Keep these routing rules unchanged
                                // when splitting the common scalar entry.
                                (0xA1B2_C3D4 >> 8) & (u32::MAX >> ((4 - N) * 8))
                            } else {
                                0x89AB_CDEF >> ((4 - N) * 8)
                            };
                            assert_eq!(result.unwrap(), expected);
                        } else {
                            let AccessFault::Detected(fault) = result.unwrap_err() else {
                                panic!("Host loads retain structured faults");
                            };
                            assert_eq!(fault.class, AccessFaultClass::KernelFault);
                            assert_eq!(fault.request.kind, AccessKind::Read);
                            assert_eq!(fault.request.guest_address, address);
                            assert_eq!(fault.request.source_pc, pc);
                            assert_eq!(fault.request.width, N as u32);
                            assert_ne!(fault.request.publication_id, 0);
                            assert_eq!(fault.recovered.is_some(), address == 0x4000);
                        }
                        assert_eq!(vm.state.pc, pc);
                        assert_eq!(vm.state.registers, registers);
                        assert_eq!(vm.state.gas_left(), gas);
                        drop(execution);
                        drop(proof);
                        drop(scope);
                    }
                }
            }
            check::<1>();
            check::<2>();
            check::<4>();
        }

        #[test]
        fn host_load_split_quarantine_never_uses_software_bytes() {
            fn check<const N: usize>() {
                for bound in [false, true] {
                    let mut vm = vm_with_host_bytes();
                    vm.ensure_host_execution_thread().unwrap();
                    let scope = if bound {
                        Some(vm.state.begin_host_instruction_scope().unwrap().unwrap())
                    } else {
                        None
                    };
                    vm.state.host_mmu_runtime().unwrap().quarantine();
                    let pc = vm.state.pc;
                    let registers = vm.state.registers;
                    let gas = vm.state.gas_left();
                    assert_host_fault(
                        vm.state
                            .load_instruction_scalar::<N>(0x2300)
                            .map_err(AccessFault::into_detail),
                    );
                    assert_eq!(vm.state.pc, pc);
                    assert_eq!(vm.state.registers, registers);
                    assert_eq!(vm.state.gas_left(), gas);
                    assert_eq!(vm.state.memory.load_word(0x2300).unwrap(), 0xa5a5_a5a5);
                    drop(scope);
                }
            }
            check::<1>();
            check::<2>();
            check::<4>();
        }

        #[cfg(feature = "mmu-flow-profile")]
        #[test]
        fn host_load_split_counts_bound_proven_dynamic_and_software_routes_once() {
            use crate::core::mmu_flow_profile::{self, Counter};

            fn check<const N: usize>() {
                for (host, bound, proven) in [
                    (true, false, false),
                    (true, true, false),
                    (true, true, true),
                    (false, false, false),
                ] {
                    let mut vm = if host {
                        vm_with_host_bytes()
                    } else {
                        formal_vm()
                    };
                    if !host {
                        vm.state.memory.store_word(0x2300, 41).unwrap();
                    }
                    vm.ensure_host_execution_thread().unwrap();
                    let scope = if bound {
                        Some(vm.state.begin_host_instruction_scope().unwrap().unwrap())
                    } else {
                        None
                    };
                    let proof = if proven {
                        vm.state
                            .fetch_instruction_at(vm.state.pc, vm.state.pc)
                            .unwrap();
                        Some(
                            vm.state
                                .prove_bound_host_instruction_fetch(
                                    scope.as_ref().unwrap(),
                                    vm.state.pc,
                                )
                                .unwrap(),
                        )
                    } else {
                        None
                    };
                    let execution = proof
                        .as_ref()
                        .map(|proof| vm.state.begin_bound_host_fetch_execution(proof).unwrap());
                    mmu_flow_profile::reset();
                    assert_eq!(vm.state.load_instruction_scalar::<N>(0x2300).unwrap(), 41);
                    let profile = mmu_flow_profile::snapshot();
                    assert_eq!(profile.counter(Counter::Loads), 1);
                    assert_eq!(profile.counter(Counter::ScalarBytes), N as u64);
                    assert_eq!(profile.counter(Counter::HostRoutes), u64::from(host));
                    assert_eq!(
                        profile.counter(Counter::HostBoundAccesses),
                        u64::from(bound)
                    );
                    assert_eq!(
                        profile.counter(Counter::HostDynamicAccesses),
                        u64::from(host && !bound)
                    );
                    assert_eq!(profile.counter(Counter::SoftwareRoutes), u64::from(!host));
                    assert_eq!(
                        profile.counter(Counter::BackendBoundDataProofs),
                        u64::from(proven)
                    );
                    assert_eq!(
                        profile.counter(Counter::BackendBoundDataFallbacks),
                        u64::from(bound && !proven)
                    );
                    drop(execution);
                    drop(proof);
                    drop(scope);
                }
            }
            check::<1>();
            check::<2>();
            check::<4>();
        }

        #[cfg(feature = "mmu-flow-profile")]
        #[test]
        fn host_load_split_stale_execution_pc_restores_liveness_check() {
            use crate::core::mmu_flow_profile::{self, Counter};

            let mut vm = vm_with_host_bytes();
            vm.ensure_host_execution_thread().unwrap();
            let scope = vm.state.begin_host_instruction_scope().unwrap().unwrap();
            vm.state
                .fetch_instruction_at(vm.state.pc, vm.state.pc)
                .unwrap();
            let proof = vm
                .state
                .prove_bound_host_instruction_fetch(&scope, vm.state.pc)
                .unwrap();
            let execution = vm.state.begin_bound_host_fetch_execution(&proof).unwrap();
            // A marker for the previous PC cannot bypass the normal bound
            // liveness gate, even though the scope and publication still match.
            vm.state.pc += 4;
            mmu_flow_profile::reset();
            assert_eq!(vm.state.load_instruction_scalar::<4>(0x2300).unwrap(), 41);
            let profile = mmu_flow_profile::snapshot();
            assert_eq!(profile.counter(Counter::BackendBoundDataProofs), 0);
            assert_eq!(profile.counter(Counter::BackendBoundDataFallbacks), 1);
            vm.state.host_mmu_runtime().unwrap().quarantine();
            assert_host_fault(
                vm.state
                    .load_instruction_scalar::<4>(0x2300)
                    .map_err(AccessFault::into_detail),
            );
            drop(execution);
            drop(proof);
            drop(scope);
        }

        #[test]
        fn host_store_split_preserves_widths_boundaries_and_fault_attribution() {
            use crate::core::memory_access::AccessFaultClass;
            use crate::core::memory_view::AccessKind;

            fn check<const N: usize>() {
                let mut addresses = vec![0x2300, 0x3000 - N as u32, 0x4000];
                if N > 1 {
                    addresses.push(0x2301);
                }
                for (bound, proven) in [(false, false), (true, false), (true, true)] {
                    for &address in &addresses {
                        let mut vm = formal_vm();
                        // Keep the denied 0x4000 page inside D so this test
                        // still exercises real signal recovery after compaction.
                        bootstrap_identity_pages(
                            &mut vm.state.memory_views,
                            0x5000,
                            1,
                            PAGE_R,
                            None,
                        )
                        .unwrap();
                        vm.state.memory_views.mark_kernel_only(0x5000, 1).unwrap();
                        vm.state.memory.store_word(0x1000, 0x0010_0293).unwrap();
                        vm.state.memory.store_word(0x2300, 0xA1B2_C3D4).unwrap();
                        vm.state.memory.store_word(0x2ffc, 0x89AB_CDEF).unwrap();
                        publish_host_runtime(&mut vm);
                        // Host writes must not update these diverged legacy bytes.
                        vm.state.memory.store_word(0x2300, 0).unwrap();
                        vm.state.memory.store_word(0x2ffc, 0).unwrap();
                        vm.ensure_host_execution_thread().unwrap();
                        let scope = if bound {
                            Some(vm.state.begin_host_instruction_scope().unwrap().unwrap())
                        } else {
                            None
                        };
                        let proof = if proven {
                            vm.state
                                .fetch_instruction_at(vm.state.pc, vm.state.pc)
                                .unwrap();
                            Some(
                                vm.state
                                    .prove_bound_host_instruction_fetch(
                                        scope.as_ref().unwrap(),
                                        vm.state.pc,
                                    )
                                    .unwrap(),
                            )
                        } else {
                            None
                        };
                        let execution = proof
                            .as_ref()
                            .map(|proof| vm.state.begin_bound_host_fetch_execution(proof).unwrap());
                        let pc = vm.state.pc;
                        let registers = vm.state.registers;
                        let gas = vm.state.gas_left();
                        let result = vm.state.store_instruction_scalar::<N>(address, 0x1234_5678);
                        if address == 0x2300
                            || address == 0x3000 - N as u32
                            || (!bound && address == 0x2301)
                        {
                            result.unwrap();
                            assert_eq!(
                                vm.state
                                    .host_mmu_runtime()
                                    .unwrap()
                                    .canonical()
                                    .read::<N>(address)
                                    .unwrap(),
                                0x1234_5678u32.to_le_bytes()[..N],
                            );
                        } else {
                            let AccessFault::Detected(fault) = result.unwrap_err() else {
                                panic!("Host stores retain structured faults");
                            };
                            assert_eq!(fault.class, AccessFaultClass::KernelFault);
                            assert_eq!(fault.request.kind, AccessKind::Write);
                            assert_eq!(fault.request.guest_address, address);
                            assert_eq!(fault.request.source_pc, pc);
                            assert_eq!(fault.request.width, N as u32);
                            assert_ne!(fault.request.publication_id, 0);
                            assert_eq!(fault.recovered.is_some(), address == 0x4000);
                        }
                        assert_eq!(vm.state.memory.load_word(0x2300).unwrap(), 0);
                        assert_eq!(vm.state.memory.load_word(0x2ffc).unwrap(), 0);
                        assert_eq!(vm.state.pc, pc);
                        assert_eq!(vm.state.registers, registers);
                        assert_eq!(vm.state.gas_left(), gas);
                        drop(execution);
                        drop(proof);
                        drop(scope);
                    }
                }
            }
            check::<1>();
            check::<2>();
            check::<4>();
        }

        #[test]
        fn host_store_split_quarantine_never_uses_software_bytes() {
            fn check<const N: usize>() {
                for bound in [false, true] {
                    let mut vm = vm_with_host_bytes();
                    vm.ensure_host_execution_thread().unwrap();
                    let scope = if bound {
                        Some(vm.state.begin_host_instruction_scope().unwrap().unwrap())
                    } else {
                        None
                    };
                    vm.state.host_mmu_runtime().unwrap().quarantine();
                    let pc = vm.state.pc;
                    let registers = vm.state.registers;
                    let gas = vm.state.gas_left();
                    assert_host_fault(
                        vm.state
                            .store_instruction_scalar::<N>(0x2300, 0x1234_5678)
                            .map_err(AccessFault::into_detail),
                    );
                    assert_eq!(vm.state.pc, pc);
                    assert_eq!(vm.state.registers, registers);
                    assert_eq!(vm.state.gas_left(), gas);
                    assert_eq!(vm.state.memory.load_word(0x2300).unwrap(), 0xa5a5_a5a5);
                    drop(scope);
                }
            }
            check::<1>();
            check::<2>();
            check::<4>();
        }

        #[cfg(feature = "mmu-flow-profile")]
        #[test]
        fn host_store_split_counts_bound_proven_dynamic_and_software_routes_once() {
            use crate::core::mmu_flow_profile::{self, Counter};

            fn check<const N: usize>() {
                for (host, bound, proven) in [
                    (true, false, false),
                    (true, true, false),
                    (true, true, true),
                    (false, false, false),
                ] {
                    let mut vm = if host {
                        vm_with_host_bytes()
                    } else {
                        formal_vm()
                    };
                    if !host {
                        vm.state.memory.store_word(0x2300, 41).unwrap();
                    }
                    vm.ensure_host_execution_thread().unwrap();
                    let scope = if bound {
                        Some(vm.state.begin_host_instruction_scope().unwrap().unwrap())
                    } else {
                        None
                    };
                    let proof = if proven {
                        vm.state
                            .fetch_instruction_at(vm.state.pc, vm.state.pc)
                            .unwrap();
                        Some(
                            vm.state
                                .prove_bound_host_instruction_fetch(
                                    scope.as_ref().unwrap(),
                                    vm.state.pc,
                                )
                                .unwrap(),
                        )
                    } else {
                        None
                    };
                    let execution = proof
                        .as_ref()
                        .map(|proof| vm.state.begin_bound_host_fetch_execution(proof).unwrap());
                    mmu_flow_profile::reset();
                    vm.state.store_instruction_scalar::<N>(0x2300, 41).unwrap();
                    let profile = mmu_flow_profile::snapshot();
                    assert_eq!(profile.counter(Counter::Stores), 1);
                    assert_eq!(profile.counter(Counter::ScalarBytes), N as u64);
                    assert_eq!(profile.counter(Counter::HostRoutes), u64::from(host));
                    assert_eq!(
                        profile.counter(Counter::HostBoundAccesses),
                        u64::from(bound)
                    );
                    assert_eq!(
                        profile.counter(Counter::HostDynamicAccesses),
                        u64::from(host && !bound)
                    );
                    assert_eq!(profile.counter(Counter::SoftwareRoutes), u64::from(!host));
                    assert_eq!(
                        profile.counter(Counter::BackendBoundDataProofs),
                        u64::from(proven)
                    );
                    assert_eq!(
                        profile.counter(Counter::BackendBoundDataFallbacks),
                        u64::from(bound && !proven)
                    );
                    drop(execution);
                    drop(proof);
                    drop(scope);
                }
            }
            check::<1>();
            check::<2>();
            check::<4>();
        }

        #[cfg(feature = "mmu-flow-profile")]
        #[test]
        fn host_store_split_stale_execution_pc_restores_liveness_check() {
            use crate::core::mmu_flow_profile::{self, Counter};

            let mut vm = vm_with_host_bytes();
            vm.ensure_host_execution_thread().unwrap();
            let scope = vm.state.begin_host_instruction_scope().unwrap().unwrap();
            vm.state
                .fetch_instruction_at(vm.state.pc, vm.state.pc)
                .unwrap();
            let proof = vm
                .state
                .prove_bound_host_instruction_fetch(&scope, vm.state.pc)
                .unwrap();
            let execution = vm.state.begin_bound_host_fetch_execution(&proof).unwrap();
            // A marker for the previous PC cannot bypass the normal bound
            // liveness gate, even though the scope and publication still match.
            vm.state.pc += 4;
            mmu_flow_profile::reset();
            vm.state.store_instruction_scalar::<4>(0x2300, 41).unwrap();
            let profile = mmu_flow_profile::snapshot();
            assert_eq!(profile.counter(Counter::BackendBoundDataProofs), 0);
            assert_eq!(profile.counter(Counter::BackendBoundDataFallbacks), 1);
            vm.state.host_mmu_runtime().unwrap().quarantine();
            assert_host_fault(
                vm.state
                    .store_instruction_scalar::<4>(0x2300, 42)
                    .map_err(AccessFault::into_detail),
            );
            drop(execution);
            drop(proof);
            drop(scope);
        }

        #[test]
        fn bound_host_instruction_scope_rejects_quarantine_before_retirement() {
            let mut vm = vm_with_host_bytes();
            vm.ensure_host_execution_thread().unwrap();
            let scope = vm
                .state
                .begin_host_instruction_scope()
                .unwrap()
                .expect("active Host runtime creates a bound scope");

            vm.instruction_executor
                .execute_instruction_bound_host::<false>(
                    0x0010_0293, // ADDI x5, x0, 1
                    &mut vm.state,
                    &mut vm.metrics,
                    false,
                    &scope,
                )
                .unwrap();
            assert_eq!(vm.state.get_register(5), 1);

            vm.state.host_mmu_runtime().unwrap().quarantine();
            assert_host_fault(
                vm.instruction_executor
                    .execute_instruction_bound_host::<false>(
                        0x0020_0293, // ADDI x5, x0, 2
                        &mut vm.state,
                        &mut vm.metrics,
                        false,
                        &scope,
                    ),
            );
            assert_eq!(vm.state.get_register(5), 1);
        }

        #[test]
        fn bound_host_instruction_scope_cannot_authorize_another_vm() {
            let mut owner = vm_with_host_bytes();
            let mut other = vm_with_host_bytes();
            owner.ensure_host_execution_thread().unwrap();
            let scope = owner
                .state
                .begin_host_instruction_scope()
                .unwrap()
                .expect("active Host runtime creates a bound scope");

            let foreign_fetch = other.state.fetch_instruction_at_bound(
                &scope,
                other.state.pc,
                other.state.fetch_source_pc(),
            );
            assert!(
                foreign_fetch.unwrap_err().is_terminal(),
                "a foreign scope must not authorize an F-window read"
            );

            assert_host_fault(
                other
                    .instruction_executor
                    .execute_instruction_bound_host::<false>(
                        0x0010_0293,
                        &mut other.state,
                        &mut other.metrics,
                        false,
                        &scope,
                    ),
            );
            assert_eq!(other.state.get_register(5), 0);
            assert_eq!(
                other.state.memory_backend_state(),
                MemoryBackendState::HostActive,
                "presenting a foreign capability must reject without poisoning its owner"
            );
        }

        #[test]
        fn scoped_data_guard_rejects_foreign_vm_and_pc_without_fallback() {
            let mut owner = vm_with_host_bytes();
            let mut other = vm_with_host_bytes();
            owner.ensure_host_execution_thread().unwrap();
            let scope = owner.state.begin_host_instruction_scope().unwrap().unwrap();
            let proof = owner.state.prove_bound_host_cached_block(&scope).unwrap();
            let guard = owner
                .state
                .begin_bound_host_cached_execution(&proof)
                .unwrap();
            assert_host_fault(
                other
                    .state
                    .load_instruction_scalar_scoped::<4>(0x2300, &guard)
                    .map_err(AccessFault::into_detail),
            );
            assert_host_fault(
                other
                    .state
                    .store_instruction_scalar_scoped::<4>(0x2300, 99, &guard)
                    .map_err(AccessFault::into_detail),
            );
            owner.state.pc += 4;
            assert_host_fault(
                owner
                    .state
                    .load_instruction_scalar_scoped::<4>(0x2300, &guard)
                    .map_err(AccessFault::into_detail),
            );
            assert_host_fault(
                owner
                    .state
                    .store_instruction_scalar_scoped::<4>(0x2300, 99, &guard)
                    .map_err(AccessFault::into_detail),
            );
            owner.state.pc -= 4;
            assert_eq!(
                owner
                    .state
                    .load_instruction_scalar_scoped::<4>(0x2300, &guard)
                    .unwrap(),
                41
            );
            owner
                .state
                .store_instruction_scalar_scoped::<4>(0x2300, 42, &guard)
                .unwrap();
            drop(guard);
            // RAII clears the execution marker, allowing the next instruction.
            let next = owner
                .state
                .begin_bound_host_cached_execution(&proof)
                .unwrap();
            assert_eq!(
                owner
                    .state
                    .load_instruction_scalar_scoped::<4>(0x2300, &next)
                    .unwrap(),
                42
            );
            assert_eq!(
                other
                    .state
                    .host_mmu_runtime()
                    .unwrap()
                    .canonical()
                    .read::<4>(0x2300)
                    .unwrap(),
                41u32.to_le_bytes()
            );
            assert_eq!(owner.state.memory.load_word(0x2300).unwrap(), 0xa5a5_a5a5);
            drop(next);
            drop(proof);
            drop(scope);
            owner.reclaim().unwrap();
            other.reclaim().unwrap();
        }

        #[test]
        fn bound_fetch_proof_is_pc_vm_and_liveness_scoped() {
            let mut owner = vm_with_host_bytes();
            let other = vm_with_host_bytes();
            owner.ensure_host_execution_thread().unwrap();
            let scope = owner
                .state
                .begin_host_instruction_scope()
                .unwrap()
                .expect("active Host runtime creates a bound scope");
            let pc = owner.state.pc;
            owner
                .state
                .fetch_instruction_at_bound(&scope, pc, owner.state.fetch_source_pc())
                .unwrap();
            let proof = owner
                .state
                .prove_bound_host_instruction_fetch(&scope, pc)
                .unwrap();

            assert_host_fault(other.state.begin_bound_host_fetch_execution(&proof));
            owner.state.pc = pc.wrapping_add(4);
            assert_host_fault(owner.state.begin_bound_host_fetch_execution(&proof));
            owner.state.pc = pc;
            owner.state.host_mmu_runtime().unwrap().quarantine();
            assert_host_fault(owner.state.begin_bound_host_fetch_execution(&proof));
        }

        fn assert_all_entries_reject(vm: &mut BaseVMImpl) {
            let bytes = vm.state.memory.read_bytes(0, 0x8000).unwrap();
            let registers = vm.state.registers;
            let pc = vm.state.pc;
            let gas = vm.state.gas_left();
            // A terminal routing failure deliberately revokes the execution
            // seal. Compare the logical table independently of that expected
            // capability transition.
            let views = format!("{:?}", vm.state.memory_views.clone());
            let mut output = vec![0x55];

            assert!(vm.state.requires_host_memory_routing());
            assert_host_fault(vm.state.load_byte(0x2300));
            assert_host_fault(vm.state.load_halfword(0x2300));
            assert_host_fault(vm.state.load_word(0x2300));
            assert_host_fault(vm.state.store_byte(0x2300, 1));
            assert_host_fault(vm.state.store_halfword(0x2300, 2));
            assert_host_fault(vm.state.store_word(0x2300, 3));
            assert_host_fault(vm.state.load_bytes(&mut output, 0x2300, 4));
            assert_host_fault(vm.state.load_bytes(&mut output, 0x2300, 0));
            assert_host_fault(vm.state.store_bytes(&[9; 4], 0x2300, 4));
            assert_host_fault(vm.state.store_bytes(&[], 0x2300, 0));
            assert_host_fault(vm.state.write_backend_bytes(0x2300, &[8; 4]));
            assert_host_fault(vm.state.fetch_instruction());
            assert_host_fault(
                vm.fetch_instruction_after_gate()
                    .map_err(AccessFault::into_detail),
            );
            assert_host_fault(
                vm.instruction_executor
                    .prepare_instruction_fetch_active(&mut vm.state),
            );
            assert_host_fault(vm.instruction_executor.handle_ecall(&mut vm.state));
            assert_host_fault(vm.instruction_executor.ecalls_mut().dispatch(&mut vm.state));
            assert_host_fault(vm.execute_instruction(0x0010_0293, false));
            assert_host_fault(vm.instruction_executor.execute_instruction_active::<false>(
                0x0010_0293,
                &mut vm.state,
                &mut vm.metrics,
                false,
            ));
            assert_host_fault(vm.run_execution_loop_quiet(1));
            assert_host_fault(vm.run_execution_loop_with_opts(1, true, |_| {
                panic!("faulted backend must not invoke the step callback")
            }));

            assert_eq!(output, [0x55]);
            assert_eq!(vm.state.memory.read_bytes(0, 0x8000).unwrap(), bytes);
            assert_eq!(vm.state.registers, registers);
            assert_eq!(vm.state.pc, pc);
            assert_eq!(vm.state.gas_left(), gas);
            assert_eq!(format!("{:?}", vm.state.memory_views.clone()), views);
        }

        #[test]
        fn host_runtime_boundary_quarantine_never_uses_software_fetch_cache() {
            let mut vm = vm_with_host_bytes();
            // The formal fixture starts outside the mapped code range. Host
            // F-window fetches deliberately clear the software cache; their
            // controlled alias is the authorization check.
            vm.state.pc = 0x1000;
            vm.instruction_executor
                .prepare_instruction_fetch(&mut vm.state)
                .unwrap();
            assert!(
                vm.instruction_executor
                    .validated_fetch_physical(&vm.state)
                    .is_none(),
                "Host fetch must not leave a software physical-cache entry"
            );
            vm.state.host_mmu_runtime().unwrap().quarantine();
            assert_all_entries_reject(&mut vm);
            assert_eq!(
                vm.state.memory_backend_state(),
                MemoryBackendState::HostFaulted
            );
        }

        #[test]
        fn host_runtime_boundary_post_write_evidence_failure_rejects_all_reentry() {
            for scalar in [true, false] {
                let mut vm = vm_with_host_bytes();
                vm.instruction_executor
                    .prepare_instruction_fetch(&mut vm.state)
                    .unwrap();
                vm.state
                    .memory_views
                    .fail_write_evidence_after_for_test(0, || {});
                let failure = if scalar {
                    vm.state.store_word(0x2300, 0x1234_5678)
                } else {
                    vm.state
                        .store_bytes(&0x1234_5678u32.to_le_bytes(), 0x2300, 4)
                };
                if scalar {
                    // Aligned scalar D stores use the publication-bound,
                    // fixed-capacity directory and never enter the legacy
                    // fallible sink.
                    failure.unwrap();
                    assert_eq!(
                        vm.state.memory_backend_state(),
                        MemoryBackendState::HostActive
                    );
                } else {
                    // The compatibility range path still records each permit
                    // after mutation. A post-write evidence failure must
                    // quarantine before any re-entry.
                    assert!(failure.as_ref().unwrap_err().contains("write evidence"));
                    assert_host_fault(failure);
                    assert_eq!(
                        vm.state.memory_backend_state(),
                        MemoryBackendState::HostFaulted
                    );
                }
                assert_eq!(
                    vm.state
                        .host_mmu_runtime()
                        .unwrap()
                        .canonical()
                        .read::<4>(0x2300)
                        .unwrap(),
                    0x1234_5678u32.to_le_bytes()
                );
                assert_eq!(vm.state.memory.load_word(0x2300).unwrap(), 0xa5a5_a5a5);
                if !scalar {
                    assert_all_entries_reject(&mut vm);
                }
            }
        }

        #[test]
        fn host_runtime_boundary_lost_kernel_windows_are_terminal_not_bootstrap() {
            let mut vm = vm_with_host_bytes();
            vm.state
                .host_mmu_runtime
                .as_mut()
                .unwrap()
                .lose_kernel_windows_for_test();
            assert_eq!(
                vm.state.memory_backend_state(),
                MemoryBackendState::HostActive
            );
            assert_all_entries_reject(&mut vm);
            assert_eq!(
                vm.state.memory_backend_state(),
                MemoryBackendState::HostFaulted
            );
        }

        #[test]
        fn host_runtime_boundary_missing_owner_keeps_host_identity() {
            let mut vm = vm_with_host_bytes();
            vm.state.host_mmu_runtime = None;
            assert_all_entries_reject(&mut vm);
            assert_eq!(
                vm.state.memory_backend_state(),
                MemoryBackendState::HostFaulted
            );
        }

        #[test]
        fn host_runtime_boundary_reclaimed_owner_cannot_resume_or_reinitialize() {
            let mut vm = vm_with_host_bytes();
            vm.state.reclaim().unwrap();
            vm.state.release_reclaimed_session().unwrap();
            assert_eq!(
                vm.state.memory_backend_state(),
                MemoryBackendState::HostReclaimed
            );
            assert_all_entries_reject(&mut vm);
            assert_host_fault(vm.state.initialize_host_mmu_runtime());
        }

        #[test]
        fn host_runtime_boundary_revoked_windows_never_reopen_bootstrap() {
            let mut vm = vm_with_host_bytes();
            let runtime = vm.state.host_mmu_runtime.as_mut().unwrap();
            runtime.revoke_user_windows().unwrap();
            assert!(runtime.canonical_for_bootstrap().is_err());
            assert_eq!(
                vm.state.memory_backend_state(),
                MemoryBackendState::HostReclaimed
            );
            assert_all_entries_reject(&mut vm);
        }

        #[test]
        fn host_runtime_boundary_bootstrap_is_explicit_and_faults_are_sticky() {
            let mut vm = formal_vm();
            assert_eq!(
                vm.state.memory_backend_state(),
                MemoryBackendState::Software
            );
            vm.state.initialize_host_mmu_runtime().unwrap();
            assert_eq!(
                vm.state.memory_backend_state(),
                MemoryBackendState::HostBootstrap
            );
            // Bootstrap can still initialize canonical bytes, but selecting
            // Host already bypasses the interpreter's direct GuestMemory fast
            // path.  A later owner fault must not silently restore Software.
            assert!(vm.state.requires_host_memory_routing());
            vm.state.store_word(0x2300, 41).unwrap();
            assert_eq!(vm.state.load_word(0x2300).unwrap(), 41);
            assert_eq!(vm.state.memory.load_word(0x2300).unwrap(), 41);
            vm.state.host_mmu_runtime().unwrap().quarantine();
            assert_all_entries_reject(&mut vm);
        }

        #[test]
        fn host_runtime_boundary_bootstrap_never_authorizes_user_execution() {
            let mut vm = formal_vm();
            vm.state.initialize_host_mmu_runtime().unwrap();
            vm.state.private_state_mut().unwrap().enter_user_mode();
            assert_all_entries_reject(&mut vm);
            assert_eq!(
                vm.state.memory_backend_state(),
                MemoryBackendState::HostFaulted
            );
        }
    }

    #[test]
    fn quiet_metrics_specialization_matches_step_loop_and_gas_exhaustion() {
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            for steps in [0, 1, 8, 200] {
                let mut quiet = formal_vm_with_strategy(strategy.clone());
                let mut reference = formal_vm_with_strategy(strategy.clone());
                // ADDI x5, x0, 1; LUI x6, 2; SW x5, 0(x6); LW x7, 0(x6);
                // JAL x0, -8. Includes memory metrics, control flow and OOG.
                let code = [
                    0x0010_0293u32,
                    0x0000_2337,
                    0x0053_2023,
                    0x0003_2383,
                    0xff9f_f06f,
                ];
                for vm in [&mut quiet, &mut reference] {
                    for (i, word) in code.iter().enumerate() {
                        vm.state
                            .write_backend_bytes(0x1000 + i as u32 * 4, &word.to_le_bytes())
                            .unwrap();
                    }
                    assert!(!vm.instruction_executor.is_performance_optimized());
                }
                let actual = quiet.run_execution_loop_quiet(steps);
                let expected = reference.run_execution_loop_with_opts(steps, true, |_| Ok(()));
                assert_eq!(actual.is_ok(), expected.is_ok());
                assert_eq!(quiet.state.pc, reference.state.pc);
                assert_eq!(quiet.state.registers, reference.state.registers);
                assert_eq!(
                    quiet.state.guest_termination,
                    reference.state.guest_termination
                );
                assert_eq!(quiet.state.private_state(), reference.state.private_state());
                assert_eq!(quiet.state.csrs.cycle, reference.state.csrs.cycle);
                assert_eq!(quiet.state.csrs.instret, reference.state.csrs.instret);
                assert_eq!(
                    quiet.state.memory.load_word(0x2000),
                    reference.state.memory.load_word(0x2000)
                );
                for (actual, expected) in [
                    (
                        &quiet.metrics.performance.base,
                        &reference.metrics.performance.base,
                    ),
                    (
                        &quiet.metrics.compliance.base,
                        &reference.metrics.compliance.base,
                    ),
                    (
                        &quiet.metrics.development.base,
                        &reference.metrics.development.base,
                    ),
                    (
                        &quiet.metrics.extensible.base,
                        &reference.metrics.extensible.base,
                    ),
                ] {
                    assert_eq!(actual.instructions_executed, expected.instructions_executed);
                    assert_eq!(actual.cycles_used, expected.cycles_used);
                    assert_eq!(actual.memory_accesses, expected.memory_accesses);
                }
                if steps == 200 {
                    assert_eq!(quiet.state.guest_termination, Some(VmExitClass::OutOfGas));
                }
            }
        }
    }

    #[test]
    fn formal_loop_terminal_fault_and_work_are_identical() {
        // Normal instruction at the host limit, illegal word, illegal ECALL,
        // misaligned jump, and fixed-budget loop OOG. No untyped stop commits.
        for (instruction, steps) in [
            (0x13u32, 1),
            (0, 1),
            (0x73, 8),
            (0x0020_006f, 8),
            (0x0000_006f, 200),
        ] {
            let mut reference = formal_vm();
            let mut candidate = formal_vm();
            for vm in [&mut reference, &mut candidate] {
                vm.state
                    .write_backend_bytes(0x1000, &instruction.to_le_bytes())
                    .unwrap();
            }
            let a = reference.run_to_exit_status_with_loop(steps, FormalLoop::ReferenceQuiet);
            let b = candidate.run_to_exit_status_with_loop(steps, FormalLoop::SpecializedQuiet);
            assert_eq!(a, b);
            assert!(!a.effects_are_committable());
            assert_eq!(reference.state.pc, candidate.state.pc);
            assert_eq!(reference.state.registers, candidate.state.registers);
            assert_eq!(
                reference.state.private_state(),
                candidate.state.private_state()
            );
            assert_eq!(reference.state.csrs.instret, candidate.state.csrs.instret);
            assert_eq!(
                reference.metrics.compliance.base.instructions_executed,
                candidate.metrics.compliance.base.instructions_executed
            );
        }
    }

    #[cfg(not(feature = "host-mmu-only"))]
    #[test]
    fn formal_loop_matches_checked_single_steps() {
        host_installed_security_is_checked_in_unbound_loop();
        canonical_user_direct_edges_match_checked_steps();
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            // Memory/control flow, OOG, illegal opcode, compressed opcode and
            // an unregistered ECALL all retain the single-step API's outcome.
            for (code, steps) in [
                (
                    vec![
                        0x0010_0293,
                        0x0000_2337,
                        0x0053_2023,
                        0x0003_2383,
                        0xff9f_f06f,
                    ],
                    8,
                ),
                (vec![0x0010_0293, 0xffdf_f06f], 200),
                (vec![0xffff_ffff], 1),
                (vec![0x0000_0001], 1),
                (vec![0x0000_0073], 1),
            ] {
                let mut actual = formal_vm_with_strategy(strategy.clone());
                let mut quiet = formal_vm_with_strategy(strategy.clone());
                let mut reference = formal_vm_with_strategy(strategy.clone());
                for vm in [&mut actual, &mut quiet, &mut reference] {
                    for (i, word) in code.iter().enumerate() {
                        vm.state
                            .write_backend_bytes(0x1000 + i as u32 * 4, &u32::to_le_bytes(*word))
                            .unwrap();
                    }
                }
                let mut observed = Vec::new();
                let result = actual.run_execution_loop_with_opts(steps, true, |pc| {
                    observed.push(pc);
                    Ok(())
                });
                let quiet_result = quiet.run_execution_loop_quiet(steps);
                // Match the public loop's documented pre-bootstrap SP setup.
                if !reference.state.preserve_guest_sp {
                    reference.state.set_register(2, 0x8000000);
                }
                let mut expected_pcs = Vec::new();
                let expected = (|| -> Result<(), String> {
                    for _ in 0..steps {
                        if reference.state.execution_stopped() {
                            break;
                        }
                        expected_pcs.push(reference.state.pc);
                        // These fixtures execute mapped Kernel instructions;
                        // compare against the fully checked public step API.
                        assert!(
                            !reference
                                .instruction_executor
                                .prepare_instruction_fetch_active(&mut reference.state)?
                        );
                        #[cfg(all(
                            feature = "host-mmu",
                            target_os = "linux",
                            target_arch = "x86_64"
                        ))]
                        let (word, compressed) = reference
                            .fetch_instruction_after_gate()
                            .map_err(AccessFault::into_detail)?;
                        #[cfg(not(all(
                            feature = "host-mmu",
                            target_os = "linux",
                            target_arch = "x86_64"
                        )))]
                        let (word, compressed) =
                            reference.fetch_software_instruction_after_gate()?;
                        reference
                            .execute_instruction(word, compressed)
                            .map_err(|e| with_pc_context(e, reference.state.pc))?;
                    }
                    Ok(())
                })();
                assert_eq!(result, expected);
                // Quiet-mode error context may retain the pre-execution PC. The resulting state and failure class
                // must match.
                assert_eq!(quiet_result.is_ok(), expected.is_ok());
                assert_eq!(quiet.state.pc, reference.state.pc);
                assert_eq!(quiet.state.registers, reference.state.registers);
                assert_eq!(quiet.state.private_state(), reference.state.private_state());
                assert_eq!(
                    quiet.state.guest_termination,
                    reference.state.guest_termination
                );
                assert_eq!(quiet.state.exit_code, reference.state.exit_code);
                assert_eq!(
                    quiet.state.kernel_fail_stop,
                    reference.state.kernel_fail_stop
                );
                assert_eq!(quiet.state.csrs.cycle, reference.state.csrs.cycle);
                assert_eq!(quiet.state.csrs.instret, reference.state.csrs.instret);
                assert_eq!(
                    quiet.state.memory.load_word(0x2000),
                    reference.state.memory.load_word(0x2000)
                );
                assert_eq!(observed, expected_pcs);
                assert_eq!(actual.state.pc, reference.state.pc);
                assert_eq!(actual.state.registers, reference.state.registers);
                assert_eq!(
                    actual.state.private_state(),
                    reference.state.private_state()
                );
                assert_eq!(
                    actual.state.guest_termination,
                    reference.state.guest_termination
                );
                assert_eq!(actual.state.exit_code, reference.state.exit_code);
                assert_eq!(
                    actual.state.kernel_fail_stop,
                    reference.state.kernel_fail_stop
                );
                assert_eq!(actual.state.csrs.cycle, reference.state.csrs.cycle);
                assert_eq!(actual.state.csrs.instret, reference.state.csrs.instret);
                assert_eq!(
                    actual.state.memory.load_word(0x2000),
                    reference.state.memory.load_word(0x2000)
                );
                for (a, b) in [
                    (
                        &actual.metrics.performance.base,
                        &reference.metrics.performance.base,
                    ),
                    (
                        &actual.metrics.compliance.base,
                        &reference.metrics.compliance.base,
                    ),
                    (
                        &actual.metrics.development.base,
                        &reference.metrics.development.base,
                    ),
                    (
                        &actual.metrics.extensible.base,
                        &reference.metrics.extensible.base,
                    ),
                ] {
                    assert_eq!(a.instructions_executed, b.instructions_executed);
                    assert_eq!(a.cycles_used, b.cycles_used);
                    assert_eq!(a.memory_accesses, b.memory_accesses);
                }
            }
        }
    }

    #[test]
    fn formal_loop_csr_reads_include_current_step_and_resume_exactly() {
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            for quiet in [false, true] {
                let prepare = || {
                    let mut vm = formal_vm_with_strategy(strategy.clone());
                    vm.state.preserve_guest_sp = true;
                    vm.state.csrs.cycle = 41;
                    vm.state.csrs.instret = 71;
                    // CSRRS x5,cycle,x0; CSRRS x6,instret,x0.
                    vm.state.memory.store_word(0x1000, 0xc000_22f3).unwrap();
                    vm.state.memory.store_word(0x1004, 0xc020_2373).unwrap();
                    vm
                };
                let run = |vm: &mut BaseVMImpl, steps| {
                    if quiet {
                        vm.run_execution_loop_quiet(steps)
                    } else {
                        vm.run_execution_loop_with_opts(steps, true, |_| Ok(()))
                    }
                };
                let mut whole = prepare();
                let mut resumed = prepare();
                let delta = u64::from(!whole.instruction_executor.uses_performance_metrics());
                run(&mut whole, 2).unwrap();
                run(&mut resumed, 1).unwrap();
                assert_eq!(resumed.state.pc, 0x1004);
                assert_eq!(resumed.state.get_register(5), (41 + delta) as u32);
                assert_eq!(resumed.state.get_register(6), 0);
                assert_eq!(resumed.state.csrs.cycle, 41 + delta);
                assert_eq!(resumed.state.csrs.instret, 71 + delta);
                run(&mut resumed, 1).unwrap();
                assert_eq!(whole.state.get_register(5), (41 + delta) as u32);
                assert_eq!(whole.state.get_register(6), (71 + 2 * delta) as u32);
                assert_eq!(whole.state.pc, 0x1008);
                assert_eq!(whole.state.csrs.cycle, 41 + 2 * delta);
                assert_eq!(whole.state.csrs.instret, 71 + 2 * delta);
                assert_eq!(resumed.state.registers, whole.state.registers);
                assert_eq!(resumed.state.pc, whole.state.pc);
                assert_eq!(resumed.state.private_state(), whole.state.private_state());
                assert_eq!(resumed.state.csrs.cycle, whole.state.csrs.cycle);
                assert_eq!(resumed.state.csrs.instret, whole.state.csrs.instret);
                assert_eq!(
                    resumed.metrics.get_performance_summary(),
                    whole.metrics.get_performance_summary()
                );
            }
        }
    }

    #[test]
    fn formal_loop_rv32im_frozen_vectors_preserve_step_boundaries() {
        // The fixed encodings and expected values are independent of the shared decoder. The second instruction
        // reads the first result. Dense and Sparse are software stores, distinct from the OPT-002 hardware backend.
        let vectors = [
            (0xfff0_0393u32, 0, 0, u32::MAX),                  // ADDI x7,x0,-1
            (0x41f2_d393, 0x8000_0000, 0, u32::MAX),           // SRAI x7,x5,31
            (0x01f2_d393, 0x8000_0000, 0, 1),                  // SRLI
            (0x01f2_9393, 1, 0, 0x8000_0000),                  // SLLI
            (0x0262_93b3, u32::MAX, 2, u32::MAX),              // MULH -1 * 2
            (0x0262_a3b3, u32::MAX, u32::MAX, u32::MAX),       // MULHSU
            (0x0262_b3b3, u32::MAX, u32::MAX, 0xffff_fffe),    // MULHU
            (0x0262_c3b3, 0x8000_0000, u32::MAX, 0x8000_0000), // DIV overflow
            (0x0262_e3b3, 0x8000_0000, u32::MAX, 0),           // REM overflow
            (0x0262_c3b3, 17, 0, u32::MAX),                    // DIV by zero
            (0x0262_d3b3, 17, 0, u32::MAX),                    // DIVU by zero
            (0x0262_e3b3, 0xffff_ffef, 0, 0xffff_ffef),        // REM by zero
            (0x0262_f3b3, 17, 0, 17),                          // REMU by zero
            (0x0012_8013, u32::MAX, 0, 0x1234_5678),           // ADDI x0,x5,1
        ];
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            for sparse in [false, true] {
                for (word, left, right, answer) in vectors {
                    for steps in [0, 1, 2] {
                        let prepare = || {
                            let mut vm = formal_vm_with_strategy(strategy.clone());
                            if sparse {
                                vm.state.memory = GuestMemory::new_sparse(0x8000);
                            }
                            vm.state.preserve_guest_sp = true;
                            vm.state.set_register(5, left);
                            vm.state.set_register(6, right);
                            vm.state.set_register(7, 0x1234_5678);
                            vm.state.set_register(8, 0x8765_4321);
                            vm.state.memory.store_word(0x1000, word).unwrap();
                            vm.state.memory.store_word(0x1004, 0x0013_8413).unwrap();
                            vm
                        };
                        let mut checked = prepare();
                        for _ in 0..steps {
                            assert!(
                                !checked
                                    .instruction_executor
                                    .prepare_instruction_fetch_active(&mut checked.state)
                                    .unwrap()
                            );
                            let (instruction, compressed) =
                                checked.fetch_software_instruction_after_gate().unwrap();
                            checked
                                .execute_instruction(instruction, compressed)
                                .unwrap();
                        }
                        for quiet in [false, true] {
                            let mut actual = prepare();
                            if quiet {
                                actual.run_execution_loop_quiet(steps).unwrap();
                            } else {
                                actual
                                    .run_execution_loop_with_opts(steps, true, |_| Ok(()))
                                    .unwrap();
                            }
                            assert_eq!(actual.state.pc, 0x1000 + 4 * steps);
                            assert_eq!(actual.state.get_register(0), 0);
                            assert_eq!(
                                actual.state.get_register(7),
                                if steps == 0 { 0x1234_5678 } else { answer },
                                "word={word:08x}"
                            );
                            assert_eq!(
                                actual.state.get_register(8),
                                if steps < 2 {
                                    0x8765_4321
                                } else {
                                    answer.wrapping_add(1)
                                }
                            );
                            assert_eq!(actual.state.registers, checked.state.registers);
                            assert_eq!(actual.state.private_state(), checked.state.private_state());
                            assert_eq!(actual.state.csrs.cycle, checked.state.csrs.cycle);
                            assert_eq!(actual.state.csrs.instret, checked.state.csrs.instret);
                            assert_eq!(
                                actual.state.guest_termination,
                                checked.state.guest_termination
                            );
                            assert_eq!(
                                actual.state.kernel_fail_stop,
                                checked.state.kernel_fail_stop
                            );
                            assert_eq!(actual.state.gas_left(), checked.state.gas_left());
                            for (observed, reference) in [
                                (
                                    &actual.metrics.performance.base,
                                    &checked.metrics.performance.base,
                                ),
                                (
                                    &actual.metrics.compliance.base,
                                    &checked.metrics.compliance.base,
                                ),
                                (
                                    &actual.metrics.development.base,
                                    &checked.metrics.development.base,
                                ),
                                (
                                    &actual.metrics.extensible.base,
                                    &checked.metrics.extensible.base,
                                ),
                            ] {
                                assert_eq!(
                                    observed.instructions_executed,
                                    reference.instructions_executed
                                );
                                assert_eq!(observed.cycles_used, reference.cycles_used);
                                assert_eq!(observed.memory_accesses, reference.memory_accesses);
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(feature = "e07-execution-transaction-vm")]
    #[test]
    fn g7_transaction_matches_production_state_and_step_limit() {
        for limit in [0, 1, 30] {
            let mut reference = canonical_user_vm_with_program(
                ExecutionStrategy::ComplianceFocused,
                false,
                None,
                100_000,
            );
            let mut actual = canonical_user_vm_with_program(
                ExecutionStrategy::ComplianceFocused,
                false,
                None,
                100_000,
            );
            let expected =
                reference.run_to_exit_status_with_loop(limit, FormalLoop::ReferenceQuiet);
            assert_eq!(
                super::super::execution_organization::run_transaction(&mut actual, limit),
                expected
            );
            assert_eq!(actual.state.registers, reference.state.registers);
            assert_eq!(actual.state.pc, reference.state.pc);
            assert_eq!(actual.state.gas_left(), reference.state.gas_left());
            assert_eq!(actual.state.csrs.instret, reference.state.csrs.instret);
            assert_eq!(
                actual.state.memory.read_bytes(0, 0x20000).unwrap(),
                reference.state.memory.read_bytes(0, 0x20000).unwrap()
            );
        }
    }

    #[cfg(feature = "e07-execution-transaction-vm")]
    #[test]
    fn g7_transaction_preserves_production_fault_and_oog() {
        // Valid code performs an unauthorized load at runtime. An illegal
        // opcode would be rejected by deployment before this execution test.
        for (program, oog) in [
            (Some([0x00002283, 0x00000013, 0xff9ff06f]), false),
            (None, true),
        ] {
            let mut reference = canonical_user_vm_with_program(
                ExecutionStrategy::ComplianceFocused,
                false,
                program,
                100_000,
            );
            let mut actual = canonical_user_vm_with_program(
                ExecutionStrategy::ComplianceFocused,
                false,
                program,
                100_000,
            );
            // The fixture itself executes HCALL_CONTEXT. Exhaust the budget
            // only after that verified USER activation, as in the segment test.
            if oog {
                for vm in [&mut reference, &mut actual] {
                    let view = vm.state.private_state().unwrap().active_memory_view();
                    let mut private = super::super::call_gate::VmPrivateStateV1::new(0, view);
                    private.enter_user_mode();
                    vm.state.install_private_state(private);
                }
            }
            let expected = reference.run_to_exit_status_with_loop(30, FormalLoop::ReferenceQuiet);
            assert_ne!(expected.class, VmExitClass::Completed);
            if oog {
                assert_eq!(expected.class, VmExitClass::OutOfGas);
            }
            assert_eq!(
                super::super::execution_organization::run_transaction(&mut actual, 30),
                expected
            );
            assert_eq!(actual.state.registers, reference.state.registers);
            assert_eq!(actual.state.pc, reference.state.pc);
            assert_eq!(actual.state.gas_left(), reference.state.gas_left());
            assert_eq!(actual.state.csrs.instret, reference.state.csrs.instret);
        }
    }

    #[cfg(all(
        feature = "e07-execution-boundaries",
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    pub(super) fn g7_host_boundary_vm(program: [u32; 3]) -> BaseVMImpl {
        let mut vm = g7_boundary_vm_with_program(program);
        vm.state
            .memory_views
            .seal_kernel_read_only(0x2000, 1)
            .unwrap();
        vm.state.initialize_host_mmu_runtime().unwrap();
        vm.state.register_host_control_region(0x2000, 4096).unwrap();
        let transaction = MemoryTransaction::begin(&vm.state.memory_views);
        let runtime = vm.state.host_mmu_runtime.as_mut().unwrap();
        let prepared = runtime
            .prepare_transaction(
                transaction,
                &mut vm.state.memory_views,
                &vm.state.memory,
                None,
            )
            .unwrap();
        runtime.install(prepared).unwrap();
        vm.memory_backend = MemoryBackendKind::HostMmu;
        vm
    }

    #[cfg(feature = "e07-execution-boundaries")]
    pub(super) fn g7_boundary_vm() -> BaseVMImpl {
        g7_boundary_vm_with_program([0x00000073, 0x00128293, 0xff9ff0ef])
    }

    #[cfg(feature = "e07-execution-boundaries")]
    pub(super) fn g7_boundary_vm_with_program(program: [u32; 3]) -> BaseVMImpl {
        use super::super::call_gate::CONTEXT_RECORD_V1_SIZE;
        use txplane_abi::suite::stable_v1::kcall::KCALL_RETURN;
        let mut vm = canonical_user_vm_with_program(
            ExecutionStrategy::ComplianceFocused,
            false,
            Some(program),
            100_000,
        );
        // A small trusted Kernel fixture resumes the validated context. This
        // exercises the production CallGate/loop, not G7 business semantics.
        for (index, word) in [
            0x00002537,
            0x10050513,
            (CONTEXT_RECORD_V1_SIZE << 20) | 0x00000593,
            0x00000613,
            0x00000693,
            0x800008b7,
            0x00188893,
            0x00000073,
        ]
        .into_iter()
        .enumerate()
        {
            vm.state
                .memory
                .store_word(0x1000 + index as u32 * 4, word)
                .unwrap();
        }
        vm.state.memory.store_word(0x2104, 0x4004).unwrap();
        vm.state
            .memory
            .store_word(0x2108 + 17 * 4, KCALL_RETURN)
            .unwrap();
        vm.state
            .memory
            .store_word(0x2108 + 5 * 4, 0x1234_5678)
            .unwrap();
        vm.state.set_register(17, KCALL_RETURN);
        vm.state.set_register(5, 0x7654_3210);
        vm
    }

    #[cfg(feature = "e07-execution-boundaries")]
    #[test]
    fn g7_segmented_reference_preserves_gas_registers_memory_and_step_budget() {
        use super::super::call_gate::ExecutionHandoff;
        use super::super::execution_boundary::{ExecutionBoundary, ExecutionStepBudget};
        let mut reference = g7_boundary_vm();
        let expected = reference.run_to_exit_status_with_loop(30, FormalLoop::ReferenceQuiet);
        let mut vm = g7_boundary_vm();
        let mut budget = ExecutionStepBudget::new(30);
        let mut handoffs = 0;
        let actual = loop {
            match vm.run_until_execution_boundary(&mut budget) {
                ExecutionBoundary::Terminated(status) => break status,
                ExecutionBoundary::Handoff(event) => {
                    assert!(vm.state.guest_termination.is_none());
                    assert!(vm.state.termination.is_none());
                    match event {
                        ExecutionHandoff::UserTrap(trap) => {
                            assert_eq!(handoffs % 2, 0);
                            assert_eq!(trap.record().gpr[2], 0x8000);
                            assert_eq!(trap.metadata().unwrap().owner_slot, 0);
                            if handoffs == 0 {
                                assert_eq!(trap.record().gpr[5], 0x7654_3210);
                                assert_eq!(budget.consumed(), 1);
                            }
                        }
                        ExecutionHandoff::UserContext(context) => {
                            assert_eq!(handoffs % 2, 1);
                            assert_eq!(context.record().next_pc, 0x4004);
                            assert_ne!(context.metadata().execution_epoch, 0);
                            assert_eq!(vm.state.registers, context.record().gpr);
                        }
                    }
                    handoffs += 1;
                }
            }
        };
        assert!(handoffs >= 4);
        assert_eq!(actual, expected);
        assert_eq!(budget.consumed(), 30);
        assert_eq!(budget.remaining(), 0);
        assert_eq!(vm.state.pc, reference.state.pc);
        assert_eq!(vm.state.registers, reference.state.registers);
        assert_eq!(vm.state.gas_left(), reference.state.gas_left());
        assert_eq!(vm.state.csrs.cycle, reference.state.csrs.cycle);
        assert_eq!(vm.state.csrs.instret, reference.state.csrs.instret);
        assert_eq!(
            vm.state.memory.read_bytes(0, 0x20000).unwrap(),
            reference.state.memory.read_bytes(0, 0x20000).unwrap()
        );
    }

    #[cfg(feature = "e07-execution-boundaries")]
    #[test]
    fn g7_last_step_handoff_does_not_reset_budget_or_claim_completion() {
        use super::super::execution_boundary::{ExecutionBoundary, ExecutionStepBudget};
        let mut vm = g7_boundary_vm();
        let mut budget = ExecutionStepBudget::new(1);
        assert!(matches!(
            vm.run_until_execution_boundary(&mut budget),
            ExecutionBoundary::Handoff(_)
        ));
        assert_eq!(budget.remaining(), 0);
        let saved = (vm.state.pc, vm.state.registers, vm.state.gas_left());
        for _ in 0..2 {
            let ExecutionBoundary::Terminated(status) =
                vm.run_until_execution_boundary(&mut budget)
            else {
                panic!("spent budget resumed");
            };
            assert_eq!(status.class, VmExitClass::HostFault);
            assert_eq!(
                saved,
                (vm.state.pc, vm.state.registers, vm.state.gas_left())
            );
            assert_eq!(budget.consumed(), 1);
        }
    }

    #[cfg(feature = "e07-execution-boundaries")]
    #[test]
    fn g7_fetch_fault_yields_without_inventing_a_retired_step() {
        use super::super::call_gate::ExecutionHandoff;
        use super::super::execution_boundary::{ExecutionBoundary, ExecutionStepBudget};
        let mut vm = g7_boundary_vm();
        vm.state.pc = 0x8000;
        let mut budget = ExecutionStepBudget::new(10);
        let ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(trap)) =
            vm.run_until_execution_boundary(&mut budget)
        else {
            panic!("fetch fault did not reach Kernel boundary");
        };
        assert_eq!(trap.record().trap_pc, 0x8000);
        assert_eq!(budget.consumed(), 0);
        assert_eq!(budget.remaining(), 10);
        assert!(vm.state.guest_termination.is_none());
    }

    #[cfg(feature = "e07-execution-boundaries")]
    #[test]
    fn g7_rejected_context_and_oog_never_publish_successful_user_activation() {
        use super::super::call_gate::{ExecutionHandoff, VmPrivateStateV1};
        use super::super::execution_boundary::{ExecutionBoundary, ExecutionStepBudget};
        let mut vm = g7_boundary_vm();
        vm.state.memory.store_word(0x2100, u32::MAX).unwrap();
        let mut budget = ExecutionStepBudget::new(20);
        assert!(matches!(
            vm.run_until_execution_boundary(&mut budget),
            ExecutionBoundary::Handoff(ExecutionHandoff::UserTrap(_))
        ));
        let ExecutionBoundary::Terminated(status) = vm.run_until_execution_boundary(&mut budget)
        else {
            panic!("rejected context yielded USER");
        };
        assert_eq!(status.class, VmExitClass::KernelFault);

        let mut vm = g7_boundary_vm();
        let view = vm.state.private_state().unwrap().active_memory_view();
        let mut private = VmPrivateStateV1::new(0, view);
        private.enter_user_mode();
        vm.state.install_private_state(private);
        let mut budget = ExecutionStepBudget::new(20);
        let ExecutionBoundary::Terminated(status) = vm.run_until_execution_boundary(&mut budget)
        else {
            panic!("OOG yielded USER");
        };
        assert_eq!(status.class, VmExitClass::OutOfGas);
        assert_eq!(budget.consumed(), 0);
        assert_eq!(vm.state.gas_left(), 0);
    }

    fn canonical_user_vm(strategy: ExecutionStrategy) -> BaseVMImpl {
        canonical_user_vm_with_host_roundtrip(strategy, false)
    }

    fn canonical_user_vm_with_host_roundtrip(
        strategy: ExecutionStrategy,
        host_roundtrip: bool,
    ) -> BaseVMImpl {
        canonical_user_vm_with_program(strategy, host_roundtrip, None, 1000)
    }

    fn canonical_user_vm_with_program(
        strategy: ExecutionStrategy,
        host_roundtrip: bool,
        program: Option<[u32; 3]>,
        initial_gas: u64,
    ) -> BaseVMImpl {
        use super::super::domain_image::{self, DeploymentPolicyV1, ResourceRequestV1};
        use txplane_abi::suite::stable_v1::core::PAGE_U;
        let mut elf = domain_image::pie_submission(&[], &[]);
        // Reparse a real ELF and keep only its first RX segment to exclude unrelated data regions.
        elf.data[44..46].copy_from_slice(&1u16.to_le_bytes());
        let code = elf.program_headers[0].offset as usize;
        let words = program.unwrap_or(if host_roundtrip {
            [0x004000efu32, 0x00000073, 0x00000013]
        } else {
            [0x00128293u32, 0x00028463, 0xff9ff0ef]
        });
        for (index, word) in words.iter().enumerate() {
            elf.data[code + index * 4..code + index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        let elf = super::super::elf_loader::ElfParser::parse_data(&elf.data).unwrap();
        let artifact = domain_image::verify_deployment(
            &elf,
            ResourceRequestV1 {
                heap_size: Some(0),
                stack_size: Some(0x1000),
            },
            &DeploymentPolicyV1::default(),
            0x4000,
            0,
        )
        .unwrap();
        // This is the internal software oracle even in a Host-only test build.
        // Host production dispatch is covered by the dedicated runtime tests.
        let mut vm = BaseVMImpl::with_executor(
            "canonical-test".into(),
            "1".into(),
            "direct-edge differential test".into(),
            0x20000,
            BaseInstructionExecutor::new(strategy),
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            MemoryBackendKind::SoftwareMmu,
        );
        vm.state.memory = GuestMemory::new_sparse(0x20000);
        if host_roundtrip {
            // KCALL/Host round trips must preserve published code.
            vm.register_ecall(super::super::syscall::HCALL_COMPUTE_SHA256, |state| {
                let backing = state
                    .memory_views
                    .global_binding(0x4000)
                    .unwrap()
                    .backend_page;
                assert!(state.memory.store_word(backing * 4096, 0xffdff0ef).is_err());
                state.memory.store_word(0x2200, 1)?;
                Ok(super::super::ecall::EcallOutcome::Continue)
            })
            .unwrap();
        }
        enable_formal_vm_with_slots(&mut vm, 2);
        if host_roundtrip {
            // KCALL entry: after a real HCALL, return to the original USER address through the production Context.
            let kernel = [
                0x830008b7u32,
                0x00188893,
                0x00000073,
                0x00002537,
                0x10050513,
                (super::super::call_gate::CONTEXT_RECORD_V1_SIZE << 20) | 0x00000593,
                0x00000613,
                0x00000693,
                0x800008b7,
                0x00188893,
                0x00000073,
            ];
            for (index, word) in kernel.iter().enumerate() {
                vm.state
                    .memory
                    .store_word(0x1000 + index as u32 * 4, *word)
                    .unwrap();
            }
        }
        let boot = vm.state.private_state().unwrap().active_memory_view();
        vm.state
            .install_private_state(super::super::call_gate::VmPrivateStateV1::new(
                initial_gas,
                boot,
            ));
        let handle = vm.state.domain_images.insert(7, artifact).unwrap();
        domain_image::materialize_registered_artifacts(&mut vm.state).unwrap();
        let span = vm.state.domain_images.resolve(handle).unwrap().spans.code;
        vm.state
            .memory_views
            .bind_global(0x4000, 1, span, 0, PAGE_R | PAGE_X)
            .unwrap();
        bootstrap_identity_pages(&mut vm.state.memory_views, 0x5000, 3, PAGE_R | PAGE_W, None)
            .unwrap();
        let view = vm.state.memory_views.create_slot_view(0).unwrap();
        vm.state
            .memory_views
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        vm.state
            .memory_views
            .set_view_perm(view, 0x5000, 3, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        vm.state
            .memory_views
            .publish_cold_backing(0, handle, view)
            .unwrap();
        vm.state.store_word(0x2100, view).unwrap();
        vm.state.store_word(0x2104, 0x4000).unwrap();
        for index in 0..32 {
            vm.state
                .store_word(
                    0x2108 + index * 4,
                    if index == 2 {
                        0x8000
                    } else if index == 17 && host_roundtrip {
                        txplane_abi::suite::stable_v1::kcall::KCALL_CALL
                    } else {
                        0
                    },
                )
                .unwrap();
        }
        vm.state.set_register(10, 0x2100);
        vm.state
            .set_register(11, super::super::call_gate::CONTEXT_RECORD_V1_SIZE);
        vm.state.set_register(12, 0);
        vm.state.set_register(13, 0);
        vm.state
            .set_register(17, super::super::syscall::HCALL_CONTEXT);
        vm.execute_instruction(0x73, false).unwrap();
        vm.state.preserve_guest_sp = true;
        assert_eq!(
            vm.state.private_state().unwrap().mode(),
            super::super::call_gate::ExecutionMode::User
        );
        vm
    }

    #[cfg(not(feature = "host-mmu-only"))]
    #[test]
    fn consecutive_user_alu_matches_observed_single_dispatch() {
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            for second in [0x00228293, 0x00000013, 0x00000073] {
                let program = Some([0x00100293, second, 0x00000013]);
                let probe = canonical_user_vm_with_program(strategy.clone(), false, program, 1000);
                let setup_gas = 1000 - probe.state.private_state().unwrap().gas_left();
                for gas in [setup_gas + 1, 1000] {
                    for steps in [0, 1, 2, 3] {
                        let mut actual =
                            canonical_user_vm_with_program(strategy.clone(), false, program, gas);
                        let mut regular =
                            canonical_user_vm_with_program(strategy.clone(), false, program, gas);
                        let mut reference =
                            canonical_user_vm_with_program(strategy.clone(), false, program, gas);
                        let result = actual.run_execution_loop_quiet(steps);
                        let regular_result = regular.run_execution_loop(steps);
                        let expected =
                            reference.run_execution_loop_with_opts(steps, true, |_| Ok(()));
                        assert_eq!(result.is_ok(), expected.is_ok());
                        assert_eq!(regular_result, expected);
                        assert_eq!(regular.state.registers, reference.state.registers);
                        assert_eq!(regular.state.pc, reference.state.pc);
                        assert_eq!(
                            regular.state.private_state(),
                            reference.state.private_state()
                        );
                        assert_eq!(
                            regular.state.guest_termination,
                            reference.state.guest_termination
                        );
                        assert_eq!(
                            regular.state.kernel_fail_stop,
                            reference.state.kernel_fail_stop
                        );
                        assert_eq!(regular.state.csrs.cycle, reference.state.csrs.cycle);
                        assert_eq!(regular.state.csrs.instret, reference.state.csrs.instret);
                        assert_eq!(actual.state.registers, reference.state.registers);
                        assert_eq!(actual.state.pc, reference.state.pc);
                        assert_eq!(
                            actual.state.private_state(),
                            reference.state.private_state()
                        );
                        assert_eq!(
                            actual.state.guest_termination,
                            reference.state.guest_termination
                        );
                        assert_eq!(
                            actual.state.kernel_fail_stop,
                            reference.state.kernel_fail_stop
                        );
                        assert_eq!(actual.state.csrs.cycle, reference.state.csrs.cycle);
                        assert_eq!(actual.state.csrs.instret, reference.state.csrs.instret);
                        if steps == 1 || (steps > 0 && gas == setup_gas + 1) {
                            assert_eq!(actual.state.registers[5], 1);
                        }
                    }
                }
            }
        }
    }

    fn canonical_user_direct_edges_match_checked_steps() {
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            for quiet_entry in [false, true] {
                let mut actual = canonical_user_vm_with_host_roundtrip(strategy.clone(), true);
                let mut reference = canonical_user_vm_with_host_roundtrip(strategy.clone(), true);
                let scans =
                    super::super::domain_image::CANONICAL_CODE_SCANS.with(std::cell::Cell::get);
                let result = if quiet_entry {
                    actual.run_execution_loop_quiet(14)
                } else {
                    actual.run_execution_loop_with_opts(14, true, |_| Ok(()))
                };
                let expected = (|| -> Result<(), String> {
                    for _ in 0..14 {
                        assert!(
                            !reference
                                .instruction_executor
                                .prepare_instruction_fetch_active(&mut reference.state)?
                        );
                        let (word, compressed) =
                            reference.fetch_software_instruction_after_gate()?;
                        reference.execute_instruction(word, compressed)?;
                    }
                    Ok(())
                })();
                assert_eq!(result, expected);
                assert_eq!(
                    super::super::domain_image::CANONICAL_CODE_SCANS.with(std::cell::Cell::get),
                    scans,
                    "KCALL / Host / Context round trips cannot rescan immutable USER code"
                );
                assert_eq!(
                    actual.state.memory.load_word(0x2200).unwrap(),
                    1,
                    "must execute a real host call"
                );
                assert_eq!(
                    actual.state.pc, reference.state.pc,
                    "the KCALL round trip must preserve the same immutable code"
                );
                assert_eq!(
                    actual.state.get_register(1),
                    reference.state.get_register(1)
                );
                assert_eq!(actual.state.registers, reference.state.registers);
                assert_eq!(
                    actual.state.private_state(),
                    reference.state.private_state()
                );
                assert_eq!(actual.state.csrs.cycle, reference.state.csrs.cycle);
                assert_eq!(actual.state.csrs.instret, reference.state.csrs.instret);
                assert_eq!(
                    actual.state.memory.read_bytes(0x2000, 0x200).unwrap(),
                    reference.state.memory.read_bytes(0x2000, 0x200).unwrap()
                );
            }
            for steps in [1, 8, 2000] {
                let mut actual = canonical_user_vm(strategy.clone());
                let mut quiet = canonical_user_vm(strategy.clone());
                let mut reference = canonical_user_vm(strategy.clone());
                let mut observed = Vec::new();
                let result = actual.run_execution_loop_with_opts(steps, true, |pc| {
                    observed.push(pc);
                    Ok(())
                });
                let quiet_result = quiet.run_execution_loop_quiet(steps);
                let mut expected_pcs = Vec::new();
                let expected = (|| -> Result<(), String> {
                    for _ in 0..steps {
                        if reference.state.execution_stopped() {
                            break;
                        }
                        expected_pcs.push(reference.state.pc);
                        assert!(
                            !reference
                                .instruction_executor
                                .prepare_instruction_fetch_active(&mut reference.state)?
                        );
                        let (word, compressed) =
                            reference.fetch_software_instruction_after_gate()?;
                        reference.execute_instruction(word, compressed)?;
                    }
                    Ok(())
                })();
                assert_eq!(result.is_ok(), expected.is_ok());
                assert_eq!(quiet_result.is_ok(), expected.is_ok());
                assert_eq!(observed, expected_pcs);
                if steps == 8 {
                    assert_eq!(
                        actual.state.get_register(5),
                        3,
                        "the backward jump must execute before gas runs out after Context"
                    );
                }
                for vm in [&actual, &quiet] {
                    assert_eq!(vm.state.pc, reference.state.pc);
                    assert_eq!(vm.state.registers, reference.state.registers);
                    assert_eq!(vm.state.private_state(), reference.state.private_state());
                    assert_eq!(
                        vm.state.guest_termination,
                        reference.state.guest_termination
                    );
                    assert_eq!(vm.state.csrs.cycle, reference.state.csrs.cycle);
                    assert_eq!(vm.state.csrs.instret, reference.state.csrs.instret);
                    assert_eq!(
                        vm.state.memory.read_bytes(0x2000, 0x200).unwrap(),
                        reference.state.memory.read_bytes(0x2000, 0x200).unwrap()
                    );
                }
            }
            // Direct-edge corruption is rejected at admission / immutable writes.
            // Indirect bad targets must still trap before committing ra or pc.
            let mut actual = canonical_user_vm(strategy.clone());
            actual.state.set_register(5, 0x3ffc);
            actual.execute_instruction(0x000280e7, false).unwrap();
            assert_eq!(actual.state.pc, 0x1000);
            assert_eq!(actual.state.get_register(1), 0);
        }
    }

    #[test]
    fn cross_slot_context_return_and_reuse_do_not_rescan_user_code() {
        use super::super::domain_image::CANONICAL_CODE_SCANS;
        use txplane_abi::suite::stable_v1::core::PAGE_U;
        let mut vm = canonical_user_vm_with_program(
            ExecutionStrategy::ComplianceFocused,
            true,
            None,
            10_000,
        );
        let parent = vm.state.private_state().unwrap().active_memory_view();
        let handle = vm.state.domain_images.handle_for_domain(7).unwrap();
        let code = vm.state.domain_images.resolve(handle).unwrap().spans.code;
        vm.state
            .memory_views
            .bind_global(0x8000, 1, code, 0, PAGE_R | PAGE_X)
            .unwrap();
        bootstrap_identity_pages(&mut vm.state.memory_views, 0x9000, 3, PAGE_R | PAGE_W, None)
            .unwrap();
        let mut child = vm.state.memory_views.create_slot_view(1).unwrap();
        vm.state
            .memory_views
            .set_view_perm(child, 0x8000, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        vm.state
            .memory_views
            .set_view_perm(child, 0x9000, 3, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        vm.state
            .memory_views
            .publish_cold_backing(1, handle, child)
            .unwrap();
        let scans = CANONICAL_CODE_SCANS.with(std::cell::Cell::get);
        for round in 0..3 {
            for (view, pc, sp) in [(child, 0x8000, 0xc000), (parent, 0x4000, 0x8000)] {
                vm.state.memory.store_word(0x2100, view).unwrap();
                vm.state.memory.store_word(0x2104, pc).unwrap();
                vm.state.memory.store_word(0x2110, sp).unwrap();
                vm.run_execution_loop_quiet(13).unwrap();
                assert_eq!(vm.state.pc, pc);
                assert_eq!(vm.state.private_state().unwrap().active_memory_view(), view);
                assert_eq!(CANONICAL_CODE_SCANS.with(std::cell::Cell::get), scans);
            }
            if round == 0 {
                let old = child;
                vm.state
                    .memory_views
                    .retire_view_backing(old, &mut vm.state.memory)
                    .unwrap();
                assert!(!vm.state.memory_views.contains_view(old));
                child = vm.state.memory_views.create_slot_view(1).unwrap();
                #[cfg(not(feature = "e07-lifetime-retain"))]
                vm.state
                    .memory_views
                    .restore_retired_backing(1, handle, child)
                    .unwrap();
                #[cfg(feature = "e07-lifetime-retain")]
                vm.state.memory_views.test_cold_reactivate_retained(
                    &mut vm.state.memory,
                    1,
                    child,
                    None,
                );
                assert_ne!(child, old);
                assert_eq!(CANONICAL_CODE_SCANS.with(std::cell::Cell::get), scans);
            }
        }
    }

    #[test]
    fn authorization_revisions_do_not_rescan_user_code() {
        use super::super::domain_image::CANONICAL_CODE_SCANS;
        use txplane_abi::suite::stable_v1::core::PAGE_U;
        let mut vm = canonical_user_vm(ExecutionStrategy::ComplianceFocused);
        let view = vm.state.private_state().unwrap().active_memory_view();
        let backend = vm
            .state
            .memory_views
            .global_binding(0x4000)
            .unwrap()
            .backend_page;
        let page = vm.state.memory.shared_page(backend).unwrap();
        let scans = CANONICAL_CODE_SCANS.with(std::cell::Cell::get);
        for perm in [
            Some(PAGE_U | PAGE_R),
            Some(PAGE_U | PAGE_R | PAGE_W),
            None,
            Some(PAGE_U | PAGE_R),
        ] {
            if let Some(perm) = perm {
                vm.state
                    .memory_views
                    .set_view_perm(view, 0x5000, 1, perm)
                    .unwrap();
            } else {
                vm.state
                    .memory_views
                    .clear_view_perm(view, 0x5000, 1)
                    .unwrap();
            }
            vm.run_execution_loop_quiet(3).unwrap();
            assert_eq!(vm.state.pc, 0x4000);
            assert!(std::sync::Arc::ptr_eq(
                &page,
                &vm.state.memory.shared_page(backend).unwrap()
            ));
            assert_eq!(CANONICAL_CODE_SCANS.with(std::cell::Cell::get), scans);
        }
        assert_eq!(vm.state.get_register(5), 4);
    }

    #[test]
    fn user_static_direct_edges_agree_with_steps() {
        // Existing differential tests cover JAL (0x6f), Host round trips and rejection of out-of-slot jumps.
        // Exercise a taken in-slot branch (0x63) here because the default USER program never takes its beq.
        canonical_user_direct_edges_match_checked_steps();
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            for steps in [1u32, 2, 4, 12] {
                // addi x5,x0,1 ; bne x5,x0,+4 (taken) ; jal x0,-4. The in-slot direct edges loop indefinitely. The
                // production USER path uses the admitted code's direct-edge proof throughout.
                let program = Some([0x00100293u32, 0x00029263u32, 0xffdff06fu32]);
                let mut actual =
                    canonical_user_vm_with_program(strategy.clone(), false, program, 1000);
                let mut quiet =
                    canonical_user_vm_with_program(strategy.clone(), false, program, 1000);
                let mut reference =
                    canonical_user_vm_with_program(strategy.clone(), false, program, 1000);
                let mut observed = Vec::new();
                let result = actual.run_execution_loop_with_opts(steps, true, |pc| {
                    observed.push(pc);
                    Ok(())
                });
                let quiet_result = quiet.run_execution_loop_quiet(steps);
                let mut expected_pcs = Vec::new();
                let expected = (|| -> Result<(), String> {
                    for _ in 0..steps {
                        if reference.state.execution_stopped() {
                            break;
                        }
                        expected_pcs.push(reference.state.pc);
                        assert!(
                            !reference
                                .instruction_executor
                                .prepare_instruction_fetch_active(&mut reference.state)?
                        );
                        let (word, compressed) =
                            reference.fetch_software_instruction_after_gate()?;
                        reference.execute_instruction(word, compressed)?;
                    }
                    Ok(())
                })();
                assert_eq!(
                    result.is_ok(),
                    expected.is_ok(),
                    "strategy={strategy:?} steps={steps}"
                );
                assert_eq!(
                    quiet_result.is_ok(),
                    expected.is_ok(),
                    "strategy={strategy:?} steps={steps}"
                );
                assert_eq!(
                    observed, expected_pcs,
                    "strategy={strategy:?} steps={steps}"
                );
                for vm in [&actual, &quiet] {
                    assert_eq!(
                        vm.state.pc, reference.state.pc,
                        "strategy={strategy:?} steps={steps}"
                    );
                    assert_eq!(
                        vm.state.registers, reference.state.registers,
                        "strategy={strategy:?} steps={steps}"
                    );
                    assert_eq!(
                        vm.state.private_state(),
                        reference.state.private_state(),
                        "strategy={strategy:?} steps={steps}"
                    );
                    assert_eq!(
                        vm.state.guest_termination, reference.state.guest_termination,
                        "strategy={strategy:?} steps={steps}"
                    );
                    assert_eq!(
                        vm.state.exit_code, reference.state.exit_code,
                        "strategy={strategy:?} steps={steps}"
                    );
                    assert_eq!(
                        vm.state.kernel_fail_stop, reference.state.kernel_fail_stop,
                        "strategy={strategy:?} steps={steps}"
                    );
                    assert_eq!(
                        vm.state.csrs.cycle, reference.state.csrs.cycle,
                        "strategy={strategy:?} steps={steps}"
                    );
                    assert_eq!(
                        vm.state.csrs.instret, reference.state.csrs.instret,
                        "strategy={strategy:?} steps={steps}"
                    );
                    assert_eq!(
                        vm.state.memory.read_bytes(0x2000, 0x200).unwrap(),
                        reference.state.memory.read_bytes(0x2000, 0x200).unwrap(),
                        "strategy={strategy:?} steps={steps}"
                    );
                }
            }
        }
    }

    fn host_installed_security_is_checked_in_unbound_loop() {
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            for quiet_entry in [false, true] {
                let make_vm = || {
                    let mut vm = BaseVMImpl::new(
                        "dynamic CFI".into(),
                        "1".into(),
                        "host reconfiguration during execution".into(),
                        strategy.clone(),
                        0x8000,
                    );
                    vm.register_ecall(super::super::syscall::HCALL_COMPUTE_SHA256, |state| {
                        state.configure_security_module_cfi(
                            vec![(0x1004, 0x1008, 512)],
                            [0x1100; 4],
                        )?;
                        state.memory.store_word(0x2200, 1)?;
                        Ok(super::super::ecall::EcallOutcome::Continue)
                    })
                    .unwrap();
                    enable_formal_vm(&mut vm);
                    let view = vm.state.private_state().unwrap().active_memory_view();
                    vm.state
                        .install_private_state(super::super::call_gate::VmPrivateStateV1::new(
                            10_000, view,
                        ));
                    vm.state.preserve_guest_sp = true;
                    vm.state
                        .set_register(17, super::super::syscall::HCALL_COMPUTE_SHA256);
                    vm.state.memory.store_word(0x1000, 0x73).unwrap();
                    vm.state.memory.store_word(0x1004, 0x00128293).unwrap();
                    assert!(!vm.state.has_security_cfi_binding_source());
                    vm
                };
                let mut actual = make_vm();
                let mut reference = make_vm();
                let error = if quiet_entry {
                    actual.run_execution_loop_quiet(2)
                } else {
                    actual.run_execution_loop_with_opts(2, true, |_| Ok(()))
                }
                .unwrap_err();
                let expected = reference.execute_instruction(0x73, false).unwrap_err();
                assert!(
                    error.contains("without a canonical kernel return"),
                    "{error}"
                );
                assert!(
                    expected.contains("without a canonical kernel return"),
                    "{expected}"
                );
                assert_eq!(actual.state.memory.load_word(0x2200).unwrap(), 1);
                assert_eq!(actual.state.registers[5], 0, "the next instruction must not execute after rejection");
                assert_eq!(actual.state.pc, reference.state.pc);
                assert_eq!(actual.state.registers, reference.state.registers);
                assert_eq!(
                    actual.state.private_state(),
                    reference.state.private_state()
                );
                assert_eq!(actual.state.csrs.cycle, reference.state.csrs.cycle);
                assert_eq!(actual.state.csrs.instret, reference.state.csrs.instret);
            }
        }
    }

    #[test]
    fn consecutive_alu_second_boundary_keeps_first_effect() {
        use super::super::call_gate::VmPrivateStateV1;
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            for second in [0x0022_8293u32, 0xffff_ffff, 0x0000_0073] {
                for gas in [1, 100] {
                    for steps in [1, 2] {
                        let mut actual = formal_vm_with_strategy(strategy.clone());
                        let mut reference = formal_vm_with_strategy(strategy.clone());
                        for vm in [&mut actual, &mut reference] {
                            vm.state
                                .write_backend_bytes(0x1000, &0x0010_0293u32.to_le_bytes())
                                .unwrap();
                            vm.state
                                .write_backend_bytes(0x1004, &second.to_le_bytes())
                                .unwrap();
                            let view = vm.state.private_state().unwrap().active_memory_view();
                            vm.state
                                .install_private_state(VmPrivateStateV1::new(gas, view));
                        }
                        // The generic quiet policy initializes SP through the existing entry. Public
                        // single-stepping performs no entry setup.
                        if !reference.state.preserve_guest_sp {
                            reference.state.set_register(2, 0x8000000);
                        }
                        let actual_result = actual.run_execution_loop_quiet(steps);
                        let expected = (|| -> Result<(), String> {
                            for _ in 0..steps {
                                if reference.state.execution_stopped() {
                                    break;
                                }
                                assert!(
                                    !reference
                                        .instruction_executor
                                        .prepare_instruction_fetch_active(&mut reference.state)?
                                );
                                let (word, compressed) =
                                    reference.fetch_software_instruction_after_gate()?;
                                reference.execute_instruction(word, compressed)?;
                            }
                            Ok(())
                        })();
                        assert_eq!(actual_result.is_ok(), expected.is_ok());
                        assert_eq!(actual.state.registers, reference.state.registers);
                        assert_eq!(actual.state.pc, reference.state.pc);
                        assert_eq!(
                            actual.state.private_state(),
                            reference.state.private_state()
                        );
                        assert_eq!(
                            actual.state.guest_termination,
                            reference.state.guest_termination
                        );
                        assert_eq!(
                            actual.state.kernel_fail_stop,
                            reference.state.kernel_fail_stop
                        );
                        assert_eq!(actual.state.csrs.cycle, reference.state.csrs.cycle);
                        assert_eq!(actual.state.csrs.instret, reference.state.csrs.instret);
                        if steps == 1 || gas == 1 || second != 0x0022_8293 {
                            assert_eq!(actual.state.registers[5], 1, "failure of the second instruction must not undo the first");
                        } else {
                            assert_eq!(actual.state.registers[5], 3, "the second instruction must read the intermediate result of the first");
                        }
                        if steps == 2 && gas == 1 {
                            assert_eq!(actual.state.guest_termination, Some(VmExitClass::OutOfGas));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn consecutive_alu_second_observation_can_stop_before_charge() {
        let mut actual = formal_vm();
        let mut reference = formal_vm();
        for vm in [&mut actual, &mut reference] {
            vm.state
                .write_backend_bytes(0x1000, &0x0010_0293u32.to_le_bytes())
                .unwrap();
            vm.state
                .write_backend_bytes(0x1004, &0x0022_8293u32.to_le_bytes())
                .unwrap();
        }
        reference
            .run_execution_loop_with_opts(1, true, |_| Ok(()))
            .unwrap();
        let mut observed = Vec::new();
        let error = actual
            .run_execution_loop_with_opts(2, true, |pc| {
                observed.push(pc);
                if pc == 0x1004 {
                    Err("stopped at the second instruction watchpoint".into())
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert_eq!(error, "stopped at the second instruction watchpoint");
        assert_eq!(observed, [0x1000, 0x1004]);
        assert_eq!(actual.state.registers, reference.state.registers);
        assert_eq!(actual.state.pc, reference.state.pc);
        assert_eq!(
            actual.state.private_state(),
            reference.state.private_state()
        );
        assert_eq!(actual.state.csrs.instret, reference.state.csrs.instret);
        assert_eq!(actual.state.csrs.cycle, reference.state.csrs.cycle);
        assert_eq!(actual.state.registers[5], 1);
    }

    #[test]
    fn formal_loop_callback_failure_does_not_charge_or_execute() {
        let mut vm = formal_vm();
        vm.state
            .write_backend_bytes(0x1000, &0x0010_0293u32.to_le_bytes())
            .unwrap();
        let before = *vm.state.private_state().unwrap();
        let error = vm
            .run_execution_loop_with_opts(1, true, |pc| {
                assert_eq!(pc, 0x1000);
                Err("callback stopped".into())
            })
            .unwrap_err();
        assert_eq!(error, "callback stopped");
        assert_eq!(*vm.state.private_state().unwrap(), before);
        assert_eq!(vm.state.pc, 0x1000);
        assert_eq!(vm.state.registers[5], 0);
        assert_eq!(vm.metrics.compliance.base.instructions_executed, 0);
    }

    #[test]
    fn step_limit_without_terminal_is_never_completed() {
        let mut vm = formal_vm();
        vm.state
            .write_backend_bytes(0x1000, &0x0000_0013u32.to_le_bytes())
            .unwrap(); // ADDI x0, x0, 0

        let status = vm.run_to_exit_status(1);

        assert_eq!(status.class, VmExitClass::HostFault);
        assert!(!status.effects_are_committable());
        assert_eq!(vm.state.guest_termination, None);
    }

    #[test]
    fn zero_word_in_kernel_is_a_typed_fault_not_a_success_sentinel() {
        let mut vm = formal_vm();

        let status = vm.run_to_exit_status(1);

        assert_eq!(status.class, VmExitClass::KernelFault);
        assert!(!status.effects_are_committable());
    }

    #[test]
    fn bare_exit_code_without_typed_terminal_is_never_completed() {
        let mut vm = formal_vm();
        vm.state.exit_code = Some(0);

        let status = vm.run_to_exit_status(1);

        assert_eq!(status.class, VmExitClass::HostFault);
        assert!(!status.effects_are_committable());
    }

    #[test]
    fn terminated_execution_entries_preserve_state_and_exit_class() {
        for strategy in [
            ExecutionStrategy::PerformanceOptimized,
            ExecutionStrategy::ComplianceFocused,
            ExecutionStrategy::DevelopmentFriendly,
            ExecutionStrategy::Extensible,
        ] {
            for class in [
                VmExitClass::Completed,
                VmExitClass::UserError,
                VmExitClass::OutOfGas,
                VmExitClass::KernelFault,
            ] {
                let mut vm = formal_vm_with_strategy(strategy.clone());
                // OOG can publish only guest_termination, without exit_code or an
                // effect material/permit. Both forms must close the execution gate.
                vm.state.guest_termination = Some(class);
                if class != VmExitClass::OutOfGas {
                    vm.state.exit_code = Some(0);
                }
                vm.state.registers[2] = 0x3450;
                let registers = vm.state.registers;
                let private = *vm.state.private_state().unwrap();
                let pc = vm.state.pc;

                for instruction in [0x0010_0293, 0x0000_0073] {
                    // ADDI x5, x0, 1; ECALL
                    let error = vm.execute_instruction(instruction, false).unwrap_err();
                    assert_eq!(
                        VmExitStatus::from_error(error).class,
                        VmExitClass::HostFault
                    );
                }
                vm.run_execution_loop_quiet(1).unwrap();
                vm.run_execution_loop_with_opts(1, true, |_| {
                    panic!("a terminated VM must not invoke the step callback")
                })
                .unwrap();
                assert_eq!(vm.run_to_exit_status(1).class, class);
                assert_eq!(vm.state.guest_termination, Some(class));
                assert_eq!(vm.state.pc, pc);
                assert_eq!(vm.state.registers, registers);
                assert_eq!(*vm.state.private_state().unwrap(), private);
                assert_eq!(vm.metrics.performance.base.instructions_executed, 0);
                assert_eq!(vm.state.csrs.cycle, 0);
                assert_eq!(vm.state.csrs.instret, 0);
            }
        }
    }

    #[test]
    fn execution_error_is_non_committable() {
        let mut vm = formal_vm();
        vm.state
            .write_backend_bytes(0x1000, &0xFFFF_FFFFu32.to_le_bytes())
            .unwrap();

        let status = vm.run_to_exit_status(1);

        assert_ne!(status.class, VmExitClass::Completed);
        assert!(!status.effects_are_committable());
    }

    #[test]
    fn whole_machine_reclaim_resets_transaction_private_outer_state() {
        const CUSTOM_ECALL: u32 = 0xDEAD_BEEF;
        let mut vm = BaseVMImpl::new(
            "reclaim-test".to_string(),
            "1".to_string(),
            "whole-machine reclamation".to_string(),
            ExecutionStrategy::ComplianceFocused,
            0x2000,
        );
        vm.state
            .memory
            .write_bytes(0, b"transaction secret")
            .expect("seed guest memory");
        vm.metrics.record_instruction();
        vm.itext = Some(ITextMap::from_memory(&vm.state.memory, &[(0, 0x1000)]));
        vm.instruction_executor
            .ecalls_mut()
            .register(CUSTOM_ECALL, |_| Ok(EcallOutcome::Continue))
            .expect("register transaction handler");
        assert!(!vm.ecalls_mut().is_canonical_defaults());
        vm.instruction_executor.ecalls_mut().freeze();

        vm.reclaim().expect("reclaim complete machine");

        assert_eq!(
            vm.state
                .memory
                .read_bytes(0, 18)
                .expect("read reclaimed memory"),
            vec![0; 18]
        );
        assert_eq!(vm.metrics.performance.base.instructions_executed, 0);
        assert!(vm.itext.is_none());
        let dispatcher = vm.instruction_executor.ecalls_mut();
        assert!(!dispatcher.is_frozen());
        assert!(!dispatcher.contains(CUSTOM_ECALL));
        assert!(dispatcher.is_canonical_defaults());
    }

    #[test]
    fn host_binding_is_concrete_instance_scoped_and_unknown_hosts_get_none() {
        use crate::core::txplane_boot::TxPlaneHost;
        struct UnknownHost(BaseVMImpl);
        impl TxPlaneHost for UnknownHost {
            fn boot_state(&self) -> &VMState {
                self.0.get_state()
            }
            fn boot_state_mut(&mut self) -> &mut VMState {
                self.0.get_state_mut()
            }
            fn enable_gate(&mut self, config: CallGateConfig) -> Result<(), String> {
                self.0.enable_call_gate(config)
            }
        }
        let mut vm = formal_vm();
        let binding = TxPlaneHost::canonical_dispatcher_binding(&vm).unwrap();
        assert!(vm.validates_dispatcher_binding(&binding));
        let other = formal_vm();
        assert!(!other.validates_dispatcher_binding(&binding));
        let unknown = UnknownHost(other);
        assert!(TxPlaneHost::canonical_dispatcher_binding(&unknown).is_none());
        vm.reclaim().unwrap();
        assert!(!vm.validates_dispatcher_binding(&binding));
        assert!(TxPlaneHost::canonical_dispatcher_binding(&vm).is_none());
        enable_formal_vm(&mut vm);
        assert!(!vm.validates_dispatcher_binding(&binding));
        let renewed = TxPlaneHost::canonical_dispatcher_binding(&vm).unwrap();
        assert!(vm.validates_dispatcher_binding(&renewed));
    }

    /// T26 / US-5: cross-generation DTLB write rejection.
    ///
    /// When the backing execution epoch changes (retire → create new view →
    /// restore), DTLB entries tagged with the old epoch must be invalidated.
    /// A stale entry pointing to the previous generation's backing must never
    /// be used for a store — the write must fall through to the slow path and
    /// resolve against the current backing.
    #[test]
    fn cross_generation_dtlb_write_rejected() {
        use crate::core::memory_view::AccessKind;
        use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_U, PAGE_W};

        let mut memory = GuestMemory::new(16 * GuestMemory::PAGE_SIZE);

        // Set up the memory view table (mirrors the helper in memory_view.rs tests).
        let mut table = MemoryViewTable::new();
        table.configure(MemoryBackendConfig {
            backend_page_count: 16,
            alloc_base_page: 8,
            alloc_limit_page: 16,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 2,
        });

        // ---- Authorization-generation lifecycle: retire → create → restore ----

        let view = table.create_slot_view(0).unwrap();
        let epoch_x = table.access_revision();

        // Bootstrap identity page at VA 0x4000 (page 1) and publish backing.
        bootstrap_identity_pages(&mut table, 0x4000, 1, PAGE_R | PAGE_W, None).unwrap();
        table
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table.publish_cold_backing(0, 7, view).unwrap();

        // Get the backend pointer for VA 0x4000 (page 1).
        let backend = table
            .translate_user(view, 0x4000, 4, AccessKind::Write)
            .unwrap()[0]
            .0;

        // Write a sentinel value to the backing.
        memory
            .write_bytes(backend, &[0xDE, 0xAD, 0xBE, 0xEF])
            .unwrap();

        // ---- DTLB setup: populate with epoch X ----

        #[cfg(feature = "e07-lifetime-retain")]
        let page_num = backend / GuestMemory::PAGE_SIZE as u32;
        #[cfg(not(feature = "e07-lifetime-retain"))]
        let page_num = 1u32; // 0x4000 >> 12

        // DTLB arrays.
        const N: usize = 16;
        let mut dtlb_page = [u32::MAX; N];
        let mut dtlb_ptr = [std::ptr::null_mut::<u8>(); N];
        let mut dtlb_epoch = [0u64; N];
        let mut d_hot_page = u32::MAX;
        let mut d_hot_ptr = std::ptr::null_mut::<u8>();
        let mut d_hot_epoch = 0u64;
        let mut dtlb_i = 0usize;
        let zero_page = std::ptr::null();

        // Populate the DTLB via dtlb_resolve with epoch X.
        // dtlb_resolve allocates the sparse page (independent of the memory
        // view table's backend spans), so we use the allocated pointer.
        let resolved = dtlb_resolve(
            &mut memory,
            &mut dtlb_page,
            &mut dtlb_ptr,
            &mut dtlb_i,
            &mut d_hot_page,
            &mut d_hot_ptr,
            &mut dtlb_epoch,
            &mut d_hot_epoch,
            page_num,
            zero_page,
            true,
            epoch_x,
        );
        let dtlb_ptr_val = resolved.expect("DTLB resolve must succeed");
        assert!(!dtlb_ptr_val.is_null());
        assert_eq!(d_hot_epoch, epoch_x, "DTLB tagged with epoch X");

        // Write a sentinel value via the DTLB-resolved pointer.
        unsafe {
            (dtlb_ptr_val as *mut u32).write(0xDEAD_BEEF);
        }

        // Verify DTLB hit with matching epoch returns the cached pointer.
        let resolved = dtlb_resolve(
            &mut memory,
            &mut dtlb_page,
            &mut dtlb_ptr,
            &mut dtlb_i,
            &mut d_hot_page,
            &mut d_hot_ptr,
            &mut dtlb_epoch,
            &mut d_hot_epoch,
            page_num,
            zero_page,
            false,
            epoch_x,
        );
        assert_eq!(resolved, Some(dtlb_ptr_val));
        assert_eq!(d_hot_epoch, epoch_x);

        // ---- Step 2: retire → create new view → restore (new generation) ----

        table.retire_view_backing(view, &mut memory).unwrap();

        let view2 = table.create_slot_view(0).unwrap();
        let epoch_xp1 = table.access_revision();
        assert_ne!(
            epoch_xp1, epoch_x,
            "mapping lifecycle must invalidate stale DTLB entries"
        );

        #[cfg(not(feature = "e07-lifetime-retain"))]
        table.restore_retired_backing(0, 7, view2).unwrap();
        #[cfg(feature = "e07-lifetime-retain")]
        table.test_cold_reactivate_retained(&mut memory, 0, view2, None);

        #[cfg(feature = "e07-lifetime-retain")]
        let page_num = {
            let fresh = table
                .translate_user(view2, 0x4000, 4, AccessKind::Write)
                .unwrap()[0]
                .0;
            assert_ne!(fresh, backend);
            assert_eq!(memory.load_word(fresh).unwrap(), 0);
            fresh / GuestMemory::PAGE_SIZE as u32
        };
        #[cfg(feature = "e07-lifetime-retain")]
        let epoch_xp1 = table.access_revision();

        // ---- Step 3: DTLB hit with new epoch → stale entry invalidated ----

        let resolved = dtlb_resolve(
            &mut memory,
            &mut dtlb_page,
            &mut dtlb_ptr,
            &mut dtlb_i,
            &mut d_hot_page,
            &mut d_hot_ptr,
            &mut dtlb_epoch,
            &mut d_hot_epoch,
            page_num,
            zero_page,
            false,
            epoch_xp1,
        );

        // The page still exists in memory (sparse page allocated earlier),
        // so dtlb_resolve finds it via sparse_page_ptr and re-caches with
        // the new epoch. The stale d_hot entry is invalidated on mismatch.
        assert!(resolved.is_some(), "slow path must resolve the page");
        assert_eq!(
            d_hot_epoch, epoch_xp1,
            "DTLB must be re-tagged with the new epoch"
        );

        // Verify the stale DTLB slot epoch was replaced.
        let i = page_num as usize & (N - 1);
        assert_eq!(
            dtlb_epoch[i], epoch_xp1,
            "stale DTLB slot epoch must be replaced"
        );

        // ---- Step 4: verify no cross-authority write ----

        // The sentinel value must be preserved — the stale pointer (generation
        // X) was never used for a write after the epoch changed.
        let sentinel = unsafe { (dtlb_ptr_val as *const u32).read() };
        assert_eq!(
            sentinel, 0xDEAD_BEEF,
            "sentinel must be preserved — stale DTLB pointer must not be used for writes"
        );

        // A store through the re-tagged DTLB must go to the correct location.
        let resolved = dtlb_resolve(
            &mut memory,
            &mut dtlb_page,
            &mut dtlb_ptr,
            &mut dtlb_i,
            &mut d_hot_page,
            &mut d_hot_ptr,
            &mut dtlb_epoch,
            &mut d_hot_epoch,
            page_num,
            zero_page,
            false,
            epoch_xp1,
        );
        #[cfg(not(feature = "e07-lifetime-retain"))]
        assert_eq!(resolved, Some(dtlb_ptr_val));
        let target = resolved.unwrap();
        #[cfg(feature = "e07-lifetime-retain")]
        assert_ne!(target, dtlb_ptr_val);
        unsafe {
            (target as *mut u32).write(0xCAFEBABE);
        }
        #[cfg(feature = "e07-lifetime-retain")]
        assert_eq!(memory.load_word(backend).unwrap(), 0xDEAD_BEEF);
        let stored = unsafe { (target as *const u32).read() };
        assert_eq!(
            stored, 0xCAFEBABE,
            "store via re-tagged DTLB must land at the correct backend"
        );
    }

    #[test]
    fn zero_translation_generation_disables_dtlb_cache_reuse() {
        let mut memory = GuestMemory::new(2 * GuestMemory::PAGE_SIZE);
        const N: usize = 2;
        let mut dtlb_page = [u32::MAX; N];
        let mut dtlb_ptr = [std::ptr::null_mut::<u8>(); N];
        let mut dtlb_epoch = [0u64; N];
        let mut dtlb_i = 0usize;
        let mut d_hot_page = u32::MAX;
        let mut d_hot_ptr = std::ptr::null_mut::<u8>();
        let mut d_hot_epoch = 0u64;

        let first = dtlb_resolve(
            &mut memory,
            &mut dtlb_page,
            &mut dtlb_ptr,
            &mut dtlb_i,
            &mut d_hot_page,
            &mut d_hot_ptr,
            &mut dtlb_epoch,
            &mut d_hot_epoch,
            0,
            std::ptr::null(),
            true,
            0,
        )
        .expect("the sparse page must resolve");

        assert!(!first.is_null());
        assert_eq!(dtlb_page, [u32::MAX; N]);
        assert_eq!(dtlb_ptr, [std::ptr::null_mut::<u8>(); N]);
        assert_eq!(dtlb_epoch, [0; N]);
        assert_eq!(d_hot_page, u32::MAX);
        assert!(d_hot_ptr.is_null());
        assert_eq!(d_hot_epoch, 0);

        let second = dtlb_resolve(
            &mut memory,
            &mut dtlb_page,
            &mut dtlb_ptr,
            &mut dtlb_i,
            &mut d_hot_page,
            &mut d_hot_ptr,
            &mut dtlb_epoch,
            &mut d_hot_epoch,
            0,
            std::ptr::null(),
            false,
            0,
        )
        .expect("the sparse page must resolve through the slow path");
        assert_eq!(second, first);
        assert_eq!(dtlb_page, [u32::MAX; N]);
        assert_eq!(d_hot_page, u32::MAX);
    }
}
