//! VM State Module
//!
//! Common VM state structure used by all VM implementations

use std::cell::Cell;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use std::cell::RefCell;
use std::collections::BTreeMap;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use super::call_gate::{ExecutionMode, VmPrivateStateV1};
use super::csr::CsrFile;
use ledger_interface::{LedgerPort, ReclaimPermit};
use txplane_abi::suite::stable_v1::term::TermSummaryV1;

use super::backing_store::{BACKING_PAGE_SIZE, HostBackingStore};
use super::domain_image::DomainImageCache;
use super::exit_status::{VmExitClass, host_fault_error};
use super::guest_memory::GuestMemory;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::host_mmu::access::{
    HostAccessContext, HostControlRegion, HostUserOutputLease,
    fetch_instruction as fetch_host_instruction, lease_user_output, read_bytes as read_host_bytes,
    read_scalar as read_host_scalar, write_bytes as write_host_bytes, write_host_control,
    write_host_user_output, write_scalar as write_host_scalar,
};
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::host_mmu::state::HostMmuRuntime;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::memory_access::AccessFault;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::memory_backend::MemoryBackendState;
use super::memory_view::{
    AccessKind, MemoryViewError, MemoryViewTable, RetiredBackingStoreSnapshot, WriteIntent,
};
#[cfg(feature = "test-support")]
use super::test_support::{
    DiagnosticExecutionMode, TxPlaneExecutionEvent, TxPlaneFaultPoint, TxPlaneObservationKind,
    TxPlaneTestContext,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MemoryAccess {
    Execute,
    Read,
    Write,
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
pub(crate) type ActiveHostInstructionAccessScope = super::host_mmu::HostInstructionAccessScope;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
pub(crate) type ActiveHostFetchProof<'scope> = super::host_mmu::BoundHostFetchProof<'scope>;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
pub(crate) type ActiveHostBlockProof<'scope> = super::host_mmu::BoundHostBlockProof<'scope>;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
pub(crate) type ActiveHostExecutionGuard<'scope> = super::host_mmu::BoundHostExecutionGuard<'scope>;

/// Access-path selection is fixed when the VM is constructed or explicitly
/// activated.  In particular, compiling Host-MMU support must not make a
/// Software-MMU VM inspect a Host owner for every RV32 fetch/load/store.
///
/// A Host selection remains sticky after the owner faults or is reclaimed, so
/// losing that owner cannot silently restore the software path.
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostAccessDispatch {
    Software,
    Host,
}

/// One synchronous host call's user output lease. Never serialized, cloned or
/// retained across a context transition. Construction and use recheck the live
/// view generation; bytes and dirty evidence share the ordinary store path.
pub(crate) struct UserOutputLease {
    view: u32,
    epoch: u64,
    address: u32,
    capacity: u32,
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    host: Option<HostUserOutputLease>,
}

// Separate bounded read/write sets prevent alternating object pages from
// evicting each other on every scalar access. Full authorization tags below
// remain authoritative on hits, including direct-map collisions.
const DATA_TRANSLATION_CACHE_SLOTS: usize = 4;
const TRANSLATION_CACHE_ENTRIES: usize = 1 + 2 * DATA_TRANSLATION_CACHE_SLOTS;

impl MemoryAccess {
    #[inline(always)]
    fn cache_index(self, virtual_page: u32) -> usize {
        let data_slot = virtual_page as usize & (DATA_TRANSLATION_CACHE_SLOTS - 1);
        match self {
            MemoryAccess::Execute => 0,
            MemoryAccess::Read => 1 + data_slot,
            MemoryAccess::Write => 1 + DATA_TRANSLATION_CACHE_SLOTS + data_slot,
        }
    }
}

/// A permit is reusable only while its authorization and execution identities match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WritePermitCacheEntry {
    permit: super::memory_view::WritePermit,
    execution_epoch: u64,
    access_revision: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TranslationCacheEntry {
    mode: ExecutionMode,
    view_id: u32,
    access: MemoryAccess,
    virtual_page: u32,
    physical_page_base: u32,
    execution_epoch: u64,
    access_revision: u64,
}

#[derive(Debug, Default)]
struct SecurityModuleCfi {
    runtime: Option<super::module_runtime::ValidatedStableRuntimeImage>,
    /// Executable range and the stack budget from the sealed descriptor.
    module_ranges: Vec<(u32, u32, u32)>,
    helper_targets: [u32; 4],
    active: Option<ActiveSecurityModule>,
    /// Count directory lookups in unit tests only. Production measurement builds omit this diagnostic.
    #[cfg(test)]
    directory_queries: u64,
    #[cfg(test)]
    state_machine_calls: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ActiveSecurityModule {
    image_range: (u32, u32),
    stack_range: (u32, u32),
    kernel_return: u32,
    helper_return: Option<u32>,
}

/// What the interpreter observed when the transaction ended.
///
/// The materials themselves belong to the ledger, which copied them out while the
/// views were still live; this is the interpreter's own record of the same event, so
/// a host can report how a run ended without holding a ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionTerminationV1 {
    /// The class the interpreter derived, which is what decides committability.
    pub class: VmExitClass,
    /// Cause the kernel reported in its materials.
    pub cause: u32,
    /// Status the kernel reported in its materials.
    pub status: u32,
    /// Material bytes handed to the ledger.
    pub material_bytes: u32,
    /// The ledger's acknowledgement of what it took.
    pub receipt: [u8; 32],
    /// Gas the chain-side execution consumed, as the ledger measured it.
    pub gas_spent: u64,
    /// Whether the ledger issued a reclaim permit, i.e. it borrowed material that
    /// must be released before the VM is torn down.
    pub reclaim_permitted: bool,
}

impl TransactionTerminationV1 {
    /// Whether the host may seal the candidate effects. The class decides this, not
    /// the materials: an aborting transaction still reports why it aborted.
    pub fn committable(&self) -> bool {
        self.class.effects_are_committable()
    }

    /// First eight hex digits of the receipt, for host logs.
    pub fn receipt_prefix(&self) -> u32 {
        u32::from_be_bytes([
            self.receipt[0],
            self.receipt[1],
            self.receipt[2],
            self.receipt[3],
        ])
    }
}

/// Host-only progress of the one-shot ledger/physical reclaim handshake.
///
/// Software-MMU keeps the original `reclaim_started` boolean and reclaim
/// sequence. Host teardown has an additional fallible interval after the
/// ledger borrow closes, so only a Host build needs to represent all three
/// phases.
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReclaimPhase {
    Idle,
    BorrowClosed,
    PhysicalComplete,
}

/// Common VM State
///
/// Not `Clone`: it may hold a ledger, and duplicating one would duplicate a
/// transaction's single import and its single reclaim permit.
#[derive(Debug)]
#[allow(dead_code)]
pub struct VMState {
    /// Immutable source cache only; never contains a live execution snapshot.
    pub image_page_cache: Option<super::txplane_loader::ImagePageCache>,
    /// Host-only ablation switch. Cold Kernel activation remains authoritative.
    pub skip_initial_staging: bool,
    pub pc: u32,
    /// Last committed USER instruction and the successor it selected. This is
    /// interpreter metadata, not Guest state or a cached instruction word.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    instruction_successor: Option<(u32, u32)>,
    pub registers: [u32; 32],
    pub memory: GuestMemory,
    /// Optional Host-MMU physical ownership. It remains absent for the software
    /// backend and is never initialized merely because the Cargo feature exists.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) host_mmu_runtime: Option<HostMmuRuntime>,
    /// Construction-time access-path choice.  This is deliberately separate
    /// from `host_mmu_runtime`: after a Host owner faults or is reclaimed the
    /// dispatch must stay Host so the caller receives a terminal HostFault.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    host_access_dispatch: HostAccessDispatch,
    /// Retain backend identity after failed initialization or resource teardown.
    /// Dropping a Host owner must never make this VM a software VM again.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    host_mmu_absent_state: MemoryBackendState,
    /// A scope-owned Host identity for one non-SYSTEM instruction segment.
    /// It is cleared by `HostInstructionAccessScope::drop`; code without that
    /// lexical owner must retain the complete fail-closed lookup below.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    host_instruction_binding:
        Rc<RefCell<Option<super::host_mmu::publication::InstructionAccessBinding>>>,
    /// Exact PC currently authorized by a consumed bound-fetch proof. The
    /// scope-owned RAII guard clears it before control returns to HostLoop.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    host_instruction_execution_pc: Rc<Cell<Option<u32>>>,
    /// Exact interpreter-owned control page registered by CallGate only for an
    /// explicitly constructed Host runtime. It never widens KERNEL D.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    host_control_region: Option<HostControlRegion>,
    /// Host-authoritative page mappings manipulated by HCALL_MEMORY.
    pub memory_views: MemoryViewTable,
    pub memory_size: usize,
    pub exit_code: Option<u32>,
    /// How the guest ended the transaction, when it ended it itself.
    ///
    /// T1 §4.4 gives the kernel two non-returning EFFECT operations: staging
    /// success materials or aborting with failure materials. The class decides
    /// whether the host may seal candidate effects, so it cannot be inferred from
    /// the exit code alone.
    pub guest_termination: Option<VmExitClass>,
    /// Typed summary supplied by `HCALL_EFFECT_FAIL_STOP`.
    ///
    /// Kept separate from [`Self::termination`]: a trusted-kernel fail-stop never
    /// stages or aborts ledger materials, but its status/cause/flags must remain
    /// available to the embedder instead of being flattened into `KernelFault`.
    pub kernel_fail_stop: Option<TermSummaryV1>,
    pub csrs: CsrFile,
    /// How the transaction ended, once it did.
    ///
    /// Host-side: the guest never reads this back.
    pub termination: Option<TransactionTerminationV1>,
    /// The host's table of deployment-verified images.
    ///
    /// Host-side like [`Self::ledger`]: the guest only ever names an entry by its
    /// opaque `DomainImageHandle`, and `MEM_MAP_IMAGE` resolves it here.
    pub domain_images: DomainImageCache,
    /// ContractHandle -> dense DomainID captured from the validated transaction
    /// input. FrameHistory only stores ContractHandle, so the host needs this frozen
    /// map to recheck domain-scoped Grants.
    pub(crate) effect_contract_domains: BTreeMap<u32, u32>,
    pub(crate) execution_profile: Option<super::module_runtime::AdmittedExecutionProfile>,
    /// ObjectTable index -> authoritative host handle, frozen on STATE_IMPORT_TX.
    pub(crate) imported_object_handles: BTreeMap<u32, u32>,
    /// The ledger serving this transaction.
    ///
    /// The transaction execution input is never mapped into the
    /// guest, so trusted boot code claims one copy through `HCALL_STATE_IMPORT_TX`
    /// and the ledger keeps the one-shot flag that makes a second success a conflict.
    /// A VM without one can still run — it simply has no transaction to import and
    /// nowhere to stage effects.
    pub ledger: Option<Box<dyn LedgerPort>>,
    /// The permit an effect HCALL issued, held until the embedder reclaims the VM.
    ///
    /// T4 §7.3 makes reclamation permit-gated, and the interpreter is not the
    /// one to perform it: it still owns the memory the ledger's material came from
    /// when the run stops. So it keeps the permit and hands it back through
    /// [`Self::reclaim`].
    pub reclaim_permit: Option<ReclaimPermit>,
    /// Factory-owned cross-transaction backing store handed down at boot.
    ///
    /// Shared across every VM instance a [`super::base_vm::BaseVMImpl`] factory
    /// creates; the reclaim and resident-restore paths use it to detach/retire
    /// backings out of transaction-local memory (AD-3).
    host_backing_store: Option<Arc<Mutex<HostBackingStore>>>,
    /// Original Software-MMU retry marker. Keep its source and layout isolated
    /// from Host-only reclaim phases.
    #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
    reclaim_started: bool,
    /// Host accepted-begin is separate from physical completion: OS cleanup
    /// and backing publication can fail, but the ledger permit is single-use.
    /// A completed physical phase remains distinct so finish can retry without
    /// replaying page/mapping teardown.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    reclaim_phase: ReclaimPhase,
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    // Host terminal handoff is cold state. Keep its page/export directory out
    // of the VM layout also used by dual-capability Software execution.
    pending_host_handoff: Option<Box<super::host_mmu::handoff::PendingHostHandoff>>,
    /// Alias-free immutable material owner of this engine only. Software never
    /// constructs it; a runtime takes it exclusively until physical reclaim.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    host_material_cache: Option<Box<super::host_mmu::material_cache::HostMaterialCache>>,
    /// When true, do not force a host SP before run (formal guest boot owns SP).
    pub preserve_guest_sp: bool,
    /// Interpreter-private state. It is not represented in guest memory or CSRs.
    private_state: Option<VmPrivateStateV1>,
    translation_cache: [Cell<Option<TranslationCacheEntry>>; TRANSLATION_CACHE_ENTRIES],
    write_permit_cache: Option<WritePermitCacheEntry>,
    /// Successfully published USER -> Kernel calls in this transaction.
    user_kcalls: u64,
    /// Subset of [`Self::user_kcalls`] whose frozen call ID is `KCALL_CALL`.
    cross_domain_calls: u64,
    /// Register a1 from the most recent validated USER KCALL boundary. Kept as
    /// detached VM evidence so a later Kernel fail-stop can report the input
    /// length that the Kernel actually received.
    last_user_kcall_input_len: Option<u32>,
    /// Frozen Suite 4 KCALL_REQUEST policies. They are evaluated only when a
    /// validated USER ecall reaches the real KCALL boundary.
    kcall_request_hooks: Vec<super::t7_reservation::RuntimeKCallRequestHook>,
    /// Host-side CFI state for typed SECURITY PIC transitions.
    security_module_cfi: SecurityModuleCfi,
    #[cfg(feature = "workload-measurement")]
    pub(crate) workload_observation: Option<super::workload_observation::WorkloadObservation>,
    /// Detached diagnostics and one-shot controls, absent from production builds.
    #[cfg(feature = "test-support")]
    test_support: Option<TxPlaneTestContext>,
    /// Test-only proof that Software dispatch does not enter the Host routing
    /// helper from the scalar interpreter hot path.
    #[cfg(all(
        test,
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    host_access_context_queries: Cell<u64>,
}

#[allow(dead_code)]
impl VMState {
    pub fn new(memory_size: usize) -> Self {
        Self {
            image_page_cache: None,
            skip_initial_staging: false,
            pc: 0,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            instruction_successor: None,
            registers: [0; 32],
            memory: GuestMemory::new(memory_size),
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            host_mmu_runtime: None,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            host_access_dispatch: HostAccessDispatch::Software,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            host_mmu_absent_state: MemoryBackendState::Software,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            host_instruction_binding: Rc::new(RefCell::new(None)),
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            host_instruction_execution_pc: Rc::new(Cell::new(None)),
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            host_control_region: None,
            memory_views: MemoryViewTable::new(),
            memory_size,
            exit_code: None,
            guest_termination: None,
            kernel_fail_stop: None,
            domain_images: DomainImageCache::default(),
            effect_contract_domains: BTreeMap::new(),
            execution_profile: None,
            imported_object_handles: BTreeMap::new(),
            termination: None,
            ledger: None,
            reclaim_permit: None,
            host_backing_store: None,
            #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
            reclaim_started: false,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            reclaim_phase: ReclaimPhase::Idle,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            pending_host_handoff: None,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            host_material_cache: None,
            csrs: CsrFile::new(),
            preserve_guest_sp: false,
            private_state: None,
            translation_cache: [const { Cell::new(None) }; TRANSLATION_CACHE_ENTRIES],
            write_permit_cache: None,
            user_kcalls: 0,
            cross_domain_calls: 0,
            last_user_kcall_input_len: None,
            kcall_request_hooks: Vec::new(),
            security_module_cfi: SecurityModuleCfi::default(),
            #[cfg(feature = "workload-measurement")]
            workload_observation: None,
            #[cfg(feature = "test-support")]
            test_support: None,
            #[cfg(all(
                test,
                feature = "host-mmu",
                target_os = "linux",
                target_arch = "x86_64"
            ))]
            host_access_context_queries: Cell::new(0),
        }
    }

    /// Admit legacy loader/materialization writes before Host publication only.
    /// This check precedes every mutation (including PC, tables and ledger calls).
    /// Software retains its existing loading API; Host cannot restart a live,
    /// faulted or reclaimed owner by changing its detached software container.
    pub(crate) fn ensure_bootstrap_memory(&self, operation: &str) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        match self.memory_backend_state() {
            MemoryBackendState::Software => {}
            MemoryBackendState::HostBootstrap
                if !self.execution_stopped()
                    && self.private_state.as_ref().is_none_or(|state| state.mode() == ExecutionMode::Kernel) => {}
            state => return Err(self.host_routing_fault(format!(
                "{operation} is bootstrap-only; Host memory state {state:?} cannot load software pages"
            ))),
        }
        // Keep the operation label available on builds without Host support.
        let _ = operation;
        Ok(())
    }

    /// Allocate the VM-lifetime Host resource owner. This is a staging API for
    /// the exact Host backend constructor; it does not enable execution and may
    /// not be called on an already initialized VM.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn initialize_host_mmu_runtime(&mut self) -> Result<(), String> {
        if self.memory_backend_state() != MemoryBackendState::Software {
            return Err(host_fault_error(
                "Host-MMU initialization requires a fresh VM",
            ));
        }
        // Select Host before allocating the owner.  Allocation failure must
        // remain a Host failure rather than exposing the legacy byte container.
        self.host_access_dispatch = HostAccessDispatch::Host;
        self.host_mmu_absent_state = MemoryBackendState::HostFaulted;
        #[cfg(feature = "mmu-flow-profile")]
        let mut profile =
            super::mmu_flow_profile::begin(super::mmu_flow_profile::Phase::FactoryHostRuntimeInit);
        let runtime = HostMmuRuntime::new(self.memory.logical_len())
            .map_err(|error| host_fault_error(error.to_string()));
        #[cfg(feature = "mmu-flow-profile")]
        profile.finish(runtime.is_ok());
        let mut runtime = runtime?;
        runtime.material_cache = self.host_material_cache.take();
        self.host_mmu_runtime = Some(runtime);
        Ok(())
    }

    /// Enable bounded H4 material retention for this fresh Host engine. The
    /// factory calls this once; the Software path has no cache allocation.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub fn enable_host_material_reuse(&mut self) -> Result<(), String> {
        if self.memory_backend_state() != MemoryBackendState::HostBootstrap
            || self
                .host_mmu_runtime
                .as_ref()
                .is_none_or(|runtime| runtime.canonical().resident_page_count() != 0)
        {
            return Err("Host material reuse requires a fresh Host engine".into());
        }
        let runtime = self
            .host_mmu_runtime
            .as_mut()
            .expect("fresh Host runtime checked");
        if runtime.material_cache.is_none() {
            runtime.material_cache = Some(Default::default());
        }
        Ok(())
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    fn uses_host_access_dispatch(&self) -> bool {
        self.host_access_dispatch == HostAccessDispatch::Host
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn host_mmu_runtime(&self) -> Option<&HostMmuRuntime> {
        self.host_mmu_runtime.as_ref()
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn memory_backend_state(&self) -> MemoryBackendState {
        self.host_mmu_runtime
            .as_ref()
            .map(HostMmuRuntime::state)
            .unwrap_or(self.host_mmu_absent_state)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn host_routing_fault(&self, message: impl AsRef<str>) -> String {
        if let Some(runtime) = self.host_mmu_runtime.as_ref() {
            runtime.quarantine();
        }
        host_fault_error(message)
    }

    /// Only Software and explicit pre-publication KERNEL bootstrap may use the
    /// legacy byte container. Missing/poisoned mappings after activation are
    /// terminal errors, not absence of a selected Host backend.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn host_access_context(&self) -> Result<Option<HostAccessContext>, String> {
        #[cfg(test)]
        self.host_access_context_queries
            .set(self.host_access_context_queries.get().saturating_add(1));
        match self.memory_backend_state() {
            MemoryBackendState::Software => return Ok(None),
            MemoryBackendState::HostBootstrap => {
                if self
                    .private_state
                    .as_ref()
                    .is_some_and(|s| s.mode() == ExecutionMode::User)
                {
                    return Err(self.host_routing_fault("Host-MMU bootstrap cannot execute USER"));
                }
                return Ok(None);
            }
            MemoryBackendState::HostFaulted => {
                return Err(host_fault_error(
                    "Host-MMU runtime is quarantined or missing",
                ));
            }
            MemoryBackendState::HostReclaimed => {
                return Err(host_fault_error("Host-MMU runtime has been reclaimed"));
            }
            MemoryBackendState::HostActive => {}
        }
        let runtime = self.host_mmu_runtime.as_ref().expect("active Host owner");
        if !runtime.matches_publication(&self.memory_views) {
            return Err(self
                .host_routing_fault("Host authorization table was replaced outside publication"));
        }
        let kernel_windows = runtime.kernel_windows().ok_or_else(|| {
            self.host_routing_fault("active Host-MMU runtime has no KERNEL windows")
        })?;
        let private = self.private_state.as_ref().ok_or_else(|| {
            self.host_routing_fault("active Host-MMU runtime has no execution context")
        })?;
        let canonical_generation = runtime.canonical().generation();
        if kernel_windows.canonical_generation() != canonical_generation {
            return Err(self.host_routing_fault("stale Host-MMU KERNEL generation"));
        }
        if private.mode() == ExecutionMode::User {
            let view_id = private.active_memory_view();
            let metadata = self.memory_views.resolve_view(view_id).ok_or_else(|| {
                self.host_routing_fault("active Host-MMU USER view is no longer live")
            })?;
            let windows = runtime.user_windows(view_id).ok_or_else(|| {
                self.host_routing_fault("active Host-MMU runtime has no USER windows")
            })?;
            if windows.execution_epoch() != metadata.execution_epoch {
                return Err(self.host_routing_fault("stale Host-MMU USER execution epoch"));
            }
        }
        Ok(Some(match private.mode() {
            ExecutionMode::Kernel => HostAccessContext::Kernel {
                publication_id: runtime.publication_id(),
                active_view_id: private.active_memory_view(),
                active_view_epoch: self
                    .memory_views
                    .resolve_view(private.active_memory_view())
                    .map(|metadata| metadata.execution_epoch)
                    .unwrap_or(0),
                canonical_generation,
                source_guest_pc: self.pc,
            },
            ExecutionMode::User => HostAccessContext::User {
                publication_id: runtime.publication_id(),
                view_id: private.active_memory_view(),
                // Bind the View's own frozen generation, not the table's latest
                // epoch: multiple live USER views may legitimately coexist.
                // A missing view uses an impossible epoch so the controlled
                // access layer produces a terminal error instead of fallback.
                execution_epoch: self
                    .memory_views
                    .resolve_view(private.active_memory_view())
                    .map(|metadata| metadata.execution_epoch)
                    .unwrap_or(u64::MAX),
                canonical_generation,
                source_guest_pc: self.pc,
            },
        }))
    }

    /// Full backend validation for an imminent formal Host fetch preparation.
    /// The caller may carry this context only through a successful preparation
    /// into the scope opened for that same PC. Redirects and errors discard it.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn validated_host_context_for_fetch(&self) -> Result<HostAccessContext, String> {
        self.host_access_context()?
            .ok_or_else(|| host_fault_error("formal Host fetch has no active access context"))
    }

    /// Reuse the context established by the current lexical Host instruction
    /// scope. Source-PC attribution is dynamic, while publication/window/view
    /// identity is frozen by that scope. Public, maintenance and callback
    /// paths have no binding and therefore keep `host_access_context`'s full
    /// validation.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn host_access_context_for_instruction(&self) -> Result<Option<HostAccessContext>, String> {
        if let Some(binding) = self.host_instruction_binding.borrow().as_ref() {
            return Ok(Some(binding.context_at(self.pc)));
        }
        self.host_access_context()
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn has_host_instruction_access_binding(&self) -> bool {
        self.host_instruction_binding.borrow().is_some()
    }

    /// Whether the formal interpreter must bypass every `GuestMemory` fast path.
    #[must_use]
    pub(crate) fn requires_host_memory_routing(&self) -> bool {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            return self.uses_host_access_dispatch();
        }
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        {
            false
        }
    }

    /// Bind one short ordinary-instruction segment's fetch and scalar accesses
    /// under one Host mapping read lease. SYSTEM/HCALL instructions are
    /// deliberately excluded by the caller before they can mutate publication
    /// or mappings.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn begin_host_instruction_scope(
        &self,
    ) -> Result<Option<super::host_mmu::HostInstructionAccessScope>, String> {
        if !self.uses_host_access_dispatch() {
            return Ok(None);
        }
        match self.memory_backend_state() {
            MemoryBackendState::Software | MemoryBackendState::HostBootstrap => Ok(None),
            MemoryBackendState::HostActive => {
                let context = {
                    #[cfg(feature = "mmu-flow-profile")]
                    let _probe = super::mmu_flow_profile::host_boundary_probe(
                        super::mmu_flow_profile::Counter::HostLoopScopeContextSamples,
                        super::mmu_flow_profile::Counter::HostLoopScopeContextSampleNs,
                    );
                    self.host_access_context()?.ok_or_else(|| {
                        host_fault_error("active Host runtime has no access context")
                    })?
                };
                self.begin_host_instruction_scope_with_context(context)
                    .map(Some)
            }
            MemoryBackendState::HostFaulted => Err(host_fault_error(
                "cannot begin Host instruction scope for a faulted runtime",
            )),
            MemoryBackendState::HostReclaimed => Err(host_fault_error(
                "cannot begin Host instruction scope for a reclaimed runtime",
            )),
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn begin_host_instruction_scope_with_context(
        &self,
        context: HostAccessContext,
    ) -> Result<super::host_mmu::HostInstructionAccessScope, String> {
        match self.memory_backend_state() {
            MemoryBackendState::HostActive => {
                let binding = {
                    #[cfg(feature = "mmu-flow-profile")]
                    let _probe = super::mmu_flow_profile::host_boundary_probe(
                        super::mmu_flow_profile::Counter::HostLoopScopeBindingSamples,
                        super::mmu_flow_profile::Counter::HostLoopScopeBindingSampleNs,
                    );
                    super::host_mmu::publication::bind_instruction_access(
                        self.host_mmu_runtime
                            .as_ref()
                            .expect("active Host access context requires a runtime"),
                        &self.memory_views,
                        context,
                    )
                    .map_err(|fault| {
                        self.observe_host_memory_access_fault(self.pc, fault)
                            .into_detail()
                    })?
                };
                super::host_mmu::begin_instruction_access_scope(
                    binding,
                    Rc::clone(&self.host_instruction_binding),
                    Rc::clone(&self.host_instruction_execution_pc),
                )
                .map_err(|error| host_fault_error(error.to_string()))
            }
            MemoryBackendState::HostFaulted => Err(host_fault_error(
                "cannot begin Host instruction scope for a faulted runtime",
            )),
            MemoryBackendState::HostReclaimed => Err(host_fault_error(
                "cannot begin Host instruction scope for a reclaimed runtime",
            )),
            MemoryBackendState::Software | MemoryBackendState::HostBootstrap => Err(
                host_fault_error("validated Host context lost its active runtime"),
            ),
        }
    }

    /// Reject continuation under a bound F-window after an in-place execution
    /// context transition.  The scope identity came from its validated
    /// instruction binding, so this stays a scalar comparison and does not put
    /// full publication lookup back on every ordinary instruction.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn host_instruction_scope_matches_current_execution(
        &self,
        scope: &super::host_mmu::HostInstructionAccessScope,
    ) -> bool {
        let Some(private) = self.private_state.as_ref() else {
            return false;
        };
        scope.matches_execution_context(
            private.mode() == ExecutionMode::Kernel,
            private.active_memory_view(),
        )
    }

    /// Validate that an explicitly enabled Host runtime owns the exact USER
    /// generation selected by HCALL_CONTEXT. Software-MMU VMs have no Host
    /// runtime and therefore keep their existing validation path unchanged.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn validate_host_user_context(
        &mut self,
        view_id: u32,
        execution_epoch: u64,
    ) -> Result<(), String> {
        if self
            .private_state
            .as_ref()
            .is_some_and(|state| state.mode() != ExecutionMode::Kernel)
        {
            return Err(super::exit_status::host_fault_error(
                "USER permission convergence requires KERNEL mode",
            ));
        }
        self.host_access_context()?;
        let Some(runtime) = self.host_mmu_runtime.as_mut() else {
            return Ok(());
        };
        runtime
            .converge_user_permissions(&self.memory_views, view_id, execution_epoch)
            .map_err(|error| {
                super::exit_status::host_fault_error(format!(
                    "Host USER permission convergence failed: {error}"
                ))
            })?;
        if runtime.is_poisoned() {
            return Err("Host-MMU runtime is quarantined".into());
        }
        let windows = runtime
            .user_windows(view_id)
            .ok_or_else(|| format!("Host-MMU USER windows are missing for MemoryView {view_id}"))?;
        if windows.execution_epoch() != execution_epoch {
            return Err(format!(
                "stale Host-MMU USER windows for MemoryView {view_id}: expected epoch \
                 {execution_epoch}, installed epoch {}",
                windows.execution_epoch()
            ));
        }
        Ok(())
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn register_host_control_region(
        &mut self,
        address: u32,
        len: u32,
    ) -> Result<(), String> {
        self.ensure_host_owner_usable()?;
        if self.host_mmu_runtime.is_none() {
            return Ok(());
        }
        if self.host_control_region.is_some() {
            return Err("Host-MMU control region is already registered".into());
        }
        self.host_control_region = Some(
            HostControlRegion::register(&self.memory_views, address, len)
                .map_err(|error| format!("Host-MMU control registration failed: {error:?}"))?,
        );
        Ok(())
    }

    pub(crate) fn configure_security_module_cfi(
        &mut self,
        mut module_ranges: Vec<(u32, u32, u32)>,
        helper_targets: [u32; 4],
    ) -> Result<(), String> {
        if module_ranges
            .iter()
            .any(|(lo, hi, budget)| lo >= hi || lo & 3 != 0 || hi & 3 != 0 || *budget == 0)
            || helper_targets.iter().any(|target| target & 3 != 0)
        {
            return Err("invalid SECURITY CFI geometry".into());
        }
        // Normalize the directory at configuration time to avoid scanning every module on dynamic transfers. Reject
        // ambiguous overlapping ranges regardless of input order.
        module_ranges.sort_unstable_by_key(|&(lo, _, _)| lo);
        if module_ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err("overlapping SECURITY CFI ranges".into());
        }
        self.security_module_cfi = SecurityModuleCfi {
            runtime: None,
            module_ranges,
            helper_targets,
            active: None,
            #[cfg(test)]
            directory_queries: 0,
            #[cfg(test)]
            state_machine_calls: 0,
        };
        Ok(())
    }

    #[inline(always)]
    pub(crate) fn validate_security_control_flow(
        &mut self,
        source: u32,
        target: u32,
    ) -> Result<(), String> {
        // Configuration resets active state, so an empty catalog cannot have
        // an active module. Keep the per-instruction no-module path inline.
        if self.security_module_cfi.module_ranges.is_empty() {
            return Ok(());
        }
        self.validate_configured_security_control_flow(source, target)
    }

    pub(crate) fn bind_security_runtime(
        &mut self,
        runtime: &super::module_runtime::ValidatedStableRuntimeImage,
    ) {
        self.security_module_cfi.runtime = runtime.with_installed_kernel_bindings(self);
    }

    // Selects the loop specialization only. Individual pages still need to qualify for check elision.
    pub(crate) fn has_security_cfi_binding_source(&self) -> bool {
        !self.security_module_cfi.module_ranges.is_empty()
            && self.security_module_cfi.runtime.is_some()
    }

    pub(crate) fn kernel_cfi_page_is_bound(&self, address: u32) -> bool {
        let page = address & !4095;
        !self.security_module_cfi.module_ranges.is_empty()
            && !self
                .security_module_cfi
                .module_ranges
                .iter()
                .any(|&(lo, hi, _)| u64::from(lo) < u64::from(page) + 4096 && page < hi)
            && self
                .security_module_cfi
                .runtime
                .as_ref()
                .is_some_and(|runtime| runtime.installed_kernel_code_page_matches(self, page))
    }

    #[inline(always)]
    pub(crate) fn validate_fetched_security_control_flow(
        &mut self,
        source: u32,
        target: u32,
        bound_kernel_sequential: bool,
        bound_module_local: bool,
    ) -> Result<(), String> {
        if bound_kernel_sequential
            && source.checked_add(4) == Some(target)
            && source / 4096 == target / 4096
            && self
                .security_module_cfi
                .active
                .is_none_or(|active| active.helper_return.is_some())
        {
            return Ok(());
        }
        if bound_module_local {
            if let Some(active) = self.security_module_cfi.active.filter(|active| {
                active.helper_return.is_none()
                    && (active.image_range.0..active.image_range.1).contains(&source)
                    && (active.image_range.0..active.image_range.1).contains(&target)
            }) {
                // Only fetched ordinary instructions and direct edges can supply a binding. JALR, out-of-module
                // targets, helpers and returns still use the state machine. Preserve the per-instruction SP failure
                // point.
                if !(active.stack_range.0..=active.stack_range.1).contains(&self.registers[2]) {
                    return Err("SECURITY stack budget exceeded".into());
                }
                return Ok(());
            }
        }
        self.validate_security_control_flow(source, target)
    }

    pub(crate) fn module_cfi_page_is_bound(&self, page: u32) -> bool {
        self.security_module_cfi
            .module_ranges
            .iter()
            .any(|&(lo, hi, _)| lo <= page && u64::from(page) + 4096 <= u64::from(hi))
            && self
                .security_module_cfi
                .runtime
                .as_ref()
                .is_some_and(|runtime| runtime.installed_module_pages_match(self))
    }

    fn security_module_containing(&mut self, target: u32) -> Option<(u32, u32, u32)> {
        #[cfg(test)]
        {
            self.security_module_cfi.directory_queries += 1;
        }
        let ranges = &self.security_module_cfi.module_ranges;
        let index = ranges.partition_point(|&(lo, _, _)| lo <= target);
        index
            .checked_sub(1)
            .and_then(|index| ranges.get(index).copied())
            .filter(|&(_, hi, _)| target < hi)
    }

    fn validate_configured_security_control_flow(
        &mut self,
        source: u32,
        target: u32,
    ) -> Result<(), String> {
        #[cfg(test)]
        {
            self.security_module_cfi.state_machine_calls += 1;
        }
        let containing = |range: (u32, u32), address: u32| address >= range.0 && address < range.1;
        let Some(mut active) = self.security_module_cfi.active else {
            if let Some((lo, hi, budget)) = self.security_module_containing(target) {
                let kernel_return = self.registers[1];
                if kernel_return != source.wrapping_add(4) {
                    return Err(format!(
                        "SECURITY CFI rejected entry 0x{target:08x} without a canonical kernel return"
                    ));
                }
                let stack_top = self.registers[2];
                let stack_bottom = stack_top
                    .checked_sub(budget)
                    .ok_or("SECURITY stack budget exceeds the initial stack pointer")?;
                self.security_module_cfi.active = Some(ActiveSecurityModule {
                    image_range: (lo, hi),
                    stack_range: (stack_bottom, stack_top),
                    kernel_return,
                    helper_return: None,
                });
                #[cfg(feature = "workload-measurement")]
                self.observe_security_enter(lo, target);
            }
            return Ok(());
        };

        if active.helper_return.is_some() {
            if let Some((lo, hi, _)) = self.security_module_containing(target) {
                if (lo, hi) != active.image_range || Some(target) != active.helper_return {
                    return Err(format!(
                        "SECURITY CFI rejected helper return target 0x{target:08x}"
                    ));
                }
                if !(active.stack_range.0..=active.stack_range.1).contains(&self.registers[2]) {
                    return Err("SECURITY helper returned outside module stack budget".into());
                }
                active.helper_return = None;
                self.security_module_cfi.active = Some(active);
            }
            return Ok(());
        }

        // The active module already has a bound range and this branch never uses the directory lookup result. Keep
        // per-instruction source bounds, SP checks and dynamic exit validation.
        if !containing(active.image_range, source) {
            return Err("SECURITY CFI lost the active module boundary".into());
        }
        // Called after every instruction: reject a bad SP before the next
        // instruction can use it to overwrite Kernel or another module state.
        if !(active.stack_range.0..=active.stack_range.1).contains(&self.registers[2]) {
            return Err("SECURITY stack budget exceeded".into());
        }
        if containing(active.image_range, target) {
            return Ok(());
        }
        if target == active.kernel_return {
            if self.registers[2] != active.stack_range.1 {
                return Err("SECURITY return did not restore the module stack pointer".into());
            }
            self.security_module_cfi.active = None;
            #[cfg(feature = "workload-measurement")]
            self.observe_security_return();
            return Ok(());
        }
        if self.security_module_cfi.helper_targets.contains(&target) {
            let helper_return = self.registers[1];
            if !containing(active.image_range, helper_return) {
                return Err(format!(
                    "SECURITY CFI rejected helper 0x{target:08x} with return 0x{helper_return:08x}"
                ));
            }
            active.helper_return = Some(helper_return);
            self.security_module_cfi.active = Some(active);
            return Ok(());
        }
        Err(format!(
            "SECURITY CFI rejected non-helper Kernel target 0x{target:08x}"
        ))
    }

    #[cfg(feature = "workload-measurement")]
    pub(crate) fn security_module_is_executing(&self) -> bool {
        self.security_module_cfi.active.is_some_and(|active| {
            active.helper_return.is_none()
                && (active.image_range.0..active.image_range.1).contains(&self.pc)
        })
    }

    /// Configure the host-only retired-backing reuse policy before execution.
    pub fn set_retired_backing_reuse_policy(
        &mut self,
        policy: super::memory_view::RetiredBackingReusePolicy,
    ) {
        self.memory_views.set_retired_backing_reuse_policy(policy);
    }

    /// Hand down the factory-owned share of the cross-transaction backing store.
    ///
    /// Installed once at boot before any transaction executes; every VM the same
    /// factory creates points at the same store so retired backings can be leased
    /// by a later instance (`DomainLoadKey` match) instead of being rebuilt.
    pub fn set_host_backing_store(&mut self, store: Arc<Mutex<HostBackingStore>>) {
        self.host_backing_store = Some(store);
    }

    /// The factory-owned backing store this VM was handed, if this VM was booted
    /// through the TxPlane factory path rather than a bare [`Self::new`].
    pub fn host_backing_store(&self) -> Option<&Arc<Mutex<HostBackingStore>>> {
        self.host_backing_store.as_ref()
    }

    pub(crate) fn record_user_kcall(&mut self, call_id: u32) {
        #[cfg(feature = "workload-measurement")]
        if call_id == 0x434f0101 && self.workload_observation.is_some() {
            self.observe_coin_bind_start();
        }
        #[cfg(feature = "workload-measurement")]
        if let Some(observer) = self.workload_observation.as_mut() {
            observer.last_user_kcall = Some(call_id);
            if (0x434f0101..=0x434f010a).contains(&call_id) {
                observer.coin_pending = Some((call_id, std::time::Instant::now()));
            }
            if call_id == txplane_abi::suite::stable_v1::kcall::KCALL_PANIC {
                observer.failure.mark("user.panic", self.pc);
            }
        }
        self.user_kcalls = self.user_kcalls.saturating_add(1);
        if call_id == txplane_abi::suite::stable_v1::kcall::KCALL_CALL {
            self.cross_domain_calls = self.cross_domain_calls.saturating_add(1);
        }
    }

    pub(crate) fn record_user_kcall_input_len(&mut self, input_len: u32) {
        self.last_user_kcall_input_len = Some(input_len);
    }

    #[must_use]
    pub(crate) fn last_user_kcall_input_len(&self) -> Option<u32> {
        self.last_user_kcall_input_len
    }

    #[must_use]
    pub fn user_kcalls(&self) -> u64 {
        self.user_kcalls
    }

    #[must_use]
    pub fn cross_domain_calls(&self) -> u64 {
        self.cross_domain_calls
    }

    pub fn install_kcall_request_hooks(
        &mut self,
        hooks: Vec<super::t7_reservation::RuntimeKCallRequestHook>,
    ) {
        self.kcall_request_hooks = hooks;
    }

    pub(crate) fn execute_kcall_request_hooks(
        &self,
        actual_kcall_id: u32,
    ) -> Result<super::t7_reservation::CallEnterHookDecision, String> {
        for hook in &self.kcall_request_hooks {
            match hook.execute(actual_kcall_id)? {
                super::t7_reservation::CallEnterHookDecision::Allow => {}
                deny @ super::t7_reservation::CallEnterHookDecision::Deny { .. } => {
                    return Ok(deny);
                }
            }
        }
        Ok(super::t7_reservation::CallEnterHookDecision::Allow)
    }

    /// A stopped transaction may still own readable result mappings and a reclaim
    /// permit, but neither is authority to execute again. OOG need not set an
    /// exit code; a failed reclaim finish has already reset execution fields.
    pub(crate) fn execution_stopped(&self) -> bool {
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        {
            self.exit_code.is_some()
                || self.guest_termination.is_some()
                || self.termination.is_some()
                || self.kernel_fail_stop.is_some()
                || self.reclaim_started
        }
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            self.exit_code.is_some()
                || self.guest_termination.is_some()
                || self.termination.is_some()
                || self.kernel_fail_stop.is_some()
                || self.reclaim_phase != ReclaimPhase::Idle
        }
    }

    /// Reject host attempts to re-enter a stopped VM without changing its saved
    /// terminal class, gas, mappings or one-shot reclaim authority.
    pub(crate) fn ensure_execution_active(&self) -> Result<(), String> {
        self.ensure_memory_backend_ready()?;
        if self.execution_stopped() {
            Err(host_fault_error(
                "cannot execute a terminated or reclaiming VM",
            ))
        } else {
            Ok(())
        }
    }

    /// Shared entry guard for instructions, HCALLs and zero-length byte APIs.
    /// Deliberately separate from transaction termination: a healthy stopped VM
    /// may still be read by its synchronous material/reclaim owner.
    #[inline]
    pub(crate) fn ensure_memory_backend_ready(&self) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.uses_host_access_dispatch() {
            self.host_access_context()?;
        }
        Ok(())
    }

    /// Narrow readiness check for one ordinary instruction while its opaque
    /// Host scope still owns the mapping lease and publication binding.
    ///
    /// The scope object and binding-slot identity are the capability: callers
    /// cannot manufacture this proof from a boolean or retain it after scope
    /// drop.  SYSTEM/HCALL and every scope rebuild keep using
    /// `ensure_memory_backend_ready` and its complete publication validation.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn ensure_bound_host_instruction_ready(
        &self,
        scope: &ActiveHostInstructionAccessScope,
    ) -> Result<(), String> {
        if !self.uses_host_access_dispatch()
            || !scope.owns_binding_slot(&self.host_instruction_binding)
        {
            return Err(host_fault_error(
                "bound Host instruction scope does not belong to this VM",
            ));
        }
        let runtime = self
            .host_mmu_runtime
            .as_ref()
            .ok_or_else(|| host_fault_error("bound Host instruction scope has no runtime owner"))?;
        let binding = self.host_instruction_binding.try_borrow().map_err(|_| {
            host_fault_error("bound Host instruction binding is already mutably borrowed")
        })?;
        let binding = binding.as_ref().ok_or_else(|| {
            host_fault_error("bound Host instruction scope has no live publication binding")
        })?;
        if binding.is_live_for_bound_execution(runtime) {
            Ok(())
        } else {
            runtime.quarantine();
            Err(host_fault_error(
                "Host runtime quarantined: stale scoped publication or generation",
            ))
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn bound_host_instruction_cache_identity(
        &self,
        scope: &ActiveHostInstructionAccessScope,
    ) -> Result<super::host_mmu::HostInstructionCacheIdentity, String> {
        scope
            .cache_identity(&self.host_instruction_binding)
            .map_err(|error| host_fault_error(error.to_string()))
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn prove_bound_host_cached_block<'scope>(
        &self,
        scope: &'scope ActiveHostInstructionAccessScope,
    ) -> Result<ActiveHostBlockProof<'scope>, String> {
        self.ensure_bound_host_instruction_ready(scope)?;
        scope
            .prove_cached_block(&self.host_instruction_binding)
            .map_err(|error| host_fault_error(error.to_string()))
    }

    /// Admit the formal loop's owned interval once, not once per cache batch.
    /// Moving the scope preserves its exact slot, lease and RAII cleanup. This
    /// entry is deliberately unavailable to observer builds with callbacks.
    #[cfg(all(
        feature = "host-mmu",
        not(feature = "test-support"),
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    pub(crate) fn begin_host_execution_interval(
        &self,
    ) -> Result<Option<super::host_mmu::HostExecutionInterval>, String> {
        self.begin_host_instruction_scope()?
            .map(|scope| self.admit_host_execution_interval(scope))
            .transpose()
    }

    /// Formal Host-loop path: consume the context validated immediately before
    /// the successful CallGate preparation, without repeating its full scan.
    #[cfg(all(
        feature = "host-mmu",
        not(feature = "test-support"),
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    pub(crate) fn begin_host_execution_interval_with_context(
        &self,
        context: HostAccessContext,
    ) -> Result<super::host_mmu::HostExecutionInterval, String> {
        let scope = self.begin_host_instruction_scope_with_context(context)?;
        self.admit_host_execution_interval(scope)
    }

    #[cfg(all(
        feature = "host-mmu",
        not(feature = "test-support"),
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    fn admit_host_execution_interval(
        &self,
        scope: ActiveHostInstructionAccessScope,
    ) -> Result<super::host_mmu::HostExecutionInterval, String> {
        self.ensure_bound_host_instruction_ready(&scope)?;
        Ok(super::host_mmu::HostExecutionInterval::admitted(scope))
    }

    /// Turn the immediately preceding successful bound F-window read into a
    /// lexical proof for the executor. The fetch already checked HostActive
    /// and the publication seal; the scope prevents mapping/publication
    /// mutation until this proof is consumed.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn prove_bound_host_instruction_fetch<'scope>(
        &self,
        scope: &'scope ActiveHostInstructionAccessScope,
        guest_pc: u32,
    ) -> Result<ActiveHostFetchProof<'scope>, String> {
        scope
            .prove_successful_fetch(&self.host_instruction_binding, guest_pc)
            .map_err(|error| host_fault_error(error.to_string()))
    }

    /// Check only scope/VM/PC identity. Liveness is deliberately not read a
    /// second time: it was acquired by the successful bound fetch and no
    /// callback or mutation boundary is allowed before this call.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn ensure_bound_host_fetch_proof(
        &self,
        proof: &ActiveHostFetchProof<'_>,
    ) -> Result<(), String> {
        if !proof.authorizes(&self.host_instruction_binding, self.pc) {
            return Err(host_fault_error(
                "bound Host fetch proof does not match this VM or instruction PC",
            ));
        }
        // A test-support watchpoint is an explicit observation hook between
        // fetch and execution. Keep the original liveness gate in that build;
        // release/profile-only HostLoop has no such intervening callback.
        #[cfg(any(test, feature = "test-support"))]
        self.ensure_bound_host_instruction_ready(proof.scope())?;
        Ok(())
    }

    /// Arm the D-window marker only for an instruction which can actually
    /// issue a scalar load/store. Non-memory instructions consume the fetch
    /// proof without paying this marker's set/clear cost.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn begin_bound_host_fetch_execution<'proof>(
        &self,
        proof: &'proof ActiveHostFetchProof<'_>,
    ) -> Result<ActiveHostExecutionGuard<'proof>, String> {
        self.ensure_bound_host_fetch_proof(proof)?;
        proof
            .begin_execution(
                &self.host_instruction_binding,
                &self.host_instruction_execution_pc,
                self.pc,
            )
            .map_err(|error| host_fault_error(error.to_string()))
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn begin_bound_host_cached_execution<'proof>(
        &self,
        proof: &'proof ActiveHostBlockProof<'_>,
    ) -> Result<ActiveHostExecutionGuard<'proof>, String> {
        // Cached begin checks the consumer slot once, before touching its
        // scope-owned marker. Fetch proofs retain their separate PC protocol.
        proof
            .begin_execution(&self.host_instruction_binding, self.pc)
            .map_err(|error| host_fault_error(error.to_string()))
    }

    /// Host control permits may be issued while CallGate installs private state;
    /// unlike Guest execution, they do not require an active execution context.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn ensure_host_owner_usable(&self) -> Result<(), String> {
        match self.memory_backend_state() {
            MemoryBackendState::HostFaulted | MemoryBackendState::HostReclaimed => Err(
                host_fault_error("Host-MMU owner is quarantined, missing or reclaimed"),
            ),
            _ => Ok(()),
        }
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn install_test_support(&mut self, context: TxPlaneTestContext) {
        self.test_support = Some(context);
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn test_support(&self) -> Option<&TxPlaneTestContext> {
        self.test_support.as_ref()
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn test_support_cloned(&self) -> Option<TxPlaneTestContext> {
        self.test_support.clone()
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn observe(
        &self,
        kind: TxPlaneObservationKind,
        call_id: Option<u32>,
        status: Option<u32>,
    ) {
        self.observe_for_owner(kind, call_id, status, None);
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn observe_request(
        &self,
        kind: TxPlaneObservationKind,
        call_id: Option<u32>,
        request_selector: Option<u32>,
        request_value: Option<u32>,
    ) {
        let Some(context) = self.test_support.as_ref() else {
            return;
        };
        let mut event = context.event(kind);
        event.call_id = call_id;
        event.request_selector = request_selector;
        event.request_value = request_value;
        event.pc = Some(self.pc);
        if kind == TxPlaneObservationKind::UserToKernel && context.functional_enabled() {
            if let Some(private) = self.private_state.as_ref() {
                let view = private.active_memory_view();
                for page in self.memory_views.diagnostic_object_pages(&self.memory) {
                    if page.view != view
                        || page.perm & u32::from(txplane_abi::suite::stable_v1::core::PAGE_W) == 0
                    {
                        continue;
                    }
                    let Some(dirty) = self
                        .memory_views
                        .object_watch_dirty_page_snapshot(page.object_handle)
                    else {
                        continue;
                    };
                    if let Ok((bytes, _)) = self.observe_user_output_snapshot(
                        view,
                        page.virtual_page * super::memory_view::MEMORY_PAGE_SIZE,
                        4,
                    ) {
                        event.object_words.push((
                            page.object_handle,
                            page.virtual_page,
                            page.backend_page,
                            u32::from_le_bytes(bytes.try_into().expect("four observed bytes")),
                            dirty,
                        ));
                    }
                }
            }
        }
        if let Some(private) = self.private_state.as_ref() {
            event.mode = Some(match private.mode() {
                ExecutionMode::User => DiagnosticExecutionMode::User,
                ExecutionMode::Kernel => DiagnosticExecutionMode::Kernel,
            });
            event.memory_view = Some(private.active_memory_view());
            event.generation = self
                .memory_views
                .resolve_view(private.active_memory_view())
                .map(|metadata| metadata.execution_epoch);
        }
        context.record(event);
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn observe_for_owner(
        &self,
        kind: TxPlaneObservationKind,
        call_id: Option<u32>,
        status: Option<u32>,
        owner_slot: Option<u32>,
    ) {
        let Some(context) = self.test_support.as_ref() else {
            return;
        };
        let mut event = context.event(kind);
        event.call_id = call_id;
        event.status = status;
        event.owner_slot = owner_slot;
        event.pc = Some(self.pc);
        if let Some(private) = self.private_state.as_ref() {
            event.mode = Some(match private.mode() {
                ExecutionMode::User => DiagnosticExecutionMode::User,
                ExecutionMode::Kernel => DiagnosticExecutionMode::Kernel,
            });
            event.memory_view = Some(private.active_memory_view());
            event.generation = self
                .memory_views
                .resolve_view(private.active_memory_view())
                .map(|metadata| metadata.execution_epoch);
        }
        context.record(event);
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn observe_event(&self, event: TxPlaneExecutionEvent) {
        if let Some(context) = self.test_support.as_ref() {
            context.record(event);
        }
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn observe_fault_for_owner(
        &self,
        point: TxPlaneFaultPoint,
        owner_slot: Option<u32>,
    ) {
        let Some(context) = self.test_support.as_ref() else {
            return;
        };
        let mut event = context.event(TxPlaneObservationKind::FaultInjected);
        event.fault_point = Some(point);
        event.owner_slot = owner_slot;
        event.pc = Some(self.pc);
        if let Some(private) = self.private_state.as_ref() {
            event.mode = Some(match private.mode() {
                ExecutionMode::User => DiagnosticExecutionMode::User,
                ExecutionMode::Kernel => DiagnosticExecutionMode::Kernel,
            });
            event.memory_view = Some(private.active_memory_view());
        }
        context.record(event);
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn apply_kernel_state_fault(&mut self) -> Result<(), String> {
        if !self
            .private_state
            .as_ref()
            .is_some_and(|s| s.mode() == ExecutionMode::Kernel)
        {
            return Ok(());
        }
        let Some(controller) = self.test_support.as_ref().map(|s| s.controller().clone()) else {
            return Ok(());
        };
        let Some(fault) = controller.take_kernel_state_fault(self.pc) else {
            return Ok(());
        };
        match fault {
            super::test_support::KernelStateFault::Register { index, value } => {
                self.registers[index] = value
            }
            super::test_support::KernelStateFault::ZeroMemory { address, len } => {
                self.store_bytes(&vec![0; len as usize], address, len)?;
            }
        }
        self.observe(TxPlaneObservationKind::FaultInjected, Some(self.pc), None);
        Ok(())
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn observe_kernel_watchpoint(&self) {
        let Some(context) = self.test_support.as_ref() else {
            return;
        };
        if self
            .private_state
            .as_ref()
            .is_some_and(|state| state.mode() == ExecutionMode::Kernel)
        {
            context.observe_kernel_stack(self.registers[2]);
        }
        let Some(checkpoint_tag) = context.controller().kernel_checkpoint(self.pc) else {
            return;
        };
        let mut event = context.event(TxPlaneObservationKind::KernelCheckpoint);
        event.checkpoint_a0 = Some(self.registers[10]);
        event.checkpoint_a1 = Some(self.registers[11]);
        // Detached diagnostic boundary, never an input to Guest execution.
        event.gas_remaining = Some(self.gas_left());
        event.call_id = Some(checkpoint_tag);
        event.pc = Some(self.pc);
        if let Some(private) = self.private_state.as_ref() {
            event.mode = Some(match private.mode() {
                ExecutionMode::User => DiagnosticExecutionMode::User,
                ExecutionMode::Kernel => DiagnosticExecutionMode::Kernel,
            });
            event.memory_view = Some(private.active_memory_view());
        }
        context.record(event);
    }

    #[cfg(feature = "test-support")]
    fn observe_kernel_store(&self, address: u32, bytes: &[u8]) {
        let Some(context) = self.test_support.as_ref() else {
            return;
        };
        if !self
            .private_state
            .as_ref()
            .is_some_and(|s| s.mode() == ExecutionMode::Kernel)
        {
            return;
        }
        for write in context.controller().memory_writes(address, bytes) {
            let mut event = context.event(TxPlaneObservationKind::KernelMemoryWrite);
            event.mode = Some(DiagnosticExecutionMode::Kernel);
            event.pc = Some(self.pc);
            event.kernel_write = Some(write);
            event.gas_remaining = Some(self.gas_left());
            context.record(event);
        }
    }

    pub(crate) fn install_private_state(&mut self, private_state: VmPrivateStateV1) {
        self.private_state = Some(private_state);
    }

    /// Loan the transaction execution session, never ledger/reclaim authority or
    /// the canonical mapping table. The coordinator returns it before Kernel runs.
    #[cfg(feature = "e07-execution-boundaries")]
    pub(crate) fn swap_user_execution_session(&mut self, other: &mut Self) {
        use std::mem::swap;
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            debug_assert!(self.host_instruction_binding.borrow().is_none());
            debug_assert!(other.host_instruction_binding.borrow().is_none());
            debug_assert!(self.host_instruction_execution_pc.get().is_none());
            debug_assert!(other.host_instruction_execution_pc.get().is_none());
            swap(&mut self.host_mmu_runtime, &mut other.host_mmu_runtime);
            swap(
                &mut self.host_access_dispatch,
                &mut other.host_access_dispatch,
            );
            swap(
                &mut self.host_mmu_absent_state,
                &mut other.host_mmu_absent_state,
            );
            swap(
                &mut self.host_control_region,
                &mut other.host_control_region,
            );
            swap(
                &mut self.instruction_successor,
                &mut other.instruction_successor,
            );
        }
        swap(&mut self.memory, &mut other.memory);
        swap(&mut self.memory_size, &mut other.memory_size);
        swap(&mut self.private_state, &mut other.private_state);
        swap(&mut self.csrs, &mut other.csrs);
        swap(&mut self.domain_images, &mut other.domain_images);
        swap(
            &mut self.security_module_cfi,
            &mut other.security_module_cfi,
        );
        swap(&mut self.user_kcalls, &mut other.user_kcalls);
        swap(&mut self.cross_domain_calls, &mut other.cross_domain_calls);
        swap(
            &mut self.last_user_kcall_input_len,
            &mut other.last_user_kcall_input_len,
        );
        swap(
            &mut self.kcall_request_hooks,
            &mut other.kcall_request_hooks,
        );
        swap(&mut self.exit_code, &mut other.exit_code);
        swap(&mut self.guest_termination, &mut other.guest_termination);
        swap(&mut self.kernel_fail_stop, &mut other.kernel_fail_stop);
        swap(&mut self.termination, &mut other.termination);
        #[cfg(feature = "workload-measurement")]
        swap(
            &mut self.workload_observation,
            &mut other.workload_observation,
        );
        #[cfg(feature = "test-support")]
        swap(&mut self.test_support, &mut other.test_support);
        for state in [self, other] {
            for entry in &state.translation_cache {
                entry.set(None);
            }
            state.write_permit_cache = None;
        }
    }

    pub(crate) fn private_state(&self) -> Option<&VmPrivateStateV1> {
        self.private_state.as_ref()
    }

    pub(crate) fn private_state_mut(&mut self) -> Option<&mut VmPrivateStateV1> {
        self.private_state.as_mut()
    }

    #[inline(always)]
    pub fn get_register(&self, reg: usize) -> u32 {
        if reg == 0 || reg >= 32 {
            0
        } else {
            self.registers[reg]
        }
    }

    #[inline(always)]
    pub fn set_register(&mut self, reg: usize, value: u32) {
        if reg > 0 && reg < 32 {
            self.registers[reg] = value;
        }
    }

    /// Read experiment-only backing snapshots from the selected canonical owner.
    /// Host writes are not mirrored into the Software bootstrap container.
    #[cfg(all(
        feature = "e07-lifetime",
        feature = "workload-measurement",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    pub fn lifetime_diagnostics(&self) -> serde_json::Value {
        self.memory_views.lifetime_diagnostics(|page| {
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            if self.uses_host_access_dispatch() {
                let runtime = self.host_mmu_runtime.as_ref()?;
                if runtime.is_poisoned() {
                    return None;
                }
                let bytes = runtime.canonical().snapshot_page(page).ok()??;
                return Some(u32::from_le_bytes(bytes[..4].try_into().ok()?));
            }
            self.memory
                .load_word(page.checked_mul(super::memory_view::MEMORY_PAGE_SIZE)?)
                .ok()
        })
    }

    #[inline(always)]
    pub fn load_word(&self, address: u32) -> Result<u32, String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.uses_host_access_dispatch() {
            if let Some(context) = self.host_access_context()? {
                let bytes = read_host_scalar::<4>(
                    self.host_mmu_runtime
                        .as_ref()
                        .expect("Host access context requires its runtime"),
                    &self.memory_views,
                    context,
                    address,
                )
                .map_err(|fault| self.host_memory_access_error(address, fault))?;
                return Ok(u32::from_le_bytes(bytes));
            }
        }
        if self.private_state.is_none() {
            return self.memory.load_word(address);
        }
        match self.translate_virtual_one_raw(address, 4, MemoryAccess::Read) {
            Ok(physical) => {
                let value = self.memory.load_word(physical)?;
                #[cfg(all(feature = "e07-object-source", feature = "e07-transport", any(feature = "e07-probe-count", feature = "e07-probe-trace")))]
                if self.private_state.as_ref().is_some_and(|s| s.mode() == ExecutionMode::User) {
                    crate::e07_transport::business_word(physical, false);
                }
                #[cfg(feature = "test-support")]
                self.observe_object_word_access(address, physical, false, value);
                Ok(value)
            }
            Err(MemoryViewError::InvalidRange) => {
                let bytes = self.read_virtual_bytes(address, 4, MemoryAccess::Read)?;
                Ok(u32::from_le_bytes(bytes.try_into().expect("four bytes")))
            }
            Err(error) => Err(self.memory_view_error(address, 4, MemoryAccess::Read, error)),
        }
    }

    #[inline(always)]
    pub fn store_word(&mut self, address: u32, value: u32) -> Result<(), String> {
        self.store_word_unobserved(address, value)?;
        #[cfg(feature = "test-support")]
        self.observe_kernel_store(address, &value.to_le_bytes());
        Ok(())
    }

    #[inline(always)]
    fn store_word_unobserved(&mut self, address: u32, value: u32) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.uses_host_access_dispatch() {
            if let Some(context) = self.host_access_context()? {
                return write_host_scalar(
                    self.host_mmu_runtime
                        .as_mut()
                        .expect("Host access context requires its runtime"),
                    &mut self.memory_views,
                    context,
                    address,
                    &value.to_le_bytes(),
                )
                .map_err(|fault| self.host_memory_access_error(address, fault));
            }
        }
        if self.private_state.is_none() {
            return self.memory.store_word(address, value);
        }
        match self.translate_virtual_one_raw(address, 4, MemoryAccess::Write) {
            Ok(physical) => {
                self.write_virtual_one(physical, &value.to_le_bytes())?;
                #[cfg(all(feature = "e07-object-source", feature = "e07-transport", any(feature = "e07-probe-count", feature = "e07-probe-trace")))]
                if self.private_state.as_ref().is_some_and(|s| s.mode() == ExecutionMode::User) {
                    crate::e07_transport::business_word(physical, true);
                }
                #[cfg(feature = "test-support")]
                self.observe_object_word_access(address, physical, true, value);
                return Ok(());
            }
            Err(MemoryViewError::InvalidRange) => {}
            Err(error) => {
                return Err(self.memory_view_error(address, 4, MemoryAccess::Write, error));
            }
        }
        self.write_virtual_bytes(address, &value.to_le_bytes())
    }

    #[inline(always)]
    pub fn load_halfword(&self, address: u32) -> Result<u32, String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.uses_host_access_dispatch() {
            if let Some(context) = self.host_access_context()? {
                let bytes = read_host_scalar::<2>(
                    self.host_mmu_runtime
                        .as_ref()
                        .expect("Host access context requires its runtime"),
                    &self.memory_views,
                    context,
                    address,
                )
                .map_err(|fault| self.host_memory_access_error(address, fault))?;
                return Ok(u16::from_le_bytes(bytes) as u32);
            }
        }
        if self.private_state.is_none() {
            return Ok(self.memory.load_halfword(address)? as u32);
        }
        match self.translate_virtual_one_raw(address, 2, MemoryAccess::Read) {
            Ok(physical) => Ok(self.memory.load_halfword(physical)? as u32),
            Err(MemoryViewError::InvalidRange) => {
                let bytes = self.read_virtual_bytes(address, 2, MemoryAccess::Read)?;
                Ok(u16::from_le_bytes(bytes.try_into().expect("two bytes")) as u32)
            }
            Err(error) => Err(self.memory_view_error(address, 2, MemoryAccess::Read, error)),
        }
    }

    #[inline(always)]
    pub fn store_halfword(&mut self, address: u32, value: u16) -> Result<(), String> {
        self.store_halfword_unobserved(address, value)?;
        #[cfg(feature = "test-support")]
        self.observe_kernel_store(address, &value.to_le_bytes());
        Ok(())
    }

    #[inline(always)]
    fn store_halfword_unobserved(&mut self, address: u32, value: u16) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.uses_host_access_dispatch() {
            if let Some(context) = self.host_access_context()? {
                return write_host_scalar(
                    self.host_mmu_runtime
                        .as_mut()
                        .expect("Host access context requires its runtime"),
                    &mut self.memory_views,
                    context,
                    address,
                    &value.to_le_bytes(),
                )
                .map_err(|fault| self.host_memory_access_error(address, fault));
            }
        }
        if self.private_state.is_none() {
            return self.memory.store_halfword(address, value);
        }
        match self.translate_virtual_one_raw(address, 2, MemoryAccess::Write) {
            Ok(physical) => {
                self.write_virtual_one(physical, &value.to_le_bytes())?;
                return Ok(());
            }
            Err(MemoryViewError::InvalidRange) => {}
            Err(error) => {
                return Err(self.memory_view_error(address, 2, MemoryAccess::Write, error));
            }
        }
        self.write_virtual_bytes(address, &value.to_le_bytes())
    }

    #[inline(always)]
    pub fn load_byte(&self, address: u32) -> Result<u32, String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.uses_host_access_dispatch() {
            if let Some(context) = self.host_access_context()? {
                return read_host_scalar::<1>(
                    self.host_mmu_runtime
                        .as_ref()
                        .expect("Host access context requires its runtime"),
                    &self.memory_views,
                    context,
                    address,
                )
                .map(|bytes| bytes[0] as u32)
                .map_err(|fault| self.host_memory_access_error(address, fault));
            }
        }
        if self.private_state.is_none() {
            return Ok(self.memory.load_byte(address)? as u32);
        }
        let physical = self.translate_virtual_one(address, 1, MemoryAccess::Read)?;
        Ok(self.memory.load_byte(physical)? as u32)
    }

    #[inline(always)]
    pub fn load_bytes(
        &mut self,
        data: &mut Vec<u8>,
        data_ptr: u32,
        data_len: u32,
    ) -> Result<(), String> {
        self.ensure_memory_backend_ready()?;
        if self.private_state.is_some() {
            data.extend_from_slice(&self.read_virtual_bytes(
                data_ptr,
                data_len,
                MemoryAccess::Read,
            )?);
            return Ok(());
        }

        let start_offset = (data_ptr & 0x3) as usize;
        let mut aligned_start = data_ptr & !0x3;
        let mut remaining = data_len as usize;

        let mut is_first_word = true;

        while remaining > 0 {
            let word = self.load_word(aligned_start)?;

            let bytes = word.to_le_bytes();
            let byte_index = if is_first_word { start_offset } else { 0 };
            let bytes_count = remaining.min(4 - byte_index);
            data.extend_from_slice(&bytes[byte_index..byte_index + bytes_count]);

            remaining -= bytes_count;
            aligned_start += 4;
            is_first_word = false;
        }

        Ok(())
    }

    #[inline(always)]
    pub fn store_byte(&mut self, address: u32, value: u8) -> Result<(), String> {
        self.store_byte_unobserved(address, value)?;
        #[cfg(feature = "test-support")]
        self.observe_kernel_store(address, &[value]);
        Ok(())
    }

    #[inline(always)]
    fn store_byte_unobserved(&mut self, address: u32, value: u8) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.uses_host_access_dispatch() {
            if let Some(context) = self.host_access_context()? {
                return write_host_scalar(
                    self.host_mmu_runtime
                        .as_mut()
                        .expect("Host access context requires its runtime"),
                    &mut self.memory_views,
                    context,
                    address,
                    &[value],
                )
                .map_err(|fault| self.host_memory_access_error(address, fault));
            }
        }
        if self.private_state.is_none() {
            return self.memory.store_byte(address, value);
        }
        match self.translate_virtual_one_raw(address, 1, MemoryAccess::Write) {
            Ok(physical) => {
                self.write_virtual_one(physical, &[value])?;
                return Ok(());
            }
            Err(MemoryViewError::InvalidRange) => {}
            Err(error) => {
                return Err(self.memory_view_error(address, 1, MemoryAccess::Write, error));
            }
        }
        self.write_virtual_bytes(address, &[value])
    }

    #[inline(always)]
    pub fn store_bytes(&mut self, data: &[u8], data_ptr: u32, data_len: u32) -> Result<(), String> {
        self.ensure_memory_backend_ready()?;
        if data_len as usize > data.len() {
            return Err(format!(
                "write data length {} exceeds buffer length {}",
                data_len,
                data.len()
            ));
        }

        if self.private_state.is_some() {
            self.write_virtual_bytes(data_ptr, &data[..data_len as usize])?;
            #[cfg(feature = "test-support")]
            self.observe_kernel_store(data_ptr, &data[..data_len as usize]);
            return Ok(());
        }

        let start_offset = (data_ptr & 0x3) as usize;
        let mut aligned_start = data_ptr & !0x3;
        let mut remaining = data_len as usize;
        let mut data_offset = 0usize;
        let mut is_first_word = true;

        while remaining > 0 {
            let byte_index = if is_first_word { start_offset } else { 0 };
            let bytes_count = remaining.min(4 - byte_index);

            if byte_index == 0 && bytes_count == 4 {
                // A complete aligned word can be written directly.
                let word = u32::from_le_bytes(
                    data[data_offset..data_offset + 4]
                        .try_into()
                        .expect("slice length is exactly four"),
                );
                self.store_word(aligned_start, word)?;
            } else {
                // Preserve bytes outside this partial write.
                let mut bytes = self.load_word(aligned_start)?.to_le_bytes();
                bytes[byte_index..byte_index + bytes_count]
                    .copy_from_slice(&data[data_offset..data_offset + bytes_count]);
                self.store_word(aligned_start, u32::from_le_bytes(bytes))?;
            }

            remaining -= bytes_count;
            data_offset += bytes_count;
            aligned_start = aligned_start
                .checked_add(4)
                .ok_or_else(|| "memory address overflow while writing bytes".to_string())?;
            is_first_word = false;
        }

        Ok(())
    }

    /// RV32IM / No-C: instruction addresses must be 4-byte aligned (IALIGN=32).
    #[inline(always)]
    pub fn check_ialign32(target: u32) -> Result<u32, String> {
        if target & 0x3 != 0 {
            Err(format!("Instruction address misaligned: PC=0x{target:08X}"))
        } else {
            Ok(target)
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn record_instruction_successor(&mut self, source: u32) {
        // This is an explicit commitment API.  Its caller decides whether a
        // retired instruction selected a semantically distinct successor.
        // Keeping that decision outside this helper lets direct trap tests
        // model an already committed successor even when it happens to be
        // source + 4, while normal fall-through remains unrecorded.
        self.instruction_successor = self
            .private_state
            .as_ref()
            .is_some_and(|p| p.mode() == ExecutionMode::User)
            .then_some((source, self.pc));
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn clear_instruction_successor(&mut self) {
        if self.instruction_successor.is_some() {
            self.instruction_successor = None;
        }
    }

    pub(crate) fn fetch_source_pc(&self) -> u32 {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            self.instruction_successor
                .filter(|(_, target)| *target == self.pc)
                .map_or(self.pc, |(source, _)| source)
        }
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        {
            self.pc
        }
    }

    /// Preserve structured Host classification through the execution boundary.
    /// Software delegates to its unchanged translation/GuestMemory algorithms.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn prepare_instruction_data_scalar<'guard, 'scope, const N: usize>(
        &self,
        address: u32,
        write: bool,
        guard: &'guard ActiveHostExecutionGuard<'scope>,
    ) -> super::memory_access::AccessOutcome<
        super::host_mmu::PreparedHostDataScalar<'guard, 'scope, N>,
    > {
        let binding = self.host_instruction_binding.borrow();
        let binding = binding.as_ref().ok_or_else(|| {
            super::memory_access::AccessFault::Terminal(host_fault_error(
                "prepared Host scalar has no active instruction binding",
            ))
        })?;
        super::host_mmu::publication::prepare_bound_data_scalar(
            self.host_mmu_runtime.as_ref().expect("Host owner"),
            &self.memory_views,
            binding,
            guard,
            address,
            write,
            self.pc,
        )
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn load_instruction_scalar_prepared<const N: usize>(
        &self,
        prepared: super::host_mmu::PreparedHostDataScalar<'_, '_, N>,
    ) -> super::memory_access::AccessOutcome<u32> {
        #[cfg(feature = "mmu-flow-profile")]
        {
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::Loads);
            super::mmu_flow_profile::increment_by(
                super::mmu_flow_profile::Counter::ScalarBytes,
                N as u64,
            );
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostRoutes);
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostBoundAccesses);
            super::mmu_flow_profile::increment(
                super::mmu_flow_profile::Counter::BackendBoundDataProofs,
            );
        }
        let address = prepared.guest_address();
        let binding = self.host_instruction_binding.borrow();
        let binding = binding.as_ref().ok_or_else(|| {
            super::memory_access::AccessFault::Terminal(host_fault_error(
                "prepared Host load lost its instruction binding",
            ))
        })?;
        let bytes = super::host_mmu::publication::read_bound_prepared(
            self.host_mmu_runtime.as_ref().expect("Host owner"),
            &self.memory_views,
            binding,
            prepared,
        )
        .map_err(|fault| self.observe_host_memory_access_fault(address, fault))?;
        let mut word = [0; 4];
        word[..N].copy_from_slice(&bytes);
        Ok(u32::from_le_bytes(word))
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn load_instruction_scalar<const N: usize>(
        &self,
        address: u32,
    ) -> super::memory_access::AccessOutcome<u32> {
        #[cfg(feature = "mmu-flow-profile")]
        {
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::Loads);
            super::mmu_flow_profile::increment_by(
                super::mmu_flow_profile::Counter::ScalarBytes,
                N as u64,
            );
        }
        let host_dispatch = self.uses_host_access_dispatch();
        if host_dispatch {
            #[cfg(feature = "mmu-flow-profile")]
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostRoutes);
            let binding_guard = self.host_instruction_binding.borrow();
            let Some(binding) = binding_guard.as_ref() else {
                drop(binding_guard);
                return self.load_instruction_scalar_unbound::<N>(address, host_dispatch);
            };
            #[cfg(feature = "mmu-flow-profile")]
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostBoundAccesses);
            let bound_result = if self.host_instruction_execution_pc.get() == Some(self.pc) {
                #[cfg(feature = "mmu-flow-profile")]
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::BackendBoundDataProofs,
                );
                super::host_mmu::publication::read_bound_after_instruction_proof::<N>(
                    self.host_mmu_runtime.as_ref().expect("Host owner"),
                    &self.memory_views,
                    binding,
                    address,
                    self.pc,
                )
            } else {
                #[cfg(feature = "mmu-flow-profile")]
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::BackendBoundDataFallbacks,
                );
                super::host_mmu::publication::read_bound::<N>(
                    self.host_mmu_runtime.as_ref().expect("Host owner"),
                    &self.memory_views,
                    binding,
                    address,
                    false,
                    self.pc,
                )
            };
            // Observation may re-enter the VM; release the RefCell borrow
            // before interpreting either result, exactly as the old map path.
            drop(binding_guard);
            let bytes = bound_result
                .map_err(|fault| self.observe_host_memory_access_fault(address, fault))?;
            let mut word = [0; 4];
            word[..N].copy_from_slice(&bytes);
            return Ok(u32::from_le_bytes(word));
        }
        // A bound failure is returned above, never retried through this route.
        // Keep dynamic context selection and legacy translation outside the
        // common instruction load, while releasing the binding borrow before
        // fault observation or entering the unbound path.
        self.load_instruction_scalar_unbound::<N>(address, host_dispatch)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn load_instruction_scalar_scoped<const N: usize>(
        &self,
        address: u32,
        guard: &ActiveHostExecutionGuard<'_>,
    ) -> super::memory_access::AccessOutcome<u32> {
        #[cfg(feature = "mmu-flow-profile")]
        use super::mmu_flow_profile::{KernelAccessSpan, KernelAccessStage as Stage};
        #[cfg(feature = "mmu-flow-profile")]
        let mut envelope = KernelAccessSpan::new(Stage::Envelope);
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(
            super::mmu_flow_profile::Counter::HostScopedLoadAttempts,
        );
        use super::memory_access::AccessFault;
        #[cfg(feature = "mmu-flow-profile")]
        let identity_sample = KernelAccessSpan::new(Stage::Identity);
        if !guard.authorizes(&self.host_instruction_binding, self.pc) {
            return Err(AccessFault::Terminal(host_fault_error(
                "bound Host data-read guard does not match this VM or instruction",
            )));
        }
        #[cfg(feature = "mmu-flow-profile")]
        drop(identity_sample);
        #[cfg(feature = "mmu-flow-profile")]
        {
            use super::mmu_flow_profile::{Counter, increment, increment_by};
            increment(Counter::Loads);
            increment_by(Counter::ScalarBytes, N as u64);
            increment(Counter::HostRoutes);
            increment(Counter::HostBoundAccesses);
            increment(Counter::BackendBoundDataProofs);
        }
        #[cfg(feature = "mmu-flow-profile")]
        let binding_sample = KernelAccessSpan::new(Stage::Binding);
        let result = {
            let binding = self.host_instruction_binding.try_borrow().map_err(|_| {
                AccessFault::Terminal(host_fault_error("scoped Host data binding is borrowed"))
            })?;
            let binding = binding.as_ref().ok_or_else(|| {
                AccessFault::Terminal(host_fault_error("scoped Host load lost its binding"))
            })?;
            #[cfg(feature = "mmu-flow-profile")]
            drop(binding_sample);
            super::host_mmu::publication::read_bound_in_scope::<N>(
                self.host_mmu_runtime.as_ref().ok_or_else(|| {
                    AccessFault::Terminal(host_fault_error("scoped Host access has no runtime"))
                })?,
                &self.memory_views,
                binding,
                guard,
                address,
                self.pc,
            )
        };
        // Fault observation may re-enter the VM: release the binding first.
        #[cfg(feature = "mmu-flow-profile")]
        if result.is_err() {
            envelope.finish();
        }
        let bytes =
            result.map_err(|fault| self.observe_host_memory_access_fault(address, fault))?;
        #[cfg(feature = "mmu-flow-profile")]
        let result_sample = KernelAccessSpan::new(Stage::Result);
        let mut word = [0; 4];
        word[..N].copy_from_slice(&bytes);
        #[cfg(feature = "mmu-flow-profile")]
        {
            let value = u32::from_le_bytes(word);
            drop(result_sample);
            super::mmu_flow_profile::kernel_access_succeeded();
            Ok(value)
        }
        #[cfg(not(feature = "mmu-flow-profile"))]
        Ok(u32::from_le_bytes(word))
    }

    /// Dynamic Host access and the original Software/bootstrap fallback remain
    /// legitimate routes. Do not mark this cold or duplicate route accounting.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(never)]
    fn load_instruction_scalar_unbound<const N: usize>(
        &self,
        address: u32,
        host_dispatch: bool,
    ) -> super::memory_access::AccessOutcome<u32> {
        use super::memory_access::AccessFault;
        if host_dispatch {
            if let Some(context) = self
                .host_access_context_for_instruction()
                .map_err(AccessFault::Terminal)?
            {
                #[cfg(feature = "mmu-flow-profile")]
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::HostDynamicAccesses,
                );
                let bytes = read_host_scalar::<N>(
                    self.host_mmu_runtime.as_ref().expect("Host owner"),
                    &self.memory_views,
                    context,
                    address,
                )
                .map_err(|fault| self.observe_host_memory_access_fault(address, fault))?;
                let mut word = [0; 4];
                word[..N].copy_from_slice(&bytes);
                return Ok(u32::from_le_bytes(word));
            }
        }
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::SoftwareRoutes);
        match N {
            1 => self.load_byte(address),
            2 => self.load_halfword(address),
            4 => self.load_word(address),
            _ => Err("unsupported instruction scalar width".into()),
        }
        .map_err(AccessFault::from_legacy)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn store_instruction_scalar_prepared<const N: usize>(
        &mut self,
        prepared: super::host_mmu::PreparedHostDataScalar<'_, '_, N>,
        value: u32,
    ) -> super::memory_access::AccessOutcome<()> {
        #[cfg(feature = "mmu-flow-profile")]
        {
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::Stores);
            super::mmu_flow_profile::increment_by(
                super::mmu_flow_profile::Counter::ScalarBytes,
                N as u64,
            );
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostRoutes);
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostBoundAccesses);
            super::mmu_flow_profile::increment(
                super::mmu_flow_profile::Counter::BackendBoundDataProofs,
            );
        }
        let address = prepared.guest_address();
        let bytes: [u8; N] = value.to_le_bytes()[..N].try_into().expect("scalar width");
        let binding_slot = std::rc::Rc::clone(&self.host_instruction_binding);
        let binding = binding_slot.borrow();
        let binding = binding.as_ref().ok_or_else(|| {
            super::memory_access::AccessFault::Terminal(host_fault_error(
                "prepared Host store lost its instruction binding",
            ))
        })?;
        super::host_mmu::publication::write_bound_prepared(
            self.host_mmu_runtime.as_mut().expect("Host owner"),
            &mut self.memory_views,
            binding,
            prepared,
            &bytes,
        )
        .map_err(|fault| self.observe_host_memory_access_fault(address, fault))?;
        #[cfg(feature = "test-support")]
        self.observe_kernel_store(address, &bytes);
        Ok(())
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn store_instruction_scalar<const N: usize>(
        &mut self,
        address: u32,
        value: u32,
    ) -> super::memory_access::AccessOutcome<()> {
        use super::memory_access::AccessFault;
        #[cfg(feature = "mmu-flow-profile")]
        {
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::Stores);
            super::mmu_flow_profile::increment_by(
                super::mmu_flow_profile::Counter::ScalarBytes,
                N as u64,
            );
        }
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.uses_host_access_dispatch() {
            #[cfg(feature = "mmu-flow-profile")]
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostRoutes);
            let bytes: [u8; N] = value.to_le_bytes()[..N].try_into().expect("scalar width");
            let bound_result = {
                let binding = self.host_instruction_binding.borrow();
                binding.as_ref().map(|binding| {
                    #[cfg(feature = "mmu-flow-profile")]
                    super::mmu_flow_profile::increment(
                        super::mmu_flow_profile::Counter::HostBoundAccesses,
                    );
                    if self.host_instruction_execution_pc.get() == Some(self.pc) {
                        #[cfg(feature = "mmu-flow-profile")]
                        super::mmu_flow_profile::increment(
                            super::mmu_flow_profile::Counter::BackendBoundDataProofs,
                        );
                        super::host_mmu::publication::write_bound_after_instruction_proof(
                            self.host_mmu_runtime.as_mut().expect("Host owner"),
                            &mut self.memory_views,
                            binding,
                            address,
                            &bytes,
                            self.pc,
                        )
                    } else {
                        #[cfg(feature = "mmu-flow-profile")]
                        super::mmu_flow_profile::increment(
                            super::mmu_flow_profile::Counter::BackendBoundDataFallbacks,
                        );
                        super::host_mmu::publication::write_bound(
                            self.host_mmu_runtime.as_mut().expect("Host owner"),
                            &mut self.memory_views,
                            binding,
                            address,
                            &bytes,
                            self.pc,
                        )
                    }
                })
            };
            if let Some(bound_result) = bound_result {
                bound_result
                    .map_err(|fault| self.observe_host_memory_access_fault(address, fault))?;
                #[cfg(feature = "test-support")]
                self.observe_kernel_store(address, &bytes);
                return Ok(());
            }
            if let Some(context) = self
                .host_access_context_for_instruction()
                .map_err(AccessFault::Terminal)?
            {
                #[cfg(feature = "mmu-flow-profile")]
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::HostDynamicAccesses,
                );
                write_host_scalar(
                    self.host_mmu_runtime.as_mut().expect("Host owner"),
                    &mut self.memory_views,
                    context,
                    address,
                    &bytes,
                )
                .map_err(|fault| self.observe_host_memory_access_fault(address, fault))?;
                #[cfg(feature = "test-support")]
                self.observe_kernel_store(address, &bytes);
                return Ok(());
            }
        }
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::SoftwareRoutes);
        match N {
            1 => self.store_byte(address, value as u8),
            2 => self.store_halfword(address, value as u16),
            4 => self.store_word(address, value),
            _ => Err("unsupported instruction scalar width".into()),
        }
        .map_err(AccessFault::from_legacy)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    pub(crate) fn store_instruction_scalar_scoped<const N: usize>(
        &mut self,
        address: u32,
        value: u32,
        guard: &ActiveHostExecutionGuard<'_>,
    ) -> super::memory_access::AccessOutcome<()> {
        #[cfg(feature = "mmu-flow-profile")]
        use super::mmu_flow_profile::{KernelAccessSpan, KernelAccessStage as Stage};
        #[cfg(feature = "mmu-flow-profile")]
        let mut envelope = KernelAccessSpan::new(Stage::Envelope);
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(
            super::mmu_flow_profile::Counter::HostScopedStoreAttempts,
        );
        use super::memory_access::AccessFault;
        #[cfg(feature = "mmu-flow-profile")]
        let identity_sample = KernelAccessSpan::new(Stage::Identity);
        if !guard.authorizes(&self.host_instruction_binding, self.pc) {
            return Err(AccessFault::Terminal(host_fault_error(
                "bound Host data-write guard does not match this VM or instruction",
            )));
        }
        #[cfg(feature = "mmu-flow-profile")]
        drop(identity_sample);
        #[cfg(feature = "mmu-flow-profile")]
        {
            use super::mmu_flow_profile::{Counter, increment, increment_by};
            increment(Counter::Stores);
            increment_by(Counter::ScalarBytes, N as u64);
            increment(Counter::HostRoutes);
            increment(Counter::HostBoundAccesses);
            increment(Counter::BackendBoundDataProofs);
        }
        let bytes: [u8; N] = value.to_le_bytes()[..N].try_into().expect("scalar width");
        #[cfg(feature = "mmu-flow-profile")]
        let binding_sample = KernelAccessSpan::new(Stage::Binding);
        let result = {
            let binding = self.host_instruction_binding.try_borrow().map_err(|_| {
                AccessFault::Terminal(host_fault_error("scoped Host data binding is borrowed"))
            })?;
            let binding = binding.as_ref().ok_or_else(|| {
                AccessFault::Terminal(host_fault_error("scoped Host store lost its binding"))
            })?;
            #[cfg(feature = "mmu-flow-profile")]
            drop(binding_sample);
            super::host_mmu::publication::write_bound_in_scope(
                self.host_mmu_runtime.as_mut().ok_or_else(|| {
                    AccessFault::Terminal(host_fault_error("scoped Host access has no runtime"))
                })?,
                &mut self.memory_views,
                binding,
                guard,
                address,
                &bytes,
                self.pc,
            )
        };
        #[cfg(feature = "mmu-flow-profile")]
        if result.is_err() {
            envelope.finish();
        }
        #[cfg(feature = "mmu-flow-profile")]
        let result_sample = KernelAccessSpan::new(Stage::Result);
        result.map_err(|fault| self.observe_host_memory_access_fault(address, fault))?;
        #[cfg(feature = "test-support")]
        self.observe_kernel_store(address, &bytes);
        #[cfg(feature = "mmu-flow-profile")]
        {
            drop(result_sample);
            super::mmu_flow_profile::kernel_access_succeeded();
        }
        Ok(())
    }

    /// Fetch with explicit attribution. A jump probe uses the uncommitted source
    /// PC; a sequential fetch uses the last committed instruction's source PC.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn fetch_instruction_at_bound(
        &self,
        scope: &super::host_mmu::HostInstructionAccessScope,
        target: u32,
        source: u32,
    ) -> super::memory_access::AccessOutcome<(u32, bool)> {
        use super::memory_access::AccessFault;
        if !scope.owns_binding_slot(&self.host_instruction_binding) {
            return Err(AccessFault::Terminal(host_fault_error(
                "bound Host fetch scope does not belong to this VM",
            )));
        }
        #[cfg(feature = "mmu-flow-profile")]
        {
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::Fetches);
            super::mmu_flow_profile::increment_by(super::mmu_flow_profile::Counter::ScalarBytes, 4);
        }
        let binding = self.host_instruction_binding.borrow();
        let binding = binding.as_ref().ok_or_else(|| {
            AccessFault::Terminal(host_fault_error(
                "bound Host fetch lost its instruction binding",
            ))
        })?;
        #[cfg(feature = "mmu-flow-profile")]
        {
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostRoutes);
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostBoundAccesses);
        }
        let bytes = super::host_mmu::publication::read_bound_fetch_in_scope::<4>(
            self.host_mmu_runtime.as_ref().expect("Host owner"),
            &self.memory_views,
            binding,
            scope,
            &self.host_instruction_binding,
            target,
            source,
        )
        .map_err(|fault| self.observe_host_memory_access_fault(target, fault))?;
        let word = u32::from_le_bytes(bytes);
        Ok(if word & 3 != 3 {
            (word & 0xffff, true)
        } else {
            (word, false)
        })
    }

    #[cfg_attr(
        all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"),
        inline(always)
    )]
    pub(crate) fn fetch_instruction_at(
        &self,
        target: u32,
        source: u32,
    ) -> super::memory_access::AccessOutcome<(u32, bool)> {
        #[cfg(feature = "mmu-flow-profile")]
        {
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::Fetches);
            super::mmu_flow_profile::increment_by(super::mmu_flow_profile::Counter::ScalarBytes, 4);
        }
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            let host_dispatch = self.uses_host_access_dispatch();
            if host_dispatch {
                #[cfg(feature = "mmu-flow-profile")]
                super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostRoutes);
                let binding_guard = self.host_instruction_binding.borrow();
                let Some(binding) = binding_guard.as_ref() else {
                    drop(binding_guard);
                    return self.fetch_instruction_at_host_unbound(target, source, host_dispatch);
                };
                #[cfg(feature = "mmu-flow-profile")]
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::HostBoundAccesses,
                );
                let bound_result = super::host_mmu::publication::read_bound::<4>(
                    self.host_mmu_runtime.as_ref().expect("Host owner"),
                    &self.memory_views,
                    binding,
                    target,
                    true,
                    source,
                );
                // Keep the successful word outside an Option<Result<...>>
                // closure: release builds otherwise copy the large fault
                // payload before checking the result, even on every success.
                // Fault observation may re-enter the VM, so release this
                // borrow before observing either result, as on the old path.
                drop(binding_guard);
                let bytes = bound_result
                    .map_err(|fault| self.observe_host_memory_access_fault(target, fault))?;
                let word = u32::from_le_bytes(bytes);
                return Ok(if word & 3 != 3 {
                    (word & 0xffff, true)
                } else {
                    (word, false)
                });
            }
            // A live lexical binding is the common HostLoop path. Keep the
            // dynamic publication lookup and legacy fallback out of that
            // instruction's stack frame without changing their routing rules.
            return self.fetch_instruction_at_host_unbound(target, source, host_dispatch);
        }
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        {
            use super::memory_access::AccessFault;
            #[cfg(feature = "mmu-flow-profile")]
            super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::SoftwareRoutes);
            let _ = source;
            if target == self.pc {
                return self.fetch_instruction().map_err(AccessFault::from_legacy);
            }
            Self::check_ialign32(target).map_err(AccessFault::from_legacy)?;
            let physical = self
                .translate_virtual_one(target, 4, MemoryAccess::Execute)
                .map_err(AccessFault::from_legacy)?;
            self.memory
                .load_instruction_word(physical)
                .map(|word| {
                    if word & 3 != 3 {
                        (word & 0xffff, true)
                    } else {
                        (word, false)
                    }
                })
                .map_err(AccessFault::from_legacy)
        }
    }

    /// Host-capable builds still need dynamic access at public/control-flow
    /// probes and the original Software/bootstrap fallback. These retain full
    /// validation, but must not enlarge every scope-bound instruction fetch.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[inline(never)]
    fn fetch_instruction_at_host_unbound(
        &self,
        target: u32,
        source: u32,
        host_dispatch: bool,
    ) -> super::memory_access::AccessOutcome<(u32, bool)> {
        if host_dispatch {
            if let Some(context) = self
                .host_access_context_for_instruction()
                .map_err(AccessFault::Terminal)?
            {
                #[cfg(feature = "mmu-flow-profile")]
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::HostDynamicAccesses,
                );
                let bytes = fetch_host_instruction(
                    self.host_mmu_runtime.as_ref().expect("Host owner"),
                    &self.memory_views,
                    context.with_source_pc(source),
                    target,
                )
                .map_err(|fault| self.observe_host_memory_access_fault(target, fault))?;
                let word = u32::from_le_bytes(bytes);
                return Ok(if word & 3 != 3 {
                    (word & 0xffff, true)
                } else {
                    (word, false)
                });
            }
        }
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::SoftwareRoutes);
        let _ = source;
        if target == self.pc {
            return self.fetch_instruction().map_err(AccessFault::from_legacy);
        }
        Self::check_ialign32(target).map_err(AccessFault::from_legacy)?;
        let physical = self
            .translate_virtual_one(target, 4, MemoryAccess::Execute)
            .map_err(AccessFault::from_legacy)?;
        self.memory
            .load_instruction_word(physical)
            .map(|word| {
                if word & 3 != 3 {
                    (word & 0xffff, true)
                } else {
                    (word, false)
                }
            })
            .map_err(AccessFault::from_legacy)
    }

    /// Fetch one instruction. One word load (RV32C still detected via low bits).
    #[inline(always)]
    pub fn fetch_instruction(&self) -> Result<(u32, bool), String> {
        self.ensure_memory_backend_ready()?;
        Self::check_ialign32(self.pc)?;
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let host_word = if self.uses_host_access_dispatch() {
            self.host_access_context()?
                .map(|context| {
                    fetch_host_instruction(
                        self.host_mmu_runtime
                            .as_ref()
                            .expect("Host access context requires its runtime"),
                        &self.memory_views,
                        context,
                        self.pc,
                    )
                    .map(u32::from_le_bytes)
                    .map_err(|fault| self.host_memory_access_error(self.pc, fault))
                })
                .transpose()?
        } else {
            None
        };
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        let host_word: Option<u32> = None;
        let word = if let Some(word) = host_word {
            word
        } else if self.private_state.is_none() {
            self.memory.load_instruction_word(self.pc)?
        } else {
            let physical = self.translate_virtual_one(self.pc, 4, MemoryAccess::Execute)?;
            self.memory.load_instruction_word(physical)?
        };
        if (word & 0x3) != 0x3 {
            Ok((word & 0xFFFF, true))
        } else {
            Ok((word, false))
        }
    }

    pub fn halt_pc(&self) -> u32 {
        self.memory.halt_pc()
    }

    /// The transaction's remaining balance, or `0` outside TxPlane.
    ///
    /// Read-only, and host-side: T1 §4.3 gives the guest kernel no balance
    /// snapshot and no query interface, so this exists for the host's report and for
    /// the waterline the ledger prices against.
    pub fn gas_left(&self) -> u64 {
        self.private_state
            .as_ref()
            .map_or(0, VmPrivateStateV1::gas_left)
    }

    /// Subtract what the ledger consumed while handling an effect request.
    ///
    /// Part of the HCALL branch, which §8 invariant 8 allows to move the balance: the
    /// effect HCALL is where the chain does its work, and the cursor it returns is a
    /// measurement of that work rather than a second balance. This applies equally to
    /// terminal, rejected and out-of-gas outcomes: rejection may keep the VM running,
    /// but it does not make completed ledger work free.
    pub(crate) fn settle_ledger_gas(&mut self, spent: u64) {
        if let Some(private) = self.private_state.as_mut() {
            private.settle(spent);
        }
    }

    /// Physically reclaim this VM and return it to its ledger.
    ///
    /// Which path applies is not the caller's choice: T4 §7.3 admits the
    /// effect-HCALL path only with the permit that call issued, and the direct path
    /// only for terminations that borrowed nothing. Keeping both pieces together here
    /// is what stops that decision from being made again at every call site.
    ///
    /// A VM that stopped without the kernel ending the transaction — a physical
    /// exception, a step limit — has told the ledger nothing yet, so this reports the
    /// fault first. The ledger may become `Reusable` only after all views, global
    /// bindings, spans and resident memory have been revoked and cleared.
    ///
    /// Begin and finish are independently retryable. In particular, the permit is
    /// borrowed for begin and remains in this state until finish succeeds.
    pub(crate) fn reclaim(&mut self) -> Result<(), String> {
        self.reclaim_before_finish(|| {})
    }

    /// Reclaim VMState while letting the owning machine clear its remaining
    /// transaction-private members before the ledger is marked reusable.
    ///
    /// `before_finish` runs exactly once, after guest capabilities/backing have
    /// been revoked and before `finish_vm_reclaim`. A finish retry does not replay
    /// it. Software uses its original completion boolean; Host keeps the finer
    /// borrow-closed and physical-complete phases required by fallible teardown.
    ///
    /// This is the AD-3 idempotent termination protocol applied at the VM
    /// boundary, in authority order:
    ///
    /// 1. close the ledger borrow window (`begin_*_reclaim`);
    /// 2. read the authoritative terminal class exactly once;
    /// 3. detach software pages, or revoke Host execution aliases and privately
    ///    export canonical pages (committable returns only);
    /// 4. destroy transaction-local mappings/bytes, then publish Host returns
    ///    or quarantine outstanding leases; no next lease sees an old alias;
    /// 5. reset machine-local executor state, then call `finish_vm_reclaim`.
    pub(crate) fn reclaim_before_finish(
        &mut self,
        before_finish: impl FnOnce(),
    ) -> Result<(), String> {
        self.reclaim_with_finish_guard(before_finish, || Ok(()))
    }

    /// Original Software-MMU reclaim sequence. This intentionally preserves the
    /// single `reclaim_started` transition and does not compile Host phase state
    /// into the Software-only VM layout or instruction loop.
    #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
    pub(crate) fn reclaim_with_finish_guard(
        &mut self,
        before_finish: impl FnOnce(),
        finish_guard: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let mut before_finish = Some(before_finish);
        if self.ledger.is_none() && self.reclaim_permit.is_some() {
            return Err("cannot reclaim a permitted VM without its ledger".to_string());
        }

        if !self.reclaim_started {
            let ended = self.termination.is_some();
            if let Some(ledger) = self.ledger.as_mut() {
                if !ended {
                    ledger.terminate_on_fault();
                }
                match self.reclaim_permit.as_ref() {
                    Some(permit) => ledger.begin_vm_reclaim(permit),
                    None => ledger.begin_direct_reclaim(),
                }
                .map_err(|fault| fault.0)?;
            }

            self.reclaim_owned_memory()?;
            self.reset_reclaimed_execution_state();
            self.reclaim_started = true;
            before_finish
                .take()
                .expect("whole-machine reclaim hook runs once")();
        }

        finish_guard()?;
        #[cfg(feature = "mmu-flow-profile")]
        let mut ledger_profile =
            super::mmu_flow_profile::begin(super::mmu_flow_profile::Phase::CleanupLedgerFinish);
        let ledger_finish = if let Some(ledger) = self.ledger.as_mut() {
            ledger.finish_vm_reclaim().map_err(|fault| fault.0)
        } else {
            Ok(())
        };
        #[cfg(feature = "mmu-flow-profile")]
        ledger_profile.finish(ledger_finish.is_ok());
        ledger_finish?;

        // Preserve the original Software-MMU commit point and retry marker.
        self.reclaim_permit = None;
        self.reclaim_started = false;
        self.termination = None;
        self.kernel_fail_stop = None;
        Ok(())
    }

    /// Host reclaim sequence. Fallible alias, mapping and canonical handoff
    /// work after accepted ledger begin requires a distinct borrow-closed phase.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn reclaim_with_finish_guard(
        &mut self,
        before_finish: impl FnOnce(),
        finish_guard: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let mut before_finish = Some(before_finish);
        if self.ledger.is_none() && self.reclaim_permit.is_some() {
            return Err("cannot reclaim a permitted VM without its ledger".to_string());
        }

        if self.reclaim_phase != ReclaimPhase::PhysicalComplete {
            if self.reclaim_phase == ReclaimPhase::Idle {
                let ended = self.termination.is_some();
                if let Some(ledger) = self.ledger.as_mut() {
                    if !ended {
                        ledger.terminate_on_fault();
                    }
                    match self.reclaim_permit.as_ref() {
                        Some(permit) => ledger.begin_vm_reclaim(permit),
                        None => ledger.begin_direct_reclaim(),
                    }
                    .map_err(|fault| fault.0)?;
                }
                self.reclaim_phase = ReclaimPhase::BorrowClosed;
            }

            self.reclaim_owned_memory()?;
            self.reset_reclaimed_execution_state();
            self.reclaim_phase = ReclaimPhase::PhysicalComplete;
            before_finish
                .take()
                .expect("whole-machine reclaim hook runs once")();
        }

        finish_guard()?;
        #[cfg(feature = "mmu-flow-profile")]
        let mut ledger_profile =
            super::mmu_flow_profile::begin(super::mmu_flow_profile::Phase::CleanupLedgerFinish);
        let ledger_finish = if let Some(ledger) = self.ledger.as_mut() {
            ledger.finish_vm_reclaim().map_err(|fault| fault.0)
        } else {
            Ok(())
        };
        #[cfg(feature = "mmu-flow-profile")]
        ledger_profile.finish(ledger_finish.is_ok());
        ledger_finish?;

        self.reclaim_permit = None;
        self.reclaim_phase = ReclaimPhase::Idle;
        self.termination = None;
        self.kernel_fail_stop = None;
        Ok(())
    }

    fn reclaim_owned_memory(&mut self) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.memory_backend_state() != MemoryBackendState::Software {
            // Capture failure before handoff revocation changes the runtime
            // label to Reclaimed. A retry after failed physical close also
            // discards its private material candidate here.
            let retain_materials = self.termination_is_committable()
                && self.memory_backend_state() != MemoryBackendState::HostFaulted;
            if !retain_materials
                && let Some(cache) = self
                    .host_mmu_runtime
                    .as_mut()
                    .and_then(|runtime| runtime.material_cache.as_mut())
            {
                cache.discard();
            }
            if self.pending_host_handoff.is_none()
                && let Some(store) = self.host_backing_store.clone()
                && let Some(runtime) = self.host_mmu_runtime.as_mut()
            {
                let committable = self
                    .termination
                    .as_ref()
                    .is_some_and(TransactionTerminationV1::committable)
                    && runtime.state() == MemoryBackendState::HostActive;
                if committable {
                    self.memory_views
                        .retire_remaining_backings(&mut self.memory)
                        .map_err(|error| {
                            runtime.quarantine();
                            host_fault_error(format!("terminal Host backing retirement: {error:?}"))
                        })?;
                }
                self.pending_host_handoff = Some(Box::new(
                    super::host_mmu::handoff::PendingHostHandoff::new(
                        store,
                        &self.memory_views,
                        committable,
                    )
                    .map_err(|error| {
                        runtime.quarantine();
                        host_fault_error(error)
                    })?,
                ));
            }
            if let Some(pending) = self.pending_host_handoff.as_mut()
                && let Some(runtime) = self.host_mmu_runtime.as_mut()
            {
                pending.export(runtime).map_err(host_fault_error)?;
            }
            // Exported payload stays private until ALL old aliases and offset
            // leases have closed. On failure both owners survive for retry.
            self.reclaim_physical_resources()
                .map_err(host_fault_error)?;
            if let Some(pending) = self.pending_host_handoff.as_mut() {
                #[cfg(feature = "mmu-flow-profile")]
                let mut publish_profile = super::mmu_flow_profile::begin(
                    super::mmu_flow_profile::Phase::CleanupPublishHandoff,
                );
                let publish = pending.publish_after_close().map_err(host_fault_error);
                #[cfg(feature = "mmu-flow-profile")]
                publish_profile.finish(publish.is_ok());
                publish?;
            }
            self.pending_host_handoff = None;
            return Ok(());
        }
        self.retire_suite5_terminal_backings()?;
        #[cfg(feature = "e07-lifetime-retain")]
        if let Some(store) = self.host_backing_store.clone() {
            let mut store = store.lock().map_err(|_| "G5 backing store poisoned")?;
            for (id, lease) in self.memory_views.lifetime_history_leases() {
                if self.termination_is_committable() {
                    store.discard_superseded_lease(lease)
                } else {
                    store.quarantine_leased(lease)
                }
                .map_err(|e| format!("G5 history lease disposition: {e}"))?;
                self.memory_views.lifetime_settled(id);
            }
        }
        self.dispose_slot_backings(self.termination_is_committable());
        self.reclaim_physical_resources()
    }

    /// AD-3 step 2: the authoritative terminal class's committability decides the
    /// backing disposition. No termination (e.g. a host-fault abandon) is treated
    /// as non-committable so a later transaction can never observe partial bytes.
    fn termination_is_committable(&self) -> bool {
        self.termination
            .as_ref()
            .is_some_and(TransactionTerminationV1::committable)
    }

    fn retire_suite5_terminal_backings(&mut self) -> Result<(), String> {
        if self
            .execution_profile
            .as_ref()
            .is_some_and(|profile| txplane_abi::suite::stable_v1::accepts_suite(profile.suite_id))
        {
            self.memory_views
                .retire_remaining_backings(&mut self.memory)
                .map_err(|error| format!("terminal backing retirement: {error:?}"))?;
        }
        Ok(())
    }

    /// AD-3 step 3: move eligible slot backings out of transaction-local ownership
    /// into the factory store.
    ///
    /// A committable transaction retires resident backings for reuse; any other
    /// termination makes reused pages impossible to avoid leaking its bytes. This
    /// is the single disposition point the arena/lease boundary plugs into: every
    /// retired backing's slot-private bytes are detached from [`Self::memory`] in
    /// canonical order and handed to the store, then retired for reuse or
    /// quarantined, before the physical phase zeroes whatever remains.
    fn dispose_slot_backings(&mut self, committable: bool) {
        let Some(store_arc) = self.host_backing_store.clone() else {
            // A bare VM without a factory-issued store is transaction-local only.
            return;
        };

        // Collect the detach facts, then move every slot-private byte out of
        // `GuestMemory` in canonical order *before* taking the store lock. Page
        // extraction is byte work (AD-5) and must not run under the global
        // metadata lock; the snapshots already carry store-side coordinates, so
        // the locked phase only performs metadata + box handoff.
        let snapshots: Vec<RetiredBackingStoreSnapshot> = self
            .memory_views
            .retired_backing_owners()
            .into_iter()
            .filter_map(|owner| self.memory_views.retired_backing_store_snapshot(owner).ok())
            .collect();
        if snapshots.is_empty() {
            return;
        }

        // Detach bytes without holding the store's metadata lock, splitting off any
        // backing that crossed states unexpectedly (a missing page) so it can be
        // quarantined instead of half-published.
        let mut prepared: Vec<(
            RetiredBackingStoreSnapshot,
            Vec<Box<[u8; BACKING_PAGE_SIZE]>>,
        )> = Vec::with_capacity(snapshots.len());
        let mut incomplete: Vec<RetiredBackingStoreSnapshot> = Vec::new();
        for snapshot in snapshots {
            let mut pages = Vec::with_capacity(snapshot.canonical_page_order.len());
            let mut complete = true;
            for abs_page in &snapshot.canonical_page_order {
                match self.memory.release_page(*abs_page) {
                    Some(page) => pages.push(page),
                    None => {
                        complete = false;
                        break;
                    }
                }
            }
            if complete {
                prepared.push((snapshot, pages));
            } else {
                incomplete.push(snapshot);
            }
        }

        let mut store = store_arc
            .lock()
            .expect("factory backing store is not poisoned");

        // A half-detached backing can never be re-addressable: quarantine any
        // outstanding lease so a later transaction cannot observe partial bytes.
        for snapshot in incomplete {
            if let Some(lease) = snapshot.store_lease {
                if let Err(error) = store.quarantine_leased(lease) {
                    eprintln!(
                        "STORE-ERROR: disposition failed to quarantine incomplete backing; lease {:?} remains active: {error}",
                        lease
                    );
                }
            }
        }

        for (snapshot, pages) in prepared {
            match (snapshot.store_backing_id, snapshot.store_lease) {
                (Some(id), Some(lease)) => {
                    // Re-attach the bytes of a backing leased from the pool, then
                    // park it (committable) or drop it (any other termination).
                    match store.attach_pages(id, pages) {
                        Ok(()) if committable => {
                            if let Err(error) =
                                store.retire_leased(lease, &snapshot.frozen_by_member)
                            {
                                eprintln!(
                                    "STORE-ERROR: re-attached backing {:?} could not be retired (lease {:?}): {error}",
                                    id, lease
                                );
                            }
                        }
                        Ok(()) => {
                            if let Err(error) = store.quarantine_leased(lease) {
                                eprintln!(
                                    "STORE-ERROR: non-committable re-attached backing {:?} could not be quarantined (lease {:?}): {error}",
                                    id, lease
                                );
                            }
                        }
                        Err(error) => {
                            eprintln!(
                                "STORE-ERROR: re-attached pages for backing {:?} could not be attached (lease {:?}); quarantining: {error}",
                                id, lease
                            );
                            let _ = store.quarantine_leased(lease);
                        }
                    }
                }
                _ => {
                    // First-time detach of a cold-built backing. Only a committable
                    // transaction publishes it into the pool; a non-committable one
                    // leaves nothing there and drops the detached bytes. The bytes
                    // already belong to the caller, so `publish_with_pages` avoids a
                    // zero-initialized arena allocation under the lock (AD-5).
                    if !committable {
                        continue;
                    }
                    match store.publish_with_pages(
                        snapshot.domain_load_key,
                        snapshot.member_count,
                        pages,
                    ) {
                        Ok(id) => {
                            if let Err(error) = store.retire(id, &snapshot.frozen_by_member) {
                                eprintln!(
                                    "STORE-ERROR: newly published backing {:?} could not be retired; it remains active without a lease: {error}",
                                    id
                                );
                            }
                        }
                        Err(error) => {
                            eprintln!(
                                "STORE-ERROR: first-time backing could not be published under key {:?}; bytes dropped: {error}",
                                snapshot.domain_load_key
                            );
                        }
                    }
                }
            }
        }
    }

    /// Host pressure eviction is a logical + canonical transaction, not a
    /// direct mutation of the live span table. RETIRE alone retains its pages.
    pub fn evict_retired_backing(&mut self, owner_slot: u32) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.requires_host_memory_routing() {
            if self.memory_backend_state() != MemoryBackendState::HostActive {
                return Err(self.host_routing_fault("eviction requires an active Host owner"));
            }
            let mut transaction = super::memory_txn::MemoryTransaction::begin(&self.memory_views);
            transaction.evict_retired_backing(owner_slot)?;
            let runtime = self
                .host_mmu_runtime
                .as_mut()
                .expect("active owner checked");
            let candidate = runtime
                .prepare_transaction(transaction, &mut self.memory_views, &self.memory, None)
                .map_err(|error| {
                    runtime.quarantine();
                    host_fault_error(error)
                })?;
            return runtime.install(candidate).map_err(|error| {
                runtime.quarantine();
                host_fault_error(error.to_string())
            });
        }
        self.memory_views
            .evict_retired_backing(owner_slot)
            .map_err(|error| format!("evict retired backing: {error:?}"))
    }

    /// AD-3 step 4: revoke views/DTLB and clear only the remaining
    /// transaction-local/kernel/object memory.
    fn reclaim_physical_resources(&mut self) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let retain_host_materials = self.termination_is_committable();
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if let Some(runtime) = self.host_mmu_runtime.as_mut() {
            if (!retain_host_materials || runtime.state() == MemoryBackendState::HostFaulted)
                && let Some(cache) = runtime.material_cache.as_mut()
            {
                cache.discard();
            }
            #[cfg(feature = "mmu-flow-profile")]
            let mut runtime_profile = super::mmu_flow_profile::begin(
                super::mmu_flow_profile::Phase::CleanupRuntimeReclaim,
            );
            let reclaim = runtime
                .reclaim()
                .map_err(|error| format!("Host-MMU reclaim failed: {error}"));
            #[cfg(feature = "mmu-flow-profile")]
            runtime_profile.finish(reclaim.is_ok());
            reclaim?;
            if let Some(cache) = runtime.material_cache.as_mut() {
                cache.finish_close()?;
            }
            self.host_material_cache = runtime.material_cache.take();
        }
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            // Dropping the canonical owner releases maintenance aliases before
            // page leases; every recyclable offset is cleared by the lease drop.
            if self.host_mmu_runtime.is_some() {
                self.host_mmu_absent_state = MemoryBackendState::HostReclaimed;
            }
            self.host_mmu_runtime = None;
            self.host_control_region = None;
        }
        #[cfg(feature = "mmu-flow-profile")]
        let mut memory_profile =
            super::mmu_flow_profile::begin(super::mmu_flow_profile::Phase::CleanupMemoryViews);
        self.memory_views.reclaim_all();
        self.memory.reclaim();
        #[cfg(feature = "mmu-flow-profile")]
        memory_profile.finish(true);
        Ok(())
    }

    /// Clear execution-private state before the ledger can become reusable.
    /// `termination` remains as the diagnostic for a failed finish and is removed
    /// only at the successful finish commit point.
    fn reset_reclaimed_execution_state(&mut self) {
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("reclaim.reset.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        let _stage = super::workload_stage::span("vm.reclaim_reset");
        self.pc = 0;
        self.registers = [0; 32];
        self.exit_code = None;
        self.guest_termination = None;
        self.csrs = CsrFile::new();
        self.domain_images = DomainImageCache::default();
        self.effect_contract_domains.clear();
        self.execution_profile = None;
        self.imported_object_handles.clear();
        self.preserve_guest_sp = false;
        self.private_state = None;
        for entry in &self.translation_cache {
            entry.set(None);
        }
        self.write_permit_cache = None;
        self.user_kcalls = 0;
        self.cross_domain_calls = 0;
        self.kcall_request_hooks.clear();
        self.security_module_cfi = SecurityModuleCfi::default();
        #[cfg(feature = "workload-measurement")]
        {
            self.workload_observation = None;
        }
    }

    pub(crate) fn release_reclaimed_session(&mut self) -> Result<(), String> {
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        let reclaim_in_progress = self.reclaim_started;
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let reclaim_in_progress = self.reclaim_phase != ReclaimPhase::Idle;
        if reclaim_in_progress
            || self.reclaim_permit.is_some()
            || self.termination.is_some()
            || self.private_state.is_some()
            || self.pc != 0
            || {
                #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
                {
                    self.host_mmu_runtime.is_some()
                        || self.host_control_region.is_some()
                        || self.pending_host_handoff.is_some()
                }
                #[cfg(not(all(
                    feature = "host-mmu",
                    target_os = "linux",
                    target_arch = "x86_64"
                )))]
                {
                    false
                }
            }
        {
            return Err("cannot recycle a live or incompletely reclaimed session".into());
        }
        self.ledger = None;
        self.host_backing_store = None;
        #[cfg(feature = "test-support")]
        {
            self.test_support = None;
        }
        Ok(())
    }

    /// Read actual post-reclaim authority/container state. Retained immutable
    /// factory caches are outside this scope; this does not scan physical RAM.
    #[cfg(feature = "workload-measurement")]
    pub fn e06_reset_counts(&self) -> super::workload_observation::reset::Counts {
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        let reclaim_in_progress = self.reclaim_started;
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let reclaim_in_progress = self.reclaim_phase != ReclaimPhase::Idle;
        let mut counts = self.memory_views.diagnostic_live_counts();
        #[cfg(all(
            any(feature = "e07-lifetime-retain", feature = "e07-lifetime-reclaim"),
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        counts.push((
            "g5_store_active_lease",
            u64::from(self.host_backing_store.as_ref().is_some_and(|store| {
                store
                    .lock()
                    .expect("factory store not poisoned")
                    .has_any_lease()
            })),
        ));
        #[cfg(all(
            any(feature = "e07-lifetime-retain", feature = "e07-lifetime-reclaim"),
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        counts.push((
            "g5_retired_resident_bytes",
            u64::from(self.memory_views.retired_resident_bytes()),
        ));
        counts.extend([
            ("pc", u64::from(self.pc)),
            (
                "registers",
                self.registers.iter().filter(|r| **r != 0).count() as u64,
            ),
            ("private_state", u64::from(self.private_state.is_some())),
            ("profile", u64::from(self.execution_profile.is_some())),
            ("object_handles", self.imported_object_handles.len() as u64),
            (
                "contract_domains",
                self.effect_contract_domains.len() as u64,
            ),
            (
                "translation_cache",
                self.translation_cache
                    .iter()
                    .filter(|e| e.get().is_some())
                    .count() as u64,
            ),
            ("write_permit", u64::from(self.write_permit_cache.is_some())),
            ("termination", u64::from(self.termination.is_some())),
            ("reclaim_started", u64::from(reclaim_in_progress)),
            ("reclaim_permit", u64::from(self.reclaim_permit.is_some())),
        ]);
        #[cfg(feature = "e06-transport")]
        counts.push((
            "transport_regions",
            self.memory.transport.regions.len() as u64,
        ));
        counts
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn observe_reclaimed(&self, views: &[u32]) {
        if let Some(context) = self.test_support()
            && context.functional_enabled()
        {
            let mut event = context.event(TxPlaneObservationKind::Reclaimed);
            event.object_ids = views.to_vec();
            event.write_bits = views
                .iter()
                .map(|id| !self.memory_views.contains_view(*id))
                .collect();
            event.reset_counts = self.memory_views.diagnostic_live_counts();
            event.reset_counts.extend([
                (
                    "resident_nonzero_bytes",
                    self.memory.diagnostic_nonzero_bytes(),
                ),
                ("pc", u64::from(self.pc)),
                (
                    "registers",
                    self.registers.iter().filter(|r| **r != 0).count() as u64,
                ),
                ("private_state", u64::from(self.private_state.is_some())),
                ("profile", u64::from(self.execution_profile.is_some())),
                ("object_handles", self.imported_object_handles.len() as u64),
                (
                    "contract_domains",
                    self.effect_contract_domains.len() as u64,
                ),
                (
                    "translation_cache",
                    self.translation_cache
                        .iter()
                        .filter(|e| e.get().is_some())
                        .count() as u64,
                ),
                ("write_permit", u64::from(self.write_permit_cache.is_some())),
                ("termination", u64::from(self.termination.is_some())),
            ]);
            context.record(event);
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn prepare_reclaimed_host_engine(&mut self) -> Result<(), String> {
        if self.memory_backend_state() != MemoryBackendState::HostReclaimed
            || self.ledger.is_some()
            || self.host_backing_store.is_some()
        {
            return Err(host_fault_error(
                "Host pool reuse requires a released session",
            ));
        }
        self.release_reclaimed_session()?;
        let mut next = Self::new(self.memory_size);
        next.host_material_cache = self.host_material_cache.take();
        let result = next.initialize_host_mmu_runtime();
        // On allocation failure `next` stays HostFaulted, never Software.
        *self = next;
        result
    }

    /// Capture one USER output range for the Stable test observer.
    ///
    /// This deliberately does not consult `GuestMemory` when Host-MMU is
    /// active: that container is a compatibility shadow, while the canonical
    /// Host pages and RuntimeOnly write evidence are authoritative.  The
    /// observer remains read-only and uses the same frozen USER view/epoch and
    /// publication checks as a real Host range read.
    #[cfg(feature = "test-support")]
    pub(crate) fn observe_user_output_snapshot(
        &self,
        view: u32,
        address: u32,
        len: u32,
    ) -> Result<(Vec<u8>, Vec<u32>), String> {
        self.ensure_memory_backend_ready()?;
        let metadata = self
            .memory_views
            .resolve_view(view)
            .ok_or("output observation view is not live")?;
        self.memory_views
            .validate_user_range(view, address, len, AccessKind::Read)
            .map_err(|error| format!("invalid user output observation: {error:?}"))?;
        let segments = self
            .memory_views
            .translate_user(view, address, len, AccessKind::Read)
            .map_err(|error| format!("invalid user output observation: {error:?}"))?;
        let mut observed_pages = Vec::new();
        for (physical, size) in &segments {
            for page in physical / GuestMemory::PAGE_SIZE as u32
                ..=(physical + size - 1) / GuestMemory::PAGE_SIZE as u32
            {
                if !observed_pages.contains(&page) {
                    observed_pages.push(page);
                }
            }
        }
        let dirty_pages = self
            .memory_views
            .dirty_backend_pages(metadata.owner_slot, &self.memory)
            .into_iter()
            .filter(|page| observed_pages.contains(page))
            .collect();

        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.uses_host_access_dispatch() {
            // Observation can run while KERNEL is changing a suspended view.
            // Read its currently authorized canonical bytes without selecting
            // an old D/F window or granting USER access before convergence.
            let bytes = self
                .read_view_material(ledger_interface::Borrow {
                    view,
                    address,
                    length: len,
                })
                .map_err(|error| format!("Host-MMU output observation failed: {error:?}"))?;
            return Ok((bytes, dirty_pages));
        }

        let mut bytes = Vec::with_capacity(len as usize);
        for (physical, size) in segments {
            bytes.extend(self.memory.read_bytes(physical, size as usize)?);
        }
        Ok((bytes, dirty_pages))
    }

    pub(crate) fn borrow_user_output(
        &self,
        view: u32,
        address: u32,
        capacity: u32,
    ) -> Result<UserOutputLease, String> {
        self.ensure_memory_backend_ready()?;
        let metadata = self
            .memory_views
            .resolve_view(view)
            .ok_or("output view is not live")?;
        if self
            .private_state
            .as_ref()
            .is_none_or(|s| s.active_memory_view() != view)
            || self.memory_views.active_backing_owner(view).ok() != Some(metadata.owner_slot)
        {
            return Err("output is not owned by the active user view".into());
        }
        self.memory_views
            .validate_user_range(view, address, capacity, AccessKind::Write)
            .map_err(|e| format!("invalid user output: {e:?}"))?;
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let host = if let Some(runtime) = self.host_mmu_runtime.as_ref() {
            Some(
                lease_user_output(
                    runtime,
                    &self.memory_views,
                    HostAccessContext::User {
                        publication_id: runtime.publication_id(),
                        view_id: view,
                        execution_epoch: metadata.execution_epoch,
                        canonical_generation: runtime.canonical().generation(),
                        source_guest_pc: self.pc,
                    },
                    address,
                    capacity,
                )
                .map_err(|error| format!("Host-MMU direct output lease failed: {error:?}"))?,
            )
        } else {
            None
        };
        Ok(UserOutputLease {
            view,
            epoch: metadata.execution_epoch,
            address,
            capacity,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            host,
        })
    }

    pub(crate) fn write_user_output(
        &mut self,
        lease: UserOutputLease,
        bytes: &[u8],
    ) -> Result<(), String> {
        let current = self.borrow_user_output(lease.view, lease.address, lease.capacity)?;
        if current.epoch != lease.epoch || bytes.len() > lease.capacity as usize {
            return Err("stale generation or oversized direct output".into());
        }
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            if current.host.is_some() != lease.host.is_some() {
                return Err("direct output backend changed while its lease was live".into());
            }
            if let Some(host) = lease.host {
                let runtime = self
                    .host_mmu_runtime
                    .as_mut()
                    .ok_or("Host-MMU runtime disappeared while output was leased")?;
                return write_host_user_output(runtime, &mut self.memory_views, host, bytes)
                    .map_err(|error| format!("Host-MMU direct output failed: {error:?}"));
            }
        }
        self.write_virtual_bytes(lease.address, bytes)
    }

    #[cfg_attr(feature = "e06-sparse", track_caller)]
    fn read_virtual_bytes(
        &self,
        address: u32,
        len: u32,
        access: MemoryAccess,
    ) -> Result<Vec<u8>, String> {
        #[cfg(feature = "e06-sparse")]
        let _read = super::e06_sparse::host_span(
            "VMState::read_virtual_bytes",
            address,
            len,
            self.memory_views.access_revision(),
        );
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.uses_host_access_dispatch() {
            if let Some(context) = self.host_access_context()? {
                if access == MemoryAccess::Execute {
                    return Err("Host-MMU range reads do not accept Execute access".into());
                }
                return read_host_bytes(
                    self.host_mmu_runtime
                        .as_ref()
                        .expect("Host access context requires its runtime"),
                    &self.memory_views,
                    context,
                    address,
                    len as usize,
                )
                .map_err(|fault| self.host_memory_access_error(address, fault));
            }
        }
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::RangeSlowPaths);
        let segments = self.translate_virtual_range(address, len, access)?;
        let mut bytes = Vec::with_capacity(len as usize);
        for (physical, segment_len) in segments {
            #[cfg(feature = "e06-sparse")]
            let mut copies = super::e06_sparse::host_span(
                "GuestMemory segment read",
                physical,
                segment_len,
                self.memory_views.access_revision(),
            );
            for offset in 0..segment_len {
                bytes.push(self.memory.load_byte(physical + offset)?);
            }
            #[cfg(feature = "e06-sparse")]
            copies.completed(segment_len);
        }
        Ok(bytes)
    }

    fn write_virtual_bytes(&mut self, address: u32, data: &[u8]) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if self.uses_host_access_dispatch() {
            if let Some(context) = self.host_access_context()? {
                return write_host_bytes(
                    self.host_mmu_runtime
                        .as_mut()
                        .expect("Host access context requires its runtime"),
                    &mut self.memory_views,
                    context,
                    address,
                    data,
                )
                .map_err(|fault| self.host_memory_access_error(address, fault));
            }
        }
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::RangeSlowPaths);
        let len = u32::try_from(data.len())
            .map_err(|_| "virtual write length exceeds RV32 address space".to_string())?;
        let segments = self.translate_virtual_range(address, len, MemoryAccess::Write)?;
        let view_id = self
            .private_state
            .as_ref()
            .map(VmPrivateStateV1::active_memory_view)
            .expect("write_virtual_bytes only runs with private state");

        // Resolve every permit before mutating memory. This makes a rejected
        // view/owner classification atomic: neither bytes nor evidence change.
        let mut permits = Vec::new();
        for &(physical, segment_len) in &segments {
            self.memory.writable_range(physical, segment_len as usize)?;
            if segment_len == 0 {
                continue;
            }
            let first_page = physical / GuestMemory::PAGE_SIZE as u32;
            let last_page = (physical + segment_len - 1) / GuestMemory::PAGE_SIZE as u32;
            for backend_page in first_page..=last_page {
                let permit = self
                    .memory_views
                    .write_permit(view_id, backend_page)
                    .map_err(|error| format!("resolve write permit: {error:?}"))?;
                permits.push(permit);
            }
        }

        let mut cursor = 0usize;
        for (physical, segment_len) in segments {
            if segment_len == 0 {
                continue;
            }
            let end = cursor + segment_len as usize;
            self.memory.write_bytes(physical, &data[cursor..end])?;
            cursor = end;
        }
        // A successful Execution write records its evidence through the shared
        // AD-9 post-store hook, keyed by the backend page actually written.
        for permit in &permits {
            self.memory_views
                .record_write_evidence(permit, WriteIntent::Execution)
                .map_err(|error| format!("record write evidence: {error:?}"))?;
        }
        Ok(())
    }

    fn write_virtual_one<const N: usize>(
        &mut self,
        physical: u32,
        data: &[u8; N],
    ) -> Result<(), String> {
        let view_id = self
            .private_state
            .as_ref()
            .map(VmPrivateStateV1::active_memory_view)
            .expect("write_virtual_one only runs with private state");
        let len = u32::try_from(data.len())
            .map_err(|_| "virtual write length exceeds RV32 address space".to_string())?;
        let first_page = physical / GuestMemory::PAGE_SIZE as u32;
        let last_page = (physical + len - 1) / GuestMemory::PAGE_SIZE as u32;
        debug_assert_eq!(first_page, last_page);
        let access_revision = self.memory_views.access_revision();
        let execution_epoch = self.memory_views.current_execution_epoch();
        let cached = self.write_permit_cache.as_ref().is_some_and(|entry| {
            entry.execution_epoch == execution_epoch
                && entry.access_revision == access_revision
                && entry.permit.view_id() == view_id
                && entry.permit.backend_page() == first_page
        });
        if !cached {
            let permit = self
                .memory_views
                .write_permit(view_id, first_page)
                .map_err(|error| format!("resolve write permit: {error:?}"))?;
            self.write_permit_cache = Some(WritePermitCacheEntry {
                permit,
                execution_epoch,
                access_revision,
            });
        }
        // Borrow the validated record in place. The physical byte store cannot
        // mutate table authority or this cache, so a hit need not copy it.
        let permit = &self
            .write_permit_cache
            .as_ref()
            .expect("write permit was resolved above")
            .permit;
        // Scalar stores have a fixed width. Use the existing checked backend
        // stores instead of the general cross-page byte-copy loop. Permission
        // resolution and post-store evidence remain shared and unchanged.
        match N {
            1 => self.memory.store_byte(physical, data[0])?,
            2 => self
                .memory
                .store_halfword(physical, u16::from_le_bytes([data[0], data[1]]))?,
            4 => self.memory.store_word(
                physical,
                u32::from_le_bytes([data[0], data[1], data[2], data[3]]),
            )?,
            _ => self.memory.write_bytes(physical, data)?,
        }
        // Software already validated this permit against both the execution
        // epoch and access revision above. A scalar byte store cannot mutate
        // table authority, so do not reconstruct the permit after every store.
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        let evidence = self
            .memory_views
            .record_software_write_evidence_at_revision(permit, access_revision);
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        let evidence = self
            .memory_views
            .record_write_evidence(permit, WriteIntent::Execution);
        evidence.map_err(|error| format!("record write evidence: {error:?}"))?;
        Ok(())
    }

    /// Resolve a guest range to backend addresses under the current trust mode.
    ///
    /// USER accesses need a `PAGE_U` projection in the active view. KERNEL data
    /// accesses answer from the `GlobalMap`, so the kernel can reach every live
    /// slot page; KERNEL fetches additionally require an immutable page the host
    /// loader explicitly classified as kernel code, so an unprojected USER or
    /// object RX page can never become privileged code by absence alone.
    fn translate_virtual_range(
        &self,
        address: u32,
        len: u32,
        access: MemoryAccess,
    ) -> Result<Vec<(u32, u32)>, String> {
        let private = self
            .private_state
            .as_ref()
            .ok_or_else(|| "TxPlane private state is not installed".to_string())?;
        let kind = match access {
            MemoryAccess::Execute => AccessKind::Execute,
            MemoryAccess::Read => AccessKind::Read,
            MemoryAccess::Write => AccessKind::Write,
        };
        let view_id = private.active_memory_view();

        let result = match (private.mode(), access) {
            (ExecutionMode::User, _) => self
                .memory_views
                .translate_user(view_id, address, len, kind),
            (ExecutionMode::Kernel, MemoryAccess::Execute) => {
                self.memory_views.translate_kernel_code(address, len)
            }
            (ExecutionMode::Kernel, MemoryAccess::Read | MemoryAccess::Write) => {
                self.memory_views.translate_kernel(address, len, kind)
            }
        };
        result.map_err(|error| self.memory_view_error(address, len, access, error))
    }

    fn translate_virtual_one(
        &self,
        address: u32,
        len: u32,
        access: MemoryAccess,
    ) -> Result<u32, String> {
        self.translate_virtual_one_raw(address, len, access)
            .map_err(|error| self.memory_view_error(address, len, access, error))
    }

    #[inline(always)]
    fn translate_virtual_one_raw(
        &self,
        address: u32,
        len: u32,
        access: MemoryAccess,
    ) -> Result<u32, MemoryViewError> {
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::SoftwareTranslations);
        let private = self
            .private_state
            .as_ref()
            .ok_or(MemoryViewError::InvalidRequest)?;
        let end = address
            .checked_add(len)
            .ok_or(MemoryViewError::InvalidRange)?;
        let last = end.checked_sub(1).ok_or(MemoryViewError::InvalidRange)?;
        let virtual_page = address / GuestMemory::PAGE_SIZE as u32;
        if virtual_page != last / GuestMemory::PAGE_SIZE as u32 {
            return Err(MemoryViewError::InvalidRange);
        }
        let offset = address % GuestMemory::PAGE_SIZE as u32;
        let mode = private.mode();
        let view_id = private.active_memory_view();
        let execution_epoch = self.memory_views.current_execution_epoch();
        // Probe only one entry, without scanning or copying the other caches.
        let cache = &self.translation_cache[access.cache_index(virtual_page)];
        if let Some(entry) = cache.get()
            && entry.mode == mode
            && entry.view_id == view_id
            && entry.access == access
            && entry.virtual_page == virtual_page
            && entry.execution_epoch == execution_epoch
            && entry.access_revision == self.memory_views.access_revision()
        {
            #[cfg(feature = "mmu-flow-profile")]
            super::mmu_flow_profile::increment(
                super::mmu_flow_profile::Counter::TranslationCacheHits,
            );
            // The cache is private and only populated from a successful u32
            // translation below. Its aligned base and this page-local offset
            // have disjoint bits, so composing them cannot overflow.
            let physical = entry.physical_page_base | offset;
            #[cfg(feature = "workload-measurement")]
            self.observe_stage_translation(true, u64::from(len), true);
            return Ok(physical);
        }
        self.translate_virtual_one_uncached(address, len, access)
    }

    // Keep table traversal and cache publication out of the common hit path.
    // The caller still checks range, mode, view, epoch and access revision on
    // every hit; a miss goes through the original authoritative translation.
    #[inline(never)]
    fn translate_virtual_one_uncached(
        &self,
        address: u32,
        len: u32,
        access: MemoryAccess,
    ) -> Result<u32, MemoryViewError> {
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(
            super::mmu_flow_profile::Counter::TranslationCacheMisses,
        );
        let private = self
            .private_state
            .as_ref()
            .ok_or(MemoryViewError::InvalidRequest)?;
        let mode = private.mode();
        let view_id = private.active_memory_view();
        let kind = match access {
            MemoryAccess::Execute => AccessKind::Execute,
            MemoryAccess::Read => AccessKind::Read,
            MemoryAccess::Write => AccessKind::Write,
        };

        let result = match (mode, access) {
            (ExecutionMode::User, _) => self
                .memory_views
                .translate_user_one(view_id, address, len, kind),
            (ExecutionMode::Kernel, MemoryAccess::Execute) => {
                self.memory_views.translate_kernel_code_one(address, len)
            }
            (ExecutionMode::Kernel, MemoryAccess::Read | MemoryAccess::Write) => {
                self.memory_views.translate_kernel_one(address, len, kind)
            }
        };
        if let Ok(physical) = result {
            let virtual_page = address / GuestMemory::PAGE_SIZE as u32;
            self.translation_cache[access.cache_index(virtual_page)].set(Some(
                TranslationCacheEntry {
                    mode,
                    view_id,
                    access,
                    virtual_page,
                    physical_page_base: physical & !(GuestMemory::PAGE_SIZE as u32 - 1),
                    execution_epoch: self.memory_views.current_execution_epoch(),
                    access_revision: self.memory_views.access_revision(),
                },
            ));
        }
        #[cfg(feature = "workload-measurement")]
        self.observe_stage_translation(false, u64::from(len), result.is_ok());
        result
    }

    fn memory_view_error(
        &self,
        address: u32,
        len: u32,
        access: MemoryAccess,
        error: MemoryViewError,
    ) -> String {
        let view_id = self
            .private_state
            .as_ref()
            .map(VmPrivateStateV1::active_memory_view)
            .unwrap_or_default();
        self.observe_memory_access_fault(address);
        memory_view_error(view_id, address, len, access, error)
    }

    /// Preserve one backend-neutral observation for every logical guest-memory
    /// rejection.  The software path reaches this through `memory_view_error`;
    /// Host-MMU reaches it before the structured `AccessFault` becomes the
    /// established string/trap boundary.  Terminal Host/Kernel faults are not
    /// observations of a denied guest mapping and deliberately skip it.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn host_memory_access_error(&self, address: u32, fault: AccessFault) -> String {
        self.observe_host_memory_access_fault(address, fault)
            .into_detail()
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn observe_host_memory_access_fault(&self, address: u32, fault: AccessFault) -> AccessFault {
        #[cfg(feature = "test-support")]
        if fault.is_terminal() {
            if let Some(context) = self.test_support.as_ref() {
                let mut event = context.event(TxPlaneObservationKind::TrustedMemoryAccessFault);
                event.pc = Some(self.pc);
                event.fault_address = Some(address);
                event.mode = self.private_state.as_ref().map(|s| match s.mode() {
                    ExecutionMode::Kernel => DiagnosticExecutionMode::Kernel,
                    ExecutionMode::User => DiagnosticExecutionMode::User,
                });
                context.record(event);
            }
        }
        if !fault.is_terminal() {
            self.observe_memory_access_fault(address);
        }
        fault
    }

    fn observe_memory_access_fault(&self, address: u32) {
        #[cfg(not(feature = "test-support"))]
        let _ = address;
        #[cfg(feature = "test-support")]
        if let Some(context) = self.test_support.as_ref() {
            let view_id = self
                .private_state
                .as_ref()
                .map(VmPrivateStateV1::active_memory_view)
                .unwrap_or_default();
            let mut event = context.event(TxPlaneObservationKind::MemoryAccessFault);
            event.pc = Some(self.pc);
            event.fault_address = Some(address);
            if let Some(private) = self.private_state.as_ref() {
                event.mode = Some(match private.mode() {
                    ExecutionMode::User => DiagnosticExecutionMode::User,
                    ExecutionMode::Kernel => DiagnosticExecutionMode::Kernel,
                });
                event.memory_view = Some(view_id);
                if let Some(metadata) = self.memory_views.resolve_view(view_id) {
                    event.owner_slot = Some(metadata.owner_slot);
                    event.generation = Some(metadata.execution_epoch);
                }
            }
            if let Some((source_view, metadata)) =
                self.memory_views.diagnostic_view_for_address(address)
            {
                event.fault_address_view = Some(source_view);
                event.fault_address_owner_slot = Some(metadata.owner_slot);
            }
            context.record(event);
        }
    }

    #[cfg(feature = "test-support")]
    fn observe_object_word_access(&self, address: u32, physical: u32, write: bool, value: u32) {
        let (Some(context), Some(private)) =
            (self.test_support.as_ref(), self.private_state.as_ref())
        else {
            return;
        };
        if private.mode() != ExecutionMode::User {
            return;
        }
        let Some(object) = self
            .memory_views
            .diagnostic_object_handle(physical / super::memory_view::MEMORY_PAGE_SIZE)
        else {
            return;
        };
        let view = private.active_memory_view();
        let Some(metadata) = self.memory_views.resolve_view(view) else {
            return;
        };
        let mut event = context.event(if write {
            TxPlaneObservationKind::ObjectStore
        } else {
            TxPlaneObservationKind::ObjectLoad
        });
        event.mode = Some(DiagnosticExecutionMode::User);
        event.pc = Some(self.pc);
        event.memory_view = Some(view);
        event.owner_slot = Some(metadata.owner_slot);
        event.generation = Some(metadata.execution_epoch);
        event.access_address = Some(address);
        event.output_bytes = value.to_le_bytes().to_vec();
        event.object_ids.push(object);
        context.record_object_access(event);
    }

    /// Write bytes through a `GlobalMap` binding without consulting any view.
    ///
    /// This is the interpreter's private channel for pages the kernel may only
    /// read, such as the control page that carries `TrapRecordV1`.
    pub(crate) fn write_backend_bytes(&mut self, address: u32, data: &[u8]) -> Result<(), String> {
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        self.ensure_host_owner_usable()?;
        let len = u32::try_from(data.len())
            .map_err(|_| "backend write length exceeds RV32 address space".to_string())?;
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if let Some(runtime) = self.host_mmu_runtime.as_ref() {
            if runtime.state() == MemoryBackendState::HostBootstrap {
                // Gate installation precedes canonical publication. Its stamp /
                // blank TrapRecord must join the one bootstrap import, not try
                // to write a canonical page which does not exist yet.
                self.ensure_bootstrap_memory("Host control bootstrap write")?;
            } else if let Some(region) = self
                .host_control_region
                .as_ref()
                .filter(|region| region.contains(address, len))
            {
                let permit = region
                    .permit_write(
                        runtime,
                        &self.memory_views,
                        self.pc,
                        self.private_state
                            .as_ref()
                            .map(|state| state.active_memory_view())
                            .unwrap_or(0),
                        self.private_state
                            .as_ref()
                            .and_then(|state| {
                                self.memory_views.resolve_view(state.active_memory_view())
                            })
                            .map(|metadata| metadata.execution_epoch)
                            .unwrap_or(0),
                        address,
                        len,
                    )
                    .map_err(|error| format!("Host-MMU control preflight failed: {error:?}"))?;
                return write_host_control(
                    self.host_mmu_runtime
                        .as_mut()
                        .expect("Host runtime was present during control preflight"),
                    &self.memory_views,
                    permit,
                    data,
                )
                .map_err(|error| format!("Host-MMU control write failed: {error:?}"));
            }
            if runtime.state() != MemoryBackendState::HostBootstrap {
                return Err(host_fault_error(format!(
                    "Host-MMU rejects legacy backend write outside its registered control region: \
                     address=0x{address:08X} len={len}"
                )));
            }
        }
        let segments = self
            .memory_views
            .kernel_backend_address(address, len)
            .map_err(|error| {
                format!("backend write at 0x{address:08X} len={len} is unmapped: {error:?}")
            })?;
        let mut cursor = 0usize;
        for (physical, segment_len) in segments {
            let end = cursor + segment_len as usize;
            self.memory.write_bytes(physical, &data[cursor..end])?;
            cursor = end;
        }
        Ok(())
    }
}

fn memory_view_error(
    view_id: u32,
    address: u32,
    len: u32,
    access: MemoryAccess,
    error: MemoryViewError,
) -> String {
    let access = match access {
        MemoryAccess::Execute => "execute",
        MemoryAccess::Read => "read",
        MemoryAccess::Write => "write",
    };
    format!("MemoryView {view_id} denied {access} at 0x{address:08X} len={len}: {error:?}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn reset_diagnostics_report_backend_reclaim_progress() {
        let mut state = VMState::new(GuestMemory::PAGE_SIZE);
        let count = |state: &VMState| {
            state
                .e06_reset_counts()
                .into_iter()
                .find(|(name, _)| *name == "reclaim_started")
                .unwrap()
                .1
        };
        assert_eq!(count(&state), 0);
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            state.reclaim_phase = ReclaimPhase::BorrowClosed;
            assert_eq!(count(&state), 1);
            state.reclaim_phase = ReclaimPhase::PhysicalComplete;
            assert_eq!(count(&state), 1);
            state.reclaim_phase = ReclaimPhase::Idle;
        }
        #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
        {
            state.reclaim_started = true;
            assert_eq!(count(&state), 1);
            state.reclaim_started = false;
        }
        assert_eq!(count(&state), 0);
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn hm2_f_published_state(word: u32) -> VMState {
        hm2_f_published_state_for_mode(word, false)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn hm2_f_published_state_for_mode(word: u32, user: bool) -> VMState {
        use super::super::memory_view::{
            MemoryBackendConfig, MemoryViewMetadata, bootstrap_identity_pages,
        };
        use txplane_abi::suite::stable_v1::core::{PAGE_U, PAGE_X};
        let mut state = VMState::new(0x8000);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: 8,
            alloc_base_page: 1,
            alloc_limit_page: 8,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 1,
        });
        let (pc, data) = if user {
            (0x4000, 0x5000)
        } else {
            (0x1000, 0x3000)
        };
        bootstrap_identity_pages(&mut state.memory_views, pc, 1, PAGE_R | PAGE_X, None).unwrap();
        bootstrap_identity_pages(&mut state.memory_views, data, 1, PAGE_R | PAGE_W, None).unwrap();
        let view = state
            .memory_views
            .create_view(if user {
                MemoryViewMetadata::user_slot(0, 0x4000, 0x7000, 0x8000)
            } else {
                MemoryViewMetadata::kernel_boot()
            })
            .unwrap();
        if user {
            state
                .memory_views
                .set_view_perm(view, pc, 1, PAGE_U | PAGE_R | PAGE_X)
                .unwrap();
            state
                .memory_views
                .set_view_perm(view, data, 1, PAGE_U | PAGE_R | PAGE_W)
                .unwrap();
            state.memory_views.publish_cold_backing(0, 7, view).unwrap();
        } else {
            state.memory_views.mark_kernel_code(pc, 1).unwrap();
            state.memory_views.mark_kernel_only(data, 1).unwrap();
            // Retain a protected hole at 0x6000 inside the compact Kernel D
            // envelope for the fixed-RIP signal-recovery assertions below.
            bootstrap_identity_pages(&mut state.memory_views, 0x7000, 1, PAGE_R, None).unwrap();
            state.memory_views.mark_kernel_only(0x7000, 1).unwrap();
        }
        state.install_private_state(VmPrivateStateV1::new(100, view));
        if user {
            state.private_state_mut().unwrap().enter_user_mode();
        }
        state.memory.store_word(pc, 0x0000_0013).unwrap();
        state.memory.store_word(data, word).unwrap();
        state
            .memory_views
            .reset_dirty_for_owner(0, &mut state.memory);
        state.pc = pc;
        state.initialize_host_mmu_runtime().unwrap();
        let transaction = super::super::memory_txn::MemoryTransaction::begin(&state.memory_views);
        let runtime = state.host_mmu_runtime.as_mut().unwrap();
        let candidate = runtime
            .prepare_transaction(transaction, &mut state.memory_views, &state.memory, None)
            .unwrap();
        runtime.install(candidate).unwrap();
        state
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn hm2_f_scoped_faults_match_original_consumer_and_never_commit_denied_writes() {
        use super::super::memory_access::AccessFaultClass;
        fn exercise<const N: usize>(
            user: bool,
            write: bool,
            address: u32,
            scoped: bool,
        ) -> AccessFaultClass {
            let mut state = hm2_f_published_state_for_mode(0x1122_3344, user);
            let data = if user { 0x5000 } else { 0x3000 };
            let before = state.memory_views.dirty_backend_pages(0, &state.memory);
            let scope = state.begin_host_instruction_scope().unwrap().unwrap();
            let proof = state.prove_bound_host_cached_block(&scope).unwrap();
            let guard = state.begin_bound_host_cached_execution(&proof).unwrap();
            let fault = if write {
                if scoped {
                    state.store_instruction_scalar_scoped::<N>(address, 0, &guard)
                } else {
                    state.store_instruction_scalar::<N>(address, 0)
                }
                .unwrap_err()
            } else {
                if scoped {
                    state.load_instruction_scalar_scoped::<N>(address, &guard)
                } else {
                    state.load_instruction_scalar::<N>(address)
                }
                .unwrap_err()
            };
            assert_eq!(
                state.memory_views.dirty_backend_pages(0, &state.memory),
                before
            );
            assert_eq!(
                state
                    .host_mmu_runtime()
                    .unwrap()
                    .canonical()
                    .read::<4>(data)
                    .unwrap(),
                0x1122_3344u32.to_le_bytes()
            );
            let AccessFault::Detected(fault) = fault else {
                panic!("expected classified scalar fault")
            };
            if address == 0x6000 {
                assert!(
                    fault.recovered.is_some(),
                    "must exercise the fixed-RIP hardware fault path"
                );
                assert_eq!(
                    fault.class,
                    if user {
                        AccessFaultClass::GuestAccess
                    } else {
                        AccessFaultClass::KernelFault
                    }
                );
            }
            drop(guard);
            assert_eq!(state.host_instruction_execution_pc.get(), None);
            fault.class
        }
        super::super::host_mmu::register_execution_thread().unwrap();
        for user in [false, true] {
            for write in [false, true] {
                for address in [0x6000, 0x8000] {
                    assert_eq!(
                        exercise::<1>(user, write, address, true),
                        exercise::<1>(user, write, address, false)
                    );
                    assert_eq!(
                        exercise::<2>(user, write, address, true),
                        exercise::<2>(user, write, address, false)
                    );
                    assert_eq!(
                        exercise::<4>(user, write, address, true),
                        exercise::<4>(user, write, address, false)
                    );
                }
                let end = if user { 0x5fff } else { 0x3fff };
                assert_eq!(
                    exercise::<2>(user, write, end, true),
                    exercise::<2>(user, write, end, false)
                );
                assert_eq!(
                    exercise::<4>(user, write, end, true),
                    exercise::<4>(user, write, end, false)
                );
            }
        }
        super::super::host_mmu::unregister_execution_thread().unwrap();
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn hm2_f_scoped_same_value_store_records_user_evidence_at_page_end() {
        super::super::host_mmu::register_execution_thread().unwrap();
        for user in [false, true] {
            let mut state = hm2_f_published_state_for_mode(0x1122_3344, user);
            let data = if user { 0x5000 } else { 0x3000 };
            assert!(
                state
                    .memory_views
                    .dirty_backend_pages(0, &state.memory)
                    .is_empty()
            );
            let scope = state.begin_host_instruction_scope().unwrap().unwrap();
            let proof = state.prove_bound_host_cached_block(&scope).unwrap();
            let guard = state.begin_bound_host_cached_execution(&proof).unwrap();
            state
                .store_instruction_scalar_scoped::<4>(data, 0x1122_3344, &guard)
                .unwrap();
            assert_eq!(
                state
                    .load_instruction_scalar_scoped::<4>(data, &guard)
                    .unwrap(),
                0x1122_3344
            );
            state
                .store_instruction_scalar_scoped::<4>(data + 4092, 0x89ab_cdef, &guard)
                .unwrap();
            assert_eq!(
                state
                    .load_instruction_scalar_scoped::<4>(data + 4092, &guard)
                    .unwrap(),
                0x89ab_cdef
            );
            let dirty = state.memory_views.dirty_backend_pages(0, &state.memory);
            assert_eq!(
                !dirty.is_empty(),
                user,
                "USER writes are tracked; Kernel fixture is untracked"
            );
            drop(guard);
            assert_eq!(state.host_instruction_execution_pc.get(), None);
        }
        super::super::host_mmu::unregister_execution_thread().unwrap();
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn hm2_f_scoped_consumers_reject_foreign_and_inconsistent_inputs_before_io() {
        super::super::host_mmu::register_execution_thread().unwrap();
        for failure in 0..5 {
            let mut owner = hm2_f_published_state(0x1122_3344);
            let mut other = hm2_f_published_state(0x5566_7788);
            let scope = owner.begin_host_instruction_scope().unwrap().unwrap();
            let proof = owner.prove_bound_host_cached_block(&scope).unwrap();
            let guard = owner.begin_bound_host_cached_execution(&proof).unwrap();
            let slot = Rc::clone(&owner.host_instruction_binding);
            let mut removed_binding = None;
            let mut removed_runtime = None;
            let mut exclusive = None;
            let state = if failure == 0 { &mut other } else { &mut owner };
            match failure {
                0 => {}
                1 => state.pc += 4,
                2 => removed_binding = slot.borrow_mut().take(),
                3 => exclusive = Some(slot.borrow_mut()),
                4 => removed_runtime = state.host_mmu_runtime.take(),
                _ => unreachable!(),
            }
            assert!(
                state
                    .load_instruction_scalar_scoped::<4>(0x3000, &guard)
                    .unwrap_err()
                    .is_terminal()
            );
            assert!(
                state
                    .store_instruction_scalar_scoped::<4>(0x3000, 0, &guard)
                    .unwrap_err()
                    .is_terminal()
            );
            drop(exclusive);
            if let Some(binding) = removed_binding {
                *slot.borrow_mut() = Some(binding);
            }
            if let Some(runtime) = removed_runtime {
                state.host_mmu_runtime = Some(runtime);
            }
            assert_eq!(
                state
                    .host_mmu_runtime()
                    .unwrap()
                    .canonical()
                    .read::<4>(0x3000)
                    .unwrap(),
                if failure == 0 {
                    0x5566_7788u32.to_le_bytes()
                } else {
                    0x1122_3344u32.to_le_bytes()
                }
            );
            assert_eq!(
                state.memory.load_word(0x3000).unwrap(),
                if failure == 0 {
                    0x5566_7788
                } else {
                    0x1122_3344
                }
            );
            assert_eq!(state.memory_backend_state(), MemoryBackendState::HostActive);
            drop(guard);
            assert_eq!(owner.host_instruction_execution_pc.get(), None);
        }
        super::super::host_mmu::unregister_execution_thread().unwrap();
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn scope_interval_h6_and_guard_reject_foreign_missing_and_quarantined_binding() {
        super::super::host_mmu::register_execution_thread().unwrap();
        let mut state = hm2_f_published_state(0x1122_3344);
        let other = hm2_f_published_state(0x5566_7788);
        let scope = state.begin_host_instruction_scope().unwrap().unwrap();
        assert!(other.prove_bound_host_cached_block(&scope).is_err());
        let binding = state.host_instruction_binding.borrow_mut().take();
        assert!(state.prove_bound_host_cached_block(&scope).is_err());
        *state.host_instruction_binding.borrow_mut() = binding;
        let proof = state.prove_bound_host_cached_block(&scope).unwrap();
        let guard = state.begin_bound_host_cached_execution(&proof).unwrap();
        let source_pc = state.pc;
        state.pc = source_pc + 4;
        assert!(state.begin_bound_host_cached_execution(&proof).is_err());
        assert_eq!(state.host_instruction_execution_pc.get(), Some(source_pc));
        assert!(guard.authorizes_pc(source_pc));
        assert!(!guard.authorizes_pc(state.pc));
        state.pc = source_pc;
        drop(guard);
        assert_eq!(state.host_instruction_execution_pc.get(), None);
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = state.begin_bound_host_cached_execution(&proof).unwrap();
            panic!("exercise instruction marker cleanup");
        }));
        assert!(unwind.is_err());
        assert_eq!(state.host_instruction_execution_pc.get(), None);
        state.host_mmu_runtime().unwrap().quarantine();
        assert!(state.prove_bound_host_cached_block(&scope).is_err());
        assert!(
            state
                .fetch_instruction_at_bound(&scope, state.pc, state.pc)
                .is_err()
        );
        drop(scope);
        super::super::host_mmu::unregister_execution_thread().unwrap();
    }

    #[cfg(all(
        feature = "host-mmu",
        not(feature = "test-support"),
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn host_execution_interval_admission_rejects_foreign_missing_and_invalidated_owners() {
        super::super::host_mmu::register_execution_thread().unwrap();
        for failure in 0..4 {
            let mut state = hm2_f_published_state(0x1122_3344);
            let other = hm2_f_published_state(0x5566_7788);
            let scope = state.begin_host_instruction_scope().unwrap().unwrap();
            let result = match failure {
                0 => other.admit_host_execution_interval(scope),
                1 => {
                    state.host_instruction_binding.borrow_mut().take();
                    state.admit_host_execution_interval(scope)
                }
                2 => {
                    state.host_mmu_runtime().unwrap().quarantine();
                    state.admit_host_execution_interval(scope)
                }
                _ => {
                    // A table editor invalidates the seal even without changing
                    // runtime's state enum. Admission must reject this too.
                    state.memory_views.set_retired_backing_reuse_policy(
                        state.memory_views.retired_backing_reuse_policy(),
                    );
                    state.admit_host_execution_interval(scope)
                }
            };
            assert!(result.is_err());
            assert!(state.host_instruction_binding.borrow().is_none());
            assert_eq!(state.host_instruction_execution_pc.get(), None);
        }
        super::super::host_mmu::unregister_execution_thread().unwrap();
    }

    #[cfg(all(
        feature = "host-mmu",
        not(feature = "test-support"),
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn prepared_host_context_binds_once_and_rejects_invalidation_before_scope() {
        super::super::host_mmu::register_execution_thread().unwrap();
        for user in [false, true] {
            let mut state = hm2_f_published_state_for_mode(0x1122_3344, user);
            let before = state.host_access_context_queries.get();
            let context = state.validated_host_context_for_fetch().unwrap();
            let interval = state
                .begin_host_execution_interval_with_context(context)
                .unwrap();
            assert_eq!(state.host_access_context_queries.get(), before + 1);
            let proof = interval.cached_block();
            let guard = state.begin_bound_host_cached_execution(&proof).unwrap();
            assert!(guard.authorizes_pc(state.pc));
            drop(guard);
            drop(interval);
            assert!(state.host_instruction_binding.borrow().is_none());

            let stale_context = state.validated_host_context_for_fetch().unwrap();
            state.memory_views.set_retired_backing_reuse_policy(
                state.memory_views.retired_backing_reuse_policy(),
            );
            assert!(
                state
                    .begin_host_execution_interval_with_context(stale_context)
                    .is_err()
            );
            assert!(state.host_instruction_binding.borrow().is_none());
            assert_eq!(state.host_instruction_execution_pc.get(), None);
        }
        super::super::host_mmu::unregister_execution_thread().unwrap();
    }

    #[cfg(all(
        feature = "host-mmu",
        not(feature = "test-support"),
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn host_execution_interval_proof_retains_vm_guard_and_store_evidence_boundaries() {
        super::super::host_mmu::register_execution_thread().unwrap();
        for user in [false, true] {
            let mut state = hm2_f_published_state_for_mode(0x1122_3344, user);
            let other = hm2_f_published_state(0x5566_7788);
            let interval = state.begin_host_execution_interval().unwrap().unwrap();
            let proof = interval.cached_block();
            let owner_gas = state.gas_left();
            let other_gas = other.gas_left();
            let source_pc = state.pc;
            let error = other
                .begin_bound_host_cached_execution(&proof)
                .err()
                .expect("foreign cached guard must fail before marker mutation");
            assert_eq!(
                super::super::exit_status::VmExitStatus::from_error(error).class,
                super::super::exit_status::VmExitClass::HostFault
            );
            assert_eq!(state.host_instruction_execution_pc.get(), None);
            assert_eq!(other.host_instruction_execution_pc.get(), None);
            assert_eq!(state.gas_left(), owner_gas);
            assert_eq!(other.gas_left(), other_gas);
            let guard = state.begin_bound_host_cached_execution(&proof).unwrap();
            // A failed foreign begin cannot overwrite or clear the owner's
            // active PC, including when a different VM asks during execution.
            assert!(other.begin_bound_host_cached_execution(&proof).is_err());
            assert_eq!(state.host_instruction_execution_pc.get(), Some(source_pc));
            assert_eq!(state.gas_left(), owner_gas);
            assert_eq!(other.gas_left(), other_gas);
            let data = if user { 0x5000 } else { 0x3000 };
            state
                .store_instruction_scalar_scoped::<4>(data, 0x89ab_cdef, &guard)
                .unwrap();
            assert_eq!(
                state
                    .load_instruction_scalar_scoped::<4>(data, &guard)
                    .unwrap(),
                0x89ab_cdef
            );
            assert_eq!(
                !state
                    .memory_views
                    .dirty_backend_pages(0, &state.memory)
                    .is_empty(),
                user
            );
            assert!(state.begin_bound_host_cached_execution(&proof).is_err());
            assert_eq!(state.host_instruction_execution_pc.get(), Some(source_pc));
            assert!(guard.authorizes_pc(source_pc));
            drop(guard);
            assert_eq!(state.host_instruction_execution_pc.get(), None);
            drop(interval);
            assert!(state.host_instruction_binding.borrow().is_none());
            let fresh = state.begin_host_execution_interval().unwrap().unwrap();
            drop(fresh);
        }
        super::super::host_mmu::unregister_execution_thread().unwrap();
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn hm2_f_scoped_widths_and_ordinary_bound_entry_preserve_scalar_bytes() {
        super::super::host_mmu::register_execution_thread().unwrap();
        let mut state = hm2_f_published_state(0x1122_3344);
        let scope = state.begin_host_instruction_scope().unwrap().unwrap();
        let proof = state.prove_bound_host_cached_block(&scope).unwrap();
        let guard = state.begin_bound_host_cached_execution(&proof).unwrap();
        assert_eq!(
            state
                .load_instruction_scalar_scoped::<1>(0x3000, &guard)
                .unwrap(),
            0x44
        );
        assert_eq!(
            state
                .load_instruction_scalar_scoped::<2>(0x3000, &guard)
                .unwrap(),
            0x3344
        );
        assert_eq!(
            state
                .load_instruction_scalar_scoped::<4>(0x3000, &guard)
                .unwrap(),
            0x1122_3344
        );
        state
            .store_instruction_scalar_scoped::<1>(0x3000, 0xaa, &guard)
            .unwrap();
        state
            .store_instruction_scalar_scoped::<2>(0x3002, 0xbeef, &guard)
            .unwrap();
        assert_eq!(
            state.load_instruction_scalar::<4>(0x3000).unwrap(),
            0xbeef_33aa
        );
        state
            .store_instruction_scalar_scoped::<4>(0x3000, 0x7654_3210, &guard)
            .unwrap();
        assert_eq!(
            state.load_instruction_scalar::<4>(0x3000).unwrap(),
            0x7654_3210
        );
        drop(guard);
        drop(proof);
        drop(scope);
        super::super::host_mmu::unregister_execution_thread().unwrap();
    }

    #[cfg(all(
        feature = "mmu-flow-profile",
        feature = "host-mmu",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    #[test]
    fn kernel_access_samples_keep_widths_faults_and_evidence_semantics() {
        use super::super::mmu_flow_profile::{
            self as flow, Counter, HostDataPopulation, KernelAccessSample,
        };
        fn exercise<const N: usize>() {
            let mut state = hm2_f_published_state(0x1122_3344);
            let scope = state.begin_host_instruction_scope().unwrap().unwrap();
            let proof = state.prove_bound_host_cached_block(&scope).unwrap();
            let guard = state.begin_bound_host_cached_execution(&proof).unwrap();
            flow::reset();
            {
                let _sample = KernelAccessSample::begin(Some(HostDataPopulation::KernelLoad));
                let mask = u32::MAX >> (32 - N * 8);
                assert_eq!(
                    state
                        .load_instruction_scalar_scoped::<N>(0x3000, &guard)
                        .unwrap(),
                    0x1122_3344 & mask
                );
            }
            {
                let _sample = KernelAccessSample::begin(Some(HostDataPopulation::KernelStore));
                state
                    .store_instruction_scalar_scoped::<N>(0x3000, 0xaabb_ccdd, &guard)
                    .unwrap();
            }
            let sample = flow::snapshot();
            assert!(!sample.overflowed);
            assert_eq!(sample.counter(Counter::HostKernelLoadSuccessSamples), 1);
            assert_eq!(sample.counter(Counter::HostKernelStoreSuccessSamples), 1);
            let before = state.memory_views.dirty_backend_pages(0, &state.memory);
            for address in [0x5000, 0x1000] {
                flow::reset();
                {
                    let _sample = KernelAccessSample::begin(Some(HostDataPopulation::KernelStore));
                    assert!(
                        state
                            .store_instruction_scalar_scoped::<N>(address, 0, &guard)
                            .is_err()
                    );
                }
                let sample = flow::snapshot();
                assert!(!sample.overflowed);
                assert_eq!(sample.counter(Counter::HostKernelStoreFailedSamples), 1);
                assert_eq!(sample.counter(Counter::HostKernelStoreSuccessSamples), 0);
                assert_eq!(sample.counter(Counter::HostKernelStoreEnvelopeSampleNs), 0);
                assert_eq!(
                    state.memory_views.dirty_backend_pages(0, &state.memory),
                    before
                );
            }
        }
        super::super::host_mmu::register_execution_thread().unwrap();
        exercise::<1>();
        exercise::<2>();
        exercise::<4>();
        super::super::host_mmu::unregister_execution_thread().unwrap();
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_runtime_lifecycle_is_explicit_and_released_during_whole_vm_reclaim() {
        let mut state = VMState::new(2 * GuestMemory::PAGE_SIZE);
        assert!(state.host_mmu_runtime().is_none());
        state.initialize_host_mmu_runtime().unwrap();
        assert!(state.initialize_host_mmu_runtime().is_err());
        state
            .host_mmu_runtime
            .as_mut()
            .unwrap()
            .canonical_for_bootstrap()
            .unwrap()
            .import_page(0, &[0x5a; GuestMemory::PAGE_SIZE])
            .unwrap();
        assert_eq!(
            state
                .host_mmu_runtime()
                .unwrap()
                .canonical()
                .resident_page_count(),
            1
        );

        state.reclaim().unwrap();
        assert!(state.host_mmu_runtime().is_none());
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_runtime_lifecycle_must_be_destroyed_before_session_reuse() {
        let mut state = VMState::new(2 * GuestMemory::PAGE_SIZE);
        state.initialize_host_mmu_runtime().unwrap();
        assert!(
            state.release_reclaimed_session().is_err(),
            "a live Host-MMU runtime must never pass the engine reuse gate"
        );

        state.host_mmu_runtime.as_ref().unwrap().quarantine();
        assert!(
            state.release_reclaimed_session().is_err(),
            "quarantine does not replace physical Host mapping reclamation"
        );

        state.reclaim().unwrap();
        state.release_reclaimed_session().unwrap();
        assert!(state.host_mmu_runtime().is_none());
        assert!(state.host_control_region.is_none());
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_runtime_lifecycle_active_without_private_context_never_reads_software() {
        let mut state = VMState::new(2 * GuestMemory::PAGE_SIZE);
        state.memory.store_word(0, 0xa5a5_a5a5).unwrap();
        state.initialize_host_mmu_runtime().unwrap();
        let transaction = super::super::memory_txn::MemoryTransaction::begin(&state.memory_views);
        let runtime = state.host_mmu_runtime.as_mut().unwrap();
        let candidate = runtime
            .prepare_transaction(transaction, &mut state.memory_views, &state.memory, None)
            .unwrap();
        runtime.install(candidate).unwrap();
        assert_eq!(state.memory_backend_state(), MemoryBackendState::HostActive);
        let error = state.load_word(0).unwrap_err();
        assert!(error.starts_with("HostFault: "), "{error}");
        assert!(error.contains("no execution context"), "{error}");
        assert_eq!(
            state.memory_backend_state(),
            MemoryBackendState::HostFaulted
        );
        assert!(state.store_word(0, 0).is_err());
        assert_eq!(state.memory.load_word(0).unwrap(), 0xa5a5_a5a5);
    }

    #[test]
    fn security_directory_index_matches_disjoint_interval_semantics() {
        let mut state = VMState::new(0);
        let ranges: Vec<_> = (1..=32)
            .rev()
            .map(|i| (i * 0x100, i * 0x100 + 0x80, i * 16))
            .collect();
        state
            .configure_security_module_cfi(ranges.clone(), [0x4000; 4])
            .unwrap();
        for target in 0..0x2200 {
            let expected = ranges
                .iter()
                .copied()
                .find(|&(lo, hi, _)| lo <= target && target < hi);
            assert_eq!(
                state.security_module_containing(target),
                expected,
                "target={target:#x}"
            );
        }
        assert_eq!(state.security_module_containing(u32::MAX), None);
        state
            .configure_security_module_cfi(vec![(0x200, 0x300, 32), (0x100, 0x200, 16)], [0; 4])
            .unwrap();
        assert_eq!(
            state.security_module_containing(0x1ff),
            Some((0x100, 0x200, 16))
        );
        assert_eq!(
            state.security_module_containing(0x200),
            Some((0x200, 0x300, 32))
        );
        assert_eq!(state.security_module_containing(0x300), None);
        let prior = state.security_module_cfi.module_ranges.clone();
        for ranges in [
            vec![(0x100, 0x200, 16), (0x100, 0x200, 32)],
            vec![(0x100, 0x300, 16), (0x180, 0x200, 32)],
            vec![(0x180, 0x300, 16), (0x100, 0x200, 32)],
        ] {
            assert!(
                state
                    .configure_security_module_cfi(ranges, [0; 4])
                    .unwrap_err()
                    .contains("overlapping")
            );
            assert_eq!(state.security_module_cfi.module_ranges, prior);
        }
        state
            .configure_security_module_cfi(Vec::new(), [0; 4])
            .unwrap();
        assert_eq!(state.security_module_containing(0x100), None);
    }

    #[test]
    fn active_security_module_does_not_search_the_directory() {
        // Compare in-module direct edges, sequential page crossings, helpers, returns and rejection against the
        // original state machine.
        for (source, target, helper_pending) in [
            (0x2000, 0x2000, false),
            (0x2000, 0x3004, false),
            (0x2ffc, 0x3000, false),
            (0x2000, 0x4000, false),
            (0x2000, 0x5000, false),
            (0x2000, 0x1004, false),
            (0x5000, 0x2004, true),
            (0x5000, 0x2008, true),
        ] {
            for sp in [0x1000, 0x0dfc] {
                let prepare = || {
                    let mut state = VMState::new(0);
                    state
                        .configure_security_module_cfi(vec![(0x2000, 0x4000, 512)], [0x5000; 4])
                        .unwrap();
                    state.registers[1] = 0x1004;
                    state.registers[2] = 0x1000;
                    state
                        .validate_security_control_flow(0x1000, 0x2000)
                        .unwrap();
                    state.registers[1] = 0x2004;
                    if helper_pending {
                        state
                            .validate_security_control_flow(0x2000, 0x5000)
                            .unwrap();
                    }
                    state.registers[2] = sp;
                    state
                };
                let mut actual = prepare();
                let mut reference = prepare();
                let before = actual.security_module_cfi.state_machine_calls;
                assert_eq!(
                    actual.validate_fetched_security_control_flow(source, target, false, true),
                    reference.validate_security_control_flow(source, target)
                );
                assert_eq!(
                    actual.security_module_cfi.active,
                    reference.security_module_cfi.active
                );
                assert_eq!(actual.registers, reference.registers);
                if !helper_pending && (0x2000..0x4000).contains(&target) {
                    assert_eq!(actual.security_module_cfi.state_machine_calls, before);
                } else {
                    assert_eq!(actual.security_module_cfi.state_machine_calls, before + 1);
                }
            }
        }
        let mut kernel = VMState::new(0);
        kernel
            .configure_security_module_cfi(vec![(0x2000, 0x2100, 512)], [0x3000; 4])
            .unwrap();
        for _ in 0..1024 {
            kernel
                .validate_fetched_security_control_flow(0x1000, 0x1004, true, false)
                .unwrap();
        }
        assert_eq!(kernel.security_module_cfi.directory_queries, 0);
        kernel
            .validate_fetched_security_control_flow(0x1000, 0x1004, false, false)
            .unwrap();
        assert_eq!(kernel.security_module_cfi.directory_queries, 1);
        // A page crossing still requires a directory lookup even with a caller-provided page binding.
        assert!(
            kernel
                .validate_fetched_security_control_flow(0x1ffc, 0x2000, true, false)
                .is_err()
        );
        assert_eq!(kernel.security_module_cfi.directory_queries, 2);
        let mut state = VMState::new(0);
        state
            .configure_security_module_cfi(
                vec![(0x2000, 0x2100, 512), (0x4000, 0x4100, 512)],
                [0x3000; 4],
            )
            .unwrap();
        state.registers[1] = 0x1004;
        state.registers[2] = 0x1000;
        state
            .validate_security_control_flow(0x1000, 0x2000)
            .unwrap();
        assert_eq!(state.security_module_cfi.directory_queries, 1);
        assert!(
            state
                .validate_fetched_security_control_flow(0x1000, 0x1004, true, false)
                .unwrap_err()
                .contains("lost the active module boundary")
        );
        let before = state.security_module_cfi.state_machine_calls;
        for _ in 0..1024 {
            state
                .validate_fetched_security_control_flow(0x2000, 0x2004, false, true)
                .unwrap();
        }
        assert_eq!(state.security_module_cfi.state_machine_calls, before);
        state.registers[2] = 0x0dfc;
        assert_eq!(
            state.validate_fetched_security_control_flow(0x2000, 0x2004, false, true),
            state.validate_security_control_flow(0x2000, 0x2004)
        );
        state.registers[2] = 0x1000;
        for _ in 0..1024 {
            state
                .validate_security_control_flow(0x2000, 0x2004)
                .unwrap();
            state
                .validate_security_control_flow(0x2004, 0x2000)
                .unwrap();
        }
        assert_eq!(state.security_module_cfi.directory_queries, 1);

        // Skipping a directory lookup preserves bounds and stack checks and their original error order.
        assert!(
            state
                .validate_security_control_flow(0x3000, 0x2004)
                .unwrap_err()
                .contains("lost the active module boundary")
        );
        state.registers[2] = 0x0dfc;
        assert!(
            state
                .validate_security_control_flow(0x2000, 0x4000)
                .unwrap_err()
                .contains("stack budget exceeded")
        );
        state.registers[2] = 0x1000;
        assert!(
            state
                .validate_security_control_flow(0x2000, 0x4000)
                .unwrap_err()
                .contains("non-helper Kernel target")
        );
        assert_eq!(state.security_module_cfi.directory_queries, 1);

        state.registers[1] = 0x2004;
        state
            .validate_security_control_flow(0x2000, 0x3000)
            .unwrap();
        assert_eq!(state.security_module_cfi.directory_queries, 1);
        // Continue detecting entry into other modules and invalid return addresses during helper execution.
        assert!(
            state
                .validate_security_control_flow(0x3000, 0x4000)
                .unwrap_err()
                .contains("helper return target")
        );
        assert!(
            state
                .validate_security_control_flow(0x3000, 0x2008)
                .unwrap_err()
                .contains("helper return target")
        );
        state
            .validate_security_control_flow(0x3000, 0x3004)
            .unwrap();
        state
            .validate_security_control_flow(0x3004, 0x2004)
            .unwrap();
        assert_eq!(state.security_module_cfi.directory_queries, 5);
        state
            .validate_security_control_flow(0x2004, 0x1004)
            .unwrap();
        assert!(state.security_module_cfi.active.is_none());
        assert_eq!(state.security_module_cfi.directory_queries, 5);
    }

    #[test]
    fn security_stack_budget_is_enforced_between_instructions_and_on_return() {
        for sp in [0x0dfc, 0x1004] {
            let mut state = VMState::new(0);
            state
                .configure_security_module_cfi(vec![(0x2000, 0x2100, 512)], [0x3000; 4])
                .unwrap();
            state.registers[2] = 0x1000;
            state.registers[1] = 0x1004;
            state.registers[2] = 0x1000;
            state
                .validate_security_control_flow(0x1000, 0x2000)
                .unwrap();
            state.registers[2] = sp;
            assert!(
                state
                    .validate_security_control_flow(0x2000, 0x2004)
                    .unwrap_err()
                    .contains("stack budget")
            );
        }
        let mut state = VMState::new(0);
        state
            .configure_security_module_cfi(vec![(0x2000, 0x2100, 512)], [0x3000; 4])
            .unwrap();
        state.registers[2] = 0x1000;
        state.registers[1] = 0x1004;
        state.registers[2] = 0x1000;
        state
            .validate_security_control_flow(0x1000, 0x2000)
            .unwrap();
        state.registers[2] = 0x0e00;
        state
            .validate_security_control_flow(0x2000, 0x2004)
            .unwrap();
        assert!(
            state
                .validate_security_control_flow(0x2004, 0x1004)
                .unwrap_err()
                .contains("restore")
        );
        state.registers[2] = 0x1000;
        state
            .validate_security_control_flow(0x2004, 0x1004)
            .unwrap();
    }

    #[test]
    fn t10_reclaim_clears_security_cfi_before_engine_reuse() {
        let mut state = VMState::new(0);
        state
            .configure_security_module_cfi(vec![(0x2000, 0x2100, 512)], [0x3000; 4])
            .unwrap();
        state.registers[2] = 0x1000;
        state.registers[1] = 0x1004;
        state
            .validate_security_control_flow(0x1000, 0x2000)
            .unwrap();
        assert!(state.security_module_cfi.active.is_some());

        state.reclaim().unwrap();
        state.release_reclaimed_session().unwrap();
        assert!(state.security_module_cfi.module_ranges.is_empty());
        assert_eq!(state.security_module_cfi.helper_targets, [0; 4]);
        assert!(state.security_module_cfi.active.is_none());

        state
            .configure_security_module_cfi(vec![(0x4000, 0x4100, 512)], [0x5000; 4])
            .unwrap();
        assert!(
            state
                .validate_security_control_flow(0x1000, 0x4000)
                .is_err()
        );
        state.registers[2] = 0x1000;
        state.registers[1] = 0x1004;
        state
            .validate_security_control_flow(0x1000, 0x4000)
            .unwrap();
        assert!(
            state
                .validate_security_control_flow(0x4000, 0x3000)
                .is_err()
        );
    }

    #[test]
    fn typed_security_cfi_empty_catalog_does_not_disable_later_configuration() {
        let mut state = VMState::new(0);
        assert!(state.security_module_cfi.module_ranges.is_empty());
        state
            .validate_security_control_flow(0x1000, 0x2000)
            .unwrap();
        state
            .configure_security_module_cfi(vec![(0x2000, 0x2100, 512)], [0x3000; 4])
            .unwrap();
        assert!(
            state
                .validate_security_control_flow(0x1000, 0x2000)
                .is_err()
        );
        assert!(!state.security_module_cfi.module_ranges.is_empty());
        state.registers[2] = 0x1000;
        state.registers[1] = 0x1004;
        state
            .validate_security_control_flow(0x1000, 0x2000)
            .unwrap();
        assert!(
            state
                .validate_security_control_flow(0x2000, 0x4000)
                .is_err()
        );
        state
            .configure_security_module_cfi(Vec::new(), [0; 4])
            .unwrap();
        assert!(state.security_module_cfi.module_ranges.is_empty());
        assert!(state.security_module_cfi.active.is_none());
        state
            .validate_security_control_flow(0x2000, 0x4000)
            .unwrap();
    }

    #[test]
    fn typed_security_cfi_checks_sequential_module_boundaries() {
        let mut state = VMState::new(0);
        state
            .configure_security_module_cfi(vec![(0x2000, 0x2100, 512)], [0x3000; 4])
            .unwrap();
        assert!(
            state
                .validate_security_control_flow(0x1ffc, 0x2000)
                .is_err()
        );
        state.registers[2] = 0x1000;
        state.registers[1] = 0x1004;
        state
            .validate_security_control_flow(0x1000, 0x2000)
            .unwrap();
        assert!(
            state
                .validate_security_control_flow(0x20fc, 0x2100)
                .is_err()
        );
        state
            .validate_security_control_flow(0x20fc, 0x1004)
            .unwrap();
        assert!(state.security_module_cfi.active.is_none());
    }

    #[test]
    fn typed_security_cfi_separates_helpers_return_and_arbitrary_kernel_text() {
        const MODULE_LO: u32 = 0xfc01_2000;
        const MODULE_HI: u32 = MODULE_LO + 0x100;
        const HELPER: u32 = 0xfc04_0000;
        const KERNEL_CALL: u32 = 0xfc00_3000;
        const KERNEL_RETURN: u32 = KERNEL_CALL + 4;

        let mut state = VMState::new(0);
        state
            .configure_security_module_cfi(
                vec![(MODULE_LO, MODULE_HI, 512)],
                [HELPER, HELPER + 0x40, HELPER + 0x80, HELPER + 0xc0],
            )
            .unwrap();
        state.registers[2] = 0x1000;
        state.registers[1] = KERNEL_RETURN;
        state
            .validate_security_control_flow(KERNEL_CALL, MODULE_LO)
            .expect("canonical Kernel call enters the typed module");
        state
            .validate_security_control_flow(MODULE_LO, MODULE_LO + 4)
            .expect("module-local control flow");
        state.registers[2] = 0x1000;
        state.registers[1] = MODULE_LO + 8;
        state
            .validate_security_control_flow(MODULE_LO + 4, HELPER)
            .expect("canonical helper trampoline");
        state
            .validate_security_control_flow(HELPER, HELPER + 4)
            .expect("trusted helper implementation control flow");
        state
            .validate_security_control_flow(HELPER + 4, MODULE_LO + 8)
            .expect("helper returns only to the captured module RA");
        state
            .validate_security_control_flow(MODULE_LO + 8, KERNEL_RETURN)
            .expect("module returns only to the captured Kernel caller");

        state.registers[2] = 0x1000;
        state.registers[1] = KERNEL_RETURN;
        state
            .validate_security_control_flow(KERNEL_CALL, MODULE_LO)
            .unwrap();
        assert!(
            state
                .validate_security_control_flow(MODULE_LO, HELPER + 0x100)
                .expect_err("arbitrary Kernel text must be rejected")
                .contains("non-helper Kernel target")
        );
    }
    use std::{cell::RefCell, rc::Rc};

    use ledger_interface::{
        EffectOutcome, EffectSink, ImportOutcome, MaterialResolver, ObjectMaterial, ObjectPlane,
        PortFault, ReclaimAuthority, TerminalSignals, TransactionImport, VmReclaim, Waterline,
    };
    use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_U, PAGE_W};

    #[test]
    fn rejected_cross_page_virtual_store_is_atomic() {
        assert_rejected_cross_page_virtual_store_is_atomic(false, false);
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_runtime_boundary_rejected_cross_page_virtual_store_is_atomic() {
        assert_rejected_cross_page_virtual_store_is_atomic(true, false);
    }

    #[test]
    fn user_rejected_cross_page_virtual_store_is_atomic() {
        assert_rejected_cross_page_virtual_store_is_atomic(false, true);
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_user_rejected_cross_page_virtual_store_is_atomic() {
        assert_rejected_cross_page_virtual_store_is_atomic(true, true);
    }

    fn assert_rejected_cross_page_virtual_store_is_atomic(_host: bool, user: bool) {
        const VIRTUAL_ADDRESS: u32 = 0x4000;

        let mut state = VMState::new(0x10_000);
        state
            .memory_views
            .configure(super::super::memory_view::MemoryBackendConfig {
                backend_page_count: 16,
                alloc_base_page: 1,
                alloc_limit_page: 16,
                user_arena_base: VIRTUAL_ADDRESS,
                slot_span: 0x4000,
                max_slots: 1,
            });
        let (span, _) = state.memory_views.alloc_zero_span(1).unwrap();
        state
            .memory_views
            .bind_global(VIRTUAL_ADDRESS, 1, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        state
            .memory_views
            .mark_slot_private(VIRTUAL_ADDRESS, 1, 0)
            .unwrap();
        let view = state.memory_views.create_slot_view(0).unwrap();
        state
            .memory_views
            .set_view_perm(view, VIRTUAL_ADDRESS, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        // Host RuntimeOnly write evidence is bound at backing publication,
        // before the candidate opens Host windows or any execution store.
        state.memory_views.publish_cold_backing(0, 7, view).unwrap();
        state.install_private_state(VmPrivateStateV1::new(1_000, view));
        if user {
            state.private_state_mut().unwrap().enter_user_mode();
        }
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if _host {
            state.initialize_host_mmu_runtime().unwrap();
            let runtime = state.host_mmu_runtime.as_mut().unwrap();
            let candidate = runtime
                .prepare_transaction(
                    crate::core::memory_txn::MemoryTransaction::begin(&state.memory_views),
                    &mut state.memory_views,
                    &state.memory,
                    Some(view),
                )
                .unwrap();
            runtime.install(candidate).unwrap();
        }
        if user {
            state.private_state_mut().unwrap().enter_user_mode();
        }

        #[cfg(feature = "test-support")]
        let access_observer = {
            use super::super::test_support::{TxPlaneExecutionObserver, TxPlaneTestController};
            let observer = TxPlaneExecutionObserver::new();
            state.install_test_support(TxPlaneTestContext::new(
                91,
                observer.clone(),
                TxPlaneTestController::new(),
            ));
            observer
        };
        #[cfg(feature = "test-support")]
        let assert_fault_observation = |address| {
            let rejected = access_observer
                .snapshot()
                .into_iter()
                .filter(|event| event.kind == TxPlaneObservationKind::MemoryAccessFault)
                .map(|event| event.fault_address)
                .collect::<Vec<_>>();
            // Host Kernel rejections are terminal faults, not denied Guest
            // mappings. User rejections must be observed exactly once on both
            // backends, including the scalar-to-range slow path.
            let expected = if _host && !user {
                vec![]
            } else {
                vec![Some(address)]
            };
            assert_eq!(rejected, expected);
            access_observer.clear();
        };

        // Fixed-width stores must preserve little-endian bytes and support
        // the host API's unaligned accesses without entering a byte-copy loop
        // for the common aligned case.
        state.store_word(VIRTUAL_ADDRESS + 4, 0x1234_5678).unwrap();
        state.store_halfword(VIRTUAL_ADDRESS + 9, 0xBEEF).unwrap();
        state.store_byte(VIRTUAL_ADDRESS + 11, 0xAC).unwrap();
        let mut actual = Vec::new();
        state
            .load_bytes(&mut actual, VIRTUAL_ADDRESS + 4, 8)
            .unwrap();
        assert_eq!(actual, vec![0x78, 0x56, 0x34, 0x12, 0, 0xEF, 0xBE, 0xAC]);
        state
            .store_word(VIRTUAL_ADDRESS + 0xFFC, 0xCAFE_BABE)
            .unwrap();
        assert_eq!(
            state.load_word(VIRTUAL_ADDRESS + 0xFFC).unwrap(),
            0xCAFE_BABE
        );

        state.store_byte(VIRTUAL_ADDRESS, 0xA5).unwrap();
        let backing_id = state.memory_views.backing_id_for_slot(0).unwrap();
        assert_eq!(
            state
                .memory_views
                .dirty_page_snapshot_for_member(
                    backing_id,
                    super::super::memory_view::MemberIndex(0),
                )
                .map(|pages| pages.len()),
            Some(1),
            "a successful scalar store records its private-page evidence"
        );

        let last_byte = VIRTUAL_ADDRESS + GuestMemory::PAGE_SIZE as u32 - 1;
        state.store_byte(last_byte, 0x5A).unwrap();
        let tables_before = format!("{:?}", state.memory_views);
        let gas_before = state.gas_left();

        assert!(
            state
                .store_halfword(VIRTUAL_ADDRESS + 0xFFF, 0xBEEF)
                .is_err()
        );
        #[cfg(feature = "test-support")]
        assert_fault_observation(last_byte);
        assert_eq!(state.load_byte(last_byte).unwrap(), 0x5A);
        assert!(state.store_bytes(&[0x11, 0x22], last_byte, 2).is_err());
        #[cfg(feature = "test-support")]
        assert_fault_observation(last_byte);
        assert_eq!(state.load_byte(last_byte).unwrap(), 0x5A);
        assert_eq!(format!("{:?}", state.memory_views), tables_before);
        assert_eq!(state.gas_left(), gas_before);

        #[cfg(feature = "test-support")]
        {
            assert!(state.load_word(u32::MAX - 3).is_err());
            assert_fault_observation(u32::MAX - 3);
        }

        assert_eq!(
            state
                .memory_views
                .dirty_page_snapshot_for_member(
                    backing_id,
                    super::super::memory_view::MemberIndex(0),
                )
                .map(|pages| pages.len()),
            Some(1),
            "a rejected cross-page store must leave existing evidence unchanged"
        );
    }

    #[test]
    fn software_translation_cache_revalidates_after_permission_revoke() {
        const VIRTUAL_ADDRESS: u32 = 0x4000;

        let mut state = VMState::new(0x10_000);
        state
            .memory_views
            .configure(super::super::memory_view::MemoryBackendConfig {
                backend_page_count: 16,
                alloc_base_page: 1,
                alloc_limit_page: 16,
                user_arena_base: VIRTUAL_ADDRESS,
                slot_span: 0x8000,
                max_slots: 1,
            });
        let (span, _) = state.memory_views.alloc_zero_span(5).unwrap();
        state
            .memory_views
            .bind_global(VIRTUAL_ADDRESS, 5, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        state
            .memory_views
            .mark_slot_private(VIRTUAL_ADDRESS, 5, 0)
            .unwrap();
        let view = state.memory_views.create_slot_view(0).unwrap();
        state
            .memory_views
            .set_view_perm(view, VIRTUAL_ADDRESS, 5, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        let mut private = VmPrivateStateV1::new(1_000, view);
        private.enter_user_mode();
        state.install_private_state(private);

        assert_eq!(state.load_byte(VIRTUAL_ADDRESS).unwrap(), 0);
        // A hit must preserve the offset across scalar widths and at the page
        // boundary; it must not admit a cross-page or overflowing range.
        state
            .store_word(VIRTUAL_ADDRESS + 0xFFC, 0x1234_5678)
            .unwrap();
        assert_eq!(
            state.load_word(VIRTUAL_ADDRESS + 0xFFC).unwrap(),
            0x1234_5678
        );
        assert_eq!(
            state.load_halfword(VIRTUAL_ADDRESS + 0xFFE).unwrap(),
            0x1234
        );
        assert_eq!(state.load_byte(VIRTUAL_ADDRESS + 0xFFF).unwrap(), 0x12);
        assert_eq!(
            state.translate_virtual_one_raw(VIRTUAL_ADDRESS + 0xFFF, 2, MemoryAccess::Read),
            Err(MemoryViewError::InvalidRange)
        );
        assert_eq!(
            state.translate_virtual_one_raw(u32::MAX, 1, MemoryAccess::Read),
            Err(MemoryViewError::InvalidRange)
        );
        assert_eq!(
            state.translate_virtual_one_raw(VIRTUAL_ADDRESS, 0, MemoryAccess::Read),
            Err(MemoryViewError::InvalidRange)
        );
        // Warm every data slot and a colliding fifth page with distinct values.
        // A collision must replace the tag, never reuse another page's address.
        for page in 0..5 {
            state
                .store_word(VIRTUAL_ADDRESS + page * 0x1000, 0xCAFE_0000 + page)
                .unwrap();
        }
        for page in [0, 4, 1, 2, 3, 4, 0] {
            assert_eq!(
                state.load_word(VIRTUAL_ADDRESS + page * 0x1000).unwrap(),
                0xCAFE_0000 + page
            );
        }
        let execution_epoch = state.memory_views.current_execution_epoch();
        let access_revision = state.memory_views.access_revision();
        state
            .memory_views
            .clear_view_perm(view, VIRTUAL_ADDRESS, 5)
            .unwrap();

        assert_eq!(
            state.memory_views.current_execution_epoch(),
            execution_epoch
        );
        assert_ne!(state.memory_views.access_revision(), access_revision);
        for page in 0..5 {
            let address = VIRTUAL_ADDRESS + page * 0x1000;
            let error = state.load_byte(address).unwrap_err();
            assert!(error.contains("PermissionDenied"), "{error}");
            let error = state.store_word(address, 0).unwrap_err();
            assert!(error.contains("PermissionDenied"), "{error}");
        }
        // Regrant one page: adjacent stale entries must remain inaccessible.
        state
            .memory_views
            .set_view_perm(view, VIRTUAL_ADDRESS, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        assert_eq!(state.load_word(VIRTUAL_ADDRESS).unwrap(), 0xCAFE_0000);
        assert!(state.load_word(VIRTUAL_ADDRESS + 0x1000).is_err());
    }

    #[test]
    fn software_write_permit_cache_revalidates_after_evidence_mode_change() {
        const VIRTUAL_ADDRESS: u32 = 0x4000;

        let mut state = VMState::new(0x10_000);
        state
            .memory_views
            .configure(super::super::memory_view::MemoryBackendConfig {
                backend_page_count: 16,
                alloc_base_page: 1,
                alloc_limit_page: 16,
                user_arena_base: VIRTUAL_ADDRESS,
                slot_span: 0x4000,
                max_slots: 1,
            });
        let (span, _) = state.memory_views.alloc_zero_span(1).unwrap();
        state
            .memory_views
            .bind_global(VIRTUAL_ADDRESS, 1, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        state
            .memory_views
            .mark_slot_private(VIRTUAL_ADDRESS, 1, 0)
            .unwrap();
        let view = state.memory_views.create_slot_view(0).unwrap();
        state
            .memory_views
            .set_view_perm(view, VIRTUAL_ADDRESS, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        let mut private = VmPrivateStateV1::new(1_000, view);
        private.enter_user_mode();
        state.install_private_state(private);

        state.store_byte(VIRTUAL_ADDRESS, 0xA5).unwrap();
        let cached = state
            .write_permit_cache
            .expect("scalar store caches permit");
        assert_eq!(cached.access_revision, state.memory_views.access_revision());

        // Reuse the same page authority across scalar widths while still
        // applying every store and recording its ordinary write evidence.
        state.store_byte(VIRTUAL_ADDRESS + 1, 0x5A).unwrap();
        state.store_halfword(VIRTUAL_ADDRESS + 2, 0x1234).unwrap();
        state.store_word(VIRTUAL_ADDRESS + 4, 0x89ab_cdef).unwrap();
        assert_eq!(state.load_byte(VIRTUAL_ADDRESS + 1).unwrap(), 0x5A);
        assert_eq!(state.load_halfword(VIRTUAL_ADDRESS + 2).unwrap(), 0x1234);
        assert_eq!(state.load_word(VIRTUAL_ADDRESS + 4).unwrap(), 0x89ab_cdef);
        assert_eq!(state.write_permit_cache, Some(cached));

        // RuntimeOnly requires a prebound bitmap.  This fixture deliberately
        // has none, so the new generation must reject before changing bytes.
        state.memory_views.require_runtime_write_evidence();
        assert_ne!(cached.access_revision, state.memory_views.access_revision());
        let error = state.store_byte(VIRTUAL_ADDRESS, 0x5A).unwrap_err();
        assert!(error.contains("PermissionDenied"), "{error}");
        assert_eq!(state.load_byte(VIRTUAL_ADDRESS).unwrap(), 0xA5);
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum ReclaimTestPhase {
        Running,
        Terminated,
        Reclaiming,
        Reusable,
    }

    #[derive(Debug)]
    struct ReclaimProbe {
        phase: ReclaimTestPhase,
        fail_begin_once: bool,
        fail_finish_once: bool,
        begin_calls: u32,
        finish_calls: u32,
    }

    #[derive(Debug)]
    struct InjectedReclaimLedger {
        probe: Rc<RefCell<ReclaimProbe>>,
        permit_nonce: u64,
        reclaim_authority: ReclaimAuthority,
    }

    impl TransactionImport for InjectedReclaimLedger {
        fn tx_input_len(&self) -> u32 {
            0
        }

        fn can_import(&self) -> bool {
            false
        }

        fn import_tx(&mut self, _output_capacity: u32) -> ImportOutcome {
            ImportOutcome::NoTransaction
        }
    }

    impl ObjectPlane for InjectedReclaimLedger {
        fn object_count(&self) -> u32 {
            0
        }

        fn materialize_object(&self, _index: u32) -> Result<ObjectMaterial<'_>, PortFault> {
            Err(PortFault::new("no test object"))
        }

        fn bind_object_span(&mut self, _index: u32, _span: u32) -> Result<(), PortFault> {
            Err(PortFault::new("no test object"))
        }

        fn bound_object_span(&self, _index: u32) -> Option<u32> {
            None
        }
    }

    impl EffectSink for InjectedReclaimLedger {
        fn stage(
            &mut self,
            _available: Waterline,
            _request: &[u8],
            _resolver: &dyn MaterialResolver,
        ) -> Result<EffectOutcome, PortFault> {
            Err(PortFault::new("effect path is outside this reclaim test"))
        }

        fn abort(
            &mut self,
            _available: Waterline,
            _request: &[u8],
            _resolver: &dyn MaterialResolver,
        ) -> Result<EffectOutcome, PortFault> {
            Err(PortFault::new("effect path is outside this reclaim test"))
        }
    }

    impl TerminalSignals for InjectedReclaimLedger {
        fn interpreter_out_of_gas(&mut self) -> Result<(), PortFault> {
            Err(PortFault::new("out of gas is outside this reclaim test"))
        }

        fn terminate_on_fault(&mut self) {
            let mut probe = self.probe.borrow_mut();
            if probe.phase == ReclaimTestPhase::Running {
                probe.phase = ReclaimTestPhase::Terminated;
            }
        }
    }

    impl VmReclaim for InjectedReclaimLedger {
        fn begin_vm_reclaim(&mut self, permit: &ReclaimPermit) -> Result<(), PortFault> {
            let mut probe = self.probe.borrow_mut();
            probe.begin_calls += 1;
            if probe.fail_begin_once {
                probe.fail_begin_once = false;
                return Err(PortFault::new("injected begin failure"));
            }
            if probe.phase != ReclaimTestPhase::Terminated
                || !self.reclaim_authority.accepts(permit, self.permit_nonce)
            {
                return Err(PortFault::new("invalid test reclaim permit"));
            }
            probe.phase = ReclaimTestPhase::Reclaiming;
            Ok(())
        }

        fn begin_direct_reclaim(&mut self) -> Result<(), PortFault> {
            Err(PortFault::new("permit path required by this reclaim test"))
        }

        fn finish_vm_reclaim(&mut self) -> Result<(), PortFault> {
            let mut probe = self.probe.borrow_mut();
            probe.finish_calls += 1;
            if probe.fail_finish_once {
                probe.fail_finish_once = false;
                return Err(PortFault::new("injected finish failure"));
            }
            if probe.phase != ReclaimTestPhase::Reclaiming {
                return Err(PortFault::new("test VM is not reclaiming"));
            }
            probe.phase = ReclaimTestPhase::Reusable;
            Ok(())
        }
    }

    #[test]
    fn reclaim_is_physical_and_retryable_without_losing_the_permit() {
        const PERMIT_NONCE: u64 = 0x4455;
        const VIRTUAL_ADDRESS: u32 = 0x4000;
        const BACKEND_ADDRESS: u32 = 0x1000;
        let reclaim_authority = ReclaimAuthority::new();
        let reclaim_permit = reclaim_authority.issue(PERMIT_NONCE);
        let probe = Rc::new(RefCell::new(ReclaimProbe {
            phase: ReclaimTestPhase::Terminated,
            fail_begin_once: true,
            fail_finish_once: true,
            begin_calls: 0,
            finish_calls: 0,
        }));
        let mut state = VMState::new(0x10_000);
        state
            .memory_views
            .configure(super::super::memory_view::MemoryBackendConfig {
                backend_page_count: 16,
                alloc_base_page: 1,
                alloc_limit_page: 16,
                user_arena_base: VIRTUAL_ADDRESS,
                slot_span: 0x4000,
                max_slots: 1,
            });
        let (span, _) = state.memory_views.alloc_zero_span(1).unwrap();
        assert_eq!(state.memory_views.span_backend_page(span), Some((1, 1)));
        state
            .memory_views
            .bind_global(VIRTUAL_ADDRESS, 1, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        let view = state
            .memory_views
            .create_view(super::super::memory_view::MemoryViewMetadata::user_slot(
                0,
                VIRTUAL_ADDRESS,
                0x7000,
                0x8000,
            ))
            .unwrap();
        state
            .memory_views
            .set_view_perm(view, VIRTUAL_ADDRESS, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        state
            .memory
            .write_bytes(BACKEND_ADDRESS, b"transaction secret")
            .unwrap();
        state.install_private_state(VmPrivateStateV1::new(1_000, view));
        state.pc = VIRTUAL_ADDRESS;
        state.registers[10] = 0xDEAD_BEEF;
        let fail_stop = TermSummaryV1::new(
            0,
            txplane_abi::suite::stable_v1::term::TERM_CAUSE_INTERNAL,
            38,
        );
        state.kernel_fail_stop = Some(fail_stop);
        state.termination = Some(TransactionTerminationV1 {
            class: VmExitClass::Completed,
            cause: 0,
            status: 0,
            material_bytes: 0,
            receipt: [7; 32],
            gas_spent: 1,
            reclaim_permitted: true,
        });
        state.reclaim_permit = Some(reclaim_permit);
        state.ledger = Some(Box::new(InjectedReclaimLedger {
            probe: Rc::clone(&probe),
            permit_nonce: PERMIT_NONCE,
            reclaim_authority,
        }));

        let begin_error = state.reclaim().unwrap_err();
        assert!(begin_error.contains("injected begin failure"));
        assert!(state.ensure_execution_active().is_err());
        assert!(state.reclaim_permit.is_some(), "begin failure keeps permit");
        assert_eq!(state.kernel_fail_stop, Some(fail_stop));
        assert!(state.memory_views.span(span).is_some());
        assert!(state.memory_views.resolve_view(view).is_some());
        assert_eq!(
            state.memory.read_bytes(BACKEND_ADDRESS, 18).unwrap(),
            b"transaction secret"
        );

        let finish_error = state.reclaim().unwrap_err();
        assert!(finish_error.contains("injected finish failure"));
        assert!(state.ensure_execution_active().is_err());
        assert!(
            state.reclaim_permit.is_some(),
            "finish failure keeps permit"
        );
        assert!(state.memory_views.span(span).is_none());
        assert!(state.memory_views.resolve_view(view).is_none());
        assert!(state.memory_views.global_binding(VIRTUAL_ADDRESS).is_none());
        assert_eq!(
            state.memory.read_bytes(BACKEND_ADDRESS, 18).unwrap(),
            vec![0; 18]
        );
        assert!(
            state.private_state().is_none(),
            "private state resets before finish"
        );
        assert!(state.termination.is_some());
        assert_eq!(
            state.kernel_fail_stop,
            Some(fail_stop),
            "finish failure must retain the typed diagnostic for the retrying owner"
        );

        state.reclaim().expect("finish retry succeeds");
        assert!(!state.execution_stopped());
        assert!(state.reclaim_permit.is_none());
        assert!(state.private_state().is_none());
        assert!(state.termination.is_none());
        assert!(state.kernel_fail_stop.is_none());
        assert_eq!(state.pc, 0);
        assert_eq!(state.registers, [0; 32]);
        let (new_span, _) = state.memory_views.alloc_zero_span(1).unwrap();
        let new_view = state
            .memory_views
            .create_view(super::super::memory_view::MemoryViewMetadata::user_slot(
                0,
                VIRTUAL_ADDRESS,
                0x7000,
                0x8000,
            ))
            .unwrap();
        assert_ne!(
            new_span, span,
            "physical reuse must not revive an old span handle"
        );
        assert_ne!(new_view, view, "a reclaimed view id must stay dead");
        let probe = probe.borrow();
        assert_eq!(probe.phase, ReclaimTestPhase::Reusable);
        assert_eq!(probe.begin_calls, 2, "finish retry must not replay begin");
        assert_eq!(probe.finish_calls, 2);
    }

    #[test]
    fn x0_is_hardwired_zero() {
        let mut s = VMState::new(4096);
        s.set_register(0, 0xdead_beef);
        assert_eq!(s.get_register(0), 0);
        s.registers[0] = 1;
        assert_eq!(s.get_register(0), 0);
    }

    #[test]
    fn load_byte_sign_and_zero_extend() {
        let mut s = VMState::new(4096);
        s.store_byte(0x100, 0xFF).unwrap();
        assert_eq!(s.load_byte(0x100).unwrap(), 0xFF);
        let signed = s.load_byte(0x100).unwrap() as u8 as i8 as i32 as u32;
        assert_eq!(signed, 0xFFFF_FFFF);
    }

    #[test]
    fn load_halfword_sign_extend_pattern() {
        let mut s = VMState::new(4096);
        s.store_halfword(0x200, 0x8000).unwrap();
        let signed = s.load_halfword(0x200).unwrap() as u16 as i16 as i32 as u32;
        assert_eq!(signed, 0xFFFF_8000);
    }

    #[test]
    fn sparse_high_address_works() {
        let mut s = VMState::new(1usize << 32);
        s.store_word(0x4001_0000, 0xAABB_CCDD).unwrap();
        assert_eq!(s.load_word(0x4001_0000).unwrap(), 0xAABB_CCDD);
    }

    #[test]
    fn fetch_rejects_misaligned_pc() {
        let mut s = VMState::new(4096);
        s.pc = 0xFFE;
        s.store_word(0xFFC, 0x0000_0013).unwrap(); // padding
        let err = s.fetch_instruction().unwrap_err();
        assert!(err.contains("misaligned"), "{err}");
    }

    #[test]
    fn fetch_allows_page_end_minus_4() {
        let mut s = VMState::new(8192);
        s.pc = 0xFFC;
        s.store_word(0xFFC, 0x0000_0013).unwrap(); // ADDI x0,x0,0
        let (word, compressed) = s.fetch_instruction().unwrap();
        assert!(!compressed);
        assert_eq!(word, 0x0000_0013);
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn software_dispatch_never_enters_host_routing_for_scalar_accesses() {
        let mut state = VMState::new(GuestMemory::PAGE_SIZE as usize);
        state.memory.store_word(0x100, 0x0000_0013).unwrap();
        state.pc = 0x100;

        assert_eq!(state.load_word(0x100).unwrap(), 0x0000_0013);
        state.store_halfword(0x104, 0xBEEF).unwrap();
        assert_eq!(state.load_halfword(0x104).unwrap(), 0xBEEF);
        state.store_byte(0x106, 0xAA).unwrap();
        assert_eq!(state.load_byte(0x106).unwrap(), 0xAA);
        assert_eq!(state.fetch_instruction().unwrap(), (0x0000_0013, false));
        assert_eq!(
            state.load_instruction_scalar::<4>(0x100).unwrap(),
            0x0000_0013
        );
        state
            .store_instruction_scalar::<4>(0x108, 0x1122_3344)
            .unwrap();

        assert_eq!(
            state.host_access_context_queries.get(),
            0,
            "Software dispatch must not inspect Host ownership per scalar access"
        );
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn instruction_binding_reuses_identity_and_refreshes_source_pc() {
        let mut state = VMState::new(GuestMemory::PAGE_SIZE as usize);
        let bound = HostAccessContext::Kernel {
            publication_id: 17,
            active_view_id: 3,
            active_view_epoch: 29,
            canonical_generation: 41,
            source_guest_pc: 0,
        };
        *state.host_instruction_binding.borrow_mut() =
            Some(crate::core::host_mmu::publication::InstructionAccessBinding::for_test(bound));
        state.pc = 0x804;

        assert_eq!(
            state.host_access_context_for_instruction().unwrap(),
            Some(bound.with_source_pc(0x804)),
            "a lexical instruction scope must reuse its validated identity but keep fault attribution dynamic"
        );
        assert_eq!(
            state.host_access_context_queries.get(),
            0,
            "a bound ordinary instruction must not re-enter the full Host owner/window lookup"
        );
    }

    const MEMORY_SIZE: usize = 64;
    const WRITE_ADDR: u32 = 16;
    const READ_ADDR: u32 = 17;
    const SENTINEL: u8 = 0xAA;

    fn state_with_sentinel() -> VMState {
        let mut state = VMState::new(MEMORY_SIZE);
        state.memory.fill_bytes(0, MEMORY_SIZE, SENTINEL).unwrap();
        state
    }

    fn assert_write(data: &[u8]) {
        let mut state = state_with_sentinel();
        let input = data.to_vec();

        state
            .store_bytes(&input, WRITE_ADDR, data.len() as u32)
            .unwrap();

        let actual: Vec<u8> = (0..data.len())
            .map(|offset| state.memory.load_byte(WRITE_ADDR + offset as u32).unwrap())
            .collect();
        assert_eq!(actual, data);
        assert_eq!(state.memory.load_byte(WRITE_ADDR - 1).unwrap(), SENTINEL);
        assert_eq!(
            state
                .memory
                .load_byte(WRITE_ADDR + data.len() as u32)
                .unwrap(),
            SENTINEL
        );
    }

    fn assert_read(expected: &[u8]) {
        let mut state = state_with_sentinel();
        state.memory.write_bytes(READ_ADDR, expected).unwrap();

        let mut actual = Vec::new();
        state
            .load_bytes(&mut actual, READ_ADDR, expected.len() as u32)
            .unwrap();

        assert_eq!(actual, expected);
    }

    #[test]
    fn writes_bytes_to_memory() {
        // write 3 bytes to memory
        assert_write(&[0x01, 0x02, 0x03]);

        // write 4 bytes to memory
        assert_write(&[0x10, 0x20, 0x30, 0x40]);

        // write 8 bytes to memory
        assert_write(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);

        // write 9 bytes to memory
        assert_write(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09])
    }

    #[test]
    fn reads_bytes_from_memory() {
        // Read 3 bytes from an unaligned address.
        assert_read(&[0x01, 0x02, 0x03]);

        // Read 4 bytes from an unaligned address.
        assert_read(&[0x10, 0x20, 0x30, 0x40]);

        // Read 8 bytes from an unaligned address.
        assert_read(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);

        // Read 9 bytes from an unaligned address.
        assert_read(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09]);
    }

    // ----------------------- Story 19.4: AD-3 dispose_slot_backings -----------------------

    fn four_member_directory() -> crate::core::domain_load::MemberDirectoryBlueprint {
        use crate::core::domain_load::{
            MemberDirectoryEntry, MemberIndex, MemberPageBlueprint, MemberPageClass, MemberState,
            PageResetBaseV1, PageResetRecipeV1,
        };
        let members = (0..4)
            .map(|i| MemberDirectoryEntry {
                member_index: MemberIndex(i),
                package_id: 1,
                unit_index: i,
                contract_artifact_id: u64::from(i) + 1,
                code_artifact_id: u64::from(i) + 1,
                artifact_digest: [i as u8 + 1; 32],
                member_base_offset: i * 0x1000,
                initial_sp_offset: (i + 1) * 0x1000,
                runtime_data_offset: 0,
                first_link: 0,
                link_count: 0,
                state: MemberState::declared(),
                pages: vec![MemberPageBlueprint {
                    member_page_offset: 0,
                    class: MemberPageClass::Data,
                    reset: Some(PageResetRecipeV1 {
                        base: PageResetBaseV1::ZeroPage,
                        relocations: Vec::new(),
                        runtime_patches: Vec::new(),
                    }),
                }],
            })
            .collect();
        crate::core::domain_load::MemberDirectoryBlueprint {
            members,
            link_span: 0,
            domain_span: 4 * 0x1000,
        }
    }

    /// Builds a VMState with a 4-page multi-member private slot backing bound to
    /// identity backend pages 4..7, configured like the `bootstrap_identity_pages`
    /// fixtures so the reclaimed byte stream is deterministic.
    /// Returns (VMState, view_id) so the caller can retire the active view.
    fn state_with_retired_private_backing(
        key: [u8; 32],
        store: Arc<Mutex<HostBackingStore>>,
    ) -> (VMState, u32) {
        use crate::core::memory_view::{MemoryBackendConfig, bootstrap_identity_pages};

        let mut state = VMState::new(0x10000);
        state.set_host_backing_store(store);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: 16,
            alloc_base_page: 8,
            alloc_limit_page: 16,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 2,
        });
        let view = state.memory_views.create_slot_view(0).unwrap();
        bootstrap_identity_pages(&mut state.memory_views, 0x4000, 4, PAGE_R | PAGE_W, None)
            .unwrap();
        state.memory_views.mark_slot_private(0x4000, 4, 0).unwrap();
        state
            .memory_views
            .set_view_perm(view, 0x4000, 4, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        state
            .memory_views
            .publish_cold_backing_for_load_with_directory(0, 7, key, view, &four_member_directory())
            .unwrap();
        (state, view)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn host_return_fixture(store: Arc<Mutex<HostBackingStore>>) -> VMState {
        let (mut state, _) = state_with_retired_private_backing([0xBA; 32], store);
        for page in 4..8 {
            state
                .memory
                .write_bytes(page * 4096, &[page as u8; 4096])
                .unwrap();
        }
        state.initialize_host_mmu_runtime().unwrap();
        let transaction = super::super::memory_txn::MemoryTransaction::begin(&state.memory_views);
        let runtime = state.host_mmu_runtime.as_mut().unwrap();
        let candidate = runtime
            .prepare_transaction(transaction, &mut state.memory_views, &state.memory, None)
            .unwrap();
        runtime.install(candidate).unwrap();
        for page in 4..8 {
            state
                .memory
                .write_bytes(page * 4096, &[0xEE; 4096])
                .unwrap();
        }
        state.termination = Some(TransactionTerminationV1 {
            class: VmExitClass::Completed,
            cause: 0,
            status: 0,
            material_bytes: 0,
            receipt: [0; 32],
            gas_spent: 1,
            reclaim_permitted: false,
        });
        state
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn h4_material_return_fixture() -> (VMState, super::super::guest_memory::SharedPage) {
        use crate::core::memory_view::bootstrap_identity_pages;
        let store = Arc::new(Mutex::new(HostBackingStore::new()));
        let (mut state, _) = state_with_retired_private_backing([0xBA; 32], store);
        state.memory = GuestMemory::new_sparse(0x10000);
        bootstrap_identity_pages(&mut state.memory_views, 0, 1, PAGE_R, None).unwrap();
        let source = Arc::new([0x6B; 4096]);
        state.memory.adopt_shared_page(0, source.clone()).unwrap();
        for page in 4..8 {
            state
                .memory
                .write_bytes(page * 4096, &[page as u8; 4096])
                .unwrap();
        }
        state.initialize_host_mmu_runtime().unwrap();
        state.enable_host_material_reuse().unwrap();
        let transaction = super::super::memory_txn::MemoryTransaction::begin(&state.memory_views);
        let runtime = state.host_mmu_runtime.as_mut().unwrap();
        let candidate = runtime
            .prepare_transaction(transaction, &mut state.memory_views, &state.memory, None)
            .unwrap();
        runtime.install(candidate).unwrap();
        state.termination = Some(TransactionTerminationV1 {
            class: VmExitClass::Completed,
            cause: 0,
            status: 0,
            material_bytes: 0,
            receipt: [0; 32],
            gas_spent: 1,
            reclaim_permitted: false,
        });
        (state, source)
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn h4_material_handoff_waits_for_reclaim_and_survives_same_engine_reuse() {
        let (mut state, source) = h4_material_return_fixture();
        assert!(state.enable_host_material_reuse().is_err());
        assert!(state.host_material_cache.is_none());
        assert!(
            state
                .host_mmu_runtime
                .as_ref()
                .unwrap()
                .material_cache
                .as_ref()
                .unwrap()
                .lookup(&source)
                .is_none()
        );
        state.reclaim().unwrap();
        assert!(
            state
                .host_material_cache
                .as_ref()
                .unwrap()
                .lookup(&source)
                .is_some()
        );
        // The backing store/session has not been released yet; no new runtime.
        assert!(state.prepare_reclaimed_host_engine().is_err());
        state.release_reclaimed_session().unwrap();
        state.prepare_reclaimed_host_engine().unwrap();
        assert!(state.host_material_cache.is_none());
        assert!(
            state
                .host_mmu_runtime
                .as_ref()
                .unwrap()
                .material_cache
                .as_ref()
                .unwrap()
                .lookup(&source)
                .is_some()
        );
        // Abandoning this next bootstrap discards the cached bytes, yet leaves
        // an empty enabled cache so a later valid transaction can repopulate it.
        state.reclaim().unwrap();
        assert!(
            state
                .host_material_cache
                .as_ref()
                .unwrap()
                .lookup(&source)
                .is_none()
        );
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn h4_material_handoff_failure_keeps_engine_closed_and_retry_drops_candidate() {
        let (mut state, source) = h4_material_return_fixture();
        state
            .host_mmu_runtime
            .as_ref()
            .unwrap()
            .canonical()
            .fail_close_once_for_test();
        assert!(state.reclaim().is_err());
        assert!(state.host_material_cache.is_none());
        assert!(state.release_reclaimed_session().is_err());
        assert!(state.prepare_reclaimed_host_engine().is_err());
        state.reclaim().unwrap();
        assert!(
            state
                .host_material_cache
                .as_ref()
                .unwrap()
                .lookup(&source)
                .is_none()
        );
        state.release_reclaimed_session().unwrap();
        state.prepare_reclaimed_host_engine().unwrap();
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn h4_material_cache_is_unavailable_to_software_and_aborted_transactions() {
        let mut software = VMState::new(0x10000);
        assert!(software.enable_host_material_reuse().is_err());
        assert!(software.host_material_cache.is_none());
        let (mut state, source) = h4_material_return_fixture();
        state.termination = None; // Abandon/host-fault is non-committable.
        state.reclaim().unwrap();
        assert!(
            state
                .host_material_cache
                .as_ref()
                .unwrap()
                .lookup(&source)
                .is_none()
        );
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_runtime_lifecycle_close_and_finish_retry_export_once_and_consume_one_permit() {
        let store = Arc::new(Mutex::new(HostBackingStore::new()));
        let mut state = host_return_fixture(store.clone());
        let authority = ReclaimAuthority::new();
        state.reclaim_permit = Some(authority.issue(77));
        let probe = Rc::new(RefCell::new(ReclaimProbe {
            phase: ReclaimTestPhase::Terminated,
            fail_begin_once: false,
            fail_finish_once: true,
            begin_calls: 0,
            finish_calls: 0,
        }));
        state.ledger = Some(Box::new(InjectedReclaimLedger {
            probe: probe.clone(),
            permit_nonce: 77,
            reclaim_authority: authority,
        }));
        state
            .host_mmu_runtime
            .as_ref()
            .unwrap()
            .canonical()
            .fail_close_once_for_test();
        let error = state.reclaim().unwrap_err();
        assert!(
            error.starts_with("HostFault: ") && error.contains("munmap"),
            "{error}"
        );
        assert_eq!(probe.borrow().begin_calls, 1);
        assert_eq!(probe.borrow().finish_calls, 0);
        assert!(state.release_reclaimed_session().is_err());
        assert!(state.ensure_execution_active().is_err());
        assert!(
            store
                .lock()
                .unwrap()
                .lookup_retired_by_key([0xBA; 32])
                .is_none()
        );
        assert!(state.pending_host_handoff.is_some());

        assert!(
            state
                .reclaim()
                .unwrap_err()
                .contains("injected finish failure")
        );
        assert_eq!(probe.borrow().begin_calls, 1);
        assert_eq!(probe.borrow().finish_calls, 1);
        assert!(state.host_mmu_runtime.is_none());
        assert!(state.pending_host_handoff.is_none());
        assert!(state.reclaim_permit.is_some());
        assert!(state.release_reclaimed_session().is_err());
        let before = format!("{:?}", store.lock().unwrap());
        state.reclaim().unwrap();
        assert_eq!(probe.borrow().begin_calls, 1);
        assert_eq!(probe.borrow().finish_calls, 2);
        assert_eq!(format!("{:?}", store.lock().unwrap()), before);
        state.release_reclaimed_session().unwrap();
        let mut store = store.lock().unwrap();
        let id = store.lookup_retired_by_key([0xBA; 32]).unwrap();
        let lease = store.lease(id).unwrap();
        let pages = store.take_pages(id).unwrap();
        assert_eq!(
            pages.iter().map(|page| page[0]).collect::<Vec<_>>(),
            vec![4, 5, 6, 7]
        );
        store.quarantine_leased(lease).unwrap();
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_runtime_lifecycle_export_fault_never_publishes_partial_or_software_bytes() {
        use crate::core::host_mmu::HostPageProtection;
        let store = Arc::new(Mutex::new(HostBackingStore::new()));
        let mut state = host_return_fixture(store.clone());
        state
            .host_mmu_runtime
            .as_ref()
            .unwrap()
            .canonical()
            .force_control_os_protection_for_test(6 * 4096, HostPageProtection::None)
            .unwrap();
        assert!(state.reclaim().unwrap_err().starts_with("HostFault: "));
        assert!(
            store
                .lock()
                .unwrap()
                .lookup_retired_by_key([0xBA; 32])
                .is_none()
        );
        // The failed export is permanently disqualified even if the next close
        // succeeds; no read is needed to clean a faulted mapping.
        state.reclaim().unwrap();
        assert_eq!(store.lock().unwrap().resident_page_count(), 0);
        assert!(state.host_mmu_runtime.is_none());
        assert!(state.pending_host_handoff.is_none());
        state.release_reclaimed_session().unwrap();
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_runtime_lifecycle_cache_capacity_retry_retains_payload_after_physical_close() {
        use crate::core::backing_store::{ArenaConfig, BackingReturn};
        let store = Arc::new(Mutex::new(
            HostBackingStore::with_config(ArenaConfig {
                arena_capacity_pages: 4,
                low_watermark_pages: 0,
                high_watermark_pages: 4,
            })
            .unwrap(),
        ));
        let mut occupied = vec![Box::new([9; BACKING_PAGE_SIZE]); 4];
        let (other, _) = store
            .lock()
            .unwrap()
            .return_host_pages(
                BackingReturn {
                    key: [9; 32],
                    member_count: 1,
                    lease: None,
                    frozen: &[],
                },
                &mut occupied,
            )
            .unwrap();
        let lease = store.lock().unwrap().lease(other).unwrap();
        let mut state = host_return_fixture(store.clone());
        let error = state.reclaim().unwrap_err();
        assert!(
            error.starts_with("HostFault: ") && error.contains("capacity"),
            "{error}"
        );
        assert!(state.host_mmu_runtime.is_none());
        assert!(state.pending_host_handoff.is_some());
        assert!(state.release_reclaimed_session().is_err());
        store.lock().unwrap().quarantine_leased(lease).unwrap();
        state.reclaim().unwrap();
        let mut store = store.lock().unwrap();
        let id = store.lookup_retired_by_key([0xBA; 32]).unwrap();
        let lease = store.lease(id).unwrap();
        assert_eq!(store.take_pages(id).unwrap()[0][0], 4);
        store.quarantine_leased(lease).unwrap();
    }

    /// Story 19.4 Task 5.2 / AC-6: a committable termination retires the resident
    /// backing into the factory store under its stable `DomainLoadKey`, preserving
    /// per-member frozen dirty sets and the clean resident byte stream.
    #[test]
    fn dispose_slot_backings_retires_committable_backing_into_store() {
        use crate::core::backing_store::BackingState;
        use crate::core::domain_load::MemberIndex;

        const KEY: [u8; 32] = [0xAB; 32];

        let store = Arc::new(Mutex::new(HostBackingStore::new()));
        let (mut state, view) = state_with_retired_private_backing(KEY, store.clone());

        // Dirty member 0 (identity page 4) and member 2 (identity page 6);
        // members 1 and 3 stay clean.
        state.memory.write_bytes(0x4000, &[0x11; 4096]).unwrap();
        state.memory.write_bytes(0x6000, &[0x22; 4096]).unwrap();

        state
            .memory_views
            .retire_view_backing(view, &mut state.memory)
            .unwrap();
        assert_eq!(state.memory_views.retired_backing_owners(), vec![0]);

        state.termination = Some(TransactionTerminationV1 {
            class: VmExitClass::Completed,
            cause: 0,
            status: 0,
            material_bytes: 0,
            receipt: [0; 32],
            gas_spent: 1,
            reclaim_permitted: false,
        });

        state.reclaim().unwrap();

        let mut store = store.lock().unwrap();
        let id = store
            .lookup_retired_by_key(KEY)
            .expect("committed backing published to store under its stable key");
        assert_eq!(store.state(id), Some(BackingState::RetiredResident));
        assert_eq!(store.key(id), Some(KEY));
        assert_eq!(store.member_count(id), Some(4));
        assert_eq!(store.page_count(id), Some(4));

        // Only the actually-written members are frozen, mapped to canonical store
        // page indices (member 0 -> 0, member 2 -> 2), never a legacy flat set.
        assert_eq!(
            store
                .frozen_dirty_pages(id, MemberIndex(0))
                .map(|set| set.iter().copied().collect::<Vec<u32>>()),
            Some(vec![0])
        );
        assert_eq!(
            store
                .frozen_dirty_pages(id, MemberIndex(2))
                .map(|set| set.iter().copied().collect::<Vec<u32>>()),
            Some(vec![2])
        );
        assert!(
            store
                .frozen_dirty_pages(id, MemberIndex(1))
                .is_none_or(|set| set.is_empty()),
            "untouched member 1 must stay clean"
        );

        // The byte stream survives the retire: dirty pages carry their sentinels,
        // clean pages stay zero.
        let lease = store.lease(id).unwrap();
        let pages = store.take_pages(id).unwrap();
        assert_eq!(pages.len(), 4);
        assert_eq!(
            pages[0][0], 0x11,
            "member 0 dirty bytes survive into the store"
        );
        assert_eq!(
            pages[2][0], 0x22,
            "member 2 dirty bytes survive into the store"
        );
        assert_eq!(
            &pages[1][..],
            &[0x00; 4096][..],
            "member 1 clean page stays zero"
        );
        store.attach_pages(id, pages).unwrap();
        store.retire_leased(lease, &[]).unwrap();
    }

    /// Story 19.4 Task 5.3 / AC-7: a non-committable termination (no terminal class
    /// yet) must not publish a retired cold-built backing into the resident pool,
    /// so a later transaction can never observe the failed transaction's bytes.
    #[test]
    fn dispose_slot_backings_drops_cold_backing_on_non_committable_termination() {
        const KEY: [u8; 32] = [0xCD; 32];

        let store = Arc::new(Mutex::new(HostBackingStore::new()));
        let (mut state, view) = state_with_retired_private_backing(KEY, store.clone());

        state.memory.write_bytes(0x4000, &[0x77; 4096]).unwrap();
        state
            .memory_views
            .retire_view_backing(view, &mut state.memory)
            .unwrap();

        // No termination => `termination_is_committable()` is false, mirroring a
        // host-fault abandon before the kernel staged any material.
        assert!(state.termination.is_none());
        state.reclaim().unwrap();

        let store = store.lock().unwrap();
        assert_eq!(
            store.lookup_retired_by_key(KEY),
            None,
            "a failed transaction must never publish its backing into the resident pool"
        );
    }

    #[test]
    fn suite5_terminal_root_is_retired_only_into_a_committable_cache() {
        for committed in [false, true] {
            let store = Arc::new(Mutex::new(HostBackingStore::new()));
            let (mut state, view) = state_with_retired_private_backing([0xCE; 32], store.clone());
            state.execution_profile =
                Some(super::super::module_runtime::AdmittedExecutionProfile {
                    requires_canonical_dispatcher: false,
                    suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
                    observe_limit: 20,
                    observe_cost: Default::default(),
                });
            state.memory.write_bytes(0x4000, &[0x66; 4]).unwrap();
            assert_eq!(state.memory_views.active_backing_owner(view), Ok(0));
            if committed {
                state.termination = Some(TransactionTerminationV1 {
                    class: VmExitClass::Completed,
                    cause: 0,
                    status: 0,
                    material_bytes: 0,
                    receipt: [0; 32],
                    gas_spent: 1,
                    reclaim_permitted: false,
                });
            }
            state.reclaim().unwrap();
            assert_eq!(
                store
                    .lock()
                    .unwrap()
                    .lookup_retired_by_key([0xCE; 32])
                    .is_some(),
                committed
            );
            assert!(state.memory_views.resolve_view(view).is_none());
        }
    }

    #[cfg(feature = "e07-lifetime-retain")]
    #[test]
    fn g5_archived_store_lease_is_settled_at_success_and_failure_reclaim() {
        use crate::core::backing_store::BackingState;
        for committed in [true, false] {
            let key = [0x75; 32];
            let store = Arc::new(Mutex::new(HostBackingStore::new()));
            let (mut state, view) = state_with_retired_private_backing(key, store.clone());
            let (id, lease, pages) = {
                let mut arena = store.lock().unwrap();
                let id = arena
                    .publish_with_pages(
                        key,
                        4,
                        (0..4).map(|i| Box::new([0x70 + i; 4096])).collect(),
                    )
                    .unwrap();
                arena.retire(id, &[]).unwrap();
                let lease = arena.lease(id).unwrap();
                (id, lease, arena.take_pages(id).unwrap())
            };
            for (offset, page) in pages.into_iter().enumerate() {
                state.memory.adopt_page(4 + offset as u32, page).unwrap();
            }
            state.memory_views.set_backing_store_lease(0, id, lease);
            state
                .memory_views
                .retire_view_backing(view, &mut state.memory)
                .unwrap();
            state.memory_views.replace_retired_backing(0).unwrap();
            assert_eq!(state.memory_views.lifetime_history_leases().len(), 1);
            assert_eq!(state.memory.load_word(0x4000).unwrap(), 0x70707070);
            if committed {
                state.termination = Some(TransactionTerminationV1 {
                    class: VmExitClass::Completed,
                    cause: 0,
                    status: 0,
                    material_bytes: 0,
                    receipt: [0; 32],
                    gas_spent: 1,
                    reclaim_permitted: false,
                });
            }
            state.reclaim().unwrap();
            assert!(state.memory_views.lifetime_history_leases().is_empty());
            assert!(state.memory_views.retired_backing_owners().is_empty());
            let arena = store.lock().unwrap();
            assert!(!arena.has_any_lease());
            assert_eq!(arena.resident_page_count(), 0);
            assert!(arena.lookup_retired_by_key(key).is_none());
            assert_eq!(
                arena.state(id),
                Some(if committed {
                    BackingState::Evicted
                } else {
                    BackingState::Quarantined
                })
            );
        }
    }

    #[cfg(all(feature = "e07-lifetime", feature = "test-support"))]
    mod lifetime_p4_state_tests {
        include!("g5_p4_state_tests.rs");
    }
}
