//! Explicit, feature-gated diagnostics for out-of-crate VM conformance probes.
//!
//! These values are detached copies. They are not guest ABI records, are never mapped
//! into guest memory, and cannot be used to mutate interpreter-private state.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use super::call_gate::ExecutionMode;

/// Logical mode captured in a [`VmDiagnosticSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticExecutionMode {
    User,
    Kernel,
}

/// Stable, typed checkpoints emitted by the real interpreter when `test-support`
/// is enabled.  They are deliberately descriptive rather than prescriptive: an
/// observer can prove which trusted transition ran, but cannot change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxPlaneObservationKind {
    /// Kernel sequential execution page binding. status=1 means the actual immutable page matched.
    KernelCfiPageBindingChecked,
    /// Immutable provenance check for sequential execution on ordinary module pages.
    ModuleCfiPageBindingChecked,
    // Production loop selection for explicit security binding diagnostics only. This value grants no permissions.
    SecurityLoopSelected,
    EcallEnter,
    /// One successfully completed physical Observe query (not a helper cache hit).
    EffectObserveCompleted,
    /// The authoritative Stage query over the same monotone object watches.
    EffectStageWrites,
    InitialStagingPrepared,
    InitialStagingClaimed,
    UserOutputBeforeHcall,
    UserOutputAfterHcall,
    EffectObserveBefore,
    EffectObserveAfter,
    ObjectMaterializationCopied,
    /// USER presented an HCALL-family id and the call gate redirected it to
    /// `UserPrivilegedEcall`; the host dispatcher was not entered.
    UserHcallRejected,
    /// The current deterministic host-call stand-in served HCALL_STATE_READ.
    /// This is intentionally distinct from a real ledger read.
    StateReadStandIn,
    UserToKernel,
    ContextValidated,
    ContextInstalled,
    MemoryCandidateReady,
    MemoryPublished,
    /// A retired backing was leased from the factory store and restored into
    /// the current transaction.
    BackingRestored,
    BackingRetired,
    BackingEvicted,
    /// A view id became permanently invalid after its projections and backing
    /// were released. This is test-only lifecycle evidence, not a guest ABI.
    MemoryViewDestroyed,
    /// A real interpreter translation denied a USER/KERNEL memory access.
    MemoryAccessFault,
    /// Trusted Kernel/Host access termination, distinct from a recoverable
    /// Guest mapping rejection. Does not change the fault classification.
    TrustedMemoryAccessFault,
    /// A successful USER word access to a published Object backing page.
    ObjectLoad,
    ObjectStore,
    /// The real interpreter retired the instruction at a source-built Kernel
    /// symbol selected by the acceptance harness. `call_id` carries the
    /// harness-owned checkpoint tag; this is observation only.
    KernelCheckpoint,
    /// Successful interpreter store into a harness-selected Kernel symbol.
    KernelMemoryWrite,
    FaultInjected,
    HcallReturned,
    HcallCharge,
    Reclaimed,
}

/// Narrow, one-shot failure points used by foundation acceptance tests.
///
/// Production builds cannot name this type because the containing module is
/// compiled only with `test-support`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TxPlaneFaultPoint {
    MemoryBeforePublish,
    ContextBeforeInstall,
    LedgerBeforeAtomicCommit,
    MemoryServiceExhausted,
    HostResponseAllocation,
    KernelContextMalformed,
    UserInstructionCorrupted,
}

/// Detached evidence produced by one trusted interpreter transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxPlaneExecutionEvent {
    /// Read-only USER trap snapshots: object handle, virtual page, backend page,
    /// first word, and that object's authoritative sticky dirty pages. Unlike
    /// per-access tracing this also observes the accelerated Host path.
    pub object_words: Vec<(u32, u32, u32, u32, Vec<u32>)>,
    /// Actual object projections after atomic Memory publication. None means
    /// this checkpoint did not sample mappings; an empty sample means none exist.
    pub object_pages: Option<Vec<ObjectPageObservation>>,
    pub output_before: Vec<u8>,
    pub reset_counts: Vec<(&'static str, u64)>,
    pub checkpoint_a0: Option<u32>,
    /// Raw second argument, including Rust calls whose a0 is a return pointer.
    pub checkpoint_a1: Option<u32>,
    pub kernel_write: Option<KernelMemoryWrite>,
    pub sequence: u64,
    pub transaction_id: u64,
    pub kind: TxPlaneObservationKind,
    pub mode: Option<DiagnosticExecutionMode>,
    pub call_id: Option<u32>,
    /// First request word for KCALLs whose semantic variant is selected there.
    /// Populated for CALL import, OBJECT_LOOKUP kind and OBJECT_DELETE Grant.
    pub request_selector: Option<u32>,
    /// OBJECT_LOOKUP's value or CALL's first ObjectValueSlot REQUEST parent
    /// Grant, captured from a complete request before entering the Kernel.
    pub request_value: Option<u32>,
    pub status: Option<u32>,
    pub pc: Option<u32>,
    pub memory_view: Option<u32>,
    pub owner_slot: Option<u32>,
    /// Trusted `MemoryViewMetadata::execution_epoch` for `memory_view`.
    pub generation: Option<u64>,
    /// Virtual address rejected by a real memory translation.
    pub fault_address: Option<u32>,
    /// Virtual address of a successfully translated Object word access.
    pub access_address: Option<u32>,
    /// Live view whose slot window contains `fault_address`, when unique.
    pub fault_address_view: Option<u32>,
    /// Owner of `fault_address_view`, kept separate from the faulting slot.
    pub fault_address_owner_slot: Option<u32>,
    pub fault_point: Option<TxPlaneFaultPoint>,
    pub object_ids: Vec<u32>,
    pub write_bits: Vec<bool>,
    pub output_bytes: Vec<u8>,
    pub output_address: Option<u32>,
    pub dirty_backend_pages: Vec<u32>,
    pub gas_remaining: Option<u64>,
    pub copy_operations: u64,
    pub copied_bytes: u64,
}

impl TxPlaneExecutionEvent {
    pub(crate) fn new(transaction_id: u64, kind: TxPlaneObservationKind) -> Self {
        Self {
            object_words: Vec::new(),
            object_pages: None,
            output_before: Vec::new(),
            reset_counts: Vec::new(),
            checkpoint_a0: None,
            checkpoint_a1: None,
            kernel_write: None,
            sequence: 0,
            transaction_id,
            kind,
            mode: None,
            call_id: None,
            request_selector: None,
            request_value: None,
            status: None,
            pc: None,
            memory_view: None,
            owner_slot: None,
            generation: None,
            fault_address: None,
            access_address: None,
            fault_address_view: None,
            fault_address_owner_slot: None,
            fault_point: None,
            object_ids: Vec::new(),
            write_bits: Vec::new(),
            output_bytes: Vec::new(),
            output_address: None,
            dirty_backend_pages: Vec::new(),
            gas_remaining: None,
            copy_operations: 0,
            copied_bytes: 0,
        }
    }
}

/// Host-only read observation, never a guest request or authorization input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectPageObservation {
    pub object_handle: u32,
    pub view: u32,
    pub owner_slot: u32,
    pub generation: u64,
    pub virtual_page: u32,
    pub backend_page: u32,
    pub perm: u32,
    pub immutable_backing: bool,
}

/// Detached bytes actually written; tags identify symbols, never semantic state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelMemoryWrite {
    pub tag: u32,
    pub address: u32,
    pub offset: u32,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Default)]
struct ObserverState {
    events: Vec<TxPlaneExecutionEvent>,
    functional: BTreeMap<u64, FunctionalExecutionEvidence>,
    object_access_seen: BTreeSet<(u64, u32, u32, u32, bool)>,
}

/// Inputs to the independent E01 meter, not copies of the authoritative balance.
#[derive(Debug, Clone, Default)]
pub struct FunctionalExecutionEvidence {
    pub instruction_classes: [u64; 3], // base, load/store, RV32M
    pub instruction_charge_failed: bool,
    pub failed_instruction: Option<u32>,
    pub hcall_charges: Vec<(u32, u32, u32, bool)>,
    /// G3 diagnostic-only successful Host dispatches: id, bytes, mutually
    /// exclusive admission/charge, copy, decode+rule, result-write nanoseconds.
    pub g3_host_phases: Vec<(u32, u32, [u64; 4])>,
    /// Charged instruction attempts by (USER=0/KERNEL=1/SECURITY=2, view, PC).
    /// A charged instruction may subsequently trap: these are not retired counts.
    pub g3_pc_counts: BTreeMap<(u8, u32, u32), u64>,
    #[cfg(feature = "e07-security-attribution")]
    pub g3_stage_clock: super::g3_stage_clock::StageClock,
    #[cfg(feature = "e07-security-attribution")]
    g3_clock_origin: Option<std::time::Instant>,
    pub traps: Vec<txplane_abi::suite::stable_v1::trap::TrapRecordV1>,
}

/// Cloneable, read-only evidence sink for out-of-crate foundation tests.
#[derive(Debug, Clone)]
pub struct TxPlaneExecutionObserver {
    state: Arc<Mutex<ObserverState>>,
    sequence: Arc<AtomicU64>,
    kernel_stack_min_sp: Arc<AtomicU32>,
}

impl Default for TxPlaneExecutionObserver {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(ObserverState::default())),
            sequence: Arc::new(AtomicU64::new(0)),
            kernel_stack_min_sp: Arc::new(AtomicU32::new(u32::MAX)),
        }
    }
}

impl TxPlaneExecutionObserver {
    pub fn functional_evidence(&self) -> BTreeMap<u64, FunctionalExecutionEvidence> {
        recover_lock(&self.state).functional.clone()
    }
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct an observer on a host-owned sequence clock. The chain's
    /// feature-gated adapter uses this to put VM and ledger checkpoints on one
    /// total order.
    #[doc(hidden)]
    #[must_use]
    pub fn with_sequence_clock(sequence: Arc<AtomicU64>) -> Self {
        Self {
            state: Arc::new(Mutex::new(ObserverState::default())),
            sequence,
            kernel_stack_min_sp: Arc::new(AtomicU32::new(u32::MAX)),
        }
    }

    pub(crate) fn record(&self, mut event: TxPlaneExecutionEvent) {
        event.sequence = self
            .sequence
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        let mut state = recover_lock(&self.state);
        state.events.push(event);
    }

    pub(crate) fn record_object_access(&self, mut event: TxPlaneExecutionEvent) {
        let Some(view) = event.memory_view else {
            return;
        };
        let Some(&object) = event.object_ids.first() else {
            return;
        };
        let Some(address) = event.access_address else {
            return;
        };
        let write = event.kind == TxPlaneObservationKind::ObjectStore;
        let mut state = recover_lock(&self.state);
        // A bounded first real access per transaction/view/object/page/direction is
        // enough to prove the branch without streaming every USER load/store.
        if !state.object_access_seen.insert((
            event.transaction_id,
            view,
            object,
            address / 4096,
            write,
        )) {
            return;
        }
        event.sequence = self
            .sequence
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        state.events.push(event);
    }

    /// Copy all evidence accumulated so far.
    #[must_use]
    pub fn snapshot(&self) -> Vec<TxPlaneExecutionEvent> {
        recover_lock(&self.state).events.clone()
    }

    /// Clear evidence between independently executed acceptance cases.
    pub fn clear(&self) {
        let mut state = recover_lock(&self.state);
        state.events.clear();
        state.functional.clear();
        state.object_access_seen.clear();
        self.sequence.store(0, Ordering::SeqCst);
        self.kernel_stack_min_sp.store(u32::MAX, Ordering::Relaxed);
    }

    /// Maximum observed fixed GK service-stack consumption. Module stacks are
    /// separate. None means no instructions were sampled, never a zero peak.
    pub fn kernel_stack_peak_bytes(&self) -> Option<u32> {
        let min = self.kernel_stack_min_sp.load(Ordering::Relaxed);
        let layout = txplane_abi::suite::stable_v1::layout::KERNEL_IMAGE_LAYOUT_V1;
        let top = txplane_abi::suite::stable_v1::layout::KERNEL_BASE
            + layout.stack_base_offset
            + layout.stack_size;
        (min != u32::MAX).then(|| top.saturating_sub(min))
    }
}

#[derive(Debug, Default)]
struct ControllerState {
    kernel_fault: Option<(u32, KernelStateFault)>,
    memory_before_publish: bool,
    context_before_install: bool,
    ledger_before_atomic_commit: bool,
    additional_faults: [bool; 4],
    fault_owner_slots: [Option<u32>; 7],
    fault_hits: [u64; 7],
    fault_skips: [u32; 7],
    kernel_watchpoints: BTreeMap<u32, u32>,
    memory_watchpoints: Vec<(u32, u32, u32)>,
}

/// Explicit test-controller mutation at an exact Kernel PC. Never supplied
/// through a Guest request or the read-only execution observer.
#[derive(Debug, Clone)]
pub enum KernelStateFault {
    Register { index: usize, value: u32 },
    ZeroMemory { address: u32, len: u32 },
}

/// Explicit mutation controller for test-only failure and residency probes.
///
/// Keeping this separate from [`TxPlaneExecutionObserver`] prevents a component
/// that was only given the evidence sink from influencing execution.
#[derive(Debug, Clone, Default)]
pub struct TxPlaneTestController {
    state: Arc<Mutex<ControllerState>>,
    has_memory_watches: Arc<AtomicBool>,
    functional: Arc<AtomicBool>,
    instruction_fault: Arc<AtomicBool>,
    terminal_stage_retry: Arc<AtomicBool>,
}

impl TxPlaneTestController {
    /// Request a host-only second Stage attempt after a real guest Stage ends.
    /// The production ledger guard is unchanged; this is acceptance-only input.
    pub fn arm_terminal_stage_retry(&self) {
        self.terminal_stage_retry.store(true, Ordering::Relaxed);
    }

    pub fn disarm_terminal_stage_retry(&self) {
        self.terminal_stage_retry.store(false, Ordering::Relaxed);
    }

    #[doc(hidden)]
    pub fn terminal_stage_retry_armed(&self) -> bool {
        self.terminal_stage_retry.load(Ordering::Relaxed)
    }

    pub(crate) fn instruction_fault_armed(&self) -> bool {
        self.instruction_fault.load(Ordering::Relaxed)
    }
    pub fn enable_functional_evidence(&self) {
        self.functional.store(true, Ordering::Relaxed);
    }
    pub fn functional_evidence_enabled(&self) -> bool {
        self.functional.load(Ordering::Relaxed)
    }
    /// Register a bounded, non-overlapping region resolved from the exact Kernel
    /// build. Does not write guest memory or alter execution decisions.
    pub fn watch_kernel_memory(&self, address: u32, length: u32, tag: u32) {
        // Stable CALL_ENTER scratch and Grant projection tables span multiple
        // pages (the latter currently exceeds 64 KiB). Keep an explicit test
        // observation bound without truncating the same-build symbol.
        assert!(length > 0 && length <= 256 * 1024);
        let end = address.checked_add(length).expect("watch range overflow");
        let mut state = recover_lock(&self.state);
        assert!(
            state
                .memory_watchpoints
                .iter()
                .all(|(start, stop, _)| end <= *start || address >= *stop)
        );
        state.memory_watchpoints.push((address, end, tag));
        self.has_memory_watches.store(true, Ordering::Relaxed);
    }

    pub(crate) fn memory_writes(&self, address: u32, bytes: &[u8]) -> Vec<KernelMemoryWrite> {
        if !self.has_memory_watches.load(Ordering::Relaxed) {
            return Vec::new();
        }
        let Some(end) = address.checked_add(bytes.len() as u32) else {
            return Vec::new();
        };
        recover_lock(&self.state)
            .memory_watchpoints
            .iter()
            .filter_map(|(start, stop, tag)| {
                let lo = address.max(*start);
                let hi = end.min(*stop);
                (lo < hi).then(|| KernelMemoryWrite {
                    tag: *tag,
                    address: lo,
                    offset: lo - *start,
                    bytes: bytes[(lo - address) as usize..(hi - address) as usize].to_vec(),
                })
            })
            .collect()
    }
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn arm_fault(&self, point: TxPlaneFaultPoint) {
        if point == TxPlaneFaultPoint::UserInstructionCorrupted {
            self.instruction_fault.store(true, Ordering::Relaxed);
        }
        let mut state = recover_lock(&self.state);
        *fault_flag(&mut state, point) = true;
        state.fault_owner_slots[fault_index(point)] = None;
        state.fault_skips[fault_index(point)] = 0;
    }

    /// A missed one-shot injection must not leak into a later history step.
    pub fn disarm_fault(&self, point: TxPlaneFaultPoint) {
        if point == TxPlaneFaultPoint::UserInstructionCorrupted {
            self.instruction_fault.store(false, Ordering::Relaxed);
        }
        let mut state = recover_lock(&self.state);
        *fault_flag(&mut state, point) = false;
        state.fault_owner_slots[fault_index(point)] = None;
        state.fault_skips[fault_index(point)] = 0;
    }

    /// Arm a VM-side failure only for a candidate owned by `owner_slot`.
    ///
    /// This prevents an end-to-end child-publication probe from being consumed
    /// by the root slot's earlier bootstrap Memory/Context transition.
    pub fn arm_fault_for_owner(&self, point: TxPlaneFaultPoint, owner_slot: u32) {
        if point == TxPlaneFaultPoint::UserInstructionCorrupted {
            self.instruction_fault.store(true, Ordering::Relaxed);
        }
        let mut state = recover_lock(&self.state);
        *fault_flag(&mut state, point) = true;
        state.fault_owner_slots[fault_index(point)] = Some(owner_slot);
        state.fault_skips[fault_index(point)] = 0;
    }

    /// Fail one actual occurrence after `skip` matching boundaries. This is
    /// test-support only; it permits real restore/revoke paths to be reached
    /// instead of always failing the first bootstrap publication.
    pub fn arm_fault_after(&self, point: TxPlaneFaultPoint, skip: u32) {
        self.arm_fault(point);
        recover_lock(&self.state).fault_skips[fault_index(point)] = skip;
    }

    #[must_use]
    pub fn fault_hits(&self, point: TxPlaneFaultPoint) -> u64 {
        recover_lock(&self.state).fault_hits[fault_index(point)]
    }

    pub fn arm_kernel_state_fault(&self, pc: u32, fault: KernelStateFault) {
        match fault {
            KernelStateFault::Register { index, .. } => assert!((1..32).contains(&index)),
            KernelStateFault::ZeroMemory { address, len } => {
                assert!((1..=4096).contains(&len) && address.checked_add(len).is_some());
            }
        }
        let mut state = recover_lock(&self.state);
        assert!(state.kernel_fault.is_none(), "unconsumed Kernel fault");
        state.kernel_fault = Some((pc, fault));
    }

    pub(crate) fn take_kernel_state_fault(&self, pc: u32) -> Option<KernelStateFault> {
        let mut state = recover_lock(&self.state);
        if state.kernel_fault.as_ref().is_some_and(|(address, _)| *address == pc) {
            state.kernel_fault.take().map(|(_, fault)| fault)
        } else { None }
    }

    /// Observe execution of one exact instruction in the source-built Kernel.
    ///
    /// Watchpoints are diagnostics only: they neither stop nor mutate the VM.
    pub fn watch_kernel_instruction(&self, address: u32, checkpoint_tag: u32) {
        recover_lock(&self.state)
            .kernel_watchpoints
            .insert(address, checkpoint_tag);
    }

    pub(crate) fn kernel_checkpoint(&self, address: u32) -> Option<u32> {
        recover_lock(&self.state)
            .kernel_watchpoints
            .get(&address)
            .copied()
    }

    /// Consume an armed hook. Public only so a feature-gated host adapter can
    /// implement a ledger-side checkpoint; acceptance code should use
    /// [`Self::arm_fault`] and inspect typed evidence instead.
    #[doc(hidden)]
    pub fn take_fault(&self, point: TxPlaneFaultPoint) -> bool {
        self.take_fault_for_owner(point, None)
    }

    /// Consume an armed hook only when its optional owner selector matches.
    #[doc(hidden)]
    pub fn take_fault_for_owner(
        &self,
        point: TxPlaneFaultPoint,
        observed_owner_slot: Option<u32>,
    ) -> bool {
        let mut state = recover_lock(&self.state);
        let armed = *fault_flag(&mut state, point);
        let selected_owner = state.fault_owner_slots[fault_index(point)];
        let owner_matches = selected_owner.is_none() || selected_owner == observed_owner_slot;
        if armed && owner_matches {
            let skip = &mut state.fault_skips[fault_index(point)];
            if *skip != 0 {
                *skip -= 1;
                return false;
            }
            if point == TxPlaneFaultPoint::UserInstructionCorrupted {
                self.instruction_fault.store(false, Ordering::Relaxed);
            }
            *fault_flag(&mut state, point) = false;
            state.fault_owner_slots[fault_index(point)] = None;
            state.fault_hits[fault_index(point)] =
                state.fault_hits[fault_index(point)].saturating_add(1);
        }
        armed && owner_matches
    }
}

/// VM-internal bundle installed by the chain adapter.
#[derive(Debug, Clone)]
pub(crate) struct TxPlaneTestContext {
    transaction_id: u64,
    observer: TxPlaneExecutionObserver,
    controller: TxPlaneTestController,
}

impl TxPlaneTestContext {
    pub(crate) fn functional_enabled(&self) -> bool {
        self.controller.functional.load(Ordering::Relaxed)
    }
    pub(crate) fn instruction(&self, instruction: u32, compressed: bool, paid: bool) {
        if !self.controller.functional.load(Ordering::Relaxed) {
            return;
        }
        let mut state = recover_lock(&self.observer.state);
        let evidence = state.functional.entry(self.transaction_id).or_default();
        if paid {
            let class = if !compressed && matches!(instruction & 0x7f, 0x03 | 0x23) {
                1
            } else if !compressed && instruction & 0x7f == 0x33 && (instruction >> 25) & 0x7f == 1 {
                2
            } else {
                0
            };
            evidence.instruction_classes[class] += 1;
        } else {
            evidence.instruction_charge_failed = true;
            evidence.failed_instruction = Some(instruction);
        }
    }
    pub(crate) fn hcall_charge(&self, id: u32, input: u32, output: u32, paid: bool) {
        if self.controller.functional.load(Ordering::Relaxed) {
            recover_lock(&self.observer.state)
                .functional
                .entry(self.transaction_id)
                .or_default()
                .hcall_charges
                .push((id, input, output, paid));
        }
    }
    #[cfg(feature = "e07-security-attribution")]
    pub(crate) fn g3_stage_event(&self, id: u8, begin: bool) {
        if !self.functional_enabled() {return;}
        let now=std::time::Instant::now();
        let mut state=recover_lock(&self.observer.state);
        let evidence=state.functional.entry(self.transaction_id).or_default();
        let origin=*evidence.g3_clock_origin.get_or_insert(now);
        let elapsed=now.duration_since(origin).as_nanos() as u64;
        if begin {evidence.g3_stage_clock.begin(id,elapsed)} else {evidence.g3_stage_clock.end(id,elapsed)}
    }
    #[cfg(feature = "e07-security-attribution")]
    pub(crate) fn g3_stage_marker(&self, instruction: u32, source_value: u32) {
        if let Some(id)=super::g3_stage_clock::decode_counter(instruction) {
            if self.functional_enabled() {
                recover_lock(&self.observer.state).functional.entry(self.transaction_id)
                    .or_default().g3_stage_clock.count(id,source_value);
            }
            return;
        }
        if super::g3_stage_clock::decode_marker(instruction).is_none() || !self.functional_enabled() {return;}
        let now=std::time::Instant::now();
        let mut state=recover_lock(&self.observer.state);
        let evidence=state.functional.entry(self.transaction_id).or_default();
        let origin=*evidence.g3_clock_origin.get_or_insert(now);
        evidence.g3_stage_clock.marker(instruction,now.duration_since(origin).as_nanos() as u64);
    }
    #[cfg(feature = "e07-security-attribution")]
    pub(crate) fn g3_host_phases(&self, id: u32, bytes: u32, phases: [u64; 4]) {
        if self.functional_enabled() {
            recover_lock(&self.observer.state).functional.entry(self.transaction_id)
                .or_default().g3_host_phases.push((id, bytes, phases));
        }
    }
    #[cfg(all(feature = "e07-security-attribution", feature = "workload-measurement"))]
    pub(crate) fn g3_instruction_pc(&self, mode: u8, view: u32, pc: u32) {
        if self.functional_enabled() {
            *recover_lock(&self.observer.state).functional.entry(self.transaction_id)
                .or_default().g3_pc_counts.entry((mode, view, pc)).or_default() += 1;
        }
    }
    pub(crate) fn trap(&self, trap: txplane_abi::suite::stable_v1::trap::TrapRecordV1) {
        if self.controller.functional.load(Ordering::Relaxed) {
            recover_lock(&self.observer.state)
                .functional
                .entry(self.transaction_id)
                .or_default()
                .traps
                .push(trap);
        }
    }
    pub(crate) fn observe_kernel_stack(&self, sp: u32) {
        let layout = txplane_abi::suite::stable_v1::layout::KERNEL_IMAGE_LAYOUT_V1;
        let base = txplane_abi::suite::stable_v1::layout::KERNEL_BASE;
        let top = base + layout.stack_base_offset + layout.stack_size;
        // Include the boot page below the stack to expose an overflow. Ignore
        // pre-initialization SP and the separately mapped module/USER stacks.
        if (base..=top).contains(&sp) {
            self.observer
                .kernel_stack_min_sp
                .fetch_min(sp, Ordering::Relaxed);
        }
    }
    pub(crate) fn new(
        transaction_id: u64,
        observer: TxPlaneExecutionObserver,
        controller: TxPlaneTestController,
    ) -> Self {
        Self {
            transaction_id,
            observer,
            controller,
        }
    }

    pub(crate) fn event(&self, kind: TxPlaneObservationKind) -> TxPlaneExecutionEvent {
        TxPlaneExecutionEvent::new(self.transaction_id, kind)
    }

    pub(crate) fn record(&self, event: TxPlaneExecutionEvent) {
        self.observer.record(event);
    }

    pub(crate) fn record_object_access(&self, event: TxPlaneExecutionEvent) {
        self.observer.record_object_access(event);
    }

    pub(crate) fn controller(&self) -> &TxPlaneTestController {
        &self.controller
    }
}

fn recover_lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn fault_index(point: TxPlaneFaultPoint) -> usize {
    match point {
        TxPlaneFaultPoint::MemoryBeforePublish => 0,
        TxPlaneFaultPoint::ContextBeforeInstall => 1,
        TxPlaneFaultPoint::LedgerBeforeAtomicCommit => 2,
        TxPlaneFaultPoint::MemoryServiceExhausted => 3,
        TxPlaneFaultPoint::HostResponseAllocation => 4,
        TxPlaneFaultPoint::KernelContextMalformed => 5,
        TxPlaneFaultPoint::UserInstructionCorrupted => 6,
    }
}

fn fault_flag(state: &mut ControllerState, point: TxPlaneFaultPoint) -> &mut bool {
    match point {
        TxPlaneFaultPoint::MemoryBeforePublish => &mut state.memory_before_publish,
        TxPlaneFaultPoint::ContextBeforeInstall => &mut state.context_before_install,
        TxPlaneFaultPoint::LedgerBeforeAtomicCommit => &mut state.ledger_before_atomic_commit,
        other => &mut state.additional_faults[fault_index(other) - 3],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_fault_is_one_shot_and_rearming_resets_skip() {
        let controller = TxPlaneTestController::new();
        let point = TxPlaneFaultPoint::MemoryBeforePublish;
        controller.arm_fault_after(point, 2);
        assert!(!controller.take_fault(point));
        assert!(!controller.take_fault(point));
        assert!(controller.take_fault(point));
        assert!(!controller.take_fault(point));
        assert_eq!(controller.fault_hits(point), 1);
        controller.arm_fault_after(point, 10);
        controller.disarm_fault(point);
        controller.arm_fault_for_owner(point, 2);
        assert!(!controller.take_fault_for_owner(point, Some(1)));
        assert!(controller.take_fault_for_owner(point, Some(2)));
        assert_eq!(controller.fault_hits(point), 2);
    }

    #[test]
    fn object_access_observation_preserves_first_word_on_each_page() {
        let observer = TxPlaneExecutionObserver::new();
        for (address, value) in [(4092, 1u32), (4096, 2), (4096, 3)] {
            let mut event = TxPlaneExecutionEvent::new(1, TxPlaneObservationKind::ObjectLoad);
            event.memory_view = Some(1);
            event.object_ids.push(7);
            event.access_address = Some(address);
            event.output_bytes = value.to_le_bytes().to_vec();
            observer.record_object_access(event);
        }
        let rows = observer.snapshot();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].access_address, Some(4092));
        assert_eq!(rows[1].access_address, Some(4096));
        assert_eq!(rows[1].output_bytes, 2u32.to_le_bytes());
    }

    #[test]
    fn memory_watch_reports_only_written_overlap() {
        let controller = TxPlaneTestController::new();
        assert!(controller.memory_writes(100, &[1, 2]).is_empty());
        controller.watch_kernel_memory(100, 4, 7);
        assert!(controller.memory_writes(104, &[1]).is_empty());
        let events = controller.memory_writes(98, &[0, 1, 2, 3, 4]);
        assert_eq!(
            events,
            vec![KernelMemoryWrite {
                tag: 7,
                address: 100,
                offset: 0,
                bytes: vec![2, 3, 4]
            }]
        );
        assert_eq!(
            controller.memory_writes(102, &[9, 8, 7])[0].bytes,
            vec![9, 8]
        );
        assert_eq!(controller.memory_writes(102, &[9])[0].offset, 2);
    }

    #[test]
    fn memory_watch_preserves_offsets_across_large_kernel_symbols() {
        let controller = TxPlaneTestController::new();
        let base = 0xfc10_0000;
        let length = 48 * 1024;
        controller.watch_kernel_memory(base, length, 7);
        let events = controller.memory_writes(base + length - 2, &[1, 2, 3]);
        assert_eq!(
            events,
            vec![KernelMemoryWrite {
                tag: 7,
                address: base + length - 2,
                offset: length - 2,
                bytes: vec![1, 2],
            }]
        );
        assert!(controller.memory_writes(base + length, &[3]).is_empty());
    }

    #[test]
    fn memory_watch_rejects_empty_oversized_overflowing_and_overlapping_ranges() {
        for (address, length) in [(0, 0), (0, 256 * 1024 + 1), (u32::MAX, 2)] {
            assert!(
                std::panic::catch_unwind(|| {
                    TxPlaneTestController::new().watch_kernel_memory(address, length, 7);
                })
                .is_err()
            );
        }
        let controller = TxPlaneTestController::new();
        controller.watch_kernel_memory(100, 4, 7);
        assert!(
            std::panic::catch_unwind(|| {
                controller.watch_kernel_memory(103, 4, 8);
            })
            .is_err()
        );
    }

    #[test]
    fn owner_targeted_fault_ignores_root_and_is_consumed_by_child_once() {
        let controller = TxPlaneTestController::new();
        let point = TxPlaneFaultPoint::ContextBeforeInstall;
        controller.arm_fault_for_owner(point, 1);

        assert!(!controller.take_fault_for_owner(point, Some(0)));
        assert_eq!(controller.fault_hits(point), 0);
        assert!(controller.take_fault_for_owner(point, Some(1)));
        assert_eq!(controller.fault_hits(point), 1);
        assert!(!controller.take_fault_for_owner(point, Some(1)));
        assert_eq!(controller.fault_hits(point), 1);
    }

    #[test]
    fn missed_fault_can_be_disarmed_without_changing_its_hit_count() {
        let controller = TxPlaneTestController::new();
        let point = TxPlaneFaultPoint::UserInstructionCorrupted;
        controller.arm_fault_for_owner(point, 1);
        assert!(!controller.take_fault_for_owner(point, Some(0)));
        controller.disarm_fault(point);
        assert!(!controller.instruction_fault_armed());
        assert!(!controller.take_fault_for_owner(point, Some(1)));
        assert_eq!(controller.fault_hits(point), 0);
    }

    #[cfg(all(feature = "e07-security-attribution", feature = "workload-measurement"))]
    #[test]
    fn g3_diagnostics_partition_modes_and_clear_without_changing_meter() {
        let observer = TxPlaneExecutionObserver::new();
        let controller = TxPlaneTestController::new();
        let context = TxPlaneTestContext::new(7, observer.clone(), controller.clone());
        context.g3_instruction_pc(1, 0, 100);
        assert!(observer.functional_evidence().is_empty());
        controller.enable_functional_evidence();
        context.g3_instruction_pc(1, 0, 100);
        context.g3_instruction_pc(2, 0, 100);
        context.g3_instruction_pc(1, 0, 100);
        context.g3_instruction_pc(0, 3, 100);
        context.g3_host_phases(0x85000703, 88, [2, 3, 5, 7]);
        let evidence = observer.functional_evidence();
        let m = &evidence[&7];
        assert_eq!(m.g3_pc_counts.len(), 3);
        assert_eq!(m.g3_pc_counts[&(1, 0, 100)], 2);
        assert_eq!(m.g3_pc_counts.values().sum::<u64>(), 4);
        assert_eq!(m.instruction_classes, [0; 3]);
        assert_eq!(m.g3_host_phases, vec![(0x85000703, 88, [2, 3, 5, 7])]);
        observer.clear();
        assert!(observer.functional_evidence().is_empty());
    }

    #[test]
    fn e01_faults_are_one_shot_and_observer_clear_drops_meter_state() {
        for point in [
            TxPlaneFaultPoint::MemoryServiceExhausted,
            TxPlaneFaultPoint::HostResponseAllocation,
            TxPlaneFaultPoint::KernelContextMalformed,
            TxPlaneFaultPoint::UserInstructionCorrupted,
        ] {
            let controller = TxPlaneTestController::new();
            controller.arm_fault_for_owner(point, 1);
            assert!(!controller.take_fault_for_owner(point, Some(0)));
            assert!(controller.take_fault_for_owner(point, Some(1)));
            assert!(!controller.take_fault_for_owner(point, Some(1)));
            assert_eq!(controller.fault_hits(point), 1);
        }
        let observer = TxPlaneExecutionObserver::new();
        let controller = TxPlaneTestController::new();
        controller.enable_functional_evidence();
        let context = TxPlaneTestContext::new(1, observer.clone(), controller);
        context.instruction(0x13, false, true);
        assert_eq!(
            observer.functional_evidence()[&1].instruction_classes,
            [1, 0, 0]
        );
        observer.clear();
        assert!(observer.functional_evidence().is_empty());
    }
}

/// Detached observation of the three interpreter-private TxPlane fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmDiagnosticSnapshot {
    mode: DiagnosticExecutionMode,
    active_memory_view: u32,
    gas_left: u64,
}

impl VmDiagnosticSnapshot {
    pub(crate) fn new(mode: ExecutionMode, active_memory_view: u32, gas_left: u64) -> Self {
        Self {
            mode: match mode {
                ExecutionMode::User => DiagnosticExecutionMode::User,
                ExecutionMode::Kernel => DiagnosticExecutionMode::Kernel,
            },
            active_memory_view,
            gas_left,
        }
    }

    /// Logical execution mode at the instant the snapshot was copied.
    pub const fn mode(self) -> DiagnosticExecutionMode {
        self.mode
    }

    /// Active host-side MemoryView identifier at the instant of the copy.
    pub const fn active_memory_view(self) -> u32 {
        self.active_memory_view
    }

    /// Remaining authoritative gas balance at the instant of the copy.
    pub const fn gas_left(self) -> u64 {
        self.gas_left
    }
}
