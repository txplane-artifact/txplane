//! Linux/x86-64 Host-MMU resource primitives.
//!
//! Feature-enabled, configured VM construction can select this backend for
//! controlled execution paths. It owns address reservations, memfd storage and
//! installed aliases so later mapping transactions cannot use arbitrary host
//! addresses or recycle a still-mapped file offset. Feature selection is not a
//! claim that the separate lifecycle, deployment and acceptance matrices pass.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fmt;
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(feature = "mmu-flow-profile")]
fn canonical_close_phase(
    phase: super::mmu_flow_profile::Phase,
) -> Option<super::mmu_flow_profile::Span> {
    use super::mmu_flow_profile::{Phase, begin, is_active};
    (is_active(Phase::InstallCanonicalClose) || is_active(Phase::ReclaimCanonicalClose))
        .then(|| begin(phase))
}

#[cfg(feature = "mmu-flow-profile")]
fn finish_canonical_close_phase(span: &mut Option<super::mmu_flow_profile::Span>) {
    if let Some(span) = span.as_mut() {
        span.finish(true);
    }
}

/// Sparse inclusive samples for canonical lease retirement. Exact attempted
/// calls accumulate locally, including failure, rather than doing TLS updates
/// for every page. Only ordinal 0, 64, ... reads a clock. These samples overlap
/// canonical_close_lease_retire and are not additive or extrapolated totals.
#[cfg(feature = "mmu-flow-profile")]
#[derive(Default)]
struct CanonicalRetireCounters {
    calls: [u64; 5],
    immutable_removed: u64,
}

#[cfg(feature = "mmu-flow-profile")]
impl CanonicalRetireCounters {
    fn probe(
        &mut self,
        part: usize,
        ordinal: usize,
        samples: super::mmu_flow_profile::Counter,
        ns: super::mmu_flow_profile::Counter,
    ) -> Option<super::mmu_flow_profile::HostBoundaryProbe> {
        self.calls[part] += 1;
        super::mmu_flow_profile::sampled_probe(ordinal % 64 == 0, samples, ns)
    }
}

#[cfg(feature = "mmu-flow-profile")]
impl Drop for CanonicalRetireCounters {
    fn drop(&mut self) {
        use super::mmu_flow_profile::{Counter, increment_by};
        for (counter, calls) in [
            Counter::HostReclaimLeaseLookupCalls,
            Counter::HostReclaimLeaseUniqueCheckCalls,
            Counter::HostReclaimLeaseRemoveCalls,
            Counter::HostReclaimLeaseDropCalls,
            Counter::HostReclaimImmutableRemoveCalls,
        ]
        .into_iter()
        .zip(self.calls)
        {
            increment_by(counter, calls);
        }
        increment_by(Counter::HostReclaimImmutableRemoved, self.immutable_removed);
    }
}

pub mod access;
#[cfg(feature = "host-mmu-diagnostics")]
pub mod diagnostics;
pub mod execution;
pub(crate) mod handoff;
#[cfg(test)]
mod lease_retire_tests;
#[cfg(feature = "host-mmu-lifecycle-counts")]
pub mod lifecycle_counts;
#[cfg(feature = "host-mmu-lifecycle-profile")]
pub mod lifecycle_profile;
pub mod mapping;
pub(crate) mod material_cache;
mod platform;
pub(crate) mod publication;
pub mod resources;
pub mod state;

pub(crate) use self::publication::HostInstructionCacheIdentity;
use self::publication::InstructionAccessBinding;
use mapping::{ScalarWindowBinding, ValidatedDataWindow};
use resources::{Charge, ResourceUsage};

#[cfg(feature = "mmu-flow-profile")]
use super::mmu_flow_profile::{
    CanonicalLeaseSource, CanonicalPreparePart, CanonicalPrepareProfile,
};

pub const HOST_PAGE_SIZE: usize = 4096;

/// Bound the temporary contiguous write buffer used while materializing a
/// candidate canonical generation.  It replaces hundreds of page-sized
/// syscalls with a small number of candidate-local writes without retaining
/// any canonical bytes after publication.
const CANONICAL_MATERIALIZE_RUN_MAX_PAGES: usize = 256;

/// A short non-HCALL segment's stable mapping and static-fault envelope.
/// It is intentionally opaque outside this module so callers can only retain
/// the mapping lease and handler-visible D/F geometry by lexical scope.
pub(crate) struct HostInstructionAccessScope {
    _platform: platform::HostInstructionAccessScope,
    binding: Rc<RefCell<Option<InstructionAccessBinding>>>,
    execution_pc: Rc<Cell<Option<u32>>>,
    data_window: ValidatedDataWindow,
    fetch_window: ScalarWindowBinding,
    bound_kernel_mode: bool,
    bound_view_id: u32,
    bound_user_slot_base: Option<u32>,
}

/// Proof that one instruction word was successfully fetched through the live
/// binding owned by `scope`.  The fetch itself checked HostActive and the
/// publication seal immediately before entering the guarded F-window shim.
///
/// The proof borrows the scope, records the exact Guest PC, and retains the
/// binding-slot identity. It therefore cannot cross scope drop, another VM or
/// another instruction. Mapping mutation remains excluded by the scope's read
/// lease; callers must not retain this value across callbacks or SYSTEM/HCALL.
pub(crate) struct BoundHostFetchProof<'scope> {
    scope: &'scope HostInstructionAccessScope,
    guest_pc: u32,
}

/// A cached-execution capability borrowed either from a fresh block validation
/// or from an admitted fail-stop execution interval. Cache entries alone can
/// never create this value; neither capability may cross a scope boundary.
pub(crate) struct BoundHostBlockProof<'scope> {
    scope: &'scope HostInstructionAccessScope,
}

/// Owns the already-admitted scope, without a second binding, allocation,
/// counter or liveness flag. Only VMState may admit one after checking the
/// exact runtime/slot. The formal loop must return on terminal faults and drop
/// this owner before SYSTEM, callbacks, or an incompatible execution context.
/// The retained F checks remain independent; a read lease alone is NOT the
/// justification for interval liveness.
#[cfg(not(feature = "test-support"))]
pub(crate) struct HostExecutionInterval {
    scope: HostInstructionAccessScope,
}

#[cfg(not(feature = "test-support"))]
impl HostExecutionInterval {
    pub(super) fn admitted(scope: HostInstructionAccessScope) -> Self {
        Self { scope }
    }

    #[inline(always)]
    pub(crate) fn cached_block(&self) -> BoundHostBlockProof<'_> {
        BoundHostBlockProof { scope: &self.scope }
    }
}

#[cfg(not(feature = "test-support"))]
impl std::ops::Deref for HostExecutionInterval {
    type Target = HostInstructionAccessScope;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.scope
    }
}

/// Lexical evidence that the executor consumed a fetch proof for the current
/// instruction. Data-window accesses may use it only while this guard lives.
pub(crate) struct BoundHostExecutionGuard<'scope> {
    scope: &'scope HostInstructionAccessScope,
    execution_pc: &'scope Cell<Option<u32>>,
}

/// One D-window scalar prepared exactly once for the instruction guarded by
/// `guard`. The borrow keeps both the execution marker and mapping lease alive;
/// private fields prevent an arbitrary Host address from being substituted.
pub(crate) struct PreparedHostDataScalar<'guard, 'scope, const N: usize> {
    guard: &'guard BoundHostExecutionGuard<'scope>,
    scalar: mapping::BoundHostScalar<N>,
    guest_address: u32,
    source_pc: u32,
    write: bool,
}

impl std::fmt::Debug for BoundHostExecutionGuard<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BoundHostExecutionGuard")
            .field("execution_pc", &self.execution_pc.get())
            .finish_non_exhaustive()
    }
}

impl Drop for BoundHostExecutionGuard<'_> {
    fn drop(&mut self) {
        self.execution_pc.set(None);
    }
}

impl Drop for HostInstructionAccessScope {
    fn drop(&mut self) {
        #[cfg(feature = "mmu-flow-profile")]
        let _probe = super::mmu_flow_profile::host_boundary_probe(
            super::mmu_flow_profile::Counter::HostLoopScopeBindingClearSamples,
            super::mmu_flow_profile::Counter::HostLoopScopeBindingClearSampleNs,
        );
        // The platform scope remains responsible for releasing the read lease.
        // Clear the interpreter binding first so no subsequent SYSTEM/HCALL or
        // re-entered loop can accidentally borrow the old publication identity.
        self.execution_pc.set(None);
        *self.binding.borrow_mut() = None;
    }
}

impl HostInstructionAccessScope {
    /// Prove that this opaque lexical owner belongs to the VM asking to use
    /// the bound execution path.  Pointer identity prevents a scope from one
    /// VM being presented as authority for another VM, even when both happen
    /// to publish the same guest generation.
    #[inline(always)]
    pub(crate) fn owns_binding_slot(
        &self,
        slot: &Rc<RefCell<Option<InstructionAccessBinding>>>,
    ) -> bool {
        Rc::ptr_eq(&self.binding, slot)
    }

    /// A USER fault can enter the Kernel without executing SYSTEM/HCALL first.
    /// Such a transition must close the USER F-window scope before the first
    /// Kernel fetch.  This compares only the immutable identity captured from
    /// the already-validated binding; it is not a replacement for scope entry
    /// authorization or publication liveness checks.
    #[inline(always)]
    pub(crate) fn matches_execution_context(&self, kernel_mode: bool, view_id: u32) -> bool {
        self.bound_kernel_mode == kernel_mode && self.bound_view_id == view_id
    }

    #[inline(always)]
    pub(crate) fn cache_identity(
        &self,
        slot: &Rc<RefCell<Option<InstructionAccessBinding>>>,
    ) -> Result<HostInstructionCacheIdentity, HostMmuError> {
        if !self.owns_binding_slot(slot) {
            return Err(HostMmuError::invalid(
                "read Host instruction cache identity",
                "Host-MMU instruction scope does not own the VM binding",
            ));
        }
        self.binding
            .try_borrow()
            .map_err(|_| {
                HostMmuError::invalid(
                    "read Host instruction cache identity",
                    "Host-MMU instruction binding is mutably borrowed",
                )
            })?
            .as_ref()
            .map(InstructionAccessBinding::cache_identity)
            .ok_or_else(|| {
                HostMmuError::invalid(
                    "read Host instruction cache identity",
                    "Host-MMU instruction binding is no longer active",
                )
            })
    }

    #[inline(always)]
    pub(crate) fn prove_cached_block<'scope>(
        &'scope self,
        slot: &Rc<RefCell<Option<InstructionAccessBinding>>>,
    ) -> Result<BoundHostBlockProof<'scope>, HostMmuError> {
        if !self.owns_binding_slot(slot) {
            return Err(HostMmuError::invalid(
                "prove cached Host block",
                "Host-MMU instruction scope does not own the VM binding",
            ));
        }
        Ok(BoundHostBlockProof { scope: self })
    }

    /// Read one instruction word through the F window owned by this lexical
    /// scope. The scope itself is the liveness capability: it retains the
    /// mapping lease and the handler-visible D/F envelope until the shim
    /// returns. The binding-slot identity prevents a scope from another VM
    /// from being paired with this access.
    #[inline(always)]
    pub(crate) fn read_fetch_scalar<const N: usize>(
        &self,
        slot: &Rc<RefCell<Option<InstructionAccessBinding>>>,
        address: u32,
    ) -> std::io::Result<[u8; N]> {
        if !self.owns_binding_slot(slot) {
            return Err(std::io::Error::other(
                "Host-MMU fetch scope does not own the VM binding",
            ));
        }
        let scalar = self.fetch_window.bind_scalar::<N>(address)?;
        self._platform.read_bound_scalar(scalar)
    }

    #[inline(always)]
    fn read_data_scalar<const N: usize>(
        &self,
        scalar: mapping::BoundHostScalar<N>,
    ) -> std::io::Result<[u8; N]> {
        self._platform.read_bound_scalar(scalar)
    }

    #[inline(always)]
    fn write_data_scalar<const N: usize>(
        &self,
        scalar: mapping::BoundHostScalar<N>,
        bytes: &[u8; N],
    ) -> std::io::Result<()> {
        self._platform.write_bound_scalar(scalar, bytes)
    }

    /// Seal a successful bound fetch into a single-instruction proof. The
    /// caller invokes this only after `read_bound` returned the instruction.
    pub(crate) fn prove_successful_fetch<'scope>(
        &'scope self,
        slot: &Rc<RefCell<Option<InstructionAccessBinding>>>,
        guest_pc: u32,
    ) -> Result<BoundHostFetchProof<'scope>, HostMmuError> {
        // Holding `&self` prevents scope drop, and scope drop is the only
        // production operation which clears this binding slot. The successful
        // bound fetch immediately before this call already borrowed the same
        // live binding, so another RefCell probe would only repeat that fact.
        if !self.owns_binding_slot(slot) {
            return Err(HostMmuError::invalid(
                "prove bound instruction fetch",
                "Host-MMU instruction scope does not own the VM binding",
            ));
        }
        Ok(BoundHostFetchProof {
            scope: self,
            guest_pc,
        })
    }
}

impl BoundHostBlockProof<'_> {
    pub(crate) fn scope(&self) -> &HostInstructionAccessScope {
        self.scope
    }

    /// Slot-level USER CFI fact frozen with the same publication snapshot and
    /// mapping lease as this block proof. It is a comparison input only, never
    /// fetch authority; nested-service execution continues to use its exact
    /// dynamic range.
    #[inline(always)]
    pub(crate) fn user_slot_base(&self) -> Option<u32> {
        self.scope.bound_user_slot_base
    }

    #[inline(always)]
    pub(crate) fn authorizes(&self, slot: &Rc<RefCell<Option<InstructionAccessBinding>>>) -> bool {
        self.scope.owns_binding_slot(slot)
    }

    pub(crate) fn begin_execution<'proof>(
        &'proof self,
        slot: &Rc<RefCell<Option<InstructionAccessBinding>>>,
        guest_pc: u32,
    ) -> Result<BoundHostExecutionGuard<'proof>, HostMmuError> {
        // The scope owns its paired marker. Accept only the consumer VM's slot
        // and PC: a second externally supplied marker would repeat a stable
        // identity check and allow mismatched construction inputs.
        if !self.authorizes(slot) {
            return Err(HostMmuError::invalid(
                "begin cached Host instruction execution",
                "Host-MMU block proof does not own this VM instruction marker",
            ));
        }
        let execution_pc = &self.scope.execution_pc;
        if execution_pc.get().is_some() {
            return Err(HostMmuError::invalid(
                "begin cached Host instruction execution",
                "Host-MMU bound instruction execution is already active",
            ));
        }
        execution_pc.set(Some(guest_pc));
        Ok(BoundHostExecutionGuard {
            scope: self.scope,
            execution_pc: &self.scope.execution_pc,
        })
    }
}

impl BoundHostFetchProof<'_> {
    pub(crate) fn scope(&self) -> &HostInstructionAccessScope {
        self.scope
    }

    /// Validate only the non-forgeable lexical identity. Runtime/seal
    /// liveness was checked by the immediately preceding bound fetch; no Host
    /// state transition can interleave while this borrowed scope is retained.
    #[inline(always)]
    pub(crate) fn authorizes(
        &self,
        slot: &Rc<RefCell<Option<InstructionAccessBinding>>>,
        guest_pc: u32,
    ) -> bool {
        self.guest_pc == guest_pc && self.scope.owns_binding_slot(slot)
    }

    /// Arm data-window access only for the exact instruction whose bound fetch
    /// created this proof. The returned non-forgeable guard clears the marker
    /// on every normal/error return from the executor.
    pub(crate) fn begin_execution<'proof>(
        &'proof self,
        slot: &Rc<RefCell<Option<InstructionAccessBinding>>>,
        execution_pc: &Rc<Cell<Option<u32>>>,
        guest_pc: u32,
    ) -> Result<BoundHostExecutionGuard<'proof>, HostMmuError> {
        if !self.authorizes(slot, guest_pc) || !Rc::ptr_eq(&self.scope.execution_pc, execution_pc) {
            return Err(HostMmuError::invalid(
                "begin bound instruction execution",
                "Host-MMU fetch proof does not own this VM instruction marker",
            ));
        }
        if execution_pc.get().is_some() {
            return Err(HostMmuError::invalid(
                "begin bound instruction execution",
                "Host-MMU bound instruction execution is already active",
            ));
        }
        execution_pc.set(Some(guest_pc));
        Ok(BoundHostExecutionGuard {
            scope: self.scope,
            execution_pc: &self.scope.execution_pc,
        })
    }
}

impl<'scope> BoundHostExecutionGuard<'scope> {
    /// The marker and borrowed scope jointly prove that this data access belongs
    /// to the exact instruction whose F-window fetch was accepted.
    #[inline(always)]
    pub(crate) fn authorizes_pc(&self, guest_pc: u32) -> bool {
        self.execution_pc.get() == Some(guest_pc)
    }

    /// Data access must use the D window of this VM, even when another VM
    /// happens to execute the same guest PC on the same host thread.
    #[inline(always)]
    pub(crate) fn authorizes(
        &self,
        slot: &Rc<RefCell<Option<InstructionAccessBinding>>>,
        guest_pc: u32,
    ) -> bool {
        self.scope.owns_binding_slot(slot) && self.authorizes_pc(guest_pc)
    }

    #[inline(always)]
    pub(crate) fn read_data_scalar<const N: usize>(
        &self,
        address: u32,
    ) -> std::io::Result<[u8; N]> {
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostScopedGuardReads);
        #[cfg(feature = "mmu-flow-profile")]
        let address_sample = super::mmu_flow_profile::KernelAccessSpan::new(
            super::mmu_flow_profile::KernelAccessStage::Address,
        );
        let scalar = self.scope.data_window.bind_scalar::<N>(address)?;
        #[cfg(feature = "mmu-flow-profile")]
        drop(address_sample);
        #[cfg(feature = "mmu-flow-profile")]
        let _access_sample = super::mmu_flow_profile::KernelAccessSpan::new(
            super::mmu_flow_profile::KernelAccessStage::Access,
        );
        self.scope.read_data_scalar(scalar)
    }

    #[inline(always)]
    pub(crate) fn write_data_scalar<const N: usize>(
        &self,
        address: u32,
        bytes: &[u8; N],
    ) -> std::io::Result<()> {
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::HostScopedGuardWrites);
        #[cfg(feature = "mmu-flow-profile")]
        let address_sample = super::mmu_flow_profile::KernelAccessSpan::new(
            super::mmu_flow_profile::KernelAccessStage::Address,
        );
        let scalar = self.scope.data_window.bind_scalar::<N>(address)?;
        #[cfg(feature = "mmu-flow-profile")]
        drop(address_sample);
        #[cfg(feature = "mmu-flow-profile")]
        let _access_sample = super::mmu_flow_profile::KernelAccessSpan::new(
            super::mmu_flow_profile::KernelAccessStage::Access,
        );
        self.scope.write_data_scalar(scalar, bytes)
    }

    #[inline(always)]
    pub(crate) fn prepare_data_scalar<'guard, const N: usize>(
        &'guard self,
        address: u32,
        source_pc: u32,
        write: bool,
    ) -> std::io::Result<PreparedHostDataScalar<'guard, 'scope, N>> {
        if !self.authorizes_pc(source_pc) {
            return Err(std::io::Error::other(
                "Host-MMU prepared scalar does not match the active instruction",
            ));
        }
        Ok(PreparedHostDataScalar {
            guard: self,
            scalar: self.scope.data_window.bind_scalar::<N>(address)?,
            guest_address: address,
            source_pc,
            write,
        })
    }
}

impl<const N: usize> PreparedHostDataScalar<'_, '_, N> {
    #[inline(always)]
    pub(crate) fn guest_address(&self) -> u32 {
        self.guest_address
    }

    #[inline(always)]
    pub(super) fn source_pc(&self) -> u32 {
        self.source_pc
    }

    #[inline(always)]
    pub(super) fn is_write(&self) -> bool {
        self.write
    }

    #[inline(always)]
    pub(super) fn read(self) -> std::io::Result<[u8; N]> {
        debug_assert!(!self.write);
        self.guard.scope.read_data_scalar(self.scalar)
    }

    #[inline(always)]
    pub(super) fn write(self, bytes: &[u8; N]) -> std::io::Result<()> {
        debug_assert!(self.write);
        self.guard.scope.write_data_scalar(self.scalar, bytes)
    }
}

pub(crate) fn begin_instruction_access_scope(
    binding: InstructionAccessBinding,
    slot: Rc<RefCell<Option<InstructionAccessBinding>>>,
    execution_pc: Rc<Cell<Option<u32>>>,
) -> Result<HostInstructionAccessScope, HostMmuError> {
    #[cfg(feature = "mmu-flow-profile")]
    let _probe = super::mmu_flow_profile::host_boundary_probe(
        super::mmu_flow_profile::Counter::HostLoopScopeInstallSamples,
        super::mmu_flow_profile::Counter::HostLoopScopeInstallSampleNs,
    );
    if slot.borrow().is_some() || execution_pc.get().is_some() {
        return Err(HostMmuError::invalid(
            "begin instruction access scope",
            "Host-MMU instruction binding is already active",
        ));
    }
    let (data_binding, fetch_binding) = binding.scalar_window_bindings();
    let data_binding = data_binding
        .validate_data_geometry()
        .map_err(|error| HostMmuError::os("bind instruction data window envelope", error))?;
    let data_window = data_binding.host_range();
    let fetch_window = binding
        .fetch_window_range()
        .map_err(|error| HostMmuError::os("bind instruction fetch window envelope", error))?;
    let (bound_kernel_mode, bound_view_id) = binding.execution_context_identity();
    let bound_user_slot_base = binding.user_slot_base();
    platform::begin_instruction_access_scope(
        Arc::clone(binding.mapping_barrier()),
        data_window,
        fetch_window,
    )
    .map(|scope| {
        *slot.borrow_mut() = Some(binding);
        HostInstructionAccessScope {
            _platform: scope,
            binding: slot,
            execution_pc,
            data_window: data_binding,
            fetch_window: fetch_binding,
            bound_kernel_mode,
            bound_view_id,
            bound_user_slot_base,
        }
    })
    .map_err(|error| HostMmuError::os("begin instruction access scope", error))
}

/// Register this OS worker before Host access. Existing component callers also
/// register lazily. A previous plain alternate stack is borrowed: its owner
/// must retain it until unregister/thread exit. Process signal handlers remain
/// installed for process lifetime. External concurrent sigaction/stack changes,
/// unloading this code and fork-without-exec are unsupported while using Host.
pub fn register_execution_thread() -> Result<(), HostMmuError> {
    platform::register_execution_thread()
        .map_err(|error| HostMmuError::os("register execution thread", error))
}

/// Restore the prior stack and release this worker's signal resources. Rejects
/// active accesses. Failure retains the stack/quota and quarantines the thread;
/// callers may retry cleanup but must not return it to an execution pool.
pub fn unregister_execution_thread() -> Result<(), HostMmuError> {
    platform::unregister_execution_thread()
        .map_err(|error| HostMmuError::os("unregister execution thread", error))
}

/// Conformance-only OS restore failure; absent without `test-support`. Does
/// not unmap or alter signal state: exercises the real failed-close protocol.
#[cfg(feature = "test-support")]
pub fn fail_thread_close_for_validation(count: u32) {
    platform::fail_thread_close_for_validation(count);
}

/// A session's ownership of this OS thread's signal resources, not of a VM
/// mapping. It cannot move between threads. The final close restores the stack;
/// failed close retains this lease for retry before Ledger finish/pool admission.
pub(crate) struct ExecutionThreadLease {
    active: bool,
    _thread_local: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl ExecutionThreadLease {
    pub(crate) fn acquire() -> Result<Self, HostMmuError> {
        #[cfg(feature = "mmu-flow-profile")]
        let mut flow_profile =
            super::mmu_flow_profile::begin(super::mmu_flow_profile::Phase::HostSessionAcquire);
        #[cfg(feature = "host-mmu-lifecycle-profile")]
        let mut profile = lifecycle_profile::begin(lifecycle_profile::Phase::SessionAcquire);
        #[cfg(feature = "host-mmu-lifecycle-counts")]
        lifecycle_counts::record(4, 1);
        let result = platform::acquire_execution_thread_lease()
            .map_err(|error| HostMmuError::os("acquire execution thread", error));
        #[cfg(feature = "host-mmu-lifecycle-profile")]
        profile.finish(result.is_ok());
        #[cfg(feature = "mmu-flow-profile")]
        flow_profile.finish(result.is_ok());
        result?;
        Ok(Self {
            active: true,
            _thread_local: std::marker::PhantomData,
        })
    }

    pub(crate) fn close(&mut self) -> Result<(), HostMmuError> {
        if self.active {
            #[cfg(feature = "mmu-flow-profile")]
            let mut flow_profile =
                super::mmu_flow_profile::begin(super::mmu_flow_profile::Phase::HostSessionClose);
            #[cfg(feature = "host-mmu-lifecycle-profile")]
            let mut profile = lifecycle_profile::begin(lifecycle_profile::Phase::SessionClose);
            #[cfg(feature = "host-mmu-lifecycle-counts")]
            lifecycle_counts::record(5, 1);
            let result = platform::release_execution_thread_lease()
                .map_err(|error| HostMmuError::os("release execution thread", error));
            #[cfg(feature = "host-mmu-lifecycle-profile")]
            profile.finish(result.is_ok());
            #[cfg(feature = "mmu-flow-profile")]
            flow_profile.finish(result.is_ok());
            result?;
            self.active = false;
        }
        Ok(())
    }

    /// Establish (or cheaply reuse) the verified signal-session credential at
    /// a controlled engine entry. A credential invalidated by an HCALL,
    /// mapping mutation, close or handoff forces the platform to recheck the
    /// process handlers, this thread's mask and its alternate stack before
    /// another Host access can be armed.
    pub(crate) fn revalidate(&self) -> Result<(), HostMmuError> {
        if !self.active {
            return Err(HostMmuError::invalid(
                "revalidate execution thread",
                "Host-MMU execution thread lease is closed",
            ));
        }
        platform::revalidate_execution_thread_lease()
            .map_err(|error| HostMmuError::os("revalidate execution thread", error))
    }
}

impl Drop for ExecutionThreadLease {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            // TLS still owns the stack and its quota. Losing a failed lease does
            // not decrement its count: this worker cannot silently be reused.
            platform::quarantine_execution_thread();
            eprintln!("HOST-MMU QUARANTINE: abandoned execution thread lease: {error}");
        }
    }
}

/// Explicit, short-lived signal-session ownership for Host-MMU maintenance
/// operations that are intentionally usable outside a `BaseVM` execution
/// loop (canonical import/export, mapping-plan setup and component probes).
///
/// Production execution already holds an `ExecutionThreadLease`, so this is a
/// no-op there. An owner-less low-level call instead acquires and closes a
/// lease around the single guarded alias operation. It is deliberately not a
/// fallback to Software memory and it does not make raw platform copies usable
/// without a registered/leased session.
pub(crate) struct MaintenanceAccessSession {
    temporary_lease: Option<ExecutionThreadLease>,
}

impl MaintenanceAccessSession {
    pub(crate) fn enter() -> Result<Self, HostMmuError> {
        let temporary_lease = (!platform::current_thread_has_execution_owner())
            .then(ExecutionThreadLease::acquire)
            .transpose()?;
        Ok(Self { temporary_lease })
    }

    pub(crate) fn close(&mut self) -> Result<(), HostMmuError> {
        if let Some(lease) = self.temporary_lease.as_mut()
            && let Err(error) = lease.close()
        {
            platform::quarantine_execution_thread();
            return Err(error);
        }
        self.temporary_lease = None;
        Ok(())
    }
}

impl Drop for MaintenanceAccessSession {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            eprintln!("HOST-MMU QUARANTINE: maintenance execution session close failed: {error}");
        }
    }
}

/// Marks one entry into host-provided code as an untrusted boundary. The
/// credential is deliberately cleared both before the callback and on every
/// return path, including `Err`/unwind. The first subsequent Host mapping
/// access must therefore perform full signal-runtime verification; failure is
/// classified as HostFault by the normal controlled-access path.
pub(crate) struct HostCallbackBoundary;

impl HostCallbackBoundary {
    pub(crate) fn enter() -> Self {
        platform::invalidate_execution_session();
        Self
    }
}

impl Drop for HostCallbackBoundary {
    fn drop(&mut self) {
        platform::invalidate_execution_session();
    }
}

#[cfg(test)]
static FAIL_NEXT_ALIAS_BOOKKEEPING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
pub(crate) fn fail_next_alias_bookkeeping_for_test() {
    FAIL_NEXT_ALIAS_BOOKKEEPING.store(true, Ordering::Release);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostPageProtection {
    None,
    Read,
    ReadWrite,
}

#[derive(Debug)]
pub struct HostMmuError {
    operation: &'static str,
    detail: String,
}

impl HostMmuError {
    fn os(operation: &'static str, error: std::io::Error) -> Self {
        Self {
            operation,
            detail: error.to_string(),
        }
    }

    fn invalid(operation: &'static str, detail: impl Into<String>) -> Self {
        Self {
            operation,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for HostMmuError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Host-MMU {} failed: {}",
            self.operation, self.detail
        )
    }
}

impl std::error::Error for HostMmuError {}

#[derive(Debug)]
struct WindowInner {
    base: usize,
    length: usize,
    reservation: usize,
    reservation_length: usize,
    closed: bool,
    occupied: Mutex<BTreeSet<usize>>,
    charge: Option<Charge>,
    #[cfg(test)]
    fail_close: std::sync::atomic::AtomicBool,
}

impl Drop for WindowInner {
    fn drop(&mut self) {
        if !self.closed {
            if let Err(error) = platform::unmap(self.reservation, self.reservation_length) {
                // No owner can retry after Drop. Keep the resource charge, so
                // failed cleanup can never turn into unbounded new admission.
                eprintln!("HOST-MMU QUARANTINE: window close failed: {error}");
                if let Some(charge) = self.charge.take() {
                    std::mem::forget(charge);
                }
            }
        }
    }
}

/// A contiguous HostVA reservation owned exclusively by the mapping subsystem.
#[derive(Clone, Debug)]
pub struct HostMmuWindow(Arc<WindowInner>);

impl HostMmuWindow {
    pub fn reserve(length: usize) -> Result<Self, HostMmuError> {
        require_supported_page_size()?;
        check_page_range("reserve window", 0, length, usize::MAX)?;
        let reservation_length = length
            .checked_add(2 * HOST_PAGE_SIZE)
            .ok_or_else(|| HostMmuError::invalid("reserve window", "guard length overflow"))?;
        let charge = resources::claim(ResourceUsage {
            reserved_bytes: reservation_length,
            windows: 1,
            ..ResourceUsage::default()
        })?;
        let reservation = platform::reserve(reservation_length)
            .map_err(|error| HostMmuError::os("reserve window", error))?;
        Ok(Self(Arc::new(WindowInner {
            base: reservation + HOST_PAGE_SIZE,
            length,
            reservation,
            reservation_length,
            closed: false,
            occupied: Mutex::new(BTreeSet::new()),
            charge: Some(charge),
            #[cfg(test)]
            fail_close: std::sync::atomic::AtomicBool::new(false),
        })))
    }

    #[must_use]
    pub fn length(&self) -> usize {
        self.0.length
    }

    /// Charged address-space footprint, including guard pages. Empty recycled
    /// reservations remain owned resources and must stay visible to budgets.
    pub(crate) fn reservation_bytes(&self) -> usize {
        if self.0.closed {
            0
        } else {
            self.0.reservation_length
        }
    }

    fn checked_address(&self, offset: usize, length: usize) -> Result<usize, HostMmuError> {
        if self.0.closed {
            return Err(HostMmuError::invalid(
                "window range",
                "window already closed",
            ));
        }
        check_page_range("window range", offset, length, self.0.length)?;
        self.0
            .base
            .checked_add(offset)
            .ok_or_else(|| HostMmuError::invalid("window range", "host address overflow"))
    }

    /// Replace the complete owned interior with one anonymous `PROT_NONE`
    /// mapping. Callers may use this only for full-window revocation after the
    /// mapping barrier has excluded every reader. Alias bookkeeping remains
    /// live until the caller commits each detach, so any post-syscall failure
    /// is retryable and cannot publish a partially revoked generation.
    fn restore_interior(&self) -> Result<(), HostMmuError> {
        if self.0.closed {
            return Err(HostMmuError::invalid(
                "restore window reservation",
                "window already closed",
            ));
        }
        platform::restore_reservation(self.0.base, self.0.length)
            .map_err(|error| HostMmuError::os("restore window reservation", error))
    }

    /// In-place, idempotent close. Failure preserves ownership for retry. A
    /// clone or alias prevents closing the reservation underneath a borrower.
    pub fn close(&mut self) -> Result<(), HostMmuError> {
        let inner = Arc::get_mut(&mut self.0).ok_or_else(|| {
            HostMmuError::invalid("close window", "window has live aliases or owners")
        })?;
        if inner.closed {
            return Ok(());
        }
        #[cfg(test)]
        if inner.fail_close.swap(false, Ordering::AcqRel) {
            return Err(HostMmuError::invalid(
                "close window",
                "injected munmap failure",
            ));
        }
        platform::unmap(inner.reservation, inner.reservation_length)
            .map_err(|error| HostMmuError::os("close window", error))?;
        #[cfg(feature = "host-mmu-diagnostics")]
        diagnostics::mapping_window_close(false);
        inner.closed = true;
        inner.charge = None;
        Ok(())
    }
}

#[derive(Debug)]
struct StoreInner {
    fd: OwnedFd,
    length: usize,
    aliases: AtomicUsize,
    pages: Mutex<BTreeMap<usize, PageState>>,
    next_generation: AtomicU64,
    _charge: Charge,
    #[cfg(test)]
    fail_release_page: AtomicUsize,
}

#[derive(Clone, Copy, Debug, Default)]
struct PageState {
    leased: bool,
    quarantined: bool,
    generation: u64,
    aliases: usize,
}

/// Diagnostic inventory only, in RECLAIM_RELEASE_INVENTORY_COUNTERS order.
/// An absent PageState is an observed hole, never permission to punch it.
#[cfg(feature = "mmu-flow-profile")]
fn release_run_inventory(
    entries: &[(u32, usize, u64)],
    pages: &BTreeMap<usize, PageState>,
) -> Option<[u64; 20]> {
    if entries.is_empty() {
        return Some([0; 20]);
    }
    let mut result = [0; 20];
    result[0] = 1; // one StoreInner owns one FD
    result[2] = entries.len() as u64;
    let first = entries.first()?.1;
    let last = entries.last()?.1;
    result[18] = last.checked_sub(first)?.checked_add(1)? as u64;
    let mut run_length = 1usize;
    let finish_run = |result: &mut [u64; 20], length: usize| {
        result[1] += 1;
        result[if length == 1 {
            15
        } else if length <= 64 {
            16
        } else {
            17
        }] += 1;
    };
    for pair in entries.windows(2) {
        let previous = pair[0].1;
        let next = pair[1].1;
        if next <= previous {
            return None;
        }
        if next == previous + 1 {
            run_length += 1;
            continue;
        }
        finish_run(&mut result, run_length);
        run_length = 1;
        let gap = next - previous - 1;
        result[4] += 1;
        result[5] += gap as u64;
        let mut occupied = 0u64;
        // Sparse lookup, not a loop over possibly gigabytes of absent pages.
        for (_, state) in pages.range(previous + 1..next) {
            occupied += 1;
            result[10] += u64::from(state.leased);
            result[11] += u64::from(state.quarantined);
            result[12] += u64::from(state.aliases != 0);
        }
        result[9] += occupied;
        if occupied == 0 {
            result[6] += 1;
            result[7] += gap as u64;
            result[if gap <= 64 { 13 } else { 14 }] += 1;
        } else {
            result[8] += 1;
        }
    }
    finish_run(&mut result, run_length);
    Some(result)
}

#[cfg(feature = "mmu-flow-profile")]
const RECLAIM_RELEASE_INVENTORY_COUNTERS: [super::mmu_flow_profile::Counter; 20] = [
    super::mmu_flow_profile::Counter::ReclaimReleaseInventoryStores,
    super::mmu_flow_profile::Counter::ReclaimReleaseInventoryRuns,
    super::mmu_flow_profile::Counter::ReclaimReleaseInventoryPages,
    super::mmu_flow_profile::Counter::ReclaimReleaseSharedLeases,
    super::mmu_flow_profile::Counter::ReclaimReleaseGapIntervals,
    super::mmu_flow_profile::Counter::ReclaimReleaseGapSpanPages,
    super::mmu_flow_profile::Counter::ReclaimReleaseEmptyGapIntervals,
    super::mmu_flow_profile::Counter::ReclaimReleaseEmptyGapSpanPages,
    super::mmu_flow_profile::Counter::ReclaimReleaseOccupiedGapIntervals,
    super::mmu_flow_profile::Counter::ReclaimReleaseGapStatePages,
    super::mmu_flow_profile::Counter::ReclaimReleaseGapLeasedPages,
    super::mmu_flow_profile::Counter::ReclaimReleaseGapQuarantinedPages,
    super::mmu_flow_profile::Counter::ReclaimReleaseGapAliasedPages,
    super::mmu_flow_profile::Counter::ReclaimReleaseSmallEmptyGaps,
    super::mmu_flow_profile::Counter::ReclaimReleaseLargeEmptyGaps,
    super::mmu_flow_profile::Counter::ReclaimReleaseSingletonRuns,
    super::mmu_flow_profile::Counter::ReclaimReleaseSmallRuns,
    super::mmu_flow_profile::Counter::ReclaimReleaseLargeRuns,
    super::mmu_flow_profile::Counter::ReclaimReleaseSelectedSpanPages,
    super::mmu_flow_profile::Counter::ReclaimReleaseInventoryErrors,
];

/// Sparse file-backed canonical byte storage.
#[derive(Clone, Debug)]
pub struct SharedPageStore(Arc<StoreInner>);

impl SharedPageStore {
    pub fn new(length: usize) -> Result<Self, HostMmuError> {
        require_supported_page_size()?;
        check_page_range("create store", 0, length, usize::MAX)?;
        let charge = resources::claim(ResourceUsage {
            stores: 1,
            ..ResourceUsage::default()
        })?;
        let name = CString::new("txplane-host-mmu")
            .map_err(|_| HostMmuError::invalid("create store", "invalid memfd name"))?;
        let fd = platform::create_memfd(&name, length)
            .map_err(|error| HostMmuError::os("create memfd store", error))?;
        Ok(Self(Arc::new(StoreInner {
            fd,
            length,
            aliases: AtomicUsize::new(0),
            pages: Mutex::new(BTreeMap::new()),
            next_generation: AtomicU64::new(1),
            _charge: charge,
            #[cfg(test)]
            fail_release_page: AtomicUsize::new(usize::MAX),
        })))
    }

    #[must_use]
    pub fn length(&self) -> usize {
        self.0.length
    }

    #[must_use]
    pub fn alias_count(&self) -> usize {
        self.0.aliases.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn quarantined_page_count(&self) -> usize {
        self.0
            .pages
            .lock()
            .map(|pages| pages.values().filter(|state| state.quarantined).count())
            .unwrap_or(self.0.length / HOST_PAGE_SIZE)
    }

    pub fn allocate_page(&self) -> Result<BackingPageLease, HostMmuError> {
        let mut pages =
            self.0.pages.lock().map_err(|_| {
                HostMmuError::invalid("allocate backing page", "page table poisoned")
            })?;
        let page_index = (0..self.length() / HOST_PAGE_SIZE)
            .find(|index| !pages.contains_key(index))
            .ok_or_else(|| HostMmuError::invalid("allocate backing page", "store exhausted"))?;
        Self::lease_locked(&self.0, &mut pages, page_index)
    }

    #[cfg(test)]
    fn truncate_for_test(&self, length: usize) -> Result<(), HostMmuError> {
        platform::truncate_file_for_test(&self.0.fd, length)
            .map_err(|error| HostMmuError::os("truncate backing store", error))
    }

    /// Lease the fd offset corresponding to one authoritative backend page.
    pub fn lease_page(&self, page_index: u32) -> Result<BackingPageLease, HostMmuError> {
        let page_index = usize::try_from(page_index)
            .map_err(|_| HostMmuError::invalid("lease backing page", "page index overflow"))?;
        let mut pages = self
            .0
            .pages
            .lock()
            .map_err(|_| HostMmuError::invalid("lease backing page", "page table poisoned"))?;
        if page_index >= self.length() / HOST_PAGE_SIZE {
            return Err(HostMmuError::invalid(
                "lease backing page",
                "page index exceeds store capacity",
            ));
        }
        if pages.contains_key(&page_index) {
            return Err(HostMmuError::invalid(
                "lease backing page",
                "page is already leased or quarantined",
            ));
        }
        Self::lease_locked(&self.0, &mut pages, page_index)
    }

    fn lease_locked(
        store: &Arc<StoreInner>,
        pages: &mut BTreeMap<usize, PageState>,
        page_index: usize,
    ) -> Result<BackingPageLease, HostMmuError> {
        let charge = resources::claim(ResourceUsage {
            pages: 1,
            ..ResourceUsage::default()
        })?;
        let generation = store
            .next_generation
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .map_err(|_| {
                HostMmuError::invalid("allocate backing page", "page generation exhausted")
            })?;
        pages.insert(
            page_index,
            PageState {
                leased: true,
                generation,
                ..PageState::default()
            },
        );
        Ok(BackingPageLease(Arc::new(LeaseInner {
            store: Arc::clone(store),
            page_index,
            generation,
            released: false,
            charge: Some(charge),
        })))
    }
}

/// VM-lifetime canonical bytes for the Host-MMU backend.
///
/// One memfd offset represents one authoritative backend page.  A private
/// maintenance alias keeps imported pages available to transaction/HCALL code,
/// while USER D/F windows install additional aliases of those same offsets.
/// The store, leases and aliases are owned here. A transaction candidate shares
/// unchanged leases and versions modified pages in a new store; it never treats
/// the detached software container as a second live byte authority.
#[derive(Debug)]
pub struct CanonicalPageStore {
    // Drop maintenance aliases before their owning leases.
    maintenance_aliases: Mutex<BTreeMap<u32, InstalledAlias>>,
    // Once teardown starts, a missing alias must never be recreated, including
    // after a partially successful close. Only a new owner can reopen access.
    maintenance_open: bool,
    leases: BTreeMap<u32, BackingPageLease>,
    // `None` only after terminal reclaim has detached every alias and lease
    // and handed the empty reservation to HostMmuRuntime for bounded reuse.
    // No access API is available after that terminal state.
    maintenance: Option<HostMmuWindow>,
    store: SharedPageStore,
    generation: u64,
    immutable_pages: std::collections::BTreeSet<u32>,
}

/// A candidate-local view of exact lease membership, never Guest authority.
/// Most leases retain their original backend index; remapped material retains
/// the complete identity check without paying for its set on every hot call.
pub(crate) struct ResidentLeaseIdentities<'a> {
    canonical: &'a CanonicalPageStore,
    remapped: std::cell::OnceCell<BTreeSet<usize>>,
}

impl ResidentLeaseIdentities<'_> {
    fn contains(&self, lease: &Arc<LeaseInner>) -> bool {
        let indexed = u32::try_from(lease.page_index)
            .ok()
            .and_then(|page| self.canonical.leases.get(&page))
            .is_some_and(|resident| Arc::ptr_eq(&resident.0, lease));
        indexed
            || self
                .remapped
                .get_or_init(|| {
                    self.canonical
                        .leases
                        .values()
                        .map(|resident| Arc::as_ptr(&resident.0) as usize)
                        .collect()
                })
                .contains(&(Arc::as_ptr(lease) as usize))
    }
}

impl CanonicalPageStore {
    pub fn new(length: usize) -> Result<Self, HostMmuError> {
        Self::new_with_recycled_maintenance(length, None)
    }

    /// Construct a new canonical owner with an already empty, exact-geometry
    /// maintenance reservation.  The caller owns cache admission; this type
    /// accepts no aliases, leases, publication identity or byte authority
    /// across the boundary.
    pub(crate) fn new_with_recycled_maintenance(
        length: usize,
        recycled_maintenance: Option<HostMmuWindow>,
    ) -> Result<Self, HostMmuError> {
        #[cfg(feature = "mmu-flow-profile")]
        let factory_active =
            super::mmu_flow_profile::is_active(super::mmu_flow_profile::Phase::Factory);
        #[cfg(feature = "mmu-flow-profile")]
        let mut store_profile = factory_active.then(|| {
            super::mmu_flow_profile::begin(
                super::mmu_flow_profile::Phase::FactoryCanonicalStoreCreate,
            )
        });
        #[cfg(feature = "mmu-flow-profile")]
        if factory_active {
            super::mmu_flow_profile::increment(
                super::mmu_flow_profile::Counter::FactoryCanonicalStoreCreates,
            );
        }
        let maintenance = match recycled_maintenance {
            Some(window) if window.length() == length => {
                #[cfg(feature = "mmu-flow-profile")]
                let mut reservation_profile = factory_active.then(|| {
                    super::mmu_flow_profile::begin(
                        super::mmu_flow_profile::Phase::FactoryReservationReuse,
                    )
                });
                #[cfg(feature = "mmu-flow-profile")]
                if factory_active {
                    super::mmu_flow_profile::increment(
                        super::mmu_flow_profile::Counter::FactoryCanonicalReservationReuses,
                    );
                }
                #[cfg(feature = "mmu-flow-profile")]
                if let Some(profile) = reservation_profile.as_mut() {
                    profile.finish(true);
                }
                window
            }
            Some(mut window) => {
                window.close()?;
                #[cfg(feature = "mmu-flow-profile")]
                let mut reservation_profile = factory_active.then(|| {
                    super::mmu_flow_profile::begin(
                        super::mmu_flow_profile::Phase::FactoryReservationAcquire,
                    )
                });
                let result = HostMmuWindow::reserve(length);
                #[cfg(feature = "mmu-flow-profile")]
                if let Some(profile) = reservation_profile.as_mut() {
                    profile.finish(result.is_ok());
                }
                #[cfg(feature = "mmu-flow-profile")]
                if factory_active && result.is_ok() {
                    super::mmu_flow_profile::increment(
                        super::mmu_flow_profile::Counter::FactoryCanonicalReservationAcquires,
                    );
                }
                result?
            }
            None => {
                #[cfg(feature = "mmu-flow-profile")]
                let mut reservation_profile = factory_active.then(|| {
                    super::mmu_flow_profile::begin(
                        super::mmu_flow_profile::Phase::FactoryReservationAcquire,
                    )
                });
                let result = HostMmuWindow::reserve(length);
                #[cfg(feature = "mmu-flow-profile")]
                if let Some(profile) = reservation_profile.as_mut() {
                    profile.finish(result.is_ok());
                }
                #[cfg(feature = "mmu-flow-profile")]
                if factory_active && result.is_ok() {
                    super::mmu_flow_profile::increment(
                        super::mmu_flow_profile::Counter::FactoryCanonicalReservationAcquires,
                    );
                }
                result?
            }
        };
        let result = Ok(Self {
            maintenance_aliases: Mutex::new(BTreeMap::new()),
            maintenance_open: true,
            leases: BTreeMap::new(),
            maintenance: Some(maintenance),
            store: SharedPageStore::new(length)?,
            generation: 1,
            immutable_pages: std::collections::BTreeSet::new(),
        });
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = store_profile.as_mut() {
            profile.finish(result.is_ok());
        }
        result
    }

    #[must_use]
    pub fn length(&self) -> usize {
        self.store.length()
    }

    #[must_use]
    pub fn resident_page_count(&self) -> usize {
        self.leases.len()
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub(crate) fn maintenance_reservation_transferred(&self) -> bool {
        self.maintenance.is_none()
    }

    /// Import a page exactly once.  Re-importing an existing canonical page is
    /// rejected so callers cannot silently overwrite bytes that a live D/F
    /// alias may already expose.
    pub fn import_page(&mut self, page_index: u32, bytes: &[u8]) -> Result<(), HostMmuError> {
        if !self.maintenance_open {
            return Err(HostMmuError::invalid(
                "import canonical page",
                "canonical owner is closing",
            ));
        }
        if self.leases.contains_key(&page_index) {
            return Err(HostMmuError::invalid(
                "import canonical page",
                "backend page is already resident",
            ));
        }
        let offset = usize::try_from(page_index)
            .ok()
            .and_then(|page| page.checked_mul(HOST_PAGE_SIZE))
            .ok_or_else(|| {
                HostMmuError::invalid("import canonical page", "page offset overflow")
            })?;
        let lease = self.store.lease_page(page_index)?;
        lease.initialize(bytes)?;
        let alias = lease.map(
            self.maintenance
                .as_ref()
                .expect("live canonical store has a maintenance reservation"),
            offset,
            HostPageProtection::ReadWrite,
        )?;
        self.leases.insert(page_index, lease);
        self.maintenance_aliases
            .get_mut()
            .map_err(|_| {
                HostMmuError::invalid("import canonical page", "maintenance ownership poisoned")
            })?
            .insert(page_index, alias);
        #[cfg(feature = "mmu-flow-profile")]
        {
            if super::mmu_flow_profile::is_active(super::mmu_flow_profile::Phase::Factory) {
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::FactoryCanonicalPagesImported,
                );
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::FactoryMaintenanceAliasesInstalled,
                );
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn contains_page(&self, page_index: u32) -> bool {
        self.leases.contains_key(&page_index)
    }

    pub(crate) fn is_immutable_page(&self, page: u32) -> bool {
        self.immutable_pages.contains(&page)
    }

    pub(crate) fn mark_immutable_page(&mut self, page: u32) -> Result<(), String> {
        if !self.contains_page(page) {
            return Err(format!("cannot seal missing canonical page {page}"));
        }
        self.immutable_pages.insert(page);
        Ok(())
    }

    pub fn page_lease(&self, page_index: u32) -> Result<&BackingPageLease, HostMmuError> {
        self.leases.get(&page_index).ok_or_else(|| {
            HostMmuError::invalid("resolve canonical page", "backend page is not resident")
        })
    }

    /// Host-local identities only, not an authorization source. Live aliases
    /// retain their Arc, so an old identity cannot be recycled while compared.
    pub(crate) fn resident_lease_identities(&self) -> ResidentLeaseIdentities<'_> {
        ResidentLeaseIdentities {
            canonical: self,
            remapped: std::cell::OnceCell::new(),
        }
    }

    /// Map only pages actually used by internal material/control access. Guest
    /// D/F windows are prepared separately and are never changed here. The
    /// mutex serializes additions to this private reservation and retains each
    /// alias through its guarded access; close requires exclusive `&mut self`.
    /// Validate the whole request before installing any alias. A mapping error
    /// cannot publish bytes, tables or execution rights, and installed temporary
    /// aliases follow the existing rollback/quarantine ownership rules.
    fn maintenance_aliases_for(
        &self,
        pages: &[u32],
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<u32, InstalledAlias>>, HostMmuError> {
        if !self.maintenance_open {
            return Err(HostMmuError::invalid(
                "access canonical page",
                "canonical owner is closing",
            ));
        }
        let mut aliases = self.maintenance_aliases.lock().map_err(|_| {
            HostMmuError::invalid("access canonical page", "maintenance ownership poisoned")
        })?;
        let mut missing = BTreeMap::new();
        for &page in pages {
            if !aliases.contains_key(&page) {
                missing
                    .entry(page)
                    .or_insert(self.page_lease(page)?.clone_generation());
            }
        }
        if !missing.is_empty() {
            let maintenance = self.maintenance.as_ref().ok_or_else(|| {
                HostMmuError::invalid(
                    "access canonical page",
                    "maintenance reservation transferred",
                )
            })?;
            let calls = install_maintenance_aliases(maintenance, &missing, &mut aliases)?;
            #[cfg(feature = "mmu-flow-profile")]
            {
                use super::mmu_flow_profile::{Counter, increment_by};
                increment_by(Counter::HostMaintenanceDemandPages, missing.len() as u64);
                increment_by(Counter::HostMaintenanceDemandMapCalls, calls as u64);
            }
            #[cfg(not(feature = "mmu-flow-profile"))]
            let _ = calls;
        }
        Ok(aliases)
    }

    pub fn read<const N: usize>(&self, address: u32) -> Result<[u8; N], HostMmuError> {
        let page_index = address / HOST_PAGE_SIZE as u32;
        let page_offset = address as usize % HOST_PAGE_SIZE;
        let aliases = self.maintenance_aliases_for(&[page_index])?;
        let alias = &aliases[&page_index];
        let mut output = [0; N];
        alias.read_bytes(page_offset, &mut output)?;
        Ok(output)
    }

    pub fn write<const N: usize>(
        &mut self,
        address: u32,
        input: &[u8; N],
    ) -> Result<(), HostMmuError> {
        let page_index = address / HOST_PAGE_SIZE as u32;
        if self.is_immutable_page(page_index) {
            return Err(HostMmuError::invalid(
                "write canonical page",
                "immutable material",
            ));
        }
        let page_offset = address as usize % HOST_PAGE_SIZE;
        let mut aliases = self.maintenance_aliases_for(&[page_index])?;
        let alias = aliases
            .get_mut(&page_index)
            .expect("validated maintenance page");
        alias.write_bytes(page_offset, input)
    }

    pub(crate) fn validate_control_write(
        &self,
        address: u32,
        len: usize,
    ) -> Result<(), HostMmuError> {
        let page_index = address / HOST_PAGE_SIZE as u32;
        if self.is_immutable_page(page_index) {
            return Err(HostMmuError::invalid(
                "validate canonical control write",
                "immutable material",
            ));
        }
        let page_offset = address as usize % HOST_PAGE_SIZE;
        let aliases = self.maintenance_aliases_for(&[page_index])?;
        let alias = &aliases[&page_index];
        if alias.protection() != HostPageProtection::ReadWrite
            || page_offset
                .checked_add(len)
                .is_none_or(|end| end > HOST_PAGE_SIZE)
        {
            return Err(HostMmuError::invalid(
                "validate canonical control write",
                "range is not covered by one writable maintenance alias",
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn force_control_os_protection_for_test(
        &self,
        address: u32,
        protection: HostPageProtection,
    ) -> Result<(), HostMmuError> {
        let page_index = address / HOST_PAGE_SIZE as u32;
        let aliases = self.maintenance_aliases_for(&[page_index])?;
        let alias = &aliases[&page_index];
        alias.force_os_protection_for_test(protection)
    }

    pub(crate) fn write_control_slice(
        &mut self,
        address: u32,
        input: &[u8],
    ) -> Result<(), HostMmuError> {
        self.validate_control_write(address, input.len())?;
        let page_index = address / HOST_PAGE_SIZE as u32;
        let page_offset = address as usize % HOST_PAGE_SIZE;
        self.maintenance_aliases
            .get_mut()
            .map_err(|_| {
                HostMmuError::invalid("write canonical control", "maintenance ownership poisoned")
            })?
            .get_mut(&page_index)
            .expect("control write was preflight against the same canonical store")
            .write_bytes(page_offset, input)
    }

    pub fn snapshot_page(
        &self,
        page_index: u32,
    ) -> Result<Option<Box<[u8; HOST_PAGE_SIZE]>>, HostMmuError> {
        if !self.contains_page(page_index) {
            return Ok(None);
        }
        let aliases = self.maintenance_aliases_for(&[page_index])?;
        let alias = &aliases[&page_index];
        let mut output = Box::new([0; HOST_PAGE_SIZE]);
        alias.read_bytes(0, output.as_mut_slice())?;
        #[cfg(feature = "mmu-flow-profile")]
        {
            super::mmu_flow_profile::increment(
                super::mmu_flow_profile::Counter::CanonicalPagesSnapshotted,
            );
            super::mmu_flow_profile::increment_by(
                super::mmu_flow_profile::Counter::CanonicalBytesSnapshotted,
                HOST_PAGE_SIZE as u64,
            );
        }
        Ok(Some(output))
    }

    /// Snapshot a known set of canonical pages under one maintenance session.
    ///
    /// This is intentionally still one guarded copy per page: every source
    /// range remains an independently authorised maintenance alias and a
    /// fault must retain its normal page attribution.  The session itself is
    /// shared so canonical handoff does not acquire and close an otherwise
    /// identical execution lease for every page.  A partial local payload is
    /// scrubbed before an error is returned; it is never published.
    pub(crate) fn snapshot_pages(
        &self,
        page_indices: &[u32],
    ) -> Result<Vec<Box<[u8; HOST_PAGE_SIZE]>>, HostMmuError> {
        #[cfg(feature = "mmu-flow-profile")]
        let mut snapshot_profile =
            super::mmu_flow_profile::begin(super::mmu_flow_profile::Phase::CleanupExportSnapshot);
        let result = (|| {
            let maintenance_aliases = self.maintenance_aliases_for(page_indices)?;
            let aliases: Vec<&InstalledAlias> = page_indices
                .iter()
                .map(|page| {
                    maintenance_aliases.get(page).ok_or_else(|| {
                        HostMmuError::invalid(
                            "snapshot canonical pages",
                            "backend page is not resident",
                        )
                    })
                })
                .collect::<Result<_, _>>()?;
            let mut session = MaintenanceAccessSession::enter()?;
            let mut pages = Vec::with_capacity(aliases.len());
            let mut failure = None;
            for alias in aliases {
                let mut output = Box::new([0; HOST_PAGE_SIZE]);
                match alias.read_page_in_maintenance_session(&mut output) {
                    Ok(()) => pages.push(output),
                    Err(error) => {
                        output.fill(0);
                        failure = Some(error);
                        break;
                    }
                }
            }
            let close = session.close();
            if failure.is_some() || close.is_err() {
                for page in &mut pages {
                    page.fill(0);
                }
            }
            close?;
            if let Some(error) = failure {
                return Err(error);
            }
            #[cfg(feature = "mmu-flow-profile")]
            {
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::CanonicalSnapshotBatches,
                );
                super::mmu_flow_profile::increment_by(
                    super::mmu_flow_profile::Counter::CanonicalPagesSnapshotted,
                    page_indices.len() as u64,
                );
                super::mmu_flow_profile::increment_by(
                    super::mmu_flow_profile::Counter::CanonicalBytesSnapshotted,
                    (page_indices.len() * HOST_PAGE_SIZE) as u64,
                );
            }
            Ok(pages)
        })();
        #[cfg(feature = "mmu-flow-profile")]
        snapshot_profile.finish(result.is_ok());
        result
    }

    /// Caller holds the synchronous material-read permit and mapping barrier.
    pub(crate) fn read_material_slice(
        &self,
        address: u32,
        output: &mut [u8],
    ) -> Result<(), HostMmuError> {
        let page = address / HOST_PAGE_SIZE as u32;
        let offset = address as usize % HOST_PAGE_SIZE;
        let aliases = self.maintenance_aliases_for(&[page])?;
        let alias = &aliases[&page];
        alias.read_bytes(offset, output)
    }

    #[must_use]
    pub fn alias_count(&self) -> usize {
        self.leases
            .values()
            .map(BackingPageLease::alias_count)
            .sum()
    }

    /// Prepare a complete canonical generation without modifying this live one.
    /// Updated pages receive offsets in a fresh memfd; unchanged pages retain the
    /// previous lease.  The returned generation owns a separately prepared
    /// maintenance window and can therefore be discarded on any later failure.
    pub fn prepare_update(
        &self,
        updates: &BTreeMap<u32, Box<[u8; HOST_PAGE_SIZE]>>,
    ) -> Result<PreparedCanonicalPageStore, HostMmuError> {
        let resident = self.leases.keys().chain(updates.keys()).copied().collect();
        self.prepare_resident_update(updates, &resident)
    }

    /// The shadow logical span set, including unprojected retained/resident
    /// pages, is the authority for the next generation. Removed pages must not
    /// survive merely because the old generation still has a lease.
    pub(crate) fn prepare_resident_update(
        &self,
        updates: &BTreeMap<u32, Box<[u8; HOST_PAGE_SIZE]>>,
        resident: &BTreeSet<u32>,
    ) -> Result<PreparedCanonicalPageStore, HostMmuError> {
        self.prepare_resident_update_with_materials(updates, resident, BTreeMap::new())
    }

    pub(crate) fn prepare_resident_update_with_materials(
        &self,
        updates: &BTreeMap<u32, Box<[u8; HOST_PAGE_SIZE]>>,
        resident: &BTreeSet<u32>,
        materials: BTreeMap<u32, BackingPageLease>,
    ) -> Result<PreparedCanonicalPageStore, HostMmuError> {
        self.prepare_resident_update_with_zero_pages(updates, resident, materials, &BTreeSet::new())
    }

    /// Bootstrap-only demand-zero pages acquire ownership without a byte buffer
    /// or memfd write. Fresh offsets and successfully released offsets are zero;
    /// leased or quarantined offsets cannot be acquired by `lease_page`.
    pub(crate) fn prepare_resident_update_with_zero_pages(
        &self,
        updates: &BTreeMap<u32, Box<[u8; HOST_PAGE_SIZE]>>,
        resident: &BTreeSet<u32>,
        materials: BTreeMap<u32, BackingPageLease>,
        zero_pages: &BTreeSet<u32>,
    ) -> Result<PreparedCanonicalPageStore, HostMmuError> {
        #[cfg(feature = "mmu-flow-profile")]
        let mut candidate_profile = CanonicalPrepareProfile::begin(resident.len());
        if !zero_pages.is_empty()
            && (!self.leases.is_empty()
                || self.generation != 1
                || zero_pages.iter().any(|page| {
                    !resident.contains(page)
                        || updates.contains_key(page)
                        || materials.contains_key(page)
                }))
        {
            return Err(HostMmuError::invalid(
                "import implicit zero pages",
                "zero pages require disjoint bootstrap ownership",
            ));
        }
        if materials.keys().any(|page| {
            !resident.contains(page) || updates.contains_key(page) || self.contains_page(*page)
        }) {
            return Err(HostMmuError::invalid(
                "reuse canonical material",
                "material conflicts with current ownership or writes",
            ));
        }
        if updates.keys().any(|page| !resident.contains(page)) {
            return Err(HostMmuError::invalid(
                "prepare canonical update",
                "update has no resident owner",
            ));
        }
        if updates.keys().any(|page| self.is_immutable_page(*page)) {
            return Err(HostMmuError::invalid(
                "prepare canonical update",
                "immutable canonical page cannot be written",
            ));
        }
        let next_generation = self.generation.checked_add(1).ok_or_else(|| {
            HostMmuError::invalid("prepare canonical update", "generation exhausted")
        })?;
        #[cfg(feature = "mmu-flow-profile")]
        let factory_active =
            super::mmu_flow_profile::is_active(super::mmu_flow_profile::Phase::Factory);
        #[cfg(feature = "mmu-flow-profile")]
        let mut store_profile = factory_active.then(|| {
            super::mmu_flow_profile::begin(
                super::mmu_flow_profile::Phase::FactoryCanonicalStoreCreate,
            )
        });
        // Reuse the alias-free material store only at bootstrap, when every
        // reused page keeps its original fd offset and all private update
        // offsets are already released. This preserves contiguous mappings;
        // merely sharing immutable leases in a second fd fragments every
        // subsequent publication's maintenance and execution runs.
        let replacement_store =
            match self.bootstrap_material_store(&materials, updates, zero_pages)? {
                Some(store) => {
                    #[cfg(feature = "mmu-flow-profile")]
                    super::mmu_flow_profile::increment(
                        super::mmu_flow_profile::Counter::HostMaterialStoreReuses,
                    );
                    store
                }
                None => SharedPageStore::new(self.length())?,
            };
        let maintenance = HostMmuWindow::reserve(self.length())?;
        #[cfg(feature = "mmu-flow-profile")]
        {
            if factory_active {
                super::mmu_flow_profile::increment_by(
                    super::mmu_flow_profile::Counter::FactoryCanonicalStoreCreates,
                    u64::from(
                        !materials
                            .values()
                            .next()
                            .is_some_and(|p| Arc::ptr_eq(&p.0.store, &replacement_store.0)),
                    ),
                );
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::FactoryCanonicalReservationAcquires,
                );
            }
            if let Some(profile) = store_profile.as_mut() {
                profile.finish(true);
            }
        }
        #[cfg(feature = "mmu-flow-profile")]
        let mut import_profile = factory_active.then(|| {
            super::mmu_flow_profile::begin(
                super::mmu_flow_profile::Phase::FactoryCanonicalPageImport,
            )
        });
        // Residency is ordered and unique. Assemble in that order, then let
        // BTreeMap bulk-build its nodes instead of searching the growing tree
        // once per retained page. Candidate-private leases still drop on error.
        let mut lease_entries = Vec::with_capacity(resident.len());
        // Materialize private updates before publication. Maintenance aliases
        // are independent of Guest D/F windows and are installed only when
        // internal code actually reads, writes or snapshots a resident page.
        #[cfg(feature = "mmu-flow-profile")]
        let mut materialize_profile = factory_active.then(|| {
            super::mmu_flow_profile::begin(
                super::mmu_flow_profile::Phase::FactoryCanonicalPageMaterialize,
            )
        });
        #[cfg(feature = "mmu-flow-profile")]
        let mut lease_assembly_profile = factory_active.then(|| {
            super::mmu_flow_profile::begin(
                super::mmu_flow_profile::Phase::FactoryMaterializeLeaseAssembly,
            )
        });
        #[cfg(feature = "mmu-flow-profile")]
        let mut lease_ordinal = 0usize;
        #[cfg(feature = "mmu-flow-profile")]
        let mut assembly_profile =
            candidate_profile.span(CanonicalPreparePart::Assembly, resident.len());
        // All three sources and the resident set are ordered by backend page.
        // The checks above make material/update keys disjoint resident subsets,
        // so these cursors need only advance when their next page is selected.
        let mut material_pages = materials.into_iter().peekable();
        let mut updated_pages = updates.keys().copied().peekable();
        let mut implicit_zero_pages = zero_pages.iter().copied().peekable();
        // Skip a potentially large evicted prefix with one seek. Within the
        // range, advance over evicted or replaced pages without confusing a
        // later old lease with a missing resident page.
        let mut previous_pages = self
            .leases
            .range(resident.first().copied().unwrap_or(0)..)
            .peekable();
        for &page_index in resident {
            // Sample acquisition and entry staging, not a clock per page.
            // Bulk tree construction belongs to the enclosing assembly span;
            // these sparse samples are never full latency budgets.
            #[cfg(feature = "mmu-flow-profile")]
            let sampled = factory_active && lease_ordinal % 64 == 0;
            #[cfg(feature = "mmu-flow-profile")]
            {
                lease_ordinal += 1;
            }
            #[cfg(feature = "mmu-flow-profile")]
            let mut lease_profile = sampled.then(|| {
                super::mmu_flow_profile::begin(
                    super::mmu_flow_profile::Phase::FactoryMaterializeLeaseSample,
                )
            });
            #[cfg(feature = "mmu-flow-profile")]
            let mut source_sample;
            let lease = if let Some((_, material)) =
                material_pages.next_if(|(page, _)| *page == page_index)
            {
                #[cfg(feature = "mmu-flow-profile")]
                {
                    source_sample = candidate_profile.lease_source(CanonicalLeaseSource::Material);
                }
                material
            } else if updated_pages.next_if_eq(&page_index).is_some()
                || implicit_zero_pages.next_if_eq(&page_index).is_some()
            {
                #[cfg(feature = "mmu-flow-profile")]
                {
                    source_sample = candidate_profile.lease_source(CanonicalLeaseSource::Update);
                }
                let replacement = replacement_store.lease_page(page_index)?;
                replacement
            } else {
                #[cfg(feature = "mmu-flow-profile")]
                if factory_active {
                    super::mmu_flow_profile::increment(
                        super::mmu_flow_profile::Counter::FactoryCanonicalPageGenerationClones,
                    );
                }
                #[cfg(feature = "mmu-flow-profile")]
                {
                    source_sample = candidate_profile.lease_source(CanonicalLeaseSource::Retained);
                }
                while previous_pages
                    .peek()
                    .is_some_and(|(page, _)| **page < page_index)
                {
                    previous_pages.next();
                }
                let (_, previous) = previous_pages
                    .next_if(|(page, _)| **page == page_index)
                    .ok_or_else(|| {
                        HostMmuError::invalid(
                            "resolve canonical page",
                            "backend page is not resident",
                        )
                    })?;
                previous.clone_generation()
            };
            #[cfg(feature = "mmu-flow-profile")]
            if let Some(sample) = source_sample.as_mut() {
                sample.acquired();
            }
            #[cfg(feature = "mmu-flow-profile")]
            if let Some(profile) = lease_profile.as_mut() {
                profile.finish(true);
            }
            #[cfg(feature = "mmu-flow-profile")]
            let mut metadata_profile = sampled.then(|| {
                super::mmu_flow_profile::begin(
                    super::mmu_flow_profile::Phase::FactoryMaterializeMetadataSample,
                )
            });
            #[cfg(feature = "mmu-flow-profile")]
            let mut insertion_profile = source_sample.as_ref().map(|sample| sample.insertion());
            lease_entries.push((page_index, lease));
            #[cfg(feature = "mmu-flow-profile")]
            if let Some(profile) = insertion_profile.as_mut() {
                profile.finish(true);
            }
            #[cfg(feature = "mmu-flow-profile")]
            if let Some(profile) = metadata_profile.as_mut() {
                profile.finish(true);
            }
        }
        let leases: BTreeMap<_, _> = lease_entries.into_iter().collect();
        #[cfg(feature = "mmu-flow-profile")]
        assembly_profile.finish(true);
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = lease_assembly_profile.as_mut() {
            profile.finish(true);
        }
        let materialize_write_calls =
            initialize_canonical_update_runs(&replacement_store, &leases, updates)?;
        #[cfg(feature = "mmu-flow-profile")]
        if factory_active {
            super::mmu_flow_profile::increment_by(
                super::mmu_flow_profile::Counter::FactoryCanonicalPagesImported,
                updates.len() as u64,
            );
            super::mmu_flow_profile::increment_by(
                super::mmu_flow_profile::Counter::FactoryCanonicalPageInitializations,
                updates.len() as u64,
            );
            super::mmu_flow_profile::increment_by(
                super::mmu_flow_profile::Counter::FactoryCanonicalPageMaterializeWriteCalls,
                materialize_write_calls as u64,
            );
        }
        #[cfg(not(feature = "mmu-flow-profile"))]
        let _ = materialize_write_calls;
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = materialize_profile.as_mut() {
            profile.finish(true);
        }

        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment_by(
            super::mmu_flow_profile::Counter::HostMaintenanceDeferredPages,
            leases.len() as u64,
        );

        let result = Ok(PreparedCanonicalPageStore {
            expected_previous_generation: self.generation,
            store: CanonicalPageStore {
                maintenance_aliases: Mutex::new(BTreeMap::new()),
                maintenance_open: true,
                leases,
                maintenance: Some(maintenance),
                store: replacement_store,
                generation: next_generation,
                immutable_pages: self
                    .immutable_pages
                    .intersection(resident)
                    .copied()
                    .collect(),
            },
        });
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = import_profile.as_mut() {
            profile.finish(result.is_ok());
        }
        #[cfg(feature = "mmu-flow-profile")]
        candidate_profile.finish(result.is_ok());
        result
    }

    fn bootstrap_material_store(
        &self,
        materials: &BTreeMap<u32, BackingPageLease>,
        updates: &BTreeMap<u32, Box<[u8; HOST_PAGE_SIZE]>>,
        zero_pages: &BTreeSet<u32>,
    ) -> Result<Option<SharedPageStore>, HostMmuError> {
        #[cfg(feature = "mmu-flow-profile")]
        use super::mmu_flow_profile::{Counter, increment};
        #[cfg(feature = "mmu-flow-profile")]
        increment(Counter::HostMaterialStoreChecks);
        if !self.leases.is_empty() || self.generation != 1 {
            #[cfg(feature = "mmu-flow-profile")]
            increment(Counter::HostMaterialStoreRejectActive);
            return Ok(None);
        }
        let Some(first) = materials.values().next() else {
            #[cfg(feature = "mmu-flow-profile")]
            increment(Counter::HostMaterialStoreRejectEmpty);
            return Ok(None);
        };
        let store = &first.0.store;
        if store.length != self.length()
            || materials.iter().any(|(page, lease)| {
                !Arc::ptr_eq(store, &lease.0.store) || lease.0.page_index != *page as usize
            })
        {
            #[cfg(feature = "mmu-flow-profile")]
            increment(if store.length != self.length() {
                Counter::HostMaterialStoreRejectLength
            } else if materials
                .values()
                .any(|lease| !Arc::ptr_eq(store, &lease.0.store))
            {
                Counter::HostMaterialStoreRejectMixed
            } else {
                Counter::HostMaterialStoreRejectOffset
            });
            return Ok(None);
        }
        let pages = store.pages.lock().map_err(|_| {
            #[cfg(feature = "mmu-flow-profile")]
            increment(Counter::HostMaterialStoreCheckErrors);
            HostMmuError::invalid("reuse material store", "page table poisoned")
        })?;
        for lease in materials.values() {
            let Some(state) = pages.get(&lease.0.page_index) else {
                #[cfg(feature = "mmu-flow-profile")]
                increment(Counter::HostMaterialStoreRejectMissing);
                return Ok(None);
            };
            if !state.leased
                || state.quarantined
                || state.aliases != 0
                || state.generation != lease.0.generation
            {
                #[cfg(feature = "mmu-flow-profile")]
                increment(Counter::HostMaterialStoreRejectInvalid);
                return Ok(None);
            }
        }
        // A still-held old private lease, changed layout or changed material
        // must never be overwritten. An implicit-zero page may only use a
        // fresh or successfully sanitized offset, just like explicit updates.
        if updates
            .keys()
            .chain(zero_pages.iter())
            .any(|page| pages.contains_key(&(*page as usize)))
        {
            #[cfg(feature = "mmu-flow-profile")]
            increment(Counter::HostMaterialStoreRejectOccupied);
            return Ok(None);
        }
        drop(pages);
        Ok(Some(SharedPageStore(Arc::clone(store))))
    }

    /// Release the terminal generation's uniquely owned backing pages in
    /// contiguous per-store runs. Alias detachment has already restored the
    /// maintenance window before this is called. Shared leases deliberately
    /// remain on the existing one-page path: their other generation is still
    /// the authority that decides when the physical offset becomes reusable.
    fn release_unique_lease_runs(&mut self) -> Result<(), HostMmuError> {
        #[cfg(feature = "mmu-flow-profile")]
        let _detail = super::mmu_flow_profile::cost_detail(
            super::mmu_flow_profile::Counter::HostCanonicalLeaseScanCalls,
            super::mmu_flow_profile::Counter::HostCanonicalLeaseScanPages,
            super::mmu_flow_profile::Counter::HostCanonicalLeaseScanNs,
            self.leases.len(),
        );
        #[cfg(feature = "mmu-flow-profile")]
        use super::mmu_flow_profile::{Counter, cost_detail, increment_by};
        #[cfg(feature = "mmu-flow-profile")]
        let group_detail = cost_detail(
            Counter::HostReclaimGroupCalls,
            Counter::HostReclaimGroupPages,
            Counter::HostReclaimGroupNs,
            self.leases.len(),
        );
        let mut stores: BTreeMap<usize, (Arc<StoreInner>, Vec<(u32, usize, u64)>)> =
            BTreeMap::new();
        #[cfg(feature = "mmu-flow-profile")]
        let reclaim_inventory = super::mmu_flow_profile::is_active(
            super::mmu_flow_profile::Phase::ReclaimCanonicalClose,
        );
        #[cfg(feature = "mmu-flow-profile")]
        let mut shared_leases = 0u64;
        #[cfg(feature = "mmu-flow-profile")]
        let mut ownership_counts = [0u64; 3];
        for (&page, lease) in &self.leases {
            // A later run can fail after earlier runs were physically released.
            // Keep those owners for cleanup, but never reselect their offsets:
            // PageState may be absent or already belong to a new generation.
            if lease.0.released {
                #[cfg(feature = "mmu-flow-profile")]
                {
                    ownership_counts[0] += 1;
                }
                continue;
            }
            #[cfg(feature = "mmu-flow-profile")]
            let mut selected_unique = false;
            if Arc::strong_count(&lease.0) == 1 {
                #[cfg(feature = "mmu-flow-profile")]
                {
                    ownership_counts[1] += 1;
                    selected_unique = true;
                }
                let entry = stores
                    .entry(Arc::as_ptr(&lease.0.store) as usize)
                    .or_insert_with(|| (Arc::clone(&lease.0.store), Vec::new()));
                entry.1.push((page, lease.0.page_index, lease.0.generation));
            }
            #[cfg(feature = "mmu-flow-profile")]
            if !selected_unique {
                // Classify the ownership check used for selection itself;
                // a second strong_count could observe a different moment.
                ownership_counts[2] += 1;
                if reclaim_inventory {
                    shared_leases += 1;
                }
            }
        }
        #[cfg(feature = "mmu-flow-profile")]
        {
            drop(group_detail);
            for (counter, count) in [
                Counter::HostReclaimAlreadyReleasedLeases,
                Counter::HostReclaimUniqueLeases,
                Counter::HostReclaimSharedLeases,
            ]
            .into_iter()
            .zip(ownership_counts)
            {
                increment_by(counter, count);
            }
        }
        #[cfg(feature = "mmu-flow-profile")]
        if reclaim_inventory {
            super::mmu_flow_profile::increment_by(
                super::mmu_flow_profile::Counter::ReclaimReleaseSharedLeases,
                shared_leases,
            );
        }

        for (_, (store, mut entries)) in stores {
            #[cfg(feature = "mmu-flow-profile")]
            let sort_detail = cost_detail(
                Counter::HostReclaimSortCalls,
                Counter::HostReclaimSortPages,
                Counter::HostReclaimSortNs,
                entries.len(),
            );
            entries.sort_unstable_by_key(|(_, page_index, _)| *page_index);
            #[cfg(feature = "mmu-flow-profile")]
            drop(sort_detail);
            #[cfg(feature = "mmu-flow-profile")]
            if reclaim_inventory {
                let mut span = super::mmu_flow_profile::begin(
                    super::mmu_flow_profile::Phase::CanonicalReleaseInventory,
                );
                let inventory = store
                    .pages
                    .lock()
                    .ok()
                    .and_then(|pages| release_run_inventory(&entries, &pages));
                // Diagnostic lock/validation failure only invalidates inventory;
                // it never substitutes a product error or changes release.
                span.finish(inventory.is_some());
                if let Some(inventory) = inventory {
                    for (counter, amount) in RECLAIM_RELEASE_INVENTORY_COUNTERS
                        .into_iter()
                        .zip(inventory)
                    {
                        super::mmu_flow_profile::increment_by(counter, amount);
                    }
                } else {
                    super::mmu_flow_profile::increment(
                        super::mmu_flow_profile::Counter::ReclaimReleaseInventoryErrors,
                    );
                }
            }
            let mut run_start = 0usize;
            while run_start < entries.len() {
                #[cfg(feature = "mmu-flow-profile")]
                let run_find_detail = cost_detail(
                    Counter::HostReclaimRunFindCalls,
                    Counter::HostReclaimRunFindPages,
                    Counter::HostReclaimRunFindNs,
                    0,
                );
                let mut run_end = run_start + 1;
                while run_end < entries.len() && entries[run_end].1 == entries[run_end - 1].1 + 1 {
                    run_end += 1;
                }
                let run = &entries[run_start..run_end];
                #[cfg(feature = "mmu-flow-profile")]
                {
                    super::mmu_flow_profile::increment_by(
                        Counter::HostReclaimRunFindPages,
                        run.len() as u64,
                    );
                    drop(run_find_detail);
                }
                self.release_unique_lease_run(&store, run)?;
                run_start = run_end;
            }
        }
        Ok(())
    }

    fn release_unique_lease_run(
        &mut self,
        store: &Arc<StoreInner>,
        run: &[(u32, usize, u64)],
    ) -> Result<(), HostMmuError> {
        #[cfg(feature = "mmu-flow-profile")]
        let _detail = super::mmu_flow_profile::cost_detail(
            super::mmu_flow_profile::Counter::HostCanonicalLeaseReleaseCalls,
            super::mmu_flow_profile::Counter::HostCanonicalLeaseReleasePages,
            super::mmu_flow_profile::Counter::HostCanonicalLeaseReleaseNs,
            run.len(),
        );
        #[cfg(feature = "mmu-flow-profile")]
        use super::mmu_flow_profile::{Counter, cost_detail};
        let (_, first_index, _) = *run
            .first()
            .ok_or_else(|| HostMmuError::invalid("release canonical run", "empty page run"))?;
        #[cfg(feature = "mmu-flow-profile")]
        let lock_detail = cost_detail(
            Counter::HostReclaimRunLockCalls,
            Counter::HostReclaimRunLockPages,
            Counter::HostReclaimRunLockNs,
            run.len(),
        );
        let mut pages = store
            .pages
            .lock()
            .map_err(|_| HostMmuError::invalid("release canonical run", "page table poisoned"))?;
        #[cfg(feature = "mmu-flow-profile")]
        drop(lock_detail);
        #[cfg(feature = "mmu-flow-profile")]
        let validate_detail = cost_detail(
            Counter::HostReclaimRunValidateCalls,
            Counter::HostReclaimRunValidatePages,
            Counter::HostReclaimRunValidateNs,
            run.len(),
        );
        for (offset, (page, page_index, generation)) in run.iter().enumerate() {
            if *page_index != first_index + offset {
                return Err(HostMmuError::invalid(
                    "release canonical run",
                    "page run is not contiguous",
                ));
            }
            let lease = self.leases.get(page).ok_or_else(|| {
                HostMmuError::invalid("release canonical run", "candidate lease disappeared")
            })?;
            if Arc::strong_count(&lease.0) != 1
                || !Arc::ptr_eq(&lease.0.store, store)
                || lease.0.page_index != *page_index
                || lease.0.generation != *generation
            {
                return Err(HostMmuError::invalid(
                    "release canonical run",
                    "lease ownership changed before physical release",
                ));
            }
            let state = pages.get_mut(page_index).ok_or_else(|| {
                HostMmuError::invalid("release canonical run", "missing page identity")
            })?;
            if state.generation != *generation || state.aliases != 0 {
                return Err(HostMmuError::invalid(
                    "release canonical run",
                    "page identity or aliases still active",
                ));
            }
            #[cfg(test)]
            if store
                .fail_release_page
                .compare_exchange(*page_index, usize::MAX, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                state.quarantined = true;
                return Err(HostMmuError::invalid(
                    "release physical page",
                    "injected hole-punch failure",
                ));
            }
        }
        let offset = first_index.checked_mul(HOST_PAGE_SIZE).ok_or_else(|| {
            HostMmuError::invalid("release canonical run", "backing offset overflow")
        })?;
        let length = run.len().checked_mul(HOST_PAGE_SIZE).ok_or_else(|| {
            HostMmuError::invalid("release canonical run", "backing length overflow")
        })?;
        #[cfg(feature = "mmu-flow-profile")]
        drop(validate_detail);
        if let Err(error) = platform::zero_file_range(&store.fd, offset, length) {
            for (_, page_index, _) in run {
                if let Some(state) = pages.get_mut(page_index) {
                    state.quarantined = true;
                }
            }
            return Err(HostMmuError::os("release physical page run", error));
        }
        #[cfg(feature = "mmu-flow-profile")]
        let remove_detail = cost_detail(
            Counter::HostReclaimStateRemoveCalls,
            Counter::HostReclaimStateRemovePages,
            Counter::HostReclaimStateRemoveNs,
            run.len(),
        );
        for (_, page_index, _) in run {
            pages.remove(page_index);
        }
        drop(pages);
        #[cfg(feature = "mmu-flow-profile")]
        drop(remove_detail);
        // Includes finding the already validated lease, setting released, and
        // dropping its charge. The OS hole punch above is measured separately.
        #[cfg(feature = "mmu-flow-profile")]
        let _budget_detail = cost_detail(
            Counter::HostReclaimBudgetReturnCalls,
            Counter::HostReclaimBudgetReturnPages,
            Counter::HostReclaimBudgetReturnNs,
            run.len(),
        );
        for (page, _, _) in run {
            let lease = self
                .leases
                .get_mut(page)
                .expect("validated lease remains present");
            let inner = Arc::get_mut(&mut lease.0)
                .expect("exclusive lease remains exclusive during terminal close");
            inner.released = true;
            inner.charge = None;
        }
        #[cfg(feature = "mmu-flow-profile")]
        {
            super::mmu_flow_profile::increment(
                super::mmu_flow_profile::Counter::CanonicalPageReleaseRuns,
            );
            super::mmu_flow_profile::increment_by(
                super::mmu_flow_profile::Counter::CanonicalPagesReleasedInRuns,
                run.len() as u64,
            );
        }
        Ok(())
    }

    /// Diagnostic equivalent of the unchanged uninstrumented retire loop.
    /// Hold the occupied entry until release succeeds. Splitting removal from
    /// the returned lease's drop exposes reference/deallocation cost without
    /// moving either operation across the fallible ownership boundary.
    #[cfg(feature = "mmu-flow-profile")]
    fn retire_leases_profiled(&mut self) -> Result<(), HostMmuError> {
        use super::mmu_flow_profile::Counter;
        let mut ordinal = 0usize;
        let mut counters = CanonicalRetireCounters::default();
        loop {
            let next = {
                let _sample = counters.probe(
                    0,
                    ordinal,
                    Counter::HostReclaimLeaseLookupSamples,
                    Counter::HostReclaimLeaseLookupSampleNs,
                );
                self.leases.last_entry()
            };
            let Some(mut entry) = next else {
                break;
            };
            let page = *entry.key();
            if !entry.get().0.released {
                let _sample = counters.probe(
                    1,
                    ordinal,
                    Counter::HostReclaimLeaseUniqueCheckSamples,
                    Counter::HostReclaimLeaseUniqueCheckSampleNs,
                );
                entry.get_mut().release_if_unique()?;
            }
            let removed = {
                let _sample = counters.probe(
                    2,
                    ordinal,
                    Counter::HostReclaimLeaseRemoveSamples,
                    Counter::HostReclaimLeaseRemoveSampleNs,
                );
                entry.remove_entry()
            };
            {
                let _sample = counters.probe(
                    3,
                    ordinal,
                    Counter::HostReclaimLeaseDropSamples,
                    Counter::HostReclaimLeaseDropSampleNs,
                );
                // LeaseInner::drop may release the last backing owner. This is
                // an inclusive sample, never relabelled as pure Arc decrement.
                drop(removed);
            }
            let immutable_removed = {
                let _sample = counters.probe(
                    4,
                    ordinal,
                    Counter::HostReclaimImmutableRemoveSamples,
                    Counter::HostReclaimImmutableRemoveSampleNs,
                );
                self.immutable_pages.remove(&page)
            };
            if immutable_removed {
                counters.immutable_removed += 1;
            }
            ordinal = ordinal.saturating_add(1);
        }
        Ok(())
    }

    /// Called only under the mapping-change barrier, after execution aliases
    /// are revoked. A failure leaves the unfinished resource in this owner.
    pub(crate) fn close(&mut self) -> Result<(), HostMmuError> {
        self.maintenance_open = false;
        let maintenance_aliases = self.maintenance_aliases.get_mut().map_err(|_| {
            HostMmuError::invalid("close canonical store", "maintenance ownership poisoned")
        })?;
        #[cfg(feature = "mmu-flow-profile")]
        let _cost = crate::core::mmu_flow_profile::cost(
            crate::core::mmu_flow_profile::Counter::HostCostCanonicalCloseWalkCalls,
            crate::core::mmu_flow_profile::Counter::HostCostCanonicalCloseWalkPages,
            crate::core::mmu_flow_profile::Counter::HostCostCanonicalCloseWalkNs,
            maintenance_aliases.len(),
        );
        // The complete maintenance reservation is being destroyed; no alias
        // may be retained by the next generation. Revoke the whole interior
        // with one idempotent mapping operation, then commit the existing
        // per-alias ownership records. If bookkeeping fails, the still-owned
        // aliases make a later close retry safe even though the OS mapping is
        // already anonymous PROT_NONE.
        #[cfg(feature = "mmu-flow-profile")]
        use super::mmu_flow_profile::Phase;
        #[cfg(feature = "mmu-flow-profile")]
        let mut restore_profile = canonical_close_phase(Phase::CanonicalCloseRestore);
        if maintenance_aliases.values().any(|alias| alias.active) {
            self.maintenance
                .as_ref()
                .expect("live canonical store has a maintenance reservation")
                .restore_interior()?;
        }
        #[cfg(feature = "mmu-flow-profile")]
        finish_canonical_close_phase(&mut restore_profile);
        #[cfg(feature = "mmu-flow-profile")]
        let mut detach_profile = canonical_close_phase(Phase::CanonicalCloseAliasDetach);
        #[cfg(feature = "mmu-flow-profile")]
        let alias_detail = super::mmu_flow_profile::cost_detail(
            super::mmu_flow_profile::Counter::HostCanonicalAliasDetachCalls,
            super::mmu_flow_profile::Counter::HostCanonicalAliasDetachPages,
            super::mmu_flow_profile::Counter::HostCanonicalAliasDetachNs,
            maintenance_aliases.len(),
        );
        // Retain the occupied entry through fallible detach: an error must
        // leave its owner in this map. Removing by entry after success avoids
        // repeating get_mut/remove key searches for every maintenance alias.
        while let Some(mut entry) = maintenance_aliases.last_entry() {
            #[cfg(feature = "mmu-flow-profile")]
            if entry.get().active {
                super::mmu_flow_profile::increment_by(
                    super::mmu_flow_profile::Counter::HostCanonicalAliasLockAcquisitions,
                    2,
                );
            }
            entry.get_mut().finish_detach_after_restore()?;
            entry.remove_entry();
        }
        #[cfg(feature = "mmu-flow-profile")]
        finish_canonical_close_phase(&mut detach_profile);
        #[cfg(feature = "mmu-flow-profile")]
        drop(alias_detail);
        #[cfg(feature = "mmu-flow-profile")]
        let mut reservation_profile = canonical_close_phase(Phase::CanonicalCloseReservation);
        self.maintenance
            .as_mut()
            .expect("live canonical store has a maintenance reservation")
            .close()?;
        #[cfg(feature = "mmu-flow-profile")]
        finish_canonical_close_phase(&mut reservation_profile);
        #[cfg(feature = "mmu-flow-profile")]
        let mut release_profile = canonical_close_phase(Phase::CanonicalCloseLeaseRelease);
        self.release_unique_lease_runs()?;
        #[cfg(feature = "mmu-flow-profile")]
        finish_canonical_close_phase(&mut release_profile);
        #[cfg(feature = "mmu-flow-profile")]
        let mut retire_profile = canonical_close_phase(Phase::CanonicalCloseLeaseRetire);
        #[cfg(feature = "mmu-flow-profile")]
        let _retire_detail = super::mmu_flow_profile::cost_detail(
            super::mmu_flow_profile::Counter::HostCanonicalLeaseRetireCalls,
            super::mmu_flow_profile::Counter::HostCanonicalLeaseRetirePages,
            super::mmu_flow_profile::Counter::HostCanonicalLeaseRetireNs,
            self.leases.len(),
        );
        // The entry stays owned until release succeeds, preserving retries
        // and the previous descending page order without a second key search.
        // Completed runs already marked their leases, including runs completed
        // by an earlier failed close. Never touch their possibly reused offsets.
        #[cfg(feature = "mmu-flow-profile")]
        self.retire_leases_profiled()?;
        #[cfg(not(feature = "mmu-flow-profile"))]
        while let Some(mut entry) = self.leases.last_entry() {
            let page = *entry.key();
            if !entry.get().0.released {
                entry.get_mut().release_if_unique()?;
            }
            entry.remove_entry();
            self.immutable_pages.remove(&page);
        }
        #[cfg(feature = "mmu-flow-profile")]
        finish_canonical_close_phase(&mut retire_profile);
        Ok(())
    }

    /// Complete canonical close up to, but excluding, `munmap` of the empty
    /// maintenance reservation.  This is only for terminal Host reclaim: all
    /// aliases, page leases and canonical byte authority have already been
    /// released before the window is returned.  Every fallible ownership step
    /// happens while `self` retains the reservation, so a failure remains
    /// retryable under the existing quarantine contract.
    pub(crate) fn recycle_maintenance_reservation(
        &mut self,
    ) -> Result<HostMmuWindow, HostMmuError> {
        self.maintenance_open = false;
        let maintenance_aliases = self.maintenance_aliases.get_mut().map_err(|_| {
            HostMmuError::invalid("close canonical store", "maintenance ownership poisoned")
        })?;
        #[cfg(feature = "mmu-flow-profile")]
        let _cost = crate::core::mmu_flow_profile::cost(
            crate::core::mmu_flow_profile::Counter::HostCostCanonicalCloseWalkCalls,
            crate::core::mmu_flow_profile::Counter::HostCostCanonicalCloseWalkPages,
            crate::core::mmu_flow_profile::Counter::HostCostCanonicalCloseWalkNs,
            maintenance_aliases.len(),
        );
        #[cfg(feature = "mmu-flow-profile")]
        use super::mmu_flow_profile::Phase;
        #[cfg(feature = "mmu-flow-profile")]
        let mut restore_profile = canonical_close_phase(Phase::CanonicalCloseRestore);
        if maintenance_aliases.values().any(|alias| alias.active) {
            self.maintenance
                .as_ref()
                .expect("live canonical store has a maintenance reservation")
                .restore_interior()?;
        }
        #[cfg(feature = "mmu-flow-profile")]
        finish_canonical_close_phase(&mut restore_profile);
        #[cfg(feature = "mmu-flow-profile")]
        let mut detach_profile = canonical_close_phase(Phase::CanonicalCloseAliasDetach);
        #[cfg(feature = "mmu-flow-profile")]
        let alias_detail = super::mmu_flow_profile::cost_detail(
            super::mmu_flow_profile::Counter::HostCanonicalAliasDetachCalls,
            super::mmu_flow_profile::Counter::HostCanonicalAliasDetachPages,
            super::mmu_flow_profile::Counter::HostCanonicalAliasDetachNs,
            maintenance_aliases.len(),
        );
        // Retain the occupied entry through fallible detach: an error must
        // leave its owner in this map. Removing by entry after success avoids
        // repeating get_mut/remove key searches for every maintenance alias.
        while let Some(mut entry) = maintenance_aliases.last_entry() {
            #[cfg(feature = "mmu-flow-profile")]
            if entry.get().active {
                super::mmu_flow_profile::increment_by(
                    super::mmu_flow_profile::Counter::HostCanonicalAliasLockAcquisitions,
                    2,
                );
            }
            entry.get_mut().finish_detach_after_restore()?;
            entry.remove_entry();
        }
        #[cfg(feature = "mmu-flow-profile")]
        finish_canonical_close_phase(&mut detach_profile);
        #[cfg(feature = "mmu-flow-profile")]
        drop(alias_detail);
        #[cfg(feature = "mmu-flow-profile")]
        let mut release_profile = canonical_close_phase(Phase::CanonicalCloseLeaseRelease);
        self.release_unique_lease_runs()?;
        #[cfg(feature = "mmu-flow-profile")]
        finish_canonical_close_phase(&mut release_profile);
        #[cfg(feature = "mmu-flow-profile")]
        let mut retire_profile = canonical_close_phase(Phase::CanonicalCloseLeaseRetire);
        #[cfg(feature = "mmu-flow-profile")]
        let _retire_detail = super::mmu_flow_profile::cost_detail(
            super::mmu_flow_profile::Counter::HostCanonicalLeaseRetireCalls,
            super::mmu_flow_profile::Counter::HostCanonicalLeaseRetirePages,
            super::mmu_flow_profile::Counter::HostCanonicalLeaseRetireNs,
            self.leases.len(),
        );
        // The entry stays owned until release succeeds, preserving retries
        // and the previous descending page order without a second key search.
        // Shared leases still take release_if_unique: their last other owner
        // may have disappeared since the batch scan, so release can still fail.
        #[cfg(feature = "mmu-flow-profile")]
        self.retire_leases_profiled()?;
        #[cfg(not(feature = "mmu-flow-profile"))]
        while let Some(mut entry) = self.leases.last_entry() {
            let page = *entry.key();
            if !entry.get().0.released {
                entry.get_mut().release_if_unique()?;
            }
            entry.remove_entry();
            self.immutable_pages.remove(&page);
        }
        #[cfg(feature = "mmu-flow-profile")]
        finish_canonical_close_phase(&mut retire_profile);
        #[cfg(feature = "mmu-flow-profile")]
        {
            let mut handoff_profile = canonical_close_phase(Phase::CanonicalCloseHandoff);
            let result = self.maintenance.take().ok_or_else(|| {
                HostMmuError::invalid(
                    "recycle canonical maintenance reservation",
                    "canonical reservation was already transferred or closed",
                )
            });
            if let Some(profile) = handoff_profile.as_mut() {
                profile.finish(result.is_ok());
            }
            result
        }
        #[cfg(not(feature = "mmu-flow-profile"))]
        {
            self.maintenance.take().ok_or_else(|| {
                HostMmuError::invalid(
                    "recycle canonical maintenance reservation",
                    "canonical reservation was already transferred or closed",
                )
            })
        }
    }

    /// Physical ownership snapshot; unlike access getters this is available
    /// while quarantined. Shared stores are counted once, including aliases
    /// owned by other prepared generations of those stores.
    pub fn resource_usage(&self) -> ResourceUsage {
        let mut stores = BTreeMap::new();
        stores.insert(Arc::as_ptr(&self.store.0) as usize, &self.store.0);
        for lease in self.leases.values() {
            stores.insert(Arc::as_ptr(&lease.0.store) as usize, &lease.0.store);
        }
        ResourceUsage {
            reserved_bytes: self
                .maintenance
                .as_ref()
                .map_or(0, HostMmuWindow::reservation_bytes),
            windows: usize::from(
                self.maintenance
                    .as_ref()
                    .is_some_and(|window| window.reservation_bytes() != 0),
            ),
            stores: stores.len(),
            pages: stores
                .values()
                .map(|store| {
                    store
                        .pages
                        .lock()
                        .map(|pages| pages.len())
                        .unwrap_or(store.length / HOST_PAGE_SIZE)
                })
                .sum(),
            aliases: stores
                .values()
                .map(|store| store.aliases.load(Ordering::Acquire))
                .sum(),
        }
    }

    #[cfg(test)]
    pub(crate) fn fail_close_once_for_test(&self) {
        self.maintenance
            .as_ref()
            .expect("live canonical store has a maintenance reservation")
            .0
            .fail_close
            .store(true, Ordering::Release);
    }
}

/// Materialize updated pages in contiguous, bounded runs. The candidate owns
/// every lease and has not installed a maintenance alias yet, so validating
/// each hidden generation before the run write preserves the same authority
/// and failure boundary as `BackingPageLease::initialize`.
fn initialize_canonical_update_runs(
    store: &SharedPageStore,
    leases: &BTreeMap<u32, BackingPageLease>,
    updates: &BTreeMap<u32, Box<[u8; HOST_PAGE_SIZE]>>,
) -> Result<usize, HostMmuError> {
    let mut pending = updates.iter().peekable();
    let mut write_calls = 0usize;
    while let Some((&first_page, first_bytes)) = pending.next() {
        #[cfg(feature = "mmu-flow-profile")]
        let mut aggregate_plan =
            CanonicalPrepareProfile::current_span(CanonicalPreparePart::RunPlan, 1);
        #[cfg(feature = "mmu-flow-profile")]
        let mut plan_profile = super::mmu_flow_profile::is_active(
            super::mmu_flow_profile::Phase::FactoryCanonicalPageMaterialize,
        )
        .then(|| {
            super::mmu_flow_profile::begin(
                super::mmu_flow_profile::Phase::FactoryMaterializeRunPlan,
            )
        });
        let mut last_page = first_page;
        let mut pages = Vec::with_capacity(CANONICAL_MATERIALIZE_RUN_MAX_PAGES);
        pages.push(first_bytes.as_slice());
        while pages.len() < CANONICAL_MATERIALIZE_RUN_MAX_PAGES {
            let Some((next_page, _)) = pending.peek() else {
                break;
            };
            if **next_page
                != last_page.checked_add(1).ok_or_else(|| {
                    HostMmuError::invalid("initialize canonical run", "page index overflow")
                })?
            {
                break;
            }
            let (&page, page_bytes) = pending.next().expect("peeked update remains present");
            pages.push(page_bytes.as_slice());
            last_page = page;
        }
        #[cfg(feature = "mmu-flow-profile")]
        {
            aggregate_plan.set_pages(pages.len());
            aggregate_plan.finish(true);
        }
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = plan_profile.as_mut() {
            profile.finish(true);
        }
        initialize_canonical_page_run(store, leases, first_page, &pages)?;
        write_calls += 1;
    }
    Ok(write_calls)
}

fn initialize_canonical_page_run(
    store: &SharedPageStore,
    leases: &BTreeMap<u32, BackingPageLease>,
    first_page: u32,
    page_bytes: &[&[u8]],
) -> Result<(), HostMmuError> {
    #[cfg(feature = "mmu-flow-profile")]
    let mut aggregate_validate = CanonicalPrepareProfile::current_span(
        CanonicalPreparePart::RunValidate,
        page_bytes.len(),
    );
    #[cfg(feature = "mmu-flow-profile")]
    let factory_materialize = super::mmu_flow_profile::is_active(
        super::mmu_flow_profile::Phase::FactoryCanonicalPageMaterialize,
    );
    #[cfg(feature = "mmu-flow-profile")]
    let mut validate_profile = factory_materialize.then(|| {
        super::mmu_flow_profile::begin(
            super::mmu_flow_profile::Phase::FactoryMaterializeRunValidate,
        )
    });
    if page_bytes.is_empty()
        || page_bytes.len() > CANONICAL_MATERIALIZE_RUN_MAX_PAGES
        || page_bytes.iter().any(|bytes| bytes.len() != HOST_PAGE_SIZE)
    {
        return Err(HostMmuError::invalid(
            "initialize canonical run",
            "run must contain a bounded set of complete Host pages",
        ));
    }
    let page_count = page_bytes.len();
    let first_page = usize::try_from(first_page)
        .map_err(|_| HostMmuError::invalid("initialize canonical run", "page index overflow"))?;
    let pages =
        store.0.pages.lock().map_err(|_| {
            HostMmuError::invalid("initialize canonical run", "page table poisoned")
        })?;
    for offset in 0..page_count {
        let page_index = first_page.checked_add(offset).ok_or_else(|| {
            HostMmuError::invalid("initialize canonical run", "page index overflow")
        })?;
        let page = u32::try_from(page_index).map_err(|_| {
            HostMmuError::invalid("initialize canonical run", "page index overflow")
        })?;
        let lease = leases.get(&page).ok_or_else(|| {
            HostMmuError::invalid(
                "initialize canonical run",
                "updated page has no candidate lease",
            )
        })?;
        if !Arc::ptr_eq(&store.0, &lease.0.store) || lease.0.page_index != page_index {
            return Err(HostMmuError::invalid(
                "initialize canonical run",
                "updated page does not belong to the candidate store",
            ));
        }
        let state = pages.get(&page_index).ok_or_else(|| {
            HostMmuError::invalid("initialize canonical run", "candidate lease was released")
        })?;
        if !state.leased
            || state.quarantined
            || state.generation != lease.0.generation
            || state.aliases != 0
        {
            return Err(HostMmuError::invalid(
                "initialize canonical run",
                "backing generation is stale, quarantined, or already visible",
            ));
        }
    }
    drop(pages);
    let offset = first_page.checked_mul(HOST_PAGE_SIZE).ok_or_else(|| {
        HostMmuError::invalid("initialize canonical run", "backing offset overflow")
    })?;
    #[cfg(feature = "mmu-flow-profile")]
    aggregate_validate.finish(true);
    #[cfg(feature = "mmu-flow-profile")]
    if let Some(profile) = validate_profile.as_mut() {
        profile.finish(true);
    }
    #[cfg(feature = "mmu-flow-profile")]
    let mut write_profile = factory_materialize.then(|| {
        super::mmu_flow_profile::begin(
            super::mmu_flow_profile::Phase::FactoryMaterializeBackingWrite,
        )
    });
    #[cfg(feature = "mmu-flow-profile")]
    let mut aggregate_write = CanonicalPrepareProfile::current_span(
        CanonicalPreparePart::BackingWrite,
        page_bytes.len(),
    );
    let result = platform::write_file_vectored(&store.0.fd, offset, page_bytes)
        .map_err(|error| HostMmuError::os("initialize canonical page run", error));
    #[cfg(feature = "mmu-flow-profile")]
    aggregate_write.finish(result.is_ok());
    #[cfg(feature = "mmu-flow-profile")]
    if let Some(profile) = write_profile.as_mut() {
        profile.finish(result.is_ok());
    }
    result
}

/// Install candidate maintenance aliases in maximal contiguous runs when their
/// file offsets come from the same canonical store.  A run is still represented
/// as one `InstalledAlias` per page: each lease remains independently owned,
/// revocable and attributable.  Only the redundant `mmap(MAP_FIXED)` syscall is
/// coalesced before candidate publication.
fn install_maintenance_aliases(
    maintenance: &HostMmuWindow,
    leases: &BTreeMap<u32, BackingPageLease>,
    aliases: &mut BTreeMap<u32, InstalledAlias>,
) -> Result<usize, HostMmuError> {
    let entries = leases
        .iter()
        .map(|(&page_index, lease)| {
            usize::try_from(page_index)
                .ok()
                .and_then(|page| page.checked_mul(HOST_PAGE_SIZE))
                .map(|window_offset| (page_index, window_offset, lease))
                .ok_or_else(|| HostMmuError::invalid("map canonical pages", "page offset overflow"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if entries
        .iter()
        .any(|(page, _, _)| aliases.contains_key(page))
    {
        return Err(HostMmuError::invalid(
            "map canonical pages",
            "maintenance alias already exists",
        ));
    }
    let mut installed = Vec::with_capacity(entries.len());
    let mut start = 0;
    let mut map_calls = 0;
    while start < entries.len() {
        let mut end = start + 1;
        while end < entries.len()
            && entries[end].0 == entries[end - 1].0.checked_add(1).unwrap_or(u32::MAX)
            && Arc::ptr_eq(&entries[end].2.0.store, &entries[end - 1].2.0.store)
            && entries[end].2.backing_offset()
                == entries[end - 1]
                    .2
                    .backing_offset()
                    .checked_add(HOST_PAGE_SIZE)
                    .ok_or_else(|| {
                        HostMmuError::invalid("map canonical page", "backing offset overflow")
                    })?
        {
            end += 1;
        }
        install_contiguous_alias_run(
            maintenance,
            entries[start..end]
                .iter()
                .map(|(_, window_offset, lease)| (*window_offset, *lease)),
            HostPageProtection::ReadWrite,
            &mut installed,
        )?;
        map_calls += 1;
        #[cfg(feature = "mmu-flow-profile")]
        {
            use super::mmu_flow_profile::{Counter, increment, increment_by};
            increment(Counter::HostMaintenanceMapRuns);
            increment_by(Counter::HostMaintenanceMapPages, (end - start) as u64);
            increment(if start == 0 {
                Counter::HostMaintenanceMapBatches
            } else if entries[start].0 != entries[start - 1].0.checked_add(1).unwrap_or(u32::MAX) {
                Counter::HostMaintenanceGapSplits
            } else if !Arc::ptr_eq(&entries[start].2.0.store, &entries[start - 1].2.0.store) {
                Counter::HostMaintenanceStoreSplits
            } else {
                Counter::HostMaintenanceOffsetSplits
            });
        }
        start = end;
    }
    for ((page, _, _), alias) in entries.iter().zip(installed) {
        aliases.insert(*page, alias);
    }
    Ok(map_calls)
}

/// Install one contiguous fd-backed run while retaining one independently
/// owned alias, lease and resource charge per Host page.  Callers may coalesce
/// only pages with identical protection and adjacent window/backing offsets;
/// the validation is repeated here immediately before the single MAP_FIXED so
/// mapping-plan classification can never become mapping authority.
fn install_contiguous_alias_run<'a, I>(
    window: &HostMmuWindow,
    entries: I,
    protection: HostPageProtection,
    installed: &mut Vec<InstalledAlias>,
) -> Result<(), HostMmuError>
where
    I: Clone + ExactSizeIterator<Item = (usize, &'a BackingPageLease)>,
{
    let entry_count = entries.len();
    let Some((first_offset, first_lease)) = entries.clone().next() else {
        return Err(HostMmuError::invalid(
            "map alias run",
            "run must contain at least one page",
        ));
    };
    if entry_count == 1 {
        installed.push(first_lease.map(window, first_offset, protection)?);
        return Ok(());
    }
    let mut adjacency = entries.clone();
    let mut previous = adjacency.next().expect("non-empty run has a first entry");
    for next in adjacency {
        let (previous_offset, previous_lease) = previous;
        let (next_offset, next_lease) = next;
        let contiguous_window = previous_offset
            .checked_add(HOST_PAGE_SIZE)
            .is_some_and(|expected| expected == next_offset);
        let contiguous_backing = previous_lease
            .backing_offset()
            .checked_add(HOST_PAGE_SIZE)
            .is_some_and(|expected| expected == next_lease.backing_offset());
        if !contiguous_window
            || !contiguous_backing
            || !Arc::ptr_eq(&previous_lease.0.store, &next_lease.0.store)
        {
            return Err(HostMmuError::invalid(
                "map alias run",
                "run crosses a window, backing, or canonical-store boundary",
            ));
        }
        previous = next;
    }

    let length = entry_count
        .checked_mul(HOST_PAGE_SIZE)
        .ok_or_else(|| HostMmuError::invalid("map alias run", "run length overflow"))?;
    let address = window.checked_address(first_offset, length)?;

    // Claim every logical alias before changing the mapping. Individual
    // charges remain attached to page-sized owners, so detach and rollback
    // preserve their existing accounting and retry semantics.

    #[cfg(feature = "mmu-flow-profile")]
    let allocation_cost = crate::core::mmu_flow_profile::cost(
        crate::core::mmu_flow_profile::Counter::HostCostPrepareAllocateCopyCalls,
        crate::core::mmu_flow_profile::Counter::HostCostPrepareAllocateCopyPages,
        crate::core::mmu_flow_profile::Counter::HostCostPrepareAllocateCopyNs,
        entry_count,
    );
    let mut charges = Vec::with_capacity(entry_count);
    for _ in 0..entry_count {
        charges.push(resources::claim(ResourceUsage {
            aliases: 1,
            ..ResourceUsage::default()
        })?);
    }
    #[cfg(feature = "mmu-flow-profile")]
    drop(allocation_cost);
    let mut occupied = window
        .0
        .occupied
        .lock()
        .map_err(|_| HostMmuError::invalid("map alias run", "window ownership poisoned"))?;
    let mut pages = first_lease
        .0
        .store
        .pages
        .lock()
        .map_err(|_| HostMmuError::invalid("map alias run", "page table poisoned"))?;
    for (window_offset, lease) in entries.clone() {
        if occupied.contains(&window_offset) {
            return Err(HostMmuError::invalid(
                "map alias run",
                "window offset already occupied",
            ));
        }
        if !Arc::ptr_eq(&lease.0.store, &first_lease.0.store) {
            return Err(HostMmuError::invalid(
                "map alias run",
                "run crosses canonical stores",
            ));
        }
        let state = pages
            .get(&lease.0.page_index)
            .ok_or_else(|| HostMmuError::invalid("map alias run", "released lease"))?;
        if !state.leased || state.quarantined || state.generation != lease.0.generation {
            return Err(HostMmuError::invalid(
                "map alias run",
                "backing lease generation changed",
            ));
        }
    }
    platform::map_shared_fixed(
        address,
        length,
        protection,
        &first_lease.0.store.fd,
        first_lease.backing_offset(),
    )
    .map_err(|error| HostMmuError::os("map alias run", error))?;

    #[cfg(feature = "mmu-flow-profile")]
    let _cost = crate::core::mmu_flow_profile::cost(
        crate::core::mmu_flow_profile::Counter::HostCostPrepareAllocateCopyCalls,
        crate::core::mmu_flow_profile::Counter::HostCostPrepareAllocateCopyPages,
        crate::core::mmu_flow_profile::Counter::HostCostPrepareAllocateCopyNs,
        entry_count,
    );
    let segment = HostMappingSegment::new(first_offset, length);
    for ((window_offset, lease), charge) in entries.zip(charges) {
        let state = pages
            .get_mut(&lease.0.page_index)
            .expect("validated page identity remains present");
        state.aliases += 1;
        occupied.insert(window_offset);
        #[cfg(feature = "host-mmu-diagnostics")]
        diagnostics::mapping_alias_install();
        installed.push(InstalledAlias {
            lease: Arc::clone(&lease.0),
            window: Arc::clone(&window.0),
            offset: window_offset,
            length: HOST_PAGE_SIZE,
            segment,
            protection,
            active: true,
            charge: Some(charge),
        });
    }
    first_lease
        .0
        .store
        .aliases
        .fetch_add(entry_count, Ordering::AcqRel);
    Ok(())
}

/// Fully prepared canonical byte generation. Publication performs no OS call.
#[derive(Debug)]
#[must_use = "a prepared canonical generation must be published or deliberately discarded"]
pub struct PreparedCanonicalPageStore {
    expected_previous_generation: u64,
    store: CanonicalPageStore,
}

impl PreparedCanonicalPageStore {
    #[must_use]
    pub fn expected_previous_generation(&self) -> u64 {
        self.expected_previous_generation
    }

    #[must_use]
    pub fn store(&self) -> &CanonicalPageStore {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut CanonicalPageStore {
        &mut self.store
    }

    #[must_use]
    pub fn publish(self) -> CanonicalPageStore {
        self.store
    }
}

fn require_supported_page_size() -> Result<(), HostMmuError> {
    let actual = platform::system_page_size()
        .map_err(|error| HostMmuError::os("query Host page size", error))?;
    if actual != HOST_PAGE_SIZE {
        return Err(HostMmuError::invalid(
            "validate Host page size",
            format!("expected {HOST_PAGE_SIZE} bytes, found {actual}"),
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct LeaseInner {
    store: Arc<StoreInner>,
    page_index: usize,
    generation: u64,
    released: bool,
    charge: Option<Charge>,
}

impl LeaseInner {
    fn release(&mut self) -> Result<(), HostMmuError> {
        if self.released {
            return Ok(());
        }
        let mut pages = self
            .store
            .pages
            .lock()
            .map_err(|_| HostMmuError::invalid("release page", "page table poisoned"))?;
        let state = pages
            .get_mut(&self.page_index)
            .ok_or_else(|| HostMmuError::invalid("release page", "missing page identity"))?;
        if state.generation != self.generation || state.aliases != 0 {
            return Err(HostMmuError::invalid(
                "release page",
                "page identity or aliases still active",
            ));
        }
        #[cfg(test)]
        if self
            .store
            .fail_release_page
            .compare_exchange(
                self.page_index,
                usize::MAX,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            state.quarantined = true;
            return Err(HostMmuError::invalid(
                "release physical page",
                "injected hole-punch failure",
            ));
        }
        platform::zero_file_range(
            &self.store.fd,
            self.page_index * HOST_PAGE_SIZE,
            HOST_PAGE_SIZE,
        )
        .map_err(|error| {
            state.quarantined = true;
            HostMmuError::os("release physical page", error)
        })?;
        pages.remove(&self.page_index);
        self.released = true;
        self.charge = None;
        Ok(())
    }
}

impl Drop for LeaseInner {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            if let Ok(mut pages) = self.store.pages.lock() {
                if let Some(state) = pages.get_mut(&self.page_index) {
                    state.quarantined = true;
                }
            }
            eprintln!("HOST-MMU QUARANTINE: physical page release failed: {error}");
            // Pin the fd and charge. This offset is never silently reusable.
            std::mem::forget(Arc::clone(&self.store));
            if let Some(charge) = self.charge.take() {
                std::mem::forget(charge);
            }
        }
    }
}

/// Exclusive ownership of one recyclable memfd offset. Installed aliases keep
/// the lease alive, so the offset cannot be reused before every alias detaches.
#[derive(Debug)]
pub struct BackingPageLease(Arc<LeaseInner>);

impl BackingPageLease {
    fn release_if_unique(&mut self) -> Result<(), HostMmuError> {
        if let Some(inner) = Arc::get_mut(&mut self.0) {
            inner.release()?;
        }
        Ok(())
    }
    fn clone_generation(&self) -> Self {
        Self(Arc::clone(&self.0))
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.0.generation
    }

    #[must_use]
    pub fn backing_offset(&self) -> usize {
        self.0.page_index * HOST_PAGE_SIZE
    }

    #[must_use]
    pub fn alias_count(&self) -> usize {
        self.0
            .store
            .pages
            .lock()
            .map(|pages| {
                pages
                    .get(&self.0.page_index)
                    .map_or(0, |state| state.aliases)
            })
            .unwrap_or(usize::MAX)
    }

    /// Replace the complete canonical page before aliases are installed.
    /// Partial initialization and writes to an already visible generation are
    /// rejected; runtime mutation uses mapped aliases instead.
    pub fn initialize(&self, bytes: &[u8]) -> Result<(), HostMmuError> {
        if bytes.len() != HOST_PAGE_SIZE {
            return Err(HostMmuError::invalid(
                "initialize backing page",
                "input must contain exactly one Host page",
            ));
        }
        let pages =
            self.0.store.pages.lock().map_err(|_| {
                HostMmuError::invalid("initialize backing page", "page table poisoned")
            })?;
        let state = pages
            .get(&self.0.page_index)
            .ok_or_else(|| HostMmuError::invalid("initialize backing page", "released lease"))?;
        if !state.leased
            || state.quarantined
            || state.generation != self.0.generation
            || state.aliases != 0
        {
            return Err(HostMmuError::invalid(
                "initialize backing page",
                "backing generation is stale, quarantined, or already visible",
            ));
        }
        platform::write_file_range(&self.0.store.fd, self.backing_offset(), bytes)
            .map_err(|error| HostMmuError::os("initialize backing page", error))
    }

    pub fn map(
        &self,
        window: &HostMmuWindow,
        window_offset: usize,
        protection: HostPageProtection,
    ) -> Result<InstalledAlias, HostMmuError> {
        let address = window.checked_address(window_offset, HOST_PAGE_SIZE)?;
        let charge = resources::claim(ResourceUsage {
            aliases: 1,
            ..ResourceUsage::default()
        })?;
        let mut occupied = window
            .0
            .occupied
            .lock()
            .map_err(|_| HostMmuError::invalid("map backing", "window ownership poisoned"))?;
        if occupied.contains(&window_offset) {
            return Err(HostMmuError::invalid(
                "map backing",
                "window offset already occupied",
            ));
        }
        let mut pages = self
            .0
            .store
            .pages
            .lock()
            .map_err(|_| HostMmuError::invalid("map backing", "page table poisoned"))?;
        let state = pages
            .get_mut(&self.0.page_index)
            .ok_or_else(|| HostMmuError::invalid("map backing", "released lease"))?;
        if !state.leased || state.quarantined || state.generation != self.0.generation {
            return Err(HostMmuError::invalid(
                "map backing",
                "backing lease generation changed",
            ));
        }
        platform::map_shared_fixed(
            address,
            HOST_PAGE_SIZE,
            protection,
            &self.0.store.fd,
            self.backing_offset(),
        )
        .map_err(|error| HostMmuError::os("map backing", error))?;
        state.aliases += 1;
        #[cfg(feature = "host-mmu-diagnostics")]
        diagnostics::mapping_alias_install();
        occupied.insert(window_offset);
        drop(pages);
        self.0.store.aliases.fetch_add(1, Ordering::AcqRel);
        let segment = HostMappingSegment::new(window_offset, HOST_PAGE_SIZE);
        Ok(InstalledAlias {
            lease: Arc::clone(&self.0),
            window: Arc::clone(&window.0),
            offset: window_offset,
            length: HOST_PAGE_SIZE,
            segment,
            protection,
            active: true,
            charge: Some(charge),
        })
    }
}

/// Boundaries of one successful mapper installation, retained even if Linux
/// later merges/splits its VMAs. A permission batch never coalesces across IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostMappingSegment {
    id: u64,
    start: usize,
    length: usize,
}
impl HostMappingSegment {
    fn new(start: usize, length: usize) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .expect("Host mapping segment identity exhausted");
        Self { id, start, length }
    }
}

/// One installed fd-backed subrange. Explicit detach restores an anonymous
/// PROT_NONE reservation before the backing offset can become recyclable.
#[derive(Debug)]
pub struct InstalledAlias {
    lease: Arc<LeaseInner>,
    window: Arc<WindowInner>,
    offset: usize,
    length: usize,
    segment: HostMappingSegment,
    protection: HostPageProtection,
    active: bool,
    charge: Option<Charge>,
}

impl InstalledAlias {
    #[must_use]
    pub fn protection(&self) -> HostPageProtection {
        self.protection
    }

    /// Compare the authority actually mapped at this alias.  This deliberately
    /// exposes neither the Host address nor the lease owner; mapping-delta
    /// planning needs only an exact identity comparison before it may retain a
    /// live window across a canonical generation publication.
    pub(crate) fn maps_backing(
        &self,
        backing: &BackingPageLease,
        protection: HostPageProtection,
    ) -> bool {
        self.active && self.protection == protection && Arc::ptr_eq(&self.lease, &backing.0)
    }

    pub fn protect(&mut self, protection: HostPageProtection) -> Result<(), HostMmuError> {
        if !self.active {
            return Err(HostMmuError::invalid("protect alias", "alias detached"));
        }
        let address = self.address();
        platform::protect(address, self.length, protection)
            .map_err(|error| HostMmuError::os("protect alias", error))?;
        self.protection = protection;
        Ok(())
    }

    /// Test-only fault injection: change the OS PTE without changing the safe
    /// alias metadata. The next otherwise-authorized access must therefore hit
    /// the real Host protection boundary. Always run that access in a child
    /// process until the signal recovery shim is installed.
    #[cfg(test)]
    fn force_os_protection_for_test(
        &self,
        protection: HostPageProtection,
    ) -> Result<(), HostMmuError> {
        platform::protect(self.address(), self.length, protection)
            .map_err(|error| HostMmuError::os("inject alias protection fault", error))
    }

    pub fn detach(mut self) -> Result<(), HostMmuError> {
        self.detach_inner()
    }

    fn address(&self) -> usize {
        self.window.base + self.offset
    }

    fn detach_inner(&mut self) -> Result<(), HostMmuError> {
        if !self.active {
            return Ok(());
        }
        let address = self.address();
        platform::restore_reservation(address, self.length)
            .map_err(|error| HostMmuError::os("restore anonymous reservation", error))?;
        self.finish_detach_after_restore()
    }

    /// Commit safe ownership metadata after this alias's complete Host range
    /// is already anonymous `PROT_NONE`. This is shared by single-alias retry
    /// and full-window batch revoke; it performs no mapping syscall itself.
    fn finish_detach_after_restore(&mut self) -> Result<(), HostMmuError> {
        if !self.active {
            return Ok(());
        }
        #[cfg(test)]
        if FAIL_NEXT_ALIAS_BOOKKEEPING.swap(false, Ordering::AcqRel) {
            return Err(HostMmuError::invalid(
                "detach alias",
                "injected failure after reservation restore",
            ));
        }
        let mut occupied = self
            .window
            .occupied
            .lock()
            .map_err(|_| HostMmuError::invalid("detach alias", "window ownership poisoned"))?;
        let mut pages = self.lease.store.pages.lock().map_err(|_| {
            HostMmuError::invalid("detach alias", "page table poisoned after unmap")
        })?;
        let state = pages
            .get_mut(&self.lease.page_index)
            .ok_or_else(|| HostMmuError::invalid("detach alias", "missing page identity"))?;
        if state.generation != self.lease.generation || state.aliases == 0 {
            return Err(HostMmuError::invalid(
                "detach alias",
                "backing alias ownership changed",
            ));
        }
        state.aliases -= 1;
        occupied.remove(&self.offset);
        drop(pages);
        self.active = false;
        self.lease.store.aliases.fetch_sub(1, Ordering::AcqRel);
        self.charge = None;
        #[cfg(feature = "host-mmu-diagnostics")]
        diagnostics::mapping_alias_detach();
        #[cfg(feature = "mmu-flow-profile")]
        super::mmu_flow_profile::increment(super::mmu_flow_profile::Counter::AliasesDetached);
        Ok(())
    }

    fn read_bytes(&self, offset: usize, output: &mut [u8]) -> Result<(), HostMmuError> {
        if !self.active || self.protection == HostPageProtection::None {
            return Err(HostMmuError::invalid(
                "read alias",
                "alias is detached or unreadable",
            ));
        }
        if offset
            .checked_add(output.len())
            .is_none_or(|end| end > self.length)
        {
            return Err(HostMmuError::invalid("read alias", "range exceeds alias"));
        }
        let mut session = MaintenanceAccessSession::enter()?;
        let result = platform::copy_from_mapping(self.address() + offset, output)
            .map_err(|error| HostMmuError::os("guarded alias read", error));
        session.close()?;
        result
    }

    /// Full-page handoff reads have already established a single authorised
    /// maintenance alias.  Use the page shim so one recoverable fault envelope
    /// covers the whole page rather than arming a scalar shim per four bytes.
    fn read_page_in_maintenance_session(
        &self,
        output: &mut [u8; HOST_PAGE_SIZE],
    ) -> Result<(), HostMmuError> {
        if !self.active
            || self.protection == HostPageProtection::None
            || self.length != HOST_PAGE_SIZE
        {
            return Err(HostMmuError::invalid(
                "read alias page",
                "alias is detached, unreadable, or not exactly one page",
            ));
        }
        platform::copy_page_from_mapping(self.address(), output)
            .map_err(|error| HostMmuError::os("guarded alias page read", error))
    }

    fn write_bytes(&mut self, offset: usize, input: &[u8]) -> Result<(), HostMmuError> {
        if !self.active || self.protection != HostPageProtection::ReadWrite {
            return Err(HostMmuError::invalid(
                "write alias",
                "alias is detached or not writable",
            ));
        }
        if offset
            .checked_add(input.len())
            .is_none_or(|end| end > self.length)
        {
            return Err(HostMmuError::invalid("write alias", "range exceeds alias"));
        }
        let mut session = MaintenanceAccessSession::enter()?;
        let result = platform::copy_to_mapping(self.address() + offset, input)
            .map_err(|error| HostMmuError::os("guarded alias write", error));
        session.close()?;
        result
    }

    #[cfg(test)]
    fn write_byte_for_test(&self, offset: usize, value: u8) {
        assert!(offset < self.length);
        assert_eq!(self.protection, HostPageProtection::ReadWrite);
        platform::write_byte_for_test(self.address() + offset, value);
    }

    #[cfg(test)]
    fn read_byte_for_test(&self, offset: usize) -> u8 {
        assert!(offset < self.length);
        assert_ne!(self.protection, HostPageProtection::None);
        platform::read_byte_for_test(self.address() + offset)
    }

    #[cfg(test)]
    fn read_with_wrong_signal_address_for_test(&self, offset: usize) -> Result<u8, HostMmuError> {
        assert!(offset < self.length);
        let address = self.address() + offset;
        let wrong_address = address.checked_add(HOST_PAGE_SIZE).ok_or_else(|| {
            HostMmuError::invalid("inject signal address", "host address overflow")
        })?;
        platform::read_with_expected_address_for_test(address, wrong_address)
            .map_err(|error| HostMmuError::os("inject signal address", error))
    }

    #[cfg(test)]
    fn read_while_marked_handling_for_test(&self, offset: usize) -> Result<u8, HostMmuError> {
        assert!(offset < self.length);
        platform::read_while_marked_handling_for_test(self.address() + offset)
            .map_err(|error| HostMmuError::os("inject signal re-entry", error))
    }
}

impl Drop for InstalledAlias {
    fn drop(&mut self) {
        // Failed implicit cleanup intentionally leaves the alias count claimed;
        // callers that need error handling use `detach` and quarantine failures.
        if let Err(error) = self.detach_inner() {
            eprintln!("HOST-MMU QUARANTINE: alias detach failed: {error}");
            std::mem::forget(Arc::clone(&self.lease));
            std::mem::forget(Arc::clone(&self.window));
            if let Some(charge) = self.charge.take() {
                std::mem::forget(charge);
            }
        }
    }
}

fn check_page_range(
    operation: &'static str,
    offset: usize,
    length: usize,
    capacity: usize,
) -> Result<(), HostMmuError> {
    if length == 0 || offset % HOST_PAGE_SIZE != 0 || length % HOST_PAGE_SIZE != 0 {
        return Err(HostMmuError::invalid(
            operation,
            "range must be non-empty and 4096-byte aligned",
        ));
    }
    if offset.checked_add(length).is_none_or(|end| end > capacity) {
        return Err(HostMmuError::invalid(operation, "range exceeds capacity"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_mapping_churn_preserves_private_bytes_permissions_and_reuse() {
        std::thread::scope(|scope| {
            for worker in 0..8u8 {
                scope.spawn(move || {
                    let mut execution = ExecutionThreadLease::acquire().unwrap();
                    let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
                    let mut window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
                    let mut previous_generation = 0;
                    for round in 0..32u8 {
                        let backing = store.lease_page(0).unwrap();
                        assert!(backing.generation() > previous_generation);
                        previous_generation = backing.generation();
                        let value = worker.wrapping_mul(32).wrapping_add(round);
                        backing.initialize(&[value; HOST_PAGE_SIZE]).unwrap();
                        let mut alias = backing
                            .map(&window, 0, HostPageProtection::ReadWrite)
                            .unwrap();
                        assert_eq!(alias.read_byte_for_test(0), value);
                        alias.write_byte_for_test(HOST_PAGE_SIZE - 1, value ^ 0xFF);
                        alias.protect(HostPageProtection::Read).unwrap();
                        assert_eq!(alias.read_byte_for_test(0), value);
                        assert_eq!(alias.read_byte_for_test(HOST_PAGE_SIZE - 1), value ^ 0xFF);
                        let mut access = MaintenanceAccessSession::enter().unwrap();
                        assert!(platform::copy_to_mapping(alias.address(), &[0]).is_err());
                        access.close().unwrap();
                        alias.detach().unwrap();
                        assert_eq!(store.alias_count(), 0);
                        let mut access = MaintenanceAccessSession::enter().unwrap();
                        assert!(platform::copy_from_mapping(window.0.base, &mut [0]).is_err());
                        access.close().unwrap();
                        drop(backing);
                    }
                    window.close().unwrap();
                    execution.close().unwrap();
                });
            }
        });
    }

    #[test]
    fn canonical_release_retry_keeps_completed_prefix_and_refunds_remaining_once() {
        use std::os::unix::fs::FileExt;
        for recycle in [false, true] {
            let mut canonical = CanonicalPageStore::new(HOST_PAGE_SIZE * 101).unwrap();
            for page in [0, 2, 100] {
                canonical
                    .import_page(page, &[0xAB; HOST_PAGE_SIZE])
                    .unwrap();
            }
            let store = canonical.store.clone();
            #[cfg(feature = "mmu-flow-profile")]
            super::super::mmu_flow_profile::reset();
            for _ in 0..2 {
                store.0.fail_release_page.store(100, Ordering::Release);
                let result = if recycle {
                    canonical.recycle_maintenance_reservation().map(|_| ())
                } else {
                    canonical.close()
                };
                assert!(result.is_err());
                for page in [0, 2] {
                    assert!(canonical.leases[&page].0.released);
                    assert!(canonical.leases[&page].0.charge.is_none());
                }
                assert!(!canonical.leases[&100].0.released);
                assert!(canonical.leases[&100].0.charge.is_some());
                let pages = store.0.pages.lock().unwrap();
                assert_eq!(pages.len(), 1);
                assert!(pages[&100].quarantined);
            }
            if recycle {
                let mut window = canonical.recycle_maintenance_reservation().unwrap();
                window.close().unwrap();
                assert!(canonical.recycle_maintenance_reservation().is_err());
            } else {
                canonical.close().unwrap();
                canonical.close().unwrap();
            }
            assert!(canonical.leases.is_empty());
            assert!(store.0.pages.lock().unwrap().is_empty());
            #[cfg(feature = "mmu-flow-profile")]
            {
                use super::super::mmu_flow_profile::{self, Counter};
                let profile = mmu_flow_profile::snapshot();
                assert!(!profile.overflowed);
                assert_eq!(profile.counter(Counter::CanonicalPagesReleasedInRuns), 3);
                assert_eq!(profile.counter(Counter::HostReclaimGroupPages), 9);
                assert_eq!(profile.counter(Counter::HostReclaimUniqueLeases), 5);
                assert_eq!(profile.counter(Counter::HostReclaimAlreadyReleasedLeases), 4);
                assert_eq!(profile.counter(Counter::HostReclaimSharedLeases), 0);
                assert_eq!(profile.counter(Counter::HostReclaimRunValidatePages), 5);
                assert_eq!(profile.counter(Counter::HostCostReleaseSyscallCalls), 3);
                assert_eq!(profile.counter(Counter::HostReclaimStateRemovePages), 3);
                assert_eq!(profile.counter(Counter::HostReclaimBudgetReturnPages), 3);
                assert_eq!(profile.counter(Counter::HostReclaimLeaseRemoveCalls), 3);
                assert_eq!(profile.counter(Counter::HostReclaimLeaseDropCalls), 3);
            }
            let file = std::fs::File::from(store.0.fd.try_clone().unwrap());
            let mut bytes = [0xFF; HOST_PAGE_SIZE];
            for page in [0, 2, 100] {
                file.read_exact_at(&mut bytes, page * HOST_PAGE_SIZE as u64)
                    .unwrap();
                assert!(bytes.iter().all(|&byte| byte == 0));
            }
        }
    }

    #[test]
    fn canonical_release_retry_does_not_touch_reused_generation_or_bypass_remaining_checks() {
        use std::os::unix::fs::FileExt;
        for recycle in [false, true] {
            let (_, usage) = resources::with_page_budget_for_test(3, || {
                let mut canonical = CanonicalPageStore::new(HOST_PAGE_SIZE * 101).unwrap();
                for page in [0, 2, 100] {
                    canonical
                        .import_page(page, &[0xAB; HOST_PAGE_SIZE])
                        .unwrap();
                }
                let store = canonical.store.clone();
                store.0.fail_release_page.store(100, Ordering::Release);
                let result = if recycle {
                    canonical.recycle_maintenance_reservation().map(|_| ())
                } else {
                    canonical.close()
                };
                assert!(result.is_err());
                let completed = canonical.leases[&0].clone_generation();
                let replacement0 = store.lease_page(0).unwrap();
                let replacement2 = store.lease_page(2).unwrap();
                assert!(replacement0.generation() > completed.generation());
                replacement0.initialize(&[0xA5; HOST_PAGE_SIZE]).unwrap();
                replacement2.initialize(&[0x5A; HOST_PAGE_SIZE]).unwrap();
                assert!(
                    store.lease_page(4).is_err(),
                    "only the failed old page and two new pages are charged"
                );
                let generation = canonical.leases[&100].generation();
                for stale in [true, false] {
                    {
                        let mut pages = store.0.pages.lock().unwrap();
                        let state = pages.get_mut(&100).unwrap();
                        state.generation = if stale { generation + 1 } else { generation };
                        state.aliases = usize::from(!stale);
                    }
                    let result = if recycle {
                        canonical.recycle_maintenance_reservation().map(|_| ())
                    } else {
                        canonical.close()
                    };
                    assert!(
                        result.is_err(),
                        "unfinished identity/alias checks remain fail closed"
                    );
                    assert!(!canonical.leases[&100].0.released);
                    assert!(canonical.leases[&100].0.charge.is_some());
                }
                store.0.pages.lock().unwrap().get_mut(&100).unwrap().aliases = 0;
                if recycle {
                    let mut window = canonical.recycle_maintenance_reservation().unwrap();
                    window.close().unwrap();
                } else {
                    canonical.close().unwrap();
                }
                assert!(canonical.leases.is_empty());
                assert!(
                    completed.initialize(&[0; HOST_PAGE_SIZE]).is_err(),
                    "completed token is not new-generation authority"
                );
                drop(completed);
                let file = std::fs::File::from(store.0.fd.try_clone().unwrap());
                let mut bytes = [0; HOST_PAGE_SIZE];
                for (page, expected) in [(0, 0xA5), (2, 0x5A)] {
                    file.read_exact_at(&mut bytes, page * HOST_PAGE_SIZE as u64)
                        .unwrap();
                    assert!(bytes.iter().all(|&byte| byte == expected));
                }
                assert_eq!(
                    store.0.pages.lock().unwrap()[&0].generation,
                    replacement0.generation()
                );
                let newly_affordable = store.lease_page(4).unwrap();
                drop(newly_affordable);
                assert_eq!(store.0.pages.lock().unwrap().len(), 2);
            });
            assert_eq!(
                usage,
                ResourceUsage::default(),
                "all charges refunded once on final drop"
            );
        }
    }
    #[cfg(target_family = "unix")]
    use std::os::unix::process::ExitStatusExt;
    #[cfg(target_family = "unix")]
    use std::process::Command;

    const SIGNAL_PROBE_CHILD: &str = "TXPLANE_HOST_MMU_SIGNAL_PROBE_CHILD";
    const SIGNAL_CHAIN_CHILD: &str = "TXPLANE_HOST_MMU_SIGNAL_CHAIN_CHILD";
    const SIGNAL_ADDRESS_CHILD: &str = "TXPLANE_HOST_MMU_SIGNAL_ADDRESS_CHILD";
    const SIGNAL_REENTRY_CHILD: &str = "TXPLANE_HOST_MMU_SIGNAL_REENTRY_CHILD";
    const SIGNAL_RESET_CHILD: &str = "TXPLANE_HOST_MMU_SIGNAL_RESET_CHILD";
    const SIGNAL_MASK_CHILD: &str = "TXPLANE_HOST_MMU_SIGNAL_MASK_CHILD";
    const SIGNAL_NODEFER_CHILD: &str = "TXPLANE_HOST_MMU_SIGNAL_NODEFER_CHILD";
    const SIGNAL_REPLACED_CHILD: &str = "TXPLANE_HOST_MMU_SIGNAL_REPLACED_CHILD";

    #[test]
    fn instruction_scope_clears_its_bound_context_on_drop() {
        register_execution_thread().unwrap();
        let slot = Rc::new(RefCell::new(None));
        let context = access::HostAccessContext::Kernel {
            publication_id: 7,
            active_view_id: 3,
            active_view_epoch: 11,
            canonical_generation: 19,
            source_guest_pc: 0xfc00_1000,
        };
        {
            let bound = InstructionAccessBinding::for_test(context);
            let scope =
                begin_instruction_access_scope(bound, Rc::clone(&slot), Rc::new(Cell::new(None)))
                    .unwrap();
            assert!(slot.borrow().is_some());
            drop(scope);
        }
        assert!(slot.borrow().is_none());
        unregister_execution_thread().unwrap();
    }

    #[test]
    fn bound_execution_marker_is_exact_non_reentrant_and_lexically_cleared() {
        register_execution_thread().unwrap();
        let slot = Rc::new(RefCell::new(None));
        let execution_pc = Rc::new(Cell::new(None));
        let context = access::HostAccessContext::Kernel {
            publication_id: 7,
            active_view_id: 3,
            active_view_epoch: 11,
            canonical_generation: 19,
            source_guest_pc: 0xfc00_1000,
        };
        let scope = begin_instruction_access_scope(
            InstructionAccessBinding::for_test(context),
            Rc::clone(&slot),
            Rc::clone(&execution_pc),
        )
        .unwrap();
        let proof = scope.prove_successful_fetch(&slot, 0xfc00_1000).unwrap();

        assert!(
            proof
                .begin_execution(&slot, &execution_pc, 0xfc00_1004)
                .is_err()
        );
        let execution = proof
            .begin_execution(&slot, &execution_pc, 0xfc00_1000)
            .unwrap();
        assert_eq!(execution_pc.get(), Some(0xfc00_1000));
        assert!(
            proof
                .begin_execution(&slot, &execution_pc, 0xfc00_1000)
                .is_err(),
            "one fetch proof cannot authorize nested/reentrant execution"
        );
        drop(execution);
        assert_eq!(execution_pc.get(), None);
        drop(proof);
        drop(scope);
        assert_eq!(execution_pc.get(), None);
        assert!(slot.borrow().is_none());
        unregister_execution_thread().unwrap();
    }

    #[test]
    fn bound_execution_guard_rejects_foreign_identity_and_clears_on_unwind() {
        register_execution_thread().unwrap();
        let slot = Rc::new(RefCell::new(None));
        let execution_pc = Rc::new(Cell::new(None));
        let context = access::HostAccessContext::Kernel {
            publication_id: 7,
            active_view_id: 3,
            active_view_epoch: 11,
            canonical_generation: 19,
            source_guest_pc: 0xfc00_1000,
        };
        let scope = begin_instruction_access_scope(
            InstructionAccessBinding::for_test(context),
            Rc::clone(&slot),
            Rc::clone(&execution_pc),
        )
        .unwrap();
        let proof = scope.prove_successful_fetch(&slot, 0xfc00_1000).unwrap();
        let foreign_slot = Rc::new(RefCell::new(None));
        assert!(
            proof
                .begin_execution(&foreign_slot, &execution_pc, 0xfc00_1000)
                .is_err()
        );
        let foreign_marker = Rc::new(Cell::new(Some(0xdead_beef)));
        assert!(
            proof
                .begin_execution(&slot, &foreign_marker, 0xfc00_1000)
                .is_err()
        );
        assert_eq!(foreign_marker.get(), Some(0xdead_beef));
        assert_eq!(execution_pc.get(), None);

        let failed = (|| {
            let _execution = proof
                .begin_execution(&slot, &execution_pc, 0xfc00_1000)
                .unwrap();
            assert_eq!(execution_pc.get(), Some(0xfc00_1000));
            Err::<(), _>("injected executor error")
        })();
        assert!(failed.is_err());
        assert_eq!(execution_pc.get(), None);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _execution = proof
                .begin_execution(&slot, &execution_pc, 0xfc00_1000)
                .unwrap();
            panic!("injected executor unwind");
        }));
        assert!(unwound.is_err());
        assert_eq!(execution_pc.get(), None);
        let execution = proof
            .begin_execution(&slot, &execution_pc, 0xfc00_1000)
            .unwrap();
        drop(execution);
        assert_eq!(execution_pc.get(), None);
        drop(proof);
        drop(scope);
        assert!(slot.borrow().is_none());
        unregister_execution_thread().unwrap();
    }

    #[test]
    fn guarded_window_close_rejects_aliases_and_retries_without_losing_ownership() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let lease = store.allocate_page().unwrap();
        let mut window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let alias = lease
            .map(&window, 0, HostPageProtection::ReadWrite)
            .unwrap();
        assert!(window.close().is_err());
        assert!(lease.map(&window, 0, HostPageProtection::Read).is_err());
        assert_eq!(
            store.alias_count(),
            1,
            "overlap must not replace another alias"
        );
        assert!(platform::copy_from_mapping(window.0.base - 1, &mut [0]).is_err());
        assert!(platform::copy_from_mapping(window.0.base + window.length(), &mut [0]).is_err());
        alias.detach().unwrap();
        window.0.fail_close.store(true, Ordering::Release);
        assert!(
            window
                .close()
                .unwrap_err()
                .to_string()
                .contains("injected munmap")
        );
        assert!(!window.0.closed);
        assert!(
            window.0.charge.is_some(),
            "failed close keeps its budget charge"
        );
        window.close().unwrap();
        assert!(window.0.closed);
        assert!(window.0.charge.is_none());
        window.close().unwrap();
        assert!(lease.map(&window, 0, HostPageProtection::Read).is_err());
    }

    #[test]
    fn canonical_eviction_releases_physical_offsets_and_retains_unprojected_bytes() {
        let mut live = CanonicalPageStore::new(HOST_PAGE_SIZE * 4).unwrap();
        live.import_page(1, &[0x11; HOST_PAGE_SIZE]).unwrap();
        live.import_page(2, &[0x22; HOST_PAGE_SIZE]).unwrap();
        live.mark_immutable_page(1).unwrap();
        let probe = live.store.clone();
        assert_eq!(
            platform::allocated_file_bytes(&probe.0.fd).unwrap(),
            2 * HOST_PAGE_SIZE as u64
        );
        let candidate = live
            .prepare_resident_update(&BTreeMap::new(), &BTreeSet::from([1]))
            .unwrap();
        assert_eq!(
            live.resident_page_count(),
            2,
            "preparation cannot evict live pages"
        );
        assert_eq!(candidate.store().resident_page_count(), 1);
        live.close().unwrap();
        let mut published = candidate.publish();
        assert_eq!(published.read::<1>(HOST_PAGE_SIZE as u32).unwrap(), [0x11]);
        assert!(published.is_immutable_page(1));
        assert!(!published.contains_page(2));
        assert_eq!(probe.alias_count(), 1);
        assert_eq!(probe.0.pages.lock().unwrap().len(), 1);
        assert_eq!(
            platform::allocated_file_bytes(&probe.0.fd).unwrap(),
            HOST_PAGE_SIZE as u64
        );
        let recycled = probe.lease_page(2).unwrap();
        let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let alias = recycled.map(&window, 0, HostPageProtection::Read).unwrap();
        assert_eq!(
            alias.read_byte_for_test(17),
            0,
            "recycled offset cannot expose evicted bytes"
        );
        alias.detach().unwrap();
        drop(recycled);
        published.close().unwrap();
        assert_eq!(probe.alias_count(), 0);
        assert!(probe.0.pages.lock().unwrap().is_empty());
        assert_eq!(platform::allocated_file_bytes(&probe.0.fd).unwrap(), 0);
    }

    #[test]
    fn canonical_snapshot_batch_keeps_requested_page_order() {
        let mut canonical = CanonicalPageStore::new(HOST_PAGE_SIZE * 3).unwrap();
        canonical.import_page(0, &[0x10; HOST_PAGE_SIZE]).unwrap();
        canonical.import_page(2, &[0x32; HOST_PAGE_SIZE]).unwrap();

        let pages = canonical.snapshot_pages(&[2, 0]).unwrap();
        assert_eq!(pages.len(), 2);
        assert_eq!(pages[0][0], 0x32);
        assert_eq!(pages[1][HOST_PAGE_SIZE - 1], 0x10);

        canonical.close().unwrap();
    }

    #[test]
    fn canonical_snapshot_page_fault_returns_an_error_without_payload() {
        let mut canonical = CanonicalPageStore::new(HOST_PAGE_SIZE).unwrap();
        canonical.import_page(0, &[0x6B; HOST_PAGE_SIZE]).unwrap();
        canonical
            .force_control_os_protection_for_test(0, HostPageProtection::None)
            .unwrap();

        let error = canonical.snapshot_pages(&[0]).unwrap_err();
        assert!(error.to_string().contains("guarded alias page read"));
        canonical.close().unwrap();
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn canonical_update_defers_and_coalesces_demand_maintenance_alias_maps() {
        use crate::core::mmu_flow_profile::{self, Counter, Phase};

        let mut live = CanonicalPageStore::new(HOST_PAGE_SIZE * 3).unwrap();
        for page in 0..3 {
            live.import_page(page, &[page as u8; HOST_PAGE_SIZE])
                .unwrap();
        }
        let updates = BTreeMap::from([
            (0, Box::new([0x40; HOST_PAGE_SIZE])),
            (1, Box::new([0x41; HOST_PAGE_SIZE])),
            (2, Box::new([0x42; HOST_PAGE_SIZE])),
        ]);

        mmu_flow_profile::reset();
        let mut factory = mmu_flow_profile::begin(Phase::Factory);
        let candidate = live
            .prepare_resident_update(&updates, &BTreeSet::from([0, 1, 2]))
            .unwrap();
        factory.finish(true);
        let profile = mmu_flow_profile::snapshot();
        assert_eq!(
            profile.counter(Counter::FactoryMaintenanceAliasMapCalls),
            0,
            "preparing a candidate does not map unused maintenance pages"
        );
        assert_eq!(
            profile.counter(Counter::FactoryMaintenanceAliasesInstalled),
            0,
            "execution windows do not require maintenance aliases"
        );
        assert_eq!(
            profile.counter(Counter::FactoryCanonicalPageMaterializeWriteCalls),
            1,
            "one contiguous candidate run must use one bounded materialize write"
        );
        assert_eq!(profile.counter(Counter::HostMaintenanceDeferredPages), 3);
        assert_eq!(profile.counter(Counter::HostCanonicalPrepareFactoryTotalCalls), 1);
        assert_eq!(profile.counter(Counter::HostCanonicalPrepareFactoryTotalFailures), 0);
        assert_eq!(profile.counter(Counter::HostCanonicalPrepareFactoryTotalPages), 3);
        assert_eq!(profile.counter(Counter::HostCanonicalPrepareFactoryAssemblyCalls), 1);
        assert_eq!(profile.counter(Counter::HostCanonicalPrepareFactoryUpdatePages), 3);
        assert_eq!(profile.counter(Counter::HostCanonicalPrepareFactoryUpdateAcquireSamples), 1);
        assert_eq!(profile.counter(Counter::HostCanonicalPrepareFactoryUpdateInsertSamples), 1);
        assert_eq!(profile.counter(Counter::HostCanonicalPrepareFactoryBackingWriteCalls), 1);
        assert_eq!(profile.counter(Counter::HostCanonicalPrepareFactoryBackingWritePages), 3);
        assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopTotalCalls), 0);
        assert!(!profile.overflowed);
        let materialize = profile
            .events
            .iter()
            .find(|event| event.phase == Phase::FactoryCanonicalPageMaterialize)
            .unwrap();
        for phase in [
            Phase::FactoryMaterializeLeaseAssembly,
            Phase::FactoryMaterializeRunPlan,
            Phase::FactoryMaterializeRunValidate,
            Phase::FactoryMaterializeBackingWrite,
        ] {
            let events: Vec<_> = profile
                .events
                .iter()
                .filter(|event| event.phase == phase)
                .collect();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].parent_id, Some(materialize.id));
            assert!(events[0].success);
        }
        let assembly = profile
            .events
            .iter()
            .find(|event| event.phase == Phase::FactoryMaterializeLeaseAssembly)
            .unwrap();
        for phase in [
            Phase::FactoryMaterializeLeaseSample,
            Phase::FactoryMaterializeMetadataSample,
        ] {
            let events: Vec<_> = profile
                .events
                .iter()
                .filter(|event| event.phase == phase)
                .collect();
            assert_eq!(
                events.len(),
                1,
                "three pages must not cause three clocks per stage"
            );
            assert_eq!(events[0].parent_id, Some(assembly.id));
        }

        let mut updated = candidate.publish();
        mmu_flow_profile::reset();
        let snapshots = updated.snapshot_pages(&[0, 1, 2]).unwrap();
        assert_eq!(snapshots[0][0], 0x40);
        assert_eq!(snapshots[1][0], 0x41);
        assert_eq!(snapshots[2][0], 0x42);
        let profile = mmu_flow_profile::snapshot();
        assert_eq!(profile.counter(Counter::HostMaintenanceDemandPages), 3);
        assert_eq!(profile.counter(Counter::HostMaintenanceDemandMapCalls), 1);
        assert_eq!(updated.read::<1>(0).unwrap(), [0x40]);
        assert_eq!(updated.read::<1>(HOST_PAGE_SIZE as u32).unwrap(), [0x41]);
        assert_eq!(
            updated.read::<1>((HOST_PAGE_SIZE * 2) as u32).unwrap(),
            [0x42]
        );
        assert_eq!(
            mmu_flow_profile::snapshot().counter(Counter::HostMaintenanceDemandPages),
            3,
            "repeated reads retain the same maintenance aliases"
        );
        live.close().unwrap();
        updated.close().unwrap();
    }

    #[test]
    fn canonical_demand_aliases_validate_residency_and_immutable_writes() {
        let mut live = CanonicalPageStore::new(HOST_PAGE_SIZE * 4).unwrap();
        live.import_page(0, &[0x30; HOST_PAGE_SIZE]).unwrap();
        live.mark_immutable_page(0).unwrap();
        let mut next = live
            .prepare_resident_update(
                &BTreeMap::from([(2, Box::new([0x72; HOST_PAGE_SIZE]))]),
                &BTreeSet::from([0, 2]),
            )
            .unwrap()
            .publish();
        assert!(next.maintenance_aliases.get_mut().unwrap().is_empty());
        assert!(next.snapshot_pages(&[0, 1]).is_err());
        assert!(
            next.maintenance_aliases.get_mut().unwrap().is_empty(),
            "missing pages reject the whole batch before mapping"
        );
        assert!(next.write::<1>(0, &[1]).is_err());
        assert!(next.validate_control_write(0, 1).is_err());
        assert!(next.maintenance_aliases.get_mut().unwrap().is_empty());
        assert_eq!(next.snapshot_page(1).unwrap(), None);
        assert_eq!(next.read::<1>(0).unwrap(), [0x30]);
        next.write_control_slice((2 * HOST_PAGE_SIZE) as u32, &[0x42])
            .unwrap();
        assert_eq!(next.read::<1>((2 * HOST_PAGE_SIZE) as u32).unwrap(), [0x42]);
        assert_eq!(live.read::<1>(0).unwrap(), [0x30]);
        assert_eq!(next.maintenance_aliases.get_mut().unwrap().len(), 2);
        live.close().unwrap();
        assert_eq!(
            next.read::<1>(0).unwrap(),
            [0x30],
            "next owner retains shared bytes"
        );
        next.close().unwrap();
        assert!(next.read::<1>(0).is_err());
        assert_eq!(next.resource_usage().aliases, 0);
    }

    #[test]
    fn canonical_demand_alias_failure_rolls_back_prefix_and_retries() {
        let mut live = CanonicalPageStore::new(HOST_PAGE_SIZE * 3).unwrap();
        let mut next = live
            .prepare_resident_update(
                &BTreeMap::from([
                    (0, Box::new([0x30; HOST_PAGE_SIZE])),
                    (2, Box::new([0x72; HOST_PAGE_SIZE])),
                ]),
                &BTreeSet::from([0, 2]),
            )
            .unwrap()
            .publish();
        // Two noncontiguous runs: fail the second after the first was mapped.
        let store = Arc::clone(&next.store.0);
        let generation = next.leases[&2].generation();
        store.pages.lock().unwrap().get_mut(&2).unwrap().generation += 1;
        assert!(next.snapshot_pages(&[0, 2]).is_err());
        assert!(next.maintenance_aliases.get_mut().unwrap().is_empty());
        assert!(
            next.maintenance
                .as_ref()
                .unwrap()
                .0
                .occupied
                .lock()
                .unwrap()
                .is_empty()
        );
        assert_eq!(next.resource_usage().aliases, 0);
        assert_eq!(
            next.resource_usage().pages,
            2,
            "failed mapping cannot release canonical bytes"
        );
        store.pages.lock().unwrap().get_mut(&2).unwrap().generation = generation;
        let pages = next.snapshot_pages(&[0, 2]).unwrap();
        assert_eq!(pages[0][0], 0x30);
        assert_eq!(pages[1][0], 0x72);
        assert_eq!(next.resource_usage().aliases, 2);
        next.close().unwrap();
        live.close().unwrap();
        assert_eq!(next.resource_usage().aliases, 0);
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn materialize_profile_records_failure_without_publishing_or_writing() {
        use crate::core::mmu_flow_profile::{self, Counter, Phase};
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let bytes = [0x55; HOST_PAGE_SIZE];
        mmu_flow_profile::reset();
        let mut parent = mmu_flow_profile::begin(Phase::FactoryCanonicalPageMaterialize);
        assert!(initialize_canonical_page_run(&store, &BTreeMap::new(), 0, &[&bytes]).is_err());
        parent.finish(false);
        let profile = mmu_flow_profile::snapshot();
        assert!(!profile.overflowed);
        // A materialize-only test has no Factory ancestor. Keep this evidence
        // in Other rather than falsely attributing it to transaction startup.
        assert_eq!(profile.counter(Counter::HostCanonicalPrepareOtherRunValidateCalls), 1);
        assert_eq!(profile.counter(Counter::HostCanonicalPrepareOtherRunValidateFailures), 1);
        assert_eq!(profile.counter(Counter::HostCanonicalPrepareOtherRunValidatePages), 1);
        assert_eq!(profile.counter(Counter::HostCanonicalPrepareOtherBackingWriteCalls), 0);
        let validation = profile
            .events
            .iter()
            .find(|event| event.phase == Phase::FactoryMaterializeRunValidate)
            .unwrap();
        assert!(!validation.success);
        assert!(
            !profile
                .events
                .iter()
                .any(|event| event.phase == Phase::FactoryMaterializeBackingWrite)
        );
        assert!(store.0.pages.lock().unwrap().is_empty());
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn canonical_terminal_reclaim_batches_contiguous_unique_page_releases() {
        use crate::core::mmu_flow_profile::{self, Counter};

        // Cross the sparse-sample boundary while retaining a single physical
        // release run. The counters count operations, not inferred timestamps.
        let mut canonical = CanonicalPageStore::new(HOST_PAGE_SIZE * 65).unwrap();
        for page in 0..65 {
            canonical
                .import_page(page, &[page as u8; HOST_PAGE_SIZE])
                .unwrap();
        }
        canonical.immutable_pages.insert(7);

        mmu_flow_profile::reset();
        let mut recycled = canonical.recycle_maintenance_reservation().unwrap();
        let profile = mmu_flow_profile::snapshot();
        assert!(!profile.overflowed);
        assert_eq!(profile.counter(Counter::CanonicalPageReleaseRuns), 1);
        assert_eq!(profile.counter(Counter::CanonicalPagesReleasedInRuns), 65);
        for counter in [
            Counter::HostReclaimGroupPages,
            Counter::HostReclaimUniqueLeases,
            Counter::HostReclaimSortPages,
            Counter::HostReclaimRunFindPages,
            Counter::HostReclaimRunValidatePages,
            Counter::HostReclaimStateRemovePages,
            Counter::HostReclaimBudgetReturnPages,
            Counter::HostReclaimLeaseRemoveCalls,
            Counter::HostReclaimLeaseDropCalls,
            Counter::HostReclaimImmutableRemoveCalls,
            Counter::HostCostReleaseSyscallPages,
        ] {
            assert_eq!(profile.counter(counter), 65, "{}", counter.name());
        }
        assert_eq!(profile.counter(Counter::HostCostReleaseSyscallCalls), 1);
        assert_eq!(profile.counter(Counter::HostReclaimLeaseLookupCalls), 66);
        assert_eq!(profile.counter(Counter::HostReclaimLeaseUniqueCheckCalls), 0);
        assert_eq!(profile.counter(Counter::HostReclaimImmutableRemoved), 1);
        for counter in [
            Counter::HostReclaimLeaseLookupSamples,
            Counter::HostReclaimLeaseRemoveSamples,
            Counter::HostReclaimLeaseDropSamples,
            Counter::HostReclaimImmutableRemoveSamples,
        ] {
            assert_eq!(profile.counter(counter), 2, "{}", counter.name());
        }
        recycled.close().unwrap();
    }

    #[test]
    fn canonical_retention_lookup_preserves_exact_identity_for_remapped_material() {
        let mut live = CanonicalPageStore::new(HOST_PAGE_SIZE * 4).unwrap();
        live.import_page(1, &[0x55; HOST_PAGE_SIZE]).unwrap();
        let foreign = SharedPageStore::new(HOST_PAGE_SIZE * 4).unwrap();
        let material = foreign.lease_page(1).unwrap();
        material.initialize(&[0x66; HOST_PAGE_SIZE]).unwrap();
        {
            let lookup = live.resident_lease_identities();
            assert!(lookup.contains(&live.page_lease(1).unwrap().0));
            assert!(
                lookup.remapped.get().is_none(),
                "indexed hit must not build a full set"
            );
            assert!(
                !lookup.contains(&material.0),
                "same index in another store is not the same lease"
            );
        }
        let empty = CanonicalPageStore::new(HOST_PAGE_SIZE * 4).unwrap();
        let mut relocated = empty
            .prepare_resident_update_with_materials(
                &BTreeMap::new(),
                &BTreeSet::from([2]),
                BTreeMap::from([(2, material.clone_generation())]),
            )
            .unwrap()
            .publish();
        {
            let lookup = relocated.resident_lease_identities();
            assert!(
                lookup.contains(&material.0),
                "adopted material can have another canonical index"
            );
            assert!(lookup.remapped.get().is_some());
            assert!(!lookup.contains(&live.page_lease(1).unwrap().0));
        }
        relocated.close().unwrap();
        live.close().unwrap();
    }

    #[test]
    fn sparse_metadata_and_aborted_candidate_do_not_retain_extra_pages_or_fds() {
        let mut live = CanonicalPageStore::new(1usize << 32).unwrap();
        assert!(live.store.0.pages.lock().unwrap().is_empty());
        live.import_page(8, &[0x55; HOST_PAGE_SIZE]).unwrap();
        let usage = live.resource_usage();
        let candidate = live
            .prepare_resident_update(
                &BTreeMap::from([(9, Box::new([0x66; HOST_PAGE_SIZE]))]),
                &BTreeSet::from([8, 9]),
            )
            .unwrap();
        let candidate_fd = Arc::downgrade(&candidate.store().store.0);
        assert!(candidate_fd.upgrade().is_some());
        drop(candidate);
        assert!(
            candidate_fd.upgrade().is_none(),
            "aborted replacement store was closed"
        );
        assert_eq!(live.resource_usage(), usage);
        assert_eq!(live.read::<1>(8 * HOST_PAGE_SIZE as u32).unwrap(), [0x55]);
        assert!(
            live.prepare_resident_update(&BTreeMap::new(), &BTreeSet::from([8, 9]))
                .is_err()
        );
        assert_eq!(live.resource_usage(), usage);
        live.close().unwrap();
    }

    #[test]
    fn failed_physical_release_keeps_the_offset_owned_until_retry() {
        let mut canonical = CanonicalPageStore::new(HOST_PAGE_SIZE * 2).unwrap();
        canonical.import_page(1, &[0x77; HOST_PAGE_SIZE]).unwrap();
        let store = canonical.store.clone();
        store.0.fail_release_page.store(1, Ordering::Release);
        assert!(
            canonical
                .close()
                .unwrap_err()
                .to_string()
                .contains("hole-punch failure")
        );
        assert_eq!(canonical.resource_usage().windows, 0);
        assert_eq!(canonical.resource_usage().aliases, 0);
        assert_eq!(canonical.resource_usage().pages, 1);
        assert!(
            store.lease_page(1).is_err(),
            "failed offset must not be reused"
        );
        assert_eq!(
            platform::allocated_file_bytes(&store.0.fd).unwrap(),
            HOST_PAGE_SIZE as u64
        );
        canonical.close().unwrap();
        assert_eq!(canonical.resource_usage().pages, 0);
        assert_eq!(platform::allocated_file_bytes(&store.0.fd).unwrap(), 0);
        let lease = store.lease_page(1).unwrap();
        assert!(lease.generation() > 1);
    }

    #[test]
    fn canonical_batch_close_keeps_alias_ownership_until_retry() {
        const CHILD: &str = "TXPLANE_CANONICAL_BATCH_CLOSE_RETRY_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "core::host_mmu::tests::canonical_batch_close_keeps_alias_ownership_until_retry",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success(), "{status:?}");
            return;
        }
        let mut canonical = CanonicalPageStore::new(HOST_PAGE_SIZE * 4).unwrap();
        canonical.import_page(1, &[0x31; HOST_PAGE_SIZE]).unwrap();
        canonical.import_page(3, &[0x73; HOST_PAGE_SIZE]).unwrap();

        fail_next_alias_bookkeeping_for_test();
        let error = canonical.close().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("injected failure after reservation restore"),
            "{error}"
        );
        let retained = canonical.resource_usage();
        assert_eq!(retained.windows, 1);
        assert_eq!(retained.pages, 2);
        assert_eq!(retained.aliases, 2);

        canonical.close().unwrap();
        let closed = canonical.resource_usage();
        assert_eq!(closed.windows, 0);
        assert_eq!(closed.pages, 0);
        assert_eq!(closed.aliases, 0);
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn canonical_close_profile_preserves_failed_owner_and_reports_retry_stages() {
        use super::super::mmu_flow_profile::{self as profile, Phase};
        for recycle in [false, true] {
            let mut canonical = CanonicalPageStore::new(HOST_PAGE_SIZE * 3).unwrap();
            canonical.import_page(0, &[0x10; HOST_PAGE_SIZE]).unwrap();
            canonical.import_page(2, &[0x20; HOST_PAGE_SIZE]).unwrap();
            let store = Arc::clone(&canonical.store.0);
            let generation = canonical.leases[&0].generation();
            store.pages.lock().unwrap().get_mut(&0).unwrap().generation += 1;
            let parent_phase = if recycle {
                Phase::ReclaimCanonicalClose
            } else {
                Phase::InstallCanonicalClose
            };
            profile::reset();
            let mut parent = profile::begin(parent_phase);
            let error = if recycle {
                canonical.recycle_maintenance_reservation().map(|_| ())
            } else {
                canonical.close()
            };
            assert!(error.is_err());
            parent.finish(false);
            let failed = profile::snapshot();
            assert!(!failed.overflowed);
            assert!(
                failed
                    .events
                    .iter()
                    .any(|event| event.phase == Phase::CanonicalCloseAliasDetach && !event.success)
            );
            assert_eq!(
                canonical
                    .maintenance_aliases
                    .get_mut()
                    .unwrap()
                    .keys()
                    .copied()
                    .collect::<Vec<_>>(),
                vec![0]
            );
            assert_eq!(canonical.leases.len(), 2);
            store.pages.lock().unwrap().get_mut(&0).unwrap().generation = generation;
            profile::reset();
            let mut parent = profile::begin(parent_phase);
            let mut window = if recycle {
                Some(canonical.recycle_maintenance_reservation().unwrap())
            } else {
                canonical.close().unwrap();
                None
            };
            parent.finish(true);
            let success = profile::snapshot();
            assert!(!success.overflowed);
            let mut expected = vec![
                Phase::CanonicalCloseRestore,
                Phase::CanonicalCloseAliasDetach,
            ];
            if !recycle {
                expected.push(Phase::CanonicalCloseReservation);
            }
            expected.extend([
                Phase::CanonicalCloseLeaseRelease,
                Phase::CanonicalCloseLeaseRetire,
            ]);
            if recycle {
                expected.push(Phase::CanonicalCloseHandoff);
            }
            let parent_id = success.events.last().unwrap().id;
            assert_eq!(
                success
                    .events
                    .iter()
                    .filter(|event| event.parent_id == Some(parent_id))
                    .map(|event| event.phase)
                    .collect::<Vec<_>>(),
                expected
            );
            assert!(success.events.iter().all(|event| event.success));
            assert!(canonical.leases.is_empty());
            if let Some(window) = window.as_mut() {
                window.close().unwrap();
            }
        }
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn release_inventory_distinguishes_empty_small_large_and_owned_gaps() {
        let entries = [(0, 0, 1), (1, 1, 1), (4, 4, 1), (1001, 1001, 1)];
        let empty = release_run_inventory(&entries, &BTreeMap::new()).unwrap();
        assert_eq!((empty[0], empty[1], empty[2]), (1, 3, 4));
        assert_eq!((empty[4], empty[5], empty[6], empty[7]), (2, 998, 2, 998));
        assert_eq!((empty[13], empty[14]), (1, 1));
        assert_eq!(
            (empty[15], empty[16], empty[17], empty[18]),
            (2, 1, 0, 1002)
        );
        let pages = BTreeMap::from([
            (
                1,
                PageState {
                    leased: true,
                    ..PageState::default()
                },
            ),
            (
                2,
                PageState {
                    quarantined: true,
                    ..PageState::default()
                },
            ),
            (
                3,
                PageState {
                    aliases: 1,
                    ..PageState::default()
                },
            ),
        ]);
        let owned = release_run_inventory(&[(0, 0, 1), (4, 4, 1)], &pages).unwrap();
        assert_eq!((owned[4], owned[6], owned[8], owned[9]), (1, 0, 1, 3));
        assert_eq!((owned[10], owned[11], owned[12]), (1, 1, 1));
        assert_eq!(pages.len(), 3, "inventory never mutates owners");
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn release_inventory_rejects_ambiguous_order_and_overflow_without_authorizing_release() {
        let pages = BTreeMap::new();
        assert_eq!(release_run_inventory(&[], &pages), Some([0; 20]));
        assert!(release_run_inventory(&[(0, 1, 1), (1, 1, 2)], &pages).is_none());
        assert!(release_run_inventory(&[(0, 2, 1), (1, 1, 1)], &pages).is_none());
        assert!(release_run_inventory(&[(0, 0, 1), (1, usize::MAX, 1)], &pages).is_none());
    }

    #[test]
    fn canonical_entry_close_retains_failed_alias_after_partial_progress() {
        // Exercise both terminal paths and failure after a higher-page entry
        // was already removed. A pop-before-detach implementation would lose
        // the failing owner and make retry unsafe.
        for recycle in [false, true] {
            let mut canonical = CanonicalPageStore::new(HOST_PAGE_SIZE * 3).unwrap();
            canonical.import_page(0, &[0x10; HOST_PAGE_SIZE]).unwrap();
            canonical.import_page(2, &[0x20; HOST_PAGE_SIZE]).unwrap();
            let store = Arc::clone(&canonical.store.0);
            let generation = canonical.leases[&0].generation();
            store.pages.lock().unwrap().get_mut(&0).unwrap().generation += 1;

            let error = if recycle {
                canonical.recycle_maintenance_reservation().unwrap_err()
            } else {
                canonical.close().unwrap_err()
            };
            assert!(
                error
                    .to_string()
                    .contains("backing alias ownership changed")
            );
            assert_eq!(
                canonical
                    .maintenance_aliases
                    .get_mut()
                    .unwrap()
                    .keys()
                    .copied()
                    .collect::<Vec<_>>(),
                vec![0]
            );
            assert!(canonical.maintenance_aliases.get_mut().unwrap()[&0].active);
            assert_eq!(
                canonical.leases.len(),
                2,
                "leases remain owned until alias close succeeds"
            );
            assert_eq!(canonical.resource_usage().aliases, 1);
            assert_eq!(store.pages.lock().unwrap()[&2].aliases, 0);
            assert!(
                canonical.read::<1>((2 * HOST_PAGE_SIZE) as u32).is_err(),
                "partial close must not recreate an already detached alias"
            );
            assert!(canonical.snapshot_pages(&[2]).is_err());
            assert_eq!(store.pages.lock().unwrap()[&2].aliases, 0);

            store.pages.lock().unwrap().get_mut(&0).unwrap().generation = generation;
            if recycle {
                let mut window = canonical.recycle_maintenance_reservation().unwrap();
                window.close().unwrap();
            } else {
                canonical.close().unwrap();
            }
            assert!(canonical.maintenance_aliases.get_mut().unwrap().is_empty());
            assert!(canonical.leases.is_empty());
            assert_eq!(canonical.resource_usage().aliases, 0);
            assert_eq!(canonical.resource_usage().pages, 0);
        }
    }

    #[test]
    fn canonical_entry_close_preserves_shared_next_generation_pages() {
        for recycle in [false, true] {
            let mut old = CanonicalPageStore::new(HOST_PAGE_SIZE * 3).unwrap();
            for page in 0..3 {
                old.import_page(page, &[0x30 + page as u8; HOST_PAGE_SIZE])
                    .unwrap();
            }
            let mut next = old
                .prepare_resident_update(
                    &BTreeMap::from([(1, Box::new([0x71; HOST_PAGE_SIZE]))]),
                    &BTreeSet::from([0, 1, 2]),
                )
                .unwrap()
                .publish();
            #[cfg(feature = "mmu-flow-profile")]
            super::super::mmu_flow_profile::reset();
            if recycle {
                let mut window = old.recycle_maintenance_reservation().unwrap();
                window.close().unwrap();
            } else {
                old.close().unwrap();
            }
            assert!(old.maintenance_aliases.get_mut().unwrap().is_empty());
            assert!(old.leases.is_empty());
            #[cfg(feature = "mmu-flow-profile")]
            {
                use super::super::mmu_flow_profile::{self, Counter};
                let profile = mmu_flow_profile::snapshot();
                assert!(!profile.overflowed);
                assert_eq!(profile.counter(Counter::HostReclaimGroupPages), 3);
                assert_eq!(profile.counter(Counter::HostReclaimUniqueLeases), 1);
                assert_eq!(profile.counter(Counter::HostReclaimSharedLeases), 2);
                assert_eq!(profile.counter(Counter::HostReclaimLeaseUniqueCheckCalls), 2);
                assert_eq!(profile.counter(Counter::HostReclaimLeaseDropCalls), 3);
                assert_eq!(profile.counter(Counter::HostReclaimStateRemovePages), 1);
                assert_eq!(profile.counter(Counter::HostCostReleaseSyscallPages), 1);
            }
            for (page, byte) in [(0, 0x30), (1, 0x71), (2, 0x32)] {
                assert_eq!(
                    next.read::<1>(page * HOST_PAGE_SIZE as u32).unwrap(),
                    [byte]
                );
            }
            next.close().unwrap();
            assert_eq!(next.resource_usage().pages, 0);
        }
    }

    #[test]
    fn canonical_terminal_reclaim_transfers_only_empty_maintenance_reservation() {
        let mut canonical = CanonicalPageStore::new(HOST_PAGE_SIZE * 2).unwrap();
        canonical.import_page(1, &[0x51; HOST_PAGE_SIZE]).unwrap();

        let recycled = canonical.recycle_maintenance_reservation().unwrap();
        let released = canonical.resource_usage();
        assert_eq!(released.windows, 0);
        assert_eq!(released.pages, 0);
        assert_eq!(released.aliases, 0);

        let mut next =
            CanonicalPageStore::new_with_recycled_maintenance(HOST_PAGE_SIZE * 2, Some(recycled))
                .unwrap();
        next.import_page(1, &[0xA5; HOST_PAGE_SIZE]).unwrap();
        assert_eq!(next.read::<1>(HOST_PAGE_SIZE as u32).unwrap(), [0xA5]);
        next.close().unwrap();
    }

    #[test]
    fn two_windows_share_one_backing_page_and_release_aliases() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE * 2).unwrap();
        let backing = store.allocate_page().unwrap();
        let data = HostMmuWindow::reserve(HOST_PAGE_SIZE * 2).unwrap();
        let fetch = HostMmuWindow::reserve(HOST_PAGE_SIZE * 2).unwrap();
        let data_alias = backing
            .map(&data, HOST_PAGE_SIZE, HostPageProtection::ReadWrite)
            .unwrap();
        let fetch_alias = backing.map(&fetch, 0, HostPageProtection::Read).unwrap();
        assert_eq!(store.alias_count(), 2);
        assert_eq!(backing.alias_count(), 2);
        data_alias.write_byte_for_test(37, 0xA5);
        assert_eq!(fetch_alias.read_byte_for_test(37), 0xA5);
        fetch_alias.detach().unwrap();
        assert_eq!(store.alias_count(), 1);
        data_alias.detach().unwrap();
        assert_eq!(store.alias_count(), 0);
    }

    #[test]
    fn mapping_rejects_unaligned_or_out_of_owned_ranges() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let backing = store.allocate_page().unwrap();
        let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        assert!(backing.map(&window, 1, HostPageProtection::Read,).is_err());
        assert!(
            backing
                .map(&window, HOST_PAGE_SIZE, HostPageProtection::Read,)
                .is_err()
        );
        assert_eq!(store.alias_count(), 0);
    }

    #[test]
    fn protection_changes_are_reported_and_detach_restores_reservation() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let backing = store.allocate_page().unwrap();
        let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let mut alias = backing
            .map(&window, 0, HostPageProtection::ReadWrite)
            .unwrap();
        alias.protect(HostPageProtection::Read).unwrap();
        assert_eq!(alias.protection(), HostPageProtection::Read);
        alias.detach().unwrap();
        assert_eq!(store.alias_count(), 0);
        assert_eq!(window.length(), HOST_PAGE_SIZE);
        assert_eq!(store.length(), HOST_PAGE_SIZE);
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn host_mmu_signal_probe_protected_execution_alias_faults_in_subprocess() {
        if std::env::var_os(SIGNAL_PROBE_CHILD).is_some() {
            let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
            let backing = store.allocate_page().unwrap();
            let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
            let alias = backing.map(&window, 0, HostPageProtection::Read).unwrap();
            alias
                .force_os_protection_for_test(HostPageProtection::None)
                .unwrap();

            // Alias metadata still says Read, so only the Host PTE can reject
            // this normal execution-alias access. Reaching the next statement
            // would mean the access bypassed mprotect.
            let _ = alias.read_byte_for_test(0);
            panic!("PROT_NONE execution alias was unexpectedly readable");
        }

        let current_test = "core::host_mmu::tests::host_mmu_signal_probe_protected_execution_alias_faults_in_subprocess";
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", current_test, "--nocapture"])
            .env(SIGNAL_PROBE_CHILD, "1")
            .status()
            .unwrap();
        assert!(
            matches!(status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)),
            "protected execution alias must terminate only the probe child, got {status:?}"
        );
    }

    #[test]
    fn host_mmu_signal_recovery_returns_error_for_authorized_protected_alias() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let backing = store.allocate_page().unwrap();
        let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let alias = backing.map(&window, 0, HostPageProtection::Read).unwrap();
        alias
            .force_os_protection_for_test(HostPageProtection::None)
            .unwrap();

        let mut output = [0u8; 1];
        let error = alias.read_bytes(0, &mut output).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Host mapping fault recovered by controlled access shim")
        );
    }

    #[test]
    fn host_mmu_signal_recovery_returns_error_for_protected_write() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let backing = store.allocate_page().unwrap();
        let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let mut alias = backing
            .map(&window, 0, HostPageProtection::ReadWrite)
            .unwrap();
        alias
            .force_os_protection_for_test(HostPageProtection::Read)
            .unwrap();

        let error = alias.write_bytes(0, &[0xA5]).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Host mapping fault recovered by controlled access shim")
        );
    }

    #[test]
    fn host_mmu_signal_recovers_sigbus_from_truncated_backing() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let backing = store.allocate_page().unwrap();
        backing.initialize(&[0xA5; HOST_PAGE_SIZE]).unwrap();
        let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let alias = backing.map(&window, 0, HostPageProtection::Read).unwrap();
        store.truncate_for_test(0).unwrap();

        let mut output = [0u8; 1];
        let error = alias.read_bytes(0, &mut output).unwrap_err();
        assert!(error.to_string().contains("signal SIGBUS"), "{error}");
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn host_mmu_signal_nonregistered_fault_reaches_previous_handler() {
        if std::env::var_os(SIGNAL_CHAIN_CHILD).is_some() {
            platform::install_exit_77_sigsegv_handler_for_test().unwrap();
            let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
            let backing = store.allocate_page().unwrap();
            let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
            let alias = backing.map(&window, 0, HostPageProtection::Read).unwrap();

            // Successful guarded access installs TxPlane's handler after the
            // child-specific handler. The following raw access faults at an
            // unregistered PC and therefore must be forwarded to exit(77).
            let mut output = [0u8; 1];
            alias.read_bytes(0, &mut output).unwrap();
            alias
                .force_os_protection_for_test(HostPageProtection::None)
                .unwrap();
            let _ = alias.read_byte_for_test(0);
            panic!("unregistered SIGSEGV was unexpectedly swallowed");
        }

        let current_test =
            "core::host_mmu::tests::host_mmu_signal_nonregistered_fault_reaches_previous_handler";
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", current_test, "--nocapture"])
            .env(SIGNAL_CHAIN_CHILD, "1")
            .status()
            .unwrap();
        assert_eq!(
            status.code(),
            Some(77),
            "unregistered fault must be forwarded to the previous handler"
        );
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn host_mmu_signal_wrong_address_reaches_previous_handler() {
        if std::env::var_os(SIGNAL_ADDRESS_CHILD).is_some() {
            platform::install_exit_77_sigsegv_handler_for_test().unwrap();
            let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
            let backing = store.allocate_page().unwrap();
            let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
            let alias = backing.map(&window, 0, HostPageProtection::Read).unwrap();

            // Install the Host handler first, then fault at its registered read
            // instruction while the TLS record deliberately names another
            // address. Matching RIP alone must never authorize recovery.
            let mut output = [0u8; 1];
            alias.read_bytes(0, &mut output).unwrap();
            alias
                .force_os_protection_for_test(HostPageProtection::None)
                .unwrap();
            let _ = alias.read_with_wrong_signal_address_for_test(0);
            panic!("wrong-address SIGSEGV was unexpectedly recovered");
        }

        let current_test =
            "core::host_mmu::tests::host_mmu_signal_wrong_address_reaches_previous_handler";
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", current_test, "--nocapture"])
            .env(SIGNAL_ADDRESS_CHILD, "1")
            .status()
            .unwrap();
        assert_eq!(
            status.code(),
            Some(77),
            "fault at a registered PC with the wrong address must reach the previous handler"
        );
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn host_mmu_signal_reentry_guard_reaches_previous_handler() {
        if std::env::var_os(SIGNAL_REENTRY_CHILD).is_some() {
            platform::install_exit_77_sigsegv_handler_for_test().unwrap();
            let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
            let backing = store.allocate_page().unwrap();
            let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
            let alias = backing.map(&window, 0, HostPageProtection::Read).unwrap();

            let mut output = [0u8; 1];
            alias.read_bytes(0, &mut output).unwrap();
            alias
                .force_os_protection_for_test(HostPageProtection::None)
                .unwrap();
            let _ = alias.read_while_marked_handling_for_test(0);
            panic!("re-entered SIGSEGV was unexpectedly recovered");
        }

        let current_test =
            "core::host_mmu::tests::host_mmu_signal_reentry_guard_reaches_previous_handler";
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", current_test, "--nocapture"])
            .env(SIGNAL_REENTRY_CHILD, "1")
            .status()
            .unwrap();
        assert_eq!(
            status.code(),
            Some(77),
            "re-entered handler state must be forwarded to the previous handler"
        );
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn host_mmu_signal_runtime_rejects_reset_previous_handler() {
        if std::env::var_os(SIGNAL_RESET_CHILD).is_some() {
            platform::install_reset_sigsegv_handler_for_test().unwrap();
            assert_unsupported_previous_sigsegv_action();
            return;
        }

        let current_test =
            "core::host_mmu::tests::host_mmu_signal_runtime_rejects_reset_previous_handler";
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", current_test, "--nocapture"])
            .env(SIGNAL_RESET_CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success(), "SA_RESETHAND child failed: {status:?}");
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn host_mmu_signal_runtime_rejects_masked_previous_handler() {
        if std::env::var_os(SIGNAL_MASK_CHILD).is_some() {
            platform::install_masked_sigsegv_handler_for_test().unwrap();
            assert_unsupported_previous_sigsegv_action();
            return;
        }

        let current_test =
            "core::host_mmu::tests::host_mmu_signal_runtime_rejects_masked_previous_handler";
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", current_test, "--nocapture"])
            .env(SIGNAL_MASK_CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success(), "masked-handler child failed: {status:?}");
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn host_mmu_signal_runtime_rejects_nodefer_previous_handler() {
        if std::env::var_os(SIGNAL_NODEFER_CHILD).is_some() {
            platform::install_nodefer_sigsegv_handler_for_test().unwrap();
            assert_unsupported_previous_sigsegv_action();
            return;
        }

        let current_test =
            "core::host_mmu::tests::host_mmu_signal_runtime_rejects_nodefer_previous_handler";
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", current_test, "--nocapture"])
            .env(SIGNAL_NODEFER_CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success(), "SA_NODEFER child failed: {status:?}");
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn host_mmu_signal_runtime_rejects_handler_replaced_after_install() {
        if std::env::var_os(SIGNAL_REPLACED_CHILD).is_some() {
            let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
            let backing = store.allocate_page().unwrap();
            let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
            let alias = backing.map(&window, 0, HostPageProtection::Read).unwrap();
            let mut output = [0u8; 1];
            alias.read_bytes(0, &mut output).unwrap();

            platform::install_exit_77_sigsegv_handler_for_test().unwrap();
            let error = alias.read_bytes(0, &mut output).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("installed SIGSEGV handler was replaced"),
                "{error}"
            );
            return;
        }

        let current_test =
            "core::host_mmu::tests::host_mmu_signal_runtime_rejects_handler_replaced_after_install";
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", current_test, "--nocapture"])
            .env(SIGNAL_REPLACED_CHILD, "1")
            .status()
            .unwrap();
        assert!(
            status.success(),
            "replaced-handler child failed: {status:?}"
        );
    }

    #[cfg(target_family = "unix")]
    fn assert_unsupported_previous_sigsegv_action() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let backing = store.allocate_page().unwrap();
        let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let alias = backing.map(&window, 0, HostPageProtection::Read).unwrap();
        let mut output = [0u8; 1];
        let error = alias.read_bytes(0, &mut output).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("previous SIGSEGV handler has unsupported signal semantics"),
            "{error}"
        );
    }

    #[test]
    fn backing_offset_is_not_recycled_while_an_alias_is_alive() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let first = store.allocate_page().unwrap();
        let first_generation = first.generation();
        let alias = first.map(&window, 0, HostPageProtection::Read).unwrap();
        drop(first);
        assert!(store.allocate_page().is_err());
        alias.detach().unwrap();
        let second = store.allocate_page().unwrap();
        assert!(second.generation() > first_generation);
    }

    #[test]
    fn recycled_backing_page_is_zeroed_before_a_new_generation() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let first_generation;
        {
            let first = store.allocate_page().unwrap();
            first_generation = first.generation();
            let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
            let alias = first
                .map(&window, 0, HostPageProtection::ReadWrite)
                .unwrap();
            alias.write_byte_for_test(19, 0xcc);
            alias.detach().unwrap();
        }
        let second = store.allocate_page().unwrap();
        assert!(second.generation() > first_generation);
        let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let alias = second.map(&window, 0, HostPageProtection::Read).unwrap();
        assert_eq!(alias.read_byte_for_test(19), 0);
        alias.detach().unwrap();
        assert_eq!(store.quarantined_page_count(), 0);
    }

    #[test]
    fn initialization_requires_a_complete_hidden_page() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let backing = store.allocate_page().unwrap();
        assert!(backing.initialize(&[0; 17]).is_err());
        let bytes = vec![0x3c; HOST_PAGE_SIZE];
        backing.initialize(&bytes).unwrap();
        let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let alias = backing.map(&window, 0, HostPageProtection::Read).unwrap();
        assert_eq!(alias.read_byte_for_test(HOST_PAGE_SIZE - 1), 0x3c);
        assert!(backing.initialize(&bytes).is_err());
        alias.detach().unwrap();
    }

    #[test]
    fn implicit_zero_bootstrap_reuses_sanitized_offsets_without_copying_bytes() {
        let length = HOST_PAGE_SIZE * 3;
        let store = SharedPageStore::new(length).unwrap();
        let material = store.lease_page(0).unwrap();
        material.initialize(&[0x71; HOST_PAGE_SIZE]).unwrap();
        let previous = store.lease_page(1).unwrap();
        previous.initialize(&[0xa5; HOST_PAGE_SIZE]).unwrap();
        let previous_generation = previous.0.generation;
        drop(previous); // Sanitizes the offset before it becomes reusable.
        let empty = CanonicalPageStore::new(length).unwrap();
        let mut live = empty
            .prepare_resident_update_with_zero_pages(
                &BTreeMap::new(),
                &BTreeSet::from([0, 1, 2]),
                BTreeMap::from([(0, material)]),
                &BTreeSet::from([1, 2]),
            )
            .unwrap()
            .publish();
        assert!(Arc::ptr_eq(&live.store.0, &store.0));
        assert_ne!(
            live.page_lease(1).unwrap().0.generation,
            previous_generation
        );
        assert!(live.maintenance_aliases.lock().unwrap().is_empty());
        assert_eq!(live.read::<1>(0).unwrap(), [0x71]);
        for page in [1, 2] {
            assert_eq!(
                live.snapshot_page(page).unwrap().unwrap().as_ref(),
                &[0; HOST_PAGE_SIZE]
            );
        }
        live.write::<1>(HOST_PAGE_SIZE as u32 + 7, &[0x29]).unwrap();
        assert_eq!(live.read::<1>(HOST_PAGE_SIZE as u32 + 7).unwrap(), [0x29]);
        assert_eq!(live.read::<1>(2 * HOST_PAGE_SIZE as u32 + 7).unwrap(), [0]);
        live.close().unwrap();
    }

    #[test]
    fn implicit_zero_bootstrap_rejects_ownership_conflicts_and_preserves_old_leases() {
        let length = HOST_PAGE_SIZE * 3;
        let store = SharedPageStore::new(length).unwrap();
        let material = store.lease_page(0).unwrap();
        material.initialize(&[0x71; HOST_PAGE_SIZE]).unwrap();
        let held = store.lease_page(1).unwrap();
        held.initialize(&[0xa5; HOST_PAGE_SIZE]).unwrap();
        let empty = CanonicalPageStore::new(length).unwrap();
        let resident = BTreeSet::from([0, 1]);
        for zero_pages in [BTreeSet::from([0]), BTreeSet::from([2])] {
            assert!(
                empty
                    .prepare_resident_update_with_zero_pages(
                        &BTreeMap::new(),
                        &resident,
                        BTreeMap::from([(0, material.clone_generation())]),
                        &zero_pages,
                    )
                    .is_err()
            );
        }
        assert!(
            empty
                .prepare_resident_update_with_zero_pages(
                    &BTreeMap::from([(1, Box::new([3; HOST_PAGE_SIZE]))]),
                    &resident,
                    BTreeMap::from([(0, material.clone_generation())]),
                    &BTreeSet::from([1]),
                )
                .is_err()
        );
        let mut live = empty
            .prepare_resident_update_with_zero_pages(
                &BTreeMap::new(),
                &resident,
                BTreeMap::from([(0, material)]),
                &BTreeSet::from([1]),
            )
            .unwrap()
            .publish();
        // An occupied private offset forces a new store; it is never zeroed.
        assert!(!Arc::ptr_eq(&live.store.0, &store.0));
        assert_eq!(live.read::<1>(HOST_PAGE_SIZE as u32).unwrap(), [0]);
        let window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let alias = held.map(&window, 0, HostPageProtection::Read).unwrap();
        assert_eq!(alias.read_byte_for_test(0), 0xa5);
        alias.detach().unwrap();
        assert!(
            live.prepare_resident_update_with_zero_pages(
                &BTreeMap::new(),
                &BTreeSet::from([0, 1, 2]),
                BTreeMap::new(),
                &BTreeSet::from([2]),
            )
            .is_err()
        );
        live.close().unwrap();
        drop(held);
    }

    #[test]
    fn canonical_resident_merge_preserves_interleaved_page_sources_and_sparse_eviction() {
        let length = HOST_PAGE_SIZE * 256;
        let mut live = CanonicalPageStore::new(length).unwrap();
        for page in [0, 64, 128, 129, 131, 135, 200] {
            live.import_page(page, &[page as u8; HOST_PAGE_SIZE])
                .unwrap();
        }
        live.mark_immutable_page(129).unwrap();
        let prior_generation = live.generation();
        let prior_usage = live.resource_usage();
        let material_store = SharedPageStore::new(length).unwrap();
        let mut materials = BTreeMap::new();
        let mut material_identities = BTreeMap::new();
        for page in [130, 134, 202] {
            let lease = material_store.lease_page(page).unwrap();
            lease.initialize(&[page as u8; HOST_PAGE_SIZE]).unwrap();
            // Observe identity without adding even a Weak owner: terminal
            // close requires Arc::get_mut to mark an exclusively held lease.
            material_identities.insert(page, Arc::as_ptr(&lease.0));
            materials.insert(page, lease);
        }
        let updates = BTreeMap::from([
            (128, Box::new([0xA0; HOST_PAGE_SIZE])),
            (132, Box::new([0xA4; HOST_PAGE_SIZE])),
            (201, Box::new([0xC9; HOST_PAGE_SIZE])),
        ]);
        let resident = BTreeSet::from([128, 129, 130, 132, 134, 135, 201, 202]);
        #[cfg(feature = "mmu-flow-profile")]
        super::super::mmu_flow_profile::reset();
        #[cfg(feature = "mmu-flow-profile")]
        let mut loop_profile = super::super::mmu_flow_profile::begin(
            super::super::mmu_flow_profile::Phase::HostLoop,
        );
        let candidate = live
            .prepare_resident_update_with_materials(&updates, &resident, materials)
            .unwrap();
        #[cfg(feature = "mmu-flow-profile")]
        {
            use super::super::mmu_flow_profile::{self, Counter};
            loop_profile.finish(true);
            let profile = mmu_flow_profile::snapshot();
            assert!(!profile.overflowed);
            assert_eq!(profile.events.len(), 1, "aggregate preparation adds no timeline events");
            assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopTotalCalls), 1);
            assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopTotalFailures), 0);
            assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopTotalPages), 8);
            assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopAssemblyPages), 8);
            assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopMaterialPages), 3);
            assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopUpdatePages), 3);
            assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopRetainedPages), 2);
            for samples in [
                Counter::HostCanonicalPrepareLoopMaterialAcquireSamples,
                Counter::HostCanonicalPrepareLoopUpdateAcquireSamples,
                Counter::HostCanonicalPrepareLoopRetainedAcquireSamples,
                Counter::HostCanonicalPrepareLoopMaterialInsertSamples,
                Counter::HostCanonicalPrepareLoopUpdateInsertSamples,
                Counter::HostCanonicalPrepareLoopRetainedInsertSamples,
            ] {
                assert_eq!(profile.counter(samples), 1);
            }
            assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopRunPlanCalls), 3);
            assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopRunValidatePages), 3);
            assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopBackingWriteCalls), 3);
            assert_eq!(profile.counter(Counter::HostCanonicalPrepareFactoryTotalCalls), 0);
        }
        assert_eq!(candidate.expected_previous_generation(), prior_generation);
        assert_eq!(candidate.store().generation(), prior_generation + 1);
        assert_eq!(
            candidate
                .store()
                .leases
                .keys()
                .copied()
                .collect::<BTreeSet<_>>(),
            resident
        );
        assert!(
            candidate
                .store()
                .maintenance_aliases
                .lock()
                .unwrap()
                .is_empty()
        );
        for page in [129, 135] {
            assert!(Arc::ptr_eq(
                &candidate.store().page_lease(page).unwrap().0,
                &live.page_lease(page).unwrap().0,
            ));
        }
        assert!(!Arc::ptr_eq(
            &candidate.store().page_lease(128).unwrap().0,
            &live.page_lease(128).unwrap().0,
        ));
        for (&page, &identity) in &material_identities {
            assert_eq!(
                Arc::as_ptr(&candidate.store().page_lease(page).unwrap().0),
                identity
            );
        }
        assert!(candidate.store().is_immutable_page(129));
        assert_eq!(live.generation(), prior_generation);
        assert_eq!(live.resource_usage(), prior_usage);
        assert_eq!(live.read::<1>(128 * HOST_PAGE_SIZE as u32).unwrap(), [128]);

        let mut published = candidate.publish();
        live.close().unwrap();
        for (page, byte) in [
            (128, 0xA0),
            (129, 129),
            (130, 130),
            (132, 0xA4),
            (134, 134),
            (135, 135),
            (201, 0xC9),
            (202, 202),
        ] {
            assert_eq!(
                published.read::<1>(page * HOST_PAGE_SIZE as u32).unwrap(),
                [byte]
            );
        }
        for page in [0, 64, 131, 200] {
            assert_eq!(published.snapshot_page(page).unwrap(), None);
        }
        assert!(
            published
                .write::<1>(129 * HOST_PAGE_SIZE as u32, &[0])
                .is_err()
        );
        published.close().unwrap();
        assert!(published.leases.is_empty());
        assert!(published.store.0.pages.lock().unwrap().is_empty());
        assert!(material_store.0.pages.lock().unwrap().is_empty());
    }

    #[test]
    fn canonical_resident_merge_missing_pages_leave_live_state_and_materials_recoverable() {
        let length = HOST_PAGE_SIZE * 256;
        let mut live = CanonicalPageStore::new(length).unwrap();
        for page in [128, 135, 180] {
            live.import_page(page, &[page as u8; HOST_PAGE_SIZE])
                .unwrap();
        }
        let prior_generation = live.generation();
        let prior_usage = live.resource_usage();
        let prior_owners: Vec<_> = live
            .leases
            .values()
            .map(|lease| Arc::strong_count(&lease.0))
            .collect();
        let updates = BTreeMap::from([(132, Box::new([0xA4; HOST_PAGE_SIZE]))]);
        let material_store = SharedPageStore::new(length).unwrap();
        let resident = BTreeSet::from([128, 130, 132, 135]);
        // Missing pages before, between, and beyond old leases must reject;
        // an old lease at a larger page number never fills the hole.
        for missing in [127, 129, 136, 181] {
            let material = material_store.lease_page(130).unwrap();
            material.initialize(&[0x82; HOST_PAGE_SIZE]).unwrap();
            let mut invalid = resident.clone();
            invalid.insert(missing);
            #[cfg(feature = "mmu-flow-profile")]
            super::super::mmu_flow_profile::reset();
            #[cfg(feature = "mmu-flow-profile")]
            let mut loop_profile = super::super::mmu_flow_profile::begin(
                super::super::mmu_flow_profile::Phase::HostLoop,
            );
            let error = live.prepare_resident_update_with_materials(
                &updates, &invalid, BTreeMap::from([(130, material)]),
            ).unwrap_err();
            #[cfg(feature = "mmu-flow-profile")]
            {
                use super::super::mmu_flow_profile::{self, Counter};
                loop_profile.finish(false);
                let profile = mmu_flow_profile::snapshot();
                assert!(!profile.overflowed);
                assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopTotalCalls), 1);
                assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopTotalFailures), 1);
                assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopTotalPages), 5);
                assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopAssemblyFailures), 1);
                assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopBackingWriteCalls), 0);
                if missing == 127 {
                    assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopRetainedAcquireFailures), 1);
                    assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopRetainedInsertSamples), 0);
                }
            }
            assert_eq!(error.operation, "resolve canonical page");
            assert_eq!(error.detail, "backend page is not resident");
            assert_eq!(live.generation(), prior_generation);
            assert_eq!(live.resource_usage(), prior_usage);
            assert_eq!(
                live.leases
                    .values()
                    .map(|lease| Arc::strong_count(&lease.0))
                    .collect::<Vec<_>>(),
                prior_owners
            );
            assert!(material_store.0.pages.lock().unwrap().is_empty());
        }
        #[cfg(feature = "mmu-flow-profile")]
        {
            use super::super::mmu_flow_profile::{self, Counter, Phase};
            mmu_flow_profile::reset();
            let mut loop_profile = mmu_flow_profile::begin(Phase::HostLoop);
            assert!(live.prepare_resident_update(&updates, &BTreeSet::new()).is_err());
            loop_profile.finish(false);
            let profile = mmu_flow_profile::snapshot();
            assert!(!profile.overflowed);
            assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopTotalFailures), 1);
            assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopAssemblyCalls), 0);
            assert_eq!(profile.counter(Counter::HostCanonicalPrepareLoopBackingWriteCalls), 0);
            assert_eq!(live.resource_usage(), prior_usage);
        }
        let empty = live.prepare_resident_update(&BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(empty.store().resident_page_count(), 0);
        drop(empty);
        assert_eq!(live.resource_usage(), prior_usage);
        assert_eq!(live.read::<1>(128 * HOST_PAGE_SIZE as u32).unwrap(), [128]);
        let material = material_store.lease_page(130).unwrap();
        material.initialize(&[0x82; HOST_PAGE_SIZE]).unwrap();
        let mut retried = live
            .prepare_resident_update_with_materials(
                &updates,
                &resident,
                BTreeMap::from([(130, material)]),
            )
            .unwrap()
            .publish();
        for (page, byte) in [(128, 128), (130, 0x82), (132, 0xA4), (135, 135)] {
            assert_eq!(
                retried.read::<1>(page * HOST_PAGE_SIZE as u32).unwrap(),
                [byte]
            );
        }
        retried.close().unwrap();
        live.close().unwrap();
    }

    #[test]
    fn canonical_resident_directory_preserves_large_sparse_mixed_sources() {
        // Span several BTreeMap nodes while interleaving all lease sources.
        // Gaps and evicted prefixes/suffixes must not become resident by accident.
        let (_, remaining) = resources::with_page_budget_for_test(512, || {
            let length = HOST_PAGE_SIZE * 1024;
            let mut live = CanonicalPageStore::new(length).unwrap();
            let material_store = SharedPageStore::new(length).unwrap();
            let mut materials = BTreeMap::new();
            let mut material_ids = BTreeMap::new();
            let mut updates = BTreeMap::new();
            let mut resident = BTreeSet::new();
            let mut expected = BTreeMap::new();
            for index in 0..192u32 {
                let page = 128 + index * 3;
                resident.insert(page);
                let byte = 0x80 ^ index as u8;
                expected.insert(page, byte);
                match index % 3 {
                    0 => {
                        live.import_page(page, &[byte; HOST_PAGE_SIZE]).unwrap();
                        if index % 2 == 0 {
                            live.mark_immutable_page(page).unwrap();
                        }
                    }
                    1 => {
                        if index % 2 == 0 {
                            live.import_page(page, &[0x11; HOST_PAGE_SIZE]).unwrap();
                        }
                        updates.insert(page, Box::new([byte; HOST_PAGE_SIZE]));
                    }
                    _ => {
                        let lease = material_store.lease_page(page).unwrap();
                        lease.initialize(&[byte; HOST_PAGE_SIZE]).unwrap();
                        material_ids.insert(page, Arc::as_ptr(&lease.0));
                        materials.insert(page, lease);
                    }
                }
            }
            let evicted = [0, 1, 64, 127, 130, 400, 999];
            for page in evicted {
                assert!(!resident.contains(&page));
                live.import_page(page, &[0xEE; HOST_PAGE_SIZE]).unwrap();
            }
            let prior_generation = live.generation();
            let prior_usage = live.resource_usage();
            let candidate = live.prepare_resident_update_with_materials(
                &updates, &resident, materials,
            ).unwrap();
            assert_eq!(candidate.expected_previous_generation(), prior_generation);
            assert_eq!(candidate.store().generation(), prior_generation + 1);
            assert_eq!(candidate.store().leases.keys().copied().collect::<BTreeSet<_>>(), resident);
            assert!(candidate.store().maintenance_aliases.lock().unwrap().is_empty());
            for index in 0..192u32 {
                let page = 128 + index * 3;
                let lease = candidate.store().page_lease(page).unwrap();
                match index % 3 {
                    0 => {
                        assert!(Arc::ptr_eq(&lease.0, &live.page_lease(page).unwrap().0));
                        assert_eq!(candidate.store().is_immutable_page(page), index % 2 == 0);
                    }
                    1 => {
                        if index % 2 == 0 {
                            assert!(!Arc::ptr_eq(&lease.0, &live.page_lease(page).unwrap().0));
                            assert_eq!(live.read::<1>(page * HOST_PAGE_SIZE as u32).unwrap(), [0x11]);
                        }
                        assert!(!candidate.store().is_immutable_page(page));
                    }
                    _ => assert_eq!(Arc::as_ptr(&lease.0), material_ids[&page]),
                }
            }
            assert_eq!(live.generation(), prior_generation);
            assert_eq!(live.resource_usage(), prior_usage);
            let mut published = candidate.publish();
            live.close().unwrap();
            for (&page, &byte) in &expected {
                let bytes = published.snapshot_page(page).unwrap().unwrap();
                assert!(bytes.iter().all(|&value| value == byte));
                if published.is_immutable_page(page) {
                    assert!(published.write::<1>(page * HOST_PAGE_SIZE as u32, &[0]).is_err());
                }
            }
            for page in evicted {
                assert_eq!(published.snapshot_page(page).unwrap(), None);
            }
            published.close().unwrap();
            assert!(published.leases.is_empty());
            assert!(published.store.0.pages.lock().unwrap().is_empty());
            assert!(material_store.0.pages.lock().unwrap().is_empty());
        });
        assert_eq!(remaining, ResourceUsage::default(), "every candidate resource is refunded");
    }

    #[test]
    fn canonical_resident_directory_failure_releases_large_partial_assembly() {
        let (_, remaining) = resources::with_page_budget_for_test(512, || {
            let length = HOST_PAGE_SIZE * 1024;
            let mut live = CanonicalPageStore::new(length).unwrap();
            let material_store = SharedPageStore::new(length).unwrap();
            let mut updates = BTreeMap::new();
            let resident: BTreeSet<_> = (0..192u32).map(|index| 128 + index * 3).collect();
            for index in 0..192u32 {
                let page = 128 + index * 3;
                if index % 3 != 2 {
                    live.import_page(page, &[0x37; HOST_PAGE_SIZE]).unwrap();
                }
                if index % 3 == 1 {
                    updates.insert(page, Box::new([0xA5; HOST_PAGE_SIZE]));
                }
            }
            let prior_generation = live.generation();
            let prior_usage = live.resource_usage();
            let prior_owners: Vec<_> = live.leases.values()
                .map(|lease| Arc::strong_count(&lease.0)).collect();
            // Missing resident pages after a short, medium and nearly complete
            // mixed-source prefix force rejection after temporary leases exist.
            for completed_prefix in [32, 96, 191] {
                let mut materials = BTreeMap::new();
                for index in (2..192u32).step_by(3) {
                    let page = 128 + index * 3;
                    let lease = material_store.lease_page(page).unwrap();
                    lease.initialize(&[0xB6; HOST_PAGE_SIZE]).unwrap();
                    materials.insert(page, lease);
                }
                let mut invalid = resident.clone();
                invalid.insert(128 + completed_prefix * 3 + 1);
                let error = live.prepare_resident_update_with_materials(
                    &updates, &invalid, materials,
                ).unwrap_err();
                assert_eq!(error.operation, "resolve canonical page");
                assert_eq!(error.detail, "backend page is not resident");
                assert_eq!(live.generation(), prior_generation);
                assert_eq!(live.resource_usage(), prior_usage);
                assert_eq!(live.leases.values().map(|lease| Arc::strong_count(&lease.0))
                    .collect::<Vec<_>>(), prior_owners);
                assert!(material_store.0.pages.lock().unwrap().is_empty());
                for &page in updates.keys() {
                    assert_eq!(live.read::<1>(page * HOST_PAGE_SIZE as u32).unwrap(), [0x37]);
                }
                // Reuse every material offset and rebuild successfully after
                // failure. Dropping an unpublished candidate must refund both
                // the collected directory and all replacement page leases.
                let materials: BTreeMap<_, _> = (2..192u32).step_by(3).map(|index| {
                    let page = 128 + index * 3;
                    let lease = material_store.lease_page(page).unwrap();
                    lease.initialize(&[0xB6; HOST_PAGE_SIZE]).unwrap();
                    (page, lease)
                }).collect();
                let candidate = live.prepare_resident_update_with_materials(
                    &updates, &resident, materials,
                ).unwrap();
                assert_eq!(candidate.store().resident_page_count(), 192);
                drop(candidate);
                assert!(material_store.0.pages.lock().unwrap().is_empty());
                assert_eq!(live.resource_usage(), prior_usage);
                assert_eq!(live.leases.values().map(|lease| Arc::strong_count(&lease.0))
                    .collect::<Vec<_>>(), prior_owners);
            }
            live.close().unwrap();
            assert!(live.store.0.pages.lock().unwrap().is_empty());
        });
        assert_eq!(remaining, ResourceUsage::default(), "failed and dropped candidates cannot leak budget");
    }

    #[test]
    fn canonical_update_versions_written_pages_and_shares_unchanged_pages() {
        let mut live = CanonicalPageStore::new(HOST_PAGE_SIZE * 3).unwrap();
        live.import_page(1, &[0x11; HOST_PAGE_SIZE]).unwrap();
        live.import_page(2, &[0x22; HOST_PAGE_SIZE]).unwrap();

        let updates = BTreeMap::from([(1, Box::new([0xaa; HOST_PAGE_SIZE]))]);
        let prepared = live.prepare_update(&updates).unwrap();
        assert_eq!(live.read::<1>(HOST_PAGE_SIZE as u32).unwrap(), [0x11]);
        assert_eq!(
            prepared.store().read::<1>(HOST_PAGE_SIZE as u32).unwrap(),
            [0xaa]
        );
        assert_eq!(
            prepared
                .store()
                .read::<1>((HOST_PAGE_SIZE * 2) as u32)
                .unwrap(),
            [0x22]
        );

        let invalid = BTreeMap::from([(3, Box::new([0xbb; HOST_PAGE_SIZE]))]);
        assert!(live.prepare_update(&invalid).is_err());
        assert_eq!(live.read::<1>(HOST_PAGE_SIZE as u32).unwrap(), [0x11]);

        let published = prepared.publish();
        drop(live);
        assert_eq!(published.read::<1>(HOST_PAGE_SIZE as u32).unwrap(), [0xaa]);
        assert_eq!(
            published.read::<1>((HOST_PAGE_SIZE * 2) as u32).unwrap(),
            [0x22]
        );
        assert_eq!(published.alias_count(), 2);
    }
}
