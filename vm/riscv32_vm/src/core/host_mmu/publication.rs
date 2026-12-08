//! Scheme 2 publication capability and fault-driven scalar detection.
//!
//! Software MMU never enters this module. A borrow of runtime + live table and
//! the mapping barrier span the shim, classification and evidence commit. The
//! snapshot and fixed evidence targets are prepared before joint publication;
//! no successful scalar access consults logical permissions or translates pages.

#[cfg(feature = "mmu-flow-profile")]
use crate::core::mmu_flow_profile::{self as flow, Counter, Phase};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use super::access::HostAccessContext;
#[cfg(feature = "host-mmu-diagnostics")]
use super::diagnostics;
use super::mapping::PublishedWindow;
use super::mapping::ScalarWindowBinding;
use super::mapping::WindowAddressOutside;
use super::platform::{
    MappingAccessKind, MappingFaultContext, RawMappingFault, RecoveredHostFault,
};
use super::state::HostMmuRuntime;
use crate::core::memory_access::{
    AccessFault, AccessFaultClass, AccessOutcome, AccessRequest, DetectedAccessFault,
};
use crate::core::memory_view::{AccessKind, MEMORY_PAGE_SIZE, MemoryViewTable};
use txplane_abi::suite::stable_v1::core::PAGE_W;

#[cfg(test)]
#[path = "compact_fetch_tests.rs"]
mod compact_fetch_tests;

#[cfg(test)]
#[path = "compact_data_tests.rs"]
mod compact_data_tests;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) fn next_identity() -> Result<u64, String> {
    NEXT_ID
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .map_err(|_| "Host publication identity space exhausted".into())
}

#[derive(Debug)]
struct Seal {
    id: u64,
    valid: AtomicBool,
}

/// A clone is an unpublished candidate, not another live authorization table.
/// Invalidation is one-way and happens before editing; dropping/replacing the
/// table also invalidates its old runtime, even if IDs and epochs are identical.
#[derive(Debug, Default)]
pub(crate) struct TableBinding(Option<Arc<Seal>>);

impl Clone for TableBinding {
    fn clone(&self) -> Self {
        Self::default()
    }
}
impl Drop for TableBinding {
    fn drop(&mut self) {
        self.invalidate();
    }
}
impl TableBinding {
    pub(crate) fn is_bound(&self) -> bool {
        self.0.is_some()
    }
    pub(crate) fn invalidate(&self) {
        if let Some(seal) = &self.0 {
            seal.valid.store(false, Ordering::Release);
        }
    }
    fn matches(&self, seal: &Arc<Seal>) -> bool {
        self.0.as_ref().is_some_and(|live| Arc::ptr_eq(live, seal))
            && seal.valid.load(Ordering::Acquire)
    }
}

#[derive(Debug)]
pub(crate) enum WriteTarget {
    /// No D write projection. Still attempt the controlled store so hardware
    /// supplies ordinary denials; unexpected success is terminal Host failure.
    Denied,
    /// Explicit shared authority classification with no dirty/watch obligation.
    Untracked,
    Tracked {
        word: Arc<AtomicU64>,
        mask: u64,
    },
}

impl WriteTarget {
    fn commit(&self) {
        if let Self::Tracked { word, mask } = self {
            word.fetch_or(*mask, Ordering::Relaxed);
        }
    }
}

/// Two fixed-index levels cover the 20-bit Guest page number. Only candidate
/// construction allocates leaves; runtime indexing does not search a map.
#[derive(Debug)]
struct WriteDirectory(Vec<Option<Arc<WriteLeaf>>>);

#[derive(Debug)]
struct WriteLeaf {
    targets: Box<[WriteTarget]>,
    bound_pages: usize,
}
impl WriteDirectory {
    fn new() -> Self {
        #[cfg(feature = "mmu-flow-profile")]
        flow::increment(Counter::HostWriteDirectoriesAllocated);
        #[cfg(feature = "mmu-flow-profile")]
        let _allocation = flow::write_prepare_part(flow::WritePreparePart::DirectoryAllocate);
        Self((0..1024).map(|_| None).collect())
    }
    /// Candidate evidence words are deliberately deep-cloned by MemoryViewTable.
    /// Tracked leaves always rebuild: sharing their old atomic words would lose
    /// writes or resurrect evidence across OBSERVE/retire/reset boundaries.
    /// Only immutable leaves with entirely untracked targets can be reused.
    fn prepare(
        tables: &MemoryViewTable,
        previous: Option<(&MemoryViewTable, &Self)>,
        view: Option<u32>,
        pages: impl Iterator<Item = (u32, u32)>,
        #[cfg(feature = "mmu-flow-profile")] profile: &mut flow::WritePublicationProfile,
    ) -> Result<Self, String> {
        #[cfg(feature = "mmu-flow-profile")]
        let _total = flow::write_prepare_part(flow::WritePreparePart::DirectoryTotal);
        let mut directory = Self::new();
        // USER scopes depend on backing leases and view lifetimes. This first
        // candidate does not attempt to cache that proof. It only shares
        // KERNEL leaves that carry no owner/evidence capability at all.
        let previous = previous.filter(|(old, _)| {
            view.is_none() && old.current_execution_epoch() == tables.current_execution_epoch()
        });
        let mut pages = pages.peekable();
        // Keep only allocation capacity across leaves in this directory. Every
        // page still obtains its target from the current table. After each
        // leaf, targets belong to that leaf or are dropped; scratch stays empty.
        let mut bindings = Vec::new();
        #[cfg(feature = "mmu-flow-profile")]
        if pages.peek().is_some() {
            flow::increment(Counter::HostWritePrepareTemporaryVectors);
        }
        while let Some(&(first, _)) = pages.peek() {
            let index = (first >> 10) as usize;
            while pages
                .peek()
                .is_some_and(|(page, _)| (*page >> 10) as usize == index)
            {
                let (page, backend) = pages.next().expect("peeked page");
                #[cfg(feature = "mmu-flow-profile")]
                let mut binding_profile = profile.binding(view, backend);
                let target_error =
                    |e| format!("write evidence at VA page {page} / backend page {backend}: {e:?}");
                let target = if let Some(view) = view {
                    use crate::core::memory_view::HostWriteTargetPreparationError;
                    tables
                        .prepare_user_host_write_target(view, backend)
                        .map_err(|e| match e {
                            HostWriteTargetPreparationError::Permit(e) => {
                                format!("USER permit: {e:?}")
                            }
                            HostWriteTargetPreparationError::Target(e) => target_error(e),
                        })?
                } else {
                    tables
                        .bind_host_write_target(backend)
                        .map_err(target_error)?
                };
                #[cfg(feature = "mmu-flow-profile")]
                binding_profile.succeeded(matches!(&target, WriteTarget::Tracked { .. }));
                #[cfg(feature = "mmu-flow-profile")]
                let (old_capacity, old_len) = (bindings.capacity(), bindings.len());
                #[cfg(feature = "mmu-flow-profile")]
                let push = flow::write_prepare_part(flow::WritePreparePart::Push);
                bindings.push((page, target));
                #[cfg(feature = "mmu-flow-profile")]
                {
                    drop(push);
                    flow::increment(Counter::HostWritePreparePushedEntries);
                    if bindings.capacity() != old_capacity {
                        flow::increment(Counter::HostWritePrepareCapacityGrowths);
                        flow::increment_by(
                            Counter::HostWritePrepareGrowthLiveEntries,
                            old_len as u64,
                        );
                    }
                }
            }
            #[cfg(feature = "mmu-flow-profile")]
            let reuse = flow::write_prepare_part(flow::WritePreparePart::ReuseCheck);
            #[cfg(feature = "mmu-flow-profile")]
            flow::increment(Counter::HostWritePrepareReuseChecks);
            let untracked = bindings
                .iter()
                .all(|(_, target)| matches!(target, WriteTarget::Untracked));
            let reused = previous.and_then(|(old_tables, old)| {
                let leaf = old.0[index].as_ref()?;
                // Counts plus exact VA matches reject removed/added write aliases.
                // GlobalBinding includes span identity, offset, permissions and
                // private owner. No tracked owner or evidence is eligible here.
                (untracked
                    && leaf.bound_pages == bindings.len()
                    && bindings.iter().all(|(page, _)| {
                        #[cfg(feature = "mmu-flow-profile")]
                        flow::increment(Counter::HostWritePrepareReuseBindingChecks);
                        let address = page * MEMORY_PAGE_SIZE;
                        matches!(leaf.targets[(page & 1023) as usize], WriteTarget::Untracked)
                            && old_tables.global_binding(address) == tables.global_binding(address)
                    }))
                .then(|| Arc::clone(leaf))
            });
            #[cfg(feature = "mmu-flow-profile")]
            drop(reuse);
            let leaf = if let Some(leaf) = reused {
                #[cfg(feature = "mmu-flow-profile")]
                {
                    flow::increment(Counter::HostWriteLeavesReused);
                    flow::increment_by(
                        Counter::HostWritePrepareReusedBindingEntries,
                        bindings.len() as u64,
                    );
                    flow::increment_by(
                        Counter::HostWritePrepareDiscardedBindingEntries,
                        bindings.len() as u64,
                    );
                }
                // Discard the freshly checked targets when the immutable leaf
                // is reused, retaining only scratch capacity for the next leaf.
                #[cfg(feature = "mmu-flow-profile")]
                let _drop = flow::write_prepare_part(flow::WritePreparePart::TemporaryDrop);
                bindings.clear();
                leaf
            } else {
                #[cfg(feature = "mmu-flow-profile")]
                {
                    flow::increment(Counter::HostWriteLeavesAllocated);
                    if !untracked {
                        flow::increment(Counter::HostWriteTrackedLeavesRebuilt);
                    }
                }
                #[cfg(feature = "mmu-flow-profile")]
                let initialize = flow::write_prepare_part(flow::WritePreparePart::LeafInitialize);
                let mut targets = (0..1024)
                    .map(|_| WriteTarget::Denied)
                    .collect::<Vec<_>>()
                    .into_boxed_slice();
                #[cfg(feature = "mmu-flow-profile")]
                {
                    drop(initialize);
                    flow::increment_by(Counter::HostWritePrepareDeniedEntriesInitialized, 1024);
                }
                let bound_pages = bindings.len();
                #[cfg(feature = "mmu-flow-profile")]
                let fill = flow::write_prepare_part(flow::WritePreparePart::LeafFill);
                for (page, target) in bindings.drain(..) {
                    #[cfg(feature = "mmu-flow-profile")]
                    {
                        flow::increment(Counter::HostEvidenceBindings);
                        flow::increment(Counter::HostWritePrepareFilledBindingEntries);
                    }
                    targets[(page & 1023) as usize] = target;
                }
                #[cfg(feature = "mmu-flow-profile")]
                drop(fill);
                #[cfg(feature = "mmu-flow-profile")]
                let _allocate = flow::write_prepare_part(flow::WritePreparePart::LeafInstall);
                Arc::new(WriteLeaf {
                    targets,
                    bound_pages,
                })
            };
            #[cfg(feature = "mmu-flow-profile")]
            let _install = flow::write_prepare_part(flow::WritePreparePart::LeafInstall);
            directory.0[index] = Some(leaf);
        }
        Ok(directory)
    }
    fn target(&self, address: u32) -> &WriteTarget {
        static DENIED: WriteTarget = WriteTarget::Denied;
        let page = address / MEMORY_PAGE_SIZE;
        self.0[(page >> 10) as usize]
            .as_ref()
            .map_or(&DENIED, |leaf| &leaf.targets[(page & 1023) as usize])
    }
}

#[derive(Debug)]
pub(crate) struct PublishedAccessContext {
    seal: Arc<Seal>,
    pub(crate) engine_id: u64,
    pub(crate) authorization_revision: u64,
    pub(crate) canonical_generation: u64,
    snapshot: MemoryViewTable,
    kernel_writes: Arc<WriteDirectory>,
    user_writes: BTreeMap<u32, Arc<WriteDirectory>>,
}

impl PublishedAccessContext {
    pub(crate) fn prepare(
        tables: &mut MemoryViewTable,
        canonical_generation: u64,
        previous: Option<&Self>,
    ) -> Result<Self, String> {
        #[cfg(feature = "mmu-flow-profile")]
        let mut preparation = flow::begin(Phase::HostPublicationPrepare);
        #[cfg(feature = "mmu-flow-profile")]
        flow::increment(Counter::HostPublicationsPrepared);
        let id = next_identity()?;
        let authorization_revision = tables.access_revision();
        let kernel_pages = tables
            .resolved_kernel_pages()
            .map_err(|e| format!("Kernel authority: {e:?}"))?;
        #[cfg(feature = "mmu-flow-profile")]
        flow::increment_by(
            Counter::HostPublicationPagesScanned,
            kernel_pages.len() as u64,
        );
        #[cfg(feature = "mmu-flow-profile")]
        let mut write_profile = flow::WritePublicationProfile::default();
        let kernel_writes = WriteDirectory::prepare(
            tables,
            previous.map(|old| (&old.snapshot, old.kernel_writes.as_ref())),
            None,
            kernel_pages
                .into_iter()
                .filter(|page| page.perm & PAGE_W != 0)
                .map(|page| (page.virtual_page, page.backend_page)),
            #[cfg(feature = "mmu-flow-profile")]
            &mut write_profile,
        )?;
        let mut user_writes = BTreeMap::new();
        for view in tables.executable_user_view_ids() {
            #[cfg(feature = "mmu-flow-profile")]
            flow::increment(Counter::HostPublicationViewsScanned);
            let pages = tables
                .resolved_user_pages(view)
                .map_err(|e| format!("USER authority: {e:?}"))?;
            #[cfg(feature = "mmu-flow-profile")]
            flow::increment_by(Counter::HostPublicationPagesScanned, pages.len() as u64);
            let writes = WriteDirectory::prepare(
                tables,
                previous.and_then(|old| {
                    old.user_writes
                        .get(&view)
                        .map(|writes| (&old.snapshot, writes.as_ref()))
                }),
                Some(view),
                pages
                    .into_iter()
                    .filter(|page| page.perm & PAGE_W != 0)
                    .map(|page| (page.virtual_page, page.backend_page)),
                #[cfg(feature = "mmu-flow-profile")]
                &mut write_profile,
            )?;
            user_writes.insert(view, Arc::new(writes));
        }
        #[cfg(feature = "mmu-flow-profile")]
        let mut snapshot_profile = flow::begin(Phase::HostPublicationSnapshot);
        let snapshot = tables.clone();
        #[cfg(feature = "mmu-flow-profile")]
        {
            flow::increment(Counter::HostPublicationSnapshots);
            snapshot_profile.finish(true);
            drop(snapshot_profile);
        }
        let seal = Arc::new(Seal {
            id,
            valid: AtomicBool::new(true),
        });
        tables.host_publication = TableBinding(Some(Arc::clone(&seal)));
        #[cfg(feature = "mmu-flow-profile")]
        preparation.finish(true);
        Ok(Self {
            seal,
            engine_id: 0,
            authorization_revision,
            canonical_generation,
            snapshot,
            kernel_writes: Arc::new(kernel_writes),
            user_writes,
        })
    }

    pub(crate) fn id(&self) -> u64 {
        self.seal.id
    }
    pub(crate) fn valid(&self) -> bool {
        self.seal.valid.load(Ordering::Acquire)
    }
    pub(crate) fn invalidate(&self) {
        self.seal.valid.store(false, Ordering::Release);
    }
    pub(crate) fn matches(&self, tables: &MemoryViewTable) -> bool {
        tables.host_publication.matches(&self.seal)
            && tables.access_revision() == self.authorization_revision
    }

    fn denied(
        &self,
        context: HostAccessContext,
        address: u32,
        width: u32,
        kind: AccessKind,
    ) -> bool {
        let result = match context {
            HostAccessContext::User { view_id, .. } => self
                .snapshot
                .translate_user_one(view_id, address, width, kind),
            HostAccessContext::Kernel { .. } if kind == AccessKind::Execute => {
                self.snapshot.translate_kernel_code_one(address, width)
            }
            HostAccessContext::Kernel { .. } => {
                self.snapshot.translate_kernel_one(address, width, kind)
            }
        };
        result.is_err()
    }
}

fn detected(
    class: AccessFaultClass,
    request: AccessRequest,
    detail: impl Into<String>,
) -> AccessFault {
    #[cfg(feature = "host-mmu-diagnostics")]
    match class {
        AccessFaultClass::GuestAccess => diagnostics::guest_access_fault(),
        AccessFaultClass::KernelFault => diagnostics::kernel_fault(),
        AccessFaultClass::HostFault => diagnostics::host_fault(),
    }
    AccessFault::Detected(DetectedAccessFault {
        class,
        request,
        recovered: None,
        detail: detail.into(),
    })
}

/// Shared Rust borrows hold the snapshot/evidence/owner alive; the enclosing
/// with_mapping_fault_context additionally excludes every OS mapping change.
struct AccessLease<'a> {
    runtime: &'a HostMmuRuntime,
    publication: &'a PublishedAccessContext,
    window: &'a PublishedWindow,
    context: HostAccessContext,
    request: AccessRequest,
    fault_context: MappingFaultContext,
}

/// A compact D/F window may reject an address before touching Host memory. Only
/// an exact, locally reproduced geometry rejection is eligible for logical
/// fault classification, with the same signal-session admission that the
/// guarded shim would have required. The callers must additionally prove live
/// authority and a matching denial in the frozen permission snapshot.
#[cold]
fn compact_window_range_rejection(
    window: ScalarWindowBinding,
    address: u32,
    width: usize,
    kind: AccessKind,
    scoped: bool,
    error: &std::io::Error,
) -> bool {
    let Some(outside) = error
        .get_ref()
        .and_then(|error| error.downcast_ref::<WindowAddressOutside>())
    else {
        return false;
    };
    let exact_rejection = window
        .host_address(address, width)
        .err()
        .is_some_and(|expected| {
            expected
                .get_ref()
                .and_then(|error| error.downcast_ref::<WindowAddressOutside>())
                == Some(outside)
        });
    if !exact_rejection {
        return false;
    }
    let scoped_window = if scoped {
        let Ok(range) = window.host_range() else {
            return false;
        };
        Some(range)
    } else {
        None
    };
    let mapping_kind = match kind {
        AccessKind::Read => MappingAccessKind::DataRead,
        AccessKind::Write => MappingAccessKind::DataWrite,
        AccessKind::Execute => MappingAccessKind::InstructionFetch,
    };
    super::platform::validate_rejected_access_session(scoped_window, mapping_kind).is_ok()
}

/// Immutable identity owned once by the enclosing execution-segment slot.
///
/// This value-only capability never carries a Rust reference into the runtime,
/// tables, alias vector or canonical store. The enclosing scope retains the
/// mapping read lease and static D/F envelope. Each scalar keeps its semantic
/// attribution on the Rust stack and invokes only the fixed platform shim.
///
/// This type is intentionally not `Clone`: fetch/load/store borrow it from the
/// slot so the three lifetime-carrying `Arc`s below are never reference-counted
/// on the per-scalar hot path.
#[derive(Debug)]
pub(crate) struct InstructionAccessBinding {
    context: HostAccessContext,
    /// Trusted slot base selected from the same immutable publication snapshot
    /// as the USER D/F windows. `None` covers Kernel and malformed legacy
    /// contexts, which keep the general CallGate CFI lookup.
    user_slot_base: Option<u32>,
    /// The exact publication authorized when this lexical instruction scope
    /// began. It is an owning, atomic liveness capability, not a reference to
    /// mutable runtime tables. Mapping mutation and quarantine invalidate this
    /// seal before any old alias can be reused.
    seal: Arc<Seal>,
    engine_id: u64,
    authorization_revision: u64,
    data_window: ScalarWindowBinding,
    fetch_window: ScalarWindowBinding,
    /// Immutable candidate-time directory selected together with the View.
    /// It remains owned by the publication; the scope only owns a reference
    /// counted handle and never a raw WriteTarget pointer.
    write_directory: Arc<WriteDirectory>,
    mapping_barrier: Arc<super::platform::MappingBarrier>,
}

/// Value-only identity for decoded Host instructions. Cache entries are facts
/// only; the live lexical scope remains the authority for execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HostInstructionCacheIdentity {
    pub(crate) engine_id: u64,
    pub(crate) publication_id: u64,
    pub(crate) authorization_revision: u64,
    pub(crate) canonical_generation: u64,
    pub(crate) kernel_mode: bool,
    pub(crate) view_id: u32,
    pub(crate) execution_epoch: u64,
}

impl InstructionAccessBinding {
    #[inline(always)]
    pub(crate) fn cache_identity(&self) -> HostInstructionCacheIdentity {
        let (kernel_mode, view_id, execution_epoch) = match self.context {
            HostAccessContext::Kernel {
                active_view_id,
                active_view_epoch,
                ..
            } => (true, active_view_id, active_view_epoch),
            HostAccessContext::User {
                view_id,
                execution_epoch,
                ..
            } => (false, view_id, execution_epoch),
        };
        HostInstructionCacheIdentity {
            engine_id: self.engine_id,
            publication_id: self.seal.id,
            authorization_revision: self.authorization_revision,
            canonical_generation: self.context.canonical_generation(),
            kernel_mode,
            view_id,
            execution_epoch,
        }
    }
    /// Recheck only the mutable liveness facts of a binding whose enclosing
    /// instruction scope still owns the mapping read lease.  Scope entry
    /// already proved the publication, table, canonical generation and window
    /// identities; repeating those lookups for every ordinary instruction
    /// would not strengthen that proof.
    #[inline(always)]
    pub(crate) fn is_live_for_bound_execution(&self, runtime: &HostMmuRuntime) -> bool {
        runtime.is_active_for_bound_access() && self.seal.valid.load(Ordering::Acquire)
    }

    pub(crate) fn mapping_barrier(&self) -> &Arc<super::platform::MappingBarrier> {
        &self.mapping_barrier
    }

    #[cfg(test)]
    pub(crate) fn data_window_range(&self) -> std::io::Result<(usize, usize)> {
        self.data_window.host_range()
    }

    pub(crate) fn fetch_window_range(&self) -> std::io::Result<(usize, usize)> {
        self.fetch_window.host_range()
    }

    pub(super) fn scalar_window_bindings(&self) -> (ScalarWindowBinding, ScalarWindowBinding) {
        (self.data_window, self.fetch_window)
    }

    #[inline(always)]
    pub(super) fn user_slot_base(&self) -> Option<u32> {
        self.user_slot_base
    }

    pub(crate) fn context_at(&self, source_pc: u32) -> HostAccessContext {
        self.context.with_source_pc(source_pc)
    }

    pub(crate) fn matches_execution_context(&self, kernel_mode: bool, view_id: u32) -> bool {
        match self.context {
            HostAccessContext::Kernel { active_view_id, .. } => {
                kernel_mode && active_view_id == view_id
            }
            HostAccessContext::User {
                view_id: bound_view_id,
                ..
            } => !kernel_mode && bound_view_id == view_id,
        }
    }

    /// Return the immutable mode/view identity captured together with this
    /// binding.  The enclosing lexical scope retains this pair so the HostLoop
    /// can reject an in-place USER -> KERNEL transition without re-borrowing
    /// the publication binding or repeating its full validation per instruction.
    #[inline(always)]
    pub(crate) fn execution_context_identity(&self) -> (bool, u32) {
        match self.context {
            HostAccessContext::Kernel { active_view_id, .. } => (true, active_view_id),
            HostAccessContext::User { view_id, .. } => (false, view_id),
        }
    }

    fn window(&self, kind: AccessKind) -> ScalarWindowBinding {
        if kind == AccessKind::Execute {
            self.fetch_window
        } else {
            self.data_window
        }
    }

    #[inline]
    fn prepare(
        &self,
        runtime: &HostMmuRuntime,
        address: u32,
        width: usize,
        kind: AccessKind,
        source_pc: u32,
    ) -> AccessOutcome<ScalarWindowBinding> {
        // Scope entry checked publication/table/canonical identity and holds
        // the mapping read lease. A scalar access must still fail closed if
        // that scope was invalidated or its runtime left HostActive, but it
        // need not re-read the current publication and repeat immutable
        // identity comparisons. Dynamic address/width/kind validation stays on
        // this Rust stack; raw-fault classification and successful-store
        // evidence remain deliberately per-access.
        if !self.is_live_for_bound_execution(runtime) {
            runtime.quarantine();
            return Err(self.scalar_fault(
                address,
                width,
                kind,
                source_pc,
                AccessFaultClass::HostFault,
                "Host runtime quarantined: stale scoped publication or generation",
            ));
        }
        self.prepare_after_instruction_proof(address, width, kind, source_pc)
    }

    /// Prepare a D-window scalar after the executor consumed the exact
    /// instruction's bound-fetch proof. The lexical execution guard has
    /// already established runtime/seal liveness; address, alignment, kind and
    /// fault attribution remain per access.
    #[inline]
    fn prepare_after_instruction_proof(
        &self,
        address: u32,
        width: usize,
        kind: AccessKind,
        source_pc: u32,
    ) -> AccessOutcome<ScalarWindowBinding> {
        let window = self.window(kind);
        if !matches!(width, 1 | 2 | 4)
            || address as usize % width != 0
            || u64::from(address) + width as u64 > (1u64 << 32)
        {
            return Err(self.scalar_fault(
                address,
                width,
                kind,
                source_pc,
                if matches!(self.context, HostAccessContext::User { .. }) {
                    AccessFaultClass::GuestAccess
                } else {
                    AccessFaultClass::KernelFault
                },
                "unaligned or invalid RV32 scalar access",
            ));
        }
        Ok(window)
    }

    /// Scoped LOAD/STORE already owns the exact D window through its guard.
    /// Validate the scalar without returning an unused window or carrying a
    /// dynamic width/result union across an out-of-line call on success.
    #[inline(always)]
    fn check_scoped_scalar_shape<const N: usize>(
        &self,
        address: u32,
        kind: AccessKind,
        source_pc: u32,
    ) -> AccessOutcome<()> {
        #[cfg(feature = "mmu-flow-profile")]
        super::super::mmu_flow_profile::increment(
            super::super::mmu_flow_profile::Counter::HostScopedShapeChecks,
        );
        if !matches!(N, 1 | 2 | 4)
            || address as usize % N != 0
            || u64::from(address) + N as u64 > (1u64 << 32)
        {
            #[cfg(feature = "mmu-flow-profile")]
            super::super::mmu_flow_profile::increment(
                super::super::mmu_flow_profile::Counter::HostScopedShapeFaults,
            );
            return Err(self.scalar_fault(
                address,
                N,
                kind,
                source_pc,
                if matches!(self.context, HostAccessContext::User { .. }) {
                    AccessFaultClass::GuestAccess
                } else {
                    AccessFaultClass::KernelFault
                },
                "unaligned or invalid RV32 scalar access",
            ));
        }
        Ok(())
    }

    #[inline(always)]
    fn access_from_prepared<const N: usize>(
        &self,
        prepared: &super::PreparedHostDataScalar<'_, '_, N>,
        kind: AccessKind,
    ) -> BoundScalarAccess<'_> {
        debug_assert_eq!(prepared.is_write(), kind == AccessKind::Write);
        BoundScalarAccess {
            binding: self,
            window: self.window(kind),
            address: prepared.guest_address(),
            width: N as u32,
            kind,
            source_pc: prepared.source_pc(),
        }
    }

    /// Materialize the full diagnostic identity only after a scalar has
    /// failed.  The ordinary success path needs the address, width, kind and
    /// bound window, but never consumes this comparatively large object.
    #[cold]
    #[inline(never)]
    fn scalar_request(
        &self,
        address: u32,
        width: usize,
        kind: AccessKind,
        source_pc: u32,
    ) -> AccessRequest {
        let context = self.context_at(source_pc);
        let (view_id, view_epoch) = match context {
            HostAccessContext::Kernel {
                active_view_id,
                active_view_epoch,
                ..
            } => (active_view_id, active_view_epoch),
            HostAccessContext::User {
                view_id,
                execution_epoch,
                ..
            } => (view_id, execution_epoch),
        };
        AccessRequest {
            user: matches!(context, HostAccessContext::User { .. }),
            kind,
            guest_address: address,
            width: width as u32,
            source_pc,
            target_pc: (kind == AccessKind::Execute).then_some(address),
            publication_id: context.publication_id(),
            engine_id: self.engine_id,
            authorization_revision: self.authorization_revision,
            canonical_generation: context.canonical_generation(),
            view_id,
            view_epoch,
            window_id: self.window(kind).window_id(),
            evidence_version: context.publication_id(),
        }
    }

    #[cold]
    #[inline(never)]
    fn scalar_fault(
        &self,
        address: u32,
        width: usize,
        kind: AccessKind,
        source_pc: u32,
        class: AccessFaultClass,
        detail: &'static str,
    ) -> AccessFault {
        detected(
            class,
            self.scalar_request(address, width, kind, source_pc),
            detail,
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test(context: HostAccessContext) -> Self {
        Self {
            context,
            user_slot_base: None,
            seal: Arc::new(Seal {
                id: 0,
                valid: AtomicBool::new(true),
            }),
            engine_id: 1,
            authorization_revision: 1,
            data_window: ScalarWindowBinding::for_test(0x1000),
            fetch_window: ScalarWindowBinding::for_test(0x2000),
            write_directory: Arc::new(WriteDirectory::new()),
            mapping_barrier: super::platform::new_mapping_barrier(),
        }
    }
}

/// Capture both D and F window geometries only after validating the live
/// publication.  The value can be retained solely by the lexical interpreter
/// scope; mapping mutation requires that scope to have been dropped first.
pub(crate) fn bind_instruction_access(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    context: HostAccessContext,
) -> AccessOutcome<InstructionAccessBinding> {
    let request = AccessRequest {
        user: matches!(context, HostAccessContext::User { .. }),
        kind: AccessKind::Execute,
        guest_address: context.source_pc(),
        width: 4,
        source_pc: context.source_pc(),
        target_pc: Some(context.source_pc()),
        publication_id: context.publication_id(),
        engine_id: 0,
        authorization_revision: 0,
        canonical_generation: context.canonical_generation(),
        view_id: 0,
        view_epoch: 0,
        window_id: 0,
        evidence_version: context.publication_id(),
    };
    let fail = |detail: &str| {
        runtime.quarantine();
        detected(AccessFaultClass::HostFault, request, detail)
    };
    let publication = runtime
        .publication()
        .ok_or_else(|| fail("Host has no publication capability for instruction scope"))?;
    if !publication.matches(tables)
        || runtime.is_poisoned()
        || !publication.valid()
        || publication.id() != context.publication_id()
        || publication.canonical_generation != context.canonical_generation()
        || runtime.canonical().generation() != context.canonical_generation()
    {
        return Err(fail(
            "Host runtime quarantined: stale authorization at instruction scope entry",
        ));
    }
    let user_slot_base = match context {
        HostAccessContext::User { view_id, .. } => publication
            .snapshot
            .resolve_view(view_id)
            .filter(|view| view.is_user_view())
            .map(|view| view.slot_base),
        HostAccessContext::Kernel { .. } => None,
    };
    let (data, fetch, write_directory) = match context {
        HostAccessContext::Kernel { .. } => runtime.kernel_windows().map(|windows| {
            (
                windows.execution_window(false).scalar_binding(),
                windows.execution_window(true).scalar_binding(),
                Arc::clone(&publication.kernel_writes),
            )
        }),
        HostAccessContext::User {
            view_id,
            execution_epoch,
            ..
        } => runtime
            .user_windows(view_id)
            .filter(|windows| windows.execution_epoch() == execution_epoch)
            .and_then(|windows| {
                publication.user_writes.get(&view_id).map(|directory| {
                    (
                        windows.execution_window(false).scalar_binding(),
                        windows.execution_window(true).scalar_binding(),
                        Arc::clone(directory),
                    )
                })
            }),
    }
    .ok_or_else(|| fail("missing/stale published D/F window at instruction scope entry"))?;
    Ok(InstructionAccessBinding {
        context,
        user_slot_base,
        seal: Arc::clone(&publication.seal),
        engine_id: publication.engine_id,
        authorization_revision: publication.authorization_revision,
        data_window: data,
        fetch_window: fetch,
        write_directory,
        mapping_barrier: Arc::clone(runtime.mapping_barrier()),
    })
}

struct BoundScalarAccess<'a> {
    binding: &'a InstructionAccessBinding,
    window: ScalarWindowBinding,
    address: u32,
    width: u32,
    kind: AccessKind,
    source_pc: u32,
}

// Only failure classification needs this descriptor. Constructing it before
// the guarded access forces its fields onto the successful scalar stack.
// The binding is immutable and still borrowed here, so selecting its D/F
// geometry again produces exactly the window validated before the access.
#[cold]
#[inline(never)]
fn classify_bound_scalar<const N: usize>(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    binding: &InstructionAccessBinding,
    address: u32,
    kind: AccessKind,
    source_pc: u32,
    error: std::io::Error,
) -> AccessFault {
    BoundScalarAccess {
        binding,
        window: binding.window(kind),
        address,
        width: N as u32,
        kind,
        source_pc,
    }
    .classify(runtime, tables, error)
}

impl BoundScalarAccess<'_> {
    #[cold]
    #[inline(never)]
    fn request(&self) -> AccessRequest {
        self.binding
            .scalar_request(self.address, self.width as usize, self.kind, self.source_pc)
    }

    #[cold]
    #[inline(never)]
    fn classify(
        &self,
        runtime: &HostMmuRuntime,
        tables: &MemoryViewTable,
        error: std::io::Error,
    ) -> AccessFault {
        let scene = error
            .get_ref()
            .and_then(|error| error.downcast_ref::<RawMappingFault>());
        let expected_address = self.window.host_address(self.address, self.width as usize).ok();
        let protection = scene.is_some_and(|scene| {
            scene.signal == libc::SIGSEGV
                && scene.si_code == 2
                && scene.fault_pc != 0
                && scene.recovery_pc != 0
                && scene.access_address == expected_address.unwrap_or(usize::MAX)
                && scene.fault_site.width() == self.width as usize
                && scene.fault_site.is_write() == (self.kind == AccessKind::Write)
                && scene
                    .access_address
                    .checked_add(scene.fault_site.width())
                    .is_some_and(|end| (scene.access_address..end).contains(&scene.fault_address))
        });
        let context = self.binding.context_at(self.source_pc);
        let publication = runtime.publication();
        let outside = compact_window_range_rejection(
            self.window,
            self.address,
            self.width as usize,
            self.kind,
            true,
            &error,
        );
        let class = if (protection || outside)
            && publication.is_some_and(|publication| {
                publication.valid()
                    && publication.matches(tables)
                    && !runtime.is_poisoned()
                    && self.binding.is_live_for_bound_execution(runtime)
                    && publication.denied(context, self.address, self.width, self.kind)
            }) {
            if matches!(context, HostAccessContext::User { .. }) {
                AccessFaultClass::GuestAccess
            } else {
                AccessFaultClass::KernelFault
            }
        } else {
            AccessFaultClass::HostFault
        };
        if class != AccessFaultClass::GuestAccess {
            runtime.quarantine();
        }
        let request = self.request();
        #[cfg(feature = "host-mmu-diagnostics")]
        match class {
            AccessFaultClass::GuestAccess => diagnostics::guest_access_fault(),
            AccessFaultClass::KernelFault => diagnostics::kernel_fault(),
            AccessFaultClass::HostFault => diagnostics::host_fault(),
        }
        AccessFault::Detected(DetectedAccessFault {
            class,
            request,
            recovered: scene.map(|scene| crate::core::memory_access::RecoveredAccess {
                signal: scene.signal,
                si_code: scene.si_code,
                host_address: scene.fault_address,
                host_pc: scene.fault_pc,
                recovery_pc: scene.recovery_pc,
                // Static bound-scalar recovery deliberately has no per-access
                // sequence; zero distinguishes it from the retained dynamic
                // maintenance-copy recovery record.
                sequence: 0,
            }),
            detail: format!("Host scoped direct-window access: {error}"),
        })
    }
}

/// A short-lived, already-bound F-window lease for one ordinary instruction
/// segment.  It deliberately owns neither a mapping lock nor a signal access
/// record: the caller must retain `HostInstructionAccessScope` for its whole
/// lifetime, while every cache miss still installs an exact `ArmedAccess`.
///
/// The optional word cache is intentionally narrower than a general code
/// cache.  It is enabled only for the Kernel F window, which is built solely
/// from immutable, unprojected kernel-code pages.  It is dropped with the
/// bounded instruction scope, before every HCALL, mapping mutation, callback,
/// or fault-recovery path.  Consequently a cache hit can never outlive the
/// publication/mapping exclusion that made its source bytes valid.
pub(crate) struct FetchBatchLease {
    publication_id: u64,
    engine_id: u64,
    authorization_revision: u64,
    window_id: usize,
    context: HostAccessContext,
    cached_kernel_word: Cell<Option<(u32, [u8; 4])>>,
}

impl FetchBatchLease {
    pub(crate) fn acquire(
        runtime: &HostMmuRuntime,
        tables: &MemoryViewTable,
        context: HostAccessContext,
        first_pc: u32,
    ) -> AccessOutcome<Self> {
        // Reuse the complete publication/window/generation validation used by
        // the ordinary scalar path before binding any fast lease.
        let lease =
            AccessLease::acquire(runtime, tables, context, first_pc, 4, AccessKind::Execute)?;
        #[cfg(feature = "host-mmu-diagnostics")]
        diagnostics::fetch_batch_lease();
        Ok(Self {
            publication_id: lease.publication.id(),
            engine_id: lease.publication.engine_id,
            authorization_revision: lease.publication.authorization_revision,
            window_id: lease.window.window_id(),
            context: lease.context,
            cached_kernel_word: Cell::new(None),
        })
    }

    /// Return whether this bounded fetch batch still belongs to the current
    /// execution identity.  A USER fault may enter the Kernel without first
    /// executing a SYSTEM instruction; that transition must not reuse the
    /// USER F-window for the first Kernel instruction.  The caller already
    /// performs the PC/range preflight separately, so this deliberately checks
    /// only the immutable mode/view identity captured when the batch began.
    #[inline(always)]
    pub(crate) fn matches_execution_context(&self, kernel_mode: bool, view_id: u32) -> bool {
        match self.context {
            HostAccessContext::Kernel { active_view_id, .. } => {
                kernel_mode && active_view_id == view_id
            }
            HostAccessContext::User {
                view_id: batch_view_id,
                ..
            } => !kernel_mode && batch_view_id == view_id,
        }
    }

    /// Fetch under the bound F window.  Dynamic source-PC attribution and the
    /// exact per-access fault context remain fresh for every cache miss.
    pub(crate) fn fetch(
        &self,
        runtime: &HostMmuRuntime,
        tables: &MemoryViewTable,
        guest_pc: u32,
        source_pc: u32,
    ) -> AccessOutcome<[u8; 4]> {
        if let HostAccessContext::Kernel { .. } = self.context
            && let Some((cached_pc, bytes)) = self.cached_kernel_word.get()
            && cached_pc == guest_pc
        {
            #[cfg(feature = "host-mmu-diagnostics")]
            diagnostics::fetch_batch_cache(true);
            self.validate_live(runtime, tables, guest_pc, source_pc)?;
            return Ok(bytes);
        }
        #[cfg(feature = "host-mmu-diagnostics")]
        if matches!(self.context, HostAccessContext::Kernel { .. }) {
            diagnostics::fetch_batch_cache(false);
        }

        let lease = self.dynamic_lease(runtime, tables, guest_pc, source_pc)?;
        let bytes = super::platform::with_mapping_fault_context_for(
            lease.fault_context,
            runtime.mapping_barrier(),
            || {
                lease
                    .window
                    .direct_read(guest_pc)
                    .map_err(|error| lease.classify(error))
            },
        )
        .map_err(|error| lease.classify(error))??;

        // A Kernel F window is constructed only from immutable kernel code.
        // USER execution may share the same bounded batch lease but is never
        // eligible for byte caching because its backing can be changed by a
        // distinct authority outside the interpreter's current control flow.
        if matches!(self.context, HostAccessContext::Kernel { .. }) {
            self.cached_kernel_word.set(Some((guest_pc, bytes)));
        }
        Ok(bytes)
    }

    fn validate_live(
        &self,
        runtime: &HostMmuRuntime,
        tables: &MemoryViewTable,
        address: u32,
        source_pc: u32,
    ) -> AccessOutcome<()> {
        let _ = self.dynamic_lease(runtime, tables, address, source_pc)?;
        Ok(())
    }

    fn dynamic_lease<'a>(
        &self,
        runtime: &'a HostMmuRuntime,
        tables: &'a MemoryViewTable,
        address: u32,
        source_pc: u32,
    ) -> AccessOutcome<AccessLease<'a>> {
        #[cfg(feature = "host-mmu-diagnostics")]
        diagnostics::fetch_batch_validation();
        let context = self.context.with_source_pc(source_pc);
        let publication = runtime.publication().ok_or_else(|| {
            runtime.quarantine();
            detected(
                AccessFaultClass::HostFault,
                AccessRequest {
                    user: matches!(context, HostAccessContext::User { .. }),
                    kind: AccessKind::Execute,
                    guest_address: address,
                    width: 4,
                    source_pc,
                    target_pc: Some(address),
                    publication_id: self.publication_id,
                    engine_id: self.engine_id,
                    authorization_revision: self.authorization_revision,
                    canonical_generation: context.canonical_generation(),
                    view_id: 0,
                    view_epoch: 0,
                    window_id: self.window_id,
                    evidence_version: self.publication_id,
                },
                "Host runtime lost its fetch batch publication",
            )
        })?;
        let window = match context {
            HostAccessContext::Kernel { .. } => {
                runtime.kernel_windows().map(|w| w.execution_window(true))
            }
            HostAccessContext::User {
                view_id,
                execution_epoch,
                ..
            } => runtime
                .user_windows(view_id)
                .filter(|w| w.execution_epoch() == execution_epoch)
                .map(|w| w.execution_window(true)),
        }
        .ok_or_else(|| {
            runtime.quarantine();
            detected(
                AccessFaultClass::HostFault,
                AccessRequest {
                    user: matches!(context, HostAccessContext::User { .. }),
                    kind: AccessKind::Execute,
                    guest_address: address,
                    width: 4,
                    source_pc,
                    target_pc: Some(address),
                    publication_id: self.publication_id,
                    engine_id: self.engine_id,
                    authorization_revision: self.authorization_revision,
                    canonical_generation: context.canonical_generation(),
                    view_id: 0,
                    view_epoch: 0,
                    window_id: self.window_id,
                    evidence_version: self.publication_id,
                },
                "Host runtime lost its fetch batch F window",
            )
        })?;
        let mut request = AccessRequest {
            user: matches!(context, HostAccessContext::User { .. }),
            kind: AccessKind::Execute,
            guest_address: address,
            width: 4,
            source_pc: context.source_pc(),
            target_pc: Some(address),
            publication_id: publication.id(),
            engine_id: publication.engine_id,
            authorization_revision: publication.authorization_revision,
            canonical_generation: context.canonical_generation(),
            view_id: 0,
            view_epoch: 0,
            window_id: window.window_id(),
            evidence_version: publication.id(),
        };
        let fail = |request, detail: &str| {
            runtime.quarantine();
            detected(AccessFaultClass::HostFault, request, detail)
        };
        if publication.id() != self.publication_id
            || publication.engine_id != self.engine_id
            || publication.authorization_revision != self.authorization_revision
            || window.window_id() != self.window_id
            || !publication.valid()
            || !publication.matches(tables)
            || runtime.is_poisoned()
            || runtime.canonical().generation() != context.canonical_generation()
        {
            return Err(fail(
                request,
                "Host runtime quarantined: stale fetch batch publication or generation",
            ));
        }
        if address & 3 != 0 {
            return Err(detected(
                if request.user {
                    AccessFaultClass::GuestAccess
                } else {
                    AccessFaultClass::KernelFault
                },
                request,
                "unaligned or invalid RV32 instruction fetch",
            ));
        }
        let mut fault_context =
            context.mapping_fault_context(MappingAccessKind::InstructionFetch, address, 4)?;
        fault_context.publication_id = publication.id();
        fault_context.window_id = window.window_id();
        request.view_id = fault_context.view_id;
        request.view_epoch = fault_context.view_epoch;
        Ok(AccessLease {
            runtime,
            publication,
            window,
            context,
            request,
            fault_context,
        })
    }

    #[cfg(test)]
    fn cached_kernel_word_for_test(&self) -> Option<(u32, [u8; 4])> {
        self.cached_kernel_word.get()
    }
}

impl<'a> AccessLease<'a> {
    fn acquire(
        runtime: &'a HostMmuRuntime,
        tables: &'a MemoryViewTable,
        context: HostAccessContext,
        address: u32,
        width: usize,
        kind: AccessKind,
    ) -> AccessOutcome<Self> {
        #[cfg(feature = "host-mmu-diagnostics")]
        diagnostics::publication_acquire();
        let mut request = AccessRequest {
            user: matches!(context, HostAccessContext::User { .. }),
            kind,
            guest_address: address,
            width: width as u32,
            source_pc: context.source_pc(),
            target_pc: (kind == AccessKind::Execute).then_some(address),
            publication_id: 0,
            engine_id: 0,
            authorization_revision: 0,
            canonical_generation: context.canonical_generation(),
            view_id: 0,
            view_epoch: 0,
            window_id: 0,
            evidence_version: 0,
        };
        let fail = |request, detail: &str| {
            runtime.quarantine();
            detected(AccessFaultClass::HostFault, request, detail)
        };
        let publication = runtime
            .publication()
            .ok_or_else(|| fail(request, "Host has no publication capability"))?;
        request.publication_id = publication.id();
        request.engine_id = publication.engine_id;
        request.authorization_revision = publication.authorization_revision;
        request.evidence_version = publication.id();
        if !publication.matches(tables)
            || runtime.is_poisoned()
            || context.publication_id() != publication.id()
            || publication.canonical_generation != context.canonical_generation()
        {
            return Err(fail(
                request,
                "Host runtime quarantined: stale/edited authorization publication",
            ));
        }
        if !matches!(width, 1 | 2 | 4)
            || address as usize % width != 0
            || u64::from(address) + width as u64 > (1u64 << 32)
        {
            return Err(detected(
                if request.user {
                    AccessFaultClass::GuestAccess
                } else {
                    AccessFaultClass::KernelFault
                },
                request,
                "unaligned or invalid RV32 scalar access",
            ));
        }
        let fetch = kind == AccessKind::Execute;
        let window = match context {
            HostAccessContext::Kernel { .. } => {
                runtime.kernel_windows().map(|w| w.execution_window(fetch))
            }
            HostAccessContext::User {
                view_id,
                execution_epoch,
                ..
            } => runtime
                .user_windows(view_id)
                .filter(|w| w.execution_epoch() == execution_epoch)
                .map(|w| w.execution_window(fetch)),
        }
        .ok_or_else(|| fail(request, "missing/stale published D/F window"))?;
        let mut fault_context = context.mapping_fault_context(
            match kind {
                AccessKind::Read => MappingAccessKind::DataRead,
                AccessKind::Write => MappingAccessKind::DataWrite,
                AccessKind::Execute => MappingAccessKind::InstructionFetch,
            },
            address,
            width,
        )?;
        fault_context.publication_id = publication.id();
        fault_context.window_id = window.window_id();
        request.window_id = window.window_id();
        request.view_id = fault_context.view_id;
        request.view_epoch = fault_context.view_epoch;
        Ok(Self {
            runtime,
            publication,
            window,
            context,
            request,
            fault_context,
        })
    }

    fn classify(&self, error: std::io::Error) -> AccessFault {
        let scene = error
            .get_ref()
            .and_then(|e| e.downcast_ref::<RecoveredHostFault>());
        // A registered SEGV_ACCERR or an exact compact-window range rejection can
        // represent a Guest denial. SIGBUS, MAPERR, lost TLS and unrelated
        // errors remain HostFault; neither route invents recovered OS evidence.
        let window = self.window.scalar_binding();
        let expected_address = window
            .host_address(self.request.guest_address, self.request.width as usize)
            .ok();
        let protection = scene.is_some_and(|s| {
            s.signal == libc::SIGSEGV
                && s.si_code == 2
                && s.sequence != 0
                && s.fault_pc != 0
                && s.recovery_pc != 0
                && s.context == Some(self.fault_context)
                && Some(s.access_start) == expected_address
                && s.access_end == s.access_start + self.request.width as usize
                && (s.access_start..s.access_end).contains(&s.fault_address)
        });
        let outside = compact_window_range_rejection(
            window,
            self.request.guest_address,
            self.request.width as usize,
            self.request.kind,
            false,
            &error,
        );
        let class = if (protection || outside)
            && self.publication.valid()
            && !self.runtime.is_poisoned()
            && self.publication.denied(
                self.context,
                self.request.guest_address,
                self.request.width,
                self.request.kind,
            ) {
            if self.request.user {
                AccessFaultClass::GuestAccess
            } else {
                AccessFaultClass::KernelFault
            }
        } else {
            AccessFaultClass::HostFault
        };
        if class != AccessFaultClass::GuestAccess {
            self.runtime.quarantine();
        }
        #[cfg(feature = "host-mmu-diagnostics")]
        match class {
            AccessFaultClass::GuestAccess => diagnostics::guest_access_fault(),
            AccessFaultClass::KernelFault => diagnostics::kernel_fault(),
            AccessFaultClass::HostFault => diagnostics::host_fault(),
        }
        AccessFault::Detected(DetectedAccessFault {
            class,
            request: self.request,
            recovered: scene.map(|s| crate::core::memory_access::RecoveredAccess {
                signal: s.signal,
                si_code: s.si_code,
                host_address: s.fault_address,
                host_pc: s.fault_pc,
                recovery_pc: s.recovery_pc,
                sequence: s.sequence,
            }),
            detail: format!("Host direct-window access: {error}"),
        })
    }
}

pub(crate) fn read<const N: usize>(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    context: HostAccessContext,
    address: u32,
    fetch: bool,
) -> AccessOutcome<[u8; N]> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::scalar_read(fetch);
    let lease = AccessLease::acquire(
        runtime,
        tables,
        context,
        address,
        N,
        if fetch {
            AccessKind::Execute
        } else {
            AccessKind::Read
        },
    )?;
    super::platform::with_mapping_fault_context_for(
        lease.fault_context,
        runtime.mapping_barrier(),
        || {
            lease
                .window
                .direct_read(address)
                .map_err(|e| lease.classify(e))
        },
    )
    .map_err(|e| lease.classify(e))?
}

/// Read through a scope-bound D/F window.  The binding was fully checked at
/// scope entry; this path retains the cheap live seal/generation check, exact
/// dynamic fault record and guarded shim, but deliberately does not reselect a
/// window or re-walk the mutable table on every successful scalar access.
#[inline(always)]
pub(crate) fn read_bound<const N: usize>(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    binding: &InstructionAccessBinding,
    address: u32,
    fetch: bool,
    source_pc: u32,
) -> AccessOutcome<[u8; N]> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::scalar_read(fetch);
    let kind = if fetch {
        AccessKind::Execute
    } else {
        AccessKind::Read
    };
    let window = binding.prepare(runtime, address, N, kind, source_pc)?;
    window.direct_bound_read(address).map_err(|error| {
        classify_bound_scalar::<N>(runtime, tables, binding, address, kind, source_pc, error)
    })
}

/// Read through the F window retained by the exact lexical Host scope.  H3's
/// bound-window validation remains the source of fault attribution; BB1 uses
/// the scope capability to avoid reconstructing the successful fetch path.
pub(crate) fn read_bound_fetch_in_scope<const N: usize>(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    binding: &InstructionAccessBinding,
    scope: &super::HostInstructionAccessScope,
    slot: &std::rc::Rc<std::cell::RefCell<Option<InstructionAccessBinding>>>,
    address: u32,
    source_pc: u32,
) -> AccessOutcome<[u8; N]> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::scalar_read(true);
    binding.prepare(runtime, address, N, AccessKind::Execute, source_pc)?;
    scope.read_fetch_scalar(slot, address).map_err(|error| {
        classify_bound_scalar::<N>(
            runtime,
            tables,
            binding,
            address,
            AccessKind::Execute,
            source_pc,
            error,
        )
    })
}

/// Read through the bound D window after the executor consumed a successful
/// F-window proof for the same PC. The caller owns the lexical proof marker;
/// this function retains all scalar validation and guarded-fault handling.
pub(crate) fn read_bound_after_instruction_proof<const N: usize>(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    binding: &InstructionAccessBinding,
    address: u32,
    source_pc: u32,
) -> AccessOutcome<[u8; N]> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::scalar_read(false);
    let window =
        binding.prepare_after_instruction_proof(address, N, AccessKind::Read, source_pc)?;
    window.direct_bound_read(address).map_err(|error| {
        classify_bound_scalar::<N>(
            runtime,
            tables,
            binding,
            address,
            AccessKind::Read,
            source_pc,
            error,
        )
    })
}

/// The executor has checked guard/VM/PC identity and retains the lexical
/// mapping lease. Reuse it instead of revalidating the TLS static scope for
/// each scalar. Alignment and the H3 cold fault classifier stay unchanged.
#[inline(always)]
pub(crate) fn read_bound_in_scope<const N: usize>(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    binding: &InstructionAccessBinding,
    guard: &super::BoundHostExecutionGuard<'_>,
    address: u32,
    source_pc: u32,
) -> AccessOutcome<[u8; N]> {
    #[cfg(feature = "mmu-flow-profile")]
    let shape_sample = flow::KernelAccessSpan::new(flow::KernelAccessStage::Shape);
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::scalar_read(false);
    binding.check_scoped_scalar_shape::<N>(address, AccessKind::Read, source_pc)?;
    #[cfg(feature = "mmu-flow-profile")]
    drop(shape_sample);
    guard.read_data_scalar(address).map_err(|error| {
        classify_bound_scalar::<N>(
            runtime,
            tables,
            binding,
            address,
            AccessKind::Read,
            source_pc,
            error,
        )
    })
}

/// Prepare the exact D-window scalar consumed by BB1's USER preflight.  The
/// H3 validator still owns alignment and fault classification, while the
/// guard prevents a prepared address from escaping its instruction scope.
pub(crate) fn prepare_bound_data_scalar<'guard, 'scope, const N: usize>(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    binding: &InstructionAccessBinding,
    guard: &'guard super::BoundHostExecutionGuard<'scope>,
    address: u32,
    write: bool,
    source_pc: u32,
) -> AccessOutcome<super::PreparedHostDataScalar<'guard, 'scope, N>> {
    let kind = if write { AccessKind::Write } else { AccessKind::Read };
    binding.prepare_after_instruction_proof(address, N, kind, source_pc)?;
    guard
        .prepare_data_scalar::<N>(address, source_pc, write)
        .map_err(|error| {
            // A compact D range can fail before the shim. Preserve the exact
            // error and the same authority/session classification as a load
            // or store, including HostFault for a mismatched instruction guard.
            classify_bound_scalar::<N>(
                runtime,
                tables,
                binding,
                address,
                kind,
                source_pc,
                error,
            )
        })
}

/// Consume a scalar prepared by BB1's USER preflight without rebuilding its
/// address, width, or D-window binding.
pub(crate) fn read_bound_prepared<const N: usize>(
    runtime: &HostMmuRuntime,
    tables: &MemoryViewTable,
    binding: &InstructionAccessBinding,
    prepared: super::PreparedHostDataScalar<'_, '_, N>,
) -> AccessOutcome<[u8; N]> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::scalar_read(false);
    let access = binding.access_from_prepared(&prepared, AccessKind::Read);
    prepared
        .read()
        .map_err(|error| access.classify(runtime, tables, error))
}

pub(crate) fn write<const N: usize>(
    runtime: &mut HostMmuRuntime,
    tables: &mut MemoryViewTable,
    context: HostAccessContext,
    address: u32,
    bytes: &[u8; N],
) -> AccessOutcome<()> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::scalar_write();
    let lease = AccessLease::acquire(runtime, tables, context, address, N, AccessKind::Write)?;
    let directory = match context {
        HostAccessContext::Kernel { .. } => &lease.publication.kernel_writes,
        HostAccessContext::User { view_id, .. } => {
            lease.publication.user_writes.get(&view_id).ok_or_else(|| {
                lease.classify(std::io::Error::other("missing USER evidence directory"))
            })?
        }
    };
    let target = directory.target(address);
    super::platform::with_mapping_fault_context_for(
        lease.fault_context,
        runtime.mapping_barrier(),
        || {
            lease
                .window
                .direct_write(address, bytes)
                .map_err(|e| lease.classify(e))?;
            if matches!(target, WriteTarget::Denied) {
                return Err(lease.classify(std::io::Error::other(
                    "write succeeded on a denied evidence placeholder",
                )));
            }
            // No allocation, lookup, authorization, or fallible work after bytes.
            target.commit();
            Ok(())
        },
    )
    .map_err(|e| lease.classify(e))?
}

/// Store through a scope-bound D window and its candidate-time write-evidence
/// directory.  The scope keeps an `Arc` to the immutable directory rather
/// than a raw target pointer, so publication retirement cannot leave a stale
/// pointer behind while the enclosing mapping read lease is still active.
pub(crate) fn write_bound<const N: usize>(
    runtime: &mut HostMmuRuntime,
    tables: &mut MemoryViewTable,
    binding: &InstructionAccessBinding,
    address: u32,
    bytes: &[u8; N],
    source_pc: u32,
) -> AccessOutcome<()> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::scalar_write();
    let window = binding.prepare(runtime, address, N, AccessKind::Write, source_pc)?;
    let target = binding.write_directory.target(address);
    window.direct_bound_write(address, bytes).map_err(|error| {
        classify_bound_scalar::<N>(
            runtime,
            tables,
            binding,
            address,
            AccessKind::Write,
            source_pc,
            error,
        )
    })?;
    if matches!(target, WriteTarget::Denied) {
        return Err(classify_bound_scalar::<N>(
            runtime,
            tables,
            binding,
            address,
            AccessKind::Write,
            source_pc,
            std::io::Error::other("write succeeded on a denied evidence placeholder"),
        ));
    }
    // No allocation, lookup, authorization or fallible work after bytes.
    target.commit();
    Ok(())
}

/// Store through the bound D window after the executor consumed the exact
/// instruction's fetch proof. Write-target evidence and post-store ordering
/// are identical to `write_bound`; only the duplicate liveness Acquire is
/// omitted.
pub(crate) fn write_bound_after_instruction_proof<const N: usize>(
    runtime: &mut HostMmuRuntime,
    tables: &mut MemoryViewTable,
    binding: &InstructionAccessBinding,
    address: u32,
    bytes: &[u8; N],
    source_pc: u32,
) -> AccessOutcome<()> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::scalar_write();
    let window =
        binding.prepare_after_instruction_proof(address, N, AccessKind::Write, source_pc)?;
    let target = binding.write_directory.target(address);
    window.direct_bound_write(address, bytes).map_err(|error| {
        classify_bound_scalar::<N>(
            runtime,
            tables,
            binding,
            address,
            AccessKind::Write,
            source_pc,
            error,
        )
    })?;
    if matches!(target, WriteTarget::Denied) {
        return Err(classify_bound_scalar::<N>(
            runtime,
            tables,
            binding,
            address,
            AccessKind::Write,
            source_pc,
            std::io::Error::other("write succeeded on a denied evidence placeholder"),
        ));
    }
    target.commit();
    Ok(())
}

/// Scoped counterpart of `write_bound_after_instruction_proof`: retain the
/// mapping lease held by the guard. Resolve evidence before the shim, and
/// commit it only after a successful authorized store; faults never retry.
#[inline(always)]
pub(crate) fn write_bound_in_scope<const N: usize>(
    runtime: &mut HostMmuRuntime,
    tables: &mut MemoryViewTable,
    binding: &InstructionAccessBinding,
    guard: &super::BoundHostExecutionGuard<'_>,
    address: u32,
    bytes: &[u8; N],
    source_pc: u32,
) -> AccessOutcome<()> {
    #[cfg(feature = "mmu-flow-profile")]
    let shape_sample = flow::KernelAccessSpan::new(flow::KernelAccessStage::Shape);
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::scalar_write();
    binding.check_scoped_scalar_shape::<N>(address, AccessKind::Write, source_pc)?;
    #[cfg(feature = "mmu-flow-profile")]
    drop(shape_sample);
    #[cfg(feature = "mmu-flow-profile")]
    let target_sample = flow::KernelAccessSpan::new(flow::KernelAccessStage::WriteTarget);
    let target = binding.write_directory.target(address);
    #[cfg(feature = "mmu-flow-profile")]
    drop(target_sample);
    guard.write_data_scalar(address, bytes).map_err(|error| {
        classify_bound_scalar::<N>(
            runtime,
            tables,
            binding,
            address,
            AccessKind::Write,
            source_pc,
            error,
        )
    })?;
    #[cfg(feature = "mmu-flow-profile")]
    let evidence_sample = flow::KernelAccessSpan::new(flow::KernelAccessStage::Evidence);
    if matches!(target, WriteTarget::Denied) {
        return Err(classify_bound_scalar::<N>(
            runtime,
            tables,
            binding,
            address,
            AccessKind::Write,
            source_pc,
            std::io::Error::other("write succeeded on a denied evidence placeholder"),
        ));
    }
    target.commit();
    #[cfg(feature = "mmu-flow-profile")]
    drop(evidence_sample);
    Ok(())
}

/// Store through the scalar prepared by BB1's USER preflight.  Evidence is
/// selected before the shim and committed only after a successful write.
pub(crate) fn write_bound_prepared<const N: usize>(
    runtime: &mut HostMmuRuntime,
    tables: &mut MemoryViewTable,
    binding: &InstructionAccessBinding,
    prepared: super::PreparedHostDataScalar<'_, '_, N>,
    bytes: &[u8; N],
) -> AccessOutcome<()> {
    #[cfg(feature = "host-mmu-diagnostics")]
    diagnostics::scalar_write();
    let access = binding.access_from_prepared(&prepared, AccessKind::Write);
    let target = binding.write_directory.target(prepared.guest_address());
    prepared
        .write(bytes)
        .map_err(|error| access.classify(runtime, tables, error))?;
    if matches!(target, WriteTarget::Denied) {
        return Err(access.classify(
            runtime,
            tables,
            std::io::Error::other("write succeeded on a denied evidence placeholder"),
        ));
    }
    target.commit();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::guest_memory::GuestMemory;
    use crate::core::memory_txn::MemoryTransaction;
    use crate::core::memory_view::{MEMORY_PAGE_SIZE, MemoryBackendConfig};
    use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_U, PAGE_W, PAGE_X};

    const CODE_VA: u32 = 0x2000;
    const USER_DATA_VA: u32 = 0x4000;
    const USER_CODE_VA: u32 = 0x5000;

    #[test]
    fn scoped_scalar_shape_matches_dynamic_validation_and_fault_attribution() {
        fn check<const N: usize>(binding: &InstructionAccessBinding) {
            for kind in [AccessKind::Read, AccessKind::Write] {
                for address in [
                    0,
                    1,
                    2,
                    3,
                    4,
                    0x1fff,
                    0x2000,
                    u32::MAX - 3,
                    u32::MAX - 2,
                    u32::MAX - 1,
                    u32::MAX,
                ] {
                    let expected = binding
                        .prepare_after_instruction_proof(address, N, kind, 0x1234)
                        .map(|_| ());
                    let actual = binding.check_scoped_scalar_shape::<N>(address, kind, 0x1234);
                    // Compare the complete fault, including width, PC, mode,
                    // publication, view epoch and window attribution.
                    assert_eq!(
                        actual, expected,
                        "width={N}, address={address:#x}, kind={kind:?}"
                    );
                }
            }
        }
        for context in [
            HostAccessContext::Kernel {
                publication_id: 7,
                active_view_id: 3,
                active_view_epoch: 11,
                canonical_generation: 5,
                source_guest_pc: 0x1234,
            },
            HostAccessContext::User {
                publication_id: 7,
                view_id: 3,
                execution_epoch: 11,
                canonical_generation: 5,
                source_guest_pc: 0x1234,
            },
        ] {
            let binding = InstructionAccessBinding::for_test(context);
            check::<0>(&binding);
            check::<1>(&binding);
            check::<2>(&binding);
            check::<3>(&binding);
            check::<4>(&binding);
            check::<8>(&binding);
        }
    }

    fn untracked_tables() -> MemoryViewTable {
        let mut tables = MemoryViewTable::new();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 8,
            alloc_base_page: 1,
            alloc_limit_page: 8,
            user_arena_base: USER_DATA_VA,
            slot_span: 0x4000,
            max_slots: 1,
        });
        let (span, _) = tables.alloc_zero_span(2).unwrap();
        tables
            .bind_global(CODE_VA, 2, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        tables
    }

    fn kernel_directory(
        tables: &MemoryViewTable,
        old: Option<(&MemoryViewTable, &WriteDirectory)>,
    ) -> WriteDirectory {
        WriteDirectory::prepare(
            tables,
            old,
            None,
            tables
                .resolved_kernel_pages()
                .unwrap()
                .into_iter()
                .filter(|p| p.perm & PAGE_W != 0)
                .map(|p| (p.virtual_page, p.backend_page)),
            #[cfg(feature = "mmu-flow-profile")]
            &mut flow::WritePublicationProfile::default(),
        )
        .unwrap()
    }

    #[test]
    fn p2_reuses_untracked_leaf_but_mints_new_seal_and_preserves_candidate_isolation() {
        let mut live = untracked_tables();
        let old = PublishedAccessContext::prepare(&mut live, 1, None).unwrap();
        let leaf = old.kernel_writes.0[0].as_ref().unwrap();
        {
            let mut abandoned = live.clone();
            let candidate = PublishedAccessContext::prepare(&mut abandoned, 2, Some(&old)).unwrap();
            assert!(Arc::ptr_eq(
                leaf,
                candidate.kernel_writes.0[0].as_ref().unwrap()
            ));
            assert_ne!(old.id(), candidate.id());
            assert!(!candidate.matches(&live));
        }
        assert!(
            old.matches(&live),
            "dropping a candidate must not revoke the live seal"
        );
        let mut next = live.clone();
        let new = PublishedAccessContext::prepare(&mut next, 2, Some(&old)).unwrap();
        assert!(Arc::ptr_eq(leaf, new.kernel_writes.0[0].as_ref().unwrap()));
        live = next;
        assert!(!old.valid());
        assert!(!old.matches(&live));
        assert!(new.matches(&live));
        new.invalidate();
        assert!(!new.matches(&live));
        assert!(
            !old.valid(),
            "reusing immutable storage must never revive an old seal"
        );

        // A reused leaf, a new tracked leaf and a new untracked leaf share
        // scratch space, but must never inherit each other's target offsets.
        let mut tables = untracked_tables();
        let old_tables = tables.clone();
        let old = kernel_directory(&old_tables, None);
        let tracked_va = 0x0040_7000;
        let untracked_va = 0x0080_9000;
        let (tracked_span, _) = tables.alloc_zero_span(1).unwrap();
        tables
            .bind_global(tracked_va, 1, tracked_span, 0, PAGE_R | PAGE_W)
            .unwrap();
        let tracked_backend = tables.global_binding(tracked_va).unwrap().backend_page;
        tables
            .register_object_watch_pages(17, [tracked_backend])
            .unwrap();
        let shared_span = tables.global_binding(CODE_VA).unwrap().span;
        tables
            .bind_global(untracked_va, 1, shared_span, 1, PAGE_R | PAGE_W)
            .unwrap();
        let candidate = kernel_directory(&tables, Some((&old_tables, &old)));
        assert!(Arc::ptr_eq(
            old.0[0].as_ref().unwrap(),
            candidate.0[0].as_ref().unwrap()
        ));
        assert_eq!(candidate.0[1].as_ref().unwrap().bound_pages, 1);
        assert_eq!(candidate.0[2].as_ref().unwrap().bound_pages, 1);
        assert!(matches!(
            candidate.target(tracked_va),
            WriteTarget::Tracked { .. }
        ));
        assert!(matches!(
            candidate.target(untracked_va),
            WriteTarget::Untracked
        ));
        for address in [0x0040_2000, 0x0040_3000, 0x0080_2000, 0x0080_7000] {
            assert!(matches!(candidate.target(address), WriteTarget::Denied));
        }
        let WriteTarget::Tracked { word, mask } = candidate.target(tracked_va) else {
            unreachable!()
        };
        candidate.target(untracked_va).commit();
        assert_eq!(word.load(Ordering::Relaxed), 0);
        candidate.target(tracked_va).commit();
        assert_eq!(word.load(Ordering::Relaxed), *mask);
    }

    #[test]
    fn p2_rebuilds_untracked_leaf_on_permission_offset_backing_alias_or_epoch_change() {
        let original = untracked_tables();
        let old = kernel_directory(&original, None);
        for change in 0..5 {
            let mut next = original.clone();
            if change == 4 {
                next.create_slot_view(0).unwrap();
            } else {
                let span = next.global_binding(CODE_VA).unwrap().span;
                next.unbind_global(CODE_VA, 2).unwrap();
                match change {
                    0 => {
                        // Removed write permission must leave a Denied target.
                        next.bind_global(CODE_VA, 2, span, 0, PAGE_R).unwrap();
                    }
                    1 => {
                        next.bind_global(CODE_VA, 1, span, 1, PAGE_R | PAGE_W)
                            .unwrap();
                    }
                    2 => {
                        let (new_span, _) = next.alloc_zero_span(2).unwrap();
                        next.bind_global(CODE_VA, 2, new_span, 0, PAGE_R | PAGE_W)
                            .unwrap();
                    }
                    _ => {
                        next.bind_global(CODE_VA + MEMORY_PAGE_SIZE, 2, span, 0, PAGE_R | PAGE_W)
                            .unwrap();
                    }
                }
            }
            let candidate = kernel_directory(&next, Some((&original, &old)));
            assert!(
                !candidate.0[0]
                    .as_ref()
                    .is_some_and(|leaf| Arc::ptr_eq(leaf, old.0[0].as_ref().unwrap())),
                "change {change}"
            );
            if change == 0 || change == 3 {
                assert!(matches!(candidate.target(CODE_VA), WriteTarget::Denied));
            }
        }
    }

    #[test]
    fn p2_rebuilds_tracked_leaf_after_clone_and_same_word_reset() {
        let (mut tables, runtime, _) = user_denial_fixture();
        let old = runtime.publication().unwrap();
        let old_leaf = old.kernel_writes.0[0].as_ref().unwrap();
        let mut next = tables.clone();
        let candidate = PublishedAccessContext::prepare(&mut next, 2, Some(old)).unwrap();
        assert!(!Arc::ptr_eq(
            old_leaf,
            candidate.kernel_writes.0[0].as_ref().unwrap()
        ));
        let WriteTarget::Tracked {
            word: old_word,
            mask,
        } = old.kernel_writes.target(USER_DATA_VA)
        else {
            panic!("tracked fixture")
        };
        let WriteTarget::Tracked {
            word: next_word, ..
        } = candidate.kernel_writes.target(USER_DATA_VA)
        else {
            panic!("tracked candidate")
        };
        assert!(!Arc::ptr_eq(old_word, next_word));
        candidate.kernel_writes.target(USER_DATA_VA).commit();
        assert_eq!(old_word.load(Ordering::Relaxed) & mask, 0);
        assert_ne!(next_word.load(Ordering::Relaxed) & mask, 0);
        // Reset preserves the word allocation, yet must not hit the reuse path.
        let mut memory = GuestMemory::new(8 * MEMORY_PAGE_SIZE as usize);
        old.kernel_writes.target(USER_DATA_VA).commit();
        tables.reset_dirty_for_owner(0, &mut memory);
        assert_eq!(old_word.load(Ordering::Relaxed), 0);
        let reset = PublishedAccessContext::prepare(&mut tables, 3, Some(old)).unwrap();
        assert!(!Arc::ptr_eq(
            old_leaf,
            reset.kernel_writes.0[0].as_ref().unwrap()
        ));
        let WriteTarget::Tracked { word, .. } = reset.kernel_writes.target(USER_DATA_VA) else {
            panic!("tracked reset")
        };
        assert!(Arc::ptr_eq(old_word, word));
        assert!(!old.valid());
    }

    #[test]
    fn p2_tracked_owner_added_to_untracked_leaf_forces_rebuild() {
        let mut tables = untracked_tables();
        let old_tables = tables.clone();
        let old = kernel_directory(&tables, None);
        let page = tables.global_binding(CODE_VA).unwrap().backend_page;
        tables.register_object_watch_pages(17, [page]).unwrap();
        let candidate = kernel_directory(&tables, Some((&old_tables, &old)));
        assert!(!Arc::ptr_eq(
            old.0[0].as_ref().unwrap(),
            candidate.0[0].as_ref().unwrap()
        ));
        assert!(matches!(
            candidate.target(CODE_VA),
            WriteTarget::Tracked { .. }
        ));
        assert!(matches!(old.target(CODE_VA), WriteTarget::Untracked));

        // Failure in a later leaf must release both the completed leaf's word
        // and a temporary word already acquired for the failing leaf.
        tables
            .mark_slot_private(CODE_VA + MEMORY_PAGE_SIZE, 1, 0)
            .unwrap();
        let WriteTarget::Tracked { word, .. } = tables.bind_host_write_target(page).unwrap() else {
            panic!("tracked watch")
        };
        let references = Arc::strong_count(&word);
        let before = format!("{tables:?}");
        let error = WriteDirectory::prepare(
            &tables,
            None,
            None,
            [(2, page), (1024 + 7, page), (1024 + 8, page + 1)].into_iter(),
            #[cfg(feature = "mmu-flow-profile")]
            &mut flow::WritePublicationProfile::default(),
        )
        .unwrap_err();
        assert_eq!(
            error,
            format!(
                "write evidence at VA page 1032 / backend page {}: PermissionDenied",
                page + 1
            )
        );
        assert_eq!(Arc::strong_count(&word), references);
        assert_eq!(word.load(Ordering::Relaxed), 0);
        assert_eq!(format!("{tables:?}"), before);
    }

    #[test]
    fn p2_changed_evidence_mask_never_reuses_a_tracked_leaf() {
        let mut tables = untracked_tables();
        let page = tables
            .global_binding(CODE_VA + MEMORY_PAGE_SIZE)
            .unwrap()
            .backend_page;
        tables.register_object_watch_pages(17, [page]).unwrap();
        let old_tables = tables.clone();
        let old = kernel_directory(&tables, None);
        tables.register_object_watch_pages(17, [page - 1]).unwrap();
        let new = kernel_directory(&tables, Some((&old_tables, &old)));
        assert!(!Arc::ptr_eq(
            old.0[0].as_ref().unwrap(),
            new.0[0].as_ref().unwrap()
        ));
        let WriteTarget::Tracked { mask: old_mask, .. } = old.target(CODE_VA + MEMORY_PAGE_SIZE)
        else {
            panic!("old watch")
        };
        let WriteTarget::Tracked { mask: new_mask, .. } = new.target(CODE_VA + MEMORY_PAGE_SIZE)
        else {
            panic!("new watch")
        };
        assert_eq!(*old_mask, 1);
        assert_eq!(*new_mask, 2);
    }

    #[test]
    fn p2_user_scope_never_reuses_even_an_untracked_leaf() {
        let tables = untracked_tables();
        let old = kernel_directory(&tables, None);
        let page = tables.global_binding(CODE_VA).unwrap().backend_page;
        let new = WriteDirectory::prepare(
            &tables,
            Some((&tables, &old)),
            Some(0),
            [
                (CODE_VA / MEMORY_PAGE_SIZE, page),
                (CODE_VA / MEMORY_PAGE_SIZE + 1, page + 1),
            ]
            .into_iter(),
            #[cfg(feature = "mmu-flow-profile")]
            &mut flow::WritePublicationProfile::default(),
        )
        .unwrap();
        assert!(!Arc::ptr_eq(
            old.0[0].as_ref().unwrap(),
            new.0[0].as_ref().unwrap()
        ));
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn p2_profile_counts_saved_leaf_allocations_and_evidence_bindings() {
        let tables = untracked_tables();
        let old = kernel_directory(&tables, None);
        flow::reset();
        let mut root = flow::begin(Phase::RunNext);
        let candidate = kernel_directory(&tables, Some((&tables, &old)));
        assert!(Arc::ptr_eq(
            old.0[0].as_ref().unwrap(),
            candidate.0[0].as_ref().unwrap()
        ));
        root.finish(true);
        drop(root);
        let snapshot = flow::snapshot();
        assert_eq!(snapshot.counter(Counter::HostWriteLeavesReused), 1);
        assert_eq!(snapshot.counter(Counter::HostWriteLeavesAllocated), 0);
        assert_eq!(snapshot.counter(Counter::HostEvidenceBindings), 0);
        assert_eq!(snapshot.counter(Counter::HostWriteDirectoriesAllocated), 1);
        // Reusing a leaf avoids final fill, not the already performed binding
        // work. Keep both populations visible and exactly reconcilable.
        assert_eq!(snapshot.counter(Counter::HostWritePrepareBindings), 2);
        assert_eq!(
            snapshot.counter(Counter::HostWritePrepareUntrackedResults),
            2
        );
        assert_eq!(
            snapshot.counter(Counter::HostWritePrepareReusedBindingEntries),
            2
        );
        assert_eq!(
            snapshot.counter(Counter::HostWritePrepareDiscardedBindingEntries),
            2
        );
        assert_eq!(snapshot.counter(Counter::HostWritePreparePushedEntries), 2);
        assert_eq!(
            snapshot.counter(Counter::HostWritePrepareFilledBindingEntries),
            0
        );
        assert_eq!(
            snapshot.counter(Counter::HostWritePrepareDeniedEntriesInitialized),
            0
        );
        assert_eq!(snapshot.counter(Counter::HostWritePrepareOwnerCalls), 0);
        assert_eq!(snapshot.counter(Counter::HostWritePrepareOwnerSampleNs), 0);
        assert_eq!(
            snapshot.counter(Counter::HostWritePrepareTemporaryDropCalls),
            1
        );
        assert_eq!(
            snapshot.counter(Counter::HostWritePrepareReuseBindingChecks),
            2
        );

        // Preparing identical nonempty leaf populations together should bind
        // and fill the same entries, while reusing the first leaf's capacity.
        // Compare against separate directory preparations rather than relying
        // on a particular allocator's initial Vec capacity or growth factor.
        let backend = tables.global_binding(CODE_VA).unwrap().backend_page;
        let groups: Vec<Vec<_>> = (0..3)
            .map(|leaf| {
                (2..10)
                    .map(|offset| (leaf * 1024 + offset, backend))
                    .collect()
            })
            .collect();
        let measure = |groups: Vec<Vec<(u32, u32)>>| {
            flow::reset();
            let mut root = flow::begin(Phase::RunNext);
            for pages in groups {
                WriteDirectory::prepare(
                    &tables,
                    None,
                    None,
                    pages.into_iter(),
                    &mut flow::WritePublicationProfile::default(),
                )
                .unwrap();
            }
            root.finish(true);
            drop(root);
            flow::snapshot()
        };
        let separate = measure(groups.clone());
        let together = measure(vec![groups.into_iter().flatten().collect()]);
        assert!(!separate.overflowed && !together.overflowed);
        assert_eq!(
            separate.counter(Counter::HostWritePrepareTemporaryVectors),
            3
        );
        assert_eq!(
            together.counter(Counter::HostWritePrepareTemporaryVectors),
            1
        );
        assert!(
            together.counter(Counter::HostWritePrepareCapacityGrowths)
                < separate.counter(Counter::HostWritePrepareCapacityGrowths)
        );
        assert!(
            together.counter(Counter::HostWritePrepareGrowthLiveEntries)
                < separate.counter(Counter::HostWritePrepareGrowthLiveEntries)
        );
        for counter in [
            Counter::HostWritePrepareBindings,
            Counter::HostWritePreparePushedEntries,
            Counter::HostWritePrepareFilledBindingEntries,
            Counter::HostEvidenceBindings,
            Counter::HostWriteLeavesAllocated,
            Counter::HostWritePrepareDeniedEntriesInitialized,
        ] {
            assert_eq!(
                together.counter(counter),
                separate.counter(counter),
                "{counter:?}"
            );
        }
        let empty = measure(vec![Vec::new()]);
        assert_eq!(empty.counter(Counter::HostWriteDirectoriesAllocated), 1);
        assert_eq!(empty.counter(Counter::HostWritePrepareTemporaryVectors), 0);
        assert_eq!(empty.counter(Counter::HostWritePrepareCapacityGrowths), 0);
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn publication_profile_records_real_preparation_without_changing_access() {
        flow::reset();
        let mut root = flow::begin(Phase::RunNext);
        let (tables, runtime, _) = user_denial_fixture();
        assert!(runtime.matches_publication(&tables));
        root.finish(true);
        let snapshot = flow::snapshot();
        assert!(!snapshot.overflowed);
        assert_eq!(snapshot.counter(Counter::HostPublicationsPrepared), 1);
        assert_eq!(snapshot.counter(Counter::HostPublicationSnapshots), 1);
        assert_eq!(snapshot.counter(Counter::HostPublicationViewsScanned), 1);
        assert_eq!(snapshot.counter(Counter::HostWriteDirectoriesAllocated), 2);
        let bindings = snapshot.counter(Counter::HostWritePrepareBindings);
        assert_eq!(
            bindings,
            snapshot.counter(Counter::HostWritePrepareKernelBindings)
                + snapshot.counter(Counter::HostWritePrepareUserBindings)
        );
        assert_eq!(
            bindings,
            snapshot.counter(Counter::HostWritePrepareUniqueBackendPages)
                + snapshot.counter(Counter::HostWritePrepareRepeatedBackendPages)
        );
        assert_eq!(
            bindings,
            snapshot.counter(Counter::HostWritePrepareTrackedResults)
                + snapshot.counter(Counter::HostWritePrepareUntrackedResults)
        );
        assert_eq!(snapshot.counter(Counter::HostWritePrepareFailures), 0);
        assert_eq!(
            snapshot.counter(Counter::HostWritePreparePushedEntries),
            snapshot.counter(Counter::HostWritePrepareFilledBindingEntries)
                + snapshot.counter(Counter::HostWritePrepareReusedBindingEntries)
        );
        assert_eq!(
            snapshot.counter(Counter::HostWritePrepareFilledBindingEntries),
            snapshot.counter(Counter::HostEvidenceBindings)
        );
        assert_eq!(
            snapshot.counter(Counter::HostWritePrepareDeniedEntriesInitialized),
            snapshot.counter(Counter::HostWriteLeavesAllocated) * 1024
        );
        for counter in [
            Counter::HostWriteLeavesAllocated,
            Counter::HostEvidenceBindings,
            Counter::HostPublicationPagesScanned,
            Counter::HostProjectionPagesScanned,
        ] {
            assert!(snapshot.counter(counter) > 0, "{counter:?}");
        }
        for phase in [
            Phase::HostPublicationPrepare,
            Phase::HostPublicationSnapshot,
            Phase::HostProjectionPrepare,
        ] {
            assert!(
                snapshot
                    .events
                    .iter()
                    .any(|event| event.phase == phase && event.success)
            );
        }
    }

    pub(super) fn kernel_fetch_fixture() -> (MemoryViewTable, HostMmuRuntime) {
        let mut tables = MemoryViewTable::new();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 8,
            alloc_base_page: 1,
            alloc_limit_page: 8,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 1,
        });
        let (code_span, _) = tables.alloc_zero_span(1).unwrap();
        let code_page = tables.span_backend_page(code_span).unwrap().0;
        tables
            .bind_global(CODE_VA, 1, code_span, 0, PAGE_R | PAGE_X)
            .unwrap();
        tables.mark_kernel_code(CODE_VA, 1).unwrap();

        let mut memory = GuestMemory::new(8 * MEMORY_PAGE_SIZE as usize);
        memory
            .write_bytes(code_page * MEMORY_PAGE_SIZE, &[0x13, 0x00, 0x00, 0x00])
            .unwrap();
        memory.clear_dirty_pages([code_page]);

        let mut runtime = HostMmuRuntime::new(memory.logical_len()).unwrap();
        let prepared = runtime
            .prepare_transaction(
                MemoryTransaction::begin(&tables),
                &mut tables,
                &memory,
                None,
            )
            .unwrap();
        runtime.install(prepared).unwrap();
        (tables, runtime)
    }

    pub(super) fn user_denial_fixture() -> (MemoryViewTable, HostMmuRuntime, u32) {
        user_denial_fixture_with_fetch_hole(false)
    }

    fn user_denial_fixture_with_fetch_hole(hole: bool) -> (MemoryViewTable, HostMmuRuntime, u32) {
        let mut tables = MemoryViewTable::new();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 8,
            alloc_base_page: 1,
            alloc_limit_page: 8,
            user_arena_base: if hole { USER_DATA_VA - MEMORY_PAGE_SIZE } else { USER_DATA_VA },
            slot_span: 0x4000,
            max_slots: 1,
        });
        let (data_span, _) = tables.alloc_zero_span(1).unwrap();
        let (code_span, _) = tables.alloc_zero_span(1).unwrap();
        let data_page = tables.span_backend_page(data_span).unwrap().0;
        let code_page = tables.span_backend_page(code_span).unwrap().0;
        tables
            .bind_global(USER_DATA_VA, 1, data_span, 0, PAGE_R | PAGE_W)
            .unwrap();
        tables
            .bind_global(USER_CODE_VA, 1, code_span, 0, PAGE_R | PAGE_X)
            .unwrap();
        tables.mark_slot_private(USER_DATA_VA, 1, 0).unwrap();
        let view_id = tables.create_slot_view(0).unwrap();
        tables
            .set_view_perm(view_id, USER_CODE_VA, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        if hole {
            // Executable pages on both sides retain a real PROT_NONE F hole
            // at USER_DATA_VA even after compacting the synthetic envelope.
            let low_code = USER_DATA_VA - MEMORY_PAGE_SIZE;
            tables.bind_global(low_code, 1, code_span, 0, PAGE_R | PAGE_X).unwrap();
            tables.set_view_perm(view_id, low_code, 1, PAGE_U | PAGE_R | PAGE_X).unwrap();
        }
        tables.publish_cold_backing(0, 7, view_id).unwrap();

        let mut memory = GuestMemory::new(8 * MEMORY_PAGE_SIZE as usize);
        memory
            .write_bytes(data_page * MEMORY_PAGE_SIZE, &[0xA5])
            .unwrap();
        memory
            .write_bytes(code_page * MEMORY_PAGE_SIZE, &[0x13, 0, 0, 0])
            .unwrap();
        memory.clear_dirty_pages([data_page, code_page]);
        let mut runtime = HostMmuRuntime::new(memory.logical_len()).unwrap();
        let prepared = runtime
            .prepare_transaction(
                MemoryTransaction::begin(&tables),
                &mut tables,
                &memory,
                Some(view_id),
            )
            .unwrap();
        runtime.install(prepared).unwrap();
        (tables, runtime, view_id)
    }

    #[test]
    fn kernel_fetch_batch_cache_is_bounded_and_fails_closed_after_quarantine() {
        let (tables, runtime) = kernel_fetch_fixture();
        let context = HostAccessContext::Kernel {
            publication_id: runtime.publication_id(),
            active_view_id: 0,
            active_view_epoch: 0,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE_VA,
        };
        let batch = FetchBatchLease::acquire(&runtime, &tables, context, CODE_VA).unwrap();
        assert_eq!(
            batch.fetch(&runtime, &tables, CODE_VA, CODE_VA).unwrap(),
            [0x13, 0, 0, 0]
        );
        // The first byte pattern is an ADDI/NOP word in little endian.  Keep
        // the cache assertion separate from the byte value so this test also
        // proves the fast path cannot be used after runtime invalidation.
        assert_eq!(
            batch.cached_kernel_word_for_test(),
            Some((CODE_VA, [0x13, 0, 0, 0]))
        );
        runtime.quarantine();
        assert!(matches!(
            batch.fetch(&runtime, &tables, CODE_VA, CODE_VA),
            Err(AccessFault::Detected(DetectedAccessFault {
                class: AccessFaultClass::HostFault,
                ..
            }))
        ));
    }

    #[test]
    fn instruction_binding_fails_closed_after_scope_seal_invalidation() {
        let (tables, runtime) = kernel_fetch_fixture();
        let context = HostAccessContext::Kernel {
            publication_id: runtime.publication_id(),
            active_view_id: 0,
            active_view_epoch: 0,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE_VA,
        };
        let binding = bind_instruction_access(&runtime, &tables, context).unwrap();

        runtime.quarantine();

        let fault = match binding.prepare(&runtime, CODE_VA, 4, AccessKind::Execute, CODE_VA) {
            Ok(_) => panic!("stale instruction binding unexpectedly remained usable"),
            Err(fault) => fault,
        };
        let AccessFault::Detected(fault) = fault else {
            panic!("expected detected Host fault");
        };
        assert_eq!(fault.class, AccessFaultClass::HostFault);
        assert_eq!(
            fault.request,
            AccessRequest {
                user: false,
                kind: AccessKind::Execute,
                guest_address: CODE_VA,
                width: 4,
                source_pc: CODE_VA,
                target_pc: Some(CODE_VA),
                publication_id: context.publication_id(),
                engine_id: binding.engine_id,
                authorization_revision: binding.authorization_revision,
                canonical_generation: context.canonical_generation(),
                view_id: 0,
                view_epoch: 0,
                window_id: binding.fetch_window.window_id(),
                evidence_version: context.publication_id(),
            }
        );
    }

    #[test]
    fn instruction_binding_fails_closed_when_live_publication_is_invalidated() {
        let (tables, runtime) = kernel_fetch_fixture();
        let context = HostAccessContext::Kernel {
            publication_id: runtime.publication_id(),
            active_view_id: 0,
            active_view_epoch: 0,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE_VA,
        };
        let binding = bind_instruction_access(&runtime, &tables, context).unwrap();

        // This exercises the binding's seal independently from the runtime
        // state gate: the direct atomic state is still HostActive, while the
        // live publication capability has been invalidated.
        runtime.publication().unwrap().invalidate();
        assert!(runtime.is_active_for_bound_access());

        assert!(matches!(
            binding.prepare(&runtime, CODE_VA, 4, AccessKind::Execute, CODE_VA),
            Err(AccessFault::Detected(DetectedAccessFault {
                class: AccessFaultClass::HostFault,
                ..
            }))
        ));
    }

    #[test]
    fn static_bound_kernel_denial_remains_kernel_fault_without_write_evidence() {
        super::super::register_execution_thread().unwrap();
        let (mut tables, mut runtime) = kernel_fetch_fixture();
        let context = HostAccessContext::Kernel {
            publication_id: runtime.publication_id(),
            active_view_id: 0,
            active_view_epoch: 0,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE_VA,
        };
        let binding = bind_instruction_access(&runtime, &tables, context).unwrap();
        let _scope = super::super::platform::begin_instruction_access_scope(
            Arc::clone(binding.mapping_barrier()),
            binding.data_window_range().unwrap(),
            binding.fetch_window_range().unwrap(),
        )
        .unwrap();

        let fault = write_bound(
            &mut runtime,
            &mut tables,
            &binding,
            CODE_VA,
            &[0xA5; 4],
            CODE_VA,
        )
        .unwrap_err();
        let AccessFault::Detected(fault) = fault else {
            panic!("expected detected Kernel fault");
        };
        assert_eq!(fault.class, AccessFaultClass::KernelFault);
        assert!(matches!(
            fault.recovered,
            Some(crate::core::memory_access::RecoveredAccess { sequence: 0, .. })
        ));
        assert!(!fault.request.user);
        assert_eq!(fault.request.kind, AccessKind::Write);
        assert_eq!(fault.request.guest_address, CODE_VA);
        assert_eq!(fault.request.width, 4);
        assert_eq!(fault.request.source_pc, CODE_VA);
        assert_eq!(fault.request.target_pc, None);
        assert_eq!(fault.request.publication_id, context.publication_id());
        assert_eq!(
            fault.request.canonical_generation,
            context.canonical_generation()
        );
        assert_eq!(fault.request.view_id, 0);
        assert_eq!(fault.request.view_epoch, 0);
        assert_eq!(fault.request.window_id, binding.data_window.window_id());
        assert!(runtime.is_poisoned());
        drop(_scope);
        super::super::unregister_execution_thread().unwrap();
    }

    #[test]
    fn static_bound_user_denial_remains_guest_access_without_quarantine() {
        super::super::register_execution_thread().unwrap();
        let (tables, runtime, view_id) = user_denial_fixture();
        let context = HostAccessContext::User {
            publication_id: runtime.publication_id(),
            view_id,
            execution_epoch: tables.resolve_view(view_id).unwrap().execution_epoch,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: USER_CODE_VA,
        };
        let binding = bind_instruction_access(&runtime, &tables, context).unwrap();
        assert_eq!(
            binding.user_slot_base(),
            Some(tables.resolve_view(view_id).unwrap().slot_base)
        );
        let _scope = super::super::platform::begin_instruction_access_scope(
            Arc::clone(binding.mapping_barrier()),
            binding.data_window_range().unwrap(),
            binding.fetch_window_range().unwrap(),
        )
        .unwrap();

        let fault = read_bound::<1>(
            &runtime,
            &tables,
            &binding,
            USER_DATA_VA,
            false,
            USER_CODE_VA,
        )
        .unwrap_err();
        let AccessFault::Detected(fault) = fault else {
            panic!("expected detected Guest access fault");
        };
        assert_eq!(fault.class, AccessFaultClass::GuestAccess);
        assert!(matches!(
            fault.recovered,
            Some(crate::core::memory_access::RecoveredAccess { sequence: 0, .. })
        ));
        assert_eq!(fault.request.user, true);
        assert_eq!(fault.request.kind, AccessKind::Read);
        assert_eq!(fault.request.guest_address, USER_DATA_VA);
        assert_eq!(fault.request.width, 1);
        assert_eq!(fault.request.source_pc, USER_CODE_VA);
        assert_eq!(fault.request.target_pc, None);
        assert_eq!(fault.request.publication_id, context.publication_id());
        assert_eq!(
            fault.request.canonical_generation,
            context.canonical_generation()
        );
        assert_eq!(fault.request.view_id, view_id);
        assert_eq!(
            fault.request.view_epoch,
            tables.resolve_view(view_id).unwrap().execution_epoch
        );
        assert_eq!(fault.request.window_id, binding.data_window.window_id());
        assert!(!runtime.is_poisoned());
        drop(_scope);
        super::super::unregister_execution_thread().unwrap();
    }

    #[test]
    fn scoped_kernel_store_commits_evidence_only_after_success() {
        fn check<const N: usize>() {
            let (mut tables, mut runtime, view_id) = user_denial_fixture();
            let binding = bind_instruction_access(
                &runtime,
                &tables,
                HostAccessContext::Kernel {
                    publication_id: runtime.publication_id(),
                    active_view_id: view_id,
                    active_view_epoch: tables.resolve_view(view_id).unwrap().execution_epoch,
                    canonical_generation: runtime.canonical().generation(),
                    source_guest_pc: USER_CODE_VA,
                },
            )
            .unwrap();
            let WriteTarget::Tracked { word, mask } = binding.write_directory.target(USER_DATA_VA)
            else {
                panic!("tracked KERNEL write")
            };
            let (word, mask) = (Arc::clone(word), *mask);
            let slot = std::rc::Rc::new(std::cell::RefCell::new(None));
            let marker = std::rc::Rc::new(std::cell::Cell::new(None));
            let scope = super::super::begin_instruction_access_scope(
                binding,
                std::rc::Rc::clone(&slot),
                std::rc::Rc::clone(&marker),
            )
            .unwrap();
            let proof = scope.prove_cached_block(&slot).unwrap();
            let guard = proof.begin_execution(&slot, USER_CODE_VA).unwrap();
            let binding_ref = slot.borrow();
            let binding = binding_ref.as_ref().unwrap();
            assert_eq!(word.load(Ordering::Relaxed) & mask, 0);
            read_bound_in_scope::<N>(
                &runtime,
                &tables,
                binding,
                &guard,
                USER_DATA_VA,
                USER_CODE_VA,
            )
            .unwrap();
            assert_eq!(
                word.load(Ordering::Relaxed) & mask,
                0,
                "reads are not writes"
            );
            write_bound_in_scope(
                &mut runtime,
                &mut tables,
                binding,
                &guard,
                USER_DATA_VA,
                &[0x5A; N],
                USER_CODE_VA,
            )
            .unwrap();
            assert_eq!(word.load(Ordering::Relaxed) & mask, mask);
            assert_eq!(
                read_bound_in_scope::<N>(
                    &runtime,
                    &tables,
                    binding,
                    &guard,
                    USER_DATA_VA,
                    USER_CODE_VA,
                )
                .unwrap(),
                [0x5A; N]
            );
        }
        super::super::register_execution_thread().unwrap();
        check::<1>();
        check::<2>();
        check::<4>();
        super::super::unregister_execution_thread().unwrap();
    }

    #[test]
    fn cold_bound_fault_context_preserves_width_kind_pc_and_evidence() {
        fn check<const N: usize>(
            runtime: &mut HostMmuRuntime,
            tables: &mut MemoryViewTable,
            binding: &InstructionAccessBinding,
            guard: &super::super::BoundHostExecutionGuard<'_>,
        ) {
            let source_pc = USER_CODE_VA + 12;
            let reads = [
                (
                    read_bound_in_scope::<N>(
                        runtime,
                        tables,
                        binding,
                        guard,
                        USER_DATA_VA,
                        source_pc,
                    )
                    .unwrap_err(),
                    AccessKind::Read,
                ),
                (
                    read_bound::<N>(runtime, tables, binding, USER_DATA_VA, false, source_pc)
                        .unwrap_err(),
                    AccessKind::Read,
                ),
                (
                    read_bound::<N>(runtime, tables, binding, USER_DATA_VA, true, source_pc)
                        .unwrap_err(),
                    AccessKind::Execute,
                ),
                (
                    read_bound_after_instruction_proof::<N>(
                        runtime,
                        tables,
                        binding,
                        USER_DATA_VA,
                        source_pc,
                    )
                    .unwrap_err(),
                    AccessKind::Read,
                ),
            ];
            let writes = [
                write_bound_in_scope(
                    runtime,
                    tables,
                    binding,
                    guard,
                    USER_DATA_VA,
                    &[0xA5; N],
                    source_pc,
                )
                .unwrap_err(),
                write_bound(
                    runtime,
                    tables,
                    binding,
                    USER_DATA_VA,
                    &[0xA5; N],
                    source_pc,
                )
                .unwrap_err(),
                write_bound_after_instruction_proof(
                    runtime,
                    tables,
                    binding,
                    USER_DATA_VA,
                    &[0xA5; N],
                    source_pc,
                )
                .unwrap_err(),
            ];
            for (fault, kind) in reads
                .into_iter()
                .chain(writes.into_iter().map(|fault| (fault, AccessKind::Write)))
            {
                let AccessFault::Detected(fault) = fault else {
                    panic!("detected denial")
                };
                assert_eq!(fault.class, AccessFaultClass::GuestAccess);
                assert_eq!(
                    fault.request,
                    binding.scalar_request(USER_DATA_VA, N, kind, source_pc)
                );
                let recovered = fault.recovered.expect("hardware denial recovered");
                assert_eq!(recovered.sequence, 0);
                assert_eq!(
                    recovered.host_address,
                    binding.window(kind).host_address(USER_DATA_VA, N).unwrap()
                );
                assert!(!runtime.is_poisoned());
            }
        }
        super::super::register_execution_thread().unwrap();
        let (mut tables, mut runtime, view_id) = user_denial_fixture_with_fetch_hole(true);
        let binding = bind_instruction_access(
            &runtime,
            &tables,
            HostAccessContext::User {
                publication_id: runtime.publication_id(),
                view_id,
                execution_epoch: tables.resolve_view(view_id).unwrap().execution_epoch,
                canonical_generation: runtime.canonical().generation(),
                source_guest_pc: USER_CODE_VA,
            },
        )
        .unwrap();
        let WriteTarget::Tracked { word, mask } = runtime
            .publication()
            .unwrap()
            .kernel_writes
            .target(USER_DATA_VA)
        else {
            panic!("tracked fixture")
        };
        let (word, mask) = (Arc::clone(word), *mask);
        let slot = std::rc::Rc::new(std::cell::RefCell::new(None));
        let marker = std::rc::Rc::new(std::cell::Cell::new(None));
        let scope = super::super::begin_instruction_access_scope(
            binding,
            std::rc::Rc::clone(&slot),
            std::rc::Rc::clone(&marker),
        )
        .unwrap();
        let proof = scope.prove_cached_block(&slot).unwrap();
        let guard = proof.begin_execution(&slot, USER_CODE_VA + 12).unwrap();
        let binding_ref = slot.borrow();
        let binding = binding_ref.as_ref().unwrap();
        check::<1>(&mut runtime, &mut tables, binding, &guard);
        check::<2>(&mut runtime, &mut tables, binding, &guard);
        check::<4>(&mut runtime, &mut tables, binding, &guard);
        assert_eq!(
            word.load(Ordering::Relaxed) & mask,
            0,
            "denied writes never commit evidence"
        );
        drop(binding_ref);
        drop(guard);
        drop(proof);
        drop(scope);
        super::super::unregister_execution_thread().unwrap();
    }

    #[test]
    fn cold_bound_unexpected_store_success_quarantines_without_evidence() {
        super::super::register_execution_thread().unwrap();
        for route in 0..3 {
            let (mut tables, mut runtime, view_id) = user_denial_fixture();
            let binding = bind_instruction_access(
                &runtime,
                &tables,
                HostAccessContext::User {
                    publication_id: runtime.publication_id(),
                    view_id,
                    execution_epoch: tables.resolve_view(view_id).unwrap().execution_epoch,
                    canonical_generation: runtime.canonical().generation(),
                    source_guest_pc: USER_CODE_VA,
                },
            )
            .unwrap();
            let WriteTarget::Tracked { word, mask } = runtime
                .publication()
                .unwrap()
                .kernel_writes
                .target(USER_DATA_VA)
            else {
                panic!("tracked fixture")
            };
            let (word, mask) = (Arc::clone(word), *mask);
            // Deliberately corrupt the physical placeholder's protection while
            // leaving its logical permission and evidence target denied.
            super::super::platform::protect(
                binding.data_window.host_address(USER_DATA_VA, 4).unwrap(),
                super::super::HOST_PAGE_SIZE,
                super::super::HostPageProtection::ReadWrite,
            )
            .unwrap();
            super::super::platform::revalidate_execution_thread_lease().unwrap();
            let slot = std::rc::Rc::new(std::cell::RefCell::new(None));
            let marker = std::rc::Rc::new(std::cell::Cell::new(None));
            let scope = super::super::begin_instruction_access_scope(
                binding,
                std::rc::Rc::clone(&slot),
                std::rc::Rc::clone(&marker),
            )
            .unwrap();
            let proof = scope.prove_cached_block(&slot).unwrap();
            let guard = proof.begin_execution(&slot, USER_CODE_VA + 12).unwrap();
            let binding_ref = slot.borrow();
            let binding = binding_ref.as_ref().unwrap();
            let source_pc = USER_CODE_VA + 12;
            let fault = if route == 2 {
                write_bound_in_scope(
                    &mut runtime,
                    &mut tables,
                    binding,
                    &guard,
                    USER_DATA_VA,
                    &[0xA5; 4],
                    source_pc,
                )
            } else if route == 1 {
                write_bound_after_instruction_proof(
                    &mut runtime,
                    &mut tables,
                    &binding,
                    USER_DATA_VA,
                    &[0xA5; 4],
                    source_pc,
                )
            } else {
                write_bound(
                    &mut runtime,
                    &mut tables,
                    &binding,
                    USER_DATA_VA,
                    &[0xA5; 4],
                    source_pc,
                )
            }
            .unwrap_err();
            let AccessFault::Detected(fault) = fault else {
                panic!("detected Host fault")
            };
            assert_eq!(fault.class, AccessFaultClass::HostFault);
            assert_eq!(
                fault.request,
                binding.scalar_request(USER_DATA_VA, 4, AccessKind::Write, source_pc)
            );
            assert!(fault.recovered.is_none());
            assert!(runtime.is_poisoned());
            assert_eq!(word.load(Ordering::Relaxed) & mask, 0);
            drop(binding_ref);
            drop(guard);
            drop(proof);
            drop(scope);
        }
        super::super::unregister_execution_thread().unwrap();
    }

    #[test]
    fn static_bound_allowed_access_with_broken_alias_is_host_fault() {
        super::super::register_execution_thread().unwrap();
        let (tables, runtime) = kernel_fetch_fixture();
        let context = HostAccessContext::Kernel {
            publication_id: runtime.publication_id(),
            active_view_id: 0,
            active_view_epoch: 0,
            canonical_generation: runtime.canonical().generation(),
            source_guest_pc: CODE_VA,
        };
        let binding = bind_instruction_access(&runtime, &tables, context).unwrap();
        let fetch_address = binding.fetch_window.host_address(CODE_VA, 4).unwrap();
        super::super::platform::protect(
            fetch_address,
            super::super::HOST_PAGE_SIZE,
            super::super::HostPageProtection::None,
        )
        .unwrap();
        super::super::platform::revalidate_execution_thread_lease().unwrap();
        let _scope = super::super::platform::begin_instruction_access_scope(
            Arc::clone(binding.mapping_barrier()),
            binding.data_window_range().unwrap(),
            binding.fetch_window_range().unwrap(),
        )
        .unwrap();

        let fault =
            read_bound::<4>(&runtime, &tables, &binding, CODE_VA, true, CODE_VA).unwrap_err();
        assert!(matches!(
            fault,
            AccessFault::Detected(DetectedAccessFault {
                class: AccessFaultClass::HostFault,
                recovered: Some(crate::core::memory_access::RecoveredAccess { sequence: 0, .. }),
                ..
            })
        ));
        assert!(runtime.is_poisoned());
        drop(_scope);
        super::super::unregister_execution_thread().unwrap();
    }

    #[test]
    fn fetch_batch_does_not_survive_user_to_kernel_execution_transition() {
        let batch = FetchBatchLease {
            publication_id: 7,
            engine_id: 11,
            authorization_revision: 13,
            window_id: 17,
            context: HostAccessContext::User {
                publication_id: 7,
                view_id: 0,
                execution_epoch: 0,
                canonical_generation: 19,
                source_guest_pc: CODE_VA,
            },
            cached_kernel_word: Cell::new(None),
        };

        assert!(batch.matches_execution_context(false, 0));
        assert!(!batch.matches_execution_context(true, 0));
        assert!(!batch.matches_execution_context(false, 1));
    }

    #[test]
    fn instruction_binding_does_not_survive_user_to_kernel_execution_transition() {
        let binding = InstructionAccessBinding::for_test(HostAccessContext::User {
            publication_id: 7,
            view_id: 3,
            execution_epoch: 11,
            canonical_generation: 19,
            source_guest_pc: CODE_VA,
        });

        assert_eq!(binding.execution_context_identity(), (false, 3));
        assert!(binding.matches_execution_context(false, 3));
        assert!(!binding.matches_execution_context(true, 3));
        assert!(!binding.matches_execution_context(false, 4));
    }
}
