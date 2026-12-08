//! Staged memory transaction: the VM side of `HCALL_MEMORY_*`.
//!
//! Every operation runs against a private copy of the mapping tables while
//! backing-store mutations are only recorded. Nothing is visible to the guest
//! until [`MemoryTransaction::commit`], so a failure in the middle of a batch
//! leaves no partial view, binding, handle or zeroed page behind.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use host_call::memory::MemoryTransactionOps;
use txplane_abi::suite::stable_v1::core::{
    HCALL_CONFLICT, HCALL_INVALID_ARGUMENT, HCALL_INVALID_HANDLE, HCALL_NOT_FOUND,
    HCALL_OUT_OF_BOUNDS, HCALL_PERMISSION_DENIED, HCALL_RESOURCE_EXHAUSTED, HCallStatusV1, PAGE_R,
    PAGE_U, PAGE_W, PAGE_X, PagePermV1,
};
use txplane_abi::suite::stable_v1::domain_image::{
    DOMAIN_RELOC_BASE32, DomainRelocV1, section_kind,
};
use txplane_abi::suite::stable_v1::layout::{
    CanonicalSlotRegionsV1, LayoutSizesV1, VaRangeV1, canonical_slot_regions_gk,
};
use txplane_abi::suite::stable_v1::memory::{MEMBER_ENVELOPE_CAPACITY_V1, MemberEnvelopeRegionV1};
use txplane_abi::suite::stable_v1::trust_group::{
    GROUP_LINK_TABLE_OFFSET, GroupLinkEntryV1, first_link, resolve_group_link_entry,
};

use super::backing_store::{HostBackingStore, TransactionLease};
use super::domain_image::{DomainArtifact, DomainImageCache};
use super::domain_load::{
    BackingId, MemberDirectoryEntry, MemberIndex, MemberPageBlueprint, MemberPageClass,
    PageResetBaseV1, VerifiedTemplatePageV1,
};
use super::guest_memory::GuestMemory;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::host_mmu::HostMmuWindow;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::host_mmu::execution::{
    CandidateWindowUpdate, PublishedKernelWindows, PublishedUserWindows,
    prepare_kernel_windows_with_recycled, prepare_user_windows_with_recycled, select_user_donor,
};
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
use super::host_mmu::{CanonicalPageStore, PreparedCanonicalPageStore};
use super::memory_view::{
    AccessKind, BackingResidency, MEMORY_PAGE_SIZE, MemoryViewError, MemoryViewTable, PendingWrite,
    RetiredBackingReusePolicy,
};
#[cfg(feature = "test-support")]
use super::test_support::{TxPlaneFaultPoint, TxPlaneObservationKind, TxPlaneTestContext};
use super::txplane_loader::{ImageRegion, RegionKind, plan_member_geometry, plan_slot_geometry};

#[cfg(feature = "mmu-flow-profile")]
fn staging_phase(phase: super::mmu_flow_profile::Phase) -> Option<super::mmu_flow_profile::Span> {
    super::mmu_flow_profile::is_active(
        super::mmu_flow_profile::Phase::FactoryBootstrapInitialStaging,
    )
    .then(|| super::mmu_flow_profile::begin(phase))
}

#[cfg(feature = "mmu-flow-profile")]
fn finish_staging_phase(span: &mut Option<super::mmu_flow_profile::Span>) {
    if let Some(span) = span.as_mut() {
        span.finish(true);
    }
}

/// Diagnostic logical traffic, not unique bytes or kernel I/O. No page walks.
#[cfg(feature = "mmu-flow-profile")]
fn staging_pending_traffic(writes: &[PendingWrite]) -> [u64; 6] {
    let mut result = [0; 6];
    for write in writes {
        let (index, bytes) = match write {
            PendingWrite::Zero { page_count, .. } => {
                (0, u64::from(*page_count) * u64::from(MEMORY_PAGE_SIZE))
            }
            PendingWrite::Copy { page_count, .. } => {
                (2, u64::from(*page_count) * u64::from(MEMORY_PAGE_SIZE))
            }
            PendingWrite::Bytes { data, .. } => (4, data.len() as u64),
        };
        result[index] += 1;
        result[index + 1] += bytes;
    }
    result
}

/// RAII rollback for an outstanding cross-transaction store lease and any
/// byte pages the backing has been holding in the store's name.
///
/// A successful commit disarms it, leaving the backing active in the new VM.
/// Any other drop (an op error before commit, a failing `cold_install`, or a
/// failing commit) quarantines the lease **and** securely zeroes any store byte
/// pages before releasing them, so a failure path never leaves a fresh `Box`
/// containing resident bytes in the allocator (P-5). It is a separate type so
/// `MemoryTransaction::commit` may keep moving its other fields.
#[derive(Debug)]
struct LeaseRollback {
    store: Option<Arc<Mutex<HostBackingStore>>>,
    lease: Option<TransactionLease>,
    /// Pages the store has handed to this transaction but that have not yet
    /// been adopted into this VM's `GuestMemory`. Dropped after secure
    /// zeroing on any failure path; drained on the success path.
    pages: Option<Vec<Box<[u8; MEMORY_PAGE_SIZE as usize]>>>,
}

impl LeaseRollback {
    const fn none() -> Self {
        Self {
            store: None,
            lease: None,
            pages: None,
        }
    }

    /// Arm the rollback with the store, lease and any pages the store has
    /// detached on our behalf. Until disarm or drain_pages, a failure path
    /// (drop) will securely zero every page before releasing it, then
    /// quarantine the lease.
    fn arm(
        &mut self,
        store: Arc<Mutex<HostBackingStore>>,
        lease: TransactionLease,
        pages: Vec<Box<[u8; MEMORY_PAGE_SIZE as usize]>>,
    ) {
        self.store = Some(store);
        self.lease = Some(lease);
        self.pages = Some(pages);
    }

    fn disarm(&mut self) {
        self.lease = None;
        self.store = None;
        self.pages = None;
    }

    /// Consume the store byte pages. Must only be called after the cold
    /// install has succeeded and before `commit` publishes the page handles.
    fn drain_pages(&mut self) -> Vec<Box<[u8; MEMORY_PAGE_SIZE as usize]>> {
        std::mem::take(&mut self.pages).expect("drain_pages called before arm or after disarm")
    }

    fn page_count(&self) -> Option<usize> {
        self.pages.as_ref().map(Vec::len)
    }
}

impl Drop for LeaseRollback {
    fn drop(&mut self) {
        // Securely zero every store byte page before releasing it, so a failure
        // path (cold_install rejected, adopt_page out of range, or any commit
        // rollback) never leaves a fresh Box with resident bytes in the
        // allocator. This is the AD-3 "failed transaction bytes unreachable"
        // guarantee at the byte level.
        for mut page in std::mem::take(&mut self.pages).into_iter().flatten() {
            super::guest_memory::securely_zero_bytes(&mut page[..]);
        }
        if let (Some(store), Some(lease)) = (&self.store, self.lease) {
            if let Ok(mut store) = store.lock() {
                let _ = store.quarantine_leased(lease);
            }
        }
    }
}

/// Cross-transaction pages that have passed the store lease guard but have
/// not yet become part of the prepared transaction memory.  They can contain
/// the prior transaction's clean bytes, so every abandoned path must scrub
/// them before the allocator can reuse the Box.
#[derive(Debug, Default)]
struct AdoptedPages(BTreeMap<u32, Box<[u8; MEMORY_PAGE_SIZE as usize]>>);

impl Drop for AdoptedPages {
    fn drop(&mut self) {
        for page in self.0.values_mut() {
            super::guest_memory::securely_zero_bytes(&mut page[..]);
        }
    }
}

/// Scrub unpublished bytes on every prepare error, including an error in a
/// later batch operation after store pages have moved out of AdoptedPages.
struct ScratchMemory(Option<GuestMemory>);

impl Drop for ScratchMemory {
    fn drop(&mut self) {
        if let Some(memory) = self.0.as_mut() {
            memory.reclaim();
        }
    }
}

pub struct MemoryTransaction<'a> {
    tables: MemoryViewTable,
    execution_view: Option<u32>,
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    defer_user_permissions: bool,
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    defer_current_user_view: bool,
    pending: Vec<PendingWrite>,
    #[cfg(feature = "page-restore-copy-diagnostics")]
    page_restore_indices: BTreeSet<usize>,
    /// The host's artifact table, which `MEM_MAP_IMAGE` reads. Absent when the VM
    /// has no deployed images, in which case that operation has nothing to install.
    images: Option<&'a DomainImageCache>,
    /// Owners whose image writes are baseline construction rather than runtime
    /// mutation. Their physical dirty set is reset immediately before publish.
    baseline_reset_owners: BTreeSet<u32>,
    /// Views whose ACTIVE backing is retired only after all staged memory writes
    /// have reached the private backend clone, so harvest observes the complete
    /// generation without touching live state.
    pending_retire_views: Vec<u32>,
    /// Successful pressure-driven evictions staged with this transaction.
    pending_evicted_owners: Vec<u32>,
    /// Successful resident restores staged with this transaction.
    pending_restored_owners: Vec<u32>,
    /// The factory-owned cross-transaction backing store, when this VM was booted
    /// through the TxPlane factory. Resident restore consults it for a retired
    /// backing this VM does not yet hold (AD-3 cross-transaction path).
    host_backing_store: Option<Arc<Mutex<HostBackingStore>>>,
    /// Arena byte pages adopted during a cross-transaction resident restore, keyed
    /// by their absolute backend page in the newly allocated mapping skeleton.
    /// Selected reset recipes have already been applied to these same owned Boxes;
    /// every other private page retains its previous transaction's bytes.
    adopted_pages: AdoptedPages,
    /// Store restoration follows earlier ABI operations and precedes outputs
    /// staged after activation. Preserve that position in the deferred writes.
    adoption_boundary: usize,
    /// Quarantines a cross-transaction store lease unless commit succeeds.
    lease_rollback: LeaseRollback,
    #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
    cleanup_path: Option<&'static str>,
    #[cfg(feature = "test-support")]
    test_support: Option<TxPlaneTestContext>,
}

/// Shared unpublished logical state. Host publication never exports these
/// scratch pages to live GuestMemory. Restore rollback remains armed until the
/// corresponding backend and logical state have both been installed.
#[derive(Debug)]
struct PreparedMemoryState {
    #[cfg(all(
        feature = "e07-transport",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    g2_materialization: (u64, u64),
    #[cfg(all(
        feature = "e07-transport",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    g2_projections: (u64, u64, u64),
    tables: MemoryViewTable,
    memory: GuestMemory,
    written: BTreeSet<u32>,
    lease_rollback: LeaseRollback,
    #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
    cleanup_path: Option<&'static str>,
    #[cfg(feature = "test-support")]
    test_support: Option<TxPlaneTestContext>,
    #[cfg(feature = "test-support")]
    published_events: Vec<super::test_support::TxPlaneExecutionEvent>,
}

impl PreparedMemoryState {
    fn publish_software(
        mut self,
        tables: &mut MemoryViewTable,
        memory: &mut GuestMemory,
    ) -> Result<(), String> {
        #[cfg(feature = "g5-metadata-diagnostics")]
        let _phase = super::metadata_diagnostics::PhaseSpan::enter("publish");
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        let _probe = crate::e07_cleanup::clock_for(self.cleanup_path, "software_publish_ns");
        for page in &self.written {
            #[cfg(feature = "e07-object-source")]
            if let Some(source) = self.memory.private_source_page(*page) {
                memory.adopt_private_source(*page, source)?;
                continue;
            }
            if let Some(bytes) = self.memory.release_page(*page) {
                memory.adopt_page(*page, bytes)?;
            }
        }
        // release_page does not change dirty bits. Transfer only after every
        // fallible adoption; scratch Drop still clears and frees the old log.
        #[cfg(not(feature = "g5-metadata-diagnostics"))]
        memory.publish_dirty_words_from(&mut self.memory);
        #[cfg(feature = "g5-metadata-diagnostics")]
        super::metadata_diagnostics::measure("m3.publish_transfer", 1, 0, || {
            memory.publish_dirty_words_from(&mut self.memory);
        });
        self.publish_tables(tables);
        #[cfg(feature = "page-restore-copy-diagnostics")]
        super::page_restore_copy_diagnostics::published();
        Ok(())
    }

    fn publish_tables(mut self, tables: &mut MemoryViewTable) {
        #[cfg(feature = "g5-metadata-diagnostics")]
        let _phase = super::metadata_diagnostics::PhaseSpan::enter("publish_tables");
        #[cfg(all(
            feature = "e07-transport",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        {
            // With deferred sources these are logical CLONE requests, not
            // performed copies. Actual bytes are observed at materialization.
            #[cfg(not(feature = "e07-object-source"))]
            {
                crate::e07_transport::add("initial_clone_operations", self.g2_materialization.0);
                crate::e07_transport::add("initial_clone_bytes", self.g2_materialization.1);
            }
            #[cfg(feature = "e07-object-source")]
            crate::e07_transport::add("logical_clone_bytes", self.g2_materialization.1);
            crate::e07_transport::add("mapped_pages", self.g2_projections.0);
            crate::e07_transport::add("unmapped_pages", self.g2_projections.1);
            crate::e07_transport::add("permission_updates", self.g2_projections.2);
        }
        std::mem::swap(tables, &mut self.tables);
        self.lease_rollback.disarm();
        #[cfg(feature = "test-support")]
        if let Some(context) = &self.test_support {
            for event in self.published_events.drain(..) {
                context.record(event);
            }
        }
    }
}

impl Drop for PreparedMemoryState {
    fn drop(&mut self) {
        #[cfg(feature = "g5-metadata-diagnostics")]
        let _phase = super::metadata_diagnostics::PhaseSpan::enter("retire_scratch");
        // These are unpublished scratch copies, not canonical or shared pages.
        self.memory.reclaim();
        #[cfg(feature = "g5-metadata-diagnostics")]
        self.tables.diagnostic_drop_fields();
    }
}

/// Complete unpublished Host transaction, including response bytes, logical
/// evidence and the restore rollback guard. The table borrow excludes Guest
/// execution until this candidate is installed or dropped.
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[derive(Debug)]
#[must_use = "the prepared canonical generation and USER windows must be installed or the Host engine must terminate"]
pub struct PreparedHostMemoryCommit<'t> {
    publication: super::host_mmu::publication::PublishedAccessContext,
    canonical: PreparedCanonicalPageStore,
    kernel_windows: PreparedExecutionWindows<PublishedKernelWindows>,
    user_windows: BTreeMap<u32, PreparedExecutionWindows<PublishedUserWindows>>,
    logical: PreparedMemoryState,
    live_tables: &'t mut MemoryViewTable,
}

/// A candidate may retain an already-published D/F window only after its
/// exact backing lease, page offsets and final protections were compared while
/// the old publication was still live.  `Reuse` carries no old capability: the
/// runtime remains the sole owner until its install path validates and moves it.
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[derive(Debug)]
enum PreparedExecutionWindows<T> {
    Fresh(T),
    Reuse,
    /// Logical authority is current; the retained physical window is not selectable.
    Deferred,
    PermissionOnly(super::host_mmu::execution::ExecutionProtectionDelta),
    AliasDelta(super::host_mmu::execution::ExecutionMappingDelta),
    Rebind {
        donor_view_id: u32,
        execution_epoch: u64,
        update: CandidateWindowUpdate,
    },
}

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
impl PreparedHostMemoryCommit<'_> {
    pub(crate) fn bind_engine(&mut self, engine_id: u64) {
        self.publication.engine_id = engine_id;
    }
    pub(crate) fn engine_id(&self) -> u64 {
        self.publication.engine_id
    }
    #[must_use]
    pub fn expected_previous_generation(&self) -> u64 {
        self.canonical.expected_previous_generation()
    }

    #[must_use]
    pub fn canonical(&self) -> &CanonicalPageStore {
        self.canonical.store()
    }

    #[must_use]
    pub fn user_windows(&self, view_id: u32) -> Option<&PublishedUserWindows> {
        match self.user_windows.get(&view_id) {
            Some(PreparedExecutionWindows::Fresh(windows)) => Some(windows),
            Some(
                PreparedExecutionWindows::Reuse
                | PreparedExecutionWindows::Deferred
                | PreparedExecutionWindows::PermissionOnly(_)
                | PreparedExecutionWindows::AliasDelta(_)
                | PreparedExecutionWindows::Rebind { .. },
            )
            | None => None,
        }
    }

    #[must_use]
    pub fn kernel_windows(&self) -> &PublishedKernelWindows {
        match &self.kernel_windows {
            PreparedExecutionWindows::Fresh(windows) => windows,
            PreparedExecutionWindows::Reuse
            | PreparedExecutionWindows::Deferred
            | PreparedExecutionWindows::PermissionOnly(_)
            | PreparedExecutionWindows::AliasDelta(_)
            | PreparedExecutionWindows::Rebind { .. } => {
                panic!("a reused Kernel window is owned by the live Host runtime")
            }
        }
    }

    pub(crate) fn reuses_kernel_windows(&self) -> bool {
        !matches!(self.kernel_windows, PreparedExecutionWindows::Fresh(_))
    }

    pub(crate) fn retains_old_user_window(&self, view_id: u32) -> bool {
        self.user_windows
            .get(&view_id)
            .is_some_and(|prepared| !matches!(prepared, PreparedExecutionWindows::Fresh(_)))
            || self.user_windows.values().any(|prepared| {
                matches!(
                    prepared,
                    PreparedExecutionWindows::Rebind { donor_view_id, .. }
                        if *donor_view_id == view_id
                )
            })
    }

    #[cfg(test)]
    pub(crate) fn rebinds_user_window_for_test(&self, view_id: u32, donor_view_id: u32) -> bool {
        matches!(
            self.user_windows.get(&view_id),
            Some(PreparedExecutionWindows::Rebind {
                donor_view_id: actual,
                ..
            }) if *actual == donor_view_id
        )
    }

    /// Check every promised retained window before the install path invalidates
    /// the old publication or closes a single alias.
    pub(crate) fn validate_reused_execution_windows(
        &self,
        kernel: Option<&PublishedKernelWindows>,
        users: &BTreeMap<u32, PublishedUserWindows>,
    ) -> Result<(), String> {
        if self.reuses_kernel_windows() && kernel.is_none() {
            return Err("Host candidate promised to reuse missing KERNEL windows".into());
        }
        for (&view_id, prepared) in &self.user_windows {
            match prepared {
                PreparedExecutionWindows::Fresh(_) => {}
                PreparedExecutionWindows::Rebind { donor_view_id, .. } => {
                    if !users.contains_key(donor_view_id) {
                        return Err(format!(
                            "Host candidate promised to rebind missing USER window {donor_view_id} as {view_id}"
                        ));
                    }
                }
                _ if !users.contains_key(&view_id) => {
                    return Err(format!(
                        "Host candidate promised to reuse missing USER windows for view {view_id}"
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub(crate) fn apply_execution_deltas(
        &self,
        mut kernel: Option<&mut PublishedKernelWindows>,
        users: &mut BTreeMap<u32, PublishedUserWindows>,
    ) -> Result<(), String> {
        match &self.kernel_windows {
            PreparedExecutionWindows::PermissionOnly(delta) => kernel
                .as_deref_mut()
                .ok_or_else(|| "missing retained KERNEL window".to_string())?
                .apply_protection_delta(delta)
                .map_err(|error| error.to_string())?,
            PreparedExecutionWindows::AliasDelta(delta) => kernel
                .as_deref_mut()
                .ok_or_else(|| "missing retained KERNEL window".to_string())?
                .apply_mapping_delta(delta)
                .map_err(|error| error.to_string())?,
            PreparedExecutionWindows::Rebind { .. } => {
                return Err("KERNEL window cannot use USER identity rebind".into());
            }
            PreparedExecutionWindows::Deferred => {
                return Err("KERNEL window cannot defer permissions".into());
            }
            PreparedExecutionWindows::Fresh(_) | PreparedExecutionWindows::Reuse => {}
        }
        for (&view_id, prepared) in &self.user_windows {
            match prepared {
                PreparedExecutionWindows::PermissionOnly(delta) => users
                    .get_mut(&view_id)
                    .ok_or_else(|| format!("missing retained USER window {view_id}"))?
                    .apply_protection_delta(delta)
                    .map_err(|error| error.to_string())?,
                PreparedExecutionWindows::AliasDelta(delta) => users
                    .get_mut(&view_id)
                    .ok_or_else(|| format!("missing retained USER window {view_id}"))?
                    .apply_mapping_delta(delta)
                    .map_err(|error| error.to_string())?,
                PreparedExecutionWindows::Rebind {
                    donor_view_id,
                    update,
                    ..
                } => {
                    let windows = users.get_mut(donor_view_id).ok_or_else(|| {
                        format!("missing retained USER donor window {donor_view_id}")
                    })?;
                    match update {
                        CandidateWindowUpdate::Exact => {}
                        CandidateWindowUpdate::PermissionOnly(delta) => windows
                            .apply_protection_delta(delta)
                            .map_err(|error| error.to_string())?,
                        CandidateWindowUpdate::AliasDelta(delta) => windows
                            .apply_mapping_delta(delta)
                            .map_err(|error| error.to_string())?,
                        CandidateWindowUpdate::Replace => {
                            return Err("incompatible USER donor reached install".into());
                        }
                    }
                }
                PreparedExecutionWindows::Fresh(_)
                | PreparedExecutionWindows::Reuse
                | PreparedExecutionWindows::Deferred => {}
            }
        }
        Ok(())
    }

    #[must_use]
    pub(crate) fn publish_with_retained_windows(
        self,
        retained_kernel: Option<PublishedKernelWindows>,
        mut retained_users: BTreeMap<u32, PublishedUserWindows>,
    ) -> (
        CanonicalPageStore,
        super::host_mmu::execution::PublishedKernelWindows,
        BTreeMap<u32, super::host_mmu::execution::PublishedUserWindows>,
        super::host_mmu::publication::PublishedAccessContext,
    ) {
        let next_generation = self.canonical.store().generation();
        let reuse_kernel_windows = self.reuses_kernel_windows();
        let canonical = self.canonical.publish();
        let mut kernel = match self.kernel_windows {
            PreparedExecutionWindows::Fresh(windows) => windows,
            PreparedExecutionWindows::Reuse
            | PreparedExecutionWindows::Deferred
            | PreparedExecutionWindows::PermissionOnly(_)
            | PreparedExecutionWindows::AliasDelta(_)
            | PreparedExecutionWindows::Rebind { .. } => {
                retained_kernel.expect("retained KERNEL windows were validated before publication")
            }
        };
        if reuse_kernel_windows {
            kernel.rebind_canonical_generation(next_generation);
        }
        let users = self
            .user_windows
            .into_iter()
            .map(|(view_id, prepared)| {
                let deferred = matches!(prepared, PreparedExecutionWindows::Deferred);
                #[cfg(feature = "mmu-flow-profile")]
                let exact_resume = matches!(prepared, PreparedExecutionWindows::Reuse)
                    && retained_users
                        .get(&view_id)
                        .is_some_and(|windows| windows.permissions_deferred());
                let mut windows = match prepared {
                    PreparedExecutionWindows::Fresh(windows) => windows,
                    PreparedExecutionWindows::Reuse
                    | PreparedExecutionWindows::Deferred
                    | PreparedExecutionWindows::PermissionOnly(_)
                    | PreparedExecutionWindows::AliasDelta(_) => retained_users
                        .remove(&view_id)
                        .expect("retained USER windows were validated before publication"),
                    PreparedExecutionWindows::Rebind {
                        donor_view_id,
                        execution_epoch,
                        ..
                    } => {
                        let mut windows = retained_users
                            .remove(&donor_view_id)
                            .expect("retained USER donor window was validated before publication");
                        windows.rebind_identity(view_id, execution_epoch);
                        windows
                    }
                };
                windows.set_permissions_deferred(deferred);
                #[cfg(feature = "mmu-flow-profile")]
                if exact_resume {
                    super::mmu_flow_profile::increment(
                        super::mmu_flow_profile::Counter::HostDeferredExactResumes,
                    );
                }
                (view_id, windows)
            })
            .collect();
        debug_assert!(retained_users.is_empty());
        self.logical.publish_tables(self.live_tables);
        (canonical, kernel, users, self.publication)
    }
}

impl<'a> MemoryTransaction<'a> {
    /// Build only the root's canonical backing before USER execution. All
    /// temporary projections are retired in this same unpublished transaction.
    pub(crate) fn prepare_initial_staging(
        &mut self,
        load_handle: u32,
    ) -> Result<(), HCallStatusV1> {
        #[cfg(feature = "mmu-flow-profile")]
        use super::mmu_flow_profile::Phase;
        #[cfg(feature = "mmu-flow-profile")]
        let mut resolve_profile = staging_phase(Phase::InitialStagingResolveCreate);
        let plan = self
            .images
            .and_then(|images| images.resolve_load(load_handle))
            .ok_or(HCALL_INVALID_HANDLE)?;
        let key = plan.key().to_bytes();
        if self.tables.initial_staging.is_some() || self.tables.backing_load_identity(0).is_some() {
            return Err(HCALL_CONFLICT);
        }
        let view = self.create_view(0, load_handle)?;
        #[cfg(feature = "mmu-flow-profile")]
        finish_staging_phase(&mut resolve_profile);
        #[cfg(feature = "mmu-flow-profile")]
        let mut lookup_profile = staging_phase(Phase::InitialStagingLookup);
        let retained = if let Some(store) = &self.host_backing_store {
            let store = store.lock().map_err(|_| HCALL_CONFLICT)?;
            store.lookup_retired_by_key(key).is_some() || store.has_evicted_by_key(key)
        } else {
            false
        };
        #[cfg(feature = "mmu-flow-profile")]
        finish_staging_phase(&mut lookup_profile);
        #[cfg(feature = "mmu-flow-profile")]
        let mut activate_profile = staging_phase(Phase::InitialStagingActivate);
        if retained {
            self.activate_created_view(view, 0, load_handle, true)?;
        } else {
            self.activate_domain_baseline(view, 0, load_handle)?;
        }
        #[cfg(feature = "mmu-flow-profile")]
        finish_staging_phase(&mut activate_profile);
        #[cfg(feature = "mmu-flow-profile")]
        let mut retire_profile = staging_phase(Phase::InitialStagingRetire);
        self.retire_backing(view)?;
        self.tables.initial_staging = Some((0, key));
        #[cfg(feature = "mmu-flow-profile")]
        finish_staging_phase(&mut retire_profile);
        // Population only: do not walk/clone pages or add clocks to individual
        // writes. Count successful staging preparation, not published commits.
        #[cfg(feature = "mmu-flow-profile")]
        if super::mmu_flow_profile::is_active(
            super::mmu_flow_profile::Phase::FactoryBootstrapInitialStaging,
        ) {
            use super::mmu_flow_profile::{Counter, increment, increment_by};
            increment(if retained {
                Counter::InitialStagingRetained
            } else {
                Counter::InitialStagingFresh
            });
            increment_by(
                Counter::InitialStagingPendingWrites,
                self.pending.len() as u64,
            );
            for (counter, amount) in [
                Counter::InitialStagingZeroOps,
                Counter::InitialStagingZeroBytes,
                Counter::InitialStagingCopyOps,
                Counter::InitialStagingCopyBytes,
                Counter::InitialStagingBytesOps,
                Counter::InitialStagingBytesBytes,
            ]
            .into_iter()
            .zip(staging_pending_traffic(&self.pending))
            {
                increment_by(counter, amount);
            }
        }
        Ok(())
    }
    /// The gate supplies this identity; request bytes cannot select a generation.
    pub(crate) fn set_execution_view(&mut self, view: Option<u32>) {
        self.execution_view = view;
    }

    /// Called only by the KERNEL HCALL gate. No request field can opt in.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn defer_user_permissions_until_context(&mut self, retiring_current_view: bool) {
        self.defer_user_permissions = true;
        self.defer_current_user_view = retiring_current_view;
    }

    /// Start from a private copy of the published tables.
    pub fn begin(tables: &MemoryViewTable) -> Self {
        #[cfg(feature = "g5-metadata-diagnostics")]
        let _phase = super::metadata_diagnostics::PhaseSpan::enter("begin");
        #[cfg(feature = "g5-metadata-diagnostics")]
        let _clone_scope = super::metadata_diagnostics::Scope::enter("txn_clone");
        #[cfg(feature = "g5-metadata-diagnostics")]
        super::metadata_diagnostics::count("m1_txn_candidates",1);
        #[cfg(feature = "restore-lookup-diagnostics")]
        let _restore_clone_scope = super::restore_lookup_diagnostics::CloneScope::enter("txn");
        Self {
            tables: tables.clone(),
            execution_view: None,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            defer_user_permissions: false,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            defer_current_user_view: false,
            pending: Vec::new(),
            #[cfg(feature = "page-restore-copy-diagnostics")]
            page_restore_indices: BTreeSet::new(),
            images: None,
            baseline_reset_owners: BTreeSet::new(),
            pending_retire_views: Vec::new(),
            pending_evicted_owners: Vec::new(),
            pending_restored_owners: Vec::new(),
            host_backing_store: None,
            adopted_pages: AdoptedPages::default(),
            adoption_boundary: 0,
            lease_rollback: LeaseRollback::none(),
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            cleanup_path: None,
            #[cfg(feature = "test-support")]
            test_support: None,
        }
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn evict_retired_backing(&mut self, owner_slot: u32) -> Result<(), String> {
        self.tables
            .evict_retired_backing(owner_slot)
            .map_err(|error| format!("evict retired backing: {error:?}"))
    }

    /// Start a transaction that may also install deployed images.
    pub fn begin_with_images(tables: &MemoryViewTable, images: &'a DomainImageCache) -> Self {
        #[cfg(feature = "g5-metadata-diagnostics")]
        let _phase = super::metadata_diagnostics::PhaseSpan::enter("begin");
        #[cfg(feature = "g5-metadata-diagnostics")]
        let _clone_scope = super::metadata_diagnostics::Scope::enter("txn_clone");
        #[cfg(feature = "g5-metadata-diagnostics")]
        super::metadata_diagnostics::count("m1_txn_candidates",1);
        #[cfg(feature = "restore-lookup-diagnostics")]
        let _restore_clone_scope = super::restore_lookup_diagnostics::CloneScope::enter("txn");
        Self {
            tables: tables.clone(),
            execution_view: None,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            defer_user_permissions: false,
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            defer_current_user_view: false,
            pending: Vec::new(),
            #[cfg(feature = "page-restore-copy-diagnostics")]
            page_restore_indices: BTreeSet::new(),
            images: Some(images),
            baseline_reset_owners: BTreeSet::new(),
            pending_retire_views: Vec::new(),
            pending_evicted_owners: Vec::new(),
            pending_restored_owners: Vec::new(),
            host_backing_store: None,
            adopted_pages: AdoptedPages::default(),
            adoption_boundary: 0,
            lease_rollback: LeaseRollback::none(),
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            cleanup_path: None,
            #[cfg(feature = "test-support")]
            test_support: None,
        }
    }

    /// Attach the factory-owned cross-transaction backing store so a resident
    /// restore of a retired backing this VM does not yet hold can consult it.
    pub fn with_host_backing_store(mut self, store: Option<Arc<Mutex<HostBackingStore>>>) -> Self {
        self.host_backing_store = store;
        self
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn attach_test_support(&mut self, context: TxPlaneTestContext) {
        self.test_support = Some(context);
    }

    /// Instantiate one region of a domain being installed.
    ///
    /// Code and read-only data bind the artifact's own spans, so every slot running
    /// the domain shares those pages (§4.1 step 5). Writable regions get their own
    /// span: the data region is cloned from the artifact's template, heap and stack
    /// are fresh zero pages.
    fn install_region(
        &mut self,
        region: &ImageRegion,
        artifact: &DomainArtifact,
        view_id: u32,
        created: &mut Vec<u32>,
    ) -> Result<Option<u32>, HCallStatusV1> {
        let (span, owned) = match region.kind {
            RegionKind::Code => (artifact.spans.code, false),
            RegionKind::Rodata => (artifact.spans.rodata, false),
            RegionKind::Data => {
                let template = artifact.spans.data_template;
                if template == 0 {
                    // A data region with no template is still private zero pages.
                    let (handle, write) = self
                        .tables
                        .alloc_zero_span(region.pages)
                        .map_err(to_status)?;
                    self.pending.push(write);
                    (handle, true)
                } else {
                    let (handle, write) = self
                        .tables
                        .clone_span(template, 0, region.pages)
                        .map_err(to_status)?;
                    self.pending.push(write);
                    (handle, true)
                }
            }
            RegionKind::Heap | RegionKind::Stack => {
                let (handle, write) = self
                    .tables
                    .alloc_zero_span(region.pages)
                    .map_err(to_status)?;
                self.pending.push(write);
                (handle, true)
            }
        };
        if span == 0 {
            // The layout claims a region the artifact has no section for.
            return Err(HCALL_INVALID_HANDLE);
        }
        self.tables
            .bind_global(region.base, region.pages, span, 0, region.perm)
            .map_err(to_status)?;
        self.tables
            .set_view_perm(view_id, region.base, region.pages, PAGE_U | region.perm)
            .map_err(to_status)?;
        if owned {
            created.push(span);
            return Ok(Some(span));
        }
        Ok(None)
    }

    fn directory_regions(
        member: &MemberDirectoryEntry,
        member_base: u32,
    ) -> Result<Vec<ImageRegion>, HCallStatusV1> {
        let mut regions: Vec<ImageRegion> = Vec::new();
        for page in &member.pages {
            let kind = match page.class {
                MemberPageClass::Code => RegionKind::Code,
                MemberPageClass::Rodata => RegionKind::Rodata,
                MemberPageClass::Data | MemberPageClass::Bss => RegionKind::Data,
                MemberPageClass::Heap => RegionKind::Heap,
                MemberPageClass::Stack => RegionKind::Stack,
                _ => return Err(HCALL_INVALID_ARGUMENT),
            };
            let base = member_base
                .checked_add(page.member_page_offset)
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            let perm = match kind {
                RegionKind::Code => PAGE_R | PAGE_X,
                RegionKind::Rodata => PAGE_R,
                RegionKind::Data | RegionKind::Heap | RegionKind::Stack => PAGE_R | PAGE_W,
            };
            if let Some(previous) = regions.last_mut()
                && previous.kind == kind
                && previous.base.checked_add(
                    previous
                        .pages
                        .checked_mul(MEMORY_PAGE_SIZE)
                        .ok_or(HCALL_OUT_OF_BOUNDS)?,
                ) == Some(base)
            {
                previous.pages = previous.pages.checked_add(1).ok_or(HCALL_OUT_OF_BOUNDS)?;
            } else {
                regions.push(ImageRegion {
                    kind,
                    base,
                    pages: 1,
                    perm,
                });
            }
        }
        Ok(regions)
    }

    fn rebuild_member_page(
        artifact: &DomainArtifact,
        page: &MemberPageBlueprint,
        member_base: u32,
    ) -> Result<[u8; MEMORY_PAGE_SIZE as usize], HCallStatusV1> {
        let recipe = page.reset.as_ref().ok_or(HCALL_INVALID_ARGUMENT)?;
        let data_template = artifact
            .section(section_kind::DATA_TEMPLATE)
            .map(|(_, content)| content)
            .unwrap_or(&[]);
        let template = match recipe.base {
            PageResetBaseV1::TemplatePage {
                artifact_digest: _,
                artifact_page_index,
                initialized_len,
            } => {
                let start = artifact_page_index
                    .checked_mul(MEMORY_PAGE_SIZE)
                    .ok_or(HCALL_OUT_OF_BOUNDS)? as usize;
                let end = start
                    .checked_add(initialized_len as usize)
                    .ok_or(HCALL_OUT_OF_BOUNDS)?;
                let initialized = data_template.get(start..end).ok_or(HCALL_INVALID_HANDLE)?;
                Some(VerifiedTemplatePageV1 {
                    artifact_digest: artifact.header.image_hash,
                    artifact_page_index,
                    initialized,
                })
            }
            PageResetBaseV1::ZeroPage => None,
        };
        let mut rebuilt = [0u8; MEMORY_PAGE_SIZE as usize];
        recipe
            .apply_to_page(&mut rebuilt, member_base, template)
            .map_err(|_| HCALL_INVALID_ARGUMENT)?;
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        crate::e07_cleanup::reset_page(page, member_base);
        Ok(rebuilt)
    }

    fn apply_member_reset_recipes(
        &mut self,
        artifact: &DomainArtifact,
        member: &MemberDirectoryEntry,
        member_base: u32,
    ) -> Result<(), HCallStatusV1> {
        for page in &member.pages {
            if page.reset.is_none() {
                continue;
            }
            let rebuilt = Self::rebuild_member_page(artifact, page, member_base)?;
            let target = member_base
                .checked_add(page.member_page_offset)
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            self.write_bound_bytes(target, &rebuilt)?;
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            {
                crate::e07_cleanup::add("reset_write_pages", 1);
                crate::e07_cleanup::add("reset_write_bytes", u64::from(MEMORY_PAGE_SIZE));
            }
        }
        Ok(())
    }

    /// Apply the artifact's base relocations to the slot's private data pages.
    ///
    /// V1 only defines `BASE32` writes into private writable data, so
    /// a target outside the data region — a code page in particular — is refused. The
    /// base is the *image* base rather than the slot base, because the artifact carries
    /// intra-domain addresses only; see [`DomainRelocV1::addend`].
    fn apply_relocations(
        &mut self,
        artifact: &DomainArtifact,
        data_span: Option<u32>,
        data_size: u32,
        image_base: u32,
    ) -> Result<(), HCallStatusV1> {
        let Some((_, table)) = artifact.section(section_kind::RELOCATION_TABLE) else {
            return Ok(());
        };
        let Some(span) = data_span else {
            // Relocations with no private data region to write into.
            return Err(HCALL_INVALID_ARGUMENT);
        };
        let (backend_page, _) = self
            .tables
            .span_backend_page(span)
            .ok_or(HCALL_INVALID_HANDLE)?;

        for chunk in table.chunks_exact(DomainRelocV1::BYTE_LEN) {
            let reloc = artifact
                .data_relocation(chunk)
                .ok_or(HCALL_INVALID_ARGUMENT)?;
            if reloc.reloc_type != DOMAIN_RELOC_BASE32 || reloc.reserved != 0 {
                return Err(HCALL_INVALID_ARGUMENT);
            }
            let end = reloc
                .target_offset
                .checked_add(4)
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            if end > data_size || reloc.target_offset % 4 != 0 {
                return Err(HCALL_OUT_OF_BOUNDS);
            }
            self.pending.push(PendingWrite::Bytes {
                backend_page,
                offset_in_span: reloc.target_offset,
                data: reloc.resolve(image_base).to_le_bytes().to_vec(),
            });
        }
        Ok(())
    }

    /// Stage literal bytes through bindings created earlier in this transaction.
    /// This is the CREATE_VIEW baseline path: the kernel owns the spans and the
    /// response handles, while the host owns the image contents written into them.
    fn write_bound_bytes(
        &mut self,
        virtual_address: u32,
        data: &[u8],
    ) -> Result<(), HCallStatusV1> {
        if data.is_empty() {
            return Ok(());
        }
        let len = u32::try_from(data.len()).map_err(|_| HCALL_OUT_OF_BOUNDS)?;
        let segments = self
            .tables
            .kernel_backend_address(virtual_address, len)
            .map_err(to_status)?;
        let mut cursor = 0usize;
        for (physical, segment_len) in segments {
            let end = cursor + segment_len as usize;
            self.pending.push(PendingWrite::Bytes {
                backend_page: physical / MEMORY_PAGE_SIZE,
                offset_in_span: physical % MEMORY_PAGE_SIZE,
                data: data[cursor..end].to_vec(),
            });
            cursor = end;
        }
        Ok(())
    }

    /// Stage an HCALL response through the transaction's final kernel-only map.
    ///
    /// This makes response publication part of the same backing/table commit.
    /// A batch that unmaps or declassifies its own response buffer is rejected
    /// while the live mapping is still intact and can receive the failure record.
    pub fn stage_kernel_output(
        &mut self,
        virtual_address: u32,
        data: &[u8],
    ) -> Result<(), HCallStatusV1> {
        let len = u32::try_from(data.len()).map_err(|_| HCALL_OUT_OF_BOUNDS)?;
        let segments = self
            .tables
            .translate_kernel_only(virtual_address, len, AccessKind::Write)
            .map_err(to_status)?;
        let mut cursor = 0usize;
        for (physical, segment_len) in segments {
            let end = cursor + segment_len as usize;
            self.pending.push(PendingWrite::Bytes {
                backend_page: physical / MEMORY_PAGE_SIZE,
                offset_in_span: physical % MEMORY_PAGE_SIZE,
                data: data[cursor..end].to_vec(),
            });
            cursor = end;
        }
        Ok(())
    }

    /// Stage bytes owned by the interpreter itself, such as its read-only
    /// control-page observations. This intentionally resolves the host-owned
    /// backend directly: KERNEL write permission is neither required nor
    /// granted, and the write still commits atomically with the memory tables.
    pub fn stage_interpreter_output(
        &mut self,
        virtual_address: u32,
        data: &[u8],
    ) -> Result<(), HCallStatusV1> {
        let len = u32::try_from(data.len()).map_err(|_| HCALL_OUT_OF_BOUNDS)?;
        let segments = self
            .tables
            .kernel_backend_address(virtual_address, len)
            .map_err(to_status)?;
        let mut cursor = 0usize;
        for (physical, segment_len) in segments {
            let end = cursor + segment_len as usize;
            self.pending.push(PendingWrite::Bytes {
                backend_page: physical / MEMORY_PAGE_SIZE,
                offset_in_span: physical % MEMORY_PAGE_SIZE,
                data: data[cursor..end].to_vec(),
            });
            cursor = end;
        }
        Ok(())
    }

    /// Derive the Suite 4 inbound-envelope regions from the sealed load plan
    /// and the staged view generation.  These rows are Host output authority:
    /// no address or member identity is accepted from guest memory.
    pub fn suite4_member_envelope_regions(
        &self,
        view_id: u32,
        domain_load_handle: u32,
    ) -> Result<Vec<MemberEnvelopeRegionV1>, HCallStatusV1> {
        let images = self.images.ok_or(HCALL_NOT_FOUND)?;
        if let Some(load) = images.resolve_prepared_load(domain_load_handle) {
            let metadata = self
                .tables
                .resolve_view(view_id)
                .ok_or(HCALL_INVALID_HANDLE)?;
            if metadata.execution_epoch == 0 {
                return Err(HCALL_INVALID_ARGUMENT);
            }
            let members = load
                .member_envelopes
                .iter()
                .map(|(member_index, envelope_base)| {
                    self.tables
                        .validate_user_range(
                            view_id,
                            *envelope_base,
                            MEMBER_ENVELOPE_CAPACITY_V1,
                            AccessKind::Write,
                        )
                        .map_err(to_status)?;
                    Ok(MemberEnvelopeRegionV1::new(
                        *member_index,
                        *envelope_base,
                        metadata.execution_epoch as u32,
                    ))
                })
                .collect::<Result<Vec<_>, HCallStatusV1>>()?;
            let member_indices = load
                .member_envelopes
                .iter()
                .map(|(member_index, _)| *member_index)
                .collect::<Vec<_>>();
            if !MemberEnvelopeRegionV1::validate_set_for_members(
                &members,
                &member_indices,
                metadata.execution_epoch as u32,
            ) {
                return Err(HCALL_INVALID_ARGUMENT);
            }
            return Ok(members);
        }
        let metadata = self
            .tables
            .resolve_view(view_id)
            .ok_or(HCALL_INVALID_HANDLE)?;
        if metadata.execution_epoch == 0 {
            return Err(HCALL_INVALID_ARGUMENT);
        }

        if let Some(alias) = images.resolve_load_alias(domain_load_handle) {
            let artifact = images
                .resolve(alias.image_handle)
                .ok_or(HCALL_INVALID_HANDLE)?;
            let geometry = plan_slot_geometry(
                &artifact.header.layout,
                artifact.header.domain_entry_offset,
                metadata.slot_base,
                self.tables.slot_span(),
            )
            .map_err(|_| HCALL_OUT_OF_BOUNDS)?;
            let expected_image_base = metadata
                .slot_base
                .checked_add(alias.member_base_offset)
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            if geometry.image_base != expected_image_base {
                return Err(HCALL_INVALID_ARGUMENT);
            }
            let heap = geometry
                .region(RegionKind::Heap)
                .ok_or(HCALL_INVALID_ARGUMENT)?;
            let heap_len = heap
                .pages
                .checked_mul(MEMORY_PAGE_SIZE)
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            if heap_len < MEMBER_ENVELOPE_CAPACITY_V1 {
                return Err(HCALL_OUT_OF_BOUNDS);
            }
            self.tables
                .validate_user_range(
                    view_id,
                    heap.base,
                    MEMBER_ENVELOPE_CAPACITY_V1,
                    AccessKind::Write,
                )
                .map_err(to_status)?;
            let region = MemberEnvelopeRegionV1::new(
                alias.member_index,
                heap.base,
                metadata.execution_epoch as u32,
            );
            if !MemberEnvelopeRegionV1::validate_set_for_members(
                &[region],
                &[alias.member_index],
                metadata.execution_epoch as u32,
            ) {
                return Err(HCALL_INVALID_ARGUMENT);
            }
            return Ok(vec![region]);
        }

        let Some(plan) = images.resolve_load(domain_load_handle) else {
            return Err(HCALL_INVALID_HANDLE);
        };

        let mut regions = Vec::with_capacity(plan.canonical_plan().load_member_set.len());
        for &member_index in &plan.canonical_plan().load_member_set {
            let member = plan
                .canonical_plan()
                .members
                .get(member_index as usize)
                .filter(|member| member.member_index == member_index)
                .ok_or(HCALL_INVALID_HANDLE)?;
            let image_handle = images
                .resolve_load_image_handle(domain_load_handle, member_index)
                .ok_or(HCALL_INVALID_HANDLE)?;
            let artifact = images.resolve(image_handle).ok_or(HCALL_INVALID_HANDLE)?;
            let member_base = metadata
                .slot_base
                .checked_add(member.member_base_offset)
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            let geometry = plan_member_geometry(
                &artifact.header.layout,
                artifact.header.domain_entry_offset,
                member_base,
            )
            .map_err(|_| HCALL_OUT_OF_BOUNDS)?;
            let heap = geometry
                .region(RegionKind::Heap)
                .ok_or(HCALL_INVALID_ARGUMENT)?;
            let heap_len = heap
                .pages
                .checked_mul(MEMORY_PAGE_SIZE)
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            if heap_len < MEMBER_ENVELOPE_CAPACITY_V1 {
                return Err(HCALL_OUT_OF_BOUNDS);
            }
            self.tables
                .validate_user_range(
                    view_id,
                    heap.base,
                    MEMBER_ENVELOPE_CAPACITY_V1,
                    AccessKind::Write,
                )
                .map_err(to_status)?;
            regions.push(MemberEnvelopeRegionV1::new(
                member_index,
                heap.base,
                metadata.execution_epoch as u32,
            ));
        }
        if !MemberEnvelopeRegionV1::validate_set_for_members(
            &regions,
            &plan.canonical_plan().load_member_set,
            metadata.execution_epoch as u32,
        ) {
            return Err(HCALL_INVALID_ARGUMENT);
        }
        Ok(regions)
    }

    fn validate_bound_region(
        &self,
        view_id: u32,
        range: VaRangeV1,
        kernel_perm: PagePermV1,
        access: AccessKind,
    ) -> Result<(), HCallStatusV1> {
        if range.is_empty() {
            return Ok(());
        }
        if range.base % MEMORY_PAGE_SIZE != 0 || range.len() % MEMORY_PAGE_SIZE != 0 {
            return Err(HCALL_INVALID_ARGUMENT);
        }
        for offset in (0..range.len()).step_by(MEMORY_PAGE_SIZE as usize) {
            let binding = self
                .tables
                .global_binding(range.base + offset)
                .ok_or(HCALL_NOT_FOUND)?;
            if binding.perm != kernel_perm || binding.kernel_page.is_some() {
                return Err(HCALL_PERMISSION_DENIED);
            }
        }
        self.tables
            .validate_user_range(view_id, range.base, range.len(), access)
            .map_err(to_status)
    }

    fn write_artifact_section(
        &mut self,
        artifact: &DomainArtifact,
        kind: u32,
        virtual_address: u32,
        expected_size: u32,
    ) -> Result<(), HCallStatusV1> {
        if expected_size == 0 {
            return Ok(());
        }
        let (section, content) = artifact.section(kind).ok_or(HCALL_INVALID_HANDLE)?;
        if section.memory_size != expected_size || content.len() > expected_size as usize {
            return Err(HCALL_INVALID_ARGUMENT);
        }
        self.write_bound_bytes(virtual_address, content)
    }

    fn apply_bound_relocations(
        &mut self,
        artifact: &DomainArtifact,
        data_base: u32,
        data_size: u32,
        image_base: u32,
    ) -> Result<(), HCallStatusV1> {
        let Some((_, table)) = artifact.section(section_kind::RELOCATION_TABLE) else {
            return Ok(());
        };
        if data_size == 0 {
            return Err(HCALL_INVALID_ARGUMENT);
        }
        for chunk in table.chunks_exact(DomainRelocV1::BYTE_LEN) {
            let reloc = artifact
                .data_relocation(chunk)
                .ok_or(HCALL_INVALID_ARGUMENT)?;
            if reloc.reloc_type != DOMAIN_RELOC_BASE32 || reloc.reserved != 0 {
                return Err(HCALL_INVALID_ARGUMENT);
            }
            let end = reloc
                .target_offset
                .checked_add(4)
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            if end > data_size || reloc.target_offset % 4 != 0 {
                return Err(HCALL_OUT_OF_BOUNDS);
            }
            let target = data_base
                .checked_add(reloc.target_offset)
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            self.write_bound_bytes(target, &reloc.resolve(image_base).to_le_bytes())?;
        }
        Ok(())
    }

    fn cold_install_image(
        &mut self,
        image: u32,
        slot_base: u32,
        view_id: u32,
    ) -> Result<(), HCallStatusV1> {
        let images = self.images.ok_or(HCALL_NOT_FOUND)?;
        let artifact = images.resolve(image).ok_or(HCALL_INVALID_HANDLE)?.clone();
        let metadata = self
            .tables
            .resolve_view(view_id)
            .ok_or(HCALL_INVALID_HANDLE)?;
        if metadata.owner_slot == txplane_abi::suite::stable_v1::core::SLOT_ID_NONE
            || metadata.slot_base != slot_base
        {
            return Err(HCALL_INVALID_ARGUMENT);
        }

        let geometry = plan_slot_geometry(
            &artifact.header.layout,
            artifact.header.domain_entry_offset,
            slot_base,
            self.tables.slot_span(),
        )
        .map_err(|_| HCALL_OUT_OF_BOUNDS)?;

        let mut created = Vec::new();
        let mut data_span = None;
        for region in &geometry.regions {
            let span = self.install_region(region, &artifact, view_id, &mut created)?;
            if region.kind == RegionKind::Data {
                data_span = span;
            }
        }
        self.apply_relocations(
            &artifact,
            data_span,
            artifact.header.layout.data_size,
            geometry.image_base,
        )?;
        if let Some(stack) = geometry.region(RegionKind::Stack) {
            self.tables
                .set_view_stack_window(view_id, stack.base, geometry.stack_top)
                .map_err(to_status)?;
        }
        self.tables
            .publish_cold_backing(metadata.owner_slot, image, view_id)
            .map_err(to_status)?;
        self.baseline_reset_owners.insert(metadata.owner_slot);

        Ok(())
    }

    fn cold_install_domain_load(
        &mut self,
        domain_load_handle: u32,
        slot_base: u32,
        view_id: u32,
    ) -> Result<(), HCallStatusV1> {
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("eviction.rebuild.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        let _stage = super::workload_stage::span("vm.eviction_rebuild");
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        let mut probe = crate::e07_cleanup::Scope::new("cold");
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        crate::e07_cleanup::context(
            self.tables
                .resolve_view(view_id)
                .ok_or(HCALL_INVALID_HANDLE)?
                .owner_slot,
            domain_load_handle,
        );
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        {
            self.cleanup_path = Some(match self.cleanup_path {
                None | Some("cold") => "cold",
                _ => "mixed",
            });
        }
        self.install_domain_load_skeleton(domain_load_handle, slot_base, view_id)?;
        let images = self.images.ok_or(HCALL_NOT_FOUND)?;
        let plan = images
            .resolve_load(domain_load_handle)
            .ok_or(HCALL_INVALID_HANDLE)?;
        for member in &plan.directory().members {
            let image = images
                .resolve_load_image_handle(domain_load_handle, member.member_index.0)
                .and_then(|handle| images.resolve(handle))
                .ok_or(HCALL_INVALID_HANDLE)?;
            let member_base = slot_base
                .checked_add(member.member_base_offset)
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            crate::e07_cleanup::add(
                "reset_eligible_pages",
                member
                    .pages
                    .iter()
                    .filter(|page| page.reset.is_some())
                    .count() as u64,
            );
            self.apply_member_reset_recipes(image, member, member_base)?;
        }
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        probe.complete();
        Ok(())
    }

    /// Shared cold/store mapping construction. Private bytes are supplied by the
    /// caller before atomic publication; this function never rebuilds them.
    fn install_domain_load_skeleton(
        &mut self,
        domain_load_handle: u32,
        slot_base: u32,
        view_id: u32,
    ) -> Result<(), HCallStatusV1> {
        let images = self.images.ok_or(HCALL_NOT_FOUND)?;
        let plan = images
            .resolve_load(domain_load_handle)
            .ok_or(HCALL_INVALID_HANDLE)?;
        let canonical = plan.canonical_plan();
        let metadata = self
            .tables
            .resolve_view(view_id)
            .ok_or(HCALL_INVALID_HANDLE)?;
        if metadata.slot_base != slot_base {
            return Err(HCALL_INVALID_ARGUMENT);
        }

        if canonical.link_span != 0 {
            let pages = canonical.link_span / MEMORY_PAGE_SIZE;
            let (span, write) = self.tables.alloc_zero_span(pages).map_err(to_status)?;
            self.pending.push(write);
            self.tables
                .bind_global(slot_base, pages, span, 0, PAGE_R | PAGE_W)
                .map_err(to_status)?;
            self.tables
                .set_view_perm(view_id, slot_base, pages, PAGE_U | PAGE_R)
                .map_err(to_status)?;
        }

        let import_counts = canonical
            .members
            .iter()
            .map(|member| member.group_import_count)
            .collect::<Vec<_>>();
        let mut stack_base = u32::MAX;
        let mut stack_top = 0u32;
        for &member_index in &canonical.load_member_set {
            let member = canonical
                .members
                .get(member_index as usize)
                .ok_or(HCALL_INVALID_HANDLE)?;
            let directory_member = plan
                .directory()
                .members
                .iter()
                .find(|entry| entry.member_index.0 == member_index)
                .ok_or(HCALL_INVALID_HANDLE)?;
            let image_handle = images
                .resolve_load_image_handle(domain_load_handle, member_index)
                .ok_or(HCALL_INVALID_HANDLE)?;
            let artifact = images
                .resolve(image_handle)
                .ok_or(HCALL_INVALID_HANDLE)?
                .clone();
            let member_base = slot_base
                .checked_add(directory_member.member_base_offset)
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            let regions = Self::directory_regions(directory_member, member_base)?;
            for region in &regions {
                match region.kind {
                    RegionKind::Code | RegionKind::Rodata => {
                        self.install_region(region, &artifact, view_id, &mut Vec::new())?;
                    }
                    RegionKind::Data | RegionKind::Heap | RegionKind::Stack => {
                        // Allocate mappings only. The caller must provide each page
                        // from a reset recipe or a checked-out resident page. In
                        // particular, no discarded zero/copy is staged for clean
                        // store pages before they are adopted.
                        let (span, _zero) = self
                            .tables
                            .alloc_zero_span(region.pages)
                            .map_err(to_status)?;
                        self.tables
                            .bind_global(region.base, region.pages, span, 0, region.perm)
                            .map_err(to_status)?;
                        self.tables
                            .set_view_perm(view_id, region.base, region.pages, PAGE_U | region.perm)
                            .map_err(to_status)?;
                    }
                }
            }
            if let Some(stack) = regions
                .iter()
                .find(|region| region.kind == RegionKind::Stack)
            {
                stack_base = stack_base.min(stack.base);
                stack_top = stack_top.max(
                    stack
                        .base
                        .checked_add(
                            stack
                                .pages
                                .checked_mul(MEMORY_PAGE_SIZE)
                                .ok_or(HCALL_OUT_OF_BOUNDS)?,
                        )
                        .ok_or(HCALL_OUT_OF_BOUNDS)?,
                );
            } else {
                return Err(HCALL_INVALID_ARGUMENT);
            }
            if first_link(&import_counts, member.member_index)
                .map_err(|_| HCALL_INVALID_ARGUMENT)?
                != directory_member.first_link
            {
                return Err(HCALL_INVALID_ARGUMENT);
            }
            let expected_saved_sp = slot_base
                .checked_add(directory_member.initial_sp_offset)
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            if expected_saved_sp != stack_top {
                return Err(HCALL_INVALID_ARGUMENT);
            }
        }

        for binding in &canonical.link_bindings {
            if canonical
                .load_member_set
                .binary_search(&binding.caller_member_index)
                .is_err()
            {
                continue;
            }
            let callee = canonical
                .members
                .get(binding.callee_member_index as usize)
                .ok_or(HCALL_INVALID_HANDLE)?;
            let export = callee
                .group_exports
                .binary_search_by_key(&binding.group_export_id, |entry| entry.group_export_id)
                .ok()
                .and_then(|index| callee.group_exports.get(index))
                .ok_or(HCALL_INVALID_HANDLE)?;
            let entry = resolve_group_link_entry(
                slot_base,
                callee.member_base_offset,
                export.group_entry_offset,
                callee.runtime_data_offset,
            )
            .map_err(|_| HCALL_OUT_OF_BOUNDS)?;
            let row_index = first_link(&import_counts, binding.caller_member_index)
                .map_err(|_| HCALL_INVALID_ARGUMENT)?
                .checked_add(binding.import_id)
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            let row_address = slot_base
                .checked_add(GROUP_LINK_TABLE_OFFSET)
                .ok_or(HCALL_OUT_OF_BOUNDS)?
                .checked_add(
                    row_index
                        .checked_mul(GroupLinkEntryV1::BYTE_LEN as u32)
                        .ok_or(HCALL_OUT_OF_BOUNDS)?,
                )
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            self.write_bound_bytes(row_address, &entry.to_le_bytes())?;
        }
        if stack_base == u32::MAX || stack_top == 0 {
            return Err(HCALL_INVALID_ARGUMENT);
        }
        // One protection domain may use several member stacks without a kernel
        // transition. Keep the interpreter's CONTEXT check bounded to their
        // enclosing domain range; unmapped guard pages still enforce each stack.
        self.tables
            .set_view_stack_window(view_id, stack_base, stack_top)
            .map_err(to_status)?;
        self.tables
            .publish_cold_backing_for_load_with_directory(
                metadata.owner_slot,
                domain_load_handle,
                plan.key().to_bytes(),
                view_id,
                plan.directory(),
            )
            .map_err(to_status)?;
        self.baseline_reset_owners.insert(metadata.owner_slot);
        Ok(())
    }

    /// Install the canonical domain baseline into the spans that the preceding
    /// batch operations allocated and bound. `RESTORE_BACKING` follows the VM's
    /// evicted-backing path: immutable artifact bytes are reconstructed from the
    /// cache, while the explicit transaction still owns all published handles.
    fn activate_domain_baseline(
        &mut self,
        view_id: u32,
        owner_slot: u32,
        domain_image_handle: u32,
    ) -> Result<(), HCallStatusV1> {
        let images = self.images.ok_or(HCALL_NOT_FOUND)?;
        if images.resolve_load(domain_image_handle).is_some() {
            let metadata = self
                .tables
                .resolve_view(view_id)
                .ok_or(HCALL_INVALID_HANDLE)?;
            return self.cold_install_domain_load(domain_image_handle, metadata.slot_base, view_id);
        }
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        let mut probe = crate::e07_cleanup::Scope::new("cold");
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        {
            crate::e07_cleanup::context(owner_slot, domain_image_handle);
            self.cleanup_path = Some(match self.cleanup_path {
                None | Some("cold") => "cold",
                _ => "mixed",
            });
        }
        let artifact = images
            .resolve(domain_image_handle)
            .ok_or(HCALL_INVALID_HANDLE)?
            .clone();
        let metadata = self
            .tables
            .resolve_view(view_id)
            .ok_or(HCALL_INVALID_HANDLE)?;
        if metadata.owner_slot != owner_slot {
            return Err(HCALL_INVALID_ARGUMENT);
        }

        let layout = artifact.header.layout;
        let regions: CanonicalSlotRegionsV1 = canonical_slot_regions_gk(
            metadata.slot_base,
            self.tables.slot_span(),
            &LayoutSizesV1 {
                code_size: layout.code_size,
                rodata_size: layout.rodata_size,
                data_size: layout.data_size,
                heap_size: layout.heap_size,
                stack_size: layout.stack_size,
            },
        )
        .map_err(|_| HCALL_OUT_OF_BOUNDS)?;

        // EMPTY and EVICTED slots need no producer-authored ALLOC/BIND script:
        // the host reconstructs the complete canonical image from its verified
        // artifact. A partially supplied legacy layout remains an error instead
        // of being silently mixed with host-created pages.
        let canonical_ranges = [
            regions.boot,
            regions.code,
            regions.rodata,
            regions.data,
            regions.heap,
            regions.stack,
        ];
        if canonical_ranges
            .iter()
            .filter(|range| !range.is_empty())
            .all(|range| self.tables.global_binding(range.base).is_none())
        {
            if !regions.boot.is_empty() {
                let pages = regions.boot.len() / MEMORY_PAGE_SIZE;
                let (span, write) = self.tables.alloc_zero_span(pages).map_err(to_status)?;
                self.pending.push(write);
                self.tables
                    .bind_global(regions.boot.base, pages, span, 0, PAGE_R | PAGE_W)
                    .map_err(to_status)?;
                self.tables
                    .set_view_perm(view_id, regions.boot.base, pages, PAGE_U | PAGE_R | PAGE_W)
                    .map_err(to_status)?;
            }
            self.cold_install_image(domain_image_handle, metadata.slot_base, view_id)?;
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            {
                self.observe_legacy_cold(&artifact, &regions, true);
                probe.complete();
            }
            return Ok(());
        }

        self.validate_bound_region(view_id, regions.boot, PAGE_R | PAGE_W, AccessKind::Write)?;
        self.validate_bound_region(view_id, regions.code, PAGE_R | PAGE_X, AccessKind::Execute)?;
        self.validate_bound_region(view_id, regions.rodata, PAGE_R, AccessKind::Read)?;
        self.validate_bound_region(view_id, regions.data, PAGE_R | PAGE_W, AccessKind::Write)?;
        self.validate_bound_region(view_id, regions.heap, PAGE_R | PAGE_W, AccessKind::Write)?;
        self.validate_bound_region(view_id, regions.stack, PAGE_R | PAGE_W, AccessKind::Write)?;

        self.write_artifact_section(
            &artifact,
            section_kind::CODE,
            regions.code.base,
            layout.code_size,
        )?;
        self.write_artifact_section(
            &artifact,
            section_kind::RODATA,
            regions.rodata.base,
            layout.rodata_size,
        )?;
        self.write_artifact_section(
            &artifact,
            section_kind::DATA_TEMPLATE,
            regions.data.base,
            layout.data_size,
        )?;
        self.apply_bound_relocations(
            &artifact,
            regions.data.base,
            layout.data_size,
            regions.code.base,
        )?;
        self.tables
            .set_view_stack_window(view_id, regions.stack.base, regions.stack.end)
            .map_err(to_status)?;
        self.tables
            .publish_cold_backing(owner_slot, domain_image_handle, view_id)
            .map_err(to_status)?;
        self.baseline_reset_owners.insert(owner_slot);
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        {
            self.observe_legacy_cold(&artifact, &regions, false);
            probe.complete();
        }
        Ok(())
    }

    /// Observe the actual legacy initialization operations, including producer
    /// ALLOC/ZERO operations in the same batch. A pre-bound but unwritten page
    /// is eligible for reset, not a page this batch actually reconstructed.
    #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
    fn observe_legacy_cold(
        &self,
        artifact: &DomainArtifact,
        regions: &CanonicalSlotRegionsV1,
        materialized_template: bool,
    ) {
        use crate::e07_cleanup::{add, legacy_reset_page};
        let mut private = BTreeMap::new();
        let initialized_data = artifact
            .section(section_kind::DATA_TEMPLATE)
            .map_or(0, |(_, content)| content.len() as u32);
        for (region, class) in [
            (regions.boot, MemberPageClass::Runtime),
            (regions.data, MemberPageClass::Data),
            (regions.heap, MemberPageClass::Heap),
            (regions.stack, MemberPageClass::Stack),
        ] {
            for address in (region.base..region.end).step_by(MEMORY_PAGE_SIZE as usize) {
                if let Some(binding) = self.tables.global_binding(address) {
                    let class = if class == MemberPageClass::Data
                        && address - regions.data.base >= initialized_data
                    {
                        MemberPageClass::Bss
                    } else {
                        class
                    };
                    private.insert(binding.backend_page, (address, class));
                }
            }
        }
        add("reset_eligible_pages", private.len() as u64);
        for page in Self::touched_pages(&self.pending, false) {
            if let Some(&(address, class)) = private.get(&page) {
                legacy_reset_page(address, class);
                add("reset_write_pages", 1);
            }
        }
        let template_span = self.tables.span_backend_page(artifact.spans.data_template);
        for write in &self.pending {
            match write {
                PendingWrite::Zero {
                    backend_page,
                    page_count,
                } => {
                    let pages = (*backend_page..*backend_page + *page_count)
                        .filter(|page| private.contains_key(page))
                        .count() as u64;
                    add("zero_pages", pages);
                    add("zero_bytes", pages * u64::from(MEMORY_PAGE_SIZE));
                    add("reset_write_bytes", pages * u64::from(MEMORY_PAGE_SIZE));
                }
                PendingWrite::Copy {
                    source_backend_page,
                    destination_backend_page,
                    page_count,
                } => {
                    for offset in 0..*page_count {
                        if !private.contains_key(&(destination_backend_page + offset)) {
                            continue;
                        }
                        add("copy_pages", 1);
                        add("copy_bytes", u64::from(MEMORY_PAGE_SIZE));
                        add("reset_write_bytes", u64::from(MEMORY_PAGE_SIZE));
                        if template_span.is_some_and(|(base, count)| {
                            (base..base + count).contains(&(source_backend_page + offset))
                        }) {
                            add("template_read_pages", 1);
                            add("template_read_bytes", u64::from(MEMORY_PAGE_SIZE));
                        }
                    }
                }
                PendingWrite::Bytes {
                    backend_page,
                    offset_in_span,
                    data,
                } => {
                    let start = u64::from(*backend_page) * u64::from(MEMORY_PAGE_SIZE)
                        + u64::from(*offset_in_span);
                    let end = start + data.len() as u64;
                    for page in private.keys() {
                        let page_start = u64::from(*page) * u64::from(MEMORY_PAGE_SIZE);
                        let bytes = end
                            .min(page_start + u64::from(MEMORY_PAGE_SIZE))
                            .saturating_sub(start.max(page_start));
                        add("reset_write_bytes", bytes);
                    }
                }
            }
        }
        if !materialized_template {
            let bytes = artifact
                .section(section_kind::DATA_TEMPLATE)
                .map_or(0, |(_, content)| content.len() as u64);
            let pages = bytes.div_ceil(u64::from(MEMORY_PAGE_SIZE));
            add("template_read_pages", pages);
            add("template_read_bytes", bytes);
            add("copy_pages", pages);
            add("copy_bytes", bytes);
        }
    }

    /// Reactivate a resident backing and reconstruct pages frozen dirty at
    /// RETIRE (or all reset pages in the compiled full-scope reference). In the
    /// production dirty path clean pages remain untouched; immutable pages
    /// are merely rebound. The table changes and page writes still live only in
    /// this shadow transaction until `commit` publishes both together.
    fn restore_resident_backing(
        &mut self,
        view_id: u32,
        owner_slot: u32,
        domain_image_handle: u32,
    ) -> Result<(), HCallStatusV1> {
        #[cfg(feature = "restore-lookup-diagnostics")]
        super::restore_lookup_diagnostics::count("resident_restore_dispatch", 1);
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        let mut probe = crate::e07_cleanup::Scope::new("resident");
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        crate::e07_cleanup::context(owner_slot, domain_image_handle);
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        {
            self.cleanup_path = Some(match self.cleanup_path {
                None | Some("resident") => "resident",
                _ => "mixed",
            });
        }
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("eviction.restore.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        let _stage = super::workload_stage::span("vm.eviction_restore");
        let images = self.images.ok_or(HCALL_NOT_FOUND)?;
        let metadata = self
            .tables
            .resolve_view(view_id)
            .ok_or(HCALL_INVALID_HANDLE)?;
        if metadata.owner_slot != owner_slot {
            return Err(HCALL_INVALID_ARGUMENT);
        }
        if let Some(plan) = images.resolve_load(domain_image_handle) {
            let dirty_pages = self
                .tables
                .restore_retired_backing_for_load(owner_slot, plan.key().to_bytes(), view_id)
                .map_err(to_status)?;
            #[cfg(feature = "e07-probe-trace")]
            for page in &dirty_pages {
                crate::e07_cleanup::frozen_page(page.virtual_address, page.member_index);
            }
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            {
                crate::e07_cleanup::add("dirty_pages", dirty_pages.len() as u64);
                crate::e07_cleanup::add(
                    "reset_eligible_pages",
                    plan.directory()
                        .members
                        .iter()
                        .flat_map(|member| &member.pages)
                        .filter(|page| page.reset.is_some())
                        .count() as u64,
                );
            }
            #[cfg(feature = "e07-cleanup-full-private-pages")]
            let dirty_pages = {
                let mut pages = Vec::new();
                for member in &plan.directory().members {
                    for page in &member.pages {
                        if page.reset.is_none() {
                            continue;
                        }
                        let virtual_address = metadata
                            .slot_base
                            .checked_add(member.member_base_offset)
                            .and_then(|base| base.checked_add(page.member_page_offset))
                            .ok_or(HCALL_OUT_OF_BOUNDS)?;
                        let binding = self
                            .tables
                            .global_binding(virtual_address)
                            .ok_or(HCALL_OUT_OF_BOUNDS)?;
                        pages.push(super::memory_view::ResidentRestorePage {
                            backend_page: binding.backend_page,
                            virtual_address,
                            member_index: member.member_index.0,
                        });
                    }
                }
                // The original frozen write set is still used for Gas and is
                // never expanded. This local list controls byte reconstruction.
                let _ = dirty_pages;
                pages
            };
            let mut stack_base = u32::MAX;
            let mut stack_top = 0u32;
            for member in &plan.directory().members {
                for page in &member.pages {
                    if page.class == MemberPageClass::Stack {
                        let base = metadata
                            .slot_base
                            .checked_add(member.member_base_offset)
                            .and_then(|base| base.checked_add(page.member_page_offset))
                            .ok_or(HCALL_OUT_OF_BOUNDS)?;
                        stack_base = stack_base.min(base);
                        stack_top = stack_top.max(
                            base.checked_add(MEMORY_PAGE_SIZE)
                                .ok_or(HCALL_OUT_OF_BOUNDS)?,
                        );
                    }
                }
            }
            if stack_base == u32::MAX {
                return Err(HCALL_INVALID_ARGUMENT);
            }
            for dirty in dirty_pages {
                let member = plan
                    .directory()
                    .members
                    .iter()
                    .find(|member| member.member_index.0 == dirty.member_index)
                    .ok_or(HCALL_PERMISSION_DENIED)?;
                let member_base = metadata
                    .slot_base
                    .checked_add(member.member_base_offset)
                    .ok_or(HCALL_OUT_OF_BOUNDS)?;
                let member_page_offset = dirty
                    .virtual_address
                    .checked_sub(member_base)
                    .ok_or(HCALL_OUT_OF_BOUNDS)?;
                let page = member
                    .pages
                    .iter()
                    .find(|page| page.member_page_offset == member_page_offset)
                    .ok_or(HCALL_OUT_OF_BOUNDS)?;
                let image_handle = images
                    .resolve_load_image_handle(domain_image_handle, dirty.member_index)
                    .ok_or(HCALL_INVALID_HANDLE)?;
                let artifact = images.resolve(image_handle).ok_or(HCALL_INVALID_HANDLE)?;
                let rebuilt = Self::rebuild_member_page(artifact, page, member_base)?;
                #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                {
                    crate::e07_cleanup::add("reset_write_pages", 1);
                    crate::e07_cleanup::add("reset_write_bytes", u64::from(MEMORY_PAGE_SIZE));
                }
                #[cfg(feature = "page-restore-copy-diagnostics")]
                self.page_restore_indices.insert(self.pending.len());
                self.pending.push(PendingWrite::Bytes {
                    backend_page: dirty.backend_page,
                    offset_in_span: 0,
                    data: rebuilt.to_vec(),
                });
            }
            self.tables
                .set_view_stack_window(view_id, stack_base, stack_top)
                .map_err(to_status)?;
            self.baseline_reset_owners.insert(owner_slot);
            self.pending_restored_owners.push(owner_slot);
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            probe.complete();
            return Ok(());
        }
        let artifact = images
            .resolve(domain_image_handle)
            .ok_or(HCALL_INVALID_HANDLE)?
            .clone();
        let layout = artifact.header.layout;
        let regions = canonical_slot_regions_gk(
            metadata.slot_base,
            self.tables.slot_span(),
            &LayoutSizesV1 {
                code_size: layout.code_size,
                rodata_size: layout.rodata_size,
                data_size: layout.data_size,
                heap_size: layout.heap_size,
                stack_size: layout.stack_size,
            },
        )
        .map_err(|_| HCALL_OUT_OF_BOUNDS)?;
        let dirty_pages = self
            .tables
            .restore_retired_backing(owner_slot, domain_image_handle, view_id)
            .map_err(to_status)?;

        #[cfg(feature = "e07-probe-trace")]
        for page in &dirty_pages {
            crate::e07_cleanup::frozen_page(page.virtual_address, page.member_index);
        }
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        {
            crate::e07_cleanup::add("dirty_pages", dirty_pages.len() as u64);
            crate::e07_cleanup::add(
                "reset_eligible_pages",
                [regions.boot, regions.data, regions.heap, regions.stack]
                    .iter()
                    .map(|region| u64::from(region.len() / MEMORY_PAGE_SIZE))
                    .sum(),
            );
        }
        #[cfg(feature = "e07-cleanup-full-private-pages")]
        let dirty_pages = {
            let mut pages = Vec::new();
            for region in [regions.boot, regions.data, regions.heap, regions.stack] {
                for virtual_address in (region.base..region.end).step_by(MEMORY_PAGE_SIZE as usize)
                {
                    let binding = self
                        .tables
                        .global_binding(virtual_address)
                        .ok_or(HCALL_OUT_OF_BOUNDS)?;
                    pages.push(super::memory_view::ResidentRestorePage {
                        backend_page: binding.backend_page,
                        virtual_address,
                        member_index: 0,
                    });
                }
            }
            let _ = dirty_pages;
            pages
        };
        let data_content = if regions.data.is_empty() {
            &[][..]
        } else {
            let (section, content) = artifact
                .section(section_kind::DATA_TEMPLATE)
                .ok_or(HCALL_INVALID_HANDLE)?;
            if section.memory_size != layout.data_size || content.len() > layout.data_size as usize
            {
                return Err(HCALL_INVALID_ARGUMENT);
            }
            content
        };
        let relocations = artifact
            .section(section_kind::RELOCATION_TABLE)
            .map(|(_, bytes)| bytes)
            .unwrap_or(&[]);

        for dirty in dirty_pages {
            let page_base = dirty.virtual_address;
            let page_end = page_base
                .checked_add(MEMORY_PAGE_SIZE)
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            if dirty.member_index != 0 {
                return Err(HCALL_PERMISSION_DENIED);
            }

            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            {
                crate::e07_cleanup::add("zero_pages", 1);
                crate::e07_cleanup::add("zero_bytes", u64::from(MEMORY_PAGE_SIZE));
            }
            let mut baseline = vec![0u8; MEMORY_PAGE_SIZE as usize];
            if page_base >= regions.data.base && page_end <= regions.data.end {
                let page_offset_in_data = (page_base - regions.data.base) as usize;
                let data_content_offset = page_offset_in_data;
                if data_content_offset < data_content.len() {
                    let copy_len = (data_content.len() - data_content_offset).min(baseline.len());
                    #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                    {
                        crate::e07_cleanup::add("template_read_pages", 1);
                        crate::e07_cleanup::add("template_read_bytes", copy_len as u64);
                        crate::e07_cleanup::add("copy_pages", 1);
                        crate::e07_cleanup::add("copy_bytes", copy_len as u64);
                    }
                    baseline[..copy_len].copy_from_slice(
                        &data_content[data_content_offset..data_content_offset + copy_len],
                    );
                }
                for chunk in relocations.chunks_exact(DomainRelocV1::BYTE_LEN) {
                    let reloc = artifact
                        .data_relocation(chunk)
                        .ok_or(HCALL_INVALID_ARGUMENT)?;
                    if reloc.reloc_type != DOMAIN_RELOC_BASE32 || reloc.reserved != 0 {
                        return Err(HCALL_INVALID_ARGUMENT);
                    }
                    // data_relocation() returns an offset into DATA_TEMPLATE;
                    // the relocation value itself remains relative to code.
                    let target = regions
                        .data
                        .base
                        .checked_add(reloc.target_offset)
                        .ok_or(HCALL_OUT_OF_BOUNDS)?;
                    let target_end = target.checked_add(4).ok_or(HCALL_OUT_OF_BOUNDS)?;
                    if target < page_base || target_end > page_end {
                        continue;
                    }
                    let offset = (target - page_base) as usize;
                    baseline[offset..offset + 4]
                        .copy_from_slice(&reloc.resolve(regions.code.base).to_le_bytes());
                }
            } else if !((page_base >= regions.boot.base && page_end <= regions.boot.end)
                || (page_base >= regions.heap.base && page_end <= regions.heap.end)
                || (page_base >= regions.stack.base && page_end <= regions.stack.end))
            {
                // Only private writable canonical pages may enter the frozen
                // slot-dirty set. Anything else indicates corrupt host metadata.
                return Err(HCALL_PERMISSION_DENIED);
            }
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            {
                let class = if page_base >= regions.data.base && page_end <= regions.data.end {
                    if ((page_base - regions.data.base) as usize) < data_content.len() {
                        MemberPageClass::Data
                    } else {
                        MemberPageClass::Bss
                    }
                } else if page_base >= regions.heap.base && page_end <= regions.heap.end {
                    MemberPageClass::Heap
                } else if page_base >= regions.stack.base && page_end <= regions.stack.end {
                    MemberPageClass::Stack
                } else {
                    MemberPageClass::Runtime
                };
                crate::e07_cleanup::legacy_reset_page(page_base, class);
                crate::e07_cleanup::add("reset_write_pages", 1);
                crate::e07_cleanup::add("reset_write_bytes", u64::from(MEMORY_PAGE_SIZE));
            }
            #[cfg(feature = "page-restore-copy-diagnostics")]
            self.page_restore_indices.insert(self.pending.len());
            self.pending.push(PendingWrite::Bytes {
                backend_page: dirty.backend_page,
                offset_in_span: 0,
                data: baseline,
            });
        }
        self.tables
            .set_view_stack_window(view_id, regions.stack.base, regions.stack.end)
            .map_err(to_status)?;
        self.baseline_reset_owners.insert(owner_slot);
        self.pending_restored_owners.push(owner_slot);
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        probe.complete();
        Ok(())
    }

    /// Reactivate a resident backing that lives only in the factory store, not
    /// this VM's transaction-local table (AC 6/7). Leases the backing out of the
    /// pool, installs only the mapping skeleton, then reconstructs selected private
    /// pages and adopts all remaining clean pages without writing them first.
    fn restore_resident_backing_from_store(
        &mut self,
        view_id: u32,
        owner_slot: u32,
        domain_load_handle: u32,
        store_id: BackingId,
    ) -> Result<(), HCallStatusV1> {
        #[cfg(feature = "restore-lookup-diagnostics")]
        super::restore_lookup_diagnostics::count("store_restore_dispatch", 1);
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        let mut probe = crate::e07_cleanup::Scope::new("store");
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        crate::e07_cleanup::context(owner_slot, domain_load_handle);
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        {
            self.cleanup_path = Some(match self.cleanup_path {
                None | Some("store") => "store",
                _ => "mixed",
            });
        }
        #[cfg(feature = "workload-measurement")]
        let _cost = super::host_cost::span("eviction.restore_store.inclusive_ns");
        #[cfg(feature = "workload-measurement")]
        let _stage = super::workload_stage::span("vm.eviction_restore_store");
        // One wire batch activates at most one backing. Reject duplicate direct
        // activation before acquiring another one-shot store lease.
        if self.lease_rollback.lease.is_some() {
            return Err(HCALL_CONFLICT);
        }
        let metadata = self
            .tables
            .resolve_view(view_id)
            .ok_or(HCALL_INVALID_HANDLE)?;
        if metadata.owner_slot != owner_slot {
            return Err(HCALL_INVALID_ARGUMENT);
        }
        let store = self.host_backing_store.clone().ok_or(HCALL_NOT_FOUND)?;
        let (lease, store_pages, dirty_canonical) = {
            let mut store = store.lock().map_err(|_| HCALL_CONFLICT)?;
            let lease = store.lease(store_id).map_err(|_| HCALL_CONFLICT)?;
            let pages = match store.take_pages(store_id) {
                Ok(pages) => pages,
                Err(_) => {
                    let _ = store.quarantine_leased(lease);
                    return Err(HCALL_CONFLICT);
                }
            };
            let member_count = match store.member_count(store_id) {
                Some(member_count) => member_count,
                None => {
                    // The lease is outstanding and the bytes are already checked
                    // out; a missing directory must not leak an active, empty
                    // backing, so quarantine it before returning.
                    let _ = store.quarantine_leased(lease);
                    return Err(HCALL_CONFLICT);
                }
            };
            let mut dirty = BTreeSet::new();
            for member in 0..member_count {
                if let Some(pages) = store.frozen_dirty_pages(store_id, MemberIndex(member)) {
                    dirty.extend(pages.iter().copied());
                }
            }
            (lease, pages, dirty)
        };

        // Armed before any remaining fallible work so a failure below quarantines
        // the lease **and** securely zeroes every store byte page. A failing
        // `cold_install` is the P-5 trigger: without this, the detached pages
        // would be dropped by the allocator while still containing resident
        // bytes.
        self.lease_rollback.arm(store, lease, store_pages);

        // Both compiled policies use exactly this mapping skeleton. Byte work
        // below is selected independently; clean pages are never rebuilt first.
        self.install_domain_load_skeleton(domain_load_handle, metadata.slot_base, view_id)?;
        let canonical_pages: Vec<u32> = self
            .tables
            .canonical_page_order(owner_slot)
            .ok_or(HCALL_CONFLICT)?
            .to_vec();
        if self.lease_rollback.page_count() != Some(canonical_pages.len())
            || dirty_canonical
                .iter()
                .any(|index| *index as usize >= canonical_pages.len())
        {
            return Err(HCALL_CONFLICT);
        }
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        {
            crate::e07_cleanup::add("dirty_pages", dirty_canonical.len() as u64);
            crate::e07_cleanup::add("reset_eligible_pages", canonical_pages.len() as u64);
        }
        let images = self.images.ok_or(HCALL_NOT_FOUND)?;
        let plan = images
            .resolve_load(domain_load_handle)
            .ok_or(HCALL_INVALID_HANDLE)?;
        if canonical_pages
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .len()
            != canonical_pages.len()
            || canonical_pages
                .iter()
                .any(|page| self.adopted_pages.0.contains_key(page))
        {
            return Err(HCALL_CONFLICT);
        }
        let mut canonical_index = 0u32;
        for member in &plan.directory().members {
            let member_base = metadata
                .slot_base
                .checked_add(member.member_base_offset)
                .ok_or(HCALL_OUT_OF_BOUNDS)?;
            let artifact = images
                .resolve_load_image_handle(domain_load_handle, member.member_index.0)
                .and_then(|handle| images.resolve(handle))
                .ok_or(HCALL_INVALID_HANDLE)?;
            for page in &member.pages {
                if !page.class.is_slot_private() {
                    continue;
                }
                #[cfg(feature = "e07-probe-trace")]
                if dirty_canonical.contains(&canonical_index) {
                    crate::e07_cleanup::frozen_page(
                        member_base
                            .checked_add(page.member_page_offset)
                            .ok_or(HCALL_OUT_OF_BOUNDS)?,
                        member.member_index.0,
                    );
                }
                #[cfg(feature = "e07-cleanup-full-private-pages")]
                let restore = true;
                #[cfg(not(feature = "e07-cleanup-full-private-pages"))]
                let restore = dirty_canonical.contains(&canonical_index);
                if restore {
                    let rebuilt = Self::rebuild_member_page(artifact, page, member_base)?;
                    // Reuse the same checked-out Box for either policy. All
                    // remaining fallible work is protected by secure rollback.
                    let stored_page = self
                        .lease_rollback
                        .pages
                        .as_mut()
                        .and_then(|pages| pages.get_mut(canonical_index as usize))
                        .ok_or(HCALL_CONFLICT)?;
                    **stored_page = rebuilt;
                    #[cfg(feature = "page-restore-copy-diagnostics")]
                    super::page_restore_copy_diagnostics::count("store_owned_reset_pages", 1);
                    #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                    {
                        crate::e07_cleanup::add("reset_write_pages", 1);
                        crate::e07_cleanup::add("reset_write_bytes", u64::from(MEMORY_PAGE_SIZE));
                    }
                } else {
                    #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                    crate::e07_cleanup::add("clean_adopted_pages", 1);
                }
                canonical_index = canonical_index.checked_add(1).ok_or(HCALL_OUT_OF_BOUNDS)?;
            }
        }
        if canonical_index as usize != canonical_pages.len() {
            return Err(HCALL_CONFLICT);
        }
        self.adoption_boundary = self.pending.len();
        let store_pages = self.lease_rollback.drain_pages();
        for (backend_page, byte_page) in canonical_pages.into_iter().zip(store_pages) {
            // Uniqueness was checked before draining the scrub-on-drop guard.
            self.adopted_pages.0.insert(backend_page, byte_page);
        }
        self.tables
            .set_backing_store_lease(owner_slot, store_id, lease);
        self.baseline_reset_owners.insert(owner_slot);
        self.pending_restored_owners.push(owner_slot);
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        probe.complete();
        Ok(())
    }

    /// Prepare private software bytes, then publish the software backend only.
    pub fn commit(
        self,
        tables: &mut MemoryViewTable,
        memory: &mut GuestMemory,
    ) -> Result<(), String> {
        #[cfg(feature = "g5-metadata-diagnostics")]
        let _phase = super::metadata_diagnostics::PhaseSpan::enter("commit");
        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        if tables.host_publication.is_bound() {
            return Err("software commit cannot replace a Host publication".into());
        }
        #[cfg(feature = "page-restore-copy-diagnostics")]
        let _copy_diagnostic = super::page_restore_copy_diagnostics::Batch::start(
            &self.pending, self.adoption_boundary, &self.adopted_pages.0,
            &self.page_restore_indices, self.pending_restored_owners.len(), memory,
        );
        #[cfg(feature = "mmu-flow-profile")]
        use super::mmu_flow_profile::Phase;
        #[cfg(feature = "mmu-flow-profile")]
        let mut init_profile = staging_phase(Phase::InitialStagingCommitInit);
        #[cfg(feature = "g5-metadata-diagnostics")]
        let _bitmap_scope = super::metadata_diagnostics::Scope::enter("staging_new");
        #[cfg(feature = "g5-metadata-diagnostics")]
        let init_phase = super::metadata_diagnostics::PhaseSpan::enter("staging_init");
        let staged = memory.staging_memory();
        #[cfg(feature = "g5-metadata-diagnostics")]
        drop(_bitmap_scope);
        #[cfg(feature = "g5-metadata-diagnostics")]
        drop(init_phase);

        #[cfg(feature = "mmu-flow-profile")]
        finish_staging_phase(&mut init_profile);
        #[cfg(feature = "mmu-flow-profile")]
        let mut prepare_profile = staging_phase(Phase::InitialStagingMemoryPrepare);
        let prepared = self.prepare_memory_state(
            tables,
            staged,
            |page| memory.writable_range(page * MEMORY_PAGE_SIZE, MEMORY_PAGE_SIZE as usize),
            |staged, page| {
                #[cfg(feature = "e07-object-source")]
                if let Some(source) = memory.private_source_page(page) {
                    return staged.adopt_private_source(page, source);
                }
                if let Some(shared) = memory.shared_page(page) {
                    #[cfg(feature = "page-restore-copy-diagnostics")]
                    super::page_restore_copy_diagnostics::shared(page, &shared);
                    staged.adopt_shared_page(page, shared)
                } else {
                    #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                    {
                        crate::e07_cleanup::add("staging_copy_pages", 1);
                        crate::e07_cleanup::add("staging_copy_bytes", u64::from(MEMORY_PAGE_SIZE));
                    }
                    #[cfg(feature = "page-restore-copy-diagnostics")]
                    { staged.adopt_page(page, super::page_restore_copy_diagnostics::snapshot(memory, page)) }
                    #[cfg(not(feature = "page-restore-copy-diagnostics"))]
                    { staged.adopt_page(page, memory.copy_page(page)) }
                }
            },
        )?;
        #[cfg(feature = "mmu-flow-profile")]
        finish_staging_phase(&mut prepare_profile);
        #[cfg(feature = "mmu-flow-profile")]
        {
            let mut publish_profile = staging_phase(Phase::InitialStagingPublish);
            let result = prepared.publish_software(tables, memory);
            if let Some(profile) = publish_profile.as_mut() {
                profile.finish(result.is_ok());
            }
            result
        }
        #[cfg(not(feature = "mmu-flow-profile"))]
        {
            prepared.publish_software(tables, memory)
        }
    }

    /// Prepare a Host candidate without modifying any live bytes, tables or
    /// lease ownership. Only an explicit bootstrap owner may supply software
    /// bytes. The mutable table borrow prevents Guest/HCALL use until install
    /// or candidate drop; canonical generation additionally rejects stale owners.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn prepare_host_candidate<'t>(
        mut self,
        tables: &'t mut MemoryViewTable,
        canonical: &CanonicalPageStore,
        bootstrap: Option<&GuestMemory>,
        required_view: Option<u32>,
        current_kernel_windows: Option<&PublishedKernelWindows>,
        current_user_windows: &BTreeMap<u32, PublishedUserWindows>,
        recycled_execution_windows: &mut Vec<HostMmuWindow>,
        previous_publication: Option<&super::host_mmu::publication::PublishedAccessContext>,
        mut material_cache: Option<&mut super::host_mmu::material_cache::HostMaterialCache>,
    ) -> Result<PreparedHostMemoryCommit<'t>, String> {
        let defer_user_permissions = self.defer_user_permissions;
        let execution_view = self.execution_view;
        let defer_current_user_view = self.defer_current_user_view;
        // Staging copies/initialization may dirty scratch GuestMemory. They are
        // not execution evidence; an empty runtime set must stay empty at RETIRE.
        self.tables.require_runtime_write_evidence();
        self.tables
            .prepare_runtime_write_evidence()
            .map_err(|error| format!("prepare Host write evidence: {error:?}"))?;
        // Only bootstrap imports the old page directory. Ordinary capture,
        // permission and response batches compare span identity directly;
        // expanding both complete directories here repeats work discarded
        // before the final post-retirement directory is constructed below.
        let previous_pages = bootstrap.map(|_| tables.resident_page_spans());
        let new_pages = self.tables.new_resident_pages_since(tables);
        // Earlier CLONE operations may read a live span that is dropped and
        // reused by the later store restore. Its canonical bytes remain the
        // source until the adoption boundary, despite final fresh ownership.
        let prior_restore_sources =
            Self::copy_source_pages(&self.pending[..self.adoption_boundary]);
        let mut staged = GuestMemory::new_sparse(canonical.length());
        if let Some(memory) = bootstrap {
            if memory.logical_len() != canonical.length() {
                return Err("Host bootstrap memory length mismatch".into());
            }
            staged.overwrite_dirty_words(memory.clone_dirty_words());
        }
        let mut prepared = self.prepare_memory_state(
            tables,
            staged,
            |page| {
                let end = (u64::from(page) + 1) * u64::from(MEMORY_PAGE_SIZE);
                if end > canonical.length() as u64 {
                    return Err(format!("Host write page {page} is out of bounds"));
                }
                if canonical.is_immutable_page(page) {
                    return Err(format!("immutable canonical page {page} cannot be written"));
                }
                if let Some(memory) = bootstrap {
                    memory.writable_range(page * MEMORY_PAGE_SIZE, MEMORY_PAGE_SIZE as usize)?;
                }
                Ok(())
            },
            |staged, page| {
                let snapshot =
                    if new_pages.contains(&page) && !prior_restore_sources.contains(&page) {
                        // Fresh span ownership is an initialization permit. Pending
                        // Zero/Bytes/Copy operations below still run in ABI order.
                        Box::new([0; MEMORY_PAGE_SIZE as usize])
                    } else if let Some(bytes) = canonical
                        .snapshot_page(page)
                        .map_err(|error| format!("snapshot canonical page {page}: {error}"))?
                    {
                        bytes
                    } else if let Some(memory) = bootstrap {
                        memory.copy_page(page)
                    } else if new_pages.contains(&page) {
                        Box::new([0; MEMORY_PAGE_SIZE as usize])
                    } else {
                        return Err(format!("active canonical source page {page} is missing"));
                    };
                staged.adopt_page(page, snapshot)
            },
        )?;
        // Retirement and other deferred operations have now finished in the
        // shadow table. Publish exactly this final ownership set.
        let candidate_pages = prepared.tables.resident_pages();
        let updated_pages = prepared
            .written
            .iter()
            .filter(|page| candidate_pages.contains(page))
            .copied()
            .collect::<Vec<_>>();
        #[cfg(feature = "mmu-flow-profile")]
        {
            use crate::core::mmu_flow_profile::{Counter, increment_by};
            increment_by(
                Counter::HostCandidateResidentPages,
                candidate_pages.len() as u64,
            );
            increment_by(
                Counter::HostCandidateWrittenPages,
                updated_pages.len() as u64,
            );
            increment_by(Counter::HostCandidateNewPages, new_pages.len() as u64);
        }
        let mut updates = BTreeMap::new();
        for page in updated_pages {
            // Host preparation never publishes the sparse scratch memory: the
            // canonical candidate becomes the byte authority and only the
            // logical tables survive installation. Transfer each private page
            // into the canonical update instead of allocating and copying a
            // second 4 KiB buffer. The fallback preserves the old behavior for
            // an absent/shared page, although normal Host staging always owns a
            // private page for every member of `written`.
            let bytes = prepared
                .memory
                .release_page(page)
                .unwrap_or_else(|| prepared.memory.copy_page(page));
            updates.insert(page, bytes);
        }
        let mut reused_materials = BTreeMap::new();
        let mut implicit_zero_pages = BTreeSet::new();
        // Import every bootstrap span, including spans with no USER projection.
        // Later projection changes can only name canonical or initialized pages.
        if let Some(memory) = bootstrap {
            for &page in previous_pages
                .as_ref()
                .expect("bootstrap ownership snapshot")
                .keys()
            {
                if candidate_pages.contains(&page) && !canonical.contains_page(page) {
                    if !updates.contains_key(&page) && memory.is_implicit_zero_page(page) {
                        implicit_zero_pages.insert(page);
                        continue;
                    }
                    if !updates.contains_key(&page)
                        && let Some(cache) = material_cache.as_deref()
                        && let Some(source) = memory.shared_page(page)
                        && let Some(lease) = cache.lookup(&source)
                    {
                        reused_materials.insert(page, lease);
                        continue;
                    }
                    updates
                        .entry(page)
                        .or_insert_with(|| memory.copy_page(page));
                }
            }
            // Current sources own their bytes, and reused_materials now owns
            // every captured physical lease. Retire the old cache before store
            // selection: a missed old immutable page must not pin an offset
            // needed by its replacement. Other lease owners and quarantined
            // offsets remain occupied and retain the normal fresh-store path.
            // A later preparation failure can lose this optional cache only;
            // it cannot change a live canonical owner or publish new authority.
            if let Some(cache) = material_cache.as_deref_mut() {
                cache.release_previous_directory(reused_materials.len());
            }
        }
        let mut candidate = canonical
            .prepare_resident_update_with_zero_pages(
                &updates,
                &candidate_pages,
                reused_materials,
                &implicit_zero_pages,
            )
            .map_err(|e| e.to_string())?;
        if let Some(memory) = bootstrap {
            for &page in previous_pages
                .as_ref()
                .expect("bootstrap ownership snapshot")
                .keys()
            {
                if candidate_pages.contains(&page) && memory.is_shared_page(page) {
                    candidate.store_mut().mark_immutable_page(page)?;
                }
            }
        }
        // Canonical updates replace leases even when logical PTEs are equal.
        // Publish their invalidations before deriving Host object alias plans.
        prepared.tables.host_backing_replaced(
            &updates
                .keys()
                .chain(implicit_zero_pages.iter())
                .copied()
                .collect(),
        );
        for view in prepared.tables.executable_user_view_ids() {
            prepared
                .tables
                .prepare_host_alias_plan(view)
                .map_err(|e| format!("Host alias plan: {e:?}"))?;
        }
        let kernel_update = current_kernel_windows
            .map(|windows| windows.classify_candidate(candidate.store(), &prepared.tables))
            .transpose()
            .map_err(|error| error.to_string())?;
        let kernel_windows = match kernel_update {
            Some(CandidateWindowUpdate::Exact) => PreparedExecutionWindows::Reuse,
            Some(CandidateWindowUpdate::PermissionOnly(delta)) => {
                PreparedExecutionWindows::PermissionOnly(delta)
            }
            Some(CandidateWindowUpdate::AliasDelta(delta)) => {
                PreparedExecutionWindows::AliasDelta(delta)
            }
            Some(CandidateWindowUpdate::Replace) | None => PreparedExecutionWindows::Fresh(
                prepare_kernel_windows_with_recycled(
                    candidate.store(),
                    &prepared.tables,
                    recycled_execution_windows,
                )
                .map_err(|e| e.to_string())?
                .publish(),
            ),
        };
        let view_ids = prepared.tables.executable_user_view_ids();
        if required_view.is_some_and(|view| !view_ids.contains(&view)) {
            return Err(format!(
                "required Host-MMU target MemoryView {} is not live",
                required_view.expect("checked as present")
            ));
        }
        let mut donor_views = current_user_windows
            .keys()
            .copied()
            .filter(|view_id| {
                !view_ids.contains(view_id) && !current_user_windows[view_id].permissions_deferred()
            })
            .collect::<Vec<_>>();
        let mut user_windows = BTreeMap::new();
        let mut retained_lease_ids = None;
        for view_id in view_ids {
            let can_defer = defer_user_permissions
                && required_view != Some(view_id)
                && execution_view
                    .is_some_and(|active| active != view_id || defer_current_user_view);
            let mut backing_retained = false;
            let update = current_user_windows
                .get(&view_id)
                .map(|current| {
                    let unchanged = !current.permissions_deferred()
                        && previous_publication.is_some_and(|publication| {
                            publication.matches(tables)
                                && publication.canonical_generation == canonical.generation()
                        })
                        && current.view_id() == view_id
                        && prepared
                            .tables
                            .resolve_view(view_id)
                            .is_some_and(|v| v.execution_epoch == current.execution_epoch())
                        && tables
                            .host_alias_plan(view_id)
                            .zip(prepared.tables.host_alias_plan(view_id))
                            .is_some_and(|(old, new)| Arc::ptr_eq(old, new));
                    if unchanged {
                        #[cfg(feature = "mmu-flow-profile")]
                        super::mmu_flow_profile::increment(
                            super::mmu_flow_profile::Counter::HostObjectAliasExactReuses,
                        );
                        Ok(CandidateWindowUpdate::Exact)
                    } else if can_defer {
                        let (update, retained) = current.classify_candidate_for_deferral(
                            retained_lease_ids.get_or_insert_with(|| {
                                candidate.store().resident_lease_identities()
                            }),
                            &prepared.tables,
                            view_id,
                        )?;
                        backing_retained = retained;
                        Ok(update)
                    } else {
                        current.classify_candidate(candidate.store(), &prepared.tables, view_id)
                    }
                })
                .transpose()
                .map_err(|error| error.to_string())?;
            // Only the KERNEL gate can defer an installed USER window. Do not
            // retain removed/replaced backing or an old execution identity.
            // A later generation compares the actual installed aliases again,
            // rather than treating the newest logical plan as installed PTEs.
            // Ordinary services resume the last USER view, so install its
            // changes now. RETURN is retiring that view: keep its aliases
            // inaccessible until retirement or a fully validated CONTEXT.
            // Inactive parents can still coalesce changes while suspended.
            // Without a trusted execution view, keep the immediate path.
            let defer = can_defer
                && backing_retained
                && matches!(
                    update,
                    Some(
                        CandidateWindowUpdate::PermissionOnly(_)
                            | CandidateWindowUpdate::AliasDelta(_)
                    )
                );
            let windows = if defer {
                #[cfg(feature = "mmu-flow-profile")]
                super::mmu_flow_profile::increment(
                    super::mmu_flow_profile::Counter::HostDeferredWindows,
                );
                PreparedExecutionWindows::Deferred
            } else {
                match update {
                    Some(CandidateWindowUpdate::Exact) => PreparedExecutionWindows::Reuse,
                    Some(CandidateWindowUpdate::PermissionOnly(delta)) => {
                        PreparedExecutionWindows::PermissionOnly(delta)
                    }
                    Some(CandidateWindowUpdate::AliasDelta(delta)) => {
                        PreparedExecutionWindows::AliasDelta(delta)
                    }
                    Some(CandidateWindowUpdate::Replace) => {
                        let current = current_user_windows
                            .get(&view_id)
                            .expect("candidate classification requires the current view");
                        let (execution_epoch, update) = current
                            .classify_rebind_candidate(candidate.store(), &prepared.tables, view_id)
                            .map_err(|error| error.to_string())?;
                        if matches!(update, CandidateWindowUpdate::Replace) {
                            PreparedExecutionWindows::Fresh(
                                prepare_user_windows_with_recycled(
                                    candidate.store(),
                                    &prepared.tables,
                                    view_id,
                                    recycled_execution_windows,
                                )
                                .map_err(|e| e.to_string())?
                                .publish(),
                            )
                        } else {
                            PreparedExecutionWindows::Rebind {
                                donor_view_id: view_id,
                                execution_epoch,
                                update,
                            }
                        }
                    }
                    None => {
                        let donor = select_user_donor(
                            candidate.store(),
                            &prepared.tables,
                            view_id,
                            donor_views.iter().rev().map(|&id| {
                                (
                                    id,
                                    current_user_windows
                                        .get(&id)
                                        .expect("donor came from live windows"),
                                )
                            }),
                        )
                        .map_err(|error| error.to_string())?;
                        if let Some((donor_view_id, execution_epoch, update)) = donor {
                            // Remove only the selected donor. Unchosen reservations
                            // remain available for later targets in this candidate.
                            donor_views.retain(|&id| id != donor_view_id);
                            PreparedExecutionWindows::Rebind {
                                donor_view_id,
                                execution_epoch,
                                update,
                            }
                        } else {
                            PreparedExecutionWindows::Fresh(
                                prepare_user_windows_with_recycled(
                                    candidate.store(),
                                    &prepared.tables,
                                    view_id,
                                    recycled_execution_windows,
                                )
                                .map_err(|e| e.to_string())?
                                .publish(),
                            )
                        }
                    }
                }
            };
            user_windows.insert(view_id, windows);
        }
        Ok(PreparedHostMemoryCommit {
            publication: super::host_mmu::publication::PublishedAccessContext::prepare(
                &mut prepared.tables,
                candidate.store().generation(),
                previous_publication,
            )?,
            canonical: candidate,
            kernel_windows,
            user_windows,
            logical: prepared,
            live_tables: tables,
        })
    }

    fn prepare_memory_state<W, S>(
        mut self,
        _tables: &MemoryViewTable,
        staged: GuestMemory,
        mut validate_write: W,
        mut stage_page: S,
    ) -> Result<PreparedMemoryState, String>
    where
        W: FnMut(u32) -> Result<(), String>,
        S: FnMut(&mut GuestMemory, u32) -> Result<(), String>,
    {
        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
        let _probe = crate::e07_cleanup::clock_for(self.cleanup_path, "memory_prepare_ns");
        #[cfg(feature = "g5-metadata-diagnostics")]
        let _phase = super::metadata_diagnostics::PhaseSpan::enter("prepare");
        let mut scratch = ScratchMemory(Some(staged));
        let mut staged = scratch
            .0
            .as_mut()
            .expect("scratch memory is present until prepare succeeds");
        #[cfg(feature = "test-support")]
        let claimed_initial =
            _tables.initial_staging.is_some() && self.tables.initial_staging.is_none();
        #[cfg(any(
            feature = "test-support",
            all(
                feature = "e07-transport",
                any(feature = "e07-probe-count", feature = "e07-probe-trace")
            )
        ))]
        let object_copies = self
            .pending
            .iter()
            .filter_map(|write| match write {
                PendingWrite::Copy {
                    destination_backend_page,
                    page_count,
                    ..
                } if self
                    .tables
                    .is_object_backend_page(*destination_backend_page) =>
                {
                    Some(u64::from(*page_count) * 4096)
                }
                _ => None,
            })
            .fold((0u64, 0u64), |(count, bytes), next| {
                (count + 1, bytes + next)
            });
        #[cfg(feature = "test-support")]
        let test_support = self.test_support.clone();
        #[cfg(feature = "test-support")]
        let mut retired_views = Vec::new();
        #[cfg(feature = "test-support")]
        let evicted_owners = self.pending_evicted_owners.clone();
        #[cfg(feature = "test-support")]
        let restored_owners = self.pending_restored_owners.clone();
        #[cfg(feature = "test-support")]
        let candidate_owner = if self.baseline_reset_owners.len() == 1 {
            self.baseline_reset_owners.iter().next().copied()
        } else {
            None
        };
        // Task 2.2 (AD-3/AD-5): stage only the pages this batch reads or writes,
        // instead of `memory.clone()` which copies every resident page — clean
        // pages included — and can never express an arena handle swap. A sparse
        // staging memory materializes nothing until a touched page is adopted.
        #[cfg(feature = "mmu-flow-profile")]
        use super::mmu_flow_profile::Phase;
        #[cfg(feature = "mmu-flow-profile")]
        let mut plan_profile = staging_phase(Phase::InitialStagingPagePlan);
        #[cfg(feature = "g5-metadata-diagnostics")]
        let plan_phase = super::metadata_diagnostics::PhaseSpan::enter("page_plan");
        let mut touched = Self::touched_pages(&self.pending, true);
        let mut written = Self::touched_pages(&self.pending, false);
        // Cross-transaction resident restore also stages the adopted clean pages,
        // whose bytes come from the store rather than this VM's live memory.
        touched.extend(self.adopted_pages.0.keys().copied());
        written.extend(self.adopted_pages.0.keys().copied());
        // Copy sources are readers, not writers. Publishing them back would
        // replace immutable cached pages with private copies, even though the
        // guest requested no modification to those pages.
        for page in &written {
            validate_write(*page)?;
        }
        #[cfg(feature = "mmu-flow-profile")]
        finish_staging_phase(&mut plan_profile);
        #[cfg(feature = "mmu-flow-profile")]
        if plan_profile.is_some() {
            use super::mmu_flow_profile::{Counter, increment_by};
            increment_by(Counter::InitialStagingTouchedPages, touched.len() as u64);
            increment_by(Counter::InitialStagingWrittenPages, written.len() as u64);
            increment_by(
                Counter::InitialStagingAdoptedPages,
                self.adopted_pages.0.len() as u64,
            );
        }
        #[cfg(feature = "mmu-flow-profile")]
        let mut pages_profile = staging_phase(Phase::InitialStagingStagePages);
        #[cfg(feature = "g5-metadata-diagnostics")]
        drop(plan_phase);
        #[cfg(feature = "g5-metadata-diagnostics")]
        let pages_phase = super::metadata_diagnostics::PhaseSpan::enter("stage_pages");
        let prior_touched = Self::touched_pages(&self.pending[..self.adoption_boundary], true);
        for page in &touched {
            if !self.adopted_pages.0.contains_key(page) || prior_touched.contains(page) {
                stage_page(&mut staged, *page)?;
            }
        }
        #[cfg(feature = "mmu-flow-profile")]
        finish_staging_phase(&mut pages_profile);
        #[cfg(feature = "mmu-flow-profile")]
        let mut writes_profile = staging_phase(Phase::InitialStagingApplyWrites);
        #[cfg(feature = "g5-metadata-diagnostics")]
        drop(pages_phase);
        #[cfg(feature = "g5-metadata-diagnostics")]
        let writes_phase = super::metadata_diagnostics::PhaseSpan::enter("apply_writes");
        // Restore at its exact ABI position. Earlier operations may have freed
        // this same extent; later writes must consume the restored baseline.
        Self::apply_pending_writes(&mut staged, self.pending.drain(..self.adoption_boundary), &self.tables)?;
        for (backend_page, page_box) in std::mem::take(&mut self.adopted_pages.0) {
            if let Some(mut superseded) = staged.release_page(backend_page) {
                super::guest_memory::securely_zero_bytes(&mut superseded[..]);
            }
            staged
                .adopt_page(backend_page, page_box)
                .map_err(|error| format!("adopt resident page {backend_page}: {error}"))?;
        }
        Self::apply_pending_writes(&mut staged, self.pending, &self.tables)?;
        #[cfg(feature = "page-restore-copy-diagnostics")]
        super::page_restore_copy_diagnostics::verify(&staged);
        // Adoption separates the two ordered write segments; finalize begins
        // only after both segments have consumed the correct baseline.
        #[cfg(feature = "mmu-flow-profile")]
        finish_staging_phase(&mut writes_profile);
        #[cfg(feature = "mmu-flow-profile")]
        let mut finalize_profile = staging_phase(Phase::InitialStagingFinalize);
        #[cfg(feature = "g5-metadata-diagnostics")]
        drop(writes_phase);
        #[cfg(feature = "g5-metadata-diagnostics")]
        let _finalize_phase = super::metadata_diagnostics::PhaseSpan::enter("finalize");
        for view_id in self.pending_retire_views {
            #[cfg(feature = "test-support")]
            let retired_metadata = self.tables.resolve_view(view_id).ok_or_else(|| {
                format!("view metadata missing during backing retirement: view={view_id}")
            })?;
            self.tables
                .retire_view_backing(view_id, &mut staged)
                .map_err(|error| format!("backing retirement failed during commit: {error:?}"))?;
            #[cfg(feature = "test-support")]
            retired_views.push((view_id, retired_metadata));
        }
        for owner in self.baseline_reset_owners {
            self.tables.reset_dirty_for_owner(owner, &mut staged);
        }
        #[cfg(feature = "test-support")]
        if let Some(context) = test_support.as_ref() {
            let mut candidate = context.event(TxPlaneObservationKind::MemoryCandidateReady);
            // Preloaded backing pages can have a residency owner without an
            // active user View. They are not target-frame mapping publication.
            if let Some(owner) = candidate_owner
                && let Some(probe) = self.tables.backing_probe(owner, &staged)
                && probe.active_view_id.is_some()
            {
                candidate.owner_slot = Some(owner);
                candidate.memory_view = probe.active_view_id;
                candidate.generation = Some(probe.execution_epoch);
            }
            context.record(candidate);
            if context
                .controller()
                .take_fault_for_owner(TxPlaneFaultPoint::MemoryBeforePublish, candidate_owner)
            {
                let mut event = context.event(TxPlaneObservationKind::FaultInjected);
                event.fault_point = Some(TxPlaneFaultPoint::MemoryBeforePublish);
                event.owner_slot = candidate_owner;
                context.record(event);
                return Err(super::exit_status::test_support_host_fault_error(
                    "injected failure before memory transaction publish",
                ));
            }
        }
        #[cfg(feature = "test-support")]
        let mut published_events = Vec::new();
        #[cfg(feature = "test-support")]
        if let Some(context) = test_support.as_ref() {
            let mut published = context.event(TxPlaneObservationKind::MemoryPublished);
            published.object_pages = Some(self.tables.diagnostic_object_pages(&staged));
            if let Some(owner_slot) = candidate_owner
                && let Some(probe) = self.tables.backing_probe(owner_slot, &staged)
                && probe.active_view_id.is_some()
            {
                published.owner_slot = Some(owner_slot);
                published.memory_view = probe.active_view_id;
                published.generation = Some(probe.execution_epoch);
            }
            published_events.push(published);
            if object_copies.0 != 0 {
                let mut event = context.event(TxPlaneObservationKind::ObjectMaterializationCopied);
                event.copy_operations = object_copies.0;
                event.copied_bytes = object_copies.1;
                published_events.push(event);
            }
            if claimed_initial {
                let mut event = context.event(TxPlaneObservationKind::InitialStagingClaimed);
                event.owner_slot = Some(0);
                published_events.push(event);
            }
            for owner_slot in restored_owners {
                let mut event = context.event(TxPlaneObservationKind::BackingRestored);
                event.owner_slot = Some(owner_slot);
                if let Some(probe) = self.tables.backing_probe(owner_slot, &staged) {
                    event.memory_view = probe.active_view_id;
                    event.generation = Some(probe.execution_epoch);
                }
                published_events.push(event);
            }
            for (view_id, metadata) in retired_views {
                let mut event = context.event(TxPlaneObservationKind::BackingRetired);
                event.owner_slot = Some(metadata.owner_slot);
                event.memory_view = Some(view_id);
                event.generation = Some(metadata.execution_epoch);
                published_events.push(event);
            }
            for owner_slot in evicted_owners {
                let mut event = context.event(TxPlaneObservationKind::BackingEvicted);
                event.owner_slot = Some(owner_slot);
                published_events.push(event);
            }
        }
        #[cfg(feature = "mmu-flow-profile")]
        finish_staging_phase(&mut finalize_profile);
        #[cfg(all(
            feature = "e07-transport",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        let g2_projections = self.tables.g2_projection_delta(_tables);
        Ok(PreparedMemoryState {
            #[cfg(all(
                feature = "e07-transport",
                any(feature = "e07-probe-count", feature = "e07-probe-trace")
            ))]
            g2_materialization: object_copies,
            #[cfg(all(
                feature = "e07-transport",
                any(feature = "e07-probe-count", feature = "e07-probe-trace")
            ))]
            g2_projections,
            tables: self.tables,
            memory: scratch.0.take().expect("prepared scratch memory"),
            written,
            lease_rollback: self.lease_rollback,
            #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
            cleanup_path: self.cleanup_path,
            #[cfg(feature = "test-support")]
            test_support,
            #[cfg(feature = "test-support")]
            published_events,
        })
    }

    fn apply_pending_writes(
        staged: &mut GuestMemory,
        writes: impl IntoIterator<Item = PendingWrite>,
        _tables: &MemoryViewTable,
    ) -> Result<(), String> {
        for write in writes {
            match write {
                PendingWrite::Zero {
                    backend_page,
                    page_count,
                } => {
                    #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                    {
                        crate::e07_cleanup::add("pending_zero_pages", u64::from(page_count));
                        crate::e07_cleanup::add(
                            "pending_zero_bytes",
                            u64::from(page_count) * u64::from(MEMORY_PAGE_SIZE),
                        );
                    }
                    let zeros = vec![0u8; MEMORY_PAGE_SIZE as usize];
                    for page in 0..page_count {
                        let address = (backend_page + page) * MEMORY_PAGE_SIZE;
                        staged.write_bytes(address, &zeros)?;
                    }
                }
                PendingWrite::Bytes {
                    backend_page,
                    offset_in_span,
                    data,
                } => {
                    let address = backend_page * MEMORY_PAGE_SIZE + offset_in_span;
                    staged.write_bytes(address, &data)?;
                    #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                    crate::e07_cleanup::add("pending_literal_bytes", data.len() as u64);
                }
                PendingWrite::Copy {
                    source_backend_page,
                    destination_backend_page,
                    page_count,
                } => {
                    for page in 0..page_count {
                        let source = (source_backend_page + page) * MEMORY_PAGE_SIZE;
                        #[cfg(feature = "e07-object-source")]
                        if _tables.is_object_backend_page(destination_backend_page + page) {
                            if let Some(shared) = staged.shared_page(source_backend_page + page) {
                                #[cfg(all(feature = "e07-transport", any(feature = "e07-probe-count", feature = "e07-probe-trace")))]
                                crate::e07_transport::source_fork(source_backend_page + page, &shared);
                                staged.adopt_private_source(destination_backend_page + page, shared)?;
                                continue;
                            }
                        }
                        // Resolve sparse/shared pages once per span, not once per byte.
                        // Keep checked reads and forward page order: later pages may
                        // intentionally read writes from earlier overlapping copies.
                        let buffer = staged.read_bytes(source, MEMORY_PAGE_SIZE as usize)?;
                        let destination = (destination_backend_page + page) * MEMORY_PAGE_SIZE;
                        staged.write_bytes(destination, &buffer)?;
                        #[cfg(all(feature = "e07-object-source", feature = "e07-transport", any(feature = "e07-probe-count", feature = "e07-probe-trace")))]
                        if _tables.is_object_backend_page(destination_backend_page + page) {
                            crate::e07_transport::add("initial_clone_bytes", MEMORY_PAGE_SIZE as u64);
                            crate::e07_transport::add("initial_clone_operations", 1);
                        }
                        #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
                        {
                            crate::e07_cleanup::add("pending_copy_pages", 1);
                            crate::e07_cleanup::add(
                                "pending_copy_bytes",
                                u64::from(MEMORY_PAGE_SIZE),
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    fn copy_source_pages(pending: &[PendingWrite]) -> BTreeSet<u32> {
        pending
            .iter()
            .flat_map(|write| match write {
                PendingWrite::Copy {
                    source_backend_page,
                    page_count,
                    ..
                } => *source_backend_page..*source_backend_page + *page_count,
                _ => 0..0,
            })
            .collect()
    }

    /// Collect every backend page a pending write reads or writes, so the commit
    /// stages exactly that footprint instead of the whole resident backing.
    fn touched_pages(pending: &[PendingWrite], include_sources: bool) -> BTreeSet<u32> {
        let mut touched = BTreeSet::new();
        for write in pending {
            match write {
                PendingWrite::Zero {
                    backend_page,
                    page_count,
                } => {
                    for page in *backend_page..*backend_page + *page_count {
                        touched.insert(page);
                    }
                }
                PendingWrite::Copy {
                    source_backend_page,
                    destination_backend_page,
                    page_count,
                } => {
                    if include_sources {
                        for page in *source_backend_page..*source_backend_page + *page_count {
                            touched.insert(page);
                        }
                    }
                    for page in *destination_backend_page..*destination_backend_page + *page_count {
                        touched.insert(page);
                    }
                }
                PendingWrite::Bytes {
                    backend_page,
                    offset_in_span,
                    data,
                } => {
                    if data.is_empty() {
                        continue;
                    }
                    let last = data.len() as u32 - 1;
                    let first_page = *backend_page + *offset_in_span / MEMORY_PAGE_SIZE;
                    let last_page = *backend_page + (*offset_in_span + last) / MEMORY_PAGE_SIZE;
                    for page in first_page..=last_page {
                        touched.insert(page);
                    }
                }
            }
        }
        touched
    }
}

#[cfg(all(test, feature = "page-restore-copy-diagnostics"))]
mod page_copy_diagnostic_tests {
    use super::*;
    use super::super::page_restore_copy_diagnostics::Session;
    const P: usize = MEMORY_PAGE_SIZE as usize;
    fn bytes(page: u32, offset: u32, data: Vec<u8>) -> PendingWrite {
        PendingWrite::Bytes { backend_page: page, offset_in_span: offset, data }
    }
    fn copy(source: u32, destination: u32, n: u32) -> PendingWrite {
        PendingWrite::Copy { source_backend_page: source, destination_backend_page: destination, page_count: n }
    }
    fn exercise(writes: Vec<PendingWrite>, boundary: usize, adopted: BTreeMap<u32,Box<[u8;P]>>, tags: BTreeSet<usize>, eligible: u64) -> (GuestMemory, serde_json::Value) {
        let session = Session::test_start();
        let mut memory = GuestMemory::new_sparse(4*P);
        for page in 0..4 { memory.write_bytes(page*MEMORY_PAGE_SIZE, &vec![0x30+page as u8;P]).unwrap(); }
        memory.clear_dirty_pages(0..4);
        let mut tables = MemoryViewTable::new();
        let mut txn = MemoryTransaction::begin(&tables);
        txn.pending = writes;
        txn.adoption_boundary = boundary;
        txn.adopted_pages.0 = adopted;
        txn.page_restore_indices = tags;
        txn.commit(&mut tables, &mut memory).unwrap();
        let report = session.finish();
        assert_eq!(report["totals"]["published_batches"], 1);
        assert_eq!(report["totals"].get("eligible_pages").and_then(|v|v.as_u64()).unwrap_or(0), eligible);
        assert_eq!(report["totals"].get("shadow_mismatch").and_then(|v|v.as_u64()).unwrap_or(0), 0);
        assert_eq!(report["events"][0]["verified"], eligible!=0);
        for (key,value) in report["totals"].as_object().unwrap() { if key.ends_with("_ns") { assert_eq!(value,0); } }
        (memory,report)
    }
    #[test]
    fn diagnostic_full_partial_cross_page_and_zero_preserve_bytes() {
        let (_,r)=exercise(vec![bytes(0,0,vec![9;P])],0,BTreeMap::new(),BTreeSet::from([0]),1);
        assert_eq!(r["totals"]["strict_restore_eligible_pages"],1);
        exercise(vec![PendingWrite::Zero{backend_page:0,page_count:1},bytes(0,1,vec![7])],0,BTreeMap::new(),BTreeSet::new(),1);
        exercise(vec![bytes(0,1,vec![7]),bytes(0,0,vec![9;P])],0,BTreeMap::new(),BTreeSet::new(),0);
        let (m,_)=exercise(vec![bytes(0,MEMORY_PAGE_SIZE-8,vec![7;P+16])],0,BTreeMap::new(),BTreeSet::new(),1);
        assert_eq!(m.read_bytes(0,1).unwrap(),[0x30]);
        assert_eq!(m.read_bytes(MEMORY_PAGE_SIZE-8,P+16).unwrap(),vec![7;P+16]);
        assert_eq!(m.read_bytes(2*MEMORY_PAGE_SIZE+8,1).unwrap(),[0x32]);
    }
    #[test]
    fn diagnostic_self_forward_backward_copy_and_prior_read_are_ordered() {
        exercise(vec![copy(0,0,1)],0,BTreeMap::new(),BTreeSet::new(),0);
        let (m,_)=exercise(vec![copy(0,1,2)],0,BTreeMap::new(),BTreeSet::new(),2);
        assert_eq!(m.read_bytes(MEMORY_PAGE_SIZE,2*P).unwrap(),vec![0x30;2*P]);
        let (m,_)=exercise(vec![copy(1,0,2)],0,BTreeMap::new(),BTreeSet::new(),1);
        assert_eq!(m.read_bytes(0,P).unwrap(),vec![0x31;P]);
        assert_eq!(m.read_bytes(MEMORY_PAGE_SIZE,P).unwrap(),vec![0x32;P]);
        let (m,r)=exercise(vec![copy(0,1,1),bytes(0,0,vec![9;P])],0,BTreeMap::new(),BTreeSet::from([1]),1);
        assert!(r["totals"].get("strict_restore_eligible_pages").is_none());
        assert_eq!(m.read_bytes(MEMORY_PAGE_SIZE,P).unwrap(),vec![0x30;P]);
    }
    #[test]
    fn diagnostic_adoption_precedes_later_reads_and_preserves_prior_reads() {
        let adopted=||BTreeMap::from([(0,Box::new([0x99;P]))]);
        let (m,_)=exercise(vec![copy(0,1,1)],0,adopted(),BTreeSet::new(),1);
        assert_eq!(m.read_bytes(MEMORY_PAGE_SIZE,P).unwrap(),vec![0x99;P]);
        let (m,_)=exercise(vec![copy(0,1,1),bytes(0,1,vec![8])],1,adopted(),BTreeSet::new(),1);
        assert_eq!(m.read_bytes(MEMORY_PAGE_SIZE,P).unwrap(),vec![0x30;P]);
        assert_eq!(m.read_bytes(0,3).unwrap(),[0x99,8,0x99]);
        let (m,_)=exercise(vec![bytes(0,0,vec![9;P]),copy(0,1,1)],1,adopted(),BTreeSet::from([0]),2);
        assert_eq!(m.read_bytes(MEMORY_PAGE_SIZE,P).unwrap(),vec![0x99;P]);
    }
    #[test]
    fn diagnostic_dense_and_immutable_copy_sources_preserve_authority() {
        for shared in [false, true] {
            let session=Session::test_start();let mut tables=MemoryViewTable::new();
            let mut memory=if shared {GuestMemory::new_sparse(2*P)}else{GuestMemory::new(2*P)};
            if shared {memory.adopt_shared_page(0,Arc::new([0x61;P])).unwrap();}
            else {memory.write_bytes(0,&vec![0x61;P]).unwrap();}
            memory.write_bytes(MEMORY_PAGE_SIZE,&vec![0x72;P]).unwrap();memory.clear_dirty_pages(0..2);
            let mut txn=MemoryTransaction::begin(&tables);txn.pending.push(copy(0,1,1));
            txn.commit(&mut tables,&mut memory).unwrap();
            assert_eq!(memory.read_bytes(MEMORY_PAGE_SIZE,P).unwrap(),vec![0x61;P]);
            assert_eq!(memory.is_shared_page(0),shared);
            let r=session.finish();assert_eq!(r["totals"]["eligible_pages"],1);
            assert_eq!(r["totals"]["old_copy_pages"],if shared {1}else{2});
            assert_eq!(r["totals"].get("staged_shared_pages").and_then(|v|v.as_u64()).unwrap_or(0),u64::from(shared));
            assert_eq!(r["totals"]["shadow_checked_batches"],1);assert_eq!(r["totals"]["shadow_mismatch"],0);
        }
    }
    #[test]
    fn diagnostic_zero_sparse_sources_and_rejections_do_not_fake_savings() {
        let session=Session::test_start();
        let mut tables=MemoryViewTable::new();let mut memory=GuestMemory::new_sparse(2*P);
        let mut txn=MemoryTransaction::begin(&tables);
        txn.pending.push(PendingWrite::Zero{backend_page:0,page_count:1});
        txn.commit(&mut tables,&mut memory).unwrap();
        let r=session.finish();assert_eq!(r["totals"]["staged_sparse_zero_pages"],1);
        assert!(r["totals"].get("old_copy_pages").is_none());assert!(r["totals"].get("eligible_pages").is_none());
        for immutable in [false,true] {
            let session=Session::test_start();let mut tables=MemoryViewTable::new();let mut memory=GuestMemory::new_sparse(2*P);
            if immutable { memory.adopt_shared_page(0,Arc::new([0x51;P])).unwrap(); }
            let original=memory.read_bytes(0,2*P).unwrap();let dirty=memory.clone_dirty_words();
            let mut txn=MemoryTransaction::begin(&tables);
            txn.pending.push(bytes(if immutable {0}else{2},0,vec![9;P]));
            assert!(txn.commit(&mut tables,&mut memory).is_err());
            assert_eq!(memory.read_bytes(0,2*P).unwrap(),original);assert_eq!(memory.clone_dirty_words(),dirty);
            let r=session.finish();assert_eq!(r["totals"]["unpublished_batches"],1);assert!(r["totals"].get("old_copy_pages").is_none());
        }
    }
}

/// Expected service failures map to `HCallStatusV1`; nothing here is a fault.
fn to_status(error: MemoryViewError) -> HCallStatusV1 {
    match error {
        MemoryViewError::InvalidRequest | MemoryViewError::InvalidPermissions => {
            HCALL_INVALID_ARGUMENT
        }
        MemoryViewError::InvalidRange => HCALL_OUT_OF_BOUNDS,
        MemoryViewError::MappingConflict
        | MemoryViewError::ViewNotEmpty
        | MemoryViewError::SpanInUse
        | MemoryViewError::SpanRetained => HCALL_CONFLICT,
        MemoryViewError::NotMapped => HCALL_NOT_FOUND,
        MemoryViewError::PermissionDenied => HCALL_PERMISSION_DENIED,
        MemoryViewError::InvalidView | MemoryViewError::InvalidSpan => HCALL_INVALID_HANDLE,
        MemoryViewError::ResourceExhausted => HCALL_RESOURCE_EXHAUSTED,
    }
}

impl MemoryTransactionOps for MemoryTransaction<'_> {
    fn create_view(
        &mut self,
        owner_slot: u32,
        domain_image_handle: u32,
    ) -> Result<u32, HCallStatusV1> {
        let images = self.images.ok_or(HCALL_NOT_FOUND)?;
        if images.resolve(domain_image_handle).is_none()
            && images.resolve_load(domain_image_handle).is_none()
            && images.resolve_prepared_load(domain_image_handle).is_none()
        {
            return Err(HCALL_INVALID_HANDLE);
        }
        #[cfg(feature = "test-support")]
        if let Some(context) = self.test_support.as_ref()
            && context
                .controller()
                .take_fault_for_owner(TxPlaneFaultPoint::MemoryServiceExhausted, Some(owner_slot))
        {
            // Exhaust only the staged logical identifier allocator. The real
            // create_slot_view validation and status mapping remain authoritative.
            self.tables.exhaust_view_ids_for_test();
            let mut event = context.event(TxPlaneObservationKind::FaultInjected);
            event.fault_point = Some(TxPlaneFaultPoint::MemoryServiceExhausted);
            event.owner_slot = Some(owner_slot);
            context.record(event);
        }
        self.tables.create_slot_view(owner_slot).map_err(to_status)
    }

    fn activate_created_view(
        &mut self,
        view_id: u32,
        owner_slot: u32,
        domain_image_handle: u32,
        restore_backing: bool,
    ) -> Result<(), HCallStatusV1> {
        if let Some((staged_owner, key)) = self.tables.initial_staging {
            if staged_owner == owner_slot {
                let actual = self
                    .images
                    .and_then(|images| images.resolve_load(domain_image_handle))
                    .ok_or(HCALL_INVALID_HANDLE)?
                    .key()
                    .to_bytes();
                if actual != key
                    || self.tables.backing_load_identity(owner_slot)
                        != Some((key, BackingResidency::Retired))
                {
                    return Err(HCALL_CONFLICT);
                }
                self.restore_resident_backing(view_id, owner_slot, domain_image_handle)?;
                self.tables.initial_staging = None;
                return Ok(());
            }
        }
        if let Some(prepared) = self
            .images
            .and_then(|images| images.resolve_prepared_load(domain_image_handle))
        {
            return match self.tables.backing_load_identity(owner_slot) {
                Some((key, BackingResidency::Retired)) if key == prepared.domain_load_key => {
                    self.tables
                        .restore_retired_backing_for_load(owner_slot, key, view_id)
                        .map_err(to_status)?;
                    self.pending_restored_owners.push(owner_slot);
                    Ok(())
                }
                Some(_) => Err(HCALL_CONFLICT),
                None => Err(HCALL_NOT_FOUND),
            };
        }
        if restore_backing {
            if let Some(plan) = self
                .images
                .and_then(|images| images.resolve_load(domain_image_handle))
            {
                match self.tables.backing_load_identity(owner_slot) {
                    Some((key, BackingResidency::Retired)) if key == plan.key().to_bytes() => {
                        #[cfg(feature = "e07-lifetime-retain")]
                        if self.tables.lifetime_is_pinned(owner_slot) {
                            self.tables
                                .lifetime_archive(owner_slot, Some(view_id))
                                .map_err(to_status)?;
                            return self.activate_domain_baseline(
                                view_id,
                                owner_slot,
                                domain_image_handle,
                            );
                        }
                        // The host pressure policy applies to canonical member
                        // plans too, not only the retired single-image path.
                        if self.tables.retired_backing_reuse_policy()
                            == RetiredBackingReusePolicy::EvictBeforeReuse
                        {
                            self.tables
                                .evict_retired_backing(owner_slot)
                                .map_err(to_status)?;
                            self.pending_evicted_owners.push(owner_slot);
                            return self.activate_domain_baseline(
                                view_id,
                                owner_slot,
                                domain_image_handle,
                            );
                        }
                        // Multi-member resident restore rebuilds only the frozen
                        // dirty pages from each member's directory recipe. Clean
                        // private pages stay untouched; no cold rebuild happens.
                        return self.restore_resident_backing(
                            view_id,
                            owner_slot,
                            domain_image_handle,
                        );
                    }
                    Some((key, BackingResidency::Evicted)) if key == plan.key().to_bytes() => {
                        return self.activate_domain_baseline(
                            view_id,
                            owner_slot,
                            domain_image_handle,
                        );
                    }
                    Some(_) => return Err(HCALL_CONFLICT),
                    None => {
                        // Cross-transaction reuse: this VM has no local backing for
                        // the slot, but a committed earlier transaction may have
                        // parked one under the same stable key in the factory store.
                        let key = plan.key().to_bytes();
                        if let Some(store) = self.host_backing_store.clone() {
                            let retired = store
                                .lock()
                                .map_err(|_| HCALL_CONFLICT)?
                                .lookup_retired_by_key(key);
                            if let Some(store_id) = retired {
                                if self.tables.retired_backing_reuse_policy()
                                    == RetiredBackingReusePolicy::EvictBeforeReuse
                                {
                                    store
                                        .lock()
                                        .map_err(|_| HCALL_CONFLICT)?
                                        .evict(store_id)
                                        .map_err(|_| HCALL_CONFLICT)?;
                                    self.pending_evicted_owners.push(owner_slot);
                                    return self.activate_domain_baseline(
                                        view_id,
                                        owner_slot,
                                        domain_image_handle,
                                    );
                                }
                                return self.restore_resident_backing_from_store(
                                    view_id,
                                    owner_slot,
                                    domain_image_handle,
                                    store_id,
                                );
                            }
                            if store
                                .lock()
                                .map_err(|_| HCALL_CONFLICT)?
                                .has_evicted_by_key(key)
                            {
                                return self.activate_domain_baseline(
                                    view_id,
                                    owner_slot,
                                    domain_image_handle,
                                );
                            }
                        }
                        return Err(HCALL_NOT_FOUND);
                    }
                }
            }
            match self.tables.backing_identity(owner_slot) {
                Some((image, BackingResidency::Evicted, _member_count))
                    if image == domain_image_handle =>
                {
                    // T21 / US-4: EVICTED → cold path. The backing has no
                    // resident pages, so RESTORE degrades to a cold build.
                    // Clear the logical dirty-page count — the eviction was
                    // physical-only, but the cold rebuild starts fresh.
                    self.tables.set_logical_dirty_page_count(owner_slot, 0);
                }
                Some((image, BackingResidency::Retired, _member_count))
                    if image == domain_image_handle =>
                {
                    #[cfg(feature = "e07-lifetime-retain")]
                    if self.tables.lifetime_is_pinned(owner_slot) {
                        self.tables
                            .lifetime_archive(owner_slot, Some(view_id))
                            .map_err(to_status)?;
                        return self.activate_domain_baseline(
                            view_id,
                            owner_slot,
                            domain_image_handle,
                        );
                    }
                    if self.tables.retired_backing_reuse_policy()
                        == RetiredBackingReusePolicy::EvictBeforeReuse
                    {
                        self.tables
                            .evict_retired_backing(owner_slot)
                            .map_err(to_status)?;
                        self.pending_evicted_owners.push(owner_slot);
                        return self.activate_domain_baseline(
                            view_id,
                            owner_slot,
                            domain_image_handle,
                        );
                    }
                    return self.restore_resident_backing(view_id, owner_slot, domain_image_handle);
                }
                Some(_) => return Err(HCALL_CONFLICT),
                // RESTORE is defined only for a logical RETIRED backing. Bytes
                // or GlobalMap aliases without that authority cannot manufacture
                // residency, including for the root slot.
                None => return Err(HCALL_NOT_FOUND),
            }
        }
        self.activate_domain_baseline(view_id, owner_slot, domain_image_handle)
    }

    fn retire_backing(&mut self, view_id: u32) -> Result<(), HCallStatusV1> {
        self.tables
            .active_backing_owner(view_id)
            .map_err(to_status)?;
        self.pending_retire_views.push(view_id);
        Ok(())
    }

    fn replace_backing(&mut self, owner_slot: u32) -> Result<(), HCallStatusV1> {
        self.tables
            .replace_retired_backing(owner_slot)
            .map_err(to_status)
    }

    fn destroy_view(&mut self, view_id: u32) -> Result<(), HCallStatusV1> {
        self.tables
            .destroy_view(view_id)
            .map(|_| ())
            .map_err(to_status)
    }

    fn alloc_zero_span(&mut self, page_count: u32) -> Result<u32, HCallStatusV1> {
        let (handle, write) = self.tables.alloc_zero_span(page_count).map_err(to_status)?;
        self.pending.push(write);
        Ok(handle)
    }

    fn clone_span(
        &mut self,
        span: u32,
        span_page_offset: u32,
        page_count: u32,
    ) -> Result<u32, HCallStatusV1> {
        let (handle, write) = self
            .tables
            .clone_span(span, span_page_offset, page_count)
            .map_err(to_status)?;
        self.pending.push(write);
        Ok(handle)
    }

    fn zero_span(
        &mut self,
        span: u32,
        span_page_offset: u32,
        page_count: u32,
    ) -> Result<(), HCallStatusV1> {
        let write = self
            .tables
            .zero_span(span, span_page_offset, page_count)
            .map_err(to_status)?;
        if let PendingWrite::Zero {
            backend_page,
            page_count,
        } = write
        {
            for page in backend_page..backend_page + page_count {
                let permit = self
                    .tables
                    .write_permit(self.execution_view.unwrap_or(0), page)
                    .map_err(to_status)?;
                self.tables
                    .record_write_evidence(&permit, super::memory_view::WriteIntent::Execution)
                    .map_err(to_status)?;
            }
        }
        self.pending.push(write);
        Ok(())
    }

    fn drop_span(&mut self, span: u32) -> Result<(), HCallStatusV1> {
        self.tables.drop_span(span).map(|_| ()).map_err(to_status)
    }

    fn bind_global(
        &mut self,
        virtual_address: u32,
        page_count: u32,
        span: u32,
        page_perm: PagePermV1,
    ) -> Result<(), HCallStatusV1> {
        // Executable mappings are installed only from admitted images by the
        // dedicated activation path. Guest MEMORY operations own the data plane.
        if page_perm & PAGE_X != 0 {
            return Err(HCALL_PERMISSION_DENIED);
        }
        self.tables
            .bind_global(virtual_address, page_count, span, 0, page_perm)
            .map_err(to_status)?;
        self.tables.prepare_object_binding_watch(virtual_address, page_count, span, page_perm).map_err(to_status)
    }

    fn unbind_global(
        &mut self,
        virtual_address: u32,
        page_count: u32,
    ) -> Result<(), HCallStatusV1> {
        self.tables
            .unbind_global(virtual_address, page_count)
            .map(|_| ())
            .map_err(to_status)
    }

    fn set_view_perm(
        &mut self,
        view_id: u32,
        virtual_address: u32,
        page_count: u32,
        page_perm: PagePermV1,
    ) -> Result<(), HCallStatusV1> {
        if page_perm & PAGE_X != 0 {
            return Err(HCALL_PERMISSION_DENIED);
        }
        self.tables
            .set_view_perm(view_id, virtual_address, page_count, page_perm)
            .map(|_| ())
            .map_err(to_status)
    }

    fn capture_object_dirty(&mut self, view: u32, va: u32, pages: u32,
        object: u32, grant: u32, frame: u32) -> Result<u32, HCallStatusV1> {
        self.tables.capture_object_dirty(view, va, pages, object, grant, frame).map_err(to_status)
    }

    fn clear_view_perm(
        &mut self,
        view_id: u32,
        virtual_address: u32,
        page_count: u32,
    ) -> Result<u32, HCallStatusV1> {
        let token = self
            .tables
            .clear_view_perm(view_id, virtual_address, page_count)
            .map_err(to_status)?;
        u32::try_from(token).map_err(|_| HCALL_RESOURCE_EXHAUSTED)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn guest_mapping_operations_cannot_introduce_code_but_can_revoke_access() {
        let mut tables = MemoryViewTable::new();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 16, alloc_base_page: 1, alloc_limit_page: 16,
            user_arena_base: 0x4000, slot_span: 0x4000, max_slots: 1,
        });
        let (code, _) = tables.alloc_zero_span(1).unwrap();
        tables.bind_global(0x4000, 1, code, 0, PAGE_R | PAGE_X).unwrap();
        let view = tables.create_slot_view(0).unwrap();
        tables.set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_X).unwrap();
        let revision = tables.access_revision();
        let mut tx = MemoryTransaction::begin(&tables);
        for perm in [PAGE_U | PAGE_R | PAGE_W, PAGE_U | PAGE_R | PAGE_X] {
            assert_eq!(tx.set_view_perm(view, 0x4000, 1, perm), Err(HCALL_PERMISSION_DENIED));
        }
        assert_eq!(tx.bind_global(0x5000, 1, code, PAGE_R | PAGE_X), Err(HCALL_PERMISSION_DENIED));
        assert_eq!(tx.bind_global(0x5000, 1, code, PAGE_R | PAGE_W), Err(HCALL_PERMISSION_DENIED));
        assert_eq!(tx.tables.view_perm(view, 0x4000), Some(PAGE_U | PAGE_R | PAGE_X));
        assert_eq!(tx.tables.access_revision(), revision);
        // Ordinary data publication/revocation remains available.
        let data = tx.alloc_zero_span(1).unwrap();
        tx.bind_global(0x6000, 1, data, PAGE_R | PAGE_W).unwrap();
        tx.set_view_perm(view, 0x6000, 1, PAGE_U | PAGE_R).unwrap();
        tx.clear_view_perm(view, 0x6000, 1).unwrap();
        tx.unbind_global(0x6000, 1).unwrap();
        assert_eq!(tx.tables.view_perm(view, 0x4000), Some(PAGE_U | PAGE_R | PAGE_X));
        // Reducing/removing authority is not code installation. Normal mapping
        // permissions and revision invalidation remain the fetch authority.
        assert!(tx.tables.translate_user(view, 0x4000, 4, AccessKind::Execute).is_ok());
        tx.set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R).unwrap();
        assert!(tx.tables.access_revision() > revision);
        assert!(tx.tables.translate_user(view, 0x4000, 4, AccessKind::Execute).is_err());
        assert!(tx.tables.translate_user(view, 0x4000, 4, AccessKind::Read).is_ok());
        tx.clear_view_perm(view, 0x4000, 1).unwrap();
        assert!(tx.tables.translate_user(view, 0x4000, 4, AccessKind::Read).is_err());
        tx.unbind_global(0x4000, 1).unwrap();
        assert!(tx.tables.global_binding(0x4000).is_none());
    }

    #[test]
    fn bitmap_publication_preserves_foreign_bits_across_no_write_and_cross_page_commits() {
        let mut memory = GuestMemory::new_sparse(131 * 4096);
        let last_page = 130u32;
        memory.store_byte(last_page * 4096, 9).unwrap();
        let mut tables = MemoryViewTable::new();
        MemoryTransaction::begin(&tables).commit(&mut tables, &mut memory).unwrap();
        assert!(memory.is_page_dirty(last_page));
        let mut tx = MemoryTransaction::begin(&tables);
        tx.pending.push(PendingWrite::Bytes {
            backend_page: 63, offset_in_span: 4095, data: vec![3, 4],
        });
        tx.commit(&mut tables, &mut memory).unwrap();
        assert!(memory.is_page_dirty(63) && memory.is_page_dirty(64));
        assert!(memory.is_page_dirty(last_page));
        assert_eq!(memory.read_bytes(64 * 4096 - 1, 2).unwrap(), vec![3, 4]);
        assert_eq!(memory.load_byte(last_page * 4096).unwrap(), 9);
        let dirty = memory.clone_dirty_words();
        let before = format!("{tables:?}");
        let mut rejected = MemoryTransaction::begin(&tables);
        rejected.pending.push(PendingWrite::Bytes {
            backend_page: last_page, offset_in_span: 4095, data: vec![5, 6],
        });
        assert!(rejected.commit(&mut tables, &mut memory).is_err());
        assert_eq!(memory.clone_dirty_words(), dirty);
        assert_eq!(format!("{tables:?}"), before);
        assert_eq!(memory.load_byte(last_page * 4096 + 4095).unwrap(), 0);
    }

    use super::*;
    use crate::core::memory_view::{MemoryBackendConfig, MemoryViewMetadata};

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn staging_traffic_counts_logical_operations_without_deduplicating_overlaps() {
        let writes = [
            PendingWrite::Zero {
                backend_page: 2,
                page_count: 2,
            },
            PendingWrite::Copy {
                source_backend_page: 2,
                destination_backend_page: 3,
                page_count: 1,
            },
            PendingWrite::Bytes {
                backend_page: 3,
                offset_in_span: 1,
                data: vec![7; 3],
            },
            PendingWrite::Bytes {
                backend_page: 3,
                offset_in_span: 1,
                data: Vec::new(),
            },
        ];
        assert_eq!(staging_pending_traffic(&writes), [1, 8192, 1, 4096, 2, 3]);
        assert_eq!(MemoryTransaction::touched_pages(&writes, true).len(), 2);
        assert_eq!(staging_pending_traffic(&[]), [0; 6]);
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn staging_detail_is_inactive_outside_the_bootstrap_staging_parent() {
        use super::super::mmu_flow_profile::{self as profile, Phase};
        profile::reset();
        assert!(staging_phase(Phase::InitialStagingActivate).is_none());
        let mut parent = profile::begin(Phase::FactoryBootstrapInitialStaging);
        let mut child = staging_phase(Phase::InitialStagingActivate);
        finish_staging_phase(&mut child);
        parent.finish(true);
        let snapshot = profile::snapshot();
        assert!(!snapshot.overflowed);
        assert_eq!(snapshot.events.len(), 2);
        assert_eq!(snapshot.events[0].parent_id, Some(snapshot.events[1].id));
    }

    fn assert_commit_fault_is_atomic(failing_write: PendingWrite) {
        let mut tables = MemoryViewTable::new();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 2,
            alloc_base_page: 0,
            alloc_limit_page: 2,
            user_arena_base: 0,
            slot_span: MEMORY_PAGE_SIZE,
            max_slots: 1,
        });
        let mut memory = GuestMemory::new(2 * MEMORY_PAGE_SIZE as usize);
        memory.write_bytes(0, &[0x11, 0x22, 0x33, 0x44]).unwrap();
        let table_before = format!("{tables:?}");
        let memory_before = format!("{memory:?}");

        let mut transaction = MemoryTransaction::begin(&tables);
        transaction
            .tables
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap();
        // A successful predecessor proves that a later commit fault cannot leak
        // either an earlier byte write or the shadow table mutation.
        transaction.pending.push(PendingWrite::Bytes {
            backend_page: 0,
            offset_in_span: 0,
            data: vec![0xAA; 8],
        });
        transaction.pending.push(failing_write);

        assert!(transaction.commit(&mut tables, &mut memory).is_err());
        assert_eq!(format!("{tables:?}"), table_before);
        assert_eq!(format!("{memory:?}"), memory_before);
    }

    #[test]
    fn zero_copy_and_bytes_commit_faults_publish_nothing() {
        // Each write crosses the two-page backend boundary after doing useful
        // work, exercising both read-side and write-side commit failures.
        for write in [
            PendingWrite::Zero {
                backend_page: 1,
                page_count: 2,
            },
            PendingWrite::Copy {
                source_backend_page: 0,
                destination_backend_page: 0,
                page_count: 3,
            },
            PendingWrite::Copy {
                source_backend_page: 0,
                destination_backend_page: 1,
                page_count: 2,
            },
            PendingWrite::Bytes {
                backend_page: 1,
                offset_in_span: MEMORY_PAGE_SIZE - 1,
                data: vec![0xBB, 0xCC],
            },
        ] {
            assert_commit_fault_is_atomic(write);
        }
    }

    #[test]
    fn e07_cleanup_adopted_store_pages_precede_later_batch_writes() {
        let mut tables = MemoryViewTable::new();
        let mut memory = GuestMemory::new_sparse(2 * MEMORY_PAGE_SIZE as usize);
        let mut transaction = MemoryTransaction::begin(&tables);
        transaction
            .adopted_pages
            .0
            .insert(0, Box::new([0x34; MEMORY_PAGE_SIZE as usize]));
        transaction.pending.push(PendingWrite::Bytes {
            backend_page: 0,
            offset_in_span: 1,
            data: vec![0x99],
        });
        transaction.pending.push(PendingWrite::Copy {
            source_backend_page: 0,
            destination_backend_page: 1,
            page_count: 1,
        });
        transaction.commit(&mut tables, &mut memory).unwrap();
        for page in 0..2 {
            assert_eq!(
                memory.read_bytes(page * MEMORY_PAGE_SIZE, 3).unwrap(),
                [0x34, 0x99, 0x34]
            );
        }
    }

    #[test]
    fn e07_cleanup_prior_clone_reads_old_extent_before_store_adoption() {
        for use_host in [false, true] {
            #[cfg(not(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")))]
            if use_host {
                continue;
            }
            let mut tables = MemoryViewTable::new();
            tables.configure(MemoryBackendConfig {
                backend_page_count: 8,
                alloc_base_page: 1,
                alloc_limit_page: 8,
                user_arena_base: 0x10000,
                slot_span: MEMORY_PAGE_SIZE,
                max_slots: 1,
            });
            let (source, _) = tables.alloc_zero_span(1).unwrap();
            let source_page = tables.span_backend_page(source).unwrap().0;
            tables
                .bind_global(0x1000, 1, source, 0, PAGE_R | PAGE_W)
                .unwrap();
            let mut memory = GuestMemory::new_sparse(8 * MEMORY_PAGE_SIZE as usize);
            memory
                .adopt_page(source_page, Box::new([0x6B; MEMORY_PAGE_SIZE as usize]))
                .unwrap();
            let mut transaction = MemoryTransaction::begin(&tables);
            let cloned = transaction.clone_span(source, 0, 1).unwrap();
            let clone_page = transaction.tables.span_backend_page(cloned).unwrap().0;
            transaction.tables.unbind_global(0x1000, 1).unwrap();
            transaction.drop_span(source).unwrap();
            let (replacement, _) = transaction.tables.alloc_zero_span(1).unwrap();
            assert_eq!(
                transaction.tables.span_backend_page(replacement).unwrap().0,
                source_page
            );
            transaction
                .tables
                .bind_global(0x1000, 1, replacement, 0, PAGE_R | PAGE_W)
                .unwrap();
            transaction
                .adopted_pages
                .0
                .insert(source_page, Box::new([0x34; MEMORY_PAGE_SIZE as usize]));
            transaction.adoption_boundary = transaction.pending.len();
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            if use_host {
                use crate::core::host_mmu::state::HostMmuRuntime;
                let mut runtime = HostMmuRuntime::new(memory.logical_len()).unwrap();
                runtime
                    .canonical_for_bootstrap()
                    .unwrap()
                    .import_page(source_page, &[0x6B; MEMORY_PAGE_SIZE as usize])
                    .unwrap();
                let prepared = runtime
                    .prepare_transaction(transaction, &mut tables, &memory, None)
                    .unwrap();
                assert_eq!(
                    prepared
                        .canonical()
                        .read::<4>(clone_page * MEMORY_PAGE_SIZE)
                        .unwrap(),
                    [0x6B; 4]
                );
                assert_eq!(
                    prepared
                        .canonical()
                        .read::<4>(source_page * MEMORY_PAGE_SIZE)
                        .unwrap(),
                    [0x34; 4]
                );
                runtime.install(prepared).unwrap();
                runtime.reclaim().unwrap();
                continue;
            }
            transaction.commit(&mut tables, &mut memory).unwrap();
            assert_eq!(
                memory.read_bytes(clone_page * MEMORY_PAGE_SIZE, 4).unwrap(),
                [0x6B; 4]
            );
            assert_eq!(
                memory
                    .read_bytes(source_page * MEMORY_PAGE_SIZE, 4)
                    .unwrap(),
                [0x34; 4]
            );
        }
    }

    #[test]
    fn page_copy_preserves_forward_overlap_and_zero_filled_sources() {
        for sparse in [false, true] {
            let mut tables = MemoryViewTable::new();
            let len = 4 * MEMORY_PAGE_SIZE as usize;
            let mut memory = if sparse {
                GuestMemory::new_sparse(len)
            } else {
                GuestMemory::new(len)
            };
            memory
                .write_bytes(0, &vec![0x51; MEMORY_PAGE_SIZE as usize])
                .unwrap();
            memory
                .write_bytes(MEMORY_PAGE_SIZE, &vec![0x72; MEMORY_PAGE_SIZE as usize])
                .unwrap();
            let mut txn = MemoryTransaction::begin(&tables);
            txn.pending.push(PendingWrite::Copy {
                source_backend_page: 0,
                destination_backend_page: 1,
                page_count: 2,
            });
            txn.commit(&mut tables, &mut memory).unwrap();
            // Page 2 reads page 1 after the first page copy, not its old 0x72 bytes.
            assert_eq!(
                memory
                    .read_bytes(MEMORY_PAGE_SIZE, 2 * MEMORY_PAGE_SIZE as usize)
                    .unwrap(),
                vec![0x51; 2 * MEMORY_PAGE_SIZE as usize]
            );
            let mut txn = MemoryTransaction::begin(&tables);
            txn.pending.push(PendingWrite::Copy {
                source_backend_page: 3,
                destination_backend_page: 0,
                page_count: 1,
            });
            txn.commit(&mut tables, &mut memory).unwrap();
            assert_eq!(
                memory.read_bytes(0, MEMORY_PAGE_SIZE as usize).unwrap(),
                vec![0; MEMORY_PAGE_SIZE as usize]
            );
        }
    }

    #[test]
    fn t10_clone_reads_shared_pages_without_republishing_or_mutating_them() {
        let mut tables = MemoryViewTable::new();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 4,
            alloc_base_page: 1,
            alloc_limit_page: 4,
            user_arena_base: 0x10000,
            slot_span: MEMORY_PAGE_SIZE,
            max_slots: 1,
        });
        let mut memory = GuestMemory::new_sparse(0x1_0000_0000);
        let (span, _) = tables.alloc_zero_span(1).unwrap();
        let (page, _) = tables.span_backend_page(span).unwrap();
        let shared = Arc::new([0x73; MEMORY_PAGE_SIZE as usize]);
        memory.adopt_shared_page(page, Arc::clone(&shared)).unwrap();
        let mut txn = MemoryTransaction::begin(&tables);
        let (private, copy) = txn.tables.clone_span(span, 0, 1).unwrap();
        let (destination, _) = txn.tables.span_backend_page(private).unwrap();
        #[cfg(feature = "e07-object-source")]
        txn.tables.register_object_watch_pages(77, destination..destination + 1).unwrap();
        txn.pending.push(copy);
        txn.commit(&mut tables, &mut memory).unwrap();
        assert!(Arc::ptr_eq(&shared, &memory.shared_page(page).unwrap()));
        assert!(!memory.is_shared_page(destination));
        #[cfg(feature = "e07-object-source")]
        assert!(Arc::ptr_eq(&shared, &memory.private_source_page(destination).unwrap()));
        memory
            .store_byte(destination * MEMORY_PAGE_SIZE, 9)
            .unwrap();
        assert_eq!(shared[0], 0x73);
        assert_eq!(memory.load_byte(page * MEMORY_PAGE_SIZE).unwrap(), 0x73);

        let before = memory
            .read_bytes(destination * MEMORY_PAGE_SIZE, 4)
            .unwrap();
        let mut rejected = MemoryTransaction::begin(&tables);
        rejected.pending.push(PendingWrite::Zero {
            backend_page: destination,
            page_count: 1,
        });
        rejected.pending.push(PendingWrite::Zero {
            backend_page: page,
            page_count: 1,
        });
        assert!(rejected.commit(&mut tables, &mut memory).is_err());
        assert_eq!(
            memory
                .read_bytes(destination * MEMORY_PAGE_SIZE, 4)
                .unwrap(),
            before
        );
        assert_eq!(shared[0], 0x73);
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn host_candidate_uses_canonical_source_and_fails_before_logical_publish() {
        use crate::core::host_mmu::state::HostMmuRuntime;

        const DATA_VA: u32 = 0x1000;
        const CODE_VA: u32 = 0x2000;

        let mut tables = MemoryViewTable::new();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 8,
            alloc_base_page: 1,
            alloc_limit_page: 8,
            user_arena_base: DATA_VA,
            slot_span: 0x4000,
            max_slots: 1,
        });
        let (data_span, _) = tables.alloc_zero_span(1).unwrap();
        let (code_span, _) = tables.alloc_zero_span(1).unwrap();
        let data_page = tables.span_backend_page(data_span).unwrap().0;
        let code_page = tables.span_backend_page(code_span).unwrap().0;
        tables
            .bind_global(DATA_VA, 1, data_span, 0, PAGE_R | PAGE_W)
            .unwrap();
        tables
            .bind_global(CODE_VA, 1, code_span, 0, PAGE_R | PAGE_X)
            .unwrap();
        let view = tables.create_slot_view(0).unwrap();
        tables
            // This fixture deliberately has no slot backing. A writable USER
            // projection would claim a private page without the
            // backing/evidence authority needed by Host publication. This
            // test exercises canonical source and read visibility only.
            .set_view_perm(view, DATA_VA, 1, PAGE_U | PAGE_R)
            .unwrap();
        tables
            .set_view_perm(view, CODE_VA, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        let sibling_view = tables.create_slot_view(0).unwrap();
        tables
            .set_view_perm(sibling_view, DATA_VA, 1, PAGE_U | PAGE_R)
            .unwrap();
        tables
            .set_view_perm(sibling_view, CODE_VA, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();

        let memory_len = 8 * MEMORY_PAGE_SIZE as usize;
        let mut memory = GuestMemory::new(memory_len);
        memory
            .write_bytes(data_page * MEMORY_PAGE_SIZE, &[0x11; 16])
            .unwrap();
        memory
            .write_bytes(code_page * MEMORY_PAGE_SIZE, &[0x73; 16])
            .unwrap();
        let mut runtime = HostMmuRuntime::new(memory_len).unwrap();
        {
            let canonical = runtime.canonical_for_bootstrap().unwrap();
            canonical
                .import_page(data_page, &[0x44; MEMORY_PAGE_SIZE as usize])
                .unwrap();
            canonical
                .import_page(code_page, &[0x73; MEMORY_PAGE_SIZE as usize])
                .unwrap();
        }

        // Prepare a byte-identical candidate from generation 1 and keep it
        // aside. Once another candidate publishes generation 2, this handle
        // must be rejected without disturbing the installed windows.
        let mut stale_tables = tables.clone();
        let stale_memory = memory.clone();
        let stale_prepared = runtime
            .prepare_transaction(
                MemoryTransaction::begin(&stale_tables),
                &mut stale_tables,
                &stale_memory,
                Some(view),
            )
            .unwrap();

        let mut transaction = MemoryTransaction::begin(&tables);
        transaction.pending.push(PendingWrite::Bytes {
            backend_page: data_page,
            offset_in_span: 7,
            data: vec![0xaa],
        });
        let prepared = runtime
            .prepare_transaction(transaction, &mut tables, &memory, Some(view))
            .unwrap();
        assert!(prepared.user_windows(view).is_some());
        assert!(prepared.user_windows(sibling_view).is_some());
        assert_eq!(
            runtime
                .canonical()
                .read::<1>(data_page * MEMORY_PAGE_SIZE)
                .unwrap(),
            [0x44]
        );
        assert_eq!(
            prepared
                .canonical()
                .read::<8>(data_page * MEMORY_PAGE_SIZE)
                .unwrap(),
            [0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0xaa]
        );
        assert_eq!(
            memory.read_bytes(data_page * MEMORY_PAGE_SIZE, 8).unwrap(),
            vec![0x11; 8]
        );
        runtime.install(prepared).unwrap();
        assert_eq!(runtime.user_view_count(), 2);
        assert_eq!(
            runtime
                .user_windows(view)
                .unwrap()
                .read_data::<8>(view, 1, DATA_VA)
                .unwrap(),
            [0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0xaa]
        );
        assert_eq!(
            runtime
                .user_windows(sibling_view)
                .unwrap()
                .read_data::<8>(sibling_view, 2, DATA_VA)
                .unwrap(),
            [0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0xaa]
        );
        assert!(runtime.install(stale_prepared).is_err());
        assert!(!runtime.is_poisoned());
        assert_eq!(runtime.user_view_count(), 2);

        let tables_before = format!("{tables:?}");
        let memory_before = memory.read_bytes(data_page * MEMORY_PAGE_SIZE, 8).unwrap();
        let canonical_before = runtime
            .canonical()
            .read::<8>(data_page * MEMORY_PAGE_SIZE)
            .unwrap();
        let mut rejected = MemoryTransaction::begin(&tables);
        rejected.pending.push(PendingWrite::Bytes {
            backend_page: data_page,
            offset_in_span: 0,
            data: vec![0xee],
        });
        assert!(
            runtime
                .prepare_transaction(rejected, &mut tables, &memory, Some(u32::MAX),)
                .is_err()
        );
        assert_eq!(format!("{tables:?}"), tables_before);
        assert_eq!(
            memory.read_bytes(data_page * MEMORY_PAGE_SIZE, 8).unwrap(),
            memory_before
        );
        assert_eq!(
            runtime
                .canonical()
                .read::<8>(data_page * MEMORY_PAGE_SIZE)
                .unwrap(),
            canonical_before
        );
        runtime.revoke_user_windows().unwrap();
    }

    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    mod host_transactions {
        use super::*;
        use crate::core::backing_store::BackingState;
        use crate::core::host_mmu::state::HostMmuRuntime;

        fn bootstrap() -> (MemoryViewTable, GuestMemory, HostMmuRuntime, u32, u32) {
            let mut tables = MemoryViewTable::new();
            tables.configure(MemoryBackendConfig {
                backend_page_count: 8,
                alloc_base_page: 1,
                alloc_limit_page: 8,
                user_arena_base: 0x1000,
                slot_span: 0x4000,
                max_slots: 1,
            });
            let (span, _) = tables.alloc_zero_span(1).unwrap();
            let page = tables.span_backend_page(span).unwrap().0;
            tables
                .bind_global(0x1000, 1, span, 0, PAGE_R | PAGE_W)
                .unwrap();
            let mut memory = GuestMemory::new(8 * MEMORY_PAGE_SIZE as usize);
            memory
                .write_bytes(page * MEMORY_PAGE_SIZE, &[0x91; 16])
                .unwrap();
            let runtime = HostMmuRuntime::new(memory.logical_len()).unwrap();
            (tables, memory, runtime, span, page)
        }

        fn activate(
            tables: &mut MemoryViewTable,
            memory: &GuestMemory,
            runtime: &mut HostMmuRuntime,
        ) {
            let candidate = runtime
                .prepare_transaction(MemoryTransaction::begin(tables), tables, memory, None)
                .unwrap();
            runtime.install(candidate).unwrap();
        }

        #[test]
        fn equivalent_candidate_retains_published_execution_windows() {
            let (mut tables, memory, mut runtime, _, _) = bootstrap();

            // Initial publication owns two KERNEL D/F windows. An equivalent
            // candidate has the same exact backing leases and final
            // permissions, so it must retain them instead of first detaching
            // aliases into the empty-reservation cache.
            activate(&mut tables, &memory, &mut runtime);
            assert_eq!(runtime.recycled_execution_window_count_for_test(), 0);
            activate(&mut tables, &memory, &mut runtime);
            assert_eq!(runtime.recycled_execution_window_count_for_test(), 0);

            let candidate = runtime
                .prepare_transaction(
                    MemoryTransaction::begin(&tables),
                    &mut tables,
                    &memory,
                    None,
                )
                .unwrap();
            assert_eq!(runtime.recycled_execution_window_count_for_test(), 0);
            assert!(candidate.reuses_kernel_windows());
            runtime.install(candidate).unwrap();
            assert_eq!(runtime.recycled_execution_window_count_for_test(), 0);

            // Terminal reclaim is not a cache: it closes the retained live
            // aliases and reservations before releasing canonical ownership.
            runtime.reclaim().unwrap();
            assert_eq!(runtime.recycled_execution_window_count_for_test(), 0);
        }

        #[test]
        fn changed_backing_reuses_reservation_but_replaces_only_affected_alias() {
            let (mut tables, memory, mut runtime, _, page) = bootstrap();
            activate(&mut tables, &memory, &mut runtime);
            assert_eq!(
                runtime
                    .canonical()
                    .read::<1>(page * MEMORY_PAGE_SIZE)
                    .unwrap(),
                [0x91]
            );
            let aliases_before = runtime.canonical().alias_count();

            let mut transaction = MemoryTransaction::begin(&tables);
            transaction.pending.push(PendingWrite::Bytes {
                backend_page: page,
                offset_in_span: 0,
                data: vec![0x42],
            });
            let candidate = runtime
                .prepare_transaction(transaction, &mut tables, &memory, None)
                .unwrap();
            assert!(
                candidate.reuses_kernel_windows(),
                "a changed page should retain the reservation, not its old backing alias"
            );
            runtime.install(candidate).unwrap();
            assert_eq!(
                runtime
                    .canonical()
                    .read::<1>(page * MEMORY_PAGE_SIZE)
                    .unwrap(),
                [0x42]
            );
            assert_eq!(runtime.canonical().alias_count(), aliases_before);
            runtime.revoke_user_windows().unwrap();
        }

        #[test]
        fn permission_only_candidate_reuses_alias_and_publishes_new_protection() {
            let (mut tables, memory, mut runtime, span, page) = bootstrap();
            activate(&mut tables, &memory, &mut runtime);
            let aliases_before = runtime.canonical().alias_count();

            let mut transaction = MemoryTransaction::begin(&tables);
            transaction.tables.unbind_global(0x1000, 1).unwrap();
            transaction
                .tables
                .bind_global(0x1000, 1, span, 0, PAGE_R)
                .unwrap();
            let candidate = runtime
                .prepare_transaction(transaction, &mut tables, &memory, None)
                .unwrap();
            runtime.install(candidate).unwrap();

            let generation = runtime.canonical().generation();
            assert_eq!(
                runtime
                    .kernel_windows()
                    .unwrap()
                    .read_data::<1>(generation, 0x1000)
                    .unwrap(),
                [0x91]
            );
            assert!(
                runtime
                    .kernel_windows_mut()
                    .unwrap()
                    .write_data(generation, 0x1000, &[0x55])
                    .is_err()
            );
            assert_eq!(runtime.canonical().alias_count(), aliases_before);
            assert_eq!(
                runtime
                    .canonical()
                    .read::<1>(page * MEMORY_PAGE_SIZE)
                    .unwrap(),
                [0x91]
            );
            runtime.revoke_user_windows().unwrap();
        }

        #[test]
        fn execution_delta_runs_preserve_user_permissions_and_invalidate_old_generation() {
            let (mut tables, memory, mut runtime, _, _) = bootstrap();
            let (span, _) = tables.alloc_zero_span(2).unwrap();
            let page = tables.span_backend_page(span).unwrap().0;
            tables
                .bind_global(0x2000, 2, span, 0, PAGE_R | PAGE_W)
                .unwrap();
            let view = p3_view(&mut tables, 0x1000);
            tables
                .set_view_perm(view, 0x2000, 2, PAGE_U | PAGE_R)
                .unwrap();
            activate(&mut tables, &memory, &mut runtime);
            let old_generation = runtime.canonical().generation();
            let old_publication = runtime.publication_id();
            let mut tx = MemoryTransaction::begin(&tables);
            tx.pending.push(PendingWrite::Bytes {
                backend_page: page,
                offset_in_span: 0,
                data: vec![0x42; 2 * MEMORY_PAGE_SIZE as usize],
            });
            let candidate = runtime
                .prepare_transaction(tx, &mut tables, &memory, Some(view))
                .unwrap();
            runtime.install(candidate).unwrap();
            assert_ne!(runtime.publication_id(), old_publication);
            assert!(runtime.matches_publication(&tables));
            let kernel = runtime.kernel_windows().unwrap();
            let generation = runtime.canonical().generation();
            assert!(kernel.read_data::<1>(old_generation, 0x2000).is_err());
            assert_eq!(kernel.read_data::<1>(generation, 0x1000).unwrap(), [0x91]);
            for address in [0x2000, 0x3000] {
                assert_eq!(kernel.read_data::<1>(generation, address).unwrap(), [0x42]);
            }
            let user = runtime.user_windows_mut(view).unwrap();
            let epoch = user.execution_epoch();
            for address in [0x2000, 0x3000] {
                assert_eq!(user.read_data::<1>(view, epoch, address).unwrap(), [0x42]);
                assert!(user.write_data(view, epoch, address, &[0x55]).is_err());
                assert!(user.read_fetch::<1>(view, epoch, address).is_err());
            }
            assert!(user.read_data::<1>(view + 1, epoch, 0x2000).is_err());
            runtime.reclaim().unwrap();
            assert_eq!(runtime.resource_usage().aliases, 0);
        }

        #[test]
        fn execution_delta_syscall_failure_quarantines_without_logical_publish() {
            use crate::core::host_mmu::execution::fail_mapping_after_for_test;
            for fail_after in 0..4 {
                let (mut tables, memory, mut runtime, _, page) = bootstrap();
                let view = p3_view(&mut tables, 0x1000);
                activate(&mut tables, &memory, &mut runtime);
                let logical_before = format!("{:?}", tables.clone());
                let mut tx = MemoryTransaction::begin(&tables);
                tx.pending.push(PendingWrite::Bytes {
                    backend_page: page,
                    offset_in_span: 0,
                    data: vec![0x42],
                });
                let candidate = runtime
                    .prepare_transaction(tx, &mut tables, &memory, Some(view))
                    .unwrap();
                let failure = fail_mapping_after_for_test(fail_after);
                let error = runtime.install(candidate).unwrap_err();
                drop(failure);
                assert!(
                    error
                        .to_string()
                        .contains("injected mapping syscall failure"),
                    "{error}"
                );
                assert!(runtime.is_poisoned());
                assert!(!runtime.publication().is_some_and(|p| p.valid()));
                assert!(runtime.user_windows(view).is_none());
                assert!(runtime.kernel_windows().is_none());
                assert_eq!(format!("{:?}", tables.clone()), logical_before);
                runtime.reclaim().unwrap();
                assert_eq!(runtime.resource_usage().aliases, 0);
                assert_eq!(runtime.resource_usage().pages, 0);
                runtime.reclaim().unwrap();
            }
        }

        #[test]
        fn execution_delta_bookkeeping_failure_keeps_retryable_ownership() {
            const CHILD: &str = "TXPLANE_EXECUTION_DELTA_BOOKKEEPING_CHILD";
            if std::env::var_os(CHILD).is_none() {
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "core::memory_txn::tests::host_transactions::execution_delta_bookkeeping_failure_keeps_retryable_ownership", "--nocapture"])
                    .env(CHILD, "1").status().unwrap();
                assert!(status.success(), "{status:?}");
                return;
            }
            let (mut tables, memory, mut runtime, _, page) = bootstrap();
            activate(&mut tables, &memory, &mut runtime);
            let logical_before = format!("{:?}", tables.clone());
            let mut tx = MemoryTransaction::begin(&tables);
            tx.pending.push(PendingWrite::Bytes {
                backend_page: page,
                offset_in_span: 0,
                data: vec![0x42],
            });
            let candidate = runtime
                .prepare_transaction(tx, &mut tables, &memory, None)
                .unwrap();
            crate::core::host_mmu::fail_next_alias_bookkeeping_for_test();
            let error = runtime.install(candidate).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("injected failure after reservation restore")
            );
            assert!(runtime.is_poisoned());
            assert!(!runtime.publication().is_some_and(|p| p.valid()));
            assert_eq!(format!("{:?}", tables.clone()), logical_before);
            runtime.reclaim().unwrap();
            assert_eq!(runtime.resource_usage().aliases, 0);
            assert_eq!(runtime.resource_usage().pages, 0);
        }

        #[test]
        fn retired_view_reservation_rebinds_to_new_identity_without_extra_aliases() {
            let (mut tables, memory, mut runtime, _, _) = bootstrap();
            let old_view = tables.create_slot_view(0).unwrap();
            tables
                .set_view_perm(old_view, 0x1000, 1, PAGE_U | PAGE_R)
                .unwrap();
            activate(&mut tables, &memory, &mut runtime);
            let aliases_before = runtime.canonical().alias_count();

            let mut transaction = MemoryTransaction::begin(&tables);
            transaction
                .tables
                .clear_view_perm(old_view, 0x1000, 1)
                .unwrap();
            transaction.tables.destroy_view(old_view).unwrap();
            let new_view = transaction.tables.create_slot_view(0).unwrap();
            transaction
                .tables
                .set_view_perm(new_view, 0x1000, 1, PAGE_U | PAGE_R)
                .unwrap();
            let candidate = runtime
                .prepare_transaction(transaction, &mut tables, &memory, Some(new_view))
                .unwrap();
            assert!(candidate.rebinds_user_window_for_test(new_view, old_view));
            runtime.install(candidate).unwrap();

            assert!(runtime.user_windows(old_view).is_none());
            assert!(runtime.user_windows(new_view).is_some());
            assert_eq!(runtime.canonical().alias_count(), aliases_before);
            runtime.revoke_user_windows().unwrap();
        }

        fn arm_lease(
            transaction: &mut MemoryTransaction<'_>,
        ) -> (Arc<Mutex<HostBackingStore>>, BackingId) {
            let mut store = HostBackingStore::new();
            let id = store.publish([1; 32], 1, 1).unwrap();
            store.retire(id, &[]).unwrap();
            let lease = store.lease(id).unwrap();
            let store = Arc::new(Mutex::new(store));
            transaction
                .lease_rollback
                .arm(Arc::clone(&store), lease, Vec::new());
            (store, id)
        }

        fn p3_view(tables: &mut MemoryViewTable, address: u32) -> u32 {
            let view = tables.create_slot_view(0).unwrap();
            tables
                .set_view_perm(view, address, 1, PAGE_U | PAGE_R)
                .unwrap();
            view
        }

        #[test]
        fn deferred_parent_retirement_never_donates_stale_window_to_new_view() {
            let (mut tables, memory, mut runtime, _, page) = bootstrap();
            let old = p3_view(&mut tables, 0x1000);
            let active = p3_view(&mut tables, 0x1000);
            tables
                .set_view_perm(old, 0x1000, 1, PAGE_U | PAGE_R | PAGE_W)
                .unwrap();
            // Writable private pages require a published backing and dirty bitmap.
            // Keep the missing-evidence rejection, then prepare a valid fixture.
            assert!(matches!(
                tables.bind_host_write_target(page),
                Err(MemoryViewError::PermissionDenied)
            ));
            tables.publish_cold_backing(0, 7, active).unwrap();
            assert!(tables.has_prebound_runtime_write_capacity_for_test(page));
            activate(&mut tables, &memory, &mut runtime);
            let mut tx = MemoryTransaction::begin(&tables);
            tx.tables
                .set_view_perm(old, 0x1000, 1, PAGE_U | PAGE_R)
                .unwrap();
            tx.defer_user_permissions_until_context(false);
            tx.set_execution_view(Some(active));
            let candidate = runtime
                .prepare_transaction(tx, &mut tables, &memory, None)
                .unwrap();
            runtime.install(candidate).unwrap();
            assert!(runtime.user_windows(old).is_none());
            let mut tx = MemoryTransaction::begin(&tables);
            tx.tables.clear_view_perm(old, 0x1000, 1).unwrap();
            tx.tables.destroy_view(old).unwrap();
            let new = p3_view(&mut tx.tables, 0x1000);
            tx.defer_user_permissions_until_context(false);
            tx.set_execution_view(Some(active));
            let candidate = runtime
                .prepare_transaction(tx, &mut tables, &memory, Some(new))
                .unwrap();
            assert!(!candidate.rebinds_user_window_for_test(new, old));
            runtime.install(candidate).unwrap();
            assert!(runtime.user_windows(old).is_none());
            assert!(runtime.user_windows(new).is_some());
            runtime.reclaim().unwrap();
            assert_eq!(runtime.resource_usage().aliases, 0);
            assert_eq!(runtime.resource_usage().pages, 0);
        }

        #[test]
        fn active_alias_removal_is_installed_while_parent_removal_waits_for_context() {
            let (mut tables, memory, mut runtime, _, _) = bootstrap();
            let view = p3_view(&mut tables, 0x1000);
            let parent = p3_view(&mut tables, 0x1000);
            activate(&mut tables, &memory, &mut runtime);
            let mut tx = MemoryTransaction::begin(&tables);
            tx.tables.clear_view_perm(view, 0x1000, 1).unwrap();
            tx.tables.clear_view_perm(parent, 0x1000, 1).unwrap();
            tx.defer_user_permissions_until_context(false);
            tx.set_execution_view(Some(view));
            let candidate = runtime
                .prepare_transaction(tx, &mut tables, &memory, None)
                .unwrap();
            assert!(matches!(
                candidate.user_windows.get(&view),
                Some(PreparedExecutionWindows::AliasDelta(_))
            ));
            assert!(matches!(
                candidate.user_windows.get(&parent),
                Some(PreparedExecutionWindows::Deferred)
            ));
            runtime.install(candidate).unwrap();
            assert!(runtime.user_windows(parent).is_none());
            let window = runtime
                .user_windows(view)
                .expect("alias removal must not await Context");
            assert!(
                window
                    .read_data::<1>(view, window.execution_epoch(), 0x1000)
                    .is_err()
            );
            let epoch = tables.resolve_view(parent).unwrap().execution_epoch;
            runtime
                .converge_user_permissions(&tables, parent, epoch)
                .unwrap();
            let window = runtime
                .user_windows(parent)
                .expect("parent must converge before access");
            assert!(window.read_data::<1>(parent, epoch, 0x1000).is_err());
            runtime.reclaim().unwrap();
            assert_eq!(runtime.resource_usage().aliases, 0);
            assert_eq!(runtime.resource_usage().pages, 0);
        }

        #[test]
        fn returning_view_still_converges_revocation_before_any_resume() {
            let (mut tables, memory, mut runtime, _, _) = bootstrap();
            let view = p3_view(&mut tables, 0x1000);
            activate(&mut tables, &memory, &mut runtime);
            let mut tx = MemoryTransaction::begin(&tables);
            tx.set_execution_view(Some(view));
            tx.defer_user_permissions_until_context(true);
            tx.tables.clear_view_perm(view, 0x1000, 1).unwrap();
            let candidate = runtime
                .prepare_transaction(tx, &mut tables, &memory, None)
                .unwrap();
            assert!(matches!(
                candidate.user_windows.get(&view),
                Some(PreparedExecutionWindows::Deferred)
            ));
            runtime.install(candidate).unwrap();
            assert!(runtime.user_windows(view).is_none());
            // A RETURN hint cannot authorize stale mappings if Kernel elects
            // to resume the same view: CONTEXT must install its revocation.
            let epoch = tables.resolve_view(view).unwrap().execution_epoch;
            runtime
                .converge_user_permissions(&tables, view, epoch)
                .unwrap();
            let window = runtime.user_windows(view).unwrap();
            assert!(window.read_data::<1>(view, epoch, 0x1000).is_err());
            runtime.reclaim().unwrap();
            assert_eq!(runtime.resource_usage().aliases, 0);
            assert_eq!(runtime.resource_usage().pages, 0);
        }

        fn p3_retire(tables: &mut MemoryViewTable, view: u32, address: u32) {
            tables.clear_view_perm(view, address, 1).unwrap();
            tables.destroy_view(view).unwrap();
        }

        #[test]
        fn p3_selects_non_last_exact_donor_and_claims_each_only_once() {
            let (mut tables, memory, mut runtime, span, _) = bootstrap();
            tables
                .bind_global(0x2000, 1, span, 0, PAGE_R | PAGE_W)
                .unwrap();
            let a = p3_view(&mut tables, 0x1000);
            let b = p3_view(&mut tables, 0x2000);
            activate(&mut tables, &memory, &mut runtime);
            let aliases = runtime.canonical().alias_count();
            let mut tx = MemoryTransaction::begin(&tables);
            p3_retire(&mut tx.tables, a, 0x1000);
            p3_retire(&mut tx.tables, b, 0x2000);
            let next_a = p3_view(&mut tx.tables, 0x1000);
            let next_b = p3_view(&mut tx.tables, 0x2000);
            let prepared = runtime
                .prepare_transaction(tx, &mut tables, &memory, Some(next_a))
                .unwrap();
            assert!(prepared.rebinds_user_window_for_test(next_a, a));
            assert!(prepared.rebinds_user_window_for_test(next_b, b));
            runtime.install(prepared).unwrap();
            assert!(runtime.user_windows(a).is_none());
            assert!(runtime.user_windows(b).is_none());
            let window = runtime.user_windows(next_a).unwrap();
            assert!(window.read_data::<1>(a, 1, 0x1000).is_err());
            assert_eq!(runtime.canonical().alias_count(), aliases);
            assert!(
                window
                    .read_data::<1>(next_a, window.execution_epoch(), 0x2000)
                    .is_err()
            );
            assert_eq!(
                window
                    .read_data::<1>(next_a, window.execution_epoch(), 0x1000)
                    .unwrap(),
                [0x91]
            );
        }

        #[test]
        fn p3_live_suspended_view_is_not_a_donor_and_reentry_keeps_it() {
            let (mut tables, memory, mut runtime, span, _) = bootstrap();
            tables
                .bind_global(0x2000, 1, span, 0, PAGE_R | PAGE_W)
                .unwrap();
            let a = p3_view(&mut tables, 0x1000);
            let mut b = p3_view(&mut tables, 0x2000);
            activate(&mut tables, &memory, &mut runtime);
            // A remains live while B1 then B2 execute; A's exact mapping must
            // never be lent to either new identity, even though it is cheaper.
            for _ in 0..2 {
                let mut tx = MemoryTransaction::begin(&tables);
                p3_retire(&mut tx.tables, b, 0x2000);
                let next = p3_view(&mut tx.tables, 0x2000);
                let candidate = runtime
                    .prepare_transaction(tx, &mut tables, &memory, Some(next))
                    .unwrap();
                assert!(candidate.rebinds_user_window_for_test(next, b));
                assert!(!candidate.rebinds_user_window_for_test(next, a));
                runtime.install(candidate).unwrap();
                assert!(runtime.user_windows(b).is_none());
                assert!(runtime.user_windows(a).is_some());
                b = next;
            }
            // A1 -> B -> A2 leaves B live and retires only A1.
            let mut tx = MemoryTransaction::begin(&tables);
            p3_retire(&mut tx.tables, a, 0x1000);
            let next = p3_view(&mut tx.tables, 0x2000);
            let candidate = runtime
                .prepare_transaction(tx, &mut tables, &memory, Some(next))
                .unwrap();
            assert!(candidate.rebinds_user_window_for_test(next, a));
            assert!(!candidate.rebinds_user_window_for_test(next, b));
            runtime.install(candidate).unwrap();
            assert!(runtime.user_windows(a).is_none());
            assert!(runtime.user_windows(b).is_some());
        }

        #[test]
        fn p3_dropped_candidate_does_not_consume_live_donor() {
            let (mut tables, memory, mut runtime, _, _) = bootstrap();
            let old = p3_view(&mut tables, 0x1000);
            activate(&mut tables, &memory, &mut runtime);
            let before = format!("{:?}", tables.clone());
            for install in [false, true] {
                let mut tx = MemoryTransaction::begin(&tables);
                p3_retire(&mut tx.tables, old, 0x1000);
                let new = p3_view(&mut tx.tables, 0x1000);
                let candidate = runtime
                    .prepare_transaction(tx, &mut tables, &memory, Some(new))
                    .unwrap();
                assert!(candidate.rebinds_user_window_for_test(new, old));
                if install {
                    runtime.install(candidate).unwrap();
                    assert!(runtime.user_windows(old).is_none());
                } else {
                    drop(candidate);
                    assert!(runtime.user_windows(old).is_some());
                    assert_eq!(format!("{:?}", tables.clone()), before);
                }
            }
        }

        /// Retire a complete sparse USER window while KERNEL mappings stay live.
        /// This is the install path, not terminal handoff/reclaim.
        #[test]
        fn retired_user_install_batches_revoke_without_touching_retained_kernel() {
            use crate::core::host_mmu::execution::mapping_syscalls_for_test;
            let (mut tables, memory, mut runtime, span, page) = bootstrap();
            for address in [0x2000, 0x3000] {
                tables
                    .bind_global(address, 1, span, 0, PAGE_R | PAGE_W)
                    .unwrap();
            }
            let old = p3_view(&mut tables, 0x1000);
            for address in [0x2000, 0x3000] {
                tables
                    .set_view_perm(old, address, 1, PAGE_U | PAGE_R)
                    .unwrap();
            }
            activate(&mut tables, &memory, &mut runtime);
            assert_eq!(
                runtime
                    .canonical()
                    .read::<1>(page * MEMORY_PAGE_SIZE)
                    .unwrap(),
                [0x91]
            );
            assert_eq!(runtime.user_windows(old).unwrap().data_page_count(), 3);
            let mut tx = MemoryTransaction::begin(&tables);
            for address in [0x1000, 0x2000, 0x3000] {
                tx.tables.clear_view_perm(old, address, 1).unwrap();
            }
            tx.tables.destroy_view(old).unwrap();
            let candidate = runtime
                .prepare_transaction(tx, &mut tables, &memory, None)
                .unwrap();
            assert!(candidate.reuses_kernel_windows());
            let before = mapping_syscalls_for_test();
            runtime.install(candidate).unwrap();
            // One USER data-window restore + one canonical restore, regardless
            // of the three USER aliases. Empty fetch needs no restore.
            assert_eq!(
                mapping_syscalls_for_test(),
                [before[0] + 2, before[1], before[2] + 1]
            );
            assert!(runtime.user_windows(old).is_none());
            assert_eq!(runtime.recycled_execution_window_count_for_test(), 2);
            // New authority may use an empty reservation, but old identity and
            // unrelated addresses must remain denied.
            let mut tx = MemoryTransaction::begin(&tables);
            let new = p3_view(&mut tx.tables, 0x2000);
            let candidate = runtime
                .prepare_transaction(tx, &mut tables, &memory, Some(new))
                .unwrap();
            runtime.install(candidate).unwrap();
            let window = runtime.user_windows(new).unwrap();
            let epoch = window.execution_epoch();
            assert_eq!(window.read_data::<1>(new, epoch, 0x2000).unwrap(), [0x91]);
            assert!(window.read_data::<1>(old, epoch, 0x2000).is_err());
            assert!(window.read_data::<1>(new, epoch, 0x1000).is_err());
            assert!(window.read_fetch::<1>(new, epoch, 0x2000).is_err());
            runtime.reclaim().unwrap();
            assert_eq!(runtime.resource_usage().aliases, 0);
        }

        #[test]
        fn retired_user_batch_bookkeeping_failure_quarantines_and_reclaims() {
            const CHILD: &str = "TXPLANE_RETIRED_USER_BATCH_FAILURE_CHILD";
            if std::env::var_os(CHILD).is_none() {
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "core::memory_txn::tests::host_transactions::retired_user_batch_bookkeeping_failure_quarantines_and_reclaims", "--nocapture"])
                    .env(CHILD, "1").status().unwrap();
                assert!(status.success(), "{status:?}");
                return;
            }
            let (mut tables, memory, mut runtime, _, _) = bootstrap();
            let old = p3_view(&mut tables, 0x1000);
            activate(&mut tables, &memory, &mut runtime);
            let logical_before = format!("{:?}", tables.clone());
            let mut tx = MemoryTransaction::begin(&tables);
            p3_retire(&mut tx.tables, old, 0x1000);
            let candidate = runtime
                .prepare_transaction(tx, &mut tables, &memory, None)
                .unwrap();
            crate::core::host_mmu::fail_next_alias_bookkeeping_for_test();
            let error = runtime.install(candidate).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("injected failure after reservation restore")
            );
            assert!(runtime.is_poisoned());
            assert!(runtime.user_windows(old).is_none());
            assert_eq!(format!("{:?}", tables.clone()), logical_before);
            // Pending owners survive failure; explicit reclaim safely retries.
            runtime.reclaim().unwrap();
            assert_eq!(runtime.resource_usage().aliases, 0);
            assert_eq!(runtime.resource_usage().pages, 0);
            runtime.reclaim().unwrap();
        }

        #[test]
        fn p3_exact_rebind_install_keeps_only_canonical_teardown_syscalls() {
            use crate::core::host_mmu::execution::mapping_syscalls_for_test;
            for demand_read in [false, true] {
                let (mut tables, memory, mut runtime, _, _) = bootstrap();
                let old = p3_view(&mut tables, 0x1000);
                activate(&mut tables, &memory, &mut runtime);
                if demand_read {
                    runtime.canonical().read::<1>(0x1000).unwrap();
                }
                let mut tx = MemoryTransaction::begin(&tables);
                p3_retire(&mut tx.tables, old, 0x1000);
                let new = p3_view(&mut tx.tables, 0x1000);
                let candidate = runtime
                    .prepare_transaction(tx, &mut tables, &memory, Some(new))
                    .unwrap();
                let before = mapping_syscalls_for_test();
                runtime.install(candidate).unwrap();
                // Exact execution aliases remain intact. Only a used maintenance
                // window needs restore; the old reservation is always closed.
                assert_eq!(
                    mapping_syscalls_for_test(),
                    [before[0] + u64::from(demand_read), before[1], before[2] + 1]
                );
            }
        }

        #[test]
        fn p3_failed_claim_quarantines_without_publishing_new_identity() {
            use crate::core::host_mmu::state::InstallFailurePoint;
            let (mut tables, memory, mut runtime, _, _) = bootstrap();
            let old = p3_view(&mut tables, 0x1000);
            activate(&mut tables, &memory, &mut runtime);
            let before = format!("{:?}", tables.clone());
            let mut tx = MemoryTransaction::begin(&tables);
            p3_retire(&mut tx.tables, old, 0x1000);
            let new = p3_view(&mut tx.tables, 0x1000);
            let candidate = runtime
                .prepare_transaction(tx, &mut tables, &memory, Some(new))
                .unwrap();
            runtime.fail_install_once_for_test(InstallFailurePoint::AfterRevoke);
            assert!(runtime.install(candidate).is_err());
            assert!(runtime.is_poisoned());
            assert!(runtime.user_windows(old).is_none());
            assert!(runtime.user_windows(new).is_none());
            assert_eq!(format!("{:?}", tables.clone()), before);
            runtime.reclaim().unwrap();
            assert_eq!(runtime.resource_usage().aliases, 0);
        }

        #[test]
        fn host_candidate_drop_releases_canonical_pages_and_reuse_starts_zeroed() {
            let (mut tables, memory, mut runtime, span, page) = bootstrap();
            activate(&mut tables, &memory, &mut runtime);
            let mut transaction = MemoryTransaction::begin(&tables);
            transaction.tables.unbind_global(0x1000, 1).unwrap();
            transaction.tables.drop_span(span).unwrap();
            let prepared = runtime
                .prepare_transaction(transaction, &mut tables, &memory, None)
                .unwrap();
            assert!(!prepared.canonical().contains_page(page));
            assert!(runtime.canonical().contains_page(page));
            runtime.install(prepared).unwrap();
            assert!(!runtime.canonical().contains_page(page));
            assert_eq!(runtime.resource_usage().pages, 0);
            assert_eq!(runtime.resource_usage().aliases, 0);
            let mut transaction = MemoryTransaction::begin(&tables);
            let span = transaction.alloc_zero_span(1).unwrap();
            assert_eq!(transaction.tables.span_backend_page(span).unwrap().0, page);
            let prepared = runtime
                .prepare_transaction(transaction, &mut tables, &memory, None)
                .unwrap();
            runtime.install(prepared).unwrap();
            assert_eq!(
                runtime
                    .canonical()
                    .read::<8>(page * MEMORY_PAGE_SIZE)
                    .unwrap(),
                [0; 8]
            );
            assert_eq!(
                memory.read_bytes(page * MEMORY_PAGE_SIZE, 8).unwrap(),
                [0x91; 8]
            );
            runtime.reclaim().unwrap();
            assert_eq!(runtime.resource_usage().pages, 0);
        }

        #[test]
        fn host_candidate_reclaim_close_failure_is_visible_and_retryable() {
            let (mut tables, memory, mut runtime, _, _) = bootstrap();
            activate(&mut tables, &memory, &mut runtime);
            runtime.canonical().fail_close_once_for_test();
            let error = runtime.reclaim().unwrap_err();
            assert!(error.to_string().contains("injected munmap"));
            assert!(runtime.is_poisoned());
            assert!(runtime.kernel_windows().is_none());
            let retained = runtime.resource_usage();
            assert_eq!(retained.aliases, 0);
            assert_eq!(
                retained.windows, 1,
                "poisoned getters must not conceal reservation"
            );
            assert_eq!(
                retained.pages, 0,
                "terminal handoff releases canonical byte authority before closing the empty reservation"
            );
            assert!(
                runtime
                    .prepare_transaction(
                        MemoryTransaction::begin(&tables),
                        &mut tables,
                        &memory,
                        None
                    )
                    .is_err()
            );
            runtime.reclaim().unwrap();
            let closed = runtime.resource_usage();
            assert_eq!(closed.windows, 0);
            assert_eq!(closed.pages, 0);
            assert_eq!(closed.aliases, 0);
            runtime.reclaim().unwrap();
            assert_eq!(runtime.resource_usage(), closed);
        }

        #[test]
        fn host_candidate_old_canonical_close_failure_does_not_publish_new_tables() {
            let (mut tables, memory, mut runtime, _, _) = bootstrap();
            activate(&mut tables, &memory, &mut runtime);
            // Host failure invalidates the execution seal by design. Clone
            // drops that capability, so this snapshot isolates logical table
            // publication from the expected quarantine transition.
            let before = format!("{:?}", tables.clone());
            let generation = runtime.canonical().generation();
            let mut transaction = MemoryTransaction::begin(&tables);
            transaction.alloc_zero_span(1).unwrap();
            let candidate = runtime
                .prepare_transaction(transaction, &mut tables, &memory, None)
                .unwrap();
            runtime.canonical().fail_close_once_for_test();
            let error = runtime.install(candidate).unwrap_err();
            assert!(error.to_string().contains("injected munmap"));
            assert!(runtime.is_poisoned());
            assert_eq!(format!("{:?}", tables.clone()), before);
            assert_eq!(runtime.canonical().generation(), generation);
            assert_eq!(
                runtime.resource_usage().pages,
                1,
                "candidate-only offset is released"
            );
            assert_eq!(
                runtime.resource_usage().windows,
                1,
                "old failed reservation retained"
            );
            runtime.reclaim().unwrap();
            assert_eq!(runtime.resource_usage().pages, 0);
            assert_eq!(runtime.resource_usage().windows, 0);
        }

        #[test]
        fn host_candidate_fresh_pages_and_ordered_copy_never_write_software() {
            let (mut tables, mut memory, mut runtime, span, _) = bootstrap();
            // Even free software pages contain stale bytes; new Host spans must not import them.
            memory
                .write_bytes(2 * MEMORY_PAGE_SIZE, &[0xee; 16])
                .unwrap();
            activate(&mut tables, &memory, &mut runtime);
            let generation = runtime.canonical().generation();
            runtime
                .kernel_windows_mut()
                .unwrap()
                .write_data(generation, 0x1000, &[0x44; 16])
                .unwrap();
            let dirty_before = memory.clone_dirty_words();
            let software_before = memory
                .read_bytes(MEMORY_PAGE_SIZE, 2 * MEMORY_PAGE_SIZE as usize)
                .unwrap();
            let mut transaction = MemoryTransaction::begin(&tables);
            let fresh = transaction.alloc_zero_span(1).unwrap();
            let fresh_page = transaction.tables.span_backend_page(fresh).unwrap().0;
            transaction.pending.push(PendingWrite::Bytes {
                backend_page: fresh_page,
                offset_in_span: 7,
                data: vec![0xaa],
            });
            let copied = transaction.clone_span(fresh, 0, 1).unwrap();
            let copied_page = transaction.tables.span_backend_page(copied).unwrap().0;
            let source_copy = transaction.clone_span(span, 0, 1).unwrap();
            let source_copy_page = transaction.tables.span_backend_page(source_copy).unwrap().0;
            let candidate = runtime
                .prepare_transaction(transaction, &mut tables, &memory, None)
                .unwrap();
            assert_eq!(
                candidate
                    .canonical()
                    .read::<8>(fresh_page * MEMORY_PAGE_SIZE)
                    .unwrap(),
                [0, 0, 0, 0, 0, 0, 0, 0xaa]
            );
            assert_eq!(
                candidate
                    .canonical()
                    .read::<8>(copied_page * MEMORY_PAGE_SIZE)
                    .unwrap(),
                [0, 0, 0, 0, 0, 0, 0, 0xaa]
            );
            assert_eq!(
                candidate
                    .canonical()
                    .read::<8>(source_copy_page * MEMORY_PAGE_SIZE)
                    .unwrap(),
                [0x44; 8]
            );
            runtime.install(candidate).unwrap();
            assert!(tables.span_backend_page(copied).is_some());
            assert_eq!(memory.clone_dirty_words(), dirty_before);
            assert_eq!(
                memory
                    .read_bytes(MEMORY_PAGE_SIZE, 2 * MEMORY_PAGE_SIZE as usize)
                    .unwrap(),
                software_before
            );
            assert_eq!(
                runtime
                    .canonical()
                    .read::<8>(fresh_page * MEMORY_PAGE_SIZE)
                    .unwrap(),
                [0, 0, 0, 0, 0, 0, 0, 0xaa]
            );
            runtime.revoke_user_windows().unwrap();
        }

        #[test]
        fn host_candidate_active_fresh_span_ignores_software_bytes() {
            let (mut tables, mut memory, mut runtime, _, _) = bootstrap();
            activate(&mut tables, &memory, &mut runtime);
            assert!(tables.new_resident_pages_since(&tables).is_empty());
            // Candidate-private allocation is intentionally kept off the
            // published table. A fresh span is an initialization permit, so
            // its canonical bytes must start at zero, never from stale
            // software memory after Host activation.
            let mut transaction = MemoryTransaction::begin(&tables);
            let missing = transaction.alloc_zero_span(1).unwrap();
            let page = transaction.tables.span_backend_page(missing).unwrap().0;
            assert_eq!(
                transaction.tables.new_resident_pages_since(&tables),
                BTreeSet::from([page])
            );
            memory
                .write_bytes(page * MEMORY_PAGE_SIZE, &[0xee; 8])
                .unwrap();
            let tables_before = format!("{tables:?}");
            let candidate = runtime
                .prepare_transaction(transaction, &mut tables, &memory, None)
                .unwrap();
            assert_eq!(runtime.canonical().resident_page_count(), 1);
            assert_eq!(
                candidate
                    .canonical()
                    .read::<8>(page * MEMORY_PAGE_SIZE)
                    .unwrap(),
                [0; 8]
            );
            drop(candidate);
            assert_eq!(format!("{tables:?}"), tables_before);
            runtime.revoke_user_windows().unwrap();

            // Compare the span-level path with the former page-owner oracle,
            // including physical reuse under a distinct non-recycled handle.
            let mut ownership = MemoryViewTable::new();
            ownership.configure(MemoryBackendConfig {
                backend_page_count: 16,
                alloc_base_page: 1,
                alloc_limit_page: 16,
                user_arena_base: 0x1000,
                slot_span: 0x4000,
                max_slots: 1,
            });
            let (span, _) = ownership.alloc_zero_span(3).unwrap();
            let cached = ownership.resident_pages();
            let prior = ownership.clone();
            assert!(Arc::ptr_eq(&cached, &prior.resident_pages()));
            ownership.drop_span(span).unwrap();
            assert!(ownership.new_resident_pages_since(&prior).is_empty());
            let (replacement, _) = ownership.alloc_zero_span(3).unwrap();
            assert_ne!(span, replacement);
            assert_eq!(
                ownership.span_backend_page(replacement).unwrap(),
                prior.span_backend_page(span).unwrap()
            );
            let previous = prior.resident_page_spans();
            let expected: BTreeSet<_> = ownership
                .resident_page_spans()
                .iter()
                .filter_map(|(&page, owner)| (previous.get(&page) != Some(owner)).then_some(page))
                .collect();
            assert_eq!(expected.len(), 3);
            assert_eq!(ownership.new_resident_pages_since(&prior), expected);

            // Adopted spans may overlap. Keep the original page-directory
            // oracle for both newly adopted aliases and removal of an alias.
            let prior = ownership.clone();
            let (page, count) = ownership.span_backend_page(replacement).unwrap();
            let alias = ownership.adopt_backend_span(page, count).unwrap();
            let assert_oracle = |now: &MemoryViewTable, old: &MemoryViewTable| {
                let old_pages = old.resident_page_spans();
                let expected: BTreeSet<_> = now
                    .resident_page_spans()
                    .into_iter()
                    .filter_map(|(page, owner)| {
                        (old_pages.get(&page) != Some(&owner)).then_some(page)
                    })
                    .collect();
                assert_eq!(now.new_resident_pages_since(old), expected);
                assert_eq!(
                    now.resident_pages().as_ref(),
                    &now.resident_page_spans().into_keys().collect()
                );
            };
            assert_oracle(&ownership, &prior);
            let prior = ownership.clone();
            assert!(ownership.new_resident_pages_since(&prior).is_empty());
            ownership.drop_span(alias).unwrap();
            assert_oracle(&ownership, &prior);
            ownership.reclaim_all();
            assert!(ownership.resident_pages().is_empty());
            assert_eq!(prior.resident_pages().len(), 3);
            assert_eq!(cached.len(), 3);
        }

        #[test]
        fn host_candidate_bootstrap_imports_unprojected_span_for_later_copy() {
            let (mut tables, mut memory, mut runtime, _, _) = bootstrap();
            let (unprojected, _) = tables.alloc_zero_span(1).unwrap();
            let page = tables.span_backend_page(unprojected).unwrap().0;
            memory
                .write_bytes(page * MEMORY_PAGE_SIZE, &[0x76; 8])
                .unwrap();
            activate(&mut tables, &memory, &mut runtime);
            memory
                .write_bytes(page * MEMORY_PAGE_SIZE, &[0xee; 8])
                .unwrap();
            let mut transaction = MemoryTransaction::begin(&tables);
            let copied = transaction.clone_span(unprojected, 0, 1).unwrap();
            let copied_page = transaction.tables.span_backend_page(copied).unwrap().0;
            let candidate = runtime
                .prepare_transaction(transaction, &mut tables, &memory, None)
                .unwrap();
            assert_eq!(
                candidate
                    .canonical()
                    .read::<8>(copied_page * MEMORY_PAGE_SIZE)
                    .unwrap(),
                [0x76; 8]
            );
            runtime.install(candidate).unwrap();
            runtime.revoke_user_windows().unwrap();
        }

        #[test]
        fn host_candidate_drop_preserves_tables_bytes_and_rolls_back_restore_lease() {
            let (mut tables, memory, mut runtime, _, page) = bootstrap();
            activate(&mut tables, &memory, &mut runtime);
            let before = format!("{tables:?}");
            let aliases = runtime.canonical().alias_count();
            let generation = runtime.canonical().generation();
            let mut transaction = MemoryTransaction::begin(&tables);
            transaction.alloc_zero_span(1).unwrap();
            let (store, id) = arm_lease(&mut transaction);
            let candidate = runtime
                .prepare_transaction(transaction, &mut tables, &memory, None)
                .unwrap();
            assert!(store.lock().unwrap().is_leased(id));
            drop(candidate);
            assert_eq!(
                store.lock().unwrap().state(id),
                Some(BackingState::Quarantined)
            );
            assert_eq!(format!("{tables:?}"), before);
            assert_eq!(runtime.canonical().generation(), generation);
            assert_eq!(runtime.canonical().alias_count(), aliases);
            assert_eq!(
                runtime
                    .canonical()
                    .read::<8>(page * MEMORY_PAGE_SIZE)
                    .unwrap(),
                [0x91; 8]
            );
            runtime.revoke_user_windows().unwrap();
        }

        #[test]
        fn host_candidate_success_preserves_active_restore_lease() {
            let (mut tables, memory, mut runtime, _, _) = bootstrap();
            activate(&mut tables, &memory, &mut runtime);
            let mut transaction = MemoryTransaction::begin(&tables);
            transaction.alloc_zero_span(1).unwrap();
            let (store, id) = arm_lease(&mut transaction);
            let candidate = runtime
                .prepare_transaction(transaction, &mut tables, &memory, None)
                .unwrap();
            runtime.install(candidate).unwrap();
            assert_eq!(store.lock().unwrap().state(id), Some(BackingState::Active));
            assert!(store.lock().unwrap().is_leased(id));
            runtime.revoke_user_windows().unwrap();
        }

        #[test]
        fn host_candidate_immutable_source_stays_read_only_after_software_replacement() {
            let (mut tables, mut memory, mut runtime, span, page) = bootstrap();
            memory = GuestMemory::new_sparse(memory.logical_len());
            memory
                .adopt_shared_page(page, Arc::new([0x73; MEMORY_PAGE_SIZE as usize]))
                .unwrap();
            activate(&mut tables, &memory, &mut runtime);
            memory = GuestMemory::new(memory.logical_len());
            let mut transaction = MemoryTransaction::begin(&tables);
            let copy = transaction.clone_span(span, 0, 1).unwrap();
            let copy_page = transaction.tables.span_backend_page(copy).unwrap().0;
            let candidate = runtime
                .prepare_transaction(transaction, &mut tables, &memory, None)
                .unwrap();
            runtime.install(candidate).unwrap();
            assert_eq!(
                runtime
                    .canonical()
                    .read::<1>(copy_page * MEMORY_PAGE_SIZE)
                    .unwrap(),
                [0x73]
            );
            let mut transaction = MemoryTransaction::begin(&tables);
            transaction.pending.push(PendingWrite::Zero {
                backend_page: page,
                page_count: 1,
            });
            let error = runtime
                .prepare_transaction(transaction, &mut tables, &memory, None)
                .unwrap_err();
            assert!(error.contains("immutable canonical"), "{error}");
            assert_eq!(
                runtime
                    .canonical()
                    .read::<1>(page * MEMORY_PAGE_SIZE)
                    .unwrap(),
                [0x73]
            );
            runtime.revoke_user_windows().unwrap();
        }

        #[cfg(feature = "test-support")]
        #[test]
        fn host_candidate_observations_publish_only_after_successful_install() {
            use crate::core::test_support::{TxPlaneExecutionObserver, TxPlaneTestController};
            let (mut tables, memory, mut runtime, _, _) = bootstrap();
            activate(&mut tables, &memory, &mut runtime);
            let observer = TxPlaneExecutionObserver::new();
            for should_publish in [false, true] {
                let mut transaction = MemoryTransaction::begin(&tables);
                transaction.attach_test_support(TxPlaneTestContext::new(
                    1,
                    observer.clone(),
                    TxPlaneTestController::new(),
                ));
                transaction.alloc_zero_span(1).unwrap();
                let candidate = runtime
                    .prepare_transaction(transaction, &mut tables, &memory, None)
                    .unwrap();
                assert!(
                    !observer
                        .snapshot()
                        .iter()
                        .any(|event| event.kind == TxPlaneObservationKind::MemoryPublished)
                );
                if should_publish {
                    runtime.install(candidate).unwrap();
                } else {
                    drop(candidate);
                }
                assert_eq!(
                    observer
                        .snapshot()
                        .iter()
                        .filter(|event| event.kind == TxPlaneObservationKind::MemoryPublished)
                        .count(),
                    usize::from(should_publish)
                );
            }
            runtime.revoke_user_windows().unwrap();
        }

        #[test]
        fn host_candidate_detach_failure_never_publishes_tables_or_disarms_lease() {
            const CHILD: &str = "TXPLANE_HOST_CANDIDATE_DETACH_FAILURE_CHILD";
            if std::env::var_os(CHILD).is_none() {
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "core::memory_txn::tests::host_transactions::host_candidate_detach_failure_never_publishes_tables_or_disarms_lease", "--nocapture"])
                    .env(CHILD, "1").status().unwrap();
                assert!(status.success(), "{status:?}");
                return;
            }
            let (mut tables, memory, mut runtime, _, page) = bootstrap();
            activate(&mut tables, &memory, &mut runtime);
            // Alias-bookkeeping failure quarantines the active publication;
            // compare only the logical table, not its deliberately dead seal.
            let before = format!("{:?}", tables.clone());
            let generation = runtime.canonical().generation();
            let mut transaction = MemoryTransaction::begin(&tables);
            transaction.alloc_zero_span(1).unwrap();
            transaction.pending.push(PendingWrite::Bytes {
                backend_page: page,
                offset_in_span: 0,
                data: vec![0xaa; 8],
            });
            let (store, id) = arm_lease(&mut transaction);
            let candidate = runtime
                .prepare_transaction(transaction, &mut tables, &memory, None)
                .unwrap();
            crate::core::host_mmu::fail_next_alias_bookkeeping_for_test();
            let error = runtime.install(candidate).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("injected failure after reservation restore"),
                "{error}"
            );
            assert!(runtime.is_poisoned());
            assert_eq!(format!("{:?}", tables.clone()), before);
            assert_eq!(runtime.canonical().generation(), generation);
            assert_eq!(
                runtime
                    .canonical()
                    .read::<8>(page * MEMORY_PAGE_SIZE)
                    .unwrap(),
                [0x91; 8]
            );
            assert_eq!(
                store.lock().unwrap().state(id),
                Some(BackingState::Quarantined)
            );
            assert!(
                runtime
                    .prepare_transaction(
                        MemoryTransaction::begin(&tables),
                        &mut tables,
                        &memory,
                        None
                    )
                    .is_err()
            );
            runtime.revoke_user_windows().unwrap();
        }
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn memory_before_publish_hook_is_one_shot_and_atomic() {
        use crate::core::test_support::{
            TxPlaneExecutionObserver, TxPlaneFaultPoint, TxPlaneObservationKind,
            TxPlaneTestContext, TxPlaneTestController,
        };

        let mut tables = MemoryViewTable::new();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 2,
            alloc_base_page: 0,
            alloc_limit_page: 2,
            user_arena_base: 0,
            slot_span: MEMORY_PAGE_SIZE,
            max_slots: 1,
        });
        let mut memory = GuestMemory::new(2 * MEMORY_PAGE_SIZE as usize);
        memory.write_bytes(0, &[0x11, 0x22, 0x33, 0x44]).unwrap();
        let table_before = format!("{tables:?}");
        let memory_before = format!("{memory:?}");

        let observer = TxPlaneExecutionObserver::new();
        let controller = TxPlaneTestController::new();
        controller.arm_fault(TxPlaneFaultPoint::MemoryBeforePublish);
        let mut transaction = MemoryTransaction::begin(&tables);
        transaction.attach_test_support(TxPlaneTestContext::new(
            7,
            observer.clone(),
            controller.clone(),
        ));
        transaction
            .tables
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap();
        transaction.pending.push(PendingWrite::Bytes {
            backend_page: 0,
            offset_in_span: 0,
            data: vec![0xAA; 8],
        });

        let injected = transaction
            .commit(&mut tables, &mut memory)
            .expect_err("the armed MemoryBeforePublish hook must stop publication");
        let status = crate::core::exit_status::VmExitStatus::from_error(injected);
        assert_eq!(
            status.class,
            crate::core::exit_status::VmExitClass::HostFault
        );
        assert!(!status.effects_are_committable());
        assert_eq!(format!("{tables:?}"), table_before);
        assert_eq!(format!("{memory:?}"), memory_before);
        assert_eq!(
            controller.fault_hits(TxPlaneFaultPoint::MemoryBeforePublish),
            1
        );

        // Rebuild the byte-identical candidate from the unchanged published
        // state. The same controller is deliberately not re-armed: the retry
        // must publish and the first injected fault remains the only hit.
        let mut retry = MemoryTransaction::begin(&tables);
        retry.attach_test_support(TxPlaneTestContext::new(
            7,
            observer.clone(),
            controller.clone(),
        ));
        retry
            .tables
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap();
        retry.pending.push(PendingWrite::Bytes {
            backend_page: 0,
            offset_in_span: 0,
            data: vec![0xAA; 8],
        });
        retry.commit(&mut tables, &mut memory).unwrap();
        assert_eq!(
            controller.fault_hits(TxPlaneFaultPoint::MemoryBeforePublish),
            1
        );
        assert_eq!(memory.read_bytes(0, 8).unwrap(), vec![0xAA; 8]);

        let kinds = observer
            .snapshot()
            .into_iter()
            .map(|event| event.kind)
            .collect::<Vec<_>>();
        assert_eq!(
            kinds,
            vec![
                TxPlaneObservationKind::MemoryCandidateReady,
                TxPlaneObservationKind::FaultInjected,
                TxPlaneObservationKind::MemoryCandidateReady,
                TxPlaneObservationKind::MemoryPublished,
            ]
        );
        assert_eq!(
            kinds
                .iter()
                .filter(|kind| **kind == TxPlaneObservationKind::FaultInjected)
                .count(),
            1
        );
    }
}

#[cfg(all(test, feature = "e07-lifetime-retain", feature = "test-support"))]
#[path = "g5_p2_memory_tests.rs"]
mod lifetime_p2_tests;

#[cfg(all(test,feature="g5-metadata-diagnostics"))]
mod metadata_diagnostic_transactions {
 use super::*;
 use super::super::metadata_diagnostics as d;
 #[test]fn published_bitmap_keeps_foreign_bits_and_tracks_cross_page_write(){
  let s=d::Session::counts();let mut m=GuestMemory::new_sparse(131*4096);m.write_bytes(130*4096,&[9]).unwrap();let mut t=MemoryViewTable::new();let mut tx=MemoryTransaction::begin(&t);
  tx.pending.push(PendingWrite::Bytes{backend_page:0,offset_in_span:4095,data:vec![3,4]});tx.commit(&mut t,&mut m).unwrap();
  assert!(m.is_page_dirty(0)&&m.is_page_dirty(1)&&m.is_page_dirty(130));assert_eq!(m.read_bytes(4095,2).unwrap(),vec![3,4]);let r=s.finish();assert_eq!(r["totals"]["m3.publish_transfer_calls"],1);assert!(r["totals"].get("m3.clone.publish_calls").is_none());
 }
 #[test]fn rejected_commit_does_not_publish_bytes_or_bitmap(){
  let s=d::Session::counts();let mut m=GuestMemory::new_sparse(8192);m.write_bytes(4096,&[7]).unwrap();let old=m.clone_dirty_words();let mut t=MemoryViewTable::new();let before=format!("{t:?}");let mut tx=MemoryTransaction::begin(&t);tx.pending.push(PendingWrite::Bytes{backend_page:2,offset_in_span:0,data:vec![5]});assert!(tx.commit(&mut t,&mut m).is_err());assert_eq!(m.clone_dirty_words(),old);assert_eq!(m.read_bytes(4096,1).unwrap(),vec![7]);assert_eq!(format!("{t:?}"),before);let r=s.finish();assert!(r["totals"].get("m3.clone.publish_calls").is_none());assert!(r["totals"].get("m3.publish_transfer_calls").is_none());
 }
}
