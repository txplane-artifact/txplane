//! VM-lifetime ownership and publication of Host-MMU canonical bytes/windows.
//!
//! BaseVM constructs this owner before bootstrap and publishes its canonical
//! generation at gate activation. Failed generations never route to software.

#[cfg(test)]
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
#[cfg(not(test))]
use std::sync::{Mutex, OnceLock};

#[cfg(feature = "host-mmu-diagnostics")]
use super::diagnostics;
use super::execution::{PublishedKernelWindows, PublishedUserWindows};
use super::{CanonicalPageStore, HostMmuWindow};
use crate::core::guest_memory::GuestMemory;
use crate::core::memory_backend::MemoryBackendState;
use crate::core::memory_txn::{MemoryTransaction, PreparedHostMemoryCommit};
#[cfg(test)]
use crate::core::memory_view::AccessKind;
use crate::core::memory_view::MemoryViewTable;

/// One bounded, Host-local scalar translation cache entry.
///
/// This records only the logical-to-canonical page result.  It intentionally
/// contains no Host alias address, raw pointer, write authority, or mapping
/// lease: every use still validates the live D/F window and, for stores, gets
/// a fresh `WritePermit` from `MemoryViewTable`.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HostTranslationCacheKey {
    access: AccessKind,
    user: bool,
    view_id: u32,
    view_epoch: u64,
    canonical_generation: u64,
    translation_generation: u64,
    virtual_page: u32,
}

#[cfg(test)]
impl HostTranslationCacheKey {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        access: AccessKind,
        user: bool,
        view_id: u32,
        view_epoch: u64,
        canonical_generation: u64,
        translation_generation: u64,
        virtual_page: u32,
    ) -> Self {
        Self {
            access,
            user,
            view_id,
            view_epoch,
            canonical_generation,
            translation_generation,
            virtual_page,
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostTranslationCacheEntry {
    key: HostTranslationCacheKey,
    backend_page: u32,
}

#[derive(Debug)]
pub struct HostMmuRuntimeError(String);

impl fmt::Display for HostMmuRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for HostMmuRuntimeError {}

/// Bound the process cache by window count, not Guest generations. Every
/// entry is an alias-free RV32 D/F reservation and remains charged while it
/// is retained, so this cannot become unbounded virtual-address admission.
#[cfg(not(test))]
const PROCESS_EMPTY_EXECUTION_WINDOW_LIMIT: usize = 4;

/// Canonical maintenance reservations are much larger-lived than execution
/// aliases, so retain at most one completely empty, exact-geometry window.
/// It remains resource-charged while cached and never carries byte authority.
#[cfg(not(test))]
const PROCESS_EMPTY_CANONICAL_WINDOW_LIMIT: usize = 1;

/// Empty reservations are cached per process; they are not resident byte limits.
pub fn process_empty_window_limits() -> (usize, usize) {
    #[cfg(not(test))]
    {
        (
            PROCESS_EMPTY_EXECUTION_WINDOW_LIMIT,
            PROCESS_EMPTY_CANONICAL_WINDOW_LIMIT,
        )
    }
    #[cfg(test)]
    {
        (0, 0)
    }
}

#[cfg(not(test))]
fn process_empty_execution_windows() -> &'static Mutex<Vec<HostMmuWindow>> {
    static WINDOWS: OnceLock<Mutex<Vec<HostMmuWindow>>> = OnceLock::new();
    WINDOWS.get_or_init(|| Mutex::new(Vec::new()))
}

#[cfg(not(test))]
fn process_empty_canonical_windows() -> &'static Mutex<Vec<HostMmuWindow>> {
    static WINDOWS: OnceLock<Mutex<Vec<HostMmuWindow>>> = OnceLock::new();
    WINDOWS.get_or_init(|| Mutex::new(Vec::new()))
}

/// Snapshot the process cache of fully detached execution reservations.
///
/// These reservations have been restored to `PROT_NONE` and contain no alias,
/// canonical store, publication, authority, lease, or write evidence.  They
/// remain charged because retaining an address-space reservation is still a
/// real process resource.  The snapshot lets lifecycle users distinguish this
/// bounded cache from a leaked transaction resource.
pub fn process_empty_execution_window_usage() -> super::resources::ResourceUsage {
    #[cfg(not(test))]
    {
        let Ok(windows) = process_empty_execution_windows().lock() else {
            return super::resources::ResourceUsage::default();
        };
        windows.iter().fold(
            super::resources::ResourceUsage::default(),
            |mut usage, window| {
                usage.windows += 1;
                usage.reserved_bytes += window.reservation_bytes();
                usage
            },
        )
    }
    #[cfg(test)]
    {
        super::resources::ResourceUsage::default()
    }
}

/// Snapshot the bounded cache of fully closed canonical maintenance
/// reservations. Entries are anonymous `PROT_NONE` address-space geometry
/// only; aliases, leases, memfd stores, publication, evidence and bytes were
/// released before this cache receives them.
pub fn process_empty_canonical_window_usage() -> super::resources::ResourceUsage {
    #[cfg(not(test))]
    {
        let Ok(windows) = process_empty_canonical_windows().lock() else {
            return super::resources::ResourceUsage::default();
        };
        windows.iter().fold(
            super::resources::ResourceUsage::default(),
            |mut usage, window| {
                usage.windows += 1;
                usage.reserved_bytes += window.reservation_bytes();
                usage
            },
        )
    }
    #[cfg(test)]
    {
        super::resources::ResourceUsage::default()
    }
}

/// Snapshot every bounded process cache that retains only an empty Host
/// address-space reservation. Lifecycle assertions must account for both the
/// execution D/F cache and the canonical-maintenance cache; neither carries
/// aliases, byte authority, publication state, leases, or write evidence.
pub fn process_empty_window_cache_usage() -> super::resources::ResourceUsage {
    let execution = process_empty_execution_window_usage();
    let canonical = process_empty_canonical_window_usage();
    super::resources::ResourceUsage {
        reserved_bytes: execution
            .reserved_bytes
            .saturating_add(canonical.reserved_bytes),
        windows: execution.windows.saturating_add(canonical.windows),
        stores: execution.stores.saturating_add(canonical.stores),
        pages: execution.pages.saturating_add(canonical.pages),
        aliases: execution.aliases.saturating_add(canonical.aliases),
    }
}

fn take_process_empty_canonical_window(
    length: usize,
) -> Result<Option<HostMmuWindow>, HostMmuRuntimeError> {
    #[cfg(not(test))]
    {
        let Ok(mut windows) = process_empty_canonical_windows().lock() else {
            return Ok(None);
        };
        // A foreign geometry remains cached for a matching runtime; it is not
        // silently repurposed. The cache is bounded to one entry, so a later
        // incompatible return will close its exact owner instead.
        if let Some(index) = windows.iter().position(|window| window.length() == length) {
            #[cfg(feature = "mmu-flow-profile")]
            super::super::mmu_flow_profile::increment(
                super::super::mmu_flow_profile::Counter::CanonicalWindowCacheHits,
            );
            return Ok(Some(windows.swap_remove(index)));
        }
        #[cfg(feature = "mmu-flow-profile")]
        super::super::mmu_flow_profile::increment(
            super::super::mmu_flow_profile::Counter::CanonicalWindowCacheMisses,
        );
    }
    #[cfg(test)]
    let _ = length;
    Ok(None)
}

#[cfg(not(test))]
fn close_empty_window(mut window: HostMmuWindow) -> Result<(), super::HostMmuError> {
    window.close()
}

/// One VM's authoritative Host byte generation and complete USER alias set.
#[derive(Debug)]
pub struct HostMmuRuntime {
    engine_id: u64,
    /// This engine's alias-lifetime exclusion domain. It is independent from
    /// other engines; publication identity still forbids cross-engine reuse.
    mapping_barrier: Arc<super::platform::MappingBarrier>,
    publication: Option<super::publication::PublishedAccessContext>,
    canonical: CanonicalPageStore,
    kernel_windows: Option<PublishedKernelWindows>,
    user_windows: BTreeMap<u32, PublishedUserWindows>,
    // Windows in this pool have had every alias detached and restored to
    // PROT_NONE.  They carry only address-space ownership; no backing,
    // publication identity, Guest authority, or evidence survives here.
    recycled_execution_windows: Vec<HostMmuWindow>,
    // Terminal canonical close transfers only an empty `PROT_NONE`
    // reservation here. This owner remains present if cache return/close
    // fails so reclaim retry and quarantine retain their existing semantics.
    recycled_canonical_window: Option<HostMmuWindow>,
    // Keep the transaction-to-transaction directory out of the runtime's hot
    // state. Its single owner moves by pointer during engine reconstruction.
    pub(crate) material_cache: Option<Box<super::material_cache::HostMaterialCache>>,
    state: AtomicU8,
    // A single entry keeps the hot scalar loop allocation-free and gives a
    // strict upper bound to retained logical authority.  It is invalidated on
    // owner lifecycle changes; logical table commits are additionally keyed by
    // their monotonic translation generation.
    #[cfg(test)]
    translation_cache: Cell<Option<HostTranslationCacheEntry>>,
    #[cfg(test)]
    translation_cache_hits: Cell<u64>,
    #[cfg(test)]
    translation_cache_misses: Cell<u64>,
    #[cfg(test)]
    install_failure: Option<InstallFailurePoint>,
}

/// Instance-local publication fault injection, absent from production builds.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InstallFailurePoint {
    BeforeRevoke,
    AfterRevoke,
}

impl HostMmuRuntime {
    pub fn new(memory_length: usize) -> Result<Self, HostMmuRuntimeError> {
        #[cfg(feature = "mmu-flow-profile")]
        if super::super::mmu_flow_profile::is_active(super::super::mmu_flow_profile::Phase::Factory)
        {
            super::super::mmu_flow_profile::increment(
                super::super::mmu_flow_profile::Counter::FactoryRuntimeInitializations,
            );
        }
        let recycled_canonical = take_process_empty_canonical_window(memory_length)?;
        Ok(Self {
            engine_id: super::publication::next_identity().map_err(HostMmuRuntimeError)?,
            mapping_barrier: super::platform::new_mapping_barrier(),
            publication: None,
            canonical: CanonicalPageStore::new_with_recycled_maintenance(
                memory_length,
                recycled_canonical,
            )
            .map_err(|error| HostMmuRuntimeError(error.to_string()))?,
            kernel_windows: None,
            user_windows: BTreeMap::new(),
            recycled_execution_windows: Vec::new(),
            recycled_canonical_window: None,
            material_cache: None,
            state: AtomicU8::new(MemoryBackendState::HostBootstrap as u8),
            #[cfg(test)]
            translation_cache: Cell::new(None),
            #[cfg(test)]
            translation_cache_hits: Cell::new(0),
            #[cfg(test)]
            translation_cache_misses: Cell::new(0),
            #[cfg(test)]
            install_failure: None,
        })
    }

    #[must_use]
    pub fn canonical(&self) -> &CanonicalPageStore {
        &self.canonical
    }

    /// Mutable canonical access reserved for a previously validated, exact
    /// Host control write. The permit logic lives in `host_mmu::access`; this
    /// accessor does not make the maintenance alias a Guest execution path.
    pub(crate) fn canonical_for_control(&mut self) -> Option<&mut CanonicalPageStore> {
        matches!(
            self.state(),
            MemoryBackendState::HostBootstrap | MemoryBackendState::HostActive
        )
        .then_some(&mut self.canonical)
    }

    /// Bootstrap-only mutable access before USER windows exist.
    pub fn canonical_for_bootstrap(
        &mut self,
    ) -> Result<&mut CanonicalPageStore, HostMmuRuntimeError> {
        if self.state() != MemoryBackendState::HostBootstrap {
            return Err(HostMmuRuntimeError(
                "canonical bootstrap access is unavailable after USER publication".into(),
            ));
        }
        Ok(&mut self.canonical)
    }

    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.state() == MemoryBackendState::HostFaulted
    }

    /// Cheap scalar-access gate for an already-bound instruction scope.
    ///
    /// Scope entry has already checked the publication/table/canonical
    /// identities while holding the mapping read lease. Repeating that lookup
    /// for every 1/2/4-byte access both obscures the scope invariant and adds
    /// work to the interpreter hot path. The binding retains its own
    /// publication seal; this atomic state check only confirms that this
    /// runtime has not left `HostActive`. Mapping mutation still requires the
    /// enclosing scope to be dropped, and all mutation/quarantine paths
    /// invalidate the seal before aliases can change.
    #[inline]
    pub(crate) fn is_active_for_bound_access(&self) -> bool {
        self.state.load(Ordering::Acquire) == MemoryBackendState::HostActive as u8
    }

    pub(crate) fn state(&self) -> MemoryBackendState {
        if self.state.load(Ordering::Acquire) == MemoryBackendState::HostActive as u8
            && self.publication.as_ref().is_none_or(|p| !p.valid())
        {
            return MemoryBackendState::HostFaulted;
        }
        match self.state.load(Ordering::Acquire) {
            value if value == MemoryBackendState::HostBootstrap as u8 => {
                MemoryBackendState::HostBootstrap
            }
            value if value == MemoryBackendState::HostActive as u8 => {
                MemoryBackendState::HostActive
            }
            value if value == MemoryBackendState::HostReclaimed as u8 => {
                MemoryBackendState::HostReclaimed
            }
            _ => MemoryBackendState::HostFaulted,
        }
    }

    /// Permanently prevent this VM runtime from re-entering Guest execution.
    /// Host mapping faults may be observed through shared access, so poisoning
    /// is an atomic one-way transition rather than requiring `&mut self`.
    pub(crate) fn quarantine(&self) {
        #[cfg(feature = "host-mmu-diagnostics")]
        diagnostics::runtime_quarantine_call();
        if let Some(publication) = &self.publication {
            publication.invalidate();
        }
        self.clear_translation_cache();
        self.state
            .store(MemoryBackendState::HostFaulted as u8, Ordering::Release);
    }

    pub(crate) fn publication(&self) -> Option<&super::publication::PublishedAccessContext> {
        self.publication.as_ref()
    }

    pub(crate) fn matches_publication(&self, tables: &MemoryViewTable) -> bool {
        self.publication.as_ref().is_some_and(|p| p.matches(tables))
    }

    pub(crate) fn publication_id(&self) -> u64 {
        self.publication.as_ref().map_or(0, |p| p.id())
    }

    pub(crate) fn engine_id(&self) -> u64 {
        self.engine_id
    }

    pub(crate) fn mapping_barrier(&self) -> &Arc<super::platform::MappingBarrier> {
        &self.mapping_barrier
    }

    /// Return a scalar logical translation only when every authorization and
    /// lifetime discriminator is identical.  The caller must still perform
    /// the live window validation before touching bytes.
    #[cfg(test)]
    pub(crate) fn cached_translation(&self, key: HostTranslationCacheKey) -> Option<u32> {
        let entry = self.translation_cache.get();
        if let Some(entry) = entry
            && entry.key == key
        {
            #[cfg(test)]
            self.translation_cache_hits
                .set(self.translation_cache_hits.get().saturating_add(1));
            return Some(entry.backend_page);
        }
        #[cfg(test)]
        self.translation_cache_misses
            .set(self.translation_cache_misses.get().saturating_add(1));
        None
    }

    /// Publish the page result after the uncached logical authorization has
    /// succeeded.  The cache is an optimization only; it never admits access
    /// that the normal translation did not first approve.
    #[cfg(test)]
    pub(crate) fn cache_translation(&self, key: HostTranslationCacheKey, backend_page: u32) {
        self.translation_cache
            .set(Some(HostTranslationCacheEntry { key, backend_page }));
    }

    fn clear_translation_cache(&self) {
        #[cfg(test)]
        self.translation_cache.set(None);
    }

    #[must_use]
    pub fn user_view_count(&self) -> usize {
        self.user_windows.len()
    }

    pub fn user_windows(&self, view_id: u32) -> Option<&PublishedUserWindows> {
        (!self.is_poisoned())
            .then(|| self.user_windows.get(&view_id))
            .flatten()
            .filter(|windows| !windows.permissions_deferred())
    }

    pub(crate) fn user_windows_mut(&mut self, view_id: u32) -> Option<&mut PublishedUserWindows> {
        (!self.is_poisoned())
            .then(|| self.user_windows.get_mut(&view_id))
            .flatten()
            .filter(|windows| !windows.permissions_deferred())
    }

    /// Identity check for checked canonical material reads, not a USER access
    /// capability. The caller must translate every byte through current logical
    /// permissions; no installed D/F alias (including a pending one) is exposed.
    pub(crate) fn matches_material_view(
        &self,
        tables: &MemoryViewTable,
        view_id: u32,
        execution_epoch: u64,
    ) -> bool {
        self.matches_publication(tables)
            && self
                .user_windows
                .get(&view_id)
                .is_some_and(|windows| windows.execution_epoch() == execution_epoch)
    }

    /// KERNEL-only activation boundary. No access capability is returned until
    /// the current logical authority is installed in the entire D/F pair.
    pub(crate) fn converge_user_permissions(
        &mut self,
        tables: &MemoryViewTable,
        view_id: u32,
        execution_epoch: u64,
    ) -> Result<(), HostMmuRuntimeError> {
        let result = (|| {
            if !self.matches_publication(tables) {
                return Err(HostMmuRuntimeError(
                    "cannot converge stale Host publication".into(),
                ));
            }
            let windows = self.user_windows.get(&view_id).ok_or_else(|| {
                HostMmuRuntimeError(format!("missing Host USER window {view_id}"))
            })?;
            if windows.execution_epoch() != execution_epoch {
                return Err(HostMmuRuntimeError(
                    "deferred USER execution identity changed".into(),
                ));
            }
            if !windows.permissions_deferred() {
                return Ok(());
            }
            let update = windows
                .classify_candidate(&self.canonical, tables, view_id)
                .map_err(|error| HostMmuRuntimeError(error.to_string()))?;
            let _change = super::platform::begin_mapping_change_for(&self.mapping_barrier)
                .map_err(|error| {
                    HostMmuRuntimeError(format!("deferred USER access is still active: {error}"))
                })?;
            use super::execution::CandidateWindowUpdate;
            let windows = self
                .user_windows
                .get_mut(&view_id)
                .expect("validated USER window");
            match update {
                CandidateWindowUpdate::Exact => {
                    #[cfg(feature = "mmu-flow-profile")]
                    super::super::mmu_flow_profile::increment(
                        super::super::mmu_flow_profile::Counter::HostDeferredExactResumes,
                    );
                }
                CandidateWindowUpdate::PermissionOnly(delta) => windows
                    .apply_protection_delta(&delta)
                    .map_err(|error| HostMmuRuntimeError(error.to_string()))?,
                CandidateWindowUpdate::AliasDelta(delta) => windows
                    .apply_mapping_delta(&delta)
                    .map_err(|error| HostMmuRuntimeError(error.to_string()))?,
                CandidateWindowUpdate::Replace => {
                    return Err(HostMmuRuntimeError(
                        "deferred USER window requires lifecycle replacement".into(),
                    ));
                }
            }
            windows.set_permissions_deferred(false);
            #[cfg(feature = "mmu-flow-profile")]
            super::super::mmu_flow_profile::increment(
                super::super::mmu_flow_profile::Counter::HostDeferredConvergences,
            );
            Ok(())
        })();
        if result.is_err() {
            self.quarantine();
        }
        result
    }

    pub fn kernel_windows(&self) -> Option<&PublishedKernelWindows> {
        (!self.is_poisoned())
            .then(|| self.kernel_windows.as_ref())
            .flatten()
    }

    pub(crate) fn kernel_windows_mut(&mut self) -> Option<&mut PublishedKernelWindows> {
        (!self.is_poisoned())
            .then(|| self.kernel_windows.as_mut())
            .flatten()
    }

    /// Active transactions cannot fill missing canonical pages from software.
    pub(crate) fn prepare_transaction<'t>(
        &mut self,
        transaction: MemoryTransaction<'_>,
        tables: &'t mut MemoryViewTable,
        bootstrap_memory: &GuestMemory,
        required_view: Option<u32>,
    ) -> Result<PreparedHostMemoryCommit<'t>, String> {
        let bootstrap = match self.state() {
            MemoryBackendState::HostBootstrap => Some(bootstrap_memory),
            MemoryBackendState::HostActive => None,
            _ => return Err("Host-MMU transaction owner is quarantined or reclaimed".into()),
        };
        self.take_process_empty_execution_windows();
        let (canonical, current_kernel_windows, current_user_windows, recycled_execution_windows) = (
            &self.canonical,
            self.kernel_windows.as_ref(),
            &self.user_windows,
            &mut self.recycled_execution_windows,
        );
        let mut prepared = transaction.prepare_host_candidate(
            tables,
            canonical,
            bootstrap,
            required_view,
            current_kernel_windows,
            current_user_windows,
            recycled_execution_windows,
            self.publication.as_ref(),
            self.material_cache.as_deref_mut(),
        )?;
        if let Some(memory) = bootstrap
            && let Some(cache) = self.material_cache.as_mut()
        {
            cache.stage(memory, prepared.canonical());
        }
        prepared.bind_engine(self.engine_id);
        Ok(prepared)
    }

    /// Revoke every old USER alias before selecting the already-prepared
    /// generation. A stale candidate changes nothing. A teardown failure poisons
    /// the runtime: the engine must terminate and must never re-enter Guest code.
    pub fn install(
        &mut self,
        prepared: PreparedHostMemoryCommit<'_>,
    ) -> Result<(), HostMmuRuntimeError> {
        #[cfg(feature = "mmu-flow-profile")]
        let mut flow_profile = super::super::mmu_flow_profile::begin(
            super::super::mmu_flow_profile::Phase::HostInstall,
        );
        #[cfg(feature = "host-mmu-lifecycle-profile")]
        let mut profile = super::lifecycle_profile::begin(super::lifecycle_profile::Phase::Install);
        #[cfg(feature = "host-mmu-diagnostics")]
        let _diagnostics_timer = diagnostics::LifecycleTimer::install();
        #[cfg(feature = "host-mmu-lifecycle-counts")]
        super::lifecycle_counts::record(2, 1);
        #[cfg(feature = "mmu-flow-profile")]
        let factory_publication = self.state() == MemoryBackendState::HostBootstrap
            && super::super::mmu_flow_profile::is_active(
                super::super::mmu_flow_profile::Phase::Factory,
            );
        let result = (|| {
            if !matches!(
                self.state(),
                MemoryBackendState::HostBootstrap | MemoryBackendState::HostActive
            ) {
                return Err(HostMmuRuntimeError(
                    "Host-MMU runtime is quarantined or reclaimed".into(),
                ));
            }
            if prepared.engine_id() != self.engine_id {
                return Err(HostMmuRuntimeError(
                    "Host candidate belongs to another engine".into(),
                ));
            }
            if prepared.expected_previous_generation() != self.canonical.generation() {
                return Err(HostMmuRuntimeError(format!(
                    "stale canonical candidate: expected generation {}, current generation {}",
                    prepared.expected_previous_generation(),
                    self.canonical.generation()
                )));
            }
            prepared
                .validate_reused_execution_windows(self.kernel_windows.as_ref(), &self.user_windows)
                .map_err(HostMmuRuntimeError)?;
            let _mapping_change = super::platform::begin_mapping_change_for(&self.mapping_barrier)
                .map_err(|error| {
                    self.quarantine();
                    HostMmuRuntimeError(format!(
                        "cannot replace Host-MMU windows while an access is active: {error}"
                    ))
                })?;

            #[cfg(test)]
            self.check_install_failure_for_test(InstallFailurePoint::BeforeRevoke)?;

            self.clear_translation_cache();
            #[cfg(feature = "mmu-flow-profile")]
            let mut revoke_profile = super::super::mmu_flow_profile::begin(
                super::super::mmu_flow_profile::Phase::InstallRevokeWindows,
            );
            let revoke = self.close_replaced_execution_windows(&prepared, true);
            #[cfg(feature = "mmu-flow-profile")]
            revoke_profile.finish(revoke.is_ok());
            revoke?;
            // Publish logical state, response and restore ownership only after old
            // execution aliases have all been successfully revoked.
            #[cfg(test)]
            if let Err(error) =
                self.check_install_failure_for_test(InstallFailurePoint::AfterRevoke)
            {
                return self.abort_install_after_revoke(error);
            }
            #[cfg(feature = "mmu-flow-profile")]
            let mut canonical_profile = super::super::mmu_flow_profile::begin(
                super::super::mmu_flow_profile::Phase::InstallCanonicalClose,
            );
            let canonical_close = self.canonical.close();
            #[cfg(feature = "mmu-flow-profile")]
            canonical_profile.finish(canonical_close.is_ok());
            if let Err(error) = canonical_close {
                return self.abort_install_after_revoke(HostMmuRuntimeError(format!(
                    "could not close old canonical generation: {error}"
                )));
            }
            let retained_kernel = self.kernel_windows.take();
            let retained_users = std::mem::take(&mut self.user_windows);
            #[cfg(feature = "mmu-flow-profile")]
            let mut publication_profile = factory_publication.then(|| {
                super::super::mmu_flow_profile::begin(
                    super::super::mmu_flow_profile::Phase::FactoryPublication,
                )
            });
            let (next_canonical, next_kernel_windows, next_user_windows, publication) =
                prepared.publish_with_retained_windows(retained_kernel, retained_users);
            self.publication = Some(publication);
            self.canonical = next_canonical;
            self.kernel_windows = Some(next_kernel_windows);
            self.user_windows = next_user_windows;
            self.state
                .store(MemoryBackendState::HostActive as u8, Ordering::Release);
            #[cfg(feature = "mmu-flow-profile")]
            {
                if factory_publication {
                    let usage = self.resource_usage();
                    super::super::mmu_flow_profile::increment(
                        super::super::mmu_flow_profile::Counter::FactoryPublications,
                    );
                    super::super::mmu_flow_profile::increment_by(
                        super::super::mmu_flow_profile::Counter::FactoryPublishedReservedBytes,
                        usage.reserved_bytes as u64,
                    );
                    super::super::mmu_flow_profile::increment_by(
                        super::super::mmu_flow_profile::Counter::FactoryPublishedVmas,
                        usage.windows as u64,
                    );
                    super::super::mmu_flow_profile::increment_by(
                        super::super::mmu_flow_profile::Counter::FactoryPublishedFds,
                        usage.stores as u64,
                    );
                    super::super::mmu_flow_profile::increment_by(
                        super::super::mmu_flow_profile::Counter::FactoryPublishedPages,
                        usage.pages as u64,
                    );
                    super::super::mmu_flow_profile::increment_by(
                        super::super::mmu_flow_profile::Counter::FactoryPublishedAliases,
                        usage.aliases as u64,
                    );
                }
                if let Some(profile) = publication_profile.as_mut() {
                    profile.finish(true);
                }
            }
            Ok(())
        })();
        #[cfg(feature = "host-mmu-lifecycle-profile")]
        profile.finish(result.is_ok());
        #[cfg(feature = "mmu-flow-profile")]
        flow_profile.finish(result.is_ok());
        result
    }

    /// Explicit whole-runtime USER revocation used before VM reclaim.
    pub fn revoke_user_windows(&mut self) -> Result<(), HostMmuRuntimeError> {
        let _mapping_change = super::platform::begin_mapping_change_for(&self.mapping_barrier)
            .map_err(|error| {
                self.quarantine();
                HostMmuRuntimeError(format!(
                    "cannot revoke Host-MMU windows while an access is active: {error}"
                ))
            })?;
        self.clear_translation_cache();
        self.close_execution_windows(false, false)?;
        self.close_recycled_execution_windows()?;
        self.state
            .store(MemoryBackendState::HostReclaimed as u8, Ordering::Release);
        Ok(())
    }

    /// Handoff-specific revocation. It has the same fail-closed publication
    /// invalidation as terminal USER revoke, but retains only alias-free empty
    /// reservations until the immediately following physical reclaim can put
    /// them into the bounded process cache. Canonical bytes, publication,
    /// views, leases and evidence are never retained by this operation.
    pub(crate) fn revoke_execution_windows_for_handoff(
        &mut self,
    ) -> Result<(), HostMmuRuntimeError> {
        let _mapping_change = super::platform::begin_mapping_change_for(&self.mapping_barrier)
            .map_err(|error| {
                self.quarantine();
                HostMmuRuntimeError(format!(
                    "cannot revoke Host-MMU handoff windows while an access is active: {error}"
                ))
            })?;
        self.clear_translation_cache();
        self.close_execution_windows(true, true)?;
        self.state
            .store(MemoryBackendState::HostReclaimed as u8, Ordering::Release);
        Ok(())
    }

    fn close_execution_windows(
        &mut self,
        recycle: bool,
        batch_handoff: bool,
    ) -> Result<(), HostMmuRuntimeError> {
        if let Some(publication) = &self.publication {
            publication.invalidate();
        }
        let mut recycled = Vec::new();
        while let Some((&view, _)) = self.user_windows.last_key_value() {
            let result = if recycle {
                let windows = self.user_windows.get_mut(&view).expect("present window");
                if batch_handoff {
                    windows.recycle_reservations_batched()
                } else {
                    windows.recycle_reservations()
                }
                .map(|windows| recycled.extend(windows))
            } else {
                self.user_windows
                    .get_mut(&view)
                    .expect("present window")
                    .close()
            };
            if let Err(error) = result {
                self.quarantine();
                return Err(HostMmuRuntimeError(format!(
                    "could not revoke USER windows: {error}"
                )));
            }
            self.user_windows.remove(&view);
        }
        if let Some(kernel_windows) = self.kernel_windows.as_mut() {
            let result = if recycle {
                if batch_handoff {
                    kernel_windows.recycle_reservations_batched()
                } else {
                    kernel_windows.recycle_reservations()
                }
                .map(|windows| recycled.extend(windows))
            } else {
                kernel_windows.close()
            };
            if let Err(error) = result {
                self.quarantine();
                return Err(HostMmuRuntimeError(format!(
                    "could not revoke KERNEL windows: {error}"
                )));
            }
        }
        self.kernel_windows = None;
        self.publication = None;
        if recycle {
            self.recycled_execution_windows.extend(recycled);
        }
        Ok(())
    }

    /// Revoke only execution windows whose final alias plan changed.  A
    /// retained window was compared against the candidate's exact backing
    /// lease, virtual offset and final protection before this method begins;
    /// it remains inaccessible while the old publication is invalidated and
    /// becomes usable again only with the new publication at the end of a
    /// successful joint install.
    fn close_replaced_execution_windows(
        &mut self,
        prepared: &PreparedHostMemoryCommit<'_>,
        recycle: bool,
    ) -> Result<(), HostMmuRuntimeError> {
        if let Some(publication) = &self.publication {
            publication.invalidate();
        }
        #[cfg(feature = "mmu-flow-profile")]
        let mut delta_profile = super::super::mmu_flow_profile::begin(
            super::super::mmu_flow_profile::Phase::InstallExecutionDeltas,
        );
        let delta_result =
            prepared.apply_execution_deltas(self.kernel_windows.as_mut(), &mut self.user_windows);
        #[cfg(feature = "mmu-flow-profile")]
        delta_profile.finish(delta_result.is_ok());
        if let Err(error) = delta_result {
            self.quarantine();
            return Err(HostMmuRuntimeError(format!(
                "could not apply Host-MMU execution mapping delta: {error}"
            )));
        }
        // Whole windows below are not retained by this candidate. The old
        // publication is invalid and the mapping write barrier is held, so
        // restore each complete reservation once before committing the same
        // retryable per-alias ownership bookkeeping. Delta-retained windows
        // were handled above and must never enter this batch path.
        #[cfg(feature = "mmu-flow-profile")]
        let mut whole_profile = super::super::mmu_flow_profile::begin(
            super::super::mmu_flow_profile::Phase::InstallWholeWindows,
        );
        let mut recycled = Vec::new();
        let views = self.user_windows.keys().copied().collect::<Vec<_>>();
        for view in views {
            if prepared.retains_old_user_window(view) {
                continue;
            }
            let result = if recycle {
                self.user_windows
                    .get_mut(&view)
                    .expect("present window")
                    .recycle_reservations_batched()
                    .map(|windows| recycled.extend(windows))
            } else {
                self.user_windows
                    .get_mut(&view)
                    .expect("present window")
                    .close()
            };
            if let Err(error) = result {
                self.quarantine();
                return Err(HostMmuRuntimeError(format!(
                    "could not revoke replaced USER windows: {error}"
                )));
            }
            self.user_windows.remove(&view);
        }
        if !prepared.reuses_kernel_windows()
            && let Some(kernel_windows) = self.kernel_windows.as_mut()
        {
            let result = if recycle {
                kernel_windows
                    .recycle_reservations_batched()
                    .map(|windows| recycled.extend(windows))
            } else {
                kernel_windows.close()
            };
            if let Err(error) = result {
                self.quarantine();
                return Err(HostMmuRuntimeError(format!(
                    "could not revoke replaced KERNEL windows: {error}"
                )));
            }
            self.kernel_windows = None;
        }
        self.publication = None;
        if recycle {
            self.recycled_execution_windows.extend(recycled);
        }
        #[cfg(feature = "mmu-flow-profile")]
        whole_profile.finish(true);
        Ok(())
    }

    /// Terminal reclaim must close empty reservations rather than retaining a
    /// cache.  A close failure leaves its owner in this vector for retry and
    /// keeps the runtime quarantined.
    fn close_recycled_execution_windows(&mut self) -> Result<(), HostMmuRuntimeError> {
        while let Some(window) = self.recycled_execution_windows.last_mut() {
            window.close().map_err(|error| {
                HostMmuRuntimeError(format!("could not close recycled Host-MMU window: {error}"))
            })?;
            #[cfg(feature = "host-mmu-diagnostics")]
            diagnostics::mapping_recycled_window_close();
            self.recycled_execution_windows.pop();
        }
        Ok(())
    }

    /// A candidate is not allowed to donate a cache entry if install has
    /// already failed after old aliases were revoked. Release the empty
    /// reservations locally so an old canonical close failure cannot increase
    /// the quarantined resource footprint or make a failed generation appear
    /// reusable.
    fn abort_install_after_revoke(
        &mut self,
        original: HostMmuRuntimeError,
    ) -> Result<(), HostMmuRuntimeError> {
        self.quarantine();
        // A window-level delta may have retained aliases whose backing was
        // still valid up to the canonical-close step.  Once that close fails
        // they must not remain mapped merely because no replacement window
        // was needed.  Close every live execution owner before releasing any
        // empty reservations; failures stay quarantined and observable.
        if let Err(cleanup) = self.close_execution_windows(false, false) {
            return Err(HostMmuRuntimeError(format!(
                "{original}; additionally could not close retained Host-MMU windows: {cleanup}"
            )));
        }
        if let Err(cleanup) = self.close_recycled_execution_windows() {
            return Err(HostMmuRuntimeError(format!(
                "{original}; additionally could not close revoked Host-MMU reservations: {cleanup}"
            )));
        }
        Err(original)
    }

    /// Import only bounded, alias-free process cache entries. A poisoned cache
    /// is not an execution capability: fresh reservation is the safe fallback.
    fn take_process_empty_execution_windows(&mut self) {
        #[cfg(not(test))]
        {
            let Ok(mut pool) = process_empty_execution_windows().lock() else {
                return;
            };
            while self.recycled_execution_windows.len() < PROCESS_EMPTY_EXECUTION_WINDOW_LIMIT {
                let Some(window) = pool.pop() else {
                    #[cfg(feature = "mmu-flow-profile")]
                    super::super::mmu_flow_profile::increment(
                        super::super::mmu_flow_profile::Counter::ProcessCacheMisses,
                    );
                    break;
                };
                if window.length() != 0
                    && window.length() <= super::execution::RV32_VIRTUAL_WINDOW_LENGTH
                    && window.length() % super::HOST_PAGE_SIZE == 0
                {
                    #[cfg(feature = "mmu-flow-profile")]
                    super::super::mmu_flow_profile::increment(
                        super::super::mmu_flow_profile::Counter::ProcessCacheHits,
                    );
                    self.recycled_execution_windows.push(window);
                } else if let Err(error) = close_empty_window(window) {
                    #[cfg(feature = "mmu-flow-profile")]
                    super::super::mmu_flow_profile::increment(
                        super::super::mmu_flow_profile::Counter::ProcessCacheEvictions,
                    );
                    eprintln!("HOST-MMU QUARANTINE: invalid cached window close failed: {error}");
                } else {
                    #[cfg(feature = "mmu-flow-profile")]
                    super::super::mmu_flow_profile::increment(
                        super::super::mmu_flow_profile::Counter::ProcessCacheEvictions,
                    );
                }
            }
        }
    }

    /// A reclaimed runtime contributes only empty reservations. Caching is
    /// optional; a full or unavailable cache closes the exact owner instead.
    fn return_process_empty_execution_windows(&mut self) -> Result<(), HostMmuRuntimeError> {
        #[cfg(not(test))]
        {
            let mut pool = process_empty_execution_windows().lock().ok();
            while let Some(window) = self.recycled_execution_windows.pop() {
                let accepted = pool.as_ref().is_some_and(|pool| {
                    pool.len() < PROCESS_EMPTY_EXECUTION_WINDOW_LIMIT
                        && window.length() != 0
                        && window.length() <= super::execution::RV32_VIRTUAL_WINDOW_LENGTH
                        && window.length() % super::HOST_PAGE_SIZE == 0
                });
                if accepted {
                    pool.as_mut().expect("checked as present").push(window);
                } else {
                    #[cfg(feature = "mmu-flow-profile")]
                    super::super::mmu_flow_profile::increment(
                        super::super::mmu_flow_profile::Counter::ProcessCacheEvictions,
                    );
                    close_empty_window(window).map_err(|error| {
                        HostMmuRuntimeError(format!(
                            "could not close non-cacheable Host-MMU reservation: {error}"
                        ))
                    })?;
                }
            }
        }
        #[cfg(test)]
        self.close_recycled_execution_windows()?;
        Ok(())
    }

    /// Hand an empty canonical maintenance reservation to the bounded process
    /// cache only after canonical alias/lease close has completed. If cache
    /// admission is unavailable, close the exact owner; a close failure stays
    /// in `recycled_canonical_window` for the normal reclaim retry path.
    fn return_process_empty_canonical_window(&mut self) -> Result<(), HostMmuRuntimeError> {
        #[cfg(not(test))]
        {
            if self.recycled_canonical_window.is_none() {
                return Ok(());
            }
            if let Ok(mut windows) = process_empty_canonical_windows().lock()
                && windows.len() < PROCESS_EMPTY_CANONICAL_WINDOW_LIMIT
            {
                windows.push(
                    self.recycled_canonical_window
                        .take()
                        .expect("canonical cache admission retained its owner"),
                );
                return Ok(());
            }
        }
        if let Some(window) = self.recycled_canonical_window.as_mut() {
            #[cfg(feature = "mmu-flow-profile")]
            super::super::mmu_flow_profile::increment(
                super::super::mmu_flow_profile::Counter::CanonicalWindowCacheEvictions,
            );
            window.close().map_err(|error| {
                HostMmuRuntimeError(format!(
                    "could not close non-cacheable canonical maintenance reservation: {error}"
                ))
            })?;
            self.recycled_canonical_window = None;
        }
        Ok(())
    }

    /// Complete physical cleanup, including maintenance aliases and offsets.
    /// A failed close retains its owner and is observable/retryable even though
    /// execution getters no longer return access capabilities.
    pub(crate) fn reclaim(&mut self) -> Result<(), HostMmuRuntimeError> {
        #[cfg(feature = "mmu-flow-profile")]
        let mut flow_profile = super::super::mmu_flow_profile::begin(
            super::super::mmu_flow_profile::Phase::HostReclaim,
        );
        #[cfg(feature = "host-mmu-lifecycle-profile")]
        let mut profile = super::lifecycle_profile::begin(super::lifecycle_profile::Phase::Reclaim);
        #[cfg(feature = "host-mmu-diagnostics")]
        let _diagnostics_timer = diagnostics::LifecycleTimer::reclaim();
        #[cfg(feature = "host-mmu-lifecycle-counts")]
        super::lifecycle_counts::record(3, 1);
        let result = (|| {
            // USER-window revocation also marks the runtime reclaimed, but it
            // deliberately leaves the canonical owner for this terminal close.
            // Once canonical byte authority is gone, reclaim is a no-op only
            // if no transferred empty reservation is still awaiting cache
            // return/close. A failed close deliberately retains that window in
            // this owner so the next reclaim can retry it.
            if self.canonical.maintenance_reservation_transferred()
                && self.recycled_canonical_window.is_none()
            {
                return Ok(());
            }
            self.quarantine();
            let _mapping_change = super::platform::begin_mapping_change_for(&self.mapping_barrier)
                .map_err(|error| HostMmuRuntimeError(error.to_string()))?;
            #[cfg(feature = "mmu-flow-profile")]
            let mut execution_profile = super::super::mmu_flow_profile::begin(
                super::super::mmu_flow_profile::Phase::ReclaimExecutionClose,
            );
            let execution_close = self.close_execution_windows(true, false);
            #[cfg(feature = "mmu-flow-profile")]
            execution_profile.finish(execution_close.is_ok());
            execution_close?;
            #[cfg(feature = "mmu-flow-profile")]
            let mut cache_profile = super::super::mmu_flow_profile::begin(
                super::super::mmu_flow_profile::Phase::ReclaimCacheReturn,
            );
            let cache_return = self.return_process_empty_execution_windows();
            #[cfg(feature = "mmu-flow-profile")]
            cache_profile.finish(cache_return.is_ok());
            cache_return?;
            #[cfg(feature = "mmu-flow-profile")]
            let mut canonical_profile = super::super::mmu_flow_profile::begin(
                super::super::mmu_flow_profile::Phase::ReclaimCanonicalClose,
            );
            let canonical_close = if self.recycled_canonical_window.is_some() {
                Ok(())
            } else {
                self.canonical
                    .recycle_maintenance_reservation()
                    .map(|window| self.recycled_canonical_window = Some(window))
                    .map_err(|error| HostMmuRuntimeError(error.to_string()))
            };
            #[cfg(feature = "mmu-flow-profile")]
            canonical_profile.finish(canonical_close.is_ok());
            canonical_close?;
            #[cfg(feature = "mmu-flow-profile")]
            let mut canonical_cache_profile = super::super::mmu_flow_profile::begin(
                super::super::mmu_flow_profile::Phase::ReclaimCacheReturn,
            );
            let canonical_cache_return = self.return_process_empty_canonical_window();
            #[cfg(feature = "mmu-flow-profile")]
            canonical_cache_profile.finish(canonical_cache_return.is_ok());
            canonical_cache_return?;
            self.state
                .store(MemoryBackendState::HostReclaimed as u8, Ordering::Release);
            Ok(())
        })();
        #[cfg(feature = "host-mmu-lifecycle-profile")]
        profile.finish(result.is_ok());
        #[cfg(feature = "mmu-flow-profile")]
        flow_profile.finish(result.is_ok());
        result
    }

    pub fn resource_usage(&self) -> super::resources::ResourceUsage {
        let mut usage = self.canonical.resource_usage();
        let windows = self
            .kernel_windows
            .iter()
            .map(PublishedKernelWindows::reservation_usage)
            .chain(
                self.user_windows
                    .values()
                    .map(PublishedUserWindows::reservation_usage),
            );
        for (count, bytes) in windows {
            usage.windows += count;
            usage.reserved_bytes += bytes;
        }
        for window in &self.recycled_execution_windows {
            usage.windows += 1;
            usage.reserved_bytes += window.reservation_bytes();
        }
        if let Some(window) = &self.recycled_canonical_window {
            usage.windows += 1;
            usage.reserved_bytes += window.reservation_bytes();
        }
        usage
    }

    #[cfg(test)]
    pub(crate) fn fail_install_once_for_test(&mut self, point: InstallFailurePoint) {
        self.install_failure = Some(point);
    }

    /// Consume scalar-cache probe counters.  This is test-only evidence that a
    /// hit did not call the logical table again; production behavior never
    /// depends on these counters.
    #[cfg(test)]
    pub(crate) fn take_translation_cache_stats_for_test(&self) -> (u64, u64) {
        let hits = self.translation_cache_hits.replace(0);
        let misses = self.translation_cache_misses.replace(0);
        (hits, misses)
    }

    #[cfg(test)]
    pub(crate) fn recycled_execution_window_count_for_test(&self) -> usize {
        self.recycled_execution_windows.len()
    }

    #[cfg(test)]
    fn check_install_failure_for_test(
        &mut self,
        point: InstallFailurePoint,
    ) -> Result<(), HostMmuRuntimeError> {
        if self.install_failure == Some(point) {
            self.install_failure = None;
            self.quarantine();
            return Err(HostMmuRuntimeError(format!(
                "injected install failure at {point:?}"
            )));
        }
        Ok(())
    }

    /// Simulate an internally lost execution mapping without altering routing.
    #[cfg(test)]
    pub(crate) fn lose_kernel_windows_for_test(&mut self) {
        self.clear_translation_cache();
        self.kernel_windows = None;
    }
}

#[cfg(feature = "e07-execution-boundaries")]
#[path = "user_execution.rs"]
mod user_execution;
#[cfg(feature = "e07-execution-boundaries")]
pub(crate) use user_execution::UserPublicationLoan;
