//! H4: reuse immutable fd-backed pages across transactions in one engine without caching execute permission.
//!
//! Match the exact SharedPage Arc validated by the current bootstrap and retain it to prevent address reuse. Cache
//! only the previous transaction's material, up to 2048 pages per engine and 8192 per process. Fall back to
//! ordinary import when over budget. Reuse requires all previous aliases to be closed. Discard candidates on error
//! or rejection.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{BackingPageLease, CanonicalPageStore};
use crate::core::guest_memory::{GuestMemory, SharedPage};
#[cfg(feature = "mmu-flow-profile")]
use crate::core::mmu_flow_profile::{self as profile, Counter};

const ENGINE_PAGE_LIMIT: usize = crate::project_configuration::ENGINE_PAGE_LIMIT as usize;
const PROCESS_PAGE_LIMIT: usize = crate::project_configuration::PROCESS_PAGE_LIMIT as usize;
static CACHED_PAGES: AtomicUsize = AtomicUsize::new(0);
const ENGINE_STORE_LIMIT: usize = crate::project_configuration::ENGINE_STORE_LIMIT as usize;
const PROCESS_STORE_LIMIT: usize = crate::project_configuration::PROCESS_STORE_LIMIT as usize;

/// Compiled material-cache capacities for reproducible process-pool accounting.
pub fn capacity_limits() -> (usize, usize, usize, usize) {
    (
        ENGINE_PAGE_LIMIT,
        PROCESS_PAGE_LIMIT,
        ENGINE_STORE_LIMIT,
        PROCESS_STORE_LIMIT,
    )
}
static CACHED_STORES: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug)]
struct StoreBudget;

impl StoreBudget {
    fn claim() -> Option<Self> {
        #[cfg(feature = "mmu-flow-profile")]
        profile::increment(Counter::HostMaterialStoreBudgetClaimAttempts);
        CACHED_STORES
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < PROCESS_STORE_LIMIT).then_some(n + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::host_mmu::state::HostMmuRuntime;
    use crate::core::host_mmu::{HOST_PAGE_SIZE, resources};
    use crate::core::memory_txn::MemoryTransaction;
    use crate::core::memory_view::{
        MemoryBackendConfig, MemoryViewTable, bootstrap_identity_pages,
    };
    use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_W};

    // Resource and cache budgets are process-wide. Run their assertions in
    // an isolated libtest child so ordinary parallel cargo test stays valid.
    fn isolated_resource_test() -> bool {
        const CHILD: &str = "TXPLANE_H4_RESOURCE_TEST_CHILD";
        let current = std::thread::current();
        let name = current.name().expect("named libtest thread");
        if std::env::var(CHILD).as_deref() == Ok(name) {
            return true;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, name)
            .status()
            .unwrap();
        assert!(status.success(), "{status:?}");
        false
    }

    fn fixture(count: usize) -> (GuestMemory, CanonicalPageStore, Vec<SharedPage>) {
        let length = (count + 1) * HOST_PAGE_SIZE;
        let mut memory = GuestMemory::new_sparse(length);
        let mut canonical = CanonicalPageStore::new(length).unwrap();
        let sources: Vec<SharedPage> = (0..count)
            .map(|i| Arc::new([(i % 251) as u8; HOST_PAGE_SIZE]))
            .collect();
        for (index, source) in sources.iter().enumerate() {
            memory
                .adopt_shared_page(index as u32, source.clone())
                .unwrap();
            canonical.import_page(index as u32, &source[..]).unwrap();
            canonical.mark_immutable_page(index as u32).unwrap();
        }
        (memory, canonical, sources)
    }

    fn reuse_directory(
        cache: &HostMaterialCache,
        sources: &[SharedPage],
        shift: u32,
    ) -> CanonicalPageStore {
        let mut empty =
            CanonicalPageStore::new((sources.len() + shift as usize + 1) * HOST_PAGE_SIZE).unwrap();
        let materials: BTreeMap<_, _> = sources
            .iter()
            .enumerate()
            .map(|(index, source)| (index as u32 + shift, cache.lookup(source).unwrap()))
            .collect();
        let resident = materials.keys().copied().collect();
        let prepared = empty
            .prepare_resident_update_with_materials(&BTreeMap::new(), &resident, materials)
            .unwrap();
        empty.close().unwrap();
        let mut next = prepared.store;
        for page in resident {
            next.mark_immutable_page(page).unwrap();
        }
        next
    }

    fn market_bootstrap(
        stable: &SharedPage,
        changed: &SharedPage,
    ) -> (GuestMemory, MemoryViewTable) {
        let mut memory = GuestMemory::new_sparse(3 * HOST_PAGE_SIZE);
        memory.adopt_shared_page(0, stable.clone()).unwrap();
        memory.adopt_shared_page(1, changed.clone()).unwrap();
        let mut tables = MemoryViewTable::new();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 3,
            alloc_base_page: 2,
            alloc_limit_page: 3,
            user_arena_base: 0x2000,
            slot_span: 0x1000,
            max_slots: 1,
        });
        bootstrap_identity_pages(&mut tables, 0, 2, PAGE_R, None).unwrap();
        bootstrap_identity_pages(
            &mut tables,
            2 * HOST_PAGE_SIZE as u32,
            1,
            PAGE_R | PAGE_W,
            None,
        )
        .unwrap();
        (memory, tables)
    }

    #[test]
    fn h4_market_complete_capture_keeps_original_directory_retirement_order() {
        let (memory, mut old, sources) = fixture(2);
        let mut cache = Box::<HostMaterialCache>::default();
        cache.stage(&memory, &old);
        old.close().unwrap();
        cache.finish_close().unwrap();
        let (memory, mut tables) = market_bootstrap(&sources[0], &sources[1]);
        let mut runtime = HostMmuRuntime::new(memory.logical_len()).unwrap();
        runtime.material_cache = Some(cache);
        #[cfg(feature = "mmu-flow-profile")]
        profile::reset();
        let candidate = runtime
            .prepare_transaction(
                MemoryTransaction::begin(&tables),
                &mut tables,
                &memory,
                None,
            )
            .unwrap();
        assert!(Arc::ptr_eq(&candidate.canonical().store.0, &old.store.0));
        assert_eq!(
            candidate
                .canonical()
                .read::<8>(HOST_PAGE_SIZE as u32)
                .unwrap(),
            [1; 8]
        );
        #[cfg(feature = "mmu-flow-profile")]
        {
            let snapshot = profile::snapshot();
            assert_eq!(snapshot.counter(Counter::HostMaterialCacheRetireCalls), 0);
            assert_eq!(snapshot.counter(Counter::HostMaterialCacheRetirePages), 0);
            assert_eq!(snapshot.counter(Counter::HostMaterialCacheRetireNs), 0);
            assert_eq!(snapshot.counter(Counter::HostMaterialStoreReuses), 1);
            assert_eq!(
                snapshot.counter(Counter::HostMaterialDirectoryRemovedEntries),
                2
            );
        }
        runtime.install(candidate).unwrap();
        runtime.reclaim().unwrap();
        runtime
            .material_cache
            .as_mut()
            .unwrap()
            .finish_close()
            .unwrap();
    }

    #[test]
    fn h4_market_material_changes_reuse_store_without_overwriting_captured_pages() {
        if !isolated_resource_test() {
            return;
        }
        let before = resources::process_usage().unwrap();
        let (memory, mut old, sources) = fixture(2);
        let old_store = old.store.clone();
        let mut cache = Box::<HostMaterialCache>::default();
        cache.stage(&memory, &old);
        old.close().unwrap();
        cache.finish_close().unwrap();
        let mut previous = sources[1].clone();
        for byte in 7..15 {
            let changed: SharedPage = Arc::new([byte; HOST_PAGE_SIZE]);
            let (memory, mut tables) = market_bootstrap(&sources[0], &changed);
            let stable_lease = cache.lookup(&sources[0]).unwrap();
            let mut runtime = HostMmuRuntime::new(memory.logical_len()).unwrap();
            runtime.material_cache = Some(cache);
            #[cfg(feature = "mmu-flow-profile")]
            profile::reset();
            let candidate = runtime
                .prepare_transaction(
                    MemoryTransaction::begin(&tables),
                    &mut tables,
                    &memory,
                    None,
                )
                .unwrap();
            assert!(Arc::ptr_eq(&candidate.canonical().store.0, &old_store.0));
            assert!(Arc::ptr_eq(
                &candidate.canonical().page_lease(0).unwrap().0,
                &stable_lease.0
            ));
            let pages = candidate.canonical().snapshot_pages(&[0, 1, 2]).unwrap();
            assert_eq!(*pages[0], [0; HOST_PAGE_SIZE]);
            assert_eq!(*pages[1], [byte; HOST_PAGE_SIZE]);
            assert_eq!(*pages[2], [0; HOST_PAGE_SIZE]);
            #[cfg(feature = "mmu-flow-profile")]
            {
                let snapshot = profile::snapshot();
                assert_eq!(snapshot.counter(Counter::HostMaterialStoreReuses), 1);
                assert_eq!(
                    snapshot.counter(Counter::HostMaterialStoreRejectOccupied),
                    0
                );
                assert_eq!(snapshot.counter(Counter::HostMaterialCacheRetirePages), 2);
                assert_eq!(snapshot.counter(Counter::HostMaintenanceMapRuns), 1);
                assert_eq!(
                    snapshot.counter(Counter::HostMaterialDirectoryRemovedEntries),
                    2
                );
            }
            runtime.install(candidate).unwrap();
            assert!(
                runtime
                    .canonical_for_control()
                    .unwrap()
                    .write(0, &[99])
                    .is_err()
            );
            assert!(
                runtime
                    .material_cache
                    .as_ref()
                    .unwrap()
                    .lookup(&changed)
                    .is_none()
            );
            runtime.reclaim().unwrap();
            cache = runtime.material_cache.take().unwrap();
            cache.finish_close().unwrap();
            assert!(cache.lookup(&changed).is_some());
            assert!(cache.lookup(&previous).is_none());
            previous = changed;
        }
        drop((cache, old, old_store));
        assert_eq!(resources::process_usage().unwrap(), before);
    }

    #[test]
    fn h4_market_captured_directory_release_preserves_external_old_owner() {
        let (memory, mut old, sources) = fixture(2);
        let mut cache = Box::<HostMaterialCache>::default();
        cache.stage(&memory, &old);
        old.close().unwrap();
        cache.finish_close().unwrap();
        let held = cache.lookup(&sources[1]).unwrap();
        let old_store = Arc::clone(&held.0.store);
        let changed = Arc::new([7; HOST_PAGE_SIZE]);
        let (memory, mut tables) = market_bootstrap(&sources[0], &changed);
        let mut runtime = HostMmuRuntime::new(memory.logical_len()).unwrap();
        runtime.material_cache = Some(cache);
        #[cfg(feature = "mmu-flow-profile")]
        profile::reset();
        let candidate = runtime
            .prepare_transaction(
                MemoryTransaction::begin(&tables),
                &mut tables,
                &memory,
                None,
            )
            .unwrap();
        assert!(!Arc::ptr_eq(&candidate.canonical().store.0, &old_store));
        assert_eq!(
            candidate
                .canonical()
                .read::<8>(HOST_PAGE_SIZE as u32)
                .unwrap(),
            [7; 8]
        );
        #[cfg(feature = "mmu-flow-profile")]
        assert_eq!(
            profile::snapshot().counter(Counter::HostMaterialStoreRejectOccupied),
            1
        );
        let mut window = super::super::HostMmuWindow::reserve(3 * HOST_PAGE_SIZE).unwrap();
        let alias = held
            .map(
                &window,
                HOST_PAGE_SIZE,
                super::super::HostPageProtection::Read,
            )
            .unwrap();
        let mut bytes = [0; 8];
        alias.read_bytes(0, &mut bytes).unwrap();
        assert_eq!(bytes, [1; 8]); // The replacement did not overwrite the held old material.
        alias.detach().unwrap();
        window.close().unwrap();
        runtime.install(candidate).unwrap();
        runtime.reclaim().unwrap();
    }

    #[test]
    fn h4_market_prepare_failure_after_retirement_can_retry_from_current_sources() {
        if !isolated_resource_test() {
            return;
        }
        let before = resources::process_usage().unwrap();
        let (memory, mut old, sources) = fixture(2);
        let mut cache = Box::<HostMaterialCache>::default();
        cache.stage(&memory, &old);
        old.close().unwrap();
        cache.finish_close().unwrap();
        let changed = Arc::new([8; HOST_PAGE_SIZE]);
        let (memory, mut tables) = market_bootstrap(&sources[0], &changed);
        let mut runtime = HostMmuRuntime::new(memory.logical_len()).unwrap();
        runtime.material_cache = Some(cache);
        // Fails after canonical preparation, before any publication is installed.
        let result = runtime.prepare_transaction(
            MemoryTransaction::begin(&tables),
            &mut tables,
            &memory,
            Some(u32::MAX),
        );
        assert!(result.is_err());
        drop(result);
        assert_eq!(runtime.canonical().resident_page_count(), 0);
        assert!(runtime.kernel_windows().is_none());
        assert!(runtime.material_cache.as_ref().unwrap().pages.is_empty());
        let candidate = runtime
            .prepare_transaction(
                MemoryTransaction::begin(&tables),
                &mut tables,
                &memory,
                None,
            )
            .unwrap();
        assert_eq!(candidate.canonical().read::<8>(0).unwrap(), [0; 8]);
        assert_eq!(
            candidate
                .canonical()
                .read::<8>(HOST_PAGE_SIZE as u32)
                .unwrap(),
            [8; 8]
        );
        runtime.install(candidate).unwrap();
        runtime.reclaim().unwrap();
        runtime
            .material_cache
            .as_mut()
            .unwrap()
            .finish_close()
            .unwrap();
        drop((runtime, old));
        assert_eq!(resources::process_usage().unwrap(), before);
    }

    #[test]
    fn h4_material_directory_same_source_with_new_lease_must_rebuild() {
        let (memory, mut old, sources) = fixture(2);
        let mut cache = HostMaterialCache::default();
        cache.stage(&memory, &old);
        old.close().unwrap();
        cache.finish_close().unwrap();
        let prior = cache.lookup(&sources[0]).unwrap();
        let mut next = CanonicalPageStore::new(3 * HOST_PAGE_SIZE).unwrap();
        for (page, source) in sources.iter().enumerate() {
            next.import_page(page as u32, &source[..]).unwrap();
            next.mark_immutable_page(page as u32).unwrap();
        }
        let expected = next.page_lease(0).unwrap().clone_generation();
        #[cfg(feature = "mmu-flow-profile")]
        profile::reset();
        cache.stage(&memory, &next);
        #[cfg(feature = "mmu-flow-profile")]
        {
            let snapshot = profile::snapshot();
            assert_eq!(snapshot.counter(Counter::HostMaterialDirectoryRebuilds), 1);
            assert_eq!(
                snapshot.counter(Counter::HostMaterialDirectoryRetainedEntries),
                0
            );
            assert_eq!(
                snapshot.counter(Counter::HostMaterialDirectoryRemovedEntries),
                2
            );
            assert_eq!(
                snapshot.counter(Counter::HostMaterialDirectoryInsertedEntries),
                2
            );
        }
        next.close().unwrap();
        cache.finish_close().unwrap();
        let actual = cache.lookup(&sources[0]).unwrap();
        assert!(Arc::ptr_eq(&actual.0, &expected.0));
        assert!(!Arc::ptr_eq(&actual.0, &prior.0));
    }

    #[test]
    fn h4_material_directory_relocation_and_partial_switch_remove_stale_entries() {
        let (memory, mut old, sources) = fixture(2);
        let mut cache = HostMaterialCache::default();
        cache.stage(&memory, &old);
        old.close().unwrap();
        cache.finish_close().unwrap();
        let mut relocated = reuse_directory(&cache, &sources, 1);
        let mut moved = GuestMemory::new_sparse(4 * HOST_PAGE_SIZE);
        for (page, source) in sources.iter().enumerate() {
            moved
                .adopt_shared_page(page as u32 + 1, source.clone())
                .unwrap();
        }
        cache.stage(&moved, &relocated);
        relocated.close().unwrap();
        cache.finish_close().unwrap();
        assert_eq!(cache.pages.len(), 2);
        let replacement: SharedPage = Arc::new([97; HOST_PAGE_SIZE]);
        let mut changed = GuestMemory::new_sparse(3 * HOST_PAGE_SIZE);
        changed.adopt_shared_page(0, sources[0].clone()).unwrap();
        changed.adopt_shared_page(1, replacement.clone()).unwrap();
        // Include the write in preparation so it selects a fresh store instead
        // of overwriting offset 1, which is still leased by the old directory.
        let mut empty = CanonicalPageStore::new(3 * HOST_PAGE_SIZE).unwrap();
        let prepared = empty
            .prepare_resident_update_with_materials(
                &BTreeMap::from([(1, Box::new([97; HOST_PAGE_SIZE]))]),
                &BTreeSet::from([0, 1]),
                BTreeMap::from([(0, cache.lookup(&sources[0]).unwrap())]),
            )
            .unwrap();
        empty.close().unwrap();
        let mut next = prepared.store;
        next.mark_immutable_page(0).unwrap();
        next.mark_immutable_page(1).unwrap();
        cache.stage(&changed, &next);
        next.close().unwrap();
        cache.finish_close().unwrap();
        assert!(cache.lookup(&sources[0]).is_some());
        assert!(cache.lookup(&replacement).is_some());
        assert!(cache.lookup(&sources[1]).is_none());
        assert_eq!(cache.pages.len(), 2);
    }

    #[test]
    fn h4_material_cache_requires_closed_aliases_and_exact_material_identity() {
        if !isolated_resource_test() {
            return;
        }
        let before = resources::process_usage().unwrap();
        let (memory, mut old, sources) = fixture(2);
        // A private page is deliberately excluded even with identical bytes.
        old.import_page(2, &sources[0][..]).unwrap();
        let mut cache = HostMaterialCache::default();
        cache.stage(&memory, &old);
        assert_eq!(cache.pages.len(), 2);
        assert!(cache.lookup(&sources[0]).is_none());
        assert!(cache.finish_close().is_err());
        assert!(old.write(0, &[99]).is_err());
        assert!(old.write_control_slice(0, &[99]).is_err());
        old.close().unwrap();
        assert!(old.read::<1>(0).is_err());
        cache.finish_close().unwrap();
        assert!(cache.lookup(&Arc::new([0; HOST_PAGE_SIZE])).is_none());
        let reused = cache.lookup(&sources[0]).unwrap();
        assert_eq!(reused.alias_count(), 0);
        let mut next = CanonicalPageStore::new(3 * HOST_PAGE_SIZE).unwrap();
        let prepared = next
            .prepare_resident_update_with_materials(
                &BTreeMap::new(),
                &BTreeSet::from([1]),
                BTreeMap::from([(1, reused)]),
            )
            .unwrap();
        next.close().unwrap();
        drop(next);
        let mut next = prepared.store;
        next.mark_immutable_page(1).unwrap();
        assert_eq!(next.read::<8>(HOST_PAGE_SIZE as u32).unwrap(), [0; 8]);
        assert!(next.write(HOST_PAGE_SIZE as u32, &[7]).is_err());
        cache.discard(); // Eviction cannot invalidate a live new owner.
        assert_eq!(next.read::<8>(HOST_PAGE_SIZE as u32).unwrap(), [0; 8]);
        next.close().unwrap();
        drop((old, next, cache, memory, sources));
        assert_eq!(resources::process_usage().unwrap(), before);
    }

    #[test]
    fn h4_material_cache_never_overrides_writes_or_existing_owners() {
        let (memory, mut old, sources) = fixture(1);
        let mut cache = HostMaterialCache::default();
        cache.stage(&memory, &old);
        old.close().unwrap();
        cache.finish_close().unwrap();
        let mut next = CanonicalPageStore::new(2 * HOST_PAGE_SIZE).unwrap();
        let updates = BTreeMap::from([(0, Box::new([9; HOST_PAGE_SIZE]))]);
        assert!(
            next.prepare_resident_update_with_materials(
                &updates,
                &BTreeSet::from([0]),
                BTreeMap::from([(0, cache.lookup(&sources[0]).unwrap())]),
            )
            .is_err()
        );
        assert!(
            next.prepare_resident_update_with_materials(
                &BTreeMap::new(),
                &BTreeSet::new(),
                BTreeMap::from([(0, cache.lookup(&sources[0]).unwrap())]),
            )
            .is_err()
        );
        next.import_page(0, &[7; HOST_PAGE_SIZE]).unwrap();
        assert!(
            next.prepare_resident_update_with_materials(
                &BTreeMap::new(),
                &BTreeSet::from([0]),
                BTreeMap::from([(0, cache.lookup(&sources[0]).unwrap())]),
            )
            .is_err()
        );
        assert_eq!(next.read::<1>(0).unwrap(), [7]);
        next.close().unwrap();
    }

    #[test]
    fn h4_material_store_reuses_empty_offsets_with_new_private_page_generations() {
        if !isolated_resource_test() {
            return;
        }
        let before = resources::process_usage().unwrap();
        let (memory, mut old, sources) = fixture(1);
        old.import_page(1, &[0xA7; HOST_PAGE_SIZE]).unwrap();
        let private_generation = old.page_lease(1).unwrap().generation();
        let mut cache = HostMaterialCache::default();
        cache.stage(&memory, &old);
        old.close().unwrap();
        cache.finish_close().unwrap();
        let material = cache.lookup(&sources[0]).unwrap();
        let old_store = Arc::clone(&material.0.store);
        let mut empty = CanonicalPageStore::new(2 * HOST_PAGE_SIZE).unwrap();
        let prepared = empty
            .prepare_resident_update_with_materials(
                &BTreeMap::from([(1, Box::new([0; HOST_PAGE_SIZE]))]),
                &BTreeSet::from([0, 1]),
                BTreeMap::from([(0, material)]),
            )
            .unwrap();
        let mut next = prepared.store;
        assert!(Arc::ptr_eq(&next.store.0, &old_store));
        assert!(next.page_lease(1).unwrap().generation() > private_generation);
        assert_eq!(
            next.read::<HOST_PAGE_SIZE>(HOST_PAGE_SIZE as u32).unwrap(),
            [0; HOST_PAGE_SIZE]
        );
        assert_eq!(next.read::<8>(0).unwrap(), [0; 8]);
        next.close().unwrap();
        empty.close().unwrap();
        drop((cache, old, empty, next, old_store));
        assert_eq!(resources::process_usage().unwrap(), before);
    }

    #[test]
    fn h4_material_store_never_overwrites_a_still_owned_old_private_offset() {
        let (memory, mut old, sources) = fixture(1);
        old.import_page(1, &[0xA7; HOST_PAGE_SIZE]).unwrap();
        let held_private = old.page_lease(1).unwrap().clone_generation();
        let mut cache = HostMaterialCache::default();
        cache.stage(&memory, &old);
        old.close().unwrap();
        cache.finish_close().unwrap();
        let material = cache.lookup(&sources[0]).unwrap();
        let old_store = Arc::clone(&material.0.store);
        let mut empty = CanonicalPageStore::new(2 * HOST_PAGE_SIZE).unwrap();
        let prepared = empty
            .prepare_resident_update_with_materials(
                &BTreeMap::from([(1, Box::new([0; HOST_PAGE_SIZE]))]),
                &BTreeSet::from([0, 1]),
                BTreeMap::from([(0, material)]),
            )
            .unwrap();
        let mut next = prepared.store;
        assert!(!Arc::ptr_eq(&next.store.0, &old_store));
        assert_eq!(
            next.read::<HOST_PAGE_SIZE>(HOST_PAGE_SIZE as u32).unwrap(),
            [0; HOST_PAGE_SIZE]
        );
        next.close().unwrap();
        empty.close().unwrap();
        drop(held_private);
    }

    #[test]
    fn h4_material_caches_release_physical_resources_across_workers() {
        if !isolated_resource_test() {
            return;
        }
        let before = resources::process_usage().unwrap();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let mut cache = HostMaterialCache::default();
                    for _ in 0..16 {
                        let (memory, mut canonical, _) = fixture(16);
                        cache.stage(&memory, &canonical);
                        canonical.close().unwrap();
                        cache.finish_close().unwrap();
                    }
                });
            }
        });
        assert_eq!(resources::process_usage().unwrap(), before);
    }

    #[test]
    fn h4_material_cache_switching_and_long_run_release_old_resources() {
        if !isolated_resource_test() {
            return;
        }
        let before = resources::process_usage().unwrap();
        let mut cache = HostMaterialCache::default();
        let mut previous = None;
        for _ in 0..128 {
            let (memory, mut canonical, sources) = fixture(4);
            if let Some(old) = previous.as_ref() {
                assert!(cache.lookup(old).is_some());
            }
            cache.stage(&memory, &canonical);
            canonical.close().unwrap();
            cache.finish_close().unwrap();
            if let Some(old) = previous.as_ref() {
                assert!(cache.lookup(old).is_none());
            }
            previous = Some(sources[0].clone());
            drop(canonical);
            assert_eq!(resources::process_usage().unwrap().pages, before.pages + 4);
            assert_eq!(
                resources::process_usage().unwrap().stores,
                before.stores + 1
            );
        }
        drop(cache);
        assert_eq!(resources::process_usage().unwrap(), before);
    }

    #[test]
    fn h4_material_cache_engine_and_worker_budgets_are_bounded() {
        if !isolated_resource_test() {
            return;
        }
        let before = resources::process_usage().unwrap();
        let (memory, mut canonical, sources) = fixture(ENGINE_PAGE_LIMIT + 1);
        let mut cache = HostMaterialCache::default();
        cache.stage(&memory, &canonical);
        assert_eq!(cache.pages.len(), ENGINE_PAGE_LIMIT);
        canonical.close().unwrap();
        cache.finish_close().unwrap();
        assert!(cache.lookup(sources.last().unwrap()).is_none());
        drop((cache, canonical));
        assert_eq!(resources::process_usage().unwrap(), before);
        let page_baseline = CACHED_PAGES.load(Ordering::Acquire);
        let store_baseline = CACHED_STORES.load(Ordering::Acquire);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let pages: Vec<_> = (0..PROCESS_PAGE_LIMIT)
                            .filter_map(|_| Budget::claim())
                            .collect();
                        let stores: Vec<_> = (0..PROCESS_STORE_LIMIT)
                            .filter_map(|_| StoreBudget::claim())
                            .collect();
                        (pages, stores)
                    })
                })
                .collect();
            let retained: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
            assert_eq!(CACHED_PAGES.load(Ordering::Acquire), PROCESS_PAGE_LIMIT);
            assert_eq!(CACHED_STORES.load(Ordering::Acquire), PROCESS_STORE_LIMIT);
            assert!(Budget::claim().is_none());
            assert!(StoreBudget::claim().is_none());
            drop(retained);
        });
        assert_eq!(CACHED_PAGES.load(Ordering::Acquire), page_baseline);
        assert_eq!(CACHED_STORES.load(Ordering::Acquire), store_baseline);
    }

    #[test]
    fn h4_material_close_validates_interleaved_stores_and_retries_invalid_pages() {
        let mut sources: Vec<SharedPage> = (0..6).map(|n| Arc::new([n; HOST_PAGE_SIZE])).collect();
        sources.sort_by_key(|source| Arc::as_ptr(source) as usize);
        let mut memory = GuestMemory::new_sparse(6 * HOST_PAGE_SIZE);
        let mut stores = [
            CanonicalPageStore::new(6 * HOST_PAGE_SIZE).unwrap(),
            CanonicalPageStore::new(6 * HOST_PAGE_SIZE).unwrap(),
        ];
        for (page, source) in sources.iter().enumerate() {
            memory
                .adopt_shared_page(page as u32, source.clone())
                .unwrap();
            stores[page % 2]
                .import_page(page as u32, &source[..])
                .unwrap();
            stores[page % 2].mark_immutable_page(page as u32).unwrap();
        }
        let mut cache = HostMaterialCache::default();
        let mut other = HostMaterialCache::default();
        cache.stage(&memory, &stores[0]);
        other.stage(&memory, &stores[1]);
        // Valid two-store directory; identity order deliberately alternates
        // stores, so one consecutive run is not sufficient validation.
        cache.pages.append(&mut other.pages);
        cache.stores.append(&mut other.stores);
        stores[0].close().unwrap();
        assert!(cache.finish_close().is_err()); // Other store still mapped.
        assert!(cache.pending);
        assert!(cache.lookup(&sources[0]).is_none());
        stores[1].close().unwrap();

        let lease = cache
            .pages
            .values()
            .last()
            .unwrap()
            .lease
            .clone_generation();
        let index = lease.0.page_index;
        let valid = lease.0.store.pages.lock().unwrap()[&index];
        for invalid in [
            None,
            Some(super::super::PageState {
                leased: false,
                ..valid
            }),
            Some(super::super::PageState {
                quarantined: true,
                ..valid
            }),
            Some(super::super::PageState {
                generation: valid.generation + 1,
                ..valid
            }),
            Some(super::super::PageState {
                aliases: 1,
                ..valid
            }),
        ] {
            {
                let mut pages = lease.0.store.pages.lock().unwrap();
                pages.remove(&index);
                if let Some(state) = invalid {
                    pages.insert(index, state);
                }
            }
            let result = cache.finish_close();
            lease.0.store.pages.lock().unwrap().insert(index, valid);
            assert!(result.is_err());
            assert!(cache.pending);
            assert!(cache.lookup(&sources[0]).is_none());
        }
        #[cfg(feature = "mmu-flow-profile")]
        profile::reset();
        cache.finish_close().unwrap();
        #[cfg(feature = "mmu-flow-profile")]
        {
            let snapshot = profile::snapshot();
            assert!(!snapshot.overflowed);
            assert_eq!(
                snapshot.counter(Counter::HostMaterialCacheCloseLockAcquisitions),
                6
            );
            assert_eq!(
                snapshot.counter(Counter::HostMaterialCacheCloseCheckedPages),
                6
            );
            assert_eq!(snapshot.counter(Counter::HostMaterialCacheReturnedPages), 6);
        }
        for source in &sources {
            assert!(cache.lookup(source).is_some());
        }
    }

    #[test]
    fn h4_material_close_rejects_poisoned_store_without_returning_cache() {
        let (memory, mut canonical, sources) = fixture(1);
        let mut cache = HostMaterialCache::default();
        cache.stage(&memory, &canonical);
        canonical.close().unwrap();
        let store = Arc::clone(&cache.pages.values().next().unwrap().lease.0.store);
        let poisoned = std::panic::catch_unwind(|| {
            let _guard = store.pages.lock().unwrap();
            panic!("injected page table poisoning");
        });
        assert!(poisoned.is_err());
        let result = cache.finish_close();
        // Test-only repair permits normal fixture destruction. Production
        // must keep the cache pending and the engine unpoolable on poison.
        store.pages.clear_poison();
        assert!(result.unwrap_err().contains("poisoned"));
        assert!(cache.pending);
        assert!(cache.lookup(&sources[0]).is_none());
        cache.finish_close().unwrap();
        assert!(cache.lookup(&sources[0]).is_some());
    }
}

impl Drop for StoreBudget {
    fn drop(&mut self) {
        #[cfg(feature = "mmu-flow-profile")]
        profile::increment(Counter::HostMaterialStoreBudgetReleases);
        CACHED_STORES.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug)]
struct Budget;

impl Budget {
    fn claim() -> Option<Self> {
        #[cfg(feature = "mmu-flow-profile")]
        profile::increment(Counter::HostMaterialPageBudgetClaimAttempts);
        CACHED_PAGES
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < PROCESS_PAGE_LIMIT).then_some(n + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for Budget {
    fn drop(&mut self) {
        #[cfg(feature = "mmu-flow-profile")]
        profile::increment(Counter::HostMaterialPageBudgetReleases);
        CACHED_PAGES.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug)]
struct Material {
    source: SharedPage,
    lease: BackingPageLease,
    _budget: Budget,
}

/// Moves between a VM and its runtime; never shared with another engine.
/// Holding a physical lease does not retain a window, View, Grant or seal.
#[derive(Debug, Default)]
pub(crate) struct HostMaterialCache {
    pages: BTreeMap<usize, Material>,
    stores: Vec<StoreBudget>,
    pending: bool,
}

impl HostMaterialCache {
    /// Bootstrap has captured every reusable lease and all current source
    /// bytes. Removing the previous directory frees only otherwise-unowned
    /// stale offsets; it does not release leases retained by the candidate.
    pub(crate) fn release_previous_directory(&mut self, captured_pages: usize) {
        // Fully captured directories cannot leave an uncaptured cached offset
        // blocking the common layout. Keep their original allocation/drop
        // order. Duplicate captures may conservatively skip this optimization;
        // store selection still validates every lease and update offset.
        if captured_pages >= self.pages.len() {
            return;
        }
        #[cfg(feature = "mmu-flow-profile")]
        let _detail = profile::cost_detail(
            Counter::HostMaterialCacheRetireCalls,
            Counter::HostMaterialCacheRetirePages,
            Counter::HostMaterialCacheRetireNs,
            self.pages.len(),
        );
        #[cfg(feature = "mmu-flow-profile")]
        {
            // Keep directory accounting over the whole bootstrap, even though
            // deletion now precedes stage. This also records failed prepares.
            profile::increment_by(
                Counter::HostMaterialCacheReplacedPages,
                self.pages.len() as u64,
            );
            profile::increment_by(
                Counter::HostMaterialDirectoryRemovedEntries,
                self.pages.len() as u64,
            );
        }
        self.discard();
    }

    pub(crate) fn discard(&mut self) {
        self.pages.clear();
        self.stores.clear();
        self.pending = false;
    }

    pub(crate) fn lookup(&self, source: &SharedPage) -> Option<BackingPageLease> {
        #[cfg(feature = "mmu-flow-profile")]
        let _detail = profile::cost_detail(
            Counter::HostMaterialCacheLookupCalls,
            Counter::HostMaterialCacheLookupPages,
            Counter::HostMaterialCacheLookupNs,
            1,
        );
        if self.pending {
            return None;
        }
        let found = self
            .pages
            .get(&(Arc::as_ptr(source) as usize))
            .filter(|entry| Arc::ptr_eq(&entry.source, source));
        #[cfg(feature = "mmu-flow-profile")]
        crate::core::mmu_flow_profile::increment(if found.is_some() {
            crate::core::mmu_flow_profile::Counter::HostMaterialCacheHits
        } else {
            crate::core::mmu_flow_profile::Counter::HostMaterialCacheMisses
        });
        found.map(|entry| entry.lease.clone_generation())
    }

    /// Stage only already imported, immutable pages of the current bootstrap.
    /// Dropping the old directory bounds material switching and releases its
    /// budget before admitting this generation. The candidate owns reused
    /// leases already, so this cannot invalidate a prepared mapping.
    pub(crate) fn stage(&mut self, memory: &GuestMemory, canonical: &CanonicalPageStore) {
        #[cfg(feature = "mmu-flow-profile")]
        let _detail = profile::cost_detail(
            Counter::HostMaterialCacheStageCalls,
            Counter::HostMaterialCacheStagePages,
            Counter::HostMaterialCacheStageNs,
            canonical.immutable_pages.len(),
        );
        #[cfg(feature = "mmu-flow-profile")]
        crate::core::mmu_flow_profile::increment_by(
            crate::core::mmu_flow_profile::Counter::HostMaterialCacheReplacedPages,
            self.pages.len() as u64,
        );
        #[cfg(feature = "mmu-flow-profile")]
        {
            profile::increment(Counter::HostMaterialDirectoryRebuilds);
            profile::increment_by(
                Counter::HostMaterialDirectoryRemovedEntries,
                self.pages.len() as u64,
            );
        }
        self.pages.clear();
        self.stores.clear();
        self.pending = true;
        let mut stores = BTreeSet::new();
        for &page in &canonical.immutable_pages {
            let Some(source) = memory.shared_page(page) else {
                continue;
            };
            let key = Arc::as_ptr(&source) as usize;
            if self.pages.contains_key(&key) {
                continue;
            }
            let lease = canonical
                .page_lease(page)
                .expect("immutable canonical page has a resident lease");
            let store_key = Arc::as_ptr(&lease.0.store) as usize;
            if !stores.contains(&store_key) {
                if stores.len() == ENGINE_STORE_LIMIT {
                    #[cfg(feature = "mmu-flow-profile")]
                    crate::core::mmu_flow_profile::increment(
                        crate::core::mmu_flow_profile::Counter::HostMaterialCacheBudgetSkips,
                    );
                    continue;
                }
                let Some(budget) = StoreBudget::claim() else {
                    #[cfg(feature = "mmu-flow-profile")]
                    crate::core::mmu_flow_profile::increment(
                        crate::core::mmu_flow_profile::Counter::HostMaterialCacheBudgetSkips,
                    );
                    continue;
                };
                stores.insert(store_key);
                self.stores.push(budget);
            }
            if self.pages.len() == ENGINE_PAGE_LIMIT {
                #[cfg(feature = "mmu-flow-profile")]
                crate::core::mmu_flow_profile::increment(
                    crate::core::mmu_flow_profile::Counter::HostMaterialCacheBudgetSkips,
                );
                break;
            }
            let Some(budget) = Budget::claim() else {
                #[cfg(feature = "mmu-flow-profile")]
                crate::core::mmu_flow_profile::increment(
                    crate::core::mmu_flow_profile::Counter::HostMaterialCacheBudgetSkips,
                );
                break;
            };
            let lease = lease.clone_generation();
            self.pages.insert(
                key,
                Material {
                    source,
                    lease,
                    _budget: budget,
                },
            );
            #[cfg(feature = "mmu-flow-profile")]
            profile::increment(Counter::HostMaterialDirectoryInsertedEntries);
        }
        #[cfg(feature = "mmu-flow-profile")]
        crate::core::mmu_flow_profile::increment_by(
            crate::core::mmu_flow_profile::Counter::HostMaterialCacheStagedPages,
            self.pages.len() as u64,
        );
    }

    /// Called only after terminal physical reclaim. Failure keeps the cache
    /// private and the VM unpoolable; reclaim can retry without double return.
    pub(crate) fn finish_close(&mut self) -> Result<(), String> {
        #[cfg(feature = "mmu-flow-profile")]
        let _detail = profile::cost_detail(
            Counter::HostMaterialCacheCloseCalls,
            Counter::HostMaterialCacheClosePages,
            Counter::HostMaterialCacheCloseNs,
            self.pages.len(),
        );
        for entry in self.pages.values() {
            let pages = entry
                .lease
                .0
                .store
                .pages
                .lock()
                .map_err(|_| "Host material cache page table poisoned")?;
            #[cfg(feature = "mmu-flow-profile")]
            {
                profile::increment(Counter::HostMaterialCacheCloseLockAcquisitions);
                profile::increment(Counter::HostMaterialCacheCloseCheckedPages);
            }
            let state = pages
                .get(&entry.lease.0.page_index)
                .ok_or("Host material cache lease was released")?;
            if !state.leased
                || state.quarantined
                || state.aliases != 0
                || state.generation != entry.lease.0.generation
            {
                return Err("Host material cache still mapped or invalid".into());
            }
        }
        self.pending = false;
        #[cfg(feature = "mmu-flow-profile")]
        crate::core::mmu_flow_profile::increment_by(
            crate::core::mmu_flow_profile::Counter::HostMaterialCacheReturnedPages,
            self.pages.len() as u64,
        );
        Ok(())
    }
}
