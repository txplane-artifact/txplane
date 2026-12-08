//! P2: production DomainLoad/MemoryTransaction preparation, not metadata-only mocks.
use super::*;
use crate::core::backing_store::BACKING_PAGE_SIZE;
use crate::core::ecall::map_image_tests::{g5_p2_replacement_load, multi_member_load_fixture};
use crate::core::test_support::{TxPlaneExecutionObserver, TxPlaneTestController};
use crate::core::vm_state::VMState;

const SLOT: u32 = 2;

struct Fixture {
    state: VMState,
    load: u32,
    replacement_load: u32,
    pages: Vec<u32>,
    store: Arc<Mutex<HostBackingStore>>,
    lease: Option<TransactionLease>,
}

fn fixture(leased: bool) -> Fixture {
    let (mut state, load, canonical, _, _) = multi_member_load_fixture();
    let replacement_load = g5_p2_replacement_load(&mut state, load, canonical);
    let mut sparse = GuestMemory::new_sparse(state.memory.logical_len());
    for page in 0..(state.memory.logical_len() / 4096) as u32 {
        if let Some(shared) = state.memory.shared_page(page) {
            sparse.adopt_shared_page(page, shared).unwrap();
        } else {
            sparse
                .adopt_page(page, state.memory.copy_page(page))
                .unwrap();
        }
    }
    sparse.overwrite_dirty_words(state.memory.clone_dirty_words());
    state.memory = sparse;
    let mut tx = MemoryTransaction::begin_with_images(&state.memory_views, &state.domain_images);
    let view = tx.create_view(SLOT, load).unwrap();
    tx.activate_created_view(view, SLOT, load, false).unwrap();
    tx.commit(&mut state.memory_views, &mut state.memory)
        .unwrap();
    let pages = state
        .memory_views
        .canonical_page_order(SLOT)
        .unwrap()
        .to_vec();
    for (index, page) in pages.iter().enumerate() {
        state
            .memory
            .write_bytes(page * MEMORY_PAGE_SIZE, &vec![0x60 + index as u8; 4096])
            .unwrap();
    }
    let store = Arc::new(Mutex::new(HostBackingStore::new()));
    state.set_host_backing_store(store.clone());
    let lease = if leased {
        let key = state.memory_views.backing_load_identity(SLOT).unwrap().0;
        let member_count = state.memory_views.backing_identity(SLOT).unwrap().2 as u32;
        let bytes = pages
            .iter()
            .map(|p| state.memory.release_page(*p).unwrap())
            .collect();
        let mut arena = store.lock().unwrap();
        let id = arena.publish_with_pages(key, member_count, bytes).unwrap();
        arena.retire(id, &[]).unwrap();
        let lease = arena.lease(id).unwrap();
        for (page, bytes) in pages.iter().zip(arena.take_pages(id).unwrap()) {
            state.memory.adopt_page(*page, bytes).unwrap();
        }
        state.memory_views.set_backing_store_lease(SLOT, id, lease);
        Some(lease)
    } else {
        None
    };
    let mut tx = MemoryTransaction::begin_with_images(&state.memory_views, &state.domain_images);
    tx.retire_backing(view).unwrap();
    tx.commit(&mut state.memory_views, &mut state.memory)
        .unwrap();
    assert!(state.memory_views.lifetime_is_pinned(SLOT));
    Fixture {
        state,
        load,
        replacement_load,
        pages,
        store,
        lease,
    }
}

fn snapshot(f: &Fixture) -> (String, Vec<u8>, Vec<u64>, String, Vec<usize>) {
    (
        format!("{:?}", f.state.memory_views),
        f.state
            .memory
            .read_bytes(0, f.state.memory.logical_len())
            .unwrap(),
        f.state.memory.clone_dirty_words(),
        format!("{:?}", f.store.lock().unwrap()),
        f.pages
            .iter()
            .map(|p| f.state.memory.sparse_page_ptr(*p).unwrap() as usize)
            .collect(),
    )
}

fn candidate<'a>(
    tables: &MemoryViewTable,
    images: &'a DomainImageCache,
    load: u32,
    store: Arc<Mutex<HostBackingStore>>,
    leased: bool,
    replace: bool,
) -> (MemoryTransaction<'a>, u32) {
    let mut tx =
        MemoryTransaction::begin_with_images(tables, images).with_host_backing_store(Some(store));
    if replace {
        tx.replace_backing(SLOT).unwrap();
    }
    let view = tx.create_view(SLOT, load).unwrap();
    tx.activate_created_view(view, SLOT, load, !replace)
        .unwrap();
    assert_eq!(
        tx.tables.lifetime_history_leases().len(),
        usize::from(leased)
    );
    assert!(tx.tables.backing_execution_epoch(SLOT) > tables.current_execution_epoch());
    (tx, view)
}

fn unchanged(f: &Fixture, before: &(String, Vec<u8>, Vec<u64>, String, Vec<usize>)) {
    assert_eq!(&snapshot(f), before);
    if let Some(lease) = f.lease {
        assert_eq!(
            f.state.memory_views.backing_store_lease(SLOT).unwrap().1,
            lease
        );
        assert!(f.store.lock().unwrap().has_any_lease());
    }
}

fn retry_and_reclaim(f: &mut Fixture, replace: bool) {
    // Rebuild from the original published state; no failed candidate is reused.
    let (tx, view) = candidate(
        &f.state.memory_views,
        &f.state.domain_images,
        if replace { f.replacement_load } else { f.load },
        f.store.clone(),
        f.lease.is_some(),
        replace,
    );
    tx.commit(&mut f.state.memory_views, &mut f.state.memory)
        .unwrap();
    assert!(f.state.memory_views.resolve_view(view).is_some());
    let current = f.state.memory_views.canonical_page_order(SLOT).unwrap();
    assert!(current.iter().all(|p| !f.pages.contains(p)));
    for (index, page) in f.pages.iter().enumerate() {
        assert_eq!(
            f.state
                .memory
                .read_bytes(page * MEMORY_PAGE_SIZE, 4096)
                .unwrap(),
            vec![0x60 + index as u8; BACKING_PAGE_SIZE]
        );
    }
    // No terminal success material: the real VM failure disposition quarantines history leases.
    f.state.reclaim().unwrap();
    assert!(!f.store.lock().unwrap().has_any_lease());
    assert_eq!(f.store.lock().unwrap().resident_page_count(), 0);
}

#[test]
fn g5_p2_archive_then_allocation_failure_is_atomic_for_restore_and_replace() {
    for leased in [false, true] {
        for replace in [false, true] {
            let mut f = fixture(leased);
            let before = snapshot(&f);
            let mut tx =
                MemoryTransaction::begin_with_images(&f.state.memory_views, &f.state.domain_images);
            if replace {
                tx.replace_backing(SLOT).unwrap();
            }
            let load = if replace { f.replacement_load } else { f.load };
            let view = tx.create_view(SLOT, load).unwrap();
            // Exhaust the real allocator after archive; pinned pages cannot become victims.
            while tx.tables.alloc_zero_span(1).is_ok() {}
            assert_eq!(
                tx.activate_created_view(view, SLOT, load, !replace),
                Err(HCALL_RESOURCE_EXHAUSTED)
            );
            assert!(tx.tables.backing_load_identity(SLOT).is_none());
            drop(tx);
            unchanged(&f, &before);
            retry_and_reclaim(&mut f, replace);
        }
    }
}

#[test]
fn g5_p2_late_page_preparation_failure_discards_archive_and_scratch_bytes() {
    for leased in [false, true] {
        for replace in [false, true] {
            let mut f = fixture(leased);
            let before = snapshot(&f);
            let (tx, _) = candidate(
                &f.state.memory_views,
                &f.state.domain_images,
                if replace { f.replacement_load } else { f.load },
                f.store.clone(),
                f.lease.is_some(),
                replace,
            );
            let mut staged_count = 0;
            let mut scratch = GuestMemory::new_sparse(f.state.memory.logical_len());
            scratch.overwrite_dirty_words(f.state.memory.clone_dirty_words());
            let result = tx.prepare_memory_state(
                &f.state.memory_views,
                scratch,
                |page| f.state.memory.writable_range(page * MEMORY_PAGE_SIZE, 4096),
                |staged, page| {
                    if staged_count == 3 {
                        return Err("G5 P2 injected late page preparation".into());
                    }
                    staged_count += 1;
                    if let Some(shared) = f.state.memory.shared_page(page) {
                        staged.adopt_shared_page(page, shared)
                    } else {
                        staged.adopt_page(page, f.state.memory.copy_page(page))
                    }
                },
            );
            assert!(
                result
                    .unwrap_err()
                    .contains("injected late page preparation")
            );
            assert_eq!(staged_count, 3);
            unchanged(&f, &before);
            retry_and_reclaim(&mut f, replace);
        }
    }
}

#[test]
fn g5_p2_before_publish_fault_preserves_old_bytes_dirty_evidence_and_lease() {
    for leased in [false, true] {
        for replace in [false, true] {
            let mut f = fixture(leased);
            let before = snapshot(&f);
            let observer = TxPlaneExecutionObserver::new();
            let controller = TxPlaneTestController::new();
            controller.arm_fault(TxPlaneFaultPoint::MemoryBeforePublish);
            let (mut tx, _) = candidate(
                &f.state.memory_views,
                &f.state.domain_images,
                if replace { f.replacement_load } else { f.load },
                f.store.clone(),
                f.lease.is_some(),
                replace,
            );
            tx.attach_test_support(TxPlaneTestContext::new(
                27,
                observer.clone(),
                controller.clone(),
            ));
            let error = tx
                .commit(&mut f.state.memory_views, &mut f.state.memory)
                .unwrap_err();
            assert!(error.contains("injected failure before memory transaction publish"));
            assert_eq!(
                controller.fault_hits(TxPlaneFaultPoint::MemoryBeforePublish),
                1
            );
            assert!(
                !observer
                    .snapshot()
                    .iter()
                    .any(|e| e.kind == TxPlaneObservationKind::MemoryPublished)
            );
            unchanged(&f, &before);
            retry_and_reclaim(&mut f, replace);
        }
    }
}

#[test]
fn g5_p2_dropping_fully_prepared_candidate_does_not_settle_the_live_old_lease() {
    for replace in [false, true] {
        let mut f = fixture(true);
        let before = snapshot(&f);
        let (tx, _) = candidate(
            &f.state.memory_views,
            &f.state.domain_images,
            if replace { f.replacement_load } else { f.load },
            f.store.clone(),
            f.lease.is_some(),
            replace,
        );
        let mut scratch = GuestMemory::new_sparse(f.state.memory.logical_len());
        scratch.overwrite_dirty_words(f.state.memory.clone_dirty_words());
        let prepared = tx
            .prepare_memory_state(
                &f.state.memory_views,
                scratch,
                |page| f.state.memory.writable_range(page * MEMORY_PAGE_SIZE, 4096),
                |staged, page| {
                    if let Some(shared) = f.state.memory.shared_page(page) {
                        staged.adopt_shared_page(page, shared)
                    } else {
                        staged.adopt_page(page, f.state.memory.copy_page(page))
                    }
                },
            )
            .unwrap();
        assert!(!prepared.written.is_empty());
        drop(prepared);
        unchanged(&f, &before);
        retry_and_reclaim(&mut f, replace);
    }
}

#[test]
fn g5_p2_wrong_load_restore_rejects_before_archiving_old_owner() {
    for leased in [false, true] {
        let mut f = fixture(leased);
        let before = snapshot(&f);
        let mut tx =
            MemoryTransaction::begin_with_images(&f.state.memory_views, &f.state.domain_images);
        let view = tx.create_view(SLOT, f.replacement_load).unwrap();
        assert_eq!(
            tx.activate_created_view(view, SLOT, f.replacement_load, true),
            Err(HCALL_CONFLICT)
        );
        assert_eq!(
            tx.tables.backing_load_identity(SLOT),
            f.state.memory_views.backing_load_identity(SLOT)
        );
        assert!(tx.tables.lifetime_history_leases().is_empty());
        drop(tx);
        unchanged(&f, &before);
        retry_and_reclaim(&mut f, false);
    }
}
