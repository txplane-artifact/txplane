// P4 lifecycle checks with real pages/leases, both fixed backing policies.
use super::*;
use crate::core::backing_store::BackingState;
use crate::core::memory_view::{MemoryBackendConfig, MemoryViewTable};

const KEY: [u8; 32] = [0xA4; 32];

fn leased_after_reuse() -> (
    VMState,
    Arc<Mutex<HostBackingStore>>,
    crate::core::domain_load::BackingId,
) {
    let store = Arc::new(Mutex::new(HostBackingStore::new()));
    let mut state = VMState::new(0x10000);
    state.set_host_backing_store(store.clone());
    state.memory_views.configure(MemoryBackendConfig {
        backend_page_count: 16,
        alloc_base_page: 4,
        alloc_limit_page: 16,
        user_arena_base: 0x4000,
        slot_span: 0x4000,
        max_slots: 2,
    });
    let old = state.memory_views.create_slot_view(0).unwrap();
    let (span, _) = state.memory_views.alloc_zero_span(4).unwrap();
    state
        .memory_views
        .bind_global(0x4000, 4, span, 0, PAGE_R | PAGE_W)
        .unwrap();
    state
        .memory_views
        .set_view_perm(old, 0x4000, 4, PAGE_U | PAGE_R | PAGE_W)
        .unwrap();
    state
        .memory_views
        .publish_cold_backing_for_load_with_directory(0, 7, KEY, old, &four_member_directory())
        .unwrap();
    let (id, lease, pages) = {
        let mut arena = store.lock().unwrap();
        let id = arena
            .publish_with_pages(KEY, 4, (0..4).map(|i| Box::new([0x70 + i; 4096])).collect())
            .unwrap();
        arena.retire(id, &[]).unwrap();
        let lease = arena.lease(id).unwrap();
        (id, lease, arena.take_pages(id).unwrap())
    };
    for (i, page) in pages.into_iter().enumerate() {
        state.memory.adopt_page(4 + i as u32, page).unwrap();
    }
    state.memory_views.set_backing_store_lease(0, id, lease);
    state
        .memory_views
        .retire_view_backing(old, &mut state.memory)
        .unwrap();
    #[cfg(feature = "e07-lifetime-retain")]
    {
        state.memory_views.replace_retired_backing(0).unwrap();
        let new = state.memory_views.create_slot_view(0).unwrap();
        let (span, _) = state.memory_views.alloc_zero_span(4).unwrap();
        state
            .memory_views
            .bind_global(0x4000, 4, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        state
            .memory_views
            .set_view_perm(new, 0x4000, 4, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        state
            .memory_views
            .publish_cold_backing_for_load_with_directory(
                0,
                7,
                [0xB4; 32],
                new,
                &four_member_directory(),
            )
            .unwrap();
        assert_eq!(state.memory_views.lifetime_history_leases().len(), 1);
    }
    #[cfg(feature = "e07-lifetime-reclaim")]
    {
        let new = state.memory_views.create_slot_view(0).unwrap();
        state
            .memory_views
            .restore_retired_backing_for_load(0, KEY, new)
            .unwrap();
    }
    state.execution_profile = Some(crate::core::module_runtime::AdmittedExecutionProfile {
        requires_canonical_dispatcher: false,
        suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
        observe_limit: 20,
        observe_cost: Default::default(),
    });
    assert_eq!(state.memory.load_word(0x4000).unwrap(), 0x70707070);
    assert_eq!(
        state.memory_views.retired_resident_bytes(),
        if cfg!(feature = "e07-lifetime-retain") {
            4 * 4096
        } else {
            0
        }
    );
    (state, store, id)
}

fn term(class: VmExitClass) -> TransactionTerminationV1 {
    TransactionTerminationV1 {
        class,
        cause: 0,
        status: 0,
        material_bytes: 0,
        receipt: [0; 32],
        gas_spent: 1,
        reclaim_permitted: false,
    }
}

#[test]
fn g5_p4_all_terminal_classes_settle_lease_and_destroy_private_state() {
    for class in [
        VmExitClass::Completed,
        VmExitClass::UserError,
        VmExitClass::OutOfGas,
        VmExitClass::KernelFault,
        VmExitClass::HostServiceError,
        VmExitClass::HostFault,
        VmExitClass::HostResourceFailure,
    ] {
        let (mut state, store, id) = leased_after_reuse();
        state.termination = Some(term(class));
        assert_eq!(
            state.termination_is_committable(),
            class == VmExitClass::Completed
        );
        state.reclaim().unwrap();
        assert_eq!(state.memory_views.retired_resident_bytes(), 0);
        assert_eq!(
            state.memory.read_bytes(0x4000, 4 * 4096).unwrap(),
            vec![0; 4 * 4096]
        );
        assert!(state.memory_views.retired_backing_owners().is_empty());
        #[cfg(feature = "e07-lifetime-retain")]
        assert!(state.memory_views.lifetime_history_leases().is_empty());
        let arena = store.lock().unwrap();
        assert!(!arena.has_any_lease());
        if class == VmExitClass::Completed {
            // Only the final backing of the actually used Slot is admitted.
            // Archived history must not increase the Factory cache budget.
            assert_eq!(arena.resident_page_count(), 4);
            #[cfg(feature = "e07-lifetime-retain")]
            {
                assert_eq!(arena.state(id), Some(BackingState::Evicted));
                assert!(arena.lookup_retired_by_key(KEY).is_none());
                assert!(arena.lookup_retired_by_key([0xB4;32]).is_some());
            }
            #[cfg(feature = "e07-lifetime-reclaim")]
            {
                assert_eq!(arena.state(id), Some(BackingState::RetiredResident));
                assert_eq!(arena.lookup_retired_by_key(KEY),Some(id));
            }
        } else {
            assert_eq!(arena.state(id), Some(BackingState::Quarantined));
            assert_eq!(arena.resident_page_count(), 0);
        }
        drop(arena);
        state.release_reclaimed_session().unwrap();
    }
}

#[test]
fn g5_p4_reclaim_begin_finish_and_finish_guard_retry_do_not_replay_history_disposition() {
    for class in [VmExitClass::Completed, VmExitClass::HostResourceFailure] {
        let (mut state, store, id) = leased_after_reuse();
        let authority = ReclaimAuthority::new();
        let nonce = 0xA477;
        let probe = Rc::new(RefCell::new(ReclaimProbe {
            phase: ReclaimTestPhase::Terminated,
            fail_begin_once: true,
            fail_finish_once: true,
            begin_calls: 0,
            finish_calls: 0,
        }));
        state.reclaim_permit = Some(authority.issue(nonce));
        state.ledger = Some(Box::new(InjectedReclaimLedger {
            probe: probe.clone(),
            permit_nonce: nonce,
            reclaim_authority: authority,
        }));
        state.termination = Some(term(class));
        let before = format!("{:?}", state.memory_views);
        assert!(state.reclaim().unwrap_err().contains("begin failure"));
        assert_eq!(format!("{:?}", state.memory_views), before);
        assert!(store.lock().unwrap().has_any_lease());
        assert!(state.release_reclaimed_session().is_err());
        let hooks = Cell::new(0);
        let error = state
            .reclaim_with_finish_guard(
                || hooks.set(hooks.get() + 1),
                || Err("P4 finish guard".into()),
            )
            .unwrap_err();
        assert_eq!(error, "P4 finish guard");
        assert_eq!(hooks.get(), 1);
        assert!(!store.lock().unwrap().has_any_lease());
        let disposition = store.lock().unwrap().state(id);
        assert!(state.reclaim().unwrap_err().contains("finish failure"));
        assert_eq!(store.lock().unwrap().state(id), disposition);
        assert!(state.reclaim_permit.is_some());
        assert!(state.release_reclaimed_session().is_err());
        state
            .reclaim_with_finish_guard(|| panic!("physical hook replayed"), || Ok(()))
            .unwrap();
        assert_eq!(store.lock().unwrap().state(id), disposition);
        assert_eq!(
            (probe.borrow().begin_calls, probe.borrow().finish_calls),
            (2, 2)
        );
        assert!(state.reclaim_permit.is_none());
        state.release_reclaimed_session().unwrap();
        // A new publication in the very same table cannot inherit the old View.
        let view = state.memory_views.create_slot_view(0).unwrap();
        let (span, _) = state.memory_views.alloc_zero_span(1).unwrap();
        state
            .memory_views
            .bind_global(0x4000, 1, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        state
            .memory_views
            .set_view_perm(view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        state
            .memory_views
            .publish_cold_backing(0, 99, view)
            .unwrap();
        assert!(state.memory_views.resolve_view(view).is_some());
        state.reclaim().unwrap();
    }
}

#[test]
fn g5_p4_identical_allocator_pressure_preserves_retain_and_reclaims_only_eligible_pages() {
    let mut table = MemoryViewTable::new();
    table.configure(MemoryBackendConfig {
        backend_page_count: 16,
        alloc_base_page: 8,
        alloc_limit_page: 16,
        user_arena_base: 0x4000,
        slot_span: 0x4000,
        max_slots: 2,
    });
    let mut memory = GuestMemory::new_sparse(16 * 4096);
    let old = table.create_slot_view(0).unwrap();
    let (span, _) = table.alloc_zero_span(2).unwrap();
    let page = table.span_backend_page(span).unwrap().0;
    table
        .bind_global(0x4000, 2, span, 0, PAGE_R | PAGE_W)
        .unwrap();
    table
        .set_view_perm(old, 0x4000, 2, PAGE_U | PAGE_R | PAGE_W)
        .unwrap();
    table.publish_cold_backing(0, 7, old).unwrap();
    memory.write_bytes(page * 4096, &vec![0xA4; 8192]).unwrap();
    table.retire_view_backing(old, &mut memory).unwrap();
    table.set_eviction_watermarks(1, 0).unwrap();
    #[cfg(feature = "e07-lifetime-retain")]
    {
        assert!(table.needs_eviction().is_none());
        assert!(table.evict_retired_backing(0).is_err());
        assert!(table.alloc_zero_span(7).is_err());
        table.replace_retired_backing(0).unwrap();
        assert!(table.alloc_zero_span(7).is_err());
        assert_eq!(
            memory.read_bytes(page * 4096, 8192).unwrap(),
            vec![0xA4; 8192]
        );
        let (other, _) = table.alloc_zero_span(6).unwrap();
        assert_ne!(table.span_backend_page(other).unwrap().0, page);
        assert_eq!(table.retired_resident_bytes(), 8192);
        assert!(table.alloc_zero_span(1).is_err());
    }
    #[cfg(feature = "e07-lifetime-reclaim")]
    {
        assert!(table.needs_eviction().is_some());
        let (large, _) = table.alloc_zero_span(7).unwrap();
        assert_eq!(table.span_backend_page(large), Some((8, 7)));
        assert!(table.span(span).is_none());
        assert_eq!(table.retired_resident_bytes(), 0);
    }
    table.reclaim_all();
    assert_eq!(table.retired_resident_bytes(), 0);
    assert!(table.retired_backing_owners().is_empty());
    assert!(table.alloc_zero_span(8).is_ok());
}

#[test]
fn g5_p4_retired_watermark_tracks_restore_replace_and_eviction_once() {
    fn publish(table: &mut MemoryViewTable) -> u32 {
        let view = table.create_slot_view(0).unwrap();
        let (span, _) = table.alloc_zero_span(2).unwrap();
        table
            .bind_global(0x4000, 2, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .set_view_perm(view, 0x4000, 2, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table.publish_cold_backing(0, 7, view).unwrap();
        view
    }
    let mut table = MemoryViewTable::new();
    table.configure(MemoryBackendConfig {
        backend_page_count: 16,
        alloc_base_page: 8,
        alloc_limit_page: 16,
        user_arena_base: 0x4000,
        slot_span: 0x4000,
        max_slots: 2,
    });
    let mut memory = GuestMemory::new_sparse(16 * 4096);
    let view = publish(&mut table);
    table.retire_view_backing(view, &mut memory).unwrap();
    assert_eq!(table.retired_resident_bytes(), 8192);
    #[cfg(feature = "e07-lifetime-reclaim")]
    {
        for _ in 0..16 {
            let new = table.create_slot_view(0).unwrap();
            table.restore_retired_backing(0, 7, new).unwrap();
            assert_eq!(table.retired_resident_bytes(), 0);
            table.retire_view_backing(new, &mut memory).unwrap();
            assert_eq!(table.retired_resident_bytes(), 8192);
        }
        table.evict_retired_backing(0).unwrap();
        assert_eq!(table.retired_resident_bytes(), 0);
        table.replace_retired_backing(0).unwrap();
        assert_eq!(table.retired_resident_bytes(), 0);
        let new = publish(&mut table);
        table.retire_view_backing(new, &mut memory).unwrap();
        table.replace_retired_backing(0).unwrap();
        assert_eq!(table.retired_resident_bytes(), 0);
    }
    #[cfg(feature = "e07-lifetime-retain")]
    for i in 1..4 {
        table.replace_retired_backing(0).unwrap();
        assert_eq!(table.retired_resident_bytes(), i * 8192);
        let new = publish(&mut table);
        table.retire_view_backing(new, &mut memory).unwrap();
        assert_eq!(table.retired_resident_bytes(), (i + 1) * 8192);
    }
    table.reclaim_all();
    assert_eq!(table.retired_resident_bytes(), 0);
}
