//! Stale capabilities are checked against a new View/epoch at the same VA.
use super::*;

fn active() -> (
    MemoryViewTable,
    GuestMemory,
    u32,
    u32,
    u32,
    WritePermit,
    u64,
) {
    let mut table = MemoryViewTable::new();
    table.configure(MemoryBackendConfig {
        backend_page_count: 16,
        alloc_base_page: 8,
        alloc_limit_page: 16,
        user_arena_base: 0x4000,
        slot_span: 0x4000,
        max_slots: 2,
    });
    let mut memory = GuestMemory::new_sparse(16 * MEMORY_PAGE_SIZE as usize);
    let view = table.create_slot_view(0).unwrap();
    let (span, _) = table.alloc_zero_span(2).unwrap();
    let page = table.span_backend_page(span).unwrap().0;
    memory
        .write_bytes(page * MEMORY_PAGE_SIZE, &[0x71; 8192])
        .unwrap();
    table
        .bind_global(0x4000, 2, span, 0, PAGE_R | PAGE_W)
        .unwrap();
    table
        .set_view_perm(view, 0x4000, 2, PAGE_U | PAGE_R | PAGE_W)
        .unwrap();
    table.publish_cold_backing(0, 7, view).unwrap();
    let permit = table.write_permit(view, page).unwrap();
    let revision = table.access_revision();
    (table, memory, view, span, page, permit, revision)
}

fn reject_stale(
    table: &mut MemoryViewTable,
    memory: &GuestMemory,
    old_view: u32,
    old_permit: &WritePermit,
    old_revision: u64,
) {
    let evidence = (
        table.runtime_dirty_pages.clone(),
        format!("{:?}", table.runtime_dirty_bitmaps),
        table.logical_dirty_page_count.clone(),
        format!("{:?}", table.backend_private_owners),
    );
    let dirty = memory.clone_dirty_words();
    assert!(table.resolve_view(old_view).is_none());
    assert!(
        table
            .translate_user(old_view, 0x4000, 4, AccessKind::Read)
            .is_err()
    );
    assert!(
        table
            .translate_user(old_view, 0x4000, 4, AccessKind::Write)
            .is_err()
    );
    assert!(
        table
            .set_view_perm(old_view, 0x4000, 1, PAGE_U | PAGE_R | PAGE_W)
            .is_err()
    );
    assert!(table.validate_write_permit(old_permit).is_err());
    assert!(
        table
            .record_write_evidence(old_permit, WriteIntent::Execution)
            .is_err()
    );
    assert!(
        table
            .record_write_evidence(old_permit, WriteIntent::BaselineInit)
            .is_err()
    );
    assert!(
        table
            .record_software_write_evidence_at_revision(old_permit, old_revision)
            .is_err()
    );
    // Invalid set_view_perm conservatively invalidates the revision, so compare
    // actual authority/evidence, not the intentionally advanced invalidation token.
    assert_eq!(
        (
            table.runtime_dirty_pages.clone(),
            format!("{:?}", table.runtime_dirty_bitmaps),
            table.logical_dirty_page_count.clone(),
            format!("{:?}", table.backend_private_owners)
        ),
        evidence
    );
    assert_eq!(memory.clone_dirty_words(), dirty);
}

#[test]
fn g5_p2_stale_view_cached_write_permit_and_revision_fail_after_restore() {
    let (mut table, mut memory, view, span, page, permit, revision) = active();
    table.retire_view_backing(view, &mut memory).unwrap();
    reject_stale(&mut table, &memory, view, &permit, revision);
    let fresh_view = table.create_slot_view(0).unwrap();
    #[cfg(feature = "e07-lifetime-retain")]
    {
        table.lifetime_archive(0, Some(fresh_view)).unwrap();
        let (fresh, _) = table.alloc_zero_span(2).unwrap();
        table
            .bind_global(0x4000, 2, fresh, 0, PAGE_R | PAGE_W)
            .unwrap();
        table
            .set_view_perm(fresh_view, 0x4000, 2, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        table.publish_cold_backing(0, 7, fresh_view).unwrap();
        assert!(table.zero_span(span, 0, 1).is_err());
        assert!(table.clone_span(span, 0, 1).is_err());
        assert!(table.drop_span(span).is_err());
        assert_eq!(
            memory.read_bytes(page * MEMORY_PAGE_SIZE, 8192).unwrap(),
            vec![0x71; 8192]
        );
    }
    #[cfg(feature = "e07-lifetime-reclaim")]
    {
        table.restore_retired_backing(0, 7, fresh_view).unwrap();
    }
    // Same VA is valid again, but the old execution capability remains dead.
    assert!(
        table
            .translate_user(fresh_view, 0x4000, 4, AccessKind::Write)
            .is_ok()
    );
    assert!(table.validate_write_permit(&permit).is_err());
    assert!(
        table
            .record_software_write_evidence_at_revision(&permit, revision)
            .is_err()
    );
    let backend = table.global_binding(0x4000).unwrap().backend_page;
    let mut substituted = permit;
    substituted.view_id = fresh_view;
    assert!(table.validate_write_permit(&substituted).is_err());
    let fresh_permit = table.write_permit(fresh_view, backend).unwrap();
    assert_ne!(fresh_permit.execution_epoch, permit.execution_epoch);
    table
        .record_write_evidence(&fresh_permit, WriteIntent::Execution)
        .unwrap();
    assert_eq!(
        table.dirty_page_snapshot_for_member(
            fresh_permit.private_owner.unwrap().backing_id,
            MemberIndex(0)
        ),
        Some(vec![backend])
    );
}

#[test]
fn g5_p2_old_span_handle_cannot_address_a_replaced_backing() {
    let (mut table, mut memory, view, span, page, permit, revision) = active();
    table.retire_view_backing(view, &mut memory).unwrap();
    table.replace_retired_backing(0).unwrap();
    let fresh_view = table.create_slot_view(0).unwrap();
    let (fresh_span, _) = table.alloc_zero_span(2).unwrap();
    assert_ne!(fresh_span, span);
    let fresh_page = table.span_backend_page(fresh_span).unwrap().0;
    table
        .bind_global(0x4000, 2, fresh_span, 0, PAGE_R | PAGE_W)
        .unwrap();
    table
        .set_view_perm(fresh_view, 0x4000, 2, PAGE_U | PAGE_R | PAGE_W)
        .unwrap();
    table.publish_cold_backing(0, 99, fresh_view).unwrap();
    let before = table.canonical_page_order(0).unwrap().to_vec();
    for request in 0..4 {
        let result = match request {
            0 => table.zero_span(span, 0, 1).map(|_| ()),
            1 => table.clone_span(span, 0, 1).map(|_| ()),
            2 => table.drop_span(span).map(|_| ()),
            _ => table.bind_global(0x8000, 1, span, 0, PAGE_R).map(|_| ()),
        };
        assert!(result.is_err());
    }
    assert!(table.validate_write_permit(&permit).is_err());
    assert!(
        table
            .record_software_write_evidence_at_revision(&permit, revision)
            .is_err()
    );
    assert!(
        table
            .translate_user(view, 0x4000, 4, AccessKind::Read)
            .is_err()
    );
    assert_eq!(table.canonical_page_order(0).unwrap(), before);
    #[cfg(feature = "e07-lifetime-retain")]
    {
        assert_ne!(fresh_page, page);
        assert_eq!(
            memory.read_bytes(page * MEMORY_PAGE_SIZE, 8192).unwrap(),
            vec![0x71; 8192]
        );
    }
    #[cfg(feature = "e07-lifetime-reclaim")]
    {
        assert_eq!(fresh_page, page);
        assert!(table.span(span).is_none());
    }
}
