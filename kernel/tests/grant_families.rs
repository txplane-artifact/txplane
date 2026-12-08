//! Included in grant's unit-test module; exercises production transition code.
use super::*;
use crate::object_table::DEMO_OBJECT_TYPE_BYTES;

fn set_test_view(view: u32) {
    TEST_VIEW.set(view);
}

#[test]
fn indexed_lookup_preserves_lowest_id_and_independent_family_after_close() {
    let (object, owner) = fixture();
    let first = mint_root_argument_root(object, GRANT_READ).unwrap();
    let second = mint_root_argument_root(object, GRANT_READ).unwrap();
    assert_eq!(lookup_root_argument_by_object_id(object), Some(first));
    mark_status(first, GRANT_STATUS_SUSPENDED).unwrap();
    assert_eq!(lookup_root_argument_by_object_id(object), Some(second));
    mark_status(first, GRANT_STATUS_ACTIVE).unwrap();
    assert_eq!(lookup_root_argument_by_object_id(object), Some(first));
    authority::close(first, |k, s, o| views::changed(k, s, o));
    assert_eq!(lookup_root_argument_by_object_id(object), Some(second));
    assert_eq!(lookup_by_object_id(0, object), Some(owner));
    assert_eq!(lookup_by_object_id(1, object), None);
}

#[test]
fn interval_update_keeps_projection_membership_and_resume_revision() {
    let (_, owner) = fixture();
    let index = find_proj(owner, 1).unwrap();
    let before = read_proj_row(index);
    let revision = PROJECTION_REVISION.get();
    let available = projections::available();
    set_projection_epoch(index, EPOCH_NONE);
    assert_eq!(
        read_proj_row(index),
        Projection {
            epoch_id: EPOCH_NONE,
            ..before
        }
    );
    assert_eq!(find_proj(owner, 1), Some(index));
    assert_eq!(projections::available(), available);
    assert_eq!(PROJECTION_REVISION.get(), revision);
    restore_bound_write_intervals(1, 1, FRAME_ID_ROOT).unwrap();
    assert_ne!(read_proj_row(index).epoch_id, EPOCH_NONE);
    assert_eq!(PROJECTION_REVISION.get(), revision);
}

#[test]
fn prepared_projection_insert_remove_preserves_all_axes_and_reuses_holes() {
    object_table::reset_for_test();
    for (i, (grant, object, pid)) in [(0, 0, 1), (0, 0, 2), (1, 0, 1), (2, 1, 1)].into_iter().enumerate() {
        assert_eq!(alloc_proj(), Some(i));
        insert_proj_row(
            i,
            Projection {
                grant_id: grant,
                object_id: object,
                view_id: 100 + pid,
                va: 0x1000 * (object + 1),
                page_count: 1,
                mapping_rights: GRANT_READ,
                epoch_id: EPOCH_NONE,
            },
            pid,
        );
    }
    assert_eq!(projections::grant(0).collect::<Vec<_>>(), vec![1, 0]);
    assert_eq!(projections::object(0).collect::<Vec<_>>(), vec![2, 1, 0]);
    assert_eq!(projections::for_slot(1).collect::<Vec<_>>(), vec![3, 2, 0]);
    let revision = PROJECTION_REVISION.get();
    remove_proj_row(1, read_proj_row(1));
    assert_eq!(PROJECTION_REVISION.get()[2], revision[2] + 1);
    assert_eq!(PROJECTION_REVISION.get()[1], revision[1]);
    assert_eq!(projections::grant(0).collect::<Vec<_>>(), vec![0]);
    assert_eq!(projections::object(0).collect::<Vec<_>>(), vec![2, 0]);
    assert_eq!(projections::for_slot(2).count(), 0);
    assert_eq!(alloc_proj(), Some(1));
    let fresh = Projection {
        grant_id: 3,
        object_id: 2,
        view_id: 202,
        va: 0x3000,
        page_count: 1,
        mapping_rights: GRANT_READ,
        epoch_id: EPOCH_NONE,
    };
    insert_proj_row(1, fresh, 2);
    assert_eq!(projections::for_slot(2).collect::<Vec<_>>(), vec![1]);
    for index in [2, 0, 3, 1] {
        remove_proj_row(index, read_proj_row(index));
    }
    assert_eq!(projections::available(), MAX_PROJECTIONS);
    for id in 0..4 {
        assert_eq!(projections::grant(id).count(), 0);
    }
    for object in 0..3 {
        assert_eq!(projections::object(object).count(), 0);
    }
    for pid in 1..3 {
        assert_eq!(projections::for_slot(pid).count(), 0);
    }
    for expected in [1, 3, 0, 2] {
        assert_eq!(alloc_proj(), Some(expected));
        insert_proj_row(expected, fresh, 2);
    }
    assert_eq!(projections::available(), MAX_PROJECTIONS - 4);
}

#[test]
fn fresh_create_publishes_one_projection_and_one_write_interval() {
    object_table::reset_for_test();
    converge_grant_view().unwrap();
    views::bind(31, 131, 0, 64);
    let memory = TEST_MEMORY_WRITES.get().0;
    let epochs = crate::write_epoch::count();
    let created =
        object_table::create_object_in_kcall(DEMO_OBJECT_TYPE_BYTES, 16, FRAME_ID_ROOT, 1, false, None).unwrap();
    let (object, grant) = (created.word1, created.word0);
    assert_eq!(
        views::first_dirty(1),
        None,
        "already installed CREATE does not notify itself"
    );
    assert_eq!(
        views::first_dirty(31),
        Some(object),
        "suspended same-domain views still converge"
    );
    assert_eq!(created, encode_view(grant).unwrap());
    assert_eq!(TEST_MEMORY_WRITES.get().0, memory + 1);
    assert_eq!(crate::write_epoch::count(), epochs + 1);
    let index = find_proj(grant, 1).unwrap();
    let p = read_proj_row(index);
    assert_eq!(p.object_id, object);
    assert_eq!(p.mapping_rights, GRANT_READ | GRANT_WRITE);
    assert_eq!(p.va, object_table::get(object).unwrap().arena.base);
    assert_eq!(p.page_count, 1);
    assert_eq!(projections::slot(index), 1);
    // A caller that asks again sees the already-published result, not another
    // mapping or an append-only provenance row.
    publish_grant_projection(grant).unwrap();
    assert_eq!(TEST_MEMORY_WRITES.get().0, memory + 1);
    assert_eq!(crate::write_epoch::count(), epochs + 1);
}

#[test]
fn fresh_create_epoch_capacity_is_admitted_before_object_or_memory_publication() {
    object_table::reset_for_test();
    converge_grant_view().unwrap();
    for _ in 0..crate::write_epoch::MAX_WRITE_EPOCHS {
        crate::write_epoch::open(0, 0, FRAME_ID_ROOT).unwrap();
    }
    let memory = TEST_MEMORY_WRITES.get();
    assert_eq!(
        object_table::create_object_in_kcall(DEMO_OBJECT_TYPE_BYTES, 16, FRAME_ID_ROOT, 1, false, None,),
        Err(object_table::ObjectLifeError::GrantsFull)
    );
    assert_eq!(object_table::count(), 0);
    assert_eq!(grant_count(), 0);
    assert_eq!(TEST_MEMORY_WRITES.get(), memory);
    assert_eq!(projections::available(), MAX_PROJECTIONS);
}

#[test]
fn independent_suspended_logical_write_blocks_even_when_mapping_is_read_only() {
    let (object, owner) = fixture();
    let independent = mint_root_with_mapping(object, 3, 1, GRANT_SUBJECT_FRAME, 0, false).unwrap();
    mark_status(independent, GRANT_STATUS_SUSPENDED).unwrap();
    assert_eq!(authority::rights(GRANT_SUBJECT_FRAME, 0, object, None), 0);
    assert!(authority::transfer_conflict(owner, object, 2, 3, 1));
    attenuate_service_frame_grant(independent, 1, false).unwrap();
    assert!(!authority::transfer_conflict(owner, object, 2, 3, 1));
    assert!(authority::transfer_conflict(owner, object, 2, 3, 3));
}

#[test]
fn successor_capacity_refusal_preserves_old_family_and_ownership() {
    let (object, owner) = fixture();
    let other = object_table::seed_imported_rw_for_test(16);
    while grant_count() < MAX_GRANTS as u32 {
        mint_root_argument_root(other, 1).unwrap();
    }
    let before = object_table::get(object).unwrap();
    assert_eq!(
        transfer_object(owner, RECIPIENT_CONTRACT, &3u32.to_le_bytes()),
        Err(GrantError::TooMany)
    );
    assert_eq!(record(owner).unwrap().status, GRANT_STATUS_ACTIVE);
    assert_eq!(object_table::get(object).unwrap(), before);
    assert!(find_proj(owner, 1).is_some());
}

#[test]
fn pressure_reclaims_only_inactive_records_and_rebinds_before_resume() {
    object_table::reset_for_test();
    let mut roots = Vec::new();
    for i in 0..64 {
        let object = object_table::seed_imported_rw_for_test(16);
        let owner = first_active_grant(object).unwrap();
        revoke_for_test(owner);
        roots.push(mint_root_argument_root(object, if i < 32 { 3 } else { 1 }).unwrap());
    }
    converge_grant_view().unwrap();
    for (i, &g) in roots.iter().enumerate() {
        tests::stage_one(
            g,
            if i < 32 { 3 } else { 1 },
            if i < 32 {
                OBJECT_POLICY_READ_WRITE
            } else {
                OBJECT_POLICY_READ_ONLY
            },
            (i * 24) as u32,
        )
        .unwrap();
    }
    enter(1, 2, 1);
    let children: Vec<_> = (128..192).collect();
    assert_eq!(projections::available(), 0);
    discard_staged();
    for (i, &g) in children.iter().enumerate() {
        tests::stage_one(
            g,
            if i < 32 { 3 } else { 1 },
            if i < 32 {
                OBJECT_POLICY_READ_WRITE
            } else {
                OBJECT_POLICY_READ_ONLY
            },
            (i * 24) as u32,
        )
        .unwrap();
    }
    enter(2, 3, 1);
    assert_eq!(grant_count(), 256);
    assert_eq!(projections::available(), 0);
    assert!(roots[..32].iter().all(|&g| find_proj(g, 1).is_none()));
    assert!(views::needs_rebind(1, 0));
    resume(3, 2);
    resume(2, 1);
    assert!(current_view_is_converged());
    assert!(!views::needs_rebind(1, 0));
    assert_eq!(views::first_dirty(1), None);
    for (i, g) in roots.into_iter().enumerate() {
        assert_eq!(read_proj(g).mapping_rights, if i < 32 { 3 } else { 1 });
    }
}

#[test]
fn no_revoked_loan_can_redelegate_under_effect_or_lineage() {
    for level in [TRACE_LEVEL_EFFECT, kernel_abi::gate::TRACE_LEVEL_LINEAGE] {
        let (object, owner) = fixture();
        TEST_TRACE_LEVEL.set(level);
        tests::stage_one(owner, 1, OBJECT_POLICY_READ_ONLY, 0).unwrap();
        enter(1, 2, 2);
        let loan = grant_count() - 1;
        discard_staged();
        enter(2, 3, 1);
        transfer_object(owner, RECIPIENT_ADDRESS, &[7; 32]).unwrap();
        resume(3, 2);
        assert_eq!(
            tests::stage_one(loan, 1, OBJECT_POLICY_READ_ONLY, 0),
            Err(GrantError::NotActive)
        );
        assert_eq!(record(loan).unwrap().status, kernel_abi::gate::GRANT_STATUS_REVOKED);
        assert_eq!(
            authority::rights(GRANT_SUBJECT_FRAME, current_frame_id(), object, None),
            0
        );
    }
}

#[test]
fn ownership_round_trip_does_not_resurrect_old_family_or_slot_identity() {
    let (object, owner) = fixture();
    tests::stage_one(owner, 1, OBJECT_POLICY_READ_ONLY, 0).unwrap();
    let first_frame = enter(1, 2, 2);
    let loan = grant_count() - 1;
    discard_staged();
    enter(2, 3, 1);
    transfer_object(owner, RECIPIENT_CONTRACT, &3u32.to_le_bytes()).unwrap();
    resume(3, 2);
    resume(2, 1);
    discard_staged();
    let new_frame = enter(1, 2, 3);
    assert_ne!(first_frame, new_frame);
    let successor = lookup_by_object_id(2, object).unwrap();
    transfer_object(successor, RECIPIENT_CONTRACT, &1u32.to_le_bytes()).unwrap();
    resume(2, 1);
    let returned = lookup_by_object_id(0, object).unwrap();
    assert_ne!(authority::family(returned), authority::family(owner));
    assert_eq!(record(loan).unwrap().status, kernel_abi::gate::GRANT_STATUS_REVOKED);
    assert_eq!(record(owner).unwrap().status, GRANT_STATUS_CONSUMED);
    assert!(find_proj(returned, 1).is_some());
    assert!(find_proj(owner, 1).is_none());
    assert!(find_proj(loan, 2).is_none());
}

fn fixture() -> (u32, u32) {
    object_table::reset_for_test();
    crate::contract_table::set_test_contracts(&[
        crate::contract_table::ContractTableEntryV1 {
            contract_handle: 1,
            domain_id: 0,
            target_id: 1,
            ..Default::default()
        },
        crate::contract_table::ContractTableEntryV1 {
            contract_handle: 2,
            domain_id: 1,
            target_id: 2,
            ..Default::default()
        },
        crate::contract_table::ContractTableEntryV1 {
            contract_handle: 3,
            domain_id: 2,
            target_id: 3,
            ..Default::default()
        },
    ]);
    let object = object_table::seed_imported_rw_for_test(16);
    let owner = first_active_grant(object).unwrap();
    converge_grant_view().unwrap();
    (object, owner)
}
fn enter(parent: u32, slot: u32, contract: u32) -> u32 {
    let frame = crate::frame_table::publish_cross_domain(parent, slot, contract, 0);
    assert!(is_assigned_frame_id(frame));
    suspend_view(parent).unwrap();
    set_test_view(slot);
    crate::kernel_state::set_current_slot(slot);
    commit_staged_call(slot).unwrap();
    converge_grant_view().unwrap();
    frame
}
fn resume(child: u32, parent: u32) {
    on_child_frame_return(child).unwrap();
    crate::frame_table::complete_returned_on_slot(child);
    set_test_view(parent);
    crate::kernel_state::set_current_slot(parent);
    converge_parent_resume().unwrap();
}

#[test]
fn read_only_cross_domain_return_skips_authority_reconciliation() {
    let (_, owner) = fixture();
    let parent_stamp = read_view_stamp(1);
    tests::stage_one(owner, GRANT_READ, OBJECT_POLICY_READ_ONLY, 0).unwrap();
    enter(1, 2, 2);
    assert_eq!(views::first_dirty(1), None);
    assert_eq!(parent_stamp, read_view_stamp(1));
    let reconciliations = TEST_OBJECT_RECONCILIATIONS.get();
    resume(2, 1);
    assert_eq!(
        TEST_OBJECT_RECONCILIATIONS.get(),
        reconciliations,
        "unchanged parent authority must not rescan/reconcile its objects"
    );
    assert!(current_view_is_converged());
    assert_eq!(views::first_dirty(1), None);
    assert_eq!(record(owner).unwrap().status, GRANT_STATUS_ACTIVE);
    // The separate write-provenance interval still has to be ready for USER.
    assert_ne!(read_proj(owner).epoch_id, EPOCH_NONE);
}

#[test]
fn call_batch_keeps_distinct_grants_and_advances_receiver_epoch_once() {
    let (object, owner) = fixture();
    let other = object_table::seed_imported_rw_for_test(16);
    let other_owner = first_active_grant(other).unwrap();
    converge_grant_view().unwrap();
    tests::stage_one(owner, GRANT_READ, OBJECT_POLICY_READ_ONLY, 0).unwrap();
    tests::stage_one(other_owner, GRANT_READ, OBJECT_POLICY_READ_ONLY, 24).unwrap();
    tests::stage_one(owner, GRANT_READ, OBJECT_POLICY_READ_ONLY, 48).unwrap();
    let first = grant_count();
    let light = transition::TEST_READ_ONLY_CALLS.get();
    let general = transition::TEST_GENERAL_CALLS.get();
    let epochs = crate::write_epoch::count();
    let memory = TEST_MEMORY_WRITES.get().0;
    let revision = PROJECTION_REVISION.get()[2];
    let frame = enter(1, 2, 2);
    assert_eq!(transition::TEST_READ_ONLY_CALLS.get(), light + 1);
    assert_eq!(transition::TEST_GENERAL_CALLS.get(), general);
    assert_eq!(crate::write_epoch::count(), epochs);
    assert_eq!(
        TEST_MEMORY_WRITES.get().0,
        memory + 2,
        "one mapping per object, not per alias"
    );
    assert_eq!(
        PROJECTION_REVISION.get()[2],
        revision + 1,
        "one physical revision per batch"
    );
    assert_eq!(grant_count(), first + 3);
    assert_eq!(projections::for_slot(2).count(), 2, "two objects, not three aliases");
    assert_eq!(record(first).unwrap().object_id, object);
    assert_eq!(record(first + 1).unwrap().object_id, other);
    assert_eq!(authority::family(first), authority::family(owner));
    assert_eq!(authority::family(first + 1), authority::family(other_owner));
    assert_eq!(record(first + 2).unwrap().object_id, object);
    assert_eq!(authority::family(first + 2), authority::family(owner));
    assert_eq!(FRAME_EPOCH.get(frame as usize), 2); // initial epoch 1 + one publication
    assert_eq!(views::first_dirty(2), None);
    assert_eq!(views::first_dirty(1), None);
    assert!(
        grant_projected_on_view(first + 2, 2),
        "nonrepresentative alias is usable"
    );
    discard_staged();
    tests::stage_one(first + 2, GRANT_READ, OBJECT_POLICY_READ_ONLY, 0).unwrap();
    enter(2, 3, 3);
    resume(3, 2);
    let memory = TEST_MEMORY_WRITES.get();
    revoke_grant_projection(first).unwrap();
    mark_status(first, GRANT_STATUS_CONSUMED).unwrap();
    assert_eq!(
        TEST_MEMORY_WRITES.get(),
        memory,
        "retiring one alias keeps the R mapping"
    );
    assert_eq!(projections::for_slot(2).count(), 2);
    assert!(
        find_proj(first + 2, 2).is_some(),
        "remaining alias becomes representative"
    );
    resume(2, 1);
    assert_eq!(record(owner).unwrap().status, GRANT_STATUS_ACTIVE);
    assert_eq!(record(other_owner).unwrap().status, GRANT_STATUS_ACTIVE);
}

#[test]
fn read_only_call_failure_publishes_no_grant_borrow_projection_or_stamp() {
    let (_, owner) = fixture();
    tests::stage_one(owner, GRANT_READ, OBJECT_POLICY_READ_ONLY, 0).unwrap();
    let frame = crate::frame_table::publish_cross_domain(1, 2, 2, 0);
    suspend_view(1).unwrap();
    set_test_view(2);
    crate::kernel_state::set_current_slot(2);
    let (grants, borrows, projections, epochs) = (
        grant_count(),
        borrow_count(),
        projections::available(),
        crate::write_epoch::count(),
    );
    let stamp = read_view_stamp(2);
    TEST_CLEAR_FAIL.set(true);
    assert_eq!(commit_staged_call(2), Err(GrantError::View));
    TEST_CLEAR_FAIL.set(false);
    assert_eq!(
        (
            grant_count(),
            borrow_count(),
            projections::available(),
            crate::write_epoch::count()
        ),
        (grants, borrows, projections, epochs)
    );
    assert_eq!(read_pending(0).child_grant, GRANT_ID_NONE);
    assert_eq!(read_view_stamp(2), stamp);
    assert!(!authority::has_subject(GRANT_SUBJECT_FRAME, frame));
    assert_eq!(record(owner).unwrap().status, GRANT_STATUS_ACTIVE);
    commit_staged_call(2).unwrap();
    assert_eq!(grant_count(), grants + 1);
    assert!(current_view_is_converged());
}

#[test]
fn read_only_call_does_not_publish_a_family_revoked_after_staging() {
    let (_, owner) = fixture();
    tests::stage_one(owner, GRANT_READ, OBJECT_POLICY_READ_ONLY, 0).unwrap();
    crate::frame_table::publish_cross_domain(1, 2, 2, 0);
    suspend_view(1).unwrap();
    transition::consume_owner(owner);
    set_test_view(2);
    crate::kernel_state::set_current_slot(2);
    let before = (grant_count(), borrow_count(), TEST_MEMORY_WRITES.get());
    assert_eq!(commit_staged_call(2), Err(GrantError::NotActive));
    assert_eq!((grant_count(), borrow_count(), TEST_MEMORY_WRITES.get()), before);
    assert_eq!(read_pending(0).child_grant, GRANT_ID_NONE);
}

#[test]
fn read_only_call_preserves_natural_receiver_authority_via_general_path() {
    let (_, owner) = fixture();
    let other = object_table::seed_imported_for_test(16);
    let natural = mint_root_with_mapping(other, 3, 3, GRANT_SUBJECT_DOMAIN, 1, true).unwrap();
    tests::stage_one(owner, GRANT_READ, OBJECT_POLICY_READ_ONLY, 0).unwrap();
    let light = transition::TEST_READ_ONLY_CALLS.get();
    let general = transition::TEST_GENERAL_CALLS.get();
    enter(1, 2, 2);
    assert_eq!(transition::TEST_READ_ONLY_CALLS.get(), light);
    assert_eq!(transition::TEST_GENERAL_CALLS.get(), general + 1);
    assert_eq!(read_proj(natural).mapping_rights, 3);
    assert_ne!(read_proj(natural).epoch_id, EPOCH_NONE);
    assert_eq!(record(owner).unwrap().status, GRANT_STATUS_ACTIVE);
}

#[test]
fn read_only_call_needs_no_write_epoch_capacity_but_checks_grant_capacity() {
    let (_, owner) = fixture();
    tests::stage_one(owner, GRANT_READ, OBJECT_POLICY_READ_ONLY, 0).unwrap();
    while crate::write_epoch::count() < crate::write_epoch::MAX_WRITE_EPOCHS {
        crate::write_epoch::open(owner, 0, FRAME_ID_ROOT).unwrap();
    }
    enter(1, 2, 2);
    assert_eq!(crate::write_epoch::count(), crate::write_epoch::MAX_WRITE_EPOCHS);
    assert_eq!(read_proj(grant_count() - 1).epoch_id, EPOCH_NONE);

    let (object, owner) = fixture();
    tests::stage_one(owner, GRANT_READ, OBJECT_POLICY_READ_ONLY, 0).unwrap();
    while grant_count() < MAX_GRANTS as u32 {
        mint_root_argument_root(object, GRANT_READ).unwrap();
    }
    crate::frame_table::publish_cross_domain(1, 2, 2, 0);
    suspend_view(1).unwrap();
    set_test_view(2);
    crate::kernel_state::set_current_slot(2);
    let before = TEST_MEMORY_WRITES.get();
    assert_eq!(commit_staged_call(2), Err(GrantError::TooMany));
    assert_eq!(TEST_MEMORY_WRITES.get(), before);
    assert_eq!(read_pending(0).child_grant, GRANT_ID_NONE);
}

#[test]
fn prepared_transfer_keeps_independent_read_projection_and_closes_only_selected_rows() {
    let (object, owner) = fixture();
    let independent = mint_root_argument_root(object, GRANT_READ).unwrap();
    converge_grant_view().unwrap();
    let independent_index = find_proj(independent, 1).unwrap();
    let revision = PROJECTION_REVISION.get()[1];
    transfer_object(owner, RECIPIENT_ADDRESS, &[7; 32]).unwrap();
    assert!(find_proj(owner, 1).is_none());
    assert_eq!(find_proj(independent, 1), Some(independent_index));
    assert_eq!(record(independent).unwrap().status, GRANT_STATUS_ACTIVE);
    assert_eq!(read_proj(independent).mapping_rights, GRANT_READ);
    assert_eq!(PROJECTION_REVISION.get()[1], revision + 1);
    assert_eq!(projections::object(object).collect::<Vec<_>>(), vec![independent_index]);
}

#[test]
fn prepared_transfer_removes_writable_and_readonly_rows_without_rescanning() {
    let (object, owner) = fixture();
    let loan = mint_child(
        owner,
        object,
        FRAME_ID_ROOT,
        GRANT_READ,
        GRANT_READ,
        OBJECT_POLICY_READ_ONLY,
        ParentAction::Keep,
    )
    .unwrap();
    converge_grant_view().unwrap();
    assert_eq!(projections::object(object).count(), 2);
    assert_ne!(read_proj(owner).epoch_id, EPOCH_NONE);
    assert_eq!(read_proj(loan).epoch_id, EPOCH_NONE);
    let revision = PROJECTION_REVISION.get()[1];
    transfer_object(owner, RECIPIENT_ADDRESS, &[7; 32]).unwrap();
    assert_eq!(projections::object(object).count(), 0);
    assert_eq!(record(loan).unwrap().status, kernel_abi::gate::GRANT_STATUS_REVOKED);
    assert_eq!(PROJECTION_REVISION.get()[1], revision + 1);
    assert_eq!(projections::available(), MAX_PROJECTIONS);
}

#[test]
fn domain_call_batch_notifies_existing_receiver_views_once_per_object() {
    let (object, owner) = fixture();
    let other = object_table::seed_imported_rw_for_test(16);
    let second = first_active_grant(other).unwrap();
    converge_grant_view().unwrap();
    views::bind(31, 131, 2, 64);
    let before = DOMAIN_EPOCH.get(2);
    tests::stage_one_with_key(owner, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_LINEAR_TRANSFER, 11, 0).unwrap();
    tests::stage_one_with_key(second, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_LINEAR_TRANSFER, 12, 24).unwrap();
    enter(1, 2, 3);
    assert_eq!(DOMAIN_EPOCH.get(2), before + 1);
    assert_eq!(record(owner).unwrap().status, GRANT_STATUS_CONSUMED);
    assert_eq!(record(second).unwrap().status, GRANT_STATUS_CONSUMED);
    assert_eq!(views::first_dirty(2), None);
    assert_eq!(views::first_dirty(31), Some(object));
    views::clean_object(31, object);
    assert_eq!(views::first_dirty(31), Some(other));
    assert!(lookup_by_bound_state_key(2, 11).is_some());
    assert!(lookup_by_bound_state_key(2, 12).is_some());
}

#[test]
fn repeated_read_only_suspend_aliases_remove_parent_contribution_once() {
    let (object, owner) = fixture();
    tests::stage_one(owner, GRANT_READ, OBJECT_POLICY_READ_ONLY, 0).unwrap();
    tests::stage_one(owner, GRANT_READ, OBJECT_POLICY_READ_ONLY, 24).unwrap();
    // A POLICY may conservatively suspend even for a read-only child. The
    // production overlap rule permits these aliases because neither can write.
    PENDING.with_mut(|p| {
        p.slots[0].parent_action = ParentAction::Suspend;
        p.slots[1].parent_action = ParentAction::Suspend;
    });
    reject_ro_write_overlap().unwrap();
    let first = grant_count();
    let frame = enter(1, 2, 2);
    assert_eq!(
        projections::for_slot(2).count(),
        1,
        "general CALL also shares R aliases"
    );
    assert_eq!(record(owner).unwrap().status, GRANT_STATUS_SUSPENDED);
    assert_eq!(authority::rights(GRANT_SUBJECT_DOMAIN, 0, object, None), 0);
    assert_eq!(authority::rights(GRANT_SUBJECT_FRAME, frame, object, None), GRANT_READ);
    resume(2, 1);
    assert_eq!(record(first).unwrap().status, GRANT_STATUS_CONSUMED);
    assert_eq!(record(first + 1).unwrap().status, GRANT_STATUS_CONSUMED);
    assert_eq!(record(owner).unwrap().status, GRANT_STATUS_ACTIVE);
    assert_eq!(
        authority::rights(GRANT_SUBJECT_DOMAIN, 0, object, None),
        GRANT_READ | GRANT_WRITE
    );
}

#[test]
fn read_alias_cannot_use_another_frames_or_domains_mapping() {
    let (object, owner) = fixture();
    let local = mint_child(
        owner,
        object,
        FRAME_ID_ROOT,
        1,
        1,
        OBJECT_POLICY_READ_ONLY,
        ParentAction::Keep,
    )
    .unwrap();
    publish_grant_projection(local).unwrap();
    let foreign = mint_child(owner, object, 2, 1, 1, OBJECT_POLICY_READ_ONLY, ParentAction::Keep).unwrap();
    assert_eq!(
        tests::stage_one(foreign, 1, OBJECT_POLICY_READ_ONLY, 0),
        Err(GrantError::NotProjected)
    );
    let foreign_domain = mint_root_with_mapping(object, 1, 1, GRANT_SUBJECT_DOMAIN, 2, false).unwrap();
    assert_eq!(
        tests::stage_one(foreign_domain, 1, OBJECT_POLICY_READ_ONLY, 0),
        Err(GrantError::NotProjected)
    );
    assert!(grant_projected_on_view(local, 1));
}

#[test]
fn transfer_reanchors_shared_read_mapping_to_a_surviving_family() {
    let (object, owner) = fixture();
    let loan = mint_child(
        owner,
        object,
        FRAME_ID_ROOT,
        1,
        1,
        OBJECT_POLICY_READ_ONLY,
        ParentAction::Keep,
    )
    .unwrap();
    publish_grant_projection(loan).unwrap();
    // Internal multi-source oracle, not a duplicate transaction-input fixture.
    let independent = mint_root_argument_root(object, 1).unwrap();
    converge_grant_view().unwrap();
    let index = find_proj(loan, 1).unwrap();
    assert_eq!(projections::object(object).count(), 2); // one W and one shared R
    transfer_object(owner, RECIPIENT_ADDRESS, &[7; 32]).unwrap();
    assert_eq!(find_proj(independent, 1), Some(index));
    assert_eq!(projections::object(object).count(), 1);
    assert_eq!(record(loan).unwrap().status, kernel_abi::gate::GRANT_STATUS_REVOKED);
    assert!(grant_projected_on_view(independent, 1));
    revoke_grant_projection(independent).unwrap();
    mark_status(independent, GRANT_STATUS_CONSUMED).unwrap();
    assert_eq!(projections::object(object).count(), 0);
}

#[test]
fn readonly_successor_shares_surviving_mapping_without_an_extra_record() {
    object_table::reset_for_test();
    set_test_owner_access_rights(GRANT_READ);
    converge_grant_view().unwrap();
    let created =
        object_table::create_object_in_kcall(DEMO_OBJECT_TYPE_BYTES, 16, FRAME_ID_ROOT, 1, false, None).unwrap();
    let independent = mint_root_argument_root(created.word1, GRANT_READ).unwrap();
    converge_grant_view().unwrap();
    let index = find_proj(created.word0, 1).unwrap();
    transfer_object(created.word0, RECIPIENT_CONTRACT, &1u32.to_le_bytes()).unwrap();
    let successor = grant_count() - 1;
    assert_eq!(find_proj(independent, 1), Some(index));
    assert!(grant_projected_on_view(successor, 1));
    assert_eq!(projections::object(created.word1).count(), 1);
    assert_ne!(authority::family(successor), authority::family(created.word0));
}

#[test]
fn sixty_four_read_aliases_use_one_projection_and_retire_without_leaking() {
    let (_, owner) = fixture();
    for i in 0..64 {
        tests::stage_one(owner, 1, OBJECT_POLICY_READ_ONLY, i * 24).unwrap();
    }
    let first = grant_count();
    enter(1, 2, 2);
    assert_eq!(grant_count(), first + 64);
    assert_eq!(borrow_count(), 64);
    assert_eq!(projections::for_slot(2).count(), 1);
    assert!((first..first + 64).all(|id| grant_projected_on_view(id, 2)));
    let revision = PROJECTION_REVISION.get()[2];
    resume(2, 1);
    assert_eq!(
        PROJECTION_REVISION.get()[2],
        revision + 1,
        "ending frame clears its one map without reanchoring retiring aliases"
    );
    assert_eq!(borrow_count(), 0);
    assert_eq!(projections::for_slot(2).count(), 0);
    assert!((first..first + 64).all(|id| record(id).unwrap().status == GRANT_STATUS_CONSUMED));
}

#[test]
fn callback_transfer_closes_old_family_without_touching_dormant_pte() {
    let (object, owner) = fixture();
    tests::stage_one(owner, GRANT_READ, OBJECT_POLICY_READ_ONLY, 0).unwrap();
    let borrower_frame = enter(1, 2, 2);
    let loan = grant_count() - 1;
    let saved = resume_facts(2, 2).unwrap();
    discard_staged();
    enter(2, 3, 1);
    transfer_object(owner, RECIPIENT_CONTRACT, &3u32.to_le_bytes()).unwrap();
    let successor = lookup_by_object_id(2, object).unwrap();
    assert_ne!(authority::family(owner), authority::family(successor));
    assert_eq!(record(owner).unwrap().status, GRANT_STATUS_CONSUMED);
    assert_eq!(record(loan).unwrap().status, kernel_abi::gate::GRANT_STATUS_REVOKED);
    assert_eq!(
        TABLE.with(|t| t.rows[loan as usize].rec.status),
        GRANT_STATUS_ACTIVE,
        "closing a family does not rewrite each descendant"
    );
    assert!(find_proj(loan, 2).is_some(), "dormant PTE is deliberately retained");
    assert!(!resume_facts_match(2, 2, saved));
    assert_eq!(
        return_object_for_frame(loan, borrower_frame),
        Err(GrantError::NotActive)
    );
    resume(3, 2);
    assert!(find_proj(loan, 2).is_none());
    assert_eq!(publish_grant_projection(loan), Err(GrantError::NotActive));
    resume(2, 1);
    assert_eq!(record(loan).unwrap().status, kernel_abi::gate::GRANT_STATUS_REVOKED);
    assert_eq!(record(owner).unwrap().status, GRANT_STATUS_CONSUMED);
    assert!(lookup_by_object_id(0, object).is_none());
    discard_staged();
    enter(1, 2, 3);
    // Its historical parent is consumed. This is nevertheless a new owner.
    assert_eq!(record(successor).unwrap().parent_grant_id, owner);
    transfer_object(successor, RECIPIENT_ADDRESS, &[7; 32]).unwrap();
    assert_eq!(record(successor).unwrap().status, GRANT_STATUS_CONSUMED);
}

#[test]
fn independent_read_survives_address_transfer_and_blocks_conflicting_new_owner() {
    let (object, owner) = fixture();
    let independent = mint_root_argument_root(object, GRANT_READ).unwrap();
    converge_grant_view().unwrap();
    tests::stage_one(owner, GRANT_READ, OBJECT_POLICY_READ_ONLY, 0).unwrap();
    enter(1, 2, 2);
    let loan = grant_count() - 1;
    discard_staged();
    enter(2, 3, 1);
    let count_before = grant_count();
    assert_eq!(
        transfer_object(owner, RECIPIENT_CONTRACT, &3u32.to_le_bytes()),
        Err(GrantError::Conflict)
    );
    assert_eq!(grant_count(), count_before);
    assert_eq!(record(loan).unwrap().status, GRANT_STATUS_ACTIVE);
    transfer_object(owner, RECIPIENT_ADDRESS, &[7; 32]).unwrap();
    assert_eq!(record(independent).unwrap().status, GRANT_STATUS_ACTIVE);
    resume(3, 2);
    resume(2, 1);
    assert_eq!(read_proj(independent).mapping_rights, GRANT_READ);
    assert!(find_proj(owner, 1).is_none());
    assert_eq!(
        authority::rights(GRANT_SUBJECT_FRAME, FRAME_ID_ROOT, object, None),
        GRANT_READ
    );
}

#[test]
fn memory_failure_does_not_consume_source_or_publish_ownership() {
    let (object, owner) = fixture();
    let before = object_table::get(object).unwrap();
    let count_before = grant_count();
    set_bound_state_key(owner, 11);
    TEST_CLEAR_FAIL.set(true);
    assert_eq!(
        transfer_object(owner, RECIPIENT_ADDRESS, &[7; 32]),
        Err(GrantError::View)
    );
    TEST_CLEAR_FAIL.set(false);
    assert_eq!(object_table::get(object).unwrap(), before);
    assert_eq!(record(owner).unwrap().status, GRANT_STATUS_ACTIVE);
    assert_eq!(grant_key(owner), 11);
    assert_eq!(grant_count(), count_before);
    assert!(find_proj(owner, 1).is_some());
}

#[test]
fn multi_object_call_key_conflict_is_rejected_before_any_transfer() {
    let (_, first) = fixture();
    let other = object_table::seed_imported_rw_for_test(16);
    let second = first_active_grant(other).unwrap();
    converge_grant_view().unwrap();
    tests::stage_one_with_key(first, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_LINEAR_TRANSFER, 7, 0).unwrap();
    tests::stage_one_with_key(second, GRANT_READ | GRANT_WRITE, OBJECT_POLICY_LINEAR_TRANSFER, 7, 24).unwrap();
    let before = grant_count();
    crate::frame_table::publish_cross_domain(1, 2, 3, 0);
    suspend_view(1).unwrap();
    set_test_view(2);
    crate::kernel_state::set_current_slot(2);
    assert_eq!(commit_staged_call(2), Err(GrantError::Conflict));
    assert_eq!(grant_count(), before);
    assert_eq!(record(first).unwrap().status, GRANT_STATUS_ACTIVE);
    assert_eq!(record(second).unwrap().status, GRANT_STATUS_ACTIVE);
    assert!(lookup_by_object_id(2, other).is_none());
}

#[test]
fn family_aggregation_matches_eager_status_oracle_through_retire_and_suspend() {
    for trial in 1..17u32 {
        let (object, root) = fixture();
        let mut seed = trial;
        let mut closed = [false; MAX_GRANTS];
        for _ in 0..180 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let ids: Vec<_> = (0..grant_count())
                .filter(|&id| {
                    record(id).is_some_and(|r| matches!(r.status, GRANT_STATUS_ACTIVE | GRANT_STATUS_SUSPENDED))
                })
                .collect();
            if ids.is_empty() {
                break;
            }
            let id = ids[seed as usize % ids.len()];
            let raw = TABLE.with(|t| t.rows[id as usize]);
            match seed.rotate_left(11) % 5 {
                0 if grant_count() as usize + 1 < MAX_GRANTS => {
                    let mapping = if seed & 8 == 0 {
                        GRANT_READ
                    } else {
                        GRANT_READ | GRANT_WRITE
                    };
                    mint_child(
                        id,
                        object,
                        (seed >> 16) % 12,
                        mapping,
                        mapping,
                        POLICY_ID_NONE,
                        ParentAction::Keep,
                    )
                    .unwrap();
                }
                1 => {
                    mark_status(
                        id,
                        if raw.rec.status == GRANT_STATUS_ACTIVE {
                            GRANT_STATUS_SUSPENDED
                        } else {
                            GRANT_STATUS_ACTIVE
                        },
                    )
                    .unwrap();
                }
                2 if id != root => {
                    mark_status(id, GRANT_STATUS_CONSUMED).unwrap();
                }
                3 if id != root => {
                    let family = authority::family(id);
                    closed[family as usize] = true;
                    authority::close(id, |k, s, o| views::changed(k, s, o));
                }
                _ if grant_count() as usize + 1 < MAX_GRANTS => {
                    mint_root_argument_root(object, GRANT_READ).unwrap();
                }
                _ => {}
            }
            for subject in 0..12 {
                let mut wanted = 0;
                let mut live = Vec::new();
                for id in 0..grant_count() {
                    let raw = TABLE.with(|t| t.rows[id as usize]);
                    let status = if matches!(raw.rec.status, GRANT_STATUS_ACTIVE | GRANT_STATUS_SUSPENDED)
                        && closed[authority::family(id) as usize]
                    {
                        kernel_abi::gate::GRANT_STATUS_REVOKED
                    } else {
                        raw.rec.status
                    };
                    assert_eq!(record(id).unwrap().status, status);
                    if raw.rec.subject_kind == GRANT_SUBJECT_FRAME && raw.rec.subject_id == subject {
                        if status == GRANT_STATUS_ACTIVE {
                            wanted |= raw.mapping_rights;
                        }
                        if matches!(status, GRANT_STATUS_ACTIVE | GRANT_STATUS_SUSPENDED) {
                            live.push(id);
                        }
                    }
                }
                assert_eq!(authority::rights(GRANT_SUBJECT_FRAME, subject, object, None), wanted);
                let mut indexed = Vec::new();
                authority::for_subject(GRANT_SUBJECT_FRAME, subject, |id| indexed.push(id));
                indexed.sort_unstable();
                assert_eq!(indexed, live);
            }
        }
    }
}
