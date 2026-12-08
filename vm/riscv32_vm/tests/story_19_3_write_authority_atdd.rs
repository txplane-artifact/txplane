//! Acceptance coverage for Story 19.3 unified write authority, epoch and evidence.
//!
//! These tests pin the AD-9/AD-10 contract on the production `WritePermit` /
//! `WriteIntent` / owner / epoch surface produced by `MemoryViewTable`. The owner
//! authority is the single `backend_private_owners` map keyed by backend page and
//! carrying a host-internal `PrivatePageOwner { backing_id, member_index }`.

use std::collections::BTreeSet;

use riscv32_vm::core::domain_load::{
    MemberDirectoryBlueprint, MemberDirectoryEntry, MemberPageBlueprint, MemberPageClass,
    MemberState, PageResetBaseV1, PageResetRecipeV1,
};
use riscv32_vm::core::memory_view::{
    BackingId, MemberIndex, MemoryBackendConfig, MemoryViewTable, PrivatePageOwner, WriteIntent,
    WritePermit, WritePermitClass, bootstrap_identity_pages,
};
use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_U, PAGE_W};

fn table() -> MemoryViewTable {
    let mut table = MemoryViewTable::new();
    table.configure(MemoryBackendConfig {
        backend_page_count: 16,
        alloc_base_page: 8,
        alloc_limit_page: 16,
        user_arena_base: 0x4000,
        slot_span: 0x4000,
        max_slots: 2,
    });
    table
}

fn member_directory(member_count: u32) -> MemberDirectoryBlueprint {
    let members = (0..member_count)
        .map(|i| MemberDirectoryEntry {
            member_index: MemberIndex(i),
            package_id: 1,
            unit_index: i,
            contract_artifact_id: u64::from(i) + 1,
            code_artifact_id: u64::from(i) + 1,
            artifact_digest: [i as u8 + 1; 32],
            member_base_offset: i * 0x1000,
            initial_sp_offset: (i + 1) * 0x1000,
            runtime_data_offset: 0,
            first_link: 0,
            link_count: 0,
            state: MemberState::declared(),
            pages: vec![MemberPageBlueprint {
                member_page_offset: 0,
                class: MemberPageClass::Data,
                reset: Some(PageResetRecipeV1 {
                    base: PageResetBaseV1::ZeroPage,
                    relocations: Vec::new(),
                    runtime_patches: Vec::new(),
                }),
            }],
        })
        .collect();
    MemberDirectoryBlueprint {
        members,
        link_span: 0,
        domain_span: member_count * 0x1000,
    }
}

/// AC-1: `backend_private_owners` is the sole authority and records both the
/// backing identity (slot) and the member index.
#[test]
fn owner_records_slot_and_member_index() {
    let mut table = table();
    let view = table.create_slot_view(0).unwrap();
    bootstrap_identity_pages(&mut table, 0x4000, 4, PAGE_R | PAGE_W, None).unwrap();
    table.mark_slot_private(0x4000, 4, 0).unwrap();
    table
        .set_view_perm(view, 0x4000, 4, PAGE_U | PAGE_R | PAGE_W)
        .unwrap();
    table
        .publish_cold_backing_for_load_with_directory(0, 7, [0xAB; 32], view, &member_directory(4))
        .unwrap();

    // Identity mapping: VA 0x4000 + 3 * 0x1000 = 0x7000 → backend page 7,
    // which is member index 3 of the 4-member directory.
    let owner = table
        .private_owner(7)
        .copied()
        .expect("published private page has an owner");
    assert_eq!(owner.member_index, MemberIndex(3));
    assert_eq!(
        table.owner_slot_for_backing(owner.backing_id),
        Some(0),
        "backing identity resolves back to slot 0"
    );

    // The owner is identical when re-fetched by the same backend page: there is
    // exactly one owner authority, no parallel table.
    let again = table.private_owner(7).copied().unwrap();
    assert_eq!(again, owner);
}

/// AC-2: `WritePermitClass` discriminates slot, object and no-evidence categories.
#[test]
fn write_permit_class_discriminates_slot_object_none() {
    let slot = WritePermitClass::SlotPrivate {
        owner_slot: 1,
        member_index: 2,
    };
    let obj = WritePermitClass::ObjectWatch { object_handle: 9 };
    let none = WritePermitClass::None;

    assert!(matches!(slot, WritePermitClass::SlotPrivate { .. }));
    assert!(matches!(obj, WritePermitClass::ObjectWatch { .. }));
    assert!(matches!(none, WritePermitClass::None));

    // Permits must be minted by the authority table, never constructed by callers.
    let mut table = table();
    let view = table.create_slot_view(0).unwrap();
    let span = table.adopt_backend_span(1, 1).unwrap();
    table
        .bind_global(0x4000, 1, span, 0, PAGE_R | PAGE_W)
        .unwrap();
    table.mark_slot_private(0x4000, 1, 0).unwrap();
    let permit: WritePermit = table.write_permit(view, 1).unwrap();
    assert_eq!(
        permit.execution_epoch(),
        table.resolve_view(view).unwrap().execution_epoch
    );
    assert_eq!(permit.backend_page(), 1);
}

/// AC-3: `WriteIntent` separates execution writes from baseline init.
#[test]
fn write_intent_baseline_init_restricted_to_memory_transaction() {
    // Both intents exist as distinct, explicit values.
    let exec = WriteIntent::Execution;
    let base = WriteIntent::BaselineInit;
    assert!(!core::mem::discriminant(&exec).eq(&core::mem::discriminant(&base)));

    // The evidence sink fail-closes on `BaselineInit`: a published page can never
    // bypass dirty/watch by selecting the baseline intent through the common API.
    let mut table = table();
    let view = table.create_slot_view(0).unwrap();
    let permit = table.write_permit(view, 7).unwrap();
    assert!(
        table
            .record_write_evidence(&permit, WriteIntent::BaselineInit)
            .is_err(),
        "BaselineInit must never select the evidence sink"
    );
    assert!(
        table.object_watch_dirty_pages(0).is_none(),
        "rejected BaselineInit records no object evidence"
    );
    let backing_id = table.backing_id_for_slot(0).unwrap();
    assert!(
        table
            .dirty_pages_for_member(backing_id, MemberIndex(0))
            .is_none(),
        "rejected BaselineInit records no member evidence"
    );
}

/// AC-9: execution epoch is a monotonically increasing host-internal u64.
#[test]
fn execution_epoch_mints_monotonic_u64_no_wrap_reuse() {
    let mut table = table();

    let e0 = table.current_execution_epoch();
    assert!(e0 < u64::MAX);
    assert_eq!(core::mem::size_of_val(&e0), 8, "epoch must be u64");
    assert_eq!(e0, 0, "no view yet -> epoch 0");

    let _v1 = table.create_slot_view(0).unwrap();
    let e1 = table.current_execution_epoch();
    assert!(e1 > e0, "epoch strictly increases");

    let _v2 = table.create_slot_view(0).unwrap();
    let e2 = table.current_execution_epoch();
    assert!(e2 > e1, "epoch strictly increases again");

    // No wrap-back or reuse: three distinct monotonically increasing values.
    assert!(e0 < e1 && e1 < e2);
}

/// AC-1/4: `PrivatePageOwner` is host-internal and has no guest-visible fields.
#[test]
fn private_page_owner_has_no_guest_controlled_dimensions() {
    let owner = PrivatePageOwner {
        backing_id: BackingId(7),
        member_index: MemberIndex(5),
    };
    assert_eq!(owner.backing_id, BackingId(7));
    assert_eq!(owner.member_index, MemberIndex(5));
}

/// AC-2: `write_permit` resolves a slot-private page through the sole owner map
/// and carries the owning slot plus the refined member index.
#[test]
fn write_permit_resolves_slot_private_owner_and_member() {
    let mut table = table();
    let view = table.create_slot_view(0).unwrap();
    bootstrap_identity_pages(&mut table, 0x4000, 4, PAGE_R | PAGE_W, None).unwrap();
    table.mark_slot_private(0x4000, 4, 0).unwrap();
    table
        .set_view_perm(view, 0x4000, 4, PAGE_U | PAGE_R | PAGE_W)
        .unwrap();
    table
        .publish_cold_backing_for_load_with_directory(0, 7, [0xAB; 32], view, &member_directory(4))
        .unwrap();

    let permit = table.write_permit(view, 7).unwrap();
    assert_eq!(permit.view_id(), view);
    assert_eq!(permit.backend_page(), 7);
    assert_eq!(permit.execution_epoch(), table.backing_execution_epoch(0));
    match permit.class() {
        WritePermitClass::SlotPrivate {
            owner_slot,
            member_index,
        } => {
            assert_eq!(owner_slot, 0);
            assert_eq!(member_index, 3);
        }
        other => panic!("expected SlotPrivate, got {other:?}"),
    }
}

/// AC-4: one successful `Execution` write marks exactly one authority — the
/// owning backing/member `DirtyBitmap` — and leaves the object watch untouched.
#[test]
fn record_write_evidence_marks_exactly_one_authority() {
    let mut table = table();
    let view = table.create_slot_view(0).unwrap();
    bootstrap_identity_pages(&mut table, 0x4000, 4, PAGE_R | PAGE_W, None).unwrap();
    table.mark_slot_private(0x4000, 4, 0).unwrap();
    table
        .set_view_perm(view, 0x4000, 4, PAGE_U | PAGE_R | PAGE_W)
        .unwrap();
    table
        .publish_cold_backing_for_load_with_directory(0, 7, [0xAB; 32], view, &member_directory(4))
        .unwrap();

    let backing_id = table.backing_id_for_slot(0).unwrap();
    let permit = table.write_permit(view, 7).unwrap();
    table
        .record_write_evidence(&permit, WriteIntent::Execution)
        .unwrap();

    assert_eq!(
        table.dirty_pages_for_member(backing_id, MemberIndex(3)),
        Some(&BTreeSet::from([7]))
    );
    // A slot-private store never writes the object watch authority.
    assert!(table.object_watch_dirty_pages(0).is_none());
    // The other three members were not marked by this single write.
    for member in 0..3 {
        assert!(
            table
                .dirty_pages_for_member(backing_id, MemberIndex(member))
                .is_none(),
            "member {member} must stay clean"
        );
    }
}

/// AC-2/4: an untracked page resolves to `None` and records no evidence.
#[test]
fn write_permit_none_for_untracked_page_records_nothing() {
    let mut table = table();
    let view = table.create_slot_view(0).unwrap();

    let permit = table.write_permit(view, 7).unwrap();
    assert!(matches!(permit.class(), WritePermitClass::None));

    table
        .record_write_evidence(&permit, WriteIntent::Execution)
        .unwrap();
    assert!(table.object_watch_dirty_pages(0).is_none());
    let backing_id = table.backing_id_for_slot(0).unwrap();
    assert!(
        table
            .dirty_pages_for_member(backing_id, MemberIndex(0))
            .is_none()
    );
}

/// AC-2/4: a shared writable object page resolves to `ObjectWatch` and records
/// into the transaction object watch authority.
#[test]
fn object_watch_write_evidence() {
    let mut table = table();
    let view = table.create_slot_view(0).unwrap();
    table.register_object_watch_pages(0xA1, [9]).unwrap();

    let permit = table.write_permit(view, 9).unwrap();
    match permit.class() {
        WritePermitClass::ObjectWatch { object_handle } => assert_eq!(object_handle, 0xA1),
        other => panic!("expected ObjectWatch, got {other:?}"),
    }

    table
        .record_write_evidence(&permit, WriteIntent::Execution)
        .unwrap();
    assert_eq!(
        table.object_watch_dirty_pages(0xA1),
        Some(&BTreeSet::from([9]))
    );
}

/// AC-5: an unknown view or a double object claim fails closed and records no
/// evidence.
#[test]
fn write_permit_rejects_unknown_view_and_double_object_claim() {
    let mut table = table();
    let view = table.create_slot_view(0).unwrap();
    table.register_object_watch_pages(0xA1, [9]).unwrap();
    assert!(
        table.write_permit(999, 9).is_err(),
        "unknown view is rejected for object-watch pages"
    );

    assert!(
        table.register_object_watch_pages(0xA2, [9]).is_err(),
        "a page cannot be claimed by two object handles"
    );
    assert!(matches!(
        table.write_permit(view, 9).unwrap().class(),
        WritePermitClass::ObjectWatch {
            object_handle: 0xA1
        }
    ));
    assert!(table.object_watch_dirty_pages(0xA2).is_none());
}

/// AC-5/8: an authorization snapshot cannot be replayed after its view is
/// revoked; it must not add dirty/watch evidence.
#[test]
fn revoked_view_permit_cannot_record_evidence() {
    let mut table = table();
    let view = table.create_slot_view(0).unwrap();
    table.register_object_watch_pages(0xA1, [9]).unwrap();
    let permit = table.write_permit(view, 9).unwrap();

    table.destroy_view(view).unwrap();
    assert!(
        table
            .record_write_evidence(&permit, WriteIntent::Execution)
            .is_err(),
        "a permit whose view was revoked must fail closed"
    );
    // Registration creates an empty watch; revoking the permit must leave it empty.
    assert!(table.object_watch_dirty_pages(0xA1).unwrap().is_empty());
}
