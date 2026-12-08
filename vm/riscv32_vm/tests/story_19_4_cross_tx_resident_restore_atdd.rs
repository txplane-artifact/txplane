//! Acceptance coverage for Story 19.4 cross-transaction multi-member slot lazy restore.
//!
//! These tests pin the AD-3 / AD-4 / AD-5 / AD-6 / AD-11 contract on the new
//! production `HostBackingStore` / `TransactionLease` / stable arena-page-handle
//! surface in `core::backing_store`. They are red-phase by construction: the module
//! is authored in the same Story so that the lifecycle, mutual exclusion, stable
//! handle, per-member frozen-dirty, quarantine and key-identity invariants are
//! proven against the durable byte owner *before* the interpreter is rewired.

use std::collections::BTreeSet;

use riscv32_vm::core::backing_store::{
    ArenaConfig, BACKING_PAGE_SIZE, BackingState, BackingStoreError, HostBackingStore,
};
use riscv32_vm::core::domain_load::MemberIndex;

const KEY_A: [u8; 32] = [0xa1; 32];
const KEY_B: [u8; 32] = [0xb2; 32];

fn page_bytes(fill: u8) -> [u8; BACKING_PAGE_SIZE] {
    [fill; BACKING_PAGE_SIZE]
}

/// AC-1: `publish` creates an Active backing whose stable key, member count and
/// page count are all readable through the store.
#[test]
fn p0_publish_creates_active_backing_with_key_and_member_count() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 2, 8).unwrap();

    assert_eq!(store.state(id), Some(BackingState::Active));
    assert_eq!(store.key(id), Some(KEY_A));
    assert_eq!(store.member_count(id), Some(2));
    assert_eq!(store.page_count(id), Some(8));
}

/// AC-2: leasing moves a retired backing out of the pool and into exactly one
/// active VM; a second lease on the same backing is rejected.
#[test]
fn p0_lease_is_exclusive_and_removes_from_pool() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 1, 4).unwrap();
    store.retire(id, &[]).unwrap();
    assert_eq!(store.state(id), Some(BackingState::RetiredResident));

    let lease = store.lease(id).unwrap();
    assert!(store.is_leased(id));
    assert_eq!(store.state(id), Some(BackingState::Active));

    assert_eq!(store.lease(id), Err(BackingStoreError::AlreadyLeased));

    // A minted lease is Copy, but authority lives in the store: the backing
    // stays leased until it is retired/quarantined, never by dropping the token.
    let _ = lease;
    assert!(store.is_leased(id));
    assert_eq!(store.state(id), Some(BackingState::Active));
}

/// AC-1: a page handle remains address-stable for the lifetime of the backing;
/// writes through the handle are readable back through the same handle, and out
/// of range handles fail closed.
#[test]
fn p0_lease_page_handles_are_address_stable() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 1, 2).unwrap();

    let handle = store.page_handle(id, 0).unwrap();
    let data = page_bytes(0x5a);
    store.write_page(handle, &data).unwrap();
    assert_eq!(store.read_page(handle), Ok(&data));

    // The same logical page re-derived into a handle is byte-identical.
    let rehandled = store.page_handle(id, 0).unwrap();
    assert_eq!(handle, rehandled, "page handles are stable and comparable");
    assert_eq!(store.read_page(rehandled), Ok(&data));

    assert_eq!(
        store.page_handle(id, 2),
        Err(BackingStoreError::PageOutOfRange)
    );
}

/// AC-3: retire freezes only the member pages that were actually written; a page
/// never written is absent from the member's frozen set.
#[test]
fn p0_retire_freezes_only_written_member_pages() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 2, 4).unwrap();

    for (page, fill) in [(0u32, 0x11u8), (3u32, 0x22u8)] {
        let handle = store.page_handle(id, page).unwrap();
        store.write_page(handle, &page_bytes(fill)).unwrap();
    }

    store
        .retire(id, &[(MemberIndex(0), vec![0]), (MemberIndex(1), vec![3])])
        .unwrap();

    let frozen0 = store.frozen_dirty_pages(id, MemberIndex(0)).unwrap();
    let frozen1 = store.frozen_dirty_pages(id, MemberIndex(1)).unwrap();
    assert_eq!(frozen0, &BTreeSet::from([0]));
    assert_eq!(frozen1, &BTreeSet::from([3]));
    // Unwritten page 1 is not frozen for either member.
    assert!(!frozen0.contains(&1));
    assert!(!frozen1.contains(&1));
}

/// AC-2/8: every lifecycle transition is total and fails closed on an
/// ineligible state, leaving the backing state and lease authority unchanged.
#[test]
fn p0_invalid_transitions_fail_closed() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 1, 2).unwrap();

    // lease requires RETIRED_RESIDENT, not bare Active.
    assert_eq!(store.lease(id), Err(BackingStoreError::InvalidState));

    // Double retire on RETIRED_RESIDENT is rejected.
    store.retire(id, &[]).unwrap();
    assert_eq!(store.retire(id, &[]), Err(BackingStoreError::InvalidState));
    assert_eq!(store.state(id), Some(BackingState::RetiredResident));

    // A lease token is single-use: reusing it after it was consumed is rejected.
    let lease = store.lease(id).unwrap();
    store.retire_leased(lease, &[]).unwrap();
    assert_eq!(
        store.retire_leased(lease, &[]),
        Err(BackingStoreError::InvalidState)
    );
    assert_eq!(store.state(id), Some(BackingState::RetiredResident));
}

/// AC-6/8: looking up a retired backing by its stable `DomainLoadKey` returns
/// the identical backing even though the transaction-local handle is gone; the
/// found backing can be leased into a fresh activation.
#[test]
fn p0_lookup_retired_by_key_is_stable_across_handles() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 2, 6).unwrap();
    store.retire(id, &[]).unwrap();

    // No transaction-local handle survives here; only the stable key.
    assert_eq!(store.lookup_retired_by_key(KEY_A), Some(id));

    let lease = store.lease(id).unwrap();
    assert_eq!(store.state(id), Some(BackingState::Active));
    store.retire_leased(lease, &[]).unwrap();
    assert_eq!(store.state(id), Some(BackingState::RetiredResident));
    // The identity is the same across the whole cycle.
    assert_eq!(store.lookup_retired_by_key(KEY_A), Some(id));
}

/// AC-9: a different `DomainLoadKey` never resolves a backing, so no released
/// physical page can be read through key mismatch.
#[test]
fn p0_key_mismatch_never_returns_backing() {
    let mut store = HostBackingStore::new();
    let id_a = store.publish(KEY_A, 1, 2).unwrap();
    store.retire(id_a, &[]).unwrap();
    let id_b = store.publish(KEY_B, 1, 2).unwrap();
    store.retire(id_b, &[]).unwrap();

    assert_eq!(store.lookup_retired_by_key([0xff; 32]), None);
    assert_ne!(id_a, id_b);
}

/// AC-5: a failed transaction quarantines the leased backing; its pages become
/// unreachable while the stable key and member directory are retained.
#[test]
fn p0_quarantine_drops_pages_retains_identity() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 2, 2).unwrap();
    let handle = store.page_handle(id, 0).unwrap();
    store.write_page(handle, &page_bytes(0x77)).unwrap();
    store.retire(id, &[]).unwrap();

    let lease = store.lease(id).unwrap();
    store.quarantine_leased(lease).unwrap();

    assert_eq!(store.state(id), Some(BackingState::Quarantined));
    assert_eq!(
        store.read_page(handle),
        Err(BackingStoreError::PageOutOfRange)
    );
    assert_eq!(store.key(id), Some(KEY_A));
    assert_eq!(store.member_count(id), Some(2));
    assert!(!store.is_leased(id));
}

/// AC-9: eviction drops resident pages but retains the stable key for a
/// canonical cold rebuild; the evicted backing inherits no old dirty state.
#[test]
fn p0_evict_drops_pages_retains_key_cold_rebuild() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 1, 2).unwrap();
    let handle = store.page_handle(id, 0).unwrap();
    store.write_page(handle, &page_bytes(0x11)).unwrap();
    store.retire(id, &[(MemberIndex(0), vec![0])]).unwrap();

    store.evict(id).unwrap();

    assert_eq!(store.state(id), Some(BackingState::Evicted));
    assert_eq!(
        store.read_page(handle),
        Err(BackingStoreError::PageOutOfRange)
    );
    assert_eq!(store.key(id), Some(KEY_A));
    // Frozen dirty is discarded with the physical pages.
    assert_eq!(store.frozen_dirty_pages(id, MemberIndex(0)), None);
}

/// AC-4/6: `retire_leased` recycles the resident backing back into the pool
/// carrying the fresh frozen set, and the next transaction leases the *same*
/// `BackingId` after a fault-free cycle.
#[test]
fn p0_retire_leased_recycles_resident_for_next_tx() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 2, 4).unwrap();
    store.retire(id, &[]).unwrap();

    let lease = store.lease(id).unwrap();
    let handle = store.page_handle(id, 0).unwrap();
    store.write_page(handle, &page_bytes(0x33)).unwrap();
    store
        .retire_leased(lease, &[(MemberIndex(0), vec![0])])
        .unwrap();

    assert_eq!(store.state(id), Some(BackingState::RetiredResident));
    assert_eq!(
        store.frozen_dirty_pages(id, MemberIndex(0)).unwrap(),
        &BTreeSet::from([0])
    );
    assert_eq!(store.lookup_retired_by_key(KEY_A), Some(id));

    let lease = store.lease(id).unwrap();
    assert_eq!(store.state(id), Some(BackingState::Active));
    store.retire_leased(lease, &[]).unwrap();
}

// --------------------------------------------------------------- Task 1.4

/// AC-1/story 1.4: an invalid arena geometry fails closed before any
/// transaction executes. `low_watermark <= high_watermark <= arena_capacity`
/// is the placeholder invariant; Story 19.5 owns the automatic watermark
/// policy but must inherit a store that already refused a broken geometry.
#[test]
fn p0_arena_config_validation_is_watermark_ordered() {
    let valid = ArenaConfig {
        arena_capacity_pages: 64,
        low_watermark_pages: 16,
        high_watermark_pages: 48,
    };
    assert_eq!(valid.validate(), Ok(()));

    let low_above_high = ArenaConfig {
        arena_capacity_pages: 64,
        low_watermark_pages: 48,
        high_watermark_pages: 16,
    };
    assert_eq!(
        low_above_high.validate(),
        Err(BackingStoreError::InvalidConfig)
    );

    let high_above_capacity = ArenaConfig {
        arena_capacity_pages: 32,
        low_watermark_pages: 0,
        high_watermark_pages: 64,
    };
    assert_eq!(
        high_above_capacity.validate(),
        Err(BackingStoreError::InvalidConfig)
    );

    let zero_capacity = ArenaConfig {
        arena_capacity_pages: 0,
        low_watermark_pages: 0,
        high_watermark_pages: 0,
    };
    assert_eq!(
        zero_capacity.validate(),
        Err(BackingStoreError::InvalidConfig)
    );

    assert!(matches!(
        HostBackingStore::with_config(zero_capacity),
        Err(BackingStoreError::InvalidConfig)
    ));
}

/// AC-1/story 1.4: `publish` enforces the configured arena capacity against
/// total resident pages, and eviction returns the released pages to the pool.
#[test]
fn p0_publish_is_capacity_bounded_and_eviction_replenishes() {
    let config = ArenaConfig {
        arena_capacity_pages: 3,
        low_watermark_pages: 0,
        high_watermark_pages: 3,
    };
    let mut store = HostBackingStore::with_config(config).unwrap();
    assert_eq!(store.arena_config(), config);

    let a = store.publish(KEY_A, 1, 2).unwrap();
    assert_eq!(store.resident_page_count(), 2);
    // A third page fits exactly; a fourth page would exceed capacity.
    let b = store.publish(KEY_B, 1, 1).unwrap();
    assert_eq!(store.resident_page_count(), 3);
    assert_eq!(
        store.publish([0xcc; 32], 1, 1),
        Err(BackingStoreError::OutOfCapacity)
    );

    // Retire + evict the single-page backing, freeing one arena page.
    store.retire(b, &[]).unwrap();
    store.evict(b).unwrap();
    assert_eq!(store.resident_page_count(), 2);
    let c = store.publish([0xcc; 32], 1, 1).unwrap();
    assert_eq!(store.resident_page_count(), 3);
    assert!(a != c);
}

// --------------------------------------------------------------- Task 5.2

/// AC-3/5.2: a multi-member retire captures per-member frozen dirty sets and
/// the *same* backing is leased back by `DomainLoadKey` on the next transaction,
/// retaining clean resident pages while only the dirty sets are published.
#[test]
fn p0_cross_tx_multimember_retire_restore_by_key() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 3, 6).unwrap();

    // Member 0 dirties page 0; member 1 dirties page 3; page 5 is never touched.
    let h0 = store.page_handle(id, 0).unwrap();
    store.write_page(h0, &page_bytes(0x11)).unwrap();
    let h3 = store.page_handle(id, 3).unwrap();
    store.write_page(h3, &page_bytes(0x22)).unwrap();
    let clean_before = *store.read_page(store.page_handle(id, 2).unwrap()).unwrap();

    store
        .retire(id, &[(MemberIndex(0), vec![0]), (MemberIndex(1), vec![3])])
        .unwrap();
    assert_eq!(store.state(id), Some(BackingState::RetiredResident));

    // The next transaction resolves by stable key, not by any transaction-local
    // handle, and leases the identical backing.
    let looked_up = store.lookup_retired_by_key(KEY_A);
    assert_eq!(looked_up, Some(id));
    let lease = store.lease(id).unwrap();
    assert_eq!(store.state(id), Some(BackingState::Active));

    // Clean resident content survived the cycle untouched; the frozen dirty set
    // remains readable during activation so a restore can rebuild exactly those
    // pages before the next retire overwrites it.
    assert_eq!(
        *store.read_page(store.page_handle(id, 2).unwrap()).unwrap(),
        clean_before
    );
    assert_eq!(
        store
            .frozen_dirty_pages(id, MemberIndex(0))
            .map(|set| set.iter().copied().collect::<Vec<u32>>()),
        Some(vec![0])
    );
    store.retire_leased(lease, &[]).unwrap();
    assert!(
        store
            .frozen_dirty_pages(id, MemberIndex(0))
            .is_none_or(|set| set.is_empty())
    );
}

// --------------------------------------------------------------- Task 5.3

/// AC-5/5.3: a transaction that has executed and then failed can never leak its
/// bytes. Quarantine drops the pages while a later cold rebuild starts from a
/// fresh backing id with zeroed pages — the failed transaction's writes are gone.
#[test]
fn p0_failed_transaction_bytes_are_unreachable_after_quarantine() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 1, 2).unwrap();
    let handle = store.page_handle(id, 0).unwrap();
    store.write_page(handle, &page_bytes(0x77)).unwrap();
    store.retire(id, &[]).unwrap();

    // Activate and write failed-transaction bytes before quarantining.
    let lease = store.lease(id).unwrap();
    let failed_handle = store.page_handle(id, 0).unwrap();
    store.write_page(failed_handle, &page_bytes(0xEE)).unwrap();
    store.quarantine_leased(lease).unwrap();

    // The failed bytes are physically gone, for the old handle and any re-derivation.
    assert_eq!(
        store.read_page(failed_handle),
        Err(BackingStoreError::PageOutOfRange)
    );
    assert_eq!(
        store.read_page(handle),
        Err(BackingStoreError::PageOutOfRange)
    );
    assert_eq!(store.state(id), Some(BackingState::Quarantined));

    // A fresh activation by the same key goes through a cold path: it must not
    // find the quarantined backing, and a fresh publish yields a distinct id.
    assert_eq!(store.lookup_retired_by_key(KEY_A), None);
    let cold = store.publish(KEY_A, 1, 2).unwrap();
    assert_ne!(cold, id);
    assert_eq!(
        *store
            .read_page(store.page_handle(cold, 0).unwrap())
            .unwrap(),
        page_bytes(0x00)
    );
}

// --------------------------------------------------------------- Task 5.5

/// AC-8/5.5: a failed publish never publishes a partial backing. When the arena
/// capacity refuses a backing, the resident count, every existing backing and
/// the stable key map stay exactly as they were, and the failed attempt leaves no
/// hidden reservation behind.
#[test]
fn p0_publish_failure_is_atomic() {
    let config = ArenaConfig {
        arena_capacity_pages: 3,
        low_watermark_pages: 0,
        high_watermark_pages: 3,
    };
    let mut store = HostBackingStore::with_config(config).unwrap();
    let a = store.publish(KEY_A, 1, 2).unwrap();
    assert_eq!(store.resident_page_count(), 2);

    // 2 + 2 exceeds capacity: the backing is refused as a whole.
    assert_eq!(
        store.publish(KEY_B, 2, 2),
        Err(BackingStoreError::OutOfCapacity)
    );
    assert_eq!(
        store.resident_page_count(),
        2,
        "no partial page reservation"
    );
    assert_eq!(store.state(a), Some(BackingState::Active));
    assert_eq!(store.page_count(a), Some(2));
    assert_eq!(store.key(a), Some(KEY_A));

    // A one-page backing still fits, proving the failed attempt consumed no id.
    let b = store.publish(KEY_B, 2, 1).unwrap();
    assert_eq!(store.resident_page_count(), 3);
    assert_ne!(a, b);
}

/// AC-8/5.5: a failed retire does not clobber the already-frozen dirty set. The
/// transition is all-or-nothing, so a rejected second retire leaves the exact
/// prior per-member frozen sets and residency intact.
#[test]
fn p0_failed_retire_preserves_existing_frozen_set() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 1, 2).unwrap();
    store.retire(id, &[(MemberIndex(0), vec![0])]).unwrap();
    let before = store
        .frozen_dirty_pages(id, MemberIndex(0))
        .unwrap()
        .clone();

    assert_eq!(
        store.retire(id, &[(MemberIndex(0), vec![1])]),
        Err(BackingStoreError::InvalidState)
    );
    assert_eq!(store.frozen_dirty_pages(id, MemberIndex(0)), Some(&before));
    assert_eq!(store.state(id), Some(BackingState::RetiredResident));
}

/// AC-8/5.5: a rejected eviction leaves resident pages readable and accounted.
/// Eviction is a physical reclamation that must only run once, from the resident
/// pool; a failed attempt must not drop a single page.
#[test]
fn p0_failed_evict_keeps_pages_readable() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 1, 1).unwrap();
    let handle = store.page_handle(id, 0).unwrap();
    store.write_page(handle, &page_bytes(0x44)).unwrap();

    assert_eq!(store.evict(id), Err(BackingStoreError::InvalidState));
    assert_eq!(store.read_page(handle), Ok(&page_bytes(0x44)));
    assert_eq!(store.state(id), Some(BackingState::Active));
    assert_eq!(store.resident_page_count(), 1);
}

// --------------------------------------------------------------- Task 5.4

/// AC-9/5.4: an evicted backing reads no released page handle and offers no
/// resident reuse; only a cold rebuild is possible. A different `DomainLoadKey`
/// continues to resolve nothing.
#[test]
fn p0_evicted_backing_forces_cold_rebuild_and_key_mismatch_denies() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 1, 2).unwrap();
    let handle = store.page_handle(id, 0).unwrap();
    store.write_page(handle, &page_bytes(0x11)).unwrap();
    store.retire(id, &[]).unwrap();
    store.evict(id).unwrap();

    assert_eq!(store.state(id), Some(BackingState::Evicted));
    assert_eq!(
        store.lookup_retired_by_key(KEY_A),
        None,
        "evicted is not in the resident pool"
    );
    assert_eq!(
        store.lease(id),
        Err(BackingStoreError::InvalidState),
        "leased only from resident pool"
    );
    assert_eq!(
        store.read_page(handle),
        Err(BackingStoreError::PageOutOfRange)
    );

    let other = store.publish(KEY_B, 1, 2).unwrap();
    store.retire(other, &[]).unwrap();
    assert_eq!(
        store.lookup_retired_by_key([0xff; 32]),
        None,
        "no key mismatch resolution"
    );
    assert_eq!(store.lookup_retired_by_key(KEY_B), Some(other));
}

// Byte ownership transfer contract

/// take_pages transfers exclusive byte ownership to the active VM. attach_pages returns it. The store retains no
/// byte pages while they are checked out. Reject duplicate takes and mismatched page counts.
#[test]
fn p0_take_and_attach_pages_transfer_exclusive_bytes() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 1, 2).unwrap();

    // Initial materialization: the VM takes exclusive ownership of the byte pages.
    let mut pages = store.take_pages(id).unwrap();
    assert_eq!(pages.len(), 2);
    pages[0][0] = 0x42;
    let handle0 = store.page_handle(id, 0).unwrap();
    // The pages are checked out. The store no longer owns their bytes.
    assert_eq!(
        store.read_page(handle0),
        Err(BackingStoreError::PageOutOfRange)
    );
    // Reject a repeated take as invalid state.
    assert_eq!(store.take_pages(id), Err(BackingStoreError::InvalidState));

    // Retirement: the VM returns the bytes.
    store.attach_pages(id, pages).unwrap();
    assert_eq!(
        store.read_page(handle0).map(|page| page[0]),
        Ok(0x42),
        "attached bytes are readable again"
    );

    // Reject an attach with the wrong page count and preserve existing bytes.
    assert_eq!(
        store.attach_pages(id, vec![Box::new([0u8; BACKING_PAGE_SIZE])]),
        Err(BackingStoreError::InvalidState)
    );
    assert_eq!(store.read_page(handle0).map(|page| page[0]), Ok(0x42));
}

/// Byte ownership across retire and lease: clean bytes survive in place without rewriting. The next activation
/// receives the same pages and can reuse the previous transaction's contents.
#[test]
fn p0_resident_bytes_survive_take_attach_cycle() {
    let mut store = HostBackingStore::new();
    let id = store.publish(KEY_A, 1, 2).unwrap();

    // Materialize: write page 0 and leave page 1 clean.
    let mut pages = store.take_pages(id).unwrap();
    pages[0][0] = 0x11;
    store.attach_pages(id, pages).unwrap();
    store.retire(id, &[(MemberIndex(0), vec![0])]).unwrap();

    // Reactivate: lease and take return the same byte pages.
    let lease = store.lease(id).unwrap();
    let pages = store.take_pages(id).unwrap();
    assert_eq!(pages[0][0], 0x11, "clean resident byte survived the cycle");
    assert_eq!(pages[1][0], 0x00, "untouched page stayed clean");
    store.attach_pages(id, pages).unwrap();
    store.retire_leased(lease, &[]).unwrap();
    assert_eq!(store.state(id), Some(BackingState::RetiredResident));
}
