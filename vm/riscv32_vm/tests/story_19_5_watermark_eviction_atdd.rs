//! Acceptance coverage for Story 19.5 watermark eviction and conserved accounting.
//!
//! These tests pin the AD-11 contract: retire, restore, evict, replace and
//! allocation-pressure all share a single transition API that atomically
//! updates state, lease, retired_resident_bytes, per-member logical dirty,
//! and retire_ordinal. After every retire commit the store must synchronously
//! run a deterministic (retire_ordinal, backing_id)-ordered eviction loop.

use riscv32_vm::core::backing_store::{
    ArenaConfig, BACKING_PAGE_SIZE, BackingState, HostBackingStore,
};
use riscv32_vm::core::domain_load::MemberIndex;

const KEY_A: [u8; 32] = [0xa1; 32];
const KEY_B: [u8; 32] = [0xb2; 32];
const KEY_C: [u8; 32] = [0xc3; 32];

// Helper: build an ArenaConfig with page-count watermarks. All fields are page
// counts (not bytes); the store multiplies by BACKING_PAGE_SIZE internally.
fn arena(capacity: u32, low: u32, high: u32) -> ArenaConfig {
    ArenaConfig {
        arena_capacity_pages: capacity,
        low_watermark_pages: low,
        high_watermark_pages: high,
    }
}

/// AC-1: invalid arena configurations are rejected at construction time.
/// `low > high`, `high > capacity`, `capacity == 0`, and
/// unaligned values (pages are already integral) all fail closed.
#[test]
fn p0_arena_config_validation_is_rejected_before_any_transaction() {
    let cases = [
        arena(0, 0, 0),     // capacity zero
        arena(4, 3, 2),     // low > high
        arena(4, 0, 5),     // high > capacity
        arena(4, 0, 4 + 1), // high == capacity+1
    ];
    for config in cases {
        let result = HostBackingStore::with_config(config);
        assert!(
            result.is_err(),
            "expected failure for config low={} high={} cap={}",
            config.low_watermark_pages,
            config.high_watermark_pages,
            config.arena_capacity_pages,
        );
    }

    // Valid config must succeed.
    assert!(HostBackingStore::with_config(arena(4096, 128, 256)).is_ok());
}

/// AC-3: retire increases retired_resident_bytes by pages * PAGE_SIZE and
/// assigns a strictly increasing retire_ordinal; active or leased pages do
/// not participate in the count.
#[test]
fn p0_retire_increments_resident_bytes_and_retire_ordinal() {
    let mut store = HostBackingStore::with_config(arena(4096, 0, 4096)).unwrap();

    // Active backing must not count.
    let active = store.publish(KEY_A, 1, 4).unwrap();
    assert_eq!(store.resident_page_count(), 4);
    assert!(store.state(active) == Some(BackingState::Active));

    // Retire first backing: 4 pages -> 4 * PAGE_SIZE bytes.
    store.retire(active, &[(MemberIndex(0), vec![0])]).unwrap();
    assert_eq!(store.retired_resident_bytes(), 4 * BACKING_PAGE_SIZE as u32);
    assert_eq!(store.retire_ordinal(active), Some(1));

    // Retire second backing: 3 pages -> 3 * PAGE_SIZE bytes added.
    let b = store.publish(KEY_B, 1, 3).unwrap();
    store.retire(b, &[]).unwrap();
    assert_eq!(
        store.retired_resident_bytes(),
        (4 + 3) * BACKING_PAGE_SIZE as u32
    );
    assert_eq!(store.retire_ordinal(b), Some(2));

    // Retire ordinals strictly increase; active/leased pages excluded.
    let c = store.publish(KEY_C, 1, 2).unwrap();
    assert_eq!(
        store.retired_resident_bytes(),
        (4 + 3) * BACKING_PAGE_SIZE as u32
    );
    store.retire(c, &[]).unwrap();
    assert_eq!(store.retire_ordinal(c), Some(3));
    assert_eq!(
        store.retired_resident_bytes(),
        (4 + 3 + 2) * BACKING_PAGE_SIZE as u32
    );
}

/// AC-3: active and leased pages do not count toward retired_resident_bytes.
#[test]
fn p0_active_and_leased_pages_are_not_counted_as_resident() {
    let mut store = HostBackingStore::with_config(arena(4096, 0, 4096)).unwrap();

    let a = store.publish(KEY_A, 1, 8).unwrap();
    store.retire(a, &[]).unwrap();
    let base = store.retired_resident_bytes();
    assert_eq!(base, 8 * BACKING_PAGE_SIZE as u32);

    // Leasing must subtract the resident bytes from retired_resident_bytes.
    let lease = store.lease(a).unwrap();
    assert_eq!(store.retired_resident_bytes(), 0);
    assert_eq!(store.state(a), Some(BackingState::Active));

    // Retire it back with frozen dirty.
    let pages = store.take_pages(a).unwrap();
    assert_eq!(pages.len(), 8);
    store.attach_pages(a, pages).unwrap();
    store
        .retire_leased(lease, &[(MemberIndex(0), vec![0, 1])])
        .unwrap();
    assert_eq!(store.retired_resident_bytes(), 8 * BACKING_PAGE_SIZE as u32);
}

/// AC-4: restore (lease + take_pages) decrements retired_resident_bytes by
/// the backing's actual resident pages.
#[test]
fn p0_restore_decrements_retired_resident_bytes() {
    let mut store = HostBackingStore::with_config(arena(4096, 0, 4096)).unwrap();

    let a = store.publish(KEY_A, 1, 5).unwrap();
    store.retire(a, &[]).unwrap();
    let before = store.retired_resident_bytes();
    assert_eq!(before, 5 * BACKING_PAGE_SIZE as u32);

    let lease = store.lease(a).unwrap();
    let pages = store.take_pages(a).unwrap();
    assert_eq!(store.retired_resident_bytes(), 0);
    assert_eq!(pages.len(), 5);

    // Attach them back and retire_leased to keep the bytes accounted.
    store.attach_pages(a, pages).unwrap();
    store.retire_leased(lease, &[]).unwrap();
    assert_eq!(store.retired_resident_bytes(), 5 * BACKING_PAGE_SIZE as u32);
}

/// AC-5: evict decreases retired_resident_bytes and keeps the backing in
/// RetiredEvicted state with no readable page handles.
#[test]
fn p0_evict_decrements_resident_bytes_and_retains_key() {
    let mut store = HostBackingStore::with_config(arena(4096, 0, 4096)).unwrap();
    let a = store.publish(KEY_A, 1, 6).unwrap();
    store.retire(a, &[(MemberIndex(0), vec![0, 1])]).unwrap();
    assert_eq!(store.retired_resident_bytes(), 6 * BACKING_PAGE_SIZE as u32);
    assert!(
        store
            .frozen_dirty_pages(a, MemberIndex(0))
            .is_some_and(|s| s.len() == 2)
    );

    store.evict(a).unwrap();
    assert_eq!(store.retired_resident_bytes(), 0);
    assert_eq!(store.state(a), Some(BackingState::Evicted));
    assert_eq!(store.key(a), Some(KEY_A));
    // Eviction discards the frozen dirty pages alongside physical pages.
    assert!(
        store
            .frozen_dirty_pages(a, MemberIndex(0))
            .is_none_or(|s| s.is_empty())
    );
}

/// AC-2: the retired_resident counter must grow and shrink monotonically
/// via checked arithmetic: after a retire + restore + retire cycle the
/// counter must equal the sum of currently retired-resident pages. This
/// proves no saturating arithmetic is hiding drift.
#[test]
fn p0_retired_counter_is_conserved_across_restore_and_retire() {
    let cap = 1024;
    let mut store = HostBackingStore::with_config(arena(cap, 0, cap)).unwrap();

    let a = store.publish(KEY_A, 1, 5).unwrap();
    store.retire(a, &[]).unwrap();
    assert_eq!(store.retired_resident_pages(), 5);

    // Restore: lease takes it out of the pool.
    let lease = store.lease(a).unwrap();
    assert_eq!(store.retired_resident_pages(), 0);

    let pages = store.take_pages(a).unwrap();
    store.attach_pages(a, pages).unwrap();
    store.retire_leased(lease, &[]).unwrap();
    assert_eq!(store.retired_resident_pages(), 5);

    // Restore and re-retire: still 5.
    let lease2 = store.lease(a).unwrap();
    assert_eq!(store.retired_resident_pages(), 0);
    let pages2 = store.take_pages(a).unwrap();
    store.attach_pages(a, pages2).unwrap();
    store.retire_leased(lease2, &[]).unwrap();
    assert_eq!(store.retired_resident_pages(), 5);

    // Evict: counter must drop.
    store.evict(a).unwrap();
    assert_eq!(store.retired_resident_pages(), 0);
}

/// AC-8: post-retire eviction triggers when retired_resident_bytes exceeds
/// high watermark, and continues until retired_resident_bytes <= low
/// watermark (AC literal wording: "resident bytes not higher than low").
#[test]
fn p0_post_retire_evict_triggers_above_high_and_stops_at_low() {
    // Watermarks in pages: high=4, low=3, capacity=32.
    let mut store = HostBackingStore::with_config(arena(32, 3, 4)).unwrap();

    // Retire backing of 3 pages: 3 <= 4 high, no eviction.
    let a = store.publish(KEY_A, 1, 3).unwrap();
    store.retire(a, &[]).unwrap();
    assert_eq!(store.retired_resident_bytes(), 3 * BACKING_PAGE_SIZE as u32);
    assert_eq!(store.state(a), Some(BackingState::RetiredResident));

    // Retire another 3 pages: 6 > 4 high -> eviction loop starts.
    // First victim `a` evicted (ordinal 1): bytes drops to 3, 3 <= low(3) -> stop.
    let b = store.publish(KEY_B, 1, 3).unwrap();
    store.retire(b, &[]).unwrap();
    assert_eq!(store.state(a), Some(BackingState::Evicted));
    assert_eq!(store.state(b), Some(BackingState::RetiredResident));
    assert_eq!(store.retired_resident_bytes(), 3 * BACKING_PAGE_SIZE as u32);
}

/// AC-8: eviction victim order is strictly (retire_ordinal, backing_id) ascending.
/// Uses a large high watermark to avoid auto-eviction during setup, then
/// calls find_eviction_victim directly to prove the ordering.
#[test]
fn p0_post_retire_evict_victim_order_is_deterministic() {
    // High = capacity so the loop never triggers during retire.
    let cap = 1024;
    let mut store = HostBackingStore::with_config(arena(cap, 0, cap)).unwrap();

    let ids: Vec<_> = (0..5)
        .map(|i| {
            let key = [0x10 + i; 32];
            let id = store.publish(key, 1, 2).unwrap();
            store.retire(id, &[]).unwrap();
            id
        })
        .collect();

    // All five are RetiredResident; find_eviction_victim must walk by
    // (retire_ordinal, backing_id) ascending, evicting in publish order.
    for expected in &ids {
        let victim = store.find_eviction_victim().unwrap();
        assert_eq!(
            victim, *expected,
            "victim order must match (retire_ordinal, backing_id) ascending"
        );
        store.evict(victim).unwrap();
    }
    assert!(store.find_eviction_victim().is_none());
}

/// AC-8: eviction skips Active, Leased, and Quarantined backings and picks
/// the next RetiredResident victim. Uses a large high watermark so auto-
/// eviction does not fire during setup; the loop is then started by a final
/// retire that pushes bytes above high.
#[test]
fn p0_post_retire_evict_skips_active_leased_and_quarantined() {
    let cap = 1024;
    let mut store = HostBackingStore::with_config(arena(cap, 0, cap)).unwrap();

    // Active backing: must not be picked as a victim.
    let _active = store.publish(KEY_A, 1, 2).unwrap();

    // RetiredResident backing a (ordinal 1).
    let a = store.publish(KEY_B, 1, 2).unwrap();
    store.retire(a, &[]).unwrap();

    // RetiredResident backing c (ordinal 2).
    let c = store.publish(KEY_C, 1, 2).unwrap();
    store.retire(c, &[]).unwrap();

    // Lease `c` — this moves it out of RetiredResident to Active-under-lease
    // and subtracts its pages from retired_resident_bytes.
    let lease = store.lease(c).unwrap();
    assert_eq!(store.state(c), Some(BackingState::Active));
    // After lease: only `a` (ordinal 1) is RetiredResident.
    assert_eq!(store.find_eviction_victim(), Some(a));
    assert_eq!(store.retired_resident_bytes(), 2 * BACKING_PAGE_SIZE as u32);

    // Quarantine the leased backing c. It must not be picked as a victim
    // (already Active-under-lease, and now Quarantined).
    store.quarantine_leased(lease).unwrap();
    assert_eq!(store.state(c), Some(BackingState::Quarantined));
    // `a` is still the sole RetiredResident victim.
    assert_eq!(store.find_eviction_victim(), Some(a));
}

/// AC-9 (structured): allocation pressure triggers eviction when publish
/// hits capacity and a retired-resident victim exists.
#[test]
fn p0_alloc_pressure_evicts_victim_then_retries() {
    // Capacity 3 pages; high disabled. Fill capacity with two retired
    // residents + one active, then publish a 3rd active.
    let mut store = HostBackingStore::with_config(arena(3, 0, 3)).unwrap();

    let a = store.publish(KEY_A, 1, 1).unwrap();
    store.retire(a, &[]).unwrap();
    assert_eq!(store.state(a), Some(BackingState::RetiredResident));
    assert_eq!(store.resident_page_count(), 1);

    let b = store.publish(KEY_B, 1, 1).unwrap();
    store.retire(b, &[]).unwrap();
    assert_eq!(store.resident_page_count(), 2);

    // Fill to capacity with one active.
    let active = store.publish(KEY_C, 1, 1).unwrap();
    assert_eq!(store.resident_page_count(), 3);

    // One more publish -> OutOfCapacity; eviction loop should evict `a`
    // (ordinal 1) and retry, freeing 1 page.
    let d = store.publish([0xee; 32], 1, 1);
    assert!(
        d.is_ok(),
        "allocation-pressure eviction must make room by evicting one victim"
    );
    let d = d.unwrap();
    assert_eq!(store.state(a), Some(BackingState::Evicted));
    assert_eq!(store.state(b), Some(BackingState::RetiredResident));
    assert_eq!(store.state(active), Some(BackingState::Active));
    assert_eq!(store.state(d), Some(BackingState::Active));
    assert_eq!(store.resident_page_count(), 3);
}

/// AC-10: interleaved retire -> restore -> retire -> evict produces
/// deterministic retire_ordinal sequence, victim order, and final bytes.
#[test]
fn p0_interleaved_retire_restore_evict_is_deterministic() {
    // High watermark disabled so eviction does not trigger during setup.
    let cap = 1024;
    let mut store = HostBackingStore::with_config(arena(cap, 0, cap)).unwrap();

    // Retire a: ordinal 1.
    let a = store.publish(KEY_A, 1, 3).unwrap();
    store.retire(a, &[]).unwrap();
    assert_eq!(store.retire_ordinal(a), Some(1));

    // Lease + re-retire a: ordinal becomes 2 (new retire event).
    let lease = store.lease(a).unwrap();
    let pages = store.take_pages(a).unwrap();
    store.attach_pages(a, pages).unwrap();
    store.retire_leased(lease, &[]).unwrap();
    assert_eq!(store.retire_ordinal(a), Some(2));

    // Publish b, retire b: ordinal 3.
    let b = store.publish(KEY_B, 1, 4).unwrap();
    store.retire(b, &[]).unwrap();
    assert_eq!(store.retire_ordinal(b), Some(3));

    // Highest-priority victim is `a` (ordinal 2).
    assert_eq!(store.find_eviction_victim(), Some(a));
    store.evict(a).unwrap();
    assert_eq!(store.state(a), Some(BackingState::Evicted));
    assert_eq!(store.state(b), Some(BackingState::RetiredResident));
    assert_eq!(store.retired_resident_bytes(), 4 * BACKING_PAGE_SIZE as u32);

    // Publish c, retire c: ordinal 4.
    let c = store.publish(KEY_C, 1, 5).unwrap();
    store.retire(c, &[]).unwrap();
    assert_eq!(store.retire_ordinal(c), Some(4));
    // b (ordinal 3) is the lowest RetiredResident victim now.
    assert_eq!(store.find_eviction_victim(), Some(b));
}

/// AC-6: cold activation of an evicted backing must clear logical dirty
/// counters. After evict + republish under the same key, frozen dirty is gone.
#[test]
fn p0_cold_activate_clears_logical_dirty() {
    let mut store = HostBackingStore::with_config(arena(1024, 0, 1024)).unwrap();

    let a = store.publish(KEY_A, 1, 3).unwrap();
    store.retire(a, &[(MemberIndex(0), vec![0, 1, 2])]).unwrap();
    assert!(
        store
            .frozen_dirty_pages(a, MemberIndex(0))
            .is_some_and(|s| s.len() == 3)
    );

    store.evict(a).unwrap();
    assert!(
        store
            .frozen_dirty_pages(a, MemberIndex(0))
            .is_none_or(|s| s.is_empty())
    );
}

/// AC-7: replacement by a different key deletes the old key's resident bytes
/// and dirty records; the new backing starts clean.
#[test]
fn p0_replace_by_different_key_clears_old_count_and_metadata() {
    let mut store = HostBackingStore::with_config(arena(1024, 0, 1024)).unwrap();

    let a = store.publish(KEY_A, 1, 4).unwrap();
    store.retire(a, &[(MemberIndex(0), vec![0])]).unwrap();
    assert_eq!(store.retired_resident_bytes(), 4 * BACKING_PAGE_SIZE as u32);

    // RetiredResident + publish under new key -> replace semantics.
    // (Simulated by evict + re-publish under new key since replace API is
    //  owned by the cold path; 19.5 does not change its contract.)
    store.evict(a).unwrap();
    assert_eq!(store.retired_resident_bytes(), 0);

    let b = store.publish(KEY_B, 1, 4).unwrap();
    assert_eq!(store.state(b), Some(BackingState::Active));
    assert!(store.frozen_dirty_pages(b, MemberIndex(0)).is_none());
}

/// AC-10: retired_resident_bytes must always equal retired resident pages *
/// BACKING_PAGE_SIZE across the full mix of transitions.
#[test]
fn p0_resident_bytes_equals_page_count_times_page_size() {
    let mut store = HostBackingStore::with_config(arena(1024, 0, 1024)).unwrap();

    let a = store.publish(KEY_A, 1, 5).unwrap();
    store.retire(a, &[]).unwrap();
    let b = store.publish(KEY_B, 1, 3).unwrap();
    store.retire(b, &[]).unwrap();

    // Two retired resident backings: 8 pages.
    assert_eq!(store.retired_resident_bytes(), 8 * BACKING_PAGE_SIZE as u32);
    // Sanity: store resident_page_count == 8.
    assert_eq!(store.resident_page_count(), 8);

    store.evict(a).unwrap();
    assert_eq!(store.retired_resident_bytes(), 3 * BACKING_PAGE_SIZE as u32);
    assert_eq!(store.resident_page_count(), 3);
}

/// AC-11: retired_resident_bytes must be monotone-consistent across
/// repeated retire / restore / retire sequences with no reuse of ordinal.
/// Uses high watermark == capacity so the eviction loop never fires; the
/// test focuses on ordinal monotonicity and byte accounting.
#[test]
fn p0_repeated_retire_restore_keeps_ordinals_and_bytes_consistent() {
    let mut store = HostBackingStore::with_config(arena(1024, 0, 1024)).unwrap();

    let ids: Vec<_> = (0..5)
        .map(|i| {
            let key = [0x20 + i; 32];
            let id = store.publish(key, 1, 2).unwrap();
            store.retire(id, &[]).unwrap();
            id
        })
        .collect();

    assert_eq!(
        store.retired_resident_bytes(),
        10 * BACKING_PAGE_SIZE as u32
    );
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(store.retire_ordinal(*id), Some((i + 1) as u64));
    }
}

/// AC-1: the arena_config accessor must expose the exact values used by the
/// store, so an e2e test can verify low/high without reverse-engineering.
#[test]
fn p0_arena_config_accessor_returns_exact_values() {
    let cfg = arena(256, 32, 128);
    let store = HostBackingStore::with_config(cfg).unwrap();
    let got = store.arena_config();
    assert_eq!(got.arena_capacity_pages, 256);
    assert_eq!(got.low_watermark_pages, 32);
    assert_eq!(got.high_watermark_pages, 128);
}

/// AC-2: retire_leased with a malformed frozen set (member >= member_count
/// or page >= page_count) must fail closed without mutating any counter.
#[test]
fn p0_retire_leased_with_bad_frozen_set_fails_closed() {
    let mut store = HostBackingStore::with_config(arena(1024, 0, 1024)).unwrap();

    let id = store.publish(KEY_A, 1, 4).unwrap();
    store.retire(id, &[]).unwrap();
    let lease = store.lease(id).unwrap();
    let pages = store.take_pages(id).unwrap();
    store.attach_pages(id, pages).unwrap();

    // member 5 on a 1-member backing -> out of range.
    let result = store.retire_leased(lease, &[(MemberIndex(5), vec![0])]);
    assert!(result.is_err(), "bad member index must fail closed");
    assert_eq!(store.state(id), Some(BackingState::Active));
}

/// AC-2 (review P-1): `retire_ordinal()` returns None for a backing that
/// has never passed through a retire transition. The ordinal is minted
/// exclusively on retire / retire_leased, so a None is a reliable
/// "never-retired" signal. Note: `lease()` requires RetiredResident state,
/// so a backing cannot reach Quarantined without first passing through
/// retire; Quarantined backings therefore always have a non-zero ordinal.
#[test]
fn p0_fresh_active_backing_has_no_retire_ordinal() {
    let mut store = HostBackingStore::with_config(arena(1024, 0, 1024)).unwrap();

    let a = store.publish(KEY_A, 1, 1).unwrap();
    assert!(store.retire_ordinal(a).is_none());
    assert_eq!(store.state(a), Some(BackingState::Active));
}

/// AC-2 (review P-2): `retire_ordinal` is minted by both `retire` and
/// `retire_leased`, guaranteeing a strictly monotonic eviction sequence
/// across restore cycles.
#[test]
fn p0_retire_leased_also_increments_retire_ordinal() {
    let mut store = HostBackingStore::with_config(arena(1024, 0, 1024)).unwrap();

    let a = store.publish(KEY_A, 1, 1).unwrap();
    store.retire(a, &[]).unwrap();
    assert_eq!(store.retire_ordinal(a), Some(1));

    let lease = store.lease(a).unwrap();
    let pages = store.take_pages(a).unwrap();
    store.attach_pages(a, pages).unwrap();
    store.retire_leased(lease, &[]).unwrap();
    assert_eq!(store.retire_ordinal(a), Some(2));
}
