//! Test mixed canonical reclamation of released, still-shared and failed pages. Reusing the lease's release state
//! must preserve retry ownership, page identity and exactly one budget refund.

use super::*;
use std::os::unix::fs::FileExt;

#[test]
fn canonical_retire_mixed_shared_failed_and_reused_pages_preserves_owners_and_budget() {
    // Signal-session resources are unrelated to the three-page ownership
    // budget exercised below. Acquire them before entering that test budget.
    let mut execution = ExecutionThreadLease::acquire().unwrap();
    for recycle in [false, true] {
        let (_, usage) = resources::with_page_budget_for_test(3, || {
            let mut old = CanonicalPageStore::new(HOST_PAGE_SIZE * 101).unwrap();
            for (page, byte) in [(0, 0x10), (2, 0x22), (100, 0x64)] {
                old.import_page(page, &[byte; HOST_PAGE_SIZE]).unwrap();
            }
            old.mark_immutable_page(2).unwrap();
            let mut next = old
                .prepare_resident_update(&BTreeMap::new(), &BTreeSet::from([2]))
                .unwrap()
                .publish();
            let store = old.store.clone();
            let finish = |canonical: &mut CanonicalPageStore| {
                if recycle {
                    canonical.recycle_maintenance_reservation().map(Some)
                } else {
                    canonical.close().map(|()| None)
                }
            };

            // Page 0 completes before page 100 fails; page 2 must remain
            // charged and readable through the next generation throughout.
            store.0.fail_release_page.store(100, Ordering::Release);
            assert!(finish(&mut old).is_err());
            assert_eq!(old.leases.len(), 3);
            assert!(old.maintenance_aliases.get_mut().unwrap().is_empty());
            assert!(old.maintenance.is_some());
            assert!(old.immutable_pages.contains(&2));
            assert!(old.leases[&0].0.released);
            assert!(old.leases[&0].0.charge.is_none());
            for page in [2, 100] {
                assert!(!old.leases[&page].0.released);
                assert!(old.leases[&page].0.charge.is_some());
            }
            assert!(Arc::ptr_eq(&old.leases[&2].0, &next.leases[&2].0));
            assert_eq!(next.read::<1>(2 * HOST_PAGE_SIZE as u32).unwrap(), [0x22]);
            assert!(store.0.pages.lock().unwrap()[&100].quarantined);
            assert!(store.lease_page(100).is_err());

            // Reuse the already completed offset before retrying the old
            // owner. Its retained lease must never become authority for the
            // replacement generation, even when it has another Arc owner.
            let completed = old.leases[&0].clone_generation();
            let replacement = store.lease_page(0).unwrap();
            assert!(replacement.generation() > completed.generation());
            replacement.initialize(&[0xA5; HOST_PAGE_SIZE]).unwrap();
            assert!(
                store.lease_page(4).is_err(),
                "shared, failed and replacement pages remain charged"
            );
            store.0.fail_release_page.store(100, Ordering::Release);
            assert!(finish(&mut old).is_err());
            assert_eq!(
                old.leases.len(),
                3,
                "failed retry retains every unfinished owner"
            );
            assert!(old.leases[&0].0.released);
            assert!(old.leases[&0].0.charge.is_none());
            for page in [2, 100] {
                assert!(!old.leases[&page].0.released);
                assert!(old.leases[&page].0.charge.is_some());
            }
            assert_eq!(next.read::<1>(2 * HOST_PAGE_SIZE as u32).unwrap(), [0x22]);
            assert_eq!(
                store.0.pages.lock().unwrap()[&0].generation,
                replacement.generation()
            );
            assert!(
                store.lease_page(4).is_err(),
                "a retry must not refund either unfinished page"
            );

            if let Some(mut window) = finish(&mut old).unwrap() {
                window.close().unwrap();
            }
            assert!(old.leases.is_empty());
            assert!(old.immutable_pages.is_empty());
            assert_eq!(next.read::<1>(2 * HOST_PAGE_SIZE as u32).unwrap(), [0x22]);
            assert!(!next.leases[&2].0.released);
            assert!(next.leases[&2].0.charge.is_some());
            assert_eq!(store.0.pages.lock().unwrap().len(), 2);
            assert!(completed.initialize(&[0; HOST_PAGE_SIZE]).is_err());
            drop(completed);
            let file = std::fs::File::from(store.0.fd.try_clone().unwrap());
            let mut bytes = [0; HOST_PAGE_SIZE];
            file.read_exact_at(&mut bytes, 0).unwrap();
            assert!(
                bytes.iter().all(|&byte| byte == 0xA5),
                "retry and stale-token drop preserve new-generation bytes"
            );

            // Only page 100 was refunded by the successful retry. The shared
            // page remains charged until its next-generation owner closes.
            let affordable = store.lease_page(4).unwrap();
            assert!(store.lease_page(6).is_err());
            drop(affordable);
            next.close().unwrap();
            let first = store.lease_page(4).unwrap();
            let second = store.lease_page(6).unwrap();
            assert!(store.lease_page(8).is_err());
            next.close().unwrap();
            assert!(
                store.lease_page(8).is_err(),
                "repeated close cannot refund the shared page twice"
            );
            drop(first);
            drop(second);
            drop(replacement);
            assert!(store.0.pages.lock().unwrap().is_empty());
        });
        assert_eq!(
            usage,
            ResourceUsage::default(),
            "every remaining resource charge is refunded once"
        );
    }
    execution.close().unwrap();
}
