//! Bounded canonical -> Host-owned Box transition for cross-transaction reuse.
//! No GuestMemory bytes participate. Export happens without the store lock;
//! publication is permitted only after the old runtime has physically closed.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

use super::resources::{self, Charge, ResourceUsage};
use super::state::HostMmuRuntime;
use crate::core::backing_store::{
    BACKING_PAGE_SIZE, BackingReturn, HostBackingStore, TransactionLease,
};
use crate::core::domain_load::BackingId;
use crate::core::memory_view::{MemoryViewTable, RetiredBackingStoreSnapshot};

#[derive(Debug)]
struct Return {
    snapshot: RetiredBackingStoreSnapshot,
    pages: Vec<Box<[u8; BACKING_PAGE_SIZE]>>,
}

impl Drop for Return {
    fn drop(&mut self) {
        for page in &mut self.pages {
            page.fill(0);
        }
    }
}

#[derive(Debug)]
pub(crate) struct PendingHostHandoff {
    store: Arc<Mutex<HostBackingStore>>,
    returns: VecDeque<Return>,
    // Includes evicted leases (which have no resident snapshot to return).
    outstanding: Vec<(BackingId, TransactionLease)>,
    exported: bool,
    export_charge: Option<Charge>,
}

impl PendingHostHandoff {
    pub(crate) fn new(
        store: Arc<Mutex<HostBackingStore>>,
        views: &MemoryViewTable,
        committable: bool,
    ) -> Result<Self, String> {
        let outstanding = views.backing_store_leases()?;
        let mut returns = VecDeque::new();
        let mut seen_pages = BTreeSet::new();
        if committable {
            for owner in views.retired_backing_owners() {
                let snapshot = views
                    .retired_backing_store_snapshot(owner)
                    .map_err(|error| format!("invalid retired Host backing: {error:?}"))?;
                if snapshot.canonical_page_order.is_empty()
                    || snapshot
                        .canonical_page_order
                        .iter()
                        .any(|page| !seen_pages.insert(*page))
                {
                    return Err("empty or overlapping canonical return pages".into());
                }
                returns.push_back(Return {
                    snapshot,
                    pages: Vec::new(),
                });
            }
        }
        Ok(Self {
            store,
            returns,
            outstanding,
            exported: false,
            export_charge: None,
        })
    }

    /// Freeze execution aliases before copying; a close failure is retryable.
    /// An export failure, however, permanently discards this reuse candidate.
    pub(crate) fn export(&mut self, runtime: &mut HostMmuRuntime) -> Result<(), String> {
        if self.exported {
            return Ok(());
        }
        #[cfg(feature = "mmu-flow-profile")]
        let mut revoke_profile = crate::core::mmu_flow_profile::begin(
            crate::core::mmu_flow_profile::Phase::CleanupRevokeWindows,
        );
        let revoke = runtime
            .revoke_execution_windows_for_handoff()
            .map_err(|error| error.to_string());
        #[cfg(feature = "mmu-flow-profile")]
        revoke_profile.finish(revoke.is_ok());
        revoke?;
        #[cfg(feature = "mmu-flow-profile")]
        let mut export_profile = crate::core::mmu_flow_profile::begin(
            crate::core::mmu_flow_profile::Phase::CleanupExportPages,
        );
        let result = self.export_pages(runtime);
        #[cfg(feature = "mmu-flow-profile")]
        export_profile.finish(result.is_ok());
        if result.is_err() {
            runtime.quarantine();
            self.returns.clear();
            self.export_charge = None;
        }
        // Retry after an export fault only cleans/quarantines; never rereads a
        // partially failed canonical generation or falls back to GuestMemory.
        self.exported = true;
        result
    }

    fn export_pages(&mut self, runtime: &HostMmuRuntime) -> Result<(), String> {
        let count = self
            .returns
            .iter()
            .try_fold(0usize, |sum, item| {
                sum.checked_add(item.snapshot.canonical_page_order.len())
            })
            .ok_or("Host return page count overflow")?;
        self.export_charge = Some(
            resources::claim(ResourceUsage {
                pages: count,
                ..ResourceUsage::default()
            })
            .map_err(|error| error.to_string())?,
        );
        for item in &mut self.returns {
            if item
                .snapshot
                .canonical_page_order
                .iter()
                .any(|page| !runtime.canonical().contains_page(*page))
            {
                return Err("canonical return page is absent".into());
            }
            let frozen: BTreeSet<u32> = item
                .snapshot
                .frozen_by_member
                .iter()
                .flat_map(|(_, pages)| pages.iter().copied())
                .collect();
            if frozen
                .iter()
                .any(|index| *index as usize >= item.snapshot.canonical_page_order.len())
            {
                return Err("frozen canonical return page is out of range".into());
            }
            let clean_pages: Vec<u32> = item
                .snapshot
                .canonical_page_order
                .iter()
                .enumerate()
                .filter_map(|(index, page)| (!frozen.contains(&(index as u32))).then_some(*page))
                .collect();
            let mut clean = if clean_pages.is_empty() {
                Vec::new()
            } else {
                runtime
                    .canonical()
                    .snapshot_pages(&clean_pages)
                    .map_err(|error| error.to_string())?
            }
            .into_iter();
            for index in 0..item.snapshot.canonical_page_order.len() {
                if frozen.contains(&(index as u32)) {
                    // Frozen writes are durable evidence, but their bytes are
                    // deliberately not cache state: resident restore rebuilds
                    // this page from the verified reset recipe.  Keep a zeroed
                    // positional placeholder so the existing store, lease and
                    // publish-after-close contract stays unchanged.
                    item.pages.push(Box::new([0; BACKING_PAGE_SIZE]));
                    #[cfg(feature = "mmu-flow-profile")]
                    {
                        crate::core::mmu_flow_profile::increment(
                            crate::core::mmu_flow_profile::Counter::CanonicalResetPagesElided,
                        );
                        crate::core::mmu_flow_profile::increment_by(
                            crate::core::mmu_flow_profile::Counter::CanonicalResetBytesElided,
                            BACKING_PAGE_SIZE as u64,
                        );
                    }
                } else {
                    item.pages.push(
                        clean
                            .next()
                            .expect("canonical clean snapshot cardinality was precomputed"),
                    );
                }
            }
        }
        Ok(())
    }

    /// Caller has destroyed all old aliases, offsets and runtime owners. A
    /// successful record is removed immediately; subsequent failures cannot
    /// replay a return or consume a lease twice.
    pub(crate) fn publish_after_close(&mut self) -> Result<(), String> {
        if !self.exported {
            return Err("Host return attempted before export".into());
        }
        while let Some(item) = self.returns.front_mut() {
            let snapshot = &item.snapshot;
            let lease = snapshot.store_backing_id.zip(snapshot.store_lease);
            let (_, discarded) = self
                .store
                .lock()
                .map_err(|_| "Host backing store poisoned")?
                .return_host_pages(
                    BackingReturn {
                        key: snapshot.domain_load_key,
                        member_count: snapshot.member_count,
                        lease,
                        frozen: &snapshot.frozen_by_member,
                    },
                    &mut item.pages,
                )
                .map_err(|error| format!("Host backing return: {error}"))?;
            // Payload destruction is outside the metadata lock.
            drop(discarded);
            if let Some(pair) = lease {
                self.outstanding.retain(|entry| *entry != pair);
            }
            self.returns.pop_front();
        }
        while let Some((_, lease)) = self.outstanding.last().copied() {
            self.store
                .lock()
                .map_err(|_| "Host backing store poisoned")?
                .quarantine_leased(lease)
                .map_err(|error| format!("Host backing quarantine: {error}"))?;
            self.outstanding.pop();
        }
        self.export_charge = None;
        Ok(())
    }
}

impl Drop for PendingHostHandoff {
    fn drop(&mut self) {
        // Abandoning a failed VM must not turn a pending payload into reusable
        // cache bytes. Normal cleanup reports errors; Drop is best effort only.
        if self.outstanding.is_empty() {
            return;
        }
        if let Ok(mut store) = self.store.lock() {
            for (_, lease) in self.outstanding.drain(..) {
                if let Err(error) = store.quarantine_leased(lease) {
                    eprintln!("Host backing abandon quarantine failed: {error}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::backing_store::{ArenaConfig, BackingState, BackingStoreError};

    #[test]
    fn host_return_is_atomic_on_capacity_and_lease_errors() {
        let mut store = HostBackingStore::with_config(ArenaConfig {
            arena_capacity_pages: 1,
            low_watermark_pages: 1,
            high_watermark_pages: 1,
        })
        .unwrap();
        let mut pages = vec![Box::new([0x51; BACKING_PAGE_SIZE])];
        let (id, discarded) = store
            .return_host_pages(
                BackingReturn {
                    key: [1; 32],
                    member_count: 1,
                    lease: None,
                    frozen: &[],
                },
                &mut pages,
            )
            .unwrap();
        assert!(pages.is_empty() && discarded.is_empty());
        let lease = store.lease(id).unwrap();
        pages = store.take_pages(id).unwrap();
        let before = format!("{store:?}");
        let pointer = pages[0].as_ptr();
        for (key, returned_lease, expected) in [
            ([2; 32], None, BackingStoreError::OutOfCapacity),
            ([2; 32], Some((id, lease)), BackingStoreError::InvalidState),
        ] {
            assert_eq!(
                store
                    .return_host_pages(
                        BackingReturn {
                            key,
                            member_count: 1,
                            lease: returned_lease,
                            frozen: &[],
                        },
                        &mut pages
                    )
                    .unwrap_err(),
                expected
            );
            assert_eq!(format!("{store:?}"), before);
            assert_eq!(pages[0].as_ptr(), pointer);
            assert_eq!(pages[0][0], 0x51);
        }
        let (returned, _) = store
            .return_host_pages(
                BackingReturn {
                    key: [1; 32],
                    member_count: 1,
                    lease: Some((id, lease)),
                    frozen: &[],
                },
                &mut pages,
            )
            .unwrap();
        assert_eq!(returned, id);
        assert_eq!(store.resident_page_count(), 1);
        assert_eq!(store.retired_resident_pages(), 1);
        assert_eq!(store.state(id), Some(BackingState::RetiredResident));
        let next = store.lease(id).unwrap();
        pages = store.take_pages(id).unwrap();
        assert_ne!(next, lease);
        assert_eq!(
            store
                .return_host_pages(
                    BackingReturn {
                        key: [1; 32],
                        member_count: 1,
                        lease: Some((id, lease)),
                        frozen: &[],
                    },
                    &mut pages
                )
                .unwrap_err(),
            BackingStoreError::InvalidState
        );
        store.quarantine_leased(next).unwrap();
    }

    #[test]
    fn host_return_watermark_eviction_moves_payload_outside_metadata_lock() {
        let mut store = HostBackingStore::with_config(ArenaConfig {
            arena_capacity_pages: 3,
            low_watermark_pages: 1,
            high_watermark_pages: 2,
        })
        .unwrap();
        let mut ids = Vec::new();
        for value in 1..=3 {
            let mut pages = vec![Box::new([value; BACKING_PAGE_SIZE])];
            let (id, discarded) = store
                .return_host_pages(
                    BackingReturn {
                        key: [value; 32],
                        member_count: 1,
                        lease: None,
                        frozen: &[],
                    },
                    &mut pages,
                )
                .unwrap();
            ids.push(id);
            if value < 3 {
                assert!(discarded.is_empty());
            } else {
                assert_eq!(discarded.len(), 2);
                assert_eq!(discarded[0][0], 1);
                assert_eq!(discarded[1][0], 2);
            }
        }
        assert_eq!(store.resident_page_count(), 1);
        assert_eq!(store.retired_resident_pages(), 1);
        assert_eq!(store.state(ids[0]), Some(BackingState::Evicted));
        assert_eq!(store.state(ids[1]), Some(BackingState::Evicted));
        assert_eq!(store.state(ids[2]), Some(BackingState::RetiredResident));
    }
}
