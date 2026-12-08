//! Cross-transaction host backing store and exclusive transaction lease.
//!
//! This is the durable owner of retired slot backings (AD-3): it survives the
//! transaction-local `GuestMemory` teardown and lets a later transaction re-lease
//! the same backing by stable `DomainLoadKey`. The arena pages are `Box`ed so each
//! page allocation is address-stable for the lifetime of its backing; a page is
//! addressed by a copyable [`PageHandle`] throughout an active lease.

use std::collections::{BTreeMap, BTreeSet};

use super::domain_load::{BackingId, MemberIndex};

/// Size of one arena page. Must match the VM page size; enforced by the caller
/// at arena configuration time (Story 19.5 owns watermark policy).
pub const BACKING_PAGE_SIZE: usize = 4096;

/// Lifecycle state of one host backing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackingState {
    /// Executing in exactly one transaction / VM.
    Active,
    /// Retired after a committed transaction and parked in the pool.
    RetiredResident,
    /// Physically reclaimed; only the stable key and member directory remain.
    Evicted,
    /// Reclaimed after a failed transaction; pages must never be re-read.
    Quarantined,
}

/// A stable, copyable arena page handle. Valid while the backing holds the page;
/// the address stays stable for the backing's lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PageHandle {
    pub backing_id: BackingId,
    pub backend_page: u32,
}

/// Opaque exclusive lease token minted when a retired backing is activated.
///
/// The fields are private so a caller cannot forge a lease; the store only ever
/// honours the exact token it minted, and each token is single-use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransactionLease {
    backing_id: BackingId,
    epoch: u64,
}

/// Host return metadata, separate from VM-private absolute page coordinates.
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
pub(crate) struct BackingReturn<'a> {
    pub key: [u8; 32],
    pub member_count: u32,
    pub lease: Option<(BackingId, TransactionLease)>,
    pub frozen: &'a [(MemberIndex, Vec<u32>)],
}

/// Failures surfaced by the backing store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BackingStoreError {
    #[error("arena configuration is invalid (watermarks or capacity)")]
    InvalidConfig,
    #[error("backing store is at capacity and cannot publish the backing")]
    OutOfCapacity,
    #[error("backing not found")]
    NotFound,
    #[error("backing is not in the state required for this transition")]
    InvalidState,
    #[error("backing is already leased to an active VM")]
    AlreadyLeased,
    #[error("page handle is out of range for this backing")]
    PageOutOfRange,
    #[error("accounting counter overflow or underflow")]
    CountOverflow,
}

/// Arena geometry and watermark policy for one backing store.
///
/// Watermarks are placeholder bounds this Story fixes at defaults; automatic
/// high/low-watermark eviction is delivered by Story 19.5. The capacity and
/// watermark ordering is still validated so an invalid configuration fails
/// closed before any transaction executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArenaConfig {
    /// Maximum number of resident arena pages the store may hold at once.
    pub arena_capacity_pages: u32,
    /// Low watermark: automatic eviction stops once residency drops to this.
    pub low_watermark_pages: u32,
    /// High watermark: automatic eviction triggers when residency reaches this.
    pub high_watermark_pages: u32,
}

impl Default for ArenaConfig {
    fn default() -> Self {
        Self {
            // Placeholder bound: 1 Mi pages = 4 GiB. Story 19.5 owns real policy.
            arena_capacity_pages: crate::project_configuration::ARENA_CAPACITY_PAGES,
            low_watermark_pages: 0,
            high_watermark_pages: crate::project_configuration::ARENA_CAPACITY_PAGES,
        }
    }
}

impl ArenaConfig {
    /// Fail closed on any config that would make `low_watermark <=
    /// high_watermark <= arena_capacity` false, or that cannot hold one page.
    pub fn validate(&self) -> Result<(), BackingStoreError> {
        if self.arena_capacity_pages == 0
            || self.low_watermark_pages > self.high_watermark_pages
            || self.high_watermark_pages > self.arena_capacity_pages
        {
            return Err(BackingStoreError::InvalidConfig);
        }
        Ok(())
    }
}

#[derive(Debug)]
struct BackingRecord {
    key: [u8; 32],
    member_count: u32,
    /// Logical arena-page footprint. Fixed at publish time and unchanged by
    /// [`Self::take_pages`], which empties `pages` while the bytes are resident
    /// exclusively in the active VM's `GuestMemory`.
    page_count: u32,
    /// Address-stable arena pages. Empty while the backing is leased out to an
    /// active VM (the bytes live only in that VM's `GuestMemory`).
    pages: Vec<Box<[u8; BACKING_PAGE_SIZE]>>,
    state: BackingState,
    lease: Option<TransactionLease>,
    /// member_index -> frozen dirty backend pages captured at retire.
    frozen_dirty: BTreeMap<u32, BTreeSet<u32>>,
    retire_ordinal: u64,
}

/// The durable cross-transaction owner of retired slot backings.
#[derive(Debug)]
pub struct HostBackingStore {
    config: ArenaConfig,
    /// Total arena pages currently allocated across every backing (active +
    /// retired resident). This is a live accounting counter used for capacity
    /// checks; `retired_resident_bytes` is the authoritative retired-only
    /// counter.
    resident_page_count: u32,
    /// Bytes of retired resident pages (retired_resident_pages * PAGE_SIZE).
    /// Decremented on restore/evict, incremented on retire. Never modified by
    /// active or quarantined transitions.
    retired_resident_pages: u32,
    backings: BTreeMap<BackingId, BackingRecord>,
    next_backing_id: u64,
    next_retire_ordinal: u64,
    next_lease_epoch: u64,
}

impl Default for HostBackingStore {
    fn default() -> Self {
        Self::new()
    }
}

impl HostBackingStore {
    /// Atomically attach/publish AND retire a Host-owned return. All validation,
    /// capacity arithmetic and victim selection precede taking the caller's
    /// pages. On Err both the payload and this store are unchanged, so a VM can
    /// retry after its canonical mappings have already been destroyed.
    /// Evicted payloads are returned for disposal outside the metadata lock.
    #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn return_host_pages(
        &mut self,
        info: BackingReturn<'_>,
        pages: &mut Vec<Box<[u8; BACKING_PAGE_SIZE]>>,
    ) -> Result<(BackingId, Vec<Box<[u8; BACKING_PAGE_SIZE]>>), BackingStoreError> {
        self.config.validate()?;
        let count = u32::try_from(pages.len()).map_err(|_| BackingStoreError::CountOverflow)?;
        if count == 0 || info.member_count == 0 {
            return Err(BackingStoreError::InvalidState);
        }
        Self::validate_frozen(info.member_count, count, info.frozen)?;
        let resident_sum = self
            .backings
            .values()
            .filter(|b| {
                matches!(
                    b.state,
                    BackingState::Active | BackingState::RetiredResident
                )
            })
            .try_fold(0u32, |sum, b| sum.checked_add(b.page_count))
            .ok_or(BackingStoreError::CountOverflow)?;
        let retired_sum = self
            .backings
            .values()
            .filter(|b| b.state == BackingState::RetiredResident)
            .try_fold(0u32, |sum, b| sum.checked_add(b.page_count))
            .ok_or(BackingStoreError::CountOverflow)?;
        if resident_sum != self.resident_page_count || retired_sum != self.retired_resident_pages {
            return Err(BackingStoreError::CountOverflow);
        }
        let id = if let Some((id, lease)) = info.lease {
            let old = self.backings.get(&id).ok_or(BackingStoreError::NotFound)?;
            if lease.backing_id != id
                || old.lease != Some(lease)
                || old.state != BackingState::Active
                || !old.pages.is_empty()
                || old.page_count != count
                || old.key != info.key
                || old.member_count != info.member_count
            {
                return Err(BackingStoreError::InvalidState);
            }
            id
        } else {
            BackingId(self.next_backing_id)
        };
        let next_id = if info.lease.is_none() {
            self.next_backing_id
                .checked_add(1)
                .ok_or(BackingStoreError::CountOverflow)?
        } else {
            self.next_backing_id
        };
        let next_ordinal = self
            .next_retire_ordinal
            .checked_add(1)
            .ok_or(BackingStoreError::CountOverflow)?;
        let mut resident = resident_sum
            .checked_add(if info.lease.is_none() { count } else { 0 })
            .ok_or(BackingStoreError::CountOverflow)?;
        let mut retired = retired_sum
            .checked_add(count)
            .ok_or(BackingStoreError::CountOverflow)?;
        let mut victims = Vec::new();
        if resident > self.config.arena_capacity_pages {
            if retired_sum <= self.config.low_watermark_pages {
                return Err(BackingStoreError::OutOfCapacity);
            }
            let victim = self
                .find_eviction_victim()
                .ok_or(BackingStoreError::OutOfCapacity)?;
            let released = self.backings[&victim].page_count;
            resident = resident
                .checked_sub(released)
                .ok_or(BackingStoreError::CountOverflow)?;
            retired = retired
                .checked_sub(released)
                .ok_or(BackingStoreError::CountOverflow)?;
            if resident > self.config.arena_capacity_pages {
                return Err(BackingStoreError::OutOfCapacity);
            }
            victims.push(victim);
        }
        if retired > self.config.high_watermark_pages {
            let mut choices: Vec<_> = self
                .backings
                .iter()
                .filter(|(id, b)| b.state == BackingState::RetiredResident && !victims.contains(id))
                .map(|(&id, b)| (b.retire_ordinal, id, b.page_count))
                .collect();
            choices.push((self.next_retire_ordinal, id, count));
            choices.sort_unstable();
            for (_, victim, released) in choices {
                if retired <= self.config.low_watermark_pages {
                    break;
                }
                resident = resident
                    .checked_sub(released)
                    .ok_or(BackingStoreError::CountOverflow)?;
                retired = retired
                    .checked_sub(released)
                    .ok_or(BackingStoreError::CountOverflow)?;
                victims.push(victim);
            }
        }
        // No fallible step below this point. Byte payloads move, never clone.
        let record = BackingRecord {
            key: info.key,
            member_count: info.member_count,
            page_count: count,
            pages: std::mem::take(pages),
            state: BackingState::RetiredResident,
            lease: None,
            frozen_dirty: info
                .frozen
                .iter()
                .map(|(member, pages)| (member.0, pages.iter().copied().collect()))
                .collect(),
            retire_ordinal: self.next_retire_ordinal,
        };
        self.backings.insert(id, record);
        self.next_backing_id = next_id;
        self.next_retire_ordinal = next_ordinal;
        self.resident_page_count = resident;
        self.retired_resident_pages = retired;
        let mut discarded = Vec::new();
        for victim in victims {
            let old = self
                .backings
                .get_mut(&victim)
                .expect("validated eviction victim");
            discarded.append(&mut old.pages);
            old.frozen_dirty.clear();
            old.state = BackingState::Evicted;
        }
        Ok((id, discarded))
    }

    pub fn new() -> Self {
        Self::with_config(ArenaConfig::default()).expect("default arena config is valid")
    }

    /// Build a store with an explicit arena geometry. Fails closed before any
    /// transaction executes when `low_watermark <= high_watermark <=
    /// arena_capacity` does not hold, rather than deferring the error to run time.
    pub fn with_config(config: ArenaConfig) -> Result<Self, BackingStoreError> {
        config.validate()?;
        Ok(Self {
            config,
            resident_page_count: 0,
            retired_resident_pages: 0,
            backings: BTreeMap::new(),
            next_backing_id: 1,
            next_retire_ordinal: 1,
            next_lease_epoch: 1,
        })
    }

    #[must_use]
    pub fn arena_config(&self) -> ArenaConfig {
        self.config
    }

    #[must_use]
    pub fn resident_page_count(&self) -> u32 {
        self.resident_page_count
    }

    /// Retired resident bytes. Computed from the retired-only page counter to
    /// avoid a second mutable source of truth. On the extremely unlikely
    /// retired-page-count overflow this returns `u32::MAX` as a sentinel so
    /// callers can distinguish "counter saturated" from "no retired bytes"
    /// without a second return slot; the capacity validator prevents normal
    /// operation from ever approaching that bound.
    #[must_use]
    pub fn retired_resident_bytes(&self) -> u32 {
        self.retired_resident_pages
            .checked_mul(BACKING_PAGE_SIZE as u32)
            .unwrap_or(u32::MAX)
    }

    /// Retired resident page count. Exposed for tests that assert page-level
    /// conservation without byte-unit round-trip.
    #[must_use]
    pub fn retired_resident_pages(&self) -> u32 {
        self.retired_resident_pages
    }

    /// Whether post-retire eviction is currently required. Compares page
    /// counts directly to avoid a second byte-unit multiplication.
    #[must_use]
    pub fn needs_eviction(&self) -> bool {
        self.retired_resident_pages > self.config.high_watermark_pages
    }

    /// Return the next eligible eviction victim, if any. Ordering is strictly
    /// `(retire_ordinal, backing_id)` ascending across all RetiredResident
    /// backings; Active / Leased / Quarantined backings are skipped.
    #[must_use]
    pub fn find_eviction_victim(&self) -> Option<BackingId> {
        self.backings
            .iter()
            .filter(|(_id, record)| record.state == BackingState::RetiredResident)
            .min_by_key(|(id, record)| (record.retire_ordinal, id.0))
            .map(|(id, _)| *id)
    }

    /// Return the `retire_ordinal` assigned to this backing, if it has ever been
    /// retired. `None` for active backings that were never through the retire
    /// transition.
    #[must_use]
    pub fn retire_ordinal(&self, id: BackingId) -> Option<u64> {
        self.backings
            .get(&id)
            .filter(|b| b.retire_ordinal != 0)
            .map(|b| b.retire_ordinal)
    }

    /// Publish a new active backing with `page_count` zero-initialized arena pages.
    pub fn publish(
        &mut self,
        key: [u8; 32],
        member_count: u32,
        page_count: u32,
    ) -> Result<BackingId, BackingStoreError> {
        let pages = (0..page_count)
            .map(|_| Box::new([0u8; BACKING_PAGE_SIZE]))
            .collect();
        self.publish_inner(key, member_count, pages)
    }

    /// Publish a new active backing carrying the byte pages already detached
    /// from a retiring VM. Unlike [`Self::publish`], the arena footprint is not
    /// zero-initialized first: the caller owns the pages, so the store only
    /// registers the stable key, member directory, and canonical page order.
    /// This keeps page construction out of the global metadata lock (AD-5) and
    /// avoids a second arena allocation for the same bytes.
    pub fn publish_with_pages(
        &mut self,
        key: [u8; 32],
        member_count: u32,
        pages: Vec<Box<[u8; BACKING_PAGE_SIZE]>>,
    ) -> Result<BackingId, BackingStoreError> {
        self.publish_inner(key, member_count, pages)
    }

    /// Shared core for [`Self::publish`] and [`Self::publish_with_pages`]:
    /// capacity check, id mint, resident accounting, record insert. On
    /// `OutOfCapacity`, if `retired_resident_bytes > low_watermark` and an
    /// eligible victim exists, evict exactly one before retrying once.
    fn publish_inner(
        &mut self,
        key: [u8; 32],
        member_count: u32,
        pages: Vec<Box<[u8; BACKING_PAGE_SIZE]>>,
    ) -> Result<BackingId, BackingStoreError> {
        self.config.validate()?;
        let page_count = pages.len() as u32;
        let mut resident = self
            .resident_page_count
            .checked_add(page_count)
            .ok_or(BackingStoreError::OutOfCapacity)?;
        if resident > self.config.arena_capacity_pages {
            // Allocation pressure: try to evict one victim using the same
            // (retire_ordinal, backing_id) ordering that post-retire eviction
            // uses, then retry exactly once.
            if self.retired_resident_pages <= self.config.low_watermark_pages
                || self.find_eviction_victim().is_none()
            {
                return Err(BackingStoreError::OutOfCapacity);
            }
            let victim = self.find_eviction_victim().unwrap();
            self.evict_inner(victim)?;
            resident = self
                .resident_page_count
                .checked_add(page_count)
                .ok_or(BackingStoreError::OutOfCapacity)?;
            if resident > self.config.arena_capacity_pages {
                return Err(BackingStoreError::OutOfCapacity);
            }
        }
        let id = BackingId(self.next_backing_id);
        self.next_backing_id = self
            .next_backing_id
            .checked_add(1)
            .ok_or(BackingStoreError::CountOverflow)?;
        self.resident_page_count = resident;
        self.backings.insert(
            id,
            BackingRecord {
                key,
                member_count,
                page_count,
                pages,
                state: BackingState::Active,
                lease: None,
                frozen_dirty: BTreeMap::new(),
                retire_ordinal: 0,
            },
        );
        Ok(id)
    }

    #[must_use]
    pub fn state(&self, id: BackingId) -> Option<BackingState> {
        self.backings.get(&id).map(|record| record.state)
    }

    #[must_use]
    pub fn key(&self, id: BackingId) -> Option<[u8; 32]> {
        self.backings.get(&id).map(|record| record.key)
    }

    #[must_use]
    pub fn member_count(&self, id: BackingId) -> Option<u32> {
        self.backings.get(&id).map(|record| record.member_count)
    }

    #[must_use]
    pub fn page_count(&self, id: BackingId) -> Option<u32> {
        self.backings.get(&id).map(|record| record.page_count)
    }

    /// Mint a stable handle for `page`, validating it stays within the arena.
    pub fn page_handle(&self, id: BackingId, page: u32) -> Result<PageHandle, BackingStoreError> {
        let backing = self.backings.get(&id).ok_or(BackingStoreError::NotFound)?;
        if page >= backing.page_count {
            return Err(BackingStoreError::PageOutOfRange);
        }
        Ok(PageHandle {
            backing_id: id,
            backend_page: page,
        })
    }

    pub fn write_page(
        &mut self,
        handle: PageHandle,
        data: &[u8; BACKING_PAGE_SIZE],
    ) -> Result<(), BackingStoreError> {
        let backing = self
            .backings
            .get_mut(&handle.backing_id)
            .ok_or(BackingStoreError::NotFound)?;
        if backing.state != BackingState::Active {
            return Err(BackingStoreError::InvalidState);
        }
        let page = backing
            .pages
            .get_mut(handle.backend_page as usize)
            .ok_or(BackingStoreError::PageOutOfRange)?;
        page.copy_from_slice(data);
        Ok(())
    }

    pub fn read_page(
        &self,
        handle: PageHandle,
    ) -> Result<&[u8; BACKING_PAGE_SIZE], BackingStoreError> {
        let backing = self
            .backings
            .get(&handle.backing_id)
            .ok_or(BackingStoreError::NotFound)?;
        backing
            .pages
            .get(handle.backend_page as usize)
            .map(|page| page.as_ref())
            .ok_or(BackingStoreError::PageOutOfRange)
    }

    /// Validate a frozen dirty set before committing it into a backing. An
    /// out-of-range member or a page index past the arena footprint would later
    /// be read back as clean (skipping a required reconstruct) or reused past the
    /// backing, so the transition fails closed instead of recording it.
    fn validate_frozen(
        member_count: u32,
        page_count: u32,
        frozen: &[(MemberIndex, Vec<u32>)],
    ) -> Result<(), BackingStoreError> {
        for (member, pages) in frozen {
            if member.0 >= member_count {
                return Err(BackingStoreError::InvalidState);
            }
            for page in pages {
                if *page >= page_count {
                    return Err(BackingStoreError::PageOutOfRange);
                }
            }
        }
        Ok(())
    }

    /// ACTIVE → RETIRED_RESIDENT, freezing the per-member dirty sets for the
    /// committing transaction's epoch. On success, retired_resident_pages
    /// increases by this backing's page count and the post-retire eviction
    /// loop runs synchronously if the high watermark has been crossed.
    pub fn retire(
        &mut self,
        id: BackingId,
        frozen: &[(MemberIndex, Vec<u32>)],
    ) -> Result<(), BackingStoreError> {
        let backing = self
            .backings
            .get_mut(&id)
            .ok_or(BackingStoreError::NotFound)?;
        if backing.state != BackingState::Active || backing.lease.is_some() {
            return Err(BackingStoreError::InvalidState);
        }
        Self::validate_frozen(backing.member_count, backing.page_count, frozen)?;
        let ordinal = self
            .next_retire_ordinal
            .checked_add(0)
            .ok_or(BackingStoreError::CountOverflow)?;
        self.next_retire_ordinal = self
            .next_retire_ordinal
            .checked_add(1)
            .ok_or(BackingStoreError::CountOverflow)?;
        backing.frozen_dirty = frozen
            .iter()
            .map(|(member, pages)| (member.0, pages.iter().copied().collect()))
            .collect();
        backing.state = BackingState::RetiredResident;
        backing.retire_ordinal = ordinal;
        // Accounting: retired_resident_pages increases by this backing's page
        // count. Fail closed if the counter would overflow.
        self.retired_resident_pages = self
            .retired_resident_pages
            .checked_add(backing.page_count)
            .ok_or(BackingStoreError::CountOverflow)?;
        // Synchronous post-retire eviction: must run with the store lock held
        // so `retired_resident_pages` stays monotone through the loop.
        self.post_retire_evict()?;
        Ok(())
    }

    #[must_use]
    pub fn frozen_dirty_pages(&self, id: BackingId, member: MemberIndex) -> Option<&BTreeSet<u32>> {
        self.backings.get(&id)?.frozen_dirty.get(&member.0)
    }

    /// Resolve a retired backing by stable key, if it is parked in the pool.
    #[must_use]
    pub fn lookup_retired_by_key(&self, key: [u8; 32]) -> Option<BackingId> {
        self.backings.iter().find_map(|(id, record)| {
            (record.state == BackingState::RetiredResident && record.key == key).then_some(*id)
        })
    }

    /// Whether an earlier resident generation for `key` was evicted. The
    /// stable identity remains so RESTORE can take the canonical cold path.
    #[must_use]
    pub fn has_evicted_by_key(&self, key: [u8; 32]) -> bool {
        self.backings
            .values()
            .any(|record| record.state == BackingState::Evicted && record.key == key)
    }

    /// RETIRED_RESIDENT → ACTIVE under an exclusive, single-use lease. Also
    /// decrements retired_resident_pages since the backing is no longer in the
    /// pool.
    pub fn lease(&mut self, id: BackingId) -> Result<TransactionLease, BackingStoreError> {
        let backing = self
            .backings
            .get_mut(&id)
            .ok_or(BackingStoreError::NotFound)?;
        if backing.lease.is_some() {
            return Err(BackingStoreError::AlreadyLeased);
        }
        if backing.state != BackingState::RetiredResident {
            return Err(BackingStoreError::InvalidState);
        }
        let lease = TransactionLease {
            backing_id: id,
            epoch: self.next_lease_epoch,
        };
        self.next_lease_epoch = self
            .next_lease_epoch
            .checked_add(1)
            .ok_or(BackingStoreError::CountOverflow)?;
        // Subtract this backing's page count from the retired resident pool.
        self.retired_resident_pages = self
            .retired_resident_pages
            .checked_sub(backing.page_count)
            .ok_or(BackingStoreError::CountOverflow)?;
        backing.lease = Some(lease);
        backing.state = BackingState::Active;
        Ok(lease)
    }

    #[must_use]
    pub fn is_leased(&self, id: BackingId) -> bool {
        self.backings
            .get(&id)
            .is_some_and(|record| record.lease.is_some())
    }

    /// Whether any backing currently holds an outstanding lease. Used by the
    /// AD-3 reclaim protocol to decide whether a transaction has crossed the
    /// arena/lease boundary and therefore has resident pages to detach.
    #[must_use]
    pub fn has_any_lease(&self) -> bool {
        self.backings.values().any(|record| record.lease.is_some())
    }

    /// ACTIVE → bytes leave the store. Moves the backing's resident byte pages
    /// out to the caller (the active VM), which adopts them into its
    /// `GuestMemory`. The store keeps the logical page count and every stable
    /// [`PageHandle`], but holds no bytes while the lease is outstanding, so the
    /// executing VM has exclusive ownership of every arena byte.
    ///
    /// Fails closed if the pages are already checked out (a second take) or if
    /// the backing is not executing.
    pub fn take_pages(
        &mut self,
        id: BackingId,
    ) -> Result<Vec<Box<[u8; BACKING_PAGE_SIZE]>>, BackingStoreError> {
        let backing = self
            .backings
            .get_mut(&id)
            .ok_or(BackingStoreError::NotFound)?;
        if backing.state != BackingState::Active {
            return Err(BackingStoreError::InvalidState);
        }
        // Validate the arena footprint before moving any byte out. A second take
        // (pages already emptied) or a length mismatch fails without discarding
        // the caller's only copy of the resident bytes.
        if backing.pages.len() as u32 != backing.page_count {
            return Err(BackingStoreError::InvalidState);
        }
        Ok(std::mem::take(&mut backing.pages))
    }

    /// ACTIVE → bytes return to the store. Attaches the byte pages released by
    /// the active VM during retirement; the page count must match the backing's
    /// fixed arena footprint so a partial or duplicated transfer fails closed.
    pub fn attach_pages(
        &mut self,
        id: BackingId,
        pages: Vec<Box<[u8; BACKING_PAGE_SIZE]>>,
    ) -> Result<(), BackingStoreError> {
        let backing = self
            .backings
            .get_mut(&id)
            .ok_or(BackingStoreError::NotFound)?;
        if backing.state != BackingState::Active {
            return Err(BackingStoreError::InvalidState);
        }
        if pages.len() as u32 != backing.page_count {
            return Err(BackingStoreError::InvalidState);
        }
        backing.pages = pages;
        Ok(())
    }

    /// ACTIVE(leased) → RETIRED_RESIDENT, recycling the retained backing with a
    /// fresh frozen dirty set for the next transaction. On success,
    /// retired_resident_pages increases by this backing's page count and the
    /// post-retire eviction loop runs synchronously if the high watermark has
    /// been crossed.
    pub fn retire_leased(
        &mut self,
        lease: TransactionLease,
        frozen: &[(MemberIndex, Vec<u32>)],
    ) -> Result<(), BackingStoreError> {
        let backing = self
            .backings
            .get_mut(&lease.backing_id)
            .ok_or(BackingStoreError::NotFound)?;
        if backing.state != BackingState::Active || backing.lease != Some(lease) {
            return Err(BackingStoreError::InvalidState);
        }
        Self::validate_frozen(backing.member_count, backing.page_count, frozen)?;
        let ordinal = self
            .next_retire_ordinal
            .checked_add(0)
            .ok_or(BackingStoreError::CountOverflow)?;
        self.next_retire_ordinal = self
            .next_retire_ordinal
            .checked_add(1)
            .ok_or(BackingStoreError::CountOverflow)?;
        backing.frozen_dirty = frozen
            .iter()
            .map(|(member, pages)| (member.0, pages.iter().copied().collect()))
            .collect();
        backing.state = BackingState::RetiredResident;
        backing.lease = None;
        backing.retire_ordinal = ordinal;
        self.retired_resident_pages = self
            .retired_resident_pages
            .checked_add(backing.page_count)
            .ok_or(BackingStoreError::CountOverflow)?;
        self.post_retire_evict()?;
        Ok(())
    }

    /// ACTIVE(leased) → QUARANTINED after a failed transaction. Pages are dropped
    /// so a later transaction can never observe the failed transaction's bytes;
    /// only the stable key and member directory survive. The backing was leased
    /// (not in the retired pool), so retired_resident_pages is unchanged.
    pub fn quarantine_leased(&mut self, lease: TransactionLease) -> Result<(), BackingStoreError> {
        let backing = self
            .backings
            .get_mut(&lease.backing_id)
            .ok_or(BackingStoreError::NotFound)?;
        if backing.state != BackingState::Active || backing.lease != Some(lease) {
            return Err(BackingStoreError::InvalidState);
        }
        let released = backing.page_count;
        let next_resident = self
            .resident_page_count
            .checked_sub(released)
            .ok_or(BackingStoreError::CountOverflow)?;
        backing.pages.clear();
        backing.frozen_dirty.clear();
        backing.lease = None;
        backing.state = BackingState::Quarantined;
        self.resident_page_count = next_resident;
        Ok(())
    }

    #[cfg(feature = "e07-lifetime-retain")]
    pub(crate) fn discard_superseded_lease(
        &mut self,
        lease: TransactionLease,
    ) -> Result<(), BackingStoreError> {
        let backing = self
            .backings
            .get_mut(&lease.backing_id)
            .ok_or(BackingStoreError::NotFound)?;
        if backing.state != BackingState::Active
            || backing.lease != Some(lease)
            || !backing.pages.is_empty()
        {
            return Err(BackingStoreError::InvalidState);
        }
        let next = self
            .resident_page_count
            .checked_sub(backing.page_count)
            .ok_or(BackingStoreError::CountOverflow)?;
        backing.frozen_dirty.clear();
        backing.lease = None;
        backing.state = BackingState::Evicted;
        self.resident_page_count = next;
        Ok(())
    }

    /// RETIRED_RESIDENT → EVICTED. Drops resident pages but retains the stable key
    /// and member directory for a canonical cold rebuild, and discards the frozen
    /// dirty sets with the physical pages. Also decrements
    /// retired_resident_pages. Internal variant returns `()` for use by
    /// `post_retire_evict` under the same lock.
    fn evict_inner(&mut self, id: BackingId) -> Result<(), BackingStoreError> {
        let backing = self
            .backings
            .get_mut(&id)
            .ok_or(BackingStoreError::NotFound)?;
        if backing.state != BackingState::RetiredResident {
            return Err(BackingStoreError::InvalidState);
        }
        let released = backing.page_count;
        backing.pages.clear();
        backing.frozen_dirty.clear();
        backing.state = BackingState::Evicted;
        self.resident_page_count = self
            .resident_page_count
            .checked_sub(released)
            .ok_or(BackingStoreError::CountOverflow)?;
        self.retired_resident_pages = self
            .retired_resident_pages
            .checked_sub(released)
            .ok_or(BackingStoreError::CountOverflow)?;
        Ok(())
    }

    pub fn evict(&mut self, id: BackingId) -> Result<(), BackingStoreError> {
        self.evict_inner(id)
    }

    /// Synchronous, deterministic eviction loop run after every retire commit.
    /// While retired_resident_pages exceeds high_watermark_pages, the next
    /// eligible RetiredResident victim is evicted by strict (retire_ordinal,
    /// backing_id) ascending order until either retired_resident_pages <=
    /// low_watermark_pages or no eligible victim remains. Active, leased,
    /// quarantined, and evicted backings are skipped.
    ///
    /// Any single-victim eviction failure short-circuits the loop and returns
    /// an error; the bytes of victims already evicted in this call are
    /// accounted and the store remains internally consistent.
    fn post_retire_evict(&mut self) -> Result<(), BackingStoreError> {
        if self.retired_resident_pages <= self.config.high_watermark_pages {
            return Ok(());
        }
        loop {
            match self.find_eviction_victim() {
                Some(victim) => self.evict_inner(victim)?,
                None => return Ok(()),
            }
            if self.retired_resident_pages <= self.config.low_watermark_pages {
                return Ok(());
            }
        }
    }
}

#[cfg(all(test, feature = "e07-lifetime-retain"))]
mod lifetime_tests {
    use super::*;

    #[test]
    fn g5_superseded_lease_disposition_is_exact_and_single_use() {
        let mut store = HostBackingStore::new();
        let id = store
            .publish_with_pages([5; 32], 1, vec![Box::new([42; BACKING_PAGE_SIZE])])
            .unwrap();
        store.retire(id, &[]).unwrap();
        let lease = store.lease(id).unwrap();
        assert!(store.discard_superseded_lease(lease).is_err()); // bytes not transferred yet
        let pages = store.take_pages(id).unwrap();
        assert!(store.has_any_lease());
        store.discard_superseded_lease(lease).unwrap();
        assert!(!store.has_any_lease());
        assert_eq!(store.resident_page_count(), 0);
        assert_eq!(store.state(id), Some(BackingState::Evicted));
        assert!(store.discard_superseded_lease(lease).is_err());
        assert_eq!(store.resident_page_count(), 0);
        assert_eq!(pages[0][0], 42); // transaction still owns the old bytes
    }
}
