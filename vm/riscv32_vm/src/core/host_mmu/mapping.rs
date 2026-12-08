//! Candidate-window mapping transaction.
//!
//! A plan installs every page into a fresh `PROT_NONE` reservation. The caller
//! receives a prepared handle only after all aliases succeed, so its current
//! published window remains untouched on any partial failure.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

#[cfg(feature = "host-mmu-diagnostics")]
use super::diagnostics;
use super::{
    BackingPageLease, HOST_PAGE_SIZE, HostMmuError, HostMmuWindow, HostPageProtection,
    InstalledAlias,
};

#[derive(Debug)]
pub struct MappingPlanError {
    operation: &'static str,
    detail: String,
}

impl MappingPlanError {
    fn invalid(detail: impl Into<String>) -> Self {
        Self {
            operation: "validate mapping plan",
            detail: detail.into(),
        }
    }

    fn host(operation: &'static str, error: HostMmuError) -> Self {
        Self {
            operation,
            detail: error.to_string(),
        }
    }

    fn io(operation: &'static str, error: std::io::Error) -> Self {
        Self {
            operation,
            detail: error.to_string(),
        }
    }
}

impl fmt::Display for MappingPlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} failed: {}", self.operation, self.detail)
    }
}

impl std::error::Error for MappingPlanError {}

#[derive(Clone, Copy, Debug)]
struct PlannedPage<'a> {
    backing: &'a BackingPageLease,
    window_offset: usize,
    protection: HostPageProtection,
}

/// A sparse page directory, sorted before publication. Keep the ownership Vec
/// in installation order so reverse cleanup and its retry protocol do not change.
#[derive(Debug)]
struct AliasIndexEntry {
    window_offset: usize,
    alias_index: usize,
}

#[derive(Clone, Copy)]
enum DeltaAliasOrder {
    Ascending,
    Rewound,
    Independent,
}

/// A plan-local lookup cursor, never an access capability. Circular D rebasing
/// rotates otherwise ordered Guest pages once. Allow one rewind, so those plans
/// advance over each old directory entry at most twice. A second descending target
/// selects independent lookup for the rest of the plan, bounding arbitrary
/// installation orders without changing alias ownership or cleanup order.
struct DeltaAliasCursor {
    position: usize,
    previous_offset: usize,
    order: DeltaAliasOrder,
}

impl DeltaAliasCursor {
    fn new() -> Self {
        Self {
            position: 0,
            previous_offset: 0,
            order: DeltaAliasOrder::Ascending,
        }
    }

    #[inline]
    fn lookup(
        &mut self,
        published: &PublishedWindow,
        window_offset: usize,
        mut comparison: impl FnMut(),
    ) -> Option<usize> {
        debug_assert_eq!(window_offset % HOST_PAGE_SIZE, 0);
        if window_offset < self.previous_offset {
            match self.order {
                DeltaAliasOrder::Ascending => {
                    // Seek once rather than rescanning the prefix: a genuinely
                    // descending plan must retain its logarithmic lookup bound.
                    // Zero is already the lower bound of unsigned offsets.
                    self.position = if window_offset == 0 {
                        0
                    } else {
                        published.page_index.partition_point(|entry| {
                            comparison();
                            #[cfg(test)]
                            LOOKUP_COMPARISONS.with(|count| count.set(count.get() + 1));
                            entry.window_offset < window_offset
                        })
                    };
                    self.order = DeltaAliasOrder::Rewound;
                }
                DeltaAliasOrder::Rewound => self.order = DeltaAliasOrder::Independent,
                DeltaAliasOrder::Independent => {}
            }
        }
        self.previous_offset = window_offset;
        if matches!(self.order, DeltaAliasOrder::Independent) {
            return published.alias_index_for_range_observed(window_offset, 1, comparison);
        }
        while let Some(entry) = published.page_index.get(self.position) {
            comparison();
            #[cfg(test)]
            LOOKUP_COMPARISONS.with(|count| count.set(count.get() + 1));
            match entry.window_offset.cmp(&window_offset) {
                std::cmp::Ordering::Less => self.position += 1,
                std::cmp::Ordering::Greater => return None,
                std::cmp::Ordering::Equal => {
                    // Partial cleanup may leave a directory entry after its
                    // owner was popped. Preserve the checked owner/range lookup.
                    let alias = published.aliases.get(entry.alias_index)?;
                    return alias_contains(alias, window_offset, 1).then_some(entry.alias_index);
                }
            }
        }
        None
    }
}

/// Classification of a candidate against a live window.  It intentionally
/// contains no Host addresses or alias owners: install decides whether the
/// classified mutation can be applied under the runtime write barrier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MappingDeltaKind {
    Exact,
    PermissionOnly,
    Replace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProtectionUpdate {
    guest_base: u32,
    window_length: usize,
    window_offset: usize,
    before: HostPageProtection,
    after: HostPageProtection,
}

#[derive(Debug)]
struct AliasIdentity {
    backing: BackingPageLease,
    protection: HostPageProtection,
}

#[derive(Debug)]
enum AliasUpdate {
    Protect(ProtectionUpdate),
    Add {
        window_offset: usize,
        after: AliasIdentity,
    },
    Remove {
        window_offset: usize,
        before: AliasIdentity,
    },
    Replace {
        window_offset: usize,
        before: AliasIdentity,
        after: AliasIdentity,
    },
}

impl AliasUpdate {
    fn revoked_offset(&self) -> Option<usize> {
        match self {
            Self::Remove { window_offset, .. } | Self::Replace { window_offset, .. } => {
                Some(*window_offset)
            }
            _ => None,
        }
    }

    fn installed_page(&self) -> Option<PlannedPage<'_>> {
        match self {
            Self::Add {
                window_offset,
                after,
            }
            | Self::Replace {
                window_offset,
                after,
                ..
            } => Some(PlannedPage {
                backing: &after.backing,
                window_offset: *window_offset,
                protection: after.protection,
            }),
            _ => None,
        }
    }
}

/// Owned, prevalidated mutation for one live reservation.  The lease clones
/// pin both the expected old identity and the candidate backing until install
/// either publishes the new generation or quarantines the runtime.
#[derive(Debug)]
pub(crate) struct MappingDelta {
    guest_base: u32,
    window_length: usize,
    updates: Vec<AliasUpdate>,
}

// Classification is not mapping authority: the run installer revalidates
// every lease, range and occupied offset before the syscall.
const MAX_ADD_RUN_PAGES: usize = 64;

#[cfg(any(test, feature = "mmu-flow-profile"))]
fn add_run_end(updates: &[AliasUpdate], start: usize) -> usize {
    let mut end = start + 1;
    while end < updates.len() && end - start < MAX_ADD_RUN_PAGES {
        let (
            AliasUpdate::Add {
                window_offset: previous,
                after: previous_alias,
            },
            AliasUpdate::Add {
                window_offset: next,
                after: next_alias,
            },
        ) = (&updates[end - 1], &updates[end])
        else {
            break;
        };
        if previous.checked_add(HOST_PAGE_SIZE) != Some(*next)
            || previous_alias.protection != next_alias.protection
            || !Arc::ptr_eq(&previous_alias.backing.0.store, &next_alias.backing.0.store)
            || previous_alias
                .backing
                .backing_offset()
                .checked_add(HOST_PAGE_SIZE)
                != Some(next_alias.backing.backing_offset())
        {
            break;
        }
        end += 1;
    }
    end
}

impl MappingDelta {
    pub(crate) fn is_empty(&self) -> bool {
        self.updates.is_empty()
    }

    pub(crate) fn is_permission_only(&self) -> bool {
        self.updates
            .iter()
            .all(|update| matches!(update, AliasUpdate::Protect(_)))
    }
}

impl ProtectionUpdate {
    pub(crate) fn reversed(self) -> Self {
        Self {
            guest_base: self.guest_base,
            window_length: self.window_length,
            window_offset: self.window_offset,
            before: self.after,
            after: self.before,
        }
    }
}

#[cfg(test)]
thread_local! {
    static LOOKUP_COMPARISONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A fully validated description of a new Host-MMU window.
#[derive(Debug)]
pub struct MappingPlan<'a> {
    guest_base: u32,
    window_length: usize,
    occupied_offsets: BTreeSet<usize>,
    pages: Vec<PlannedPage<'a>>,
}

// Compare only plan-owned state. Debug formatting of a backing lease also
// traverses the process-wide budget, which other parallel tests can change.
#[cfg(test)]
#[derive(Debug, Eq, PartialEq)]
pub(super) struct MappingPlanSnapshot {
    guest_base: u32,
    window_length: usize,
    occupied_offsets: BTreeSet<usize>,
    pages: Vec<(*const BackingPageLease, u64, usize, HostPageProtection)>,
}

impl<'a> MappingPlan<'a> {
    #[cfg(test)]
    pub(super) fn snapshot_for_test(&self) -> MappingPlanSnapshot {
        MappingPlanSnapshot {
            guest_base: self.guest_base,
            window_length: self.window_length,
            occupied_offsets: self.occupied_offsets.clone(),
            pages: self
                .pages
                .iter()
                .map(|page| {
                    (
                        page.backing as *const BackingPageLease,
                        page.backing.generation(),
                        page.window_offset,
                        page.protection,
                    )
                })
                .collect(),
        }
    }

    pub fn new(window_length: usize) -> Result<Self, MappingPlanError> {
        Self::new_at_guest_base(0, window_length)
    }

    /// Describe one page-aligned RV32 Guest interval without changing bulk offset semantics.
    pub fn new_at_guest_base(
        guest_base: u32,
        window_length: usize,
    ) -> Result<Self, MappingPlanError> {
        if (guest_base as usize)
            .checked_add(window_length)
            .is_none_or(|end| end > (u32::MAX as usize + 1))
        {
            return Err(MappingPlanError::invalid(
                "linear Guest window exceeds RV32",
            ));
        }
        Self::new_circular_at_guest_base(guest_base, window_length)
    }

    /// Describe a single Host interval whose Guest origin may wrap past 2^32.
    /// Subtraction modulo 2^32 is one-to-one; it never folds unrelated Guest
    /// addresses together. Individual accesses must still not wrap Guest VA.
    pub fn new_circular_at_guest_base(
        guest_base: u32,
        window_length: usize,
    ) -> Result<Self, MappingPlanError> {
        if guest_base as usize % HOST_PAGE_SIZE != 0
            || window_length == 0
            || window_length % HOST_PAGE_SIZE != 0
            || window_length > (u32::MAX as usize + 1)
        {
            return Err(MappingPlanError::invalid(
                "window length must be non-zero and page aligned",
            ));
        }
        Ok(Self {
            guest_base,
            window_length,
            occupied_offsets: BTreeSet::new(),
            pages: Vec::new(),
        })
    }

    pub(crate) fn window_length(&self) -> usize {
        self.window_length
    }

    /// Reuse D capacity at the same circular origin. The minimum is the full
    /// fresh preferred envelope, including future object grants, not merely
    /// today's aliases. Every donor is tested against that original minimum;
    /// an earlier larger donor must not raise the requirement for later ones.
    /// Neither leases nor protections change, and a rejected donor leaves the
    /// plan untouched. Different circular origins deliberately fall back.
    pub(crate) fn retain_circular_capacity(
        &mut self,
        published: &PublishedWindow,
        minimum_length: usize,
    ) -> bool {
        if self.guest_base != published.guest_base
            || minimum_length == 0
            || minimum_length % HOST_PAGE_SIZE != 0
            || minimum_length > published.window.length()
            || self.occupied_offsets.last().is_some_and(|offset| {
                offset.checked_add(HOST_PAGE_SIZE).is_none_or(|end| end > minimum_length)
            })
        {
            return false;
        }
        self.window_length = published.window.length();
        true
    }

    /// Keep an existing reservation only when it contains every actual Guest
    /// page in this candidate. Empty plans have no address requirement: their
    /// one-page fresh placeholder must not force a retained window back to zero.
    /// This changes geometry only, never backing leases or final protections.
    /// Failed containment leaves the complete plan unchanged, including after
    /// an earlier donor changed its capacity.
    pub(crate) fn retain_published_capacity(&mut self, published: &PublishedWindow) -> bool {
        // Identical validated geometry already contains every planned page.
        // Keep the common unchanged-code case free of an occupied-set walk.
        if self.guest_base == published.guest_base
            && self.window_length == published.window.length()
        {
            return true;
        }
        let old_base = self.guest_base as usize;
        let new_base = published.guest_base as usize;
        let new_length = published.window.length();
        let Some(new_end) = new_base
            .checked_add(new_length)
            .filter(|end| *end <= u32::MAX as usize + 1)
        else {
            return false;
        };
        if new_length == 0 {
            return false;
        }
        if let Some((&first, &last)) = self
            .occupied_offsets
            .first()
            .zip(self.occupied_offsets.last())
        {
            let Some(first_guest) = old_base.checked_add(first) else {
                return false;
            };
            let Some(last_end) = old_base
                .checked_add(last)
                .and_then(|start| start.checked_add(HOST_PAGE_SIZE))
            else {
                return false;
            };
            if first_guest < new_base || last_end > new_end {
                return false;
            }
        }
        if old_base != new_base {
            // Validated page bounds above prove this translation for every
            // offset. Build the new set before mutating the page records; the
            // shift is one-to-one and preserves their installation order.
            let occupied_offsets = self
                .occupied_offsets
                .iter()
                .map(|offset| old_base + *offset - new_base)
                .collect();
            for page in &mut self.pages {
                page.window_offset = old_base + page.window_offset - new_base;
            }
            self.occupied_offsets = occupied_offsets;
        }
        self.guest_base = published.guest_base;
        self.window_length = new_length;
        true
    }

    pub fn add_page(
        &mut self,
        backing: &'a BackingPageLease,
        window_offset: usize,
        protection: HostPageProtection,
    ) -> Result<(), MappingPlanError> {
        if window_offset % HOST_PAGE_SIZE != 0
            || window_offset
                .checked_add(HOST_PAGE_SIZE)
                .is_none_or(|end| end > self.window_length)
        {
            return Err(MappingPlanError::invalid(
                "page offset is unaligned or outside the candidate window",
            ));
        }
        if !self.occupied_offsets.insert(window_offset) {
            return Err(MappingPlanError::invalid(
                "two planned pages target the same window offset",
            ));
        }
        self.pages.push(PlannedPage {
            backing,
            window_offset,
            protection,
        });
        Ok(())
    }

    /// Distinguish a pure final-protection change from a backing/layout
    /// replacement.  A later install may optimize only `PermissionOnly`; it
    /// must never infer that classification from equal bytes or offsets.
    pub(crate) fn classify_published(&self, published: &PublishedWindow) -> MappingDeltaKind {
        if self.guest_base != published.guest_base
            || self.window_length != published.window.length()
            || self.pages.len() != published.aliases.len()
        {
            return MappingDeltaKind::Replace;
        }
        let mut permission_only = false;
        for page in &self.pages {
            let Some(alias) = published
                .alias_index_for_range(page.window_offset, 1)
                .and_then(|index| published.aliases.get(index))
            else {
                return MappingDeltaKind::Replace;
            };
            if alias.offset != page.window_offset
                || alias.length != HOST_PAGE_SIZE
                || !alias.maps_backing(page.backing, alias.protection())
            {
                return MappingDeltaKind::Replace;
            }
            permission_only |= alias.protection() != page.protection;
        }
        if permission_only {
            #[cfg(feature = "mmu-flow-profile")]
            super::super::mmu_flow_profile::increment(
                super::super::mmu_flow_profile::Counter::MappingDeltaPermissionOnly,
            );
            MappingDeltaKind::PermissionOnly
        } else {
            #[cfg(feature = "mmu-flow-profile")]
            super::super::mmu_flow_profile::increment(
                super::super::mmu_flow_profile::Counter::MappingDeltaExact,
            );
            MappingDeltaKind::Exact
        }
    }

    /// Return the complete, prevalidated permission-only mutation.  Any
    /// backing/layout change returns `None`; callers that support structural
    /// deltas must classify it through [`Self::mapping_delta`].
    pub(crate) fn protection_updates(
        &self,
        published: &PublishedWindow,
    ) -> Option<Vec<ProtectionUpdate>> {
        (self.classify_published(published) == MappingDeltaKind::PermissionOnly).then(|| {
            self.pages
                .iter()
                .filter_map(|page| {
                    let alias = published
                        .alias_index_for_range(page.window_offset, 1)
                        .and_then(|index| published.aliases.get(index))?;
                    (alias.protection() != page.protection).then_some(ProtectionUpdate {
                        guest_base: self.guest_base,
                        window_length: self.window_length,
                        window_offset: page.window_offset,
                        before: alias.protection(),
                        after: page.protection,
                    })
                })
                .collect()
        })
    }

    /// Build an owned page-level delta for an existing reservation.  A length
    /// mismatch cannot be updated in place and is reported as `None` so the
    /// caller can prepare a fresh window.  Equal aliases are omitted entirely.
    #[cfg(test)]
    pub(crate) fn mapping_delta(&self, published: &PublishedWindow) -> Option<MappingDelta> {
        self.mapping_delta_with_retention(published, None).map(|(delta, _)| delta)
    }

    /// Reuse exact candidate-lease matches made while constructing this delta.
    /// The caller must build the plan from `resident`'s immutable canonical
    /// candidate. Only removed/replaced old leases still need membership lookup.
    pub(super) fn mapping_delta_with_retention(
        &self,
        published: &PublishedWindow,
        resident: Option<&super::ResidentLeaseIdentities<'_>>,
    ) -> Option<(MappingDelta, bool)> {
        if self.guest_base != published.guest_base
            || self.window_length != published.window.length()
        {
            return None;
        }
        let mut backing_retained = resident.is_some();
        let mut covered_aliases = 0;
        #[cfg(feature = "mmu-flow-profile")]
        let started = std::time::Instant::now();
        #[cfg(feature = "mmu-flow-profile")]
        let mut lookup_comparisons = 0u64;
        let mut updates = Vec::new();
        let mut alias_cursor = DeltaAliasCursor::new();

        for page in &self.pages {
            // Reuse the published sparse directory without reordering alias
            // ownership. The checked lookup also rejects stale entries left
            // behind by partial reverse cleanup.
            let current = alias_cursor
                .lookup(published, page.window_offset, || {
                    #[cfg(feature = "mmu-flow-profile")]
                    {
                        lookup_comparisons += 1;
                    }
                })
                .and_then(|index| published.aliases.get(index))
                .filter(|alias| alias.offset == page.window_offset);
            covered_aliases += usize::from(current.is_some());
            match current {
                None => updates.push(AliasUpdate::Add {
                    window_offset: page.window_offset,
                    after: AliasIdentity {
                        backing: page.backing.clone_generation(),
                        protection: page.protection,
                    },
                }),
                Some(alias) if alias.maps_backing(page.backing, alias.protection()) => {
                    if alias.protection() != page.protection {
                        updates.push(AliasUpdate::Protect(ProtectionUpdate {
                            guest_base: self.guest_base,
                            window_length: self.window_length,
                            window_offset: page.window_offset,
                            before: alias.protection(),
                            after: page.protection,
                        }));
                    }
                }
                Some(alias) => {
                    backing_retained &= resident.is_some_and(|ids| ids.contains(&alias.lease));
                    updates.push(AliasUpdate::Replace {
                        window_offset: page.window_offset,
                        before: AliasIdentity {
                            backing: BackingPageLease(Arc::clone(&alias.lease)),
                            protection: alias.protection(),
                        },
                        after: AliasIdentity {
                            backing: page.backing.clone_generation(),
                            protection: page.protection,
                        },
                    });
                }
            }
        }
        for alias in &published.aliases {
            // Includes detached owners left behind by partial reverse cleanup.
            backing_retained &= alias.active;
            // add_page already maintains this exact set while rejecting
            // duplicate offsets; do not allocate an identical set here.
            if !self.occupied_offsets.contains(&alias.offset) {
                covered_aliases += 1;
                backing_retained &= resident.is_some_and(|ids| ids.contains(&alias.lease));
                updates.push(AliasUpdate::Remove {
                    window_offset: alias.offset,
                    before: AliasIdentity {
                        backing: BackingPageLease(Arc::clone(&alias.lease)),
                        protection: alias.protection(),
                    },
                });
            }
        }
        updates.sort_by_key(|update| match update {
            AliasUpdate::Protect(update) => update.window_offset,
            AliasUpdate::Add { window_offset, .. }
            | AliasUpdate::Remove { window_offset, .. }
            | AliasUpdate::Replace { window_offset, .. } => *window_offset,
        });
        #[cfg(feature = "mmu-flow-profile")]
        for update in &updates {
            let counter = match update {
                AliasUpdate::Protect(_) => {
                    super::super::mmu_flow_profile::Counter::MappingDeltaPermissionOnly
                }
                AliasUpdate::Add { .. } => super::super::mmu_flow_profile::Counter::MappingDeltaAdd,
                AliasUpdate::Remove { .. } => {
                    super::super::mmu_flow_profile::Counter::MappingDeltaRemove
                }
                AliasUpdate::Replace { .. } => {
                    super::super::mmu_flow_profile::Counter::MappingDeltaReplace
                }
            };
            super::super::mmu_flow_profile::increment(counter);
        }
        #[cfg(feature = "mmu-flow-profile")]
        {
            use super::super::mmu_flow_profile::{Counter, increment_by};
            // One timestamp pair per complete plan, no event per page. These
            // counters are absent from production release builds.
            increment_by(Counter::HostDeltaPlanCalls, 1);
            increment_by(Counter::HostDeltaPlanPages, self.pages.len() as u64);
            increment_by(
                Counter::HostDeltaPlanAliases,
                published.aliases.len() as u64,
            );
            increment_by(Counter::HostDeltaPlanLookupComparisons, lookup_comparisons);
            increment_by(
                Counter::HostDeltaPlanNs,
                started.elapsed().as_nanos() as u64,
            );
        }
        // Fail closed if a stale directory prevented complete old-owner coverage.
        backing_retained &= covered_aliases == published.aliases.len();
        Some((
            MappingDelta {
                guest_base: self.guest_base,
                window_length: self.window_length,
                updates,
            },
            backing_retained,
        ))
    }

    /// Install the candidate completely. This does not publish it into a VM.
    pub fn prepare(self) -> Result<PreparedWindow, MappingPlanError> {
        self.prepare_inner(None, None)
    }

    /// Install into an already-owned, empty `PROT_NONE` reservation.  The
    /// caller may only supply a reservation whose aliases were all detached
    /// by the normal revoke protocol; this method never accepts a live
    /// publication or a partially detached window.
    pub(crate) fn prepare_in(
        self,
        reservation: HostMmuWindow,
    ) -> Result<PreparedWindow, MappingPlanError> {
        self.prepare_inner(None, Some(reservation))
    }

    fn prepare_inner(
        self,
        fail_before_page: Option<usize>,
        reservation: Option<HostMmuWindow>,
    ) -> Result<PreparedWindow, MappingPlanError> {
        #[cfg(feature = "mmu-flow-profile")]
        let fresh_window = reservation.is_none();
        #[cfg(feature = "mmu-flow-profile")]
        let factory_active = super::super::mmu_flow_profile::is_active(
            super::super::mmu_flow_profile::Phase::Factory,
        );
        #[cfg(feature = "mmu-flow-profile")]
        let mut flow_profile = super::super::mmu_flow_profile::begin(
            super::super::mmu_flow_profile::Phase::HostPrepare,
        );
        #[cfg(feature = "host-mmu-lifecycle-profile")]
        let mut profile = super::lifecycle_profile::begin(super::lifecycle_profile::Phase::Prepare);
        #[cfg(feature = "host-mmu-diagnostics")]
        let _diagnostics_timer = diagnostics::MappingPrepareTimer::new(self.pages.len());
        #[cfg(feature = "host-mmu-lifecycle-counts")]
        {
            super::lifecycle_counts::record(0, 1);
            super::lifecycle_counts::record(1, self.pages.len() as u64);
        }

        #[cfg(feature = "mmu-flow-profile")]
        let _cost = crate::core::mmu_flow_profile::cost(
            crate::core::mmu_flow_profile::Counter::HostCostPrepareWalkCalls,
            crate::core::mmu_flow_profile::Counter::HostCostPrepareWalkPages,
            crate::core::mmu_flow_profile::Counter::HostCostPrepareWalkNs,
            self.pages.len(),
        );
        let result = (|| {
            let window = match reservation {
                Some(window) => {
                    #[cfg(feature = "mmu-flow-profile")]
                    let mut reservation_profile = factory_active.then(|| {
                        super::super::mmu_flow_profile::begin(
                            super::super::mmu_flow_profile::Phase::FactoryReservationReuse,
                        )
                    });
                    if window.length() != self.window_length {
                        return Err(MappingPlanError::invalid(
                            "recycled reservation length does not match mapping plan",
                        ));
                    }
                    #[cfg(feature = "host-mmu-diagnostics")]
                    diagnostics::mapping_reservation_reuse();
                    #[cfg(feature = "mmu-flow-profile")]
                    crate::core::mmu_flow_profile::increment(
                        crate::core::mmu_flow_profile::Counter::HostPrepareReservationReuseHits,
                    );
                    #[cfg(feature = "mmu-flow-profile")]
                    if factory_active {
                        super::super::mmu_flow_profile::increment(
                            super::super::mmu_flow_profile::Counter::FactoryExecutionReservationReuses,
                        );
                    }
                    #[cfg(feature = "mmu-flow-profile")]
                    if let Some(profile) = reservation_profile.as_mut() {
                        profile.finish(true);
                    }
                    window
                }
                None => {
                    #[cfg(feature = "host-mmu-diagnostics")]
                    diagnostics::mapping_reservation();
                    #[cfg(feature = "mmu-flow-profile")]
                    let mut reservation_profile = factory_active.then(|| {
                        super::super::mmu_flow_profile::begin(
                            super::super::mmu_flow_profile::Phase::FactoryReservationAcquire,
                        )
                    });
                    let reserved = HostMmuWindow::reserve(self.window_length)
                        .map_err(|error| MappingPlanError::host("reserve candidate window", error));
                    #[cfg(feature = "mmu-flow-profile")]
                    if let Some(profile) = reservation_profile.as_mut() {
                        profile.finish(reserved.is_ok());
                    }
                    #[cfg(feature = "mmu-flow-profile")]
                    if factory_active && reserved.is_ok() {
                        super::super::mmu_flow_profile::increment(
                            super::super::mmu_flow_profile::Counter::FactoryExecutionReservationAcquires,
                        );
                    }
                    reserved?
                }
            };

            #[cfg(feature = "mmu-flow-profile")]
            let allocation_cost = crate::core::mmu_flow_profile::cost(
                crate::core::mmu_flow_profile::Counter::HostCostPrepareAllocateCopyCalls,
                crate::core::mmu_flow_profile::Counter::HostCostPrepareAllocateCopyPages,
                crate::core::mmu_flow_profile::Counter::HostCostPrepareAllocateCopyNs,
                self.pages.len(),
            );
            let mut aliases = Vec::with_capacity(self.pages.len());
            let mut page_index = Vec::with_capacity(self.pages.len());
            #[cfg(feature = "mmu-flow-profile")]
            drop(allocation_cost);
            #[cfg(feature = "mmu-flow-profile")]
            let mut alias_profile = factory_active.then(|| {
                super::super::mmu_flow_profile::begin(
                    super::super::mmu_flow_profile::Phase::FactoryExecutionAliasInstall,
                )
            });
            let mut next_page = 0;
            while next_page < self.pages.len() {
                if fail_before_page == Some(next_page) {
                    return rollback(
                        aliases,
                        MappingPlanError::invalid("injected partial-install failure"),
                    );
                }
                let fail_boundary = fail_before_page.unwrap_or(self.pages.len());
                let mut run_end = next_page + 1;
                while run_end < self.pages.len()
                    && run_end < fail_boundary
                    && planned_pages_share_alias_run(&self.pages[run_end - 1], &self.pages[run_end])
                {
                    run_end += 1;
                }
                let alias_base = aliases.len();
                if let Err(error) = super::install_contiguous_alias_run(
                    &window,
                    self.pages[next_page..run_end]
                        .iter()
                        .map(|page| (page.window_offset, page.backing)),
                    self.pages[next_page].protection,
                    &mut aliases,
                ) {
                    return rollback(
                        aliases,
                        MappingPlanError::host("install candidate alias run", error),
                    );
                }
                for (run_index, page) in self.pages[next_page..run_end].iter().enumerate() {
                    page_index.push(AliasIndexEntry {
                        window_offset: page.window_offset,
                        alias_index: alias_base + run_index,
                    });
                }
                #[cfg(feature = "mmu-flow-profile")]
                {
                    use super::super::mmu_flow_profile::{Counter, increment, increment_by};
                    increment(Counter::HostExecutionPlanMapRuns);
                    increment_by(
                        Counter::HostExecutionPlanMapPages,
                        (run_end - next_page) as u64,
                    );
                }
                #[cfg(feature = "mmu-flow-profile")]
                if factory_active {
                    super::super::mmu_flow_profile::increment_by(
                        super::super::mmu_flow_profile::Counter::FactoryExecutionAliasesInstalled,
                        (run_end - next_page) as u64,
                    );
                    super::super::mmu_flow_profile::increment(
                        super::super::mmu_flow_profile::Counter::FactoryExecutionAliasMapCalls,
                    );
                }
                next_page = run_end;
            }
            page_index.sort_unstable_by_key(|entry| entry.window_offset);
            let result = Ok(PreparedWindow {
                guest_base: self.guest_base,
                window,
                aliases,
                page_index,
            });
            #[cfg(feature = "mmu-flow-profile")]
            if let Some(profile) = alias_profile.as_mut() {
                profile.finish(result.is_ok());
            }
            result
        })();
        #[cfg(feature = "host-mmu-lifecycle-profile")]
        profile.finish(result.is_ok());
        #[cfg(feature = "mmu-flow-profile")]
        {
            if result.is_ok() && fresh_window {
                super::super::mmu_flow_profile::increment(
                    super::super::mmu_flow_profile::Counter::MappingDeltaFresh,
                );
            }
            flow_profile.finish(result.is_ok());
        }
        result
    }

    #[cfg(test)]
    fn prepare_with_failure_before(
        self,
        page_index: usize,
    ) -> Result<PreparedWindow, MappingPlanError> {
        self.prepare_inner(Some(page_index), None)
    }
}

fn planned_pages_share_alias_run(previous: &PlannedPage<'_>, next: &PlannedPage<'_>) -> bool {
    previous.protection == next.protection
        && previous
            .window_offset
            .checked_add(HOST_PAGE_SIZE)
            .is_some_and(|expected| expected == next.window_offset)
        && previous
            .backing
            .backing_offset()
            .checked_add(HOST_PAGE_SIZE)
            .is_some_and(|expected| expected == next.backing.backing_offset())
        && Arc::ptr_eq(&previous.backing.0.store, &next.backing.0.store)
}

fn rollback(
    aliases: Vec<InstalledAlias>,
    original: MappingPlanError,
) -> Result<PreparedWindow, MappingPlanError> {
    for alias in aliases.into_iter().rev() {
        if let Err(error) = alias.detach() {
            return Err(MappingPlanError::host(
                "roll back candidate after install failure",
                error,
            ));
        }
    }
    Err(original)
}

/// Candidate with every alias installed, but not yet selected by a VM.
#[derive(Debug)]
pub struct PreparedWindow {
    guest_base: u32,
    window: HostMmuWindow,
    aliases: Vec<InstalledAlias>,
    page_index: Vec<AliasIndexEntry>,
}

impl PreparedWindow {
    #[must_use]
    pub fn page_count(&self) -> usize {
        self.aliases.len()
    }

    /// Publication is a non-failing ownership move; all OS work happened in
    /// `prepare`, before the current VM window needs to be replaced.
    #[must_use]
    pub fn publish(self) -> PublishedWindow {
        PublishedWindow {
            guest_base: self.guest_base,
            window: self.window,
            aliases: self.aliases,
            page_index: self.page_index,
        }
    }
}

/// Fully installed window that a later backend can select as its active view.
#[derive(Debug)]
pub struct PublishedWindow {
    guest_base: u32,
    window: HostMmuWindow,
    aliases: Vec<InstalledAlias>,
    page_index: Vec<AliasIndexEntry>,
}

/// Copyable, scope-bounded identity for a published D or F window.
///
/// It contains only the reservation identity and geometry, never a Rust
/// reference, backing page, alias owner, or authority.  A caller may use it
/// only while the enclosing execution scope retains the mapping read lease;
/// mapping mutation first requires that scope to be gone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ScalarWindowBinding {
    guest_base: u32,
    base: usize,
    length: usize,
}

/// Immutable D geometry checked once before installing the lexical scope.
/// This is not permission or liveness: every use still requires the owning
/// instruction guard and fixed-RIP shim. Keep F/general binders independent.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ValidatedDataWindow {
    base: usize,
    // High word: Guest origin. Low word: last valid Host-relative byte offset.
    // Encoding length - 1 covers the full 4GiB case without growing this token.
    packed_guest_range: u64,
}

impl ValidatedDataWindow {
    #[inline(always)]
    pub(crate) fn host_range(self) -> (usize, usize) {
        // The private constructor checked this exact sum.
        (
            self.base,
            self.base + self.packed_guest_range as u32 as usize + 1,
        )
    }

    #[inline(always)]
    pub(crate) fn bind_scalar<const N: usize>(
        self,
        address: u32,
    ) -> std::io::Result<BoundHostScalar<N>> {
        if !matches!(N, 1 | 2 | 4)
            || address as usize % N != 0
            || (address as usize)
                .checked_add(N)
                .is_none_or(|end| end > u32::MAX as usize + 1)
        {
            return Err(bound_scalar_range_error(
                "invalid bound direct-window scalar range",
            ));
        }
        let origin = (self.packed_guest_range >> 32) as u32;
        let length = self.packed_guest_range as u32 as usize + 1;
        let offset = address.wrapping_sub(origin) as usize;
        if offset.checked_add(N).is_none_or(|end| end > length) {
            return Err(outside_window_error(self.base, origin, length, address, N));
        }
        // offset+N <= length and checked(base+length) imply no Host overflow.
        // base is 4KiB aligned; N divides 4KiB and offset is N aligned, so
        // this scalar cannot straddle a protection page. No new authority.
        Ok(BoundHostScalar {
            host_address: self.base + offset,
        })
    }
}

/// One aligned, page-contained scalar address derived from a live D/F window.
///
/// This token is intentionally crate-private and can only be minted by a
/// [`ScalarWindowBinding`].  It carries no authority on its own: the static
/// signal scope still verifies the current lease, session and D/F envelope
/// immediately before executing the shim.  Its purpose is narrower: do not
/// repeat the same width/alignment/page-boundary arithmetic at both sides of
/// the mapping/platform boundary.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BoundHostScalar<const N: usize> {
    host_address: usize,
}

impl<const N: usize> BoundHostScalar<N> {
    pub(crate) fn host_address(self) -> usize {
        self.host_address
    }
}

/// A page-local range already checked against one published alias while the
/// caller owns the mapping read lease.  The address must be consumed only by
/// the lexical bulk operation that prepared it; publication retirement cannot
/// interleave because the enclosing mapping context retains that lease.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PreparedPageSegment {
    host_address: usize,
    len: usize,
}

impl PreparedPageSegment {
    pub(crate) fn len(self) -> usize {
        self.len
    }

    pub(crate) fn copy_read(self, output: &mut [u8]) -> Result<(), MappingPlanError> {
        if output.len() != self.len {
            return Err(MappingPlanError::invalid(
                "prepared read output length changed before guarded copy",
            ));
        }
        super::platform::copy_from_mapping(self.host_address, output)
            .map_err(|error| MappingPlanError::io("read prepared published alias", error))
    }

    pub(crate) fn copy_write(self, input: &[u8]) -> Result<(), MappingPlanError> {
        if input.len() != self.len {
            return Err(MappingPlanError::invalid(
                "prepared write input length changed before guarded copy",
            ));
        }
        super::platform::copy_to_mapping(self.host_address, input)
            .map_err(|error| MappingPlanError::io("write prepared published alias", error))
    }
}

/// A shape-valid scalar outside the published Guest interval. No Host address
/// was dereferenced; the publication layer must classify the original Guest VA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WindowAddressOutside {
    host_base: usize,
    guest_base: u32,
    length: usize,
    address: u32,
    width: usize,
}
impl fmt::Display for WindowAddressOutside {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid bound direct-window scalar range")
    }
}
impl std::error::Error for WindowAddressOutside {}

#[cold]
#[inline(never)]
fn outside_window_error(
    host_base: usize,
    guest_base: u32,
    length: usize,
    address: u32,
    width: usize,
) -> std::io::Error {
    std::io::Error::other(WindowAddressOutside {
        host_base,
        guest_base,
        length,
        address,
        width,
    })
}

impl ScalarWindowBinding {
    pub(crate) fn validate_data_geometry(self) -> std::io::Result<ValidatedDataWindow> {
        if self.guest_base as usize % HOST_PAGE_SIZE != 0
            || self.base % HOST_PAGE_SIZE != 0
            || self.length == 0
            || self.length > u32::MAX as usize + 1
        {
            return Err(bound_scalar_range_error(
                "invalid bound data-window geometry",
            ));
        }
        self.host_range()?;
        Ok(ValidatedDataWindow {
            base: self.base,
            packed_guest_range: (u64::from(self.guest_base) << 32) | (self.length - 1) as u64,
        })
    }

    pub(crate) fn window_id(self) -> usize {
        self.base
    }

    pub(crate) fn host_range(self) -> std::io::Result<(usize, usize)> {
        self.base
            .checked_add(self.length)
            .map(|end| (self.base, end))
            .ok_or_else(|| std::io::Error::other("bound direct-window Host range overflow"))
    }

    /// Translate an original Guest scalar address without folding any high bits.
    /// Shape and Host geometry errors are distinct from a Guest envelope miss.
    #[inline(always)]
    pub(crate) fn host_address(self, address: u32, width: usize) -> std::io::Result<usize> {
        if self.base % HOST_PAGE_SIZE != 0
            || self.guest_base as usize % HOST_PAGE_SIZE != 0
            || !matches!(width, 1 | 2 | 4)
            || address as usize % width != 0
            || (address as usize)
                .checked_add(width)
                .is_none_or(|end| end > u32::MAX as usize + 1)
        {
            return Err(bound_scalar_range_error(
                "invalid bound direct-window scalar range",
            ));
        }
        let offset = address.wrapping_sub(self.guest_base) as usize;
        if offset
            .checked_add(width)
            .is_none_or(|end| end > self.length)
        {
            return Err(outside_window_error(
                self.base,
                self.guest_base,
                self.length,
                address,
                width,
            ));
        }
        self.base
            .checked_add(offset)
            .ok_or_else(|| bound_scalar_range_error("bound direct-window Host address overflow"))
    }

    #[inline(always)]
    pub(crate) fn bind_scalar<const N: usize>(
        self,
        address: u32,
    ) -> std::io::Result<BoundHostScalar<N>> {
        // Both Guest origin and Host origin are page aligned; aligned RV32
        // widths therefore remain contained in one protection page.
        Ok(BoundHostScalar {
            host_address: self.host_address(address, N)?,
        })
    }

    pub(crate) fn direct_bound_read<const N: usize>(
        self,
        address: u32,
    ) -> std::io::Result<[u8; N]> {
        let scalar = self.bind_scalar::<N>(address)?;
        super::platform::read_bound_scalar_from_mapping(scalar)
    }

    pub(crate) fn direct_bound_write<const N: usize>(
        self,
        address: u32,
        bytes: &[u8; N],
    ) -> std::io::Result<()> {
        let scalar = self.bind_scalar::<N>(address)?;
        super::platform::write_bound_scalar_to_mapping(scalar, bytes)
    }

    #[cfg(test)]
    pub(crate) fn for_test(base: usize) -> Self {
        Self {
            guest_base: 0,
            base,
            length: HOST_PAGE_SIZE,
        }
    }
}

#[cold]
#[inline(never)]
fn bound_scalar_range_error(message: &'static str) -> std::io::Error {
    std::io::Error::other(message)
}

#[cfg(test)]
mod p3_data_geometry_tests {
    use super::*;

    fn compare<const N: usize>(binding: ScalarWindowBinding, address: u32) {
        let original = binding.bind_scalar::<N>(address);
        let scoped = binding
            .validate_data_geometry()
            .unwrap()
            .bind_scalar::<N>(address);
        assert_eq!(
            original.is_ok(),
            scoped.is_ok(),
            "width={N} address={address:#x}"
        );
        match (original, scoped) {
            (Ok(a), Ok(b)) => assert_eq!(a.host_address(), b.host_address()),
            (Err(a), Err(b)) => {
                assert_eq!(a.kind(), b.kind());
                assert_eq!(a.to_string(), b.to_string());
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn p3_data_geometry_matches_general_binder_at_dynamic_boundaries() {
        for length in [3, HOST_PAGE_SIZE, 2 * HOST_PAGE_SIZE + 3] {
            let binding = ScalarWindowBinding {
                guest_base: 0,
                base: 0x10000,
                length,
            };
            for address in 0..(length + 8) as u32 {
                compare::<1>(binding, address);
                compare::<2>(binding, address);
                compare::<4>(binding, address);
            }
            compare::<0>(binding, 0);
            compare::<3>(binding, 0);
            compare::<8>(binding, 0);
        }
        let binding = ScalarWindowBinding {
            guest_base: 0,
            base: 0x10000,
            length: 1usize << 32,
        };
        for address in [u32::MAX - 4, u32::MAX - 3, u32::MAX - 1, u32::MAX] {
            compare::<1>(binding, address);
            compare::<2>(binding, address);
            compare::<4>(binding, address);
        }
    }

    #[test]
    fn p3_data_geometry_rejects_invalid_static_facts_without_a_token() {
        for binding in [
            ScalarWindowBinding {
                guest_base: 1,
                base: 0x10000,
                length: HOST_PAGE_SIZE,
            },
            ScalarWindowBinding {
                guest_base: 0,
                base: 0x10000,
                length: (1usize << 32) + 1,
            },
            ScalarWindowBinding {
                guest_base: 0,
                base: 0x10001,
                length: HOST_PAGE_SIZE,
            },
            ScalarWindowBinding {
                guest_base: 0,
                base: 0x10000,
                length: 0,
            },
            ScalarWindowBinding {
                guest_base: 0,
                base: usize::MAX & !(HOST_PAGE_SIZE - 1),
                length: HOST_PAGE_SIZE,
            },
        ] {
            assert!(binding.validate_data_geometry().is_err());
        }
        let binding = ScalarWindowBinding {
            guest_base: 0,
            base: usize::MAX & !(HOST_PAGE_SIZE - 1),
            length: HOST_PAGE_SIZE - 1,
        };
        compare::<1>(binding, (HOST_PAGE_SIZE - 2) as u32);
        compare::<1>(binding, (HOST_PAGE_SIZE - 1) as u32);
        compare::<4>(binding, (HOST_PAGE_SIZE - 4) as u32);
    }

    #[test]
    fn p3_data_geometry_adds_no_scope_storage_or_pointer_owner() {
        assert_eq!(
            std::mem::size_of::<ValidatedDataWindow>(),
            2 * std::mem::size_of::<usize>()
        );
        assert_eq!(
            std::mem::align_of::<ValidatedDataWindow>(),
            std::mem::align_of::<usize>()
        );
        let binding = ScalarWindowBinding::for_test(0x10000);
        assert_eq!(
            binding.host_range().unwrap(),
            binding.validate_data_geometry().unwrap().host_range()
        );
    }
}

impl PublishedWindow {
    #[cfg(test)]
    pub(crate) fn backing_is_retained(&self, resident: &super::ResidentLeaseIdentities<'_>) -> bool {
        self.aliases.iter().all(|alias| alias.active && resident.contains(&alias.lease))
    }

    /// Apply an owned alias delta after the old publication is invalidated and
    /// while the runtime owns its mapping write barrier.  The complete old
    /// identity set is checked before the first syscall.  A later OS failure
    /// leaves this unpublished runtime quarantined; retained owners make
    /// cleanup retryable, but the failed generation is never reactivated.
    pub(crate) fn apply_mapping_delta(
        &mut self,
        delta: &MappingDelta,
    ) -> Result<(), MappingPlanError> {
        if delta.guest_base != self.guest_base || delta.window_length != self.window.length() {
            return Err(MappingPlanError::invalid(
                "stale mapping delta Guest geometry",
            ));
        }
        #[cfg(feature = "mmu-flow-profile")]
        let install_active = crate::core::mmu_flow_profile::is_active(
            crate::core::mmu_flow_profile::Phase::InstallRevokeWindows,
        );
        #[cfg(feature = "mmu-flow-profile")]
        let mut validate_profile = install_active.then(|| {
            crate::core::mmu_flow_profile::begin(
                crate::core::mmu_flow_profile::Phase::InstallDeltaValidate,
            )
        });
        for update in &delta.updates {
            match update {
                AliasUpdate::Protect(update) => {
                    let alias = self
                        .aliases
                        .iter()
                        .find(|alias| alias.offset == update.window_offset)
                        .filter(|alias| alias.protection() == update.before)
                        .ok_or_else(|| MappingPlanError::invalid("stale alias protection delta"))?;
                    if !alias.active {
                        return Err(MappingPlanError::invalid(
                            "alias protection delta targets a detached alias",
                        ));
                    }
                }
                AliasUpdate::Add { window_offset, .. } => {
                    if self
                        .aliases
                        .iter()
                        .any(|alias| alias.offset == *window_offset)
                    {
                        return Err(MappingPlanError::invalid(
                            "alias addition targets an occupied offset",
                        ));
                    }
                }
                AliasUpdate::Remove {
                    window_offset,
                    before,
                }
                | AliasUpdate::Replace {
                    window_offset,
                    before,
                    ..
                } => {
                    let alias = self
                        .aliases
                        .iter()
                        .find(|alias| alias.offset == *window_offset)
                        .filter(|alias| alias.maps_backing(&before.backing, before.protection))
                        .ok_or_else(|| MappingPlanError::invalid("stale alias backing delta"))?;
                    if !alias.active {
                        return Err(MappingPlanError::invalid(
                            "alias backing delta targets a detached alias",
                        ));
                    }
                }
            }
        }

        // Structural changes run before protection-only changes.  If one
        // fails, no candidate is published and the runtime owns every
        // remaining alias for explicit quarantine cleanup.
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = validate_profile.as_mut() {
            profile.finish(true);
        }
        #[cfg(feature = "mmu-flow-profile")]
        if install_active {
            use crate::core::mmu_flow_profile::{self, Counter};
            let counts = delta.updates.iter().fold([0u64; 4], |mut counts, update| {
                let index = match update {
                    AliasUpdate::Add { .. } => 0,
                    AliasUpdate::Replace { .. } => 1,
                    AliasUpdate::Remove { .. } => 2,
                    AliasUpdate::Protect(_) => 3,
                };
                counts[index] += 1;
                counts
            });
            for (counter, count) in [
                Counter::InstallDeltaAdds,
                Counter::InstallDeltaReplaces,
                Counter::InstallDeltaRemoves,
                Counter::InstallDeltaProtects,
            ]
            .into_iter()
            .zip(counts)
            {
                mmu_flow_profile::increment_by(counter, count);
            }
            let mut cursor = 0;
            let mut runs = 0u64;
            let mut pages = 0u64;
            let mut singletons = 0u64;
            while cursor < delta.updates.len() {
                if matches!(delta.updates[cursor], AliasUpdate::Add { .. }) {
                    let end = add_run_end(&delta.updates, cursor);
                    if end - cursor > 1 {
                        runs += 1;
                        pages += (end - cursor) as u64;
                    } else {
                        singletons += 1;
                    }
                    cursor = end;
                } else {
                    cursor += 1;
                }
            }
            mmu_flow_profile::increment_by(Counter::InstallAddEligibleRuns, runs);
            mmu_flow_profile::increment_by(Counter::InstallAddEligiblePages, pages);
            mmu_flow_profile::increment_by(Counter::InstallAddSingletonPages, singletons);
        }
        #[cfg(feature = "mmu-flow-profile")]
        let mut structural_profile = install_active.then(|| {
            crate::core::mmu_flow_profile::begin(
                crate::core::mmu_flow_profile::Phase::InstallDeltaStructural,
            )
        });
        // The old publication is invalid and the write barrier excludes all
        // execution. Restore only contiguous removed/replaced pages; never
        // bridge an unchanged page, a hole, or a permission-only update.
        // Complete every revoke before installing the candidate aliases.
        let mut next = 0;
        while next < delta.updates.len() {
            let Some(start) = delta.updates[next].revoked_offset() else {
                next += 1;
                continue;
            };
            let mut end = next + 1;
            let mut last = start;
            while end < delta.updates.len()
                && last
                    .checked_add(HOST_PAGE_SIZE)
                    .is_some_and(|offset| delta.updates[end].revoked_offset() == Some(offset))
            {
                last += HOST_PAGE_SIZE;
                end += 1;
            }
            let length = (end - next) * HOST_PAGE_SIZE;
            let address = self
                .window
                .checked_address(start, length)
                .map_err(|error| MappingPlanError::host("validate delta revoke run", error))?;
            super::platform::restore_reservation(address, length)
                .map_err(|error| MappingPlanError::io("restore delta alias run", error))?;
            #[cfg(feature = "mmu-flow-profile")]
            {
                use super::super::mmu_flow_profile::{Counter, increment, increment_by};
                increment(Counter::HostExecutionDeltaRestoreRuns);
                increment_by(Counter::HostExecutionDeltaRestorePages, (end - next) as u64);
            }
            for update in &delta.updates[next..end] {
                let offset = update.revoked_offset().expect("validated revoke run");
                self.finish_detach_alias_at(offset)?;
            }
            next = end;
        }

        // Reuse the fresh-window installer and its per-page owners. Merge
        // only equal protections and adjacent virtual/backing pages in the
        // same store. Failure keeps both retained and newly installed owners
        // available for quarantine cleanup; it never reactivates a generation.
        next = 0;
        while next < delta.updates.len() {
            let Some(first) = delta.updates[next].installed_page() else {
                next += 1;
                continue;
            };
            let mut end = next + 1;
            let mut previous = first;
            // Retain kernel-dev's bounded installation batches, including
            // mixed Add/Replace runs. A later failure keeps earlier owners
            // available for quarantine cleanup.
            while end < delta.updates.len() && end - next < MAX_ADD_RUN_PAGES {
                let Some(page) = delta.updates[end].installed_page() else {
                    break;
                };
                if !planned_pages_share_alias_run(&previous, &page) {
                    break;
                }
                previous = page;
                end += 1;
            }
            super::install_contiguous_alias_run(
                &self.window,
                delta.updates[next..end].iter().map(|update| {
                    let page = update.installed_page().expect("validated install run");
                    (page.window_offset, page.backing)
                }),
                first.protection,
                &mut self.aliases,
            )
            .map_err(|error| MappingPlanError::host("install delta alias run", error))?;
            #[cfg(feature = "mmu-flow-profile")]
            {
                use super::super::mmu_flow_profile::{Counter, increment, increment_by};
                increment(Counter::HostExecutionDeltaMapRuns);
                increment_by(Counter::HostExecutionDeltaMapPages, (end - next) as u64);
            }
            next = end;
        }
        let permission_updates = delta
            .updates
            .iter()
            .filter_map(|update| match update {
                AliasUpdate::Protect(update) => Some(*update),
                _ => None,
            })
            .collect::<Vec<_>>();
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = structural_profile.as_mut() {
            profile.finish(true);
        }
        #[cfg(feature = "mmu-flow-profile")]
        let mut index_profile = install_active.then(|| {
            crate::core::mmu_flow_profile::begin(
                crate::core::mmu_flow_profile::Phase::InstallDeltaIndex,
            )
        });
        self.rebuild_page_index();
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = index_profile.as_mut() {
            profile.finish(true);
        }
        self.apply_protection_updates(&permission_updates)
    }

    // Called only after this alias's complete range was restored to PROT_NONE.
    fn finish_detach_alias_at(&mut self, window_offset: usize) -> Result<(), MappingPlanError> {
        let index = self
            .aliases
            .iter()
            .position(|alias| alias.offset == window_offset)
            .ok_or_else(|| MappingPlanError::invalid("alias delta lost its target"))?;
        self.aliases[index]
            .finish_detach_after_restore()
            .map_err(|error| MappingPlanError::host("detach changed alias", error))?;
        self.aliases.remove(index);
        Ok(())
    }

    fn rebuild_page_index(&mut self) {
        self.page_index = self
            .aliases
            .iter()
            .enumerate()
            .map(|(alias_index, alias)| AliasIndexEntry {
                window_offset: alias.offset,
                alias_index,
            })
            .collect();
        self.page_index
            .sort_unstable_by_key(|entry| entry.window_offset);
    }

    /// Apply an already-classified permission delta under the owning runtime's
    /// write barrier.  If any OS update fails, restore every prior alias before
    /// returning.  A restoration failure is included in the error so the
    /// runtime can quarantine rather than publish a mixed permission set.
    pub(crate) fn apply_protection_updates(
        &mut self,
        updates: &[ProtectionUpdate],
    ) -> Result<(), MappingPlanError> {
        #[cfg(feature = "mmu-flow-profile")]
        let mut protect_profile = crate::core::mmu_flow_profile::is_active(
            crate::core::mmu_flow_profile::Phase::InstallRevokeWindows,
        )
        .then(|| {
            crate::core::mmu_flow_profile::begin(
                crate::core::mmu_flow_profile::Phase::InstallDeltaProtect,
            )
        });
        // Validate the entire candidate before the first OS call. The sorted
        // directory is metadata only and cannot introduce an alias or rights.
        let mut ordered = Vec::with_capacity(updates.len());
        let mut seen = BTreeSet::new();
        for update in updates {
            if update.guest_base != self.guest_base || update.window_length != self.window.length()
            {
                return Err(MappingPlanError::invalid(
                    "stale protection delta Guest geometry",
                ));
            }
            let index = self
                .alias_index_for_range(update.window_offset, HOST_PAGE_SIZE)
                .ok_or_else(|| MappingPlanError::invalid("permission target absent"))?;
            let alias = &self.aliases[index];
            if !seen.insert(index) || !alias.active || alias.offset != update.window_offset
                || alias.protection != update.before || alias.length != HOST_PAGE_SIZE
                || alias.offset < alias.segment.start
                || alias.offset + alias.length > alias.segment.start + alias.segment.length {
                return Err(MappingPlanError::invalid("stale permission-only mapping delta"));
            }
            if update.before != update.after { ordered.push((index, *update)); }
        }
        ordered.sort_unstable_by_key(|(_, update)| update.window_offset);
        // Each pair indexes a contiguous part of `ordered`, all within one
        // installed mapping segment and with identical old/new protections.
        let mut runs = Vec::new();
        let mut first = 0;
        while first < ordered.len() {
            let mut end = first + 1;
            while end < ordered.len() {
                let (prior_index, prior) = ordered[end - 1];
                let (index, next) = ordered[end];
                if prior.window_offset + HOST_PAGE_SIZE != next.window_offset
                    || prior.before != next.before || prior.after != next.after
                    || self.aliases[prior_index].segment != self.aliases[index].segment {
                    break;
                }
                end += 1;
            }
            runs.push((first, end));
            first = end;
        }
        #[cfg(feature = "mmu-flow-profile")]
        {
            crate::core::mmu_flow_profile::increment(crate::core::mmu_flow_profile::Counter::HostPermissionBatches);
            crate::core::mmu_flow_profile::increment_by(crate::core::mmu_flow_profile::Counter::HostPermissionRuns, runs.len() as u64);
        }
        for (position, &(first, end)) in runs.iter().enumerate() {
            let update = ordered[first].1;
            let address = self.window.0.base + update.window_offset;
            let length = (end - first) * HOST_PAGE_SIZE;
            if let Err(error) = super::platform::protect(address, length, update.after) {
                // Linux may apply part of a failing mprotect. Restore the
                // failing run too, then all completed runs in reverse order.
                #[cfg(feature = "mmu-flow-profile")]
                crate::core::mmu_flow_profile::increment(crate::core::mmu_flow_profile::Counter::HostPermissionRollbacks);
                let mut rollback_error = None;
                for &(a, b) in runs[..=position].iter().rev() {
                    let prior = ordered[a].1;
                    match super::platform::protect(self.window.0.base + prior.window_offset,
                        (b - a) * HOST_PAGE_SIZE, prior.before) {
                        Ok(()) => for &(index, _) in &ordered[a..b] { self.aliases[index].protection = prior.before; },
                        Err(e) => rollback_error = Some(e),
                    }
                }
                if let Some(rollback) = rollback_error {
                    return Err(MappingPlanError::invalid(format!("{error}; permission rollback also failed: {rollback}")));
                }
                return Err(MappingPlanError::io("update alias protection batch", error));
            }
            for &(index, _) in &ordered[first..end] { self.aliases[index].protection = update.after; }
        }
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = protect_profile.as_mut() {
            profile.finish(true);
        }
        Ok(())
    }
    /// Reservation identity is Host-local and always coupled to a non-reused
    /// publication ID. It is not a pointer exposed to the interpreter.
    pub(crate) fn window_id(&self) -> usize {
        self.window.0.base
    }

    pub(crate) fn guest_geometry(&self) -> (u32, usize) {
        (self.guest_base, self.window.length())
    }

    pub(crate) fn scalar_binding(&self) -> ScalarWindowBinding {
        ScalarWindowBinding {
            guest_base: self.guest_base,
            base: self.window.0.base,
            length: self.window.length(),
        }
    }

    fn scalar_address(&self, address: u32, width: usize) -> std::io::Result<usize> {
        if self.window.0.closed {
            return Err(std::io::Error::other(
                "closed direct-window scalar lifetime",
            ));
        }
        self.scalar_binding().host_address(address, width)
    }

    pub(crate) fn guest_offset(&self, address: u32, len: usize) -> Result<usize, MappingPlanError> {
        if (address as usize)
            .checked_add(len)
            .is_none_or(|end| end > u32::MAX as usize + 1)
        {
            return Err(MappingPlanError::invalid("Guest range wraps past RV32"));
        }
        let offset = address.wrapping_sub(self.guest_base) as usize;
        if offset
            .checked_add(len)
            .is_none_or(|end| end > self.window.length())
        {
            return Err(MappingPlanError::invalid(
                "Guest range lies outside the published window",
            ));
        }
        Ok(offset)
    }

    /// Scheme 2: no alias directory lookup or permission precheck. Unmapped and
    /// denied Guest pages are inside this reservation as PROT_NONE. Only the
    /// registered assembly shim may dereference the resulting Host address.
    pub(crate) fn direct_read<const N: usize>(&self, address: u32) -> std::io::Result<[u8; N]> {
        let at = self.scalar_address(address, N)?;
        let mut bytes = [0; N];
        super::platform::copy_from_mapping(at, &mut bytes)?;
        Ok(bytes)
    }

    /// Called only under the publication lease and exclusive VM store borrow.
    /// Shared Host aliases contain no Rust references to the Guest bytes.
    pub(crate) fn direct_write<const N: usize>(
        &self,
        address: u32,
        bytes: &[u8; N],
    ) -> std::io::Result<()> {
        let at = self.scalar_address(address, N)?;
        super::platform::copy_to_mapping(at, bytes)
    }

    #[must_use]
    pub fn length(&self) -> usize {
        self.window.length()
    }

    #[must_use]
    pub fn page_count(&self) -> usize {
        self.aliases.len()
    }

    pub fn detach(mut self) -> Result<(), MappingPlanError> {
        self.close()
    }

    fn detach_aliases(&mut self) -> Result<(), MappingPlanError> {
        #[cfg(feature = "mmu-flow-profile")]
        let _cost = crate::core::mmu_flow_profile::cost(
            crate::core::mmu_flow_profile::Counter::HostCostRevokeWalkCalls,
            crate::core::mmu_flow_profile::Counter::HostCostRevokeWalkPages,
            crate::core::mmu_flow_profile::Counter::HostCostRevokeWalkNs,
            self.aliases.len(),
        );

        while let Some(alias) = self.aliases.last_mut() {
            alias
                .detach_inner()
                .map_err(|error| MappingPlanError::host("detach published window", error))?;
            self.aliases.pop();
        }
        self.page_index.clear();
        Ok(())
    }

    /// Revoke a complete execution window with one reservation restore.
    ///
    /// No retained alias may share this window. The OS replacement happens
    /// before ownership metadata is committed; if bookkeeping fails, active
    /// owners remain available and a retry safely repeats the idempotent
    /// `PROT_NONE` restore before continuing.
    pub(crate) fn detach_aliases_batched(&mut self) -> Result<(), MappingPlanError> {
        #[cfg(feature = "mmu-flow-profile")]
        let _cost = crate::core::mmu_flow_profile::cost(
            crate::core::mmu_flow_profile::Counter::HostCostRevokeWalkCalls,
            crate::core::mmu_flow_profile::Counter::HostCostRevokeWalkPages,
            crate::core::mmu_flow_profile::Counter::HostCostRevokeWalkNs,
            self.aliases.len(),
        );

        #[cfg(feature = "mmu-flow-profile")]
        let install_active = crate::core::mmu_flow_profile::is_active(
            crate::core::mmu_flow_profile::Phase::InstallWholeWindows,
        );
        #[cfg(feature = "mmu-flow-profile")]
        let mut restore_profile = install_active.then(|| {
            crate::core::mmu_flow_profile::begin(
                crate::core::mmu_flow_profile::Phase::InstallWholeRestore,
            )
        });
        if self.aliases.iter().any(|alias| alias.active) {
            self.window
                .restore_interior()
                .map_err(|error| MappingPlanError::host("batch restore published window", error))?;
        }
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = restore_profile.as_mut() {
            profile.finish(true);
        }
        #[cfg(feature = "mmu-flow-profile")]
        let mut bookkeeping_profile = install_active.then(|| {
            crate::core::mmu_flow_profile::begin(
                crate::core::mmu_flow_profile::Phase::InstallWholeBookkeeping,
            )
        });
        while let Some(alias) = self.aliases.last_mut() {
            alias
                .finish_detach_after_restore()
                .map_err(|error| MappingPlanError::host("batch detach published window", error))?;
            self.aliases.pop();
        }
        self.page_index.clear();
        #[cfg(feature = "mmu-flow-profile")]
        if let Some(profile) = bookkeeping_profile.as_mut() {
            profile.finish(true);
        }
        Ok(())
    }

    pub(crate) fn recycle_reservation_batched(
        &mut self,
    ) -> Result<HostMmuWindow, MappingPlanError> {
        self.detach_aliases_batched()?;
        #[cfg(feature = "mmu-flow-profile")]
        super::super::mmu_flow_profile::increment(
            super::super::mmu_flow_profile::Counter::ExecutionWindowsRecycled,
        );
        Ok(self.window.clone())
    }

    /// Revoke every alias but retain this window's inaccessible reservation.
    /// The returned clone is a Host-local allocation handle only: it has no
    /// backing alias, publication identity, Guest authority, or write
    /// evidence. The original owner is dropped by its enclosing generation
    /// after a successful install, leaving this clone as the sole pool owner.
    pub(crate) fn recycle_reservation(&mut self) -> Result<HostMmuWindow, MappingPlanError> {
        self.detach_aliases()?;
        #[cfg(feature = "mmu-flow-profile")]
        super::super::mmu_flow_profile::increment(
            super::super::mmu_flow_profile::Counter::ExecutionWindowsRecycled,
        );
        Ok(self.window.clone())
    }

    pub(crate) fn close(&mut self) -> Result<(), MappingPlanError> {
        self.detach_aliases()?;
        self.window
            .close()
            .map_err(|error| MappingPlanError::host("close published window", error))
    }

    pub(crate) fn reservation_bytes(&self) -> usize {
        if self.window.0.closed {
            0
        } else {
            self.window.0.reservation_length
        }
    }

    pub fn read<const N: usize>(&self, window_offset: usize) -> Result<[u8; N], MappingPlanError> {
        let mut output = [0; N];
        self.read_into(window_offset, &mut output)?;
        Ok(output)
    }

    pub fn write<const N: usize>(
        &mut self,
        window_offset: usize,
        input: &[u8; N],
    ) -> Result<(), MappingPlanError> {
        self.write_slice(window_offset, input)
    }

    /// Validate one page-bounded read before a multi-page operation starts.
    #[cfg(test)]
    pub(crate) fn validate_read_range(
        &self,
        window_offset: usize,
        len: usize,
    ) -> Result<(), MappingPlanError> {
        let alias = self.alias_for_range(window_offset, len, "read")?;
        if alias.protection() == HostPageProtection::None {
            return Err(MappingPlanError::invalid(
                "read range is covered by an unreadable alias",
            ));
        }
        Ok(())
    }

    /// Validate one page-bounded write before a multi-page operation starts.
    pub(crate) fn validate_write_range(
        &self,
        window_offset: usize,
        len: usize,
    ) -> Result<(), MappingPlanError> {
        let alias = self.alias_for_range(window_offset, len, "write")?;
        if alias.protection() != HostPageProtection::ReadWrite {
            return Err(MappingPlanError::invalid(
                "write range is covered by a non-writable alias",
            ));
        }
        Ok(())
    }

    /// Validate one page-contained bulk segment and retain only its resolved
    /// Host range.  Callers must prepare every segment before copying any
    /// bytes, and must consume the token under the same mapping read lease.
    pub(crate) fn prepare_read_segment(
        &self,
        window_offset: usize,
        len: usize,
    ) -> Result<PreparedPageSegment, MappingPlanError> {
        self.prepare_segment(window_offset, len, false)
    }

    /// See [`Self::prepare_read_segment`].
    pub(crate) fn prepare_write_segment(
        &self,
        window_offset: usize,
        len: usize,
    ) -> Result<PreparedPageSegment, MappingPlanError> {
        self.prepare_segment(window_offset, len, true)
    }

    pub(crate) fn read_into(
        &self,
        window_offset: usize,
        output: &mut [u8],
    ) -> Result<(), MappingPlanError> {
        let alias = self.alias_for_range(window_offset, output.len(), "read")?;
        alias
            .read_bytes(window_offset - alias.offset, output)
            .map_err(|error| MappingPlanError::host("read published alias", error))
    }

    pub(crate) fn write_slice(
        &mut self,
        window_offset: usize,
        input: &[u8],
    ) -> Result<(), MappingPlanError> {
        let alias = self.alias_for_range_mut(window_offset, input.len(), "write")?;
        alias
            .write_bytes(window_offset - alias.offset, input)
            .map_err(|error| MappingPlanError::host("write published alias", error))
    }

    fn prepare_segment(
        &self,
        window_offset: usize,
        len: usize,
        write: bool,
    ) -> Result<PreparedPageSegment, MappingPlanError> {
        let operation = if write { "write" } else { "read" };
        let alias = self.alias_for_range(window_offset, len, operation)?;
        let permitted = if write {
            alias.protection() == HostPageProtection::ReadWrite
        } else {
            alias.protection() != HostPageProtection::None
        };
        if !permitted {
            return Err(MappingPlanError::invalid(if write {
                "write range is covered by a non-writable alias"
            } else {
                "read range is covered by an unreadable alias"
            }));
        }
        let alias_offset = window_offset - alias.offset;
        let host_address = alias
            .address()
            .checked_add(alias_offset)
            .ok_or_else(|| MappingPlanError::invalid("prepared alias Host address overflow"))?;
        Ok(PreparedPageSegment { len, host_address })
    }

    #[cfg(test)]
    pub(crate) fn force_os_protection_for_test(
        &self,
        window_offset: usize,
        protection: HostPageProtection,
    ) -> Result<(), MappingPlanError> {
        self.alias_for_range(window_offset, 1, "inject protection fault")?
            .force_os_protection_for_test(protection)
            .map_err(|error| MappingPlanError::host("inject published alias fault", error))
    }

    fn alias_for_range(
        &self,
        window_offset: usize,
        len: usize,
        operation: &'static str,
    ) -> Result<&InstalledAlias, MappingPlanError> {
        self.alias_index_for_range(window_offset, len)
            .and_then(|index| self.aliases.get(index))
            .ok_or_else(|| {
                MappingPlanError::invalid(format!(
                    "{operation} range is not covered by one published alias"
                ))
            })
    }

    fn alias_for_range_mut(
        &mut self,
        window_offset: usize,
        len: usize,
        operation: &'static str,
    ) -> Result<&mut InstalledAlias, MappingPlanError> {
        self.alias_index_for_range(window_offset, len)
            .and_then(|index| self.aliases.get_mut(index))
            .ok_or_else(|| {
                MappingPlanError::invalid(format!(
                    "{operation} range is not covered by one published alias"
                ))
            })
    }

    #[inline]
    fn alias_index_for_range(&self, window_offset: usize, len: usize) -> Option<usize> {
        self.alias_index_for_range_observed(window_offset, len, || {})
    }

    #[inline]
    fn alias_index_for_range_observed(
        &self,
        window_offset: usize,
        len: usize,
        mut comparison: impl FnMut(),
    ) -> Option<usize> {
        if len == 0 {
            return None;
        }
        let page_offset = window_offset - window_offset % HOST_PAGE_SIZE;
        let position = self
            .page_index
            .binary_search_by_key(&page_offset, |entry| {
                comparison();
                #[cfg(test)]
                LOOKUP_COMPARISONS.with(|count| count.set(count.get() + 1));
                entry.window_offset
            })
            .ok()?;
        let index = self.page_index[position].alias_index;
        // close() only pops from the end. After partial cleanup, directory
        // entries for detached aliases must miss, never index another owner or
        // panic. No append/reuse is possible in this published generation.
        let alias = self.aliases.get(index)?;
        alias_contains(alias, window_offset, len).then_some(index)
    }

    #[cfg(test)]
    pub(super) fn read_byte_for_test(&self, window_offset: usize) -> Option<u8> {
        self.read::<1>(window_offset).ok().map(|bytes| bytes[0])
    }
}

fn alias_contains(alias: &InstalledAlias, window_offset: usize, len: usize) -> bool {
    len != 0
        && window_offset >= alias.offset
        && window_offset
            .checked_add(len)
            .is_some_and(|end| end <= alias.offset + alias.length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::host_mmu::SharedPageStore;

    #[test]
    fn compact_data_circular_scalar_is_injective_and_matches_two_word_token() {
        let binding = ScalarWindowBinding {
            guest_base: 0xf800_0000,
            base: 0x2_0000_0000,
            length: 0x2700_0000,
        };
        let validated = binding.validate_data_geometry().unwrap();
        assert_eq!(
            std::mem::size_of_val(&validated),
            2 * std::mem::size_of::<usize>()
        );
        assert_eq!(validated.host_range(), binding.host_range().unwrap());
        let addresses: [u32; 6] = [
            0xf800_0000,
            0xfc00_0034,
            0xffff_fffc,
            0,
            0x0100_0034,
            0x1eff_fffc,
        ];
        let mut hosts = std::collections::BTreeSet::new();
        for address in addresses {
            let expected = binding.base + address.wrapping_sub(binding.guest_base) as usize;
            assert_eq!(binding.host_address(address, 4).unwrap(), expected);
            assert_eq!(
                validated.bind_scalar::<4>(address).unwrap().host_address(),
                expected
            );
            assert!(
                hosts.insert(expected),
                "distinct Guest addresses must never alias"
            );
        }
        for address in [0x1f00_0000, 0x4000_0034, 0xf7ff_fffc] {
            let general = binding.host_address(address, 4).unwrap_err();
            let packed = validated.bind_scalar::<4>(address).unwrap_err();
            assert_eq!(
                general
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<WindowAddressOutside>()
                    .unwrap(),
                packed
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<WindowAddressOutside>()
                    .unwrap()
            );
        }
        for address in [1, u32::MAX] {
            assert!(
                binding
                    .host_address(address, 4)
                    .unwrap_err()
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<WindowAddressOutside>()
                    .is_none()
            );
            assert!(
                validated
                    .bind_scalar::<4>(address)
                    .unwrap_err()
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<WindowAddressOutside>()
                    .is_none()
            );
        }
        let full = ScalarWindowBinding {
            length: 1usize << 32,
            ..binding
        };
        let packed = full.validate_data_geometry().unwrap();
        assert_eq!(packed.host_range(), full.host_range().unwrap());
        for address in [0, 0x4000_0034, 0xf7ff_fffc, 0xf800_0000, u32::MAX - 3] {
            assert_eq!(
                packed.bind_scalar::<4>(address).unwrap().host_address(),
                full.host_address(address, 4).unwrap()
            );
        }
    }

    #[test]
    fn compact_data_circular_geometry_rebind_preserves_rv32_bulk_boundary() {
        let mut session = super::super::ExecutionThreadLease::acquire().unwrap();
        let store = SharedPageStore::new(2 * HOST_PAGE_SIZE).unwrap();
        let high = store.allocate_page().unwrap();
        let low = store.allocate_page().unwrap();
        high.initialize(&[0x31; HOST_PAGE_SIZE]).unwrap();
        low.initialize(&[0x72; HOST_PAGE_SIZE]).unwrap();
        let mut plan =
            MappingPlan::new_circular_at_guest_base(0xffff_f000, 2 * HOST_PAGE_SIZE).unwrap();
        plan.add_page(&high, 0, HostPageProtection::ReadWrite)
            .unwrap();
        plan.add_page(&low, HOST_PAGE_SIZE, HostPageProtection::ReadWrite)
            .unwrap();
        let mut window = plan.prepare().unwrap().publish();
        assert_eq!(window.direct_read::<4>(0xffff_fffc).unwrap(), [0x31; 4]);
        assert_eq!(window.direct_read::<4>(0).unwrap(), [0x72; 4]);
        assert_eq!(window.guest_offset(0, 4).unwrap(), HOST_PAGE_SIZE);
        assert_eq!(
            window.guest_offset(0xffff_fffc, 4).unwrap(),
            HOST_PAGE_SIZE - 4
        );
        // Host offsets would be contiguous here, but the original Guest request
        // crosses 2^32 and must fail before any copy or write is prepared.
        assert!(window.guest_offset(0xffff_fffc, 8).is_err());
        assert!(window.guest_offset(0, usize::MAX).is_err());
        assert!(window.guest_offset(0x1000, 1).is_err());
        let different = MappingPlan::new_circular_at_guest_base(0, 2 * HOST_PAGE_SIZE).unwrap();
        assert_eq!(
            different.classify_published(&window),
            MappingDeltaKind::Replace
        );
        assert!(different.mapping_delta(&window).is_none());
        let base = window.window_id();
        let empty = window.recycle_reservation().unwrap();
        drop(window);
        let mut next = MappingPlan::new_circular_at_guest_base(0x1000, 2 * HOST_PAGE_SIZE).unwrap();
        next.add_page(&low, 0, HostPageProtection::Read).unwrap();
        let mut rebound = next.prepare_in(empty).unwrap().publish();
        assert_eq!(rebound.window_id(), base);
        assert_eq!(rebound.direct_read::<4>(0x1000).unwrap(), [0x72; 4]);
        assert!(rebound.guest_offset(0xffff_fffc, 4).is_err());
        rebound.close().unwrap();
        drop(rebound);
        drop(different);
        drop(high);
        drop(low);
        drop(store);
        session.close().unwrap();
        assert!(MappingPlan::new_circular_at_guest_base(1, HOST_PAGE_SIZE).is_err());
        assert!(MappingPlan::new_circular_at_guest_base(0, 0).is_err());
        assert!(
            MappingPlan::new_circular_at_guest_base(0, (1usize << 32) + HOST_PAGE_SIZE).is_err()
        );
        assert!(MappingPlan::new_at_guest_base(0xffff_f000, 2 * HOST_PAGE_SIZE).is_err());
    }

    #[test]
    fn compact_data_donor_capacity_preserves_fresh_envelope_and_candidate_authority() {
        const ORIGIN: u32 = 0xf800_0000;
        const SLOT_OFFSET: usize = 0x0800_0000;
        const FRESH_PREFERRED: usize = 0x0900_0000;
        let mut session = super::super::ExecutionThreadLease::acquire().unwrap();
        let mut canonical = super::super::CanonicalPageStore::new(2 * HOST_PAGE_SIZE).unwrap();
        canonical.import_page(0, &[0x31; HOST_PAGE_SIZE]).unwrap();
        canonical.import_page(1, &[0x72; HOST_PAGE_SIZE]).unwrap();
        let backing = &canonical.leases[&0];
        let donor_backing = &canonical.leases[&1];
        let make_donor = |origin, length, offset| {
            let mut plan = MappingPlan::new_circular_at_guest_base(origin, length).unwrap();
            plan.add_page(donor_backing, offset, HostPageProtection::ReadWrite)
                .unwrap();
            plan.prepare().unwrap().publish()
        };
        let mut large = make_donor(ORIGIN, FRESH_PREFERRED + 2 * HOST_PAGE_SIZE, SLOT_OFFSET);
        let mut smaller = make_donor(ORIGIN, FRESH_PREFERRED, SLOT_OFFSET);
        // Today's sole alias fits, but the full preferred object/slot envelope does not.
        let mut too_small = make_donor(ORIGIN, SLOT_OFFSET + HOST_PAGE_SIZE, SLOT_OFFSET);
        let mut other_origin = make_donor(
            ORIGIN + HOST_PAGE_SIZE as u32,
            FRESH_PREFERRED,
            SLOT_OFFSET - HOST_PAGE_SIZE,
        );
        let mut plan = MappingPlan::new_circular_at_guest_base(ORIGIN, FRESH_PREFERRED).unwrap();
        plan.add_page(backing, SLOT_OFFSET, HostPageProtection::Read)
            .unwrap();
        let original = plan.snapshot_for_test();
        assert!(plan.retain_circular_capacity(&large, FRESH_PREFERRED));
        assert_eq!(plan.window_length(), large.length());
        // Always use the original minimum: a prior larger donor is not a new requirement.
        assert!(plan.retain_circular_capacity(&smaller, FRESH_PREFERRED));
        assert_eq!(plan.snapshot_for_test(), original);
        let aliases = (backing.alias_count(), donor_backing.alias_count());
        for rejected in [&too_small, &other_origin] {
            assert_eq!(rejected.direct_read::<4>(0).unwrap(), [0x72; 4]);
            assert!(!plan.retain_circular_capacity(rejected, FRESH_PREFERRED));
            assert_eq!(plan.snapshot_for_test(), original);
            assert_eq!((backing.alias_count(), donor_backing.alias_count()), aliases);
        }
        assert_eq!(plan.classify_published(&smaller), MappingDeltaKind::Replace);
        assert_eq!(plan.pages.len(), 1);
        let mut candidate = plan.prepare().unwrap().publish();
        assert_eq!(candidate.guest_geometry(), (ORIGIN, FRESH_PREFERRED));
        assert_eq!(candidate.page_count(), 1);
        assert_eq!(candidate.direct_read::<4>(0).unwrap(), [0x31; 4]);
        assert!(candidate.write(SLOT_OFFSET, &[0x99; 4]).is_err());
        assert!(candidate.prepare_write_segment(SLOT_OFFSET, 4).is_err());
        assert!(candidate.prepare_read_segment(0, 4).is_err());
        assert!(candidate.prepare_read_segment(FRESH_PREFERRED - HOST_PAGE_SIZE, 4).is_err());
        // Reservation reuse cannot adopt a donor's writable permission or canonical backing.
        smaller.write(SLOT_OFFSET, &[0x73; 4]).unwrap();
        assert_eq!(large.direct_read::<4>(0).unwrap(), [0x73; 4]);
        assert_eq!(candidate.direct_read::<4>(0).unwrap(), [0x31; 4]);
        candidate.close().unwrap();
        for window in [&mut large, &mut smaller, &mut too_small, &mut other_origin] {
            window.close().unwrap();
        }
        // Canonical owns one maintenance alias per page in addition to the
        // execution aliases above. Close that owner before asserting zero.
        let backing = backing.clone_generation();
        let donor_backing = donor_backing.clone_generation();
        canonical.close().unwrap();
        assert_eq!(backing.alias_count(), 0);
        assert_eq!(donor_backing.alias_count(), 0);
        session.close().unwrap();
    }

    #[test]
    fn compact_fetch_scalar_preserves_guest_origin_and_rejects_same_low_bits() {
        let binding = ScalarWindowBinding {
            guest_base: 0x0100_0000,
            base: 0x10000,
            length: 0x0100_0000,
        };
        assert_eq!(
            binding
                .validate_data_geometry()
                .unwrap()
                .bind_scalar::<4>(0x0100_0034)
                .unwrap()
                .host_address(),
            0x10034
        );
        assert_eq!(binding.host_address(0x0100_0034, 4).unwrap(), 0x10034);
        assert_eq!(
            binding.host_address(0x01ff_fffc, 4).unwrap(),
            0x10000 + 0x00ff_fffc
        );
        for address in [
            0x0000_0034,
            0x0200_0034,
            0x00ff_fffc,
            0x0200_0000,
            0xffff_fffc,
        ] {
            let error = binding.host_address(address, 4).unwrap_err();
            let outside = error
                .get_ref()
                .unwrap()
                .downcast_ref::<WindowAddressOutside>()
                .unwrap();
            assert_eq!(
                *outside,
                WindowAddressOutside {
                    host_base: 0x10000,
                    guest_base: 0x0100_0000,
                    length: 0x0100_0000,
                    address,
                    width: 4
                }
            );
        }
        for (address, width) in [(0x0100_0001, 4), (0, 0), (0, 3), (0, 8)] {
            let error = binding.host_address(address, width).unwrap_err();
            assert!(
                error
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<WindowAddressOutside>()
                    .is_none()
            );
        }
        let high = ScalarWindowBinding {
            guest_base: 0xfc00_0000,
            base: 0x10000,
            length: 0x0400_0000,
        };
        assert_eq!(
            high.host_address(0xffff_fffc, 4).unwrap(),
            0x10000 + 0x03ff_fffc
        );
        assert!(MappingPlan::new_at_guest_base(1, HOST_PAGE_SIZE).is_err());
        assert!(MappingPlan::new_at_guest_base(0xffff_f000, 2 * HOST_PAGE_SIZE).is_err());
        assert!(MappingPlan::new_at_guest_base(0xffff_f000, HOST_PAGE_SIZE).is_ok());
    }

    #[test]
    fn compact_fetch_geometry_is_part_of_delta_and_empty_reservation_rebind() {
        // Own the normal signal session before creating any mappings. On an
        // assertion panic, reverse local-drop order releases aliases first and
        // the session last; its existing Drop quarantines failed thread close.
        let mut session = super::super::ExecutionThreadLease::acquire().unwrap();
        let store = SharedPageStore::new(2 * HOST_PAGE_SIZE).unwrap();
        let first = store.allocate_page().unwrap();
        let second = store.allocate_page().unwrap();
        first.initialize(&[0x31; HOST_PAGE_SIZE]).unwrap();
        second.initialize(&[0x72; HOST_PAGE_SIZE]).unwrap();
        fn make(
            base: u32,
            backing: &BackingPageLease,
            protection: HostPageProtection,
        ) -> MappingPlan<'_> {
            let mut plan = MappingPlan::new_at_guest_base(base, HOST_PAGE_SIZE).unwrap();
            plan.add_page(backing, 0, protection).unwrap();
            plan
        }
        let mut current = make(0x0100_0000, &first, HostPageProtection::Read)
            .prepare()
            .unwrap()
            .publish();
        let other = make(0x0200_0000, &first, HostPageProtection::Read);
        assert_eq!(
            other.classify_published(&current),
            MappingDeltaKind::Replace
        );
        assert!(other.mapping_delta(&current).is_none());
        let permissions = make(0x0100_0000, &first, HostPageProtection::ReadWrite)
            .protection_updates(&current)
            .unwrap();
        let delta = make(0x0100_0000, &second, HostPageProtection::Read)
            .mapping_delta(&current)
            .unwrap();
        let mut foreign = other.prepare().unwrap().publish();
        let calls = super::super::platform::mapping_syscalls_for_test();
        assert!(foreign.apply_protection_updates(&permissions).is_err());
        assert!(foreign.apply_mapping_delta(&delta).is_err());
        assert_eq!(calls, super::super::platform::mapping_syscalls_for_test());
        assert_eq!(foreign.direct_read::<1>(0x0200_0007).unwrap(), [0x31]);
        assert!(foreign.direct_read::<1>(0x0100_0007).is_err());
        foreign.close().unwrap();
        let empty = current.recycle_reservation().unwrap();
        drop(current);
        let mut rebound = make(0x0200_0000, &second, HostPageProtection::Read)
            .prepare_in(empty)
            .unwrap()
            .publish();
        assert_eq!(rebound.direct_read::<1>(0x0200_0007).unwrap(), [0x72]);
        assert!(rebound.direct_read::<1>(0x0100_0007).is_err());
        rebound.close().unwrap();
        drop(rebound);
        drop(foreign);
        drop(delta);
        drop(first);
        drop(second);
        drop(store);
        session.close().unwrap();
    }

    #[test]
    fn partial_install_rolls_back_without_touching_current_window() {
        let current_store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let current_backing = current_store.allocate_page().unwrap();
        let current_window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
        let current = current_backing
            .map(&current_window, 0, HostPageProtection::ReadWrite)
            .unwrap();
        current.write_byte_for_test(7, 0x5a);

        let candidate_store = SharedPageStore::new(HOST_PAGE_SIZE * 2).unwrap();
        let first = candidate_store.allocate_page().unwrap();
        let second = candidate_store.allocate_page().unwrap();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 2).unwrap();
        plan.add_page(&first, 0, HostPageProtection::Read).unwrap();
        plan.add_page(&second, HOST_PAGE_SIZE, HostPageProtection::Read)
            .unwrap();

        assert!(plan.prepare_with_failure_before(1).is_err());
        assert_eq!(candidate_store.alias_count(), 0);
        assert_eq!(first.alias_count(), 0);
        assert_eq!(second.alias_count(), 0);
        assert_eq!(current.read_byte_for_test(7), 0x5a);
        current.detach().unwrap();
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn candidate_prepare_coalesces_only_compatible_execution_alias_runs() {
        use crate::core::mmu_flow_profile::{self, Counter, Phase};

        let store = SharedPageStore::new(HOST_PAGE_SIZE * 4).unwrap();
        let leases = (0..4)
            .map(|_| store.allocate_page().unwrap())
            .collect::<Vec<_>>();
        for (value, lease) in leases.iter().enumerate() {
            lease
                .initialize(&[value as u8 + 1; HOST_PAGE_SIZE])
                .unwrap();
        }
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 5).unwrap();
        plan.add_page(&leases[0], 0, HostPageProtection::Read)
            .unwrap();
        plan.add_page(&leases[1], HOST_PAGE_SIZE, HostPageProtection::Read)
            .unwrap();
        // A protection change and a window gap each start a new mmap run.
        plan.add_page(
            &leases[2],
            2 * HOST_PAGE_SIZE,
            HostPageProtection::ReadWrite,
        )
        .unwrap();
        plan.add_page(
            &leases[3],
            4 * HOST_PAGE_SIZE,
            HostPageProtection::ReadWrite,
        )
        .unwrap();

        mmu_flow_profile::reset();
        let mut factory = mmu_flow_profile::begin(Phase::Factory);
        let mut published = plan.prepare().unwrap().publish();
        factory.finish(true);
        let profile = mmu_flow_profile::snapshot();
        assert_eq!(
            profile.counter(Counter::FactoryExecutionAliasMapCalls),
            3,
            "four aliases must collapse into three protection/layout runs"
        );
        assert_eq!(
            profile.counter(Counter::FactoryExecutionAliasesInstalled),
            4,
            "batch mmap must preserve one revocable owner per page"
        );
        assert_eq!(published.read::<1>(0).unwrap(), [1]);
        assert_eq!(published.read::<1>(HOST_PAGE_SIZE).unwrap(), [2]);
        published.write(2 * HOST_PAGE_SIZE, &[0x62]).unwrap();
        assert_eq!(published.read::<1>(2 * HOST_PAGE_SIZE).unwrap(), [0x62]);
        assert!(published.read::<1>(3 * HOST_PAGE_SIZE).is_err());
        published.close().unwrap();
        assert_eq!(store.alias_count(), 0);
    }

    #[test]
    fn fully_prepared_window_publishes_without_more_os_operations() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE * 2).unwrap();
        let first = store.allocate_page().unwrap();
        let second = store.allocate_page().unwrap();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 2).unwrap();
        plan.add_page(&first, 0, HostPageProtection::Read).unwrap();
        plan.add_page(&second, HOST_PAGE_SIZE, HostPageProtection::ReadWrite)
            .unwrap();
        let prepared = plan.prepare().unwrap();
        assert_eq!(prepared.page_count(), 2);
        assert_eq!(store.alias_count(), 2);
        let published = prepared.publish();
        assert_eq!(published.length(), HOST_PAGE_SIZE * 2);
        assert_eq!(published.page_count(), 2);
        published.detach().unwrap();
        assert_eq!(store.alias_count(), 0);
    }

    #[test]
    fn bound_host_scalar_centralizes_alignment_and_page_containment() {
        let binding = ScalarWindowBinding::for_test(0x1_0000);
        assert_eq!(
            binding.bind_scalar::<1>(0x0fff).unwrap().host_address(),
            0x10fff
        );
        assert_eq!(
            binding.bind_scalar::<2>(0x0ffe).unwrap().host_address(),
            0x10ffe
        );
        assert_eq!(
            binding.bind_scalar::<4>(0x0ffc).unwrap().host_address(),
            0x10ffc
        );
        assert!(binding.bind_scalar::<4>(0x0ffe).is_err());
        assert!(binding.bind_scalar::<4>(0x1000).is_err());
    }

    #[test]
    fn bound_scalar_rejects_invalid_geometry_width_and_host_overflow() {
        let binding = ScalarWindowBinding::for_test(0x1_0000);
        // Unsupported widths must return an error, including zero before any
        // modulo operation. No host memory is dereferenced by token minting.
        assert!(binding.bind_scalar::<0>(0).is_err());
        assert!(binding.bind_scalar::<3>(0).is_err());
        assert!(binding.bind_scalar::<8>(0).is_err());
        for address in [1, 3, 0x0fff, u32::MAX] {
            assert!(binding.bind_scalar::<2>(address).is_err());
            assert!(binding.bind_scalar::<4>(address).is_err());
        }
        let unaligned = ScalarWindowBinding::for_test(0x1_0001);
        assert!(unaligned.bind_scalar::<1>(0).is_err());
        assert!(unaligned.bind_scalar::<2>(0).is_err());
        assert!(unaligned.bind_scalar::<4>(0).is_err());
        let short = ScalarWindowBinding {
            guest_base: 0,
            base: 0x1_0000,
            length: 3,
        };
        assert_eq!(short.bind_scalar::<1>(2).unwrap().host_address(), 0x1_0002);
        assert!(short.bind_scalar::<1>(3).is_err());
        assert!(short.bind_scalar::<2>(2).is_err());
        assert!(short.bind_scalar::<4>(0).is_err());
        let overflowing = ScalarWindowBinding {
            guest_base: 0,
            base: usize::MAX & !(HOST_PAGE_SIZE - 1),
            length: HOST_PAGE_SIZE * 2,
        };
        assert!(overflowing.bind_scalar::<1>(HOST_PAGE_SIZE as u32).is_err());
        assert!(overflowing.bind_scalar::<2>(HOST_PAGE_SIZE as u32).is_err());
        assert!(overflowing.bind_scalar::<4>(HOST_PAGE_SIZE as u32).is_err());
    }

    #[test]
    fn delta_classifier_never_confuses_permission_change_with_backing_replace() {
        let first_store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let first = first_store.allocate_page().unwrap();
        let mut current_plan = MappingPlan::new(HOST_PAGE_SIZE).unwrap();
        current_plan
            .add_page(&first, 0, HostPageProtection::Read)
            .unwrap();
        let current = current_plan.prepare().unwrap().publish();

        let mut permission_only = MappingPlan::new(HOST_PAGE_SIZE).unwrap();
        permission_only
            .add_page(&first, 0, HostPageProtection::ReadWrite)
            .unwrap();
        assert_eq!(
            permission_only.classify_published(&current),
            MappingDeltaKind::PermissionOnly
        );

        let replacement_store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let replacement = replacement_store.allocate_page().unwrap();
        let mut replacement_plan = MappingPlan::new(HOST_PAGE_SIZE).unwrap();
        replacement_plan
            .add_page(&replacement, 0, HostPageProtection::Read)
            .unwrap();
        assert_eq!(
            replacement_plan.classify_published(&current),
            MappingDeltaKind::Replace
        );
        current.detach().unwrap();
    }

    #[test]
    fn protection_batch_merges_only_within_installed_segments_and_rolls_back() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE * 2).unwrap();
        let other = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let pages = [store.allocate_page().unwrap(), store.allocate_page().unwrap(), other.allocate_page().unwrap()];
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 3).unwrap();
        for i in [2, 0, 1] {
            plan.add_page(&pages[i], i * HOST_PAGE_SIZE, HostPageProtection::Read)
                .unwrap();
        }
        let mut current = plan.prepare().unwrap().publish();
        let mut updates: Vec<_> = (0..3)
            .map(|i| ProtectionUpdate {
                guest_base: 0,
                window_length: HOST_PAGE_SIZE * 3,
                window_offset: i * HOST_PAGE_SIZE,
                before: HostPageProtection::Read,
                after: HostPageProtection::ReadWrite,
            })
            .collect();
        // Stale tail: no OS call and no metadata change, including the prefix.
        updates[2].before = HostPageProtection::None;
        let before = super::super::platform::mapping_syscalls_for_test();
        assert!(current.apply_protection_updates(&updates).is_err());
        assert_eq!(before, super::super::platform::mapping_syscalls_for_test());
        updates[2].before = HostPageProtection::Read;
        {
            let _failure = super::super::platform::fail_protect_after_for_test(1);
            assert!(current.apply_protection_updates(&updates).is_err());
        }
        let after = super::super::platform::mapping_syscalls_for_test();
        // First run succeeds, second fails, then both are restored backwards.
        assert_eq!(after, [before[0], before[1] + 4, before[2]]);
        for i in 0..3 {
            assert_eq!(current.read::<1>(i * HOST_PAGE_SIZE).unwrap(), [0]);
            assert!(current.write(i * HOST_PAGE_SIZE, &[1]).is_err());
        }
        let before_commit = super::super::platform::mapping_syscalls_for_test();
        current.apply_protection_updates(&updates).unwrap();
        let committed = super::super::platform::mapping_syscalls_for_test();
        assert_eq!(committed, [before_commit[0], before_commit[1] + 2, before_commit[2]]);
        for i in 0..3 { current.write(i * HOST_PAGE_SIZE, &[i as u8 + 1]).unwrap(); }
        let before_noops = super::super::platform::mapping_syscalls_for_test();
        let noops: Vec<_> = updates.iter().map(|u| ProtectionUpdate { before: u.after, ..*u }).collect();
        current.apply_protection_updates(&noops).unwrap();
        assert_eq!(before_noops, super::super::platform::mapping_syscalls_for_test());
        current.close().unwrap();
    }

    #[test]
    fn permission_only_delta_updates_the_existing_alias_without_rebinding() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let backing = store.allocate_page().unwrap();
        let mut current_plan = MappingPlan::new(HOST_PAGE_SIZE).unwrap();
        current_plan
            .add_page(&backing, 0, HostPageProtection::Read)
            .unwrap();
        let mut current = current_plan.prepare().unwrap().publish();
        let aliases_before = backing.alias_count();

        let mut candidate = MappingPlan::new(HOST_PAGE_SIZE).unwrap();
        candidate
            .add_page(&backing, 0, HostPageProtection::ReadWrite)
            .unwrap();
        let updates = candidate.protection_updates(&current).unwrap();
        current.apply_protection_updates(&updates).unwrap();

        assert_eq!(
            current.aliases[0].protection(),
            HostPageProtection::ReadWrite
        );
        assert_eq!(backing.alias_count(), aliases_before);
        current.close().unwrap();
    }

    #[test]
    fn permission_delta_rolls_back_prior_alias_when_a_later_entry_is_stale() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE * 2).unwrap();
        let first = store.allocate_page().unwrap();
        let second = store.allocate_page().unwrap();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 2).unwrap();
        plan.add_page(&first, 0, HostPageProtection::Read).unwrap();
        plan.add_page(&second, HOST_PAGE_SIZE, HostPageProtection::Read)
            .unwrap();
        let mut current = plan.prepare().unwrap().publish();
        let updates = [
            ProtectionUpdate {
                guest_base: 0,
                window_length: HOST_PAGE_SIZE * 2,
                window_offset: 0,
                before: HostPageProtection::Read,
                after: HostPageProtection::ReadWrite,
            },
            ProtectionUpdate {
                guest_base: 0,
                window_length: HOST_PAGE_SIZE * 2,
                window_offset: HOST_PAGE_SIZE,
                before: HostPageProtection::ReadWrite,
                after: HostPageProtection::Read,
            },
        ];
        assert!(current.apply_protection_updates(&updates).is_err());
        assert_eq!(current.aliases[0].protection(), HostPageProtection::Read);
        assert_eq!(current.aliases[1].protection(), HostPageProtection::Read);
        current.close().unwrap();
    }

    #[test]
    fn backing_delta_replaces_removes_and_adds_only_changed_aliases() {
        let old_store = SharedPageStore::new(HOST_PAGE_SIZE * 3).unwrap();
        let keep = old_store.allocate_page().unwrap();
        let replace = old_store.allocate_page().unwrap();
        let remove = old_store.allocate_page().unwrap();
        keep.initialize(&[0x11; HOST_PAGE_SIZE]).unwrap();
        replace.initialize(&[0x22; HOST_PAGE_SIZE]).unwrap();
        remove.initialize(&[0x33; HOST_PAGE_SIZE]).unwrap();
        let mut current_plan = MappingPlan::new(HOST_PAGE_SIZE * 4).unwrap();
        current_plan
            .add_page(&keep, 0, HostPageProtection::Read)
            .unwrap();
        current_plan
            .add_page(&replace, HOST_PAGE_SIZE, HostPageProtection::Read)
            .unwrap();
        current_plan
            .add_page(&remove, 2 * HOST_PAGE_SIZE, HostPageProtection::Read)
            .unwrap();
        let mut current = current_plan.prepare().unwrap().publish();

        let next_store = SharedPageStore::new(HOST_PAGE_SIZE * 2).unwrap();
        let replacement = next_store.allocate_page().unwrap();
        let addition = next_store.allocate_page().unwrap();
        replacement.initialize(&[0x44; HOST_PAGE_SIZE]).unwrap();
        addition.initialize(&[0x55; HOST_PAGE_SIZE]).unwrap();
        let mut candidate = MappingPlan::new(HOST_PAGE_SIZE * 4).unwrap();
        candidate
            .add_page(&keep, 0, HostPageProtection::Read)
            .unwrap();
        candidate
            .add_page(&replacement, HOST_PAGE_SIZE, HostPageProtection::ReadWrite)
            .unwrap();
        candidate
            .add_page(&addition, 3 * HOST_PAGE_SIZE, HostPageProtection::Read)
            .unwrap();
        let delta = candidate.mapping_delta(&current).unwrap();
        assert!(!delta.is_permission_only());
        #[cfg(feature = "mmu-flow-profile")]
        crate::core::mmu_flow_profile::reset();
        #[cfg(feature = "mmu-flow-profile")]
        let mut profile = crate::core::mmu_flow_profile::begin(
            crate::core::mmu_flow_profile::Phase::InstallRevokeWindows,
        );
        current.apply_mapping_delta(&delta).unwrap();
        #[cfg(feature = "mmu-flow-profile")]
        {
            use crate::core::mmu_flow_profile::{self, Phase};
            profile.finish(true);
            let snapshot = mmu_flow_profile::snapshot();
            assert!(!snapshot.overflowed);
            for phase in [
                Phase::InstallDeltaValidate,
                Phase::InstallDeltaStructural,
                Phase::InstallDeltaIndex,
                Phase::InstallDeltaProtect,
            ] {
                assert_eq!(
                    snapshot
                        .events
                        .iter()
                        .filter(|event| event.phase == phase)
                        .count(),
                    1
                );
                assert!(
                    snapshot
                        .events
                        .iter()
                        .find(|event| event.phase == phase)
                        .unwrap()
                        .success
                );
            }
            use crate::core::mmu_flow_profile::Counter;
            assert_eq!(snapshot.counter(Counter::InstallDeltaAdds), 1);
            assert_eq!(snapshot.counter(Counter::InstallDeltaReplaces), 1);
            assert_eq!(snapshot.counter(Counter::InstallDeltaRemoves), 1);
            assert_eq!(snapshot.counter(Counter::InstallDeltaProtects), 0);
        }

        assert_eq!(current.read::<1>(0).unwrap(), [0x11]);
        assert_eq!(current.read::<1>(HOST_PAGE_SIZE).unwrap(), [0x44]);
        current.write(HOST_PAGE_SIZE, &[0x66]).unwrap();
        assert_eq!(current.read::<1>(HOST_PAGE_SIZE).unwrap(), [0x66]);
        assert!(current.read::<1>(2 * HOST_PAGE_SIZE).is_err());
        assert_eq!(current.read::<1>(3 * HOST_PAGE_SIZE).unwrap(), [0x55]);
        assert_eq!(keep.alias_count(), 1);
        assert_eq!(replace.alias_count(), 0);
        assert_eq!(remove.alias_count(), 0);
        assert_eq!(replacement.alias_count(), 1);
        assert_eq!(addition.alias_count(), 1);
        current.close().unwrap();
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn install_delta_validation_failure_records_no_mutation_stage() {
        use crate::core::mmu_flow_profile::{self, Phase};
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let backing = store.allocate_page().unwrap();
        backing.initialize(&[0x31; HOST_PAGE_SIZE]).unwrap();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE).unwrap();
        plan.add_page(&backing, 0, HostPageProtection::Read)
            .unwrap();
        let mut current = plan.prepare().unwrap().publish();
        let delta = MappingDelta {
            guest_base: 0,
            window_length: HOST_PAGE_SIZE,
            updates: [0, HOST_PAGE_SIZE]
                .into_iter()
                .map(|window_offset| AliasUpdate::Remove {
                    window_offset,
                    before: AliasIdentity {
                        backing: backing.clone_generation(),
                        protection: HostPageProtection::Read,
                    },
                })
                .collect(),
        };
        mmu_flow_profile::reset();
        let mut parent = mmu_flow_profile::begin(Phase::InstallRevokeWindows);
        assert!(current.apply_mapping_delta(&delta).is_err());
        parent.finish(false);
        let snapshot = mmu_flow_profile::snapshot();
        assert!(!snapshot.overflowed);
        assert!(
            !snapshot
                .events
                .iter()
                .find(|event| event.phase == Phase::InstallDeltaValidate)
                .unwrap()
                .success
        );
        assert!(
            !snapshot
                .events
                .iter()
                .any(|event| event.phase == Phase::InstallDeltaStructural)
        );
        assert_eq!(current.read::<1>(0).unwrap(), [0x31]);
        assert_eq!(backing.alias_count(), 1);
        current.close().unwrap();
    }

    fn add_fixture(
        count: usize,
    ) -> (
        SharedPageStore,
        SharedPageStore,
        PublishedWindow,
        MappingDelta,
    ) {
        let old = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let old_page = old.lease_page(0).unwrap();
        old_page.initialize(&[0x31; HOST_PAGE_SIZE]).unwrap();
        let next = SharedPageStore::new(HOST_PAGE_SIZE * count).unwrap();
        let pages = (0..count)
            .map(|page| next.lease_page(page as u32).unwrap())
            .collect::<Vec<_>>();
        let mut before = MappingPlan::new(HOST_PAGE_SIZE * (count + 1)).unwrap();
        before
            .add_page(
                &old_page,
                count * HOST_PAGE_SIZE,
                HostPageProtection::ReadWrite,
            )
            .unwrap();
        let current = before.prepare().unwrap().publish();
        let mut after = MappingPlan::new(HOST_PAGE_SIZE * (count + 1)).unwrap();
        for (page, backing) in pages.iter().enumerate() {
            backing.initialize(&[0x41; HOST_PAGE_SIZE]).unwrap();
            after
                .add_page(
                    backing,
                    page * HOST_PAGE_SIZE,
                    HostPageProtection::ReadWrite,
                )
                .unwrap();
        }
        after
            .add_page(
                &old_page,
                count * HOST_PAGE_SIZE,
                HostPageProtection::ReadWrite,
            )
            .unwrap();
        let delta = after.mapping_delta(&current).unwrap();
        (old, next, current, delta)
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn add_run_install_reduces_syscalls_but_keeps_page_owners_and_bound() {
        use crate::core::mmu_flow_profile::{self, Counter};
        let count = MAX_ADD_RUN_PAGES * 2 + 2;
        let (old, next, mut current, delta) = add_fixture(count);
        mmu_flow_profile::reset();
        current.apply_mapping_delta(&delta).unwrap();
        let snapshot = mmu_flow_profile::snapshot();
        assert_eq!(snapshot.counter(Counter::HostCostMapSyscallCalls), 3);
        assert_eq!(
            snapshot.counter(Counter::HostCostMapSyscallPages),
            count as u64
        );
        assert_eq!(old.alias_count(), 1);
        assert_eq!(next.alias_count(), count);
        for page in 0..count {
            assert_eq!(current.read::<1>(page * HOST_PAGE_SIZE).unwrap(), [0x41]);
        }
        assert_eq!(current.read::<1>(count * HOST_PAGE_SIZE).unwrap(), [0x31]);
        current.write(0, &[0x66]).unwrap();
        assert_eq!(current.read::<1>(0).unwrap(), [0x66]);
        current.close().unwrap();
        assert_eq!(old.alias_count(), 0);
        assert_eq!(next.alias_count(), 0);
    }

    #[test]
    fn add_run_classifier_stops_at_geometry_store_and_permission_boundaries() {
        let (_, _, mut current, mut delta) = add_fixture(4);
        assert_eq!(add_run_end(&delta.updates, 0), 4);
        if let AliasUpdate::Add { after, .. } = &mut delta.updates[1] {
            after.protection = HostPageProtection::Read;
        }
        assert_eq!(add_run_end(&delta.updates, 0), 1);
        if let AliasUpdate::Add { after, .. } = &mut delta.updates[1] {
            after.protection = HostPageProtection::ReadWrite;
        }
        if let AliasUpdate::Add { window_offset, .. } = &mut delta.updates[1] {
            *window_offset += HOST_PAGE_SIZE;
        }
        assert_eq!(add_run_end(&delta.updates, 0), 1);
        if let AliasUpdate::Add { window_offset, .. } = &mut delta.updates[1] {
            *window_offset -= HOST_PAGE_SIZE;
        }
        let far = match &delta.updates[3] {
            AliasUpdate::Add { after, .. } => after.backing.clone_generation(),
            _ => unreachable!(),
        };
        if let AliasUpdate::Add { after, .. } = &mut delta.updates[1] {
            after.backing = far;
        }
        assert_eq!(add_run_end(&delta.updates, 0), 1);
        let foreign = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        if let AliasUpdate::Add { after, .. } = &mut delta.updates[1] {
            after.backing = foreign.lease_page(0).unwrap();
        }
        assert_eq!(add_run_end(&delta.updates, 0), 1);
        current.close().unwrap();
    }

    #[test]
    fn add_run_stale_later_lease_rejects_whole_run_before_mapping() {
        let (old, next, mut current, delta) = add_fixture(2);
        let generation = next.0.pages.lock().unwrap()[&1].generation;
        next.0.pages.lock().unwrap().get_mut(&1).unwrap().generation += 1;
        assert!(current.apply_mapping_delta(&delta).is_err());
        assert_eq!(current.page_count(), 1);
        assert_eq!(next.alias_count(), 0);
        assert_eq!(old.alias_count(), 1);
        assert!(current.direct_read::<1>(0).is_err());
        assert_eq!(current.read::<1>(2 * HOST_PAGE_SIZE).unwrap(), [0x31]);
        next.0.pages.lock().unwrap().get_mut(&1).unwrap().generation = generation;
        current.close().unwrap();
    }

    #[test]
    fn add_run_quota_failure_refunds_partial_claims_and_allows_cleanup_retry() {
        let (old, next, mut current, delta) = add_fixture(2);
        let (failed, usage) = super::super::resources::with_alias_budget_for_test(1, || {
            current.apply_mapping_delta(&delta).is_err()
        });
        assert!(failed);
        assert_eq!(usage.aliases, 0);
        assert_eq!(next.alias_count(), 0);
        assert_eq!(current.page_count(), 1);
        assert!(current.direct_read::<1>(0).is_err());
        let (_, usage) = super::super::resources::with_alias_budget_for_test(2, || {
            current.apply_mapping_delta(&delta).unwrap();
            assert_eq!(next.alias_count(), 2);
            current.close().unwrap();
        });
        assert_eq!(usage.aliases, 0);
        assert_eq!(old.alias_count(), 0);
        assert_eq!(next.alias_count(), 0);
    }

    #[test]
    fn add_run_later_failure_keeps_installed_prefix_owned_for_cleanup() {
        let count = MAX_ADD_RUN_PAGES + 2;
        let (old, next, mut current, delta) = add_fixture(count);
        let (failed, usage) =
            super::super::resources::with_alias_budget_for_test(MAX_ADD_RUN_PAGES, || {
                current.apply_mapping_delta(&delta).is_err()
            });
        assert!(failed);
        assert_eq!(usage.aliases, MAX_ADD_RUN_PAGES);
        assert_eq!(current.page_count(), MAX_ADD_RUN_PAGES + 1);
        assert_eq!(next.alias_count(), MAX_ADD_RUN_PAGES);
        assert!(
            current
                .direct_read::<1>((MAX_ADD_RUN_PAGES * HOST_PAGE_SIZE) as u32)
                .is_err()
        );
        assert_eq!(old.alias_count(), 1);
        current.close().unwrap();
        assert_eq!(next.alias_count(), 0);
        assert_eq!(old.alias_count(), 0);
    }

    #[test]
    fn indexed_delta_preserves_mixed_updates_and_unsorted_ownership() {
        for ordered in [false, true] {
            let store = SharedPageStore::new(HOST_PAGE_SIZE * 2).unwrap();
            let old = store.allocate_page().unwrap();
            let new = store.allocate_page().unwrap();
            old.initialize(&[0x11; HOST_PAGE_SIZE]).unwrap();
            new.initialize(&[0x22; HOST_PAGE_SIZE]).unwrap();
            let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 7).unwrap();
            for page in [4, 1, 0, 3, 2] {
                plan.add_page(&old, page * HOST_PAGE_SIZE, HostPageProtection::Read)
                    .unwrap();
            }
            let mut current = plan.prepare().unwrap().publish();
            let ownership = current.aliases.iter().map(|a| a.offset).collect::<Vec<_>>();
            let mut candidate = MappingPlan::new(HOST_PAGE_SIZE * 7).unwrap();
            let mut entries = [
                (5, &new, HostPageProtection::Read),
                (2, &old, HostPageProtection::Read),
                (0, &old, HostPageProtection::ReadWrite),
                (1, &new, HostPageProtection::Read),
            ];
            if ordered {
                entries.sort_by_key(|entry| entry.0);
            }
            for (page, backing, protection) in entries {
                candidate
                    .add_page(backing, page * HOST_PAGE_SIZE, protection)
                    .unwrap();
            }
            let delta = candidate.mapping_delta(&current).unwrap();
            let updates = delta
                .updates
                .iter()
                .map(|update| match update {
                    AliasUpdate::Protect(p) => {
                        assert_eq!(
                            (p.before, p.after),
                            (HostPageProtection::Read, HostPageProtection::ReadWrite)
                        );
                        (p.window_offset / HOST_PAGE_SIZE, "protect")
                    }
                    AliasUpdate::Replace {
                        window_offset,
                        before,
                        after,
                    } => {
                        assert!(current.aliases[1].maps_backing(&before.backing, before.protection));
                        assert_eq!(after.protection, HostPageProtection::Read);
                        (*window_offset / HOST_PAGE_SIZE, "replace")
                    }
                    AliasUpdate::Remove { window_offset, .. } => {
                        (*window_offset / HOST_PAGE_SIZE, "remove")
                    }
                    AliasUpdate::Add { window_offset, .. } => (*window_offset / HOST_PAGE_SIZE, "add"),
                })
                .collect::<Vec<_>>();
            assert_eq!(
                updates,
                [
                    (0, "protect"),
                    (1, "replace"),
                    (3, "remove"),
                    (4, "remove"),
                    (5, "add")
                ]
            );
            assert_eq!(
                current.aliases.iter().map(|a| a.offset).collect::<Vec<_>>(),
                ownership
            );
            current.apply_mapping_delta(&delta).unwrap();
            for (page, value) in [(0, 0x11), (1, 0x22), (2, 0x11), (5, 0x22)] {
                assert_eq!(current.read::<1>(page * HOST_PAGE_SIZE).unwrap(), [value]);
            }
            current.write(0, &[0x33]).unwrap();
            for page in [1, 2, 5] {
                assert!(current.write(page * HOST_PAGE_SIZE, &[0]).is_err());
            }
            for page in [3, 4, 6] {
                assert!(current.read::<1>(page * HOST_PAGE_SIZE).is_err());
            }
            current.close().unwrap();
            assert_eq!(store.alias_count(), 0);
        }
    }

    #[test]
    fn candidate_retention_matches_full_scan_and_rejects_detached_owners() {
        let mut canonical = super::super::CanonicalPageStore::new(4 * HOST_PAGE_SIZE).unwrap();
        canonical.import_page(0, &[0; HOST_PAGE_SIZE]).unwrap();
        canonical.import_page(1, &[1; HOST_PAGE_SIZE]).unwrap();
        let old = canonical.leases[&0].clone_generation();
        let new = canonical.leases[&1].clone_generation();
        let mut original = MappingPlan::new(4 * HOST_PAGE_SIZE).unwrap();
        for offset in [0, HOST_PAGE_SIZE, 2 * HOST_PAGE_SIZE] {
            original.add_page(&old, offset, HostPageProtection::Read).unwrap();
        }
        let mut current = original.prepare().unwrap().publish();
        let mut plan = MappingPlan::new(4 * HOST_PAGE_SIZE).unwrap();
        plan.add_page(&new, 0, HostPageProtection::Read).unwrap(); // replace
        plan.add_page(&old, HOST_PAGE_SIZE, HostPageProtection::ReadWrite).unwrap();
        // Remove offset 2, but retain its old backing in the candidate.
        let ids = canonical.resident_lease_identities();
        assert!(plan.mapping_delta_with_retention(&current, Some(&ids)).unwrap().1);
        assert!(current.backing_is_retained(&ids));
        drop(ids);
        // All old aliases are now removed/replaced; equal bytes do not retain identity.
        let mut replacement = MappingPlan::new(4 * HOST_PAGE_SIZE).unwrap();
        replacement.add_page(&new, 0, HostPageProtection::Read).unwrap();
        let removed = canonical.leases.remove(&0).unwrap();
        let ids = canonical.resident_lease_identities();
        assert!(!replacement.mapping_delta_with_retention(&current, Some(&ids)).unwrap().1);
        assert!(!current.backing_is_retained(&ids));
        drop(ids);
        // Exact identity survives a backend-index remap within this candidate.
        canonical.leases.insert(3, removed);
        let ids = canonical.resident_lease_identities();
        assert!(replacement.mapping_delta_with_retention(&current, Some(&ids)).unwrap().1);
        assert!(current.backing_is_retained(&ids));
        current.aliases[1].detach_inner().unwrap();
        assert!(!plan.mapping_delta_with_retention(&current, Some(&ids)).unwrap().1);
        assert!(!current.backing_is_retained(&ids));
        current.close().unwrap();
    }

    #[test]
    fn indexed_delta_lookup_is_bounded_and_handles_partial_cleanup() {
        const PAGES: usize = 257;
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let backing = store.allocate_page().unwrap();
        let make_plan = || {
            let mut plan = MappingPlan::new(PAGES * HOST_PAGE_SIZE * 2).unwrap();
            for page in (0..PAGES).rev() {
                plan.add_page(
                    &backing,
                    page * HOST_PAGE_SIZE * 2,
                    HostPageProtection::Read,
                )
                .unwrap();
            }
            plan
        };
        let mut current = make_plan().prepare().unwrap().publish();
        let candidate = make_plan();
        LOOKUP_COMPARISONS.with(|count| count.set(0));
        #[cfg(feature = "mmu-flow-profile")]
        super::super::super::mmu_flow_profile::reset();
        assert!(candidate.mapping_delta(&current).unwrap().is_empty());
        let comparisons = LOOKUP_COMPARISONS.with(|count| count.get());
        assert!((PAGES..=PAGES * (PAGES.ilog2() as usize + 3)).contains(&comparisons));
        #[cfg(feature = "mmu-flow-profile")]
        {
            use super::super::super::mmu_flow_profile::{Counter, snapshot};
            let profile = snapshot();
            assert_eq!(profile.counter(Counter::HostDeltaPlanCalls), 1);
            assert_eq!(profile.counter(Counter::HostDeltaPlanPages), PAGES as u64);
            assert_eq!(profile.counter(Counter::HostDeltaPlanAliases), PAGES as u64);
            assert_eq!(
                profile.counter(Counter::HostDeltaPlanLookupComparisons),
                comparisons as u64
            );
            assert_eq!(profile.counter(Counter::HostDeltaPlanOffsetSetBuilds), 0);
        }
        // Cleanup pops the final owner but deliberately leaves a stale index.
        current.aliases.last_mut().unwrap().detach_inner().unwrap();
        current.aliases.pop();
        let delta = candidate.mapping_delta(&current).unwrap();
        assert_eq!(delta.updates.len(), 1);
        assert!(matches!(
            delta.updates[0],
            AliasUpdate::Add {
                window_offset: 0,
                ..
            }
        ));
        assert!(
            MappingPlan::new(HOST_PAGE_SIZE)
                .unwrap()
                .mapping_delta(&current)
                .is_none()
        );
        let empty = MappingPlan::new(PAGES * HOST_PAGE_SIZE * 2).unwrap();
        let removals = empty.mapping_delta(&current).unwrap();
        assert_eq!(removals.updates.len(), PAGES - 1);
        assert!(
            removals
                .updates
                .iter()
                .all(|u| matches!(u, AliasUpdate::Remove { .. }))
        );
        current.close().unwrap();
        assert_eq!(store.alias_count(), 0);
        let empty_window = empty.prepare().unwrap().publish();
        assert_eq!(
            candidate
                .mapping_delta(&empty_window)
                .unwrap()
                .updates
                .len(),
            PAGES
        );
        empty_window.detach().unwrap();
    }

    #[test]
    fn delta_runs_merge_adjacent_pages_without_touching_retained_aliases() {
        let old_store = SharedPageStore::new(HOST_PAGE_SIZE * 5).unwrap();
        let old = (0..5)
            .map(|i| {
                let lease = old_store.allocate_page().unwrap();
                lease.initialize(&[i + 1; HOST_PAGE_SIZE]).unwrap();
                lease
            })
            .collect::<Vec<_>>();
        let next_store = SharedPageStore::new(HOST_PAGE_SIZE * 4).unwrap();
        let new = (0..4)
            .map(|i| {
                let lease = next_store.allocate_page().unwrap();
                lease.initialize(&[i + 11; HOST_PAGE_SIZE]).unwrap();
                lease
            })
            .collect::<Vec<_>>();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 7).unwrap();
        // Deliberately unordered ownership; neither grouping nor cleanup may
        // assume the alias Vec is in virtual-address order.
        for i in [4, 1, 0, 3, 2] {
            plan.add_page(&old[i], i * HOST_PAGE_SIZE, HostPageProtection::Read)
                .unwrap();
        }
        let mut current = plan.prepare().unwrap().publish();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 7).unwrap();
        for (lease, page) in [
            (&new[0], 0),
            (&new[1], 1),
            (&old[2], 2),
            (&new[2], 3),
            (&new[3], 5),
        ] {
            plan.add_page(lease, page * HOST_PAGE_SIZE, HostPageProtection::Read)
                .unwrap();
        }
        let delta = plan.mapping_delta(&current).unwrap();
        let before = super::super::platform::mapping_syscalls_for_test();
        current.apply_mapping_delta(&delta).unwrap();
        let after = super::super::platform::mapping_syscalls_for_test();
        // Two revoke runs [0,1] / [3,4]; three install runs [0,1] / [3] / [5].
        assert_eq!(after, [before[0] + 5, before[1], before[2]]);
        for (page, byte) in [(0, 11), (1, 12), (2, 3), (3, 13), (5, 14)] {
            assert_eq!(current.read::<1>(page * HOST_PAGE_SIZE).unwrap(), [byte]);
            assert!(current.write(page * HOST_PAGE_SIZE, &[0]).is_err());
        }
        for page in [4, 6] {
            assert!(current.read::<1>(page * HOST_PAGE_SIZE).is_err());
        }
        assert_eq!(old_store.alias_count(), 1);
        assert_eq!(next_store.alias_count(), 4);
        current.close().unwrap();
        assert_eq!(old_store.alias_count() + next_store.alias_count(), 0);
    }

    #[test]
    fn delta_map_runs_split_at_permissions_stores_and_backing_gaps() {
        let a = SharedPageStore::new(HOST_PAGE_SIZE * 4).unwrap();
        let leases = (0..4)
            .map(|_| a.allocate_page().unwrap())
            .collect::<Vec<_>>();
        let b = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let other = b.allocate_page().unwrap();
        let mut current = MappingPlan::new(HOST_PAGE_SIZE * 4)
            .unwrap()
            .prepare()
            .unwrap()
            .publish();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 4).unwrap();
        for (page, lease, prot) in [
            (0, &leases[0], HostPageProtection::Read),
            (1, &leases[1], HostPageProtection::ReadWrite),
            (2, &leases[3], HostPageProtection::ReadWrite),
            (3, &other, HostPageProtection::ReadWrite),
        ] {
            plan.add_page(lease, page * HOST_PAGE_SIZE, prot).unwrap();
        }
        let delta = plan.mapping_delta(&current).unwrap();
        let before = super::super::platform::mapping_syscalls_for_test();
        current.apply_mapping_delta(&delta).unwrap();
        let after = super::super::platform::mapping_syscalls_for_test();
        assert_eq!(after, [before[0] + 4, before[1], before[2]]);
        assert!(current.write(0, &[9]).is_err());
        for page in 1..4 {
            current.write(page * HOST_PAGE_SIZE, &[page as u8]).unwrap();
        }
        current.close().unwrap();
    }

    #[test]
    fn delta_run_failures_preserve_owners_for_cleanup_and_validate_before_syscalls() {
        for fail_after in 0..4 {
            let a = SharedPageStore::new(HOST_PAGE_SIZE * 3).unwrap();
            let old = (0..3)
                .map(|_| a.allocate_page().unwrap())
                .collect::<Vec<_>>();
            let b = SharedPageStore::new(HOST_PAGE_SIZE * 2).unwrap();
            let new = (0..2)
                .map(|_| b.allocate_page().unwrap())
                .collect::<Vec<_>>();
            let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 3).unwrap();
            for (i, lease) in old.iter().enumerate() {
                plan.add_page(lease, i * HOST_PAGE_SIZE, HostPageProtection::Read)
                    .unwrap();
            }
            let mut current = plan.prepare().unwrap().publish();
            let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 3).unwrap();
            for (page, lease) in [(0, &new[0]), (1, &old[1]), (2, &new[1])] {
                plan.add_page(lease, page * HOST_PAGE_SIZE, HostPageProtection::Read)
                    .unwrap();
            }
            let delta = plan.mapping_delta(&current).unwrap();
            let failure = super::super::platform::fail_mapping_after_for_test(fail_after);
            assert!(
                current
                    .apply_mapping_delta(&delta)
                    .unwrap_err()
                    .to_string()
                    .contains("injected mapping syscall failure")
            );
            drop(failure);
            // Even a partially applied delta is never queried/reused: its
            // runtime quarantines. Explicit close operates on retained owners.
            current.close().unwrap();
            assert_eq!(a.alias_count() + b.alias_count(), 0);
        }
        let store = SharedPageStore::new(HOST_PAGE_SIZE * 2).unwrap();
        let old = store.allocate_page().unwrap();
        let new = store.allocate_page().unwrap();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE).unwrap();
        plan.add_page(&old, 0, HostPageProtection::Read).unwrap();
        let mut current = plan.prepare().unwrap().publish();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE).unwrap();
        plan.add_page(&new, 0, HostPageProtection::Read).unwrap();
        let delta = plan.mapping_delta(&current).unwrap();
        current.aliases[0]
            .protect(HostPageProtection::ReadWrite)
            .unwrap();
        let before = super::super::platform::mapping_syscalls_for_test();
        assert!(
            current
                .apply_mapping_delta(&delta)
                .unwrap_err()
                .to_string()
                .contains("stale alias backing")
        );
        assert_eq!(before, super::super::platform::mapping_syscalls_for_test());
        assert_eq!(old.alias_count(), 1);
        current.close().unwrap();
    }

    #[test]
    fn recycled_reservation_has_no_old_alias_and_rebinds_new_candidate() {
        let first_store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let first = first_store.allocate_page().unwrap();
        first.initialize(&[0x11; HOST_PAGE_SIZE]).unwrap();
        let mut first_plan = MappingPlan::new(HOST_PAGE_SIZE).unwrap();
        first_plan
            .add_page(&first, 0, HostPageProtection::Read)
            .unwrap();
        let mut published = first_plan.prepare().unwrap().publish();
        assert_eq!(published.read::<1>(0).unwrap(), [0x11]);

        // P4 may retain only this inaccessible reservation. The old alias is
        // detached before the handle is made available to another candidate.
        let recycled = published.recycle_reservation().unwrap();
        assert!(published.read::<1>(0).is_err());
        assert_eq!(first_store.alias_count(), 0);
        drop(published);

        let second_store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let second = second_store.allocate_page().unwrap();
        second.initialize(&[0x22; HOST_PAGE_SIZE]).unwrap();
        let mut second_plan = MappingPlan::new(HOST_PAGE_SIZE).unwrap();
        second_plan
            .add_page(&second, 0, HostPageProtection::Read)
            .unwrap();
        let second = second_plan.prepare_in(recycled).unwrap().publish();
        assert_eq!(second.read::<1>(0).unwrap(), [0x22]);
        second.detach().unwrap();
        assert_eq!(second_store.alias_count(), 0);
    }

    #[test]
    fn full_window_batch_restore_revokes_sparse_aliases_before_bookkeeping() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE * 3).unwrap();
        let leases = (0..3)
            .map(|_| store.allocate_page().unwrap())
            .collect::<Vec<_>>();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 8).unwrap();
        for (lease, page) in leases.iter().zip([0, 3, 7]) {
            plan.add_page(lease, page * HOST_PAGE_SIZE, HostPageProtection::ReadWrite)
                .unwrap();
        }
        let mut published = plan.prepare().unwrap().publish();
        assert_eq!(store.alias_count(), 3);

        #[cfg(feature = "mmu-flow-profile")]
        crate::core::mmu_flow_profile::reset();
        #[cfg(feature = "mmu-flow-profile")]
        let mut profile = crate::core::mmu_flow_profile::begin(
            crate::core::mmu_flow_profile::Phase::InstallWholeWindows,
        );
        published.detach_aliases_batched().unwrap();
        #[cfg(feature = "mmu-flow-profile")]
        {
            use crate::core::mmu_flow_profile::{self, Phase};
            profile.finish(true);
            let snapshot = mmu_flow_profile::snapshot();
            assert!(!snapshot.overflowed);
            let stages: Vec<_> = snapshot
                .events
                .iter()
                .filter(|event| {
                    matches!(
                        event.phase,
                        Phase::InstallWholeRestore | Phase::InstallWholeBookkeeping
                    )
                })
                .collect();
            assert_eq!(stages.len(), 2);
            assert_eq!(stages[0].phase, Phase::InstallWholeRestore);
            assert_eq!(stages[1].phase, Phase::InstallWholeBookkeeping);
            assert!(stages.iter().all(|event| event.success));
        }

        assert_eq!(store.alias_count(), 0);
        assert_eq!(published.page_count(), 0);
        assert!(published.read::<1>(0).is_err());
        assert!(published.read::<1>(3 * HOST_PAGE_SIZE).is_err());
        assert!(published.read::<1>(7 * HOST_PAGE_SIZE).is_err());
        published.close().unwrap();
    }

    #[test]
    fn batch_restore_bookkeeping_failure_retains_retryable_owners() {
        // The fault injector intentionally targets the next process-global
        // alias bookkeeping operation.  Run the injection in a child so this
        // test cannot be consumed by, or leak into, an unrelated parallel
        // mapping test.
        const CHILD: &str = "TXPLANE_ALIAS_BOOKKEEPING_FAILURE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let test = concat!(
                "core::host_mmu::mapping::tests::",
                "batch_restore_bookkeeping_failure_retains_retryable_owners"
            );
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test, "--nocapture"])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success(), "{test}: {status}");
            return;
        }
        let store = SharedPageStore::new(HOST_PAGE_SIZE * 2).unwrap();
        let first = store.allocate_page().unwrap();
        let second = store.allocate_page().unwrap();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 2).unwrap();
        plan.add_page(&first, 0, HostPageProtection::ReadWrite)
            .unwrap();
        plan.add_page(&second, HOST_PAGE_SIZE, HostPageProtection::ReadWrite)
            .unwrap();
        let mut published = plan.prepare().unwrap().publish();

        super::super::fail_next_alias_bookkeeping_for_test();
        assert!(published.detach_aliases_batched().is_err());
        assert_eq!(store.alias_count(), 2);
        assert_eq!(published.page_count(), 2);
        assert!(published.read::<1>(0).is_err());
        assert!(published.read::<1>(HOST_PAGE_SIZE).is_err());

        published.detach_aliases_batched().unwrap();
        assert_eq!(store.alias_count(), 0);
        assert_eq!(published.page_count(), 0);
        published.close().unwrap();
    }

    #[test]
    fn sparse_index_preserves_install_order_bytes_and_permissions() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE * 3).unwrap();
        let backings: Vec<_> = (0..3)
            .map(|value| {
                let backing = store.allocate_page().unwrap();
                backing.initialize(&[value + 1; HOST_PAGE_SIZE]).unwrap();
                backing
            })
            .collect();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 8).unwrap();
        for (backing, page, protection) in [
            (&backings[0], 5, HostPageProtection::ReadWrite),
            (&backings[1], 0, HostPageProtection::Read),
            (&backings[2], 2, HostPageProtection::None),
        ] {
            plan.add_page(backing, page * HOST_PAGE_SIZE, protection)
                .unwrap();
        }
        let mut published = plan.prepare().unwrap().publish();
        assert_eq!(
            published
                .aliases
                .iter()
                .map(|alias| alias.offset / HOST_PAGE_SIZE)
                .collect::<Vec<_>>(),
            [5, 0, 2]
        );
        assert_eq!(
            published
                .page_index
                .iter()
                .map(|entry| (entry.window_offset / HOST_PAGE_SIZE, entry.alias_index))
                .collect::<Vec<_>>(),
            [(0, 1), (2, 2), (5, 0)]
        );
        assert_eq!(published.read::<4>(5 * HOST_PAGE_SIZE + 8).unwrap(), [1; 4]);
        assert_eq!(published.read::<4>(8).unwrap(), [2; 4]);
        published
            .write(5 * HOST_PAGE_SIZE + 8, &[4, 5, 6, 7])
            .unwrap();
        assert_eq!(
            published.read::<4>(5 * HOST_PAGE_SIZE + 8).unwrap(),
            [4, 5, 6, 7]
        );
        assert!(published.write(8, &[9]).is_err());
        assert!(published.read::<1>(2 * HOST_PAGE_SIZE).is_err());
        assert!(published.write(2 * HOST_PAGE_SIZE, &[9]).is_err());
        assert!(published.read::<1>(HOST_PAGE_SIZE).is_err());
        published.close().unwrap();
        assert_eq!(store.alias_count(), 0);
    }

    #[test]
    fn sparse_index_matches_linear_range_and_permission_reference() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let backing = store.allocate_page().unwrap();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 64).unwrap();
        for (page, protection) in [
            (17, HostPageProtection::ReadWrite),
            (4, HostPageProtection::Read),
            (63, HostPageProtection::None),
            (0, HostPageProtection::ReadWrite),
            (2, HostPageProtection::Read),
        ] {
            plan.add_page(&backing, page * HOST_PAGE_SIZE, protection)
                .unwrap();
        }
        let mut published = plan.prepare().unwrap().publish();
        let offsets = (0..=65)
            .flat_map(|page| {
                [0, 1, HOST_PAGE_SIZE - 1].map(|offset| page * HOST_PAGE_SIZE + offset)
            })
            .chain([usize::MAX - 1, usize::MAX]);
        for offset in offsets {
            for len in [0, 1, 2, 4, HOST_PAGE_SIZE, HOST_PAGE_SIZE + 1, usize::MAX] {
                let expected = published
                    .aliases
                    .iter()
                    .position(|alias| alias_contains(alias, offset, len));
                assert_eq!(
                    published.alias_index_for_range(offset, len),
                    expected,
                    "offset={offset}, len={len}"
                );
                let protection = expected.map(|index| published.aliases[index].protection());
                assert_eq!(
                    published.validate_read_range(offset, len).is_ok(),
                    protection.is_some_and(|p| p != HostPageProtection::None)
                );
                assert_eq!(
                    published.validate_write_range(offset, len).is_ok(),
                    protection == Some(HostPageProtection::ReadWrite)
                );
            }
        }
        // A delta may be assembled in any installation order. Ordered targets
        // use the cursor; descending, repeated and sparse targets must keep the
        // exact original lookup result without changing ownership order.
        let ascending: Vec<_> = (0..=65).collect();
        let descending: Vec<_> = (0..=65).rev().collect();
        let interleaved: Vec<_> = (0..=32).flat_map(|page| [page, 65 - page]).collect();
        for pages in [ascending, descending, interleaved, vec![63, 0, 0, 17, 4, 63]] {
            let mut cursor = DeltaAliasCursor::new();
            for page in pages {
                let offset = page * HOST_PAGE_SIZE;
                assert_eq!(
                    cursor.lookup(&published, offset, || {}),
                    published.alias_index_for_range(offset, 1),
                    "delta page={page}"
                );
            }
        }
        published.close().unwrap();
        assert_eq!(store.alias_count(), 0);
        let empty = MappingPlan::new(HOST_PAGE_SIZE)
            .unwrap()
            .prepare()
            .unwrap()
            .publish();
        assert_eq!(empty.alias_index_for_range(0, 1), None);
        assert_eq!(empty.alias_index_for_range(usize::MAX, usize::MAX), None);
        assert_eq!(DeltaAliasCursor::new().lookup(&empty, 0, || {}), None);
        empty.detach().unwrap();
    }

    #[test]
    fn sparse_index_lookup_comparisons_are_logarithmically_bounded() {
        const PAGE_COUNT: usize = 257;
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let backing = store.allocate_page().unwrap();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE * PAGE_COUNT * 2).unwrap();
        for page in (0..PAGE_COUNT).rev() {
            plan.add_page(
                &backing,
                page * 2 * HOST_PAGE_SIZE,
                HostPageProtection::Read,
            )
            .unwrap();
        }
        let published = plan.prepare().unwrap().publish();
        for page in [0, PAGE_COUNT / 2, PAGE_COUNT - 1] {
            for hole in [false, true] {
                LOOKUP_COMPARISONS.with(|count| count.set(0));
                let found = published
                    .alias_index_for_range((page * 2 + usize::from(hole)) * HOST_PAGE_SIZE, 1);
                assert_eq!(found, (!hole).then_some(PAGE_COUNT - 1 - page));
                let comparisons = LOOKUP_COMPARISONS.with(|count| count.get());
                assert!(
                    (1..=PAGE_COUNT.ilog2() as usize + 3).contains(&comparisons),
                    "comparisons={comparisons}"
                );
            }
        }
        // One monotonically increasing plan is linear in old + target pages,
        // including holes. A descending plan rewinds once and then stays bounded
        // by the original independent logarithmic lookup.
        for reverse in [false, true] {
            let mut cursor = DeltaAliasCursor::new();
            let mut comparisons = 0;
            for target in 0..PAGE_COUNT * 2 {
                let page = if reverse { PAGE_COUNT * 2 - 1 - target } else { target };
                let found = cursor.lookup(&published, page * HOST_PAGE_SIZE, || comparisons += 1);
                let expected = (page % 2 == 0).then(|| PAGE_COUNT - 1 - page / 2);
                assert_eq!(found, expected);
            }
            let bound = if reverse {
                PAGE_COUNT + 2 * PAGE_COUNT * (PAGE_COUNT.ilog2() as usize + 3)
            } else {
                3 * PAGE_COUNT
            };
            assert!(comparisons <= bound, "delta comparisons={comparisons}, bound={bound}");
        }
        // Circular D rebasing rotates Guest-ordered pages exactly once. Keep
        // lookup linear across that wrap, including holes and repeated targets,
        // without reordering the installed owners or trusting stale entries.
        for pivot in [1, PAGE_COUNT, PAGE_COUNT * 2 - 1] {
            let mut cursor = DeltaAliasCursor::new();
            let mut comparisons = 0;
            let mut targets = 0;
            for page in (pivot..PAGE_COUNT * 2)
                .chain(0..pivot)
                .flat_map(|page| [page, page])
            {
                targets += 1;
                let found = cursor.lookup(&published, page * HOST_PAGE_SIZE, || comparisons += 1);
                let expected = (page % 2 == 0).then(|| PAGE_COUNT - 1 - page / 2);
                assert_eq!(found, expected, "circular pivot={pivot}, page={page}");
            }
            let bound = 2 * PAGE_COUNT + targets;
            assert!(
                comparisons <= bound,
                "circular pivot={pivot}, comparisons={comparisons}, bound={bound}"
            );
        }
        published.detach().unwrap();
        assert_eq!(store.alias_count(), 0);
    }

    #[test]
    fn sparse_index_rejects_removed_aliases_during_cleanup_retry() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let backing = store.allocate_page().unwrap();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE * 8).unwrap();
        for page in [5, 0, 2] {
            plan.add_page(
                &backing,
                page * HOST_PAGE_SIZE,
                HostPageProtection::ReadWrite,
            )
            .unwrap();
        }
        let mut published = plan.prepare().unwrap().publish();
        // Reproduce one successful reverse-cleanup step before a retry. The
        // sorted directory retains a stale entry, but cannot resolve it to a
        // different owner or access detached memory.
        published
            .aliases
            .last_mut()
            .unwrap()
            .detach_inner()
            .unwrap();
        published.aliases.pop();
        assert_eq!(published.page_index.len(), 3);
        assert_eq!(
            published.alias_index_for_range(5 * HOST_PAGE_SIZE, 1),
            Some(0)
        );
        assert_eq!(published.alias_index_for_range(0, 1), Some(1));
        assert_eq!(published.alias_index_for_range(2 * HOST_PAGE_SIZE, 1), None);
        for pages in [[0, 2, 5], [5, 0, 2]] {
            let mut cursor = DeltaAliasCursor::new();
            for page in pages {
                assert_eq!(
                    cursor.lookup(&published, page * HOST_PAGE_SIZE, || {}),
                    published.alias_index_for_range(page * HOST_PAGE_SIZE, 1)
                );
            }
        }
        assert!(published.read::<1>(2 * HOST_PAGE_SIZE).is_err());
        assert!(published.write(2 * HOST_PAGE_SIZE, &[9]).is_err());
        assert_eq!(store.alias_count(), 2);
        published
            .window
            .0
            .fail_close
            .store(true, std::sync::atomic::Ordering::Release);
        assert!(published.close().is_err());
        assert!(published.aliases.is_empty());
        assert!(published.page_index.is_empty());
        assert_eq!(store.alias_count(), 0);
        for page in [5, 0, 2] {
            assert_eq!(
                published.alias_index_for_range(page * HOST_PAGE_SIZE, 1),
                None
            );
        }
        assert_ne!(published.reservation_bytes(), 0);
        published.close().unwrap();
        assert_eq!(published.reservation_bytes(), 0);
        published.close().unwrap();
    }

    #[test]
    fn plan_rejects_duplicate_and_out_of_range_targets() {
        let store = SharedPageStore::new(HOST_PAGE_SIZE).unwrap();
        let backing = store.allocate_page().unwrap();
        let mut plan = MappingPlan::new(HOST_PAGE_SIZE).unwrap();
        plan.add_page(&backing, 0, HostPageProtection::Read)
            .unwrap();
        assert!(
            plan.add_page(&backing, 0, HostPageProtection::Read)
                .is_err()
        );
        assert!(
            plan.add_page(&backing, HOST_PAGE_SIZE, HostPageProtection::Read)
                .is_err()
        );
    }
}
