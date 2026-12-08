//! Construction of D/F candidate windows from authoritative MemoryView rows.
//!
//! Candidate installation is separate from joint runtime publication. Both the
//! checked bulk path and fault-driven scalar path use these same owned windows.
//! Permissions are only narrowed from the validated logical projection.

#[cfg(feature = "mmu-flow-profile")]
use crate::core::mmu_flow_profile::{self as flow, Counter, Phase};
use std::fmt;

use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_W, PAGE_X};

use super::mapping::{
    MappingDelta, MappingDeltaKind, MappingPlan, MappingPlanError, PreparedPageSegment,
    PreparedWindow, ProtectionUpdate, PublishedWindow,
};
use super::{CanonicalPageStore, HostMmuError, HostMmuWindow, HostPageProtection};
#[cfg(test)]
pub(crate) fn fail_mapping_after_for_test(successful_calls: usize) -> impl Drop {
    super::platform::fail_mapping_after_for_test(successful_calls)
}
#[cfg(test)]
pub(crate) fn mapping_syscalls_for_test() -> [u64; 3] {
    super::platform::mapping_syscalls_for_test()
}
#[cfg(test)]
use crate::core::guest_memory::GuestMemory;
use crate::core::memory_access::{AccessFault, AccessOutcome};
use crate::core::memory_view::{MEMORY_PAGE_SIZE, MemoryViewTable};

/// Size of the RV32 Guest address space. D may rebase a circular interval and
/// F uses a linear interval, both preserving every authorized page. Canonical
/// backing storage remains independent of either virtual geometry.
pub(crate) const RV32_VIRTUAL_WINDOW_LENGTH: usize = u32::MAX as usize + 1;

/// Bound cold-path search work independently of the number of retired views.
pub(crate) const USER_DONOR_SCAN_LIMIT: usize = 8;

#[derive(Debug)]
pub struct ExecutionWindowError(String);

impl fmt::Display for ExecutionWindowError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ExecutionWindowError {}

impl From<HostMmuError> for ExecutionWindowError {
    fn from(error: HostMmuError) -> Self {
        Self(error.to_string())
    }
}

impl From<MappingPlanError> for ExecutionWindowError {
    fn from(error: MappingPlanError) -> Self {
        Self(error.to_string())
    }
}

/// Fully installed USER windows, not yet selected by the execution loop.
#[derive(Debug)]
#[must_use = "prepared USER windows must be published or deliberately discarded"]
pub struct PreparedUserWindows {
    view_id: u32,
    execution_epoch: u64,
    data: PreparedWindow,
    fetch: PreparedWindow,
}

/// Fully installed KERNEL D/F candidate for one canonical generation.
#[derive(Debug)]
#[must_use = "prepared KERNEL windows must be published or deliberately discarded"]
pub struct PreparedKernelWindows {
    canonical_generation: u64,
    data: PreparedWindow,
    fetch: PreparedWindow,
}

#[derive(Debug)]
pub(crate) struct ExecutionProtectionDelta {
    data: Vec<ProtectionUpdate>,
    fetch: Vec<ProtectionUpdate>,
}

#[derive(Debug)]
pub(crate) struct ExecutionMappingDelta {
    data: MappingDelta,
    fetch: MappingDelta,
}

#[derive(Debug)]
pub(crate) enum CandidateWindowUpdate {
    Exact,
    PermissionOnly(ExecutionProtectionDelta),
    AliasDelta(ExecutionMappingDelta),
    Replace,
}

fn classify_plans(
    data: &MappingPlan<'_>,
    fetch: &MappingPlan<'_>,
    current_data: &PublishedWindow,
    current_fetch: &PublishedWindow,
) -> CandidateWindowUpdate {
    classify_plans_with_retention(data, fetch, current_data, current_fetch, None).0
}

fn classify_plans_with_retention(
    data: &MappingPlan<'_>,
    fetch: &MappingPlan<'_>,
    current_data: &PublishedWindow,
    current_fetch: &PublishedWindow,
    resident: Option<&super::ResidentLeaseIdentities<'_>>,
) -> (CandidateWindowUpdate, bool) {
    let data_kind = data.classify_published(current_data);
    let fetch_kind = fetch.classify_published(current_fetch);
    if data_kind == MappingDeltaKind::Exact && fetch_kind == MappingDeltaKind::Exact {
        return (CandidateWindowUpdate::Exact, resident.is_some());
    }
    if data_kind != MappingDeltaKind::Replace && fetch_kind != MappingDeltaKind::Replace {
        return (CandidateWindowUpdate::PermissionOnly(ExecutionProtectionDelta {
            data: data.protection_updates(current_data).unwrap_or_default(),
            fetch: fetch.protection_updates(current_fetch).unwrap_or_default(),
        }), resident.is_some());
    }
    let Some((data, data_retained)) = data.mapping_delta_with_retention(current_data, resident) else {
        return (CandidateWindowUpdate::Replace, false);
    };
    let Some((fetch, fetch_retained)) = fetch.mapping_delta_with_retention(current_fetch, resident) else {
        return (CandidateWindowUpdate::Replace, false);
    };
    debug_assert!(!data.is_empty() || !fetch.is_empty());
    debug_assert!(!data.is_permission_only() || !fetch.is_permission_only());
    (CandidateWindowUpdate::AliasDelta(ExecutionMappingDelta { data, fetch }), data_retained && fetch_retained)
}

/// Prefer unchanged aliases over permission or backing changes. All candidates
/// are compared against one authoritative projection (including absolute guest
/// offsets, exact canonical leases and final permissions). A donor is only a
/// reservation: it does not grant the new view any of its former permissions.
/// The caller must exclude every still-live view, including suspended frames.
pub(crate) fn select_user_donor<'a>(
    canonical: &CanonicalPageStore,
    tables: &MemoryViewTable,
    view_id: u32,
    donors: impl Iterator<Item = (u32, &'a PublishedUserWindows)>,
) -> Result<Option<(u32, u64, CandidateWindowUpdate)>, ExecutionWindowError> {
    let mut donors = donors.take(USER_DONOR_SCAN_LIMIT).peekable();
    if donors.peek().is_none() {
        return Ok(None);
    }
    let (epoch, mut data, mut fetch) = user_plans(canonical, tables, view_id, None)?;
    let required_data_length = data.window_length();
    let mut best = None;
    let mut best_rank = 3;
    for (donor_id, donor) in donors {
        #[cfg(feature = "mmu-flow-profile")]
        flow::increment(Counter::HostDonorCandidatesExamined);
        if !data.retain_circular_capacity(&donor.data, required_data_length)
            || !fetch.retain_published_capacity(&donor.fetch)
        {
            continue;
        }
        let update = classify_plans(&data, &fetch, &donor.data, &donor.fetch);
        let rank = match &update {
            CandidateWindowUpdate::Exact => 0,
            CandidateWindowUpdate::PermissionOnly(_) => 1,
            CandidateWindowUpdate::AliasDelta(_) => 2,
            CandidateWindowUpdate::Replace => continue,
        };
        if rank < best_rank {
            best = Some((donor_id, epoch, update));
            best_rank = rank;
        }
        if rank == 0 {
            break;
        }
    }
    #[cfg(feature = "mmu-flow-profile")]
    if best.is_some() {
        flow::increment(Counter::HostDonorSelections);
        if best_rank == 0 {
            flow::increment(Counter::HostDonorExactSelections);
        }
    }
    Ok(best)
}

impl PreparedKernelWindows {
    #[must_use]
    pub fn canonical_generation(&self) -> u64 {
        self.canonical_generation
    }

    #[must_use]
    pub fn publish(self) -> PublishedKernelWindows {
        PublishedKernelWindows {
            canonical_generation: self.canonical_generation,
            data: self.data.publish(),
            fetch: self.fetch.publish(),
        }
    }
}

impl PreparedUserWindows {
    #[must_use]
    pub fn view_id(&self) -> u32 {
        self.view_id
    }

    #[must_use]
    pub fn execution_epoch(&self) -> u64 {
        self.execution_epoch
    }

    #[must_use]
    pub fn publish(self) -> PublishedUserWindows {
        PublishedUserWindows {
            view_id: self.view_id,
            execution_epoch: self.execution_epoch,
            permissions_deferred: false,
            data: self.data.publish(),
            fetch: self.fetch.publish(),
        }
    }
}

/// Published ownership handle for a later Host execution context.
#[derive(Debug)]
pub struct PublishedUserWindows {
    view_id: u32,
    execution_epoch: u64,
    permissions_deferred: bool,
    data: PublishedWindow,
    fetch: PublishedWindow,
}

/// Published KERNEL windows. They are generation-pinned in the same way as
/// USER windows but do not carry a MemoryViewID: their authority is GlobalMap
/// plus the host-only kernel-page classification.
#[derive(Debug)]
pub struct PublishedKernelWindows {
    canonical_generation: u64,
    data: PublishedWindow,
    fetch: PublishedWindow,
}

impl PublishedKernelWindows {
    pub(crate) fn execution_window(&self, fetch: bool) -> &PublishedWindow {
        if fetch { &self.fetch } else { &self.data }
    }

    pub(crate) fn classify_candidate(
        &self,
        canonical: &CanonicalPageStore,
        tables: &MemoryViewTable,
    ) -> Result<CandidateWindowUpdate, ExecutionWindowError> {
        let (data, mut fetch) = kernel_plans(canonical, tables, Some(self))?;
        if !fetch.retain_published_capacity(&self.fetch) {
            return Ok(CandidateWindowUpdate::Replace);
        }
        Ok(classify_plans(&data, &fetch, &self.data, &self.fetch))
    }

    pub(crate) fn apply_protection_delta(
        &mut self,
        delta: &ExecutionProtectionDelta,
    ) -> Result<(), ExecutionWindowError> {
        self.data.apply_protection_updates(&delta.data)?;
        if let Err(error) = self.fetch.apply_protection_updates(&delta.fetch) {
            let rollback = delta
                .data
                .iter()
                .rev()
                .map(|update| update.reversed())
                .collect::<Vec<_>>();
            self.data
                .apply_protection_updates(&rollback)
                .map_err(|rollback| {
                    ExecutionWindowError(format!("{error}; data rollback failed: {rollback}"))
                })?;
            return Err(error.into());
        }
        Ok(())
    }

    pub(crate) fn apply_mapping_delta(
        &mut self,
        delta: &ExecutionMappingDelta,
    ) -> Result<(), ExecutionWindowError> {
        self.data.apply_mapping_delta(&delta.data)?;
        self.fetch.apply_mapping_delta(&delta.fetch)?;
        Ok(())
    }

    /// A retained D/F alias has already been proved to reference the exact
    /// backing leases of the next canonical store.  Update only the generation
    /// discriminator at joint publication; it is metadata, never a mapping
    /// operation, and remains unreachable until the old publication is
    /// invalidated and the new one is installed.
    pub(crate) fn rebind_canonical_generation(&mut self, canonical_generation: u64) {
        self.canonical_generation = canonical_generation;
    }
    #[cfg(test)]
    pub(crate) fn force_data_os_protection_for_test(
        &self,
        guest_address: u32,
        protection: HostPageProtection,
    ) -> Result<(), ExecutionWindowError> {
        let offset = self
            .data
            .guest_offset(guest_address, super::HOST_PAGE_SIZE)?;
        self.data
            .force_os_protection_for_test(offset, protection)
            .map_err(ExecutionWindowError::from)
    }

    #[must_use]
    pub fn canonical_generation(&self) -> u64 {
        self.canonical_generation
    }

    #[must_use]
    pub fn data_page_count(&self) -> usize {
        self.data.page_count()
    }

    #[must_use]
    pub fn fetch_page_count(&self) -> usize {
        self.fetch.page_count()
    }

    pub fn read_data<const N: usize>(
        &self,
        canonical_generation: u64,
        guest_address: u32,
    ) -> AccessOutcome<[u8; N]> {
        self.validate_generation(canonical_generation)?;
        self.data
            .read(
                self.data
                    .guest_offset(guest_address, N)
                    .map_err(|error| host_access_fault("data Guest range", error))?,
            )
            .map_err(|error| host_access_fault("KERNEL data read", error))
    }

    pub fn read_fetch<const N: usize>(
        &self,
        canonical_generation: u64,
        guest_address: u32,
    ) -> AccessOutcome<[u8; N]> {
        self.validate_generation(canonical_generation)?;
        let offset = self
            .fetch
            .guest_offset(guest_address, N)
            .map_err(|error| host_access_fault("instruction fetch range", error))?;
        self.fetch
            .read(offset)
            .map_err(|error| host_access_fault("KERNEL instruction fetch", error))
    }

    pub fn write_data<const N: usize>(
        &mut self,
        canonical_generation: u64,
        guest_address: u32,
        input: &[u8; N],
    ) -> AccessOutcome<()> {
        self.validate_generation(canonical_generation)?;
        self.data
            .write(
                self.data
                    .guest_offset(guest_address, N)
                    .map_err(|error| host_access_fault("data Guest range", error))?,
                input,
            )
            .map_err(|error| host_access_fault("KERNEL data write", error))
    }

    /// Resolve one page-local bulk segment once under the caller's mapping
    /// lease.  The returned token is consumed by the guarded transfer without
    /// repeating alias lookup/protection checks.
    pub(crate) fn prepare_data_read_segment(
        &self,
        canonical_generation: u64,
        guest_address: u32,
        len: usize,
    ) -> AccessOutcome<PreparedPageSegment> {
        self.validate_generation(canonical_generation)?;
        self.data
            .prepare_read_segment(
                self.data
                    .guest_offset(guest_address, len)
                    .map_err(|error| host_access_fault("data Guest range", error))?,
                len,
            )
            .map_err(|error| host_access_fault("KERNEL data read preflight", error))
    }

    pub(crate) fn prepare_data_write_segment(
        &self,
        canonical_generation: u64,
        guest_address: u32,
        len: usize,
    ) -> AccessOutcome<PreparedPageSegment> {
        self.validate_generation(canonical_generation)?;
        self.data
            .prepare_write_segment(
                self.data
                    .guest_offset(guest_address, len)
                    .map_err(|error| host_access_fault("data Guest range", error))?,
                len,
            )
            .map_err(|error| host_access_fault("KERNEL data write preflight", error))
    }

    pub(crate) fn copy_prepared_data_read(
        &self,
        segment: PreparedPageSegment,
        output: &mut [u8],
    ) -> AccessOutcome<()> {
        segment
            .copy_read(output)
            .map_err(|error| host_access_fault("KERNEL data read", error))
    }

    pub(crate) fn copy_prepared_data_write(
        &self,
        segment: PreparedPageSegment,
        input: &[u8],
    ) -> AccessOutcome<()> {
        segment
            .copy_write(input)
            .map_err(|error| host_access_fault("KERNEL data write", error))
    }

    fn validate_generation(&self, canonical_generation: u64) -> AccessOutcome<()> {
        if canonical_generation != self.canonical_generation {
            return Err(AccessFault::Terminal(
                crate::core::exit_status::host_fault_error(format!(
                    "stale Host-MMU KERNEL windows: expected canonical generation {}, got {}",
                    self.canonical_generation, canonical_generation
                )),
            ));
        }
        Ok(())
    }

    pub fn detach(mut self) -> Result<(), ExecutionWindowError> {
        self.close()
    }

    pub(crate) fn close(&mut self) -> Result<(), ExecutionWindowError> {
        self.fetch.close()?;
        self.data.close()?;
        Ok(())
    }

    /// Revoke aliases while preserving only empty reservations for a later
    /// candidate of this same VM.  No live alias or publication crosses this
    /// boundary.
    pub(crate) fn recycle_reservations(
        &mut self,
    ) -> Result<[HostMmuWindow; 2], ExecutionWindowError> {
        let fetch = self.fetch.recycle_reservation()?;
        let data = self.data.recycle_reservation()?;
        Ok([fetch, data])
    }

    /// Handoff and install of a replacement own the complete D/F pair and
    /// may revoke each reservation in one batch. The caller must invalidate
    /// old publication authority and exclude all accesses first; windows
    /// retained by a mapping delta must never use this whole-window path.
    pub(crate) fn recycle_reservations_batched(
        &mut self,
    ) -> Result<[HostMmuWindow; 2], ExecutionWindowError> {
        let fetch = self.fetch.recycle_reservation_batched()?;
        let data = self.data.recycle_reservation_batched()?;
        Ok([fetch, data])
    }

    pub(crate) fn reservation_usage(&self) -> (usize, usize) {
        let fetch = self.fetch.reservation_bytes();
        let data = self.data.reservation_bytes();
        (
            usize::from(fetch != 0) + usize::from(data != 0),
            fetch + data,
        )
    }
}

impl PublishedUserWindows {
    pub(crate) fn permissions_deferred(&self) -> bool {
        self.permissions_deferred
    }

    pub(crate) fn set_permissions_deferred(&mut self, deferred: bool) {
        self.permissions_deferred = deferred;
    }

    #[cfg(test)]
    pub(crate) fn backing_is_retained(&self, resident: &super::ResidentLeaseIdentities<'_>) -> bool {
        self.data.backing_is_retained(resident) && self.fetch.backing_is_retained(resident)
    }

    pub(crate) fn execution_window(&self, fetch: bool) -> &PublishedWindow {
        if fetch { &self.fetch } else { &self.data }
    }

    pub(crate) fn classify_candidate(
        &self,
        canonical: &CanonicalPageStore,
        tables: &MemoryViewTable,
        view_id: u32,
    ) -> Result<CandidateWindowUpdate, ExecutionWindowError> {
        let (execution_epoch, data, mut fetch) = user_plans(canonical, tables, view_id, Some(self))?;
        if self.view_id != view_id || self.execution_epoch != execution_epoch {
            return Ok(CandidateWindowUpdate::Replace);
        }
        if !fetch.retain_published_capacity(&self.fetch) {
            return Ok(CandidateWindowUpdate::Replace);
        }
        Ok(classify_plans(&data, &fetch, &self.data, &self.fetch))
    }

    /// The plans and membership lookup borrow the same immutable candidate.
    /// Consume the retention result with this update before either owner changes;
    /// it is not a cache or permission authority across candidates/publication.
    pub(crate) fn classify_candidate_for_deferral(
        &self,
        resident: &super::ResidentLeaseIdentities<'_>,
        tables: &MemoryViewTable,
        view_id: u32,
    ) -> Result<(CandidateWindowUpdate, bool), ExecutionWindowError> {
        let (epoch, data, mut fetch) = user_plans(resident.canonical, tables, view_id, Some(self))?;
        if self.view_id != view_id || self.execution_epoch != epoch {
            return Ok((CandidateWindowUpdate::Replace, false));
        }
        if !fetch.retain_published_capacity(&self.fetch) {
            return Ok((CandidateWindowUpdate::Replace, false));
        }
        Ok(classify_plans_with_retention(&data, &fetch, &self.data, &self.fetch, Some(resident)))
    }

    /// Classify a candidate that will receive this reservation under a new
    /// View identity.  Logical identity is deliberately excluded from the
    /// alias comparison: publication stays invalid while the page-level delta
    /// is applied, and the new identity is installed only at joint publish.
    pub(crate) fn classify_rebind_candidate(
        &self,
        canonical: &CanonicalPageStore,
        tables: &MemoryViewTable,
        view_id: u32,
    ) -> Result<(u64, CandidateWindowUpdate), ExecutionWindowError> {
        let (execution_epoch, mut data, mut fetch) = user_plans(canonical, tables, view_id, None)?;
        let required_data_length = data.window_length();
        if !data.retain_circular_capacity(&self.data, required_data_length)
            || !fetch.retain_published_capacity(&self.fetch)
        {
            return Ok((execution_epoch, CandidateWindowUpdate::Replace));
        }
        Ok((
            execution_epoch,
            classify_plans(&data, &fetch, &self.data, &self.fetch),
        ))
    }

    pub(crate) fn rebind_identity(&mut self, view_id: u32, execution_epoch: u64) {
        self.view_id = view_id;
        self.execution_epoch = execution_epoch;
    }

    pub(crate) fn apply_protection_delta(
        &mut self,
        delta: &ExecutionProtectionDelta,
    ) -> Result<(), ExecutionWindowError> {
        self.data.apply_protection_updates(&delta.data)?;
        if let Err(error) = self.fetch.apply_protection_updates(&delta.fetch) {
            let rollback = delta
                .data
                .iter()
                .rev()
                .map(|update| update.reversed())
                .collect::<Vec<_>>();
            self.data
                .apply_protection_updates(&rollback)
                .map_err(|rollback| {
                    ExecutionWindowError(format!("{error}; data rollback failed: {rollback}"))
                })?;
            return Err(error.into());
        }
        Ok(())
    }

    pub(crate) fn apply_mapping_delta(
        &mut self,
        delta: &ExecutionMappingDelta,
    ) -> Result<(), ExecutionWindowError> {
        self.data.apply_mapping_delta(&delta.data)?;
        self.fetch.apply_mapping_delta(&delta.fetch)?;
        Ok(())
    }
    #[must_use]
    pub fn view_id(&self) -> u32 {
        self.view_id
    }

    #[must_use]
    pub fn execution_epoch(&self) -> u64 {
        self.execution_epoch
    }

    #[must_use]
    pub fn data_page_count(&self) -> usize {
        self.data.page_count()
    }

    #[must_use]
    pub fn fetch_page_count(&self) -> usize {
        self.fetch.page_count()
    }

    #[cfg(test)]
    pub(crate) fn force_data_os_protection_for_test(
        &self,
        guest_address: u32,
        protection: HostPageProtection,
    ) -> Result<(), ExecutionWindowError> {
        let offset = self
            .data
            .guest_offset(guest_address, super::HOST_PAGE_SIZE)?;
        self.data
            .force_os_protection_for_test(offset, protection)
            .map_err(ExecutionWindowError::from)
    }

    #[cfg(test)]
    pub(crate) fn force_fetch_os_protection_for_test(
        &self,
        guest_address: u32,
        protection: HostPageProtection,
    ) -> Result<(), ExecutionWindowError> {
        let offset = self
            .fetch
            .guest_offset(guest_address, super::HOST_PAGE_SIZE)?;
        self.fetch
            .force_os_protection_for_test(offset, protection)
            .map_err(ExecutionWindowError::from)
    }

    /// Read from D after the common logical translator has approved the access.
    pub fn read_data<const N: usize>(
        &self,
        view_id: u32,
        execution_epoch: u64,
        guest_address: u32,
    ) -> AccessOutcome<[u8; N]> {
        self.validate_generation(view_id, execution_epoch)?;
        self.data
            .read(
                self.data
                    .guest_offset(guest_address, N)
                    .map_err(|error| host_access_fault("data Guest range", error))?,
            )
            .map_err(|error| host_access_fault("data read", error))
    }

    /// Fetch from F after the common logical translator and CFI checks approve.
    pub fn read_fetch<const N: usize>(
        &self,
        view_id: u32,
        execution_epoch: u64,
        guest_address: u32,
    ) -> AccessOutcome<[u8; N]> {
        self.validate_generation(view_id, execution_epoch)?;
        let offset = self
            .fetch
            .guest_offset(guest_address, N)
            .map_err(|error| host_access_fault("instruction fetch range", error))?;
        self.fetch
            .read(offset)
            .map_err(|error| host_access_fault("instruction fetch", error))
    }

    /// Write D only under an exclusive short borrow. Write evidence remains the
    /// responsibility of the shared VM layer and must be recorded after success.
    pub fn write_data<const N: usize>(
        &mut self,
        view_id: u32,
        execution_epoch: u64,
        guest_address: u32,
        input: &[u8; N],
    ) -> AccessOutcome<()> {
        self.validate_generation(view_id, execution_epoch)?;
        self.data
            .write(
                self.data
                    .guest_offset(guest_address, N)
                    .map_err(|error| host_access_fault("data Guest range", error))?,
                input,
            )
            .map_err(|error| host_access_fault("data write", error))
    }

    pub(crate) fn validate_data_write(
        &self,
        view_id: u32,
        execution_epoch: u64,
        guest_address: u32,
        len: usize,
    ) -> AccessOutcome<()> {
        self.validate_generation(view_id, execution_epoch)?;
        self.data
            .validate_write_range(
                self.data
                    .guest_offset(guest_address, len)
                    .map_err(|error| host_access_fault("data Guest range", error))?,
                len,
            )
            .map_err(|error| host_access_fault("USER data write preflight", error))
    }

    /// USER counterpart to the KERNEL bulk token path.  Epoch validation is
    /// retained at preparation; transfer reuses the page-local result under
    /// the same mapping lease.
    pub(crate) fn prepare_data_read_segment(
        &self,
        view_id: u32,
        execution_epoch: u64,
        guest_address: u32,
        len: usize,
    ) -> AccessOutcome<PreparedPageSegment> {
        self.validate_generation(view_id, execution_epoch)?;
        self.data
            .prepare_read_segment(
                self.data
                    .guest_offset(guest_address, len)
                    .map_err(|error| host_access_fault("data Guest range", error))?,
                len,
            )
            .map_err(|error| host_access_fault("USER data read preflight", error))
    }

    pub(crate) fn prepare_data_write_segment(
        &self,
        view_id: u32,
        execution_epoch: u64,
        guest_address: u32,
        len: usize,
    ) -> AccessOutcome<PreparedPageSegment> {
        self.validate_generation(view_id, execution_epoch)?;
        self.data
            .prepare_write_segment(
                self.data
                    .guest_offset(guest_address, len)
                    .map_err(|error| host_access_fault("data Guest range", error))?,
                len,
            )
            .map_err(|error| host_access_fault("USER data write preflight", error))
    }

    pub(crate) fn copy_prepared_data_read(
        &self,
        segment: PreparedPageSegment,
        output: &mut [u8],
    ) -> AccessOutcome<()> {
        segment
            .copy_read(output)
            .map_err(|error| host_access_fault("USER data read", error))
    }

    pub(crate) fn copy_prepared_data_write(
        &self,
        segment: PreparedPageSegment,
        input: &[u8],
    ) -> AccessOutcome<()> {
        segment
            .copy_write(input)
            .map_err(|error| host_access_fault("USER data write", error))
    }

    fn validate_generation(&self, view_id: u32, execution_epoch: u64) -> AccessOutcome<()> {
        if view_id != self.view_id || execution_epoch != self.execution_epoch {
            return Err(AccessFault::Terminal(
                crate::core::exit_status::host_fault_error(format!(
                    "stale Host-MMU access context: expected view={} epoch={}, got view={} epoch={}",
                    self.view_id, self.execution_epoch, view_id, execution_epoch
                )),
            ));
        }
        Ok(())
    }

    pub fn detach(mut self) -> Result<(), ExecutionWindowError> {
        self.close()
    }

    pub(crate) fn close(&mut self) -> Result<(), ExecutionWindowError> {
        self.fetch.close()?;
        self.data.close()?;
        Ok(())
    }

    /// See [`PublishedKernelWindows::recycle_reservations`]. USER authority
    /// stays in the publication, not in an empty HostVA reservation.
    pub(crate) fn recycle_reservations(
        &mut self,
    ) -> Result<[HostMmuWindow; 2], ExecutionWindowError> {
        let fetch = self.fetch.recycle_reservation()?;
        let data = self.data.recycle_reservation()?;
        Ok([fetch, data])
    }

    /// See [`PublishedKernelWindows::recycle_reservations_batched`].
    pub(crate) fn recycle_reservations_batched(
        &mut self,
    ) -> Result<[HostMmuWindow; 2], ExecutionWindowError> {
        let fetch = self.fetch.recycle_reservation_batched()?;
        let data = self.data.recycle_reservation_batched()?;
        Ok([fetch, data])
    }

    pub(crate) fn reservation_usage(&self) -> (usize, usize) {
        let fetch = self.fetch.reservation_bytes();
        let data = self.data.reservation_bytes();
        (
            usize::from(fetch != 0) + usize::from(data != 0),
            fetch + data,
        )
    }
}

fn host_access_fault(operation: &str, error: MappingPlanError) -> AccessFault {
    AccessFault::Terminal(crate::core::exit_status::host_fault_error(format!(
        "Host-MMU {operation} failed: {error}"
    )))
}

/// Build a complete USER D/F candidate from the final logical tables and bytes.
/// No current execution window is modified by this function.
pub fn prepare_user_windows(
    canonical: &CanonicalPageStore,
    tables: &MemoryViewTable,
    view_id: u32,
) -> Result<PreparedUserWindows, ExecutionWindowError> {
    prepare_user_windows_with_recycled(canonical, tables, view_id, &mut Vec::new())
}

/// As [`prepare_user_windows`], but consumes only empty same-length
/// reservations previously detached by this runtime. Candidate aliases are
/// always installed anew from the candidate's canonical backing.
pub(crate) fn prepare_user_windows_with_recycled(
    canonical: &CanonicalPageStore,
    tables: &MemoryViewTable,
    view_id: u32,
    recycled: &mut Vec<HostMmuWindow>,
) -> Result<PreparedUserWindows, ExecutionWindowError> {
    let (execution_epoch, data_plan, fetch_plan) = user_plans(canonical, tables, view_id, None)?;
    let data = prepare_plan_in_recycled(data_plan, recycled)?;
    let fetch = prepare_plan_in_recycled(fetch_plan, recycled)?;
    Ok(PreparedUserWindows {
        view_id,
        execution_epoch,
        data,
        fetch,
    })
}

fn user_plans<'a>(
    canonical: &'a CanonicalPageStore,
    tables: &MemoryViewTable,
    view_id: u32,
    current: Option<&PublishedUserWindows>,
) -> Result<(u64, MappingPlan<'a>, MappingPlan<'a>), ExecutionWindowError> {
    #[cfg(feature = "mmu-flow-profile")]
    let mut profile = flow::begin(Phase::HostProjectionPrepare);
    let metadata = tables.resolve_view(view_id).ok_or_else(|| {
        ExecutionWindowError(format!("cannot prepare missing MemoryView {view_id}"))
    })?;
    if !metadata.is_user_view() || metadata.execution_epoch == 0 {
        return Err(ExecutionWindowError(format!(
            "MemoryView {view_id} is not an executable USER generation"
        )));
    }
    let cold_pages;
    let pages = if let Some(plan) = tables.host_alias_plan(view_id) {
        debug_assert!(tables.prepared_is_current(&plan.objects));
        &plan.pages
    } else {
        cold_pages = tables.resolved_user_pages(view_id).map_err(|error| {
            ExecutionWindowError(format!("invalid MemoryView {view_id}: {error:?}"))
        })?;
        &cold_pages
    };
    #[cfg(feature = "mmu-flow-profile")]
    {
        flow::increment(Counter::HostProjectionPlans);
        flow::increment_by(Counter::HostProjectionPagesScanned, pages.len() as u64);
    }
    // A still-live execution identity retains its D reservation while rows are
    // removed/restored. Shrinking here would turn a deferred alias revocation
    // into a replacement, losing the cancelled-clear/no-mprotect fast path.
    // Geometry carries no authority: all candidate aliases and permissions
    // below still come only from the current validated projection. A new R page
    // outside this envelope, a new identity, or a fresh reservation uses the
    // preferred geometry below instead.
    let retained_data = current
        .filter(|current| {
            current.view_id == view_id && current.execution_epoch == metadata.execution_epoch
        })
        .map(|current| &current.data);
    let data_preferred = tables
        .address_profile()
        .map(|profile| {
            // Production object grants must not replace an otherwise live
            // D/F pair. Reserve the object+slot envelope from the start;
            // only the actual authorized rows below acquire aliases.
            let slot_end_offset = metadata.slot_base.wrapping_sub(profile.object_arena_base)
                as usize
                + profile.slot_span as usize;
            (
                profile.object_arena_base,
                slot_end_offset.max((profile.kernel_base - profile.object_arena_base) as usize),
            )
        })
        .or(Some((
            metadata.slot_base,
            tables.config().slot_span as usize,
        )));
    let ((data_base, data_length), (fetch_base, fetch_length)) = window_geometries(
        data_preferred,
        retained_data,
        pages.iter().map(|page| {
            (
                page.virtual_page,
                page.perm & PAGE_R != 0,
                page.perm & PAGE_X != 0,
            )
        }),
    )?;
    let mut data_plan = MappingPlan::new_circular_at_guest_base(data_base, data_length)?;
    let mut fetch_plan = MappingPlan::new_at_guest_base(fetch_base, fetch_length)?;
    for page in pages {
        let window_offset = usize::try_from(page.virtual_page)
            .ok()
            .and_then(|page| page.checked_mul(MEMORY_PAGE_SIZE as usize))
            .ok_or_else(|| ExecutionWindowError("GuestVA page offset overflow".into()))?;
        let backing = canonical.page_lease(page.backend_page)?;
        if page.perm & PAGE_R != 0 {
            let protection = if page.perm & PAGE_W != 0 {
                HostPageProtection::ReadWrite
            } else {
                HostPageProtection::Read
            };
            data_plan.add_page(
                backing,
                (window_offset as u32).wrapping_sub(data_base) as usize,
                protection,
            )?;
        }
        if page.perm & PAGE_X != 0 {
            // The Host CPU does not execute RV32. The F window is readable only
            // by the interpreter's controlled fetch primitive.
            fetch_plan.add_page(
                backing,
                window_offset
                    .checked_sub(fetch_base as usize)
                    .ok_or_else(|| {
                        ExecutionWindowError("fetch page precedes Guest interval".into())
                    })?,
                HostPageProtection::Read,
            )?;
        }
    }

    #[cfg(feature = "mmu-flow-profile")]
    profile.finish(true);
    Ok((metadata.execution_epoch, data_plan, fetch_plan))
}

/// Build the complete KERNEL D/F candidate from GlobalMap and immutable kernel
/// classification. KERNEL data may cover slot/object mappings, while KERNEL
/// fetch contains only host-classified, unprojected kernel code.
pub fn prepare_kernel_windows(
    canonical: &CanonicalPageStore,
    tables: &MemoryViewTable,
) -> Result<PreparedKernelWindows, ExecutionWindowError> {
    prepare_kernel_windows_with_recycled(canonical, tables, &mut Vec::new())
}

/// As [`prepare_kernel_windows`], but consumes only runtime-local empty
/// reservations. Kernel code bytes and aliases are still re-bound from the
/// exact candidate canonical generation.
pub(crate) fn prepare_kernel_windows_with_recycled(
    canonical: &CanonicalPageStore,
    tables: &MemoryViewTable,
    recycled: &mut Vec<HostMmuWindow>,
) -> Result<PreparedKernelWindows, ExecutionWindowError> {
    let (data_plan, fetch_plan) = kernel_plans(canonical, tables, None)?;
    Ok(PreparedKernelWindows {
        canonical_generation: canonical.generation(),
        data: prepare_plan_in_recycled(data_plan, recycled)?,
        fetch: prepare_plan_in_recycled(fetch_plan, recycled)?,
    })
}

fn kernel_plans<'a>(
    canonical: &'a CanonicalPageStore,
    tables: &MemoryViewTable,
    current: Option<&PublishedKernelWindows>,
) -> Result<(MappingPlan<'a>, MappingPlan<'a>), ExecutionWindowError> {
    #[cfg(feature = "mmu-flow-profile")]
    let mut profile = flow::begin(Phase::HostProjectionPrepare);
    let pages = tables
        .resolved_kernel_pages()
        .map_err(|error| ExecutionWindowError(format!("invalid KERNEL GlobalMap: {error:?}")))?;
    #[cfg(feature = "mmu-flow-profile")]
    {
        flow::increment(Counter::HostProjectionPlans);
        flow::increment_by(Counter::HostProjectionPagesScanned, pages.len() as u64);
    }
    let data_preferred = tables.address_profile().map(|profile| {
        let config = tables.config();
        let low_end =
            config.user_arena_base as usize + config.slot_span as usize * config.max_slots as usize;
        (
            profile.object_arena_base,
            RV32_VIRTUAL_WINDOW_LENGTH - profile.object_arena_base as usize + low_end,
        )
    });
    // Just as USER revocation retains capacity, removing a KERNEL edge or
    // final readable row must not replace an otherwise usable D/F pair.
    // A different canonical generation still rebuilds its geometry normally.
    let retained_data = current
        .filter(|current| current.canonical_generation == canonical.generation())
        .map(|current| &current.data);
    let ((data_base, data_length), (fetch_base, fetch_length)) = window_geometries(
        data_preferred,
        retained_data,
        pages
            .iter()
            .map(|page| (page.virtual_page, page.perm & PAGE_R != 0, page.fetch)),
    )?;
    let mut data_plan = MappingPlan::new_circular_at_guest_base(data_base, data_length)?;
    let mut fetch_plan = MappingPlan::new_at_guest_base(fetch_base, fetch_length)?;
    for page in &pages {
        let window_offset = usize::try_from(page.virtual_page)
            .ok()
            .and_then(|page| page.checked_mul(MEMORY_PAGE_SIZE as usize))
            .ok_or_else(|| ExecutionWindowError("GuestVA page offset overflow".into()))?;
        let backing = canonical.page_lease(page.backend_page)?;
        if page.perm & PAGE_R != 0 {
            let protection = if page.perm & PAGE_W != 0 {
                HostPageProtection::ReadWrite
            } else {
                HostPageProtection::Read
            };
            data_plan.add_page(
                backing,
                (window_offset as u32).wrapping_sub(data_base) as usize,
                protection,
            )?;
        }
        if page.fetch {
            fetch_plan.add_page(
                backing,
                window_offset
                    .checked_sub(fetch_base as usize)
                    .ok_or_else(|| {
                        ExecutionWindowError("fetch page precedes Guest interval".into())
                    })?,
                HostPageProtection::Read,
            )?;
        }
    }

    #[cfg(feature = "mmu-flow-profile")]
    profile.finish(true);
    Ok((data_plan, fetch_plan))
}

/// Discover both windows in one authority-row pass. Capacity is only a Host
/// reservation: the subsequent plan-building pass still validates every lease
/// and installs only the current readable/executable aliases and protections.
/// The stable preferred D envelope avoids a first-object expansion; retaining
/// an existing envelope avoids clear/restore churn. Both include every R page.
fn window_geometries(
    mut preferred_data: Option<(u32, usize)>,
    retained_data: Option<&PublishedWindow>,
    pages: impl Iterator<Item = (u32, bool, bool)>,
) -> Result<((u32, usize), (u32, usize)), ExecutionWindowError> {
    if let Some((origin, length)) = preferred_data {
        MappingPlan::new_circular_at_guest_base(origin, length)?;
    }
    let mut retained = retained_data.map(PublishedWindow::guest_geometry);
    let mut synthetic_readable = Vec::new();
    let mut fetch_bounds: Option<(usize, usize)> = None;
    for (page, readable, executable) in pages {
        if !readable && !executable {
            continue;
        }
        let address = page.checked_mul(MEMORY_PAGE_SIZE).ok_or_else(|| {
            ExecutionWindowError("projection page exceeds RV32 address space".into())
        })?;
        if readable {
            if let Some((origin, length)) = retained {
                // The checked page address and alignment already prove that
                // this complete page cannot wrap past the original RV32 end.
                if address.wrapping_sub(origin) as usize + MEMORY_PAGE_SIZE as usize > length {
                    retained = None;
                }
            }
            if let Some((origin, length)) = &mut preferred_data {
                *length = (*length)
                    .max(address.wrapping_sub(*origin) as usize + MEMORY_PAGE_SIZE as usize);
            } else {
                synthetic_readable.push(page);
            }
        }
        if executable {
            let start = address as usize;
            let end = start + MEMORY_PAGE_SIZE as usize;
            fetch_bounds = Some(match fetch_bounds {
                Some((low, high)) => (low.min(start), high.max(end)),
                None => (start, end),
            });
        }
    }
    let data = if let Some(geometry) = retained.or(preferred_data) {
        geometry
    } else {
        data_geometry(None, synthetic_readable.into_iter())?
    };
    let (fetch_start, fetch_end) = fetch_bounds.unwrap_or((0, super::HOST_PAGE_SIZE));
    Ok((data, (fetch_start as u32, fetch_end - fetch_start)))
}

/// Prefer sealed, stable data geometry; arbitrary readable GlobalMap rows
/// still expand it. Without a profile choose the shortest circular envelope
/// by removing the largest page-aligned gap, preserving every actual R page.
fn data_geometry(
    preferred: Option<(u32, usize)>,
    readable_pages: impl Iterator<Item = u32>,
) -> Result<(u32, usize), ExecutionWindowError> {
    fn page_address(page: u32) -> Result<u32, ExecutionWindowError> {
        page.checked_mul(MEMORY_PAGE_SIZE)
            .ok_or_else(|| ExecutionWindowError("data page exceeds RV32 address space".into()))
    }
    if let Some((origin, mut length)) = preferred {
        // Reuse constructor validation without allocating or mapping a window.
        MappingPlan::new_circular_at_guest_base(origin, length)?;
        for page in readable_pages {
            let offset = page_address(page)?.wrapping_sub(origin) as usize;
            length = length.max(offset + MEMORY_PAGE_SIZE as usize);
        }
        return Ok((origin, length));
    }
    let mut addresses = readable_pages
        .map(page_address)
        .collect::<Result<Vec<_>, _>>()?;
    addresses.sort_unstable();
    addresses.dedup();
    let Some(&first) = addresses.first() else {
        return Ok((0, super::HOST_PAGE_SIZE));
    };
    let mut origin = first;
    let mut largest_gap = RV32_VIRTUAL_WINDOW_LENGTH + first as usize
        - *addresses.last().expect("non-empty") as usize
        - MEMORY_PAGE_SIZE as usize;
    for pair in addresses.windows(2) {
        let gap = (pair[1] - pair[0]) as usize - MEMORY_PAGE_SIZE as usize;
        if gap > largest_gap {
            largest_gap = gap;
            origin = pair[1];
        }
    }
    Ok((origin, RV32_VIRTUAL_WINDOW_LENGTH - largest_gap))
}

/// Cover every authorized X page with the smallest page-aligned Guest interval.
/// Empty F windows retain one inaccessible page for the scope contract. A live
/// candidate may subsequently retain its published capacity without granting
/// aliases to the unused addresses inside that reservation.
#[cfg(test)]
fn fetch_geometry(
    executable_pages: impl Iterator<Item = u32>,
) -> Result<(u32, usize), ExecutionWindowError> {
    let mut bounds: Option<(usize, usize)> = None;
    for page in executable_pages {
        let start = (page as usize)
            .checked_mul(MEMORY_PAGE_SIZE as usize)
            .ok_or_else(|| ExecutionWindowError("fetch page offset overflow".into()))?;
        let end = start
            .checked_add(MEMORY_PAGE_SIZE as usize)
            .filter(|end| *end <= RV32_VIRTUAL_WINDOW_LENGTH)
            .ok_or_else(|| ExecutionWindowError("fetch page exceeds RV32 address space".into()))?;
        bounds = Some(match bounds {
            Some((low, high)) => (low.min(start), high.max(end)),
            None => (start, end),
        });
    }
    let (start, end) = bounds.unwrap_or((0, super::HOST_PAGE_SIZE));
    let base = u32::try_from(start)
        .map_err(|_| ExecutionWindowError("fetch origin exceeds RV32 address space".into()))?;
    let length = end
        .checked_sub(start)
        .ok_or_else(|| ExecutionWindowError("invalid fetch interval".into()))?;
    Ok((base, length))
}

fn prepare_plan_in_recycled(
    plan: MappingPlan<'_>,
    recycled: &mut Vec<HostMmuWindow>,
) -> Result<PreparedWindow, ExecutionWindowError> {
    let prepared = if let Some(index) = recycled
        .iter()
        .position(|window| window.length() == plan.window_length())
    {
        plan.prepare_in(recycled.swap_remove(index))
    } else {
        plan.prepare()
    };
    prepared.map_err(ExecutionWindowError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use txplane_abi::suite::stable_v1::core::PAGE_U;

    use crate::core::memory_view::MemoryBackendConfig;

    const DATA_VA: u32 = 0x1000;
    const CODE_VA: u32 = 0x2000;

    fn fixture() -> (MemoryViewTable, GuestMemory, u32, u32, u32) {
        let mut tables = MemoryViewTable::new();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 8,
            alloc_base_page: 1,
            alloc_limit_page: 8,
            user_arena_base: DATA_VA,
            slot_span: 0x4000,
            max_slots: 1,
        });
        let (data_span, _) = tables.alloc_zero_span(1).unwrap();
        let (code_span, _) = tables.alloc_zero_span(1).unwrap();
        let data_page = tables.span_backend_page(data_span).unwrap().0;
        let code_page = tables.span_backend_page(code_span).unwrap().0;
        tables
            .bind_global(DATA_VA, 1, data_span, 0, PAGE_R | PAGE_W)
            .unwrap();
        tables
            .bind_global(CODE_VA, 1, code_span, 0, PAGE_R | PAGE_X)
            .unwrap();
        let view = tables.create_slot_view(0).unwrap();
        tables
            .set_view_perm(view, DATA_VA, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        tables
            .set_view_perm(view, CODE_VA, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        let mut memory = GuestMemory::new(8 * MEMORY_PAGE_SIZE as usize);
        memory
            .write_bytes(data_page * MEMORY_PAGE_SIZE + 23, &[0xa7])
            .unwrap();
        memory
            .write_bytes(code_page * MEMORY_PAGE_SIZE + 31, &[0x73])
            .unwrap();
        (tables, memory, view, data_page, code_page)
    }

    fn bootstrap_canonical(tables: &MemoryViewTable, memory: &GuestMemory) -> CanonicalPageStore {
        let mut canonical = CanonicalPageStore::new(memory.logical_len()).unwrap();
        for page in tables.resident_page_spans().keys() {
            canonical
                .import_page(*page, &memory.copy_page(*page)[..])
                .unwrap();
        }
        canonical
    }

    #[test]
    fn compact_fetch_production_envelopes_preserve_object_execute_authority() {
        use txplane_abi::suite::stable_v1::{
            layout::ADDRESS_SPACE_PROFILE_V1, resource_budget::ACTIVE_SLOTS,
        };
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let mut tables = MemoryViewTable::new();
        tables
            .configure_with_profile(
                MemoryBackendConfig {
                    backend_page_count: 8,
                    alloc_base_page: 1,
                    alloc_limit_page: 8,
                    user_arena_base: profile.user_arena_base,
                    slot_span: profile.slot_span,
                    max_slots: ACTIVE_SLOTS,
                },
                profile,
            )
            .unwrap();
        let (code, _) = tables.alloc_zero_span(1).unwrap();
        let (object, _) = tables.alloc_zero_span(1).unwrap();
        let (kernel, _) = tables.alloc_zero_span(1).unwrap();
        let user_pc = profile.slot_span + 0x10000;
        let kernel_pc = profile.kernel_base + 0x1000;
        tables
            .bind_global(user_pc, 1, code, 0, PAGE_R | PAGE_X)
            .unwrap();
        tables
            .bind_global(profile.object_arena_base, 1, object, 0, PAGE_R | PAGE_X)
            .unwrap();
        tables
            .bind_global(kernel_pc, 1, kernel, 0, PAGE_R | PAGE_X)
            .unwrap();
        tables.mark_kernel_code(kernel_pc, 1).unwrap();
        let view = tables.create_slot_view(1).unwrap();
        tables
            .set_view_perm(view, user_pc, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        let mut memory = GuestMemory::new(8 * MEMORY_PAGE_SIZE as usize);
        let object_page = tables.span_backend_page(object).unwrap().0;
        memory
            .write_bytes(object_page * MEMORY_PAGE_SIZE, &[0x73, 0, 0, 0])
            .unwrap();
        let canonical = bootstrap_canonical(&tables, &memory);
        let compact = prepare_user_windows(&canonical, &tables, view)
            .unwrap()
            .publish();
        assert_eq!(
            compact.reservation_usage(),
            (
                2,
                // Slot1: stable 160 MiB D plus one actual executable F page.
                0x0a00_0000 + super::super::HOST_PAGE_SIZE + 4 * super::super::HOST_PAGE_SIZE
            )
        );
        assert_eq!(compact.data.guest_geometry(), (profile.object_arena_base, 0x0a00_0000));
        assert_eq!(compact.fetch.length(), super::super::HOST_PAGE_SIZE);
        assert!(compact.read_data::<4>(view, 1, profile.object_arena_base).is_err());
        assert_eq!(compact.fetch.guest_offset(user_pc, 4).unwrap(), 0);
        assert!(
            compact
                .fetch
                .guest_offset(user_pc - profile.slot_span, 4)
                .is_err()
        );
        let original_windows = (
            compact.data.window_id(),
            compact.fetch.window_id(),
            (compact.fetch.length(), compact.fetch.guest_offset(user_pc, 4).unwrap()),
        );
        let kernel_windows = prepare_kernel_windows(&canonical, &tables)
            .unwrap()
            .publish();
        assert_eq!(
            kernel_windows.reservation_usage(),
            (
                2,
                0x2700_0000 + super::super::HOST_PAGE_SIZE + 4 * super::super::HOST_PAGE_SIZE
            )
        );
        assert_eq!(
            kernel_windows.fetch.guest_offset(kernel_pc, 4).unwrap(),
            0
        );
        kernel_windows.detach().unwrap();
        // Production object mappings own data only. The static-code policy
        // rejects object X even when its GlobalMap backing is executable.
        let revision = tables.access_revision();
        assert_eq!(tables.view_perm(view, profile.object_arena_base), None);
        assert_eq!(
            tables.set_view_perm(view, profile.object_arena_base, 1, PAGE_U | PAGE_R | PAGE_X),
            Err(crate::core::memory_view::MemoryViewError::InvalidPermissions)
        );
        assert_eq!(tables.access_revision(), revision);
        assert_eq!(tables.view_perm(view, profile.object_arena_base), None);
        assert!(matches!(
            compact.classify_candidate(&canonical, &tables, view).unwrap(),
            CandidateWindowUpdate::Exact
        ));
        assert_eq!(
            (
                compact.data.window_id(),
                compact.fetch.window_id(),
                (compact.fetch.length(), compact.fetch.guest_offset(user_pc, 4).unwrap()),
            ),
            original_windows
        );
        assert_eq!(compact.fetch_page_count(), 1);
        assert!(compact.read_fetch::<4>(view, 1, profile.object_arena_base).is_err());
        compact.detach().unwrap();

        // Geometry still covers every authorized X page, even outside the
        // production slot. A profile-free Host fixture can legally project
        // these addresses; it does not grant production objects execute access
        // or exercise USER static-code admission.
        assert_eq!(
            fetch_geometry(
                [user_pc / MEMORY_PAGE_SIZE, profile.object_arena_base / MEMORY_PAGE_SIZE]
                    .into_iter(),
            )
            .unwrap(),
            (
                user_pc,
                (profile.object_arena_base + MEMORY_PAGE_SIZE - user_pc) as usize
            )
        );
        let mut synthetic = MemoryViewTable::new();
        synthetic.configure(tables.config());
        let (synthetic_code, _) = synthetic.alloc_zero_span(1).unwrap();
        let (synthetic_extra, _) = synthetic.alloc_zero_span(1).unwrap();
        synthetic
            .bind_global(user_pc, 1, synthetic_code, 0, PAGE_R | PAGE_X)
            .unwrap();
        synthetic
            .bind_global(profile.object_arena_base, 1, synthetic_extra, 0, PAGE_R | PAGE_X)
            .unwrap();
        let view = synthetic.create_slot_view(1).unwrap();
        synthetic
            .set_view_perm(view, user_pc, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        synthetic
            .set_view_perm(view, profile.object_arena_base, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        let mut synthetic_memory = GuestMemory::new(8 * MEMORY_PAGE_SIZE as usize);
        let extra_page = synthetic.span_backend_page(synthetic_extra).unwrap().0;
        synthetic_memory
            .write_bytes(extra_page * MEMORY_PAGE_SIZE, &[0x73, 0, 0, 0])
            .unwrap();
        let synthetic_canonical = bootstrap_canonical(&synthetic, &synthetic_memory);
        let expanded = prepare_user_windows(&synthetic_canonical, &synthetic, view)
            .unwrap()
            .publish();
        assert_eq!(expanded.fetch_page_count(), 2);
        assert_eq!(
            expanded
                .read_fetch::<4>(view, 1, profile.object_arena_base)
                .unwrap(),
            [0x73, 0, 0, 0]
        );
        assert!(
            expanded
                .read_fetch::<4>(view, 1, profile.slot_span + 0x20000)
                .is_err()
        );
        expanded.detach().unwrap();
    }

    #[test]
    fn compact_fetch_recycling_selects_matching_size_without_consuming_other_windows() {
        let short = HostMmuWindow::reserve(super::super::HOST_PAGE_SIZE).unwrap();
        let long = HostMmuWindow::reserve(2 * super::super::HOST_PAGE_SIZE).unwrap();
        let short_base = short.0.base;
        let mut recycled = vec![short, long];
        let prepared = prepare_plan_in_recycled(
            MappingPlan::new_at_guest_base(0x0100_0000, super::super::HOST_PAGE_SIZE).unwrap(),
            &mut recycled,
        )
        .unwrap()
        .publish();
        assert_eq!(prepared.window_id(), short_base);
        assert_eq!(recycled.len(), 1);
        assert_eq!(recycled[0].length(), 2 * super::super::HOST_PAGE_SIZE);
        let mut prepared = prepared;
        prepared.close().unwrap();
        recycled.pop().unwrap().close().unwrap();
        assert_eq!(
            fetch_geometry([3, 1].into_iter()).unwrap(),
            (0x1000, 0x3000)
        );
        assert_eq!(
            fetch_geometry(std::iter::empty()).unwrap(),
            (0, super::super::HOST_PAGE_SIZE)
        );
        assert!(fetch_geometry([1 << 20].into_iter()).is_err());
    }

    // Profile-free rows exercise arbitrary legal Host geometry, not Guest
    // permission to mutate installed executable code.
    fn compact_fetch_fixture_rows(
        pages: &[(u32, u8)],
        projected: &[u32],
        kernel: bool,
    ) -> (MemoryViewTable, GuestMemory, u32, Vec<(u32, u32)>) {
        let mut tables = MemoryViewTable::new();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 16,
            alloc_base_page: 1,
            alloc_limit_page: 16,
            user_arena_base: 0x4000,
            slot_span: 0x10000,
            max_slots: 2,
        });
        let mut memory = GuestMemory::new(16 * MEMORY_PAGE_SIZE as usize);
        let mut spans = Vec::new();
        for &(address, byte) in pages {
            let (span, _) = tables.alloc_zero_span(1).unwrap();
            tables
                .bind_global(address, 1, span, 0, PAGE_R | PAGE_X)
                .unwrap();
            if kernel {
                tables.mark_kernel_code(address, 1).unwrap();
            }
            let backend = tables.span_backend_page(span).unwrap().0;
            memory
                .write_bytes(backend * MEMORY_PAGE_SIZE, &[byte; 4])
                .unwrap();
            spans.push((address, span));
        }
        let view = tables.create_slot_view(0).unwrap();
        for &address in projected {
            tables
                .set_view_perm(view, address, 1, PAGE_U | PAGE_R | PAGE_X)
                .unwrap();
        }
        (tables, memory, view, spans)
    }

    fn compact_fetch_user_shape(window: &PublishedUserWindows) -> (usize, usize, usize) {
        (
            window.data.window_id(),
            window.fetch.window_id(),
            window.fetch.length(),
        )
    }

    #[test]
    fn compact_fetch_fresh_empty_then_high_code_uses_actual_extent() {
        let mut session = super::super::ExecutionThreadLease::acquire().unwrap();
        // MemoryView requires the exclusive page end to fit in u32.
        const HIGH: u32 = 0xffff_e000;
        let (mut tables, memory, view, _) = compact_fetch_fixture_rows(&[(HIGH, 0x73)], &[], false);
        let canonical = bootstrap_canonical(&tables, &memory);
        let empty = prepare_user_windows(&canonical, &tables, view)
            .unwrap()
            .publish();
        assert_eq!(empty.fetch.length(), super::super::HOST_PAGE_SIZE);
        assert_eq!(empty.fetch_page_count(), 0);
        assert!(empty.read_fetch::<4>(view, 1, 0).is_err());
        assert!(empty.read_fetch::<4>(view, 1, HIGH).is_err());

        tables
            .set_view_perm(view, HIGH, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        assert!(matches!(
            empty.classify_candidate(&canonical, &tables, view).unwrap(),
            CandidateWindowUpdate::Replace
        ));
        let fresh = prepare_user_windows(&canonical, &tables, view)
            .unwrap()
            .publish();
        assert_eq!(fresh.fetch.length(), super::super::HOST_PAGE_SIZE);
        assert_eq!(fresh.fetch.guest_offset(HIGH, 4).unwrap(), 0);
        assert_eq!(fresh.fetch_page_count(), 1);
        assert_eq!(fresh.read_fetch::<4>(view, 1, HIGH).unwrap(), [0x73; 4]);
        assert!(
            fresh.read_fetch::<4>(view, 1, 0).is_err(),
            "equal low offset cannot alias another Guest page"
        );
        assert!(
            fresh.fetch.guest_offset(u32::MAX, 2).is_err(),
            "RV32 overflow remains rejected"
        );
        assert_eq!(
            empty.fetch_page_count(),
            0,
            "candidate preparation cannot publish into the old empty window"
        );
        fresh.detach().unwrap();
        empty.detach().unwrap();
        drop(canonical);
        session.close().unwrap();
    }

    #[test]
    fn compact_fetch_live_edge_and_empty_clear_restore_preserve_window_identity() {
        let mut session = super::super::ExecutionThreadLease::acquire().unwrap();
        const LOW: u32 = 0x4000;
        const HIGH: u32 = 0x6000;
        let (mut tables, memory, view, _) =
            compact_fetch_fixture_rows(&[(LOW, 0x31), (HIGH, 0x72)], &[LOW, HIGH], false);
        let canonical = bootstrap_canonical(&tables, &memory);
        let mut current = prepare_user_windows(&canonical, &tables, view)
            .unwrap()
            .publish();
        let shape = compact_fetch_user_shape(&current);
        assert_eq!(shape.2, 3 * super::super::HOST_PAGE_SIZE);
        for (address, remaining) in [(HIGH, 1), (LOW, 0)] {
            tables.clear_view_perm(view, address, 1).unwrap();
            let (update, retained) = current
                .classify_candidate_for_deferral(&canonical.resident_lease_identities(), &tables, view)
                .unwrap();
            assert!(
                retained,
                "cleared aliases still belong to the exact canonical backing"
            );
            assert!(matches!(update, CandidateWindowUpdate::AliasDelta(_)));
            let CandidateWindowUpdate::AliasDelta(delta) = current
                .classify_candidate(&canonical, &tables, view)
                .unwrap()
            else {
                panic!("an in-capacity X revocation must not replace D/F reservations")
            };
            current.apply_mapping_delta(&delta).unwrap();
            assert_eq!(compact_fetch_user_shape(&current), shape);
            assert_eq!(current.fetch_page_count(), remaining);
            assert!(current.read_fetch::<4>(view, 1, address).is_err());
            assert!(
                current.read_fetch::<4>(view, 2, LOW).is_err(),
                "stale execution epoch cannot consume retained capacity"
            );
        }
        for address in [LOW, HIGH] {
            tables
                .set_view_perm(view, address, 1, PAGE_U | PAGE_R | PAGE_X)
                .unwrap();
        }
        let CandidateWindowUpdate::AliasDelta(delta) = current
            .classify_candidate(&canonical, &tables, view)
            .unwrap()
        else {
            panic!("restoration into retained capacity must install only missing aliases")
        };
        current.apply_mapping_delta(&delta).unwrap();
        assert_eq!(compact_fetch_user_shape(&current), shape);
        assert_eq!(current.read_fetch::<4>(view, 1, LOW).unwrap(), [0x31; 4]);
        assert_eq!(current.read_fetch::<4>(view, 1, HIGH).unwrap(), [0x72; 4]);
        tables.clear_view_perm(view, HIGH, 1).unwrap();
        let (deferred, retained) = current
            .classify_candidate_for_deferral(&canonical.resident_lease_identities(), &tables, view)
            .unwrap();
        assert!(retained && matches!(deferred, CandidateWindowUpdate::AliasDelta(_)));
        // Cancel before applying the deferred mapping: the authoritative restored
        // projection must be Exact, not a synthetic re-install or permission grant.
        tables
            .set_view_perm(view, HIGH, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        assert!(matches!(
            current
                .classify_candidate(&canonical, &tables, view)
                .unwrap(),
            CandidateWindowUpdate::Exact
        ));
        current.detach().unwrap();
        drop(canonical);

        // KERNEL uses the same retained capacity but keeps canonical-generation
        // authority, independently of USER view/epoch identity.
        const KLOW: u32 = 0xfc00_1000;
        const KHIGH: u32 = 0xfc00_3000;
        let (mut tables, memory, _, spans) =
            compact_fetch_fixture_rows(&[(KLOW, 0x19), (KHIGH, 0x29)], &[], true);
        let canonical = bootstrap_canonical(&tables, &memory);
        let mut kernel = prepare_kernel_windows(&canonical, &tables)
            .unwrap()
            .publish();
        let shape = (
            kernel.data.window_id(),
            kernel.fetch.window_id(),
            kernel.fetch.length(),
        );
        let generation = kernel.canonical_generation();
        assert_eq!(shape.2, 3 * super::super::HOST_PAGE_SIZE);
        for (address, remaining) in [(KHIGH, 1), (KLOW, 0)] {
            tables.unbind_global(address, 1).unwrap();
            let CandidateWindowUpdate::AliasDelta(delta) =
                kernel.classify_candidate(&canonical, &tables).unwrap()
            else {
                panic!("KERNEL X revocation must retain the live reservation")
            };
            kernel.apply_mapping_delta(&delta).unwrap();
            assert_eq!(
                (
                    kernel.data.window_id(),
                    kernel.fetch.window_id(),
                    kernel.fetch.length()
                ),
                shape
            );
            assert_eq!(kernel.canonical_generation(), generation);
            assert_eq!(kernel.fetch_page_count(), remaining);
            assert!(kernel.read_fetch::<4>(generation, address).is_err());
            assert!(kernel.read_fetch::<4>(generation + 1, KLOW).is_err());
        }
        for (address, span) in spans {
            tables
                .bind_global(address, 1, span, 0, PAGE_R | PAGE_X)
                .unwrap();
            tables.mark_kernel_code(address, 1).unwrap();
        }
        let CandidateWindowUpdate::AliasDelta(delta) =
            kernel.classify_candidate(&canonical, &tables).unwrap()
        else {
            panic!("KERNEL restoration must reuse the same F capacity")
        };
        kernel.apply_mapping_delta(&delta).unwrap();
        assert_eq!(
            (
                kernel.data.window_id(),
                kernel.fetch.window_id(),
                kernel.fetch.length()
            ),
            shape
        );
        assert_eq!(kernel.canonical_generation(), generation);
        assert_eq!(kernel.read_fetch::<4>(generation, KLOW).unwrap(), [0x19; 4]);
        assert_eq!(
            kernel.read_fetch::<4>(generation, KHIGH).unwrap(),
            [0x29; 4]
        );
        assert!(kernel.read_fetch::<4>(generation + 1, KLOW).is_err());
        kernel.detach().unwrap();
        drop(canonical);
        session.close().unwrap();
    }

    #[test]
    fn compact_fetch_holes_and_out_of_extent_growth_keep_exact_authority() {
        let mut session = super::super::ExecutionThreadLease::acquire().unwrap();
        const BELOW: u32 = 0x3000;
        const LOW: u32 = 0x4000;
        const HOLE: u32 = 0x5000;
        const HIGH: u32 = 0x6000;
        const ABOVE: u32 = 0x7000;
        let pages = [
            (BELOW, 0x13),
            (LOW, 0x14),
            (HOLE, 0x15),
            (HIGH, 0x16),
            (ABOVE, 0x17),
        ];
        let (mut tables, memory, view, _) = compact_fetch_fixture_rows(&pages, &[LOW, HIGH], false);
        tables
            .set_view_perm(view, HOLE, 1, PAGE_U | PAGE_R)
            .unwrap();
        let canonical = bootstrap_canonical(&tables, &memory);
        let mut current = prepare_user_windows(&canonical, &tables, view)
            .unwrap()
            .publish();
        let shape = compact_fetch_user_shape(&current);
        assert_eq!(shape.2, 3 * super::super::HOST_PAGE_SIZE);
        assert_eq!(current.read_data::<4>(view, 1, HOLE).unwrap(), [0x15; 4]);
        assert!(
            current.read_fetch::<4>(view, 1, HOLE).is_err(),
            "reserved gap is not execute authority"
        );
        tables
            .set_view_perm(view, HOLE, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        let CandidateWindowUpdate::AliasDelta(delta) = current
            .classify_candidate(&canonical, &tables, view)
            .unwrap()
        else {
            panic!("adding an X alias inside the envelope must not resize it")
        };
        current.apply_mapping_delta(&delta).unwrap();
        assert_eq!(compact_fetch_user_shape(&current), shape);
        assert_eq!(current.read_fetch::<4>(view, 1, HOLE).unwrap(), [0x15; 4]);
        for address in [BELOW, ABOVE] {
            let mut grown = tables.clone();
            grown
                .set_view_perm(view, address, 1, PAGE_U | PAGE_R | PAGE_X)
                .unwrap();
            assert!(matches!(
                current
                    .classify_candidate(&canonical, &grown, view)
                    .unwrap(),
                CandidateWindowUpdate::Replace
            ));
            let next = prepare_user_windows(&canonical, &grown, view)
                .unwrap()
                .publish();
            assert_eq!(next.fetch.length(), 4 * super::super::HOST_PAGE_SIZE);
            assert_eq!(next.fetch.guest_offset(LOW.min(address), 4).unwrap(), 0);
            assert_eq!(
                next.read_fetch::<4>(view, 1, address).unwrap(),
                [if address == BELOW { 0x13 } else { 0x17 }; 4]
            );
            assert_eq!(
                compact_fetch_user_shape(&current),
                shape,
                "candidate preparation cannot mutate live windows"
            );
            assert_eq!(current.read_fetch::<4>(view, 1, LOW).unwrap(), [0x14; 4]);
            assert!(current.read_fetch::<4>(view, 1, address).is_err());
            next.detach().unwrap();
        }
        current.detach().unwrap();
        drop(canonical);
        session.close().unwrap();
    }

    #[test]
    fn compact_fetch_donor_containment_preserves_permissions_backing_and_scan_bound() {
        // This test compares a full Debug snapshot of a mapping plan, including
        // its process-wide resource budget. Keep unrelated parallel mapping
        // tests from changing that budget between the two snapshots.
        const CHILD: &str = "TXPLANE_COMPACT_FETCH_DONOR_SNAPSHOT_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let test = concat!(
                "core::host_mmu::execution::tests::",
                "compact_fetch_donor_containment_preserves_permissions_backing_and_scan_bound"
            );
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test, "--nocapture"])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success(), "{test}: {status}");
            return;
        }
        let mut session = super::super::ExecutionThreadLease::acquire().unwrap();
        const BEFORE: u32 = 0x3000;
        const TARGET: u32 = 0x4000;
        const EDGE: u32 = 0x6000;
        let (mut tables, memory, view, spans) = compact_fetch_fixture_rows(
            &[(BEFORE, 0x23), (TARGET, 0x24), (EDGE, 0x26)],
            &[TARGET, EDGE],
            false,
        );
        let canonical = bootstrap_canonical(&tables, &memory);
        let same_base = prepare_user_windows(&canonical, &tables, view)
            .unwrap()
            .publish();
        tables
            .set_view_perm(view, BEFORE, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        let mut earlier_base = prepare_user_windows(&canonical, &tables, view)
            .unwrap()
            .publish();
        for address in [BEFORE, EDGE] {
            tables.clear_view_perm(view, address, 1).unwrap();
        }
        let CandidateWindowUpdate::AliasDelta(delta) = earlier_base
            .classify_candidate(&canonical, &tables, view)
            .unwrap()
        else {
            panic!("prepare an exact donor with larger retained capacity")
        };
        earlier_base.apply_mapping_delta(&delta).unwrap();
        assert_eq!(same_base.fetch.length(), 3 * super::super::HOST_PAGE_SIZE);
        assert_eq!(
            earlier_base.fetch.length(),
            4 * super::super::HOST_PAGE_SIZE
        );
        assert_eq!(
            earlier_base.fetch.guest_offset(TARGET, 4).unwrap(),
            super::super::HOST_PAGE_SIZE
        );
        // The authoritative one-page plan is first widened at the same base,
        // then rebased to an earlier donor. The second must still be Exact.
        let (donor, epoch, update) = select_user_donor(
            &canonical,
            &tables,
            view,
            [(40, &same_base), (30, &earlier_base)].into_iter(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(donor, 30);
        assert_eq!(epoch, 1);
        assert!(matches!(update, CandidateWindowUpdate::Exact));
        assert!(matches!(
            select_user_donor(&canonical, &tables, view, [(40, &same_base)].into_iter())
                .unwrap()
                .unwrap()
                .2,
            CandidateWindowUpdate::AliasDelta(_)
        ));
        assert_eq!(
            earlier_base.read_fetch::<4>(view, 1, TARGET).unwrap(),
            [0x24; 4]
        );
        assert!(
            earlier_base.read_fetch::<4>(view, 1, BEFORE).is_err(),
            "donor capacity cannot retain revoked X aliases"
        );

        // A later successful retain must be based on actual occupied Guest pages,
        // not on capacity inherited from the preceding donor. Failed retention
        // must not leave a partial shift that corrupts the next donor or publish.
        let target_span = spans
            .iter()
            .find(|(address, _)| *address == TARGET)
            .unwrap()
            .1;
        let backing = canonical
            .page_lease(tables.span_backend_page(target_span).unwrap().0)
            .unwrap();
        let mut plan = MappingPlan::new_at_guest_base(TARGET, super::super::HOST_PAGE_SIZE).unwrap();
        plan.add_page(backing, 0, HostPageProtection::Read).unwrap();
        assert!(plan.retain_published_capacity(&same_base.fetch));
        assert!(plan.retain_published_capacity(&earlier_base.fetch));
        // Creating the unrelated donor changes shared process accounting, but
        // neither that nor failed retention may change this plan's own state.
        let before_failed = plan.snapshot_for_test();
        let mut outside = MappingPlan::new_at_guest_base(0x8000, 8 * super::super::HOST_PAGE_SIZE)
            .unwrap()
            .prepare()
            .unwrap()
            .publish();
        assert!(!plan.retain_published_capacity(&outside));
        assert_eq!(plan.snapshot_for_test(), before_failed);
        assert!(plan.retain_published_capacity(&same_base.fetch));
        let mut rebound = plan.prepare().unwrap().publish();
        assert_eq!(rebound.guest_offset(TARGET, 4).unwrap(), 0);
        assert_eq!(rebound.direct_read::<4>(TARGET).unwrap(), [0x24; 4]);
        assert!(rebound.direct_read::<4>(BEFORE).is_err());
        rebound.close().unwrap();
        outside.close().unwrap();

        tables
            .set_view_perm(view, TARGET, 1, PAGE_U | PAGE_R)
            .unwrap();
        let (_, update) = earlier_base
            .classify_rebind_candidate(&canonical, &tables, view)
            .unwrap();
        assert!(
            matches!(update, CandidateWindowUpdate::AliasDelta(_)),
            "a donor may not preserve old X permission when the target is data-only"
        );
        tables
            .set_view_perm(view, TARGET, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        let mut changed_memory = memory;
        changed_memory
            .write_bytes(
                tables.span_backend_page(target_span).unwrap().0 * MEMORY_PAGE_SIZE,
                &[0x44; 4],
            )
            .unwrap();
        let changed = bootstrap_canonical(&tables, &changed_memory);
        assert!(matches!(
            select_user_donor(&changed, &tables, view, [(30, &earlier_base)].into_iter())
                .unwrap()
                .unwrap()
                .2,
            CandidateWindowUpdate::AliasDelta(_)
        ));
        let wrong = PublishedUserWindows {
            view_id: 99,
            execution_epoch: 1,
            permissions_deferred: false,
            data: MappingPlan::new(RV32_VIRTUAL_WINDOW_LENGTH)
                .unwrap()
                .prepare()
                .unwrap()
                .publish(),
            fetch: MappingPlan::new_at_guest_base(0x8000, 8 * super::super::HOST_PAGE_SIZE)
                .unwrap()
                .prepare()
                .unwrap()
                .publish(),
        };
        let visited = std::cell::Cell::new(0);
        let donors = (0..USER_DONOR_SCAN_LIMIT)
            .map(|n| (n as u32, &wrong))
            .chain(std::iter::once((30, &earlier_base)))
            .inspect(|_| visited.set(visited.get() + 1));
        assert!(
            select_user_donor(&canonical, &tables, view, donors)
                .unwrap()
                .is_none()
        );
        assert_eq!(visited.get(), USER_DONOR_SCAN_LIMIT);
        wrong.detach().unwrap();
        earlier_base.detach().unwrap();
        same_base.detach().unwrap();
        drop(changed);
        drop(canonical);
        session.close().unwrap();
    }

    #[test]
    fn compact_data_production_slot30_objects_and_kernel_global_rows_remain_accessible() {
        use txplane_abi::suite::stable_v1::{
            layout::ADDRESS_SPACE_PROFILE_V1, resource_budget::ACTIVE_SLOTS,
        };
        let profile = ADDRESS_SPACE_PROFILE_V1;
        for slot in [0, 30] {
            let mut tables = MemoryViewTable::new();
            tables
                .configure_with_profile(
                    MemoryBackendConfig {
                        backend_page_count: 8,
                        alloc_base_page: 1,
                        alloc_limit_page: 8,
                        user_arena_base: profile.user_arena_base,
                        slot_span: profile.slot_span,
                        max_slots: ACTIVE_SLOTS,
                    },
                    profile,
                )
                .unwrap();
            let slot_base = slot * profile.slot_span;
            let expected_data_length = 0x0900_0000 + slot_base as usize;
            let expected_data_offset = 0x0800_2000 + slot_base as usize;
            let other_slot_data = if slot == 0 {
                30 * profile.slot_span + 0x2000
            } else {
                0x2000
            };
            let code_va = slot_base + 0x1000;
            let data_va = slot_base + 0x2000;
            let object_va = profile.object_arena_base + 0x1000;
            let kernel_va = profile.kernel_base + 0x2000;
            let mut memory = GuestMemory::new(8 * MEMORY_PAGE_SIZE as usize);
            for (address, permission, byte) in [
                (code_va, PAGE_R | PAGE_X, 0x13),
                (data_va, PAGE_R | PAGE_W, 0x33),
                (object_va, PAGE_R | PAGE_W, 0x55),
                (kernel_va, PAGE_R | PAGE_W, 0x77),
            ] {
                let (span, _) = tables.alloc_zero_span(1).unwrap();
                let backend = tables.span_backend_page(span).unwrap().0;
                memory
                    .write_bytes(backend * MEMORY_PAGE_SIZE, &[byte; 4])
                    .unwrap();
                tables.bind_global(address, 1, span, 0, permission).unwrap();
            }
            let view = tables.create_slot_view(slot).unwrap();
            tables
                .set_view_perm(view, code_va, 1, PAGE_U | PAGE_R | PAGE_X)
                .unwrap();
            tables
                .set_view_perm(view, data_va, 1, PAGE_U | PAGE_R | PAGE_W)
                .unwrap();
            let canonical = bootstrap_canonical(&tables, &memory);
            let mut user = prepare_user_windows(&canonical, &tables, view)
                .unwrap()
                .publish();
            // A sealed production view reserves stable object+slot geometry before
            // its first object grant, but the unused envelope grants no authority.
            assert_eq!(user.data.length(), expected_data_length);
            assert_eq!(
                user.data.guest_geometry(),
                (profile.object_arena_base, expected_data_length)
            );
            assert_eq!(
                user.data.guest_offset(data_va, 4).unwrap(),
                expected_data_offset
            );
            assert_eq!(user.read_data::<4>(view, 1, data_va).unwrap(), [0x33; 4]);
            assert!(user.read_data::<4>(view, 1, object_va).is_err());
            assert!(user.write_data(view, 1, object_va, &[0x99; 4]).is_err());
            assert!(user.read_data::<4>(view, 1, kernel_va).is_err());
            assert!(user.read_data::<4>(view, 1, other_slot_data).is_err());
            let original_data = (user.data.window_id(), user.data.guest_geometry());
            let original_fetch = (user.fetch.window_id(), user.fetch.guest_geometry());
            tables
                .set_view_perm(view, object_va, 1, PAGE_U | PAGE_R | PAGE_W)
                .unwrap();
            let CandidateWindowUpdate::AliasDelta(first_grant) =
                user.classify_candidate(&canonical, &tables, view).unwrap()
            else {
                panic!("first object grant must retain both production reservations");
            };
            user.apply_mapping_delta(&first_grant).unwrap();
            assert_eq!(
                (user.data.window_id(), user.data.guest_geometry()),
                original_data
            );
            assert_eq!(
                (user.fetch.window_id(), user.fetch.guest_geometry()),
                original_fetch
            );
            assert_eq!(user.data.length(), expected_data_length);
            assert_eq!(
                user.data.guest_offset(data_va, 4).unwrap(),
                expected_data_offset
            );
            assert_eq!(user.data.guest_offset(object_va, 4).unwrap(), 0x1000);
            assert_eq!(user.read_data::<4>(view, 1, data_va).unwrap(), [0x33; 4]);
            assert_eq!(user.read_data::<4>(view, 1, object_va).unwrap(), [0x55; 4]);
            assert!(user.read_data::<4>(view, 1, kernel_va).is_err());
            assert!(user.read_data::<4>(view, 1, other_slot_data).is_err());
            user.write_data(view, 1, object_va, &[0x61; 4]).unwrap();
            assert_eq!(user.read_data::<4>(view, 1, object_va).unwrap(), [0x61; 4]);
            tables.clear_view_perm(view, object_va, 1).unwrap();
            let (clear, retained) = user
                .classify_candidate_for_deferral(&canonical.resident_lease_identities(), &tables, view)
                .unwrap();
            assert!(matches!(clear, CandidateWindowUpdate::AliasDelta(_)));
            assert!(retained);
            // Fresh and live production windows have identical preferred geometry;
            // neither the reservation nor a removed row grants object authority.
            let mut fresh = prepare_user_windows(&canonical, &tables, view)
                .unwrap()
                .publish();
            assert_eq!(fresh.data.length(), expected_data_length);
            assert_eq!(fresh.data.guest_geometry(), original_data.1);
            assert_eq!(fresh.read_data::<4>(view, 1, data_va).unwrap(), [0x33; 4]);
            assert!(fresh.read_data::<4>(view, 1, object_va).is_err());
            assert!(fresh.write_data(view, 1, object_va, &[0x99; 4]).is_err());
            fresh.detach().unwrap();
            tables
                .set_view_perm(view, object_va, 1, PAGE_U | PAGE_R | PAGE_W)
                .unwrap();
            assert!(matches!(
                user.classify_candidate(&canonical, &tables, view).unwrap(),
                CandidateWindowUpdate::Exact
            ));
            assert_eq!(
                (user.data.window_id(), user.data.guest_geometry()),
                original_data
            );
            // Converging the clear must revoke the physical alias, and restoring it
            // later must use the same D reservation with an explicit alias delta.
            tables.clear_view_perm(view, object_va, 1).unwrap();
            let CandidateWindowUpdate::AliasDelta(clear) =
                user.classify_candidate(&canonical, &tables, view).unwrap()
            else {
                panic!("same-identity clear must keep D geometry");
            };
            user.apply_mapping_delta(&clear).unwrap();
            assert!(user.read_data::<4>(view, 1, object_va).is_err());
            assert!(user.write_data(view, 1, object_va, &[0x99; 4]).is_err());
            assert_eq!(user.read_data::<4>(view, 1, data_va).unwrap(), [0x33; 4]);
            tables
                .set_view_perm(view, object_va, 1, PAGE_U | PAGE_R | PAGE_W)
                .unwrap();
            let CandidateWindowUpdate::AliasDelta(restore) =
                user.classify_candidate(&canonical, &tables, view).unwrap()
            else {
                panic!("restored row must explicitly rebind its alias");
            };
            user.apply_mapping_delta(&restore).unwrap();
            assert_eq!(user.read_data::<4>(view, 1, object_va).unwrap(), [0x61; 4]);
            assert_eq!(
                (user.data.window_id(), user.data.guest_geometry()),
                original_data
            );
            assert_eq!(user.read_data::<4>(view, 1, data_va).unwrap(), [0x33; 4]);
            assert_eq!(
                (user.fetch.window_id(), user.fetch.guest_geometry()),
                original_fetch
            );
            user.detach().unwrap();
            let kernel = prepare_kernel_windows(&canonical, &tables)
                .unwrap()
                .publish();
            assert_eq!(kernel.data.length(), 0x2700_0000);
            for (address, byte) in [(data_va, 0x33), (object_va, 0x61), (kernel_va, 0x77)] {
                assert_eq!(
                    kernel
                        .read_data::<4>(canonical.generation(), address)
                        .unwrap(),
                    [byte; 4]
                );
            }
            kernel.detach().unwrap();
            // GlobalMap authority is not limited to active slot ranges. A readable
            // gap row must expand the envelope rather than disappear or be rejected.
            let gap_va = 0x4000_0000;
            let (gap, _) = tables.alloc_zero_span(1).unwrap();
            tables.bind_global(gap_va, 1, gap, 0, PAGE_R).unwrap();
            let backend = tables.span_backend_page(gap).unwrap().0;
            memory
                .write_bytes(backend * MEMORY_PAGE_SIZE, &[0x92; 4])
                .unwrap();
            let expanded_canonical = bootstrap_canonical(&tables, &memory);
            let expanded = prepare_kernel_windows(&expanded_canonical, &tables)
                .unwrap()
                .publish();
            assert_eq!(expanded.data.length(), 0x4800_1000);
            assert_eq!(
                expanded
                    .read_data::<4>(expanded_canonical.generation(), gap_va)
                    .unwrap(),
                [0x92; 4]
            );
            expanded.detach().unwrap();
        }
    }

    #[test]
    fn compact_data_synthetic_envelope_and_recycle_cover_all_readable_pages() {
        assert_eq!(data_geometry(None, std::iter::empty()).unwrap(), (0, 4096));
        assert_eq!(
            data_geometry(None, [5, 4, 5].into_iter()).unwrap(),
            (0x4000, 0x2000)
        );
        assert_eq!(
            data_geometry(None, [0, 0xfffff].into_iter()).unwrap(),
            (0xffff_f000, 0x2000)
        );
        assert_eq!(
            data_geometry(Some((0x4000, 0x4000)), [5].into_iter()).unwrap(),
            (0x4000, 0x4000)
        );
        assert!(data_geometry(None, [1 << 20].into_iter()).is_err());
        assert!(data_geometry(Some((0, 0)), std::iter::empty()).is_err());
        assert_eq!(
            window_geometries(None, None, std::iter::empty()).unwrap(),
            ((0, 4096), (0, 4096))
        );
        // X-only rows must not widen D; R-only rows must not widen F. This
        // deliberately mixes order, a duplicate and both ends of RV32.
        assert_eq!(
            window_geometries(
                None,
                None,
                [(0, true, false), (5, false, true), (0xfffff, true, false), (0, true, false)]
                    .into_iter(),
            )
            .unwrap(),
            ((0xffff_f000, 0x2000), (0x5000, 0x1000))
        );
        for (readable, executable) in [(true, false), (false, true)] {
            assert!(window_geometries(
                None,
                None,
                [(1 << 20, readable, executable)].into_iter(),
            )
            .is_err());
        }
        assert!(window_geometries(Some((0, 0)), None, std::iter::empty()).is_err());
        let small = HostMmuWindow::reserve(2 * super::super::HOST_PAGE_SIZE).unwrap();
        let other = HostMmuWindow::reserve(3 * super::super::HOST_PAGE_SIZE).unwrap();
        let base = small.0.base;
        let mut recycled = vec![other, small];
        let plan =
            MappingPlan::new_circular_at_guest_base(0xffff_f000, 2 * super::super::HOST_PAGE_SIZE)
                .unwrap();
        let mut window = prepare_plan_in_recycled(plan, &mut recycled)
            .unwrap()
            .publish();
        assert_eq!(window.window_id(), base);
        assert_eq!(
            window.guest_offset(0, 4).unwrap(),
            super::super::HOST_PAGE_SIZE
        );
        assert_eq!(recycled.len(), 1);
        assert_eq!(recycled[0].length(), 3 * super::super::HOST_PAGE_SIZE);
        assert_eq!(
            window_geometries(None, Some(&window), std::iter::empty()).unwrap(),
            ((0xffff_f000, 0x2000), (0, 0x1000))
        );
        assert_eq!(
            window_geometries(
                Some((0xffff_f000, 0x2000)),
                Some(&window),
                [(1, true, false)].into_iter(),
            )
            .unwrap(),
            ((0xffff_f000, 0x3000), (0, 0x1000)),
            "a newly readable page outside retained capacity must expand D"
        );
        assert!(window.read::<4>(super::super::HOST_PAGE_SIZE).is_err());
        window.close().unwrap();
        recycled.pop().unwrap().close().unwrap();
    }

    #[test]
    fn candidate_permission_retention_requires_the_same_execution_identity() {
        let (mut tables, memory, view, _, _) = fixture();
        let canonical = bootstrap_canonical(&tables, &memory);
        let current = prepare_user_windows(&canonical, &tables, view).unwrap().publish();
        tables.set_view_perm(view, DATA_VA, 1, PAGE_U | PAGE_R).unwrap();
        let ids = canonical.resident_lease_identities();
        let (update, retained) = current.classify_candidate_for_deferral(&ids, &tables, view).unwrap();
        assert!(matches!(update, CandidateWindowUpdate::PermissionOnly(_)));
        assert!(retained && current.backing_is_retained(&ids));
        let other = tables.create_slot_view(0).unwrap();
        let (update, retained) = current.classify_candidate_for_deferral(&ids, &tables, other).unwrap();
        assert!(matches!(update, CandidateWindowUpdate::Replace));
        assert!(!retained);
    }

    #[test]
    fn p3_donor_scan_is_bounded_and_incompatible_windows_fall_back() {
        let (tables, memory, view, _, _) = fixture();
        let canonical = bootstrap_canonical(&tables, &memory);
        let wrong = PublishedUserWindows {
            view_id: 99,
            execution_epoch: 1,
            permissions_deferred: false,
            data: MappingPlan::new(4096).unwrap().prepare().unwrap().publish(),
            fetch: MappingPlan::new(4096).unwrap().prepare().unwrap().publish(),
        };
        let exact = prepare_user_windows(&canonical, &tables, view)
            .unwrap()
            .publish();
        let visited = std::cell::Cell::new(0);
        let donors = (0..USER_DONOR_SCAN_LIMIT)
            .map(|n| (n as u32, &wrong))
            .chain(std::iter::once((100, &exact)))
            .inspect(|_| visited.set(visited.get() + 1));
        assert!(
            select_user_donor(&canonical, &tables, view, donors)
                .unwrap()
                .is_none()
        );
        assert_eq!(visited.get(), USER_DONOR_SCAN_LIMIT);
        let (_, _, update) = select_user_donor(
            &canonical,
            &tables,
            view,
            [(99, &wrong), (100, &exact)].into_iter(),
        )
        .unwrap()
        .unwrap();
        assert!(matches!(update, CandidateWindowUpdate::Exact));
    }

    #[test]
    fn p3_permission_donor_precedes_alias_delta_and_new_backing_is_not_exact() {
        let (mut tables, mut memory, view, data_page, _) = fixture();
        let canonical = bootstrap_canonical(&tables, &memory);
        let permissions = prepare_user_windows(&canonical, &tables, view)
            .unwrap()
            .publish();
        let empty = tables.create_slot_view(0).unwrap();
        // Keep the same F interval so this donor really exercises an alias
        // delta, rather than becoming incompatible only because it has no X pages.
        tables
            .set_view_perm(empty, CODE_VA, 1, PAGE_U | PAGE_R | PAGE_X)
            .unwrap();
        let aliases = prepare_user_windows(&canonical, &tables, empty)
            .unwrap()
            .publish();
        tables
            .set_view_perm(view, DATA_VA, 1, PAGE_U | PAGE_R)
            .unwrap();
        let (donor, _, update) = select_user_donor(
            &canonical,
            &tables,
            view,
            [(empty, &aliases), (view, &permissions)].into_iter(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(donor, view);
        assert!(matches!(update, CandidateWindowUpdate::PermissionOnly(_)));
        memory
            .write_bytes(data_page * MEMORY_PAGE_SIZE, &[0x44; 4096])
            .unwrap();
        let changed = bootstrap_canonical(&tables, &memory);
        let (_, _, update) =
            select_user_donor(&changed, &tables, view, [(view, &permissions)].into_iter())
                .unwrap()
                .unwrap();
        assert!(matches!(update, CandidateWindowUpdate::AliasDelta(_)));
    }

    #[test]
    #[cfg(feature = "mmu-flow-profile")]
    fn p3_donor_search_builds_one_projection_and_reports_actual_selection() {
        let (mut tables, memory, view, _, _) = fixture();
        let canonical = bootstrap_canonical(&tables, &memory);
        let exact = prepare_user_windows(&canonical, &tables, view)
            .unwrap()
            .publish();
        let empty = tables.create_slot_view(0).unwrap();
        let other = prepare_user_windows(&canonical, &tables, empty)
            .unwrap()
            .publish();
        flow::reset();
        let mut root = flow::begin(Phase::RunNext);
        select_user_donor(
            &canonical,
            &tables,
            view,
            [(empty, &other), (view, &exact)].into_iter(),
        )
        .unwrap()
        .unwrap();
        root.finish(true);
        let counts = flow::snapshot();
        assert!(!counts.overflowed);
        assert_eq!(counts.counter(Counter::HostProjectionPlans), 1);
        assert_eq!(counts.counter(Counter::HostDonorCandidatesExamined), 2);
        assert_eq!(counts.counter(Counter::HostDonorSelections), 1);
        assert_eq!(counts.counter(Counter::HostDonorExactSelections), 1);
    }

    #[test]
    fn validated_projection_builds_separate_data_and_fetch_windows() {
        let (tables, memory, view, _, _) = fixture();
        let canonical = bootstrap_canonical(&tables, &memory);
        let prepared = prepare_user_windows(&canonical, &tables, view).unwrap();
        assert_eq!(prepared.view_id(), view);
        assert_eq!(prepared.execution_epoch(), 1);
        let published = prepared.publish();
        assert_eq!(published.data_page_count(), 2);
        assert_eq!(published.fetch_page_count(), 1);
        assert_eq!(published.data.read_byte_for_test(23), Some(0xa7));
        assert_eq!(published.fetch.read_byte_for_test(31), Some(0x73));
        assert_eq!(published.fetch.read_byte_for_test(DATA_VA as usize), None);
        assert_eq!(
            published.read_data::<1>(view, 1, DATA_VA + 23).unwrap(),
            [0xa7]
        );
        assert_eq!(
            published.read_fetch::<1>(view, 1, CODE_VA + 31).unwrap(),
            [0x73]
        );
        assert!(matches!(
            published.read_fetch::<1>(view, 1, DATA_VA),
            Err(AccessFault::Terminal(_))
        ));
        assert!(matches!(
            published.read_data::<1>(view, 2, DATA_VA),
            Err(AccessFault::Terminal(_))
        ));
        published.detach().unwrap();
    }

    #[test]
    fn kernel_windows_follow_global_data_and_host_classified_fetch_authority() {
        let mut tables = MemoryViewTable::new();
        tables.configure(MemoryBackendConfig {
            backend_page_count: 8,
            alloc_base_page: 1,
            alloc_limit_page: 8,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 1,
        });
        let (data_span, _) = tables.alloc_zero_span(1).unwrap();
        let (code_span, _) = tables.alloc_zero_span(1).unwrap();
        let data_page = tables.span_backend_page(data_span).unwrap().0;
        let code_page = tables.span_backend_page(code_span).unwrap().0;
        tables
            .bind_global(DATA_VA, 1, data_span, 0, PAGE_R | PAGE_W)
            .unwrap();
        tables
            .bind_global(CODE_VA, 1, code_span, 0, PAGE_R | PAGE_X)
            .unwrap();
        tables.mark_kernel_only(DATA_VA, 1).unwrap();
        tables.mark_kernel_code(CODE_VA, 1).unwrap();

        let mut memory = GuestMemory::new(8 * MEMORY_PAGE_SIZE as usize);
        memory
            .write_bytes(data_page * MEMORY_PAGE_SIZE + 9, &[0x51])
            .unwrap();
        memory
            .write_bytes(code_page * MEMORY_PAGE_SIZE + 13, &[0x73])
            .unwrap();
        let canonical = bootstrap_canonical(&tables, &memory);
        let mut published = prepare_kernel_windows(&canonical, &tables)
            .unwrap()
            .publish();

        assert_eq!(published.canonical_generation(), 1);
        assert_eq!(published.data_page_count(), 2);
        assert_eq!(published.fetch_page_count(), 1);
        assert_eq!(published.read_data::<1>(1, DATA_VA + 9).unwrap(), [0x51]);
        assert_eq!(published.read_fetch::<1>(1, CODE_VA + 13).unwrap(), [0x73]);
        assert!(matches!(
            published.read_fetch::<1>(1, DATA_VA),
            Err(AccessFault::Terminal(_))
        ));
        published.write_data(1, DATA_VA + 9, &[0x62]).unwrap();
        assert_eq!(
            canonical
                .read::<1>(data_page * MEMORY_PAGE_SIZE + 9)
                .unwrap(),
            [0x62]
        );
        assert!(matches!(
            published.read_data::<1>(2, DATA_VA),
            Err(AccessFault::Terminal(_))
        ));
        published.detach().unwrap();
    }

    #[test]
    fn short_write_updates_the_canonical_alias_and_rejects_read_only_pages() {
        let (tables, memory, view, data_page, _) = fixture();
        let canonical = bootstrap_canonical(&tables, &memory);
        let mut published = prepare_user_windows(&canonical, &tables, view)
            .unwrap()
            .publish();
        published
            .write_data(view, 1, DATA_VA + 8, &[0x34, 0x12])
            .unwrap();
        assert_eq!(
            published.read_data::<2>(view, 1, DATA_VA + 8).unwrap(),
            [0x34, 0x12]
        );
        assert!(matches!(
            published.write_data(view, 1, CODE_VA, &[0xff]),
            Err(AccessFault::Terminal(_))
        ));
        assert_eq!(
            canonical
                .read::<2>(data_page * MEMORY_PAGE_SIZE + 8)
                .unwrap(),
            [0x34, 0x12]
        );
        assert_eq!(canonical.resident_page_count(), 2);
        assert_eq!(canonical.alias_count(), 5);
        published.detach().unwrap();
        assert_eq!(canonical.alias_count(), 2);

        // A later candidate aliases the same VM-lifetime canonical offset.  It
        // must observe the previous D write instead of re-importing the stale
        // software staging bytes into a new memfd.
        let second = prepare_user_windows(&canonical, &tables, view)
            .unwrap()
            .publish();
        assert_eq!(
            second.read_data::<2>(view, 1, DATA_VA + 8).unwrap(),
            [0x34, 0x12]
        );
        assert_eq!(canonical.resident_page_count(), 2);
        second.detach().unwrap();
        assert_eq!(canonical.alias_count(), 2);
    }

    #[test]
    fn projection_with_missing_canonical_page_never_imports_software() {
        let (tables, memory, view, _, _) = fixture();
        let canonical = CanonicalPageStore::new(memory.logical_len()).unwrap();
        assert!(prepare_kernel_windows(&canonical, &tables).is_err());
        assert!(prepare_user_windows(&canonical, &tables, view).is_err());
        assert_eq!(canonical.resident_page_count(), 0);
        assert_eq!(canonical.alias_count(), 0);
    }

    #[test]
    fn missing_or_kernel_view_cannot_create_user_windows() {
        let (tables, memory, _, _, _) = fixture();
        let canonical = bootstrap_canonical(&tables, &memory);
        assert!(prepare_user_windows(&canonical, &tables, u32::MAX).is_err());
        let mut kernel_tables = tables.clone();
        let kernel_view = kernel_tables
            .create_view(crate::core::memory_view::MemoryViewMetadata::kernel_boot())
            .unwrap();
        assert!(prepare_user_windows(&canonical, &kernel_tables, kernel_view).is_err());
    }
}
