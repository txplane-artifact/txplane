//! G7 USER-instance mappings derived from one validated canonical View.
//!
//! These tables own execution mappings and local write evidence, never allocator,
//! backing-store lease, Grant, history or ledger authority. Physical page owners
//! stay in the transaction arena and are loaned exclusively by the coordinator.

use super::*;
use crate::core::call_gate::ValidatedUserContext;
use txplane_abi::suite::stable_v1::entry::KernelEntryConfigV1;
use txplane_abi::suite::stable_v1::trap::TrapRecordV1;

#[derive(Debug)]
pub(crate) struct UserExecutionBinding {
    view: u32,
    metadata: MemoryViewMetadata,
    source_revision: u64,
    local_revision: u64,
}

impl UserExecutionBinding {
    pub(crate) fn view(&self) -> u32 {
        self.view
    }
    pub(crate) fn metadata(&self) -> MemoryViewMetadata {
        self.metadata
    }
}

impl MemoryViewTable {
    fn has_user_execution_writes(&self) -> bool {
        self.runtime_dirty_pages
            .values()
            .chain(self.object_write_watch.values())
            .any(|pages| !pages.is_empty())
            || self
                .runtime_dirty_bitmaps
                .values()
                .chain(self.object_write_bitmaps.values())
                .any(|bitmap| !bitmap.is_empty())
    }

    /// A Host executor may borrow existing native windows only when its USER
    /// map is identical and its service map is a subset of the live owner.
    #[cfg(feature = "host-mmu")]
    pub(crate) fn validate_user_execution_projection(
        &self,
        canonical: &Self,
        view: u32,
    ) -> Result<(), MemoryViewError> {
        if self.dirty_evidence_source != DirtyEvidenceSource::RuntimeOnly
            || canonical.dirty_evidence_source != DirtyEvidenceSource::RuntimeOnly
            || self.executable_user_view_ids() != vec![view]
            || self.resolve_view(view) != canonical.resolve_view(view)
            || self.resolved_user_pages(view)? != canonical.resolved_user_pages(view)?
            || self
                .global
                .iter()
                .any(|(page, binding)| canonical.global.get(page) != Some(binding))
        {
            return Err(MemoryViewError::PermissionDenied);
        }
        let original = canonical.resolved_kernel_pages()?;
        if self
            .resolved_kernel_pages()?
            .iter()
            .any(|page| !original.contains(page))
        {
            return Err(MemoryViewError::PermissionDenied);
        }
        Ok(())
    }

    pub(crate) fn clear_user_execution(&mut self) -> Result<(), MemoryViewError> {
        if self.has_user_execution_writes() {
            return Err(MemoryViewError::PermissionDenied);
        }
        self.reclaim_all();
        self.slot_backing_ids.clear();
        self.logical_dirty_page_count.clear();
        Ok(())
    }

    /// Refresh only the selected USER View and the entry/control/stack mappings
    /// needed by the unchanged CallGate. An unchanged binding reuses its table.
    pub(crate) fn bind_user_execution(
        &mut self,
        canonical: &Self,
        context: &ValidatedUserContext,
        entry: KernelEntryConfigV1,
        previous: Option<UserExecutionBinding>,
    ) -> Result<UserExecutionBinding, MemoryViewError> {
        let view = context.record().target_memory_view;
        let metadata = context.metadata();
        let source_revision = context.source_revision();
        if canonical.access_revision != source_revision
            || canonical.resolve_view(view) != Some(metadata)
            || canonical.active_backing_owner(view)? != metadata.owner_slot
            || self.has_user_execution_writes()
        {
            return Err(MemoryViewError::PermissionDenied);
        }
        if let Some(binding) = previous {
            if binding.view == view
                && binding.metadata == metadata
                && binding.source_revision == source_revision
                && binding.local_revision == self.access_revision
            {
                #[cfg(all(
                    feature = "e07-execution",
                    any(feature = "e07-probe-count", feature = "e07-probe-trace")
                ))]
                crate::e07_execution_probe::add("mapping.reused_bindings", 1);
                return Ok(binding);
            }
        }

        // Prepare the necessary service pages before replacing the old mapping.
        let ranges = [
            (entry.entry_pc, 4),
            (
                entry
                    .stack_top
                    .checked_sub(4)
                    .ok_or(MemoryViewError::InvalidRange)?,
                4,
            ),
            (entry.control_page_va, TrapRecordV1::BYTE_LEN as u32),
            (
                KernelEntryConfigV1::stamp_address(entry.control_page_va),
                KernelEntryConfigV1::BYTE_LEN as u32,
            ),
        ];
        let mut service_pages = BTreeMap::new();
        for (address, length) in ranges {
            let end = address
                .checked_add(length - 1)
                .ok_or(MemoryViewError::InvalidRange)?;
            for page in address / MEMORY_PAGE_SIZE..=end / MEMORY_PAGE_SIZE {
                let binding = *canonical
                    .global
                    .get(&page)
                    .ok_or(MemoryViewError::NotMapped)?;
                if binding.kernel_page.is_none() {
                    return Err(MemoryViewError::PermissionDenied);
                }
                service_pages.insert(page, binding);
            }
        }
        let source = canonical
            .views
            .get(&view)
            .ok_or(MemoryViewError::InvalidView)?;
        let backing = canonical
            .slot_backings
            .get(&metadata.owner_slot)
            .ok_or(MemoryViewError::NotMapped)?;
        let backing_id = *canonical
            .slot_backing_ids
            .get(&metadata.owner_slot)
            .ok_or(MemoryViewError::NotMapped)?;

        self.reclaim_all();
        self.slot_backing_ids.clear();
        self.logical_dirty_page_count.clear();
        self.config = canonical.config;
        self.address_profile = canonical.address_profile;
        self.global = service_pages;
        self.dirty_evidence_source = canonical.dirty_evidence_source;
        self.views.insert(view, source.clone());
        self.slot_backing_ids
            .insert(metadata.owner_slot, backing_id);
        let mut private_page_members = BTreeMap::new();
        for page in source.projection.keys() {
            let binding = *canonical
                .global
                .get(page)
                .ok_or(MemoryViewError::NotMapped)?;
            self.global.insert(*page, binding);
            if let Some(owner) = canonical.backend_private_owners.get(&binding.backend_page) {
                if owner.backing_id != backing_id {
                    return Err(MemoryViewError::PermissionDenied);
                }
                self.backend_private_owners
                    .insert(binding.backend_page, *owner);
                private_page_members.insert(binding.backend_page, owner.member_index.0);
            }
            if let Some(handle) = canonical.backend_object_handles.get(&binding.backend_page) {
                if !canonical.object_write_watch.contains_key(handle) {
                    return Err(MemoryViewError::PermissionDenied);
                }
                self.backend_object_handles
                    .insert(binding.backend_page, *handle);
                self.object_write_watch.entry(*handle).or_default();
            }
        }
        #[cfg(all(
            feature = "e07-execution",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        {
            crate::e07_execution_probe::add("mapping.refreshed_bindings", 1);
            crate::e07_execution_probe::add(
                "mapping.projected_pages",
                source.projection.len() as u64,
            );
            crate::e07_execution_probe::add(
                "mapping.private_pages",
                private_page_members.len() as u64,
            );
            crate::e07_execution_probe::add(
                "mapping.object_pages",
                self.backend_object_handles.len() as u64,
            );
            crate::e07_execution_probe::peak("selected_private_pages", private_page_members.len());
            crate::e07_execution_probe::peak(
                "selected_object_pages",
                self.backend_object_handles.len(),
            );
        }
        self.slot_backings.insert(
            metadata.owner_slot,
            SlotBacking {
                domain_image_handle: backing.domain_image_handle,
                domain_load_key: backing.domain_load_key,
                residency: BackingResidency::Active,
                active_view_id: Some(view),
                execution_epoch: backing.execution_epoch,
                retire_ordinal: None,
                private_spans: Vec::new(),
                frozen_dirty_pages_by_member: Vec::new(),
                member_count: backing.member_count,
                private_page_members,
                slot_bindings: BTreeMap::new(),
                slot_projection: BTreeMap::new(),
                canonical_page_order: Vec::new(),
                canonical_member_of_page: Vec::new(),
                store_backing_id: None,
                store_lease: None,
            },
        );
        if self.dirty_evidence_source == DirtyEvidenceSource::RuntimeOnly {
            self.prepare_runtime_dirty_bitmaps(metadata.owner_slot)?;
            let mut object_pages: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
            for (page, handle) in &self.backend_object_handles {
                object_pages.entry(*handle).or_default().push(*page);
            }
            for (handle, pages) in object_pages {
                self.object_write_bitmaps
                    .insert(handle, PreboundDirtyBitmap::new(pages));
            }
        }
        Ok(UserExecutionBinding {
            view,
            metadata,
            source_revision,
            local_revision: self.access_revision,
        })
    }

    /// Transfer actual writes back before the common Kernel can run. Validate
    /// every permit before publishing evidence; never silently lose an epoch.
    pub(crate) fn absorb_user_execution_writes(
        &mut self,
        execution: &mut Self,
        binding: &UserExecutionBinding,
    ) -> Result<(), MemoryViewError> {
        if self.access_revision != binding.source_revision
            || execution.access_revision != binding.local_revision
            || self.resolve_view(binding.view) != Some(binding.metadata)
            || execution.resolve_view(binding.view) != Some(binding.metadata)
        {
            return Err(MemoryViewError::PermissionDenied);
        }
        if self.dirty_evidence_source != execution.dirty_evidence_source {
            return Err(MemoryViewError::PermissionDenied);
        }
        let pages: BTreeSet<u32> = execution
            .runtime_dirty_pages
            .values()
            .chain(execution.object_write_watch.values())
            .flatten()
            .copied()
            .chain(
                execution
                    .runtime_dirty_bitmaps
                    .values()
                    .chain(execution.object_write_bitmaps.values())
                    .flat_map(|bitmap| bitmap.marked_pages()),
            )
            .collect();
        let mut permits = Vec::new();
        for page in pages {
            let expected = execution.write_permit(binding.view, page)?;
            if self.write_permit(binding.view, page)? != expected {
                return Err(MemoryViewError::PermissionDenied);
            }
            permits.push(expected);
        }
        for permit in permits {
            self.record_validated_write_evidence(&permit)?;
        }
        for pages in execution
            .runtime_dirty_pages
            .values_mut()
            .chain(execution.object_write_watch.values_mut())
        {
            pages.clear();
        }
        for bitmap in execution
            .runtime_dirty_bitmaps
            .values_mut()
            .chain(execution.object_write_bitmaps.values_mut())
        {
            bitmap.clear();
        }
        Ok(())
    }
}
