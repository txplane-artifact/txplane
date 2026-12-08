//! Transaction-local dirty receipts. Capture is a memory transaction boundary,
//! never an extra check on successful USER loads/stores.
use super::*;
use txplane_abi::suite::stable_v1::ledger::DirtySetAuthorityRecordV1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ObjectDirtyReceipt {
    pub authority: DirtySetAuthorityRecordV1,
    view_id: u32,
    execution_epoch: u64,
    watch: u32,
    pages: Arc<[u32]>,
}

// Handles are opaque host evidence, not cleanup tokens. Never recycle them even
// after transaction abort/reclaim or a new VM instance in the same process.
fn fresh_dirty_handle() -> Result<u32, MemoryViewError> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(1);
    NEXT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .map_err(|_| MemoryViewError::ResourceExhausted)
}

impl MemoryViewTable {
    /// Called only by the trusted MEMORY transaction after staging the binding.
    /// Lower-level table bind is also used to construct kernel/import fixtures
    /// and must not invent an object identity for those callers.
    pub(crate) fn prepare_object_binding_watch(&mut self, va: u32, pages: u32, span: u32, perm: PagePermV1)
        -> Result<(), MemoryViewError> {
        if perm & PAGE_W != 0 && pages.checked_mul(MEMORY_PAGE_SIZE)
            .is_some_and(|len| self.is_object_projection_range(va, len)) {
            let base = self.span_window(span, 0, pages)?;
            self.prepare_created_object_watch(base, pages)?;
        }
        Ok(())
    }

    /// New object spans have no imported host identity. Give their pages a
    /// private watch identity before publishing a writable object binding.
    pub(super) fn prepare_created_object_watch(&mut self, base: u32, pages: u32)
        -> Result<(), MemoryViewError> {
        if (base..base + pages).all(|p| self.backend_object_handles.contains_key(&p)) {
            return Ok(());
        }
        if (base..base + pages).any(|p| self.backend_object_handles.contains_key(&p)) {
            return Err(MemoryViewError::MappingConflict);
        }
        let watch = (0..=u32::MAX).rev().find(|id| !self.object_write_watch.contains_key(id))
            .ok_or(MemoryViewError::ResourceExhausted)?;
        self.register_object_watch_pages(watch, base..base + pages)
    }

    /// The caller stages this on its private candidate. A failed later op,
    /// short response buffer or failed publication cannot consume live bits.
    pub(crate) fn capture_object_dirty(&mut self, view_id: u32, va: u32, pages: u32,
        object_id: u32, grant_id: u32, source_frame_id: u32) -> Result<u32, MemoryViewError> {
        use txplane_abi::suite::stable_v1::resource_budget::{GRANT_HISTORY_ROWS, FRAME_HISTORY_ROWS};
        let first = validate_page_range(va, pages)?;
        if object_id == u32::MAX || grant_id >= GRANT_HISTORY_ROWS || source_frame_id >= FRAME_HISTORY_ROWS
            || !pages.checked_mul(MEMORY_PAGE_SIZE).is_some_and(|len| self.is_object_projection_range(va, len)) {
            return Err(MemoryViewError::InvalidRequest);
        }
        let view = self.views.get(&view_id).ok_or(MemoryViewError::InvalidView)?;
        if !view.metadata.is_user_view() || view.metadata.execution_epoch == 0 {
            return Err(MemoryViewError::PermissionDenied);
        }
        let execution_epoch = view.metadata.execution_epoch;
        let mut watch = None;
        let mut binding_span = None;
        let mut selected = BTreeSet::new();
        for page in first..first + pages {
            if view.projection.get(&page).is_none_or(|p| p & (PAGE_U | PAGE_W) != PAGE_U | PAGE_W) {
                return Err(MemoryViewError::PermissionDenied);
            }
            let binding = self.global.get(&page).ok_or(MemoryViewError::NotMapped)?;
            let handle = *self.backend_object_handles.get(&binding.backend_page)
                .ok_or(MemoryViewError::PermissionDenied)?;
            if binding.perm & PAGE_W == 0 || binding.kernel_page.is_some() || binding.private_owner.is_some()
                || watch.is_some_and(|w| w != handle) || binding_span.is_some_and(|s| s != binding.span) {
                return Err(MemoryViewError::PermissionDenied);
            }
            watch = Some(handle);
            binding_span = Some(binding.span);
            selected.insert(binding.backend_page);
        }
        let watch = watch.ok_or(MemoryViewError::InvalidRequest)?;
        // A source may consume only this object's complete execution span.
        let span = self.spans.get(&binding_span.unwrap()).ok_or(MemoryViewError::InvalidSpan)?;
        if span.page_count != pages { return Err(MemoryViewError::InvalidRange); }
        if self.object_dirty_sources.get(&object_id).is_some_and(|w| *w != watch)
            || self.object_dirty_sources.iter().any(|(id, w)| *id != object_id && *w == watch) {
            return Err(MemoryViewError::PermissionDenied);
        }
        let dirty: Vec<u32> = match self.dirty_evidence_source {
            DirtyEvidenceSource::SoftwareCompatibility => self.object_write_watch.get(&watch)
                .ok_or(MemoryViewError::PermissionDenied)?.intersection(&selected).copied().collect(),
            DirtyEvidenceSource::RuntimeOnly => self.object_write_bitmaps.get(&watch)
                .ok_or(MemoryViewError::PermissionDenied)?.marked_pages().filter(|p| selected.contains(p)).collect(),
        };
        self.object_dirty_sources.insert(object_id, watch);
        if dirty.is_empty() { return Ok(0); }
        if self.object_dirty_receipts.len() >= txplane_abi::suite::stable_v1::ledger::DIRTY_SET_AUTHORITY_SNAPSHOT_CAPACITY {
            return Err(MemoryViewError::ResourceExhausted);
        }
        let handle = fresh_dirty_handle()?;
        self.invalidate_host_publication();
        self.access_revision = fresh_access_revision();
        self.object_write_cumulative.entry(watch).or_default().extend(dirty.iter().copied());
        match self.dirty_evidence_source {
            DirtyEvidenceSource::SoftwareCompatibility => {
                let live = self.object_write_watch.get_mut(&watch).unwrap();
                for p in &dirty { live.remove(p); }
            }
            DirtyEvidenceSource::RuntimeOnly => {
                let bitmap = self.object_write_bitmaps.get_mut(&watch).unwrap();
                // Clear only the selected span; cloned native aliases may share
                // a watch and must retain their independent unconsumed bits.
                for p in &dirty { bitmap.clear_page(*p)?; }
            }
        }
        self.object_dirty_receipts.insert(handle, ObjectDirtyReceipt {
            authority: DirtySetAuthorityRecordV1 { dirty_set_handle: handle, object_id, grant_id, source_frame_id },
            view_id, execution_epoch, watch, pages: dirty.into(),
        });
        Ok(handle)
    }

    pub(crate) fn dirty_set_receipt(&self, handle: u32) -> Option<&DirtySetAuthorityRecordV1> {
        self.object_dirty_receipts.get(&handle).map(|r| &r.authority)
    }
}

#[cfg(test)]
impl MemoryViewTable {
    /// Authority-query fixtures isolate wire/cache validation from physical
    /// capture. Production has no receipt insertion API other than capture.
    pub(crate) fn seed_dirty_receipts_for_test(&mut self, records: &[DirtySetAuthorityRecordV1]) {
        self.object_dirty_receipts.clear();
        for &authority in records {
            self.object_dirty_receipts.insert(authority.dirty_set_handle, ObjectDirtyReceipt {
                authority, view_id: 1, execution_epoch: 1, watch: 1, pages: Arc::from([]),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const VA: u32 = 0xc000;
    fn fixture(pages: u32, runtime: bool) -> (MemoryViewTable, u32, u32, u32) {
        let mut table = MemoryViewTable::new();
        table.configure_with_profile(MemoryBackendConfig {
            backend_page_count: 512, alloc_base_page: 1, alloc_limit_page: 512,
            user_arena_base: 0x4000, slot_span: 0x4000, max_slots: 2,
        }, AddressSpaceProfileV1 { version: AddressSpaceProfileV1::VERSION,
            user_arena_base: 0x4000, slot_span: 0x4000, object_arena_base: VA, kernel_base: 0x20c000 }).unwrap();
        let (span, _) = table.alloc_zero_span(pages).unwrap();
        let base = table.span_backend_page(span).unwrap().0;
        table.bind_global(VA, pages, span, 0, PAGE_R | PAGE_W).unwrap();
        table.prepare_object_binding_watch(VA, pages, span, PAGE_R | PAGE_W).unwrap();
        let user = table.create_slot_view(0).unwrap();
        table.set_view_perm(user, VA, pages, PAGE_U | PAGE_R | PAGE_W).unwrap();
        if runtime { table.require_runtime_write_evidence(); }
        let watch = table.backend_object_handles[&base];
        (table, user, base, watch)
    }
    fn write(table: &mut MemoryViewTable, view: u32, page: u32) {
        let permit = table.write_permit(view, page).unwrap();
        table.record_write_evidence(&permit, WriteIntent::Execution).unwrap();
    }
    #[test]
    fn multipage_capture_preserves_observe_and_same_value_interval_writes() {
        for runtime in [false, true] {
            for pages in [2, 16, 17, 256] {
                let (mut t, view, base, watch) = fixture(pages, runtime);
                assert_eq!(t.capture_object_dirty(view, VA, pages, 1, 0, 0), Ok(0));
                write(&mut t, view, base); write(&mut t, view, base + pages - 1);
                let first = t.capture_object_dirty(view, VA, pages, 1, 0, 0).unwrap();
                assert_ne!(first, 0);
                assert_eq!(t.object_dirty_receipts[&first].pages.as_ref(), &[base, base + pages - 1]);
                assert_eq!(t.batch_object_watch(&[watch]), Ok(vec![true]));
                assert_eq!(t.capture_object_dirty(view, VA, pages, 1, 0, 0), Ok(0));
                // Evidence follows successful stores, independent of byte equality.
                write(&mut t, view, base);
                let second = t.capture_object_dirty(view, VA, pages, 1, 1, 2).unwrap();
                assert_ne!(first, second);
                assert_eq!(t.dirty_set_receipt(second).unwrap().source_frame_id, 2);
                assert_eq!(t.object_watch_dirty_page_snapshot(watch), Some(vec![base, base + pages - 1]));
                t.reclaim_all();
                assert!(t.dirty_set_receipt(first).is_none());
                assert!(t.dirty_set_receipt(second).is_none());
                let (mut fresh, new_view, new_base, _) = fixture(pages, runtime);
                write(&mut fresh, new_view, new_base);
                let new = fresh.capture_object_dirty(new_view, VA, pages, 1, 0, 0).unwrap();
                assert_ne!(new, first); assert_ne!(new, second);
                assert!(fresh.dirty_set_receipt(first).is_none());
            }
        }
    }
    #[test]
    fn capture_rejects_wrong_binding_source_and_permissions_without_consuming_evidence() {
        for runtime in [false, true] {
            let (mut t, view, base, _) = fixture(2, runtime);
            write(&mut t, view, base);
            for (v, va, pages, grant, frame) in [(0, VA, 2, 0, 0), (view, VA, 1, 0, 0),
                (view, VA + 1, 2, 0, 0), (view, VA, 2, 256, 0), (view, VA, 2, 0, u32::MAX)] {
                assert!(t.capture_object_dirty(v, va, pages, 1, grant, frame).is_err());
            }
            t.set_view_perm(view, VA, 2, PAGE_U | PAGE_R).unwrap();
            assert!(t.capture_object_dirty(view, VA, 2, 1, 0, 0).is_err());
            t.set_view_perm(view, VA, 2, PAGE_U | PAGE_R | PAGE_W).unwrap();
            assert_ne!(t.capture_object_dirty(view, VA, 2, 1, 0, 0).unwrap(), 0);
            write(&mut t, view, base);
            assert!(t.capture_object_dirty(view, VA, 2, 2, 0, 0).is_err());
            assert_ne!(t.capture_object_dirty(view, VA, 2, 1, 0, 0).unwrap(), 0);
        }
    }
    #[test]
    fn discarded_capture_candidate_keeps_live_bits_and_never_publishes_handles() {
        for runtime in [false, true] {
            let (mut t, view, base, _) = fixture(2, runtime);
            write(&mut t, view, base);
            let mut candidate = t.clone();
            let dead = candidate.capture_object_dirty(view, VA, 2, 1, 0, 0).unwrap();
            drop(candidate);
            assert!(t.dirty_set_receipt(dead).is_none());
            let live = t.capture_object_dirty(view, VA, 2, 1, 0, 0).unwrap();
            assert_ne!(live, 0); assert_ne!(live, dead);
            assert!(t.dirty_set_receipt(dead).is_none());
        }
    }
    #[test]
    fn dirty_receipts_255_256_257_and_reclaim_are_bounded() {
        for runtime in [false, true] {
            let (mut t, view, base, watch) = fixture(2, runtime);
            for index in 0..256 {
                write(&mut t, view, base + index % 2);
                let handle = t.capture_object_dirty(view, VA, 2, 1, 0, 0).unwrap();
                assert_ne!(handle, 0);
                assert_eq!(t.object_dirty_receipts.len(), index as usize + 1);
            }
            write(&mut t, view, base);
            assert_eq!(t.capture_object_dirty(view, VA, 2, 1, 0, 0), Err(MemoryViewError::ResourceExhausted));
            assert_eq!(t.object_dirty_receipts.len(), 256);
            assert_eq!(t.batch_object_watch(&[watch]), Ok(vec![true]));
            t.reclaim_all();
            assert!(t.object_dirty_receipts.is_empty());
            assert!(t.object_write_cumulative.is_empty());
        }
    }
}
