use super::super::metadata_diagnostics as d;
use super::*;
impl Clone for MemoryViewTable {
    fn clone(&self) -> Self {
        Self {
            object_plans: d::clone_field("object_plans", &self.object_plans, 0, false),
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            host_publication: self.host_publication.clone(),

            access_revision: self.access_revision.clone(),

            initial_staging: self.initial_staging.clone(),

            config: self.config.clone(),

            retired_backing_reuse_policy: self.retired_backing_reuse_policy.clone(),

            address_profile: self.address_profile.clone(),

            spans: d::clone_field("spans", &self.spans, self.spans.len(), true),
            #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
            host_resident_pages: d::clone_field(
                "host_resident_pages",
                &self.host_resident_pages,
                usize::from(self.host_resident_pages.get().is_some()),
                false,
            ),

            backend_kernel_pages: d::clone_field(
                "backend_kernel_pages",
                &self.backend_kernel_pages,
                self.backend_kernel_pages.len(),
                false,
            ),

            sealed_kernel_mappings: d::clone_field(
                "sealed_kernel_mappings",
                &self.sealed_kernel_mappings,
                self.sealed_kernel_mappings.len(),
                false,
            ),

            backend_private_owners: d::clone_field(
                "backend_private_owners",
                &self.backend_private_owners,
                self.backend_private_owners.len(),
                true,
            ),

            runtime_dirty_pages: d::clone_field(
                "runtime_dirty_pages",
                &self.runtime_dirty_pages,
                self.runtime_dirty_pages.len(),
                true,
            ),

            runtime_dirty_bitmaps: d::clone_field(
                "runtime_dirty_bitmaps",
                &self.runtime_dirty_bitmaps,
                self.runtime_dirty_bitmaps.len(),
                true,
            ),

            dirty_evidence_source: self.dirty_evidence_source.clone(),
            #[cfg(all(
                test,
                feature = "host-mmu",
                target_os = "linux",
                target_arch = "x86_64"
            ))]
            write_evidence_failure: self.write_evidence_failure.clone(),

            object_write_watch: d::clone_field(
                "object_write_watch",
                &self.object_write_watch,
                self.object_write_watch.len(),
                true,
            ),

            object_write_bitmaps: d::clone_field(
                "object_write_bitmaps",
                &self.object_write_bitmaps,
                self.object_write_bitmaps.len(),
                true,
            ),

            object_write_cumulative: d::clone_field(
                "object_write_cumulative",
                &self.object_write_cumulative,
                self.object_write_cumulative.len(),
                true,
            ),

            object_dirty_receipts: d::clone_field(
                "object_dirty_receipts",
                &self.object_dirty_receipts,
                self.object_dirty_receipts.len(),
                true,
            ),

            object_dirty_sources: d::clone_field(
                "object_dirty_sources",
                &self.object_dirty_sources,
                self.object_dirty_sources.len(),
                true,
            ),

            object_import_spans: d::clone_field(
                "object_import_spans",
                &self.object_import_spans,
                self.object_import_spans.len(),
                true,
            ),

            backend_object_handles: d::clone_field(
                "backend_object_handles",
                &self.backend_object_handles,
                self.backend_object_handles.len(),
                true,
            ),

            free_extents: d::clone_field(
                "free_extents",
                &self.free_extents,
                self.free_extents.len(),
                true,
            ),

            allocator_owned_spans: d::clone_field(
                "allocator_owned_spans",
                &self.allocator_owned_spans,
                self.allocator_owned_spans.len(),
                true,
            ),
            #[cfg(feature = "workload-measurement")]
            observed_allocator_pages: self.observed_allocator_pages.clone(),
            #[cfg(feature = "workload-measurement")]
            observed_peak_allocator_pages: self.observed_peak_allocator_pages.clone(),

            slot_backings: d::clone_field(
                "slot_backings",
                &self.slot_backings,
                self.slot_backings.len(),
                true,
            ),
            #[cfg(feature = "e07-lifetime-retain")]
            lifetime_history: d::clone_field(
                "lifetime_history",
                &self.lifetime_history,
                self.lifetime_history.len(),
                true,
            ),

            slot_backing_ids: d::clone_field(
                "slot_backing_ids",
                &self.slot_backing_ids,
                self.slot_backing_ids.len(),
                true,
            ),

            next_span: self.next_span.clone(),

            next_alloc_page: self.next_alloc_page.clone(),

            global: d::clone_field("global", &self.global, self.global.len(), true),

            views: d::clone_field("views", &self.views, self.views.len(), true),

            next_view_id: self.next_view_id.clone(),

            next_execution_epoch: self.next_execution_epoch.clone(),

            next_backing_id: self.next_backing_id.clone(),

            next_retire_ordinal: self.next_retire_ordinal.clone(),

            next_cleanup_token: self.next_cleanup_token.clone(),

            retire_watermark: self.retire_watermark.clone(),

            evict_watermark: self.evict_watermark.clone(),

            retired_resident_bytes: self.retired_resident_bytes.clone(),

            logical_dirty_page_count: d::clone_field(
                "logical_dirty_page_count",
                &self.logical_dirty_page_count,
                self.logical_dirty_page_count.len(),
                true,
            ),
        }
    }
}
impl MemoryViewTable {
    pub(crate) fn diagnostic_drop_fields(&mut self) {
        d::count("m1_prepared_table_drops", 1);

        {
            let n = 0;
            d::drop_field("object_plans", &mut self.object_plans, n);
        }

        #[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
        {
            let n = usize::from(self.host_resident_pages.get().is_some());
            d::drop_field("host_resident_pages", &mut self.host_resident_pages, n);
        }

        {
            let n = self.spans.len();
            d::drop_field("spans", &mut self.spans, n);
        }

        {
            let n = self.backend_kernel_pages.len();
            d::drop_field("backend_kernel_pages", &mut self.backend_kernel_pages, n);
        }

        {
            let n = self.sealed_kernel_mappings.len();
            d::drop_field(
                "sealed_kernel_mappings",
                &mut self.sealed_kernel_mappings,
                n,
            );
        }

        {
            let n = self.backend_private_owners.len();
            d::drop_field(
                "backend_private_owners",
                &mut self.backend_private_owners,
                n,
            );
        }

        {
            let n = self.runtime_dirty_pages.len();
            d::drop_field("runtime_dirty_pages", &mut self.runtime_dirty_pages, n);
        }

        {
            let n = self.runtime_dirty_bitmaps.len();
            d::drop_field("runtime_dirty_bitmaps", &mut self.runtime_dirty_bitmaps, n);
        }

        {
            let n = self.object_write_watch.len();
            d::drop_field("object_write_watch", &mut self.object_write_watch, n);
        }

        {
            let n = self.object_write_bitmaps.len();
            d::drop_field("object_write_bitmaps", &mut self.object_write_bitmaps, n);
        }

        {
            let n = self.object_write_cumulative.len();
            d::drop_field("object_write_cumulative", &mut self.object_write_cumulative, n);
        }

        {
            let n = self.object_dirty_receipts.len();
            d::drop_field("object_dirty_receipts", &mut self.object_dirty_receipts, n);
        }

        {
            let n = self.object_dirty_sources.len();
            d::drop_field("object_dirty_sources", &mut self.object_dirty_sources, n);
        }

        {
            let n = self.object_import_spans.len();
            d::drop_field("object_import_spans", &mut self.object_import_spans, n);
        }

        {
            let n = self.backend_object_handles.len();
            d::drop_field(
                "backend_object_handles",
                &mut self.backend_object_handles,
                n,
            );
        }

        {
            let n = self.free_extents.len();
            d::drop_field("free_extents", &mut self.free_extents, n);
        }

        {
            let n = self.allocator_owned_spans.len();
            d::drop_field("allocator_owned_spans", &mut self.allocator_owned_spans, n);
        }

        {
            let n = self.slot_backings.len();
            d::drop_field("slot_backings", &mut self.slot_backings, n);
        }
        #[cfg(feature = "e07-lifetime-retain")]
        {
            let n = self.lifetime_history.len();
            d::drop_field("lifetime_history", &mut self.lifetime_history, n);
        }

        {
            let n = self.slot_backing_ids.len();
            d::drop_field("slot_backing_ids", &mut self.slot_backing_ids, n);
        }

        {
            let n = self.global.len();
            d::drop_field("global", &mut self.global, n);
        }

        {
            let n = self.views.len();
            d::drop_field("views", &mut self.views, n);
        }

        {
            let n = self.logical_dirty_page_count.len();
            d::drop_field(
                "logical_dirty_page_count",
                &mut self.logical_dirty_page_count,
                n,
            );
        }
    }
}
impl MemoryViewTable {
    pub(crate) fn diagnostic_extend_global(
        global: &mut BTreeMap<u32, GlobalBinding>,
        bindings: &BTreeMap<u32, GlobalBinding>,
    ) {
        if !d::enabled() {
            global.extend(bindings.clone());
            return;
        }
        let mut shadow = d::measure("observer.extend_snapshot", global.len(), 0, || {
            global.clone()
        });
        d::measure("m1.restore_borrowed_extend", bindings.len(), 0, || {
            shadow.extend(bindings.iter().map(|(k, v)| (*k, *v)))
        });
        let copied = d::measure("m1.restore_clone.extend_map", bindings.len(), 0, || {
            bindings.clone()
        });
        d::measure(
            "m1.restore_owned_extend_inclusive",
            bindings.len(),
            0,
            || global.extend(copied),
        );
        assert_eq!(&shadow, global);
        d::count("m1_extend_identity_checks", 1);
        d::measure("observer.extend_snapshot_drop", shadow.len(), 0, || {
            drop(shadow)
        });
    }
    pub(crate) fn diagnostic_owner_scan(
        &self,
        owner_slot: u32,
        memory: &GuestMemory,
        dirty: bool,
        label: &str,
    ) -> Vec<u32> {
        if !d::enabled() {
            return self
                .backend_private_owners
                .iter()
                .filter_map(|(p, o)| {
                    (self.owner_slot_for_backing(o.backing_id) == Some(owner_slot)
                        && (!dirty || self.diagnostic_page_dirty(*p, o, memory)))
                    .then_some(*p)
                })
                .collect();
        }
        let prefix = format!("m2.{label}");
        let entries = self.backend_private_owners.len();
        let original = d::measure(
            &format!("{prefix}.original"),
            self.backend_private_owners.len(),
            0,
            || {
                self.backend_private_owners
                    .iter()
                    .filter_map(|(page, owner)| {
                        let slot = self.owner_slot_for_backing(owner.backing_id);
                        (slot == Some(owner_slot)
                            && (!dirty || self.diagnostic_page_dirty(*page, owner, memory)))
                        .then_some(*page)
                    })
                    .collect::<Vec<_>>()
            },
        );
        let reverse_steps = d::measure(
            &format!("observer.{prefix}.count_visits"),
            entries,
            0,
            || {
                let mut steps = 0usize;
                for owner in self.backend_private_owners.values() {
                    for id in self.slot_backing_ids.values() {
                        steps += 1;
                        if *id == owner.backing_id {
                            break;
                        }
                    }
                }
                steps
            },
        );
        d::count(&format!("{prefix}_owner_visits"), entries as u64);
        d::count(
            &format!("{prefix}_reverse_slot_visits"),
            reverse_steps as u64,
        );
        d::count(&format!("{prefix}_selected_pages"), original.len() as u64);
        // The once-per-owner resolution preserves first-slot semantics even in malformed duplicate-id fixtures.
        let target = d::measure(&format!("{prefix}.identity"), 1, 0, || {
            self.slot_backing_ids
                .get(&owner_slot)
                .copied()
                .filter(|id| self.owner_slot_for_backing(*id) == Some(owner_slot))
        });
        let direct = d::measure(&format!("{prefix}.direct"), entries, 0, || {
            self.backend_private_owners
                .iter()
                .filter_map(|(page, owner)| {
                    (Some(owner.backing_id) == target
                        && (!dirty || self.diagnostic_page_dirty(*page, owner, memory)))
                    .then_some(*page)
                })
                .collect::<Vec<_>>()
        });
        assert_eq!(original, direct);
        d::count(&format!("{prefix}_direct_checks"), 1);
        let backing = self.slot_backings.get(&owner_slot);
        let local_count = backing.map_or(0, |b| b.private_page_members.len());
        let local = d::measure(&format!("{prefix}.local"), local_count, 0, || {
            backing
                .into_iter()
                .flat_map(|b| b.private_page_members.iter())
                .filter_map(|(page, member)| {
                    self.backend_private_owners
                        .get(page)
                        .filter(|owner| {
                            Some(owner.backing_id) == target
                                && owner.member_index.0 == *member
                                && (!dirty || self.diagnostic_page_dirty(*page, owner, memory))
                        })
                        .map(|_| *page)
                })
                .collect::<Vec<_>>()
        });
        // A dynamic completeness proof is real maintenance, not free index reuse.
        let applicable = d::measure(
            &format!("{prefix}.coverage_proof"),
            entries + local_count,
            0,
            || {
                let all_owned = self
                    .backend_private_owners
                    .iter()
                    .filter_map(|(p, o)| {
                        (self.owner_slot_for_backing(o.backing_id) == Some(owner_slot))
                            .then_some(*p)
                    })
                    .collect::<Vec<_>>();
                let indexed = backing
                    .into_iter()
                    .flat_map(|b| b.private_page_members.iter())
                    .filter_map(|(p, m)| {
                        self.backend_private_owners
                            .get(p)
                            .filter(|o| Some(o.backing_id) == target && o.member_index.0 == *m)
                            .map(|_| *p)
                    })
                    .collect::<Vec<_>>();
                all_owned == indexed
            },
        );
        if applicable {
            assert_eq!(original, local);
        }
        d::count(&format!("{prefix}_local_applicable"), u64::from(applicable));
        d::count(
            &format!("{prefix}_local_inapplicable"),
            u64::from(!applicable),
        );
        d::count(&format!("{prefix}_local_visits"), local_count as u64);
        d::measure(
            &format!("observer.{prefix}.results_drop"),
            direct.len() + local.len(),
            0,
            || drop((direct, local)),
        );
        original
    }
    fn diagnostic_page_dirty(
        &self,
        page: u32,
        owner: &PrivatePageOwner,
        memory: &GuestMemory,
    ) -> bool {
        match self.dirty_evidence_source {
            DirtyEvidenceSource::SoftwareCompatibility => memory.is_page_dirty(page),
            DirtyEvidenceSource::RuntimeOnly => self
                .runtime_dirty_bitmaps
                .get(&(owner.backing_id, owner.member_index))
                .is_some_and(|pages| pages.contains(page)),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_and_absent_owner_scans_match() {
        let s = d::Session::counts();
        let t = MemoryViewTable::new();
        let m = GuestMemory::new_sparse(8192);
        assert!(t.diagnostic_owner_scan(0, &m, true, "freeze").is_empty());
        assert!(t.diagnostic_owner_scan(3, &m, false, "reset").is_empty());
        let report = s.finish();
        assert_eq!(report["totals"]["m2.freeze_local_applicable"], 1);
    }
}
#[cfg(test)]
mod safety_tests {
    use super::*;
    fn fixture() -> (MemoryViewTable, GuestMemory, u32, u32) {
        let mut t = MemoryViewTable::new();
        t.configure(MemoryBackendConfig {
            backend_page_count: 64,
            alloc_base_page: 8,
            alloc_limit_page: 64,
            user_arena_base: 0x4000,
            slot_span: 0x4000,
            max_slots: 2,
        });
        let v = t.create_slot_view(0).unwrap();
        let (span, _) = t.alloc_zero_span(3).unwrap();
        t.bind_global(0x4000, 3, span, 0, PAGE_R | PAGE_W).unwrap();
        t.set_view_perm(v, 0x4000, 3, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        t.publish_cold_backing(0, 7, v).unwrap();
        let p = t.span_backend_page(span).unwrap().0;
        (t, GuestMemory::new_sparse(64 * 4096), v, p)
    }
    #[test]
    fn indexed_scan_proves_coverage_and_preserves_foreign_history() {
        let (mut t, mut m, _, p) = fixture();
        m.write_bytes(p * 4096, &[8]).unwrap();
        m.write_bytes((p + 2) * 4096, &[9]).unwrap();
        t.backend_private_owners.insert(
            60,
            PrivatePageOwner {
                backing_id: BackingId(999),
                member_index: MemberIndex(0),
            },
        );
        m.write_bytes(60 * 4096, &[5]).unwrap();
        let s = d::Session::counts();
        assert_eq!(
            t.diagnostic_owner_scan(0, &m, true, "freeze"),
            vec![p, p + 2]
        );
        t.reset_dirty_for_owner(0, &mut m);
        assert!(!m.is_page_dirty(p) && m.is_page_dirty(60));
        let r = s.finish();
        assert_eq!(r["totals"]["m2.freeze_local_applicable"], 1);
        assert_eq!(r["totals"]["m2.reset_local_applicable"], 1);
    }
    #[test]
    fn missing_directory_is_inapplicable_and_original_result_survives() {
        let (mut t, mut m, _, p) = fixture();
        m.write_bytes(p * 4096, &[8]).unwrap();
        t.slot_backings
            .get_mut(&0)
            .unwrap()
            .private_page_members
            .remove(&p);
        let s = d::Session::counts();
        assert_eq!(t.diagnostic_owner_scan(0, &m, true, "freeze"), vec![p]);
        let r = s.finish();
        assert_eq!(r["totals"]["m2.freeze_local_inapplicable"], 1);
    }
    #[test]
    fn clone_isolated_and_borrowed_extend_matches_owned() {
        let (t, _, _, _) = fixture();
        let s = d::Session::counts();
        let mut cloned = {
            let _scope = d::Scope::enter("txn_clone");
            t.clone()
        };
        assert_eq!(format!("{t:?}"), format!("{cloned:?}"));
        cloned.global.clear();
        assert!(!t.global.is_empty());
        MemoryViewTable::diagnostic_extend_global(&mut cloned.global, &t.global);
        assert_eq!(cloned.global, t.global);
        cloned.diagnostic_drop_fields();
        assert!(!t.global.is_empty());
        let _ = s.finish();
    }
    #[test]
    fn runtime_dirty_source_and_duplicate_id_first_slot_semantics() {
        let (mut t, mut m, v, p) = fixture();
        m.write_bytes(p * 4096, &[1]).unwrap();
        t.require_runtime_write_evidence();
        let s = d::Session::counts();
        assert!(t.diagnostic_owner_scan(0, &m, true, "freeze").is_empty());
        let permit = t.write_permit(v, p).unwrap();
        t.record_write_evidence(&permit, WriteIntent::Execution)
            .unwrap();
        assert_eq!(t.diagnostic_owner_scan(0, &m, true, "freeze"), vec![p]);
        let id = t.slot_backing_ids[&0];
        t.slot_backing_ids.insert(1, id);
        assert!(t.diagnostic_owner_scan(1, &m, true, "freeze").is_empty());
        let _ = s.finish();
    }
}
