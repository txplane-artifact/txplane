//! Derived object/backing and per-view plans. Only MemoryView publication can
//! invalidate/mint these facts; none of these types grants authority to USER.
// Transport metadata is retained only for optional transport/Host consumers;
// Ordinary software builds validate authority/context directly and carry no
// derived directories in the interpreter's inline VM state.
#![cfg_attr(
    not(any(
        feature = "e06-transport",
        feature = "e07-transport",
        feature = "host-mmu"
    )),
    allow(dead_code)
)]
use super::*;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ObjectIdentity {
    Imported(u32),
    // Synthetic/unregistered ranges retain their non-reused PageSpan identity.
    Span(u32),
}

#[derive(Debug)]
pub(crate) struct ObjectBackingPlan {
    pub object: ObjectIdentity,
    pub generation: u64,
    pub backend_pages: BTreeSet<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PreparedObjectPage {
    pub guest_page: u32,
    pub backend_page: u32,
    pub perm: PagePermV1,
}

#[derive(Debug)]
pub(crate) struct ViewObjectPlan {
    pub view: u32,
    pub generation: u64,
    pub backing: Arc<ObjectBackingPlan>,
    pub pages: Vec<PreparedObjectPage>,
}

/// Private construction plus membership in the table's current publication
/// prevents reusing a stale prepared list after unbind, revoke or page reuse.
#[derive(Debug)]
pub(crate) struct PreparedObjectPageList {
    pub view: u32,
    pub generation: u64,
    pub objects: Vec<Arc<ViewObjectPlan>>,
    // Host alias construction consumes the paired guest/backend pages instead.
    #[cfg_attr(
        all(
            feature = "host-mmu",
            not(any(test, feature = "e06-transport", feature = "e07-transport"))
        ),
        allow(dead_code)
    )]
    pub ranges: Vec<(u32, u32)>,
}

/// Host alias preparation facts. Host addresses/leases remain owned by the
/// actual D/F windows; this cache only binds their logical input generations.
#[cfg(feature = "host-mmu")]
#[derive(Debug)]
pub(crate) struct HostObjectAliasPlan {
    pub pages: Vec<ResolvedUserPage>,
    pub objects: Arc<PreparedObjectPageList>,
}

#[derive(Debug, Clone, Default)]
#[cfg(any(
    feature = "host-mmu",
    feature = "e06-transport",
    feature = "e07-transport"
))]
pub(super) struct ObjectPlans {
    backing: Arc<BTreeMap<ObjectIdentity, Arc<ObjectBackingPlan>>>,
    views: Arc<BTreeMap<(u32, ObjectIdentity), Arc<ViewObjectPlan>>>,
    prepared: Arc<BTreeMap<u32, Arc<PreparedObjectPageList>>>,
    indices: Arc<BTreeMap<u32, Arc<BTreeMap<ObjectIdentity, BTreeSet<u32>>>>>,
    authority: Arc<BTreeSet<u32>>,
    context_boundaries: Arc<BTreeMap<u32, (u32, u32)>>,
    #[cfg(feature = "host-mmu")]
    host: Arc<BTreeMap<u32, Arc<HostObjectAliasPlan>>>,
    #[cfg(feature = "host-mmu")]
    private_pages: Arc<BTreeMap<u32, Arc<Vec<ResolvedUserPage>>>>,
}

#[inline]
fn observe(name: &'static str, n: u64) {
    #[cfg(feature = "mmu-flow-profile")]
    {
        use super::mmu_flow_profile::{Counter, increment_by};
        let counter = match name {
            "plan_projection_pages_scanned" => Some(Counter::PlanProjectionPagesScanned),
            "plan_pages_translated" => Some(Counter::PlanPagesTranslated),
            "prepared_list_hits" => Some(Counter::PreparedListHits),
            "prepared_list_rebuilds" => Some(Counter::PreparedListRebuilds),
            "object_backing_plan_hits" => Some(Counter::ObjectBackingPlanHits),
            "object_backing_plan_rebuilds" => Some(Counter::ObjectBackingPlanRebuilds),
            "view_object_plan_hits" => Some(Counter::ViewObjectPlanHits),
            "view_object_plan_rebuilds" => Some(Counter::ViewObjectPlanRebuilds),
            "prepared_temporary_vec_allocations" => Some(Counter::PreparedTemporaryVecAllocations),
            "authority_plan_hits" => Some(Counter::AuthorityPlanHits),
            "authority_plan_rebuilds" => Some(Counter::AuthorityPlanRebuilds),
            "software_permission_batch_attempts" => Some(Counter::SoftwarePermissionBatchAttempts),
            "software_permission_staged_pages" => Some(Counter::SoftwarePermissionStagedPages),
            "software_permission_noop_batches" => Some(Counter::SoftwarePermissionNoopBatches),
            "software_permission_batches" => Some(Counter::SoftwarePermissionBatches),
            "software_permission_runs" => Some(Counter::SoftwarePermissionRuns),
            "software_permission_pages" => Some(Counter::SoftwarePermissionPages),
            _ => None,
        };
        if let Some(counter) = counter {
            increment_by(counter, n);
        }
    }
    #[cfg(all(
        feature = "e07-transport",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    crate::opt008_probe::count(name, n);
    #[cfg(not(all(
        feature = "e07-transport",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    )))]
    let _ = (name, n);
}

#[inline]
fn projection_event(view: u32, revision: u64, scanned: usize, translated: usize) {
    #[cfg(all(
        feature = "e07-transport",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    crate::opt008_probe::projection(view, revision, scanned, translated);
    #[cfg(not(all(
        feature = "e07-transport",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    )))]
    let _ = (view, revision, scanned, translated);
}

// Clone shares derived directories; only a real candidate mutation detaches
// the affected directory. Plan payloads and authorization sources are unchanged.
fn remove_plan<K: Ord + Clone, V: Clone>(map: &mut Arc<BTreeMap<K, V>>, key: &K) {
    if map.contains_key(key) {
        Arc::make_mut(map).remove(key);
    }
}

fn clear_plans<K, V>(map: &mut Arc<BTreeMap<K, V>>) {
    if !map.is_empty() {
        *map = Default::default();
    }
}

#[cfg(any(
    feature = "host-mmu",
    feature = "e06-transport",
    feature = "e07-transport"
))]
impl ObjectPlans {
    pub(super) const ENABLED: bool = true;

    pub(super) fn clear(&mut self) {
        clear_plans(&mut self.backing);
        clear_plans(&mut self.views);
        clear_plans(&mut self.prepared);
        clear_plans(&mut self.indices);
        clear_plans(&mut self.context_boundaries);
        if !self.authority.is_empty() {
            self.authority = Default::default();
        }
        #[cfg(feature = "host-mmu")]
        {
            clear_plans(&mut self.host);
            clear_plans(&mut self.private_pages);
        }
    }

    fn has_cached_view(&self, view: u32) -> bool {
        let cached = self.authority.contains(&view)
            || self.context_boundaries.contains_key(&view)
            || self.indices.contains_key(&view)
            || self.prepared.contains_key(&view)
            || self
                .views
                .range((view, ObjectIdentity::Imported(0))..=(view, ObjectIdentity::Span(u32::MAX)))
                .next()
                .is_some();
        #[cfg(feature = "host-mmu")]
        let cached =
            cached || self.host.contains_key(&view) || self.private_pages.contains_key(&view);
        cached
    }

    fn forget_authority(&mut self, view: u32) {
        if self.authority.contains(&view) {
            Arc::make_mut(&mut self.authority).remove(&view);
        }
    }

    pub(super) fn forget_view(&mut self, view: u32) {
        self.forget_authority(view);
        remove_plan(&mut self.context_boundaries, &view);
        #[cfg(feature = "host-mmu")]
        {
            remove_plan(&mut self.host, &view);
            remove_plan(&mut self.private_pages, &view);
        }
        remove_plan(&mut self.indices, &view);
        remove_plan(&mut self.prepared, &view);
        if self
            .views
            .range((view, ObjectIdentity::Imported(0))..=(view, ObjectIdentity::Span(u32::MAX)))
            .next()
            .is_some()
        {
            Arc::make_mut(&mut self.views).retain(|(v, _), _| *v != view);
        }
    }

    pub(super) fn forget_object(&mut self, object: ObjectIdentity) {
        remove_plan(&mut self.backing, &object);
        let affected: Vec<_> = self
            .views
            .keys()
            .filter_map(|(v, o)| (*o == object).then_some(*v))
            .collect();
        if !affected.is_empty() {
            Arc::make_mut(&mut self.views).retain(|(_, o), _| *o != object);
        }
        for v in affected {
            remove_plan(&mut self.prepared, &v);
            self.forget_authority(v);
            remove_plan(&mut self.context_boundaries, &v);
            #[cfg(feature = "host-mmu")]
            remove_plan(&mut self.host, &v);
        }
    }
}

#[cfg(any(
    feature = "host-mmu",
    feature = "e06-transport",
    feature = "e07-transport"
))]
impl MemoryViewTable {
    fn object_identity(&self, binding: &GlobalBinding) -> ObjectIdentity {
        self.backend_object_handles
            .get(&binding.backend_page)
            .copied()
            .or_else(|| self.object_import_spans.get(&binding.span).copied())
            .map(ObjectIdentity::Imported)
            .unwrap_or(ObjectIdentity::Span(binding.span))
    }

    /// Local map updates never invalidate unrelated X because Y changed. Heavy
    /// topology/owner operations use the conservative clear-all path instead.
    pub(super) fn invalidate_object_bindings(&mut self, first: u32, count: u32) {
        // No prepared object can reference this change before a backing plan
        // exists. Bootstrap/private-only publication must not build empty work.
        if self.object_plans.backing.is_empty() {
            return;
        }
        let keys: BTreeSet<_> = self
            .global
            .range(first..first + count)
            .map(|(_, b)| self.object_identity(b))
            .filter(|object| self.object_plans.backing.contains_key(object))
            .collect();
        for object in keys {
            self.object_plans.forget_object(object);
        }
    }

    pub(super) fn projection_changed(&mut self, view: u32, first: u32, count: u32) {
        self.object_plans.forget_authority(view);
        remove_plan(&mut self.object_plans.context_boundaries, &view);
        remove_plan(&mut self.object_plans.prepared, &view);
        let end = first + count;
        #[cfg(feature = "host-mmu")]
        {
            remove_plan(&mut self.object_plans.host, &view);
            if !self.is_object_projection_range(first * MEMORY_PAGE_SIZE, count * MEMORY_PAGE_SIZE)
                || self
                    .object_plans
                    .private_pages
                    .get(&view)
                    .is_some_and(|p| p.iter().any(|p| (first..end).contains(&p.virtual_page)))
            {
                remove_plan(&mut self.object_plans.private_pages, &view);
            }
        }
        if !self.object_plans.indices.contains_key(&view)
            && !self.object_plans.views.keys().any(|(v, _)| *v == view)
        {
            return;
        }
        let added: Vec<_> = self
            .views
            .get(&view)
            .into_iter()
            .flat_map(|v| v.projection.range(first..end))
            .filter(|(p, perm)| {
                **perm & (PAGE_R | PAGE_U) == PAGE_R | PAGE_U
                    && self.is_object_projection_range(**p * MEMORY_PAGE_SIZE, MEMORY_PAGE_SIZE)
            })
            .filter_map(|(p, _)| self.global.get(p).map(|b| (self.object_identity(b), *p)))
            .collect();
        if self.object_plans.indices.contains_key(&view) {
            let index = Arc::make_mut(&mut self.object_plans.indices)
                .get_mut(&view)
                .unwrap();
            let index = Arc::make_mut(index);
            let mut affected = BTreeSet::new();
            for (object, pages) in index.iter_mut() {
                if pages.range(first..end).next().is_some() {
                    affected.insert(*object);
                }
                pages.retain(|p| *p < first || *p >= end);
            }
            index.retain(|_, pages| !pages.is_empty());
            for (object, page) in added {
                affected.insert(object);
                index.entry(object).or_default().insert(page);
            }
            for object in affected {
                remove_plan(&mut self.object_plans.views, &(view, object));
            }
        } else {
            // A backing/identity change may discard the aggregate index while
            // retaining independent object plans. Use their old guest pages
            // plus the new bindings until the index is rebuilt. Otherwise a
            // later revoke could revive old W permissions through a stale plan.
            Arc::make_mut(&mut self.object_plans.views).retain(|(v, _), plan| {
                *v != view
                    || !plan
                        .pages
                        .iter()
                        .any(|p| (first..end).contains(&p.guest_page))
            });
            for (object, _) in added {
                remove_plan(&mut self.object_plans.views, &(view, object));
            }
        }
    }

    pub(super) fn backend_authority_changed(&mut self, pages: &[u32]) {
        if pages.is_empty() {
            return;
        }
        // The callers supply sorted, unique backend pages after full admission.
        // Only existing facts need invalidation: cold views have nothing to
        // revoke, and cached backing plans already name their physical pages.
        debug_assert!(pages.windows(2).all(|p| p[0] < p[1]));
        let views: Vec<_> = self
            .views
            .iter()
            .filter_map(|(id, view)| {
                (self.object_plans.has_cached_view(*id)
                    && view.projection.keys().any(|page| {
                        self.global
                            .get(page)
                            .is_some_and(|b| pages.binary_search(&b.backend_page).is_ok())
                    }))
                .then_some(*id)
            })
            .collect();
        for view in views {
            remove_plan(&mut self.object_plans.indices, &view);
            remove_plan(&mut self.object_plans.prepared, &view);
            self.object_plans.forget_authority(view);
            remove_plan(&mut self.object_plans.context_boundaries, &view);
            #[cfg(feature = "host-mmu")]
            {
                remove_plan(&mut self.object_plans.host, &view);
                if self
                    .object_plans
                    .private_pages
                    .get(&view)
                    .is_some_and(|plan| {
                        plan.iter()
                            .any(|p| pages.binary_search(&p.backend_page).is_ok())
                    })
                {
                    remove_plan(&mut self.object_plans.private_pages, &view);
                }
            }
        }
        let objects: Vec<_> = self
            .object_plans
            .backing
            .iter()
            .filter_map(|(id, plan)| {
                pages
                    .iter()
                    .any(|p| plan.backend_pages.contains(p))
                    .then_some(*id)
            })
            .collect();
        for object in objects {
            self.object_plans.forget_object(object);
        }
    }

    pub(crate) fn prepared_object_pages(
        &mut self,
        view: u32,
    ) -> Result<Arc<PreparedObjectPageList>, MemoryViewError> {
        if !self.views.contains_key(&view) {
            return Err(MemoryViewError::InvalidView);
        }
        if let Some(plan) = self.object_plans.prepared.get(&view) {
            if !self.prepared_is_current(plan) {
                return Err(MemoryViewError::MappingConflict);
            }
            observe("prepared_list_hits", 1);
            projection_event(view, self.access_revision, 0, 0);
            return Ok(Arc::clone(plan));
        }
        let mut scanned = 0;
        let mut translated = 0;
        if !self.object_plans.indices.contains_key(&view) {
            let mut index: BTreeMap<ObjectIdentity, BTreeSet<u32>> = BTreeMap::new();
            let v = &self.views[&view];
            scanned = v.projection.len();
            observe("plan_projection_pages_scanned", scanned as u64);
            for (&page, &perm) in &v.projection {
                if perm & (PAGE_U | PAGE_R) != PAGE_U | PAGE_R
                    || !self.is_object_projection_range(page * MEMORY_PAGE_SIZE, MEMORY_PAGE_SIZE)
                {
                    continue;
                }
                let binding = self.global.get(&page).ok_or(MemoryViewError::NotMapped)?;
                index
                    .entry(self.object_identity(binding))
                    .or_default()
                    .insert(page);
            }
            Arc::make_mut(&mut self.object_plans.indices).insert(view, Arc::new(index));
        }
        let index = Arc::clone(&self.object_plans.indices[&view]);
        observe(
            "prepared_temporary_vec_allocations",
            u64::from(!index.is_empty()),
        );
        let mut objects = Vec::with_capacity(index.len());
        let mut physical = BTreeSet::new();
        for (&object, guest_pages) in index.iter() {
            let plan = if let Some(plan) = self.object_plans.views.get(&(view, object)) {
                observe("view_object_plan_hits", 1);
                Arc::clone(plan)
            } else {
                let backing = if let Some(backing) = self.object_plans.backing.get(&object) {
                    observe("object_backing_plan_hits", 1);
                    Arc::clone(backing)
                } else {
                    let backend_pages = self
                        .global
                        .values()
                        .filter(|b| self.object_identity(b) == object)
                        .map(|b| b.backend_page)
                        .collect();
                    let backing = Arc::new(ObjectBackingPlan {
                        object,
                        generation: fresh_access_revision(),
                        backend_pages,
                    });
                    Arc::make_mut(&mut self.object_plans.backing)
                        .insert(object, Arc::clone(&backing));
                    observe("object_backing_plan_rebuilds", 1);
                    backing
                };
                observe(
                    "prepared_temporary_vec_allocations",
                    u64::from(!guest_pages.is_empty()),
                );
                let mut pages = Vec::with_capacity(guest_pages.len());
                for &page in guest_pages {
                    let backend = self.translate_user_one(
                        view,
                        page * MEMORY_PAGE_SIZE,
                        MEMORY_PAGE_SIZE,
                        AccessKind::Read,
                    )? / MEMORY_PAGE_SIZE;
                    translated += 1;
                    observe("plan_pages_translated", 1);
                    if !backing.backend_pages.contains(&backend) {
                        return Err(MemoryViewError::NotMapped);
                    }
                    pages.push(PreparedObjectPage {
                        guest_page: page,
                        backend_page: backend,
                        perm: self.views[&view].projection[&page],
                    });
                }
                let plan = Arc::new(ViewObjectPlan {
                    view,
                    generation: fresh_access_revision(),
                    backing,
                    pages,
                });
                Arc::make_mut(&mut self.object_plans.views)
                    .insert((view, object), Arc::clone(&plan));
                observe("view_object_plan_rebuilds", 1);
                plan
            };
            physical.extend(plan.pages.iter().map(|p| p.backend_page));
            objects.push(plan);
        }
        observe(
            "prepared_temporary_vec_allocations",
            u64::from(!physical.is_empty()),
        );
        let plan = Arc::new(PreparedObjectPageList {
            view,
            generation: fresh_access_revision(),
            objects,
            ranges: physical
                .into_iter()
                .map(|p| (p * MEMORY_PAGE_SIZE, MEMORY_PAGE_SIZE))
                .collect(),
        });
        Arc::make_mut(&mut self.object_plans.prepared).insert(view, Arc::clone(&plan));
        observe("prepared_list_rebuilds", 1);
        projection_event(view, self.access_revision, scanned, translated);
        Ok(plan)
    }

    pub(crate) fn prepared_is_current(&self, plan: &PreparedObjectPageList) -> bool {
        self.object_plans
            .prepared
            .get(&plan.view)
            .is_some_and(|p| p.generation == plan.generation)
            && plan.objects.iter().all(|object| {
                object.view == plan.view
                    && self
                        .object_plans
                        .views
                        .get(&(plan.view, object.backing.object))
                        .is_some_and(|p| p.generation == object.generation)
                    && self
                        .object_plans
                        .backing
                        .get(&object.backing.object)
                        .is_some_and(|p| p.generation == object.backing.generation)
            })
    }

    #[cfg(feature = "host-mmu")]
    pub(crate) fn host_alias_plan(&self, view: u32) -> Option<&Arc<HostObjectAliasPlan>> {
        self.object_plans.host.get(&view)
    }

    #[cfg(feature = "host-mmu")]
    pub(crate) fn prepare_host_alias_plan(
        &mut self,
        view: u32,
    ) -> Result<Arc<HostObjectAliasPlan>, MemoryViewError> {
        if let Some(plan) = self.object_plans.host.get(&view) {
            #[cfg(feature = "mmu-flow-profile")]
            crate::core::mmu_flow_profile::increment(
                crate::core::mmu_flow_profile::Counter::HostObjectAliasPlanHits,
            );
            return Ok(Arc::clone(plan));
        }
        #[cfg(feature = "mmu-flow-profile")]
        crate::core::mmu_flow_profile::increment(
            crate::core::mmu_flow_profile::Counter::HostObjectAliasPlanRebuilds,
        );
        self.validate_published_user_view(view)?;
        let objects = self.prepared_object_pages(view)?;
        if !self.object_plans.private_pages.contains_key(&view) {
            let mut private = Vec::new();
            for (&virtual_page, &perm) in &self.views[&view].projection {
                if perm & (PAGE_U | PAGE_R) == PAGE_U | PAGE_R
                    && self.is_object_projection_range(
                        virtual_page * MEMORY_PAGE_SIZE,
                        MEMORY_PAGE_SIZE,
                    )
                {
                    continue;
                }
                let backend_page = self
                    .global
                    .get(&virtual_page)
                    .ok_or(MemoryViewError::NotMapped)?
                    .backend_page;
                private.push(ResolvedUserPage {
                    virtual_page,
                    backend_page,
                    perm,
                });
            }
            Arc::make_mut(&mut self.object_plans.private_pages).insert(view, Arc::new(private));
        }
        let private = &self.object_plans.private_pages[&view];
        let capacity = private.len() + objects.objects.iter().map(|o| o.pages.len()).sum::<usize>();
        let mut pages = Vec::with_capacity(capacity);
        pages.extend_from_slice(private);
        for object in &objects.objects {
            pages.extend(object.pages.iter().map(|p| ResolvedUserPage {
                virtual_page: p.guest_page,
                backend_page: p.backend_page,
                perm: p.perm,
            }));
        }
        pages.sort_unstable_by_key(|p| p.virtual_page);
        let plan = Arc::new(HostObjectAliasPlan { pages, objects });
        Arc::make_mut(&mut self.object_plans.host).insert(view, Arc::clone(&plan));
        Ok(plan)
    }

    /// The Host candidate reports exact replaced canonical pages before plan
    /// classification. This also invalidates unchanged logical maps when their
    /// backing lease changes. Unrelated object and private plans survive.
    #[cfg(feature = "host-mmu")]
    pub(crate) fn host_backing_replaced(&mut self, pages: &BTreeSet<u32>) {
        if pages.is_empty() {
            return;
        }
        let objects: Vec<_> = self
            .object_plans
            .backing
            .iter()
            .filter_map(|(id, plan)| (!plan.backend_pages.is_disjoint(pages)).then_some(*id))
            .collect();
        for object in objects {
            self.object_plans.forget_object(object);
        }
        let private_views: Vec<_> = self
            .object_plans
            .private_pages
            .iter()
            .filter_map(|(view, plan)| {
                plan.iter()
                    .any(|p| pages.contains(&p.backend_page))
                    .then_some(*view)
            })
            .collect();
        for view in private_views {
            remove_plan(&mut self.object_plans.private_pages, &view);
            remove_plan(&mut self.object_plans.host, &view);
            remove_plan(&mut self.object_plans.context_boundaries, &view);
        }
    }

    // Exact PC/SP facts from a successful boundary validation. Any authority,
    // geometry or backing mutation drops them with this view's publication.
    pub(crate) fn published_context_matches(&self, view: u32, pc: u32, sp: u32) -> bool {
        self.object_plans.authority.contains(&view)
            && self.object_plans.context_boundaries.get(&view) == Some(&(pc, sp))
    }

    pub(crate) fn remember_context_boundary(&mut self, view: u32, pc: u32, sp: u32) {
        // Publish only after all Context checks, charging and transport have
        // succeeded. A rejected Context must not leave even cached facts.
        if !self.object_plans.authority.contains(&view) {
            Arc::make_mut(&mut self.object_plans.authority).insert(view);
        }
        Arc::make_mut(&mut self.object_plans.context_boundaries).insert(view, (pc, sp));
    }

    /// Full cold authority scan is memoized only until authoritative mutation.
    /// Entry PC, stack, active backing, Grant convergence and Host publication
    /// still have independent checks at activation.
    #[cfg(any(
        test,
        all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64")
    ))]
    pub(crate) fn validate_published_user_view(
        &mut self,
        view: u32,
    ) -> Result<(), MemoryViewError> {
        self.check_published_user_view(view)?;
        if !self.object_plans.authority.contains(&view) {
            Arc::make_mut(&mut self.object_plans.authority).insert(view);
        }
        Ok(())
    }

    pub(crate) fn check_published_user_view(&self, view: u32) -> Result<(), MemoryViewError> {
        if self.object_plans.authority.contains(&view) {
            observe("authority_plan_hits", 1);
            return Ok(());
        }
        self.validate_user_view_authority(view)?;
        observe("authority_plan_rebuilds", 1);
        Ok(())
    }
}

// No transport consumer: keep derived state zero-sized and use the complete
// authoritative checks at every Context boundary. These no-ops only concern
// caches; mapping revocation, access revisions and validation remain mandatory.
#[cfg(not(any(
    feature = "host-mmu",
    feature = "e06-transport",
    feature = "e07-transport"
)))]
mod direct {
    use super::*;

    #[derive(Debug, Clone, Default)]
    pub(crate) struct ObjectPlans;

    impl ObjectPlans {
        pub(crate) const ENABLED: bool = false;
        pub(crate) fn clear(&mut self) {}
        pub(crate) fn forget_view(&mut self, _view: u32) {}
        pub(crate) fn forget_object(&mut self, _object: ObjectIdentity) {}
    }

    impl MemoryViewTable {
        pub(crate) fn invalidate_object_bindings(&mut self, _first: u32, _count: u32) {}
        pub(crate) fn projection_changed(&mut self, _view: u32, _first: u32, _count: u32) {}
        pub(crate) fn backend_authority_changed(&mut self, _pages: &[u32]) {}

        pub(crate) fn check_published_user_view(&self, view: u32) -> Result<(), MemoryViewError> {
            self.validate_user_view_authority(view)
        }

        pub(crate) fn published_context_matches(&self, _view: u32, _pc: u32, _sp: u32) -> bool {
            false
        }

        pub(crate) fn remember_context_boundary(&mut self, _view: u32, _pc: u32, _sp: u32) {}
    }
}

#[cfg(not(any(
    feature = "host-mmu",
    feature = "e06-transport",
    feature = "e07-transport"
)))]
pub(super) use direct::ObjectPlans;

/// Object-arena permission delta. `before=None` permits cold publication;
/// `after=None` revokes. This is a mapping commit, never a Grant decision.
#[derive(Debug, Clone, Copy)]
pub(crate) struct GuestPermissionRun {
    pub address: u32,
    pub pages: u32,
    pub before: Option<PagePermV1>,
    pub after: Option<PagePermV1>,
}

impl MemoryViewTable {
    pub(crate) fn set_pages_perm_batch(
        &mut self,
        view: u32,
        runs: &[GuestPermissionRun],
    ) -> Result<u64, MemoryViewError> {
        let target = self
            .views
            .get(&view)
            .ok_or(MemoryViewError::InvalidView)?
            .metadata;
        let mut updates = BTreeMap::new();
        let mut covered = BTreeMap::new();
        observe("software_permission_batch_attempts", 1);
        for run in runs {
            let first = validate_page_range(run.address, run.pages)?;
            let end = first + run.pages;
            if covered
                .range(..end)
                .next_back()
                .is_some_and(|(_, &prior_end)| prior_end > first)
            {
                return Err(MemoryViewError::InvalidRequest);
            }
            covered.insert(first, end);
            let len = run
                .pages
                .checked_mul(MEMORY_PAGE_SIZE)
                .ok_or(MemoryViewError::InvalidRange)?;
            if !self.is_object_projection_range(run.address, len) {
                return Err(MemoryViewError::InvalidRange);
            }
            self.validate_projection_address(target, run.address, len)?;
            if run
                .after
                .is_some_and(|perm| perm & PAGE_U == 0 || perm & PAGE_X != 0 || !is_valid_page_perm(perm))
            {
                return Err(MemoryViewError::InvalidPermissions);
            }
            // Object-arena revocation may cover a very large sparse reserve.
            // Stage only present entries; do not allocate one node per hole.
            if run.before.is_none() && run.after.is_none() {
                for (&page, &old) in self.views[&view].projection.range(first..end) {
                    updates.insert(page, (Some(old), None));
                }
                continue;
            }
            for page in first..end {
                let old = self.views[&view].projection.get(&page).copied();
                if run.before.is_some_and(|expected| old != Some(expected)) {
                    return Err(MemoryViewError::PermissionDenied);
                }
                if let Some(after) = run.after {
                    let binding = self.global.get(&page).ok_or(MemoryViewError::NotMapped)?;
                    if binding.kernel_page.is_some()
                        || binding.perm & (after & !PAGE_U) != after & !PAGE_U
                    {
                        return Err(MemoryViewError::PermissionDenied);
                    }
                }
                if old != run.after {
                    updates.insert(page, (old, run.after));
                }
            }
        }
        let changed = updates.len();
        observe("software_permission_staged_pages", changed as u64);
        if changed == 0 {
            observe("software_permission_noop_batches", 1);
            return Ok(0);
        }
        self.invalidate_host_publication();
        let projection = &mut self.views.get_mut(&view).unwrap().projection;
        for (page, (old, new)) in updates {
            if old == new {
                continue;
            }
            if let Some(perm) = new {
                projection.insert(page, perm);
            } else {
                projection.remove(&page);
            }
        }
        for run in runs {
            self.projection_changed(view, run.address / MEMORY_PAGE_SIZE, run.pages);
        }
        observe("software_permission_batches", 1);
        observe("software_permission_runs", runs.len() as u64);
        observe("software_permission_pages", changed as u64);
        Ok(self.issue_scoped_cleanup_token())
    }
}

#[cfg(all(
    test,
    any(feature = "host-mmu", feature = "e06-transport", feature = "e07-transport")
))]
mod tests {
    use super::*;
    const R: PagePermV1 = PAGE_R | PAGE_U;
    const W: PagePermV1 = R | PAGE_W;
    fn fixture() -> (MemoryViewTable, u32, u32, u32) {
        let mut t = MemoryViewTable::new();
        t.configure_with_profile(
            MemoryBackendConfig {
                backend_page_count: 64,
                alloc_base_page: 32,
                alloc_limit_page: 64,
                user_arena_base: 0x4000,
                slot_span: 0x4000,
                max_slots: 2,
            },
            AddressSpaceProfileV1 {
                version: AddressSpaceProfileV1::VERSION,
                user_arena_base: 0x4000,
                slot_span: 0x4000,
                object_arena_base: 0xc000,
                kernel_base: 0x20000,
            },
        )
        .unwrap();
        let a = t.create_slot_view(0).unwrap();
        let b = t.create_slot_view(1).unwrap();
        let (x, _) = t.alloc_zero_span(1).unwrap();
        let (y, _) = t.alloc_zero_span(1).unwrap();
        let xp = t.span(x).unwrap().backend_page;
        let yp = t.span(y).unwrap().backend_page;
        t.register_object_watch_pages(7, [xp]).unwrap();
        t.register_object_watch_pages(8, [yp]).unwrap();
        t.bind_global(0xc000, 1, x, 0, PAGE_R | PAGE_W).unwrap();
        t.bind_global(0xd000, 1, y, 0, PAGE_R | PAGE_W).unwrap();
        t.bind_global(0xe000, 1, x, 0, PAGE_R | PAGE_W).unwrap();
        t.set_view_perm(a, 0xc000, 1, W).unwrap();
        t.set_view_perm(a, 0xd000, 1, W).unwrap();
        t.set_view_perm(b, 0xe000, 1, R).unwrap();
        (t, a, b, x)
    }
    #[test]
    fn candidate_directories_share_until_mutation_without_publishing_revocation() {
        let (mut t, a, b, _) = fixture();
        let pa = t.prepared_object_pages(a).unwrap();
        let pb = t.prepared_object_pages(b).unwrap();
        t.remember_context_boundary(a, 0x4000, 0x8000);
        let mut candidate = t.clone();
        assert!(Arc::ptr_eq(
            &t.object_plans.backing,
            &candidate.object_plans.backing
        ));
        assert!(Arc::ptr_eq(
            &t.object_plans.views,
            &candidate.object_plans.views
        ));
        assert!(Arc::ptr_eq(
            &t.object_plans.prepared,
            &candidate.object_plans.prepared
        ));
        assert!(Arc::ptr_eq(
            &t.object_plans.authority,
            &candidate.object_plans.authority
        ));
        assert!(Arc::ptr_eq(
            &t.object_plans.context_boundaries,
            &candidate.object_plans.context_boundaries
        ));
        candidate.clear_view_perm(a, 0xc000, 1).unwrap();
        assert!(!candidate.prepared_is_current(&pa));
        assert!(!candidate.published_context_matches(a, 0x4000, 0x8000));
        assert!(t.prepared_is_current(&pa));
        assert!(t.published_context_matches(a, 0x4000, 0x8000));
        assert!(candidate.prepared_is_current(&pb));
        assert_eq!(candidate.view_perm(a, 0xc000), None);
        assert_eq!(t.view_perm(a, 0xc000), Some(W));
        assert!(Arc::ptr_eq(
            &t.object_plans.backing,
            &candidate.object_plans.backing
        ));
        // Cleanup of a discarded candidate cannot revoke the live table.
        candidate.reclaim_all();
        assert!(t.prepared_is_current(&pa));
        assert!(t.prepared_is_current(&pb));
    }

    #[test]
    fn empty_or_unrelated_backing_updates_do_not_detach_cached_directories() {
        let (mut t, a, _, _) = fixture();
        let plan = t.prepared_object_pages(a).unwrap();
        t.remember_context_boundary(a, 0x4000, 0x8000);
        let shared = t.clone();
        t.backend_authority_changed(&[]);
        t.backend_authority_changed(&[63]);
        #[cfg(feature = "host-mmu")]
        t.host_backing_replaced(&BTreeSet::new());
        assert!(t.prepared_is_current(&plan));
        assert!(t.published_context_matches(a, 0x4000, 0x8000));
        assert!(Arc::ptr_eq(
            &t.object_plans.backing,
            &shared.object_plans.backing
        ));
        assert!(Arc::ptr_eq(
            &t.object_plans.views,
            &shared.object_plans.views
        ));
        assert!(Arc::ptr_eq(
            &t.object_plans.prepared,
            &shared.object_plans.prepared
        ));
        assert!(Arc::ptr_eq(
            &t.object_plans.authority,
            &shared.object_plans.authority
        ));
    }

    #[test]
    fn authority_only_cache_and_synthetic_backing_are_invalidated_on_import() {
        let (mut t, a, _, _) = fixture();
        t.remember_context_boundary(a, 0x4000, 0x8000);
        assert!(t.object_plans.backing.is_empty());
        t.register_object_watch_pages(7, [32, 32]).unwrap();
        assert!(!t.published_context_matches(a, 0x4000, 0x8000));
        let (span, _) = t.alloc_zero_span(1).unwrap();
        let page = t.span_backend_page(span).unwrap().0;
        t.bind_global(0xf000, 1, span, 0, PAGE_R | PAGE_W).unwrap();
        t.set_view_perm(a, 0xf000, 1, R).unwrap();
        let before = t.prepared_object_pages(a).unwrap();
        assert!(
            before
                .objects
                .iter()
                .any(|p| p.backing.object == ObjectIdentity::Span(span))
        );
        t.register_object_watch_pages(55, [page]).unwrap();
        assert!(!t.prepared_is_current(&before));
        let after = t.prepared_object_pages(a).unwrap();
        assert!(
            !after
                .objects
                .iter()
                .any(|p| p.backing.object == ObjectIdentity::Span(span))
        );
        assert!(
            after
                .objects
                .iter()
                .any(|p| p.backing.object == ObjectIdentity::Imported(55))
        );
        assert_eq!(after.ranges, t.transport_object_ranges(a).unwrap());
    }

    #[test]
    fn plans_reuse_backing_with_distinct_guest_addresses_and_local_invalidation() {
        let (mut t, a, b, _) = fixture();
        let pa = t.prepared_object_pages(a).unwrap();
        let pb = t.prepared_object_pages(b).unwrap();
        let x = Arc::clone(&pa.objects[0]);
        let y = Arc::clone(&pa.objects[1]);
        assert_eq!(x.backing.object, ObjectIdentity::Imported(7));
        assert_eq!(x.view, a);
        assert!(x.generation > 0 && x.backing.generation > 0);
        assert!(Arc::ptr_eq(&x.backing, &pb.objects[0].backing));
        assert_ne!(x.pages[0].guest_page, pb.objects[0].pages[0].guest_page);
        assert_eq!(t.transport_object_ranges(a).unwrap(), pa.ranges);
        assert!(Arc::ptr_eq(&pa, &t.prepared_object_pages(a).unwrap()));
        t.set_view_perm(a, 0xd000, 1, R).unwrap();
        let changed = t.prepared_object_pages(a).unwrap();
        assert!(Arc::ptr_eq(&x, &changed.objects[0]));
        assert!(!Arc::ptr_eq(&y, &changed.objects[1]));
        assert!(!t.prepared_is_current(&pa));
        assert!(t.prepared_is_current(&pb));
        let child = t.create_slot_view(1).unwrap();
        t.destroy_view(child).unwrap();
        assert!(t.prepared_is_current(&changed));
    }
    #[test]
    fn extending_y_backing_keeps_x_plan_in_the_same_view() {
        let (mut t, a, b, _) = fixture();
        let pa = t.prepared_object_pages(a).unwrap();
        let pb = t.prepared_object_pages(b).unwrap();
        let x = Arc::clone(&pa.objects[0]);
        let y = Arc::clone(&pa.objects[1]);
        let (extra, _) = t.alloc_zero_span(1).unwrap();
        t.bind_global(0xf000, 1, extra, 0, PAGE_R | PAGE_W).unwrap();
        let extra_page = t.span(extra).unwrap().backend_page;
        t.register_object_watch_pages(8, [y.pages[0].backend_page, extra_page])
            .unwrap();
        t.set_view_perm(a, 0xf000, 1, R).unwrap();
        let changed = t.prepared_object_pages(a).unwrap();
        assert!(
            Arc::ptr_eq(&x, &changed.objects[0]),
            "Y's backing cannot rebuild X"
        );
        assert!(!Arc::ptr_eq(&y, &changed.objects[1]));
        assert_eq!(changed.objects[1].pages.len(), 2);
        assert!(
            changed.objects[1]
                .backing
                .backend_pages
                .contains(&extra_page)
        );
        assert!(t.prepared_is_current(&pb));
        assert_eq!(changed.ranges, t.transport_object_ranges(a).unwrap());
    }

    #[test]
    fn y_identity_change_then_x_revoke_or_extend_cannot_reuse_stale_x() {
        for extend in [false, true] {
            let (mut t, a, _, _) = fixture();
            let old = t.prepared_object_pages(a).unwrap();
            let y_page = old.objects[1].pages[0].backend_page;
            // Re-registering Y discards the view index while retaining X's
            // independent plan. X changes before the index is rebuilt.
            t.register_object_watch_pages(8, [y_page]).unwrap();
            assert!(!t.object_plans.indices.contains_key(&a));
            if extend {
                t.set_view_perm(a, 0xe000, 1, R).unwrap();
            } else {
                t.set_view_perm(a, 0xc000, 1, R).unwrap();
            }
            let current = t.prepared_object_pages(a).unwrap();
            assert_eq!(current.ranges, t.transport_object_ranges(a).unwrap());
            let x = &current.objects[0];
            assert_eq!(x.pages.len(), if extend { 2 } else { 1 });
            for page in &x.pages {
                assert_eq!(
                    Some(page.perm),
                    t.view_perm(a, page.guest_page * MEMORY_PAGE_SIZE),
                    "prepared permissions must match current authority"
                );
            }
            assert!(!Arc::ptr_eq(&old.objects[0], x));
            #[cfg(feature = "host-mmu")]
            assert_eq!(
                t.prepare_host_alias_plan(a).unwrap().pages,
                t.resolved_user_pages(a).unwrap()
            );
        }
    }

    #[test]
    fn batch_rejects_stale_or_invalid_tail_without_partial_permission_change() {
        let (mut t, a, _, _) = fixture();
        let p = t.prepared_object_pages(a).unwrap();
        let rev = t.access_revision();
        for tail in [
            GuestPermissionRun {
                address: 0xd000,
                pages: 1,
                before: Some(R),
                after: Some(R),
            },
            GuestPermissionRun {
                address: 0xf000,
                pages: 1,
                before: None,
                after: Some(W),
            },
        ] {
            assert!(
                t.set_pages_perm_batch(
                    a,
                    &[
                        GuestPermissionRun {
                            address: 0xc000,
                            pages: 1,
                            before: Some(W),
                            after: Some(R)
                        },
                        tail
                    ]
                )
                .is_err()
            );
            assert_eq!(t.view_perm(a, 0xc000), Some(W));
            assert_eq!(t.access_revision(), rev);
            assert!(t.prepared_is_current(&p));
        }
        t.set_pages_perm_batch(
            a,
            &[GuestPermissionRun {
                address: 0xc000,
                pages: 2,
                before: Some(W),
                after: Some(R),
            }],
        )
        .unwrap();
        assert_eq!(t.view_perm(a, 0xc000), Some(R));
        assert_eq!(t.view_perm(a, 0xd000), Some(R));
        assert!(!t.prepared_is_current(&p));
        let p = t.prepared_object_pages(a).unwrap();
        assert_eq!(t.set_view_perm(a, 0xc000, 2, R).unwrap(), 0);
        assert!(t.prepared_is_current(&p));
    }
    #[test]
    fn deletion_backing_replacement_and_candidate_rollback_cannot_reuse_old_plan() {
        let (mut t, a, b, x) = fixture();
        let p = t.prepared_object_pages(a).unwrap();
        let mut candidate = t.clone();
        candidate.clear_view_perm(a, 0xc000, 1).unwrap();
        assert!(!candidate.prepared_is_current(&p));
        assert!(t.prepared_is_current(&p));
        assert_eq!(
            candidate.prepared_object_pages(a).unwrap().ranges,
            candidate.transport_object_ranges(a).unwrap()
        );
        assert_eq!(t.prepared_object_pages(a).unwrap().ranges, p.ranges);
        t.clear_view_perm(a, 0xc000, 1).unwrap();
        t.clear_view_perm(b, 0xe000, 1).unwrap();
        t.unbind_global(0xc000, 1).unwrap();
        t.unbind_global(0xe000, 1).unwrap();
        t.drop_span(x).unwrap();
        let (fresh, _) = t.alloc_zero_span(1).unwrap();
        assert_ne!(x, fresh);
        t.register_object_watch_pages(7, [t.span(fresh).unwrap().backend_page])
            .unwrap();
        t.bind_global(0xc000, 1, fresh, 0, PAGE_R | PAGE_W).unwrap();
        t.set_view_perm(a, 0xc000, 1, R).unwrap();
        assert!(!t.prepared_is_current(&p));
        let q = t.prepared_object_pages(a).unwrap();
        assert_ne!(
            p.objects[0].backing.generation,
            q.objects[0].backing.generation
        );
        assert_eq!(q.ranges, t.transport_object_ranges(a).unwrap());
        t.clear_view_perm(b, 0xc000, 8).unwrap();
        t.destroy_view(b).unwrap();
        assert!(t.prepared_object_pages(b).is_err());
    }
    #[cfg(feature = "host-mmu")]
    #[test]
    fn host_alias_plans_match_cold_oracle_and_only_replace_affected_object() {
        let (mut t, a, b, _) = fixture();
        let pa = t.prepare_host_alias_plan(a).unwrap();
        let pb = t.prepare_host_alias_plan(b).unwrap();
        assert_eq!(pa.pages, t.resolved_user_pages(a).unwrap());
        assert!(Arc::ptr_eq(&pa, &t.prepare_host_alias_plan(a).unwrap()));
        let x = Arc::clone(&pa.objects.objects[0]);
        t.set_view_perm(a, 0xd000, 1, R).unwrap();
        let changed = t.prepare_host_alias_plan(a).unwrap();
        assert!(Arc::ptr_eq(&x, &changed.objects.objects[0]));
        assert!(Arc::ptr_eq(&pb, &t.prepare_host_alias_plan(b).unwrap()));
        assert_eq!(changed.pages, t.resolved_user_pages(a).unwrap());
        let y = Arc::clone(&changed.objects.objects[1]);
        t.host_backing_replaced(&[32].into_iter().collect());
        let replaced = t.prepare_host_alias_plan(a).unwrap();
        assert!(!Arc::ptr_eq(&x, &replaced.objects.objects[0]));
        assert!(Arc::ptr_eq(&y, &replaced.objects.objects[1]));
        assert!(!Arc::ptr_eq(&pb, &t.prepare_host_alias_plan(b).unwrap()));
        assert_eq!(replaced.pages, t.resolved_user_pages(a).unwrap());
    }

    #[cfg(all(feature = "host-mmu", feature = "mmu-flow-profile"))]
    #[test]
    fn host_plan_counters_record_cold_translation_and_zero_translation_on_reuse() {
        use super::mmu_flow_profile::{self, Counter};
        let (mut t, a, _, _) = fixture();
        mmu_flow_profile::reset();
        t.prepare_host_alias_plan(a).unwrap();
        let cold = mmu_flow_profile::snapshot();
        assert_eq!(cold.counter(Counter::PlanPagesTranslated), 2);
        assert_eq!(cold.counter(Counter::ObjectBackingPlanRebuilds), 2);
        t.prepare_host_alias_plan(a).unwrap();
        let hot = mmu_flow_profile::snapshot();
        assert_eq!(hot.counter(Counter::HostObjectAliasPlanHits), 1);
        assert_eq!(hot.counter(Counter::PlanPagesTranslated), 2);
        t.set_view_perm(a, 0xd000, 1, R).unwrap();
        t.prepare_host_alias_plan(a).unwrap();
        let delta = mmu_flow_profile::snapshot();
        assert_eq!(delta.counter(Counter::PlanPagesTranslated), 3);
        assert_eq!(delta.counter(Counter::ViewObjectPlanHits), 1);
        assert_eq!(delta.counter(Counter::SoftwarePermissionBatches), 1);
    }

    #[cfg(feature = "e07-transport")]
    #[test]
    fn prepared_transport_rejects_released_backing_and_keeps_unrelated_pages() {
        let (mut views, a, b, _) = fixture();
        let mut memory = GuestMemory::new_sparse(64 * MEMORY_PAGE_SIZE as usize);
        memory
            .adopt_page(32, Box::new([7; MEMORY_PAGE_SIZE as usize]))
            .unwrap();
        memory
            .adopt_page(33, Box::new([8; MEMORY_PAGE_SIZE as usize]))
            .unwrap();
        memory.g2_page_plan(&mut views, a).unwrap();
        memory.g2_page_plan(&mut views, b).unwrap();
        memory.release_page(33).unwrap();
        // B references X only. Removing Y must not poison B's validated extent.
        memory.g2_page_plan(&mut views, b).unwrap();
        // A references X and Y. A cannot reuse a fact about the removed page.
        assert!(memory.g2_page_plan(&mut views, a).is_err());
        memory
            .adopt_page(33, Box::new([9; MEMORY_PAGE_SIZE as usize]))
            .unwrap();
        memory.g2_page_plan(&mut views, a).unwrap();
        views.clear_view_perm(a, 0xc000, 1).unwrap();
        memory.g2_page_plan(&mut views, a).unwrap();
        assert!(
            views
                .translate_user_one(a, 0xc000, 4, AccessKind::Read)
                .is_err()
        );
        memory.reclaim();
        assert!(memory.g2_page_plan(&mut views, a).is_err());
    }

    #[cfg(any(feature = "e07-ipc-handoff-rw", feature = "e07-ipc-share-ro"))]
    #[test]
    fn direct_transport_uses_published_view_without_an_object_page_plan() {
        let (mut views, a, b, _) = fixture();
        let mut memory = GuestMemory::new_sparse(64 * MEMORY_PAGE_SIZE as usize);
        for page in [32, 33] {
            memory.adopt_page(page, Box::new([7; MEMORY_PAGE_SIZE as usize])).unwrap();
        }
        memory.g2_enter(&mut views, a, 0).unwrap();
        memory.g2_enter(&mut views, b, 0).unwrap();
        memory.g2_enter(&mut views, a, 0).unwrap();
        assert!(views.object_plans.prepared.is_empty());
        views.clear_view_perm(a, 0xc000, 1).unwrap();
        assert!(views.translate_user_one(a, 0xc000, 4, AccessKind::Read).is_err());
        assert_eq!(memory.load_word(32 * MEMORY_PAGE_SIZE).unwrap(), 0x07070707);
    }

    #[test]
    fn cached_authority_is_revoked_on_projection_and_global_classification_changes() {
        let (mut t, a, _, _) = fixture();
        t.validate_published_user_view(a).unwrap();
        assert!(t.object_plans.authority.contains(&a));
        t.clear_view_perm(a, 0xc000, 1).unwrap();
        assert!(!t.object_plans.authority.contains(&a));
        t.validate_published_user_view(a).unwrap();
        t.set_view_stack_window(a, 0x5000, 0x8000).unwrap();
        assert!(!t.object_plans.authority.contains(&a));
        t.validate_published_user_view(a).unwrap();
        t.issue_cleanup_token();
        assert!(!t.object_plans.authority.contains(&a));
    }
}
