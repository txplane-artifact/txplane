//! Runtime image candidate selection. Source authority is rechecked before every cache lookup.
use super::{
    execution_profile_builder::referenced_bytes,
    execution_image::{self, PreparedRuntimeImage},
};
use crate::{
    abi::Artifact,
    error::{ChainError, ErrorCode},
};
use chain_vm_api::RuntimeCandidate;
use sha2::{Digest, Sha256};
#[cfg(feature = "foundation-e2e")]
use std::sync::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use txplane_abi::suite::stable_v1::{
    artifact::ModuleRefV1,
    kernel_config::{
        self, ConfigTableKindV1 as T, ReplayPlanV1, ReplayTableCountsV1, ReplayTableKindV1 as R,
    },
};

/// Borrowed raw inputs for synchronous activation. This avoids copying source
/// bodies just to query the cache; it does not confer validation authority.
#[derive(Clone, Copy)]
pub(super) struct CandidateSource<'a> {
    pub activate_at_height: u64,
    pub config: &'a crate::abi::KernelConfigSnapshot,
    pub kernel_artifact: &'a Artifact,
    pub referenced_artifacts: &'a [Artifact],
}

impl<'a> From<&'a RuntimeCandidate> for CandidateSource<'a> {
    fn from(candidate: &'a RuntimeCandidate) -> Self {
        Self {
            activate_at_height: candidate.activate_at_height,
            config: &candidate.config,
            kernel_artifact: &candidate.kernel_artifact,
            referenced_artifacts: &candidate.referenced_artifacts,
        }
    }
}

struct Pending {
    key: [u8; 32],
    height: u64,
    version: u64,
    worker: JoinHandle<Result<TimedImage, ChainError>>,
}

struct TimedImage {
    image: PreparedRuntimeImage,
    started: Instant,
    finished: Instant,
}

fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CandidateMetrics {
    pub cache_hit: bool,
    pub background: bool,
    pub invalidated_previous: bool,
    pub profile_builds: u64,
    pub module_links: u64,
    pub prepare_ns: u64,
    pub overlap_ns: u64,
    pub exposed_ns: u64,
    pub activation_wait_ns: u64,
}

/// Explicit, bounded handoff of validated immutable images between independent
/// runners. The source key is recomputed from the actual active Kernel, module
/// artifacts and configuration before every lookup; no transaction state lives
/// in this cache.
#[cfg(feature = "foundation-e2e")]
#[derive(Clone, Default)]
pub struct SharedImmutableRuntimeCache(Arc<Mutex<SharedProofState>>);

#[cfg(feature = "foundation-e2e")]
#[derive(Default)]
struct SharedProofState {
    images: BTreeMap<[u8; 32], Arc<PreparedRuntimeImage>>,
    hits: u64,
}

#[cfg(feature = "foundation-e2e")]
impl SharedImmutableRuntimeCache {
    fn get(&self, key: &[u8; 32]) -> Option<Arc<PreparedRuntimeImage>> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let image = state.images.get(key).cloned();
        state.hits += u64::from(image.is_some());
        image
    }

    fn insert(&self, key: [u8; 32], image: Arc<PreparedRuntimeImage>) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.images.contains_key(&key) && state.images.len() >= 32 {
            let oldest = *state.images.keys().next().expect("full cache has an entry");
            state.images.remove(&oldest);
        }
        state.images.insert(key, image);
    }

    /// Observable setup evidence; these counts never enter transaction timing.
    pub fn stats(&self) -> (u64, usize) {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.hits, state.images.len())
    }
}

/// A bounded cache of current/next immutable images. No execution state lives here.
#[derive(Default)]
pub struct RuntimeCandidateCache {
    completed_links: u64,
    code: super::execution_code::ModuleCodeCache,
    images: BTreeMap<[u8; 32], Arc<PreparedRuntimeImage>>,
    pending: Option<Pending>,
    invalidated: bool,
    builds: Arc<AtomicU64>,
    #[cfg(feature = "foundation-e2e")]
    shared_immutable: Option<SharedImmutableRuntimeCache>,
}

impl RuntimeCandidateCache {
    #[cfg(feature = "foundation-e2e")]
    pub fn with_shared_immutable(mut self, shared: SharedImmutableRuntimeCache) -> Self {
        self.shared_immutable = Some(shared);
        self
    }

    fn shared_image(
        &self,
        source: CandidateSource<'_>,
        key: &[u8; 32],
    ) -> Option<Arc<PreparedRuntimeImage>> {
        #[cfg(feature = "foundation-e2e")]
        if let Some(shared) = &self.shared_immutable {
            return shared.get(&shared_source_key(source, *key));
        }
        let _ = (source, key);
        None
    }

    fn publish_shared(
        &self,
        source: CandidateSource<'_>,
        key: [u8; 32],
        image: Arc<PreparedRuntimeImage>,
    ) {
        #[cfg(feature = "foundation-e2e")]
        if let Some(shared) = &self.shared_immutable {
            shared.insert(shared_source_key(source, key), image);
        }
        #[cfg(not(feature = "foundation-e2e"))]
        let _ = (source, key, image);
    }

    pub fn total_module_links(&self) -> u64 {
        self.completed_links + self.code.link_count()
    }
    pub fn cancel(&mut self) {
        if self.pending.take().is_some() {
            self.invalidated = true;
        }
        // Detached obsolete work owns only immutable inputs and has no publish
        // capability. Its result cannot mutate this cache or the running VM.
    }

    pub fn prepare(&mut self, candidate: RuntimeCandidate) -> Result<(), ChainError> {
        let key = active_source_key(&candidate)?;
        if let Some(pending) = self.pending.as_mut()
            && pending.key == key
            && pending.height == candidate.activate_at_height
        {
            // Provenance changed, not the next active revision. Keep the worker;
            // activate() revalidates the latest source and rebinds its Profile seal.
            pending.version = candidate.config.object_version;
            return Ok(());
        }
        self.cancel();
        if self.images.contains_key(&key) {
            return Ok(());
        }
        if let Some(image) = self.shared_image((&candidate).into(), &key) {
            self.images.insert(key, image);
            return Ok(());
        }
        let height = candidate.activate_at_height;
        let version = candidate.config.object_version;
        let code = self.code.clone();
        // Borrow only immutable images already in the cache. The VM rechecks every proof dependency.
        let previous = self
            .images
            .values()
            .max_by_key(|image| image.modules.len())
            .map(|image| image.vm_image());
        let builds = Arc::clone(&self.builds);
        let worker = thread::Builder::new()
            .name("txplane-runtime-candidate".into())
            .spawn(move || {
                let started = Instant::now();
                builds.fetch_add(1, Ordering::Relaxed);
                let image = execution_image::derive_cached_reusing(
                    &candidate.config,
                    &candidate.kernel_artifact,
                    &candidate.referenced_artifacts,
                    Some(&code),
                    previous.as_deref(),
                )?;
                Ok(TimedImage {
                    image,
                    started,
                    finished: Instant::now(),
                })
            })
            .map_err(|error| invalid(format!("cannot start candidate: {error}")))?;
        self.pending = Some(Pending {
            key,
            height,
            version,
            worker,
        });
        Ok(())
    }

    pub fn activate(
        &mut self,
        candidate: &RuntimeCandidate,
    ) -> Result<(PreparedRuntimeImage, CandidateMetrics), ChainError> {
        self.activate_source(candidate.into())
    }

    pub(super) fn activate_source(
        &mut self,
        candidate: CandidateSource<'_>,
    ) -> Result<(PreparedRuntimeImage, CandidateMetrics), ChainError> {
        let key = source_key(candidate)?;
        // Running the current revision must not consume/cancel preparation of
        // a future revision. This is also used by ordinary transaction creation.
        let future_pending = self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.height > candidate.activate_at_height);
        let mut metrics = CandidateMetrics {
            invalidated_previous: !future_pending && std::mem::take(&mut self.invalidated),
            ..Default::default()
        };
        if let Some(image) = self.images.get(&key) {
            metrics.cache_hit = true;
            metrics.profile_builds = self.builds.load(Ordering::Relaxed);
            metrics.module_links = self.code.link_count();
            let rebound = image.rebind(candidate.config.object_version)?;
            if !Arc::ptr_eq(&image.vm_image(), &rebound.vm_image()) {
                self.images.insert(key, Arc::new(rebound.clone()));
            }
            return Ok((rebound, metrics));
        }
        if let Some(image) = self.shared_image(candidate, &key) {
            metrics.cache_hit = true;
            let rebound = image.rebind(candidate.config.object_version)?;
            self.images.insert(key, Arc::new(rebound.clone()));
            return Ok((rebound, metrics));
        }
        let matching = self.pending.as_ref().is_some_and(|pending| {
            pending.key == key && pending.height == candidate.activate_at_height
        });
        let image = if matching {
            metrics.background = true;
            let barrier = Instant::now();
            let prepared = self
                .pending
                .take()
                .expect("matching candidate")
                .worker
                .join()
                .map_err(|_| invalid("candidate worker panicked"))??;
            metrics.activation_wait_ns = nanos(barrier.elapsed());
            metrics.prepare_ns = nanos(prepared.finished.duration_since(prepared.started));
            metrics.overlap_ns = nanos(
                barrier
                    .min(prepared.finished)
                    .saturating_duration_since(prepared.started),
            );
            metrics.exposed_ns = metrics.prepare_ns.saturating_sub(metrics.overlap_ns);
            prepared.image
        } else {
            if !future_pending {
                self.cancel();
                metrics.invalidated_previous |= std::mem::take(&mut self.invalidated);
            }
            // Never execute yesterday's revision at a new activation boundary.
            self.builds.fetch_add(1, Ordering::Relaxed);
            let started = Instant::now();
            let previous = self
                .images
                .values()
                .max_by_key(|image| image.modules.len())
                .map(|image| image.vm_image());
            let image = execution_image::derive_cached_reusing(
                candidate.config,
                candidate.kernel_artifact,
                candidate.referenced_artifacts,
                Some(&self.code),
                previous.as_deref(),
            )?;
            metrics.prepare_ns = nanos(started.elapsed());
            metrics.exposed_ns = metrics.prepare_ns;
            metrics.activation_wait_ns = metrics.prepare_ns;
            image
        };
        if self.images.len() >= 2 {
            self.images.clear();
        }
        let rebound = image.rebind(candidate.config.object_version)?;
        let image = Arc::new(rebound.clone());
        self.publish_shared(candidate, key, Arc::clone(&image));
        self.images.insert(key, image);
        metrics.profile_builds = self.builds.load(Ordering::Relaxed);
        metrics.module_links = self.code.link_count();
        Ok((rebound, metrics))
    }

    pub fn clear(&mut self) {
        self.completed_links += self.code.link_count();
        self.cancel();
        self.images.clear();
        // Obsolete workers retain the old immutable cache, not this new one.
        self.code = Default::default();
        self.builds = Default::default();
    }
}

/// Private lookup identity, not a wire digest. Ignore future schedules and
/// provenance-only versions, while binding all active rows and actual source
/// bytes. The authoritative wire identity still comes from the ABI encoder.
fn active_source_key(candidate: &RuntimeCandidate) -> Result<[u8; 32], ChainError> {
    source_key(candidate.into())
}

/// Cross-runner reuse has the stricter identity requested by the acceptance
/// harness: exact persistent configuration and all supplied artifact identities,
/// in addition to the validated active-runtime source key.
#[cfg(feature = "foundation-e2e")]
fn shared_source_key(candidate: CandidateSource<'_>, active_key: [u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"TxPlane/T9SharedImmutableProofV1\0");
    hash.update(active_key);
    hash.update(candidate.config.object_id.to_le_bytes());
    hash.update(candidate.config.object_version.to_le_bytes());
    hash.update(candidate.config.block_height.to_le_bytes());
    hash.update((candidate.config.encoded.len() as u64).to_le_bytes());
    hash.update(&candidate.config.encoded);
    for object in &candidate.config.referenced_objects {
        hash.update(object.object_id.to_le_bytes());
        hash.update(object.object_version.to_le_bytes());
        hash.update(object.object_type_id.to_le_bytes());
        hash.update((object.data.len() as u64).to_le_bytes());
        hash.update(&object.data);
    }
    hash.update(candidate.kernel_artifact.id.to_le_bytes());
    hash_artifact(&mut hash, candidate.kernel_artifact);
    for artifact in candidate.referenced_artifacts {
        hash.update(artifact.id.to_le_bytes());
        hash_artifact(&mut hash, artifact);
    }
    hash.finalize().into()
}

fn source_key(candidate: CandidateSource<'_>) -> Result<[u8; 32], ChainError> {
    let snapshot = candidate.config;
    if candidate.activate_at_height != snapshot.block_height {
        return Err(invalid("candidate height mismatch"));
    }
    let config = kernel_config::KernelDomainConfigV2::decode_and_validate(&snapshot.encoded)
        .map_err(invalid)?;
    if config.object_version() != snapshot.object_version {
        return Err(invalid("source version mismatch"));
    }
    let updates = (0..config.scheduled_updates.count)
        .map(|i| {
            kernel_config::scheduled_update_at(&snapshot.encoded, config, i)
                .ok_or_else(|| invalid("missing schedule"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let replay = ReplayPlanV1::new(
        &updates,
        snapshot.block_height,
        config.base_kernel_release_ref,
        ReplayTableCountsV1::from_config(&config),
    )
    .map_err(invalid)?;
    let kernel = replay.kernel_release_ref();
    if kernel.artifact_id != candidate.kernel_artifact.id || kernel.artifact_version != 1 {
        return Err(invalid("active kernel source mismatch"));
    }
    let mut hash = Sha256::new();
    hash.update(b"TxPlane/T10ActiveSourceV2\0");
    hash.update(txplane_abi::suite::stable_v1::SUITE_ID.to_le_bytes());
    hash.update(config.trace_level.to_le_bytes());
    hash_artifact(&mut hash, candidate.kernel_artifact);
    let mut object_ids = BTreeSet::new();
    for object in &snapshot.referenced_objects {
        if !object_ids.insert(object.object_id) {
            return Err(invalid("duplicate persistent config object"));
        }
    }
    for reference in [
        config.cost_schedule_ref,
        config.resource_limits_ref,
        config.object_type_directory_ref,
    ] {
        let bytes = referenced_bytes(snapshot, reference)?;
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    }
    let mut artifacts_by_id = BTreeMap::new();
    for item in candidate.referenced_artifacts {
        if artifacts_by_id.insert(item.id, item).is_some() {
            return Err(invalid("duplicate module artifact"));
        }
    }
    let mut active_modules = BTreeSet::new();
    for (tag, table, replay_kind) in [
        (0u8, T::PolicyModules, None),
        (1, T::FunctionModules, Some(R::FunctionModules)),
        (2, T::FunctionKCalls, Some(R::FunctionKCalls)),
        (3, T::KCallSecurity, Some(R::KCallSecurity)),
        (4, T::SecurityModules, Some(R::SecurityModules)),
        (5, T::SystemHooks, Some(R::SystemHooks)),
        (6, T::ErrorCodes, Some(R::ErrorCodes)),
    ] {
        hash.update([tag]);
        let reference = config.table(table);
        for index in 0..reference.count {
            if let Some(kind) = replay_kind {
                if !replay.row_is_active(kind, index).map_err(invalid)? {
                    continue;
                }
            }
            let start = reference.offset as usize + index as usize * reference.entry_size as usize;
            let row = &snapshot.encoded[start..start + reference.entry_size as usize];
            hash.update([1]);
            hash.update(row);
            if matches!(
                table,
                T::PolicyModules | T::FunctionModules | T::SecurityModules
            ) {
                let module = ModuleRefV1::from_le_bytes(row)
                    .ok_or_else(|| invalid("malformed module ref"))?;
                if module.artifact_version != 1 {
                    return Err(invalid("module is not immutable version 1"));
                }
                active_modules.insert(module.artifact_id);
            }
        }
        hash.update([0]);
    }
    for id in active_modules {
        let artifact = artifacts_by_id
            .get(&id)
            .ok_or_else(|| invalid("active module missing from snapshot"))?;
        hash_artifact(&mut hash, artifact);
    }
    Ok(hash.finalize().into())
}

fn hash_artifact(hash: &mut Sha256, artifact: &Artifact) {
    hash.update([artifact.kind as u8, artifact.format as u8]);
    hash.update((artifact.content.len() as u64).to_le_bytes());
    hash.update(artifact.content.sha256());
}

fn invalid(message: impl std::fmt::Debug) -> ChainError {
    ChainError::new(
        ErrorCode::InvalidAbi,
        format!("Runtime candidate: {message:?}"),
    )
}

#[cfg(test)]
mod tests {
    use super::super::execution_profile_builder::tests::candidate_fixture;
    use super::*;

    #[test]
    #[cfg(feature = "foundation-e2e")]
    fn t9_shared_proof_reuses_only_exact_source_across_caches() {
        let shared = SharedImmutableRuntimeCache::default();
        let source = candidate_fixture(&[60001], false);
        let mut first = RuntimeCandidateCache::default().with_shared_immutable(shared.clone());
        let (built, first_metrics) = first.activate(&source).unwrap();
        assert!(!first_metrics.cache_hit);

        let mut second = RuntimeCandidateCache::default().with_shared_immutable(shared.clone());
        second.prepare(source.clone()).unwrap();
        assert!(
            second.pending.is_none(),
            "shared proof avoids a new prepare worker"
        );
        let (reused, metrics) = second.activate(&source).unwrap();
        assert!(metrics.cache_hit);
        assert!(Arc::ptr_eq(&built.vm_image(), &reused.vm_image()));
        assert!(shared.stats().0 > 0);

        let changed_config = candidate_fixture(&[60002], false);
        let mut third = RuntimeCandidateCache::default().with_shared_immutable(shared.clone());
        let (rebuilt, metrics) = third.activate(&changed_config).unwrap();
        assert!(!metrics.cache_hit);
        assert!(!Arc::ptr_eq(&built.vm_image(), &rebuilt.vm_image()));

        let mut changed_version = source.clone();
        version(&mut changed_version, 1);
        let mut versioned = RuntimeCandidateCache::default().with_shared_immutable(shared.clone());
        let (_, metrics) = versioned.activate(&changed_version).unwrap();
        assert!(!metrics.cache_hit, "persistent config identity changed");

        let mut changed_kernel = source.clone();
        changed_kernel.kernel_artifact.content[0] ^= 1;
        let mut fourth = RuntimeCandidateCache::default().with_shared_immutable(shared);
        assert!(fourth.activate(&changed_kernel).is_err());
    }

    fn version(candidate: &mut RuntimeCandidate, version: u64) {
        candidate.config.object_version = version;
        let header =
            kernel_config::KernelDomainConfigV2::decode_and_validate(&candidate.config.encoded)
                .unwrap()
                .with_object_version(version);
        candidate.config.encoded[..kernel_config::KernelDomainConfigV2::BYTE_LEN]
            .copy_from_slice(&header.to_le_bytes());
    }

    fn scheduled(heights: &[u64], height: u64) -> RuntimeCandidate {
        let errors: Vec<_> = (0..heights.len()).map(|i| 60001 + i as u32).collect();
        let mut candidate = candidate_fixture(&errors, false);
        let old =
            kernel_config::KernelDomainConfigV2::decode_and_validate(&candidate.config.encoded)
                .unwrap();
        let errors = candidate.config.encoded[old.error_codes.offset as usize..].to_vec();
        let updates: Vec<u8> = heights
            .iter()
            .enumerate()
            .flat_map(|(i, h)| {
                let mut row = kernel_config::ScheduledConfigUpdateV1::with_height(*h);
                row.error_first = i as u32;
                row.error_count = 1;
                row.to_le_bytes()
            })
            .collect();
        let base = kernel_config::KernelDomainConfigV2::BYTE_LEN as u32;
        let mut header = old;
        header.scheduled_updates = kernel_config::ConfigTableRefV1::new(
            base,
            heights.len() as u32,
            heights.len() as u32,
            kernel_config::ScheduledConfigUpdateV1::BYTE_LEN as u32,
        );
        header.error_codes.offset = base + updates.len() as u32;
        header.total_size = base + updates.len() as u32 + errors.len() as u32;
        candidate.config.encoded = vec![0; header.total_size as usize];
        header
            .encode_fixed(
                &mut candidate.config.encoded,
                [&[], &updates, &[], &[], &[], &[], &[], &errors, &[]],
            )
            .unwrap();
        candidate.config.block_height = height;
        candidate.activate_at_height = height;
        candidate
    }

    #[test]
    fn pending_survives_version_only_and_later_schedule_changes() {
        for append_later in [false, true] {
            let mut candidate = scheduled(&[20], 20);
            version(&mut candidate, 7);
            let mut cache = RuntimeCandidateCache::default();
            cache.prepare(candidate.clone()).unwrap();
            let worker = cache.pending.as_ref().unwrap().worker.thread().id();

            let mut latest = if append_later {
                scheduled(&[20, 22], 20)
            } else {
                candidate.clone()
            };
            version(&mut latest, 8);
            assert_eq!(
                active_source_key(&candidate).unwrap(),
                active_source_key(&latest).unwrap()
            );
            cache.prepare(latest.clone()).unwrap();
            let pending = cache.pending.as_ref().unwrap();
            assert_eq!(
                pending.worker.thread().id(),
                worker,
                "unchanged candidate must retain its worker"
            );
            assert_eq!(pending.version, 8);
            assert!(!cache.invalidated);

            let (hot, metrics) = cache.activate(&latest).unwrap();
            let (cold, _) = RuntimeCandidateCache::default().activate(&latest).unwrap();
            assert!(metrics.background);
            assert!(!metrics.invalidated_previous);
            assert_eq!(metrics.profile_builds, 1);
            assert_eq!(hot.profile, cold.profile, "activation must rebind to V8");
        }
    }

    #[test]
    fn same_height_changed_content_replaces_pending() {
        let mut candidate = candidate_fixture(&[60001], false);
        candidate.config.block_height = 20;
        candidate.activate_at_height = 20;
        let mut cache = RuntimeCandidateCache::default();
        cache.prepare(candidate).unwrap();
        let worker = cache.pending.as_ref().unwrap().worker.thread().id();
        let mut latest = candidate_fixture(&[60002], false);
        latest.config.block_height = 20;
        latest.activate_at_height = 20;
        cache.prepare(latest.clone()).unwrap();
        assert_ne!(cache.pending.as_ref().unwrap().worker.thread().id(), worker);
        let (hot, metrics) = cache.activate(&latest).unwrap();
        assert!(metrics.background && metrics.invalidated_previous);
        assert_eq!(
            hot.profile,
            RuntimeCandidateCache::default()
                .activate(&latest)
                .unwrap()
                .0
                .profile
        );
    }

    #[test]
    fn mismatched_source_version_rejects_prepare_without_discarding_pending() {
        let mut candidate = scheduled(&[20], 20);
        version(&mut candidate, 7);
        let mut cache = RuntimeCandidateCache::default();
        cache.prepare(candidate.clone()).unwrap();
        let worker = cache.pending.as_ref().unwrap().worker.thread().id();
        let mut invalid = candidate.clone();
        invalid.config.object_version = 8;
        assert!(cache.prepare(invalid).is_err());
        let pending = cache.pending.as_ref().unwrap();
        assert_eq!(pending.worker.thread().id(), worker);
        assert_eq!(pending.version, 7);
        let (_, metrics) = cache.activate(&candidate).unwrap();
        assert!(metrics.background && !metrics.invalidated_previous);
        assert_eq!(metrics.profile_builds, 1);
    }

    #[test]
    fn t10_appending_height15_after20_and22_invalidates_the_nearest_candidate() {
        let mut cache = RuntimeCandidateCache::default();
        cache.prepare(scheduled(&[20, 22], 20)).unwrap();
        let worker = cache.pending.as_ref().unwrap().worker.thread().id();
        let mut earlier = scheduled(&[20, 22, 15], 15);
        version(&mut earlier, 1);
        cache.prepare(earlier.clone()).unwrap();
        assert_ne!(cache.pending.as_ref().unwrap().worker.thread().id(), worker);
        let (hot, metrics) = cache.activate(&earlier).unwrap();
        let (cold, _) = RuntimeCandidateCache::default().activate(&earlier).unwrap();
        assert!(metrics.invalidated_previous);
        assert_eq!(hot.profile, cold.profile);
        let at20 = cache.activate(&scheduled(&[20, 22, 15], 20)).unwrap().0;
        assert_ne!(hot.active_revision_digest(), at20.active_revision_digest());
    }

    #[test]
    #[cfg(feature = "workload-measurement")]
    fn kernel_parse_probe_observes_rebuild_but_not_cached_activation() {
        use crate::workload_stages::{self as stages, Session};

        for count_only in [false, true] {
            let candidate = candidate_fixture(&[60001], false);
            let mut cache = RuntimeCandidateCache::default();
            let session = if count_only {
                Session::start_count()
            } else {
                Session::start()
            };
            let clock = Instant::now();
            for (index, expected_hit) in [false, true, false].into_iter().enumerate() {
                if index == 2 {
                    cache.clear();
                }
                stages::begin(clock);
                let start = u64::try_from(clock.elapsed().as_nanos()).unwrap();
                {
                    let _profile = stages::span("vm.profile_prepare");
                    let (_, metrics) = cache.activate(&candidate).unwrap();
                    assert_eq!(metrics.cache_hit, expected_hit);
                }
                stages::finish(
                    u64::try_from(index).unwrap() + 1,
                    start,
                    u64::try_from(clock.elapsed().as_nanos()).unwrap(),
                );
            }
            let records = serde_json::to_value(session.finish()).unwrap();
            for (index, expected_parses) in [1, 0, 1].into_iter().enumerate() {
                let record = &records[index];
                assert!(record["error"].is_null());
                let rows = record[if count_only { "counts" } else { "spans" }]
                    .as_array()
                    .unwrap();
                let parses: Vec<_> = rows
                    .iter()
                    .filter(|row| row["name"] == "vm.kernel_validate_parse")
                    .collect();
                assert_eq!(
                    parses.len(),
                    expected_parses,
                    "activation {index}, count={count_only}"
                );
                for parse in parses {
                    if count_only {
                        assert_eq!(parse["count"], 1);
                        assert!(record["spans"].as_array().unwrap().is_empty());
                    } else {
                        assert_eq!(parse["parent_span_id"], 0);
                        assert!(
                            parse["end_ns"].as_u64().unwrap()
                                >= parse["start_ns"].as_u64().unwrap()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn cached_kernel_parse_survives_rebind_but_not_eviction_or_bad_source() {
        use super::super::execution_profile_builder::KERNEL_PARSES;
        let mut candidate = candidate_fixture(&[60001], false);
        let mut cache = RuntimeCandidateCache::default();
        KERNEL_PARSES.with(|count| count.set(0));
        let (first, _) = cache.activate(&candidate).unwrap();
        assert_eq!(KERNEL_PARSES.with(std::cell::Cell::get), 1);
        for next_version in [candidate.config.object_version, 19, 0] {
            version(&mut candidate, next_version);
            let (reused, metrics) = cache.activate(&candidate).unwrap();
            assert!(metrics.cache_hit);
            assert!(std::ptr::eq(
                first.vm_image().selected_kernel().unwrap(),
                reused.vm_image().selected_kernel().unwrap()
            ));
            assert_eq!(KERNEL_PARSES.with(std::cell::Cell::get), 1);
        }
        let mut corrupt = candidate.clone();
        // Same claimed identity cannot borrow the old parsed Kernel.
        corrupt.kernel_artifact.content[0] ^= 1;
        assert!(cache.activate(&corrupt).is_err());
        assert!(RuntimeCandidateCache::default().activate(&corrupt).is_err());
        let mut wrong_kind = candidate.clone();
        wrong_kind.kernel_artifact.kind = crate::abi::ArtifactKind::UserContract;
        assert!(cache.activate(&wrong_kind).is_err());

        cache.clear();
        let (rebuilt, metrics) = cache.activate(&candidate).unwrap();
        assert!(!metrics.cache_hit);
        assert!(!std::ptr::eq(
            first.vm_image().selected_kernel().unwrap(),
            rebuilt.vm_image().selected_kernel().unwrap()
        ));
        assert_eq!(
            first.vm_image().selected_kernel().unwrap().data(),
            rebuilt.vm_image().selected_kernel().unwrap().data()
        );
        assert_eq!(KERNEL_PARSES.with(std::cell::Cell::get), 2);
    }

    #[test]
    fn source_version_and_future_schedule_keep_hot_active_identity() {
        let mut candidate = candidate_fixture(&[60001], true);
        let mut cache = RuntimeCandidateCache::default();
        let (first, _) = cache.activate(&candidate).unwrap();
        let historical_candidate = candidate.clone();
        version(&mut candidate, 1);
        let header =
            kernel_config::KernelDomainConfigV2::decode_and_validate(&candidate.config.encoded)
                .unwrap();
        let offset = header.scheduled_updates.offset as usize;
        candidate.config.encoded[offset..offset + 8].copy_from_slice(&20u64.to_le_bytes());
        let (second, metrics) = cache.activate(&candidate).unwrap();
        assert!(metrics.cache_hit);
        assert_eq!(metrics.profile_builds, 1);
        assert_eq!(
            first.active_revision_digest(),
            second.active_revision_digest()
        );
        assert_ne!(first.profile_seal_digest(), second.profile_seal_digest());
        assert!(Arc::ptr_eq(&first.modules, &second.modules));
        let (repeated, metrics) = cache.activate(&candidate).unwrap();
        assert!(metrics.cache_hit);
        assert!(Arc::ptr_eq(&second.vm_image(), &repeated.vm_image()));
        // Historical source versions must still get their own correctly sealed header.
        let (historical, _) = cache.activate(&historical_candidate).unwrap();
        assert_eq!(historical.profile, first.profile);
        let (current, _) = cache.activate(&candidate).unwrap();
        assert_eq!(current.profile, repeated.profile);
    }

    #[test]
    fn h9_to_h10_matches_cold_and_does_not_hit_old_profile() {
        let mut candidate = candidate_fixture(&[60001], true);
        let mut cache = RuntimeCandidateCache::default();
        let (before, _) = cache.activate(&candidate).unwrap();
        candidate.config.block_height = 10;
        candidate.activate_at_height = 10;
        let (warm, metrics) = cache.activate(&candidate).unwrap();
        let (cold, _) = RuntimeCandidateCache::default()
            .activate(&candidate)
            .unwrap();
        assert_ne!(
            before.active_revision_digest(),
            warm.active_revision_digest()
        );
        assert_eq!(warm.profile, cold.profile);
        assert!(!metrics.cache_hit);
    }

    #[test]
    fn earlier_candidate_invalidates_later_background_work() {
        let mut candidate = candidate_fixture(&[60001], true);
        candidate.config.block_height = 20;
        candidate.activate_at_height = 20;
        let mut cache = RuntimeCandidateCache::default();
        cache.prepare(candidate.clone()).unwrap();
        candidate.config.block_height = 15;
        candidate.activate_at_height = 15;
        cache.prepare(candidate.clone()).unwrap();
        let (image, metrics) = cache.activate(&candidate).unwrap();
        assert!(metrics.background && metrics.invalidated_previous);
        assert_eq!(
            image.profile,
            RuntimeCandidateCache::default()
                .activate(&candidate)
                .unwrap()
                .0
                .profile
        );
    }

    #[test]
    fn mismatched_source_versions_fail_even_on_a_cache_hit() {
        let mut candidate = candidate_fixture(&[60001], false);
        let mut cache = RuntimeCandidateCache::default();
        cache.activate(&candidate).unwrap();
        candidate.config.object_version += 1;
        assert!(cache.activate(&candidate).is_err());
    }
}

#[cfg(test)]
mod migrated_candidate_tests {
    use super::super::adapter::TxPlaneRv32Factory;
    use super::super::execution_profile_builder::tests::candidate_fixture;
    use super::*;
    use crate::abi::ExecutionPackage;
    use chain_vm_api::VmFactory;
    const SUITE: u32 = txplane_abi::suite::stable_v1::SUITE_ID;

    fn tampered_candidate(candidate: &RuntimeCandidate) -> RuntimeCandidate {
        let original_sha256 = *candidate.kernel_artifact.content.sha256();
        let mut corrupt = candidate.clone();
        corrupt.kernel_artifact.content[0] ^= 1;
        assert_ne!(*corrupt.kernel_artifact.content.sha256(), original_sha256);
        assert_eq!(*candidate.kernel_artifact.content.sha256(), original_sha256);
        assert_eq!(corrupt.kernel_artifact.id, candidate.kernel_artifact.id);
        assert_eq!(
            corrupt.kernel_artifact.digest,
            candidate.kernel_artifact.digest
        );
        assert_eq!(
            corrupt.kernel_artifact.content.len(),
            candidate.kernel_artifact.content.len()
        );
        assert!(!corrupt.kernel_artifact.has_valid_digest());
        corrupt
    }

    #[test]
    fn tampered_activation_is_rejected_cold_and_warm() {
        use super::super::adapter::TxPlaneRv32Factory;

        let candidate = candidate_fixture(&[60001], true);
        let corrupt = tampered_candidate(&candidate);
        let mut cold_factory = TxPlaneRv32Factory::from_environment().unwrap();
        let mut warm_factory = TxPlaneRv32Factory::from_environment().unwrap();
        let admitted = warm_factory.activate_candidate(SUITE, &candidate).unwrap();
        assert!(!admitted.cache_hit);
        let cold = cold_factory.activate_candidate(SUITE, &corrupt);
        let warm = warm_factory.activate_candidate(SUITE, &corrupt);
        let restored = warm_factory.activate_candidate(SUITE, &candidate).unwrap();
        assert!(restored.cache_hit);
        assert_eq!(
            restored.active_revision_digest,
            admitted.active_revision_digest
        );

        let reused_old_revision = warm.as_ref().is_ok_and(|activation| {
            activation.cache_hit
                && activation.active_revision_digest == admitted.active_revision_digest
        });
        let cold_error = cold.err().map(|error| error.code);
        let warm_error = warm.err().map(|error| error.code);
        eprintln!(
            "activation tamper: cold={cold_error:?}, warm={warm_error:?}, reused_old_revision={reused_old_revision}"
        );
        assert!(
            cold_error.is_some(),
            "corrupt candidate must fail cold admission"
        );
        assert_eq!(
            warm_error, cold_error,
            "cache hit must not bypass candidate rejection"
        );
    }

    #[test]
    fn tampered_background_candidate_is_rejected_cold_and_warm() {
        use super::super::adapter::TxPlaneRv32Factory;

        let candidate = candidate_fixture(&[60001], true);
        let corrupt = tampered_candidate(&candidate);
        let mut cold_factory = TxPlaneRv32Factory::from_environment().unwrap();
        let mut warm_factory = TxPlaneRv32Factory::from_environment().unwrap();
        let admitted = warm_factory.activate_candidate(SUITE, &candidate).unwrap();
        // Either synchronous rejection or rejection when joining preparation is valid.
        // Always activate a successfully prepared candidate so no worker is left pending.
        let cold = cold_factory
            .prepare_candidate(SUITE, corrupt.clone())
            .and_then(|()| cold_factory.activate_candidate(SUITE, &corrupt));
        let warm = warm_factory
            .prepare_candidate(SUITE, corrupt.clone())
            .and_then(|()| warm_factory.activate_candidate(SUITE, &corrupt));
        let restored = warm_factory.activate_candidate(SUITE, &candidate).unwrap();
        assert!(restored.cache_hit);
        assert_eq!(
            restored.active_revision_digest,
            admitted.active_revision_digest
        );

        let reused_old_revision = warm.as_ref().is_ok_and(|activation| {
            activation.cache_hit
                && activation.active_revision_digest == admitted.active_revision_digest
        });
        let cold_error = cold.err().map(|error| error.code);
        let warm_error = warm.err().map(|error| error.code);
        eprintln!(
            "background tamper: cold={cold_error:?}, warm={warm_error:?}, reused_old_revision={reused_old_revision}"
        );
        assert!(
            cold_error.is_some(),
            "corrupt background candidate must be rejected"
        );
        assert_eq!(
            warm_error, cold_error,
            "cached preparation must not hide invalid input"
        );
    }

    fn at_height(mut candidate: RuntimeCandidate, height: u64) -> RuntimeCandidate {
        candidate.activate_at_height = height;
        candidate.config.block_height = height;
        candidate
    }

    #[test]
    fn activation_without_object_version_change_matches_cold_runtime() {
        let before = candidate_fixture(&[60001], true);
        let due = at_height(before.clone(), 10);
        let mut cache = RuntimeCandidateCache::default();
        let (old, _) = cache.activate(&before).unwrap();
        let (warm, metrics) = cache.activate(&due).unwrap();
        let (cold, _) = RuntimeCandidateCache::default().activate(&due).unwrap();
        assert_ne!(old.active_revision_digest(), cold.active_revision_digest());
        assert_eq!(warm.active_revision_digest(), cold.active_revision_digest());
        assert!(!metrics.cache_hit);
        assert!(cache.activate(&at_height(due, 11)).unwrap().1.cache_hit);
        assert_eq!(
            cache.activate(&before).unwrap().0.active_revision_digest(),
            old.active_revision_digest()
        );
    }

    #[test]
    fn due_background_candidate_is_not_hidden_by_old_active_image() {
        let before = candidate_fixture(&[60001], true);
        let due = at_height(before.clone(), 10);
        let mut cache = RuntimeCandidateCache::default();
        cache.activate(&before).unwrap();
        cache.prepare(due.clone()).unwrap();
        let (warm, metrics) = cache.activate(&due).unwrap();
        let (cold, _) = RuntimeCandidateCache::default().activate(&due).unwrap();
        assert!(metrics.background);
        assert_eq!(warm.active_revision_digest(), cold.active_revision_digest());
    }

    #[test]
    fn current_execution_preserves_next_worker_and_its_activation_measurements() {
        let before = candidate_fixture(&[60001], true);
        let due = at_height(before.clone(), 10);
        let mut cache = RuntimeCandidateCache::default();
        cache.prepare(due.clone()).unwrap();
        let worker = cache.pending.as_ref().unwrap().worker.thread().id();
        let (_, cold) = cache.activate(&before).unwrap();
        assert!(cold.prepare_ns > 0 && !cold.background);
        assert_eq!(cold.exposed_ns, cold.prepare_ns);
        assert_eq!(cache.pending.as_ref().unwrap().worker.thread().id(), worker);
        let (_, warm) = cache.activate(&before).unwrap();
        assert!(warm.cache_hit);
        assert_eq!(warm.prepare_ns, 0);
        assert_eq!(cache.pending.as_ref().unwrap().worker.thread().id(), worker);
        let (_, activation) = cache.activate(&due).unwrap();
        assert!(activation.background && activation.prepare_ns > 0);
        assert_eq!(
            activation.exposed_ns + activation.overlap_ns,
            activation.prepare_ns
        );
        assert_eq!(activation.profile_builds, 2);
    }

    #[test]
    fn stale_background_candidate_cannot_cross_activation() {
        let before = candidate_fixture(&[60001], true);
        let due = at_height(before.clone(), 10);
        let mut cache = RuntimeCandidateCache::default();
        cache.prepare(before).unwrap();
        cache.prepare(due.clone()).unwrap();
        let (warm, metrics) = cache.activate(&due).unwrap();
        assert!(metrics.invalidated_previous);
        assert_eq!(
            warm.active_revision_digest(),
            RuntimeCandidateCache::default()
                .activate(&due)
                .unwrap()
                .0
                .active_revision_digest()
        );
    }

    fn package_from_candidate(candidate: RuntimeCandidate) -> ExecutionPackage {
        let environment = crate::abi::Environment {
            block_height: candidate.config.block_height,
            ..Default::default()
        };
        ExecutionPackage {
            transaction_id: 1,
            caller: 1,
            abi_suite_id: SUITE,
            kernel_config: Some(candidate.config),
            profile: Default::default(),
            kernel_artifact: Some(candidate.kernel_artifact.clone()),
            entry_artifact: candidate.kernel_artifact,
            referenced_artifacts: candidate.referenced_artifacts,
            domain_load_plans: vec![],
            contract_manifests: vec![],
            object_inputs: vec![],
            contract_imports: vec![],
            call_binding_imports: vec![],
            entry_runtime_records: vec![],
            entry_metadata: vec![],
            object_imports: vec![],
            bound_state_access: vec![],
            root_argument_access: vec![],
            environment,
            gas_payment: None,
            arguments: vec![],
            resource_limit: 1,
        }
    }

    #[test]
    #[cfg(feature = "workload-measurement")]
    fn warm_kernel_candidate_reuses_validation_and_rejects_wrong_binding() {
        use txplane_abi::support::host_cost::Session;
        let mut package = package_from_candidate(candidate_fixture(&[60001], false));
        let mut factory = TxPlaneRv32Factory::from_environment().unwrap();
        let session = Session::start();
        factory.prepare_runtime(&package).unwrap();
        assert!(session.finish()["validate.kernel_release_input_bytes"].0 > 0);
        let session = Session::start();
        for _ in 0..100 {
            factory.prepare_runtime(&package).unwrap();
        }
        let rows = session.finish();
        assert!(!rows.contains_key("validate.kernel_release_input_bytes"));
        assert!(!rows.contains_key("scan.kernel_txar_padding_pass"));
        package.kernel_artifact.as_mut().unwrap().id += 1;
        assert!(factory.prepare_runtime(&package).is_err());
    }

    #[test]
    fn tampered_transaction_runtime_is_rejected_cold_and_warm() {
        let candidate = candidate_fixture(&[60001], true);
        let corrupt = package_from_candidate(tampered_candidate(&candidate));
        let package = package_from_candidate(candidate);
        let mut warm_cache = TxPlaneRv32Factory::from_environment().unwrap();
        let admitted = warm_cache.prepare_runtime(&package).unwrap();
        let links_before = warm_cache.module_link_count();
        let mut cold_cache = TxPlaneRv32Factory::from_environment().unwrap();
        let cold = cold_cache.prepare_runtime(&corrupt);
        let warm = warm_cache.prepare_runtime(&corrupt);
        let restored = warm_cache.prepare_runtime(&package).unwrap();
        assert!(Arc::ptr_eq(&admitted.modules, &restored.modules));
        assert_eq!(warm_cache.module_link_count(), links_before);
        assert_eq!(cold_cache.module_link_count(), 0);

        let reused_old_runtime = warm
            .as_ref()
            .ok()
            .is_some_and(|runtime| Arc::ptr_eq(&runtime.modules, &admitted.modules));
        let cold_error = cold.err().map(|error| error.code);
        let warm_error = warm.err().map(|error| error.code);
        eprintln!(
            "runtime tamper: cold={cold_error:?}, warm={warm_error:?}, reused_old_runtime={reused_old_runtime}"
        );
        assert!(
            cold_error.is_some(),
            "corrupt runtime package must fail cold admission"
        );
        assert_eq!(
            warm_error, cold_error,
            "cache hit must not substitute the old runtime"
        );
    }

    #[test]
    fn transaction_cache_matches_cold_runtime_across_activation() {
        let mut package = package_from_candidate(candidate_fixture(&[60001], true));
        let mut cache = TxPlaneRv32Factory::from_environment().unwrap();
        let old = cache.prepare_runtime(&package).unwrap();
        package.kernel_config.as_mut().unwrap().block_height = 10;
        package.environment.block_height = 10;
        let warm = cache.prepare_runtime(&package).unwrap();
        let cold = TxPlaneRv32Factory::from_environment()
            .unwrap()
            .prepare_runtime(&package)
            .unwrap();
        assert_ne!(old.profile, warm.profile);
        assert_eq!(warm.profile, cold.profile);
        package.kernel_config.as_mut().unwrap().block_height = 11;
        package.environment.block_height = 11;
        assert!(Arc::ptr_eq(
            &warm.runtime_tables,
            &cache
                .prepare_runtime(&package)
                .unwrap()
                .runtime_tables
        ));
    }

    #[test]
    fn candidate_rejects_mismatched_target_height() {
        let mut candidate = candidate_fixture(&[], false);
        candidate.activate_at_height = 10;
        let mut cache = RuntimeCandidateCache::default();
        assert!(cache.prepare(candidate.clone()).is_err());
        assert!(cache.activate(&candidate).is_err());
        assert!(cache.images.is_empty());
    }
}
