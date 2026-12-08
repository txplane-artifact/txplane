// Domain load template cache: keyed by DomainLoadKey (SHA-256 of DLDK/v1 binary).
// Implements T10 §7.1: same DLDK binary shares templates across slots and transactions.

use std::collections::BTreeMap;
use std::sync::Arc;

use txplane_abi::support::domain_load_key::DomainLoadKey;

/// A cached domain load template containing member layouts, relocation plans,
/// group links, and runtime metadata.
#[derive(Clone, Debug)]
pub struct DomainLoadTemplate {
    /// Member layouts from the DLDK/v1 plan.
    pub member_layouts: Vec<MemberLayoutEntry>,
    /// Relocation plan for code pages.
    pub relocation_plan: RelocationPlanEntry,
    /// Group link bindings.
    pub group_links: Vec<GroupLinkEntry>,
    /// Runtime metadata for member execution.
    pub member_runtime: MemberRuntimeEntry,
}

/// Simplified member layout entry (full structure in txplane_abi).
#[derive(Clone, Debug)]
pub struct MemberLayoutEntry {
    pub member_id: u32,
    pub base_offset: u32,
    pub page_count: u32,
    pub layout_ref: u32,
}

/// Simplified relocation plan entry.
#[derive(Clone, Debug)]
pub struct RelocationPlanEntry {
    pub relocations: Vec<RelocationEntry>,
}

#[derive(Clone, Debug)]
pub struct RelocationEntry {
    pub offset: u32,
    pub target_member: u32,
    pub addend: i32,
}

/// Simplified group link entry.
#[derive(Clone, Debug)]
pub struct GroupLinkEntry {
    pub source_member: u32,
    pub target_member: u32,
    pub export_name: Vec<u8>,
}

/// Simplified member runtime entry.
#[derive(Clone, Debug)]
pub struct MemberRuntimeEntry {
    pub entry_point: u32,
    pub stack_base: u32,
    pub heap_base: u32,
}

/// Cache of DomainLoadTemplates keyed by DomainLoadKey.
pub struct DomainLoadTemplateCache<T = DomainLoadTemplate> {
    templates: BTreeMap<DomainLoadKey, Arc<T>>,
    builds: u64,
    capacity: usize,
    #[cfg(feature = "workload-measurement")]
    observations: std::cell::RefCell<Vec<serde_json::Value>>,
    #[cfg(feature = "workload-measurement")]
    observing: bool,
}

impl<T> DomainLoadTemplateCache<T> {
    pub fn with_capacity(capacity: usize) -> Self {
        assert!(capacity <= 128, "domain template capacity must be 0..128");
        Self {
            templates: BTreeMap::new(),
            builds: 0,
            capacity,
            #[cfg(feature = "workload-measurement")]
            observations: Default::default(),
            #[cfg(feature = "workload-measurement")]
            observing: false,
        }
    }
    pub fn build_count(&self) -> u64 {
        self.builds
    }

    /// Look up a cached template by DomainLoadKey.
    #[must_use]
    pub fn lookup(&self, key: &DomainLoadKey) -> Option<Arc<T>> {
        #[cfg(feature = "workload-measurement")]
        self.observe("lookup", key, self.templates.contains_key(key));
        self.templates.get(key).map(Arc::clone)
    }

    /// Insert a template into the cache.
    pub fn insert(&mut self, key: DomainLoadKey, template: Arc<T>) {
        if !self.templates.contains_key(&key) {
            self.builds += 1;
            #[cfg(feature = "workload-measurement")]
            self.observe("build", &key, false);
        }
        // A live lease pins its immutable template. Capacity never invalidates
        // that lease; a cold result may simply remain uncached.
        if self.templates.len() >= self.capacity && !self.templates.contains_key(&key) {
            let victim = self
                .templates
                .iter()
                .find(|(_, value)| Arc::strong_count(value) == 1)
                .map(|(key, _)| *key);
            if let Some(victim) = victim {
                self.templates.remove(&victim);
                #[cfg(feature = "workload-measurement")]
                self.observe("evict", &victim, false);
            } else {
                #[cfg(feature = "workload-measurement")]
                self.observe("bypass-pinned", &key, false);
                return;
            }
        }
        self.templates.entry(key).or_insert(template);
    }

    /// Experiment budget only. Preserve the production policy: smallest-key
    /// unleased victim, not LRU. Never invalidate an outstanding Arc lease.
    #[cfg(feature = "workload-measurement")]
    pub fn set_workload_capacity(&mut self, capacity: usize) -> Result<(), &'static str> {
        if !(1..=128).contains(&capacity) || !self.templates.is_empty() || self.builds != 0 {
            return Err("domain cache budget must be frozen before first preparation");
        }
        self.capacity = capacity;
        self.observing = true;
        Ok(())
    }

    #[cfg(feature = "workload-measurement")]
    fn observe(&self, kind: &str, key: &DomainLoadKey, hit: bool) {
        if !self.observing {
            return;
        }
        let mut rows = self.observations.borrow_mut();
        // Bounded even when a caller never drains diagnostics. Saturation is
        // explicit and rejected by the experiment validator.
        if rows.len() < 256 {
            rows.push(serde_json::json!({"kind":kind,"key":key.to_bytes(),"hit":hit}));
        } else if rows.len() == 256 {
            rows.push(serde_json::json!({"kind":"overflow"}));
        }
    }

    #[cfg(feature = "workload-measurement")]
    pub fn take_workload_observation(&self) -> serde_json::Value {
        serde_json::json!({"capacity_entries":self.capacity,"resident_entries":self.templates.len(),
            "builds":self.builds,"events":std::mem::take(&mut *self.observations.borrow_mut()),
            "keys":self.templates.keys().map(|k| k.to_bytes()).collect::<Vec<_>>()})
    }

    /// Check if a key exists in the cache.
    #[must_use]
    pub fn contains(&self, key: &DomainLoadKey) -> bool {
        self.templates.contains_key(key)
    }

    /// Number of cached templates.
    #[must_use]
    pub fn len(&self) -> usize {
        self.templates.len()
    }

    /// Check if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.templates.is_empty()
    }

    /// Clear all templates.
    pub fn clear(&mut self) {
        self.templates.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_capacity_bypasses_and_small_capacity_preserves_live_leases() {
        let a = DomainLoadKey::from_bytes([1; 32]);
        let b = DomainLoadKey::from_bytes([2; 32]);
        let mut disabled = DomainLoadTemplateCache::with_capacity(0);
        disabled.insert(a, Arc::new(7u32));
        assert!(!disabled.contains(&a));
        let mut small = DomainLoadTemplateCache::with_capacity(1);
        small.insert(a, Arc::new(7u32));
        let lease = small.lookup(&a).unwrap();
        small.insert(b, Arc::new(8));
        assert_eq!(*lease, 7);
        assert!(small.contains(&a) && !small.contains(&b));
        drop(lease);
        small.insert(b, Arc::new(8));
        assert!(!small.contains(&a) && small.contains(&b));
    }

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn workload_budget_evicts_only_unleased_and_reports_real_rebuilds() {
        let mut cache = DomainLoadTemplateCache::<u32>::with_capacity(128);
        cache.set_workload_capacity(1).unwrap();
        let a = DomainLoadKey::from_bytes([1; 32]);
        let b = DomainLoadKey::from_bytes([2; 32]);
        assert!(cache.lookup(&a).is_none());
        cache.insert(a, Arc::new(7));
        let lease = cache.lookup(&a).unwrap();
        assert!(cache.lookup(&b).is_none());
        cache.insert(b, Arc::new(8));
        assert!(cache.contains(&a));
        assert!(!cache.contains(&b));
        drop(lease);
        cache.insert(b, Arc::new(8));
        assert!(!cache.contains(&a));
        assert!(cache.lookup(&a).is_none());
        cache.insert(a, Arc::new(7));
        assert_eq!(cache.build_count(), 4);
        let observation = cache.take_workload_observation();
        let events = observation["events"].as_array().unwrap();
        assert_eq!(events.iter().filter(|e| e["kind"] == "evict").count(), 2);
        assert_eq!(
            events
                .iter()
                .filter(|e| e["kind"] == "bypass-pinned")
                .count(),
            1
        );
        assert!(cache.set_workload_capacity(2).is_err());
        assert!(
            cache.take_workload_observation()["events"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[cfg(feature = "workload-measurement")]
    #[test]
    fn workload_observer_is_opt_in_and_bounded() {
        let mut cache = DomainLoadTemplateCache::<u32>::with_capacity(128);
        let key = DomainLoadKey::from_bytes([1; 32]);
        let _ = cache.lookup(&key);
        assert!(
            cache.take_workload_observation()["events"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        cache.set_workload_capacity(1).unwrap();
        for _ in 0..1000 {
            let _ = cache.lookup(&key);
        }
        let observed = cache.take_workload_observation();
        assert_eq!(observed["events"].as_array().unwrap().len(), 257);
        assert_eq!(observed["events"][256]["kind"], "overflow");
    }

    fn test_key() -> DomainLoadKey {
        DomainLoadKey::from_bytes([42u8; 32])
    }

    fn test_template() -> Arc<DomainLoadTemplate> {
        Arc::new(DomainLoadTemplate {
            member_layouts: vec![MemberLayoutEntry {
                member_id: 1,
                base_offset: 0x4000,
                page_count: 4,
                layout_ref: 0,
            }],
            relocation_plan: RelocationPlanEntry {
                relocations: vec![RelocationEntry {
                    offset: 0x100,
                    target_member: 2,
                    addend: 0,
                }],
            },
            group_links: vec![GroupLinkEntry {
                source_member: 1,
                target_member: 2,
                export_name: b"main".to_vec(),
            }],
            member_runtime: MemberRuntimeEntry {
                entry_point: 0x4000,
                stack_base: 0x8000,
                heap_base: 0x9000,
            },
        })
    }

    #[test]
    fn test_cache_miss_returns_none() {
        let cache = DomainLoadTemplateCache::<DomainLoadTemplate>::with_capacity(128);
        let key = test_key();
        assert!(cache.lookup(&key).is_none());
    }

    #[test]
    fn test_insert_and_lookup() {
        let mut cache = DomainLoadTemplateCache::<DomainLoadTemplate>::with_capacity(128);
        let key = test_key();
        let template = test_template();

        cache.insert(key, Arc::clone(&template));
        let result = cache.lookup(&key);
        assert!(result.is_some());
        let result = result.unwrap();
        assert_eq!(result.member_layouts.len(), 1);
        assert_eq!(result.member_layouts[0].member_id, 1);
    }

    #[test]
    fn test_different_keys_are_distinct() {
        let mut cache = DomainLoadTemplateCache::<DomainLoadTemplate>::with_capacity(128);

        let key1 = DomainLoadKey::from_bytes([1u8; 32]);
        let key2 = DomainLoadKey::from_bytes([2u8; 32]);

        let template1 = test_template();
        let template2 = Arc::new(DomainLoadTemplate {
            member_layouts: vec![MemberLayoutEntry {
                member_id: 2,
                base_offset: 0x5000,
                page_count: 8,
                layout_ref: 0,
            }],
            relocation_plan: RelocationPlanEntry {
                relocations: vec![],
            },
            group_links: vec![],
            member_runtime: MemberRuntimeEntry {
                entry_point: 0x5000,
                stack_base: 0x9000,
                heap_base: 0xA000,
            },
        });

        cache.insert(key1, Arc::clone(&template1));
        cache.insert(key2, Arc::clone(&template2));

        assert_eq!(cache.len(), 2);
        assert_eq!(cache.lookup(&key1).unwrap().member_layouts[0].member_id, 1);
        assert_eq!(cache.lookup(&key2).unwrap().member_layouts[0].member_id, 2);
    }

    #[test]
    fn test_contains() {
        let mut cache = DomainLoadTemplateCache::<DomainLoadTemplate>::with_capacity(128);
        let key = test_key();

        assert!(!cache.contains(&key));
        cache.insert(key, test_template());
        assert!(cache.contains(&key));
    }

    #[test]
    fn test_clear() {
        let mut cache = DomainLoadTemplateCache::<DomainLoadTemplate>::with_capacity(128);
        let key = test_key();
        cache.insert(key, test_template());
        assert_eq!(cache.len(), 1);

        cache.clear();
        assert_eq!(cache.len(), 0);
        assert!(cache.is_empty());
    }

    #[test]
    fn test_len_and_is_empty() {
        let cache = DomainLoadTemplateCache::<DomainLoadTemplate>::with_capacity(128);
        assert!(cache.is_empty());
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn test_default() {
        let cache = DomainLoadTemplateCache::<DomainLoadTemplate>::with_capacity(128);
        assert!(cache.is_empty());
    }

    #[test]
    fn test_shared_across_slots() {
        // Same DomainLoadKey should return the same template for different slots
        let mut cache = DomainLoadTemplateCache::<DomainLoadTemplate>::with_capacity(128);
        let key = test_key();
        let template = test_template();

        cache.insert(key, Arc::clone(&template));

        // Simulate two different slots using the same template
        let slot1_template = cache.lookup(&key).unwrap();
        let slot2_template = cache.lookup(&key).unwrap();

        // Both should point to the same underlying data
        assert!(Arc::ptr_eq(&slot1_template, &slot2_template));
    }
}
