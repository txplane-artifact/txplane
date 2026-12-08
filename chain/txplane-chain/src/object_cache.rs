//! Object backing cache: version-keyed immutable object material cache.
//!
//! Implements the object backing cache:
//! - Cache key: `<CanonicalObjectIdentity, Version, TypeID, LayoutRef, CodecVersion>`
//! - Entries hold immutable backend pages and logical length
//!
//! Reference pattern: Bitcoin `CCoinsViewCache` view-overlay decorator.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

pub use chain_vm_api::ObjectBackingKey;

/// A cached object backing entry.
#[derive(Clone)]
pub struct ObjectBackingEntry {
    page_cache: Arc<OnceLock<chain_vm_api::PreparedObjectPages>>,
    /// Immutable backend pages (decoded object material).
    pub immutable_pages: Arc<[u8]>,
    /// Logical length of the object data.
    pub logical_length: u32,
    /// Number of times this entry has been accessed (for LFU).
    pub access_count: u64,
    /// When the entry was last accessed (for LRU).
    pub last_access: Instant,
}

impl ObjectBackingEntry {
    /// Create a new entry with the given pages and metadata.
    #[must_use]
    pub fn new(immutable_pages: Arc<[u8]>, logical_length: u32) -> Self {
        Self {
            page_cache: Arc::new(OnceLock::new()),
            immutable_pages,
            logical_length,
            access_count: 1,
            last_access: Instant::now(),
        }
    }

    fn cache_bytes(&self) -> u64 {
        self.immutable_pages.len() as u64
            + self.page_cache.get().map_or(0, |p| p.len() as u64 * 4096)
    }
}

/// Version-keyed object backing cache.
///
/// Maps `ObjectBackingKey` to `Arc<ObjectBackingEntry>`, enabling multiple
/// transactions to share the same decoded immutable material without re-reading
/// from the ledger.
pub struct ObjectBackingCache {
    materialized_pages: u64,
    entries: BTreeMap<ObjectBackingKey, ObjectBackingEntry>,
    memory_bytes: u64,
    max_bytes: u64,
}

impl ObjectBackingCache {
    pub fn materialized_page_count(&self) -> u64 {
        self.materialized_pages
    }
    /// Materialize page padding once for an exact committed key. Capacity pressure
    /// may return an uncached lease, never a different object or mutable alias.
    pub fn canonical_pages(
        &mut self,
        key: &ObjectBackingKey,
        bytes: &[u8],
    ) -> Result<chain_vm_api::PreparedObjectPages, CacheError> {
        if let Some(entry) = self.entries.get(key) {
            if entry.immutable_pages.as_ref() != bytes
                || entry.logical_length as usize != bytes.len()
            {
                return Err(CacheError::KeyConflict);
            }
            if let Some(pages) = entry.page_cache.get() {
                return Ok(Arc::clone(pages));
            }
        }
        let count = bytes.len().div_ceil(4096).max(1);
        let pages: chain_vm_api::PreparedObjectPages = (0..count)
            .map(|i| {
                let mut page = [0; 4096];
                let start = i * 4096;
                let end = bytes.len().min(start + 4096);
                if start < end {
                    page[..end - start].copy_from_slice(&bytes[start..end]);
                    #[cfg(all(feature = "e07-object-source", any(feature = "e07-ipc-copy", feature = "e07-ipc-share-ro", feature = "e07-ipc-cow-rw", feature = "e07-ipc-handoff-rw", feature = "e07-transport-isolated"), any(feature = "e07-probe-count", feature = "e07-probe-trace")))]
                    riscv32_vm::e07_transport::observe_source_cache_copy((end - start) as u64);
                }
                Arc::new(page)
            })
            .collect::<Vec<_>>()
            .into();
        let extra = count as u64 * 4096;
        self.materialized_pages += count as u64;
        self.evict_to_budget(self.max_bytes.saturating_sub(extra));
        if self
            .memory_bytes
            .checked_add(extra)
            .is_some_and(|total| total <= self.max_bytes)
        {
            if let Some(entry) = self.entries.get(key) {
                if entry.page_cache.set(Arc::clone(&pages)).is_ok() {
                    self.memory_bytes += extra;
                }
            }
        }
        Ok(pages)
    }

    /// Create a new cache with the given memory budget.
    #[must_use]
    pub fn new(max_bytes: u64) -> Self {
        Self {
            materialized_pages: 0,
            entries: BTreeMap::new(),
            memory_bytes: 0,
            max_bytes,
        }
    }

    /// Look up a cached entry by key.
    ///
    /// Returns `Some(Arc<ObjectBackingEntry>)` on hit, updating access metadata.
    /// Returns `None` on miss — caller must read from ledger and decode.
    #[must_use]
    pub fn lookup(&mut self, key: &ObjectBackingKey) -> Option<Arc<ObjectBackingEntry>> {
        self.entries.get_mut(key).map(|entry| {
            entry.access_count = entry.access_count.checked_add(1).unwrap_or(u64::MAX);
            entry.last_access = Instant::now();
            Arc::new(entry.clone())
        })
    }

    /// Insert a new entry into the cache.
    ///
    /// Returns `Err` if the cache is full and the entry cannot fit within budget.
    pub fn insert(
        &mut self,
        key: ObjectBackingKey,
        entry: Arc<ObjectBackingEntry>,
    ) -> Result<(), CacheError> {
        if entry.logical_length as usize > entry.immutable_pages.len() {
            return Err(CacheError::InvalidLength);
        }
        if let Some(old) = self.entries.get(&key) {
            return if old.logical_length == entry.logical_length
                && old.immutable_pages == entry.immutable_pages
            {
                Ok(())
            } else {
                Err(CacheError::KeyConflict)
            };
        }
        let entry_bytes = entry.cache_bytes();

        let new_total = self
            .memory_bytes
            .checked_add(entry_bytes)
            .ok_or(CacheError::MemoryBytesOverflow)?;

        if new_total > self.max_bytes {
            return Err(CacheError::OutOfBudget);
        }

        self.entries.insert(key, (*entry).clone());
        self.memory_bytes = new_total;

        Ok(())
    }

    /// Remove a specific entry from the cache.
    ///
    /// Only non-dirty entries should be uncached.
    /// Returns the removed entry if it existed.
    pub fn uncache(&mut self, key: &ObjectBackingKey) -> Option<Arc<ObjectBackingEntry>> {
        self.entries.remove(key).map(|entry| {
            let bytes = entry.cache_bytes();
            self.memory_bytes = self.memory_bytes.checked_sub(bytes).unwrap_or(0);
            Arc::new(entry)
        })
    }

    /// Evict entries until the cache is within the given target budget.
    ///
    /// Uses LRU eviction order (oldest last_access first).
    /// Returns the number of entries evicted.
    pub fn evict_to_budget(&mut self, target_bytes: u64) -> u64 {
        if self.memory_bytes <= target_bytes {
            return 0;
        }

        let mut evicted = 0u64;

        // Collect entries sorted by last_access for LRU eviction.
        let mut sorted: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, e)| Arc::strong_count(&e.immutable_pages) == 1)
            .map(|(k, e)| (e.last_access, k.clone()))
            .collect();
        sorted.sort_by_key(|(last_access, _)| *last_access);

        for (_last_access, key) in sorted {
            if self.memory_bytes <= target_bytes {
                break;
            }
            if self.uncache(&key).is_some() {
                evicted += 1;
            }
        }

        evicted
    }

    /// Remove all entries for a specific object version.
    ///
    /// Called when the ledger commits a new version, making the old version invalid.
    /// Returns the number of entries removed.
    pub fn uncache_by_version(&mut self, version: u64) -> u64 {
        let keys: Vec<_> = self
            .entries
            .iter()
            .filter(|(k, _)| k.version == version)
            .map(|(k, _)| k.clone())
            .collect();
        keys.iter().filter_map(|k| self.uncache(k)).count() as u64
    }

    /// Return entries in LRU eviction order (oldest first).
    ///
    /// Used by the memory pressure controller for deterministic eviction.
    pub fn eviction_order(&self) -> Vec<(Instant, ObjectBackingKey)> {
        let mut sorted: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, e)| Arc::strong_count(&e.immutable_pages) == 1)
            .map(|(k, e)| (e.last_access, k.clone()))
            .collect();
        sorted.sort_by_key(|(last_access, _)| *last_access);
        sorted
    }

    /// Release backend pages for entries that are no longer referenced.
    ///
    /// Only releases non-dirty entries. Returns the number of bytes released.
    pub fn release_backend(&mut self, max_entries: usize) -> u64 {
        let mut released_bytes = 0u64;
        let mut released_count = 0usize;

        for (_last_access, key) in self.eviction_order() {
            if released_count >= max_entries {
                break;
            }
            if let Some(entry) = self.uncache(&key) {
                released_bytes += entry.cache_bytes();
                released_count += 1;
            }
        }

        released_bytes
    }

    /// Current total memory bytes used by cached entries.
    #[must_use]
    pub fn memory_bytes(&self) -> u64 {
        self.memory_bytes
    }

    /// Maximum allowed memory bytes.
    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Number of cached entries.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Check if a key exists in the cache.
    #[must_use]
    pub fn contains(&self, key: &ObjectBackingKey) -> bool {
        self.entries.contains_key(key)
    }

    /// Clear all entries.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.memory_bytes = 0;
    }

    /// Invalidate only this persistent identity, not unrelated objects that
    /// happen to share its version number. Live leases retain their own Arc.
    pub fn invalidate_identity(&mut self, identity: &[u8]) {
        let keys: Vec<_> = self
            .entries
            .keys()
            .filter(|k| k.canonical_identity == identity)
            .cloned()
            .collect();
        for key in keys {
            self.uncache(&key);
        }
    }

    /// Admit immutable committed data. Capacity pressure affects performance,
    /// never execution semantics; conflicting content is an integrity error.
    pub fn admit(&mut self, key: ObjectBackingKey, pages: Arc<[u8]>) -> Result<(), CacheError> {
        let length = u32::try_from(pages.len()).map_err(|_| CacheError::InvalidLength)?;
        if !self.contains(&key) {
            self.evict_to_budget(self.max_bytes.saturating_sub(pages.len() as u64));
        }
        match self.insert(key, Arc::new(ObjectBackingEntry::new(pages, length))) {
            Err(CacheError::OutOfBudget) => Ok(()),
            result => result,
        }
    }

    /// Set the memory budget.
    pub fn set_max_bytes(&mut self, max_bytes: u64) {
        self.max_bytes = max_bytes;
    }
}

impl Default for ObjectBackingCache {
    fn default() -> Self {
        Self::new(u64::MAX)
    }
}

/// Cache error types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheError {
    /// Memory bytes overflow in checked arithmetic.
    MemoryBytesOverflow,
    /// Insert would exceed the cache budget.
    OutOfBudget,
    InvalidLength,
    KeyConflict,
}

impl std::fmt::Display for CacheError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemoryBytesOverflow => write!(f, "memory bytes overflow in cache accounting"),
            Self::InvalidLength => write!(f, "logical length exceeds backing"),
            Self::KeyConflict => write!(f, "immutable cache key has different material"),
            Self::OutOfBudget => write!(f, "cache insert would exceed memory budget"),
        }
    }
}

impl std::error::Error for CacheError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t10_page_leases_share_padding_and_account_capacity_without_mutable_aliases() {
        let key = ObjectBackingKey {
            canonical_identity: vec![1],
            version: 1,
            type_id: 1,
            layout_ref: 1,
            codec_version: 1,
        };
        let bytes: Arc<[u8]> = vec![7; 4099].into();
        let mut cache = ObjectBackingCache::new(4099 + 8192);
        cache.admit(key.clone(), Arc::clone(&bytes)).unwrap();
        let first = cache.canonical_pages(&key, &bytes).unwrap();
        let second = cache.canonical_pages(&key, &bytes).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(cache.memory_bytes(), 4099 + 8192);
        assert_eq!(&first[1][..3], &[7; 3]);
        assert!(first[1][3..].iter().all(|byte| *byte == 0));
        assert_eq!(
            cache.canonical_pages(&key, b"different"),
            Err(CacheError::KeyConflict)
        );
        cache.invalidate_identity(&key.canonical_identity);
        assert_eq!(cache.memory_bytes(), 0);
        assert_eq!(
            &first[0][..4],
            &[7; 4],
            "an outstanding lease survives eviction"
        );
        let mut tiny = ObjectBackingCache::new(1);
        tiny.admit(key.clone(), Arc::clone(&bytes)).unwrap();
        let uncached = tiny.canonical_pages(&key, &bytes).unwrap();
        assert_eq!(uncached, first);
        assert_eq!(tiny.memory_bytes(), 0);
    }

    #[test]
    fn t10_same_key_is_immutable_even_when_cache_is_full() {
        let mut cache = ObjectBackingCache::new(4);
        cache.insert(test_key(), test_entry(b"body")).unwrap();
        cache.insert(test_key(), test_entry(b"body")).unwrap();
        assert_eq!(cache.memory_bytes(), 4);
        assert_eq!(
            cache.insert(test_key(), test_entry(b"evil")),
            Err(CacheError::KeyConflict)
        );
        assert_eq!(
            cache.lookup(&test_key()).unwrap().immutable_pages.as_ref(),
            b"body"
        );
    }

    #[test]
    fn t10_active_leases_prevent_reclamation() {
        let mut cache = ObjectBackingCache::new(4);
        cache.insert(test_key(), test_entry(b"body")).unwrap();
        let lease = cache.lookup(&test_key()).unwrap();
        assert_eq!(cache.release_backend(10), 0);
        assert_eq!(cache.evict_to_budget(0), 0);
        drop(lease);
        assert_eq!(cache.release_backend(10), 4);
    }

    #[test]
    fn t10_invalidation_is_per_identity_and_pressure_is_not_execution_failure() {
        let mut cache = ObjectBackingCache::new(4);
        cache.insert(test_key(), test_entry(b"body")).unwrap();
        let held = cache.lookup(&test_key()).unwrap();
        let mut other = test_key();
        other.canonical_identity = b"other".to_vec();
        cache.admit(other.clone(), Arc::from(&b"next"[..])).unwrap();
        assert!(!cache.contains(&other));
        cache.invalidate_identity(&other.canonical_identity);
        assert!(cache.contains(&test_key()));
        cache.invalidate_identity(&test_key().canonical_identity);
        assert_eq!(held.immutable_pages.as_ref(), b"body");
        assert_eq!(cache.entry_count(), 0);
    }

    fn test_key() -> ObjectBackingKey {
        ObjectBackingKey {
            canonical_identity: b"object-1".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        }
    }

    fn test_entry(data: &[u8]) -> Arc<ObjectBackingEntry> {
        Arc::new(ObjectBackingEntry::new(Arc::from(data), data.len() as u32))
    }

    #[test]
    fn test_cache_miss_returns_none() {
        let mut cache = ObjectBackingCache::new(1024);
        let key = test_key();
        assert!(cache.lookup(&key).is_none());
    }

    #[test]
    fn test_insert_and_lookup() {
        let mut cache = ObjectBackingCache::new(1024);
        let key = test_key();
        let entry = test_entry(b"hello world");

        assert!(cache.insert(key.clone(), Arc::clone(&entry)).is_ok());
        let result = cache.lookup(&key);
        assert!(result.is_some());
        assert_eq!(&result.unwrap().immutable_pages[..], b"hello world");
    }

    #[test]
    fn test_lookup_updates_access_count() {
        let mut cache = ObjectBackingCache::new(1024);
        let key = test_key();
        let entry = test_entry(b"data");

        cache.insert(key.clone(), Arc::clone(&entry)).unwrap();
        let result = cache.lookup(&key);
        assert!(result.is_some());
        assert_eq!(result.unwrap().access_count, 2); // 1 initial + 1 lookup
    }

    #[test]
    fn test_uncache_removes_entry() {
        let mut cache = ObjectBackingCache::new(1024);
        let key = test_key();
        let entry = test_entry(b"data");
        let entry_bytes = entry.immutable_pages.len() as u64;

        cache.insert(key.clone(), Arc::clone(&entry)).unwrap();
        assert_eq!(cache.memory_bytes(), entry_bytes);

        let removed = cache.uncache(&key);
        assert!(removed.is_some());
        assert_eq!(cache.memory_bytes(), 0);
        assert!(!cache.contains(&key));
    }

    #[test]
    fn test_uncache_nonexistent_returns_none() {
        let mut cache = ObjectBackingCache::new(1024);
        let key = test_key();
        assert!(cache.uncache(&key).is_none());
    }

    #[test]
    fn test_evict_to_budget() {
        let mut cache = ObjectBackingCache::new(100);

        let key1 = ObjectBackingKey {
            canonical_identity: b"obj-1".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        };
        let key2 = ObjectBackingKey {
            canonical_identity: b"obj-2".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        };

        cache
            .insert(key1.clone(), test_entry(&vec![0u8; 50]))
            .unwrap();
        cache
            .insert(key2.clone(), test_entry(&vec![0u8; 50]))
            .unwrap();
        assert_eq!(cache.memory_bytes(), 100);

        let evicted = cache.evict_to_budget(50);
        assert_eq!(evicted, 1);
        assert_eq!(cache.memory_bytes(), 50);
        assert_eq!(cache.entry_count(), 1);
    }

    #[test]
    fn test_evict_to_budget_no_action_when_under() {
        let mut cache = ObjectBackingCache::new(1024);
        let key = test_key();
        cache
            .insert(key.clone(), test_entry(&vec![0u8; 100]))
            .unwrap();

        let evicted = cache.evict_to_budget(1000);
        assert_eq!(evicted, 0);
        assert_eq!(cache.entry_count(), 1);
    }

    #[test]
    fn test_out_of_budget() {
        let mut cache = ObjectBackingCache::new(10);
        let key = test_key();
        let entry = test_entry(&vec![0u8; 20]);

        assert_eq!(cache.insert(key, entry), Err(CacheError::OutOfBudget));
    }

    #[test]
    fn test_multiple_entries_eviction_order() {
        let mut cache = ObjectBackingCache::new(200);

        let key1 = ObjectBackingKey {
            canonical_identity: b"obj-1".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        };
        let key2 = ObjectBackingKey {
            canonical_identity: b"obj-2".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        };

        cache
            .insert(key1.clone(), test_entry(&vec![0u8; 80]))
            .unwrap();
        cache
            .insert(key2.clone(), test_entry(&vec![0u8; 80]))
            .unwrap();
        assert_eq!(cache.memory_bytes(), 160);

        let evicted = cache.evict_to_budget(100);
        assert!(evicted >= 1);
        assert!(cache.memory_bytes() <= 100);
    }

    #[test]
    fn test_clear() {
        let mut cache = ObjectBackingCache::new(1024);
        let key = test_key();
        cache.insert(key.clone(), test_entry(b"data")).unwrap();
        assert_eq!(cache.entry_count(), 1);

        cache.clear();
        assert_eq!(cache.entry_count(), 0);
        assert_eq!(cache.memory_bytes(), 0);
    }

    #[test]
    fn test_entry_count() {
        let mut cache = ObjectBackingCache::new(1024);
        assert_eq!(cache.entry_count(), 0);

        cache.insert(test_key(), test_entry(b"a")).unwrap();
        assert_eq!(cache.entry_count(), 1);

        let key2 = ObjectBackingKey {
            canonical_identity: b"obj-2".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        };
        cache.insert(key2, test_entry(b"b")).unwrap();
        assert_eq!(cache.entry_count(), 2);
    }

    #[test]
    fn test_checked_arithmetic_overflow() {
        let mut cache = ObjectBackingCache::new(1);
        let key = test_key();
        let entry = test_entry(&vec![0u8; 1]);

        assert!(cache.insert(key, entry).is_ok());
        assert_eq!(cache.memory_bytes(), 1);

        let key2 = ObjectBackingKey {
            canonical_identity: b"obj-2".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        };
        assert_eq!(
            cache.insert(key2, test_entry(&vec![0u8; 1])),
            Err(CacheError::OutOfBudget)
        );
    }

    #[test]
    fn test_contains() {
        let mut cache = ObjectBackingCache::new(1024);
        let key = test_key();

        assert!(!cache.contains(&key));
        cache.insert(key.clone(), test_entry(b"data")).unwrap();
        assert!(cache.contains(&key));
    }

    #[test]
    fn test_set_max_bytes() {
        let mut cache = ObjectBackingCache::new(1024);
        assert_eq!(cache.max_bytes(), 1024);

        cache.set_max_bytes(2048);
        assert_eq!(cache.max_bytes(), 2048);
    }

    #[test]
    fn test_different_versions_are_distinct_keys() {
        let mut cache = ObjectBackingCache::new(1024);

        let key_v1 = ObjectBackingKey {
            canonical_identity: b"obj".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        };
        let key_v2 = ObjectBackingKey {
            canonical_identity: b"obj".to_vec(),
            version: 2,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        };

        cache.insert(key_v1.clone(), test_entry(b"v1")).unwrap();
        cache.insert(key_v2.clone(), test_entry(b"v2")).unwrap();

        assert_eq!(cache.entry_count(), 2);
        assert_eq!(&cache.lookup(&key_v1).unwrap().immutable_pages[..], b"v1");
        assert_eq!(&cache.lookup(&key_v2).unwrap().immutable_pages[..], b"v2");
    }

    #[test]
    fn test_memory_bytes_conservation() {
        let mut cache = ObjectBackingCache::new(1024);

        let key1 = test_key();
        let key2 = ObjectBackingKey {
            canonical_identity: b"obj-2".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        };

        let entry1 = test_entry(&vec![0u8; 50]);
        let entry2 = test_entry(&vec![0u8; 70]);

        cache.insert(key1.clone(), Arc::clone(&entry1)).unwrap();
        assert_eq!(cache.memory_bytes(), 50);

        cache.insert(key2.clone(), Arc::clone(&entry2)).unwrap();
        assert_eq!(cache.memory_bytes(), 120);

        cache.uncache(&key1);
        assert_eq!(cache.memory_bytes(), 70);

        cache.uncache(&key2);
        assert_eq!(cache.memory_bytes(), 0);
    }

    #[test]
    fn test_uncache_by_version() {
        let mut cache = ObjectBackingCache::new(1024);

        let key_v1 = ObjectBackingKey {
            canonical_identity: b"obj".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        };
        let key_v1b = ObjectBackingKey {
            canonical_identity: b"obj2".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        };
        let key_v2 = ObjectBackingKey {
            canonical_identity: b"obj".to_vec(),
            version: 2,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        };

        cache
            .insert(key_v1.clone(), test_entry(&vec![0u8; 50]))
            .unwrap();
        cache
            .insert(key_v1b.clone(), test_entry(&vec![0u8; 60]))
            .unwrap();
        cache
            .insert(key_v2.clone(), test_entry(&vec![0u8; 70]))
            .unwrap();
        assert_eq!(cache.entry_count(), 3);
        assert_eq!(cache.memory_bytes(), 180);

        let removed = cache.uncache_by_version(1);
        assert_eq!(removed, 2);
        assert_eq!(cache.entry_count(), 1);
        assert_eq!(cache.memory_bytes(), 70);
        assert!(cache.contains(&key_v2));
    }

    #[test]
    fn test_eviction_order() {
        let mut cache = ObjectBackingCache::new(1024);

        let key1 = test_key();
        let key2 = ObjectBackingKey {
            canonical_identity: b"obj-2".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        };

        cache
            .insert(key1.clone(), test_entry(&vec![0u8; 50]))
            .unwrap();
        cache
            .insert(key2.clone(), test_entry(&vec![0u8; 60]))
            .unwrap();

        let order = cache.eviction_order();
        assert_eq!(order.len(), 2);
        // key1 was inserted first, so it should be older (LRU)
        assert_eq!(order[0].1, key1);
    }

    #[test]
    fn test_release_backend() {
        let mut cache = ObjectBackingCache::new(1024);

        let key1 = test_key();
        let key2 = ObjectBackingKey {
            canonical_identity: b"obj-2".to_vec(),
            version: 1,
            type_id: 0,
            layout_ref: 0,
            codec_version: 1,
        };

        cache
            .insert(key1.clone(), test_entry(&vec![0u8; 50]))
            .unwrap();
        cache
            .insert(key2.clone(), test_entry(&vec![0u8; 60]))
            .unwrap();
        assert_eq!(cache.memory_bytes(), 110);

        let released = cache.release_backend(1);
        assert_eq!(released, 50); // First (oldest) entry is 50 bytes
        assert_eq!(cache.memory_bytes(), 60);
        assert_eq!(cache.entry_count(), 1);

        let released_all = cache.release_backend(10);
        assert_eq!(released_all, 60);
        assert_eq!(cache.memory_bytes(), 0);
        assert_eq!(cache.entry_count(), 0);
    }

    #[test]
    fn test_release_backend_respects_limit() {
        let mut cache = ObjectBackingCache::new(1024);

        for i in 0..5 {
            let key = ObjectBackingKey {
                canonical_identity: format!("obj-{}", i).into_bytes(),
                version: 1,
                type_id: 0,
                layout_ref: 0,
                codec_version: 1,
            };
            cache.insert(key, test_entry(&vec![0u8; 10])).unwrap();
        }
        assert_eq!(cache.entry_count(), 5);
        assert_eq!(cache.memory_bytes(), 50);

        let released = cache.release_backend(2);
        assert_eq!(released, 20);
        assert_eq!(cache.entry_count(), 3);
        assert_eq!(cache.memory_bytes(), 30);
    }
}
