//! GK slot-cache instance (mirrors host-loaded PCBs).

use kernel_abi::pool_slot_cache::PoolSlotCache;

static SLOT_CACHE: gkostd::cell::SingleHartCell<PoolSlotCache> =
    gkostd::cell::SingleHartCell::new(PoolSlotCache::new());

/// Mutates the global slot cache without allowing its reference to escape.
pub fn with_cache_mut<R>(f: impl FnOnce(&mut PoolSlotCache) -> R) -> R {
    SLOT_CACHE.with_mut(f)
}
