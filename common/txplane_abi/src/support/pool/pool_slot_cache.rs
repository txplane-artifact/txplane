//! Pool resident slot-cache implementation support; not a wire protocol.
//!
//! Pure data structure (no I/O); guest-kernel mirrors PCB validity into [`PoolSlotCache`].

use crate::suite::stable_v1::layout::POOL_USER_PID_MAX;
use crate::suite::stable_v1::pool::pool_soft_syscall::{
    POOL_SYSCALL_EBUSY, POOL_SYSCALL_EINVAL, POOL_SYSCALL_ENOSPC,
};

/// Per-slot cache row for user pids `1`..=`POOL_USER_PID_MAX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotCacheState {
    /// No resident image tracked for this pid.
    Empty = 0,
    /// PT_LOAD present; not the active runnable.
    Loaded = 1,
    /// Currently executing or blocked in a spawn chain.
    Active = 2,
    /// Parent blocked waiting on a child.
    Blocked = 3,
}

/// One slot-cache row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotCacheEntry {
    pub state: SlotCacheState,
    /// Logical contract id loaded into this pid (Plan B).
    pub contract_id: u32,
    /// Monotonic touch counter for LRU (lower = colder).
    pub last_used_tick: u32,
}

impl SlotCacheEntry {
    /// Returns an empty row.
    pub const fn empty() -> Self {
        Self {
            state: SlotCacheState::Empty,
            contract_id: 0,
            last_used_tick: 0,
        }
    }
}

/// Slot-cache planning error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotCacheError {
    InvalidPid,
    Busy,
    NoEvictCandidate,
}

impl SlotCacheError {
    /// Maps to manifest syscall errno for GK return paths.
    pub const fn to_syscall_errno(self) -> i32 {
        match self {
            Self::InvalidPid => POOL_SYSCALL_EINVAL,
            Self::Busy => POOL_SYSCALL_EBUSY,
            Self::NoEvictCandidate => POOL_SYSCALL_ENOSPC,
        }
    }
}

/// In-memory slot cache for pids `1`..=`POOL_USER_PID_MAX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolSlotCache {
    tick: u32,
    entries: [SlotCacheEntry; POOL_USER_PID_MAX as usize],
}

impl Default for PoolSlotCache {
    fn default() -> Self {
        Self::new()
    }
}

impl PoolSlotCache {
    /// Creates an empty cache.
    pub const fn new() -> Self {
        Self {
            tick: 0,
            entries: [SlotCacheEntry::empty(); POOL_USER_PID_MAX as usize],
        }
    }

    /// Returns the row for `pid`, if in range.
    #[inline]
    pub fn entry(&self, pid: u32) -> Option<SlotCacheEntry> {
        pid_to_index(pid).map(|index| self.entries[index])
    }

    /// Returns `true` when `pid` holds `contract_id` in Loaded/Active/Blocked state.
    #[inline]
    pub fn tracks_contract(&self, contract_id: u32, pid: u32) -> bool {
        let Some(entry) = self.entry(pid) else {
            return false;
        };
        entry.state != SlotCacheState::Empty && entry.contract_id == contract_id
    }

    /// Returns `true` on cache hit: row matches and `pcb_valid` confirms an image.
    pub fn hit(&self, contract_id: u32, pid: u32, pcb_valid: bool) -> bool {
        pcb_valid && self.tracks_contract(contract_id, pid)
    }

    /// Marks `pid` loaded with `contract_id`.
    pub fn mark_loaded(&mut self, pid: u32, contract_id: u32) {
        let Some(index) = pid_to_index(pid) else {
            return;
        };
        self.bump_tick();
        self.entries[index] = SlotCacheEntry {
            state: SlotCacheState::Loaded,
            contract_id,
            last_used_tick: self.tick,
        };
    }

    /// Marks `pid` empty (post-evict).
    pub fn mark_empty(&mut self, pid: u32) {
        let Some(index) = pid_to_index(pid) else {
            return;
        };
        self.entries[index] = SlotCacheEntry::empty();
    }

    /// Updates LRU touch for `pid`.
    pub fn touch(&mut self, pid: u32) {
        let Some(index) = pid_to_index(pid) else {
            return;
        };
        if self.entries[index].state == SlotCacheState::Empty {
            return;
        }
        self.bump_tick();
        self.entries[index].last_used_tick = self.tick;
    }

    /// Sets spawn-time state for parent/child handoff.
    pub fn mark_active(&mut self, pid: u32) {
        let Some(index) = pid_to_index(pid) else {
            return;
        };
        if self.entries[index].state == SlotCacheState::Empty {
            return;
        }
        self.bump_tick();
        self.entries[index].state = SlotCacheState::Active;
        self.entries[index].last_used_tick = self.tick;
    }

    /// Marks a blocked parent during child run.
    pub fn mark_blocked(&mut self, pid: u32) {
        let Some(index) = pid_to_index(pid) else {
            return;
        };
        if self.entries[index].state == SlotCacheState::Empty {
            return;
        }
        self.entries[index].state = SlotCacheState::Blocked;
    }

    /// Ensures `target_pid` can accept `contract_id`; evicts a cold Loaded occupant when needed.
    pub fn allocate_or_evict(
        &mut self,
        target_pid: u32,
        contract_id: u32,
    ) -> Result<(), SlotCacheError> {
        let index = pid_to_index(target_pid).ok_or(SlotCacheError::InvalidPid)?;
        let row = self.entries[index];
        if row.state == SlotCacheState::Empty || row.contract_id == contract_id {
            return Ok(());
        }
        if row.state == SlotCacheState::Active || row.state == SlotCacheState::Blocked {
            return Err(SlotCacheError::Busy);
        }
        // Loaded with a different contract at the fixed pid — evict local tracking only.
        self.mark_empty(target_pid);
        Ok(())
    }

    /// Returns the Loaded pid with the smallest `last_used_tick` (coldest), excluding `except`.
    pub fn find_coldest_loaded_pid(&self, except: u32) -> Option<u32> {
        let mut best_pid: Option<u32> = None;
        let mut best_tick = u32::MAX;
        for pid in 1..=POOL_USER_PID_MAX {
            if pid == except {
                continue;
            }
            let Some(index) = pid_to_index(pid) else {
                continue;
            };
            let row = self.entries[index];
            if row.state != SlotCacheState::Loaded {
                continue;
            }
            if row.last_used_tick < best_tick {
                best_tick = row.last_used_tick;
                best_pid = Some(pid);
            }
        }
        best_pid
    }

    /// Evicts the coldest Loaded slot; returns evicted pid.
    pub fn evict_coldest_loaded(&mut self) -> Result<u32, SlotCacheError> {
        let victim = self
            .find_coldest_loaded_pid(0)
            .ok_or(SlotCacheError::NoEvictCandidate)?;
        self.mark_empty(victim);
        Ok(victim)
    }

    fn bump_tick(&mut self) {
        self.tick = self.tick.wrapping_add(1);
    }
}

/// Shared resolve-or-load control flow for GK and host tests.
///
/// On cache hit returns `Ok(pid)` without calling `load`. On miss runs `load` once and marks cache.
pub fn resolve_or_load_with_cache<L>(
    cache: &mut PoolSlotCache,
    contract_id: u32,
    fixed_pid: u32,
    pcb_valid: bool,
    mut load: L,
) -> Result<u32, i32>
where
    L: FnMut() -> Result<u32, i32>,
{
    if contract_id == 0 {
        return Err(POOL_SYSCALL_EINVAL);
    }
    if cache.hit(contract_id, fixed_pid, pcb_valid) {
        cache.touch(fixed_pid);
        return Ok(fixed_pid);
    }
    if let Err(error) = cache.allocate_or_evict(fixed_pid, contract_id) {
        return Err(error.to_syscall_errno());
    }
    let loaded_pid = load()?;
    if loaded_pid != fixed_pid {
        return Err(POOL_SYSCALL_EINVAL);
    }
    cache.mark_loaded(fixed_pid, contract_id);
    Ok(fixed_pid)
}

#[inline]
const fn pid_to_index(pid: u32) -> Option<usize> {
    if pid == 0 || pid > POOL_USER_PID_MAX {
        None
    } else {
        Some((pid - 1) as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_cache_hit_skips_second_load() {
        let mut cache = PoolSlotCache::new();
        let mut loads = 0u32;
        let first = resolve_or_load_with_cache(&mut cache, 2, 2, false, || {
            loads += 1;
            Ok::<u32, i32>(2)
        })
        .expect("first");
        assert_eq!(first, 2);
        assert_eq!(loads, 1);
        let second = resolve_or_load_with_cache(&mut cache, 2, 2, true, || {
            loads += 1;
            Ok::<u32, i32>(2)
        })
        .expect("hit");
        assert_eq!(second, 2);
        assert_eq!(loads, 1, "cache hit must not call load again");
    }

    #[test]
    fn slot_cache_lru_evicts_coldest() {
        let mut cache = PoolSlotCache::new();
        cache.mark_loaded(2, 20);
        cache.touch(2);
        cache.mark_loaded(3, 30);
        cache.touch(3);
        cache.mark_loaded(4, 40);
        // pid 2 coldest (tick=1), pid3=2, pid4=3
        let victim = cache.evict_coldest_loaded().expect("victim");
        assert_eq!(victim, 2);
        assert_eq!(cache.entry(2).unwrap().state, SlotCacheState::Empty);
        assert!(cache.tracks_contract(30, 3));
    }

    #[test]
    fn allocate_or_evict_clears_stale_loaded_row() {
        let mut cache = PoolSlotCache::new();
        cache.mark_loaded(2, 99);
        cache.allocate_or_evict(2, 2).expect("evict stale");
        assert_eq!(cache.entry(2).unwrap().state, SlotCacheState::Empty);
    }
}
