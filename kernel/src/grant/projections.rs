// SPDX-License-Identifier: MPL-2.0
//! Intrusive live-projection indexes. History never participates in these lists.
use super::*;
type Link = u16;
const _: () = assert!(MAX_PROJECTIONS <= u16::MAX as usize && STAMP_PID_CAP <= u16::MAX as usize);
#[derive(Clone, Copy)]
struct Links {
    grant_prev: Link,
    grant_next: Link,
    object_prev: Link,
    object_next: Link,
    view_prev: Link,
    view_next: Link,
    slot: Link,
}
impl Links {
    const ZERO: Self = Self {
        grant_prev: 0,
        grant_next: 0,
        object_prev: 0,
        object_next: 0,
        view_prev: 0,
        view_next: 0,
        slot: 0,
    };
}
struct Index {
    links: [Links; MAX_PROJECTIONS],
    grants: [Link; MAX_GRANTS],
    objects: [Link; object_table::MAX_LIVE_OBJECTS],
    views: [Link; STAMP_PID_CAP],
    free: Link,
    live: usize,
}
impl Index {
    const fn new() -> Self {
        Self {
            links: [Links::ZERO; MAX_PROJECTIONS],
            grants: [0; MAX_GRANTS],
            objects: [0; object_table::MAX_LIVE_OBJECTS],
            views: [0; STAMP_PID_CAP],
            free: 0,
            live: 0,
        }
    }

    fn remove(&mut self, index: usize, old: Projection) -> u32 {
        let l = self.links[index];
        if l.grant_prev == 0 {
            self.grants[old.grant_id as usize] = l.grant_next;
        } else {
            self.links[(l.grant_prev - 1) as usize].grant_next = l.grant_next;
        }
        if l.grant_next != 0 {
            self.links[(l.grant_next - 1) as usize].grant_prev = l.grant_prev;
        }
        if l.object_prev == 0 {
            self.objects[old.object_id as usize] = l.object_next;
        } else {
            self.links[(l.object_prev - 1) as usize].object_next = l.object_next;
        }
        if l.object_next != 0 {
            self.links[(l.object_next - 1) as usize].object_prev = l.object_prev;
        }
        if l.view_prev == 0 {
            self.views[l.slot as usize] = l.view_next;
        } else {
            self.links[(l.view_prev - 1) as usize].view_next = l.view_next;
        }
        if l.view_next != 0 {
            self.links[(l.view_next - 1) as usize].view_prev = l.view_prev;
        }
        self.live -= 1;
        // The row belongs to no live Grant list; reuse its link as free-list next.
        self.links[index].grant_next = self.free;
        self.free = (index + 1) as Link;
        u32::from(l.slot)
    }

    fn insert(&mut self, index: usize, new: Projection, slot: u32) {
        let id = (index + 1) as Link;
        let g = self.grants[new.grant_id as usize];
        let o = self.objects[new.object_id as usize];
        let v = self.views[slot as usize];
        if self.free == id {
            self.free = self.links[index].grant_next;
        }
        self.links[index] = Links {
            grant_next: g,
            object_next: o,
            view_next: v,
            slot: slot as Link,
            ..Links::ZERO
        };
        if g != 0 {
            self.links[(g - 1) as usize].grant_prev = id;
        }
        if o != 0 {
            self.links[(o - 1) as usize].object_prev = id;
        }
        if v != 0 {
            self.links[(v - 1) as usize].view_prev = id;
        }
        self.grants[new.grant_id as usize] = id;
        self.objects[new.object_id as usize] = id;
        self.views[slot as usize] = id;
        self.live += 1;
    }

    fn reanchor_read(&mut self, index: usize, old: u32, new: u32) {
        let link = (index + 1) as Link;
        let old_links = self.links[index];
        if old_links.grant_prev == 0 {
            self.grants[old as usize] = old_links.grant_next;
        } else {
            self.links[(old_links.grant_prev - 1) as usize].grant_next = old_links.grant_next;
        }
        if old_links.grant_next != 0 {
            self.links[(old_links.grant_next - 1) as usize].grant_prev = old_links.grant_prev;
        }
        let next = self.grants[new as usize];
        if next != 0 {
            self.links[(next - 1) as usize].grant_prev = link;
        }
        self.grants[new as usize] = link;
        self.links[index].grant_prev = 0;
        self.links[index].grant_next = next;
    }
}
#[gkostd::link_section(".capacity_state")]
static INDEX: SingleHartCell<Index> = SingleHartCell::new(Index::new());

pub(super) fn replace(index: usize, old: Projection, new: Projection, slot: u32) {
    if old.live()
        && new.live()
        && old.grant_id == new.grant_id
        && old.object_id == new.object_id
        && old.view_id == new.view_id
    {
        return;
    }
    INDEX.with_mut(|s| {
        if old.live() {
            s.remove(index, old);
        }
        if new.live() {
            s.insert(index, new, slot);
        }
    });
}
pub(super) fn insert(index: usize, row: Projection, slot: u32) {
    INDEX.with_mut(|s| s.insert(index, row, slot));
}
pub(super) fn remove(index: usize, row: Projection) -> u32 {
    INDEX.with_mut(|s| s.remove(index, row))
}
pub(super) fn slot(index: usize) -> u32 {
    INDEX.with(|s| u32::from(s.links[index].slot))
}
pub(super) fn allocate() -> Option<usize> {
    INDEX.with(|s| {
        if s.free != 0 {
            Some(s.free as usize - 1)
        } else {
            let end = PROJECTION_USED.get();
            (end < MAX_PROJECTIONS).then_some(end)
        }
    })
}
pub(super) fn available() -> usize {
    INDEX.with(|s| MAX_PROJECTIONS - s.live)
}

pub(super) fn reanchor_read(index: usize, grant: u32) {
    let pid = slot(index);
    publish(pid, |rows| rows.reanchor_read(index, grant));
}

/// One stopped-USER publication on a known slot. Borrow each store once and
/// invalidate its saved physical proof once, not once per projection row.
/// The three axes are still maintained in O(1); none is a second authority.
pub(super) fn publish<R>(slot: u32, update: impl FnOnce(&mut Publisher<'_>) -> R) -> R {
    INDEX.with_mut(|index| {
        PROJECTIONS.with_mut(|table| {
            PROJECTION_USED.with_mut(|end| {
                let mut publisher = Publisher {
                    index,
                    rows: &mut table.rows,
                    end,
                    slot,
                    changed: false,
                };
                let result = update(&mut publisher);
                if publisher.changed {
                    note_projection_change(slot);
                }
                result
            })
        })
    })
}

pub(super) struct Publisher<'a> {
    index: &'a mut Index,
    rows: &'a mut [Projection; MAX_PROJECTIONS],
    end: &'a mut usize,
    slot: u32,
    changed: bool,
}

impl Publisher<'_> {
    pub(super) fn reanchor_read(&mut self, index: usize, grant: u32) {
        let row = &mut self.rows[index];
        debug_assert_eq!(row.mapping_rights, GRANT_READ);
        debug_assert_eq!(row.epoch_id, EPOCH_NONE);
        self.index.reanchor_read(index, row.grant_id, grant);
        row.grant_id = grant;
        self.changed = true;
    }

    /// Capacity was admitted before MEMORY. Allocation cannot fail or run USER.
    pub(super) fn append(&mut self, row: Projection) {
        let index = if self.index.free == 0 {
            *self.end
        } else {
            self.index.free as usize - 1
        };
        self.index.insert(index, row, self.slot);
        self.rows[index] = row;
        *self.end = (*self.end).max(index + 1);
        self.changed = true;
    }

    /// The prepare pass selected this live row on this exact slot. No second
    /// object/family scan or view-to-slot lookup is necessary after MEMORY.
    pub(super) fn remove(&mut self, index: usize) {
        debug_assert_eq!(u32::from(self.index.links[index].slot), self.slot);
        self.index.remove(index, self.rows[index]);
        self.rows[index] = Projection::EMPTY;
        self.changed = true;
    }
}

#[gkostd::link_section(".capacity_state")]
static EVICTIONS: SingleHartCell<[usize; MAX_PROJECTIONS]> = SingleHartCell::new([0; MAX_PROJECTIONS]);

/// Only the rare capacity-pressure path examines the resident projection pool.
/// No history scan or Host work; prepare leaves every live record unchanged.
pub(super) fn prepare_reclaim(required: usize, view: u32, retiring: impl Fn(u32) -> bool) -> Result<usize, GrantError> {
    let need = required.saturating_sub(available());
    if need == 0 {
        return Ok(0);
    }
    let mut count = 0;
    for index in 0..PROJECTION_USED.get() {
        let p = read_proj_row(index);
        if p.live()
            && p.view_id != view
            && p.epoch_id == EPOCH_NONE
            && (grant_status(p.grant_id).is_some_and(|status| status != GRANT_STATUS_ACTIVE) || retiring(p.grant_id))
        {
            EVICTIONS.with_mut(|rows| rows[count] = index);
            count += 1;
            if count == need {
                return Ok(count);
            }
        }
    }
    Err(GrantError::TooMany)
}
pub(super) fn commit_reclaim(count: usize) {
    for i in 0..count {
        let index = EVICTIONS.with(|rows| rows[i]);
        let p = read_proj_row(index);
        views::forget_mapping(slot(index), p.object_id);
        remove_proj_row(index, p);
    }
}

#[derive(Clone)]
pub(super) struct Iter<const AXIS: u8> {
    next: Link,
}
impl<const AXIS: u8> Iterator for Iter<AXIS> {
    type Item = usize;
    fn next(&mut self) -> Option<usize> {
        if self.next == 0 {
            return None;
        }
        let index = self.next as usize - 1;
        self.next = INDEX.with(|s| {
            let row = &s.links[index];
            match AXIS {
                0 => row.grant_next,
                1 => row.object_next,
                _ => row.view_next,
            }
        });
        Some(index)
    }
}
pub(super) fn grant(id: u32) -> Iter<0> {
    Iter {
        next: INDEX.with(|s| s.grants[id as usize]),
    }
}
pub(super) fn object(id: u32) -> Iter<1> {
    Iter {
        next: INDEX.with(|s| s.objects[id as usize]),
    }
}
pub(super) fn for_slot(slot: u32) -> Iter<2> {
    Iter {
        next: INDEX.with(|s| s.views[slot as usize]),
    }
}
#[cfg(test)]
pub(super) fn reset() {
    INDEX.with_mut(|index| *index = Index::new());
}
