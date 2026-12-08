// SPDX-License-Identifier: MPL-2.0
//! Operational indexes, separate from retained Grant history.
//!
//! A family is named by its root GrantID and never reused in a transaction.
//! Only live subject/object/family buckets participate in these lists. Removing
//! a family visits buckets, not descendants. The zero-backed pools consume at
//! most one aggregate and one bucket per minted Grant, not a Cartesian product.
use kernel_abi::gate::GRANT_STATUS_REVOKED;

use super::*;

const DOMAINS: usize = kernel_abi::shared::suite::stable_v1::resource_budget::LOADED_DOMAINS as usize;
const HASH_SIZE: usize = (MAX_GRANTS * 2).next_power_of_two();
type Link = u16; // index + 1; zero is absent, including untouched capacity pages
const _: () = assert!(MAX_GRANTS <= u16::MAX as usize);
const _: () = assert!(DOMAINS <= 0x8000 && FRAME_HISTORY_CAPACITY <= 0x8000);
const _: () = assert!(object_table::MAX_LIVE_OBJECTS <= 0x10000);

/// Kernel-private dense IDs, not the public wire identifier representation.
#[derive(Clone, Copy, PartialEq, Eq)]
struct SubjectObjectKey(u32);
impl SubjectObjectKey {
    fn new(kind: u32, subject: u32, object: u32) -> Self {
        Self((u32::from(kind == GRANT_SUBJECT_FRAME) << 31) | (subject << 16) | object)
    }
    fn kind(self) -> u32 {
        if self.0 >> 31 == 0 {
            GRANT_SUBJECT_DOMAIN
        } else {
            GRANT_SUBJECT_FRAME
        }
    }
    fn subject(self) -> u32 {
        (self.0 >> 16) & 0x7fff
    }
    fn object(self) -> u32 {
        self.0 & 0xffff
    }
}

#[derive(Clone, Copy)]
struct GrantLink {
    family: Link,
    bucket: Link,
    prev: Link,
    next: Link,
}
impl GrantLink {
    const ZERO: Self = Self {
        family: 0,
        bucket: 0,
        prev: 0,
        next: 0,
    };
}
#[derive(Clone, Copy)]
struct Family {
    closed: bool,
    first: Link,
}
impl Family {
    const ZERO: Self = Self {
        closed: false,
        first: 0,
    };
}
#[derive(Clone, Copy)]
struct Bucket {
    family: Link,
    aggregate: Link,
    first: Link,
    reads: u16,
    writes: u16,
    logical_writes: u16,
    family_prev: Link,
    family_next: Link,
    aggregate_prev: Link,
    aggregate_next: Link,
}
impl Bucket {
    const ZERO: Self = Self {
        family: 0,
        aggregate: 0,
        first: 0,
        reads: 0,
        writes: 0,
        logical_writes: 0,
        family_prev: 0,
        family_next: 0,
        aggregate_prev: 0,
        aggregate_next: 0,
    };
}
#[derive(Clone, Copy)]
struct Aggregate {
    key: SubjectObjectKey,
    first: Link,
    subject_prev: Link,
    subject_next: Link,
    object_prev: Link,
    object_next: Link,
}
impl Aggregate {
    const ZERO: Self = Self {
        key: SubjectObjectKey(0),
        first: 0,
        subject_prev: 0,
        subject_next: 0,
        object_prev: 0,
        object_next: 0,
    };
}

pub(super) struct Index {
    grants: [GrantLink; MAX_GRANTS],
    families: [Family; MAX_GRANTS],
    buckets: [Bucket; MAX_GRANTS],
    aggregates: [Aggregate; MAX_GRANTS],
    hash: [Link; HASH_SIZE],
    domains: [Link; DOMAINS],
    frames: [Link; FRAME_HISTORY_CAPACITY],
    objects: [Link; object_table::MAX_LIVE_OBJECTS],
}
impl Index {
    const fn new() -> Self {
        Self {
            grants: [GrantLink::ZERO; MAX_GRANTS],
            families: [Family::ZERO; MAX_GRANTS],
            buckets: [Bucket::ZERO; MAX_GRANTS],
            aggregates: [Aggregate::ZERO; MAX_GRANTS],
            hash: [0; HASH_SIZE],
            domains: [0; DOMAINS],
            frames: [0; FRAME_HISTORY_CAPACITY],
            objects: [0; object_table::MAX_LIVE_OBJECTS],
        }
    }
    fn subject_head(&self, kind: u32, subject: u32) -> Link {
        if kind == GRANT_SUBJECT_DOMAIN {
            self.domains[subject as usize]
        } else {
            self.frames[subject as usize]
        }
    }
    fn subject_head_mut(&mut self, kind: u32, subject: u32) -> &mut Link {
        if kind == GRANT_SUBJECT_DOMAIN {
            &mut self.domains[subject as usize]
        } else {
            &mut self.frames[subject as usize]
        }
    }
    fn hash_slot(&self, key: SubjectObjectKey) -> usize {
        let mut slot = (key.0.wrapping_mul(0x9e3779b9) >> (32 - HASH_SIZE.trailing_zeros())) as usize;
        loop {
            let link = self.hash[slot];
            if link == 0 {
                return slot;
            }
            let a = self.aggregates[(link - 1) as usize];
            if a.key == key {
                return slot;
            }
            slot = (slot + 1) & (HASH_SIZE - 1);
        }
    }
    fn aggregate(&self, kind: u32, subject: u32, object: u32) -> Link {
        self.hash[self.hash_slot(SubjectObjectKey::new(kind, subject, object))]
    }
    fn link_aggregate(&mut self, id: Link) {
        let a = &self.aggregates[(id - 1) as usize];
        let (kind, subject, object) = (a.key.kind(), a.key.subject(), a.key.object());
        let subject_next = self.subject_head(kind, subject);
        let object_next = self.objects[object as usize];
        if subject_next != 0 {
            self.aggregates[(subject_next - 1) as usize].subject_prev = id;
        }
        *self.subject_head_mut(kind, subject) = id;
        if object_next != 0 {
            self.aggregates[(object_next - 1) as usize].object_prev = id;
        }
        self.objects[object as usize] = id;
        let a = &mut self.aggregates[(id - 1) as usize];
        a.subject_prev = 0;
        a.subject_next = subject_next;
        a.object_prev = 0;
        a.object_next = object_next;
    }
    fn unlink_aggregate(&mut self, id: Link) {
        let a = self.aggregates[(id - 1) as usize];
        if a.subject_prev == 0 {
            *self.subject_head_mut(a.key.kind(), a.key.subject()) = a.subject_next;
        } else {
            self.aggregates[(a.subject_prev - 1) as usize].subject_next = a.subject_next;
        }
        if a.subject_next != 0 {
            self.aggregates[(a.subject_next - 1) as usize].subject_prev = a.subject_prev;
        }
        if a.object_prev == 0 {
            self.objects[a.key.object() as usize] = a.object_next;
        } else {
            self.aggregates[(a.object_prev - 1) as usize].object_next = a.object_next;
        }
        if a.object_next != 0 {
            self.aggregates[(a.object_next - 1) as usize].object_prev = a.object_prev;
        }
    }
    fn unlink_bucket(&mut self, id: Link) {
        let b = self.buckets[(id - 1) as usize];
        if b.family_prev == 0 {
            self.families[(b.family - 1) as usize].first = b.family_next;
        } else {
            self.buckets[(b.family_prev - 1) as usize].family_next = b.family_next;
        }
        if b.family_next != 0 {
            self.buckets[(b.family_next - 1) as usize].family_prev = b.family_prev;
        }
        if b.aggregate_prev == 0 {
            self.aggregates[(b.aggregate - 1) as usize].first = b.aggregate_next;
        } else {
            self.buckets[(b.aggregate_prev - 1) as usize].aggregate_next = b.aggregate_next;
        }
        if b.aggregate_next != 0 {
            self.buckets[(b.aggregate_next - 1) as usize].aggregate_prev = b.aggregate_prev;
        }
        if self.aggregates[(b.aggregate - 1) as usize].first == 0 {
            self.unlink_aggregate(b.aggregate);
        }
    }
    pub(super) fn insert(&mut self, id: u32, rec: &GrantRecordV1, mapping: u32, parent_family: Option<u32>) {
        let link = (id + 1) as Link;
        let family = (parent_family.unwrap_or(id) + 1) as Link;
        let key = SubjectObjectKey::new(rec.subject_kind, rec.subject_id, rec.object_id);
        let slot = self.hash_slot(key);
        let a_id = if self.hash[slot] != 0 {
            self.hash[slot]
        } else {
            self.hash[slot] = link;
            self.aggregates[id as usize] = Aggregate { key, ..Aggregate::ZERO };
            link
        };
        let mut b_id = self.aggregates[(a_id - 1) as usize].first;
        while b_id != 0 && self.buckets[(b_id - 1) as usize].family != family {
            b_id = self.buckets[(b_id - 1) as usize].aggregate_next;
        }
        if b_id == 0 {
            b_id = link;
            let a_first = self.aggregates[(a_id - 1) as usize].first;
            let f_first = self.families[(family - 1) as usize].first;
            self.buckets[id as usize] = Bucket {
                family,
                aggregate: a_id,
                family_next: f_first,
                aggregate_next: a_first,
                ..Bucket::ZERO
            };
            if f_first != 0 {
                self.buckets[(f_first - 1) as usize].family_prev = b_id;
            }
            self.families[(family - 1) as usize].first = b_id;
            if a_first != 0 {
                self.buckets[(a_first - 1) as usize].aggregate_prev = b_id;
            } else {
                self.link_aggregate(a_id);
            }
            self.aggregates[(a_id - 1) as usize].first = b_id;
        }
        let b = &mut self.buckets[(b_id - 1) as usize];
        let next = b.first;
        b.first = link;
        b.reads += u16::from(mapping & GRANT_READ != 0);
        b.writes += u16::from(mapping & GRANT_WRITE != 0);
        b.logical_writes += u16::from(rec.rights & GRANT_WRITE != 0);
        if next != 0 {
            self.grants[(next - 1) as usize].prev = link;
        }
        self.grants[id as usize] = GrantLink {
            family,
            bucket: b_id,
            prev: 0,
            next,
        };
    }

    /// CREATE has admitted a never-reused ObjectID and its first owner Grant.
    /// Only hash collisions need probing; there is no existing aggregate,
    /// family bucket or Grant chain to discover or merge.
    pub(super) fn insert_created(&mut self, id: u32, rec: &GrantRecordV1, mapping: u32) {
        let link = (id + 1) as Link;
        let key = SubjectObjectKey::new(rec.subject_kind, rec.subject_id, rec.object_id);
        let slot = self.hash_slot(key);
        debug_assert_eq!(self.hash[slot], 0);
        self.hash[slot] = link;
        self.aggregates[id as usize] = Aggregate {
            key,
            first: link,
            ..Aggregate::ZERO
        };
        self.link_aggregate(link);
        self.families[id as usize].first = link;
        self.buckets[id as usize] = Bucket {
            family: link,
            aggregate: link,
            first: link,
            reads: u16::from(mapping & GRANT_READ != 0),
            writes: u16::from(mapping & GRANT_WRITE != 0),
            logical_writes: u16::from(rec.rights & GRANT_WRITE != 0),
            ..Bucket::ZERO
        };
        self.grants[id as usize] = GrantLink {
            family: link,
            bucket: link,
            prev: 0,
            next: 0,
        };
    }
    pub(super) fn change(&mut self, id: u32, old: u32, new: u32, mapping: u32, logical: u32) {
        let g = self.grants[id as usize];
        if self.families[(g.family - 1) as usize].closed {
            return;
        }
        let was_live = matches!(old, GRANT_STATUS_ACTIVE | GRANT_STATUS_SUSPENDED);
        let live = matches!(new, GRANT_STATUS_ACTIVE | GRANT_STATUS_SUSPENDED);
        let b = &mut self.buckets[(g.bucket - 1) as usize];
        let before = u16::from(old == GRANT_STATUS_ACTIVE);
        let after = u16::from(new == GRANT_STATUS_ACTIVE);
        let r = u16::from(mapping & GRANT_READ != 0);
        let w = u16::from(mapping & GRANT_WRITE != 0);
        b.reads = b.reads - before * r + after * r;
        b.writes = b.writes - before * w + after * w;
        if was_live && !live {
            b.logical_writes -= u16::from(logical & GRANT_WRITE != 0);
            if g.prev == 0 {
                b.first = g.next;
            } else {
                self.grants[(g.prev - 1) as usize].next = g.next;
            }
            if g.next != 0 {
                self.grants[(g.next - 1) as usize].prev = g.prev;
            }
            // The intrusive live list already encodes emptiness. A second
            // counter would add stores and another invariant on every borrow.
            if self.buckets[(g.bucket - 1) as usize].first == 0 {
                self.unlink_bucket(g.bucket);
            }
        }
    }

    pub(super) fn family(&self, id: u32) -> u32 {
        u32::from(self.grants[id as usize].family) - 1
    }

    pub(super) fn close(&mut self, id: u32, mut changed: impl FnMut(u32, u32, u32)) {
        let family = self.grants[id as usize].family;
        self.families[(family - 1) as usize].closed = true;
        let mut link = self.families[(family - 1) as usize].first;
        while link != 0 {
            let b = self.buckets[(link - 1) as usize];
            let key = self.aggregates[(b.aggregate - 1) as usize].key;
            self.unlink_bucket(link);
            changed(key.kind(), key.subject(), key.object());
            link = b.family_next;
        }
    }
}
#[gkostd::link_section(".capacity_state")]
static INDEX: SingleHartCell<Index> = SingleHartCell::new(Index::new());

pub(super) fn family(id: u32) -> u32 {
    INDEX.with(|s| s.family(id))
}

/// Only the internal stopped-USER publication phase holds this borrow; no
/// policy, MEMORY operation or external callback can run inside it.
pub(super) fn publish<R>(f: impl FnOnce(&mut Index) -> R) -> R {
    INDEX.with_mut(f)
}
pub(super) fn effective_status(id: u32, local: u32) -> u32 {
    if !matches!(local, GRANT_STATUS_ACTIVE | GRANT_STATUS_SUSPENDED) {
        return local;
    }
    INDEX.with(|s| {
        let family = s.grants[id as usize].family;
        if family != 0 && s.families[(family - 1) as usize].closed {
            GRANT_STATUS_REVOKED
        } else {
            local
        }
    })
}
pub(super) fn insert(id: u32, rec: &GrantRecordV1, mapping: u32, parent_family: Option<u32>) {
    INDEX.with_mut(|s| s.insert(id, rec, mapping, parent_family));
}
pub(super) fn change(id: u32, old: u32, new: u32, mapping: u32, logical: u32) {
    INDEX.with_mut(|s| s.change(id, old, new, mapping, logical));
}
pub(super) fn attenuate(id: u32, old: u32, new: u32) {
    INDEX.with_mut(|s| {
        let g = s.grants[id as usize];
        if !s.families[(g.family - 1) as usize].closed {
            let b = &mut s.buckets[(g.bucket - 1) as usize];
            b.logical_writes -= u16::from(old & GRANT_WRITE != 0) - u16::from(new & GRANT_WRITE != 0);
        }
    });
}

/// Independent live families, including suspended loans, constrain a transfer.
/// One visit per family/subject contribution; descendants of the source family
/// are never walked just to discover that the transfer revokes them all.
pub(super) fn transfer_conflict(source: u32, object: u32, domain: u32, frame: u32, rights: u32) -> bool {
    INDEX.with(|s| {
        let family = s.grants[source as usize].family;
        let mut a_id = s.objects[object as usize];
        while a_id != 0 {
            let a = &s.aggregates[(a_id - 1) as usize];
            if !(a.key == SubjectObjectKey::new(GRANT_SUBJECT_DOMAIN, domain, object)
                || a.key == SubjectObjectKey::new(GRANT_SUBJECT_FRAME, frame, object))
            {
                let mut b_id = a.first;
                while b_id != 0 {
                    let b = &s.buckets[(b_id - 1) as usize];
                    if b.family != family && (rights & GRANT_WRITE != 0 || b.logical_writes != 0) {
                        return true;
                    }
                    b_id = b.aggregate_next;
                }
            }
            a_id = a.object_next;
        }
        false
    })
}
#[cfg(test)]
pub(super) fn close(id: u32, changed: impl FnMut(u32, u32, u32)) {
    INDEX.with_mut(|s| s.close(id, changed));
}
pub(super) fn for_subject(kind: u32, subject: u32, mut visit: impl FnMut(u32)) {
    let aggregate = INDEX.with(|s| s.subject_head(kind, subject));
    for id in (Grants {
        aggregate,
        bucket: 0,
        grant: 0,
        by_object: false,
    }) {
        visit(id);
    }
}
/// Empty operational head is a constant-time proof that the fresh child has
/// no natural domain authority to project in addition to its CALL arguments.
pub(super) fn has_subject(kind: u32, subject: u32) -> bool {
    INDEX.with(|s| s.subject_head(kind, subject) != 0)
}
pub(super) fn for_object(object: u32, mut visit: impl FnMut(u32)) {
    let aggregate = INDEX.with(|s| s.objects[object as usize]);
    for id in (Grants {
        aggregate,
        bucket: 0,
        grant: 0,
        by_object: true,
    }) {
        visit(id);
    }
}

/// Query the two applicable subject/object aggregates once. Other domains'
/// authority is irrelevant to this view; closed families are absent already.
pub(super) fn for_view_object(domain: u32, frame: u32, object: u32, mut visit: impl FnMut(u32)) {
    let buckets = INDEX.with(|s| {
        let mut buckets = [0; 2];
        for (i, (kind, subject)) in [(GRANT_SUBJECT_DOMAIN, domain), (GRANT_SUBJECT_FRAME, frame)]
            .into_iter()
            .enumerate()
        {
            let id = s.aggregate(kind, subject, object);
            if id != 0 {
                buckets[i] = s.aggregates[(id - 1) as usize].first;
            }
        }
        buckets
    });
    for bucket in buckets {
        for id in (Grants {
            aggregate: 0,
            bucket,
            grant: 0,
            by_object: false,
        }) {
            visit(id);
        }
    }
}

// Shared non-generic traversal; inlining is selected by the compiler.
struct Grants {
    aggregate: Link,
    bucket: Link,
    grant: Link,
    by_object: bool,
}
impl Iterator for Grants {
    type Item = u32;
    fn next(&mut self) -> Option<u32> {
        INDEX.with(|s| self.next_in(s))
    }
}
impl Grants {
    fn next_in(&mut self, s: &Index) -> Option<u32> {
        loop {
            if self.grant != 0 {
                let id = self.grant - 1;
                self.grant = s.grants[id as usize].next;
                return Some(u32::from(id));
            }
            if self.bucket != 0 {
                let row = s.buckets[(self.bucket - 1) as usize];
                self.bucket = row.aggregate_next;
                self.grant = row.first;
            } else if self.aggregate != 0 {
                let row = s.aggregates[(self.aggregate - 1) as usize];
                self.aggregate = if self.by_object {
                    row.object_next
                } else {
                    row.subject_next
                };
                self.bucket = row.first;
            } else {
                return None;
            }
        }
    }
}

/// Known subject/object lookups never enumerate other subjects. Both stores
/// are borrowed once; the live index excludes closed families already.
pub(super) fn first_active(kind: u32, subject: u32, object: u32) -> Option<u32> {
    INDEX.with(|index| {
        let aggregate = index.aggregate(kind, subject, object);
        if aggregate == 0 {
            return None;
        }
        let mut grants = Grants {
            aggregate: 0,
            bucket: index.aggregates[(aggregate - 1) as usize].first,
            grant: 0,
            by_object: false,
        };
        TABLE.with(|table| {
            let mut found = None;
            while let Some(id) = grants.next_in(index) {
                if table.rows[id as usize].rec.status == GRANT_STATUS_ACTIVE {
                    found = Some(found.map_or(id, |old: u32| old.min(id)));
                }
            }
            found
        })
    })
}

/// A read-only mapping is shared by aliases, not owned by its representative
/// Grant. Reanchor only when that representative retires; normal alias minting
/// needs no extra member list or counter. Closed families are absent here.
pub(super) fn first_read_source(
    domain: u32,
    frame: u32,
    object: u32,
    without_grant: u32,
    without_family: Option<u32>,
) -> Option<u32> {
    INDEX.with(|index| {
        TABLE.with(|table| {
            for (kind, subject) in [(GRANT_SUBJECT_DOMAIN, domain), (GRANT_SUBJECT_FRAME, frame)] {
                let aggregate = index.aggregate(kind, subject, object);
                if aggregate == 0 {
                    continue;
                }
                let mut grants = Grants {
                    aggregate: 0,
                    bucket: index.aggregates[(aggregate - 1) as usize].first,
                    grant: 0,
                    by_object: false,
                };
                while let Some(id) = grants.next_in(index) {
                    let row = &table.rows[id as usize];
                    if id != without_grant
                        && row.rec.status == GRANT_STATUS_ACTIVE
                        && row.mapping_rights == GRANT_READ
                        && without_family != Some(index.family(id))
                    {
                        return Some(id);
                    }
                }
            }
            None
        })
    })
}

pub(super) fn rights(kind: u32, subject: u32, object: u32, without: Option<u32>) -> u32 {
    INDEX.with(|s| {
        let id = s.aggregate(kind, subject, object);
        if id == 0 {
            return 0;
        }
        let mut b = s.aggregates[(id - 1) as usize].first;
        let mut rights = 0;
        while b != 0 {
            let bucket = &s.buckets[(b - 1) as usize];
            if without != Some(u32::from(bucket.family) - 1) {
                rights |= u32::from(bucket.reads != 0) * GRANT_READ | u32::from(bucket.writes != 0) * GRANT_WRITE;
                if rights == GRANT_READ | GRANT_WRITE {
                    break;
                }
            }
            b = bucket.aggregate_next;
        }
        rights
    })
}
#[cfg(test)]
pub(super) fn reset() {
    INDEX.with_mut(|index| *index = Index::new());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_index_preserves_256_links_and_support_counts() {
        assert_eq!(core::mem::size_of::<GrantLink>(), 8);
        assert_eq!(core::mem::size_of::<Family>(), 4);
        assert_eq!(core::mem::size_of::<Bucket>(), 20);
        assert_eq!(core::mem::size_of::<Aggregate>(), 16);
        let mut s = Index::new();
        let rec = GrantRecordV1 {
            subject_kind: GRANT_SUBJECT_FRAME,
            subject_id: (FRAME_HISTORY_CAPACITY - 1) as u32,
            object_id: (object_table::MAX_LIVE_OBJECTS - 1) as u32,
            status: GRANT_STATUS_ACTIVE,
            rights: GRANT_READ | GRANT_WRITE,
            ..GrantRow::EMPTY.rec
        };
        for id in 0..MAX_GRANTS as u32 {
            s.insert(id, &rec, rec.rights, Some(0));
        }
        assert_eq!(s.buckets[0].first as usize, MAX_GRANTS);
        assert_eq!(s.buckets[0].reads as usize, MAX_GRANTS);
        assert_eq!(s.buckets[0].writes as usize, MAX_GRANTS);
        for id in (0..MAX_GRANTS as u32).rev() {
            s.change(id, GRANT_STATUS_ACTIVE, GRANT_STATUS_CONSUMED, rec.rights, rec.rights);
        }
        assert_eq!(s.aggregates[0].first, 0);
        assert_eq!(s.buckets[0].reads, 0);
        assert_eq!(s.objects[rec.object_id as usize], 0);
    }

    #[test]
    fn packed_keys_keep_domain_frame_and_object_distinct() {
        for (kind, count) in [
            (GRANT_SUBJECT_DOMAIN, DOMAINS),
            (GRANT_SUBJECT_FRAME, FRAME_HISTORY_CAPACITY),
        ] {
            for subject in 0..count as u32 {
                for object in 0..object_table::MAX_LIVE_OBJECTS as u32 {
                    let key = SubjectObjectKey::new(kind, subject, object);
                    assert_eq!((key.kind(), key.subject(), key.object()), (kind, subject, object));
                }
            }
        }
    }

    #[test]
    fn full_dictionary_preserves_keys_after_all_live_lists_are_unlinked() {
        let mut s = Index::new();
        for id in 0..MAX_GRANTS as u32 {
            let rec = GrantRecordV1 {
                subject_kind: GRANT_SUBJECT_FRAME,
                subject_id: id / object_table::MAX_LIVE_OBJECTS as u32,
                object_id: id % object_table::MAX_LIVE_OBJECTS as u32,
                rights: GRANT_READ,
                status: GRANT_STATUS_ACTIVE,
                ..GrantRow::EMPTY.rec
            };
            s.insert(id, &rec, GRANT_READ, None);
        }
        for id in 0..MAX_GRANTS as u32 {
            let subject = id / object_table::MAX_LIVE_OBJECTS as u32;
            let object = id % object_table::MAX_LIVE_OBJECTS as u32;
            assert_eq!(u32::from(s.aggregate(GRANT_SUBJECT_FRAME, subject, object)), id + 1);
            s.change(id, GRANT_STATUS_ACTIVE, GRANT_STATUS_CONSUMED, GRANT_READ, GRANT_READ);
            assert_eq!(u32::from(s.aggregate(GRANT_SUBJECT_FRAME, subject, object)), id + 1);
        }
        assert!(s.objects.iter().all(|&head| head == 0));
        assert!(s.frames.iter().all(|&head| head == 0));
    }
}
