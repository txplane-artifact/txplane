// SPDX-License-Identifier: MPL-2.0
//! Exact live-view bindings and coalesced object deltas. No Grant history scan.
//! A bit is only a dirty-object notification, never authority. The compact
//! bitmaps use two bits per object/slot (pending and forced-rebind; 248 B each),
//! not a Grant/projection matrix; a summary mask selects nonempty words.
use super::*;
const SLOTS: usize = kernel_abi::shared::suite::stable_v1::resource_budget::ACTIVE_SLOTS as usize + 1;
const DOMAINS: usize = kernel_abi::shared::suite::stable_v1::resource_budget::LOADED_DOMAINS as usize;
const WORDS: usize = object_table::MAX_LIVE_OBJECTS.div_ceil(32);
const SLOT_WORDS: usize = SLOTS.div_ceil(32);
// A representation check, not a new public admission budget. The current
// object budget is 64; a budget above 1024 needs a multiword summary.
const _: () = assert!(WORDS <= u32::BITS as usize);
#[derive(Clone, Copy)]
struct Word {
    bits: u32,
    rebind: u32,
}
impl Word {
    const ZERO: Self = Self { bits: 0, rebind: 0 };
}
#[derive(Clone, Copy)]
struct View {
    // One binding identity, with the epochs last certified for that binding.
    // ResumeGrantFacts remains a snapshot, not a second live binding table.
    stamp: ViewGrantStamp,
    pending: u32,
    words: [Word; WORDS],
}
impl View {
    const ZERO: Self = Self {
        stamp: ViewGrantStamp::UNSET,
        pending: 0,
        words: [Word::ZERO; WORDS],
    };
}
struct Views {
    slots: [View; SLOTS],
    domains: [[u32; SLOT_WORDS]; DOMAINS],
    frames: [u32; FRAME_HISTORY_CAPACITY],
}
impl Views {
    const fn new() -> Self {
        Self {
            slots: [View::ZERO; SLOTS],
            domains: [[0; SLOT_WORDS]; DOMAINS],
            frames: [0; FRAME_HISTORY_CAPACITY],
        }
    }
    fn unbind(&mut self, pid: u32) {
        let old = self.slots[pid as usize];
        if old.stamp.view_id == 0 {
            return;
        }
        self.domains[old.stamp.domain_id as usize][pid as usize / 32] &= !(1 << (pid % 32));
        self.frames[old.stamp.frame_id as usize] = 0;
        self.slots[pid as usize] = View::ZERO;
    }
    fn dirty(&mut self, pid: u32, object: u32) {
        let v = &mut self.slots[pid as usize];
        let word = object as usize / 32;
        v.pending |= 1 << word;
        v.words[word].bits |= 1 << (object % 32);
    }
}
#[gkostd::link_section(".capacity_state")]
static VIEWS: SingleHartCell<Views> = SingleHartCell::new(Views::new());

pub(super) fn bind(pid: u32, view: u32, domain: u32, frame: u32) {
    VIEWS.with_mut(|s| {
        let old = s.slots[pid as usize];
        if (old.stamp.view_id, old.stamp.domain_id, old.stamp.frame_id) == (view, domain, frame) {
            return;
        }
        s.unbind(pid);
        s.slots[pid as usize] = View {
            stamp: ViewGrantStamp {
                view_id: view,
                domain_id: domain,
                frame_id: frame,
                domain: 0,
                frame: 0,
            },
            ..View::ZERO
        };
        s.domains[domain as usize][pid as usize / 32] |= 1 << (pid % 32);
        s.frames[frame as usize] = pid;
    });
}
pub(super) fn unbind_slot(pid: u32) {
    VIEWS.with_mut(|s| s.unbind(pid));
}
#[cfg(test)]
pub(super) fn slot(view: u32) -> Option<u32> {
    // Bounded view-identity lookup; projection links themselves retain the slot.
    VIEWS.with(|s| {
        (1..SLOTS)
            .find(|&pid| s.slots[pid].stamp.view_id == view)
            .map(|p| p as u32)
    })
}
pub(super) fn changed(kind: u32, subject: u32, object: u32) {
    changed_except(kind, subject, object, 0);
}

/// A synchronously installed projection need not notify itself. Other live
/// views of the domain still receive the exact object delta, including callbacks.
pub(super) fn changed_except(kind: u32, subject: u32, object: u32, installed_slot: u32) {
    VIEWS.with_mut(|s| {
        if kind == GRANT_SUBJECT_FRAME {
            let pid = s.frames[subject as usize];
            if pid != 0 && pid != installed_slot {
                s.dirty(pid, object);
            }
        } else {
            for word in 0..SLOT_WORDS {
                let mut slots = s.domains[subject as usize][word];
                if word == installed_slot as usize / 32 {
                    slots &= !(1 << (installed_slot % 32));
                }
                while slots != 0 {
                    let pid = word as u32 * 32 + slots.trailing_zeros();
                    s.dirty(pid, object);
                    slots &= slots - 1;
                }
            }
        }
    });
}
pub(super) fn first_dirty(pid: u32) -> Option<u32> {
    VIEWS.with(|s| {
        let v = &s.slots[pid as usize];
        if v.pending == 0 {
            return None;
        }
        let word = v.pending.trailing_zeros() as usize;
        Some(word as u32 * 32 + v.words[word].bits.trailing_zeros())
    })
}

/// Under projection-record pressure, an inactive PTE may outlive its cached
/// source record. Its next activation must SET/CLEAR, even if the union is zero.
pub(super) fn forget_mapping(pid: u32, object: u32) {
    VIEWS.with_mut(|s| {
        s.dirty(pid, object);
        s.slots[pid as usize].words[object as usize / 32].rebind |= 1 << (object % 32);
        // Zero is not an issued epoch. Invalidating readiness forces rebind
        // without adding a dirty-bitmap query to the activation fast path.
        s.slots[pid as usize].stamp.domain = 0;
    });
}

pub(super) fn with_stamp<R>(pid: u32, f: impl FnOnce(&ViewGrantStamp) -> R) -> R {
    VIEWS.with(|s| f(&s.slots[pid as usize].stamp))
}

pub(super) fn with_stamp_mut<R>(pid: u32, f: impl FnOnce(&mut ViewGrantStamp) -> R) -> R {
    VIEWS.with_mut(|s| f(&mut s.slots[pid as usize].stamp))
}
pub(super) fn needs_rebind(pid: u32, object: u32) -> bool {
    VIEWS.with(|s| s.slots[pid as usize].words[object as usize / 32].rebind & (1 << (object % 32)) != 0)
}
pub(super) fn clean_object(pid: u32, object: u32) {
    VIEWS.with_mut(|s| {
        let v = &mut s.slots[pid as usize];
        let word = object as usize / 32;
        v.words[word].bits &= !(1 << (object % 32));
        v.words[word].rebind &= !(1 << (object % 32));
        if v.words[word].bits == 0 {
            v.pending &= !(1 << word);
        }
    });
}
pub(super) fn clean(pid: u32) {
    VIEWS.with_mut(|s| {
        let v = &mut s.slots[pid as usize];
        while v.pending != 0 {
            let i = v.pending.trailing_zeros() as usize;
            v.pending &= v.pending - 1;
            v.words[i] = Word::ZERO;
        }
    });
}
#[cfg(test)]
pub(super) fn reset() {
    VIEWS.with_mut(|views| *views = Views::new());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn membership_and_pending_masks_survive_slot_reuse_and_arbitrary_clear() {
        reset();
        bind(1, 101, 0, 0);
        bind(31, 131, 0, 1);
        bind(2, 102, 1, 2);
        for object in [63, 0, 32, 31, 63] {
            changed(GRANT_SUBJECT_DOMAIN, 0, object);
        }
        assert_eq!(first_dirty(2), None);
        for pid in [1, 31] {
            assert_eq!(first_dirty(pid), Some(0));
            clean_object(pid, 63);
            clean_object(pid, 32);
            clean_object(pid, 0);
            assert_eq!(first_dirty(pid), Some(31));
            clean_object(pid, 31);
            assert_eq!(first_dirty(pid), None);
        }
        forget_mapping(31, 63);
        assert!(needs_rebind(31, 63));
        bind(31, 231, 1, 3);
        assert!(!needs_rebind(31, 63));
        changed(GRANT_SUBJECT_FRAME, 1, 2); // retired frame cannot dirty reused slot
        changed(GRANT_SUBJECT_DOMAIN, 0, 7);
        assert_eq!(first_dirty(31), None);
        changed(GRANT_SUBJECT_DOMAIN, 1, 5);
        assert_eq!(first_dirty(2), Some(5));
        assert_eq!(first_dirty(31), Some(5));
        clean(31);
        assert_eq!(first_dirty(31), None);
        assert_eq!(first_dirty(2), Some(5));
    }
}
