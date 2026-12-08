//! Shadow-only staging study. Original bytes, checks and publication stay authoritative.
use super::{
    guest_memory::{GuestMemory, SharedPage, securely_zero_bytes},
    memory_view::PendingWrite,
};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    hint::black_box,
    time::Instant,
};
const PAGE: usize = 4096;
type Page = Box<[u8; PAGE]>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum First {
    Zero,
    Bytes,
    Restore,
    CopyDestination,
    Read,
    Partial,
    Adoption,
    Unknown,
}
impl First {
    fn full(self) -> bool {
        matches!(
            self,
            Self::Zero | Self::Bytes | Self::Restore | Self::CopyDestination
        )
    }
    fn key(self) -> &'static str {
        match self {
            Self::Zero => "zero",
            Self::Bytes => "bytes",
            Self::Restore => "restore_literal",
            Self::CopyDestination => "copy_destination",
            Self::Read => "required_read",
            Self::Partial => "required_partial",
            Self::Adoption => "required_adoption",
            Self::Unknown => "required_unknown",
        }
    }
}

/// Conservative first-use proof; a partial first write is never optimized.
fn classify(
    pending: &[PendingWrite],
    boundary: usize,
    adopted: &BTreeMap<u32, Page>,
    restore: &BTreeSet<usize>,
    length: usize,
) -> Option<BTreeMap<u32, First>> {
    if boundary > pending.len() {
        return None;
    }
    let mut first = BTreeMap::new();
    let mut mark = |page: u64, use_: First| -> Option<()> {
        if (page + 1).checked_mul(PAGE as u64)? > length as u64 {
            return None;
        }
        first.entry(u32::try_from(page).ok()?).or_insert(use_);
        Some(())
    };
    for position in 0..=pending.len() {
        if position == boundary {
            for &page in adopted.keys() {
                mark(page as u64, First::Adoption)?;
            }
        }
        let Some(write) = pending.get(position) else {
            break;
        };
        match write {
            PendingWrite::Zero {
                backend_page,
                page_count,
            } => {
                for i in 0..u64::from(*page_count) {
                    mark(u64::from(*backend_page) + i, First::Zero)?;
                }
            }
            PendingWrite::Copy {
                source_backend_page,
                destination_backend_page,
                page_count,
            } => {
                for i in 0..u64::from(*page_count) {
                    mark(u64::from(*source_backend_page) + i, First::Read)?;
                    mark(
                        u64::from(*destination_backend_page) + i,
                        First::CopyDestination,
                    )?;
                }
            }
            PendingWrite::Bytes {
                backend_page,
                offset_in_span,
                data,
            } => {
                let mut address = u64::from(*backend_page)
                    .checked_mul(PAGE as u64)?
                    .checked_add(u64::from(*offset_in_span))?;
                let mut rest = data.len();
                if address.checked_add(rest as u64)? > length as u64 {
                    return None;
                }
                while rest != 0 {
                    let offset = (address % PAGE as u64) as usize;
                    let n = rest.min(PAGE - offset);
                    let kind = if offset == 0 && n == PAGE {
                        if restore.contains(&position) {
                            First::Restore
                        } else {
                            First::Bytes
                        }
                    } else {
                        First::Partial
                    };
                    mark(address / PAGE as u64, kind)?;
                    address += n as u64;
                    rest -= n;
                }
            }
        }
    }
    Some(first)
}

#[derive(Default)]
struct Active {
    timing: bool,
    totals: BTreeMap<String, u64>,
    events: Vec<Value>,
    batch: Option<State>,
}
struct State {
    first: BTreeMap<u32, First>,
    counters: BTreeMap<String, u64>,
    restore_owners: usize,
    current: Option<First>,
    shadow: Option<GuestMemory>,
    pending: Vec<PendingWrite>,
    adopted: BTreeMap<u32, Page>,
    boundary: usize,
    verified: bool,
    published: bool,
    shadow_error: bool,
}
impl Drop for State {
    fn drop(&mut self) {
        if let Some(memory) = self.shadow.as_mut() {
            memory.reclaim();
        }
        for p in self.adopted.values_mut() {
            securely_zero_bytes(&mut p[..]);
        }
        for w in &mut self.pending {
            if let PendingWrite::Bytes { data, .. } = w {
                securely_zero_bytes(data);
            }
        }
    }
}
thread_local! { static ACTIVE: RefCell<Option<Active>> = const { RefCell::new(None) }; }
fn enabled() -> bool {
    ACTIVE.with_borrow(|a| a.is_some())
}
fn clock() -> Option<Instant> {
    ACTIVE
        .with_borrow(|a| a.as_ref().is_some_and(|a| a.timing))
        .then(Instant::now)
}
fn elapsed(start: Option<Instant>) -> (u64, u64) {
    if let Some(start) = start {
        let ns = start.elapsed().as_nanos() as u64;
        let empty = Instant::now();
        black_box(());
        (ns, empty.elapsed().as_nanos() as u64)
    } else {
        (0, 0)
    }
}
pub(crate) fn count(key: &str, value: u64) {
    ACTIVE.with_borrow_mut(|a| {
        if let Some(a) = a {
            *a.totals.entry(key.into()).or_default() += value;
            if let Some(b) = a.batch.as_mut() {
                *b.counters.entry(key.into()).or_default() += value;
            }
        }
    });
}
fn times(key: &str, value: (u64, u64)) {
    count(&format!("{key}_ns"), value.0);
    count(&format!("{key}_clock_ns"), value.1);
}

pub struct Session;
impl Session {
    pub fn start() -> Self {
        let mode = std::env::var("PAGE_RESTORE_COPY_DIAGNOSTIC_MODE")
            .expect("explicit counts/timing diagnostic mode required");
        assert!(matches!(mode.as_str(), "counts" | "timing"));
        Self::start_mode(mode == "timing")
    }
    fn start_mode(timing: bool) -> Self {
        ACTIVE.with_borrow_mut(|a| {
            assert!(a.is_none());
            *a = Some(Active {
                timing,
                ..Active::default()
            });
        });
        Self
    }
    #[cfg(test)]
    pub(crate) fn test_start() -> Self {
        Self::start_mode(false)
    }
    pub fn finish(self) -> Value {
        let a = ACTIVE.with_borrow_mut(|a| a.take().unwrap());
        assert!(a.batch.is_none());
        json!({"schema":"txplane.page-restore-copy.v1","timing":a.timing,"totals":a.totals,"events":a.events,"event_limit":16384,
            "authority":"original snapshots, ordered writes, checks and publication; shadow bytes never published",
            "timing_scope":"payload copies and first-use planning; snapshot total includes observer overhead; zero-page allocation retained"})
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        ACTIVE.with_borrow_mut(|a| *a = None);
    }
}

pub(crate) struct Batch(bool);
impl Batch {
    pub(crate) fn start(
        pending: &[PendingWrite],
        boundary: usize,
        adopted: &BTreeMap<u32, Page>,
        restore: &BTreeSet<usize>,
        restore_owners: usize,
        memory: &GuestMemory,
    ) -> Self {
        if !enabled() {
            return Self(false);
        }
        let start = clock();
        let classified = black_box(classify(
            pending,
            boundary,
            adopted,
            restore,
            memory.logical_len(),
        ));
        let plan_time = elapsed(start);
        let valid = classified.is_some();
        let first = classified.unwrap_or_default();
        let has_candidate = first.iter().any(|(&page, &f)| {
            f.full() && !memory.is_shared_page(page) && !memory.is_unmaterialized_page(page)
        });
        let shadow = has_candidate.then(|| {
            let mut m = GuestMemory::new_sparse(memory.logical_len());
            m.overwrite_dirty_words(memory.clone_dirty_words());
            m
        });
        let state = State {
            first,
            counters: BTreeMap::new(),
            restore_owners,
            current: None,
            shadow,
            pending: if has_candidate {
                pending.to_vec()
            } else {
                Vec::new()
            },
            adopted: if has_candidate {
                adopted.clone()
            } else {
                BTreeMap::new()
            },
            boundary,
            verified: false,
            published: false,
            shadow_error: false,
        };
        ACTIVE.with_borrow_mut(|a| {
            let a = a.as_mut().unwrap();
            assert!(a.batch.is_none());
            a.batch = Some(state);
        });
        count("batches", 1);
        count("plan_valid", u64::from(valid));
        count("plan_invalid", u64::from(!valid));
        count("pending_operations", pending.len() as u64);
        count("adopted_pages", adopted.len() as u64);
        count("resident_restore_literals", restore.len() as u64);
        count("restore_batches", u64::from(restore_owners != 0));
        times("plan", plan_time);
        if restore_owners != 0 {
            times("plan_restore_batch", plan_time);
        }
        if !restore.is_empty() {
            times("plan_strict_restore", plan_time);
        }
        Self(true)
    }
}
impl Drop for Batch {
    fn drop(&mut self) {
        if !self.0 {
            return;
        }
        let b = ACTIVE.with_borrow_mut(|a| a.as_mut().unwrap().batch.take().unwrap());
        count("published_batches", u64::from(b.published));
        count("unpublished_batches", u64::from(!b.published));
        ACTIVE.with_borrow_mut(|a| { let a=a.as_mut().unwrap(); assert!(a.events.len()<16384,"page restore diagnostic event overflow");
            a.events.push(json!({"counters":b.counters,"restore_owners":b.restore_owners,"shadow_enabled":b.shadow.is_some(),"verified":b.verified,"published":b.published})); });
    }
}

/// Called only inside the original copy_page memcpy, with no active TLS borrow.
pub(crate) fn payload_clock() -> Option<Instant> {
    ACTIVE
        .with_borrow(|a| {
            a.as_ref()
                .is_some_and(|a| a.timing && a.batch.as_ref().is_some_and(|b| b.current.is_some()))
        })
        .then(Instant::now)
}
pub(crate) fn payload_done(start: Option<Instant>) {
    let time = elapsed(start);
    let info = ACTIVE.with_borrow(|a| {
        a.as_ref()
            .and_then(|a| a.batch.as_ref())
            .and_then(|b| b.current.map(|f| (f, b.restore_owners != 0)))
    });
    let Some((first, restore_batch)) = info else {
        return;
    };
    count("old_copy_pages", 1);
    count("old_copy_bytes", PAGE as u64);
    times("old_payload", time);
    count(&format!("first_{}_pages", first.key()), 1);
    if first.full() {
        count("eligible_pages", 1);
        count("eligible_bytes", PAGE as u64);
        times("eligible_payload", time);
        if restore_batch {
            count("restore_batch_eligible_pages", 1);
            times("restore_batch_eligible_payload", time);
        }
        if first == First::Restore {
            count("strict_restore_eligible_pages", 1);
            times("strict_restore_eligible_payload", time);
        }
    } else {
        count("required_old_pages", 1);
    }
}
pub(crate) fn snapshot(memory: &GuestMemory, page: u32) -> Page {
    if !enabled() {
        return memory.copy_page(page);
    }
    let first = ACTIVE.with_borrow(|a| {
        a.as_ref()
            .unwrap()
            .batch
            .as_ref()
            .and_then(|b| b.first.get(&page).copied())
            .unwrap_or(First::Unknown)
    });
    ACTIVE.with_borrow_mut(|a| {
        if let Some(b) = a.as_mut().unwrap().batch.as_mut() {
            b.current = Some(first);
        }
    });
    let start = clock();
    let original = memory.copy_page(page);
    let total = elapsed(start);
    ACTIVE.with_borrow_mut(|a| {
        if let Some(b) = a.as_mut().unwrap().batch.as_mut() {
            b.current = None;
        }
    });
    count("staged_private_pages", 1);
    count(
        "staged_sparse_zero_pages",
        u64::from(memory.is_unmaterialized_page(page)),
    );
    if first.full() && memory.is_unmaterialized_page(page) {
        count("zero_source_full_pages", 1);
    }
    times("snapshot", total);
    // These pages and their allocations are observers, never returned to the VM.
    let shadow_enabled = ACTIVE.with_borrow(|a| {
        a.as_ref()
            .unwrap()
            .batch
            .as_ref()
            .is_some_and(|b| b.shadow.is_some())
    });
    if shadow_enabled {
        let _pause = super::host_cost::suspend();
        let replacement = if first.full() {
            let start = clock();
            let zero = black_box(Box::new([0u8; PAGE]));
            let t = elapsed(start);
            times("shadow_zero_allocation", t);
            zero
        } else {
            Box::new(*original)
        };
        ACTIVE.with_borrow_mut(|a| {
            let b = a.as_mut().unwrap().batch.as_mut().unwrap();
            if b.shadow
                .as_mut()
                .unwrap()
                .adopt_page(page, replacement)
                .is_err()
            {
                b.shadow_error = true;
            }
        });
    }
    original
}
pub(crate) fn shared(page: u32, bytes: &SharedPage) {
    if !enabled() {
        return;
    }
    count("staged_shared_pages", 1);
    ACTIVE.with_borrow_mut(|a| {
        if let Some(b) = a.as_mut().unwrap().batch.as_mut() {
            if let Some(m) = b.shadow.as_mut() {
                if m.adopt_shared_page(page, bytes.clone()).is_err() {
                    b.shadow_error = true;
                }
            }
        }
    });
}

fn replay(memory: &mut GuestMemory, writes: &[PendingWrite]) -> Result<(), String> {
    for write in writes {
        match write {
            PendingWrite::Zero {
                backend_page,
                page_count,
            } => {
                for i in 0..*page_count {
                    memory.write_bytes((backend_page + i) * PAGE as u32, &[0; PAGE])?;
                }
            }
            PendingWrite::Bytes {
                backend_page,
                offset_in_span,
                data,
            } => memory.write_bytes(backend_page * PAGE as u32 + offset_in_span, data)?,
            PendingWrite::Copy {
                source_backend_page,
                destination_backend_page,
                page_count,
            } => {
                for i in 0..*page_count {
                    let bytes = memory.read_bytes((source_backend_page + i) * PAGE as u32, PAGE)?;
                    memory.write_bytes((destination_backend_page + i) * PAGE as u32, &bytes)?;
                }
            }
        }
    }
    Ok(())
}
pub(crate) fn verify(original: &GuestMemory) {
    if !enabled() {
        return;
    }
    let _pause = super::host_cost::suspend();
    let checked = ACTIVE.with_borrow_mut(|a| {
        let b = a.as_mut().unwrap().batch.as_mut()?;
        let shadow = b.shadow.as_mut()?;
        let result = (|| -> Result<(), String> {
            if b.shadow_error {
                return Err("shadow staging error".into());
            }
            replay(shadow, &b.pending[..b.boundary])?;
            for (page, bytes) in std::mem::take(&mut b.adopted) {
                if let Some(mut superseded) = shadow.release_page(page) {
                    securely_zero_bytes(&mut superseded[..]);
                }
                shadow.adopt_page(page, bytes)?;
            }
            replay(shadow, &b.pending[b.boundary..])?;
            for &page in b.first.keys() {
                if original.read_bytes(page * PAGE as u32, PAGE)?
                    != shadow.read_bytes(page * PAGE as u32, PAGE)?
                {
                    return Err("shadow page mismatch".into());
                }
            }
            if original.clone_dirty_words() != shadow.clone_dirty_words() {
                return Err("shadow dirty bitmap mismatch".into());
            }
            Ok(())
        })();
        b.verified = result.is_ok();
        Some((result, b.first.len()))
    });
    if let Some((result, pages)) = checked {
        count("shadow_checked_batches", 1);
        count("shadow_checked_pages", pages as u64);
        count("shadow_mismatch", u64::from(result.is_err()));
        assert!(result.is_ok(), "{}", result.unwrap_err());
    }
}
pub(crate) fn published() {
    ACTIVE.with_borrow_mut(|a| {
        if let Some(b) = a.as_mut().and_then(|a| a.batch.as_mut()) {
            b.published = true;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classifier_preserves_read_before_write_and_page_order() {
        let copy = |s, d, n| PendingWrite::Copy {
            source_backend_page: s,
            destination_backend_page: d,
            page_count: n,
        };
        let plan = |p: &[PendingWrite]| {
            classify(p, 0, &BTreeMap::new(), &BTreeSet::new(), 4 * PAGE).unwrap()
        };
        let forward = plan(&[copy(0, 1, 2)]);
        assert_eq!(forward[&0], First::Read);
        assert_eq!(forward[&1], First::CopyDestination);
        assert_eq!(forward[&2], First::CopyDestination);
        let back = plan(&[copy(1, 0, 2)]);
        assert_eq!(back[&0], First::CopyDestination);
        assert_eq!(back[&1], First::Read);
        assert_eq!(plan(&[copy(0, 0, 1)])[&0], First::Read);
        let writes = [PendingWrite::Bytes {
            backend_page: 0,
            offset_in_span: PAGE as u32 - 8,
            data: vec![7; PAGE + 16],
        }];
        let partial = plan(&writes);
        assert_eq!(partial[&0], First::Partial);
        assert_eq!(partial[&1], First::Bytes);
        assert_eq!(partial[&2], First::Partial);
        assert!(classify(&writes, 2, &BTreeMap::new(), &BTreeSet::new(), 4 * PAGE).is_none());
    }
}
