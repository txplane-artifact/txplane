//! Synchronous diagnostic counters. Not guest state, Gas, or additive timings.
//! A session encloses the real transaction including setup/reclaim. No clock is
//! read without a session. Rows are bounded and never synthesize absent work.
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    time::Instant,
};

// (calls, bytes, inclusive nanoseconds). Byte units are part of each row name:
// requested translation bytes != copied bytes != physically released bytes.
pub type Rows = BTreeMap<&'static str, (u64, u64, u64)>;
std::thread_local! {
    static ACTIVE: RefCell<Option<Rows>> = const { RefCell::new(None) };
    static PAUSED: Cell<u32> = const { Cell::new(0) };
}

/// Exclude observer-only copies, address translation and evidence reads.
pub struct Pause;
pub fn suspend() -> Pause {
    PAUSED.with(|p| p.set(p.get() + 1));
    Pause
}
impl Drop for Pause {
    fn drop(&mut self) {
        PAUSED.with(|p| p.set(p.get() - 1));
    }
}

pub struct Session;
impl Session {
    pub fn start() -> Self {
        ACTIVE.with_borrow_mut(|r| {
            assert!(r.is_none(), "nested Host cost diagnostic");
            *r = Some(BTreeMap::new());
        });
        Self
    }
    pub fn finish(self) -> Rows {
        ACTIVE.with_borrow_mut(|r| r.take().expect("missing Host cost session"))
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        ACTIVE.with_borrow_mut(|r| *r = None);
    }
}

pub fn count(name: &'static str, bytes: usize) {
    add(name, bytes as u64, 0);
}
fn add(name: &'static str, bytes: u64, ns: u64) {
    if PAUSED.with(Cell::get) != 0 {
        return;
    }
    ACTIVE.with_borrow_mut(|r| {
        if let Some(rows) = r {
            assert!(
                rows.len() < 128 || rows.contains_key(name),
                "Host cost row capacity"
            );
            let row = rows.entry(name).or_default();
            row.0 += 1;
            row.1 += bytes;
            row.2 += ns;
        }
    });
}
pub struct Span(Option<(&'static str, Instant)>);
pub fn span(name: &'static str) -> Span {
    if PAUSED.with(Cell::get) != 0 {
        return Span(None);
    }
    Span(ACTIVE.with_borrow(|r| r.as_ref().map(|_| (name, Instant::now()))))
}
impl Drop for Span {
    fn drop(&mut self) {
        if let Some((name, start)) = self.0 {
            add(
                name,
                0,
                start.elapsed().as_nanos().try_into().unwrap_or(u64::MAX),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "domain-image-integrity")]
    #[test]
    fn hash_counters_measure_preimages_and_do_not_count_structural_rejects() {
        use crate::suite::stable_v1::artifact::{sha256_digest, validate_member_image_hash};
        let s = Session::start();
        assert!(validate_member_image_hash(b"bad").is_err());
        assert_ne!(sha256_digest(b"abc"), [0; 32]);
        let rows = s.finish();
        assert_eq!(rows["sha256.artifact_digest_preimage_bytes"], (1, 3, 0));
        assert!(!rows.contains_key("sha256.member_image_preimage_bytes"));
    }
    #[test]
    fn bounded_aggregation_disabled_and_unwind() {
        assert!(span("off").0.is_none());
        count("off", 2);
        let s = Session::start();
        count("copy.bytes", 7);
        count("copy.bytes", 5);
        {
            let _pause = suspend();
            count("observer.bytes", 99);
            assert!(span("observer.time").0.is_none());
        }
        let _ = std::panic::catch_unwind(|| {
            let _scope = span("attempt.time");
            panic!("fixture");
        });
        let rows = s.finish();
        assert_eq!(rows["copy.bytes"], (2, 12, 0));
        assert_eq!(rows["attempt.time"].0, 1);
        assert!(!rows.contains_key("off"));
        assert!(!rows.contains_key("observer.bytes"));
        assert!(span("off").0.is_none());
    }
}
