//! Opt-in low-frequency counts. No clocks or scalar-access instrumentation.
//! Snapshots belong to the current OS thread. The pilot brackets synchronous
//! run_next calls and binds deltas to transaction IDs; this is not a worker-wide
//! asynchronous collector and must not be used as one.
use std::cell::Cell;

pub const NAMES: [&str; 6] = [
    "prepare_attempts",
    "prepare_pages",
    "install_attempts",
    "reclaim_attempts",
    "session_acquire_attempts",
    "session_close_attempts",
];

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Snapshot {
    pub counts: [u64; 6],
    pub overflowed: bool,
}

thread_local! {
    static COUNTS: Cell<Snapshot> = const { Cell::new(Snapshot { counts: [0; 6], overflowed: false }) };
}

pub fn snapshot() -> Snapshot {
    COUNTS.with(Cell::get)
}

pub(crate) fn record(index: usize, count: u64) {
    COUNTS.with(|cell| {
        let mut value = cell.get();
        match value.counts[index].checked_add(count) {
            Some(total) => value.counts[index] = total,
            None => value.overflowed = true,
        }
        cell.set(value);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_are_thread_local_and_overflow_is_sticky() {
        std::thread::spawn(|| {
            assert_eq!(snapshot(), Snapshot::default());
            record(0, 1);
            record(1, 42);
            assert_eq!(snapshot().counts[..2], [1, 42]);
            std::thread::spawn(|| assert_eq!(snapshot(), Snapshot::default()))
                .join()
                .unwrap();
            record(2, u64::MAX);
            record(2, 1);
            record(0, 1);
            assert!(snapshot().overflowed);
            assert_eq!(snapshot().counts[0], 2);
        })
        .join()
        .unwrap();
    }
}
