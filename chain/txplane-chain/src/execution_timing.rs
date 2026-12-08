//! Host-only execution window. Includes synchronous HCALLs during guest execution and excludes creation,
//! prelinking, result encoding and reclamation. It never enters receipts, consensus digests or guest state.
use std::{cell::RefCell, time::Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionWindow {
    pub transaction_id: u64,
    pub elapsed_ns: u128,
}

thread_local! {
    static WINDOWS: RefCell<Option<Vec<ExecutionWindow>>> = const { RefCell::new(None) };
}

struct Reset;
impl Drop for Reset {
    fn drop(&mut self) {
        WINDOWS.with(|windows| {
            windows.borrow_mut().take();
        });
    }
}

/// Synchronous scope on the current thread. Nesting is unsupported, other threads are excluded, and a panic clears
/// the scope before the next transaction.
pub fn collect<R>(run: impl FnOnce() -> R) -> (R, Vec<ExecutionWindow>) {
    WINDOWS.with(|windows| {
        let mut windows = windows.borrow_mut();
        assert!(windows.is_none(), "VM timing scopes cannot be nested");
        *windows = Some(Vec::new());
    });
    let _reset = Reset;
    let result = run();
    let records = WINDOWS.with(|windows| windows.borrow_mut().take().unwrap());
    (result, records)
}

pub(crate) fn record<R>(transaction_id: u64, run: impl FnOnce() -> R) -> R {
    if !WINDOWS.with(|windows| windows.borrow().is_some()) {
        return run();
    }
    let started = Instant::now();
    let result = run();
    let elapsed_ns = started.elapsed().as_nanos();
    WINDOWS.with(|windows| {
        windows
            .borrow_mut()
            .as_mut()
            .unwrap()
            .push(ExecutionWindow {
                transaction_id,
                elapsed_ns,
            });
    });
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execution_timing_preserves_results_and_records_each_window() {
        let (result, windows) = collect(|| {
            assert_eq!(record(7, || 42), 42);
            record(8, || Err::<(), _>("OOG"))
        });
        assert_eq!(result, Err("OOG"));
        assert_eq!(
            windows.iter().map(|w| w.transaction_id).collect::<Vec<_>>(),
            [7, 8]
        );
        assert!(collect(|| 0).1.is_empty());
        assert_eq!(record(9, || 17), 17);
        assert!(collect(|| ()).1.is_empty());
    }

    #[test]
    fn execution_timing_unwind_does_not_leak_records() {
        assert!(
            std::panic::catch_unwind(|| collect(|| {
                record(1, || ());
                panic!("interrupt the timing scope");
            }))
            .is_err()
        );
        assert!(collect(|| ()).1.is_empty());
    }

    #[test]
    fn execution_timing_nested_scope_cannot_erase_parent() {
        let (_, windows) = collect(|| {
            record(1, || ());
            assert!(std::panic::catch_unwind(|| collect(|| ())).is_err());
            record(2, || ());
        });
        assert_eq!(windows.len(), 2);
    }

    #[test]
    fn execution_timing_is_thread_local() {
        let (_, windows) = collect(|| {
            let other = std::thread::spawn(|| collect(|| record(2, || ())))
                .join()
                .unwrap();
            assert_eq!(other.1[0].transaction_id, 2);
            record(1, || ());
        });
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0].transaction_id, 1);
    }
}
