//! Bounded, post-reclaim evidence. No receipt/wire fields or inferred resets.
use std::cell::RefCell;

pub type Counts = Vec<(&'static str, u64)>;
thread_local! {
    static RECORDS: RefCell<Option<Vec<(u64, Counts)>>> = const { RefCell::new(None) };
}

pub struct Session;
impl Session {
    pub fn start() -> Self {
        RECORDS.with_borrow_mut(|r| {
            assert!(r.is_none(), "nested reset observation session");
            *r = Some(Vec::new());
        });
        Self
    }
    pub fn finish(self) -> Vec<(u64, Counts)> {
        RECORDS.with_borrow_mut(|r| r.take().expect("reset session missing"))
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        RECORDS.with_borrow_mut(|r| *r = None);
    }
}
pub fn record(transaction_id: u64, counts: impl FnOnce() -> Counts) {
    RECORDS.with_borrow_mut(|r| {
        if let Some(rows) = r {
            assert!(rows.len() < 4096, "reset observation capacity exceeded");
            rows.push((transaction_id, counts()));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn observation_is_opt_in_and_retains_actual_nonzero_values() {
        record(1, || panic!("disabled observer evaluated"));
        let session = Session::start();
        record(2, || vec![("views", 1)]);
        assert_eq!(session.finish(), vec![(2, vec![("views", 1)])]);
        record(3, || panic!("session leaked"));
    }
}
