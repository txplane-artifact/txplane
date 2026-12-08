//! Read-only named-site counters for external experiment drivers.
//! Uses the same bounded recording sites as E03/E06, without event observers,
//! per-site clocks, guest ABI changes, or changes to transaction execution.
use serde_json::{Value, json};
use std::time::Instant;

pub fn count_transaction<T>(transaction_id: u64, execute: impl FnOnce() -> T) -> (T, Value) {
    let session = crate::workload_stages::Session::start_count();
    let clock = Instant::now();
    crate::workload_stages::begin(clock);
    let result = execute();
    crate::workload_stages::finish(transaction_id, 0, clock.elapsed().as_nanos() as u64);
    (
        result,
        json!({"schema": "txplane.named-counts.v1", "transactions": session.finish()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_real_sites_without_spans_and_resets_between_transactions() {
        for id in [1, 2] {
            let (result, raw) = count_transaction(id, || {
                let _outer = crate::workload_stages::span("fixture.outer");
                for _ in 0..3 {
                    let _inner = crate::workload_stages::span("fixture.inner");
                }
                42
            });
            assert_eq!(result, 42);
            let row = &raw["transactions"][0];
            assert_eq!(row["transaction_id"], id);
            assert_eq!(row["spans"], json!([]));
            assert_eq!(row["error"], Value::Null);
            assert_eq!(
                row["counts"],
                json!([
                {"name":"fixture.outer","count":1}, {"name":"fixture.inner","count":3}])
            );
        }
    }
}
