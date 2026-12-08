//! Opt-in, bounded Host timings. Never part of a receipt, guest ABI or Gas.
//!
//! Only the synchronous measurement thread is observed. Background candidate
//! work is deliberately not attributed to these spans. Disabled probes do not
//! read the clock or allocate; their feature-enabled TLS checks still have cost.
use serde::Serialize;
use std::{
    cell::{Cell, RefCell},
    time::Instant,
};
mod deployment;
mod partition;
pub(crate) use deployment::{
    deployment_input, deployment_members, deployment_published, enable_deployment_proof,
};

// Fine resolver/frame spans exceed the historical coarse limit (277 observed
// for create-8). Version 2 declares the expanded bound, never truncates it.
pub(crate) const MAX_SPANS: usize = if cfg!(feature = "r07-stage-capacity") { 1024 } else { 512 };
pub(crate) const STAGE_SCHEMA: &str = if cfg!(feature = "r07-stage-capacity") {
    "txplane.host-stages.v3"
} else {
    "txplane.host-stages.v2"
};
pub(crate) const MAX_STAGE_NAMES: usize = 256;
// Leave room for the formal E06 p99 sequence: 2,000 measured samples plus
// deployment/warm-up/recovery records.  This is an in-memory observation
// bound, not a guest wire or ledger-history retention promise.
const MAX_TRANSACTIONS: usize = 4096;

#[derive(Debug, Serialize)]
pub(crate) struct Span {
    span_id: usize,
    parent_span_id: Option<usize>,
    name: &'static str,
    start_ns: u64,
    end_ns: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct TransactionSpans {
    pub transaction_id: u64,
    service_start_ns: u64,
    service_end_ns: u64,
    spans: Vec<Span>,
    error: Option<&'static str>,
    failure_boundary: Option<FailureBoundary>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    counts: Vec<StageCount>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    execution_partitions: Vec<ExecutionPartition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_observation: Option<deployment::DeploymentPath>,
}

#[derive(Debug, Serialize)]
struct ExecutionPartition {
    schema: &'static str,
    parent_span_id: usize,
    start_ns: u64,
    end_ns: u64,
    complete: bool,
    error: Option<&'static str>,
    rows: Vec<PhaseCost>,
    #[serde(skip_serializing_if = "Option::is_none")]
    symbol_timing: Option<SymbolTiming>,
}

#[derive(Debug, Serialize)]
struct SymbolTiming {
    schema: &'static str,
    scope: &'static str,
    rows: Vec<SymbolCost>,
}

#[derive(Debug, Serialize)]
struct SymbolCost {
    symbol_id: Option<u16>,
    name: &'static str,
    exclusive_ns: u64,
    segments: u64,
}

#[derive(Debug, Serialize)]
struct PhaseCost {
    name: &'static str,
    exclusive_ns: u64,
    segments: u64,
}

struct ActivePartition {
    parent_span_id: usize,
    ledger: partition::Accumulator,
}

#[derive(Debug, Serialize)]
struct StageCount {
    name: &'static str,
    count: u64,
}

/// Host acceptance of a terminal failure, not the earlier guest failure onset.
#[derive(Debug, Serialize)]
struct FailureBoundary {
    source: &'static str,
    at_ns: u64,
}

struct Active {
    clock: Instant,
    spans: Vec<Span>,
    stack: Vec<usize>,
    error: Option<&'static str>,
    failure_boundary: Option<FailureBoundary>,
    count_only: bool,
    counts: Vec<StageCount>,
    execution_partition: Option<ActivePartition>,
    closed_partition: Option<ActivePartition>,
    symbol_buckets: Option<partition::SymbolBuckets>,
    path_observation: Option<deployment::DeploymentPath>,
}

struct Recording {
    active: Option<Active>,
    transactions: Vec<TransactionSpans>,
    count_only: bool,
    symbol_count: Option<usize>,
    caller_helpers: Option<Vec<u16>>,
    deployment_proof: bool,
}

thread_local! {
    static RECORDING: RefCell<Option<Recording>> = const { RefCell::new(None) };
    static COLD_REBUILD: Cell<bool> = const { Cell::new(false) };
}

/// Experiment execution condition, not a probe effect. Both cold and retained
/// arms use identical probes; only this explicitly requested arm resets caches.
pub(crate) struct ColdRebuild;
impl ColdRebuild {
    pub fn start() -> Self {
        COLD_REBUILD.with(|v| assert!(!v.replace(true), "nested cold baseline"));
        Self
    }
}
impl Drop for ColdRebuild {
    fn drop(&mut self) {
        COLD_REBUILD.with(|v| v.set(false));
    }
}
pub(crate) fn cold_rebuild() -> bool {
    COLD_REBUILD.with(Cell::get)
}

fn now(clock: Instant) -> u64 {
    u64::try_from(clock.elapsed().as_nanos()).expect("Host monotonic clock overflow")
}

pub(crate) struct Session {
    _vm_stages: riscv32_vm::core::workload_stage::Session,
}
impl Session {
    pub fn start() -> Self {
        Self::with_capacity(MAX_TRANSACTIONS, false, None, None)
    }

    /// Same observation sites, but no per-site clock reads or timed spans.
    pub fn start_count() -> Self {
        Self::with_capacity(MAX_TRANSACTIONS, true, None, None)
    }

    pub fn start_transaction() -> Self {
        Self::with_capacity(1, false, None, None)
    }

    /// Additional function transitions perturb timing: diagnostic evidence only.
    pub fn start_symbols(symbol_count: usize) -> Self {
        assert!((1..=4096).contains(&symbol_count));
        Self::with_capacity(MAX_TRANSACTIONS, false, Some(symbol_count), None)
    }

    pub fn start_caller_context(symbol_count: Option<usize>, helpers: Vec<u16>) -> Self {
        assert!(symbol_count.is_none_or(|count| (1..=4096).contains(&count)));
        Self::with_capacity(MAX_TRANSACTIONS, false, symbol_count, Some(helpers))
    }

    fn with_capacity(
        capacity: usize,
        count_only: bool,
        symbol_count: Option<usize>,
        caller_helpers: Option<Vec<u16>>,
    ) -> Self {
        use riscv32_vm::core::workload_stage::CallerContextMode;
        let context_mode = if caller_helpers.is_some() {
            CallerContextMode::VerifiedCallsV1
        } else {
            CallerContextMode::Off
        };
        let vm_stages = if count_only {
            riscv32_vm::core::workload_stage::Session::start(enter, leave)
        } else if symbol_count.is_some() {
            riscv32_vm::core::workload_stage::Session::start_with_context_mode(
                enter,
                leave,
                execution_context,
                context_mode,
            )
        } else {
            riscv32_vm::core::workload_stage::Session::start_with_phase_mode(
                enter,
                leave,
                execution_phase,
                context_mode,
            )
        };
        RECORDING.with_borrow_mut(|recording| {
            assert!(recording.is_none(), "nested stage recording session");
            *recording = Some(Recording {
                active: None,
                transactions: Vec::with_capacity(capacity),
                count_only,
                symbol_count,
                caller_helpers,
                deployment_proof: false,
            });
        });
        Self {
            _vm_stages: vm_stages,
        }
    }

    pub fn finish(self) -> Vec<TransactionSpans> {
        RECORDING.with_borrow_mut(|recording| {
            let recording = recording.take().expect("missing stage recording session");
            assert!(recording.active.is_none(), "unfinished stage transaction");
            recording.transactions
        })
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        RECORDING.with_borrow_mut(|recording| *recording = None);
    }
}

/// Reserve storage outside run_next. All span timestamps use its sequence clock.
pub(crate) fn begin(clock: Instant) {
    RECORDING.with_borrow_mut(|recording| {
        if let Some(recording) = recording {
            assert!(recording.active.is_none(), "nested stage transaction");
            assert!(recording.transactions.len() < MAX_TRANSACTIONS);
            recording.active = Some(Active {
                clock,
                spans: Vec::with_capacity(if recording.count_only { 0 } else { MAX_SPANS }),
                stack: Vec::with_capacity(if recording.count_only { 0 } else { MAX_SPANS }),
                error: None,
                failure_boundary: None,
                execution_partition: None,
                closed_partition: None,
                path_observation: None,
                symbol_buckets: recording.symbol_count.map(|count| {
                    match &recording.caller_helpers {
                        Some(helpers) => partition::symbol_buckets_for_helpers(count, helpers),
                        None => partition::symbol_buckets(count),
                    }
                    .expect("validated execution symbol count/helper set")
                }),
                count_only: recording.count_only,
                counts: Vec::with_capacity(if recording.count_only {
                    MAX_STAGE_NAMES
                } else {
                    0
                }),
            });
        }
    });
}

/// Called after the service end; neither report construction nor JSON is timed.
pub(crate) fn finish(transaction_id: u64, service_start_ns: u64, service_end_ns: u64) {
    RECORDING.with_borrow_mut(|recording| {
        if let Some(recording) = recording {
            let mut active = recording.active.take().expect("missing stage transaction");
            if !active.stack.is_empty() {
                active.error = Some("unclosed span");
            }
            if active.execution_partition.is_some() {
                active.error = Some("unclosed execution partition");
            }
            let execution_partitions = active
                .closed_partition
                .take()
                .into_iter()
                .map(|partition| {
                    let symbol_count = partition.ledger.symbol_count;
                    let symbol_timing = (symbol_count > 0).then(|| SymbolTiming {
                        schema: if partition.ledger.caller_context {
                            "txplane.execution-symbol-timing.v2"
                        } else {
                            "txplane.execution-symbol-timing.v1"
                        },
                        scope: "diagnostic-only",
                        rows: partition
                            .ledger
                            .symbols
                            .iter()
                            .filter_map(|symbol| {
                                (symbol.bucket.segments > 0).then(|| SymbolCost {
                                    symbol_id: symbol.symbol_id,
                                    name: partition::NAMES
                                        [symbol.phase.expect("observed symbol phase")],
                                    exclusive_ns: symbol.bucket.ns,
                                    segments: symbol.bucket.segments,
                                })
                            })
                            .collect(),
                    });
                    ExecutionPartition {
                        schema: "txplane.execution-partition.v1",
                        parent_span_id: partition.parent_span_id,
                        start_ns: partition.ledger.start,
                        end_ns: partition.ledger.last,
                        complete: partition.ledger.closed,
                        error: active.error,
                        symbol_timing,
                        rows: partition::NAMES
                            .iter()
                            .zip(partition.ledger.buckets)
                            .filter_map(|(&name, bucket)| {
                                (bucket.segments > 0).then_some(PhaseCost {
                                    name,
                                    exclusive_ns: bucket.ns,
                                    segments: bucket.segments,
                                })
                            })
                            .collect(),
                    }
                })
                .collect();
            if let Some(path) = active.path_observation.as_mut() {
                path.finish(active.error);
            }
            recording.transactions.push(TransactionSpans {
                transaction_id,
                service_start_ns,
                service_end_ns,
                spans: active.spans,
                error: active.error,
                failure_boundary: active.failure_boundary,
                counts: active.counts,
                execution_partitions,
                path_observation: active.path_observation,
            });
        }
    });
}

pub(crate) fn failure_boundary(source: &'static str) {
    RECORDING.with_borrow_mut(|recording| {
        if let Some(active) = recording.as_mut().and_then(|r| r.active.as_mut()) {
            if active.count_only {
                count(active, source);
                return;
            }
            if active.failure_boundary.is_some() {
                active.error = Some("duplicate failure boundary");
            } else {
                active.failure_boundary = Some(FailureBoundary {
                    source,
                    at_ns: now(active.clock),
                });
            }
        }
    });
}

pub(crate) struct Guard(
    Option<usize>,
    #[cfg(feature = "transaction-breakdown")] Option<usize>,
);

fn count(active: &mut Active, name: &'static str) {
    if let Some(row) = active.counts.iter_mut().find(|row| row.name == name) {
        row.count += 1;
    } else if active.counts.len() < MAX_STAGE_NAMES {
        active.counts.push(StageCount { name, count: 1 });
    } else {
        active.error = Some("stage counter capacity exceeded");
    }
}

#[cfg(not(feature = "g3-probe-off"))]
pub(crate) fn span(name: &'static str) -> Guard {
    Guard(
        enter(name),
        #[cfg(feature = "transaction-breakdown")]
        crate::transaction_breakdown::host_enter(name),
    )
}
#[cfg(feature = "g3-probe-off")]
#[inline(always)]
pub(crate) fn span(_: &'static str) -> Guard {
    Guard(
        None,
        #[cfg(feature = "transaction-breakdown")]
        None,
    )
}

fn enter(name: &'static str) -> Option<usize> {
    RECORDING.with_borrow_mut(|recording| {
        let active = recording.as_mut()?.active.as_mut()?;
        if active.count_only {
            count(active, name);
            return None;
        }
        if active.spans.len() == MAX_SPANS {
            active.error = Some("stage span capacity exceeded");
            return None;
        }
        let id = active.spans.len();
        let stamp = now(active.clock);
        if let Some(partition) = &mut active.execution_partition {
            if name == "vm.run_to_exit" {
                active.error = Some("nested VM execution partition is unsupported");
            }
            if let Err(error) = partition.ledger.pause(stamp) {
                active.error = Some(error);
            }
        }
        active.spans.push(Span {
            span_id: id,
            parent_span_id: active.stack.last().copied(),
            name,
            start_ns: stamp,
            end_ns: 0,
        });
        active.stack.push(id);
        Some(id)
    })
}
impl Drop for Guard {
    fn drop(&mut self) {
        #[cfg(feature = "transaction-breakdown")]
        if let Some(id) = self.1 {
            crate::transaction_breakdown::host_leave(id);
        }
        let Some(id) = self.0 else { return };
        leave(id);
    }
}

fn leave(id: usize) {
    RECORDING.with_borrow_mut(|recording| {
        if let Some(active) = recording.as_mut().and_then(|r| r.active.as_mut()) {
            let stamp = now(active.clock);
            if active.stack.pop() != Some(id) {
                active.error = Some("non-LIFO stage span");
            }
            active.spans[id].end_ns = stamp;
            if let Some(partition) = &mut active.execution_partition {
                if id == partition.parent_span_id {
                    active.error = Some("execution partition outlived parent");
                } else if active.stack.last() == Some(&partition.parent_span_id) {
                    if let Err(error) = partition.ledger.resume(stamp) {
                        active.error = Some(error);
                    }
                }
            }
        }
    });
}

/// The VM supplies dispatch classifications, never clock values or durations.
/// Host guards suspend these buckets so their measured cost is counted once.
fn execution_phase(name: Option<&'static str>) {
    execution_transition(name.map(|name| (name, None)));
}

fn execution_context(identity: Option<riscv32_vm::core::workload_stage::ExecutionIdentity>) {
    execution_transition(identity.map(|identity| (identity.family, identity.symbol_id)));
}

fn execution_transition(identity: Option<(&'static str, Option<u16>)>) {
    RECORDING.with_borrow_mut(|recording| {
        let Some(active) = recording.as_mut().and_then(|r| r.active.as_mut()) else {
            return;
        };
        if active.count_only {
            return;
        }
        let stamp = now(active.clock);
        if let Some((name, symbol)) = identity {
            if let Some(partition) = &mut active.execution_partition {
                if let Err(error) = partition.ledger.change_with_symbol(stamp, name, symbol) {
                    active.error = Some(error);
                }
            } else {
                let Some(&parent) = active.stack.last() else {
                    active.error = Some("execution partition without parent");
                    return;
                };
                if active.spans[parent].name != "vm.run_to_exit"
                    || active.closed_partition.is_some()
                {
                    active.error = Some("wrong or duplicate execution partition parent");
                    return;
                }
                let ledger = if let Some(symbols) = active.symbol_buckets.take() {
                    partition::Accumulator::with_symbols(stamp, name, symbol, symbols)
                } else {
                    partition::Accumulator::new(stamp, name)
                };
                match ledger {
                    Ok(ledger) => {
                        active.execution_partition = Some(ActivePartition {
                            parent_span_id: parent,
                            ledger,
                        })
                    }
                    Err(error) => active.error = Some(error),
                }
            }
        } else if let Some(mut partition) = active.execution_partition.take() {
            let error = partition.ledger.close(stamp).err();
            if let Some(error) = error {
                active.error = Some(error);
            }
            // Convert fixed buckets to serialized rows after the service end.
            active.closed_partition = Some(partition);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_symbol_rows_reconcile_with_family_clock_and_host_exclusion() {
        let session = Session::start_symbols(2);
        let clock = Instant::now();
        begin(clock);
        {
            let _root = span("vm.run_to_exit");
            execution_context(Some(riscv32_vm::core::workload_stage::ExecutionIdentity {
                family: "kernel.unclassified",
                symbol_id: Some(0),
            }));
            {
                let _host = span("vm.entry_ecall");
                let _nested = span("vm.auth_grant");
            }
            execution_context(Some(riscv32_vm::core::workload_stage::ExecutionIdentity {
                family: "kernel.unclassified",
                symbol_id: Some(1),
            }));
            execution_context(Some(riscv32_vm::core::workload_stage::ExecutionIdentity {
                family: "guest.execute",
                symbol_id: None,
            }));
            execution_context(None);
        }
        finish(1, 0, now(clock));
        let rows = session.finish();
        assert!(rows[0].error.is_none(), "{:?}", rows[0].error);
        let part = &rows[0].execution_partitions[0];
        let symbols = part.symbol_timing.as_ref().unwrap();
        assert_eq!(symbols.scope, "diagnostic-only");
        assert!(symbols.rows.iter().any(|r| r.symbol_id == Some(0)));
        assert!(symbols.rows.iter().any(|r| r.symbol_id == Some(1)));
        for phase in &part.rows {
            assert_eq!(
                symbols
                    .rows
                    .iter()
                    .filter(|r| r.name == phase.name)
                    .map(|r| r.exclusive_ns)
                    .sum::<u64>(),
                phase.exclusive_ns
            );
            assert_eq!(
                symbols
                    .rows
                    .iter()
                    .filter(|r| r.name == phase.name)
                    .map(|r| r.segments)
                    .sum::<u64>(),
                phase.segments
            );
        }
        let host = &rows[0].spans[1];
        assert_eq!(
            symbols.rows.iter().map(|r| r.exclusive_ns).sum::<u64>(),
            part.end_ns - part.start_ns - (host.end_ns - host.start_ns)
        );
    }

    #[test]
    fn execution_partition_reconciles_nested_host_guards_and_terminal_drop() {
        let session = Session::start();
        let clock = Instant::now();
        begin(clock);
        {
            let _root = span("vm.run_to_exit");
            execution_phase(Some("guest.execute"));
            execution_phase(Some("kernel.entry"));
            {
                let _host = span("vm.entry_ecall");
                let _nested = span("vm.auth_grant");
            }
            execution_phase(Some("kernel.effect"));
            execution_phase(None);
        }
        finish(1, 0, now(clock));
        let rows = session.finish();
        let row = &rows[0];
        assert!(row.error.is_none(), "{:?}", row.error);
        let partition = &row.execution_partitions[0];
        let host = &row.spans[1];
        assert_eq!(
            partition.rows.iter().map(|r| r.exclusive_ns).sum::<u64>(),
            partition.end_ns - partition.start_ns - (host.end_ns - host.start_ns)
        );
        assert!(partition.complete);
        assert!(partition.error.is_none());
        assert_eq!(partition.parent_span_id, 0);
    }

    #[test]
    fn truncated_partition_invalidates_transaction_and_count_has_none() {
        let clock = Instant::now();
        let session = Session::start();
        begin(clock);
        {
            let _root = span("vm.run_to_exit");
            execution_phase(Some("guest.execute"));
        }
        finish(1, 0, now(clock));
        assert!(session.finish()[0].error.is_some());
        let session = Session::start_count();
        begin(clock);
        {
            let _root = span("vm.run_to_exit");
            execution_phase(Some("guest.execute"));
            execution_phase(None);
        }
        finish(2, 0, now(clock));
        let rows = session.finish();
        assert!(rows[0].execution_partitions.is_empty());
        assert!(rows[0].spans.is_empty());
    }

    #[test]
    fn fine_mechanism_workload_above_old_coarse_bound_is_complete() {
        let session = Session::start();
        let clock = Instant::now();
        begin(clock);
        {
            let _root = span("vm.run_to_exit");
            for _ in 0..300 {
                let _operation = riscv32_vm::core::workload_stage::span("vm.auth_grant");
            }
        }
        finish(1, 0, now(clock));
        let rows = session.finish();
        assert!(rows[0].error.is_none());
        assert_eq!(rows[0].spans.len(), 301);
    }

    #[test]
    fn vm_mechanisms_share_transaction_clock_and_count_mode() {
        use riscv32_vm::core::workload_stage;
        assert!(!workload_stage::span("vm.entry_ecall").is_recorded());
        for count_only in [false, true] {
            let session = if count_only {
                Session::start_count()
            } else {
                Session::start()
            };
            let clock = Instant::now();
            begin(clock);
            {
                let _root = span("vm.run_to_exit");
                let _entry = workload_stage::span("vm.entry_ecall");
                let _frame = workload_stage::span("vm.domain_frame");
            }
            finish(1, 0, now(clock));
            let rows = session.finish();
            assert!(rows[0].error.is_none());
            if count_only {
                assert!(rows[0].spans.is_empty());
                assert_eq!(rows[0].counts.len(), 3);
                assert!(rows[0].counts.iter().all(|r| r.count == 1));
            } else {
                assert_eq!(rows[0].spans.len(), 3);
                assert_eq!(rows[0].spans[1].parent_span_id, Some(0));
                assert_eq!(rows[0].spans[2].parent_span_id, Some(1));
                assert!(rows[0].spans[2].end_ns <= rows[0].spans[1].end_ns);
            }
            assert!(!workload_stage::span("vm.entry_ecall").is_recorded());
        }
    }

    #[test]
    fn count_probe_has_no_timestamps_or_span_storage() {
        let session = Session::start_count();
        let clock = Instant::now();
        begin(clock);
        for _ in 0..3 {
            let _outer = span("outer");
            let _inner = span("inner");
        }
        failure_boundary("ledger.abort_accepted");
        finish(1, 0, now(clock));
        let rows = session.finish();
        assert!(rows[0].spans.is_empty());
        assert_eq!(rows[0].spans.capacity(), 0);
        assert!(rows[0].failure_boundary.is_none());
        assert!(rows[0].error.is_none());
        assert_eq!(rows[0].counts[0].count, 3);
        assert_eq!(rows[0].counts[1].count, 3);
        assert_eq!(rows[0].counts[2].count, 1);
    }

    #[test]
    fn cold_condition_is_explicit_thread_local_and_scoped() {
        assert!(!cold_rebuild());
        let condition = ColdRebuild::start();
        assert!(cold_rebuild());
        assert!(!std::thread::spawn(cold_rebuild).join().unwrap());
        drop(condition);
        assert!(!cold_rebuild());
    }

    #[test]
    fn terminal_marker_is_optional_bounded_and_duplicate_is_invalid() {
        failure_boundary("disabled");
        let session = Session::start();
        let clock = Instant::now();
        begin(clock);
        failure_boundary("ledger.abort_accepted");
        failure_boundary("ledger.abort_accepted");
        finish(1, 0, now(clock));
        let rows = session.finish();
        let marker = rows[0].failure_boundary.as_ref().unwrap();
        assert_eq!(marker.source, "ledger.abort_accepted");
        assert!(marker.at_ns <= rows[0].service_end_ns);
        assert_eq!(rows[0].error, Some("duplicate failure boundary"));
    }

    #[test]
    fn nested_and_early_return_spans_close_and_disabled_probes_stay_empty() {
        assert!(span("disabled").0.is_none());
        let session = Session::start();
        let clock = Instant::now();
        begin(clock);
        let start = now(clock);
        {
            let _parent = span("parent");
            let _child = span("child");
        }
        let end = now(clock);
        finish(9, start, end);
        let result = session.finish();
        assert_eq!(result.len(), 1);
        let record = &result[0];
        assert!(record.error.is_none());
        assert_eq!(record.spans[1].parent_span_id, Some(0));
        assert!(record.spans[0].start_ns >= start);
        assert!(record.spans[0].end_ns <= end);
        assert!(record.spans[1].end_ns <= record.spans[0].end_ns);
        assert!(span("disabled again").0.is_none());
    }

    #[test]
    fn overflow_is_bounded_and_invalid_not_silently_truncated() {
        let session = Session::start();
        begin(Instant::now());
        for _ in 0..MAX_SPANS + 1 {
            drop(span("many"));
        }
        finish(1, 0, u64::MAX);
        let result = session.finish();
        assert_eq!(result[0].spans.len(), MAX_SPANS);
        assert!(result[0].error.is_some());
    }

    #[test]
    fn unwind_closes_guards_and_session_resets() {
        let session = Session::start();
        begin(Instant::now());
        let _ = std::panic::catch_unwind(|| {
            let _guard = span("panic");
            panic!("test");
        });
        finish(1, 0, u64::MAX);
        assert!(session.finish()[0].error.is_none());
        drop(Session::start());
        assert!(span("disabled").0.is_none());
    }
}
