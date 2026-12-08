//! Opt-in Host-MMU P0 diagnostics.
//!
//! This module is compiled only for the `host-mmu-diagnostics` feature.  It
//! intentionally records aggregate counters and coarse lifecycle durations;
//! it never runs in a normal release build and is never called from the signal
//! handler.  The diagnostic build is therefore evidence for cost attribution,
//! not a TPS artifact.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Snapshot {
    pub publication_acquire_attempts: u64,
    pub fetch_batch_validations: u64,
    pub checked_runtime_acquires: u64,
    pub armed_access_records: u64,
    pub guarded_shim_calls: u64,
    pub mapping_alias_installs: u64,
    pub runtime_quarantine_calls: u64,
    pub thread_quarantine_calls: u64,
    pub scalar_data_reads: u64,
    pub scalar_instruction_fetches: u64,
    pub scalar_writes: u64,
    pub range_reads: u64,
    pub range_writes: u64,
    pub copy_operations: u64,
    pub copy_chunks: u64,
    pub guest_access_faults: u64,
    pub kernel_faults: u64,
    pub host_faults: u64,
    pub signal_runtime_acquires: u64,
    pub signal_session_credential_hits: u64,
    pub signal_session_revalidations: u64,
    pub signal_session_invalidations: u64,
    pub handler_queries: u64,
    pub signal_mask_queries: u64,
    pub alt_stack_checks: u64,
    pub mapping_context_scopes: u64,
    pub execution_access_scopes: u64,
    pub fetch_batch_leases: u64,
    pub fetch_batch_cache_hits: u64,
    pub fetch_batch_cache_misses: u64,
    pub mapping_access_leases: u64,
    pub mapping_read_lock_acquires: u64,
    pub mapping_read_lock_wait_ns: u64,
    pub mapping_read_lock_hold_ns: u64,
    pub mapping_change_attempts: u64,
    pub mapping_prepare_attempts: u64,
    pub mapping_prepare_pages: u64,
    pub mapping_prepare_ns: u64,
    pub mapping_reservations: u64,
    pub mapping_reservation_reuses: u64,
    pub mapping_alias_detaches: u64,
    pub mapping_window_closes: u64,
    pub mapping_recycled_window_closes: u64,
    pub resource_peak_reserved_bytes: u64,
    pub resource_peak_windows: u64,
    pub resource_peak_stores: u64,
    pub resource_peak_pages: u64,
    pub resource_peak_aliases: u64,
    pub runtime_install_attempts: u64,
    pub runtime_install_ns: u64,
    pub runtime_reclaim_attempts: u64,
    pub runtime_reclaim_ns: u64,
    pub session_acquire_attempts: u64,
    pub session_acquire_ns: u64,
    pub session_close_attempts: u64,
    pub session_close_ns: u64,
}

macro_rules! counters {
    ($($field:ident),+ $(,)?) => {
        $(static $field: AtomicU64 = AtomicU64::new(0);)+
    };
}

counters!(
    PUBLICATION_ACQUIRE_ATTEMPTS,
    FETCH_BATCH_VALIDATIONS,
    CHECKED_RUNTIME_ACQUIRES,
    ARMED_ACCESS_RECORDS,
    GUARDED_SHIM_CALLS,
    MAPPING_ALIAS_INSTALLS,
    RUNTIME_QUARANTINE_CALLS,
    THREAD_QUARANTINE_CALLS,
    SCALAR_DATA_READS,
    SCALAR_INSTRUCTION_FETCHES,
    SCALAR_WRITES,
    RANGE_READS,
    RANGE_WRITES,
    COPY_OPERATIONS,
    COPY_CHUNKS,
    GUEST_ACCESS_FAULTS,
    KERNEL_FAULTS,
    HOST_FAULTS,
    SIGNAL_RUNTIME_ACQUIRES,
    SIGNAL_SESSION_CREDENTIAL_HITS,
    SIGNAL_SESSION_REVALIDATIONS,
    SIGNAL_SESSION_INVALIDATIONS,
    HANDLER_QUERIES,
    SIGNAL_MASK_QUERIES,
    ALT_STACK_CHECKS,
    MAPPING_CONTEXT_SCOPES,
    EXECUTION_ACCESS_SCOPES,
    FETCH_BATCH_LEASES,
    FETCH_BATCH_CACHE_HITS,
    FETCH_BATCH_CACHE_MISSES,
    MAPPING_ACCESS_LEASES,
    MAPPING_READ_LOCK_ACQUIRES,
    MAPPING_READ_LOCK_WAIT_NS,
    MAPPING_READ_LOCK_HOLD_NS,
    MAPPING_CHANGE_ATTEMPTS,
    MAPPING_PREPARE_ATTEMPTS,
    MAPPING_PREPARE_PAGES,
    MAPPING_PREPARE_NS,
    MAPPING_RESERVATIONS,
    MAPPING_RESERVATION_REUSES,
    MAPPING_ALIAS_DETACHES,
    MAPPING_WINDOW_CLOSES,
    MAPPING_RECYCLED_WINDOW_CLOSES,
    RESOURCE_PEAK_RESERVED_BYTES,
    RESOURCE_PEAK_WINDOWS,
    RESOURCE_PEAK_STORES,
    RESOURCE_PEAK_PAGES,
    RESOURCE_PEAK_ALIASES,
    RUNTIME_INSTALL_ATTEMPTS,
    RUNTIME_INSTALL_NS,
    RUNTIME_RECLAIM_ATTEMPTS,
    RUNTIME_RECLAIM_NS,
    SESSION_ACQUIRE_ATTEMPTS,
    SESSION_ACQUIRE_NS,
    SESSION_CLOSE_ATTEMPTS,
    SESSION_CLOSE_NS,
);

#[inline]
fn increment(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn publication_acquire() {
    increment(&PUBLICATION_ACQUIRE_ATTEMPTS);
}

pub(crate) fn fetch_batch_validation() {
    increment(&FETCH_BATCH_VALIDATIONS);
}

pub(crate) fn checked_runtime_acquire() {
    increment(&CHECKED_RUNTIME_ACQUIRES);
}

pub(crate) fn armed_access_record() {
    increment(&ARMED_ACCESS_RECORDS);
}

pub(crate) fn guarded_shim_call() {
    increment(&GUARDED_SHIM_CALLS);
}

pub(crate) fn mapping_alias_install() {
    increment(&MAPPING_ALIAS_INSTALLS);
}

/// Counts invalidation calls, including normal reclaim. NOT a failed VM count.
pub(crate) fn runtime_quarantine_call() {
    increment(&RUNTIME_QUARANTINE_CALLS);
}

pub(crate) fn thread_quarantine_call() {
    increment(&THREAD_QUARANTINE_CALLS);
}

#[inline]
fn add(counter: &AtomicU64, value: u64) {
    counter.fetch_add(value, Ordering::Relaxed);
}

#[inline]
fn nanos(duration: Duration) -> u64 {
    duration.as_nanos().min(u128::from(u64::MAX)) as u64
}

pub(crate) fn scalar_read(fetch: bool) {
    increment(if fetch {
        &SCALAR_INSTRUCTION_FETCHES
    } else {
        &SCALAR_DATA_READS
    });
}

pub(crate) fn scalar_write() {
    increment(&SCALAR_WRITES);
}

pub(crate) fn range_read() {
    increment(&RANGE_READS);
}

pub(crate) fn range_write() {
    increment(&RANGE_WRITES);
}

pub(crate) fn copy_operation() {
    increment(&COPY_OPERATIONS);
}

pub(crate) fn copy_chunk() {
    increment(&COPY_CHUNKS);
}

pub(crate) fn guest_access_fault() {
    increment(&GUEST_ACCESS_FAULTS);
}

pub(crate) fn kernel_fault() {
    increment(&KERNEL_FAULTS);
}

pub(crate) fn host_fault() {
    increment(&HOST_FAULTS);
}

pub(crate) fn signal_runtime_acquire() {
    increment(&SIGNAL_RUNTIME_ACQUIRES);
}

pub(crate) fn signal_session_credential_hit() {
    increment(&SIGNAL_SESSION_CREDENTIAL_HITS);
}

pub(crate) fn signal_session_revalidation() {
    increment(&SIGNAL_SESSION_REVALIDATIONS);
}

pub(crate) fn signal_session_invalidation() {
    increment(&SIGNAL_SESSION_INVALIDATIONS);
}

pub(crate) fn handler_query() {
    increment(&HANDLER_QUERIES);
}

pub(crate) fn signal_mask_query() {
    increment(&SIGNAL_MASK_QUERIES);
}

pub(crate) fn alt_stack_check() {
    increment(&ALT_STACK_CHECKS);
}

pub(crate) fn mapping_context_scope() {
    increment(&MAPPING_CONTEXT_SCOPES);
}

pub(crate) fn execution_access_scope() {
    increment(&EXECUTION_ACCESS_SCOPES);
}

pub(crate) fn fetch_batch_lease() {
    increment(&FETCH_BATCH_LEASES);
}

pub(crate) fn fetch_batch_cache(hit: bool) {
    increment(if hit {
        &FETCH_BATCH_CACHE_HITS
    } else {
        &FETCH_BATCH_CACHE_MISSES
    });
}

pub(crate) fn mapping_access_lease(read_lock: bool, wait: Duration) {
    increment(&MAPPING_ACCESS_LEASES);
    if read_lock {
        increment(&MAPPING_READ_LOCK_ACQUIRES);
        add(&MAPPING_READ_LOCK_WAIT_NS, nanos(wait));
    }
}

pub(crate) fn mapping_read_lock_hold(duration: Duration) {
    add(&MAPPING_READ_LOCK_HOLD_NS, nanos(duration));
}

pub(crate) fn mapping_change_attempt() {
    increment(&MAPPING_CHANGE_ATTEMPTS);
}

pub(crate) fn mapping_prepare(pages: usize, duration: Duration) {
    increment(&MAPPING_PREPARE_ATTEMPTS);
    add(&MAPPING_PREPARE_PAGES, pages as u64);
    add(&MAPPING_PREPARE_NS, nanos(duration));
}

pub(crate) fn mapping_reservation_reuse() {
    increment(&MAPPING_RESERVATION_REUSES);
}

pub(crate) fn mapping_reservation() {
    increment(&MAPPING_RESERVATIONS);
}

pub(crate) fn mapping_alias_detach() {
    increment(&MAPPING_ALIAS_DETACHES);
}

pub(crate) fn mapping_window_close(recycled: bool) {
    increment(&MAPPING_WINDOW_CLOSES);
    if recycled {
        increment(&MAPPING_RECYCLED_WINDOW_CLOSES);
    }
}

pub(crate) fn mapping_recycled_window_close() {
    increment(&MAPPING_RECYCLED_WINDOW_CLOSES);
}

pub(crate) fn resource_peak(
    reserved_bytes: usize,
    windows: usize,
    stores: usize,
    pages: usize,
    aliases: usize,
) {
    update_max(&RESOURCE_PEAK_RESERVED_BYTES, reserved_bytes as u64);
    update_max(&RESOURCE_PEAK_WINDOWS, windows as u64);
    update_max(&RESOURCE_PEAK_STORES, stores as u64);
    update_max(&RESOURCE_PEAK_PAGES, pages as u64);
    update_max(&RESOURCE_PEAK_ALIASES, aliases as u64);
}

fn update_max(counter: &AtomicU64, value: u64) {
    let mut current = counter.load(Ordering::Relaxed);
    while value > current {
        match counter.compare_exchange_weak(current, value, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(observed) => current = observed,
        }
    }
}

pub(crate) fn runtime_install(duration: Duration) {
    increment(&RUNTIME_INSTALL_ATTEMPTS);
    add(&RUNTIME_INSTALL_NS, nanos(duration));
}

pub(crate) fn runtime_reclaim(duration: Duration) {
    increment(&RUNTIME_RECLAIM_ATTEMPTS);
    add(&RUNTIME_RECLAIM_NS, nanos(duration));
}

pub(crate) fn session_acquire(duration: Duration) {
    increment(&SESSION_ACQUIRE_ATTEMPTS);
    add(&SESSION_ACQUIRE_NS, nanos(duration));
}

pub(crate) fn session_close(duration: Duration) {
    increment(&SESSION_CLOSE_ATTEMPTS);
    add(&SESSION_CLOSE_NS, nanos(duration));
}

/// A coarse timer for lifecycle work. Never instantiate this in scalar access
/// paths; those are intentionally counter-only.
pub(crate) struct LifecycleTimer {
    started: Instant,
    finish: fn(Duration),
}

impl LifecycleTimer {
    pub(crate) fn install() -> Self {
        Self {
            started: Instant::now(),
            finish: runtime_install,
        }
    }

    pub(crate) fn reclaim() -> Self {
        Self {
            started: Instant::now(),
            finish: runtime_reclaim,
        }
    }

    pub(crate) fn session_acquire() -> Self {
        Self {
            started: Instant::now(),
            finish: session_acquire,
        }
    }

    pub(crate) fn session_close() -> Self {
        Self {
            started: Instant::now(),
            finish: session_close,
        }
    }
}

impl Drop for LifecycleTimer {
    fn drop(&mut self) {
        (self.finish)(self.started.elapsed());
    }
}

/// Candidate mapping preparation is transaction/lifecycle work, not scalar
/// access work, so a coarse wall timer is sufficient for P0 attribution.
pub(crate) struct MappingPrepareTimer {
    started: Instant,
    pages: usize,
}

impl MappingPrepareTimer {
    pub(crate) fn new(pages: usize) -> Self {
        Self {
            started: Instant::now(),
            pages,
        }
    }
}

impl Drop for MappingPrepareTimer {
    fn drop(&mut self) {
        mapping_prepare(self.pages, self.started.elapsed());
    }
}

pub fn snapshot() -> Snapshot {
    Snapshot {
        publication_acquire_attempts: PUBLICATION_ACQUIRE_ATTEMPTS.load(Ordering::Relaxed),
        fetch_batch_validations: FETCH_BATCH_VALIDATIONS.load(Ordering::Relaxed),
        checked_runtime_acquires: CHECKED_RUNTIME_ACQUIRES.load(Ordering::Relaxed),
        armed_access_records: ARMED_ACCESS_RECORDS.load(Ordering::Relaxed),
        guarded_shim_calls: GUARDED_SHIM_CALLS.load(Ordering::Relaxed),
        mapping_alias_installs: MAPPING_ALIAS_INSTALLS.load(Ordering::Relaxed),
        runtime_quarantine_calls: RUNTIME_QUARANTINE_CALLS.load(Ordering::Relaxed),
        thread_quarantine_calls: THREAD_QUARANTINE_CALLS.load(Ordering::Relaxed),
        scalar_data_reads: SCALAR_DATA_READS.load(Ordering::Relaxed),
        scalar_instruction_fetches: SCALAR_INSTRUCTION_FETCHES.load(Ordering::Relaxed),
        scalar_writes: SCALAR_WRITES.load(Ordering::Relaxed),
        range_reads: RANGE_READS.load(Ordering::Relaxed),
        range_writes: RANGE_WRITES.load(Ordering::Relaxed),
        copy_operations: COPY_OPERATIONS.load(Ordering::Relaxed),
        copy_chunks: COPY_CHUNKS.load(Ordering::Relaxed),
        guest_access_faults: GUEST_ACCESS_FAULTS.load(Ordering::Relaxed),
        kernel_faults: KERNEL_FAULTS.load(Ordering::Relaxed),
        host_faults: HOST_FAULTS.load(Ordering::Relaxed),
        signal_runtime_acquires: SIGNAL_RUNTIME_ACQUIRES.load(Ordering::Relaxed),
        signal_session_credential_hits: SIGNAL_SESSION_CREDENTIAL_HITS.load(Ordering::Relaxed),
        signal_session_revalidations: SIGNAL_SESSION_REVALIDATIONS.load(Ordering::Relaxed),
        signal_session_invalidations: SIGNAL_SESSION_INVALIDATIONS.load(Ordering::Relaxed),
        handler_queries: HANDLER_QUERIES.load(Ordering::Relaxed),
        signal_mask_queries: SIGNAL_MASK_QUERIES.load(Ordering::Relaxed),
        alt_stack_checks: ALT_STACK_CHECKS.load(Ordering::Relaxed),
        mapping_context_scopes: MAPPING_CONTEXT_SCOPES.load(Ordering::Relaxed),
        execution_access_scopes: EXECUTION_ACCESS_SCOPES.load(Ordering::Relaxed),
        fetch_batch_leases: FETCH_BATCH_LEASES.load(Ordering::Relaxed),
        fetch_batch_cache_hits: FETCH_BATCH_CACHE_HITS.load(Ordering::Relaxed),
        fetch_batch_cache_misses: FETCH_BATCH_CACHE_MISSES.load(Ordering::Relaxed),
        mapping_access_leases: MAPPING_ACCESS_LEASES.load(Ordering::Relaxed),
        mapping_read_lock_acquires: MAPPING_READ_LOCK_ACQUIRES.load(Ordering::Relaxed),
        mapping_read_lock_wait_ns: MAPPING_READ_LOCK_WAIT_NS.load(Ordering::Relaxed),
        mapping_read_lock_hold_ns: MAPPING_READ_LOCK_HOLD_NS.load(Ordering::Relaxed),
        mapping_change_attempts: MAPPING_CHANGE_ATTEMPTS.load(Ordering::Relaxed),
        mapping_prepare_attempts: MAPPING_PREPARE_ATTEMPTS.load(Ordering::Relaxed),
        mapping_prepare_pages: MAPPING_PREPARE_PAGES.load(Ordering::Relaxed),
        mapping_prepare_ns: MAPPING_PREPARE_NS.load(Ordering::Relaxed),
        mapping_reservations: MAPPING_RESERVATIONS.load(Ordering::Relaxed),
        mapping_reservation_reuses: MAPPING_RESERVATION_REUSES.load(Ordering::Relaxed),
        mapping_alias_detaches: MAPPING_ALIAS_DETACHES.load(Ordering::Relaxed),
        mapping_window_closes: MAPPING_WINDOW_CLOSES.load(Ordering::Relaxed),
        mapping_recycled_window_closes: MAPPING_RECYCLED_WINDOW_CLOSES.load(Ordering::Relaxed),
        resource_peak_reserved_bytes: RESOURCE_PEAK_RESERVED_BYTES.load(Ordering::Relaxed),
        resource_peak_windows: RESOURCE_PEAK_WINDOWS.load(Ordering::Relaxed),
        resource_peak_stores: RESOURCE_PEAK_STORES.load(Ordering::Relaxed),
        resource_peak_pages: RESOURCE_PEAK_PAGES.load(Ordering::Relaxed),
        resource_peak_aliases: RESOURCE_PEAK_ALIASES.load(Ordering::Relaxed),
        runtime_install_attempts: RUNTIME_INSTALL_ATTEMPTS.load(Ordering::Relaxed),
        runtime_install_ns: RUNTIME_INSTALL_NS.load(Ordering::Relaxed),
        runtime_reclaim_attempts: RUNTIME_RECLAIM_ATTEMPTS.load(Ordering::Relaxed),
        runtime_reclaim_ns: RUNTIME_RECLAIM_NS.load(Ordering::Relaxed),
        session_acquire_attempts: SESSION_ACQUIRE_ATTEMPTS.load(Ordering::Relaxed),
        session_acquire_ns: SESSION_ACQUIRE_NS.load(Ordering::Relaxed),
        session_close_attempts: SESSION_CLOSE_ATTEMPTS.load(Ordering::Relaxed),
        session_close_ns: SESSION_CLOSE_NS.load(Ordering::Relaxed),
    }
}

impl Snapshot {
    pub fn as_machine_fields(self) -> String {
        let existing = format!(
            "scalar_data_reads={} scalar_instruction_fetches={} scalar_writes={} range_reads={} range_writes={} copy_operations={} copy_chunks={} guest_access_faults={} kernel_faults={} host_faults={} signal_runtime_acquires={} signal_session_credential_hits={} signal_session_revalidations={} signal_session_invalidations={} handler_queries={} signal_mask_queries={} alt_stack_checks={} mapping_context_scopes={} execution_access_scopes={} fetch_batch_leases={} fetch_batch_cache_hits={} fetch_batch_cache_misses={} mapping_access_leases={} mapping_read_lock_acquires={} mapping_read_lock_wait_ns={} mapping_read_lock_hold_ns={} mapping_change_attempts={} mapping_prepare_attempts={} mapping_prepare_pages={} mapping_prepare_ns={} mapping_reservations={} mapping_reservation_reuses={} mapping_alias_detaches={} mapping_window_closes={} mapping_recycled_window_closes={} resource_peak_reserved_bytes={} resource_peak_windows={} resource_peak_stores={} resource_peak_pages={} resource_peak_aliases={} runtime_install_attempts={} runtime_install_ns={} runtime_reclaim_attempts={} runtime_reclaim_ns={} session_acquire_attempts={} session_acquire_ns={} session_close_attempts={} session_close_ns={}",
            self.scalar_data_reads,
            self.scalar_instruction_fetches,
            self.scalar_writes,
            self.range_reads,
            self.range_writes,
            self.copy_operations,
            self.copy_chunks,
            self.guest_access_faults,
            self.kernel_faults,
            self.host_faults,
            self.signal_runtime_acquires,
            self.signal_session_credential_hits,
            self.signal_session_revalidations,
            self.signal_session_invalidations,
            self.handler_queries,
            self.signal_mask_queries,
            self.alt_stack_checks,
            self.mapping_context_scopes,
            self.execution_access_scopes,
            self.fetch_batch_leases,
            self.fetch_batch_cache_hits,
            self.fetch_batch_cache_misses,
            self.mapping_access_leases,
            self.mapping_read_lock_acquires,
            self.mapping_read_lock_wait_ns,
            self.mapping_read_lock_hold_ns,
            self.mapping_change_attempts,
            self.mapping_prepare_attempts,
            self.mapping_prepare_pages,
            self.mapping_prepare_ns,
            self.mapping_reservations,
            self.mapping_reservation_reuses,
            self.mapping_alias_detaches,
            self.mapping_window_closes,
            self.mapping_recycled_window_closes,
            self.resource_peak_reserved_bytes,
            self.resource_peak_windows,
            self.resource_peak_stores,
            self.resource_peak_pages,
            self.resource_peak_aliases,
            self.runtime_install_attempts,
            self.runtime_install_ns,
            self.runtime_reclaim_attempts,
            self.runtime_reclaim_ns,
            self.session_acquire_attempts,
            self.session_acquire_ns,
            self.session_close_attempts,
            self.session_close_ns,
        );
        format!(
            "{existing} publication_acquire_attempts={} fetch_batch_validations={} checked_runtime_acquires={} armed_access_records={} guarded_shim_calls={} mapping_alias_installs={} runtime_quarantine_calls={} thread_quarantine_calls={}",
            self.publication_acquire_attempts,
            self.fetch_batch_validations,
            self.checked_runtime_acquires,
            self.armed_access_records,
            self.guarded_shim_calls,
            self.mapping_alias_installs,
            self.runtime_quarantine_calls,
            self.thread_quarantine_calls,
        )
    }
}

#[cfg(test)]
pub(crate) fn reset_for_test() {
    for counter in [
        &PUBLICATION_ACQUIRE_ATTEMPTS,
        &FETCH_BATCH_VALIDATIONS,
        &CHECKED_RUNTIME_ACQUIRES,
        &ARMED_ACCESS_RECORDS,
        &GUARDED_SHIM_CALLS,
        &MAPPING_ALIAS_INSTALLS,
        &RUNTIME_QUARANTINE_CALLS,
        &THREAD_QUARANTINE_CALLS,
        &SCALAR_DATA_READS,
        &SCALAR_INSTRUCTION_FETCHES,
        &SCALAR_WRITES,
        &RANGE_READS,
        &RANGE_WRITES,
        &COPY_OPERATIONS,
        &COPY_CHUNKS,
        &GUEST_ACCESS_FAULTS,
        &KERNEL_FAULTS,
        &HOST_FAULTS,
        &SIGNAL_RUNTIME_ACQUIRES,
        &SIGNAL_SESSION_CREDENTIAL_HITS,
        &SIGNAL_SESSION_REVALIDATIONS,
        &SIGNAL_SESSION_INVALIDATIONS,
        &HANDLER_QUERIES,
        &SIGNAL_MASK_QUERIES,
        &ALT_STACK_CHECKS,
        &MAPPING_CONTEXT_SCOPES,
        &EXECUTION_ACCESS_SCOPES,
        &FETCH_BATCH_LEASES,
        &FETCH_BATCH_CACHE_HITS,
        &FETCH_BATCH_CACHE_MISSES,
        &MAPPING_ACCESS_LEASES,
        &MAPPING_READ_LOCK_ACQUIRES,
        &MAPPING_READ_LOCK_WAIT_NS,
        &MAPPING_READ_LOCK_HOLD_NS,
        &MAPPING_CHANGE_ATTEMPTS,
        &MAPPING_PREPARE_ATTEMPTS,
        &MAPPING_PREPARE_PAGES,
        &MAPPING_PREPARE_NS,
        &MAPPING_RESERVATIONS,
        &MAPPING_RESERVATION_REUSES,
        &MAPPING_ALIAS_DETACHES,
        &MAPPING_WINDOW_CLOSES,
        &MAPPING_RECYCLED_WINDOW_CLOSES,
        &RESOURCE_PEAK_RESERVED_BYTES,
        &RESOURCE_PEAK_WINDOWS,
        &RESOURCE_PEAK_STORES,
        &RESOURCE_PEAK_PAGES,
        &RESOURCE_PEAK_ALIASES,
        &RUNTIME_INSTALL_ATTEMPTS,
        &RUNTIME_INSTALL_NS,
        &RUNTIME_RECLAIM_ATTEMPTS,
        &RUNTIME_RECLAIM_NS,
        &SESSION_ACQUIRE_ATTEMPTS,
        &SESSION_ACQUIRE_NS,
        &SESSION_CLOSE_ATTEMPTS,
        &SESSION_CLOSE_NS,
    ] {
        counter.store(0, Ordering::Relaxed);
    }
}

// The counters intentionally aggregate one process. Tests that reset and
// assert a whole snapshot must therefore serialize with every other such test;
// normal Host-MMU lifecycle tests may run in parallel and legitimately update
// these atomics while their child process executes.
#[cfg(test)]
static SNAPSHOT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) fn snapshot_test_guard() -> std::sync::MutexGuard<'static, ()> {
    SNAPSHOT_TEST_LOCK
        .lock()
        .expect("diagnostic snapshot test lock poisoned")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn isolated_process() -> bool {
        const FLAG: &str = "TXPLANE_HOST_MMU_DIAGNOSTICS_CHILD";
        if std::env::var(FLAG).as_deref() == Ok("1") {
            return true;
        }
        let test = "core::host_mmu::diagnostics::tests::snapshot_reports_separate_access_and_fault_classes";
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env(FLAG, "1")
            .status()
            .unwrap();
        assert!(status.success(), "{test} failed: {status:?}");
        false
    }

    #[test]
    fn snapshot_reports_separate_access_and_fault_classes() {
        if !isolated_process() {
            return;
        }
        let _guard = snapshot_test_guard();
        reset_for_test();
        scalar_read(false);
        scalar_read(true);
        scalar_write();
        range_read();
        range_write();
        guest_access_fault();
        kernel_fault();
        host_fault();
        publication_acquire();
        fetch_batch_validation();
        checked_runtime_acquire();
        armed_access_record();
        guarded_shim_call();
        mapping_alias_install();
        runtime_quarantine_call();
        thread_quarantine_call();

        assert_eq!(
            snapshot(),
            Snapshot {
                publication_acquire_attempts: 1,
                fetch_batch_validations: 1,
                checked_runtime_acquires: 1,
                armed_access_records: 1,
                guarded_shim_calls: 1,
                mapping_alias_installs: 1,
                runtime_quarantine_calls: 1,
                thread_quarantine_calls: 1,
                scalar_data_reads: 1,
                scalar_instruction_fetches: 1,
                scalar_writes: 1,
                range_reads: 1,
                range_writes: 1,
                guest_access_faults: 1,
                kernel_faults: 1,
                host_faults: 1,
                ..Snapshot::default()
            }
        );
        assert!(
            snapshot()
                .as_machine_fields()
                .contains("guarded_shim_calls=1")
        );
        signal_session_credential_hit();
        signal_session_revalidation();
        signal_session_invalidation();
        reset_for_test();
        assert_eq!(snapshot(), Snapshot::default());
    }
}
