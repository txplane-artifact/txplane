//! Diagnostic-only observations of real VM boundaries.
//!
//! These records deliberately keep event counts separate from timed spans.  A
//! count (for example a Grant lookup or a TLB hit) is not converted into time,
//! and an inclusive span is never treated as an additive cost by the E06
//! tooling.  The transaction protocol and guest-visible state do not depend on
//! this module.

use std::collections::BTreeMap;

pub const ENTRY_ECALL: &str = "entry/ecall";
pub const DOMAIN_FRAME: &str = "domain/frame";
pub const AUTH_GRANT: &str = "auth/Grant";
pub const VIEW_MAP: &str = "view/map";
pub const COPY_MATERIALIZE: &str = "copy/materialize";
pub const EFFECT_COMMIT_ABORT: &str = "effect/commit/abort";
pub const RECLAIM_RESET: &str = "reclaim/reset";
pub const EVICTION_REBUILD: &str = "eviction/rebuild";

pub const REQUIRED: [&str; 8] = [
    ENTRY_ECALL,
    DOMAIN_FRAME,
    AUTH_GRANT,
    VIEW_MAP,
    COPY_MATERIALIZE,
    EFFECT_COMMIT_ABORT,
    RECLAIM_RESET,
    EVICTION_REBUILD,
];

#[derive(Debug, Default)]
pub struct StageRecord {
    pub calls: u64,
    pub completed: u64,
    pub failed: u64,
    pub span_samples: u64,
    pub total_ns: u64,
    pub min_ns: Option<u64>,
    pub max_ns: u64,
    pub bytes: u64,
    pub pages: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
}

#[derive(Debug, Default)]
pub struct StageObservation {
    pub records: BTreeMap<&'static str, StageRecord>,
    pub error: Option<String>,
}

impl StageObservation {
    fn record(&mut self, stage: &'static str) -> &mut StageRecord {
        self.records.entry(stage).or_default()
    }

    /// Mark a real boundary without inventing duration. `None` is used for a
    /// boundary where success is not yet known (such as entering an ecall).
    pub fn event(&mut self, stage: &'static str, success: Option<bool>) {
        let row = self.record(stage);
        row.calls = row.calls.saturating_add(1);
        match success {
            Some(true) => row.completed = row.completed.saturating_add(1),
            Some(false) => row.failed = row.failed.saturating_add(1),
            None => {}
        }
    }

    /// Record an elapsed interval measured around the operation itself. The
    /// span is explicitly inclusive; callers must not sum overlapping records.
    pub fn span(
        &mut self,
        stage: &'static str,
        elapsed_ns: u64,
        success: bool,
        bytes: u64,
        pages: u64,
    ) {
        let row = self.record(stage);
        row.calls = row.calls.saturating_add(1);
        row.span_samples = row.span_samples.saturating_add(1);
        row.total_ns = row.total_ns.saturating_add(elapsed_ns);
        row.min_ns = Some(row.min_ns.map_or(elapsed_ns, |min| min.min(elapsed_ns)));
        row.max_ns = row.max_ns.max(elapsed_ns);
        row.bytes = row.bytes.saturating_add(bytes);
        row.pages = row.pages.saturating_add(pages);
        if success {
            row.completed = row.completed.saturating_add(1);
        } else {
            row.failed = row.failed.saturating_add(1);
        }
    }

    pub fn translation(&mut self, cache_hit: bool, bytes: u64, success: bool) {
        let row = self.record(VIEW_MAP);
        row.calls = row.calls.saturating_add(1);
        row.bytes = row.bytes.saturating_add(bytes);
        if cache_hit {
            row.cache_hits = row.cache_hits.saturating_add(1);
        } else {
            row.cache_misses = row.cache_misses.saturating_add(1);
        }
        if success {
            row.completed = row.completed.saturating_add(1);
        } else {
            row.failed = row.failed.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_and_spans_remain_separate() {
        let mut observation = StageObservation::default();
        observation.event(ENTRY_ECALL, None);
        observation.event(AUTH_GRANT, Some(false));
        observation.span(COPY_MATERIALIZE, 17, true, 64, 1);
        observation.translation(true, 4, true);
        observation.translation(false, 8, false);
        assert_eq!(observation.records[ENTRY_ECALL].calls, 1);
        assert_eq!(observation.records[AUTH_GRANT].failed, 1);
        assert_eq!(observation.records[COPY_MATERIALIZE].span_samples, 1);
        assert_eq!(observation.records[VIEW_MAP].cache_hits, 1);
        assert_eq!(observation.records[VIEW_MAP].cache_misses, 1);
        assert_eq!(observation.records[VIEW_MAP].total_ns, 0);
    }
}
