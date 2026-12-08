//! Experiment-only, synchronous control of precisely one Factory artifact cache.
//! Called between transactions; no guest authority or runtime mode selector.
#[cfg(feature = "e07-artifact-cache-count")]
use super::PendingReadonlyArtifact;
use super::ReadonlyArtifactCache;
use serde_json::{Value, json};
use std::cell::RefCell;

thread_local! {
    static ACTIVE: RefCell<Option<ReadonlyArtifactCache>> = const { RefCell::new(None) };
    #[cfg(feature = "e07-artifact-cache-count")]
    static COUNTS: RefCell<[u64; 5]> = const { RefCell::new([0; 5]) };
    #[cfg(feature = "e07-artifact-cache-trace")]
    static TRACE: RefCell<Option<Trace>> = const { RefCell::new(None) };
}
#[cfg(feature = "e07-artifact-cache-trace")]
struct Trace {
    started: std::time::Instant,
    events: Vec<(&'static str, u64, u64, u64)>,
    overflow: bool,
}
#[cfg(feature = "e07-artifact-cache-trace")]
fn event(name: &'static str, first: u64, second: u64) {
    TRACE.with(|trace| {
        let mut trace = trace.borrow_mut();
        if let Some(trace) = trace.as_mut() {
            if trace.events.len() == 65536 {
                trace.overflow = true;
            } else {
                trace.events.push((
                    name,
                    u64::try_from(trace.started.elapsed().as_nanos()).unwrap_or(u64::MAX),
                    first,
                    second,
                ));
            }
        }
    });
}
pub fn mode() -> &'static str {
    if cfg!(feature = "e07-artifact-cache-bypass") {
        "bypass"
    } else {
        "reuse"
    }
}
pub fn probe() -> &'static str {
    if cfg!(feature = "e07-artifact-cache-trace") {
        "trace"
    } else if cfg!(feature = "e07-artifact-cache-count") {
        "count"
    } else {
        "off"
    }
}
pub(crate) fn register(cache: ReadonlyArtifactCache) {
    ACTIVE.with(|active| *active.borrow_mut() = Some(cache));
    #[cfg(feature = "e07-artifact-cache-count")]
    COUNTS.with(|counts| *counts.borrow_mut() = [0; 5]);
    #[cfg(feature = "e07-artifact-cache-trace")]
    TRACE.with(|trace| {
        *trace.borrow_mut() = Some(Trace {
            started: std::time::Instant::now(),
            events: Vec::new(),
            overflow: false,
        })
    });
}
#[cfg(feature = "e07-artifact-cache-count")]
pub(super) fn lookup() {
    COUNTS.with(|c| c.borrow_mut()[0] += 1);
    #[cfg(feature = "e07-artifact-cache-trace")]
    event("lookup", 1, 0);
}
#[cfg(feature = "e07-artifact-cache-count")]
pub(super) fn hit() {
    COUNTS.with(|c| c.borrow_mut()[1] += 1);
    #[cfg(feature = "e07-artifact-cache-trace")]
    event("hit", 1, 0);
}
#[cfg(feature = "e07-artifact-cache-count")]
pub(super) fn construct() {
    COUNTS.with(|c| c.borrow_mut()[2] += 1);
    #[cfg(feature = "e07-artifact-cache-trace")]
    event("construct", 1, 0);
}
#[cfg(feature = "e07-artifact-cache-count")]
pub(super) fn published(pending: &[PendingReadonlyArtifact]) {
    COUNTS.with(|c| {
        let mut c = c.borrow_mut();
        c[3] += pending.len() as u64;
        // Each pending artifact began with an empty OnceLock. Count only
        // actual materializations observed at the successful publication boundary.
        c[4] += pending
            .iter()
            .filter(|p| p.artifact.page_templates.get().is_some())
            .count() as u64;
    });
    #[cfg(feature = "e07-artifact-cache-trace")]
    event(
        "publish",
        pending.len() as u64,
        pending
            .iter()
            .filter(|p| p.artifact.page_templates.get().is_some())
            .count() as u64,
    );
}
pub fn snapshot(clear: bool) -> Value {
    ACTIVE.with(|active| {
        let active = active.borrow();
        let cache = active.as_ref().expect("G6 Factory not registered");
        let mut state = cache.artifacts.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if clear {
            state.entries.clear(); state.by_allocation.clear(); state.insertion_order.clear(); state.reserved_bytes = 0;
            #[cfg(feature = "e07-artifact-cache-trace")]
            event("clear", 0, 0);
        }
        #[cfg(feature = "e07-artifact-cache-count")]
        let counts = COUNTS.with(|c| { let counts = *c.borrow(); json!({"lookups":counts[0],"hits":counts[1],
            "cold_constructions":counts[2],"publication_candidates":counts[3],"materialized_pending_templates":counts[4]}) });
        #[cfg(not(feature = "e07-artifact-cache-count"))]
        let counts = Value::Null;
        let result = json!({"schema":"txplane.g6-cache-snapshot.v1", "mode":mode(), "probe":probe(),
            "reuse_verified_identity":cache.reuse_verified_identity, "cleared":clear,
            "entries":state.entries.len(), "reserved_bytes":state.reserved_bytes,
            "serialized_bytes":state.entries.values().map(|(a,_)| a.bytes.len()).sum::<usize>(),
            "materialized_template_sets":state.entries.values().filter(|(a,_)| a.page_templates.get().is_some()).count(),
            "counts": counts});
        #[cfg(feature = "e07-artifact-cache-trace")]
        let result = {
            let mut result = result;
            result["trace"] = TRACE.with(|trace| {
                let trace = trace.borrow();
                let trace = trace.as_ref().expect("G6 trace Factory not registered");
                json!({"schema":"txplane.g6-cache-events.v1", "capacity":65536,
                    "clock":"Factory-relative std::time::Instant nanoseconds",
                    "overflow":trace.overflow, "events":trace.events})
            });
            result
        };
        result
    })
}
