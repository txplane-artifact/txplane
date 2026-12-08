//! G7 optional lifecycle evidence. Absent from clean/off artifacts.
//!
//! Resource IDs are assigned by actual construction and stay with their owner.
//! Timings are inclusive diagnostic brackets, never additive to off service time.
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

#[derive(Clone, Copy, Debug)]
pub enum Kind {
    Kernel,
    User,
    Context,
}
impl Kind {
    fn label(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::User => "user",
            Self::Context => "context",
        }
    }
}

#[derive(Default)]
struct Interval {
    counts: BTreeMap<String, u64>,
    ns: BTreeMap<&'static str, u64>,
    initial: Vec<(u64, &'static str, usize)>,
    peak: BTreeMap<&'static str, usize>,
    views: BTreeMap<u32, (u32, u64)>,
    stack: Vec<u32>,
    kernel_id: Option<u64>,
    errors: Vec<String>,
    #[cfg(feature = "e07-probe-trace")]
    events: Vec<Value>,
    dropped: u64,
}
#[derive(Default)]
struct State {
    live: BTreeMap<u64, (&'static str, usize)>,
    interval: Interval,
}
thread_local! { static STATE: RefCell<State> = RefCell::new(State::default()); }
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub struct Identity {
    pub id: u64,
    kind: Kind,
}
impl Identity {
    pub fn new(kind: Kind, container_bytes: usize) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        STATE.with(|state| {
            let mut state = state.borrow_mut();
            state.live.insert(id, (kind.label(), container_bytes));
            let n = state
                .live
                .values()
                .filter(|(k, _)| *k == kind.label())
                .count();
            let peak = state.interval.peak.entry(kind.label()).or_default();
            *peak = (*peak).max(n);
        });
        event("construct", kind.label(), id, 0, container_bytes as u64);
        Self { id, kind }
    }
}
impl Drop for Identity {
    fn drop(&mut self) {
        STATE.with(|state| {
            state.borrow_mut().live.remove(&self.id);
        });
        event("destroy", self.kind.label(), self.id, 0, 0);
    }
}

pub fn reset() {
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        let initial = state
            .live
            .iter()
            .map(|(&id, &(kind, bytes))| (id, kind, bytes))
            .collect();
        state.interval = Interval {
            initial,
            ..Default::default()
        };
        for kind in ["kernel", "user", "context"] {
            let count = state.live.values().filter(|(k, _)| *k == kind).count();
            state.interval.peak.insert(kind, count);
        }
    });
}

pub fn event(operation: &'static str, kind: &'static str, id: u64, view: u32, value: u64) {
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        *state
            .interval
            .counts
            .entry(format!("{kind}.{operation}"))
            .or_default() += 1;
        #[cfg(feature = "e07-probe-trace")]
        if state.interval.events.len() < 16_384 {
            state
                .interval
                .events
                .push(json!({"operation":operation,"kind":kind,"id":id,"view":view,"value":value}));
        } else {
            state.interval.dropped += 1;
        }
        #[cfg(not(feature = "e07-probe-trace"))]
        let _ = (id, view, value);
    });
}

pub fn execution_start(kernel_id: Option<u64>) {
    STATE.with(|state| state.borrow_mut().interval.kernel_id = kernel_id);
    event("execute", "kernel", kernel_id.unwrap_or(0), 0, 0);
}

/// Called only after validation, before the original infallible context commit.
/// The diagnostics own no permissions and cannot select a View.
pub fn context_verified(view: u32, owner: u32, epoch: u64) {
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        let interval = &mut state.interval;
        if let Some(old) = interval.views.get(&view) {
            if *old != (owner, epoch) {
                interval.errors.push("View identity changed".into());
            }
            if let Some(index) = interval.stack.iter().position(|&v| v == view) {
                if index + 1 < interval.stack.len() {
                    interval.stack.truncate(index + 1);
                    *interval
                        .counts
                        .entry("frame.parent_restore".into())
                        .or_default() += 1;
                }
            } else {
                interval.errors.push("retired View resumed".into());
            }
        } else {
            interval.views.insert(view, (owner, epoch));
            if !interval.stack.is_empty() {
                *interval
                    .counts
                    .entry("frame.parent_suspend".into())
                    .or_default() += 1;
            }
            interval.stack.push(view);
            *interval.counts.entry("frame.activate".into()).or_default() += 1;
        }
        let peak = interval.peak.entry("active_frames").or_default();
        *peak = (*peak).max(interval.stack.len());
    });
    event("verified_context", "frame", u64::from(owner), view, epoch);
}

pub fn add(key: &'static str, value: u64) {
    STATE.with(|state| {
        *state
            .borrow_mut()
            .interval
            .counts
            .entry(key.into())
            .or_default() += value
    });
}

pub fn peak(key: &'static str, value: usize) {
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        let current = state.interval.peak.entry(key).or_default();
        *current = (*current).max(value);
    });
}

pub struct Span {
    key: &'static str,
    start: Instant,
}
pub fn span(key: &'static str) -> Span {
    Span {
        key,
        start: Instant::now(),
    }
}
impl Drop for Span {
    fn drop(&mut self) {
        STATE.with(|state| {
            *state.borrow_mut().interval.ns.entry(self.key).or_default() +=
                self.start.elapsed().as_nanos() as u64
        });
    }
}

pub fn snapshot() -> Value {
    STATE.with(|state| {
        let state = state.borrow();
        let interval = &state.interval;
        let result = json!({"schema":"txplane.e07.g7.resources.v1", "probe_mode":crate::e07_cleanup::PROBE_MODE,
            "counts":interval.counts,"inclusive_ns":interval.ns,"peak":interval.peak,
            "initial_resources":interval.initial,"live_resources":state.live,"kernel_id":interval.kernel_id,
            "views":interval.views,"errors":interval.errors,"dropped_events":interval.dropped,
            "container_bytes_scope":"size_of owned Rust container only; excludes dynamic allocations and physical pages",
            "timing_scope":"inclusive nested diagnostic brackets; never sum or substitute for off service",
            "unavailable":["per-resource allocator heap bytes","per-resource RSS","hardware TLB cycles"]});
        #[cfg(feature = "e07-probe-trace")]
        { let mut result = result; result["events"] = json!(interval.events); result }
        #[cfg(not(feature = "e07-probe-trace"))]
        result
    })
}
