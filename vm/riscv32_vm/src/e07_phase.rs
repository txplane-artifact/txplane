//! Boundary-only G2 attribution. No instruction/load/store counters or selector.
//! User spans include first-write source materialization; transport is a subset
//! of the non-user service interval. Never sum these overlapping measurements.
use std::{cell::RefCell, time::Instant};
use serde_json::{json, Value};

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Crossing,
    BoundaryPreparation,
    Transport,
    SourceMaterialization,
    #[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
    CowFirstWrite,
}

#[derive(Default)]
struct Phase {
    root: Option<u32>,
    user: Option<(u32, Instant)>,
    root_ns: u64,
    callee_ns: u64,
    root_intervals: u64,
    callee_intervals: u64,
    crossing_ns: u64,
    crossings: u64,
    preparation_ns: u64,
    preparations: u64,
    transport_ns: u64,
    source_ns: u64,
    cow_write_ns: u64,
    cow_writes: u64,
    transport_calls: u64,
    source_pages: u64,
}
thread_local! { static PHASE: RefCell<Phase> = RefCell::new(Phase::default()); }

pub fn reset() { PHASE.with_borrow_mut(|p| *p = Phase::default()); }

pub(crate) fn enter_user(view: u32) {
    PHASE.with_borrow_mut(|p| {
        debug_assert!(p.user.is_none());
        p.root.get_or_insert(view);
        p.user = Some((view, Instant::now()));
    });
}

pub(crate) fn leave_user() {
    let end = Instant::now();
    PHASE.with_borrow_mut(|p| {
        if let Some((view, start)) = p.user.take() {
            let ns = end.duration_since(start).as_nanos() as u64;
            if p.root == Some(view) { p.root_ns += ns; p.root_intervals += 1; }
            else { p.callee_ns += ns; p.callee_intervals += 1; }
        }
    });
}

pub(crate) struct Span(Kind, Instant);
pub(crate) fn span(kind: Kind) -> Span { Span(kind, Instant::now()) }
impl Drop for Span {
    fn drop(&mut self) {
        let ns = self.1.elapsed().as_nanos() as u64;
        PHASE.with_borrow_mut(|p| match self.0 {
            Kind::Crossing => { p.crossing_ns += ns; p.crossings += 1; }
            Kind::BoundaryPreparation => { p.preparation_ns += ns; p.preparations += 1; }
            Kind::Transport => { p.transport_ns += ns; p.transport_calls += 1; }
            #[cfg(any(feature = "e07-ipc-cow-rw", feature = "e07-cow-backend"))]
            Kind::CowFirstWrite => { p.cow_write_ns += ns; p.cow_writes += 1; }
            Kind::SourceMaterialization => { p.source_ns += ns; p.source_pages += 1; }
        });
    }
}

pub fn snapshot() -> Value {
    PHASE.with_borrow(|p| json!({
        "schema":"txplane.g2.boundary-phases.v1",
        "root_user_ns":p.root_ns, "callee_user_ns":p.callee_ns,
        "root_user_intervals":p.root_intervals, "callee_user_intervals":p.callee_intervals,
        "crossing_entry_ns":p.crossing_ns, "crossing_entries":p.crossings,
        "boundary_preparation_ns":p.preparation_ns, "boundary_preparations":p.preparations,
        "transport_ns":p.transport_ns, "transport_calls":p.transport_calls,
        "source_materialize_ns":p.source_ns, "source_materialize_pages":p.source_pages,
        "cow_deferred_write_ns":p.cow_write_ns, "cow_deferred_writes":p.cow_writes,
        "user_interval_open":p.user.is_some()
    }))
}
