//! E3 opt-in, bounded lifecycle timing.  It deliberately has no scalar-access
//! hooks: these spans exist only around transaction/factory/mapping boundaries.
use std::cell::RefCell;
use std::time::Instant;

const MAX_EVENTS: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Factory,
    Execute,
    Prepare,
    Install,
    Reclaim,
    SessionAcquire,
    SessionClose,
}

impl Phase {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Factory => "factory",
            Self::Execute => "execute",
            Self::Prepare => "prepare",
            Self::Install => "install",
            Self::Reclaim => "reclaim",
            Self::SessionAcquire => "session_acquire",
            Self::SessionClose => "session_close",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    pub id: u64,
    pub parent_id: Option<u64>,
    pub phase: Phase,
    pub start_ns: u64,
    pub elapsed_ns: u64,
    pub success: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Snapshot {
    pub events: Vec<Event>,
    pub overflowed: bool,
}

struct State {
    origin: Instant,
    next_id: u64,
    stack: Vec<u64>,
    snapshot: Snapshot,
}

impl State {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
            next_id: 0,
            stack: Vec::with_capacity(MAX_EVENTS),
            snapshot: Snapshot {
                events: Vec::with_capacity(MAX_EVENTS),
                overflowed: false,
            },
        }
    }

    fn elapsed_ns(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::new());
}

/// Clear a completed current-thread transaction before the next `run_next`.
/// An active span is a profile fault, not a reason to affect VM execution.
pub fn reset() {
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        if !state.stack.is_empty() {
            state.snapshot.overflowed = true;
        }
        state.origin = Instant::now();
        state.next_id = 0;
        state.stack.clear();
        state.snapshot.events.clear();
        state.snapshot.overflowed = false;
    });
}

#[must_use]
pub fn snapshot() -> Snapshot {
    STATE.with(|state| state.borrow().snapshot.clone())
}

/// A boundary span. `finish` must receive the original operation outcome;
/// profiling failure/overflow never changes that outcome.
pub struct Span {
    id: u64,
    phase: Phase,
    start_ns: u64,
    active: bool,
}

#[must_use]
pub fn begin(phase: Phase) -> Span {
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        let id = state.next_id;
        match state.next_id.checked_add(1) {
            Some(next) => state.next_id = next,
            None => state.snapshot.overflowed = true,
        }
        if state.stack.len() == MAX_EVENTS {
            state.snapshot.overflowed = true;
        } else {
            state.stack.push(id);
        }
        Span {
            id,
            phase,
            start_ns: state.elapsed_ns(),
            active: true,
        }
    })
}

impl Span {
    pub fn finish(&mut self, success: bool) {
        if !self.active {
            return;
        }
        self.active = false;
        STATE.with(|state| {
            let mut state = state.borrow_mut();
            let parent_id = match state.stack.pop() {
                Some(id) if id == self.id => state.stack.last().copied(),
                _ => {
                    state.snapshot.overflowed = true;
                    None
                }
            };
            if state.snapshot.events.len() == MAX_EVENTS {
                state.snapshot.overflowed = true;
                return;
            }
            let end_ns = state.elapsed_ns();
            state.snapshot.events.push(Event {
                id: self.id,
                parent_id,
                phase: self.phase,
                start_ns: self.start_ns,
                elapsed_ns: end_ns.saturating_sub(self.start_ns),
                success,
            });
        });
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        self.finish(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_nested_parentage_and_failure_without_affecting_callers() {
        reset();
        let mut outer = begin(Phase::Execute);
        let mut inner = begin(Phase::Prepare);
        inner.finish(false);
        outer.finish(true);
        let snapshot = snapshot();
        assert!(!snapshot.overflowed);
        assert_eq!(snapshot.events.len(), 2);
        assert_eq!(snapshot.events[0].phase, Phase::Prepare);
        assert_eq!(snapshot.events[0].parent_id, Some(snapshot.events[1].id));
        assert!(!snapshot.events[0].success);
        assert!(snapshot.events[1].success);
    }

    #[test]
    fn bounded_recording_sets_overflow_without_panicking() {
        reset();
        for _ in 0..=MAX_EVENTS {
            let mut span = begin(Phase::Install);
            span.finish(true);
        }
        let snapshot = snapshot();
        assert!(snapshot.overflowed);
        assert_eq!(snapshot.events.len(), MAX_EVENTS);
    }
}
