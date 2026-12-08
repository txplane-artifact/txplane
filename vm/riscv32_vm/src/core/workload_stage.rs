//! Optional synchronous bridge to the embedding host's nested stage recorder.
//! No clock, allocation, receipt or guest state here. The host owns the clock,
//! bounds and count/trace policy; diagnostic inclusive counters stay separate.
use std::{cell::Cell, marker::PhantomData, rc::Rc};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutionIdentity {
    pub family: &'static str,
    pub symbol_id: Option<u16>,
}

/// Explicit opt-in stage attribution policy; never enabled by count/off observers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CallerContextMode {
    #[default]
    Off,
    VerifiedCallsV1,
}

#[derive(Clone, Copy)]
enum PhaseCallback {
    Family(fn(Option<&'static str>)),
    Context(fn(Option<ExecutionIdentity>)),
}

#[derive(Clone, Copy)]
struct Observer {
    enter: fn(&'static str) -> Option<usize>,
    leave: fn(usize),
    phase: Option<PhaseCallback>,
    caller_mode: CallerContextMode,
}

thread_local! {
    static OBSERVER: Cell<Option<Observer>> = const { Cell::new(None) };
}

pub struct Session(PhantomData<Rc<()>>);
impl Session {
    pub fn start_with_context(
        enter: fn(&'static str) -> Option<usize>,
        leave: fn(usize),
        context: fn(Option<ExecutionIdentity>),
    ) -> Self {
        Self::start_with_context_mode(enter, leave, context, CallerContextMode::Off)
    }

    pub fn start(enter: fn(&'static str) -> Option<usize>, leave: fn(usize)) -> Self {
        Self::install(enter, leave, None, CallerContextMode::Off)
    }

    /// Install direct phase transitions only for a timing recorder. A count-only
    /// observer must keep using `start`, so it never installs a timing callback.
    pub fn start_with_phase(
        enter: fn(&'static str) -> Option<usize>,
        leave: fn(usize),
        phase: fn(Option<&'static str>),
    ) -> Self {
        Self::start_with_phase_mode(enter, leave, phase, CallerContextMode::Off)
    }

    pub fn start_with_phase_mode(
        enter: fn(&'static str) -> Option<usize>,
        leave: fn(usize),
        phase: fn(Option<&'static str>),
        mode: CallerContextMode,
    ) -> Self {
        Self::install(enter, leave, Some(PhaseCallback::Family(phase)), mode)
    }

    pub fn start_with_context_mode(
        enter: fn(&'static str) -> Option<usize>,
        leave: fn(usize),
        context: fn(Option<ExecutionIdentity>),
        mode: CallerContextMode,
    ) -> Self {
        Self::install(enter, leave, Some(PhaseCallback::Context(context)), mode)
    }

    fn install(
        enter: fn(&'static str) -> Option<usize>,
        leave: fn(usize),
        phase: Option<PhaseCallback>,
        caller_mode: CallerContextMode,
    ) -> Self {
        OBSERVER.with(|observer| {
            assert!(observer.get().is_none(), "nested VM stage observer");
            observer.set(Some(Observer {
                enter,
                leave,
                phase,
                caller_mode,
            }));
        });
        Self(PhantomData)
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        OBSERVER.with(|observer| observer.set(None));
    }
}

pub(crate) fn phase_enabled() -> bool {
    OBSERVER.with(|observer| observer.get().is_some_and(|o| o.phase.is_some()))
}

pub fn caller_context_mode() -> CallerContextMode {
    OBSERVER.with(|observer| {
        observer
            .get()
            .map_or(CallerContextMode::Off, |o| o.caller_mode)
    })
}

pub fn context_enabled() -> bool {
    OBSERVER.with(|observer| {
        observer
            .get()
            .is_some_and(|o| matches!(o.phase, Some(PhaseCallback::Context(_))))
    })
}

/// One execution loop's current phase. The host owns all clock reads and
/// aggregation; repeated instructions in the same phase emit nothing. Closing
/// on every exit (including `?` and unwinding) leaves run-loop tail work residual.
pub(crate) struct ExecutionPhase {
    callback: PhaseCallback,
    current: Option<ExecutionIdentity>,
    caller_mode: CallerContextMode,
    _thread: PhantomData<Rc<()>>,
}

impl ExecutionPhase {
    pub(crate) fn observes_callers(&self) -> bool {
        self.caller_mode == CallerContextMode::VerifiedCallsV1
    }

    pub(crate) fn observes_context(&self) -> bool {
        matches!(self.callback, PhaseCallback::Context(_))
    }

    pub(crate) fn switch_to_identity(&mut self, identity: ExecutionIdentity) {
        match self.callback {
            PhaseCallback::Family(_) => self.switch_to(identity.family),
            PhaseCallback::Context(_) => self.emit(identity),
        }
    }

    pub(crate) fn start() -> Option<Self> {
        let observer = OBSERVER.with(Cell::get)?;
        let callback = observer.phase?;
        Some(Self {
            callback,
            current: None,
            caller_mode: observer.caller_mode,
            _thread: PhantomData,
        })
    }

    pub(crate) fn switch_to(&mut self, name: &'static str) {
        self.emit(ExecutionIdentity {
            family: name,
            symbol_id: None,
        });
    }

    fn emit(&mut self, identity: ExecutionIdentity) {
        if self.current != Some(identity) {
            self.current = Some(identity);
            match self.callback {
                PhaseCallback::Family(callback) => callback(Some(identity.family)),
                PhaseCallback::Context(callback) => callback(Some(identity)),
            }
        }
    }
}

impl Drop for ExecutionPhase {
    fn drop(&mut self) {
        match self.callback {
            PhaseCallback::Family(callback) => callback(None),
            PhaseCallback::Context(callback) => callback(None),
        }
    }
}

pub struct Guard(Option<(usize, fn(usize))>, PhantomData<Rc<()>>);
impl Guard {
    pub fn is_recorded(&self) -> bool {
        self.0.is_some()
    }
}
pub fn span(name: &'static str) -> Guard {
    Guard(
        OBSERVER.with(|observer| {
            let observer = observer.get()?;
            (observer.enter)(name).map(|id| (id, observer.leave))
        }),
        PhantomData,
    )
}
impl Drop for Guard {
    fn drop(&mut self) {
        if let Some((id, leave)) = self.0 {
            leave(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static PHASES: RefCell<Vec<Option<&'static str>>> = const { RefCell::new(Vec::new()) };
    }

    fn enter(_: &'static str) -> Option<usize> {
        Some(1)
    }
    fn leave(_: usize) {}
    fn phase(name: Option<&'static str>) {
        PHASES.with_borrow_mut(|events| events.push(name));
    }

    #[test]
    fn verified_calls_family_callback_deduplicates_symbols_and_old_modes_stay_off() {
        assert_eq!(caller_context_mode(), CallerContextMode::Off);
        PHASES.with_borrow_mut(Vec::clear);
        {
            let _session = Session::start_with_phase_mode(
                enter,
                leave,
                phase,
                CallerContextMode::VerifiedCallsV1,
            );
            assert_eq!(caller_context_mode(), CallerContextMode::VerifiedCallsV1);
            assert!(!context_enabled());
            let mut guard = ExecutionPhase::start().unwrap();
            assert!(guard.observes_callers());
            guard.switch_to_identity(ExecutionIdentity {
                family: "kernel.entry",
                symbol_id: Some(1),
            });
            guard.switch_to_identity(ExecutionIdentity {
                family: "kernel.entry",
                symbol_id: Some(2),
            });
            guard.switch_to_identity(ExecutionIdentity {
                family: "kernel.auth",
                symbol_id: Some(2),
            });
        }
        PHASES.with_borrow(|events| {
            assert_eq!(
                events.as_slice(),
                &[Some("kernel.entry"), Some("kernel.auth"), None]
            )
        });
        for context in [false, true] {
            let _session = if context {
                Session::start_with_context(enter, leave, |_| {})
            } else {
                Session::start_with_phase(enter, leave, phase)
            };
            assert_eq!(caller_context_mode(), CallerContextMode::Off);
            assert!(!ExecutionPhase::start().unwrap().observes_callers());
        }
        let _count = Session::start(enter, leave);
        assert_eq!(caller_context_mode(), CallerContextMode::Off);
        assert!(ExecutionPhase::start().is_none());
    }

    #[test]
    fn symbol_context_emits_same_family_symbol_changes_and_closes_on_error() {
        thread_local! {
            static IDENTITIES: RefCell<Vec<Option<ExecutionIdentity>>> = const { RefCell::new(Vec::new()) };
        }
        fn identity(value: Option<ExecutionIdentity>) {
            IDENTITIES.with_borrow_mut(|events| events.push(value));
        }
        let a = ExecutionIdentity {
            family: "kernel.unclassified",
            symbol_id: Some(1),
        };
        let b = ExecutionIdentity {
            family: "kernel.unclassified",
            symbol_id: Some(2),
        };
        let gap = ExecutionIdentity {
            family: "kernel.unclassified",
            symbol_id: None,
        };
        let execute = || -> Result<(), ()> {
            let mut guard = ExecutionPhase::start().unwrap();
            guard.switch_to_identity(a);
            guard.switch_to_identity(a);
            guard.switch_to_identity(b);
            guard.switch_to("kernel.unclassified");
            Err(())
        };
        {
            let _session = Session::start_with_context(enter, leave, identity);
            assert!(context_enabled());
            assert!(phase_enabled());
            assert_eq!(execute(), Err(()));
        }
        IDENTITIES.with_borrow(|events| {
            assert_eq!(events.as_slice(), &[Some(a), Some(b), Some(gap), None])
        });
        PHASES.with_borrow_mut(Vec::clear);
        {
            let _session = Session::start_with_phase(enter, leave, phase);
            assert!(!context_enabled());
            assert_eq!(execute(), Err(()));
        }
        PHASES.with_borrow(|events| {
            assert_eq!(events.as_slice(), &[Some("kernel.unclassified"), None])
        });
        let _count = Session::start(enter, leave);
        assert!(!context_enabled());
        assert!(ExecutionPhase::start().is_none());
    }

    #[test]
    fn execution_phases_emit_only_changes_and_close_on_error() {
        PHASES.with_borrow_mut(Vec::clear);
        let _session = Session::start_with_phase(enter, leave, phase);
        let execute = || -> Result<(), ()> {
            let mut guard = ExecutionPhase::start().unwrap();
            guard.switch_to("guest.execute");
            guard.switch_to("guest.execute");
            guard.switch_to("kernel.entry");
            guard.switch_to("kernel.auth/security");
            guard.switch_to("kernel.unclassified");
            Err(())
        };
        assert_eq!(execute(), Err(()));
        PHASES.with_borrow(|events| {
            assert_eq!(
                events.as_slice(),
                &[
                    Some("guest.execute"),
                    Some("kernel.entry"),
                    Some("kernel.auth/security"),
                    Some("kernel.unclassified"),
                    None,
                ]
            );
        });
    }

    #[test]
    fn off_and_count_sessions_do_not_enable_execution_phases() {
        PHASES.with_borrow_mut(Vec::clear);
        assert!(ExecutionPhase::start().is_none());
        {
            let _count = Session::start(enter, leave);
            assert!(!phase_enabled());
            assert!(ExecutionPhase::start().is_none());
            assert!(span("test.host").is_recorded());
        }
        {
            let _timed = Session::start_with_phase(enter, leave, phase);
            assert!(phase_enabled());
            drop(ExecutionPhase::start());
        }
        assert!(!phase_enabled());
        assert!(ExecutionPhase::start().is_none());
        PHASES.with_borrow(|events| assert_eq!(events.as_slice(), &[None]));
    }
}
