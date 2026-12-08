//! Synchronous, opt-in debugger for a single transaction. The timeline partitions
//! the elapsed run loop at committed protection boundaries and actual host gates.
//! Only a change of PC identity reads the fine-grained clock.
use super::{
    vm_state::VMState,
    workload_observation::guest::{BreakdownSymbols, ExecutionClassifier},
    workload_stage::ExecutionIdentity,
};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    marker::PhantomData,
    rc::Rc,
    time::Instant,
};
use txplane_abi::suite::stable_v1::frame_history::{
    FRAME_HISTORY_CAPACITY, FRAME_HISTORY_SLOT_CAP,
};

thread_local! {
    static TRACE: RefCell<Option<Trace>> = const { RefCell::new(None) };
}

#[derive(Clone, Copy, Default)]
struct Site {
    kind: &'static str,
    frame: Option<u32>,
    view: Option<u32>,
    slot: Option<u32>,
    pc: Option<u32>,
    operation: Option<u32>,
    cause: Option<u32>,
}

struct Window {
    site: Site,
    start: u64,
    end: u64,
    costs: BTreeMap<(&'static str, Option<u16>, Option<u32>), u64>,
}

struct Trace {
    origin: Instant,
    symbols: Option<BreakdownSymbols>,
    fine: bool,
    bound: bool,
    slot_frames: Option<u32>,
    modules: Vec<ModuleRange>,
    module: Option<u32>,
    error: Option<String>,
    runs: Vec<(u64, u64)>,
    backend: Option<&'static str>,
    formal_loop: Option<&'static str>,
    windows: Vec<Window>,
    run_start: Option<u64>,
    resume: Site,
    in_gate: bool,
    saw_user: bool,
    identity: Option<ExecutionIdentity>,
    last: u64,
}

impl Trace {
    fn now(&self) -> u64 {
        self.origin.elapsed().as_nanos() as u64
    }

    fn settle(&mut self, at: u64) {
        if let Some(window) = self.windows.last_mut() {
            window.end = at;
            if self.fine && !self.in_gate && at > self.last {
                let key = self
                    .identity
                    .map_or(("vm.between_pc_observations", None, None), |identity| {
                        (identity.family, identity.symbol_id, self.module)
                    });
                *window.costs.entry(key).or_default() += at - self.last;
            }
        }
        self.last = at;
    }

    fn open(&mut self, site: Site, at: u64) {
        self.windows.push(Window {
            site,
            start: at,
            end: at,
            costs: BTreeMap::new(),
        });
        self.last = at;
    }

    fn transition(&mut self, site: Site) {
        if self.run_start.is_none() {
            return;
        }
        let at = self.now();
        if !self.in_gate {
            self.settle(at);
        }
        self.resume = site;
        self.module = None;
        self.identity = if site.kind == "guest.execute" {
            Some(ExecutionIdentity {
                family: "guest.execute",
                symbol_id: None,
            })
        } else {
            None
        };
        if !self.in_gate {
            self.open(site, at);
        }
    }
}

/// Thread-bound RAII lifetime. The embedding executor owns the transaction ID.
pub struct Capture(PhantomData<Rc<()>>);
impl Capture {
    pub fn start(origin: Instant, symbols: Option<BreakdownSymbols>, fine: bool) -> Self {
        TRACE.with_borrow_mut(|active| {
            assert!(active.is_none(), "nested transaction breakdown");
            *active = Some(Trace {
                origin,
                symbols,
                fine,
                bound: false,
                slot_frames: None,
                modules: vec![],
                module: None,
                error: None,
                runs: vec![],
                backend: None,
                formal_loop: None,
                windows: vec![],
                run_start: None,
                resume: Site::default(),
                in_gate: false,
                saw_user: false,
                identity: None,
                last: 0,
            });
        });
        Self(PhantomData)
    }

    pub fn finish(self) -> Value {
        let t = TRACE
            .with_borrow_mut(|a| a.take())
            .expect("active transaction breakdown");
        let windows: Vec<_> = t.windows.into_iter().map(|w| {
            let costs: Vec<_> = w.costs.into_iter().map(|((family, symbol, module), ns)|
                json!({"family":family,"symbol":symbol,"module":module,"ns":ns})).collect();
            json!({"kind":w.site.kind,"frame":w.site.frame,"slot":w.site.slot,"view":w.site.view,
                "pc":w.site.pc,"operation":w.site.operation,"operation_name":w.site.operation.and_then(operation_name),"trap_cause":w.site.cause,
                "start_ns":w.start,"end_ns":w.end,"costs":costs})
        }).collect();
        json!({"backend":t.backend,"formal_loop":t.formal_loop,"runs_ns":t.runs,"windows":windows,"error":t.error,"symbols_bound":t.bound,
            "live_frame_binding":t.slot_frames.is_some()})
    }
}
impl Drop for Capture {
    fn drop(&mut self) {
        TRACE.with_borrow_mut(|a| *a = None);
    }
}

/// Per-VM immutable address classifier. The last identity is local to the
/// interpreter, so recurring instructions neither lock a recorder nor read a clock.
pub(crate) struct PcProbe {
    classifier: ExecutionClassifier,
    modules: Vec<ModuleRange>,
    previous: Cell<Option<(ExecutionIdentity, Option<u32>)>>,
}

#[derive(Clone, Copy)]
pub(crate) struct ModuleRange {
    pub start: u32,
    pub end: u32,
    pub id: u32,
    pub role: &'static str,
}

pub(crate) fn loaded_modules(modules: impl Iterator<Item = ModuleRange>) {
    TRACE.with_borrow_mut(|trace| {
        if let Some(t) = trace.as_mut().filter(|t| t.fine) {
            t.modules = modules.collect();
            t.modules.sort_by_key(|m| m.start);
        }
    });
}

pub(crate) fn bind(kernel: &[u8]) -> Option<PcProbe> {
    TRACE.with_borrow_mut(|t| {
        let t = t.as_mut()?;
        let image = t.symbols.as_ref()?;
        match image.bind(kernel) {
            Ok((classifier, slots)) => {
                t.bound = true;
                t.slot_frames = slots;
                t.fine.then(|| PcProbe {
                    classifier,
                    modules: t.modules.clone(),
                    previous: Cell::new(None),
                })
            }
            Err(err) => {
                t.error = Some(err);
                None
            }
        }
    })
}
impl PcProbe {
    pub(crate) fn observe(&self, pc: u32, mode: Option<&'static str>) {
        let module = self
            .modules
            .first()
            .filter(|m| pc >= m.start)
            .and_then(|_| {
                self.modules
                    .get(self.modules.partition_point(|m| m.end <= pc))
            })
            .filter(|m| (m.start..m.end).contains(&pc));
        let role = module.map(|m| m.role).or(mode);
        let module = module.map(|m| m.id);
        let identity = role.map_or_else(
            || self.classifier.identity(pc),
            |family| ExecutionIdentity {
                family,
                symbol_id: None,
            },
        );
        if self.previous.replace(Some((identity, module))) != Some((identity, module)) {
            TRACE.with_borrow_mut(|t| {
                if let Some(t) = t.as_mut().filter(|t| t.run_start.is_some() && !t.in_gate) {
                    let at = t.now();
                    t.settle(at);
                    // Observed symbol *entry*, not the duration of the function alone:
                    // descendants inherit the interval until the next lifecycle boundary.
                    let anchor = identity
                        .symbol_id
                        .and_then(|id| t.symbols.as_ref()?.registry().get(usize::from(id)))
                        .filter(|s| s.start == pc)
                        .and_then(|s| match s.symbol.as_str() {
                            "minikernel::execution_profile::bind_for_transaction"
                                if !t.saw_user =>
                            {
                                Some("kernel.profile")
                            }
                            "minikernel::boot::txplane::prepare_root_directories"
                                if !t.saw_user =>
                            {
                                Some("kernel.directory")
                            }
                            "minikernel::boot::txplane::enter_root" if !t.saw_user => {
                                Some("kernel.root_enter")
                            }
                            "minikernel::hcall::effect::stage_root_success" => {
                                Some("kernel.finalize")
                            }
                            "minikernel::hcall::effect::abort_failure" => Some("kernel.abort"),
                            _ => None,
                        });
                    if let Some(kind) = anchor
                        && kind != t.resume.kind
                    {
                        t.resume = Site {
                            kind,
                            pc: Some(pc),
                            ..t.resume
                        };
                        t.open(t.resume, at);
                    }
                    t.module = module;
                    t.identity = Some(identity);
                }
            });
        }
    }
}

pub struct Run(PhantomData<Rc<()>>);
pub fn run(backend: &'static str, formal_loop: &'static str) -> Run {
    TRACE.with_borrow_mut(|t| {
        if let Some(t) = t {
            let at = t.now();
            let site = Site {
                kind: "kernel.entry",
                ..Default::default()
            };
            t.run_start = Some(at);
            t.backend = Some(backend);
            t.formal_loop = Some(formal_loop);
            t.resume = site;
            t.identity = None;
            t.open(site, at);
        }
    });
    Run(PhantomData)
}
impl Drop for Run {
    fn drop(&mut self) {
        TRACE.with_borrow_mut(|t| {
            if let Some(t) = t
                && let Some(start) = t.run_start.take()
            {
                let at = t.now();
                t.settle(at);
                t.runs.push((start, at));
                if t.symbols.is_some() && !t.bound && t.error.is_none() {
                    t.error = Some("Kernel symbols were never bound to this VM".into());
                }
            }
        });
    }
}

pub(crate) struct Gate;
pub(crate) fn gate(kernel: bool, operation: u32) -> Gate {
    TRACE.with_borrow_mut(|t| {
        if let Some(t) = t.as_mut().filter(|t| t.run_start.is_some()) {
            let at = t.now();
            t.settle(at);
            t.in_gate = true;
            let kind = if kernel {
                "host.hcall"
            } else {
                "host.user_ecall"
            };
            t.open(
                Site {
                    kind,
                    operation: Some(operation),
                    ..t.resume
                },
                at,
            );
        }
    });
    Gate
}
impl Drop for Gate {
    fn drop(&mut self) {
        TRACE.with_borrow_mut(|t| {
            if let Some(t) = t.as_mut().filter(|t| t.in_gate) {
                let at = t.now();
                t.settle(at);
                t.in_gate = false;
                t.open(t.resume, at);
            }
        });
    }
}

fn operation_name(id: u32) -> Option<&'static str> {
    use txplane_abi::suite::stable_v1::{hcall::*, kcall::*};
    macro_rules! names { ($($name:ident),+ $(,)?) => { match id {
        $($name => Some(stringify!($name)),)+ _ => None,
    } }; }
    names!(
        KCALL_CALL,
        KCALL_RETURN,
        KCALL_PANIC,
        KCALL_EVENT,
        KCALL_OBJECT_CREATE,
        KCALL_OBJECT_DELETE,
        KCALL_OBJECT_TRANSFER,
        KCALL_OBJECT_LOOKUP,
        KCALL_GET,
        KCALL_PUT,
        KCALL_ALLOC,
        KCALL_SERVICE,
        HCALL_CONTEXT,
        HCALL_CONTEXT_GET_GAS_LEFT,
        HCALL_MEMORY_BATCH,
        HCALL_MEMORY_CREATE_VIEW,
        HCALL_MEMORY_DESTROY_VIEW,
        HCALL_STATE_IMPORT_TX,
        HCALL_EFFECT_STAGE,
        HCALL_EFFECT_OBSERVE,
        HCALL_EFFECT_ABORT,
        HCALL_COMPUTE_SHA256,
        HCALL_COMPUTE_BLAKE2S_256,
        HCALL_COMPUTE_BLS12381_G2_VERIFY,
        HCALL_COMPUTE_ED25519_VERIFY
    )
}

// Read while the actual Kernel view is active, before installing USER. Only a
// matching typed symbol from the bound Kernel may supply the array address.
pub(crate) fn frame_for_slot(state: &VMState, slot: u32) -> Option<u32> {
    TRACE.with_borrow(|t| {
        let base = t.as_ref()?.slot_frames?;
        let pid = txplane_abi::suite::stable_v1::slot::slot_allocator::slot_id_to_pid(slot);
        if pid as usize >= FRAME_HISTORY_SLOT_CAP {
            return None;
        }
        let frame = state.load_word(base.checked_add(pid * 4)?).ok()?;
        (frame < FRAME_HISTORY_CAPACITY as u32).then_some(frame)
    })
}

pub(crate) fn context(frame: Option<u32>, slot: u32, view: u32, pc: u32) {
    TRACE.with_borrow_mut(|t| {
        if let Some(t) = t.as_mut().filter(|t| t.run_start.is_some()) {
            t.saw_user = true;
            t.transition(Site {
                kind: "guest.execute",
                frame,
                view: Some(view),
                slot: Some(slot),
                pc: Some(pc),
                ..Default::default()
            });
        }
    });
}
pub(crate) fn trap(cause: u32, operation: Option<u32>, pc: u32) {
    TRACE.with_borrow_mut(|t| {
        if let Some(t) = t.as_mut().filter(|t| t.run_start.is_some()) {
            t.transition(Site {
                kind: "kernel.service",
                cause: Some(cause),
                operation,
                pc: Some(pc),
                ..t.resume
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reused_slot_and_failed_gate_preserve_frame_and_exact_wall_partition() {
        let capture = Capture::start(Instant::now(), None, true);
        {
            let _run = run("software-mmu", "reference-with-step-quiet");
            {
                let _call = gate(true, 0x8000_0001);
                context(Some(0), 0, 10, 0x104);
            }
            {
                let _call = gate(false, 1);
                trap(1, Some(1), 0x120);
            }
            {
                let _rejected = gate(true, 0x8000_0001);
            }
            for child in [1, 2] {
                {
                    let _call = gate(true, 0x8000_0001);
                    context(Some(child), 1, 30 + child, 0x104);
                }
                // This fault commits a trap without a preceding ECALL.
                trap(2, None, 0x130);
                {
                    let _call = gate(true, 0x8000_0001);
                    context(Some(0), 0, 10, 0x140);
                }
                {
                    let _call = gate(false, 1);
                    trap(1, Some(1), 0x144);
                }
            }
        }
        let report = capture.finish();
        let bounds = report["runs_ns"][0].as_array().unwrap();
        let mut cursor = bounds[0].as_u64().unwrap();
        let mut frames = Vec::new();
        for w in report["windows"].as_array().unwrap() {
            assert_eq!(w["start_ns"], cursor);
            let end = w["end_ns"].as_u64().unwrap();
            if !w["kind"].as_str().unwrap().starts_with("host.") {
                let fine: u64 = w["costs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| c["ns"].as_u64().unwrap())
                    .sum();
                assert_eq!(fine, end - cursor);
            }
            if w["kind"] == "guest.execute" {
                frames.push(w["frame"].as_u64().unwrap());
            }
            cursor = end;
        }
        assert_eq!(bounds[1], cursor);
        assert_eq!(frames, [0, 1, 0, 2, 0]);
    }

    #[test]
    fn live_bindings_use_kernel_pid_indices_and_unbound_is_unknown() {
        let _capture = Capture::start(Instant::now(), None, false);
        let mut state = VMState::new(4096);
        TRACE.with_borrow_mut(|t| t.as_mut().unwrap().slot_frames = Some(128));
        for (i, frame) in [u32::MAX, 0, 8, u32::MAX].into_iter().enumerate() {
            state.store_word(128 + i as u32 * 4, frame).unwrap();
        }
        assert_eq!(frame_for_slot(&state, 0), Some(0));
        assert_eq!(frame_for_slot(&state, 1), Some(8));
        assert_eq!(frame_for_slot(&state, 2), None);
        assert_eq!(frame_for_slot(&state, u32::MAX), None);
    }
}
