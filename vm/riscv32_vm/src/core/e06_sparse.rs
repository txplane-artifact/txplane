//! Sparse clocks for the E06 replay binary. All ordinary instruction bodies and
//! architectural data are unchanged. Only a matching control edge reads a clock.
use super::module_runtime::{
    RuntimeModule, MODULE_IMAGE_POOL_ADDRESS as POOL,
    MODULE_IMAGE_POOL_SIZE as SIZE,
};
use super::{host_kernel_content::PreparedHostKernelContent, vm_state::VMState};
use serde_json::Value;
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet},
    error::Error,
    time::Instant,
};
use txplane_abi::suite::stable_v1::{
    frame_history::{FRAME_HISTORY_CAPACITY, FRAME_HISTORY_SLOT_CAP},
    slot::slot_allocator::slot_id_to_pid,
};

#[derive(Default, serde::Serialize)]
pub struct Trace {
    bound: bool,
    truncated: bool,
    // None for the historical/narrow probe, false when no runtime was published.
    #[serde(skip_serializing_if = "Option::is_none")]
    module_directory: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scoped_calls: Option<bool>,
    // [time since transaction start, kind, source, target, return address, detail]
    events: Vec<[u64; 6]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_calls: Option<Vec<HostCall>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_calls: Option<bool>,
}

#[derive(serde::Serialize)]
struct HostCall {
    function: &'static str,
    file: &'static str,
    line: u32,
    argument: u32,
    bytes: u32,
    revision: u64,
    start_ns: u64,
    end_ns: u64,
    operations: Option<u32>,
}

/// Only enabled in a separate replay. The same origin timestamps the RV32 edges.
pub(crate) struct HostSpan(Option<HostCall>);

#[track_caller]
pub(crate) fn host_span(
    function: &'static str,
    argument: u32,
    bytes: u32,
    revision: u64,
) -> HostSpan {
    let at = std::panic::Location::caller();
    HostSpan(PROBE.with_borrow(|p| {
        p.trace.host_calls.as_ref()?;
        Some(HostCall {
            function,
            file: at.file(),
            line: at.line(),
            argument,
            bytes,
            revision,
            start_ns: p.origin?.elapsed().as_nanos() as u64,
            end_ns: 0,
            operations: None,
        })
    }))
}

impl HostSpan {
    pub(crate) fn completed(&mut self, operations: u32) {
        if let Some(call) = &mut self.0 {
            call.operations = Some(operations);
        }
    }
}

impl Drop for HostSpan {
    fn drop(&mut self) {
        if let Some(mut call) = self.0.take() {
            PROBE.with_borrow_mut(|p| {
                call.end_ns = p.origin.expect("active host span").elapsed().as_nanos() as u64;
                let calls = p.trace.host_calls.as_mut().expect("active host span");
                if calls.len() < 32768 {
                    calls.push(call);
                } else {
                    p.trace.truncated = true;
                }
            });
        }
    }
}
#[derive(Default)]
struct Probe {
    hash: Vec<u8>,
    slots: Option<u32>,
    entries: HashSet<u32>,
    // Common helpers such as memcpy can be reached from the entire Kernel.
    // Only a verified call instruction in a selected caller starts their clock.
    scoped_sites: HashMap<u32, HashSet<u32>>,
    has_callsite_map: bool,
    returns: HashSet<u32>,
    disabled: bool,
    running: bool,
    origin: Option<Instant>,
    trace: Trace,
    track_modules: bool,
    track_host: bool,
    track_user_calls: bool,
    modules: Vec<Module>,
}
struct Module {
    start: u32,
    end: u32,
    kind: u32,
    id: u32,
    exports: Vec<u32>,
}
thread_local! {
    static PROBE: RefCell<Probe> = RefCell::new(Probe::default());
    static MARKS: [Cell<u64>;1024] = const { [const {Cell::new(0)};1024] };
    static CUT: Cell<u32> = const { Cell::new(0) };
    static HAS_MODULES: Cell<bool> = const { Cell::new(false) };
    static RECORD_USER_JUMPS: Cell<bool> = const { Cell::new(false) };
}
fn location(pc: u32) -> (usize, u64) {
    (((pc >> 8) & 1023) as usize, 1 << ((pc >> 2) & 63))
}
fn mark(pc: u32) {
    let (i, b) = location(pc);
    MARKS.with(|m| m[i].set(m[i].get() | b));
}
pub fn configure() -> Result<(), Box<dyn Error>> {
    let map: Value = serde_json::from_slice(&std::fs::read(std::env::var("TXPLANE_E06_MAP")?)?)?;
    let group = std::env::var("TXPLANE_E06_GROUP").unwrap_or_else(|_| "all".into());
    let hex = map["kernel_sha256"].as_str().ok_or("missing kernel hash")?;
    if hex.len() != 64 || !hex.is_ascii() {
        return Err("bad kernel hash".into());
    }
    let mut p = Probe {
        hash: (0..64)
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
            .collect::<Result<_, _>>()?,
        slots: map["slots"].as_u64().map(|n| n as u32),
        disabled: group == "off",
        track_modules: map["module_boundaries"].as_bool() == Some(true) && group == "all",
        track_host: group == "all" && std::env::var("TXPLANE_E06_HOST_SPANS").as_deref() == Ok("1"),
        track_user_calls: group == "all" && map["record_user_calls"].as_bool() == Some(true),
        has_callsite_map: map.get("boundary_calls").is_some() && group == "all",
        ..Probe::default()
    };
    MARKS.with(|m| m.iter().for_each(|v| v.set(0)));
    CUT.set(0);
    let mut known = matches!(group.as_str(), "off" | "parent" | "all");
    for row in map["points"].as_array().ok_or("missing E06 points")? {
        if group == "all" || row["group"] == group {
            known = true;
            let pc = u32::try_from(row["pc"].as_u64().ok_or("bad E06 PC")?)?;
            p.entries.insert(pc);
            mark(pc);
            if let Some(sites) = row.get("call_sites") {
                let sites = sites
                    .as_array()
                    .ok_or("bad E06 call sites")?
                    .iter()
                    .map(|s| {
                        u32::try_from(s.as_u64().ok_or("bad E06 call PC")?)
                            .map_err(|_| "bad E06 call PC")
                    })
                    .collect::<Result<HashSet<_>, _>>()?;
                p.scoped_sites.insert(pc, sites);
            }
            if row["kind"] == "cut" {
                CUT.set(pc);
            }
        }
    }
    if !known {
        return Err(format!("unknown E06 phase group {group}").into());
    }
    PROBE.with_borrow_mut(|s| *s = p);
    Ok(())
}
pub fn begin() {
    HAS_MODULES.set(false);
    PROBE.with_borrow_mut(|p| {
        p.origin = Some(Instant::now());
        p.running = false;
        p.modules.clear();
        p.trace = Trace {
            events: Vec::with_capacity(if p.disabled { 0 } else { 512 }),
            module_directory: p.track_modules.then_some(false),
            scoped_calls: p.has_callsite_map.then_some(true),
            host_calls: p.track_host.then(Vec::new),
            user_calls: p.track_user_calls.then_some(true),
            ..Trace::default()
        };
    });
}
pub(super) fn loaded_modules(modules: &[RuntimeModule]) {
    PROBE.with_borrow_mut(|p| {
        if !p.track_modules || p.origin.is_none() {
            return;
        }
        p.modules = modules
            .iter()
            .map(|m| {
                let start = POOL + m.image_offset;
                let mut exports = m.exported_entries.to_vec();
                exports.push(m.entry_offset);
                Module {
                    start,
                    end: start + m.image.len() as u32,
                    kind: m.module_kind,
                    id: m.module_id,
                    exports,
                }
            })
            .collect();
        HAS_MODULES.set(!p.modules.is_empty());
        p.trace.module_directory = Some(true);
    });
}

// Module images occupy disjoint pages. Intra-page edges cannot change owner.
// Only a real crossing takes a timestamp, including departures to Kernel helpers.
#[inline(always)]
fn module_edge(source: u32, target: u32) {
    if (source ^ target) >> 12 != 0
        && (source.wrapping_sub(POOL) < SIZE || target.wrapping_sub(POOL) < SIZE)
        && HAS_MODULES.get()
    {
        PROBE.with_borrow_mut(|p| {
            if !p.running || !p.trace.bound {
                return;
            }
            let owner = |pc| p.modules.iter().find(|m| m.start <= pc && pc < m.end);
            let from = owner(source);
            let to = owner(target);
            if from.map(|m| m.start) != to.map(|m| m.start) {
                let (kind, id, exported) = to.map_or((0, 0, false), |m| {
                    (m.kind, m.id, m.exports.contains(&(target - m.start)))
                });
                p.push(7, kind, id, u32::from(exported), target);
            }
        });
    }
}
pub fn finish() -> Trace {
    PROBE.with_borrow_mut(|p| {
        p.origin = None;
        p.running = false;
        std::mem::take(&mut p.trace)
    })
}
pub fn bind(kernel: &PreparedHostKernelContent) {
    PROBE.with_borrow_mut(|p| p.trace.bound = p.hash.as_slice() == kernel.digest());
}
impl Probe {
    fn push(&mut self, k: u64, a: u32, b: u32, c: u32, d: u32) {
        if self.trace.events.len() >= 262144 {
            self.trace.truncated = true;
            return;
        }
        if let Some(origin) = self.origin {
            self.trace.events.push([
                origin.elapsed().as_nanos() as u64,
                k,
                a.into(),
                b.into(),
                c.into(),
                d.into(),
            ]);
        }
    }
}
pub fn loop_begin() {
    RECORD_USER_JUMPS.set(false);
    PROBE.with_borrow_mut(|p| {
        p.running = p.origin.is_some() && !p.disabled;
        if p.running {
            p.push(0, 0, 0, 0, 0)
        }
    })
}
pub fn loop_end() {
    RECORD_USER_JUMPS.set(false);
    PROBE.with_borrow_mut(|p| {
        if p.running {
            p.push(1, 0, 0, 0, 0)
        }
        p.running = false;
    })
}
pub fn gate(enter: bool, user: bool, id: u32) {
    PROBE.with_borrow_mut(|p| {
        if p.running {
            RECORD_USER_JUMPS.set(!enter && user && p.track_user_calls);
            p.push(if enter { 2 } else { 3 }, user as u32, id, 0, 0)
        }
    })
}
pub fn trap(cause: u32, id: u32) {
    PROBE.with_borrow_mut(|p| {
        if p.running {
            p.push(4, cause, id, 0, 0)
        }
    })
}
pub fn frame(state: &VMState, slot: u32) -> Option<u32> {
    PROBE.with_borrow(|p| {
        if !p.running || !p.trace.bound {
            return None;
        }
        let pid = slot_id_to_pid(slot);
        if pid as usize >= FRAME_HISTORY_SLOT_CAP {
            return None;
        }
        let id = state.load_word(p.slots?.checked_add(pid * 4)?).ok()?;
        (id < FRAME_HISTORY_CAPACITY as u32).then_some(id)
    })
}
pub fn context(frame: Option<u32>, slot: u32, view: u32) {
    PROBE.with_borrow_mut(|p| {
        if p.running {
            p.push(5, frame.unwrap_or(u32::MAX), slot, view, 0)
        }
    })
}
#[inline(always)]
pub(crate) fn branch(source: u32, target: u32) {
    module_edge(source, target);
    if target != 0 && CUT.get() == target {
        observe(0, target, 0, 0);
    }
}
#[inline(always)]
pub(crate) fn jump(source: u32, target: u32, ra: u32, rd: u32) {
    if RECORD_USER_JUMPS.get() {
        PROBE.with_borrow_mut(|p| p.push(8, source, target, ra, rd));
    }
    module_edge(source, target);
    let (i, b) = location(target);
    if MARKS.with(|m| m[i].get() & b) != 0 {
        observe(source, target, ra, rd);
    }
}
#[cold]
fn observe(source: u32, target: u32, ra: u32, rd: u32) {
    PROBE.with_borrow_mut(|p| {
        if !p.running || !p.trace.bound {
            return;
        }
        if p.entries.contains(&target)
            && p.scoped_sites
                .get(&target)
                .is_none_or(|sites| rd == 1 && sites.contains(&source))
        {
            if ra != 0 && p.returns.insert(ra) {
                mark(ra);
            }
        } else if !p.returns.contains(&target) {
            return;
        }
        p.push(6, source, target, ra, rd);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_helper_records_only_selected_calls_and_their_returns() {
        PROBE.with_borrow_mut(|p| {
            *p = Probe {
                running: true,
                origin: Some(Instant::now()),
                trace: Trace {
                    bound: true,
                    ..Trace::default()
                },
                entries: HashSet::from([200]),
                scoped_sites: HashMap::from([(200, HashSet::from([100]))]),
                ..Probe::default()
            };
        });
        observe(40, 200, 44, 1);
        observe(100, 200, 104, 0);
        observe(204, 44, 44, 0);
        observe(100, 200, 104, 1);
        observe(204, 104, 104, 0);
        let trace = finish();
        assert_eq!(trace.events.len(), 2);
        assert_eq!(trace.events[0][1..], [6, 100, 200, 104, 1]);
        assert_eq!(trace.events[1][1..], [6, 204, 104, 104, 0]);
    }
}
