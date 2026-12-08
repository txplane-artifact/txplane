//! Explicit shadow diagnostics. Neither index is used to restore or authorize.
use super::memory_view::{GlobalBinding, ResidentRestorePage};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    hint::black_box,
    sync::Arc,
    time::Instant,
};

#[derive(Default)]
struct Active {
    timing: bool,
    context: &'static str,
    totals: BTreeMap<String, u64>,
    events: Vec<Event>,
}
thread_local! { static ACTIVE: RefCell<Option<Active>> = const { RefCell::new(None) }; }
pub(crate) fn count(name: &str, n: u64) {
    ACTIVE.with_borrow_mut(|a| {
        if let Some(a) = a {
            *a.totals.entry(name.into()).or_default() += n;
        }
    });
}
fn enabled() -> bool {
    ACTIVE.with_borrow(|a| a.is_some())
}
fn timing() -> bool {
    ACTIVE.with_borrow(|a| a.as_ref().is_some_and(|a| a.timing))
}
fn start_clock() -> Option<Instant> {
    timing().then(Instant::now)
}
fn stop_clock(start: Option<Instant>) -> (u64, u64) {
    if let Some(start) = start {
        let ns = start.elapsed().as_nanos() as u64;
        let empty = Instant::now();
        black_box(());
        (ns, empty.elapsed().as_nanos() as u64)
    } else {
        (0, 0)
    }
}
fn record_clock(name: &str, ns: u64, clock: u64) {
    count(&format!("{name}_calls"), 1);
    count(&format!("{name}_ns"), ns);
    count(&format!("{name}_clock_ns"), clock);
}
fn measure<T>(name: &str, f: impl FnOnce() -> T) -> T {
    let start = start_clock();
    let value = black_box(f());
    let (ns, clock) = stop_clock(start);
    record_clock(name, ns, clock);
    value
}

pub struct Session;
impl Session {
    pub fn start() -> Self {
        let mode = std::env::var("RESTORE_LOOKUP_DIAGNOSTIC_MODE")
            .expect("explicit diagnostic counts/timing mode required");
        assert!(matches!(mode.as_str(), "counts" | "timing"));
        Self::with_timing(mode == "timing")
    }
    fn with_timing(timing: bool) -> Self {
        ACTIVE.with_borrow_mut(|a| {
            assert!(a.is_none());
            *a = Some(Active {
                timing,
                context: "other",
                ..Active::default()
            });
        });
        Self
    }
    pub fn finish(self) -> Value {
        let a = ACTIVE.with_borrow_mut(|a| a.take().unwrap());
        json!({"schema":"txplane.restore-lookup-diagnostics.v1", "timing":a.timing,
            "authorization":"original checks, original linear scan and original publication; shadow results never used",
            "totals":a.totals, "events":a.events.iter().map(Event::value).collect::<Vec<_>>(), "event_limit":4096,
            "memory":"8 bytes/unique backend-to-VA entry is payload only, not node/Arc/allocator overhead or RSS"})
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        ACTIVE.with_borrow_mut(|a| *a = None);
    }
}

pub(crate) struct CloneScope(&'static str);
impl CloneScope {
    pub(crate) fn enter(context: &'static str) -> Self {
        Self(ACTIVE.with_borrow_mut(|a| {
            a.as_mut()
                .map(|a| std::mem::replace(&mut a.context, context))
                .unwrap_or("other")
        }))
    }
}
impl Drop for CloneScope {
    fn drop(&mut self) {
        ACTIVE.with_borrow_mut(|a| {
            if let Some(a) = a {
                a.context = self.0;
            }
        });
    }
}

fn reverse(bindings: &BTreeMap<u32, GlobalBinding>) -> BTreeMap<u32, u32> {
    let mut index = BTreeMap::new();
    for (va, binding) in bindings {
        index.entry(binding.backend_page).or_insert(*va);
    }
    index
}
fn lookup(index: &BTreeMap<u32, u32>, dirty: &[BTreeSet<u32>]) -> Option<Vec<ResidentRestorePage>> {
    let mut pages = Vec::new();
    for (member, set) in dirty.iter().enumerate() {
        for backend in set {
            pages.push(ResidentRestorePage {
                backend_page: *backend,
                virtual_address: index.get(backend)? * 4096,
                member_index: member as u32,
            });
        }
    }
    Some(pages)
}

/// Only a diagnostic field. Arc sharing and owned copying are measured separately.
#[derive(Debug)]
pub(crate) struct Index(Option<Arc<BTreeMap<u32, u32>>>);
impl Index {
    pub(crate) fn refresh(&mut self, bindings: &BTreeMap<u32, GlobalBinding>) {
        let next = Self::build(bindings, "retire");
        let unchanged = measure("index_retire_compare", || self.0 == next.0);
        count(
            if unchanged {
                "index_retire_unchanged"
            } else {
                "index_retire_changed"
            },
            1,
        );
        *self = next;
    }
    pub(crate) fn build(bindings: &BTreeMap<u32, GlobalBinding>, stage: &str) -> Self {
        let map = measure(&format!("index_{stage}_build"), || reverse(bindings));
        count(
            &format!("index_{stage}_input_entries"),
            bindings.len() as u64,
        );
        count(&format!("index_{stage}_entries"), map.len() as u64);
        count(
            &format!("index_{stage}_payload_bytes"),
            map.len() as u64 * 8,
        );
        count("alias_entries", (bindings.len() - map.len()) as u64);
        Self(Some(Arc::new(map)))
    }
}
impl Clone for Index {
    fn clone(&self) -> Self {
        let map = self.0.as_ref().unwrap();
        if !enabled() {
            return Self(Some(Arc::clone(map)));
        }
        let context = ACTIVE.with_borrow(|a| a.as_ref().unwrap().context);
        count(&format!("{context}_clone_entries"), map.len() as u64);
        let copied = measure(&format!("{context}_owned_clone"), || map.as_ref().clone());
        measure(&format!("{context}_owned_drop"), || drop(copied));
        let shared = measure(&format!("{context}_arc_clone"), || Arc::clone(map));
        Self(Some(shared))
    }
}
impl Drop for Index {
    fn drop(&mut self) {
        if let Some(map) = self.0.take() {
            measure("index_release", || drop(map));
        }
    }
}

#[derive(Default)]
struct Event {
    owner: u32,
    guards_passed: bool,
    success: bool,
    dirty: u64,
    mappings: u64,
    scans: u64,
    scan_ns: u64,
    scan_clock_ns: u64,
    shadow_checked: bool,
    temp_agrees: bool,
    persistent_agrees: bool,
}
impl Event {
    fn value(&self) -> Value {
        json!({"owner":self.owner,"guards_passed":self.guards_passed,"success":self.success,
            "dirty":self.dirty,"mappings":self.mappings,"scans":self.scans,"scan_ns":self.scan_ns,
            "scan_clock_ns":self.scan_clock_ns,"shadow_checked":self.shadow_checked,
            "temp_agrees":self.temp_agrees,"persistent_agrees":self.persistent_agrees})
    }
}
pub(crate) struct Attempt {
    event: Option<Event>,
    scan_start: Option<Instant>,
    scanning: bool,
}
impl Attempt {
    pub(crate) fn start(owner: u32) -> Self {
        Self {
            event: enabled().then_some(Event {
                owner,
                ..Event::default()
            }),
            scan_start: None,
            scanning: false,
        }
    }
    pub(crate) fn guards_passed(&mut self, d: usize, p: usize) {
        if let Some(e) = &mut self.event {
            e.guards_passed = true;
            e.dirty = d as u64;
            e.mappings = p as u64;
        }
    }
    pub(crate) fn start_scan(&mut self) {
        self.scanning = true;
        self.scan_start = start_clock();
    }
    pub(crate) fn step(&mut self) {
        if let Some(e) = &mut self.event {
            e.scans += 1;
        }
    }
    fn stop_scan(&mut self) {
        if self.scanning {
            self.scanning = false;
            let (ns, clock) = stop_clock(self.scan_start.take());
            if let Some(e) = &mut self.event {
                e.scan_ns = ns;
                e.scan_clock_ns = clock;
            }
            record_clock("scan", ns, clock);
        }
    }
    pub(crate) fn shadow(
        &mut self,
        bindings: &BTreeMap<u32, GlobalBinding>,
        dirty: &[BTreeSet<u32>],
        original: &[ResidentRestorePage],
        index: &Index,
    ) {
        self.stop_scan();
        if self.event.is_none() {
            return;
        }
        if dirty.iter().all(BTreeSet::is_empty) {
            count("empty_restore", 1);
            let agrees = original.is_empty();
            let e = self.event.as_mut().unwrap();
            e.shadow_checked = true;
            e.temp_agrees = agrees;
            e.persistent_agrees = agrees;
            count("shadow_mismatch", u64::from(!agrees));
            return;
        }
        let temp = measure("temp_build", || reverse(bindings));
        let local = measure("temp_lookup", || lookup(&temp, dirty));
        let persistent = measure("persistent_lookup", || {
            lookup(index.0.as_ref().unwrap(), dirty)
        });
        measure("temp_drop", || drop(temp));
        let e = self.event.as_mut().unwrap();
        e.shadow_checked = true;
        e.temp_agrees = local.as_deref() == Some(original);
        e.persistent_agrees = persistent.as_deref() == Some(original);
        count(
            "shadow_mismatch",
            u64::from(!e.temp_agrees || !e.persistent_agrees),
        );
        // Result Vec drops are observer costs, shared by both lookup candidates;
        // the original result Vec remains untouched and used by the VM.
    }
    pub(crate) fn success(&mut self) {
        if let Some(e) = &mut self.event {
            e.success = true;
        }
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        self.stop_scan();
        if let Some(e) = self.event.take() {
            count("attempts", 1);
            count("successes", u64::from(e.success));
            count("rejects", u64::from(!e.success));
            count("guards_passed", u64::from(e.guards_passed));
            count("dirty_pages", e.dirty);
            count("mapping_entries", e.mappings);
            count("scan_entries", e.scans);
            ACTIVE.with_borrow_mut(|a| {
                if let Some(a) = a {
                    assert!(a.events.len() < 4096, "restore diagnostic event overflow");
                    a.events.push(e);
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn binding(backend_page: u32) -> GlobalBinding {
        GlobalBinding {
            span: 1,
            span_page: 0,
            backend_page,
            perm: 5,
            private_owner: None,
            kernel_page: None,
        }
    }
    #[test]
    fn alias_member_order_and_missing_page_match_linear_semantics() {
        let bindings = BTreeMap::from([(5, binding(9)), (3, binding(9)), (4, binding(7))]);
        let map = reverse(&bindings);
        let dirty = vec![BTreeSet::from([7, 9]), BTreeSet::from([9])];
        let got = lookup(&map, &dirty).unwrap();
        assert_eq!(
            got.iter()
                .map(|p| (p.backend_page, p.virtual_address, p.member_index))
                .collect::<Vec<_>>(),
            vec![(7, 4 * 4096, 0), (9, 3 * 4096, 0), (9, 3 * 4096, 1)]
        );
        assert!(lookup(&map, &[BTreeSet::from([99])]).is_none());
    }
    #[test]
    fn empty_dirty_restore_checks_empty_output_without_building_temp_table() {
        let session = Session::with_timing(false);
        let bindings = BTreeMap::from([(3, binding(9))]);
        let index = Index::build(&bindings, "cold");
        {
            let mut a = Attempt::start(0);
            a.guards_passed(0, 1);
            a.start_scan();
            a.shadow(&bindings, &[BTreeSet::new()], &[], &index);
            a.success();
        }
        drop(index);
        let report = session.finish();
        assert_eq!(report["totals"]["empty_restore"], 1);
        assert_eq!(report["totals"]["successes"], 1);
        assert_eq!(report["totals"]["scan_entries"], 0);
        assert!(report["totals"].get("temp_build_calls").is_none());
        assert_eq!(report["events"][0]["shadow_checked"], true);
        assert_eq!(report["totals"]["shadow_mismatch"], 0);
    }
    #[test]
    fn clone_context_failures_and_count_mode_read_no_clocks() {
        let session = Session::with_timing(false);
        let bindings = BTreeMap::from([(3, binding(9))]);
        let index = Index::build(&bindings, "cold");
        let mut refreshed = index.clone();
        refreshed.refresh(&bindings);
        assert_eq!(
            ACTIVE.with_borrow(|a| a.as_ref().unwrap().totals["index_retire_unchanged"]),
            1
        );
        refreshed.refresh(&BTreeMap::from([(4, binding(9))]));
        assert_eq!(
            ACTIVE.with_borrow(|a| a.as_ref().unwrap().totals["index_retire_changed"]),
            1
        );
        drop(refreshed);
        {
            let _scope = CloneScope::enter("txn");
            drop(index.clone());
        }
        {
            let mut a = Attempt::start(0);
            a.guards_passed(1, 1);
            a.start_scan();
            a.step();
        }
        drop(index);
        let report = session.finish();
        assert_eq!(report["totals"]["attempts"], 1);
        assert_eq!(report["totals"]["rejects"], 1);
        assert_eq!(report["totals"]["txn_clone_entries"], 1);
        for (k, v) in report["totals"].as_object().unwrap() {
            if k.ends_with("_ns") {
                assert_eq!(v, 0);
            }
        }
    }
}
