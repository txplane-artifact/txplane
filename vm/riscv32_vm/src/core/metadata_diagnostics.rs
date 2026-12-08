//! Explicit M1/M2/M3 observers; original data and algorithms remain authoritative.
use serde_json::{Value, json};
use std::{
    cell::RefCell, collections::BTreeMap, hint::black_box, ops::Deref, sync::Arc, time::Instant,
};
#[derive(Default)]
struct Active {
    timing: bool,
    clone_shadows: bool,
    next_span: u64,
    spans: Vec<u64>,
    scope: &'static str,
    totals: BTreeMap<String, u64>,
    events: Vec<Value>,
}
thread_local! { static ACTIVE: RefCell<Option<Active>> = const {RefCell::new(None)}; }
pub(crate) fn enabled() -> bool {
    ACTIVE.with_borrow(|a| a.is_some())
}
pub(crate) fn in_scope(scope: &str) -> bool {
    ACTIVE.with_borrow(|a| a.as_ref().is_some_and(|a| a.scope == scope))
}
pub(crate) fn count(key: &str, n: u64) {
    ACTIVE.with_borrow_mut(|a| {
        if let Some(a) = a {
            *a.totals.entry(key.into()).or_default() += n;
        }
    });
}
pub(crate) fn measure<T>(label: &str, items: usize, bytes: usize, f: impl FnOnce() -> T) -> T {
    let mode = ACTIVE.with_borrow(|a| a.as_ref().map(|a| a.timing));
    let Some(timing) = mode else { return f() };
    let clock = timing.then(Instant::now);
    let value = black_box(f());
    let (ns, empty) = if let Some(clock) = clock {
        let ns = clock.elapsed().as_nanos() as u64;
        let e = Instant::now();
        black_box(());
        (ns, e.elapsed().as_nanos() as u64)
    } else {
        (0, 0)
    };
    ACTIVE.with_borrow_mut(|a| {
        let a = a.as_mut().unwrap();
        let parent = a.spans.last().copied();
        assert!(a.events.len() < 65536, "metadata diagnostic event limit");
        for (suffix, n) in [
            ("calls", 1),
            ("items", items as u64),
            ("bytes", bytes as u64),
            ("ns", ns),
            ("clock_ns", empty),
        ] {
            *a.totals.entry(format!("{label}_{suffix}")).or_default() += n;
        }
        a.events
            .push(json!({"label":label,"items":items,"bytes":bytes,"ns":ns,"clock_ns":empty,"parent_span_id":parent,"owner":owner(),"kind":"operation"}));
    });
    value
}
pub struct Session;
impl Session {
    pub fn start() -> Self {
        let mode = std::env::var("G5_METADATA_DIAGNOSTIC_MODE")
            .expect("explicit metadata counts/timing mode");
        assert!(matches!(mode.as_str(), "counts" | "timing"));
        let shadows = std::env::var("G5_METADATA_CLONE_SHADOWS").unwrap_or_else(|_| "1".into());
        assert!(matches!(shadows.as_str(), "0" | "1"));
        let session = Self::mode(mode == "timing");
        ACTIVE.with_borrow_mut(|a| a.as_mut().unwrap().clone_shadows = shadows == "1");
        session
    }
    fn mode(timing: bool) -> Self {
        ACTIVE.with_borrow_mut(|a| {
            assert!(a.is_none());
            *a = Some(Active {
                timing,
                clone_shadows: true,
                scope: "none",
                ..Active::default()
            });
        });
        Self
    }
    #[cfg(test)]
    pub(crate) fn counts() -> Self {
        Self::mode(false)
    }
    pub fn finish(self) -> Value {
        let a = ACTIVE.with_borrow_mut(|a| a.take().unwrap());
        assert!(a.spans.is_empty(), "unfinished metadata phase");
        json!({"schema":"txplane.g5-metadata-diagnostics.v1","timing":a.timing,"clone_shadows":a.clone_shadows,"totals":a.totals,"events":a.events,"event_limit":65536,"authority":"original clones, owner scans, bitmap copies and publication; shadows never published"})
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        ACTIVE.with_borrow_mut(|a| *a = None);
    }
}
pub(crate) struct Scope(&'static str);
impl Scope {
    pub(crate) fn enter(scope: &'static str) -> Self {
        Self(ACTIVE.with_borrow_mut(|a| {
            a.as_mut()
                .map(|a| std::mem::replace(&mut a.scope, scope))
                .unwrap_or("none")
        }))
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        ACTIVE.with_borrow_mut(|a| {
            if let Some(a) = a {
                a.scope = self.0;
            }
        });
    }
}
/// Phase ownership comes from the independent execution tree, never a request flag.
fn owner() -> &'static str {
    #[cfg(feature = "mmu-flow-profile")]
    {
        use super::mmu_flow_profile::{is_active, Phase};
        if is_active(Phase::SoftwareLoop) { return "runtime"; }
        if is_active(Phase::FactoryBootstrapInitialStaging) { return "initial_staging"; }
    }
    "other"
}

/// Inclusive diagnostic phases. Parent IDs permit exclusive accounting; these
/// clocks and the extra field observers never compile into the product build.
pub(crate) struct PhaseSpan {
    id: Option<u64>,
    label: String,
    owner: &'static str,
    clock: Option<Instant>,
}
impl PhaseSpan {
    pub(crate) fn enter(name: &'static str) -> Self {
        let identity = ACTIVE.with_borrow_mut(|a| a.as_mut().map(|a| {
            a.next_span += 1;
            a.spans.push(a.next_span);
            (a.next_span, a.timing)
        }));
        let owner = owner();
        Self {
            id: identity.map(|(id, _)| id),
            label: format!("txn.{owner}.{name}"),
            owner,
            clock: identity.and_then(|(_, timing)| timing.then(Instant::now)),
        }
    }
}
impl Drop for PhaseSpan {
    fn drop(&mut self) {
        let Some(id) = self.id else { return };
        let (ns, clock_ns) = self.clock.map_or((0, 0), |clock| {
            let ns = clock.elapsed().as_nanos() as u64;
            let empty = Instant::now();
            black_box(());
            (ns, empty.elapsed().as_nanos() as u64)
        });
        ACTIVE.with_borrow_mut(|a| {
            let Some(a) = a.as_mut() else { return };
            assert_eq!(a.spans.pop(), Some(id), "non-nested metadata phases");
            assert!(a.events.len() < 65536, "metadata diagnostic event limit");
            for (suffix, n) in [("calls", 1), ("items", 0), ("bytes", 0), ("ns", ns), ("clock_ns", clock_ns)] {
                *a.totals.entry(format!("{}_{}", self.label, suffix)).or_default() += n;
            }
            a.events.push(json!({"label":self.label,"items":0,"bytes":0,"ns":ns,"clock_ns":clock_ns,
                "kind":"phase","span_id":id,"parent_span_id":a.spans.last().copied(),"owner":self.owner}));
        });
    }
}

pub(crate) fn clone_field<T: Clone>(name: &str, value: &T, n: usize, share_candidate: bool) -> T {
    if !in_scope("txn_clone") {
        return value.clone();
    }
    let original = measure(&format!("m1.clone.{name}"), n, 0, || value.clone());
    if share_candidate && ACTIVE.with_borrow(|a| a.as_ref().is_some_and(|a| a.clone_shadows)) {
        let arc = measure(&format!("m1.arc_build.{name}"), n, 0, || {
            Arc::new(value.clone())
        });
        let next = measure(&format!("m1.arc_clone.{name}"), n, 0, || {
            Arc::clone(black_box(&arc))
        });
        assert!(Arc::ptr_eq(&arc, &next));
        count("m1_arc_identity_checks", 1);
        measure(&format!("m1.arc_release.{name}"), n, 0, || drop(next));
        measure(&format!("m1.arc_final_drop.{name}"), n, 0, || drop(arc));
    }
    original
}
pub(crate) fn drop_field<T: Default>(name: &str, value: &mut T, n: usize) {
    if !enabled() {
        return;
    }
    let old = measure(&format!("observer.drop_replacement.{name}"), n, 0, || {
        std::mem::take(value)
    });
    measure(&format!("m1.drop.{name}"), n, 0, || drop(old));
}
pub(crate) struct Observed<T> {
    value: Option<T>,
    name: &'static str,
    n: usize,
}
impl<T> Deref for Observed<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.value.as_ref().unwrap()
    }
}
impl<T> Drop for Observed<T> {
    fn drop(&mut self) {
        if let Some(value) = self.value.take() {
            measure(&format!("m1.restore_drop.{}", self.name), self.n, 0, || {
                drop(value)
            });
        }
    }
}
pub(crate) fn observed_clone<T: Clone>(name: &'static str, value: &T, n: usize) -> Observed<T> {
    Observed {
        value: Some(measure(&format!("m1.restore_clone.{name}"), n, 0, || {
            value.clone()
        })),
        name,
        n,
    }
}
pub(crate) fn bitmap_clone(label: &str, words: &Vec<u64>) -> Vec<u64> {
    let value = measure(
        &format!("m3.clone.{label}"),
        words.len(),
        words.len() * 8,
        || words.clone(),
    );
    if label == "publish" && enabled() {
        let mut shadow = measure(
            "observer.bitmap_shadow_clone",
            value.len(),
            value.len() * 8,
            || value.clone(),
        );
        let moved = measure("m3.move_shadow", value.len(), 0, || {
            std::mem::take(black_box(&mut shadow))
        });
        assert!(shadow.is_empty());
        assert_eq!(moved, value);
        count("m3_move_identity_checks", 1);
        measure(
            "observer.bitmap_shadow_drop",
            moved.len(),
            moved.len() * 8,
            || drop(moved),
        );
    }
    value
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts_clones_moves_and_drop_do_not_change_values() {
        let s = Session::counts();
        {
            let _phase = PhaseSpan::enter("clone_test");
            let _scope = Scope::enter("txn_clone");
            let v = vec![2, 3];
            assert_eq!(clone_field("test", &v, 2, true), v);
        }
        // A failed operation still closes its phase and does not retain a parent.
        let failed: Result<(), ()> = (|| {
            let _outer = PhaseSpan::enter("failure_test");
            let _inner = PhaseSpan::enter("nested_test");
            Err(())
        })();
        assert!(failed.is_err());
        let w = vec![1u64, 2];
        assert_eq!(bitmap_clone("publish", &w), w);
        let mut v = vec![7];
        drop_field("test", &mut v, 1);
        assert!(v.is_empty());
        let r = s.finish();
        let phases: Vec<_> = r["events"].as_array().unwrap().iter().filter(|e| e["kind"] == "phase").collect();
        assert_eq!(phases.len(), 3);
        assert_eq!(phases[1]["parent_span_id"], phases[2]["span_id"]);
        assert!(phases[2]["parent_span_id"].is_null());
        assert!(
            r["events"]
                .as_array()
                .unwrap()
                .iter()
                .all(|e| e["ns"] == 0 && e["clock_ns"] == 0)
        );
    }
}
#[cfg(test)]
mod bitmap_tests {
    use super::*;
    #[test]
    fn full_size_last_word_and_empty_moves_are_identical() {
        let s = Session::counts();
        let mut words = vec![0u64; 16384];
        words[0] = 1;
        words[1] = u64::MAX;
        words[16383] = 1 << 63;
        assert_eq!(bitmap_clone("publish", &words), words);
        assert!(bitmap_clone("publish", &vec![]).is_empty());
        let r = s.finish();
        assert_eq!(r["totals"]["m3_move_identity_checks"], 2);
    }
}
