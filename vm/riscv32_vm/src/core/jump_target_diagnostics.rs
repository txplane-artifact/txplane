//! Bounded shadow observations. No authorization, target or translation is reused.
//! Compiled only with explicit software diagnostic features. Timings include
//! diagnostic-code effects and are not a production throughput estimate.
use serde_json::{Value, json};
use std::cell::RefCell;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    Hit(u32),
    Absent,
    Identity,
    Range,
}

#[derive(Clone, Copy, Default)]
struct Stats {
    checks: u64,
    slot_rejects: u64,
    guard_rejects: u64,
    targets: u64,
    hits: u64,
    miss_absent: u64,
    miss_identity: u64,
    miss_range: u64,
    translation_ok: u64,
    translation_err: u64,
    shadow_mismatch: u64,
    translation_ns: u64,
    hit_translation_ns: u64,
    miss_translation_ns: u64,
    probe_ns: u64,
    hit_probe_ns: u64,
    clock_ns: u64,
}

std::thread_local! {
    static ACTIVE: RefCell<Option<[Stats; 3]>> = const { RefCell::new(None) };
}

fn index(opcode: u32) -> usize {
    match opcode {
        0x6f => 0,
        0x63 => 1,
        0x67 => 2,
        _ => panic!("jump diagnostic received a non-control opcode"),
    }
}

fn update(opcode: u32, f: impl FnOnce(&mut Stats)) {
    ACTIVE.with_borrow_mut(|active| {
        if let Some(stats) = active {
            f(&mut stats[index(opcode)]);
        }
    });
}

pub struct Session;
impl Session {
    pub fn start() -> Self {
        ACTIVE.with_borrow_mut(|active| {
            assert!(active.is_none(), "nested jump diagnostic session");
            *active = Some([Stats::default(); 3]);
        });
        Self
    }
    pub fn finish(self) -> Value {
        let stats = ACTIVE
            .with_borrow_mut(|active| active.take().expect("missing jump diagnostic session"));
        let mut rows = serde_json::Map::new();
        for (name, s) in ["jal", "branch_taken", "jalr"].into_iter().zip(stats) {
            rows.insert(name.into(), json!({
                "checks": s.checks, "slot_rejects": s.slot_rejects, "guard_rejects": s.guard_rejects,
                "targets": s.targets, "hits": s.hits, "miss_absent": s.miss_absent,
                "miss_identity": s.miss_identity, "miss_range": s.miss_range,
                "translation_ok": s.translation_ok, "translation_err": s.translation_err,
                "shadow_mismatch": s.shadow_mismatch, "translation_ns": s.translation_ns,
                "hit_translation_ns": s.hit_translation_ns, "miss_translation_ns": s.miss_translation_ns,
                "probe_ns": s.probe_ns, "hit_probe_ns": s.hit_probe_ns, "clock_ns": s.clock_ns,
            }));
        }
        json!({"schema":"txplane.jump-target-diagnostics.v1", "timing":cfg!(feature="jump-target-timing"),
            "authorization":"original full translation; shadow hits never bypass it",
            "timing_scope":"per-target probe and translation; nested host-cost observers suspended; raw ns, no subtraction",
            "rows":rows})
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        ACTIVE.with_borrow_mut(|active| *active = None);
    }
}

pub(crate) fn check(opcode: u32) {
    update(opcode, |s| s.checks += 1);
}
pub(crate) fn slot_reject(opcode: u32) {
    update(opcode, |s| s.slot_rejects += 1);
}
pub(crate) fn guard_reject(opcode: u32) {
    update(opcode, |s| s.guard_rejects += 1);
}

/// Probe the pre-existing cache, then ALWAYS execute the original translator.
/// Count-only builds read no new clocks. Timed builds exclude the nested generic
/// cost observer from the bracket to avoid charging its BTreeMap/clock overhead.
#[inline(never)]
pub(crate) fn observe<E>(
    opcode: u32,
    probe: impl FnOnce() -> Probe,
    translate: impl FnOnce() -> Result<u32, E>,
) -> Result<u32, E> {
    if !ACTIVE.with_borrow(|active| active.is_some()) {
        return translate();
    }
    #[cfg(feature = "jump-target-timing")]
    let (p, result, probe_ns, translation_ns, clock_ns) = {
        use std::{hint::black_box, time::Instant};
        let _pause = super::host_cost::suspend();
        let start = Instant::now();
        let p = black_box(probe());
        let probe_ns = start.elapsed().as_nanos() as u64;
        let start = Instant::now();
        black_box(());
        let clock_ns = start.elapsed().as_nanos() as u64;
        let start = Instant::now();
        let result = black_box(translate());
        let translation_ns = start.elapsed().as_nanos() as u64;
        (p, result, probe_ns, translation_ns, clock_ns)
    };
    #[cfg(not(feature = "jump-target-timing"))]
    let (p, result, probe_ns, translation_ns, clock_ns) = (probe(), translate(), 0, 0, 0);
    update(opcode, |s| {
        s.targets += 1;
        s.translation_ns += translation_ns;
        s.probe_ns += probe_ns;
        s.clock_ns += clock_ns;
        match p {
            Probe::Hit(physical) => {
                s.hits += 1;
                s.hit_translation_ns += translation_ns;
                s.hit_probe_ns += probe_ns;
                if !result.as_ref().is_ok_and(|actual| *actual == physical) {
                    s.shadow_mismatch += 1;
                }
            }
            Probe::Absent => {
                s.miss_absent += 1;
                s.miss_translation_ns += translation_ns;
            }
            Probe::Identity => {
                s.miss_identity += 1;
                s.miss_translation_ns += translation_ns;
            }
            Probe::Range => {
                s.miss_range += 1;
                s.miss_translation_ns += translation_ns;
            }
        }
        if result.is_ok() {
            s.translation_ok += 1;
        } else {
            s.translation_err += 1;
        }
    });
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shadow_hit_always_runs_original_translation_and_reports_disagreement() {
        let session = Session::start();
        check(0x6f);
        assert_eq!(
            observe(0x6f, || Probe::Hit(123), || Ok::<_, ()>(123)),
            Ok(123)
        );
        check(0x67);
        assert_eq!(
            observe(0x67, || Probe::Hit(123), || Err::<u32, _>(7)),
            Err(7)
        );
        check(0x63);
        slot_reject(0x63);
        let report = session.finish();
        assert_eq!(report["rows"]["jal"]["hits"], 1);
        assert_eq!(report["rows"]["jal"]["shadow_mismatch"], 0);
        assert_eq!(report["rows"]["jalr"]["translation_err"], 1);
        assert_eq!(report["rows"]["jalr"]["shadow_mismatch"], 1);
        assert_eq!(report["rows"]["branch_taken"]["slot_rejects"], 1);
        assert_eq!(report["rows"]["branch_taken"]["targets"], 0);
    }
    #[test]
    fn inactive_session_does_not_probe_and_drop_clears_the_session() {
        assert_eq!(
            observe(0x6f, || panic!("inactive shadow probe"), || Ok::<_, ()>(17)),
            Ok(17)
        );
        drop(Session::start());
        let report = Session::start().finish();
        assert_eq!(report["rows"]["jal"]["checks"], 0);
    }
}
