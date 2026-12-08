//! Read-only, bounded OPT-008 diagnostics; compiled only with explicit G2 probes.
use serde_json::{Value, json};
use std::{cell::RefCell, collections::BTreeMap, time::Instant};

#[derive(Default)]
struct Probe {
    counts: BTreeMap<&'static str, u64>,
    events: Vec<Value>,
    returns: Vec<Value>,
    active: Option<(u32, u64, u64, Instant)>,
    steps: u64,
    instruction_classes: [u64; 3],
    dropped: u64,
}
thread_local! {
    static PROBE: RefCell<Probe> = RefCell::new(Probe::default());
    static RANGE: RefCell<Option<(u32,u32)>> = const { RefCell::new(None) };
    static FAST_RETURN: RefCell<Option<(u32,u32)>> = const { RefCell::new(None) };
}
pub fn configure(kernel_sha: &str) -> Result<(), String> {
    let Ok(value) = std::env::var("OPT008_RETURN_RANGE") else {
        return Ok(());
    };
    let fields: Vec<_> = value.split(':').collect();
    if fields.len() != 3 || fields[0] != kernel_sha {
        return Err("OPT008 kernel identity mismatch".into());
    }
    let start = u32::from_str_radix(fields[1], 16).map_err(|_| "OPT008 bad start")?;
    let end = u32::from_str_radix(fields[2], 16).map_err(|_| "OPT008 bad end")?;
    if start >= end || start % 4 != 0 || end % 4 != 0 {
        return Err("OPT008 bad symbol range".into());
    }
    RANGE.with_borrow_mut(|r| *r = Some((start, end)));
    FAST_RETURN.with_borrow_mut(|r| *r = None);
    if let Ok(value) = std::env::var("OPT008_FAST_RETURN_RANGE") {
        let fields: Vec<_> = value.split(':').collect();
        if fields.len() != 3 || fields[0] != kernel_sha { return Err("OPT008 fast return identity mismatch".into()); }
        let start = u32::from_str_radix(fields[1], 16).map_err(|_| "OPT008 bad fast start")?;
        let end = u32::from_str_radix(fields[2], 16).map_err(|_| "OPT008 bad fast end")?;
        if start >= end || start % 4 != 0 || end % 4 != 0 { return Err("OPT008 bad fast return range".into()); }
        FAST_RETURN.with_borrow_mut(|r| *r = Some((start, end)));
    }
    Ok(())
}
pub fn reset() {
    PROBE.with_borrow_mut(|p| *p = Probe::default());
}
pub(crate) fn count(name: &'static str, n: u64) {
    PROBE.with_borrow_mut(|p| *p.counts.entry(name).or_default() += n);
}
pub(crate) struct Span(&'static str, Instant);
pub(crate) fn span(name: &'static str) -> Span {
    count(name, 1);
    Span(name, Instant::now())
}
impl Drop for Span {
    fn drop(&mut self) {
        let ns = self.1.elapsed().as_nanos() as u64;
        PROBE.with_borrow_mut(|p| {
            let key = match self.0 {
                "prepare_calls" => "prepare_ns",
                "authority_calls" => "authority_ns",
                "context_calls" => "context_ns",
                _ => unreachable!(),
            };
            *p.counts.entry(key).or_default() += ns;
        });
    }
}
pub(crate) fn projection(view: u32, revision: u64, scanned: usize, translated: usize) {
    PROBE.with_borrow_mut(|p| {
        *p.counts.entry("projection_pages_scanned").or_default() += scanned as u64;
        *p.counts.entry("object_pages_translated").or_default() += translated as u64;
        if p.events.len() < 128 {
            p.events.push(json!({"view":view,"access_revision":revision,
            "projection_pages":scanned,"translated_pages":translated}));
        } else {
            p.dropped += 1;
        }
    });
}
// Count executed Kernel instruction bodies. No guest memory writes, skipping,
// fault injection, authority decisions or changes to the guest ABI.
pub(crate) fn step(pc: u32, ra: u32, instruction: u32, is_compressed: bool) {
    let Some((start, end)) = RANGE.with_borrow(|r| *r) else {
        return;
    };
    let fast = FAST_RETURN.with_borrow(|r| *r);
    PROBE.with_borrow_mut(|p| {
        if let Some((start, end)) = fast {
            if pc == start { *p.counts.entry("kernel_fast_return_calls").or_default() += 1; }
            if (start..end).contains(&pc) { *p.counts.entry("kernel_fast_return_own_steps").or_default() += 1; }
        }
        if p.active.as_ref().is_some_and(|a| a.0 == pc) {
            let (return_pc, begin, own, clock) = p.active.take().unwrap();
            if p.returns.len() < 128 {
                p.returns.push(json!({"return_pc":return_pc,
                "inclusive_guest_steps":p.steps-begin,"self_guest_steps":own,
                "observed_ns":clock.elapsed().as_nanos() as u64}));
            } else {
                p.dropped += 1;
            }
        }
        if pc == start {
            if p.active.is_some() {
                p.dropped += 1;
            } // Unexpected recursion cannot be silently flattened.
            p.active = Some((ra, p.steps, 0, Instant::now()));
        }
        if let Some(a) = p.active.as_mut() {
            if pc >= start && pc < end {
                a.2 += 1;
            }
        }
        p.steps += 1;
        // Raw opcode populations, not a second charging path. The independent
        // consumer applies the frozen schedule and reconciles receipt deltas.
        let class = if is_compressed {
            0
        } else {
            match instruction & 0x7f {
                0x03 | 0x23 => 1,
                0x33 if (instruction >> 25) & 0x7f == 1 => 2,
                _ => 0,
            }
        };
        p.instruction_classes[class] += 1;
    });
}
pub fn snapshot() -> Value {
    PROBE.with_borrow(|p| {
        json!({"schema":"txplane.opt008.probe.v1", "counts":p.counts,
        "preparations":p.events,"return_checks":p.returns,"kernel_steps":p.steps,
        "kernel_instruction_classes":p.instruction_classes,
        "return_unclosed":p.active.is_some(),"dropped":p.dropped,
        "time_scope":"instrumented diagnostic only; nested spans are not additive"})
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn return_observer_tracks_dynamic_call_boundaries_without_double_counting() {
        RANGE.with_borrow_mut(|r| *r = Some((100, 108)));
        reset();
        step(100, 200, 0x13, false);
        step(104, 200, 0x2003, false);
        step(300, 108, 0x02000033, false);
        step(200, 0, 0x13, false);
        step(100, 400, 0x13, false);
        step(104, 400, 0x23, true); // Compressed encodings pay the base price.
        step(400, 0, 0x33, false); // OP without funct7=1 is not RV32M.
        let p = snapshot();
        assert_eq!(p["return_checks"][0]["inclusive_guest_steps"], 3);
        assert_eq!(p["return_checks"][0]["self_guest_steps"], 2);
        assert_eq!(p["return_checks"][1]["inclusive_guest_steps"], 2);
        assert_eq!(p["dropped"], 0);
        assert_eq!(p["return_unclosed"], false);
        assert_eq!(p["kernel_instruction_classes"], json!([5, 1, 1]));
        reset();
        assert_eq!(snapshot()["return_checks"], json!([]));
        assert_eq!(snapshot()["kernel_instruction_classes"], json!([0, 0, 0]));
        RANGE.with_borrow_mut(|r| *r = None);
    }
}
