//! E06 opt-in clock calibration and synchronous service CPU time.
//! No protocol Gas/receipt mutation, unsafe FFI, or subtraction of probe cost.
use super::DynError;
use serde_json::{Value, json};
use std::{cell::RefCell, hint::black_box, time::Instant};

const SAMPLES: usize = 128;
const MAX_TRANSACTIONS: usize = 4096;
thread_local! {
    static RECORDING: RefCell<Option<Vec<Value>>> = const { RefCell::new(None) };
}

#[cfg(target_os = "linux")]
pub(super) fn cpu_now() -> Result<u64, DynError> {
    use rustix::time::{ClockId, DynamicClockId, clock_gettime_dynamic};
    let t = clock_gettime_dynamic(DynamicClockId::Known(ClockId::ThreadCPUTime))?;
    Ok(u64::try_from(t.tv_sec)? * 1_000_000_000 + u64::try_from(t.tv_nsec)?)
}
#[cfg(not(target_os = "linux"))]
pub(super) fn cpu_now() -> Result<u64, DynError> {
    Err("E06 clock measurement requires Linux CLOCK_THREAD_CPUTIME_ID".into())
}

pub(super) struct Session {
    calibration: Value,
}
impl Session {
    /// Calibration is outside the sequence and precedes the stage session.
    pub fn start() -> Result<Self, DynError> {
        let mut wall = Vec::with_capacity(SAMPLES);
        let mut cpu = Vec::with_capacity(SAMPLES);
        let mut empty_loop = Vec::with_capacity(SAMPLES);
        let mut probe = Vec::with_capacity(SAMPLES);
        for _ in 0..SAMPLES {
            let start = Instant::now();
            wall.push(super::evidence::ns(start));
            let start = cpu_now()?;
            cpu.push(
                cpu_now()?
                    .checked_sub(start)
                    .ok_or("nonmonotonic CPU clock")?,
            );
            let start = Instant::now();
            for i in 0..32 {
                black_box(i);
            }
            empty_loop.push(super::evidence::ns(start));
            let session = crate::workload_stages::Session::start_transaction();
            let clock = Instant::now();
            crate::workload_stages::begin(clock);
            let start = Instant::now();
            drop(crate::workload_stages::span("e06.empty_calibration"));
            probe.push(super::evidence::ns(start));
            crate::workload_stages::finish(0, 0, super::evidence::ns(clock));
            drop(session.finish());
        }
        RECORDING.with_borrow_mut(|r| {
            assert!(r.is_none(), "nested E06 recording");
            *r = Some(Vec::with_capacity(MAX_TRANSACTIONS));
        });
        Ok(Self {
            calibration: json!({"samples":SAMPLES, "wall_bracket_ns":wall,
                "thread_cpu_bracket_ns":cpu, "empty_loop_32_ns":empty_loop,
                "stage_guard_bracket_ns":probe, "batch_size":32,
                "resolution":clock_resolution(),
                "method":"raw brackets; no constant subtraction; stage guard includes enclosing Instant bracket"}),
        })
    }

    pub fn finish(self) -> Value {
        let rows = RECORDING.with_borrow_mut(|r| r.take().expect("missing E06 session"));
        json!({"schema":"txplane.e06-clocks.v1", "wall_clock":"std::time::Instant",
            "cpu_clock":"CLOCK_THREAD_CPUTIME_ID", "cpu_scope":"synchronous service thread; excludes background threads",
            "cpu_boundary":"encloses service wall bracket; includes two wall reads, no output encoding",
            "calibration":self.calibration, "transactions":rows,
            "counter_availability":{"host_cycles":"unavailable", "pmu":"unavailable"}})
    }
}

#[cfg(target_os = "linux")]
fn clock_resolution() -> Value {
    use rustix::time::{ClockId, clock_getres};
    let ns = |id| {
        let t = clock_getres(id);
        t.tv_sec * 1_000_000_000 + t.tv_nsec
    };
    json!({"wall_ns":ns(ClockId::Monotonic), "thread_cpu_ns":ns(ClockId::ThreadCPUTime)})
}
#[cfg(not(target_os = "linux"))]
fn clock_resolution() -> Value {
    Value::Null
}
impl Drop for Session {
    fn drop(&mut self) {
        RECORDING.with_borrow_mut(|r| *r = None);
    }
}

pub(super) fn begin() -> Result<Option<u64>, DynError> {
    if RECORDING.with_borrow(Option::is_some) {
        Ok(Some(cpu_now()?))
    } else {
        Ok(None)
    }
}

pub(super) fn finish(start: Option<u64>, transaction_id: u64) -> Result<(), DynError> {
    if let Some(start) = start {
        let elapsed = cpu_now()?
            .checked_sub(start)
            .ok_or("nonmonotonic CPU clock")?;
        RECORDING.with_borrow_mut(|r| -> Result<(), DynError> {
            let rows = r.as_mut().ok_or("missing E06 recording")?;
            if rows.len() >= MAX_TRANSACTIONS {
                return Err("E06 CPU sample capacity exceeded".into());
            }
            rows.push(json!({"transaction_id":transaction_id, "thread_cpu_ns":elapsed}));
            Ok(())
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_does_not_sample() {
        assert_eq!(begin().unwrap(), None);
        finish(None, 1).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn calibration_and_cpu_samples_are_bounded_and_session_resets() {
        let session = Session::start().unwrap();
        let start = begin().unwrap();
        for i in 0..1000 {
            black_box(i);
        }
        finish(start, 7).unwrap();
        let output = session.finish();
        assert_eq!(
            output["calibration"]["wall_bracket_ns"]
                .as_array()
                .unwrap()
                .len(),
            SAMPLES
        );
        assert_eq!(output["transactions"][0]["transaction_id"], 7);
        assert!(output["transactions"][0]["thread_cpu_ns"].as_u64().unwrap() > 0);
        assert_eq!(begin().unwrap(), None);
        drop(Session::start().unwrap());
        assert_eq!(begin().unwrap(), None);
    }
}
