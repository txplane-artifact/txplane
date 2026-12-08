//! Explicit diagnostic brackets outside the existing service/CPU brackets.
//! Never used for matrix admission; unsupported PMU events remain unavailable.
#![allow(unsafe_code)]

type DynError = Box<dyn std::error::Error>;
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs::File,
    io::Read,
    os::fd::{AsRawFd, FromRawFd},
    time::Instant,
};

// PERF_ATTR_SIZE_VER0, from linux/perf_event.h. This prefix is stable on Linux.
#[repr(C)]
#[derive(Default)]
struct Attr {
    kind: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup: u32,
    breakpoint_type: u32,
    config1: u64,
}
const EVENTS: &[(&str, u64)] = &[
    ("cycles", 0),
    ("instructions", 1),
    ("cache_misses", 3),
    ("branch_misses", 5),
    ("ref_cycles", 9),
];
const ENABLE: libc::c_ulong = 0x2400;
const ID: libc::c_ulong = 0x80082407;
const GROUP: libc::c_ulong = 1;

struct Pmu {
    files: Vec<File>,
    names: BTreeMap<u64, String>,
}
#[derive(Debug)]
struct Counts {
    enabled: u64,
    running: u64,
    values: BTreeMap<u64, u64>,
}

fn read_counts(words: &[u64], expected: usize) -> Result<Counts, String> {
    if words.len() != 3 + 2 * expected || words[0] != expected as u64 {
        return Err("short or incomplete PMU group read".into());
    }
    let mut values = BTreeMap::new();
    for pair in words[3..].chunks_exact(2) {
        if values.insert(pair[1], pair[0]).is_some() {
            return Err("duplicate PMU event identity".into());
        }
    }
    Ok(Counts {
        enabled: words[1],
        running: words[2],
        values,
    })
}

impl Pmu {
    fn open() -> (Option<Self>, BTreeMap<String, Value>) {
        let mut files: Vec<File> = Vec::new();
        let mut names = BTreeMap::new();
        let mut available = BTreeMap::new();
        for &(name, config) in EVENTS {
            let leader = files.first().map_or(-1, AsRawFd::as_raw_fd);
            let attr = Attr {
                size: std::mem::size_of::<Attr>() as u32,
                config,
                read_format: 15, // enabled, running, ID, GROUP
                flags: (1 << 5) | (1 << 6) | if leader == -1 { 1 | (1 << 2) } else { 0 },
                ..Attr::default()
            };
            // SAFETY: stable initialized attr prefix; pid=0 binds only this
            // calling thread, cpu=-1 follows it, all FDs are owned below.
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_perf_event_open,
                    &attr as *const Attr,
                    0_i32,
                    -1_i32,
                    leader,
                    8_u64,
                )
            };
            if fd < 0 {
                available.insert(
                    name.into(),
                    json!({"status":"UNAVAILABLE",
                    "reason":std::io::Error::last_os_error().to_string()}),
                );
                continue;
            }
            // SAFETY: successful syscall returns a new, owned FD.
            let file = unsafe { File::from_raw_fd(fd as i32) };
            let mut id = 0_u64;
            // SAFETY: PERF_EVENT_IOC_ID writes one u64 to this live value.
            if unsafe { libc::ioctl(file.as_raw_fd(), ID, &mut id) } < 0 {
                available.insert(
                    name.into(),
                    json!({"status":"UNAVAILABLE",
                    "reason":std::io::Error::last_os_error().to_string()}),
                );
                continue;
            }
            names.insert(id, name.to_owned());
            files.push(file);
            available.insert(
                name.into(),
                json!({"status":"AVAILABLE", "event_id":id,
                "perf_type":0,"perf_config":config}),
            );
        }
        if files.is_empty() {
            return (None, available);
        }
        // SAFETY: ENABLE takes an integer group flag, not a pointer.
        if unsafe { libc::ioctl(files[0].as_raw_fd(), ENABLE, GROUP) } < 0 {
            let error = std::io::Error::last_os_error().to_string();
            for name in names.values() {
                available.insert(name.clone(), json!({"status":"UNAVAILABLE","reason":error}));
            }
            return (None, available);
        }
        (Some(Self { files, names }), available)
    }

    fn sample(&self) -> Result<Counts, String> {
        let mut bytes = vec![0_u8; (3 + 2 * self.files.len()) * 8];
        let count = (&self.files[0])
            .read(&mut bytes)
            .map_err(|e| e.to_string())?;
        if count != bytes.len() {
            return Err("PMU group not scheduled or truncated".into());
        }
        let words = bytes
            .chunks_exact(8)
            .map(|s| u64::from_ne_bytes(s.try_into().unwrap()))
            .collect::<Vec<_>>();
        let counts = read_counts(&words, self.files.len())?;
        if !counts.values.keys().eq(self.names.keys()) {
            return Err("PMU identity drift".into());
        }
        Ok(counts)
    }

    fn difference(&self, before: Result<Counts, String>, after: Result<Counts, String>) -> Value {
        let delta = || -> Result<Value, String> {
            let (before, after) = (before?, after?);
            let enabled = after
                .enabled
                .checked_sub(before.enabled)
                .ok_or("PMU enabled clock regressed")?;
            let running = after
                .running
                .checked_sub(before.running)
                .ok_or("PMU running clock regressed")?;
            let mut counters = BTreeMap::new();
            for (id, name) in &self.names {
                let count = after.values[id]
                    .checked_sub(before.values[id])
                    .ok_or("PMU count regressed")?;
                counters.insert(name, count);
            }
            Ok(
                json!({"status":if enabled > 0 && enabled == running {"MEASURED"} else {"NOT_SCHEDULED"},
                "time_enabled_ns":enabled,"time_running_ns":running,"counters":counters,"scaling":"none"}),
            )
        };
        delta().unwrap_or_else(|reason| json!({"status":"ERROR","reason":reason,"counters":null}))
    }
}

pub struct Snapshot {
    wall: Instant,
    usage: libc::rusage,
    counts: Result<Counts, String>,
    cpu: i32,
}
fn usage() -> Result<libc::rusage, DynError> {
    // SAFETY: rusage is a plain C value filled by getrusage(RUSAGE_THREAD).
    let mut value: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut value) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(value)
}
fn micros(value: libc::timeval) -> i64 {
    value.tv_sec * 1_000_000 + value.tv_usec
}
fn cpu() -> i32 {
    // SAFETY: sched_getcpu has no arguments or memory side effects.
    unsafe { libc::sched_getcpu() }
}
struct Recorder {
    pmu: Option<Pmu>,
    available: BTreeMap<String, Value>,
    rows: Vec<Value>,
}
thread_local! { static RECORDING: RefCell<Option<Recorder>> = const { RefCell::new(None) }; }
pub struct Session;
impl Session {
    pub fn start() -> Result<Self, DynError> {
        RECORDING.with_borrow_mut(|slot| -> Result<(), DynError> {
            if slot.is_some() {
                return Err("nested host diagnostics".into());
            }
            let (pmu, available) = Pmu::open();
            *slot = Some(Recorder {
                pmu,
                available,
                rows: Vec::with_capacity(4096),
            });
            Ok(())
        })?;
        Ok(Self)
    }
    pub fn finish(self) -> Value {
        let record =
            RECORDING.with_borrow_mut(|slot| slot.take().expect("missing host diagnostics"));
        json!({"schema":"txplane.host-execution-diagnostics.v1","admission":"DIAGNOSTIC_ONLY",
            "counter_scope":"calling thread, user instructions only",
            "boundary":"PMU and getrusage brackets enclose the existing service/CPU brackets; observer overhead is retained",
            "scheduler_scope":"RUSAGE_THREAD; CPU times have microsecond resolution",
            "migration_scope":"endpoint CPU IDs only; intermediate migration not observed",
            "counter_availability":record.available,"transactions":record.rows})
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        RECORDING.with_borrow_mut(|slot| *slot = None);
    }
}

pub fn begin() -> Result<Option<Snapshot>, DynError> {
    RECORDING.with_borrow(|slot| {
        slot.as_ref()
            .map(|r| -> Result<Snapshot, DynError> {
                Ok(Snapshot {
                    wall: Instant::now(),
                    cpu: cpu(),
                    usage: usage()?,
                    counts: r
                        .pmu
                        .as_ref()
                        .map_or_else(|| Err("no PMU counters available".into()), Pmu::sample),
                })
            })
            .transpose()
    })
}
pub fn finish(start: Option<Snapshot>, transaction_id: u64) -> Result<(), DynError> {
    let Some(start) = start else {
        return Ok(());
    };
    RECORDING.with_borrow_mut(|slot| -> Result<(), DynError> {
        let r = slot.as_mut().ok_or("missing host diagnostics")?;
        if r.rows.len() >= 4096 {
            return Err("host diagnostics capacity exceeded".into());
        }
        let counts = r
            .pmu
            .as_ref()
            .map_or_else(|| Err("no PMU counters available".into()), Pmu::sample);
        let end = usage()?;
        let cpu_after = cpu();
        let wall = start.wall.elapsed().as_nanos();
        let pmu = r.pmu.as_ref().map_or_else(
            || json!({"status":"UNAVAILABLE","reason":"no PMU counters available","counters":null}),
            |p| p.difference(start.counts, counts),
        );
        r.rows.push(
            json!({"transaction_id":transaction_id,"window_wall_ns":wall,
            "cpu_before":start.cpu,"cpu_after":cpu_after,"pmu":pmu,
            "scheduler":{"user_cpu_ns":(micros(end.ru_utime)-micros(start.usage.ru_utime))*1000,
                "system_cpu_ns":(micros(end.ru_stime)-micros(start.usage.ru_stime))*1000,
                "voluntary_switches":end.ru_nvcsw-start.usage.ru_nvcsw,
                "involuntary_switches":end.ru_nivcsw-start.usage.ru_nivcsw,
                "minor_faults":end.ru_minflt-start.usage.ru_minflt,
                "major_faults":end.ru_majflt-start.usage.ru_majflt}}),
        );
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn group_reads_reject_truncation_and_duplicate_ids() {
        assert_eq!(std::mem::size_of::<Attr>(), 64);
        assert!(read_counts(&[2, 100, 100, 1, 7], 2).is_err());
        assert!(read_counts(&[2, 100, 100, 1, 7, 2, 7], 2).is_err());
        assert_eq!(
            read_counts(&[1, 100, 100, 17, 7], 1).unwrap().values[&7],
            17
        );
    }
    #[test]
    fn disabled_sampler_does_not_open_or_sample() {
        assert!(begin().unwrap().is_none());
        finish(None, 1).unwrap();
    }
    #[test]
    fn real_scheduler_capture_survives_unavailable_pmu_and_resets() {
        let session = Session::start().unwrap();
        let before = begin().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        finish(before, 1).unwrap();
        let value = session.finish();
        assert_eq!(value["admission"], "DIAGNOSTIC_ONLY");
        assert!(
            value["transactions"][0]["scheduler"]["voluntary_switches"]
                .as_i64()
                .unwrap()
                > 0
        );
        assert!(begin().unwrap().is_none());
    }
}
