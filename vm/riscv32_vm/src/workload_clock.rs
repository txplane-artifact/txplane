//! Host measurement only; no guest clock or deterministic resource accounting.
#![allow(unsafe_code)]

/// Process CPU includes all host threads, unlike elapsed wall time. The two
/// brackets are reported separately and their cost is calibrated by the runner.
pub fn process_cpu_ns() -> std::io::Result<u64> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes exactly one initialized, live timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut time) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    u64::try_from(time.tv_sec)
        .ok()
        .and_then(|s| s.checked_mul(1_000_000_000))
        .and_then(|s| {
            u64::try_from(time.tv_nsec)
                .ok()
                .and_then(|ns| s.checked_add(ns))
        })
        .ok_or_else(|| std::io::Error::other("invalid process CPU clock"))
}
