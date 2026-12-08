//! Release-only guarded-access attribution on real protected mappings.
//! C1a measures arm/shim/finish; the static-scope profile compares the checked
//! gate, lexical scope, and existing pointer ABI without a naked-pointer path
//! or TPS assertion.
use super::*;
use std::hint::black_box;
use std::time::Instant;

#[derive(Default)]
struct Sample {
    arm: u128,
    shim: u128,
    finish: u128,
    wall: u128,
}

fn measure<const SPLIT: bool>(
    runtime: &CheckedSignalRuntime,
    address: usize,
    width: usize,
    write: bool,
    count: usize,
) -> Sample {
    let mut sample = Sample::default();
    macro_rules! call_shim {
        (true, $shim:ident, $address:ident, $output:ident, $ty:ty) => {
            unsafe { $shim($address as _, <$ty>::MAX) }
        };
        (false, $shim:ident, $address:ident, $output:ident, $ty:ty) => {{
            let packed = unsafe { $shim($address as _) };
            $output = packed as $ty;
            (packed >> 32) as libc::c_int
        }};
    }
    // Each expansion uses the same registered PC, width, shim and finish as
    // the production guarded_*_in helper. Const SPLIT removes inner clocks
    // from the whole-loop control. Both modes still execute every access.
    macro_rules! accesses {
        ($ty:ty, $fault:ident, $recover:ident, $shim:ident, $writing:tt) => {{
            let started = Instant::now();
            for _ in 0..count {
                let address = black_box(address);
                #[allow(unused_assignments)]
                let mut output: $ty = 0;
                let t0 = SPLIT.then(Instant::now);
                let guard = ArmedAccess::new_in_checked_runtime(
                    runtime,
                    address,
                    size_of::<$ty>(),
                    &raw const $fault as usize,
                    &raw const $recover as usize,
                )
                .unwrap();
                let t1 = SPLIT.then(Instant::now);
                // SAFETY: a live mapping lease covers the aligned page; the
                // exact fault/recovery PC and width were armed above. Only
                // the existing assembly shim touches mapping bytes. Read
                // output is live stack storage, not a reference to mmap.
                let status = call_shim!($writing, $shim, address, output, $ty);
                let t2 = SPLIT.then(Instant::now);
                guard.finish(status).unwrap();
                if SPLIT {
                    let t3 = Instant::now();
                    sample.arm += t1.unwrap().duration_since(t0.unwrap()).as_nanos();
                    sample.shim += t2.unwrap().duration_since(t1.unwrap()).as_nanos();
                    sample.finish += t3.duration_since(t2.unwrap()).as_nanos();
                }
                if !$writing {
                    assert_eq!(black_box(output), <$ty>::MAX);
                }
                black_box(&mut output);
            }
            sample.wall = started.elapsed().as_nanos();
        }};
    }
    match (width, write) {
        (1, false) => accesses!(
            u8,
            txplane_host_mmu_read_u8_fault,
            txplane_host_mmu_read_u8_recover,
            txplane_host_mmu_read_u8,
            false
        ),
        (2, false) => accesses!(
            u16,
            txplane_host_mmu_read_u16_fault,
            txplane_host_mmu_read_u16_recover,
            txplane_host_mmu_read_u16,
            false
        ),
        (4, false) => accesses!(
            u32,
            txplane_host_mmu_read_u32_fault,
            txplane_host_mmu_read_u32_recover,
            txplane_host_mmu_read_u32,
            false
        ),
        (1, true) => accesses!(
            u8,
            txplane_host_mmu_write_u8_fault,
            txplane_host_mmu_write_u8_recover,
            txplane_host_mmu_write_u8,
            true
        ),
        (2, true) => accesses!(
            u16,
            txplane_host_mmu_write_u16_fault,
            txplane_host_mmu_write_u16_recover,
            txplane_host_mmu_write_u16,
            true
        ),
        (4, true) => accesses!(
            u32,
            txplane_host_mmu_write_u32_fault,
            txplane_host_mmu_write_u32_recover,
            txplane_host_mmu_write_u32,
            true
        ),
        _ => unreachable!(),
    }
    sample
}

#[test]
#[ignore = "explicit release-only PERF-A3 microprofile; not an acceptance test"]
fn c1a_guarded_access_profile() {
    assert!(!cfg!(debug_assertions), "use --release");
    assert!(
        !cfg!(feature = "host-mmu-diagnostics"),
        "disable diagnostics"
    );
    const CHILD: &str = "TXPLANE_PERF_A3_CHILD";
    if std::env::var(CHILD).as_deref() != Ok("1") {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "core::host_mmu::platform::linux_x86_64::signal::perf_a3::c1a_guarded_access_profile", "--ignored", "--nocapture"])
            .env(CHILD, "1")
            .status().unwrap();
        assert!(status.success(), "isolated microprofile failed: {status}");
        return;
    }
    // Same measurement source in both C1a binaries; no inner clocks in this mode.
    let whole_only = std::env::var("TXPLANE_PERF_C1A_WHOLE_ONLY").as_deref() == Ok("1");
    let n = if whole_only { 2_000_000 } else { 100_000 };
    const ROUNDS: usize = 7;
    register_current_thread().unwrap();
    let mut window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
    let address = window.checked_address(0, HOST_PAGE_SIZE).unwrap();
    super::super::protect(address, HOST_PAGE_SIZE, HostPageProtection::ReadWrite).unwrap();
    copy_to_mapping(address, &[0xff; 4]).unwrap();
    revalidate_thread_lease().unwrap();
    {
        // Explicit maintenance session/lease, not a forged Guest publication.
        // The experiment isolates the low-level guarded-access layer only.
        let runtime = CheckedSignalRuntime::acquire().unwrap();
        assert!(AccessLease::active_on_current_thread().unwrap());
        for width in [1, 2, 4] {
            for write in [false, true] {
                measure::<false>(&runtime, address, width, write, 2_000);
                for round in 0..ROUNDS {
                    for split in if round % 2 == 0 {
                        [false, true]
                    } else {
                        [true, false]
                    } {
                        if whole_only && split {
                            continue;
                        }
                        TEST_ACCESS_WIDTHS.with(|slot| slot.set([0; 3]));
                        TEST_RUNTIME_CHECKS.with(|slot| slot.set(0));
                        let before = ACCESS_SEQUENCE.with(Cell::get);
                        let sample = if split {
                            measure::<true>(&runtime, address, width, write, n)
                        } else {
                            measure::<false>(&runtime, address, width, write, n)
                        };
                        let mut expected = [0; 3];
                        expected[width.trailing_zeros() as usize] = n;
                        assert_eq!(TEST_ACCESS_WIDTHS.with(Cell::get), expected);
                        assert_eq!(ACCESS_SEQUENCE.with(Cell::get) - before, n as u64);
                        assert_eq!(TEST_RUNTIME_CHECKS.with(Cell::get), 0);
                        assert!(!ACCESS.with(|slot| slot.get().active));
                        assert!(!ACCESS.with(|slot| slot.get().faulted));
                        println!(
                            "PERF_A3 {{\"width\":{width},\"write\":{write},\"round\":{round},\"split\":{split},\"count\":{N},\"arm_ns\":{},\"shim_ns\":{},\"finish_ns\":{},\"wall_ns\":{},\"sequence_delta\":{N},\"runtime_checks\":0}}",
                            sample.arm,
                            sample.shim,
                            sample.finish,
                            sample.wall,
                            N = n
                        );
                    }
                }
            }
        }
        for round in 0..if whole_only { 0 } else { ROUNDS } {
            let start = Instant::now();
            let mut pairs = 0;
            for _ in 0..n {
                let a = Instant::now();
                let b = Instant::now();
                pairs += black_box(b.duration_since(a).as_nanos());
            }
            println!(
                "PERF_A3_CLOCK {{\"round\":{round},\"count\":{N},\"pair_ns\":{pairs},\"wall_ns\":{}}}",
                start.elapsed().as_nanos(),
                N = n
            );
        }
    }
    assert_eq!(ACCESS_LEASE_DEPTH.with(Cell::get), 0);
    let mut output = [0; 4];
    copy_from_mapping(address, &mut output).unwrap();
    assert_eq!(output, [0xff; 4]);
    window.close().unwrap();
    unregister_current_thread().unwrap();
}

fn measure_static_u32(
    scope: &ExecutionAccessScope,
    address: usize,
    mode: usize,
    count: usize,
) -> u128 {
    let started = Instant::now();
    let mut digest = 0u32;
    for _ in 0..count {
        let value = match mode {
            0 => u32::from_le_bytes(read_bound_scalar_from_verified_mapping::<4>(address).unwrap()),
            1 => u32::from_le_bytes(scope.read_bound_scalar::<4>(address).unwrap()),
            2 => {
                // SAFETY: the live execution scope owns the mapping lease and
                // exact fixed-RIP shim/handler contract used by production.
                let packed = unsafe { txplane_host_mmu_read_u32(address as *const u8) };
                finish_static_scalar_read(packed).unwrap()
            }
            _ => unreachable!(),
        };
        digest ^= black_box(value);
    }
    black_box(digest);
    started.elapsed().as_nanos()
}

#[test]
#[ignore = "explicit release-only static-scope attribution; not an acceptance test"]
fn static_scope_gate_profile() {
    assert!(!cfg!(debug_assertions), "use --release");
    const CHILD: &str = "TXPLANE_STATIC_SCOPE_PERF_CHILD";
    if std::env::var(CHILD).as_deref() != Ok("1") {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "core::host_mmu::platform::linux_x86_64::signal::perf_a3::static_scope_gate_profile",
                "--ignored",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success(), "isolated microprofile failed: {status}");
        return;
    }

    const COUNT: usize = 2_000_000;
    const ROUNDS: usize = 7;
    register_current_thread().unwrap();
    let mut window = HostMmuWindow::reserve(HOST_PAGE_SIZE).unwrap();
    let address = window.checked_address(0, HOST_PAGE_SIZE).unwrap();
    super::super::protect(address, HOST_PAGE_SIZE, HostPageProtection::ReadWrite).unwrap();
    copy_to_mapping(address, &0x1234_5678u32.to_le_bytes()).unwrap();
    revalidate_thread_lease().unwrap();
    {
        let scope = begin_execution_access_scope_for_windows(
            global_mapping_barrier(),
            (address, address + HOST_PAGE_SIZE),
            (address, address + HOST_PAGE_SIZE),
        )
        .unwrap();
        for mode in 0..3 {
            let _ = measure_static_u32(&scope, address, mode, 20_000);
        }
        for round in 0..ROUNDS {
            let order = if round % 2 == 0 { [0, 1, 2] } else { [2, 1, 0] };
            for mode in order {
                let wall_ns = measure_static_u32(&scope, address, mode, COUNT);
                let name = match mode {
                    0 => "checked_tls",
                    1 => "lexical_scope",
                    _ => "raw_pointer_abi_finish",
                };
                println!(
                    "PERF_STATIC_SCOPE {{\"mode\":\"{name}\",\"round\":{round},\"count\":{COUNT},\"wall_ns\":{wall_ns}}}"
                );
            }
        }
    }
    window.close().unwrap();
    unregister_current_thread().unwrap();
}
