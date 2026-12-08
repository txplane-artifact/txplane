//! W-PRIVATE-RESET uses the production ledger, deployment and VM factory.
//! The request chooses a guest workload topology, never a restoration policy.
use super::evidence::{checked_bytes, execute_next, ns, receipt_json};
use super::*;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{fs::OpenOptions, hint::black_box, io::Write, time::SystemTime};

const CALIBRATION_SAMPLES: usize = 128;
const EMPTY_LOOP_ITERATIONS: usize = 32;

// Same safe Linux clock as the E06 driver helper. Its recording/session module
// is intentionally not enabled: E07 clocks live outside the VM service bracket.
#[cfg(target_os = "linux")]
pub(super) fn thread_cpu_now() -> Result<u64, DynError> {
    use rustix::time::{ClockId, DynamicClockId, clock_gettime_dynamic};
    let time = clock_gettime_dynamic(DynamicClockId::Known(ClockId::ThreadCPUTime))?;
    Ok(u64::try_from(time.tv_sec)? * 1_000_000_000 + u64::try_from(time.tv_nsec)?)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn thread_cpu_now() -> Result<u64, DynError> {
    Err("G1 requires Linux CLOCK_THREAD_CPUTIME_ID".into())
}

fn duration_ns(start: Instant, end: Instant) -> Result<u64, DynError> {
    Ok(u64::try_from(end.duration_since(start).as_nanos())?)
}

pub(super) fn calibrate_clocks() -> Result<Value, DynError> {
    let calibration_start = Instant::now();
    let mut wall = Vec::with_capacity(CALIBRATION_SAMPLES);
    let mut cpu = Vec::with_capacity(CALIBRATION_SAMPLES);
    let mut empty_loop = Vec::with_capacity(CALIBRATION_SAMPLES);
    for _ in 0..CALIBRATION_SAMPLES {
        // Match the two elapsed-clock reads used by execute_next. black_box
        // prevents the empty bracket/control loop from disappearing.
        let start = ns(calibration_start);
        black_box(());
        wall.push(ns(calibration_start) - start);
        let start = thread_cpu_now()?;
        black_box(());
        cpu.push(
            thread_cpu_now()?
                .checked_sub(start)
                .ok_or("nonmonotonic CPU clock")?,
        );
        let start = ns(calibration_start);
        for iteration in 0..EMPTY_LOOP_ITERATIONS {
            black_box(iteration);
        }
        empty_loop.push(ns(calibration_start) - start);
    }
    #[cfg(target_os = "linux")]
    let resolution = {
        use rustix::time::{ClockId, clock_getres};
        let clock_ns = |id| {
            let time = clock_getres(id);
            time.tv_sec * 1_000_000_000 + time.tv_nsec
        };
        json!({"wall_ns":clock_ns(ClockId::Monotonic),
            "thread_cpu_ns":clock_ns(ClockId::ThreadCPUTime)})
    };
    #[cfg(not(target_os = "linux"))]
    let resolution = Value::Null;
    Ok(
        json!({"schema":"txplane.e07.measurement.v1", "wall_clock":"std::time::Instant",
        "cpu_clock":"CLOCK_THREAD_CPUTIME_ID",
        "cpu_scope":"synchronous service thread; excludes background threads",
        "counter_availability":{"wall_clock":"available", "thread_cpu":"available",
            "vm_deterministic":"available", "host_cycles":"unavailable", "pmu":"unavailable"},
        "resolution":resolution,
        "calibration":{"samples":CALIBRATION_SAMPLES, "empty_loop_iterations":EMPTY_LOOP_ITERATIONS,
            "wall_bracket_ns":wall, "thread_cpu_bracket_ns":cpu, "empty_loop_ns":empty_loop,
            "elapsed_ns":ns(calibration_start),
            "boundary":"before artifact preparation and all transaction timing",
            "method":"raw empty brackets and black_box empty loop; no constant subtraction"}}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactInput {
    path: PathBuf,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    sequence_id: String,
    bpa: ArtifactInput,
    kernel: ArtifactInput,
    path: String,
    workload: String,
    business_pages: u32,
    warmup_transactions: u32,
    measured_transactions: u32,
    scenario: String,
}

impl Request {
    fn validate(&self) -> Result<(), DynError> {
        if self.schema != "txplane.private-reset.request.v1"
            || self.sequence_id.is_empty()
            || !matches!(self.path.as_str(), "store" | "resident")
            || !matches!(
                self.workload.as_str(),
                "private-reset" | "minimal" | "fib10"
            )
            || !matches!(self.business_pages, 0 | 1 | 16 | 128)
            || self.warmup_transactions > 64
            || !(1..=1000).contains(&self.measured_transactions)
            || !matches!(
                self.scenario.as_str(),
                "normal" | "user-fail" | "oog" | "fault"
            )
            || (self.scenario != "normal"
                && (self.workload != "private-reset"
                    || self.warmup_transactions != 0
                    || self.measured_transactions != 1))
            || (self.workload != "private-reset" && self.business_pages != 0)
        {
            return Err("invalid frozen private-reset workload request".into());
        }
        Ok(())
    }
}

pub(super) fn build_info() -> Value {
    #[cfg(feature = "e07-reference-paths")]
    return json!({"schema": "txplane.e07-build-info.v1", "reference_paths": true,
        "cleanup_policy": riscv32_vm::e07_cleanup::CLEANUP_POLICY,
        "probe_mode": riscv32_vm::e07_cleanup::PROBE_MODE});
    #[cfg(not(feature = "e07-reference-paths"))]
    json!({"schema": "txplane.e07-build-info.v1", "reference_paths": false})
}

pub(super) fn process_memory() -> Value {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kib = |key: &str| {
        status.lines().find_map(|line| {
            line.strip_prefix(key)?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()
        })
    };
    json!({"rss_kib": kib("VmRSS:"), "peak_rss_kib": kib("VmHWM:"),
        "source": "/proc/self/status", "scope": "entire driver process including ledger and receipt buffers"})
}

fn execute(
    runner: &mut TransactionRunner<VmRouter>,
    clock: Instant,
) -> Result<(u64, u64, u64, crate::abi::TransactionReceipt, Value), DynError> {
    #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
    riscv32_vm::e07_cleanup::reset();
    let cpu_start = thread_cpu_now()?;
    let (start, end, receipt) = execute_next(runner, clock)?;
    let thread_cpu_ns = thread_cpu_now()?
        .checked_sub(cpu_start)
        .ok_or("nonmonotonic CPU clock")?;
    #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
    let probe = riscv32_vm::e07_cleanup::snapshot();
    #[cfg(not(any(feature = "e07-probe-count", feature = "e07-probe-trace")))]
    let probe = Value::Null;
    Ok((start, end, thread_cpu_ns, receipt, probe))
}

fn produce(request: &Request) -> Result<Value, DynError> {
    request.validate()?;
    let measurement = calibrate_clocks()?;
    let preparation = Instant::now();
    let code = checked_bytes(&request.bpa.path, &request.bpa.sha256)?;
    let kernel = super::protocol::checked_kernel(&request.kernel.path, &request.kernel.sha256)?;
    let package = bpa::read_verified_package(&code)?;
    let artifacts = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
    let module = if request.path == "resident" {
        "reset_driver"
    } else {
        "private_reset"
    };
    let (function, entry_id, argument) = match request.workload.as_str() {
        "private-reset" => ("touch", 0, request.business_pages),
        "minimal" => ("minimal", 1, 0),
        _ => ("fib10", 2, 10),
    };
    let member = package
        .modules
        .iter()
        .find(|m| m.name == module)
        .ok_or("missing reset member")?;
    let entry = member
        .contract_manifest
        .entries
        .iter()
        .find(|e| e.name == function)
        .ok_or("missing reset entry")?;
    if entry.entry_id != entry_id
        || entry.parameters != ["u32"]
        || entry.returns != ["u32"]
        || !entry.object_slots.is_empty()
        || !member.contract_manifest.bound_objects.is_empty()
    {
        return Err("private-reset guest metadata mismatch".into());
    }
    let dependencies = contract_closure(&package, &artifacts, module)?;
    let mut engine = TxPlaneRv32Factory::interpreter_configuration();
    if engine.get("memory_backend").map(String::as_str) != Some("software-mmu") {
        return Err("private-reset experiment requires the frozen software MMU".into());
    }
    engine.insert(
        "interpreter_loop".into(),
        "reference-with-step-quiet".into(),
    );
    engine.insert("vm_logging".into(), "quiet".into());
    let indexes = package
        .modules
        .iter()
        .enumerate()
        .map(|(i, m)| (artifacts[&m.name], i))
        .collect();
    let artifact_ready = Instant::now();
    let mut runner = build_runner_with_genesis(
        &kernel,
        DEFAULT_RESOURCE_LIMIT,
        CALLER,
        true,
        None,
        false,
        &[],
        false,
        "reference-with-step-quiet",
        "full",
        |_| Ok(()),
    )?;
    let clock = Instant::now();
    let preparation_ns = duration_ns(preparation, clock)?;
    let artifact_validation_ns = duration_ns(preparation, artifact_ready)?;
    let factory_genesis_ns = duration_ns(artifact_ready, clock)?;
    let deployment = TransactionBuilder::deploy(
        1,
        DEFAULT_CONTRACT_ID,
        ArtifactFormat::RiscvElf32Le,
        code,
        metadata_placeholder_abi(),
    )
    .caller(CALLER)
    .resource_limit(DEFAULT_RESOURCE_LIMIT)
    .encode()?;
    runner.submit_transaction(&deployment)?;
    let (start, end, cpu_ns, deployed, probe) = execute(&mut runner, clock)?;
    let mut ok = deployed.status == ReceiptStatus::Committed;
    let mut rows = vec![("deploy", start, end, cpu_ns, deployed, probe)];
    let mut inputs = vec![];
    let mut roles = vec!["cold"];
    if request.scenario == "normal" {
        roles.extend(std::iter::repeat_n(
            "warmup",
            request.warmup_transactions as usize,
        ));
        roles.extend(std::iter::repeat_n(
            "measure",
            request.measured_transactions as usize,
        ));
    } else {
        roles.extend(["failure", "recovery"]);
    }
    if ok {
        ensure_deployed_selected_entry(&runner, artifacts[module], module, function)?;
        for (index, role) in roles.iter().enumerate() {
            let terminal = if *role == "failure" {
                match request.scenario.as_str() {
                    "user-fail" => 1,
                    "oog" => 2,
                    _ => 3,
                }
            } else {
                0
            };
            let input = argument | (terminal << 8);
            submit_contract_with_objects(
                &mut runner,
                index as u64 + 2,
                artifacts[module],
                CALLER,
                DEFAULT_RESOURCE_LIMIT,
                module,
                function,
                &input.to_le_bytes(),
                &dependencies,
                &[],
            )?;
            let (start, end, cpu_ns, receipt, probe) = execute(&mut runner, clock)?;
            // Record unexpected errors in raw instead of claiming reset success.
            ok = if *role == "failure" {
                receipt.status != ReceiptStatus::Committed
            } else {
                receipt.status == ReceiptStatus::Committed
            };
            inputs.push(input);
            rows.push((*role, start, end, cpu_ns, receipt, probe));
            if !ok {
                break;
            }
        }
    }
    let sequence_end = Instant::now();
    let sequence_ns = duration_ns(clock, sequence_end)?;
    let full_sequence_ns = duration_ns(preparation, sequence_end)?;
    let successful_transactions = rows
        .iter()
        .skip(1)
        .filter(|(_, _, _, _, receipt, _)| receipt.status == ReceiptStatus::Committed)
        .count();
    let amortization = if request.scenario == "normal" && ok {
        json!({"numerator_ns":full_sequence_ns, "successful_transactions":successful_transactions,
            "logical_calls":successful_transactions * if request.path == "resident" { 2 } else { 1 },
            "scope":"full prepared sequence including deploy/cold/warmup divided by all successful non-deploy transactions"})
    } else {
        Value::Null
    };
    let memory = process_memory();
    let transactions = rows.iter().enumerate().map(|(i, (role, start, end, cpu_ns, receipt, probe))| {
        let record = receipt_json(receipt, &indexes, if i == 0 { 0 } else { dependencies.len() }, i == 0)?;
        Ok(json!({"role": role, "service_start_ns": start, "service_end_ns": end,
            "service_ns": end - start, "thread_cpu_ns":cpu_ns, "receipt": record, "probe": probe,
            "argument_u32": i.checked_sub(1).map(|j| inputs[j]),
            "fee_settlement": receipt.fee_settlement.as_ref().map(|f| json!({
                "gas_object_id": f.gas_object_id, "gas_used": f.gas_used, "fee_amount": f.fee_amount})),
        }))
    }).collect::<Result<Vec<Value>, DynError>>()?;
    let process = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_nanos()
    );
    Ok(
        json!({"schema": "txplane.private-reset.sequence.v2", "sequence_id": request.sequence_id,
        "workload_id": "W-PRIVATE-RESET", "workload_version": 1, "workload": request.workload,
        "path": request.path, "scenario": request.scenario, "business_pages": request.business_pages,
        "declared_private_data_pages": 128, "page_size": 4096,
        "calls_per_successful_transaction": if request.path == "resident" { 2 } else { 1 },
        "terminal_status": if ok { "completed" } else { "unexpected-outcome" },
        "compiled": build_info(), "bpa_sha256": request.bpa.sha256, "kernel_sha256": request.kernel.sha256,
        "driver_sha256": hex_bytes(&Sha256::digest(std::fs::read(std::env::current_exe()?)?)),
        "backend": "TxPlaneRv32", "engine": engine,
        "fallback_count": FALLBACK_COUNT, "member_artifact_ids": artifacts,
        "process_instance_id": process, "ledger_instance_id": format!("{process}:ledger"),
        "factory_instance_id": format!("{process}:factory"), "transactions": transactions,
        "preparation_ns": preparation_ns,
        "preparation_breakdown":{"artifact_validation_ns":artifact_validation_ns, "factory_genesis_ns":factory_genesis_ns},
        "sequence_ns": sequence_ns, "full_sequence_ns":full_sequence_ns, "amortization":amortization,
        "measurement":measurement, "process_memory": memory,
        "timing_boundaries":{
            "calibration":"before preparation; excluded from preparation, sequence and service",
            "preparation":"artifact file reads/hash/validation/closure plus Factory/genesis, before deploy construction",
            "artifact_validation":"BPA/kernel reads and hashes, ABI/BPA/entry validation, dependency closure and engine metadata",
            "factory_genesis":"fresh production Factory/ledger/genesis construction",
            "sequence":"deploy construction through last invocation and result buffering; excludes preparation and raw serialization",
            "full_sequence":"preparation plus sequence; excludes request file parsing, calibration, raw encoding and output I/O",
            "service":"run_next only; CPU reads and diagnostic reset/snapshot outside",
            "thread_cpu":"encloses execute_next including pending check and two wall reads; excludes diagnostic reset/snapshot"},
        "clock": "std::time::Instant monotonic nanoseconds", "service_boundary": "run_next only",
        "state": {"business_objects": [], "business_effects_expected": 0},
        "reset_oracle": "guest volatile nonzero data-template edge words and zero bss sentinel checked before each call; heap/stack/stale-view covered by VM conformance"}),
    )
}

pub(super) fn main(args: &[String]) -> Result<(), DynError> {
    if args == ["--capabilities"] {
        println!(
            "{}",
            json!({"schema":"txplane.private-reset.capabilities.v1",
            "request_schema":"txplane.private-reset.request.v1", "result_schema":"txplane.private-reset.sequence.v2",
            "measurement_schema":"txplane.e07.measurement.v1", "compiled":build_info(),
            "paths":["store","resident"], "workloads":["private-reset","minimal","fib10"],
            "scenarios":["normal","user-fail","oog","fault"]})
        );
        return Ok(());
    }
    if args.len() != 2 {
        return Err("usage: --private-reset-sequence REQUEST.json NEW-OUTPUT.json".into());
    }
    let bytes = std::fs::read(&args[0])?;
    let request: Request = serde_json::from_slice(&bytes)?;
    request.validate()?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[1])?;
    let mut raw = produce(&request)?;
    raw["request_sha256"] = json!(hex_bytes(&Sha256::digest(&bytes)));
    serde_json::to_writer_pretty(&mut file, &raw)?;
    file.write_all(b"\n")?;
    if raw["terminal_status"] != "completed" {
        return Err("private-reset sequence failed; see raw receipts".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn clock_calibration_retains_raw_samples_and_cpu_scope() {
        let measurement = calibrate_clocks().unwrap();
        assert_eq!(measurement["cpu_clock"], "CLOCK_THREAD_CPUTIME_ID");
        assert_eq!(measurement["counter_availability"]["pmu"], "unavailable");
        assert!(measurement["resolution"]["thread_cpu_ns"].as_u64().unwrap() > 0);
        let calibration = &measurement["calibration"];
        assert_eq!(calibration["samples"], CALIBRATION_SAMPLES);
        assert_eq!(calibration["empty_loop_iterations"], EMPTY_LOOP_ITERATIONS);
        for name in ["wall_bracket_ns", "thread_cpu_bracket_ns", "empty_loop_ns"] {
            let samples = calibration[name].as_array().unwrap();
            assert_eq!(samples.len(), CALIBRATION_SAMPLES);
            assert!(samples.iter().all(|sample| sample.as_u64().is_some()));
            assert!(samples.iter().any(|sample| sample.as_u64().unwrap() > 0));
        }
        // A real CPU-active control must advance the same clock used around
        // run_next; this is not a fabricated availability label or wall alias.
        let start = thread_cpu_now().unwrap();
        for value in 0..10_000 {
            black_box(value);
        }
        assert!(thread_cpu_now().unwrap() > start);
    }

    #[test]
    fn frozen_workload_rejects_runtime_mechanisms_and_unplanned_inputs() {
        let request = json!({"schema":"txplane.private-reset.request.v1", "sequence_id":"check",
            "bpa":{"path":"guest.bpa","sha256":"00"}, "kernel":{"path":"kernel.elf","sha256":"00"},
            "path":"store", "workload":"private-reset", "business_pages":128,
            "warmup_transactions":2, "measured_transactions":100, "scenario":"normal"});
        serde_json::from_value::<Request>(request.clone())
            .unwrap()
            .validate()
            .unwrap();
        for (field, value) in [
            ("cleanup_policy", json!("full-private-pages")),
            ("probe_mode", json!("trace")),
        ] {
            let mut invalid = request.clone();
            invalid[field] = value;
            assert!(serde_json::from_value::<Request>(invalid).is_err());
        }
        for (field, value) in [
            ("business_pages", json!(2)),
            ("path", json!("fake-resident")),
            ("scenario", json!("user-fail")),
            ("measured_transactions", json!(0)),
        ] {
            let mut invalid = request.clone();
            invalid[field] = value;
            assert!(
                serde_json::from_value::<Request>(invalid)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
    }
}
