//! Real transaction benchmark; defaults to serial execution on the compiled backend.
use riscv32_vm::core::MemoryBackendKind;
use std::{collections::BTreeMap, error::Error, path::Path};
use txplane_chain::{
    ParallelRunnerConfig,
    workloads::parallel::{self, WorkloadConfig, WorkloadInput},
};
fn execute() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let command = args.next().ok_or("expected generate, run or verify")?;
    let mut options = BTreeMap::new();
    while let Some(key) = args.next() {
        if !key.starts_with("--") {
            return Err("expected --option value".into());
        }
        let value = args.next().ok_or("option requires value")?;
        if options.insert(key, value).is_some() {
            return Err("duplicate option".into());
        }
    }
    for key in options.keys() {
        if ![
            "--input",
            "--output",
            "--seed",
            "--count",
            "--conflict-rate",
            "--hot-objects",
            "--version-mode",
            "--shared-gas",
            "--workload",
            "--object-bytes",
            "--kernel",
            "--bpa",
            "--memory-backend",
            "--workers",
            "--window-size",
            "--ledger-shards",
            "--thermal-state",
            "--cpus",
            "--control-cpu",
            "--mode",
            "--rounds",
            "--worker-model",
        ]
        .contains(&key.as_str())
        {
            return Err(format!("unknown option {key}").into());
        }
    }
    let get = |k: &str, d: &str| options.get(k).cloned().unwrap_or(d.into());
    let input_path = get("--input", "input.json");
    let output = get("--output", "result.json");
    if command == "generate" {
        let config = WorkloadConfig {
            seed: get("--seed", "42").parse()?,
            count: get("--count", "2000").parse()?,
            conflict_rate: get("--conflict-rate", "0").parse()?,
            hot_objects: get("--hot-objects", "1").parse()?,
            version_mode: get("--version-mode", "ordered-version"),
            shared_gas: get("--shared-gas", "false").parse()?,
            workload: get("--workload", "object-update"),
            object_bytes: get("--object-bytes", "4096").parse()?,
        };
        let bpa = get("--bpa", parallel::default_bpa(&config.workload));
        let input = parallel::generate(
            config,
            Path::new(&get("--kernel", "kernel/kernel.elf")),
            Path::new(&bpa),
        )?;
        std::fs::write(input_path, serde_json::to_vec_pretty(&input)?)?;
        return Ok(());
    }
    let input: WorkloadInput = serde_json::from_slice(&std::fs::read(input_path)?)?;
    let backend = get(
        "--memory-backend",
        MemoryBackendKind::compiled_default().as_str(),
    )
    .parse()?;
    let worker_model = get("--worker-model", "auto").parse()?;
    let runtime = txplane_chain::chain::runtime_config::FrozenRuntimeConfig::project()?;
    let mut config = ParallelRunnerConfig {
        workers: get("--workers", &runtime.scheduler().workers.to_string()).parse()?,
        window_size: get(
            "--window-size",
            &runtime.scheduler().window_size.to_string(),
        )
        .parse()?,
        ledger_shards: get(
            "--ledger-shards",
            &runtime.scheduler().ledger_shards.to_string(),
        )
        .parse()?,
        cpu_set: options
            .get("--cpus")
            .map(|s| s.split(',').map(str::parse).collect())
            .transpose()?
            .unwrap_or_else(|| runtime.scheduler().cpu_set.clone()),
        control_cpu: options
            .get("--control-cpu")
            .map(|s| s.parse())
            .transpose()?
            .or(runtime.scheduler().control_cpu),
        ..ParallelRunnerConfig::from_runtime(runtime)
    };
    let warm = match get("--thermal-state", "cold").as_str() {
        "cold" => false,
        "warm" => true,
        _ => return Err("thermal-state must be cold or warm".into()),
    };
    config.capture_effects = command == "verify" || cfg!(feature = "workload-measurement");
    let result = match command.as_str() {
        "run" => {
            let mode = get("--mode", "serial");
            if !["serial", "parallel"].contains(&mode.as_str()) {
                return Err("mode must be serial or parallel".into());
            }
            parallel::run_with_worker_model(
                &input,
                mode == "parallel",
                backend,
                config,
                warm,
                worker_model,
            )?
            .0
        }
        "verify" => {
            let (serial, state) = parallel::run(
                &input,
                false,
                backend,
                ParallelRunnerConfig {
                    capture_effects: true,
                    ..ParallelRunnerConfig::from_runtime(runtime)
                },
                warm,
            )?;
            let rounds: usize = get("--rounds", "1").parse()?;
            if rounds == 0 {
                return Err("rounds must be positive".into());
            }
            let mut resources = Vec::new();
            for round in 0..rounds {
                for workers in [1, config.workers.max(2)] {
                    let mut c = config.clone();
                    c.workers = workers;
                    c.cpu_set.clear();
                    c.control_cpu = None;
                    let (parallel, other) = parallel::run_with_worker_model(
                        &input,
                        true,
                        backend,
                        c,
                        warm,
                        worker_model,
                    )?;
                    std::fs::write(
                        format!("{output}.round-{round}.parallel-{workers}.json"),
                        serde_json::to_vec_pretty(&parallel)?,
                    )?;
                    if serial.receipts != parallel.receipts
                        || serial.effects != parallel.effects
                        || !state.durable_eq(&other)
                    {
                        return Err("serial/parallel semantic mismatch".into());
                    }
                }
                resources.push(parallel::process_resources());
            }
            std::fs::write(
                format!("{output}.resources.json"),
                serde_json::to_vec_pretty(&resources)?,
            )?;
            for sample in &resources {
                parallel::verify_empty_host_cache(sample)?;
            }
            if rounds >= 6 {
                let base = &resources[rounds / 2];
                let last = resources.last().unwrap();
                // Adjacent PROT_NONE cached windows can merge/split VMAs without
                // changing ownership. Check the resources themselves on every
                // post-warmup sample; preserve /proc maps for diagnosis.
                for key in ["fds", "threads", "host_memfd_maps"] {
                    if base[key].as_u64().is_none()
                        || resources[rounds / 2..].iter().any(|r| r[key] != base[key])
                    {
                        return Err(format!("persistent {key} growth; see resources.json").into());
                    }
                }
                if last["rss_kib"].as_u64().ok_or("RSS unavailable")?
                    > base["rss_kib"].as_u64().ok_or("RSS unavailable")? + 16384
                {
                    return Err("sustained RSS growth exceeds 16 MiB; see resources.json".into());
                }
            }
            serial
        }
        _ => return Err("unknown command".into()),
    };
    std::fs::write(&output, serde_json::to_vec_pretty(&result)?)?;
    println!("{}", result.summary);
    if result.summary["status"] != "PASS" {
        return Err("semantic verification failed; see complete result output".into());
    }
    Ok(())
}
fn main() {
    // The same frozen executable implements the worker protocol, keeping the
    // coordinator and child backend/features/PGO identity identical.
    if std::env::args().nth(1).as_deref() == Some("--process-vm-worker") {
        let result = (|| -> Result<(), Box<dyn Error>> {
            #[cfg(target_os = "linux")]
            {
                let backend = std::env::args()
                    .nth(2)
                    .ok_or("missing worker backend")?
                    .parse()?;
                txplane_chain::vm::process_pool::run_worker(backend)?;
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            {
                Err("process workers currently require Linux".into())
            }
        })();
        if let Err(error) = result {
            eprintln!("process VM worker failed: {error}");
            std::process::exit(1);
        }
        return;
    }
    if let Err(error) = execute() {
        let args: Vec<_> = std::env::args().collect();
        let output = args
            .windows(2)
            .find(|a| a[0] == "--output")
            .map(|a| a[1].as_str())
            .unwrap_or("result.json");
        let _ = std::fs::write(
            format!("{output}.failure.json"),
            serde_json::to_vec_pretty(
                &serde_json::json!({"status":"FAIL","error":error.to_string(),"command":args}),
            )
            .unwrap(),
        );
        eprintln!("ENG-002 FAILED: {error}");
        std::process::exit(1)
    }
}
