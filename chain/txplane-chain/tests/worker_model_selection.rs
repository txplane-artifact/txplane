//! Real CLI coverage of automatic worker selection and explicit overrides.
//! Run with --features host-mmu,software-mmu and source-built kernel/BPA inputs.
#![cfg(all(
    target_os = "linux",
    feature = "host-mmu",
    feature = "software-mmu",
    not(feature = "host-mmu-only"),
    not(feature = "software-mmu-only")
))]

use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const TRANSACTIONS: u64 = 8;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "txplane-worker-selection-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn invoke(&self, label: &str, arguments: &[String]) -> (u32, String) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_txplane-parallel-bench"));
        command.current_dir(repository()).args(arguments);
        for (key, _) in std::env::vars_os() {
            if key
                .to_str()
                .is_some_and(|key| key.starts_with("TXPLANE_") || key == "RISCV_ITEXT")
            {
                command.env_remove(key);
            }
        }
        command
            .env("TXPLANE_VM_QUIET", "1")
            .env("TXPLANE_REPORT_MEMORY_BACKEND", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = command.spawn().unwrap();
        let pid = child.id();
        let output = child.wait_with_output().unwrap();
        std::fs::write(self.0.join(format!("{label}.stdout")), &output.stdout).unwrap();
        std::fs::write(self.0.join(format!("{label}.stderr")), &output.stderr).unwrap();
        std::fs::write(
            self.0.join(format!("{label}.command.json")),
            serde_json::to_vec_pretty(&json!({
                "arguments": arguments, "pid": pid, "status": output.status.code(),
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(
            output.status.success(),
            "{label} failed; evidence: {}\n{}",
            self.0.display(),
            String::from_utf8_lossy(&output.stderr),
        );
        (pid, String::from_utf8(output.stderr).unwrap())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("worker selection evidence retained at {}", self.0.display());
        } else {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
}

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn backend_pids(stderr: &str, backend: &str) -> BTreeSet<u64> {
    stderr
        .lines()
        .filter(|line| line.starts_with("TXPLANE_MEMORY_BACKEND "))
        .map(|line| {
            let fields: BTreeMap<_, _> = line
                .split_whitespace()
                .filter_map(|field| field.split_once('='))
                .collect();
            assert_eq!(fields["requested"], backend);
            assert_eq!(fields["actual"], backend);
            assert_eq!(fields["ready"], "1");
            fields["pid"].parse().unwrap()
        })
        .collect()
}

fn check_run(
    result: &Value,
    frozen: &Value,
    coordinator: u32,
    workers: u64,
    requested: &str,
    model: &str,
    effects_checked: bool,
) -> BTreeSet<u64> {
    let summary = &result["summary"];
    assert_eq!(summary["status"], "PASS");
    assert_eq!(summary["transactions"], TRANSACTIONS);
    assert_eq!(summary["committed"], TRANSACTIONS);
    assert_eq!(summary["rejected"], 0);
    assert_eq!(summary["receipt_match"], true);
    assert_eq!(summary["state_match"], true);
    assert_eq!(summary["effects_checked"], effects_checked);
    assert_eq!(result["receipts"], frozen["expected_outcomes"]);
    assert_eq!(result["state"], frozen["expected_state"]);
    if effects_checked {
        assert_eq!(summary["effects_match"], true);
        assert_eq!(result["effects"], frozen["expected_effects"]);
    }
    assert!(
        result["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|outcome| {
                outcome["status"] == "committed"
                    && !outcome["changed_objects"].as_array().unwrap().is_empty()
                    && outcome["fee_amount"].as_u64().is_some()
            })
    );

    let manifest = &result["manifest"];
    assert_eq!(manifest["worker_model_requested"], requested);
    assert_eq!(manifest["worker_model"], model);
    assert_eq!(manifest["workers"], workers);
    assert_eq!(manifest["coordinator_pid"], coordinator);
    let pids: Vec<_> = manifest["worker_pids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pid| pid.as_u64().unwrap())
        .collect();
    if model == "threads" {
        assert!(pids.is_empty(), "thread workers must share coordinator PID");
    } else {
        assert_eq!(pids.len() as u64, workers);
        assert_eq!(pids.iter().collect::<BTreeSet<_>>().len(), pids.len());
        for pid in &pids {
            assert!(*pid > 0 && *pid != u64::from(coordinator));
            assert!(
                !Path::new(&format!("/proc/{pid}")).exists(),
                "execution process {pid} was not reaped",
            );
        }
    }
    let timings = result["timings"].as_array().unwrap();
    assert_eq!(timings.len() as u64, TRANSACTIONS);
    let mut executed_pids = BTreeSet::new();
    for timing in timings {
        let worker = timing["worker"].as_u64().unwrap();
        assert!(worker < workers);
        if !timing["vm_start_ns"].is_null() {
            executed_pids.insert(if model == "threads" {
                u64::from(coordinator)
            } else {
                pids[worker as usize]
            });
        }
    }
    assert!(!executed_pids.is_empty(), "no real VM execution recorded");
    executed_pids
}

#[test]
fn cli_defaults_and_overrides_execute_real_transactions_in_the_selected_workers() {
    let scratch = Scratch::new();
    let input = scratch.0.join("input.json");
    let kernel = std::env::var_os("TXPLANE_RISCV32_KERNEL")
        .map(PathBuf::from)
        .unwrap_or_else(|| repository().join("kernel/kernel.elf"));
    let bpa = repository()
        .join("contract-examples/txplane_perf_sensitive/out/txplane_parallel_update.bpa");
    assert!(
        kernel.is_file(),
        "build the real kernel: {}",
        kernel.display()
    );
    assert!(
        bpa.is_file(),
        "build the real workload BPA: {}",
        bpa.display()
    );
    scratch.invoke(
        "generate",
        &[
            "generate".into(),
            "--input".into(),
            input.display().to_string(),
            "--kernel".into(),
            kernel.display().to_string(),
            "--bpa".into(),
            bpa.display().to_string(),
            "--workload".into(),
            "object-update".into(),
            "--count".into(),
            TRANSACTIONS.to_string(),
            "--conflict-rate".into(),
            "0".into(),
        ],
    );
    let frozen = read_json(&input);

    for (label, backend, requested, models) in [
        ("soft-default", "software-mmu", None, ["threads", "threads"]),
        ("host-default", "host-mmu", None, ["threads", "processes"]),
        (
            "host-threads",
            "host-mmu",
            Some("threads"),
            ["threads", "threads"],
        ),
        (
            "soft-processes",
            "software-mmu",
            Some("processes"),
            ["processes", "processes"],
        ),
    ] {
        let output = scratch.0.join(format!("{label}.json"));
        let mut arguments = vec![
            "verify".into(),
            "--input".into(),
            input.display().to_string(),
            "--output".into(),
            output.display().to_string(),
            "--workers".into(),
            "4".into(),
            "--memory-backend".into(),
            backend.into(),
        ];
        if let Some(requested) = requested {
            arguments.extend(["--worker-model".into(), requested.into()]);
        }
        let (pid, stderr) = scratch.invoke(label, &arguments);
        let serial = read_json(&output);
        assert_eq!(serial["manifest"]["mode"], "serial");
        let mut executed_pids = check_run(&serial, &frozen, pid, 1, "threads", "threads", true);
        for (workers, model) in [1, 4].into_iter().zip(models) {
            let parallel = read_json(&PathBuf::from(format!(
                "{}.round-0.parallel-{workers}.json",
                output.display(),
            )));
            assert_eq!(parallel["manifest"]["mode"], "parallel");
            executed_pids.extend(check_run(
                &parallel,
                &frozen,
                pid,
                workers,
                requested.unwrap_or("auto"),
                model,
                true,
            ));
        }
        assert_eq!(backend_pids(&stderr, backend), executed_pids, "{label}");
    }

    // An explicit auto request in serial mode must stay in-process even if the
    // configured worker count would select a Host process pool in parallel mode.
    let output = scratch.0.join("host-serial-auto.json");
    let (pid, stderr) = scratch.invoke(
        "host-serial-auto",
        &[
            "run".into(),
            "--input".into(),
            input.display().to_string(),
            "--output".into(),
            output.display().to_string(),
            "--memory-backend".into(),
            "host-mmu".into(),
            "--workers".into(),
            "4".into(),
            "--mode".into(),
            "serial".into(),
            "--worker-model".into(),
            "auto".into(),
        ],
    );
    let serial = read_json(&output);
    assert_eq!(serial["manifest"]["mode"], "serial");
    let executed_pids = check_run(
        &serial,
        &frozen,
        pid,
        1,
        "auto",
        "threads",
        cfg!(feature = "workload-measurement"),
    );
    assert_eq!(backend_pids(&stderr, "host-mmu"), executed_pids);
}
