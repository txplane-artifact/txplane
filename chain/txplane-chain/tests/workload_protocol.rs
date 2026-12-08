//! CLI contract tests, not measured VM evidence. Both frontends must use the
//! same in-process driver and reject unsupported profiles before execution.
#![cfg(feature = "workload-measurement")]
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

const BINARIES: [&str; 2] = [
    env!("CARGO_BIN_EXE_txplane-contract-runner"),
    env!("CARGO_BIN_EXE_txplane-ledger-loadgen"),
];

fn command(binary: &str) -> Command {
    let mut command = Command::new(binary);
    for (key, _) in std::env::vars_os() {
        if key
            .to_str()
            .is_some_and(|key| key.starts_with("TXPLANE_") || key == "RISCV_ITEXT")
        {
            command.env_remove(key);
        }
    }
    command
}

fn capability(binary: &str, mode: &str) -> Value {
    let result = command(binary)
        .args([mode, "--capabilities"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "txplane-protocol-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn request() -> Value {
    json!({"schema":"txplane.t6-sequence.request.v2", "sequence_id":"test:1", "cell_id":"test",
        "seed":0, "repetition":0, "bpa":"nonexistent.bpa", "kernel":"nonexistent.elf",
        "bpa_sha256":"00", "kernel_sha256":"00", "module":"group_callee", "function":"performance_static",
        "entry_id":1, "calls":1, "object_bytes":4, "warmup_transactions":0, "measured_transactions":1,
        "resource_limit":5000000, "execution":{"logical_sequence_id":"test", "attempt_id":1,
            "configuration":capability(BINARIES[0], "--t6-sequence")["configuration"]}})
}

fn invoke(binary: &str, input: &std::path::Path, output: &std::path::Path) -> Output {
    command(binary)
        .arg("--t6-sequence")
        .arg(input)
        .arg(output)
        .output()
        .unwrap()
}

#[test]
fn both_frontends_report_the_same_library_and_capabilities() {
    for mode in ["--t6-sequence", "--workload-sequence"] {
        let a = capability(BINARIES[0], mode);
        assert_eq!(a, capability(BINARIES[1], mode));
        assert_eq!(a["producer"], "txplane-chain::workloads");
        assert_eq!(
            a["configuration"]["engine"]["execution_strategy"],
            "ComplianceFocused"
        );
    }
}

#[test]
fn unsupported_configuration_and_legacy_request_do_not_create_output() {
    let scratch = Scratch::new();
    let input = scratch.0.join("request.json");
    let output = scratch.0.join("result.json");
    for binary in BINARIES {
        for key in ["suite", "memory", "identity", "legacy"] {
            let mut invalid = request();
            match key {
                "suite" => invalid["execution"]["configuration"]["abi_suite_id"] = json!(5),
                "memory" => {
                    invalid["execution"]["configuration"]["engine"]["memory_backend"] =
                        json!("hardware-mmu")
                }
                "identity" => invalid["execution"]["attempt_id"] = json!(0),
                _ => {
                    invalid["schema"] = json!("txplane.t6-sequence.request.v1");
                }
            }
            std::fs::write(&input, serde_json::to_vec(&invalid).unwrap()).unwrap();
            assert!(!invoke(binary, &input, &output).status.success(), "{key}");
            assert!(!output.exists());
        }
    }
}

#[test]
fn existing_output_and_symlink_are_never_overwritten() {
    let scratch = Scratch::new();
    let input = scratch.0.join("request.json");
    let output = scratch.0.join("result.json");
    std::fs::write(&input, serde_json::to_vec(&request()).unwrap()).unwrap();
    std::fs::write(&output, "existing evidence").unwrap();
    for binary in BINARIES {
        assert!(!invoke(binary, &input, &output).status.success());
        assert_eq!(
            std::fs::read_to_string(&output).unwrap(),
            "existing evidence"
        );
        assert!(!invoke(binary, &input, &input).status.success());
        #[cfg(unix)]
        {
            let link = scratch.0.join(format!("result-link-{}", binary.len()));
            std::os::unix::fs::symlink(&output, &link).unwrap();
            assert!(!invoke(binary, &input, &link).status.success());
            assert_eq!(
                std::fs::read_to_string(&output).unwrap(),
                "existing evidence"
            );
        }
    }
}

#[test]
fn environmental_path_changes_fail_without_fallback() {
    for binary in BINARIES {
        for key in [
            "RISCV_ITEXT",
            "TXPLANE_PRELINK_BASE_LAYOUT",
            "TXPLANE_ACCEPTANCE_KERNEL_WATCHPOINTS",
        ] {
            let result = command(binary)
                .args(["--t6-sequence", "--capabilities"])
                .env(key, "1")
                .output()
                .unwrap();
            assert!(!result.status.success());
            assert!(
                String::from_utf8_lossy(&result.stderr)
                    .contains("unrecorded execution environment")
            );
        }
    }
}
