//! Real minimal guest execution with independent Gas and automatic worker selection.
//! Requires source-built kernel and sensitive BPA; missing artifacts are failures.
#![cfg(all(
    target_os = "linux",
    feature = "host-mmu",
    feature = "software-mmu",
    not(feature = "host-mmu-only"),
    not(feature = "software-mmu-only")
))]

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use txplane_chain::{
    abi::{
        ReceiptStatus, TransactionPayload, decode_receipt, decode_transaction, encode_transaction,
    },
    encode_prelink_call_arguments,
    workloads::parallel::{LIMIT, WorkloadInput},
};

const COUNT: usize = 8;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "txplane-parallel-minimal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn invoke(&self, label: &str, arguments: &[String], succeeds: bool) -> (u32, String) {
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
        let child = command
            .env("TXPLANE_VM_QUIET", "1")
            .env("TXPLANE_REPORT_MEMORY_BACKEND", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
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
        assert_eq!(
            output.status.success(),
            succeeds,
            "{label}: evidence at {}\n{}",
            self.0.display(),
            String::from_utf8_lossy(&output.stderr),
        );
        (pid, String::from_utf8(output.stderr).unwrap())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("minimal evidence retained at {}", self.0.display());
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

// Re-sign deliberately invalid evidence so the rejection proves semantic input
// validation, rather than merely detecting a stale file digest.
fn save_resealed(path: &Path, input: &WorkloadInput) {
    let mut value = serde_json::to_value(input).unwrap();
    value["manifest"]["input_sha256"] = Value::Null;
    let digest = Sha256::digest(serde_json::to_vec(&value).unwrap());
    value["manifest"]["input_sha256"] = json!(hex(&digest));
    std::fs::write(path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
}

fn check_empty_execution(result: &Value, frozen: &Value) {
    let summary = &result["summary"];
    assert_eq!(summary["status"], "PASS");
    assert_eq!(summary["committed"], COUNT);
    assert_eq!(summary["rejected"], 0);
    assert_eq!(summary["receipt_match"], true);
    assert_eq!(summary["state_match"], true);
    assert_eq!(summary["effects_checked"], true);
    assert_eq!(summary["effects_match"], true);
    assert_eq!(summary["minimal_oracle_passed"], true);
    assert_eq!(result["receipts"], frozen["expected_outcomes"]);
    assert_eq!(result["effects"], frozen["expected_effects"]);
    assert_eq!(result["state"], frozen["expected_state"]);
    assert_eq!(frozen["initial_state"]["objects"], json!([]));

    // The real genesis contains system configuration objects. Restore only the
    // transaction Gas balances/versions, then compare with the independently
    // recorded pre-execution ledger digest. This checks system objects, catalog,
    // bindings, allocators and unrelated Gas without assuming an empty ledger.
    let mut restored = result["state"].clone();
    for id in frozen["initial_state"]["gas"].as_array().unwrap() {
        let gas = restored["gas"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|gas| gas["id"] == *id)
            .unwrap();
        gas["version"] = json!(0);
        gas["balance"] = json!(u64::MAX);
    }
    assert_eq!(
        hex(&Sha256::digest(serde_json::to_vec(&restored).unwrap())),
        frozen["manifest"]["initial_sha256"].as_str().unwrap(),
        "minimal changed state beyond its independent Gas settlement",
    );

    let raw = result["raw_receipts"].as_array().unwrap();
    assert_eq!(raw.len(), COUNT);
    for (index, encoded) in raw.iter().enumerate() {
        let receipt = decode_receipt(&unhex(encoded.as_str().unwrap())).unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Committed);
        assert!(receipt.failure.is_none());
        assert!(receipt.changed_objects.is_empty());
        assert!(receipt.created_objects.is_empty());
        assert!(receipt.deleted_objects.is_empty());
        assert!(receipt.events.is_empty());
        assert!(receipt.event_materials.is_empty());
        assert!(receipt.resource_usage.native_instructions > 0);
        assert!(receipt.resource_usage.gas_consumed <= LIMIT);
        let returned: Vec<_> = receipt
            .trace
            .iter()
            .filter(|row| row.starts_with("txplane-suite4-result-v1;"))
            .flat_map(|row| row.split(';'))
            .filter_map(|field| field.strip_prefix("returned="))
            .collect();
        assert_eq!(
            returned,
            ["-"],
            "missing, duplicate or nonempty guest return"
        );

        let fee = receipt.fee_settlement.unwrap();
        let gas_id = frozen["initial_state"]["gas"][index].as_u64().unwrap();
        assert_eq!(fee.gas_object_id, gas_id);
        assert_eq!(fee.gas_used, receipt.resource_usage.gas_consumed);
        assert_eq!(fee.fee_amount, fee.gas_used, "fixture Gas price is one");
        let gas = result["state"]["gas"]
            .as_array()
            .unwrap()
            .iter()
            .find(|gas| gas["id"] == gas_id)
            .unwrap();
        assert_eq!(
            gas["version"], 1,
            "each independent Gas must settle exactly once"
        );
        assert_eq!(gas["balance"], u64::MAX - fee.fee_amount);
    }
}

#[test]
fn real_minimal_is_empty_but_executes_and_settles_gas_across_auto_worker_models() {
    let scratch = Scratch::new();
    let input_path = scratch.0.join("input.json");
    let kernel = std::env::var_os("TXPLANE_RISCV32_KERNEL")
        .map(PathBuf::from)
        .unwrap_or_else(|| repository().join("kernel/kernel.elf"));
    assert!(
        kernel.is_file(),
        "build the real kernel: {}",
        kernel.display()
    );
    assert!(
        repository()
            .join("contract-examples/txplane_perf_sensitive/out/txplane_perf_sensitive.bpa")
            .is_file(),
        "run make -C contract-examples/txplane_perf_sensitive verify-bpa",
    );
    let generate = vec![
        "generate".into(),
        "--input".into(),
        input_path.display().to_string(),
        "--kernel".into(),
        kernel.display().to_string(),
        "--workload".into(),
        "minimal".into(),
        "--count".into(),
        COUNT.to_string(),
        "--conflict-rate".into(),
        "0".into(),
        "--shared-gas".into(),
        "false".into(),
    ];
    // Omit --bpa to exercise the public minimal workload's default artifact.
    scratch.invoke("generate", &generate, true);
    let frozen = read_json(&input_path);
    let input: WorkloadInput = serde_json::from_value(frozen.clone()).unwrap();
    assert!(input.initial_state.objects.is_empty());
    assert_eq!(input.initial_state.gas.len(), COUNT);
    assert_eq!(
        input
            .initial_state
            .gas
            .iter()
            .collect::<BTreeSet<_>>()
            .len(),
        COUNT
    );
    for (index, encoded) in input.ordered_transactions.iter().enumerate() {
        let tx = decode_transaction(&unhex(encoded)).unwrap();
        let payment = tx.gas_payment.unwrap();
        assert_eq!(payment.gas_object_id, input.initial_state.gas[index]);
        assert_eq!(payment.expected_version, 0);
        let TransactionPayload::Invoke {
            arguments,
            object_inputs,
            ..
        } = tx.payload
        else {
            panic!("minimal stream must invoke the real guest");
        };
        assert_eq!(arguments, b"bench\0minimal\0");
        assert!(object_inputs.is_empty());
        for category in ["business", "binding", "allocator"] {
            assert_eq!(input.manifest.plans[index][category], json!([]));
        }
        assert_eq!(input.manifest.plans[index]["may_create"], false);
        assert_eq!(input.manifest.plans[index]["barrier"], false);
    }
    for value in input.manifest.conflicts["counts"]
        .as_object()
        .unwrap()
        .values()
    {
        assert_eq!(value.as_u64(), Some(0));
    }

    for backend in ["software-mmu", "host-mmu"] {
        let output = scratch.0.join(format!("{backend}.json"));
        let (coordinator, stderr) = scratch.invoke(
            backend,
            &[
                "verify".into(),
                "--input".into(),
                input_path.display().to_string(),
                "--output".into(),
                output.display().to_string(),
                "--memory-backend".into(),
                backend.into(),
                "--worker-model".into(),
                "auto".into(),
                "--workers".into(),
                "4".into(),
                "--thermal-state".into(),
                "warm".into(),
            ],
            true,
        );
        check_empty_execution(&read_json(&output), &frozen);
        let mut expected_pids = BTreeSet::from([u64::from(coordinator)]);
        for workers in [1, 4] {
            let result = read_json(&PathBuf::from(format!(
                "{}.round-0.parallel-{workers}.json",
                output.display(),
            )));
            check_empty_execution(&result, &frozen);
            let manifest = &result["manifest"];
            let processes = backend == "host-mmu" && workers > 1;
            assert_eq!(manifest["worker_model_requested"], "auto");
            assert_eq!(
                manifest["worker_model"],
                if processes { "processes" } else { "threads" }
            );
            assert_eq!(manifest["workers"], workers);
            assert_eq!(manifest["coordinator_pid"], coordinator);
            let pids: BTreeSet<_> = manifest["worker_pids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|pid| pid.as_u64().unwrap())
                .collect();
            assert_eq!(pids.len(), if processes { workers as usize } else { 0 });
            assert!(!pids.contains(&u64::from(coordinator)));
            expected_pids.extend(pids);
        }
        let observed: BTreeSet<u64> = stderr
            .lines()
            .filter(|line| line.starts_with("TXPLANE_MEMORY_BACKEND "))
            .map(|line| {
                let fields: BTreeMap<_, _> = line
                    .split_whitespace()
                    .filter_map(|word| word.split_once('='))
                    .collect();
                assert_eq!(fields["requested"], backend);
                assert_eq!(fields["actual"], backend);
                assert_eq!(fields["ready"], "1");
                fields["pid"].parse().unwrap()
            })
            .collect();
        assert_eq!(
            observed, expected_pids,
            "every real executor needs backend evidence"
        );
    }

    for label in [
        "nonempty-payload",
        "shared-transaction-gas",
        "business-initial-state",
    ] {
        let mut invalid = input.clone();
        match label {
            "nonempty-payload" => {
                let mut tx = decode_transaction(&unhex(&invalid.ordered_transactions[0])).unwrap();
                let TransactionPayload::Invoke { arguments, .. } = &mut tx.payload else {
                    unreachable!()
                };
                *arguments = encode_prelink_call_arguments("bench", "minimal", &0u32.to_le_bytes());
                invalid.ordered_transactions[0] = hex(&encode_transaction(&tx).unwrap());
            }
            "shared-transaction-gas" => {
                let mut tx = decode_transaction(&unhex(&invalid.ordered_transactions[1])).unwrap();
                tx.gas_payment.as_mut().unwrap().gas_object_id = invalid.initial_state.gas[0];
                invalid.ordered_transactions[1] = hex(&encode_transaction(&tx).unwrap());
            }
            "business-initial-state" => invalid.initial_state.objects.push(1_000_000),
            _ => unreachable!(),
        }
        let altered = scratch.0.join(format!("{label}.json"));
        save_resealed(&altered, &invalid);
        let rejected_output = scratch.0.join(format!("{label}.result.json"));
        let (_, stderr) = scratch.invoke(
            label,
            &[
                "run".into(),
                "--input".into(),
                altered.display().to_string(),
                "--output".into(),
                rejected_output.display().to_string(),
                "--memory-backend".into(),
                "software-mmu".into(),
                "--worker-model".into(),
                "auto".into(),
            ],
            false,
        );
        assert!(stderr.contains("minimal"), "wrong rejection: {stderr}");
        assert!(
            !stderr.contains("hash mismatch"),
            "semantic check was not reached"
        );
        assert!(
            !rejected_output.exists(),
            "invalid input must not create a measurement"
        );
    }
}
