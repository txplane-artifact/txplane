//! Requires the source-built artifacts documented in vm/README.md; never skips.
use std::{
    path::PathBuf,
    process::{Command, Output},
};

fn run(extra: &[&str]) -> Output {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    Command::new(env!("CARGO_BIN_EXE_runner"))
        .current_dir(root)
        .env_remove("TXPLANE_MEMORY_BACKEND")
        .args([
            "--kernel-image=target/vm-docs/kernel.elf",
            "--contract=contract-examples/txplane_fib_entry/modules/fib/out/fib.so",
            "--contract-abi=contract-examples/txplane_fib_entry/modules/fib/out/package.abi",
            "--entry=fib_boot_with_params",
            "--arg-u32=10",
        ])
        .args(extra)
        .output()
        .unwrap()
}
fn output(result: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    )
}
#[test]
fn source_built_fib_completes_and_reclaims() {
    let result = run(&[]);
    let text = output(&result);
    assert!(result.status.success(), "{text}");
    let backend = riscv32_vm::core::MemoryBackendKind::compiled_default();
    assert!(
        text.contains(&format!("backend={backend} ready=1")),
        "{text}"
    );
    for expected in [
        "TxPlane exit: Completed",
        "TxPlane result: u32=55",
        "TxPlane reclaim: complete",
    ] {
        assert!(text.contains(expected), "{text}");
    }
}
#[test]
fn failures_never_publish_a_success_result() {
    for (args, expected) in [
        (vec!["--arg-u32=48"], "UserError"),
        (vec!["--gas=1"], "OutOfGas"),
        (vec!["--max-steps=1"], "HostFault"),
        (vec!["--entry=missing"], "entry not declared"),
        (vec!["--entry=fib_boot"], "public u32 -> u32"),
        (vec!["--contract-abi=missing.abi"], "No such file"),
    ] {
        let result = run(&args);
        let text = output(&result);
        assert!(!result.status.success(), "{text}");
        assert!(text.contains(expected), "expected {expected}: {text}");
        assert!(!text.contains("TxPlane result:"), "{text}");
    }
}
#[test]
fn explicit_backend_mismatch_is_rejected_before_loading_files() {
    use riscv32_vm::core::{MemoryBackendBuildPolicy, MemoryBackendKind};
    let other = match MemoryBackendKind::compiled_policy() {
        MemoryBackendBuildPolicy::SoftwareOnly => "host-mmu",
        MemoryBackendBuildPolicy::HostOnly => "software-mmu",
        MemoryBackendBuildPolicy::DualCapability => "invalid",
    };
    let result = Command::new(env!("CARGO_BIN_EXE_runner"))
        .env("TXPLANE_MEMORY_BACKEND", other)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(output(&result).contains("backend"));
}

#[test]
fn malformed_admission_metadata_is_rejected_before_execution() {
    struct TempAbi(PathBuf);
    impl Drop for TempAbi {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source =
        std::fs::read(root.join("contract-examples/txplane_fib_entry/modules/fib/out/package.abi"))
            .unwrap();
    let path = TempAbi(std::env::temp_dir().join(format!(
        "txplane-standalone-admission-{}.abi",
        std::process::id()
    )));
    for case in 0..8 {
        let mut document: serde_json::Value = serde_json::from_slice(&source).unwrap();
        let metadata = document[0]["metadata"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|row| {
                row["key"] == serde_json::json!(txplane_artifact::CONTRACT_MANIFEST_METADATA_KEY)
            })
            .unwrap();
        let encoded: Vec<u8> = serde_json::from_value(metadata["value"].clone()).unwrap();
        let mut envelope: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        let manifest = &mut envelope["manifest"];
        let expected = match case {
            0 => {
                manifest["domain_id"] = 0.into();
                "standalone requires one member"
            }
            1 => {
                manifest["entries"][0]["name"] = "fib_boot_with_params".into();
                "unambiguous selectors"
            }
            2 => {
                manifest["entries"][0]["name"] = "invalid\0selector".into();
                "without NUL"
            }
            3 => {
                manifest["entries"][0]["entry_id"] = 100.into();
                "entry IDs must be dense and ordered"
            }
            4..=7 => {
                let ids = match case {
                    4 => vec![0],
                    5 => vec![1, 1],
                    6 => vec![2, 1],
                    _ => (1..=txplane_artifact::MAX_MEMBER_EVENT_DECLARATIONS + 1).collect(),
                };
                manifest["event_types"] = serde_json::json!(ids);
                "event declarations must be sorted, nonzero and at most"
            }
            _ => unreachable!(),
        };
        metadata["value"] = serde_json::json!(serde_json::to_vec(&envelope).unwrap());
        std::fs::write(&path.0, serde_json::to_vec(&document).unwrap()).unwrap();
        let result = run(&[&format!("--contract-abi={}", path.0.display())]);
        let text = output(&result);
        assert!(!result.status.success(), "{text}");
        assert!(text.contains(expected), "expected {expected}: {text}");
        assert!(!text.contains("TxPlane ready:"), "{text}");
    }
}


#[test]
fn manifest_event_authority_is_preserved_without_implicit_print_grants() {
    struct TempAbi(PathBuf);
    impl Drop for TempAbi {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source =
        std::fs::read(root.join("contract-examples/txplane_fib_entry/modules/fib/out/package.abi"))
            .unwrap();
    let path = TempAbi(std::env::temp_dir().join(format!(
        "txplane-standalone-events-{}.abi",
        std::process::id()
    )));
    // The existing Fib emits type 1 through println!. High IDs are legal IDs,
    // while the capacity bounds how many declarations a member can publish.
    for (event_types, permitted) in [
        (vec![], false),
        (vec![2, u32::MAX], false),
        (vec![1, u32::MAX], true),
        ((1..=txplane_artifact::MAX_MEMBER_EVENT_DECLARATIONS).collect(), true),
    ] {
        let mut document: serde_json::Value = serde_json::from_slice(&source).unwrap();
        let metadata = document[0]["metadata"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|row| {
                row["key"] == serde_json::json!(txplane_artifact::CONTRACT_MANIFEST_METADATA_KEY)
            })
            .unwrap();
        let encoded: Vec<u8> = serde_json::from_value(metadata["value"].clone()).unwrap();
        let mut envelope: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        envelope["manifest"]["event_types"] = serde_json::json!(event_types);
        metadata["value"] = serde_json::json!(serde_json::to_vec(&envelope).unwrap());
        std::fs::write(&path.0, serde_json::to_vec(&document).unwrap()).unwrap();
        let result = run(&[&format!("--contract-abi={}", path.0.display())]);
        let text = output(&result);
        assert_eq!(result.status.success(), permitted, "{event_types:?}: {text}");
        assert!(text.contains("ready=1"), "{text}");
        if permitted {
            assert!(text.contains("TxPlane result: u32=55"), "{text}");
            assert!(text.contains("TxPlane reclaim: complete"), "{text}");
        } else {
            assert!(text.contains("UserError"), "{text}");
            assert!(!text.contains("TxPlane result:"), "{text}");
        }
    }
}

#[test]
fn mismatched_kernel_configuration_is_rejected_before_execution() {
    struct TempKernel(PathBuf);
    impl Drop for TempKernel {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let original = std::fs::read(root.join("target/vm-docs/kernel.elf")).unwrap();
    let note = txplane_abi::configuration::EXECUTION_CONFIG_NOTE.as_slice();
    let offsets = original
        .windows(note.len())
        .enumerate()
        .filter_map(|(offset, bytes)| (bytes == note).then_some(offset))
        .collect::<Vec<_>>();
    assert_eq!(offsets.len(), 1);
    let offset = offsets[0];
    let path = TempKernel(std::env::temp_dir().join(format!(
        "txplane-standalone-config-{}.elf",
        std::process::id(),
    )));
    for duplicate in [false, true] {
        let mut bytes = original.clone();
        if duplicate {
            bytes.extend_from_slice(note);
        } else {
            bytes[offset + note.len() - 1] ^= 1;
        }
        std::fs::write(&path.0, bytes).unwrap();
        let result = run(&[&format!("--kernel-image={}", path.0.display())]);
        let text = output(&result);
        assert!(!result.status.success(), "{text}");
        assert!(
            text.contains("Kernel execution configuration identity"),
            "{text}"
        );
        assert!(!text.contains("TxPlane ready:"), "{text}");
        assert!(!text.contains("TxPlane result:"), "{text}");
    }
}
