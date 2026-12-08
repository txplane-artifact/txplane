//! L05: real generated Rust members/config consumers, never fabricated load plans.
use super::opt010_l02::{ObservedFactory, Probe, assert_real_execution, assert_returned};
use super::*;
use sha2::{Digest, Sha256};
use txplane_abi::suite::stable_v1::kernel_config::{ActivatedErrorCodeV1, SystemHookBindingV1};
use txplane_chain::ErrorCode;
use txplane_chain::abi::{Artifact, ArtifactKind, FailureKind};
use txplane_chain::chain::ledger::SecurityModuleRegistration;

const LIMIT: u64 = 200_000_000;

fn fixture() -> (PathBuf, serde_json::Value) {
    let path = PathBuf::from(std::env::var_os("TXPLANE_OPT010_LOADING_FIXTURE").expect(
        "prepare opt010_loading.py and set TXPLANE_OPT010_LOADING_FIXTURE to resolved.json",
    ));
    let base = path.parent().unwrap().to_owned();
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(manifest["schema"], "txplane.opt010.loading.v1");
    for (name, digest) in manifest["files"].as_object().unwrap() {
        assert_eq!(PathBuf::from(name).file_name().unwrap(), name.as_str());
        let bytes = std::fs::read(base.join(name)).unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(bytes)),
            digest.as_str().unwrap(),
            "artifact {name}"
        );
    }
    let security_cases = manifest["security_cases"].as_array().unwrap();
    assert_eq!(security_cases.len(), 3);
    for (case, (count, deny)) in
        security_cases
            .iter()
            .zip([(256, false), (256, true), (257, false)])
    {
        let name = format!(
            "loading_security_{count}_{}",
            if deny { "deny" } else { "allow" }
        );
        assert_eq!(case["module"], name);
        assert_eq!(case["bindings"], count);
        assert_eq!(case["deny_last"], deny);
        for file in [
            "Cargo.toml".to_owned(),
            "src/lib.rs".to_owned(),
            format!("out/{name}.so"),
            "out/package.abi".to_owned(),
        ] {
            let bytes =
                std::fs::read(base.join("workspace/modules").join(&name).join(&file)).unwrap();
            assert_eq!(
                format!("{:x}", Sha256::digest(bytes)),
                case["files"][&file].as_str().unwrap()
            );
        }
    }
    let kernel = PathBuf::from(
        std::env::var_os("TXPLANE_RISCV32_KERNEL").expect("source-built Kernel required"),
    );
    assert_eq!(
        format!("{:x}", Sha256::digest(std::fs::read(kernel).unwrap())),
        manifest["kernel"]["sha256"].as_str().unwrap()
    );
    (base, manifest)
}

fn setup(
    base: &std::path::Path,
) -> (
    TransactionRunner<ObservedFactory>,
    BTreeMap<String, u64>,
    Probe,
) {
    let bytes = std::fs::read(base.join("loading.bpa")).unwrap();
    let package = txplane_chain::bpa::read_verified_package(&bytes).unwrap();
    let ids = txplane_chain::bpa_artifact_ids(&package, 10).unwrap();
    let probe = Probe::default();
    let factory = ObservedFactory {
        inner: TxPlaneRv32Factory::from_environment().expect("strict selected backend"),
        probe: probe.clone(),
    };
    (
        runner_with_factory(bytes, factory, LIMIT, 100_000_000_000).unwrap(),
        ids,
        probe,
    )
}

fn transaction(
    runner: &TransactionRunner<ObservedFactory>,
    ids: &BTreeMap<String, u64>,
    module: &str,
    function: &str,
    nonce: u64,
) -> txplane_chain::abi::Transaction {
    let mut b = TransactionBuilder::new(nonce, ids[module])
        .caller(42)
        .resource_limit(LIMIT)
        .gas_payment(90, 1)
        .expected_gas_version(runner.gas_object(90).unwrap().version)
        .arguments(txplane_chain::sdk::encode_dynamic_entry_arguments(
            module,
            function,
            &[],
        ));
    for id in runner.contract_dependency_ids(ids[module]).unwrap() {
        b = b.contract_dependency(id);
    }
    b.build().unwrap()
}

fn execute(
    runner: &mut TransactionRunner<ObservedFactory>,
    tx: &txplane_chain::abi::Transaction,
) -> TransactionReceipt {
    let before = runner.snapshot();
    let gas_before = runner.gas_object(90).unwrap().clone();
    runner
        .submit_transaction(&txplane_chain::abi::encode_transaction(tx).unwrap())
        .unwrap();
    let receipt = runner.run_next().unwrap();
    println!(
        "OPT010_L05_RECEIPT {}",
        serde_json::json!({
            "transaction_id":receipt.transaction_id,"status":format!("{:?}",receipt.status),
            "native_instructions":receipt.resource_usage.native_instructions,
            "gas_consumed":receipt.resource_usage.gas_consumed,
            "copied_bytes":receipt.resource_usage.copied_bytes,
            "cross_domain_calls":receipt.resource_usage.cross_domain_calls,
            "fee_settlement":format!("{:?}",receipt.fee_settlement),
            "failure":format!("{:?}",receipt.failure),"trace":receipt.trace,
            "changed_objects":receipt.changed_objects,"created_objects":receipt.created_objects,
            "deleted_objects":receipt.deleted_objects,"events":receipt.events,
        })
    );
    assert!(receipt.changed_objects.is_empty());
    assert!(receipt.created_objects.is_empty());
    assert!(receipt.deleted_objects.is_empty());
    assert!(receipt.event_materials.is_empty());
    assert!(receipt.events.is_empty());
    if receipt
        .failure
        .as_ref()
        .is_some_and(|failure| failure.error_code == 77)
    {
        // A declared policy denial settles its measured gas and rolls back all
        // business/configuration state. It is not an uncharged bring-up failure.
        assert!(before.rollback_state_eq(&runner.snapshot()));
        let fee = receipt
            .fee_settlement
            .as_ref()
            .expect("charged semantic denial");
        assert_eq!(fee.gas_object_id, 90);
        assert_eq!(fee.gas_used, receipt.resource_usage.gas_consumed);
        assert_eq!(fee.fee_amount, fee.gas_used); // This fixture's gas price is 1.
        let mut expected_gas = gas_before;
        expected_gas.balance = expected_gas.balance.checked_sub(fee.fee_amount).unwrap();
        expected_gas.version = expected_gas.version.checked_add(1).unwrap();
        assert_eq!(runner.gas_object(90), Some(&expected_gas));
    }
    receipt
}

fn assert_semantic_denial(probe: &Probe, receipt: &TransactionReceipt, root_handle: u32) {
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::InvalidEffect),
        "{receipt:#?}"
    );
    let failure = receipt
        .failure
        .as_ref()
        .expect("declared policy denial material");
    assert_eq!(failure.kind, FailureKind::SemanticError);
    assert_eq!(failure.error_code, 77);
    assert_eq!(failure.source_frame_id, 0);
    assert_eq!(failure.source_contract_handle, root_handle);
    assert!(failure.message.is_empty());
    assert!(
        receipt
            .trace
            .iter()
            .any(|line| line == "txplane-rv32:abort")
    );
    assert!(receipt.resource_usage.native_instructions > 0);
    assert!(receipt.resource_usage.gas_consumed > 0);
    assert_real_execution(probe, receipt);
}

#[test]
fn loaded_member_domain_64_and_65_boundaries_recover_with_real_bpa() {
    let (base, manifest) = fixture();
    let (mut runner, ids, probe) = setup(&base);
    // Small→large→small and rejected→small reuse the same real VM factory.
    for (nonce, n) in [2, 31, 32, 33, 64, 2, 65, 2].into_iter().enumerate() {
        let name = format!("loading_members_{n}");
        let tx = transaction(&runner, &ids, &name, "run", nonce as u64 + 1);
        let case = manifest["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["module"] == name)
            .unwrap();
        let before = runner.snapshot();
        let report = runner.preflight_invoke(&tx).unwrap();
        assert_eq!(runner.snapshot(), before);
        assert_eq!(report.contracts.used, n);
        assert_eq!(report.entries.used, n.min(64));
        assert_eq!(report.domains.used, n.min(64));
        assert_eq!(report.load_members.used, n);
        assert_eq!(report.call_bindings.used, (n - 1).min(63));
        assert_eq!(report.static_capacity_fits, n <= 64);
        println!(
            "OPT010_L05_PREFLIGHT {}",
            serde_json::to_string(&report).unwrap()
        );
        let receipt = execute(&mut runner, &tx);
        if n <= 64 {
            assert_returned(
                &probe,
                &receipt,
                &(case["result"].as_u64().unwrap() as u32).to_le_bytes(),
            );
            let observed = probe.0.lock().unwrap();
            assert_eq!(observed.capacity[&tx.id].frames, Some(n as u32));
            println!(
                "OPT010_L05_FRAMES transaction={} frames={:?}",
                tx.id, observed.capacity[&tx.id].frames
            );
        } else {
            assert_eq!(
                receipt.status,
                ReceiptStatus::Rejected(ErrorCode::ResourceLimitExceeded),
                "{receipt:#?}"
            );
            assert!(!probe.0.lock().unwrap().executions.contains_key(&tx.id));
            assert!(receipt.event_materials.is_empty());
        }
    }
}

#[test]
fn external_entry_64_and_call_binding_256_boundaries_execute_and_reject() {
    let (base, manifest) = fixture();
    let (mut runner, ids, probe) = setup(&base);
    for (nonce, name) in [
        "loading_entries_64",
        "loading_bindings_256",
        "loading_entries_65",
        "loading_bindings_257",
        "loading_members_2",
    ]
    .into_iter()
    .enumerate()
    {
        let tx = transaction(&runner, &ids, name, "run", nonce as u64 + 1);
        let case = manifest["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["module"] == name)
            .unwrap();
        let accepts = case["accepts"].as_bool().unwrap();
        let before = runner.snapshot();
        let report = runner.preflight_invoke(&tx);
        assert_eq!(runner.snapshot(), before);
        if name == "loading_entries_65" {
            let error = report.unwrap_err();
            assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
            assert!(error.message.contains("entry metadata"), "{error:?}");
            println!("OPT010_L05_PREFLIGHT_REJECT {name} {error:?}");
        } else {
            let report = report.unwrap();
            assert_eq!(
                report.entries.used,
                case["entries"].as_u64().unwrap() as usize
            );
            assert_eq!(
                report.call_bindings.used,
                case["bindings"].as_u64().unwrap() as usize
            );
            assert_eq!(report.static_capacity_fits, accepts);
            println!(
                "OPT010_L05_PREFLIGHT {}",
                serde_json::to_string(&report).unwrap()
            );
        }
        let receipt = execute(&mut runner, &tx);
        if accepts {
            assert_returned(
                &probe,
                &receipt,
                &(case["result"].as_u64().unwrap() as u32).to_le_bytes(),
            );
        } else {
            assert_eq!(
                receipt.status,
                ReceiptStatus::Rejected(ErrorCode::ResourceLimitExceeded),
                "{receipt:#?}"
            );
            assert!(!probe.0.lock().unwrap().executions.contains_key(&tx.id));
            assert!(receipt.event_materials.is_empty());
        }
    }
}

#[test]
fn module_config_above_512_bytes_enforces_the_final_word_and_recovers() {
    let (base, _) = fixture();
    for bytes in [4, 516, 16380] {
        for deny in [false, true] {
            let (mut runner, ids, probe) = setup(&base);
            let filename = format!(
                "config-{bytes}-{}.txar",
                if deny { "deny" } else { "allow" }
            );
            let artifact = std::fs::read(base.join(&filename)).unwrap();
            let metadata = validate_module_artifact(&artifact).unwrap();
            assert_eq!(metadata.config_table.count, 1);
            let offset = metadata.config_table.offset as usize;
            let config = ModuleConfigEntryV1::from_le_bytes(
                &artifact[offset..offset + ModuleConfigEntryV1::BYTE_LEN],
            )
            .unwrap();
            assert_eq!(config.length, bytes);
            runner
                .register_artifact(Artifact::new(
                    80_000,
                    ArtifactKind::SecurityModule,
                    ArtifactFormat::TxPlaneArtifactV1,
                    artifact,
                ))
                .unwrap();
            runner
                .schedule_security_module(
                    None,
                    GovernanceCapability { id: 77 },
                    1,
                    SecurityModuleRegistration {
                        module_ref: ModuleRefV1::new(80_000, 1),
                        contract_selectable: false,
                        kcall_security_bindings: vec![],
                        system_hook_bindings: vec![SystemHookBindingV1 {
                            event_kind: SYSTEM_HOOK_CALL_ENTER,
                            security_module_index: 0,
                            module_config_index: 1,
                        }],
                        error_codes: vec![ActivatedErrorCodeV1 {
                            error_code: 77,
                            error_class: 1,
                            message_ref: 0,
                        }],
                    },
                )
                .unwrap();
            runner.set_block_height(1).unwrap();
            let tx = transaction(&runner, &ids, "loading_entries_64", "run", 1);
            let report = runner.preflight_invoke(&tx).unwrap();
            let root_handle = report
                .loaded_contracts
                .iter()
                .position(|contract| contract.artifact_id == report.entry_contract)
                .unwrap() as u32;
            let receipt = execute(&mut runner, &tx);
            if deny {
                assert_semantic_denial(&probe, &receipt, root_handle);
            } else {
                assert_returned(&probe, &receipt, &31u32.to_le_bytes());
            }
            // Entry 1 is allowed by the same tail rule after an entry-0 denial.
            let tx = transaction(&runner, &ids, "loading_entries_64", "spare1", 2);
            let receipt = execute(&mut runner, &tx);
            assert_returned(&probe, &receipt, &1u32.to_le_bytes());
            println!("OPT010_L05_CONFIG bytes={bytes} deny_last={deny} recovery=PASS");
        }
    }
}

#[test]
fn entry_security_binding_256_tail_is_consumed_and_257_rejects_before_vm() {
    let (base, fixture_manifest) = fixture();
    let (mut runner, ids, probe) = setup(&base);
    runner
        .register_artifact(Artifact::new(
            80_000,
            ArtifactKind::SecurityModule,
            ArtifactFormat::TxPlaneArtifactV1,
            std::fs::read(base.join("config-4-allow.txar")).unwrap(),
        ))
        .unwrap();
    runner
        .schedule_security_module(
            None,
            GovernanceCapability { id: 77 },
            1,
            SecurityModuleRegistration {
                module_ref: ModuleRefV1::new(80_000, 1),
                contract_selectable: true,
                kcall_security_bindings: vec![],
                system_hook_bindings: vec![],
                error_codes: vec![ActivatedErrorCodeV1 {
                    error_code: 77,
                    error_class: 1,
                    message_ref: 0,
                }],
            },
        )
        .unwrap();
    runner.set_block_height(1).unwrap();
    for (index, case) in fixture_manifest["security_cases"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let name = case["module"].as_str().unwrap();
        let count = case["bindings"].as_u64().unwrap() as usize;
        let deny_last = case["deny_last"].as_bool().unwrap();
        let manifest = runner.contract_manifest(ids[name]).unwrap();
        let entry = manifest
            .prelink_entry_signatures
            .iter()
            .find(|entry| entry.entry_id == 0)
            .unwrap();
        assert_eq!(entry.security_bindings.len(), count);
        for (i, binding) in entry.security_bindings.iter().enumerate() {
            assert_eq!(binding.binding_id, i as u32);
            assert_eq!(binding.module_id, 64);
            assert_eq!(binding.hook_mask, 1);
            let expected = if deny_last && i + 1 == count {
                0u32
            } else {
                u32::MAX
            };
            assert_eq!(binding.config, expected.to_le_bytes());
        }
        println!(
            "OPT010_L05_ENTRY_BINDINGS module={name} artifact_id={} count={count} deny_last={deny_last}",
            ids[name]
        );
        let tx = transaction(&runner, &ids, name, "run", 10 + index as u64 * 2);
        let before = runner.snapshot();
        let report = runner.preflight_invoke(&tx);
        assert_eq!(runner.snapshot(), before);
        if count == 257 {
            let error = report.unwrap_err();
            assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
            assert!(
                error.message.contains("entry metadata row budget"),
                "{error:?}"
            );
        } else {
            let report = report.unwrap();
            assert!(report.static_capacity_fits);
            assert_eq!(report.loaded_contracts[0].entry_config_bytes, count * 4);
        }
        let receipt = execute(&mut runner, &tx);
        if count == 257 {
            assert_eq!(
                receipt.status,
                ReceiptStatus::Rejected(ErrorCode::ResourceLimitExceeded)
            );
            assert!(!probe.0.lock().unwrap().executions.contains_key(&tx.id));
        } else if deny_last {
            // Only BindingID 255 has the denying config. Reaching this result
            // proves that the real canonical CALL_ENTER consumer reached its
            // 256th row after the preceding allow bindings.
            assert_semantic_denial(&probe, &receipt, 0);
        } else {
            assert_returned(&probe, &receipt, &256u32.to_le_bytes());
        }
        // The same factory/profile must recover after either kind of failure.
        let tx = transaction(
            &runner,
            &ids,
            "loading_members_2",
            "run",
            11 + index as u64 * 2,
        );
        let receipt = execute(&mut runner, &tx);
        assert_returned(&probe, &receipt, &1u32.to_le_bytes());
    }
}
