//! Read-only capacity checks use the same deployed closure as execution.
#[path = "support/configuration_identity.rs"]
mod configuration_identity;

use chain_vm_mock::NeverRuns;
use sha2::Digest;
use std::{collections::BTreeMap, path::PathBuf, process::Command, sync::OnceLock};
use txplane_chain::{
    ErrorCode, RunnerConfig, TransactionRunner,
    abi::{
        AccessMode, Artifact, ArtifactFormat, ArtifactKind, ContractCallImport, ContractManifest,
        EffectAuthority, EntryAbi, EntryLoader, ExecutionProfile, ExecutionTarget, FeeTerms,
        LedgerObject, ObjectTransferPolicy, ObjectType, OwnerIdentity, ReceiptStatus, Transaction,
        TransactionPayload, VmKind, encode_transaction,
    },
    chain::ledger::GasObject,
    sdk::{TransactionBuilder, encode_dynamic_entry_arguments},
    runtime_bootstrap::{BootstrapIds, install_kernel_domain, kernel_release_artifact},
};

const ROOT_ID: u64 = 100;
const CALLER: u64 = 42;
const LIMIT: u64 = 1_000_000;

fn runner(configured: bool) -> TransactionRunner<NeverRuns> {
    let mut runner = TransactionRunner::new(
        NeverRuns,
        RunnerConfig {
            max_resource_limit: LIMIT,
            block_height: 7,
            ..Default::default()
        },
    )
    .unwrap();
    let kernel = configuration_identity::kernel_elf();
    runner
        .register_artifact(kernel_release_artifact(1, &kernel).unwrap())
        .unwrap();
    runner
        .register_object_type(ObjectType {
            id: 7,
            layout_ref: 1,
            max_logical_length: 4096,
            transfer_policy: ObjectTransferPolicy::default(),
        })
        .unwrap();
    runner
        .register_profile(ExecutionProfile {
            id: 1,
            target: ExecutionTarget {
                vm_kind: VmKind::TxPlaneRv32,
                vm_abi_version: 1,
                effect_authority: EffectAuthority::TxPlaneGuestSealed,
            },
            kernel_artifact_id: Some(1),
            ..Default::default()
        })
        .unwrap();
    runner.activate_profile(1).unwrap();
    if configured {
        install_kernel_domain(
            &mut runner,
            &kernel,
            CALLER,
            7,
            BootstrapIds::STANDALONE,
        )
        .unwrap();
    }
    runner
        .register_fee_terms(FeeTerms {
            id: 1,
            gas_price: 1,
            fee_asset: 1,
        })
        .unwrap();
    runner
        .put_gas_object(GasObject {
            id: 90,
            version: 0,
            owner: CALLER,
            balance: 10 * LIMIT,
            object_type_id: 7,
        })
        .unwrap();
    runner
}

fn deploy(runner: &mut TransactionRunner<NeverRuns>, name: &str) -> BTreeMap<String, u64> {
    static BUILD: OnceLock<Result<(), String>> = OnceLock::new();
    let built = BUILD.get_or_init(|| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let tool_dir = root.join("sdk-and-tools/tools/source/gen_contract_meta");
        let target = tool_dir.join("target");
        let build = Command::new("cargo")
            .current_dir(&tool_dir)
            .args(["build", "--offline", "--locked", "--target-dir"])
            .arg(&target)
            .output()
            .map_err(|error| error.to_string())?;
        if !build.status.success() {
            return Err(format!(
                "gen_contract_meta build: {}",
                String::from_utf8_lossy(&build.stderr)
            ));
        }
        let tool = target.join("debug/gen_contract_meta");
        // Include the actual source-built tool in the existing module reuse
        // gate so historical metadata cannot survive a collector change.
        let tool_digest = format!(
            "{:x}",
            sha2::Sha256::digest(std::fs::read(&tool).map_err(|error| error.to_string())?)
        );
        let contract_toolchain: toml::Value = std::fs::read_to_string(
            root.join("contract-examples/txplane_capacity_boundaries/rust-toolchain.toml"),
        )
        .map_err(|error| error.to_string())?
        .parse::<toml::Value>()
        .map_err(|error| error.to_string())?;
        let channel = contract_toolchain["toolchain"]["channel"]
            .as_str()
            .ok_or("contract toolchain channel is missing")?;
        // `rustup run make` sets the toolchain selector but does not replace an
        // absolute host Cargo already prepended to PATH by the test harness.
        let guest_cargo = Command::new("rustup")
            .args(["which", "--toolchain", channel, "cargo"])
            .output()
            .map_err(|error| error.to_string())?;
        if !guest_cargo.status.success() {
            return Err(String::from_utf8_lossy(&guest_cargo.stderr).into_owned());
        }
        let guest_cargo = PathBuf::from(String::from_utf8_lossy(&guest_cargo.stdout).trim());
        let guest_bin = guest_cargo.parent().ok_or("guest Cargo has no parent")?;
        let mut paths = vec![guest_bin.to_path_buf()];
        paths.extend(std::env::split_paths(
            &std::env::var_os("PATH").unwrap_or_default(),
        ));
        let guest_path = std::env::join_paths(paths).map_err(|error| error.to_string())?;
        let output = Command::new("rustup")
            .current_dir(&root)
            .args(["run", channel, "make"])
            .env("PATH", guest_path)
            .args(["-C", "contract-examples/txplane_capacity_boundaries", "bpa"])
            .arg(format!("GEN_CONTRACT_META={}", tool.display()))
            .env("CARGO_NET_OFFLINE", "true")
            // Remove inherited host compiler overrides; the explicit PATH
            // above also selects guest Cargo for nested make/Python commands.
            .env_remove("RUSTUP_TOOLCHAIN")
            .env_remove("RUSTC")
            .env_remove("RUSTDOC")
            .env_remove("CARGO_TARGET_DIR")
            .env("TXPLANE_BUILD_TOOL_ID", tool_digest)
            .output()
            .map_err(|error| error.to_string())?;
        if !output.status.success() {
            return Err(format!(
                "capacity fixture source build:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        Ok(())
    });
    assert!(built.is_ok(), "{}", built.as_ref().unwrap_err());
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contract-examples/txplane_capacity_boundaries/out")
        .join(format!("{name}.bpa"));
    let bytes = std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "{}: {e}; build with make -C contract-examples/txplane_capacity_boundaries bpa",
            path.display()
        )
    });
    let package = txplane_chain::bpa::read_verified_package(&bytes).unwrap();
    let ids = txplane_chain::bpa_artifact_ids(&package, ROOT_ID).unwrap();
    let tx = TransactionBuilder::deploy(
        1,
        ROOT_ID,
        ArtifactFormat::RiscvElf32Le,
        bytes,
        EntryAbi {
            entry_id: u32::MAX,
            ..Default::default()
        },
    )
    .caller(CALLER)
    .resource_limit(LIMIT)
    .encode()
    .unwrap();
    runner.submit_transaction(&tx).unwrap();
    let receipt = runner.run_next().unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:?}");
    ids
}

fn register_singleton(runner: &mut TransactionRunner<NeverRuns>) -> TransactionBuilder {
    // Trusted genesis fixture, never presented as an executable artifact proof.
    runner
        .register_artifact(Artifact::new(
            ROOT_ID,
            ArtifactKind::UserContract,
            ArtifactFormat::TxPlaneMemberImageV1,
            vec![1],
        ))
        .unwrap();
    runner
        .register_contract_manifest(ContractManifest {
            contract_artifact_id: ROOT_ID,
            ..Default::default()
        })
        .unwrap();
    TransactionBuilder::new(2, ROOT_ID)
        .caller(CALLER)
        .resource_limit(LIMIT)
        .gas_payment(90, 1)
}

#[test]
fn object_import_capacity_and_profile_input_window_are_reported_without_materializing_objects() {
    let mut runner = runner(true);
    let mut builder = register_singleton(&mut runner);
    let over_limit = txplane_abi::suite::stable_v1::ledger::MAX_IMPORTED_OBJECTS + 1;
    for id in 200..200 + over_limit as u64 {
        runner
            .put_genesis_object(LedgerObject {
                id,
                version: 0,
                owner: OwnerIdentity::Account(CALLER),
                object_type_id: 7,
                data: vec![1; 4096],
            })
            .unwrap();
        builder = builder.object(id, 0, AccessMode::Read);
    }
    let tx = builder.build().unwrap();
    let before = runner.snapshot();
    let report = runner.preflight_invoke(&tx).unwrap();
    assert_eq!(report.object_imports.used, over_limit);
    assert!(!report.object_imports.within_limit);
    assert!(!report.static_capacity_fits);
    assert_eq!(report.resolved_objects.len(), over_limit);
    assert_eq!(report.resolved_objects[0].logical_bytes, 4096);
    assert_eq!(runner.snapshot(), before);

    runner
        .register_profile(ExecutionProfile {
            id: 2,
            target: ExecutionTarget {
                vm_kind: VmKind::TxPlaneRv32,
                vm_abi_version: 1,
                effect_authority: EffectAuthority::TxPlaneGuestSealed,
            },
            kernel_artifact_id: Some(1),
            max_tx_input_bytes: 1,
            ..Default::default()
        })
        .unwrap();
    runner.activate_profile(2).unwrap();
    let report = runner.preflight_invoke(&tx).unwrap();
    assert_eq!(report.static_input_bytes.limit, 1);
    assert!(!report.static_input_bytes.within_limit);
}

#[test]
fn native_backends_are_not_reported_as_txplane_capacity_checks() {
    let mut runner = TransactionRunner::new(NeverRuns, RunnerConfig::default()).unwrap();
    runner
        .register_profile(ExecutionProfile {
            id: 1,
            ..Default::default()
        })
        .unwrap();
    runner.activate_profile(1).unwrap();
    let tx = TransactionBuilder::new(2, ROOT_ID).build().unwrap();
    assert_eq!(
        runner.preflight_invoke(&tx).unwrap_err().code,
        ErrorCode::VmBackendUnavailable
    );
}

#[test]
fn call_binding_limit_counts_resolved_imports_even_when_they_share_one_target() {
    for (count, fits) in [(255, true), (256, true), (257, false)] {
        let mut runner = runner(true);
        for id in [101, ROOT_ID] {
            runner
                .register_artifact(Artifact::new(
                    id,
                    ArtifactKind::UserContract,
                    ArtifactFormat::TxPlaneMemberImageV1,
                    vec![1],
                ))
                .unwrap();
        }
        runner
            .register_contract_manifest(ContractManifest {
                contract_artifact_id: 101,
                ..Default::default()
            })
            .unwrap();
        runner
            .register_contract_manifest(ContractManifest {
                contract_artifact_id: ROOT_ID,
                dependencies: vec![101],
                call_imports: (0..count)
                    .map(|import_id| ContractCallImport {
                        import_id,
                        target_contract_artifact_id: 101,
                        target_entry_id: 0,
                    })
                    .collect(),
                ..Default::default()
            })
            .unwrap();
        let tx = TransactionBuilder::new(2, ROOT_ID)
            .caller(CALLER)
            .resource_limit(LIMIT)
            .gas_payment(90, 1)
            .contract_dependency(101)
            .build()
            .unwrap();
        let before = runner.snapshot();
        let report = runner.preflight_invoke(&tx).unwrap();
        assert_eq!(report.call_bindings.used, count as usize);
        assert_eq!(report.call_bindings.within_limit, fits);
        assert_eq!(report.static_capacity_fits, fits);
        assert_eq!(report.resolved_call_bindings.len(), count as usize);
        assert!(
            report
                .resolved_call_bindings
                .iter()
                .all(|b| b.target_contract_handle == 1)
        );
        assert_eq!(runner.snapshot(), before);
        if !fits {
            runner
                .submit_transaction(&encode_transaction(&tx).unwrap())
                .unwrap();
            let receipt = runner.run_next().unwrap();
            assert_eq!(
                receipt.status,
                ReceiptStatus::Rejected(ErrorCode::ResourceLimitExceeded)
            );
            assert!(runner.last_vm_interval().is_none());
        }
    }
}

fn invocation(runner: &TransactionRunner<NeverRuns>, id: u64, module: &str) -> Transaction {
    let mut builder = TransactionBuilder::new(2, id)
        .caller(CALLER)
        .resource_limit(LIMIT)
        .gas_payment(90, 1)
        .arguments(encode_dynamic_entry_arguments(module, "run", &[]));
    for dependency in runner.contract_dependency_ids(id).unwrap() {
        builder = builder.contract_dependency(dependency);
    }
    builder.build().unwrap()
}

#[test]
fn recursive_group_closure_counts_zero_entry_members_and_preserves_holes_without_execution() {
    let mut runner = runner(true);
    let ids = deploy(&mut runner, "group_hole");
    let tx = invocation(&runner, ids["group_root"], "group_root");
    let before = runner.snapshot();
    let report = runner.preflight_invoke(&tx).unwrap();
    assert_eq!(runner.snapshot(), before);
    assert_eq!(runner.pending_len(), 0);
    assert!(runner.receipt(tx.id).is_none());
    assert!(runner.last_vm_interval().is_none());
    assert!(report.static_capacity_fits);
    assert_eq!(report.block_height, 7);
    assert_eq!(report.profile_id, 1);
    assert_eq!(report.contracts.used, 4);
    assert_eq!(report.entries.used, 2);
    assert_eq!(report.domains.used, 2);
    assert_eq!(report.load_members.used, 4);
    assert_eq!(report.call_bindings.used, 1);
    for name in ["group_tail", "group_worker"] {
        let member = report
            .loaded_contracts
            .iter()
            .find(|c| c.artifact_id == ids[name])
            .unwrap();
        assert!(member.entry_ids.is_empty());
    }
    assert!(
        report
            .loaded_contracts
            .iter()
            .all(|c| c.artifact_id != ids["group_unused"])
    );
    let group = report
        .domain_loads
        .iter()
        .find(|d| d.frozen_member_count == 4)
        .unwrap();
    assert_eq!(group.load_member_indices, [0, 1, 3]);
    assert_eq!(
        report.static_input_bytes.used,
        report
            .input_byte_contributors
            .iter()
            .map(|c| c.bytes)
            .sum::<usize>()
    );
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["execution"], "not_measured");
    for field in ["frames", "grants", "write_epochs", "events"] {
        assert_eq!(json["dynamic_consumption"][field], "not_measured");
    }
    assert_eq!(report, runner.preflight_invoke(&tx).unwrap());
    // A successful preflight has not consumed the transaction id.
    runner
        .submit_transaction(&encode_transaction(&tx).unwrap())
        .unwrap();
}

#[test]
fn member_capacity_excess_returns_contributors_without_entering_vm() {
    let mut runner = runner(true);
    let ids = deploy(&mut runner, "members_8");
    let report = runner
        .preflight_invoke(&invocation(&runner, ids["members_8"], "members_8"))
        .unwrap();
    assert_eq!(report.contracts.used, 8);
    assert!(report.static_capacity_fits);

    // A valid manifest closure with 65 singleton domains and 64 external
    // entries. The last dependency has no entry, so the member budget is the
    // first exceeded limit; no invalid CallImport manufactures the failure.
    let mut runner = self::runner(true);
    for id in ROOT_ID..ROOT_ID + 65 {
        runner
            .register_artifact(Artifact::new(
                id,
                ArtifactKind::UserContract,
                ArtifactFormat::TxPlaneMemberImageV1,
                vec![1],
            ))
            .unwrap();
    }
    for id in ROOT_ID + 1..ROOT_ID + 65 {
        runner
            .register_contract_manifest(ContractManifest {
                contract_artifact_id: id,
                entry_abi: EntryAbi {
                    loader: if id == ROOT_ID + 64 {
                        EntryLoader::NotCallable
                    } else {
                        EntryLoader::SingleElf
                    },
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
    }
    runner
        .register_contract_manifest(ContractManifest {
            contract_artifact_id: ROOT_ID,
            dependencies: (ROOT_ID + 1..ROOT_ID + 65).collect(),
            ..Default::default()
        })
        .unwrap();
    let mut builder = TransactionBuilder::new(2, ROOT_ID)
        .caller(CALLER)
        .resource_limit(LIMIT)
        .gas_payment(90, 1);
    for dependency in runner.contract_dependency_ids(ROOT_ID).unwrap() {
        builder = builder.contract_dependency(dependency);
    }
    let tx = builder.build().unwrap();
    let before = runner.snapshot();
    let report = runner.preflight_invoke(&tx).unwrap();
    assert!(!report.static_capacity_fits);
    assert_eq!(report.contracts.used, 65);
    assert!(!report.contracts.within_limit);
    assert_eq!(report.domains.used, 65);
    assert!(!report.domains.within_limit);
    assert_eq!(report.loaded_contracts.len(), 65);
    assert_eq!(report.entries.used, 64);
    assert!(report.entries.within_limit);
    assert_eq!(runner.snapshot(), before);
    runner
        .submit_transaction(&encode_transaction(&tx).unwrap())
        .unwrap();
    let receipt = runner.run_next().unwrap();
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::ResourceLimitExceeded)
    );
    assert!(runner.last_vm_interval().is_none());
}

#[test]
fn combined_entry_capacity_uses_every_loaded_entry() {
    let mut runner = runner(true);
    let ids = deploy(&mut runner, "entries_16");
    let report = runner
        .preflight_invoke(&invocation(&runner, ids["entries_8"], "entries_8"))
        .unwrap();
    assert_eq!(report.contracts.used, 2);
    assert_eq!(report.entries.used, 16);
    assert!(report.entries.within_limit);
    assert!(report.static_capacity_fits);

    let mut runner = self::runner(true);
    let ids = deploy(&mut runner, "entries_17");
    let before = runner.snapshot();
    let report = runner
        .preflight_invoke(&invocation(&runner, ids["entries_9"], "entries_9"))
        .unwrap();
    assert_eq!(report.contracts.used, 2);
    assert_eq!(report.entries.used, 17);
    assert!(report.entries.within_limit);
    assert!(report.static_capacity_fits);
    assert_eq!(runner.snapshot(), before);
}

#[test]
fn package_checks_and_gas_validation_remain_authoritative_and_read_only() {
    let mut runner = runner(true);
    let ids = deploy(&mut runner, "group_hole");
    let original = invocation(&runner, ids["group_root"], "group_root");
    let before = runner.snapshot();
    let mut tx = original.clone();
    if let TransactionPayload::Invoke {
        contract_dependencies,
        ..
    } = &mut tx.payload
    {
        contract_dependencies.clear();
    }
    assert_eq!(
        runner.preflight_invoke(&tx).unwrap_err().code,
        ErrorCode::InvalidManifest
    );
    tx = original.clone();
    if let TransactionPayload::Invoke { arguments, .. } = &mut tx.payload {
        *arguments = encode_dynamic_entry_arguments("group_root", "missing", &[]);
    }
    assert_eq!(
        runner.preflight_invoke(&tx).unwrap_err().code,
        ErrorCode::InvalidAbi
    );
    tx = original.clone();
    tx.gas_payment.as_mut().unwrap().expected_version = 1;
    assert_eq!(
        runner.preflight_invoke(&tx).unwrap_err().code,
        ErrorCode::ObjectVersionMismatch
    );
    tx = original;
    tx.gas_payment = None;
    assert_eq!(
        runner.preflight_invoke(&tx).unwrap_err().code,
        ErrorCode::InvalidTransaction
    );
    assert_eq!(runner.snapshot(), before);
}

#[test]
fn missing_authoritative_configuration_and_deployment_are_rejected() {
    let mut runner = runner(false);
    let ids = deploy(&mut runner, "group_hole");
    let tx = invocation(&runner, ids["group_root"], "group_root");
    assert_eq!(
        runner.preflight_invoke(&tx).unwrap_err().code,
        ErrorCode::InvalidAbi
    );
    let deploy = TransactionBuilder::deploy(
        2,
        200,
        ArtifactFormat::RiscvElf32Le,
        b"unused".to_vec(),
        EntryAbi::default(),
    )
    .build()
    .unwrap();
    assert_eq!(
        runner.preflight_invoke(&deploy).unwrap_err().code,
        ErrorCode::InvalidTransaction
    );
}

#[test]
fn simulation_does_not_mutate_ledger_queue_or_replay_history() {
    let mut runner = runner(true);
    let tx = register_singleton(&mut runner).build().unwrap();
    let before = runner.snapshot();
    let report = runner.simulate_invoke(&tx, NeverRuns).unwrap();
    // The test backend cannot execute the real RV32 preload. Rejection must
    // remain visible, with no invented dynamic measurements.
    assert!(matches!(report.receipt.status, ReceiptStatus::Rejected(_)));
    assert_eq!(report.observed.frames, None);
    assert_eq!(report.observed.write_epochs, None);
    assert_eq!(runner.snapshot(), before);
    assert_eq!(runner.pending_len(), 0);
    assert!(runner.receipt(tx.id).is_none());
    runner
        .submit_transaction(&encode_transaction(&tx).unwrap())
        .unwrap();
    assert_eq!(runner.pending_len(), 1);
    assert_eq!(
        runner.simulate_invoke(&tx, NeverRuns).unwrap_err().code,
        ErrorCode::DuplicateTransaction
    );
}

#[test]
fn builder_resolves_real_closure_before_preflight() {
    let mut runner = runner(true);
    let ids = deploy(&mut runner, "group_hole");
    let (tx, report) = TransactionBuilder::new(2, ids["group_root"])
        .caller(CALLER)
        .resource_limit(LIMIT)
        .gas_payment(90, 1)
        .arguments(encode_dynamic_entry_arguments("group_root", "run", &[]))
        .build_with_preflight(&runner)
        .unwrap();
    assert!(report.static_capacity_fits);
    assert_eq!(report.load_members.used, 4);
    let TransactionPayload::Invoke {
        contract_dependencies,
        ..
    } = tx.payload
    else {
        panic!("invoke")
    };
    assert_eq!(
        contract_dependencies,
        runner.contract_dependency_ids(ids["group_root"]).unwrap()
    );
    assert_eq!(runner.pending_len(), 0);
}

#[test]
fn simulation_executes_and_cleans_up_on_the_clone_and_keeps_partial_observations() {
    use chain_vm_api::{
        CapacityObservation, HostBackend, PreparedExecutionMaterials, VmFactory, VmInstance,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use txplane_chain::{ChainError, abi::ExecutionPackage};
    struct Probe(Arc<AtomicUsize>);
    impl VmFactory for Probe {
        fn create(&mut self, _: &ExecutionPackage) -> Result<Box<dyn VmInstance>, ChainError> {
            panic!("must preload")
        }
        fn create_preloaded(
            &mut self,
            _: &ExecutionPackage,
            _: PreparedExecutionMaterials,
        ) -> Result<Box<dyn VmInstance>, ChainError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(Probe(self.0.clone())))
        }
    }
    impl VmInstance for Probe {
        fn execute(&mut self, _: &[u8], _: &mut dyn HostBackend) -> Result<Vec<u8>, ChainError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(ChainError::new(
                ErrorCode::VmExecutionFailed,
                "simulation probe terminal failure",
            ))
        }
        fn capacity_observation(&self) -> CapacityObservation {
            CapacityObservation {
                frames: Some(3),
                grants: Some(2),
                write_epochs: None,
                ..CapacityObservation::default()
            }
        }
        fn cleanup(&mut self) -> Result<(), ChainError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }
    let mut runner = runner(true);
    let ids = deploy(&mut runner, "group_hole");
    let tx = invocation(&runner, ids["group_root"], "group_root");
    let mut queued = tx.clone();
    queued.id = 99;
    runner
        .submit_transaction(&encode_transaction(&queued).unwrap())
        .unwrap();
    let before = runner.snapshot();
    let operations = Arc::new(AtomicUsize::new(0));
    let report = runner
        .simulate_invoke(&tx, Probe(operations.clone()))
        .unwrap();
    assert_eq!(
        operations.load(Ordering::SeqCst),
        3,
        "create, execute, cleanup"
    );
    assert!(matches!(report.receipt.status, ReceiptStatus::Rejected(_)));
    assert_eq!(report.observed.frames, Some(3));
    assert!(report.to_json()["write_epochs"]["used"].is_null());
    assert_eq!(
        report.to_json()["frames"]["limit"],
        txplane_abi::suite::stable_v1::execution_profile::PROFILE_MAX_FRAME_COUNT
    );
    assert_eq!(runner.snapshot(), before);
    assert_eq!(runner.pending_len(), 1);
    assert!(runner.receipt(tx.id).is_none());
    runner
        .submit_transaction(&encode_transaction(&tx).unwrap())
        .unwrap();
}
