//! Suite 5 real execution. Missing source-built artifacts are errors, never skips.
#![cfg(feature = "foundation-e2e")]

use chain_vm_api::{
    HostBackend, PreparedExecutionMaterials, CandidateActivation, RuntimeCandidate,
    VmFactory, VmInstance,
};
use std::{
    collections::BTreeMap,
    fs,
    sync::{Arc, Mutex},
};
use txplane_abi::suite::stable_v1::{MODULE_REQUIREMENT, SUITE_ID};
use txplane_chain::vm::{
    TxPlaneRv32HostObservationKind, TxPlaneRv32Observer, TxPlaneTestController,
};
use txplane_chain::{
    RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{
        ArgumentLayout, ArtifactFormat, EffectAuthority, EntryAbi, ExecutionProfile,
        ExecutionTarget, FeeTerms, ObjectTransferPolicy, ObjectType, ReceiptStatus, VmKind,
    },
    chain::ledger::GasObject,
    encode_prelink_call_arguments,
    sdk::TransactionBuilder,
    runtime_bootstrap::{BootstrapIds, kernel_release_artifact},
};
use txplane_chain::{
    abi::{ExecutionPackage, ExecutionResult, decode_execution_result},
    error::ChainError,
};

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[path = "support/host_mmu_smoke.rs"]
mod host_mmu_smoke;

#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[test]
fn host_mmu_real_smoke_differential() {
    host_mmu_smoke::run();
}

#[derive(Default)]
struct Probe {
    executions: Vec<ExecutionResult>,
    execution_errors: Vec<String>,
    cleanups: usize,
    engine_counts: (u64, u64),
    image_page_counts: Vec<(u64, u64, u64)>,
    observer: TxPlaneRv32Observer,
    runtime_images: Vec<riscv32_vm::core::module_runtime::StableRuntimeImage>,
    corrupt_next_domain_key: bool,
    rejected_domain_keys: usize,
    domain_leases: Vec<Vec<(u64, u32, Arc<chain_vm_api::PreparedDomainTemplate>)>>,
    reuse_level: Option<u8>,
    module_link_counts: Vec<u64>,
    private_object_materializations: (u64, u64),
}
struct Factory {
    real: TxPlaneRv32Factory,
    probe: Arc<Mutex<Probe>>,
}
struct Instance {
    real: Box<dyn VmInstance>,
    probe: Arc<Mutex<Probe>>,
}
impl VmFactory for Factory {
    fn clear_cached_materials(&mut self) {
        self.real.clear_cached_materials();
    }
    fn cancel_candidate(&mut self) {
        self.real.cancel_candidate();
    }
    fn create(&mut self, package: &ExecutionPackage) -> Result<Box<dyn VmInstance>, ChainError> {
        self.real.create(package)
    }
    fn create_preloaded(
        &mut self,
        package: &ExecutionPackage,
        mut materials: PreparedExecutionMaterials,
    ) -> Result<Box<dyn VmInstance>, ChainError> {
        for object in &materials.objects {
            if let chain_vm_api::PreparedObjectBacking::Private(bytes) = &object.backing {
                let mut probe = self.probe.lock().unwrap();
                probe.private_object_materializations.0 += 1;
                probe.private_object_materializations.1 += bytes.len() as u64;
            }
        }
        if let Some(level) = self.probe.lock().unwrap().reuse_level {
            self.real
                .prepare_runtime_reuse_layers(level >= 1, level >= 2, level >= 5, level >= 4);
        }
        self.probe.lock().unwrap().domain_leases.push(
            materials
                .domains
                .iter()
                .map(|d| {
                    (
                        d.template.members[0].contract_artifact_id,
                        d.domain_load_handle,
                        Arc::clone(&d.template),
                    )
                })
                .collect(),
        );
        let runtime = self.real.prepare_runtime(package)?.vm_image();
        // Keep a detached raw image for the explicit corruption probes below.
        self.probe.lock().unwrap().runtime_images.push(
            riscv32_vm::core::module_runtime::StableRuntimeImage {
                profile: runtime.profile.clone(),
                modules: Arc::clone(&runtime.modules),
            },
        );
        if std::mem::take(&mut self.probe.lock().unwrap().corrupt_next_domain_key) {
            Arc::make_mut(&mut materials.domains[0].template).domain_load_key[0] ^= 1;
            return match self.real.create_preloaded(package, materials) {
                Ok(_) => panic!("forged stable DomainLoadKey was accepted"),
                Err(error) => {
                    self.probe.lock().unwrap().rejected_domain_keys += 1;
                    Err(error)
                }
            };
        }
        let real = self.real.create_preloaded(package, materials)?;
        self.probe.lock().unwrap().engine_counts = self.real.engine_counts();
        self.probe
            .lock()
            .unwrap()
            .image_page_counts
            .push(self.real.image_page_counts());
        self.probe
            .lock()
            .unwrap()
            .module_link_counts
            .push(self.real.module_link_count());
        Ok(Box::new(Instance {
            real,
            probe: Arc::clone(&self.probe),
        }))
    }
    fn prepare_candidate(
        &mut self,
        suite: u32,
        candidate: RuntimeCandidate,
    ) -> Result<(), ChainError> {
        self.real.prepare_candidate(suite, candidate)
    }
    fn activate_candidate(
        &mut self,
        suite: u32,
        candidate: &RuntimeCandidate,
    ) -> Result<CandidateActivation, ChainError> {
        self.real.activate_candidate(suite, candidate)
    }
}
impl VmInstance for Instance {
    fn execute(
        &mut self,
        package: &[u8],
        host: &mut dyn HostBackend,
    ) -> Result<Vec<u8>, ChainError> {
        let bytes = self.real.execute(package, host).map_err(|error| {
            self.probe
                .lock()
                .unwrap()
                .execution_errors
                .push(error.to_string());
            error
        })?;
        self.probe
            .lock()
            .unwrap()
            .executions
            .push(decode_execution_result(&bytes)?);
        Ok(bytes)
    }
    fn cleanup(&mut self) -> Result<(), ChainError> {
        self.real.cleanup()?;
        self.probe.lock().unwrap().cleanups += 1;
        Ok(())
    }
}

const CALLER: u64 = 42;
const CONTRACT: u64 = 100;
const GAS: u64 = 90;
const LIMIT: u64 = 50_000_000;

fn required_file(variable: &str) -> Vec<u8> {
    if let Ok(path) = std::env::var("TXPLANE_T10_ARTIFACT_MANIFEST") {
        let role = match variable {
            "TXPLANE_T10_KERNEL" => "kernel",
            "TXPLANE_T10_OBJECT_BPA" => "object_writer",
            "TXPLANE_T10_FIB_BPA" => "byte_return",
            "TXPLANE_T10_OBSERVE_MODULE" => "observe_module",
            "TXPLANE_T10_DIRECT_MODULE" => "direct_module",
            "TXPLANE_T10_OBSERVE_ERROR_MODULE" => "observe_error_module",
            "TXPLANE_T10_OBSERVE_NO_WRITE_MODULE" => "observe_no_write_module",
            "TXPLANE_T10_CROSS_BPA" => "cross_view",
            "TXPLANE_T10_GROUP_BPA" => "multi_member",
            "TXPLANE_T10_CALL_ENTER_DENY_MODULE" => "call_enter_deny_module",
            other if other.starts_with("observe_") => other,
            _ => panic!("unknown artifact role: {variable}"),
        };
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(manifest["suite_id"], SUITE_ID);
        assert_eq!(manifest["fallback"], 0);
        let entry = manifest["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["role"] == role)
            .unwrap();
        let directory = std::path::Path::new(&path)
            .canonicalize()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let artifact = directory
            .join(entry["path"].as_str().unwrap())
            .canonicalize()
            .unwrap();
        assert!(
            artifact.starts_with(&directory),
            "artifact path escapes run directory"
        );
        let bytes = fs::read(artifact).unwrap();
        assert_eq!(entry["sha256"].as_str().unwrap(), hex_digest(&bytes));
        return bytes;
    }
    let path =
        std::env::var(variable).unwrap_or_else(|_| panic!("required source artifact: {variable}"));
    fs::read(&path).unwrap_or_else(|e| panic!("{variable}={path}: {e}"))
}

#[test]
fn t10_suite5_real_fib_baseline() {
    let bpa = required_file("TXPLANE_T10_FIB_BPA");
    let (mut runner, probe) = new_runner();
    deploy(&mut runner, bpa);
    for id in 2..=3 {
        let receipt = invoke(&mut runner, id, "fib", "fib_boot_with_params", 10);
        assert_eq!(
            receipt.status,
            ReceiptStatus::Committed,
            "invoke: {receipt:#?}"
        );
        assert_eq!(
            probe.lock().unwrap().executions.last().unwrap().returned,
            55u32.to_le_bytes()
        );
        assert!(receipt.resource_usage.native_instructions > 0);
    }
    assert_eq!(probe.lock().unwrap().cleanups, 2);
    assert_eq!(probe.lock().unwrap().engine_counts, (1, 1));
}

fn new_runner() -> (TransactionRunner<Factory>, Arc<Mutex<Probe>>) {
    new_runner_with_observers(0)
}

fn new_runner_with_observers(module_count: u32) -> (TransactionRunner<Factory>, Arc<Mutex<Probe>>) {
    new_runner_options(module_count, false)
}

fn new_runner_options(
    module_count: u32,
    transferable: bool,
) -> (TransactionRunner<Factory>, Arc<Mutex<Probe>>) {
    new_runner_options_with_observer(module_count, transferable, "TXPLANE_T10_OBSERVE_MODULE")
}

fn new_runner_options_with_observer(
    module_count: u32,
    transferable: bool,
    observer_fixture: &str,
) -> (TransactionRunner<Factory>, Arc<Mutex<Probe>>) {
    new_runner_backend(
        module_count,
        transferable,
        riscv32_vm::core::MemoryBackendKind::from_environment().expect("selected memory backend"),
        observer_fixture,
    )
}

fn new_runner_direct() -> (TransactionRunner<Factory>, Arc<Mutex<Probe>>) {
    new_runner_backend_with_functional(
        0,
        false,
        riscv32_vm::core::MemoryBackendKind::from_environment().expect("selected memory backend"),
        "TXPLANE_T10_OBSERVE_MODULE",
        true,
    )
}

fn new_runner_backend(
    module_count: u32,
    transferable: bool,
    backend: riscv32_vm::core::MemoryBackendKind,
    observer_fixture: &str,
) -> (TransactionRunner<Factory>, Arc<Mutex<Probe>>) {
    new_runner_backend_with_functional(module_count, transferable, backend, observer_fixture, false)
}

fn new_runner_backend_with_functional(
    module_count: u32,
    transferable: bool,
    backend: riscv32_vm::core::MemoryBackendKind,
    observer_fixture: &str,
    functional_evidence: bool,
) -> (TransactionRunner<Factory>, Arc<Mutex<Probe>>) {
    new_runner_with_object_types(
        module_count,
        transferable,
        backend,
        observer_fixture,
        functional_evidence,
        &[],
    )
}

fn new_runner_with_object_types(
    module_count: u32,
    transferable: bool,
    backend: riscv32_vm::core::MemoryBackendKind,
    observer_fixture: &str,
    functional_evidence: bool,
    additional_types: &[ObjectType],
) -> (TransactionRunner<Factory>, Arc<Mutex<Probe>>) {
    let kernel = required_file("TXPLANE_T10_KERNEL");
    let probe = Arc::new(Mutex::new(Probe::default()));
    let observer = probe.lock().unwrap().observer.clone();
    let real = TxPlaneRv32Factory::new_with_memory_backend(backend)
        .unwrap()
        .with_observer(observer);
    let real = if functional_evidence {
        let controller = TxPlaneTestController::new();
        controller.enable_functional_evidence();
        real.with_test_controller(controller)
    } else {
        real
    };
    let factory = Factory {
        real,
        probe: Arc::clone(&probe),
    };
    let mut runner = TransactionRunner::new(
        factory,
        RunnerConfig {
            max_resource_limit: LIMIT,
            ..RunnerConfig::default()
        },
    )
    .unwrap();
    runner
        .register_object_type(ObjectType {
            id: 1,
            layout_ref: 1,
            max_logical_length: 8192,
            transfer_policy: if transferable {
                ObjectTransferPolicy {
                    transferable: true,
                    allowed_recipient_kinds: vec![txplane_chain::abi::OwnerKind::Address],
                    ..Default::default()
                }
            } else {
                ObjectTransferPolicy::default()
            },
        })
        .unwrap();
    runner
        .register_fee_terms(FeeTerms {
            id: 1,
            gas_price: 1,
            fee_asset: 1,
        })
        .unwrap();
    runner
        .put_gas_object(GasObject {
            id: GAS,
            version: 0,
            owner: CALLER,
            balance: u64::MAX,
            object_type_id: 1,
        })
        .unwrap();
    for object_type in additional_types {
        runner.register_object_type(object_type.clone()).unwrap();
    }
    install_genesis(
        &mut runner,
        &kernel,
        module_count,
        transferable,
        observer_fixture,
        additional_types,
    );
    runner
        .register_profile(ExecutionProfile {
            id: 1,
            target: ExecutionTarget {
                vm_kind: VmKind::TxPlaneRv32,
                vm_abi_version: 1,
                effect_authority: EffectAuthority::TxPlaneGuestSealed,
            },
            kernel_artifact_id: Some(BootstrapIds::STANDALONE.kernel_artifact),
            policy_set: vec![txplane_chain::abi::PolicySetEntry {
                policy_id: 2,
                artifact_id: None,
                abi_version: 1,
                entry_offset: 0,
                stack_budget: 0,
                trace_requirement: Default::default(),
            }],
            kcall_catalog: txplane_abi::suite::stable_v1::kcall::BUILTIN_KCALL_IDS
                .into_iter()
                .map(|id| (id, format!("KCALL_{id}")))
                .collect::<BTreeMap<_, _>>(),
            ..ExecutionProfile::default()
        })
        .unwrap();
    runner.activate_profile(1).unwrap();
    (runner, probe)
}

fn install_genesis(
    runner: &mut TransactionRunner<Factory>,
    kernel: &[u8],
    module_count: u32,
    transferable: bool,
    observer_fixture: &str,
    additional_types: &[ObjectType],
) {
    use txplane_abi::suite::stable_v1::{artifact::*, execution_profile::*, kernel_config::*};
    use txplane_chain::{
        abi::{LedgerObject, OwnerIdentity},
        chain::ledger::{GovernanceCapability, KernelConfigGenesis},
    };
    let ids = BootstrapIds::STANDALONE;
    // The published Kernel directory must match the ledger types before any
    // execution profile is activated; never infer types from transaction input.
    let mut type_directory = ObjectTypeRuntimeEntryV1 {
        object_type_id: 1,
        object_layout_ref: 1,
        owner_access_rights: 3,
        transfer_flags: u32::from(transferable),
        delete_policy: 1,
        effect_projection: 0,
        max_logical_length: 8192,
        capacity_length: 8192,
    }
    .to_le_bytes()
    .to_vec();
    for object_type in additional_types {
        type_directory.extend_from_slice(
            &ObjectTypeRuntimeEntryV1 {
                object_type_id: object_type.id,
                object_layout_ref: object_type.layout_ref,
                owner_access_rights: 3,
                transfer_flags: u32::from(object_type.transfer_policy.transferable),
                delete_policy: 1,
                effect_projection: 0,
                max_logical_length: object_type.max_logical_length,
                capacity_length: object_type.max_logical_length,
            }
            .to_le_bytes(),
        );
    }
    for (id, data) in [
        (
            ids.cost_schedule,
            HostWorkCostEntryV1 {
                cost_key: COST_KEY_EFFECT_OBSERVE_V1,
                base: 64,
                per_input_unit: 8,
                per_output_byte: 4,
            }
            .to_le_bytes()
            .to_vec(),
        ),
        (
            ids.resource_limits,
            ResourceLimitsV1::demo_limits().to_le_bytes().to_vec(),
        ),
        (ids.object_type_directory, type_directory),
    ] {
        runner
            .put_genesis_object(LedgerObject {
                id,
                version: 0,
                owner: OwnerIdentity::Account(CALLER),
                object_type_id: 1,
                data,
            })
            .unwrap();
    }
    runner
        .register_artifact(kernel_release_artifact(ids.kernel_artifact, kernel).unwrap())
        .unwrap();
    let mut security_modules = Vec::new();
    let mut system_hooks = Vec::new();
    for index in 0..module_count {
        let artifact_id = 700 + index as u64;
        // Genesis configuration has not yet been published. Prove the helper against the newly registered immutable
        // kernel using the same admission checks, without inferring its kernel from active configuration.
        runner
            .register_artifact_for_kernel(
                observer_artifact_bytes(index, required_file(observer_fixture)),
                KernelReleaseRefV1::new(ids.kernel_artifact, 1),
            )
            .unwrap();
        security_modules.push(SecurityModuleActivationV1::new(
            ModuleRefV1::new(artifact_id, 1),
            false,
        ));
        system_hooks.push(SystemHookBindingV1 {
            event_kind: SYSTEM_HOOK_TX_EFFECT_CHECK_V1,
            security_module_index: index,
            module_config_index: 0,
        });
    }
    runner
        .initialize_kernel_config_genesis(KernelConfigGenesis {
            core_services: Vec::new(),
            object_id: ids.config_root,
            governance_capability: GovernanceCapability {
                id: 0x5355_4954_4534,
            },
            governance_contract_id: None,
            base_kernel_release: KernelReleaseRefV1::new(ids.kernel_artifact, 1),
            cost_schedule: ArtifactRefV1::new(ids.cost_schedule, 0),
            resource_limits: ArtifactRefV1::new(ids.resource_limits, 0),
            object_type_directory: ArtifactRefV1::new(ids.object_type_directory, 0),
            trace_level: 2,
            policy_modules: vec![],
            function_modules: vec![],
            security_modules,
            function_kcalls: vec![],
            kcall_security: vec![],
            system_hooks,
            error_codes: vec![],
        })
        .unwrap();
}

fn observer_artifact(index: u32) -> txplane_chain::abi::Artifact {
    security_artifact_bytes(
        index,
        required_file("TXPLANE_T10_OBSERVE_MODULE"),
        txplane_abi::suite::stable_v1::hook::SECURITY_HOOK_TX_EFFECT_CHECK,
    )
}

fn observer_artifact_bytes(index: u32, elf: Vec<u8>) -> txplane_chain::abi::Artifact {
    security_artifact_bytes(
        index,
        elf,
        txplane_abi::suite::stable_v1::hook::SECURITY_HOOK_TX_EFFECT_CHECK,
    )
}

/// Encode one real RV32 security ELF for the canonical Stable runtime.  Tests
/// use this for both the normal EFFECT_CHECK observer and a CALL_ENTER DENY
/// module; the hook mask remains part of the sealed artifact metadata.
fn security_artifact_bytes(
    index: u32,
    elf: Vec<u8>,
    security_hook_mask: u32,
) -> txplane_chain::abi::Artifact {
    use txplane_chain::abi::{Artifact, ArtifactKind};
    use txplane_kernel_module::*;
    validate_suite4_module_elf(&elf, &[]).unwrap();
    let bytes = encode_security_artifact(
        &SecurityModuleArtifactManifestV1 {
            metadata_version: 2,
            module_id: 700 + index,
            module_kind: KernelModuleKindV1::Security,
            primary_export_id: 0,
            abi_requirement: ModuleAbiRequirementV1 {
                txplane_abi: MODULE_REQUIREMENT.txplane_abi,
                kcall_abi: MODULE_REQUIREMENT.kcall_abi,
                hcall_abi: MODULE_REQUIREMENT.hcall_abi,
                hook_abi: MODULE_REQUIREMENT.hook_abi,
                kernel_module_abi: MODULE_REQUIREMENT.kernel_module_abi,
            },
            security_hook_mask,
            // The full 256-candidate bitmap fixture retains an 80-byte frame
            // while the selected Kernel helper closure peaks at 96 bytes.
            // Declare the composed requirement; deployment still proves it.
            stack_budget: 176,
            trace_requirement: 1,
            flags: 0,
            exports: vec![ModuleExportArtifactV1 {
                export_id: 0,
                entry_offset: 0,
                abi_ref: 0,
                flags: 0,
            }],
            required_hcalls: vec![],
            config_table: vec![],
            config_bytes: vec![],
        },
        &elf,
    )
    .unwrap();
    Artifact::new(
        700 + index as u64,
        ArtifactKind::SecurityModule,
        ArtifactFormat::TxPlaneArtifactV1,
        bytes,
    )
}

fn install_direct_function(runner: &mut TransactionRunner<Factory>) {
    let (_, activation) = install_direct_function_with_requirement(
        runner,
        Some(txplane_abi::suite::stable_v1::MODULE_REQUIREMENT.hcall_abi),
    );
    activation.unwrap();
}

fn install_direct_function_with_requirement(
    runner: &mut TransactionRunner<Factory>,
    hcall_abi: Option<u32>,
) -> (String, Result<(), ChainError>) {
    use txplane_abi::suite::stable_v1::{
        artifact::ModuleRefV1, kernel_config::FunctionKCallBindingV1,
    };
    use txplane_chain::abi::{Artifact, ArtifactKind};
    use txplane_chain::chain::ledger::FunctionModuleRegistration;
    use txplane_kernel_module::{
        FunctionKCallAbiV1, FunctionModuleArtifactManifestV1, HCallRequirementV1,
        KernelModuleKindV1, ModuleAbiRequirementV1, ModuleExportArtifactV1,
        encode_function_artifact,
    };
    let elf = required_file("TXPLANE_T10_DIRECT_MODULE");
    let bytes = encode_function_artifact(
        &FunctionModuleArtifactManifestV1 {
            required_services: Vec::new(),
            metadata_version: 2,
            module_id: 800,
            module_kind: KernelModuleKindV1::Function,
            primary_export_id: 0,
            abi_requirement: ModuleAbiRequirementV1 {
                txplane_abi: MODULE_REQUIREMENT.txplane_abi,
                kcall_abi: MODULE_REQUIREMENT.kcall_abi,
                hcall_abi: MODULE_REQUIREMENT.hcall_abi,
                hook_abi: 0,
                kernel_module_abi: MODULE_REQUIREMENT.kernel_module_abi,
            },
            stack_budget: 128,
            trace_requirement: 1,
            flags: 0,
            exports: vec![ModuleExportArtifactV1 {
                export_id: 0,
                entry_offset: 0,
                abi_ref: 1,
                flags: 0,
            }],
            function_kcall_abis: vec![FunctionKCallAbiV1 {
                request_layout_ref: 1,
                result_layout_ref: 2,
                max_request_bytes: 4,
                max_result_bytes: 32,
                error_list_first: 0,
                error_list_count: 0,
            }],
            required_hcalls: if let Some(hcall_abi) = hcall_abi {
                vec![HCallRequirementV1 {
                    hcall_id: txplane_abi::suite::stable_v1::hcall::HCALL_COMPUTE_SHA256,
                    hcall_abi,
                }]
            } else {
                Vec::new()
            },
            error_codes: vec![],
            config_table: vec![],
            config_bytes: vec![],
        },
        &elf,
    )
    .unwrap();
    let artifact_sha256 = hex_digest(&bytes);
    if let Ok(path) = std::env::var("TXPLANE_T10_EVIDENCE") {
        let extension = match hcall_abi {
            Some(abi) if abi == txplane_abi::suite::stable_v1::MODULE_REQUIREMENT.hcall_abi => {
                "txar"
            }
            Some(1) => "wrong-hcall-abi.txar",
            None => "missing-declaration.txar",
            _ => panic!("unsupported direct HCALL acceptance declaration"),
        };
        fs::write(
            std::path::Path::new(&path).with_extension(extension),
            &bytes,
        )
        .unwrap();
    }
    runner
        .register_artifact(Artifact::new(
            800,
            ArtifactKind::Service,
            ArtifactFormat::TxPlaneArtifactV1,
            bytes,
        ))
        .unwrap();
    let config = runner.kernel_artifact_config().unwrap().clone();
    let activation = runner
        .schedule_function_module(
            None,
            config.governance_capability,
            1,
            FunctionModuleRegistration {
                module_ref: ModuleRefV1::new(800, 1),
                kcall_bindings: vec![FunctionKCallBindingV1 {
                    kcall_id: 100,
                    handler_export_id: 0,
                }],
                kcall_security_bindings: vec![],
                error_codes: vec![],
            },
        )
        .and_then(|_| runner.set_block_height(1));
    (artifact_sha256, activation)
}

fn deploy(runner: &mut TransactionRunner<Factory>, bpa: Vec<u8>) {
    deploy_with_objects(runner, bpa, []);
}

fn deploy_with_objects(
    runner: &mut TransactionRunner<Factory>,
    bpa: Vec<u8>,
    objects: impl IntoIterator<Item = Vec<u8>>,
) {
    use txplane_chain::abi::{LedgerObject, OwnerIdentity};

    let package = txplane_chain::bpa::read_verified_package(&bpa).unwrap();
    let artifacts = txplane_chain::bpa_artifact_ids(&package, CONTRACT).unwrap();
    let types = runner
        .register_genesis_package_types(&package, &artifacts)
        .unwrap();
    // The deployment binds the input slots to these existing genesis objects.
    for (index, data) in objects.into_iter().enumerate() {
        let object_type_id = *types
            .get(&1)
            .expect("fixture requires package object type 1");
        runner
            .put_genesis_object(LedgerObject {
                id: 1000 + index as u64,
                version: 0,
                owner: OwnerIdentity::Account(CALLER),
                object_type_id,
                data,
            })
            .unwrap();
    }
    let deploy = TransactionBuilder::deploy(
        1,
        CONTRACT,
        ArtifactFormat::RiscvElf32Le,
        bpa,
        EntryAbi {
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: u32::MAX,
            },
            entry_id: u32::MAX,
            ..EntryAbi::default()
        },
    )
    .caller(CALLER)
    .resource_limit(LIMIT)
    .encode()
    .unwrap();
    runner.submit_transaction(&deploy).unwrap();
    let receipt = runner.run_next().unwrap();
    assert_eq!(
        receipt.status,
        ReceiptStatus::Committed,
        "deploy: {receipt:#?}"
    );
}

fn invoke(
    runner: &mut TransactionRunner<Factory>,
    id: u64,
    module: &str,
    entry: &str,
    value: u32,
) -> txplane_chain::abi::TransactionReceipt {
    invoke_with_limit(runner, id, module, entry, value, LIMIT)
}

fn invoke_with_limit(
    runner: &mut TransactionRunner<Factory>,
    id: u64,
    module: &str,
    entry: &str,
    value: u32,
    limit: u64,
) -> txplane_chain::abi::TransactionReceipt {
    let gas_version = runner.gas_object(GAS).unwrap().version;
    let invoke = TransactionBuilder::new(id, CONTRACT)
        .caller(CALLER)
        .resource_limit(limit)
        .gas_payment(GAS, 1)
        .expected_gas_version(gas_version)
        .arguments(encode_prelink_call_arguments(
            module,
            entry,
            &value.to_le_bytes(),
        ))
        .encode()
        .unwrap();
    runner.submit_transaction(&invoke).unwrap();
    runner.run_next().unwrap()
}

#[test]
fn t10_suite5_real_object_writes_and_rollback() {
    let (mut runner, probe) = new_runner();
    let mut original = vec![0x5a; 4099];
    original[..4].copy_from_slice(&7u32.to_le_bytes());
    deploy_with_objects(
        &mut runner,
        required_file("TXPLANE_T10_OBJECT_BPA"),
        [original.clone()],
    );
    for (id, mode, version, value) in [(2, 0, 0, 7), (3, 1, 1, 8), (4, 2, 2, 8), (5, 3, 2, 8)] {
        let receipt = invoke(&mut runner, id, "cache_probe", "object_work", mode);
        if mode == 3 {
            assert_ne!(
                receipt.status,
                ReceiptStatus::Committed,
                "panic must roll back"
            );
        } else {
            assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
        }
        let object = runner.object(1000).unwrap();
        assert_eq!(object.version, version, "mode={mode}: {receipt:#?}");
        assert_eq!(&object.data[..4], &u32::to_le_bytes(value));
        assert_eq!(&object.data[4..], &original[4..]);
        assert_eq!(object.data.len(), 4099, "page padding is never ledger data");
    }
    assert_eq!(probe.lock().unwrap().cleanups, 4);
    assert_eq!(probe.lock().unwrap().engine_counts, (1, 3));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn hex_digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(bytes))
}

fn direct_hcall_trace(
    probe: &Arc<Mutex<Probe>>,
    transaction: u64,
    call_id: u32,
) -> serde_json::Value {
    use riscv32_vm::core::test_support::TxPlaneObservationKind as Kind;
    let events = probe.lock().unwrap().observer.vm_events();
    let rows: Vec<_> = events
        .iter()
        .filter(|event| {
            event.transaction_id == transaction
                && event.call_id == Some(call_id)
                && matches!(
                    event.kind,
                    Kind::EcallEnter
                        | Kind::HcallCharge
                        | Kind::HcallReturned
                        | Kind::UserOutputBeforeHcall
                        | Kind::UserOutputAfterHcall
                )
        })
        .map(|event| {
            serde_json::json!({
                "kind": format!("{:?}", event.kind), "sequence": event.sequence,
                "transaction": event.transaction_id, "call": event.call_id,
                "mode": format!("{:?}", event.mode), "pc": event.pc,
                "status": event.status, "gas_left": event.gas_remaining,
                "before": event.output_before, "output": event.output_bytes,
            })
        })
        .collect();
    serde_json::json!(rows)
}

fn direct_function_artifact_sha256() -> String {
    let evidence = std::env::var("TXPLANE_T10_EVIDENCE").unwrap();
    hex_digest(&fs::read(std::path::Path::new(&evidence).with_extension("txar")).unwrap())
}

/// Written only after the real case assertions. Identity comes from the source
/// builder, digests from production handoff events, execution from the real VM.
fn evidence(case: &str, probe: &Arc<Mutex<Probe>>, observations: serde_json::Value) {
    let path =
        std::env::var("TXPLANE_T10_EVIDENCE").expect("strict case evidence path is required");
    assert_eq!(std::env::var("TXPLANE_T10_CASE").unwrap(), case);
    let manifest: serde_json::Value = serde_json::from_slice(
        &fs::read(std::env::var("TXPLANE_T10_ARTIFACT_MANIFEST").unwrap()).unwrap(),
    )
    .unwrap();
    let probe = probe.lock().unwrap();
    assert!(probe.cleanups > 0);
    assert_eq!(
        probe.executions.len() + probe.execution_errors.len(),
        probe.cleanups
    );
    if !probe.execution_errors.is_empty() {
        assert!(
            case.ends_with("_forbidden"),
            "unexpected VM error in positive case"
        );
        assert_eq!(probe.execution_errors.len(), 1);
        assert!(
            probe.execution_errors[0].contains("top-level buffers"),
            "wrong rejection reason: {:?}",
            probe.execution_errors
        );
        use riscv32_vm::core::test_support::TxPlaneObservationKind as Kind;
        let vm = probe.observer.vm_events();
        let before = vm
            .iter()
            .find(|e| e.kind == Kind::UserOutputBeforeHcall)
            .unwrap();
        let after = vm
            .iter()
            .find(|e| e.kind == Kind::UserOutputAfterHcall)
            .unwrap();
        assert_eq!(before.output_bytes, after.output_bytes);
    }
    assert!(
        probe
            .executions
            .iter()
            .all(|e| e.resource_usage.native_instructions > 0)
    );
    let events = probe.observer.host_events();
    let digest = |kind| {
        hex(&events
            .iter()
            .rev()
            .find(|e| e.kind == kind)
            .unwrap()
            .material_digest
            .unwrap())
    };
    let value = serde_json::json!({
        "schema": 1, "case_id": case, "run_id": std::env::var("TXPLANE_T10_RUN_ID").unwrap(),
        "source_commit": manifest["source_commit"], "suite_id": SUITE_ID, "profile_version": 2,
        "execution_kind": "real_vm", "fallback": 0, "status": "PASS", "sessions_cleaned": true,
        "kernel_sha256": hex_digest(&required_file("TXPLANE_T10_KERNEL")),
        "active_revision_digest": digest(TxPlaneRv32HostObservationKind::ActiveRevisionPrepared),
        "profile_seal_digest": digest(TxPlaneRv32HostObservationKind::ProfileSealPrepared),
        "observations": [observations, {
            "host_events": events.iter().map(|event| format!("{event:?}")).collect::<Vec<_>>(),
            "vm_events": probe.observer.vm_events().iter().map(|event| format!("{event:?}")).collect::<Vec<_>>(),
            "executions": probe.executions.iter().map(|e| serde_json::json!({
                "transaction_id": e.transaction_id, "result": hex(&e.returned),
                "status": format!("{:?}", e.status), "effects": format!("{:?}", e.object_materials),
                "gas": e.resource_usage.gas_consumed,
                "native_instructions": e.resource_usage.native_instructions,
            })).collect::<Vec<_>>(), "execution_errors": probe.execution_errors, "cleanups": probe.cleanups,
        }]
    });
    fs::write(path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
}

fn object_case(case: &str, modes: &[u32]) {
    let (mut runner, probe) = new_runner();
    let mut original = vec![0x5a; 4099];
    original[..4].copy_from_slice(&7u32.to_le_bytes());
    deploy_with_objects(
        &mut runner,
        required_file("TXPLANE_T10_OBJECT_BPA"),
        [original.clone()],
    );
    let mut version = 0;
    let mut value = 7u32;
    let mut outcomes = Vec::new();
    for (index, &mode) in modes.iter().enumerate() {
        let before = runner.object(1000).unwrap().clone();
        let receipt = invoke(
            &mut runner,
            index as u64 + 2,
            "cache_probe",
            "object_work",
            mode,
        );
        if mode == 3 {
            assert_ne!(receipt.status, ReceiptStatus::Committed);
            assert_eq!(
                runner.object(1000).unwrap(),
                &before,
                "failed writes must not leak"
            );
        } else {
            assert_eq!(
                receipt.status,
                ReceiptStatus::Committed,
                "mode {mode}: {receipt:#?}"
            );
        }
        if mode == 1 || mode == 2 {
            version += 1;
        }
        if mode == 1 {
            value += 1;
        }
        let object = runner.object(1000).unwrap();
        assert_eq!(
            object.version, version,
            "write/restore must still count as a write"
        );
        assert_eq!(object.owner, before.owner);
        assert_eq!(&object.data[..4], &value.to_le_bytes());
        assert_eq!(&object.data[4..], &original[4..]);
        assert_eq!(
            object.data.len(),
            4099,
            "zero-padded tail must never enter the ledger"
        );
        let result = probe.lock().unwrap().executions.last().unwrap().clone();
        assert_eq!(
            result.object_materials.is_empty(),
            mode == 0 || mode == 3,
            "no-write filtering precedes body resolution; failed effects are discarded"
        );
        outcomes.push(
            serde_json::json!({"mode": mode, "version": version, "value": value,
            "logical_length": object.data.len(), "receipt": format!("{receipt:?}")}),
        );
    }
    assert_eq!(
        probe.lock().unwrap().engine_counts,
        (1, modes.len() as u64 - 1)
    );
    evidence(
        case,
        &probe,
        serde_json::json!({"object_outcomes": outcomes}),
    );
}

#[test]
fn t10_real_write_no_write() {
    object_case("write_no_write", &[0, 0]);
}
#[test]
fn t10_real_write_first_write() {
    object_case("write_first_write", &[1]);
}
#[test]
fn t10_real_write_restore_original() {
    object_case("write_restore_original", &[2]);
}
#[test]
fn t10_real_write_logical_length() {
    object_case("write_logical_length", &[1, 0]);
}
#[test]
fn t10_real_isolation_atomic_rollback() {
    object_case("isolation_atomic_rollback", &[3, 0]);
}
#[test]
fn t10_real_isolation_private_pages() {
    object_case("isolation_private_pages", &[3, 0, 2, 0]);
}

fn prepared_digest(probe: &Arc<Mutex<Probe>>, kind: TxPlaneRv32HostObservationKind) -> [u8; 32] {
    probe
        .lock()
        .unwrap()
        .observer
        .host_events()
        .iter()
        .rev()
        .find(|event| event.kind == kind)
        .unwrap()
        .material_digest
        .unwrap()
}

fn fib_transaction(
    runner: &mut TransactionRunner<Factory>,
    probe: &Arc<Mutex<Probe>>,
    id: u64,
) -> ExecutionResult {
    let receipt = invoke(runner, id, "fib", "fib_boot_with_params", 10);
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
    let result = probe.lock().unwrap().executions.last().unwrap().clone();
    assert_eq!(result.returned, 55u32.to_le_bytes());
    result
}

fn assert_equal_execution(first: &ExecutionResult, second: &ExecutionResult) {
    assert_eq!(first.returned, second.returned);
    assert_eq!(first.status, second.status);
    assert_eq!(first.object_materials, second.object_materials);
    assert_eq!(first.event_materials, second.event_materials);
    assert_eq!(first.events, second.events);
    assert_eq!(first.failure, second.failure);
    assert_eq!(
        first.resource_usage, second.resource_usage,
        "same Suite/Kernel/cost must charge equally"
    );
}

#[test]
fn t10_real_digest_cold_hot() {
    let (mut runner, probe) = new_runner();
    deploy(&mut runner, required_file("TXPLANE_T10_FIB_BPA"));
    let first = fib_transaction(&mut runner, &probe, 2);
    let active = prepared_digest(
        &probe,
        TxPlaneRv32HostObservationKind::ActiveRevisionPrepared,
    );
    let seal = prepared_digest(
        &probe,
        TxPlaneRv32HostObservationKind::ProfileSealPrepared,
    );
    let second = fib_transaction(&mut runner, &probe, 3);
    assert_equal_execution(&first, &second);
    assert_eq!(
        active,
        prepared_digest(
            &probe,
            TxPlaneRv32HostObservationKind::ActiveRevisionPrepared
        )
    );
    assert_eq!(
        seal,
        prepared_digest(
            &probe,
            TxPlaneRv32HostObservationKind::ProfileSealPrepared
        )
    );
    assert_eq!(probe.lock().unwrap().engine_counts, (1, 1));
    evidence(
        "digest_cold_hot",
        &probe,
        serde_json::json!({"active_and_seal_equal": true,
        "result_effects_errors_events_gas_equal": true}),
    );
}

#[test]
fn t10_real_isolation_fresh_session() {
    use riscv32_vm::core::test_support::TxPlaneObservationKind as Kind;
    let (mut runner, probe) = new_runner();
    deploy(&mut runner, required_file("TXPLANE_T10_FIB_BPA"));
    let first = fib_transaction(&mut runner, &probe, 2);
    let second = fib_transaction(&mut runner, &probe, 3);
    assert_equal_execution(&first, &second);
    let locked = probe.lock().unwrap();
    assert_eq!(locked.engine_counts, (1, 1));
    assert_eq!(locked.cleanups, 2);
    assert_eq!(
        locked.image_page_counts[0].0, locked.image_page_counts[1].0,
        "immutable image pages must not be rebuilt on warm execution"
    );
    assert!(
        locked.image_page_counts[1].1 > locked.image_page_counts[0].1,
        "writable kernel/control pages must be instantiated for the second session"
    );
    let events = locked.observer.vm_events();
    for id in [2, 3] {
        let selected: Vec<_> = events.iter().filter(|e| e.transaction_id == id).collect();
        let prepared = selected
            .iter()
            .find(|e| e.kind == Kind::InitialStagingPrepared)
            .unwrap();
        let claimed = selected
            .iter()
            .find(|e| e.kind == Kind::InitialStagingClaimed)
            .unwrap();
        let user = selected
            .iter()
            .find(|e| e.kind == Kind::ContextInstalled)
            .unwrap();
        assert!(prepared.sequence < claimed.sequence && claimed.sequence < user.sequence);
        assert_eq!(
            selected
                .iter()
                .filter(|e| e.kind == Kind::InitialStagingClaimed)
                .count(),
            1
        );
    }
    let host = locked.observer.host_events();
    let cleanup = host
        .iter()
        .find(|e| e.transaction_id == 2 && e.kind == TxPlaneRv32HostObservationKind::CleanupFinish)
        .unwrap();
    let next = events.iter().find(|e| e.transaction_id == 3).unwrap();
    assert!(cleanup.sequence < next.sequence);
    drop(locked);
    evidence(
        "isolation_fresh_session",
        &probe,
        serde_json::json!({
            "same_result_effects_events_gas": true, "fresh_private_pages": true,
            "staging_claimed_once_before_user": true, "prior_cleanup_before_next_session": true,
        }),
    );
}

fn future_plan_case(case: &str, heights: &[u64]) {
    let (mut runner, probe) = new_runner();
    deploy(&mut runner, required_file("TXPLANE_T10_FIB_BPA"));
    let first = fib_transaction(&mut runner, &probe, 2);
    let active = prepared_digest(
        &probe,
        TxPlaneRv32HostObservationKind::ActiveRevisionPrepared,
    );
    let seal = prepared_digest(
        &probe,
        TxPlaneRv32HostObservationKind::ProfileSealPrepared,
    );
    let config = runner.kernel_artifact_config().unwrap().clone();
    for &height in heights {
        runner
            .schedule_kernel_release(
                None,
                config.governance_capability,
                height,
                config.base_kernel_release,
            )
            .unwrap();
    }
    runner.set_block_height(1).unwrap();
    assert_eq!(
        runner.kernel_artifact_config().unwrap().version,
        config.version + heights.len() as u64
    );
    let second = fib_transaction(&mut runner, &probe, 3);
    assert_equal_execution(&first, &second);
    assert_eq!(
        active,
        prepared_digest(
            &probe,
            TxPlaneRv32HostObservationKind::ActiveRevisionPrepared
        )
    );
    assert_ne!(
        seal,
        prepared_digest(
            &probe,
            TxPlaneRv32HostObservationKind::ProfileSealPrepared
        )
    );
    evidence(
        case,
        &probe,
        serde_json::json!({"future_heights": heights,
        "old_version": config.version, "new_version": runner.kernel_artifact_config().unwrap().version,
        "unchanged_active_revision": hex(&active), "old_seal": hex(&seal)}),
    );
}

#[test]
fn t10_real_digest_version_only() {
    future_plan_case("digest_version_only", &[20]);
}
#[test]
fn t10_real_digest_future_plan() {
    future_plan_case("digest_future_plan", &[20, 22]);
}

#[test]
fn t10_real_isolation_eviction_cold() {
    let (mut runner, probe) = new_runner();
    deploy(&mut runner, required_file("TXPLANE_T10_FIB_BPA"));
    let snapshot = runner.snapshot();
    let first = fib_transaction(&mut runner, &probe, 2);
    runner.restore(&snapshot).unwrap();
    let second = fib_transaction(&mut runner, &probe, 2);
    assert_equal_execution(&first, &second);
    let cold_count = probe
        .lock()
        .unwrap()
        .observer
        .host_events()
        .iter()
        .filter(|event| event.kind == TxPlaneRv32HostObservationKind::ReadonlyArtifactCacheMiss)
        .count();
    assert_eq!(
        cold_count, 2,
        "snapshot switch must invalidate cached ledger-derived material"
    );
    evidence(
        "isolation_eviction_cold",
        &probe,
        serde_json::json!({"artifact_cold_builds": cold_count}),
    );
}

fn observe_case(count: u32, modules: u32) -> (Arc<Mutex<Probe>>, serde_json::Value) {
    use riscv32_vm::core::test_support::TxPlaneObservationKind;
    let (mut runner, probe) = new_runner_with_observers(modules);
    deploy_with_objects(
        &mut runner,
        required_file(&format!("observe_{count}")),
        (0..count).map(|_| 7u32.to_le_bytes().to_vec()),
    );
    let receipt = invoke(&mut runner, 2, "cache_probe", "observe_work", count);
    assert_eq!(
        receipt.status,
        ReceiptStatus::Committed,
        "count={count}: {receipt:#?}"
    );
    let locked = probe.lock().unwrap();
    let result = locked.executions.last().unwrap();
    assert_eq!(result.returned, (count * 7).to_le_bytes());
    let events = locked.observer.vm_events();
    let queries: Vec<_> = events
        .iter()
        .filter(|e| e.kind == TxPlaneObservationKind::EffectObserveCompleted)
        .collect();
    assert_eq!(
        queries.len(),
        1,
        "two helper calls per module must share one physical query"
    );
    let expected: Vec<_> = (0..count).map(|i| i % 2 == 0).collect();
    assert_eq!(queries[0].object_ids, (0..count).collect::<Vec<_>>());
    assert_eq!(queries[0].write_bits, expected);
    let stage: Vec<_> = events
        .iter()
        .filter(|e| e.kind == TxPlaneObservationKind::EffectStageWrites)
        .collect();
    if count != 0 {
        assert_eq!(stage.len(), 1);
        assert_eq!(stage[0].object_ids, queries[0].object_ids);
        assert_eq!(
            stage[0].write_bits, queries[0].write_bits,
            "Observe must not clear write bits"
        );
    }
    assert_eq!(result.object_materials.len(), count.div_ceil(2) as usize);
    for index in 0..count {
        let object = runner.object(1000 + index as u64).unwrap();
        let written = index % 2 == 0;
        assert_eq!(object.version, u64::from(written));
        assert_eq!(
            object.data,
            (if written { index + 1 } else { 7 }).to_le_bytes()
        );
    }
    drop(locked);
    (
        probe,
        serde_json::json!({"object_count": count, "security_modules": modules,
        "physical_observe_queries": queries.len(), "expected_write_bits": expected}),
    )
}

#[test]
fn t10_suite5_real_observe_twenty() {
    observe_case(20, 2);
}

#[test]
fn t10_suite5_real_observe_boundaries() {
    for count in [0, 1, 2, 8, 9, 20] {
        observe_case(count, 2);
    }
}

macro_rules! counted_observe_case {
    ($name:ident, $case:literal, $count:expr, $modules:expr) => {
        #[test]
        fn $name() {
            let (probe, observation) = observe_case($count, $modules);
            evidence($case, &probe, observation);
        }
    };
}
counted_observe_case!(t10_real_observe_count_0, "observe_count_0", 0, 1);
counted_observe_case!(t10_real_observe_count_1, "observe_count_1", 1, 1);
counted_observe_case!(t10_real_observe_count_2, "observe_count_2", 2, 1);
counted_observe_case!(t10_real_observe_count_8, "observe_count_8", 8, 1);
counted_observe_case!(t10_real_observe_count_9, "observe_count_9", 9, 1);
counted_observe_case!(t10_real_observe_count_20, "observe_count_20", 20, 1);
counted_observe_case!(
    t10_real_observe_deduplicate_modules,
    "observe_deduplicate_modules",
    20,
    2
);
counted_observe_case!(
    t10_real_observe_same_stage_bits,
    "observe_same_stage_bits",
    9,
    2
);

fn tampered_handoff(case: &str) {
    use riscv32_vm::core::module_runtime::RuntimeImageRef;
    let (mut runner, probe) = new_runner_with_observers(1);
    deploy(&mut runner, required_file("TXPLANE_T10_FIB_BPA"));
    let first = fib_transaction(&mut runner, &probe, 2);
    let mut runtime = probe.lock().unwrap().runtime_images.last().unwrap().clone();
    runtime.validate().unwrap();
    let error = match case {
        "digest_profile_tamper" => {
            runtime.profile[20] ^= 1;
            runtime
                .validate()
                .expect_err("source version tamper must invalidate full seal")
        }
        "digest_image_tamper" => {
            let modules = Arc::make_mut(&mut runtime.modules);
            let mut bytes = modules[0].image.to_vec();
            bytes[0] ^= 1;
            modules[0].image = bytes.into();
            runtime
                .validate()
                .expect_err("private image tamper must fail before installation")
        }
        "digest_mixed_suite" => {
            let mut old = runtime.clone();
            old.profile[..4].copy_from_slice(b"TFP1");
            assert!(
                old.validate().is_err(),
                "Stable must reject a retired Profile"
            );
            let mut mixed_kernel = required_file("TXPLANE_T10_KERNEL");
            mixed_kernel.extend_from_slice(b"TXPLANE_ABI_SUITE_5");
            RuntimeImageRef::Raw(&runtime)
                .validate_kernel_suite(&mixed_kernel)
                .expect_err("Stable must reject mixed Kernel suite markers")
        }
        _ => unreachable!(),
    };
    let second = fib_transaction(&mut runner, &probe, 3);
    assert_equal_execution(&first, &second);
    evidence(
        case,
        &probe,
        serde_json::json!({"vm_admission_error": error,
        "original_handoff_still_executable": true}),
    );
}
#[test]
fn t10_real_digest_profile_tamper() {
    tampered_handoff("digest_profile_tamper");
}
#[test]
fn t10_real_digest_image_tamper() {
    tampered_handoff("digest_image_tamper");
}
#[test]
fn t10_real_digest_mixed_suite() {
    tampered_handoff("digest_mixed_suite");
}

#[test]
fn t10_real_isolation_wrong_domain_key() {
    let (mut runner, probe) = new_runner();
    deploy(&mut runner, required_file("TXPLANE_T10_FIB_BPA"));
    let first = fib_transaction(&mut runner, &probe, 2);
    probe.lock().unwrap().corrupt_next_domain_key = true;
    let rejected = invoke(&mut runner, 3, "fib", "fib_boot_with_params", 10);
    assert_ne!(rejected.status, ReceiptStatus::Committed);
    assert_eq!(probe.lock().unwrap().rejected_domain_keys, 1);
    assert_eq!(
        probe.lock().unwrap().executions.len(),
        1,
        "bad lease must not execute USER"
    );
    let recovered = fib_transaction(&mut runner, &probe, 4);
    assert_equal_execution(&first, &recovered);
    evidence(
        "isolation_wrong_domain_key",
        &probe,
        serde_json::json!({
        "forged_key_rejected_before_execution": true, "recovered": true}),
    );
}

fn activation_case(case: &str, insert_earlier: bool) {
    use txplane_abi::suite::stable_v1::{artifact::ModuleRefV1, kernel_config::*};
    use txplane_chain::chain::ledger::SecurityModuleRegistration;
    let (mut runner, probe) = new_runner();
    deploy(&mut runner, required_file("TXPLANE_T10_FIB_BPA"));
    let config = runner.kernel_artifact_config().unwrap().clone();
    if insert_earlier {
        for height in [20, 22] {
            runner
                .schedule_kernel_release(
                    None,
                    config.governance_capability,
                    height,
                    config.base_kernel_release,
                )
                .unwrap();
        }
    }
    runner.register_artifact(observer_artifact(0)).unwrap();
    runner
        .schedule_security_module(
            None,
            config.governance_capability,
            15,
            SecurityModuleRegistration {
                module_ref: ModuleRefV1::new(700, 1),
                contract_selectable: false,
                kcall_security_bindings: vec![],
                system_hook_bindings: vec![SystemHookBindingV1 {
                    event_kind: SYSTEM_HOOK_TX_EFFECT_CHECK_V1,
                    security_module_index: 0,
                    module_config_index: 0,
                }],
                error_codes: vec![],
            },
        )
        .unwrap();
    runner.set_block_height(14).unwrap();
    fib_transaction(&mut runner, &probe, 2);
    let old = prepared_digest(
        &probe,
        TxPlaneRv32HostObservationKind::ActiveRevisionPrepared,
    );
    let snapshot = runner.snapshot();
    runner.set_block_height(15).unwrap();
    let hot = fib_transaction(&mut runner, &probe, 3);
    let active = prepared_digest(
        &probe,
        TxPlaneRv32HostObservationKind::ActiveRevisionPrepared,
    );
    assert_ne!(
        old, active,
        "activation must never reuse H14 runtime tables"
    );
    runner.restore(&snapshot).unwrap();
    runner.set_block_height(15).unwrap();
    let cold = fib_transaction(&mut runner, &probe, 3);
    assert_eq!(
        active,
        prepared_digest(
            &probe,
            TxPlaneRv32HostObservationKind::ActiveRevisionPrepared
        )
    );
    assert_equal_execution(&hot, &cold);
    assert_eq!(
        probe
            .lock()
            .unwrap()
            .runtime_images
            .last()
            .unwrap()
            .modules
            .len(),
        1
    );
    evidence(
        case,
        &probe,
        serde_json::json!({"activation_height": 15,
        "superseded_heights": if insert_earlier { vec![20,22] } else { vec![] },
        "old_active_digest": hex(&old), "new_active_digest": hex(&active),
        "cold_hot_at_activation_equal": true}),
    );
}
#[test]
fn t10_real_digest_active_change() {
    activation_case("digest_active_change", false);
}
#[test]
fn t10_real_digest_insert_15_after_20_22() {
    activation_case("digest_insert_15_after_20_22", true);
}

#[test]
fn t10_real_write_ownership_without_write() {
    use riscv32_vm::core::test_support::TxPlaneObservationKind;
    use txplane_chain::abi::OwnerIdentity;
    let (mut runner, probe) = new_runner_options(0, true);
    let bytes = 7u32.to_le_bytes().to_vec();
    deploy_with_objects(
        &mut runner,
        required_file("TXPLANE_T10_OBJECT_BPA"),
        [bytes.clone()],
    );
    let receipt = invoke(&mut runner, 2, "cache_probe", "object_work", 4);
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
    let object = runner.object(1000).unwrap();
    assert_eq!(
        object.owner,
        OwnerIdentity::Address(txplane_chain::abi::account_address_v1(77))
    );
    assert_eq!(object.version, 1);
    assert_eq!(object.data, bytes);
    let locked = probe.lock().unwrap();
    let result = locked.executions.last().unwrap();
    assert_eq!(
        result.object_materials.len(),
        1,
        "ownership UPDATE must not be filtered"
    );
    assert!(result.object_materials[0].ownership.is_some());
    // Ownership rows need not query watches at all. If combined with ordinary
    // rows, no observed bit may claim a store in this no-write workload.
    for event in locked
        .observer
        .vm_events()
        .iter()
        .filter(|e| e.kind == TxPlaneObservationKind::EffectStageWrites)
    {
        assert!(event.write_bits.iter().all(|written| !written));
    }
    drop(locked);
    evidence(
        "write_ownership_without_write",
        &probe,
        serde_json::json!({
        "recipient": 77, "version": 1, "body_unchanged": true, "ownership_retained": true}),
    );
}

fn direct_case(case: &str, mode: u32) {
    let declaration_rejections = if case == "direct_output_success" {
        vec![
            rejected_direct_hcall_artifact(None),
            rejected_direct_hcall_artifact(Some(1)),
        ]
    } else {
        Vec::new()
    };
    let (mut runner, probe) = new_runner_direct();
    install_direct_function(&mut runner);
    deploy_with_objects(
        &mut runner,
        required_file("TXPLANE_T10_OBJECT_BPA"),
        [7u32.to_le_bytes().to_vec()],
    );
    let receipt = invoke(&mut runner, 2, "cache_probe", "direct_work", mode);
    let forbidden = [5, 6, 7].contains(&mode);
    let expected = if mode == 0 || mode == 8 { 32u32 } else { 0 };
    if forbidden {
        assert_ne!(receipt.status, ReceiptStatus::Committed);
    } else {
        assert_eq!(
            receipt.status,
            ReceiptStatus::Committed,
            "mode={mode}: {receipt:#?}"
        );
        assert_eq!(
            probe.lock().unwrap().executions.last().unwrap().returned,
            expected.to_le_bytes()
        );
    }
    use riscv32_vm::core::test_support::TxPlaneObservationKind as Kind;
    let call_id = match mode {
        5 => txplane_abi::suite::stable_v1::hcall::HCALL_STATE_IMPORT_TX,
        6 => txplane_abi::suite::stable_v1::hcall::HCALL_MEMORY_BATCH,
        7 => txplane_abi::suite::stable_v1::hcall::HCALL_EFFECT_STAGE,
        _ => txplane_abi::suite::stable_v1::hcall::HCALL_COMPUTE_SHA256,
    };
    let events = probe.lock().unwrap().observer.vm_events();
    let before = events
        .iter()
        .find(|e| e.kind == Kind::UserOutputBeforeHcall && e.call_id == Some(call_id))
        .unwrap();
    let after = events
        .iter()
        .find(|e| e.kind == Kind::UserOutputAfterHcall && e.call_id == Some(call_id))
        .unwrap();
    if expected == 0 {
        assert_eq!(before.output_bytes, after.output_bytes);
    } else {
        assert_ne!(before.output_bytes, after.output_bytes);
    }
    if mode == 8 {
        assert!(before.dirty_backend_pages.is_empty());
        assert_eq!(
            after.dirty_backend_pages.len(),
            2,
            "every physical return page must be marked dirty"
        );
    }
    if case == "direct_output_slot_reuse" {
        let receipt = invoke(&mut runner, 3, "cache_probe", "direct_work", 10);
        assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
        assert_eq!(
            probe.lock().unwrap().executions.last().unwrap().returned,
            10u32.to_le_bytes()
        );
        assert_eq!(probe.lock().unwrap().engine_counts, (1, 1));
    }
    assert_eq!(runner.object(1000).unwrap().version, 0);
    evidence(
        case,
        &probe,
        serde_json::json!({"function_kcall": 100,
        "mode": mode, "returned_length": expected, "guest_canaries_verified": true,
        "function_artifact_sha256": direct_function_artifact_sha256(),
        "declaration_rejections": declaration_rejections,
        "direct_hcall_trace": direct_hcall_trace(&probe, 2, call_id)}),
    );
}

#[test]
fn t10_real_direct_hcall_requires_a_matching_artifact_declaration() {
    rejected_direct_hcall_artifact(None);
}

#[test]
fn t10_real_direct_hcall_rejects_wrong_artifact_abi() {
    rejected_direct_hcall_artifact(Some(1));
}

fn rejected_direct_hcall_artifact(hcall_abi: Option<u32>) -> serde_json::Value {
    use txplane_chain::abi::{LedgerObject, OwnerIdentity};
    let (mut runner, probe) = new_runner();
    runner
        .put_genesis_object(LedgerObject {
            id: 1000,
            version: 0,
            owner: OwnerIdentity::Account(CALLER),
            object_type_id: 1, // Standalone bootstrap object before any contract deployment.
            data: 7u32.to_le_bytes().to_vec(),
        })
        .unwrap();
    let before = runner.kernel_artifact_config().unwrap().clone();
    let (artifact_sha256, activation) =
        install_direct_function_with_requirement(&mut runner, hcall_abi);
    let error = activation.expect_err("Function with a missing or wrong HCALL ABI was activated");
    assert_eq!(format!("{:?}", error.code), "InvalidAbi");
    assert!(
        error
            .message
            .contains("reachable HCALL lacks a Stable V1 artifact requirement: 0x83000001"),
        "wrong declaration failure: {error:#?}"
    );
    let after = runner.kernel_artifact_config().unwrap();
    let after_version = after.version;
    let after_scheduled = after.scheduled_updates.len();
    assert_eq!(after_version, before.version + 1);
    assert_eq!(after_scheduled, before.scheduled_updates.len() + 1);
    runner
        .set_block_height(0)
        .expect("rejected Function advanced block height");
    assert_eq!(runner.object(1000).unwrap().version, 0);
    assert_eq!(runner.object(1000).unwrap().data, 7u32.to_le_bytes());
    let probe = probe.lock().unwrap();
    assert!(probe.executions.is_empty() && probe.execution_errors.is_empty());
    assert!(probe.observer.vm_events().is_empty());
    let label = if hcall_abi.is_none() {
        "missing-declaration"
    } else {
        "wrong-hcall-abi"
    };
    let raw = serde_json::json!({
        "schema": "txplane.t10.direct-hcall-activation-rejection.v2",
        "stage": "set_block_height",
        "hcall_abi": hcall_abi, "function_artifact_sha256": artifact_sha256,
        "transaction_id": null, "status": "Rejected(InvalidAbi)",
        "error_code": format!("{:?}", error.code), "error_message": error.message,
        "config_version_before": before.version, "config_version_after": after_version,
        "scheduled_updates_before": before.scheduled_updates.len(),
        "scheduled_updates_after": after_scheduled,
        "active_height_retained": true,
        "object_id": 1000, "object_version": runner.object(1000).unwrap().version,
        "object_bytes": hex(&runner.object(1000).unwrap().data),
        "executions": probe.executions.len(), "execution_errors": probe.execution_errors,
        "host_events": probe.observer.host_events().iter().map(|event| format!("{event:?}")).collect::<Vec<_>>(),
        "vm_events": probe.observer.vm_events().iter().map(|event| format!("{event:?}")).collect::<Vec<_>>(),
    });
    let bytes = serde_json::to_vec_pretty(&raw).unwrap();
    let evidence_path = std::path::PathBuf::from(std::env::var("TXPLANE_T10_EVIDENCE").unwrap());
    let activation_path = evidence_path.with_extension(format!("{label}.json"));
    fs::write(&activation_path, &bytes).unwrap();
    serde_json::json!({"hcall_abi": hcall_abi, "function_artifact_sha256": artifact_sha256,
        "artifact_file": evidence_path.with_extension(format!("{label}.txar")).file_name().unwrap().to_str().unwrap(),
        "activation_file": activation_path.file_name().unwrap().to_str().unwrap(),
        "activation_sha256": hex_digest(&bytes)})
}

#[test]
fn t10_real_direct_output_success() {
    direct_case("direct_output_success", 0);
}
#[test]
fn t10_real_direct_output_service_error() {
    direct_case("direct_output_service_error", 1);
}
#[test]
fn t10_real_direct_output_out_of_bounds() {
    direct_case("direct_output_out_of_bounds", 2);
}
#[test]
fn t10_real_direct_output_overlap() {
    direct_case("direct_output_overlap", 3);
}
#[test]
fn t10_real_direct_output_cross_page_dirty() {
    direct_case("direct_output_cross_page_dirty", 8);
}
#[test]
fn t10_real_direct_output_slot_reuse() {
    direct_case("direct_output_slot_reuse", 0);
}
#[test]
fn t10_real_direct_output_ledger_forbidden() {
    direct_case("direct_output_ledger_forbidden", 5);
}
#[test]
fn t10_real_direct_output_object_forbidden() {
    direct_case("direct_output_object_forbidden", 6);
}
#[test]
fn t10_real_direct_output_terminal_forbidden() {
    direct_case("direct_output_terminal_forbidden", 7);
}

#[test]
fn t10_real_direct_output_oog() {
    use riscv32_vm::core::{
        gas::{GasCost, TXPLANE_GAS_SCHEDULE_V1},
        test_support::TxPlaneObservationKind as Kind,
    };
    let (mut runner, probe) = new_runner_direct();
    install_direct_function(&mut runner);
    deploy_with_objects(
        &mut runner,
        required_file("TXPLANE_T10_OBJECT_BPA"),
        [7u32.to_le_bytes().to_vec()],
    );
    let receipt = invoke(&mut runner, 2, "cache_probe", "direct_work", 0);
    assert_eq!(receipt.status, ReceiptStatus::Committed);
    let sha = txplane_abi::suite::stable_v1::hcall::HCALL_COMPUTE_SHA256;
    let events = probe.lock().unwrap().observer.vm_events();
    let before = events
        .iter()
        .find(|e| e.kind == Kind::UserOutputBeforeHcall && e.call_id == Some(sha))
        .unwrap();
    let GasCost::Exact(price) = TXPLANE_GAS_SCHEDULE_V1.hcall_cost(sha, 3, 32) else {
        panic!("finite SHA price");
    };
    let budget = LIMIT - before.gas_remaining.unwrap() + price - 1;
    let receipt = invoke_with_limit(&mut runner, 3, "cache_probe", "direct_work", 0, budget);
    assert_ne!(
        receipt.status,
        ReceiptStatus::Committed,
        "must exhaust at the real SHA charge"
    );
    let events = probe.lock().unwrap().observer.vm_events();
    let before = events
        .iter()
        .find(|e| {
            e.transaction_id == 3 && e.kind == Kind::UserOutputBeforeHcall && e.call_id == Some(sha)
        })
        .unwrap();
    let after = events
        .iter()
        .find(|e| {
            e.transaction_id == 3 && e.kind == Kind::UserOutputAfterHcall && e.call_id == Some(sha)
        })
        .unwrap();
    assert!(before.gas_remaining.unwrap() < price);
    assert_eq!(after.gas_remaining, Some(0));
    assert_eq!(before.output_bytes, after.output_bytes);
    assert_eq!(runner.object(1000).unwrap().version, 0);
    evidence(
        "direct_output_oog",
        &probe,
        serde_json::json!({"measured_budget": budget,
        "sha_charge": price, "output_unchanged": true, "remaining_gas": 0,
        "function_artifact_sha256": direct_function_artifact_sha256(),
        "direct_hcall_trace": direct_hcall_trace(&probe, 3, sha)}),
    );
}

#[test]
fn t10_real_observe_oog_no_output() {
    use riscv32_vm::core::test_support::TxPlaneObservationKind as Kind;
    let count = 9u32;
    let (mut runner, probe) = new_runner_with_observers(1);
    deploy_with_objects(
        &mut runner,
        required_file("observe_9"),
        (0..count).map(|_| 7u32.to_le_bytes().to_vec()),
    );
    let snapshot = runner.snapshot();
    assert_eq!(
        invoke(&mut runner, 2, "cache_probe", "observe_work", count).status,
        ReceiptStatus::Committed
    );
    let events = probe.lock().unwrap().observer.vm_events();
    let before = events
        .iter()
        .find(|e| e.kind == Kind::EffectObserveBefore)
        .unwrap();
    let price = txplane_abi::suite::stable_v1::hcall::EffectObserveRegsV1::cost(count).unwrap();
    let budget = LIMIT - before.gas_remaining.unwrap() + price - 1;
    runner.restore(&snapshot).unwrap();
    let receipt = invoke_with_limit(&mut runner, 3, "cache_probe", "observe_work", count, budget);
    assert_ne!(receipt.status, ReceiptStatus::Committed);
    let events = probe.lock().unwrap().observer.vm_events();
    let before = events
        .iter()
        .find(|e| e.transaction_id == 3 && e.kind == Kind::EffectObserveBefore)
        .unwrap();
    let after = events
        .iter()
        .find(|e| e.transaction_id == 3 && e.kind == Kind::EffectObserveAfter)
        .unwrap();
    assert!(before.gas_remaining.unwrap() < price);
    assert_eq!(after.gas_remaining, Some(0));
    assert_eq!(before.output_bytes, after.output_bytes);
    assert!(!events.iter().any(|e| e.transaction_id == 3
        && matches!(
            e.kind,
            Kind::EffectObserveCompleted | Kind::EffectStageWrites
        )));
    for index in 0..count {
        let object = runner.object(1000 + index as u64).unwrap();
        assert_eq!(object.version, 0);
        assert_eq!(object.data, 7u32.to_le_bytes());
    }
    evidence(
        "observe_oog_no_output",
        &probe,
        serde_json::json!({"budget": budget,
        "observe_price": price, "bitmap_unchanged": true, "all_objects_rolled_back": true}),
    );
}

#[test]
fn t10_real_observe_error_no_output() {
    use riscv32_vm::core::test_support::TxPlaneObservationKind as Kind;
    use txplane_abi::suite::stable_v1::{
        artifact::ModuleRefV1,
        kernel_config::{SYSTEM_HOOK_TX_EFFECT_CHECK_V1, SystemHookBindingV1},
    };
    use txplane_chain::chain::ledger::SecurityModuleRegistration;
    let (mut runner, probe) = new_runner();
    runner
        .register_artifact(observer_artifact_bytes(
            0,
            required_file("TXPLANE_T10_OBSERVE_ERROR_MODULE"),
        ))
        .unwrap();
    let config = runner.kernel_artifact_config().unwrap().clone();
    runner
        .schedule_security_module(
            None,
            config.governance_capability,
            1,
            SecurityModuleRegistration {
                module_ref: ModuleRefV1::new(700, 1),
                contract_selectable: false,
                kcall_security_bindings: vec![],
                system_hook_bindings: vec![SystemHookBindingV1 {
                    event_kind: SYSTEM_HOOK_TX_EFFECT_CHECK_V1,
                    security_module_index: 0,
                    module_config_index: 0,
                }],
                error_codes: vec![],
            },
        )
        .unwrap();
    runner.set_block_height(1).unwrap();
    deploy_with_objects(
        &mut runner,
        required_file("observe_1"),
        [7u32.to_le_bytes().to_vec()],
    );
    let receipt = invoke(&mut runner, 2, "cache_probe", "observe_work", 1);
    assert_eq!(
        receipt.status,
        ReceiptStatus::Committed,
        "module checked error and canary: {receipt:#?}"
    );
    let events = probe.lock().unwrap().observer.vm_events();
    assert!(
        !events
            .iter()
            .any(|e| e.kind == Kind::EffectObserveCompleted)
    );
    let stage = events
        .iter()
        .find(|e| e.kind == Kind::EffectStageWrites)
        .unwrap();
    assert_eq!(stage.write_bits, vec![true]);
    assert_eq!(runner.object(1000).unwrap().version, 1);
    evidence(
        "observe_error_no_output",
        &probe,
        serde_json::json!({"helper_capacity": 0,
        "required_bitmap_bytes": 1, "module_checked_unchanged_canary_twice": true,
        "physical_observe_queries": 0, "stage_write_bit": true}),
    );
}

fn real_multimember_preload() -> serde_json::Value {
    let (mut runner, probe) = new_runner_with_object_types(
        0,
        false,
        riscv32_vm::core::MemoryBackendKind::from_environment().expect("selected memory backend"),
        "TXPLANE_T10_OBSERVE_MODULE",
        false,
        &[ObjectType {
            id: 7,
            layout_ref: 7,
            max_logical_length: 4096,
            transfer_policy: ObjectTransferPolicy::default(),
        }],
    );
    let bpa = required_file("TXPLANE_T10_GROUP_BPA");
    let verified = txplane_chain::bpa::read_verified_package(&bpa).unwrap();
    let ids = txplane_chain::bpa_artifact_ids(&verified, CONTRACT).unwrap();
    deploy(&mut runner, bpa);
    for transaction in [2, 3] {
        let bytes = TransactionBuilder::new(transaction, ids["group_caller"])
            .caller(CALLER)
            .resource_limit(LIMIT)
            .gas_payment(GAS, 1)
            .expected_gas_version(runner.gas_object(GAS).unwrap().version)
            .contract_dependency(ids["group_callee"])
            .arguments(encode_prelink_call_arguments(
                "group_caller",
                "invoke",
                &9u32.to_le_bytes(),
            ))
            .encode()
            .unwrap();
        runner.submit_transaction(&bytes).unwrap();
        let receipt = runner.run_next().unwrap();
        assert_eq!(
            receipt.status,
            ReceiptStatus::Committed,
            "multimember transaction {transaction}: {receipt:#?}; VM errors: {:?}",
            probe.lock().unwrap().execution_errors,
        );
    }
    let locked = probe.lock().unwrap();
    assert_eq!(locked.cleanups, 2);
    assert_equal_execution(&locked.executions[0], &locked.executions[1]);
    let template = &locked.domain_leases[0][0].2;
    assert_eq!(template.members.len(), 3);
    assert_eq!(template.load_member_set, vec![0, 1]);
    assert_eq!(template.member_images.len(), 2);
    assert!(!template.links.is_empty());
    assert!(Arc::ptr_eq(template, &locked.domain_leases[1][0].2));
    serde_json::json!({"member_count": 3, "load_member_set": template.load_member_set,
        "sessions_cleaned": locked.cleanups, "executions": format!("{:?}", locked.executions),
        "vm_events": format!("{:?}", locked.observer.vm_events())})
}

fn cross_case(case: &str, standalone_first: bool) {
    use riscv32_vm::core::test_support::TxPlaneObservationKind as Kind;
    use txplane_chain::abi::OwnerIdentity;
    let (mut runner, probe) = new_runner_with_observers(1);
    let bpa = required_file("TXPLANE_T10_CROSS_BPA");
    let verified = txplane_chain::bpa::read_verified_package(&bpa).unwrap();
    let ids = txplane_chain::bpa_artifact_ids(&verified, CONTRACT).unwrap();
    let worker = ids["worker_probe"];
    deploy_with_objects(&mut runner, bpa, [7u32.to_le_bytes().to_vec()]);
    let bound_owner = runner.object(1000).unwrap().owner;
    assert_eq!(bound_owner, OwnerIdentity::Contract(CONTRACT));
    if standalone_first {
        let bytes = TransactionBuilder::new(2, worker)
            .caller(CALLER)
            .resource_limit(LIMIT)
            .gas_payment(GAS, 1)
            .expected_gas_version(runner.gas_object(GAS).unwrap().version)
            .arguments(encode_prelink_call_arguments(
                "worker_probe",
                "standalone",
                &9u32.to_le_bytes(),
            ))
            .encode()
            .unwrap();
        runner.submit_transaction(&bytes).unwrap();
        let receipt = runner.run_next().unwrap();
        assert_eq!(
            receipt.status,
            ReceiptStatus::Committed,
            "standalone worker: {receipt:#?}"
        );
        assert_eq!(
            probe.lock().unwrap().executions.last().unwrap().returned,
            9u32.to_le_bytes()
        );
    }
    let tx = if standalone_first { 3 } else { 2 };
    let bytes = TransactionBuilder::new(tx, CONTRACT)
        .caller(CALLER)
        .resource_limit(LIMIT)
        .gas_payment(GAS, 1)
        .expected_gas_version(runner.gas_object(GAS).unwrap().version)
        .contract_dependency(worker)
        .arguments(encode_prelink_call_arguments(
            "root_probe",
            "cross_write",
            &91u32.to_le_bytes(),
        ))
        .encode()
        .unwrap();
    runner.submit_transaction(&bytes).unwrap();
    let receipt = runner.run_next().unwrap();
    assert_eq!(
        receipt.status,
        ReceiptStatus::Committed,
        "cross-view: {receipt:#?}"
    );
    assert_eq!(runner.object(1000).unwrap().data, 91u32.to_le_bytes());
    assert_eq!(runner.object(1000).unwrap().version, 1);
    assert_eq!(runner.object(1000).unwrap().owner, bound_owner);
    let locked = probe.lock().unwrap();
    assert_eq!(
        locked.executions.last().unwrap().returned,
        91u32.to_le_bytes()
    );
    let events = locked.observer.vm_events();
    let contexts: std::collections::BTreeSet<_> = events
        .iter()
        .filter(|e| e.transaction_id == tx && e.kind == Kind::ContextInstalled)
        .filter_map(|e| e.memory_view)
        .collect();
    assert_eq!(
        contexts.len(),
        2,
        "the write must execute in another protection domain"
    );
    let observed = events
        .iter()
        .find(|e| e.transaction_id == tx && e.kind == Kind::EffectObserveCompleted)
        .unwrap();
    let staged = events
        .iter()
        .find(|e| e.transaction_id == tx && e.kind == Kind::EffectStageWrites)
        .unwrap();
    assert_eq!(observed.write_bits, vec![true]);
    assert_eq!(staged.write_bits, observed.write_bits);
    if standalone_first {
        let (_, old_handle, old) = locked.domain_leases[0]
            .iter()
            .find(|d| d.0 == worker)
            .unwrap();
        let (_, new_handle, new) = locked.domain_leases[1]
            .iter()
            .find(|d| d.0 == worker)
            .unwrap();
        assert_ne!(
            old_handle, new_handle,
            "different execution closure must renumber ephemeral handles"
        );
        assert_eq!(old.domain_load_key, new.domain_load_key);
        assert!(
            Arc::ptr_eq(old, new),
            "stable member material should hit the real preparation cache"
        );
    }
    drop(locked);
    let group = standalone_first.then(real_multimember_preload);
    evidence(
        case,
        &probe,
        serde_json::json!({"worker_artifact": worker,
        "views": contexts, "cross_view_written": true, "same_watch_in_observe_stage": true,
        "different_handles_same_cached_template": standalone_first, "multimember_preload": group}),
    );
}

#[test]
fn t10_real_write_cross_view() {
    cross_case("write_cross_view", false);
}
#[test]
fn t10_real_isolation_new_handles() {
    cross_case("isolation_new_handles", true);
}

fn reuse_case(case: &str, level: u8) {
    use riscv32_vm::core::test_support::TxPlaneObservationKind as Kind;
    let (mut runner, probe) =
        new_runner_options_with_observer(1, false, "TXPLANE_T10_OBSERVE_NO_WRITE_MODULE");
    probe.lock().unwrap().reuse_level = Some(level);
    deploy_with_objects(
        &mut runner,
        required_file("TXPLANE_T10_OBJECT_BPA"),
        [7u32.to_le_bytes().to_vec()],
    );
    let cost_digest = hex_digest(
        &runner
            .object(BootstrapIds::STANDALONE.cost_schedule)
            .unwrap()
            .data,
    );
    let mut builds = Vec::new();
    for id in [2, 3] {
        runner
            .evict_prepared_materials(level < 3, level < 2)
            .unwrap();
        let receipt = invoke(&mut runner, id, "cache_probe", "object_work", 0);
        assert_eq!(
            receipt.status,
            ReceiptStatus::Committed,
            "level={level}: {receipt:#?}"
        );
        builds.push(runner.preparation_build_counts());
        assert_eq!(runner.object(1000).unwrap().version, 0);
    }
    let locked = probe.lock().unwrap();
    let first = locked.executions[0].clone();
    let second = locked.executions[1].clone();
    assert_equal_execution(&first, &second);
    assert_eq!(
        locked.engine_counts,
        if level == 0 { (2, 0) } else { (1, 1) }
    );
    assert_eq!(
        builds[1].0 > builds[0].0,
        level < 3,
        "actual object page cache ablation"
    );
    assert_eq!(
        builds[1].1 > builds[0].1,
        level < 2,
        "actual domain template cache ablation"
    );
    assert_eq!(
        locked.module_link_counts[1] > locked.module_link_counts[0],
        level < 2
    );
    assert_eq!(
        locked.image_page_counts[1].0 > locked.image_page_counts[0].0,
        level < 2
    );
    let vm = locked.observer.vm_events();
    assert_eq!(
        vm.iter()
            .filter(|e| e.kind == Kind::InitialStagingPrepared)
            .count(),
        if level >= 4 { 2 } else { 0 }
    );
    if level >= 4 {
        let prepared = vm
            .iter()
            .find(|e| e.transaction_id == 3 && e.kind == Kind::InitialStagingPrepared)
            .unwrap();
        let restored_from_store = vm.iter().any(|e| {
            e.transaction_id == 3
                && e.kind == Kind::BackingRestored
                && e.sequence < prepared.sequence
        });
        assert_eq!(
            restored_from_store,
            level == 5,
            "full reuse must claim the preceding transaction's real backing store lease"
        );
    }
    let copy_events: Vec<_> = vm
        .iter()
        .filter(|e| e.kind == Kind::ObjectMaterializationCopied)
        .collect();
    assert_eq!(
        copy_events.len(),
        2,
        "one real private clone per writable object per transaction"
    );
    let object_copies = builds[1].0
        + locked.private_object_materializations.0
        + copy_events.iter().map(|e| e.copy_operations).sum::<u64>();
    let copied_bytes = builds[1].0 * 4096
        + locked.private_object_materializations.1
        + copy_events.iter().map(|e| e.copied_bytes).sum::<u64>()
        + locked.image_page_counts[1].2;
    let counters = serde_json::json!({"engine_builds": locked.engine_counts.0,
        "module_links": locked.module_link_counts[1], "domain_builds": builds[1].1,
        "object_copies": object_copies, "copied_bytes": copied_bytes,
        "kernel_module_page_builds": locked.image_page_counts[1].0,
        "private_kernel_page_copies": locked.image_page_counts[1].1});
    drop(locked);
    evidence(
        case,
        &probe,
        serde_json::json!({"reuse_level": level,
        "object_and_domain_cache_builds": builds,
        "counter_scope": "canonical object pages, private object buffers, VM object clones and Kernel/module page materialization; excludes validation scratch buffers and slot reset bytes",
        "all_modes_execute_same_object_workload": true}),
    );
    let path = std::env::var("TXPLANE_T10_EVIDENCE").unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    value["counters"] = counters;
    let execution = |result: &ExecutionResult| {
        serde_json::json!({
            "suite_id": SUITE_ID, "kernel_sha256": hex_digest(&required_file("TXPLANE_T10_KERNEL")),
            "cost_digest": cost_digest, "result": hex(&result.returned),
            "error": format!("{:?}/{:?}", result.status, result.failure),
            "effects": format!("{:?}", result.object_materials),
            "events": format!("{:?}/{:?}", result.events, result.event_materials),
            "gas": result.resource_usage.gas_consumed,
            "native_instructions": result.resource_usage.native_instructions,
        })
    };
    value["cold"] = execution(&first);
    value["warm"] = execution(&second);
    fs::write(path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
}
#[test]
fn t10_real_reuse_cold() {
    reuse_case("reuse_cold", 0);
}
#[test]
fn t10_real_reuse_engine_only() {
    reuse_case("reuse_engine_only", 1);
}
#[test]
fn t10_real_reuse_image_domain() {
    reuse_case("reuse_image_domain", 2);
}
#[test]
fn t10_real_reuse_object_cache() {
    reuse_case("reuse_object_cache", 3);
}
#[test]
fn t10_real_reuse_preload() {
    reuse_case("reuse_preload", 4);
}
#[test]
fn t10_real_reuse_full() {
    reuse_case("reuse_full", 5);
}
