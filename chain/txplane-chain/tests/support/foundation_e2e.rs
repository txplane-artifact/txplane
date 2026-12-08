//! Test-only support for the T1-T5 real foundation acceptance target.
//!
//! This module deliberately provides no synthetic kernel, hand-built effect set, or
//! fixture VM. It observes public package/VM lifecycle boundaries and submits real
//! deploy/invoke transactions, but it cannot make a missing production capability pass.

#[path = "foundation_e2e/call_args_copy_probe.rs"]
mod call_args_copy_probe;

#[path = "foundation_e2e/opt008_lifecycle.rs"]
mod opt008_lifecycle;

#[allow(dead_code)]
pub fn run_opt008_lifecycle_faults() {
    opt008_lifecycle::run();
}

#[allow(dead_code)]
pub fn run_opt008_return_faults() {
    opt008_lifecycle::return_faults();
}

/// Explicit diagnostic target only; normal foundation acceptance is unchanged.
#[allow(dead_code)]
pub fn run_call_args_copy_attribution() {
    call_args_copy_probe::run();
}

#[allow(dead_code)]
pub fn run_call_args_copy_oog_boundaries() {
    call_args_copy_probe::run_oog_boundaries();
}

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fmt, fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};

use chain_vm_mock::NeverRuns;
use riscv32_vm::core::{
    ADDRESS_SPACE_PROFILE_V1, DeploymentPolicyV1, MEMORY_PAGE_SIZE, MemoryBackendConfig,
    ResourceRequestV1, VMState,
    elf_loader::{ElfFile, ElfParser},
    publish_kernel_image,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use txplane_abi::suite::stable_v1::artifact::{
    ArtifactObjectHeaderV1, validate_kernel_release_artifact,
};
use txplane_abi::suite::stable_v1::artifact::{MEMBER_IMAGE_MAGIC, validate_member_image_hash};
use txplane_abi::suite::stable_v1::core::SLOT_ID_ROOT;
use txplane_abi::suite::stable_v1::hcall::{
    HCALL_CONTEXT, HCALL_EFFECT_ABORT, HCALL_EFFECT_STAGE, HCALL_MEMORY_BATCH,
    HCALL_STATE_IMPORT_TX,
};
use txplane_abi::suite::stable_v1::kcall::{
    KCALL_CALL, KCALL_EVENT, KCALL_OBJECT_CREATE, KCALL_OBJECT_DELETE, KCALL_OBJECT_LOOKUP,
    KCALL_OBJECT_TRANSFER, KCALL_PANIC, KCALL_RETURN, LOOKUP_BY_BOUND_STATE_KEY,
    LOOKUP_BY_OBJECT_ID,
};
use txplane_abi::suite::stable_v1::layout::KERNEL_IMAGE_LAYOUT_V1;
use txplane_chain::{
    ErrorCode, RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{
        AccessMode, ArgumentLayout, ArtifactFormat, ContractManifest,
        DEFAULT_MAX_EFFECT_MATERIAL_BYTES, DEFAULT_MAX_TX_INPUT_BYTES, EffectAuthority, EntryAbi,
        EntryLoader, ExecutionPackage, ExecutionProfile, ExecutionTarget, FailureKind, FeeTerms,
        LedgerObject, NativeUnit, ObjectRights, ObjectTransferPolicy, ObjectType, OwnerIdentity,
        OwnerKind, PolicySetEntry, ReceiptStatus, TraceLevel, TransactionReceipt, VmKind,
    },
    bpa,
    chain::ledger::{GasObject, LedgerSnapshot},
    deployment_verify::{
        parse_profile_policy, policy_for_profile, verify_deployment as chain_verify_deployment,
    },
    sdk::{TransactionBuilder, encode_dynamic_entry_arguments},
    runtime_bootstrap::{BootstrapIds, install_kernel_domain},
    vm::{
        DiagnosticExecutionMode, HostBackend, TxPlaneFaultPoint, TxPlaneObservationKind,
        TxPlaneRv32HostObservationKind, TxPlaneRv32ObservedEvent, TxPlaneRv32Observer,
        TxPlaneTestController, VmFactory, VmInstance,
    },
};

fn canonical_member_image(
    module: &bpa::VerifiedBpaModule,
    elf: &ElfFile,
) -> Result<riscv32_vm::core::DomainArtifact, riscv32_vm::core::DeployError> {
    use riscv32_vm::core::member_image::{MemberExports, verify_member_deployment};
    use txplane_abi::suite::stable_v1::artifact::MemberExternalEntryV1;
    let entries = module
        .entry_offsets
        .iter()
        .map(
            |(&entry_id, &external_entry_offset)| MemberExternalEntryV1 {
                entry_id,
                external_entry_offset,
            },
        )
        .collect::<Vec<_>>();
    verify_member_deployment(
        elf,
        ResourceRequestV1 {
            heap_size: Some(module.contract_manifest.heap_size),
            stack_size: Some(module.contract_manifest.stack_size),
        },
        &VM_DEPLOYMENT_POLICY,
        ADDRESS_SPACE_PROFILE_V1.slot_span,
        &MemberExports {
            runtime_data_offset: module.runtime_data_offset,
            import_count: module.contract_manifest.group_imports.len() as u32,
            external_entries: &entries,
            group_exports: &module.group_exports,
        },
    )
}

const CONTRACT_ID: u64 = 0xF001;
const KERNEL_ID: u64 = 0xF002;
const PROFILE_ID: u64 = 0xF003;
const GAS_ID: u64 = 0xF004;
const BOUND_STATE_ID: u64 = 0xF005;
const ARG_OBJECT_ID: u64 = 0xF006;
const BOUND_STATE_KEY: u32 = 1;
const OBJECT_TYPE_ID: u32 = 0xF007;
const LINEAR_TRANSFER_POLICY_ID: u32 = 3;
const FEE_TERMS_ID: u32 = 0xF008;
const SUITE4_BOOTSTRAP_IDS: BootstrapIds = BootstrapIds {
    kernel_artifact: KERNEL_ID,
    config_root: 0xF009,
    cost_schedule: 0xF00A,
    resource_limits: 0xF00B,
    object_type_directory: 0xF00C,
};
const CALLER: u64 = 0xA11CE;
const RESOURCE_LIMIT: u64 = 5_000_000;
const GAS_BALANCE: u64 = 100_000_000;
const BOUND_STATE_V0: &[u8] = b"foundation-bound-state-v0";
const ARG_STATE_V0: &[u8] = b"foundation-state-v0";
const ARG_STATE_V1: &[u8] = b"foundation-state-v1";
const CREATED_STATE_V1: &[u8] = b"foundation-created-v1";
const FOUNDATION_EVENT_TYPE: u32 = 1;
const FOUNDATION_EVENT_TOPICS: &[u8] = b"foundation-v1";
const VM_DEPLOYMENT_POLICY: DeploymentPolicyV1 = DeploymentPolicyV1 {
    heap_default: 0x0001_0000,
    heap_max: 0x0010_0000,
    stack_default: 0x0001_0000,
    stack_min: 0x0000_1000,
    stack_max: 0x0010_0000,
};
const MANIFEST_ENV: &str = "TXPLANE_FOUNDATION_ARTIFACT_MANIFEST";
const STRICT_SOURCE_ENV: &str = "TXPLANE_STRICT_SOURCE";
const ACCEPTANCE_PACKAGE: &str = "txplane_foundation_acceptance";
const ROOT_MEMBER: &str = "root_a";
const WORKER_MEMBER: &str = "worker_b";

const ROOT_ENTRIES: &[&str] = &[
    "root_service_round_trip",
    "call_worker_ro",
    "call_worker_rw",
    "callback_read",
    "object_lifecycle",
    "object_lifecycle_delete",
    "write_owned",
];
const WORKER_ENTRIES: &[&str] = &[
    "borrow_ro",
    "borrow_rw",
    "receive_lookup_delete",
    "panic_after_round_trip",
    "cross_slot_jalr_after_round_trip",
    "privileged_hcall_after_round_trip",
    "receive_linear_delete",
];

fn suite4_kernel_payload(release: &[u8]) -> Result<&[u8], String> {
    validate_kernel_release_artifact(release)
        .map_err(|error| format!("invalid Suite4 kernel release: {error:?}"))?;
    let header = ArtifactObjectHeaderV1::from_le_bytes(release)
        .ok_or_else(|| "Suite4 kernel release header is missing".to_owned())?;
    let payload_end = header
        .payload_offset
        .checked_add(header.payload_length)
        .ok_or_else(|| "Suite4 kernel payload range wraps".to_owned())?;
    release
        .get(header.payload_offset as usize..payload_end as usize)
        .ok_or_else(|| "Suite4 kernel payload is missing".to_owned())
}
const WORKER_LINEAR_TRANSFER_ENTRIES: [u32; 2] = [2, 6];

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactManifestV1 {
    schema: u32,
    source_commit: String,
    source_dirty: bool,
    fallback_count: u32,
    build: BuildRecord,
    profile: FrozenProfileRecord,
    kernel: FileRecord,
    contract_package: ContractPackageRecord,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildRecord {
    kernel_status: String,
    contract_status: String,
    kernel_toolchain: String,
    kernel_target: String,
    kernel_profile: String,
    kernel_features: String,
    kernel_command: FileRecord,
    kernel_log: FileRecord,
    errors: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenProfileRecord {
    vm_kind: String,
    vm_abi_version: u16,
    effect_authority: String,
    address_space_version: u32,
    user_arena_base: u32,
    slot_span: u32,
    object_arena_base: u32,
    kernel_base: u32,
    kcall_ids: Vec<u32>,
    hcall_ids: Vec<u32>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractPackageRecord {
    name: String,
    bpa: FileRecord,
    policy: FileRecord,
    members: Vec<MemberRecord>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberRecord {
    name: String,
    elf: FileRecord,
    abi: FileRecord,
    layout: FileRecord,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRecord {
    path: String,
    sha256: String,
}

/// Files and frozen configuration consumed by every acceptance row.
#[derive(Clone, Debug)]
pub struct FoundationArtifacts {
    manifest_path: PathBuf,
    manifest: ArtifactManifestV1,
}

impl FoundationArtifacts {
    /// Load the script-generated manifest without silently resolving a fallback path.
    pub fn from_manifest(path: impl AsRef<Path>) -> Result<Self, AcceptanceFailure> {
        let path = path.as_ref().to_path_buf();
        let bytes = fs::read(&path).map_err(|error| {
            AcceptanceFailure::new(
                "artifact-manifest-open",
                "a generated manifest naming this run's exact kernel/BPA/ABI/layout bytes",
                format!("cannot read {}: {error}", path.display()),
                "[Test infrastructure]",
                Vec::new(),
            )
        })?;
        let manifest = serde_json::from_slice(&bytes).map_err(|error| {
            AcceptanceFailure::new(
                "artifact-manifest-decode",
                "artifact manifest schema 1",
                format!("{} is not valid schema-1 JSON: {error}", path.display()),
                "[Test infrastructure]",
                Vec::new(),
            )
        })?;
        Ok(Self {
            manifest_path: path,
            manifest,
        })
    }

    pub fn from_environment() -> Result<Self, AcceptanceFailure> {
        let path = env::var_os(MANIFEST_ENV).ok_or_else(|| {
            AcceptanceFailure::new(
                "artifact-manifest-env",
                format!("{MANIFEST_ENV}=<manifest generated by the foundation script>"),
                format!("{MANIFEST_ENV} is not set"),
                "[Test infrastructure]",
                Vec::new(),
            )
        })?;
        Self::from_manifest(PathBuf::from(path))
    }

    /// GATE-01: validate exact bytes with the production chain/VM verifiers and kernel
    /// publisher. All checks run so one linker defect cannot hide verifier drift.
    pub fn assert_artifacts_match_frozen_profile(&self) -> Result<(), AcceptanceFailure> {
        let mut errors = self.common_integrity_errors();
        errors.extend(self.profile_errors());
        errors.extend(self.kernel_errors());
        errors.extend(self.contract_verifier_errors());
        if errors.is_empty() {
            return Ok(());
        }
        Err(AcceptanceFailure::from_errors(
            "GATE-01/artifact-verification",
            "current-source FC00 W^X kernel and verifier-approved PIC members whose hashes match one frozen profile",
            "[VM][Chain/Toolchain][Kernel]",
            errors,
        ))
    }

    fn assert_runtime_integrity(&self) -> Result<(), AcceptanceFailure> {
        let errors = self.common_integrity_errors();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(AcceptanceFailure::from_errors(
                "artifact-integrity",
                "all required artifacts were built in this run and match recorded SHA-256 values",
                "[Test infrastructure][Chain/Toolchain]",
                errors,
            ))
        }
    }

    /// GATE-02 passes raw BPA bytes into the real deploy transaction. It never unpacks
    /// the image in test code and never calls `register_contract_manifest`.
    pub fn assert_bpa_metadata_drives_chain_deployment(&self) -> Result<(), AcceptanceFailure> {
        let kernel = self.read_checked(&self.manifest.kernel, "kernel ELF")?;
        let bpa_bytes = self.read_checked(&self.manifest.contract_package.bpa, "contract BPA")?;
        let parsed = bpa::read_modules(&bpa_bytes).map_err(|error| {
            AcceptanceFailure::new(
                "GATE-02/bpa-container",
                "the production BPA reader accepts the exact multi-member package",
                format!("bpa::read_modules returned {error}"),
                "[Chain/Toolchain]",
                vec![self.artifact_evidence()],
            )
        })?;
        let parsed_names: Vec<&str> = parsed.iter().map(|module| module.name.as_str()).collect();
        if parsed_names != [ROOT_MEMBER, WORKER_MEMBER] {
            return Err(AcceptanceFailure::new(
                "GATE-02/bpa-container",
                "a two-member BPA ordered exactly as root_a, worker_b",
                format!("production reader returned {parsed_names:?}"),
                "[Chain/Toolchain]",
                vec![self.artifact_evidence()],
            ));
        }

        let mut runner = metadata_gate_runner(kernel)?;
        let placeholder = metadata_placeholder_abi();
        let deploy = TransactionBuilder::deploy(
            1,
            CONTRACT_ID,
            ArtifactFormat::RiscvElf32Le,
            bpa_bytes.clone(),
            placeholder.clone(),
        )
        .caller(CALLER)
        .resource_limit(RESOURCE_LIMIT)
        .encode()
        .map_err(|error| AcceptanceFailure::chain("GATE-02/deploy-encode", error))?;
        runner
            .submit_transaction(&deploy)
            .map_err(|error| AcceptanceFailure::chain("GATE-02/deploy-submit", error))?;
        let receipt = runner.run_next().ok_or_else(|| {
            AcceptanceFailure::new(
                "GATE-02/deploy-run",
                "one deployment receipt",
                "the runner produced no receipt",
                "[Chain]",
                vec![self.artifact_evidence()],
            )
        })?;
        if receipt.status != ReceiptStatus::Committed {
            return Err(AcceptanceFailure::new(
                "GATE-02/deploy-transaction",
                "TransactionBuilder -> TransactionRunner consumes raw BPA and atomically publishes code plus metadata-derived manifests",
                receipt_diagnostic(&receipt),
                "[Chain/Toolchain]",
                vec![
                    self.artifact_evidence(),
                    "no unpack/register-manifest fallback was used".to_owned(),
                ],
            ));
        }

        let stored = runner.contract_manifest(CONTRACT_ID).ok_or_else(|| {
            AcceptanceFailure::new(
                "GATE-02/manifest-publication",
                "the committed deployment publishes a BPA-derived manifest",
                "receipt committed but runner.contract_manifest returned None",
                "[Chain]",
                vec![receipt_diagnostic(&receipt)],
            )
        })?;
        if stored.entry_abi == placeholder {
            return Err(AcceptanceFailure::new(
                "GATE-02/manifest-authority",
                "Entry ABI/layout/object sites/policies come from BPA metadata",
                "the chain persisted the deliberately non-authoritative placeholder EntryAbi required by the current transaction wire",
                "[Chain/Toolchain][ABI]",
                vec![format!("stored manifest={stored:?}")],
            ));
        }
        let mut metadata_errors = Vec::new();
        if !matches!(stored.entry_abi.loader, EntryLoader::PrelinkDynamic { .. }) {
            metadata_errors.push("root entry loader is not BPA-derived PrelinkDynamic".to_owned());
        }
        if stored.dependencies.len() != 1 {
            metadata_errors.push(format!(
                "root manifest dependencies={:?}, expected one worker member",
                stored.dependencies
            ));
        }
        if stored.bound_state_slots.is_empty()
            || !stored
                .bound_objects
                .iter()
                .any(|binding| binding.object_id == BOUND_STATE_ID)
        {
            metadata_errors.push(
                "root manifest did not derive its bound-state slot/object from BPA metadata"
                    .to_owned(),
            );
        }
        if !stored.creatable_object_types.contains(&0x8000_0000) {
            metadata_errors.push(format!(
                "root manifest does not admit acceptance object type {OBJECT_TYPE_ID}"
            ));
        }
        if stored.prelink_entry_signatures.len() < ROOT_ENTRIES.len() {
            metadata_errors.push(format!(
                "root manifest has {} prelink signatures, expected at least {}",
                stored.prelink_entry_signatures.len(),
                ROOT_ENTRIES.len()
            ));
        }
        if !metadata_errors.is_empty() {
            return Err(AcceptanceFailure::from_errors(
                "GATE-02/metadata-fields",
                "BPA metadata determines entry loader, dependency, bound state, object policy and resource/signature declarations",
                "[Chain/Toolchain][ABI]",
                metadata_errors,
            ));
        }

        let before_tamper = runner.snapshot();
        let tampered_id = CONTRACT_ID + 0x100;
        let tampered = tamper_first_bpa_abi(&bpa_bytes).map_err(|error| {
            AcceptanceFailure::new(
                "GATE-02/tamper-prepare",
                "the test can flip one ABI byte without altering the embedded ELF",
                error,
                "[Test infrastructure][Chain/Toolchain]",
                vec![self.artifact_evidence()],
            )
        })?;
        let tampered_deploy = TransactionBuilder::deploy(
            2,
            tampered_id,
            ArtifactFormat::RiscvElf32Le,
            tampered,
            placeholder,
        )
        .caller(CALLER)
        .resource_limit(RESOURCE_LIMIT)
        .encode()
        .map_err(|error| AcceptanceFailure::chain("GATE-02/tamper-encode", error))?;
        runner
            .submit_transaction(&tampered_deploy)
            .map_err(|error| AcceptanceFailure::chain("GATE-02/tamper-submit", error))?;
        let tampered_receipt = runner.run_next().ok_or_else(|| {
            AcceptanceFailure::new(
                "GATE-02/tamper-run",
                "one rejection receipt for tampered BPA metadata",
                "the runner produced no tamper receipt",
                "[Chain]",
                vec![self.artifact_evidence()],
            )
        })?;
        let mut tamper_errors = Vec::new();
        if matches!(tampered_receipt.status, ReceiptStatus::Committed) {
            tamper_errors.push("ABI-tampered BPA deployment committed".to_owned());
        }
        if runner.snapshot() != before_tamper {
            tamper_errors.push("ABI-tampered deployment changed the ledger snapshot".to_owned());
        }
        if runner.contract_manifest(tampered_id).is_some() {
            tamper_errors.push(format!(
                "ABI-tampered deployment occupied artifact/manifest id {tampered_id}"
            ));
        }
        if !tamper_errors.is_empty() {
            return Err(AcceptanceFailure::from_errors(
                "GATE-02/tampered-bpa",
                "ABI/layout/hash tampering is rejected atomically and leaves the identifier free",
                "[Chain/Toolchain][ABI]",
                tamper_errors,
            ));
        }
        Ok(())
    }

    fn common_integrity_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.manifest.schema != 1 {
            errors.push(format!("manifest schema {} != 1", self.manifest.schema));
        }
        if self.manifest.source_commit.trim().is_empty() {
            errors.push("source_commit is empty".to_owned());
        }
        // Release acceptance is strict by default. Patch-based integration
        // validation can explicitly retain `source_dirty=true` as provenance
        // while exercising the real product paths.
        let strict_source = env::var(STRICT_SOURCE_ENV).map_or(true, |value| value != "0");
        if self.manifest.source_dirty && strict_source {
            errors.push(
                "source tree was dirty when artifacts were built; commit identity is not sufficient"
                    .to_owned(),
            );
        }
        if self.manifest.fallback_count != 0 {
            errors.push(format!(
                "fallback_count={} (strict acceptance requires 0)",
                self.manifest.fallback_count
            ));
        }
        for (actual, expected, label) in [
            (
                self.manifest.build.kernel_toolchain.as_str(),
                "nightly-2025-11-25",
                "Kernel toolchain",
            ),
            (
                self.manifest.build.kernel_target.as_str(),
                "riscv32im-unknown-none-elf",
                "Kernel target",
            ),
            (
                self.manifest.build.kernel_profile.as_str(),
                "release-lto",
                "Kernel profile",
            ),
        ] {
            if actual != expected {
                errors.push(format!("{label} {actual:?} != {expected:?}"));
            }
        }
        if !self
            .manifest
            .build
            .kernel_features
            .split(',')
            .any(|feature| feature == "stable-v1")
        {
            errors.push(format!(
                "Kernel features {:?} do not select stable-v1",
                self.manifest.build.kernel_features
            ));
        }
        if self
            .manifest
            .build
            .kernel_features
            .split(',')
            .any(|feature| feature == "kernel-release-v2")
        {
            errors.push(format!(
                "Foundation Kernel features {:?} unexpectedly select release V2",
                self.manifest.build.kernel_features
            ));
        }
        errors.extend(self.contract_shape_errors());
        for (name, status) in [
            ("kernel build", self.manifest.build.kernel_status.as_str()),
            (
                "contract build",
                self.manifest.build.contract_status.as_str(),
            ),
        ] {
            if status != "PASS" {
                errors.push(format!("{name} status={status}"));
            }
        }
        errors.extend(
            self.manifest
                .build
                .errors
                .iter()
                .map(|error| format!("build: {error}")),
        );

        for (label, record) in self.all_records() {
            if let Err(error) = self.read_checked(record, label) {
                errors.push(error.compact());
            }
        }

        if let Ok(bpa_bytes) =
            self.read_checked(&self.manifest.contract_package.bpa, "contract BPA")
        {
            match read_embedded_bpa_v1(&bpa_bytes) {
                Ok(modules) => {
                    let names: Vec<&str> =
                        modules.iter().map(|module| module.name.as_str()).collect();
                    if names != [ROOT_MEMBER, WORKER_MEMBER] {
                        errors.push(format!(
                            "strict BPA reader returned member order {names:?}, expected [{ROOT_MEMBER}, {WORKER_MEMBER}]"
                        ));
                    }
                    let by_name: BTreeMap<&str, &EmbeddedBpaMember> = modules
                        .iter()
                        .map(|module| (module.name.as_str(), module))
                        .collect();
                    for member in &self.manifest.contract_package.members {
                        match (
                            by_name.get(member.name.as_str()),
                            self.read_checked(&member.abi, "member ABI"),
                            self.read_checked(&member.elf, "member ELF"),
                        ) {
                            (Some(in_bpa), Ok(abi), Ok(elf)) => {
                                if in_bpa.abi != abi {
                                    errors.push(format!(
                                        "BPA member {} ABI differs from its separately hashed package.abi",
                                        member.name
                                    ));
                                }
                                if in_bpa.elf != elf {
                                    errors.push(format!(
                                        "BPA member {} ELF differs from its separately hashed ELF",
                                        member.name
                                    ));
                                }
                                if in_bpa.layout_len == 0 {
                                    errors.push(format!(
                                        "BPA member {} has an empty encoded layout",
                                        member.name
                                    ));
                                }
                            }
                            (None, _, _) => errors
                                .push(format!("BPA is missing manifest member {}", member.name)),
                            (_, Err(error), _) | (_, _, Err(error)) => errors.push(error.compact()),
                        }
                    }
                }
                Err(error) => errors.push(format!("strict BPA v1 verification: {error}")),
            }
            if let Err(error) = bpa::read_modules(&bpa_bytes) {
                errors.push(format!("production bpa::read_modules disagrees: {error}"));
            }
        }
        errors
    }

    fn contract_shape_errors(&self) -> Vec<String> {
        let package = &self.manifest.contract_package;
        let mut errors = Vec::new();
        if package.name != ACCEPTANCE_PACKAGE {
            errors.push(format!(
                "contract package {} != required {} (unrelated demo packages cannot drive the fixed scenarios)",
                package.name, ACCEPTANCE_PACKAGE
            ));
        }

        let actual_names: Vec<&str> = package
            .members
            .iter()
            .map(|member| member.name.as_str())
            .collect();
        let expected_names = vec![ROOT_MEMBER, WORKER_MEMBER];
        if actual_names != expected_names {
            errors.push(format!(
                "acceptance BPA member order is {actual_names:?}, expected exactly {expected_names:?}"
            ));
        }

        for (member_name, expected_entries) in
            [(ROOT_MEMBER, ROOT_ENTRIES), (WORKER_MEMBER, WORKER_ENTRIES)]
        {
            let Some(member) = package
                .members
                .iter()
                .find(|member| member.name == member_name)
            else {
                continue;
            };
            let abi = match self.read_checked(&member.abi, "member ABI") {
                Ok(bytes) => bytes,
                Err(error) => {
                    errors.push(error.compact());
                    continue;
                }
            };
            match abi_public_entries(&abi) {
                Ok(entries) => {
                    let expected: BTreeSet<String> = expected_entries
                        .iter()
                        .map(|entry| (*entry).to_owned())
                        .collect();
                    if entries != expected {
                        errors.push(format!(
                            "member {member_name} public entry set is {entries:?}, expected exactly {expected:?}"
                        ));
                    }
                }
                Err(error) => errors.push(format!(
                    "member {member_name} package.abi cannot be audited: {error}"
                )),
            }
        }
        errors
    }

    fn profile_errors(&self) -> Vec<String> {
        let record = &self.manifest.profile;
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let mut errors = Vec::new();
        for (field, actual, expected) in [
            (
                "address_space_version",
                record.address_space_version,
                profile.version,
            ),
            (
                "user_arena_base",
                record.user_arena_base,
                profile.user_arena_base,
            ),
            ("slot_span", record.slot_span, profile.slot_span),
            (
                "object_arena_base",
                record.object_arena_base,
                profile.object_arena_base,
            ),
            ("kernel_base", record.kernel_base, profile.kernel_base),
        ] {
            if actual != expected {
                errors.push(format!(
                    "profile {field}=0x{actual:08X}, ABI expects 0x{expected:08X}"
                ));
            }
        }
        if record.vm_kind != "TxPlaneRv32" {
            errors.push(format!("profile vm_kind={} != TxPlaneRv32", record.vm_kind));
        }
        if record.vm_abi_version != 1 {
            errors.push(format!(
                "profile vm_abi_version={} != 1",
                record.vm_abi_version
            ));
        }
        if record.effect_authority != "TxPlaneGuestSealed" {
            errors.push(format!(
                "profile effect_authority={} != TxPlaneGuestSealed",
                record.effect_authority
            ));
        }
        let actual_kcalls: BTreeSet<u32> = record.kcall_ids.iter().copied().collect();
        let expected_kcalls: BTreeSet<u32> = formal_kcalls().into_iter().collect();
        if actual_kcalls != expected_kcalls {
            errors.push(format!(
                "KCALL catalog mismatch: actual={actual_kcalls:?}, expected={expected_kcalls:?}"
            ));
        }
        let actual_hcalls: BTreeSet<u32> = record.hcall_ids.iter().copied().collect();
        let expected_hcalls: BTreeSet<u32> = formal_hcalls().into_iter().collect();
        if actual_hcalls != expected_hcalls {
            errors.push(format!(
                "HCALL catalog mismatch: actual={actual_hcalls:?}, expected={expected_hcalls:?}"
            ));
        }
        if !txplane_abi::suite::stable_v1::entry_abi::is_layout_object_policy(3) {
            errors.push(
                "txplane_abi does not admit frozen LinearTransfer policy id 3 while the compiled kernel ABI does"
                    .to_owned(),
            );
        }
        errors
    }

    fn kernel_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let bytes = match self.read_checked(&self.manifest.kernel, "kernel ELF") {
            Ok(bytes) => bytes,
            Err(error) => return vec![error.compact()],
        };
        let elf = match ElfParser::parse_data(&bytes) {
            Ok(elf) => elf,
            Err(error) => return vec![format!("ElfParser::parse_data(kernel): {error}")],
        };
        if elf.entry_raw() < ADDRESS_SPACE_PROFILE_V1.kernel_base {
            errors.push(format!(
                "kernel entry 0x{:08X} is below kernel_base 0x{:08X}",
                elf.entry_raw(),
                ADDRESS_SPACE_PROFILE_V1.kernel_base
            ));
        }
        match load_segments(&bytes) {
            Ok(segments) => {
                if segments.is_empty() {
                    errors.push("kernel has no PT_LOAD".to_owned());
                }
                let mut has_exec = false;
                let mut has_write = false;
                for segment in segments {
                    let end = u64::from(segment.vaddr) + u64::from(segment.memsz);
                    if segment.vaddr < ADDRESS_SPACE_PROFILE_V1.kernel_base || end > (1_u64 << 32) {
                        errors.push(format!(
                            "kernel PT_LOAD outside [0x{:08X},2^32): vaddr=0x{:08X} memsz=0x{:X}",
                            ADDRESS_SPACE_PROFILE_V1.kernel_base, segment.vaddr, segment.memsz
                        ));
                    }
                    let writable = segment.flags & 0x2 != 0;
                    let executable = segment.flags & 0x1 != 0;
                    has_exec |= executable;
                    has_write |= writable;
                    if writable && executable {
                        errors.push(format!(
                            "kernel PT_LOAD violates W^X: vaddr=0x{:08X} flags=0x{:X}",
                            segment.vaddr, segment.flags
                        ));
                    }
                }
                if !has_exec || !has_write {
                    errors.push(format!(
                        "kernel needs separate executable/writable LOADs; has_exec={has_exec}, has_write={has_write}"
                    ));
                }
            }
            Err(error) => errors.push(format!("kernel program-header parse: {error}")),
        }

        let address_space = usize::try_from(1_u64 << 32).expect("64-bit acceptance host");
        let mut state = VMState::new(address_space);
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: u32::try_from(address_space / MEMORY_PAGE_SIZE as usize)
                .expect("RV32 page count"),
            alloc_base_page: ADDRESS_SPACE_PROFILE_V1.user_arena_base / MEMORY_PAGE_SIZE,
            alloc_limit_page: ADDRESS_SPACE_PROFILE_V1.kernel_base / MEMORY_PAGE_SIZE,
            user_arena_base: ADDRESS_SPACE_PROFILE_V1.user_arena_base,
            slot_span: ADDRESS_SPACE_PROFILE_V1.slot_span,
            max_slots: ADDRESS_SPACE_PROFILE_V1.max_slots(),
        });
        if let Err(error) = publish_kernel_image(
            &mut state,
            &ADDRESS_SPACE_PROFILE_V1,
            &KERNEL_IMAGE_LAYOUT_V1,
            &elf,
        ) {
            errors.push(format!(
                "publish_kernel_image rejected exact kernel bytes: {error:?}"
            ));
        }
        errors
    }

    fn contract_verifier_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let bytes = match self.read_checked(&self.manifest.contract_package.bpa, "contract BPA") {
            Ok(bytes) => bytes,
            Err(error) => return vec![error.compact()],
        };
        let modules = match bpa::read_verified_package(&bytes).map(|package| package.modules) {
            Ok(modules) => modules,
            Err(error) => return vec![format!("bpa::read_modules: {error}")],
        };
        let policy_bytes =
            match self.read_checked(&self.manifest.contract_package.policy, "deployment policy") {
                Ok(bytes) => bytes,
                Err(error) => return vec![error.compact()],
            };
        let policy_source = match std::str::from_utf8(&policy_bytes) {
            Ok(source) => source,
            Err(error) => return vec![format!("deployment policy is not UTF-8: {error}")],
        };
        let chain_policy = match parse_profile_policy(policy_source) {
            Ok(policy) => policy,
            Err(error) => {
                return vec![format!(
                    "chain parse_profile_policy rejected the manifest-pinned policy: {error}"
                )];
            }
        };
        let runtime_policy =
            policy_for_profile(VmKind::TxPlaneRv32).expect("TxPlaneRv32 has a deployment policy");
        for module in modules {
            let source_hash = sha256_bytes(&module.elf);
            match chain_verify_deployment(&module.elf, &chain_policy) {
                Ok(summary) => {
                    if !summary.elf_hash.eq_ignore_ascii_case(&source_hash) {
                        errors.push(format!(
                            "chain verifier hash for {} is {}, expected {}",
                            module.name, summary.elf_hash, source_hash
                        ));
                    }
                    match chain_verify_deployment(&module.elf, &runtime_policy) {
                        Ok(runtime_summary)
                            if runtime_summary.policy_hash == summary.policy_hash => {}
                        Ok(runtime_summary) => errors.push(format!(
                            "{} is verified against manifest policy {}, but execute_deploy uses built-in policy {}",
                            module.name, summary.policy_hash, runtime_summary.policy_hash
                        )),
                        Err(error) => errors.push(format!(
                            "execute_deploy built-in policy rejects {} although the manifest policy accepted it: {error}",
                            module.name
                        )),
                    }
                }
                Err(error) => errors.push(format!(
                    "chain verify_deployment rejected {}: {error}",
                    module.name
                )),
            }
            match ElfParser::parse_data(&module.elf) {
                Ok(elf) => {
                    let verify = || canonical_member_image(&module, &elf);
                    match (verify(), verify()) {
                        (Ok(first), Ok(second)) => {
                            if first.bytes != second.bytes || first.header != second.header {
                                errors.push(format!(
                                    "VM DomainImage generation for {} is not deterministic",
                                    module.name
                                ));
                            }
                            if hex(&first.header.source_hash) != source_hash {
                                errors.push(format!(
                                    "VM DomainImage source hash for {} differs from BPA bytes",
                                    module.name
                                ));
                            }
                            if let Err(error) = validate_member_image_hash(&first.bytes) {
                                errors.push(format!(
                                    "txplane_abi rejected VM DomainImage for {}: {error:?}",
                                    module.name
                                ));
                            }
                        }
                        (Err(error), _) | (_, Err(error)) => errors.push(format!(
                            "VM domain_image::verify_deployment rejected {}: {error:?}",
                            module.name
                        )),
                    }
                }
                Err(error) => {
                    errors.push(format!("ElfParser::parse_data({}): {error}", module.name))
                }
            }
        }
        errors
    }

    /// Reproduce the deployment-time canonical images from the exact BPA member bytes.
    /// Package assertions compare these bytes, not merely the DomainImage magic, so a
    /// different but structurally valid image cannot satisfy the provenance gate.
    fn expected_domain_images(&self) -> Result<BTreeMap<String, Vec<u8>>, AcceptanceFailure> {
        let bpa = self.read_checked(&self.manifest.contract_package.bpa, "contract BPA")?;
        let modules = bpa::read_verified_package(&bpa)
            .map(|package| package.modules)
            .map_err(|error| {
                AcceptanceFailure::new(
                    "expected-domain-images/bpa",
                    "the production BPA reader exposes the two manifest-pinned members",
                    error.to_string(),
                    "[Chain/Toolchain]",
                    vec![self.artifact_evidence()],
                )
            })?;
        let mut images = BTreeMap::new();
        for mut module in modules {
            // The deployment changes only declared read-only TypeID cells.
            // Reconstruct that exact change independently of the deployed image.
            if module.name == ROOT_MEMBER {
                bind_expected_type_cell(&mut module.elf, OBJECT_TYPE_ID, 0x8000_0000);
            }
            let elf = ElfParser::parse_data(&module.elf).map_err(|error| {
                AcceptanceFailure::new(
                    "expected-domain-images/elf",
                    format!("{} is the verifier-approved PIC member", module.name),
                    error.to_string(),
                    "[VM][Chain/Toolchain]",
                    vec![self.artifact_evidence()],
                )
            })?;
            let image = canonical_member_image(&module, &elf).map_err(|error| {
                AcceptanceFailure::new(
                    "expected-domain-images/verify",
                    format!("{} normalizes to one canonical TXMI", module.name),
                    format!("{error:?}"),
                    "[VM][Chain/Toolchain]",
                    vec![self.artifact_evidence()],
                )
            })?;
            if images.insert(module.name, image.bytes.to_vec()).is_some() {
                return Err(AcceptanceFailure::new(
                    "expected-domain-images/member-name",
                    "BPA member names are unique",
                    "duplicate member name",
                    "[Chain/Toolchain]",
                    vec![self.artifact_evidence()],
                ));
            }
        }
        Ok(images)
    }

    fn all_records(&self) -> Vec<(&'static str, &FileRecord)> {
        let mut records = vec![
            ("kernel ELF", &self.manifest.kernel),
            ("kernel build command", &self.manifest.build.kernel_command),
            ("kernel build log", &self.manifest.build.kernel_log),
            ("contract BPA", &self.manifest.contract_package.bpa),
            ("deployment policy", &self.manifest.contract_package.policy),
        ];
        for member in &self.manifest.contract_package.members {
            records.push(("member ELF", &member.elf));
            records.push(("member ABI", &member.abi));
            records.push(("member layout", &member.layout));
        }
        records
    }

    fn resolve(&self, record: &FileRecord) -> PathBuf {
        let path = PathBuf::from(&record.path);
        if path.is_absolute() {
            path
        } else {
            self.manifest_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(path)
        }
    }

    fn read_checked(&self, record: &FileRecord, label: &str) -> Result<Vec<u8>, AcceptanceFailure> {
        let path = self.resolve(record);
        let bytes = fs::read(&path).map_err(|error| {
            AcceptanceFailure::new(
                "artifact-read",
                format!("{label} exists at the exact manifest path"),
                format!("cannot read {}: {error}", path.display()),
                "[Test infrastructure][Chain/Toolchain]",
                vec![self.artifact_evidence()],
            )
        })?;
        let actual = sha256_bytes(&bytes);
        if record.sha256.is_empty() || !actual.eq_ignore_ascii_case(&record.sha256) {
            return Err(AcceptanceFailure::new(
                "artifact-digest",
                format!("{label} SHA-256 equals the generated manifest"),
                format!(
                    "{}: recorded={}, actual={actual}",
                    path.display(),
                    if record.sha256.is_empty() {
                        "<empty>"
                    } else {
                        &record.sha256
                    }
                ),
                "[Test infrastructure][Chain/Toolchain]",
                vec![self.artifact_evidence()],
            ));
        }
        Ok(bytes)
    }

    fn artifact_evidence(&self) -> String {
        format!(
            "manifest={} commit={} package={} fallback_count={}",
            self.manifest_path.display(),
            self.manifest.source_commit,
            self.manifest.contract_package.name,
            self.manifest.fallback_count
        )
    }
}

#[derive(Clone, Copy, Debug)]
struct LoadSegment {
    vaddr: u32,
    memsz: u32,
    flags: u32,
}

fn load_segments(bytes: &[u8]) -> Result<Vec<LoadSegment>, String> {
    if bytes.len() < 52 || &bytes[..4] != b"\x7fELF" || bytes[4] != 1 || bytes[5] != 1 {
        return Err("expected ELF32 little-endian header".to_owned());
    }
    let phoff = usize::try_from(le_u32(bytes, 28)?).map_err(|error| error.to_string())?;
    let phentsize = usize::from(le_u16(bytes, 42)?);
    let phnum = usize::from(le_u16(bytes, 44)?);
    if phentsize < 32 {
        return Err(format!("program header size {phentsize} < 32"));
    }
    let mut segments = Vec::new();
    for index in 0..phnum {
        let at = phoff
            .checked_add(index.saturating_mul(phentsize))
            .ok_or_else(|| "program header offset overflow".to_owned())?;
        let end = at
            .checked_add(32)
            .ok_or_else(|| "program header end overflow".to_owned())?;
        if end > bytes.len() {
            return Err(format!("program header {index} is truncated"));
        }
        if le_u32(bytes, at)? == 1 {
            segments.push(LoadSegment {
                vaddr: le_u32(bytes, at + 8)?,
                memsz: le_u32(bytes, at + 20)?,
                flags: le_u32(bytes, at + 24)?,
            });
        }
    }
    Ok(segments)
}

fn le_u16(bytes: &[u8], at: usize) -> Result<u16, String> {
    let value = bytes
        .get(at..at.saturating_add(2))
        .ok_or_else(|| format!("u16 at {at} is out of bounds"))?;
    Ok(u16::from_le_bytes([value[0], value[1]]))
}

fn le_u32(bytes: &[u8], at: usize) -> Result<u32, String> {
    let value = bytes
        .get(at..at.saturating_add(4))
        .ok_or_else(|| format!("u32 at {at} is out of bounds"))?;
    Ok(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

fn tamper_first_bpa_abi(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() < 40 || bytes.get(..4) != Some(b"BPA\0") {
        return Err("input is not a BPA v1/v2 bundle".to_owned());
    }
    let directory = usize::try_from(le_u32(bytes, 32)?).map_err(|error| error.to_string())?;
    let name_len = usize::try_from(le_u32(bytes, directory.saturating_add(4))?)
        .map_err(|error| error.to_string())?;
    let blob_offset_field = directory
        .checked_add(8)
        .and_then(|offset| offset.checked_add(name_len))
        .ok_or_else(|| "BPA directory offset overflow".to_owned())?;
    let blob =
        usize::try_from(le_u32(bytes, blob_offset_field)?).map_err(|error| error.to_string())?;
    let abi_len = usize::try_from(le_u32(bytes, blob.saturating_add(8))?)
        .map_err(|error| error.to_string())?;
    if abi_len == 0 {
        return Err("first BPA member has an empty ABI payload".to_owned());
    }
    let abi_at = blob
        .checked_add(20)
        .ok_or_else(|| "BPA ABI offset overflow".to_owned())?;
    let byte = bytes
        .get(abi_at)
        .ok_or_else(|| "first BPA ABI payload is truncated".to_owned())?;
    let mut tampered = bytes.to_vec();
    tampered[abi_at] = *byte ^ 0x01;
    Ok(tampered)
}

#[derive(Debug)]
struct EmbeddedBpaMember {
    name: String,
    abi: Vec<u8>,
    layout_len: usize,
    elf: Vec<u8>,
}

fn read_embedded_bpa_v1(bytes: &[u8]) -> Result<Vec<EmbeddedBpaMember>, String> {
    if bytes.len() < 40 || bytes.get(..4) != Some(b"BPA\0") {
        return Err("input is not a BPA bundle".to_owned());
    }
    let version = le_u32(bytes, 4)?;
    if version != 1 {
        return Err(format!(
            "strict acceptance currently requires BPA v1; production chain metadata reader cannot consume v{version} shared assets"
        ));
    }
    if le_u32(bytes, 8)? != 40 {
        return Err("BPA header_size is not 40".to_owned());
    }
    let module_count = usize::try_from(le_u32(bytes, 20)?).map_err(|error| error.to_string())?;
    let mut directory = usize::try_from(le_u32(bytes, 32)?).map_err(|error| error.to_string())?;
    let mut entries = Vec::with_capacity(module_count);
    for _ in 0..module_count {
        let unit_index = le_u32(bytes, directory)?;
        let name_len = usize::try_from(le_u32(bytes, directory.saturating_add(4))?)
            .map_err(|error| error.to_string())?;
        let name_at = directory
            .checked_add(8)
            .ok_or_else(|| "BPA directory name offset overflow".to_owned())?;
        let name_end = name_at
            .checked_add(name_len)
            .ok_or_else(|| "BPA directory name end overflow".to_owned())?;
        let name = std::str::from_utf8(
            bytes
                .get(name_at..name_end)
                .ok_or_else(|| "BPA directory name is truncated".to_owned())?,
        )
        .map_err(|error| format!("BPA member name is not UTF-8: {error}"))?
        .to_owned();
        let blob_at =
            usize::try_from(le_u32(bytes, name_end)?).map_err(|error| error.to_string())?;
        let blob_len = usize::try_from(le_u32(bytes, name_end.saturating_add(4))?)
            .map_err(|error| error.to_string())?;
        let expected_hash = bytes
            .get(name_end.saturating_add(8)..name_end.saturating_add(40))
            .ok_or_else(|| "BPA directory hash is truncated".to_owned())?;
        directory = name_end
            .checked_add(40)
            .ok_or_else(|| "BPA directory cursor overflow".to_owned())?;

        let blob_end = blob_at
            .checked_add(blob_len)
            .ok_or_else(|| "BPA member blob end overflow".to_owned())?;
        let blob = bytes
            .get(blob_at..blob_end)
            .ok_or_else(|| format!("BPA member {name} blob is truncated"))?;
        if le_u32(blob, 0)? != unit_index {
            return Err(format!("BPA member {name} unit_index mismatch"));
        }
        if blob.get(4) != Some(&1) || blob.get(5) != Some(&1) {
            return Err(format!(
                "BPA member {name} has unsupported ABI/layout encoding"
            ));
        }
        if le_u16(blob, 6)? != 0 {
            return Err(format!("BPA member {name} unexpectedly uses shared assets"));
        }
        let abi_len = usize::try_from(le_u32(blob, 8)?).map_err(|error| error.to_string())?;
        let layout_len = usize::try_from(le_u32(blob, 12)?).map_err(|error| error.to_string())?;
        let elf_len = usize::try_from(le_u32(blob, 16)?).map_err(|error| error.to_string())?;
        let abi_at = 20usize;
        let layout_at = abi_at
            .checked_add(abi_len)
            .ok_or_else(|| "BPA ABI end overflow".to_owned())?;
        let elf_at = layout_at
            .checked_add(layout_len)
            .ok_or_else(|| "BPA layout end overflow".to_owned())?;
        let payload_end = elf_at
            .checked_add(elf_len)
            .ok_or_else(|| "BPA ELF end overflow".to_owned())?;
        if payload_end != blob.len() {
            return Err(format!(
                "BPA member {name} payload lengths do not consume its exact blob"
            ));
        }
        let abi = blob[abi_at..layout_at].to_vec();
        let layout = &blob[layout_at..elf_at];
        let elf = blob[elf_at..payload_end].to_vec();
        if abi.is_empty() || layout.is_empty() || elf.is_empty() {
            return Err(format!(
                "BPA member {name} contains an empty required payload"
            ));
        }
        let mut hasher = Sha256::new();
        hasher.update([1, 1]);
        hasher.update(
            u32::try_from(abi_len)
                .map_err(|error| error.to_string())?
                .to_le_bytes(),
        );
        hasher.update(
            u32::try_from(layout_len)
                .map_err(|error| error.to_string())?
                .to_le_bytes(),
        );
        hasher.update(
            u32::try_from(elf_len)
                .map_err(|error| error.to_string())?
                .to_le_bytes(),
        );
        hasher.update(&abi);
        hasher.update(layout);
        hasher.update(&elf);
        if hasher.finalize().as_slice() != expected_hash {
            return Err(format!("BPA member {name} content hash mismatch"));
        }
        entries.push(EmbeddedBpaMember {
            name,
            abi,
            layout_len,
            elf,
        });
    }
    Ok(entries)
}

fn abi_public_entries(bytes: &[u8]) -> Result<BTreeSet<String>, String> {
    let modules: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|error| format!("invalid JSON ABI: {error}"))?;
    let modules = modules
        .as_array()
        .ok_or_else(|| "ABI root is not a module array".to_owned())?;
    if modules.len() != 1 {
        return Err(format!(
            "a BPA member must contain exactly one logical module, found {}",
            modules.len()
        ));
    }
    let mut entries = BTreeSet::new();
    for module in modules {
        let identifiers = module
            .get("identifiers")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| "ABI module has no identifiers array".to_owned())?;
        let handles = module
            .get("function_handles")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| "ABI module has no function_handles array".to_owned())?;
        let definitions = module
            .get("function_defs")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| "ABI module has no function_defs array".to_owned())?;
        for definition in definitions {
            let is_public_entry = definition
                .get("visibility")
                .and_then(|value| value.as_str())
                == Some("Public")
                && definition
                    .get("is_entry")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true);
            if !is_public_entry {
                continue;
            }
            let handle_index = definition
                .get("function")
                .and_then(serde_json::Value::as_u64)
                .and_then(|value| usize::try_from(value).ok())
                .ok_or_else(|| "public entry has an invalid function handle index".to_owned())?;
            let name_index = handles
                .get(handle_index)
                .and_then(|handle| handle.get("name"))
                .and_then(serde_json::Value::as_u64)
                .and_then(|value| usize::try_from(value).ok())
                .ok_or_else(|| "public entry handle has an invalid name index".to_owned())?;
            let name = identifiers
                .get(name_index)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "public entry name is not a valid identifier".to_owned())?;
            if !entries.insert(name.to_owned()) {
                return Err(format!("duplicate public entry {name}"));
            }
        }
    }
    Ok(entries)
}

fn sha256_bytes(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

fn formal_kcalls() -> Vec<u32> {
    vec![
        KCALL_CALL,
        KCALL_RETURN,
        KCALL_PANIC,
        KCALL_EVENT,
        KCALL_OBJECT_CREATE,
        KCALL_OBJECT_DELETE,
        KCALL_OBJECT_TRANSFER,
        KCALL_OBJECT_LOOKUP,
    ]
}

fn formal_hcalls() -> Vec<u32> {
    vec![
        HCALL_CONTEXT,
        HCALL_MEMORY_BATCH,
        HCALL_STATE_IMPORT_TX,
        HCALL_EFFECT_STAGE,
        HCALL_EFFECT_ABORT,
    ]
}

fn metadata_placeholder_abi() -> EntryAbi {
    EntryAbi {
        abi_version: 1,
        argument_layout: ArgumentLayout::RawBytes {
            min_len: 0,
            max_len: u32::MAX,
        },
        entry_id: u32::MAX,
        ..EntryAbi::default()
    }
}

fn metadata_gate_runner(
    kernel: Vec<u8>,
) -> Result<TransactionRunner<NeverRuns>, AcceptanceFailure> {
    let mut runner = TransactionRunner::new(
        NeverRuns,
        RunnerConfig {
            max_resource_limit: RESOURCE_LIMIT,
            ..RunnerConfig::default()
        },
    )
    .map_err(|error| AcceptanceFailure::chain("GATE-02/runner-new", error))?;
    runner
        .register_object_type(ObjectType {
            id: OBJECT_TYPE_ID,
            layout_ref: 1,
            max_logical_length: 4096,
            transfer_policy: ObjectTransferPolicy {
                transferable: true,
                allowed_recipient_kinds: vec![OwnerKind::Contract],
                allowed_recipient_object_types: Vec::new(),
                policy_id: Some(LINEAR_TRANSFER_POLICY_ID),
            },
        })
        .map_err(|error| AcceptanceFailure::chain("GATE-02/object-type", error))?;
    let registered_type = runner.register_genesis_type_definition(CONTRACT_ID, OBJECT_TYPE_ID)
        .map_err(|e|AcceptanceFailure::chain("GATE-02/type-registration",e))?;
    runner
        .put_genesis_object(LedgerObject {
            id: BOUND_STATE_ID,
            version: 0,
            owner: OwnerIdentity::Account(CALLER),
            object_type_id: registered_type,
            data: BOUND_STATE_V0.to_vec(),
        })
        .map_err(|error| AcceptanceFailure::chain("GATE-02/bound-state", error))?;
    install_kernel_domain(
        &mut runner,
        &kernel,
        CALLER,
        OBJECT_TYPE_ID,
        SUITE4_BOOTSTRAP_IDS,
    )
    .map_err(|error| AcceptanceFailure::chain("GATE-02/kernel-domain", error))?;
    runner
        .register_profile(frozen_profile(Some(KERNEL_ID)))
        .map_err(|error| AcceptanceFailure::chain("GATE-02/profile-register", error))?;
    runner
        .activate_profile(PROFILE_ID)
        .map_err(|error| AcceptanceFailure::chain("GATE-02/profile-activate", error))?;
    Ok(runner)
}

// Test-only independent ELF32 reference patcher. No production binding helper
// or actual deployed bytes are used to manufacture the expected image.
fn bind_expected_type_cell(bytes: &mut [u8], local: u32, canonical: u32) {
    fn word(bytes: &[u8], at: usize) -> usize {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
    }
    fn half(bytes: &[u8], at: usize) -> usize {
        u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize
    }
    let (sections, stride, count) = (word(bytes, 32), half(bytes, 46), half(bytes, 48));
    let name = format!("__txplane_object_type_{local}");
    let mut cells = Vec::new();
    for i in 0..count {
        let header = sections + i * stride;
        if word(bytes, header + 4) != 11 { continue; } // SHT_DYNSYM
        let strings = sections + word(bytes, header + 24) * stride;
        let strings = word(bytes, strings + 16);
        let symbols = word(bytes, header + 16);
        let size = word(bytes, header + 20);
        let entry = word(bytes, header + 36);
        for symbol in (symbols..symbols + size).step_by(entry) {
            let start = strings + word(bytes, symbol);
            let end = start + bytes[start..].iter().position(|b| *b == 0).unwrap();
            if &bytes[start..end] != name.as_bytes() { continue; }
            assert_eq!(word(bytes, symbol + 8), 4);
            let address = word(bytes, symbol + 4);
            let ph = word(bytes, 28);
            for j in 0..half(bytes, 44) {
                let at = ph + j * half(bytes, 42);
                let base = word(bytes, at + 8);
                if word(bytes, at) != 1 || address < base || address + 4 > base + word(bytes, at + 16) { continue; }
                assert_eq!(word(bytes, at + 24), 4);
                cells.push(word(bytes, at + 4) + address - base);
            }
        }
    }
    assert_eq!(cells.len(), 1, "one exported read-only type cell");
    let cell = cells[0];
    assert_eq!(&bytes[cell..cell + 4], &local.to_le_bytes());
    bytes[cell..cell + 4].copy_from_slice(&canonical.to_le_bytes());
}

fn frozen_profile(kernel_artifact_id: Option<u64>) -> ExecutionProfile {
    ExecutionProfile {
        id: PROFILE_ID,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        kernel_artifact_id,
        service_artifact_ids: Vec::new(),
        security_module_ids: Vec::new(),
        policy_set: [
            txplane_abi::suite::stable_v1::entry_abi::OBJECT_POLICY_READ_ONLY,
            txplane_abi::suite::stable_v1::entry_abi::OBJECT_POLICY_READ_WRITE,
            LINEAR_TRANSFER_POLICY_ID,
        ]
        .into_iter()
        .map(|policy_id| PolicySetEntry {
            policy_id,
            artifact_id: None,
            abi_version: 1,
            entry_offset: 0,
            stack_budget: 0,
            trace_requirement: TraceLevel::Lineage,
        })
        .collect(),
        trace_level: TraceLevel::Lineage,
        kcall_catalog: formal_kcalls()
            .into_iter()
            .map(|id| (id, format!("KCALL_0x{id:08X}")))
            .collect(),
        kcall_bindings: Vec::new(),
        system_hook_bindings: Vec::new(),
        error_catalog: BTreeMap::new(),
        cost_schedule: BTreeMap::from([
            ("instruction".to_owned(), 1),
            ("kcall".to_owned(), 1),
            ("hcall".to_owned(), 1),
        ]),
        max_tx_input_bytes: DEFAULT_MAX_TX_INPUT_BYTES,
        max_effect_material_bytes: DEFAULT_MAX_EFFECT_MATERIAL_BYTES,
    }
}

fn receipt_diagnostic(receipt: &TransactionReceipt) -> String {
    format!(
        "status={:?}, failure={:?}, native_instructions={}, gas={}, changed={:?}, created={:?}, deleted={:?}, events={}, trace={:?}",
        receipt.status,
        receipt.failure,
        receipt.resource_usage.native_instructions,
        receipt.resource_usage.gas_consumed,
        receipt.changed_objects,
        receipt.created_objects,
        receipt.deleted_objects,
        receipt.events.len(),
        receipt.trace
    )
}

/// Structured failure printed by libtest and every machine-readable scenario row.
#[derive(Clone, Debug)]
pub struct AcceptanceFailure {
    pub last_success: String,
    pub expected: String,
    pub actual: String,
    pub attribution: String,
    pub evidence: Vec<String>,
}

impl AcceptanceFailure {
    fn new(
        last_success: impl Into<String>,
        expected: impl Into<String>,
        actual: impl Into<String>,
        attribution: impl Into<String>,
        evidence: Vec<String>,
    ) -> Self {
        Self {
            last_success: last_success.into(),
            expected: expected.into(),
            actual: actual.into(),
            attribution: attribution.into(),
            evidence,
        }
    }

    fn from_errors(
        last_success: impl Into<String>,
        expected: impl Into<String>,
        attribution: impl Into<String>,
        errors: Vec<String>,
    ) -> Self {
        Self::new(
            last_success,
            expected,
            errors.join(" | "),
            attribution,
            errors,
        )
    }

    fn chain(stage: &str, error: txplane_chain::ChainError) -> Self {
        Self::new(
            stage,
            "the real chain operation succeeds for frozen acceptance inputs",
            error.to_string(),
            "[Chain]",
            Vec::new(),
        )
    }

    fn reason_hex(&self) -> String {
        hex(self.compact().as_bytes())
    }

    fn compact(&self) -> String {
        let evidence_summary = if self.evidence.is_empty() {
            "none".to_owned()
        } else {
            self.evidence
                .iter()
                .take(4)
                .map(|item| compact_text(item, 180))
                .collect::<Vec<_>>()
                .join(" || ")
        };
        format!(
            "last_success={} expected={} actual={} attribution={} evidence_summary={}",
            compact_text(&self.last_success, 160),
            compact_text(&self.expected, 320),
            compact_text(&self.actual, 640),
            compact_text(&self.attribution, 160),
            compact_text(&evidence_summary, 760),
        )
    }
}

fn compact_text(value: &str, max_chars: usize) -> String {
    let one_line = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = one_line.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

impl fmt::Display for AcceptanceFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "last_success={}\nexpected={}\nactual={}\nattribution={}",
            self.last_success, self.expected, self.actual, self.attribution
        )?;
        if !self.evidence.is_empty() {
            write!(formatter, "\nevidence:")?;
            for item in &self.evidence {
                write!(formatter, "\n  - {item}")?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
struct ExecutionProbe {
    state: Arc<Mutex<ProbeState>>,
}

#[derive(Clone, Debug, Default)]
struct ProbeState {
    lifecycle: Vec<String>,
    packages: Vec<ExecutionPackage>,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TrustedObservationKind {
    UserKcall,
    MemoryPublished,
    ContextInstalled,
    UserResumed,
    GrantConverged,
    ObjectCreated,
    GrantTransferred,
    ObjectLookupByKey,
    ObjectLookupById,
    WriteEpochOpened,
    ObjectDeleted,
    BackingRestored,
    BackingRetired,
    BackingEvicted,
    ReadonlyCacheHit,
    UserHcallRejected,
    EffectStage,
    EffectAbort,
    PermitConsumed,
    ReclaimFinished,
    DirectReclaim,
}

fn typed_events_for_transaction(
    observer: &TxPlaneRv32Observer,
    transaction_id: u64,
) -> Vec<TxPlaneRv32ObservedEvent> {
    observer
        .ordered_events()
        .into_iter()
        .filter(|event| observed_transaction_id(event) == transaction_id)
        .collect()
}

const fn observed_transaction_id(event: &TxPlaneRv32ObservedEvent) -> u64 {
    match event {
        TxPlaneRv32ObservedEvent::Vm(event) => event.transaction_id,
        TxPlaneRv32ObservedEvent::Host(event) => event.transaction_id,
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ScenarioRuntimeMetric {
    started: bool,
    reached_chain: bool,
    fallback_count: u64,
}

fn runtime_metrics() -> &'static Mutex<BTreeMap<&'static str, ScenarioRuntimeMetric>> {
    static METRICS: OnceLock<Mutex<BTreeMap<&'static str, ScenarioRuntimeMetric>>> =
        OnceLock::new();
    METRICS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn reset_runtime_metric(scenario: FoundationScenario) {
    runtime_metrics()
        .lock()
        .expect("foundation runtime metric lock")
        .insert(scenario.name(), ScenarioRuntimeMetric::default());
}

fn runtime_metric(scenario: FoundationScenario) -> ScenarioRuntimeMetric {
    runtime_metrics()
        .lock()
        .expect("foundation runtime metric lock")
        .get(scenario.name())
        .copied()
        .unwrap_or_default()
}

fn update_runtime_metric(
    scenario: FoundationScenario,
    transaction_id: u64,
    probe: &ExecutionProbe,
    observer: &TxPlaneRv32Observer,
) {
    let events = typed_events_for_transaction(observer, transaction_id);
    let started = events.iter().any(|event| {
        matches!(event, TxPlaneRv32ObservedEvent::Vm(vm) if vm.kind == TxPlaneObservationKind::UserToKernel && vm.call_id.is_some_and(is_foundation_kcall))
    });
    let reached_chain = events.iter().any(|event| {
        matches!(event, TxPlaneRv32ObservedEvent::Host(host) if matches!(host.kind, TxPlaneRv32HostObservationKind::LedgerStage | TxPlaneRv32HostObservationKind::LedgerAbort))
    });
    let token = format!("tx={transaction_id}");
    let factory_attempts = probe
        .snapshot()
        .lifecycle
        .iter()
        .filter(|line| {
            line.starts_with("factory.create.begin")
                && line.split_whitespace().any(|part| part == token)
        })
        .count();
    let interpreter_attempts = events
        .iter()
        .filter(|event| {
            matches!(event, TxPlaneRv32ObservedEvent::Host(host) if host.kind == TxPlaneRv32HostObservationKind::FactoryCreateBegin)
        })
        .count();
    let fallback_count = factory_attempts.saturating_sub(interpreter_attempts) as u64;

    let mut metrics = runtime_metrics()
        .lock()
        .expect("foundation runtime metric lock");
    let metric = metrics.entry(scenario.name()).or_default();
    metric.started |= started;
    metric.reached_chain |= reached_chain;
    metric.fallback_count = metric.fallback_count.saturating_add(fallback_count);
}

fn assert_reclaim_exactly_once(
    events: &[TxPlaneRv32ObservedEvent],
    direct: bool,
    label: &str,
    errors: &mut Vec<String>,
) {
    let count = |kind| {
        events
            .iter()
            .filter(
                |event| matches!(event, TxPlaneRv32ObservedEvent::Host(host) if host.kind == kind),
            )
            .count()
    };
    let ordinary = count(TxPlaneRv32HostObservationKind::LedgerReclaimBegin);
    let direct_count = count(TxPlaneRv32HostObservationKind::LedgerDirectReclaimBegin);
    let finish = count(TxPlaneRv32HostObservationKind::LedgerReclaimFinish);
    let expected = if direct { (0, 1, 1) } else { (1, 0, 1) };
    if (ordinary, direct_count, finish) != expected {
        errors.push(format!(
            "{label} reclaim counts ordinary/direct/finish={ordinary}/{direct_count}/{finish}, expected {}/{}/{}; raw={events:?}",
            expected.0, expected.1, expected.2
        ));
    }
}

fn append_semantic_observations(
    event: &TxPlaneRv32ObservedEvent,
    observed: &mut Vec<TrustedObservationKind>,
    pending_lookup_selector: &mut Option<u32>,
    pending_linear_transfer: &mut bool,
) {
    use TrustedObservationKind as O;
    match event {
        TxPlaneRv32ObservedEvent::Vm(event) => match event.kind {
            TxPlaneObservationKind::EcallEnter => {}
            TxPlaneObservationKind::UserHcallRejected => {
                observed.push(O::UserHcallRejected);
            }
            TxPlaneObservationKind::UserToKernel => {
                if event.call_id.is_some_and(is_foundation_kcall) {
                    observed.push(O::UserKcall);
                }
                if event.call_id == Some(KCALL_OBJECT_LOOKUP) {
                    *pending_lookup_selector = event.request_selector;
                } else if event.call_id == Some(KCALL_CALL) {
                    *pending_linear_transfer = event
                        .request_selector
                        .is_some_and(|entry| WORKER_LINEAR_TRANSFER_ENTRIES.contains(&entry));
                }
            }
            TxPlaneObservationKind::ContextInstalled => {
                observed.push(O::ContextInstalled);
                if event.mode == Some(DiagnosticExecutionMode::User) {
                    // The typed checkpoint is emitted only after view/GPR/PC and the
                    // final mode write have completed. Its USER mode is therefore the
                    // read-only proof of resumption, not a synthesized guest event.
                    observed.push(O::UserResumed);
                    // Object semantics are certified only by a successful
                    // kernel response installed back into USER state. The
                    // earlier UserToKernel event proves only that a request was
                    // presented and must never be treated as completion.
                    if *pending_linear_transfer && event.call_id == Some(0) {
                        // The Kernel commits staged Grants before publishing the
                        // child context. Reaching this trusted boundary proves
                        // the linear-transfer receiver Grant is live before the
                        // child performs its first lookup.
                        observed.push(O::GrantTransferred);
                        *pending_linear_transfer = false;
                    }
                    if event.status == Some(0) {
                        match event.call_id {
                            Some(KCALL_OBJECT_CREATE) => observed.push(O::ObjectCreated),
                            Some(KCALL_OBJECT_TRANSFER) => observed.push(O::GrantTransferred),
                            Some(KCALL_OBJECT_DELETE) => observed.push(O::ObjectDeleted),
                            Some(KCALL_OBJECT_LOOKUP) => match pending_lookup_selector.take() {
                                Some(LOOKUP_BY_BOUND_STATE_KEY) => {
                                    observed.push(O::ObjectLookupByKey);
                                }
                                Some(LOOKUP_BY_OBJECT_ID) => {
                                    observed.push(O::ObjectLookupById);
                                }
                                _ => {}
                            },
                            _ => {}
                        }
                    }
                }
            }
            TxPlaneObservationKind::MemoryPublished => observed.push(O::MemoryPublished),
            TxPlaneObservationKind::BackingRestored => observed.push(O::BackingRestored),
            TxPlaneObservationKind::BackingRetired => observed.push(O::BackingRetired),
            TxPlaneObservationKind::BackingEvicted => observed.push(O::BackingEvicted),
            // T9 lifecycle/fault diagnostics do not map to foundation semantic
            // milestones. In particular, a raw Kernel store is not proof of a
            // completed Grant or object operation. Keep these cases explicit so
            // future observation kinds still require a projection review.
            TxPlaneObservationKind::KernelCheckpoint
            | TxPlaneObservationKind::KernelCfiPageBindingChecked
            | TxPlaneObservationKind::ModuleCfiPageBindingChecked
            | TxPlaneObservationKind::SecurityLoopSelected
            | TxPlaneObservationKind::MemoryViewDestroyed
            | TxPlaneObservationKind::MemoryAccessFault
            | TxPlaneObservationKind::TrustedMemoryAccessFault
            | TxPlaneObservationKind::ObjectLoad
            | TxPlaneObservationKind::ObjectStore
            | TxPlaneObservationKind::KernelMemoryWrite => {}
            // E01's opt-in meter/reset observations are not Foundation
            // milestones and must not stand in for completion of an operation.
            TxPlaneObservationKind::HcallReturned
            | TxPlaneObservationKind::HcallCharge
            | TxPlaneObservationKind::Reclaimed => {}
            TxPlaneObservationKind::StateReadStandIn
            | TxPlaneObservationKind::EffectObserveCompleted
            | TxPlaneObservationKind::EffectStageWrites
            | TxPlaneObservationKind::InitialStagingPrepared
            | TxPlaneObservationKind::InitialStagingClaimed
            | TxPlaneObservationKind::UserOutputBeforeHcall
            | TxPlaneObservationKind::UserOutputAfterHcall
            | TxPlaneObservationKind::EffectObserveBefore
            | TxPlaneObservationKind::EffectObserveAfter
            | TxPlaneObservationKind::ObjectMaterializationCopied
            | TxPlaneObservationKind::ContextValidated
            | TxPlaneObservationKind::MemoryCandidateReady
            | TxPlaneObservationKind::FaultInjected => {}
        },
        TxPlaneRv32ObservedEvent::Host(event) => match event.kind {
            TxPlaneRv32HostObservationKind::ActiveRevisionPrepared
            | TxPlaneRv32HostObservationKind::ProfileSealPrepared => {
                // Stable V1 retains both T10 digests. Runtime identity is
                // checked on every package and by the Kernel marker validator;
                // these additional observations are not T1-T5 milestones.
            }
            TxPlaneRv32HostObservationKind::WriteEpochOpened => {
                observed.push(O::WriteEpochOpened);
            }
            TxPlaneRv32HostObservationKind::GrantTransferred => {
                observed.push(O::GrantTransferred);
            }
            TxPlaneRv32HostObservationKind::GrantConverged => {
                observed.push(O::GrantConverged);
            }
            TxPlaneRv32HostObservationKind::LedgerStage => observed.push(O::EffectStage),
            TxPlaneRv32HostObservationKind::LedgerAbort => observed.push(O::EffectAbort),
            TxPlaneRv32HostObservationKind::LedgerReclaimBegin => observed.push(O::PermitConsumed),
            TxPlaneRv32HostObservationKind::LedgerDirectReclaimBegin => {
                observed.push(O::DirectReclaim);
            }
            TxPlaneRv32HostObservationKind::LedgerReclaimFinish => {
                observed.push(O::ReclaimFinished);
            }
            TxPlaneRv32HostObservationKind::FactoryCreateBegin
            | TxPlaneRv32HostObservationKind::FactoryCreateEnd
            | TxPlaneRv32HostObservationKind::EngineReused
            | TxPlaneRv32HostObservationKind::ReadonlyArtifactCacheHit
            | TxPlaneRv32HostObservationKind::ReadonlyArtifactCacheMiss
            | TxPlaneRv32HostObservationKind::LedgerImport
            | TxPlaneRv32HostObservationKind::LedgerStateRead
            | TxPlaneRv32HostObservationKind::CleanupBegin
            | TxPlaneRv32HostObservationKind::CleanupFinish
            | TxPlaneRv32HostObservationKind::ChainCommitBegin
            | TxPlaneRv32HostObservationKind::ChainCommitFinish
            | TxPlaneRv32HostObservationKind::ChainCommitRejected
            | TxPlaneRv32HostObservationKind::FaultInjected => {}
        },
    }
}

const fn is_foundation_kcall(call_id: u32) -> bool {
    matches!(
        call_id,
        KCALL_CALL
            | KCALL_RETURN
            | KCALL_PANIC
            | KCALL_EVENT
            | KCALL_OBJECT_CREATE
            | KCALL_OBJECT_DELETE
            | KCALL_OBJECT_TRANSFER
            | KCALL_OBJECT_LOOKUP
    )
}

impl ExecutionProbe {
    fn record(&self, event: impl Into<String>) {
        self.state
            .lock()
            .expect("foundation probe lock")
            .lifecycle
            .push(event.into());
    }

    fn package(&self, package: &ExecutionPackage) {
        self.state
            .lock()
            .expect("foundation probe lock")
            .packages
            .push(package.clone());
    }

    fn snapshot(&self) -> ProbeState {
        self.state.lock().expect("foundation probe lock").clone()
    }

    fn clear(&self) {
        *self.state.lock().expect("foundation probe lock") = ProbeState::default();
    }
}

struct ProbedFactory<F> {
    inner: F,
    probe: ExecutionProbe,
}

impl<F> ProbedFactory<F> {
    fn new(inner: F, probe: ExecutionProbe) -> Self {
        Self { inner, probe }
    }
}

impl<F: VmFactory> VmFactory for ProbedFactory<F> {
    fn prepare_candidate(
        &mut self,
        suite_id: u32,
        candidate: chain_vm_api::RuntimeCandidate,
    ) -> Result<(), txplane_chain::ChainError> {
        self.inner.prepare_candidate(suite_id, candidate)
    }

    fn activate_candidate(
        &mut self,
        suite_id: u32,
        candidate: &chain_vm_api::RuntimeCandidate,
    ) -> Result<chain_vm_api::CandidateActivation, txplane_chain::ChainError> {
        self.inner.activate_candidate(suite_id, candidate)
    }

    fn clear_cached_materials(&mut self) {
        self.inner.clear_cached_materials();
    }
    fn cancel_candidate(&mut self) {
        self.inner.cancel_candidate();
    }

    fn create(
        &mut self,
        package: &ExecutionPackage,
    ) -> Result<Box<dyn VmInstance>, txplane_chain::ChainError> {
        self.inner.create(package)
    }

    fn create_preloaded(
        &mut self,
        package: &ExecutionPackage,
        materials: chain_vm_api::PreparedExecutionMaterials,
    ) -> Result<Box<dyn VmInstance>, txplane_chain::ChainError> {
        assert_eq!(
            package.abi_suite_id,
            txplane_abi::suite::stable_v1::SUITE_ID,
            "Foundation may only execute the stable composition"
        );
        self.probe.package(package);
        self.probe.record(format!(
            "factory.create.begin tx={} target={:?}",
            package.transaction_id, package.profile.target.vm_kind
        ));
        match self.inner.create_preloaded(package, materials) {
            Ok(instance) => {
                self.probe.record(format!(
                    "factory.create.end tx={} status=ok",
                    package.transaction_id
                ));
                Ok(Box::new(ProbedInstance {
                    inner: instance,
                    probe: self.probe.clone(),
                    transaction_id: package.transaction_id,
                }))
            }
            Err(error) => {
                self.probe.record(format!(
                    "factory.create.end tx={} status=error error={}",
                    package.transaction_id, error
                ));
                Err(error)
            }
        }
    }
}

struct ProbedInstance {
    inner: Box<dyn VmInstance>,
    probe: ExecutionProbe,
    transaction_id: u64,
}

impl VmInstance for ProbedInstance {
    fn execute(
        &mut self,
        encoded_package: &[u8],
        host: &mut dyn HostBackend,
    ) -> Result<Vec<u8>, txplane_chain::ChainError> {
        self.probe.record(format!(
            "vm.execute.begin tx={} package_bytes={}",
            self.transaction_id,
            encoded_package.len()
        ));
        let outcome = self.inner.execute(encoded_package, host);
        match &outcome {
            Ok(result) => self.probe.record(format!(
                "vm.execute.end tx={} status=ok result_bytes={}",
                self.transaction_id,
                result.len()
            )),
            Err(error) => self.probe.record(format!(
                "vm.execute.end tx={} status=error error={}",
                self.transaction_id, error
            )),
        }
        outcome
    }

    fn cleanup(&mut self) -> Result<(), txplane_chain::ChainError> {
        self.probe
            .record(format!("vm.cleanup.begin tx={}", self.transaction_id));
        let outcome = self.inner.cleanup();
        match &outcome {
            Ok(()) => self.probe.record(format!(
                "vm.cleanup.end tx={} status=ok",
                self.transaction_id
            )),
            Err(error) => self.probe.record(format!(
                "vm.cleanup.end tx={} status=error error={}",
                self.transaction_id, error
            )),
        }
        outcome
    }
}

type RealRunner = TransactionRunner<ProbedFactory<TxPlaneRv32Factory>>;

#[derive(Clone)]
struct InvokeBaseline {
    argument_object: Option<LedgerObject>,
    bound_state: Option<LedgerObject>,
    gas: Option<GasObject>,
    transaction_id: u64,
    resource_limit: u64,
    arguments: Vec<u8>,
}

/// Public-boundary harness. Kernel/profile are genesis configuration; contract code
/// still has to arrive through deployment transactions.
pub struct FoundationE2eHarness {
    artifacts: FoundationArtifacts,
    scenario: FoundationScenario,
    runner: RealRunner,
    probe: ExecutionProbe,
    observer: TxPlaneRv32Observer,
    controller: TxPlaneTestController,
    evidence: Vec<String>,
    receipts: Vec<TransactionReceipt>,
    before_invoke: Option<InvokeBaseline>,
    next_transaction_id: u64,
    evict_retired_backing_before_reuse: bool,
}

impl FoundationE2eHarness {
    pub fn new(
        artifacts: FoundationArtifacts,
        scenario: FoundationScenario,
    ) -> Result<Self, AcceptanceFailure> {
        Self::new_with_residency_policy(artifacts, scenario, false)
    }

    fn new_with_retired_backing_eviction(
        artifacts: FoundationArtifacts,
        scenario: FoundationScenario,
    ) -> Result<Self, AcceptanceFailure> {
        Self::new_with_residency_policy(artifacts, scenario, true)
    }

    fn new_with_residency_policy(
        artifacts: FoundationArtifacts,
        scenario: FoundationScenario,
        evict_retired_backing_before_reuse: bool,
    ) -> Result<Self, AcceptanceFailure> {
        let kernel = artifacts.read_checked(&artifacts.manifest.kernel, "kernel ELF")?;
        let probe = ExecutionProbe::default();
        let observer = TxPlaneRv32Observer::new();
        let controller = TxPlaneTestController::new();
        let mut rv32_factory = TxPlaneRv32Factory::from_environment()
            .expect("selected memory backend")
            .with_observer(observer.clone())
            .with_test_controller(controller.clone());
        if evict_retired_backing_before_reuse {
            rv32_factory = rv32_factory.with_retired_backing_eviction();
        }
        let factory = ProbedFactory::new(rv32_factory, probe.clone());
        let mut runner = TransactionRunner::new(
            factory,
            RunnerConfig {
                max_resource_limit: RESOURCE_LIMIT,
                block_height: 11,
                epoch: 22,
                timestamp: 33,
            },
        )
        .map_err(|error| AcceptanceFailure::chain("harness/runner-new", error))?;
        runner.install_foundation_test_support(observer.clone(), controller.clone());

        runner
            .register_object_type(ObjectType {
                id: OBJECT_TYPE_ID,
                layout_ref: 1,
                max_logical_length: 4096,
                transfer_policy: ObjectTransferPolicy {
                    transferable: true,
                    allowed_recipient_kinds: vec![OwnerKind::Contract],
                    allowed_recipient_object_types: Vec::new(),
                    policy_id: Some(LINEAR_TRANSFER_POLICY_ID),
                },
            })
            .map_err(|error| AcceptanceFailure::chain("harness/object-type", error))?;
        runner
            .register_fee_terms(FeeTerms {
                id: FEE_TERMS_ID,
                gas_price: 1,
                fee_asset: 1,
            })
            .map_err(|error| AcceptanceFailure::chain("harness/fee-terms", error))?;
        runner
            .put_gas_object(GasObject {
                id: GAS_ID,
                version: 0,
                owner: CALLER,
                balance: GAS_BALANCE,
                object_type_id: OBJECT_TYPE_ID,
            })
            .map_err(|error| AcceptanceFailure::chain("harness/gas-object", error))?;
        let registered_type = runner.register_genesis_type_definition(CONTRACT_ID, OBJECT_TYPE_ID)
            .map_err(|e|AcceptanceFailure::chain("harness/type-registration",e))?;
        runner
            .put_genesis_object(LedgerObject {
                id: BOUND_STATE_ID,
                version: 0,
                owner: OwnerIdentity::Account(CALLER),
                object_type_id: registered_type,
                data: BOUND_STATE_V0.to_vec(),
            })
            .map_err(|error| AcceptanceFailure::chain("harness/bound-state-object", error))?;
        runner
            .put_genesis_object(LedgerObject {
                id: ARG_OBJECT_ID,
                version: 0,
                owner: OwnerIdentity::Account(CALLER),
                object_type_id: registered_type,
                data: ARG_STATE_V0.to_vec(),
            })
            .map_err(|error| AcceptanceFailure::chain("harness/argument-object", error))?;
        install_kernel_domain(
            &mut runner,
            &kernel,
            CALLER,
            OBJECT_TYPE_ID,
            SUITE4_BOOTSTRAP_IDS,
        )
        .map_err(|error| AcceptanceFailure::chain("harness/kernel-domain", error))?;
        runner
            .register_profile(frozen_profile(Some(KERNEL_ID)))
            .map_err(|error| AcceptanceFailure::chain("harness/profile-register", error))?;
        runner
            .activate_profile(PROFILE_ID)
            .map_err(|error| AcceptanceFailure::chain("harness/profile-activate", error))?;

        Ok(Self {
            artifacts,
            scenario,
            runner,
            probe,
            observer,
            controller,
            evidence: vec!["harness genesis configuration installed".to_owned()],
            receipts: Vec::new(),
            before_invoke: None,
            next_transaction_id: 2,
            evict_retired_backing_before_reuse,
        })
    }

    /// Publish the raw BPA through the production FIFO. A rejection is a product
    /// failure, not permission for the test to unpack and hand-register it.
    pub fn deploy_via_transactions(&mut self) -> Result<(), AcceptanceFailure> {
        let bpa = self.artifacts.read_checked(
            &self.artifacts.manifest.contract_package.bpa,
            "contract BPA",
        )?;
        let before = self.runner.snapshot();
        let placeholder = metadata_placeholder_abi();
        let bytes = TransactionBuilder::deploy(
            1,
            CONTRACT_ID,
            ArtifactFormat::RiscvElf32Le,
            bpa,
            placeholder.clone(),
        )
        .caller(CALLER)
        .resource_limit(RESOURCE_LIMIT)
        .encode()
        .map_err(|error| AcceptanceFailure::chain("deploy/encode", error))?;
        self.runner
            .submit_transaction(&bytes)
            .map_err(|error| AcceptanceFailure::chain("deploy/submit", error))?;
        let receipt = self.runner.run_next().ok_or_else(|| {
            AcceptanceFailure::new(
                "deploy/run",
                "one deployment receipt",
                "the chain produced no deployment receipt",
                "[Chain]",
                self.evidence(),
            )
        })?;
        self.evidence
            .push(format!("deploy receipt: {}", receipt_diagnostic(&receipt)));
        self.receipts.push(receipt.clone());
        if receipt.status != ReceiptStatus::Committed {
            let unchanged = self.runner.snapshot() == before;
            return Err(AcceptanceFailure::new(
                "chain-deploy-transaction",
                "raw BPA deployment commits through TransactionRunner and derives every member manifest from BPA metadata",
                receipt_diagnostic(&receipt),
                "[Chain/Toolchain][ABI]",
                {
                    let mut evidence = self.evidence();
                    evidence.push(format!(
                        "ledger snapshot unchanged after rejection={unchanged}"
                    ));
                    evidence
                },
            ));
        }
        let stored = self.runner.contract_manifest(CONTRACT_ID).ok_or_else(|| {
            AcceptanceFailure::new(
                "deploy/manifest",
                "committed BPA deployment publishes a contract manifest",
                "contract_manifest returned None",
                "[Chain]",
                self.evidence(),
            )
        })?;
        if stored.entry_abi == placeholder {
            return Err(AcceptanceFailure::new(
                "deploy/manifest-authority",
                "BPA metadata, not a Rust test value, determines EntryAbi",
                "stored EntryAbi equals the non-authoritative placeholder",
                "[Chain/Toolchain][ABI]",
                self.evidence(),
            ));
        }
        self.evidence
            .push(format!("metadata-derived manifest={stored:?}"));
        Ok(())
    }

    pub fn invoke(&mut self, arguments: Vec<u8>) -> Result<TransactionReceipt, AcceptanceFailure> {
        self.invoke_with_limit(arguments, RESOURCE_LIMIT)
    }

    pub fn invoke_with_limit(
        &mut self,
        arguments: Vec<u8>,
        resource_limit: u64,
    ) -> Result<TransactionReceipt, AcceptanceFailure> {
        let manifest = self
            .runner
            .contract_manifest(CONTRACT_ID)
            .cloned()
            .ok_or_else(|| {
                AcceptanceFailure::new(
                    "invoke/manifest",
                    "the deployed entry manifest is available",
                    "contract manifest is missing",
                    "[Chain]",
                    self.evidence(),
                )
            })?;
        let gas_version = self
            .runner
            .gas_object(GAS_ID)
            .map_or(0, |object| object.version);
        let transaction_id = self.next_transaction_id;
        self.next_transaction_id = self.next_transaction_id.saturating_add(1);
        let mut builder = TransactionBuilder::new(transaction_id, CONTRACT_ID)
            .caller(CALLER)
            .arguments(arguments.clone())
            .resource_limit(resource_limit)
            .gas_payment(GAS_ID, FEE_TERMS_ID)
            .expected_gas_version(gas_version);
        for dependency in &manifest.dependencies {
            builder = builder.contract_dependency(*dependency);
        }
        if let Some(access) = self.scenario.object_access() {
            builder = builder.object(ARG_OBJECT_ID, 0, access);
        }
        let bytes = builder
            .encode()
            .map_err(|error| AcceptanceFailure::chain("invoke/encode", error))?;
        self.before_invoke = Some(InvokeBaseline {
            argument_object: self.runner.object(ARG_OBJECT_ID).cloned(),
            bound_state: self.runner.object(BOUND_STATE_ID).cloned(),
            gas: self.runner.gas_object(GAS_ID).cloned(),
            transaction_id,
            resource_limit,
            arguments: arguments.clone(),
        });
        self.runner
            .submit_transaction(&bytes)
            .map_err(|error| AcceptanceFailure::chain("invoke/submit", error))?;
        let receipt = self.runner.run_next().ok_or_else(|| {
            AcceptanceFailure::new(
                "invoke/run",
                "one invocation receipt",
                "the chain produced no invocation receipt",
                "[Chain]",
                self.evidence(),
            )
        })?;
        update_runtime_metric(self.scenario, transaction_id, &self.probe, &self.observer);
        self.evidence
            .push(format!("invoke receipt: {}", receipt_diagnostic(&receipt)));
        self.receipts.push(receipt.clone());
        Ok(receipt)
    }

    #[must_use]
    pub fn ledger_snapshot(&self) -> LedgerSnapshot {
        self.runner.snapshot()
    }

    #[must_use]
    pub fn evidence(&self) -> Vec<String> {
        let mut evidence = self.evidence.clone();
        evidence.extend(self.probe.snapshot().lifecycle);
        evidence.extend(
            self.observer
                .ordered_events()
                .into_iter()
                .map(|event| format!("trusted {event:?}")),
        );
        evidence
    }
}

impl FoundationE2eHarness {
    /// Assert only evidence observable through production/public read-only boundaries.
    /// Missing observer detail remains a failure; a committed receipt is not inferred
    /// to prove USER/KERNEL/view/grant transitions.
    pub fn assert_real_path(&self, receipt: &TransactionReceipt) -> Result<(), AcceptanceFailure> {
        let probe = self.probe.snapshot();
        let mut errors = Vec::new();
        let Some(baseline) = self.before_invoke.as_ref() else {
            return Err(AcceptanceFailure::new(
                "invoke-baseline",
                "the harness captured the public ledger/package baseline before submit",
                "assert_real_path was called without an invoke baseline",
                "[Test infrastructure]",
                self.evidence(),
            ));
        };
        let Some(package) = probe.packages.last() else {
            return Err(AcceptanceFailure::new(
                "chain-invoke-before-vm-create",
                "TxPlaneRv32Factory receives the frozen execution package",
                format!(
                    "no package was recorded; receipt={}",
                    receipt_diagnostic(receipt)
                ),
                "[Chain][VM]",
                self.evidence(),
            ));
        };
        self.assert_package(package, baseline, &mut errors);
        self.assert_lifecycle(&probe, baseline, &mut errors);
        self.assert_trusted_observations(baseline, &mut errors);
        self.assert_receipt_shape(receipt, package, baseline, &mut errors);

        if errors.is_empty() {
            Ok(())
        } else {
            Err(AcceptanceFailure::from_errors(
                "real-invoke-observation",
                self.scenario.expected_path(),
                "[VM][Kernel][Chain][contract-examples]",
                errors,
            ))
        }
    }

    fn assert_package(
        &self,
        package: &ExecutionPackage,
        baseline: &InvokeBaseline,
        errors: &mut Vec<String>,
    ) {
        if package.transaction_id != baseline.transaction_id {
            errors.push(format!(
                "ExecutionPackage transaction_id={} != submitted {}",
                package.transaction_id, baseline.transaction_id
            ));
        }
        if package.profile != frozen_profile(Some(KERNEL_ID)) {
            errors.push("ExecutionPackage did not carry the explicitly frozen profile".to_owned());
        }
        if package.arguments != baseline.arguments {
            errors.push("ExecutionPackage arguments differ from submitted bytes".to_owned());
        }
        if package.resource_limit != baseline.resource_limit {
            errors.push(format!(
                "ExecutionPackage resource_limit={} != submitted {}",
                package.resource_limit, baseline.resource_limit
            ));
        }
        if package.entry_artifact.id != CONTRACT_ID || !package.entry_artifact.has_valid_digest() {
            errors.push("entry artifact id/digest is not the deployed root contract".to_owned());
        }
        let domain_magic = MEMBER_IMAGE_MAGIC.to_le_bytes();
        if !package.entry_artifact.content.starts_with(&domain_magic)
            || validate_member_image_hash(&package.entry_artifact.content).is_err()
        {
            errors.push(
                "ExecutionPackage carries raw/invalid bytes instead of deployment-time TXMI"
                    .to_owned(),
            );
        }
        if package.kernel_artifact.as_ref().map(|artifact| artifact.id) != Some(KERNEL_ID) {
            errors.push("ExecutionPackage does not carry the frozen kernel artifact".to_owned());
        } else if let (Some(kernel), Ok(expected)) = (
            package.kernel_artifact.as_ref(),
            self.artifacts
                .read_checked(&self.artifacts.manifest.kernel, "kernel ELF"),
        ) {
            match suite4_kernel_payload(&kernel.content) {
                Ok(payload) if payload == expected => {}
                Ok(_) => errors.push(
                    "ExecutionPackage kernel payload differs from the build manifest".to_owned(),
                ),
                Err(error) => errors.push(error),
            }
        }
        if package.contract_manifests.len() != 2 || package.contract_imports.len() != 2 {
            errors.push(format!(
                "two BPA members must become two manifest/import records; manifests={} imports={}",
                package.contract_manifests.len(),
                package.contract_imports.len()
            ));
        }
        let domains: BTreeSet<u32> = package
            .contract_imports
            .iter()
            .map(|record| record.domain_id)
            .collect();
        if domains.len() != 2 {
            errors.push(format!(
                "root_a and worker_b must be distinct protection domains, got {domains:?}"
            ));
        }
        let expected_images = match self.artifacts.expected_domain_images() {
            Ok(images) => Some(images),
            Err(error) => {
                errors.push(format!(
                    "cannot derive manifest-pinned DomainImages: {}",
                    error.compact()
                ));
                None
            }
        };
        for (index, manifest) in package.contract_manifests.iter().enumerate() {
            let artifact = if manifest.contract_artifact_id == package.entry_artifact.id {
                Some(&package.entry_artifact)
            } else {
                package
                    .referenced_artifacts
                    .iter()
                    .find(|artifact| artifact.id == manifest.contract_artifact_id)
            };
            match artifact {
                Some(artifact)
                    if artifact.has_valid_digest()
                        && validate_member_image_hash(&artifact.content).is_ok() => {}
                Some(_) => errors.push(format!(
                    "contract {} is not a valid canonical TXMI",
                    manifest.contract_artifact_id
                )),
                None => errors.push(format!(
                    "contract manifest {} has no package artifact",
                    manifest.contract_artifact_id
                )),
            }

            let expected_member = manifest_member_name(manifest)
                .filter(|member| matches!(*member, ROOT_MEMBER | WORKER_MEMBER));
            match (artifact, expected_images.as_ref(), expected_member) {
                (Some(actual), Some(images), Some(member)) => match images.get(member) {
                    Some(expected) if actual.content.as_slice() == expected.as_slice() => {}
                    Some(expected) => errors.push(format!(
                        "package artifact {} for member {member} is not the exact manifest-pinned DomainImage (actual_sha={} expected_sha={})",
                        actual.id,
                        sha256_bytes(&actual.content),
                        sha256_bytes(expected),
                    )),
                    None => errors.push(format!(
                        "manifest-pinned BPA has no expected image for member {member}"
                    )),
                },
                (_, _, None) => errors.push(format!(
                    "contract manifest {index} has invalid/missing BPA member identity; manifest={manifest:?}",
                )),
                _ => {}
            }
        }
        match &package.gas_payment {
            Some(payment) if payment.gas_object_id == GAS_ID => {}
            Some(payment) => errors.push(format!(
                "GasPayment names {}, expected {GAS_ID}",
                payment.gas_object_id
            )),
            None => {
                errors.push("ExecutionPackage is missing its independent GasPayment".to_owned())
            }
        }
        if package
            .object_inputs
            .iter()
            .any(|object| object.id == GAS_ID)
            || package
                .object_imports
                .iter()
                .any(|object| object.ledger_object_id == GAS_ID)
        {
            errors.push("Gas object leaked into ordinary ObjectInputs/ObjectImports".to_owned());
        }

        let root_contract_handle = package
            .contract_manifests
            .iter()
            .position(|manifest| manifest.contract_artifact_id == package.entry_artifact.id)
            .and_then(|index| u32::try_from(index).ok());
        let exact_bound_state = match package.bound_state_access.as_slice() {
            [access] => {
                package
                    .object_imports
                    .get(access.object_import_ref as usize)
                    .is_some_and(|object| object.ledger_object_id == BOUND_STATE_ID)
                    && Some(access.contract_handle) == root_contract_handle
                    && access.bound_state_key == BOUND_STATE_KEY
                    && access.rights == ObjectRights::READ
            }
            _ => false,
        };
        if !exact_bound_state {
            errors.push(format!(
                "BPA-derived BoundStateAccess must be exactly root_a/key={BOUND_STATE_KEY}/READ over object {BOUND_STATE_ID}; accesses={:?} root_handle={root_contract_handle:?}",
                package.bound_state_access
            ));
        }

        let argument_access: Vec<_> = package
            .root_argument_access
            .iter()
            .filter_map(|access| {
                package
                    .object_imports
                    .get(access.object_import_ref as usize)
                    .filter(|object| object.ledger_object_id == ARG_OBJECT_ID)
                    .map(|_| access)
            })
            .collect();
        match self.scenario.object_access() {
            None if !package.root_argument_access.is_empty() => errors.push(format!(
                "scenario without a sender object acquired RootArgumentAccess: {:?}",
                package.root_argument_access
            )),
            Some(mode) => {
                if argument_access.len() != 1 || package.root_argument_access.len() != 1 {
                    errors.push(format!(
                        "sender object must be the only RootArgumentAccess; matching={} total={}",
                        argument_access.len(),
                        package.root_argument_access.len()
                    ));
                } else {
                    let expected = rights_for_access(mode);
                    if argument_access[0].rights != expected
                        || argument_access[0].value_path_id != 0
                    {
                        errors.push(format!(
                            "root argument access (path={}, rights={:?}) != exact (path=0, rights={:?})",
                            argument_access[0].value_path_id, argument_access[0].rights, expected
                        ));
                    }
                }
            }
            None => {}
        }
    }

    fn assert_lifecycle(
        &self,
        probe: &ProbeState,
        baseline: &InvokeBaseline,
        errors: &mut Vec<String>,
    ) {
        let token = format!("tx={}", baseline.transaction_id);
        let events: Vec<&str> = probe
            .lifecycle
            .iter()
            .filter(|event| event.split_whitespace().any(|part| part == token))
            .map(String::as_str)
            .collect();
        let expected_prefixes = [
            "factory.create.begin",
            "factory.create.end",
            "vm.execute.begin",
            "vm.execute.end",
            "vm.cleanup.begin",
            "vm.cleanup.end",
        ];
        if events.len() != expected_prefixes.len()
            || events
                .iter()
                .zip(expected_prefixes)
                .any(|(event, prefix)| !event.starts_with(prefix))
        {
            errors.push(format!(
                "VM lifecycle is not the exact create -> execute -> cleanup sequence: {events:?}"
            ));
            return;
        }
        if !events[1].contains("status=ok") || !events[5].contains("status=ok") {
            errors.push(format!("VM create/cleanup did not succeed: {events:?}"));
        }
        let execute_ok = events[3].contains("status=ok");
        if matches!(
            self.scenario.expected_terminal(),
            ExpectedTerminal::TrustedFault
        ) {
            if execute_ok {
                errors.push(
                    "trusted-fault scenario returned an ordinary successful VM execution"
                        .to_owned(),
                );
            } else if !events[3].contains("HostFault") {
                errors.push(format!(
                    "trusted-fault scenario was not classified as HostFault: {}",
                    events[3]
                ));
            }
        } else if !execute_ok {
            errors.push(format!(
                "VM execute did not return a typed result: {}",
                events[3]
            ));
        }
    }

    fn assert_trusted_observations(&self, baseline: &InvokeBaseline, errors: &mut Vec<String>) {
        let observations = typed_events_for_transaction(&self.observer, baseline.transaction_id);
        if observations
            .windows(2)
            .any(|pair| pair[0].sequence() >= pair[1].sequence())
        {
            errors.push("trusted observer ordinals are not strictly increasing".to_owned());
        }
        let mut observed = Vec::new();
        let mut pending_lookup_selector = None;
        let mut pending_linear_transfer = false;
        for observation in &observations {
            append_semantic_observations(
                observation,
                &mut observed,
                &mut pending_lookup_selector,
                &mut pending_linear_transfer,
            );
        }
        let required = self
            .scenario
            .required_observations(self.evict_retired_backing_before_reuse);
        if !is_ordered_subsequence(required, &observed) {
            errors.push(format!(
                "typed TxPlane observer is incomplete: required ordered {required:?}, derived {observed:?}, raw {observations:?}; receipt trace text is not accepted as a substitute"
            ));
        }
        if self.scenario == FoundationScenario::ReadOnly
            && observed.contains(&TrustedObservationKind::WriteEpochOpened)
        {
            errors.push("ReadOnly unexpectedly opened a WriteEpoch".to_owned());
        }
        let direct = matches!(
            self.scenario.expected_terminal(),
            ExpectedTerminal::TrustedFault | ExpectedTerminal::OutOfGas
        );
        assert_reclaim_exactly_once(
            &observations,
            direct,
            &format!("scenario {}", self.scenario.name()),
            errors,
        );
    }

    fn assert_receipt_shape(
        &self,
        receipt: &TransactionReceipt,
        package: &ExecutionPackage,
        baseline: &InvokeBaseline,
        errors: &mut Vec<String>,
    ) {
        if receipt.transaction_id != baseline.transaction_id {
            errors.push(format!(
                "receipt transaction_id={} != submitted {}",
                receipt.transaction_id, baseline.transaction_id
            ));
        }
        if self.runner.receipt(baseline.transaction_id) != Some(receipt) {
            errors.push("TransactionRunner did not retain the exact returned receipt".to_owned());
        }
        if self.runner.pending_len() != 0 {
            errors.push(format!(
                "pending queue is non-empty after run_next: {}",
                self.runner.pending_len()
            ));
        }
        if receipt.effect_authority != EffectAuthority::TxPlaneGuestSealed {
            errors.push(format!(
                "receipt authority is {:?}, expected TxPlaneGuestSealed",
                receipt.effect_authority
            ));
        }
        if receipt.resource_usage.native_unit != NativeUnit::RiscvInstruction {
            errors.push(format!(
                "native unit is {:?}, expected RiscvInstruction",
                receipt.resource_usage.native_unit
            ));
        }
        if receipt.resource_usage.native_instructions == 0
            && !matches!(
                self.scenario.expected_terminal(),
                ExpectedTerminal::TrustedFault
            )
        {
            errors.push("native_instructions=0: fixture/non-executed path is rejected".to_owned());
        }
        if !matches!(
            self.scenario.expected_terminal(),
            ExpectedTerminal::TrustedFault
        ) {
            if receipt.resource_usage.kcalls == 0 {
                errors.push("kcalls=0: no USER -> kernel operation was observed".to_owned());
            }
            if receipt.resource_usage.hcalls == 0 {
                errors.push(
                    "hcalls=0: no kernel -> VM synchronous/effect operation was observed"
                        .to_owned(),
                );
            }
            if receipt.resource_usage.copied_bytes == 0
                || receipt.resource_usage.peak_memory_bytes == 0
            {
                errors.push(format!(
                    "real VM copy/residency metrics are zero: copied={} peak={}",
                    receipt.resource_usage.copied_bytes, receipt.resource_usage.peak_memory_bytes
                ));
            }
        }
        if receipt.resource_usage.gas_consumed > baseline.resource_limit {
            errors.push(format!(
                "gas_consumed={} exceeds resource_limit={}",
                receipt.resource_usage.gas_consumed, baseline.resource_limit
            ));
        }
        if !matches!(
            self.scenario.expected_terminal(),
            ExpectedTerminal::TrustedFault
        ) && receipt.resource_usage.cross_domain_calls
            != self.scenario.minimum_cross_domain_calls()
        {
            errors.push(format!(
                "cross_domain_calls={} != exact workload count {}",
                receipt.resource_usage.cross_domain_calls,
                self.scenario.minimum_cross_domain_calls()
            ));
        }
        for (label, values) in [
            ("changed", receipt.changed_objects.as_slice()),
            ("created", receipt.created_objects.as_slice()),
            ("deleted", receipt.deleted_objects.as_slice()),
        ] {
            if !strictly_sorted_unique(values) {
                errors.push(format!("{label} object ids are not strictly sorted/unique"));
            }
            if values.contains(&GAS_ID) {
                errors.push(format!("Gas object appears in {label} object effects"));
            }
        }
        if receipt
            .created_objects
            .iter()
            .any(|id| !receipt.changed_objects.contains(id))
            || receipt
                .deleted_objects
                .iter()
                .any(|id| !receipt.changed_objects.contains(id))
        {
            errors.push("created/deleted ids are not subsets of changed ids".to_owned());
        }
        if receipt
            .created_objects
            .iter()
            .any(|id| receipt.deleted_objects.contains(id))
        {
            errors.push("one object is both created and deleted in the net effect".to_owned());
        }

        match self.scenario.expected_terminal() {
            ExpectedTerminal::Committed => {
                if receipt.status != ReceiptStatus::Committed {
                    errors.push(format!(
                        "expected committed receipt, got {}",
                        receipt_diagnostic(receipt)
                    ));
                }
                if receipt.failure.is_some() {
                    errors.push("committed receipt carries failure material".to_owned());
                }
            }
            ExpectedTerminal::GuestFailure => {
                let expected_status = if self.scenario == FoundationScenario::ChildPanic {
                    ReceiptStatus::Rejected(ErrorCode::InvalidEffect)
                } else {
                    ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed)
                };
                if receipt.status != expected_status {
                    errors.push(format!(
                        "guest failure status {:?} != {:?}",
                        receipt.status, expected_status
                    ));
                }
                let expected_kind = if self.scenario == FoundationScenario::ChildPanic {
                    FailureKind::UserPanic
                } else {
                    FailureKind::UserTrap
                };
                match &receipt.failure {
                    Some(failure) => {
                        if failure.kind != expected_kind {
                            errors.push(format!(
                                "failure kind {:?} != {:?}",
                                failure.kind, expected_kind
                            ));
                        }
                        if failure.source_frame_id == u32::MAX
                            || failure.source_contract_handle == u32::MAX
                        {
                            errors.push("guest failure source is a host sentinel".to_owned());
                        }
                        let worker_handle = contract_handle_for_member(package, WORKER_MEMBER);
                        if Some(failure.source_contract_handle) != worker_handle {
                            errors.push(format!(
                                "guest failure source contract {} != worker_b handle {worker_handle:?}",
                                failure.source_contract_handle
                            ));
                        }
                        if failure.error_code == 0 {
                            errors
                                .push("guest failure error_code=0 is not attributable".to_owned());
                        }
                        if self.scenario == FoundationScenario::ChildPanic
                            && failure.message.is_empty()
                        {
                            errors.push("USER panic message was not deep-copied".to_owned());
                        }
                    }
                    None => errors.push(
                        "guest failure receipt has no structured failure material".to_owned(),
                    ),
                }
            }
            ExpectedTerminal::OutOfGas => {
                if receipt.status != ReceiptStatus::Rejected(ErrorCode::ResourceExhausted) {
                    errors.push(format!(
                        "exact OOG expected ResourceExhausted, got {:?}",
                        receipt.status
                    ));
                }
                if receipt.failure.is_some() {
                    errors.push("OOG receipt carries guest failure material".to_owned());
                }
            }
            ExpectedTerminal::TrustedFault => {
                if receipt.status != ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed) {
                    errors.push(format!(
                        "trusted fault expected VmExecutionFailed, got {:?}",
                        receipt.status
                    ));
                }
                if receipt.fee_settlement.is_some() {
                    errors
                        .push("HostFault/HostResourceFailure charged a transaction fee".to_owned());
                }
            }
        }
        self.assert_terminal_trace(receipt, errors);
        self.assert_fee(receipt, baseline, errors);
        self.assert_guest_events(receipt, package, errors);
        self.assert_object_state(receipt, package, baseline, errors);
    }

    fn assert_terminal_trace(&self, receipt: &TransactionReceipt, errors: &mut Vec<String>) {
        let counts = [
            "txplane-rv32:stage",
            "txplane-rv32:abort",
            "txplane-rv32:out-of-gas",
        ]
        .map(|expected| {
            receipt
                .trace
                .iter()
                .filter(|actual| actual.as_str() == expected)
                .count()
        });
        let expected = match self.scenario.expected_terminal() {
            ExpectedTerminal::Committed => [1, 0, 0],
            ExpectedTerminal::GuestFailure => [0, 1, 0],
            ExpectedTerminal::OutOfGas => [0, 0, 1],
            ExpectedTerminal::TrustedFault => [0, 0, 0],
        };
        if counts != expected {
            errors.push(format!(
                "terminal trace stage/abort/oog counts {counts:?} != {expected:?}; trace={:?}",
                receipt.trace
            ));
        }
    }

    fn assert_fee(
        &self,
        receipt: &TransactionReceipt,
        baseline: &InvokeBaseline,
        errors: &mut Vec<String>,
    ) {
        let after = self.runner.gas_object(GAS_ID).cloned();
        if matches!(
            self.scenario.expected_terminal(),
            ExpectedTerminal::TrustedFault
        ) {
            if after != baseline.gas {
                errors.push("trusted fault changed Gas object identity/version/balance".to_owned());
            }
            return;
        }
        let (Some(before), Some(after), Some(fee)) = (
            baseline.gas.as_ref(),
            after.as_ref(),
            receipt.fee_settlement.as_ref(),
        ) else {
            errors.push("committed/guest-failure path has no complete fee evidence".to_owned());
            return;
        };
        if fee.gas_object_id != GAS_ID {
            errors.push(format!(
                "fee names gas object {}, expected {GAS_ID}",
                fee.gas_object_id
            ));
        }
        let expected_gas = if matches!(
            self.scenario.expected_terminal(),
            ExpectedTerminal::OutOfGas
        ) {
            baseline.resource_limit
        } else {
            receipt.resource_usage.gas_consumed
        };
        if fee.gas_used != expected_gas || fee.fee_amount != expected_gas {
            errors.push(format!(
                "fee gas/amount ({},{}) != expected {} at gas_price=1",
                fee.gas_used, fee.fee_amount, expected_gas
            ));
        }
        if matches!(
            self.scenario.expected_terminal(),
            ExpectedTerminal::OutOfGas
        ) && receipt.resource_usage.gas_consumed != baseline.resource_limit
        {
            errors.push(format!(
                "OOG resource gas {} != GasLimit {}",
                receipt.resource_usage.gas_consumed, baseline.resource_limit
            ));
        }
        if after.id != before.id
            || after.owner != before.owner
            || after.object_type_id != before.object_type_id
            || after.version != before.version.saturating_add(1)
            || after.balance != before.balance.saturating_sub(fee.fee_amount)
        {
            errors.push(format!(
                "Gas object delta is not one exact fee charge: before={before:?} after={after:?}"
            ));
        }
    }

    fn assert_guest_events(
        &self,
        receipt: &TransactionReceipt,
        package: &ExecutionPackage,
        errors: &mut Vec<String>,
    ) {
        let expected = self.scenario.expected_guest_events();
        if receipt.events.len() != expected.len() || receipt.event_materials.len() != expected.len()
        {
            errors.push(format!(
                "guest event counts raw={} structured={} expected={}",
                receipt.events.len(),
                receipt.event_materials.len(),
                expected.len()
            ));
            return;
        }
        for (index, expected_payload) in expected.iter().enumerate() {
            let material = &receipt.event_materials[index];
            if receipt.events[index] != expected_payload.as_bytes()
                || material.payload != expected_payload.as_bytes()
                || material.event_type != FOUNDATION_EVENT_TYPE
                || material.topics != FOUNDATION_EVENT_TOPICS
            {
                errors.push(format!(
                    "event {index} is not the exact structured guest marker {expected_payload}: raw={:?} material={material:?}",
                    receipt.events[index]
                ));
            }
        }
        let identities: Vec<_> = receipt
            .event_materials
            .iter()
            .map(|event| (event.source_frame_id, event.emitter_contract_handle))
            .collect();
        if identities.iter().any(|(frame, _)| *frame == u32::MAX) {
            errors.push(format!(
                "structured event lineage contains a sentinel frame: {identities:?}"
            ));
        }
        let root_handle = package
            .contract_manifests
            .iter()
            .position(|manifest| manifest.contract_artifact_id == package.entry_artifact.id)
            .and_then(|index| u32::try_from(index).ok());
        let worker_handle = contract_handle_for_member(package, WORKER_MEMBER);
        let (Some(root), Some(worker)) = (root_handle, worker_handle) else {
            errors.push(format!(
                "cannot map event emitters to root_a/worker_b; manifests={:?} imports={:?}",
                package.contract_manifests, package.contract_imports
            ));
            return;
        };
        if root == worker {
            errors.push(format!(
                "root_a and worker_b resolved to the same contract handle {root}"
            ));
            return;
        }

        let valid_identity_pattern = match (self.scenario, identities.as_slice()) {
            (
                FoundationScenario::RootSuccess
                | FoundationScenario::CrossTransactionScrubAndReadonlyCache,
                [(a0_frame, a0_emitter), (a1_frame, a1_emitter)],
            ) => *a0_emitter == root && *a1_emitter == root && *a0_frame == *a1_frame,
            (
                FoundationScenario::ReadOnly
                | FoundationScenario::ReadWriteNoStore
                | FoundationScenario::ReadWriteOneStore
                | FoundationScenario::CreateTransferLookupUpdate
                | FoundationScenario::TransferImportedDelete
                | FoundationScenario::CommitConflictThenRetry,
                [
                    (a0_frame, a0_emitter),
                    (b0_frame, b0_emitter),
                    (b1_frame, b1_emitter),
                    (a1_frame, a1_emitter),
                ],
            ) => {
                *a0_emitter == root
                    && *a1_emitter == root
                    && *b0_emitter == worker
                    && *b1_emitter == worker
                    && *a0_frame == *a1_frame
                    && *b0_frame == *b1_frame
                    && *a0_frame != *b0_frame
            }
            (
                FoundationScenario::A1B1A2,
                [
                    (a1_0_frame, a1_0_emitter),
                    (b1_0_frame, b1_0_emitter),
                    (a2_0_frame, a2_0_emitter),
                    (a2_1_frame, a2_1_emitter),
                    (b1_1_frame, b1_1_emitter),
                    (a1_1_frame, a1_1_emitter),
                ],
            ) => {
                *a1_0_emitter == root
                    && *a1_1_emitter == root
                    && *a2_0_emitter == root
                    && *a2_1_emitter == root
                    && *b1_0_emitter == worker
                    && *b1_1_emitter == worker
                    && *a1_0_frame == *a1_1_frame
                    && *b1_0_frame == *b1_1_frame
                    && *a2_0_frame == *a2_1_frame
                    && *a1_0_frame != *b1_0_frame
                    && *a1_0_frame != *a2_0_frame
                    && *b1_0_frame != *a2_0_frame
            }
            (
                FoundationScenario::InTransactionResidentVsEvicted,
                [
                    (a0_frame, a0_emitter),
                    (b1_frame, b1_emitter),
                    (a1_frame, a1_emitter),
                    (b2_frame, b2_emitter),
                    (a2_frame, a2_emitter),
                ],
            ) => {
                *a0_emitter == root
                    && *a1_emitter == root
                    && *a2_emitter == root
                    && *b1_emitter == worker
                    && *b2_emitter == worker
                    && *a0_frame == *a1_frame
                    && *a0_frame == *a2_frame
                    && *b1_frame != *b2_frame
                    && *a0_frame != *b1_frame
                    && *a0_frame != *b2_frame
            }
            (_, []) => expected.is_empty(),
            _ => false,
        };
        if !valid_identity_pattern {
            errors.push(format!(
                "structured event Frame/Contract lineage is invalid for {}: identities={identities:?}, root_handle={root}, worker_handle={worker}",
                self.scenario.name()
            ));
        }
    }

    fn assert_object_state(
        &self,
        receipt: &TransactionReceipt,
        package: &ExecutionPackage,
        baseline: &InvokeBaseline,
        errors: &mut Vec<String>,
    ) {
        if self.runner.object(BOUND_STATE_ID).cloned() != baseline.bound_state {
            errors.push("read-only bound-state checkpoint object changed".to_owned());
        }
        let after_argument = self.runner.object(ARG_OBJECT_ID).cloned();
        let no_object_effects = || {
            receipt.changed_objects.is_empty()
                && receipt.created_objects.is_empty()
                && receipt.deleted_objects.is_empty()
        };
        match self.scenario {
            FoundationScenario::RootSuccess
            | FoundationScenario::ReadOnly
            | FoundationScenario::CrossTransactionScrubAndReadonlyCache => {
                if after_argument != baseline.argument_object || !no_object_effects() {
                    errors.push("read-only/root scenario changed ordinary object state".to_owned());
                }
            }
            FoundationScenario::ReadWriteNoStore => {
                // T10 preserves the writable borrow but filters an untouched
                // ordinary UPDATE. Both bytes and version must remain exact.
                if after_argument != baseline.argument_object || !no_object_effects() {
                    errors
                        .push("untouched writable borrow changed object state/version".to_owned());
                }
            }
            FoundationScenario::ReadWriteOneStore | FoundationScenario::A1B1A2 => {
                assert_update(
                    baseline.argument_object.as_ref(),
                    after_argument.as_ref(),
                    ARG_STATE_V1,
                    receipt,
                    errors,
                );
            }
            FoundationScenario::CreateTransferLookupUpdate => {
                if receipt.created_objects.len() != 1
                    || receipt.changed_objects != receipt.created_objects
                    || !receipt.deleted_objects.is_empty()
                {
                    errors.push(format!(
                        "CREATE net effect is not exactly one created/changed object: changed={:?} created={:?} deleted={:?}",
                        receipt.changed_objects, receipt.created_objects, receipt.deleted_objects
                    ));
                } else {
                    let id = receipt.created_objects[0];
                    match self.runner.object(id) {
                        Some(object) => {
                            let imported_contracts: BTreeSet<u64> = package
                                .contract_manifests
                                .iter()
                                .map(|manifest| manifest.contract_artifact_id)
                                .collect();
                            let recipient_ok = matches!(
                                object.owner,
                                OwnerIdentity::Contract(contract)
                                    if contract != CONTRACT_ID && imported_contracts.contains(&contract)
                            );
                            if object.version != 0
                                || object.object_type_id != 0x8000_0000
                                || object.data != CREATED_STATE_V1
                                || !recipient_ok
                            {
                                errors.push(format!(
                                    "created object has wrong final state: {object:?}"
                                ));
                            }
                        }
                        None => errors.push("created object is absent after commit".to_owned()),
                    }
                }
                if after_argument != baseline.argument_object {
                    errors.push("CREATE scenario changed the unrelated sender object".to_owned());
                }
            }
            FoundationScenario::TransferImportedDelete => {
                if receipt.changed_objects != [ARG_OBJECT_ID]
                    || receipt.deleted_objects != [ARG_OBJECT_ID]
                    || !receipt.created_objects.is_empty()
                    || after_argument.is_some()
                {
                    errors.push(format!(
                        "imported DELETE net effect is wrong: changed={:?} created={:?} deleted={:?} object_after={after_argument:?}",
                        receipt.changed_objects, receipt.created_objects, receipt.deleted_objects
                    ));
                }
            }
            scenario if scenario.is_failure() => {
                if after_argument != baseline.argument_object || !no_object_effects() {
                    errors.push(
                        "failure scenario partially published ordinary object effects".to_owned(),
                    );
                }
                if !receipt.events.is_empty() || !receipt.event_materials.is_empty() {
                    errors.push("failure scenario published ordinary guest events".to_owned());
                }
            }
            _ => {}
        }
    }
}

const fn rights_for_access(mode: AccessMode) -> ObjectRights {
    match mode {
        AccessMode::Read => ObjectRights::READ,
        AccessMode::Write => ObjectRights(ObjectRights::READ.0 | ObjectRights::WRITE.0),
        AccessMode::WriteDelete => {
            ObjectRights(ObjectRights::READ.0 | ObjectRights::WRITE.0 | ObjectRights::DELETE.0)
        }
    }
}

fn strictly_sorted_unique(values: &[u64]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn is_ordered_subsequence<T: Eq>(required: &[T], observed: &[T]) -> bool {
    let mut required = required.iter();
    let mut next = required.next();
    for actual in observed {
        if next.is_some_and(|expected| expected == actual) {
            next = required.next();
        }
    }
    next.is_none()
}

fn assert_update(
    before: Option<&LedgerObject>,
    after: Option<&LedgerObject>,
    expected_data: &[u8],
    receipt: &TransactionReceipt,
    errors: &mut Vec<String>,
) {
    if receipt.changed_objects != [ARG_OBJECT_ID]
        || !receipt.created_objects.is_empty()
        || !receipt.deleted_objects.is_empty()
    {
        errors.push(format!(
            "UPDATE net effect is wrong: changed={:?} created={:?} deleted={:?}",
            receipt.changed_objects, receipt.created_objects, receipt.deleted_objects
        ));
    }
    match (before, after) {
        (Some(before), Some(after)) => {
            if after.id != before.id
                || after.version != before.version.saturating_add(1)
                || after.owner != before.owner
                || after.object_type_id != before.object_type_id
                || after.data != expected_data
            {
                errors.push(format!(
                    "UPDATE state mismatch: before={before:?} after={after:?} expected_data={expected_data:?}"
                ));
            }
        }
        _ => errors.push("UPDATE object is missing before or after execution".to_owned()),
    }
}

fn manifest_member_name(manifest: &ContractManifest) -> Option<&str> {
    match &manifest.entry_abi.loader {
        EntryLoader::PrelinkDynamic { module, .. } => Some(module.as_str()),
        EntryLoader::SingleElf | EntryLoader::NotCallable => None,
    }
}

fn contract_handle_for_member(package: &ExecutionPackage, member: &str) -> Option<u32> {
    package
        .contract_manifests
        .iter()
        .position(|manifest| manifest_member_name(manifest) == Some(member))
        .and_then(|index| u32::try_from(index).ok())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExpectedTerminal {
    Committed,
    GuestFailure,
    OutOfGas,
    TrustedFault,
}

/// The sixteen fixed scenario rows from the design document.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FoundationScenario {
    RootSuccess,
    ReadOnly,
    ReadWriteNoStore,
    ReadWriteOneStore,
    A1B1A2,
    CreateTransferLookupUpdate,
    TransferImportedDelete,
    ChildPanic,
    ChildCrossSlotJalr,
    ChildPrivilegedHcall,
    ExactOutOfGas,
    MemoryBeforePublish,
    ContextBeforeInstall,
    CommitConflictThenRetry,
    InTransactionResidentVsEvicted,
    CrossTransactionScrubAndReadonlyCache,
}

impl FoundationScenario {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RootSuccess => "RootSuccess",
            Self::ReadOnly => "ReadOnly",
            Self::ReadWriteNoStore => "ReadWriteNoStore",
            Self::ReadWriteOneStore => "ReadWriteOneStore",
            Self::A1B1A2 => "A1_B1_A2",
            Self::CreateTransferLookupUpdate => "CreateTransferLookupUpdate",
            Self::TransferImportedDelete => "TransferImportedDelete",
            Self::ChildPanic => "ChildPanic",
            Self::ChildCrossSlotJalr => "ChildCrossSlotJalr",
            Self::ChildPrivilegedHcall => "ChildPrivilegedHcall",
            Self::ExactOutOfGas => "ExactOutOfGas",
            Self::MemoryBeforePublish => "MemoryBeforePublish",
            Self::ContextBeforeInstall => "ContextBeforeInstall",
            Self::CommitConflictThenRetry => "CommitConflictThenRetry",
            Self::InTransactionResidentVsEvicted => "InTransactionResidentVsEvicted",
            Self::CrossTransactionScrubAndReadonlyCache => "CrossTransactionScrubAndReadonlyCache",
        }
    }

    /// Encode the same dynamic-entry wire consumed by the production prelink path.
    /// Every fixture entry takes one `u32` scenario selector; free-form marker strings
    /// would be rejected by the current `PrelinkParamKind::U32` decoder before USER ran.
    fn arguments(self) -> Vec<u8> {
        encode_dynamic_entry_arguments(
            ROOT_MEMBER,
            self.root_entry(),
            &self.scenario_id().to_le_bytes(),
        )
    }

    const fn root_entry(self) -> &'static str {
        match self {
            Self::RootSuccess
            | Self::ExactOutOfGas
            | Self::CrossTransactionScrubAndReadonlyCache => "root_service_round_trip",
            Self::ReadOnly => "call_worker_ro",
            Self::CreateTransferLookupUpdate => "object_lifecycle",
            Self::TransferImportedDelete => "object_lifecycle_delete",
            Self::A1B1A2
            | Self::ReadWriteNoStore
            | Self::ReadWriteOneStore
            | Self::ChildPanic
            | Self::ChildCrossSlotJalr
            | Self::ChildPrivilegedHcall
            | Self::MemoryBeforePublish
            | Self::ContextBeforeInstall
            | Self::CommitConflictThenRetry
            | Self::InTransactionResidentVsEvicted => "call_worker_rw",
        }
    }

    const fn scenario_id(self) -> u32 {
        match self {
            Self::RootSuccess => 1,
            Self::ReadOnly => 2,
            Self::ReadWriteNoStore => 3,
            Self::ReadWriteOneStore => 4,
            Self::A1B1A2 => 5,
            Self::CreateTransferLookupUpdate => 6,
            Self::TransferImportedDelete => 7,
            Self::ChildPanic => 8,
            Self::ChildCrossSlotJalr => 9,
            Self::ChildPrivilegedHcall => 10,
            Self::ExactOutOfGas => 11,
            Self::MemoryBeforePublish => 12,
            Self::ContextBeforeInstall => 13,
            Self::CommitConflictThenRetry => 14,
            Self::InTransactionResidentVsEvicted => 15,
            Self::CrossTransactionScrubAndReadonlyCache => 16,
        }
    }

    const fn object_access(self) -> Option<AccessMode> {
        match self {
            Self::RootSuccess
            | Self::CreateTransferLookupUpdate
            | Self::ExactOutOfGas
            | Self::CrossTransactionScrubAndReadonlyCache => None,
            Self::ReadOnly => Some(AccessMode::Read),
            Self::TransferImportedDelete => Some(AccessMode::WriteDelete),
            _ => Some(AccessMode::Write),
        }
    }

    const fn expected_terminal(self) -> ExpectedTerminal {
        match self {
            Self::ChildPanic | Self::ChildCrossSlotJalr | Self::ChildPrivilegedHcall => {
                ExpectedTerminal::GuestFailure
            }
            Self::ExactOutOfGas => ExpectedTerminal::OutOfGas,
            Self::MemoryBeforePublish | Self::ContextBeforeInstall => {
                ExpectedTerminal::TrustedFault
            }
            _ => ExpectedTerminal::Committed,
        }
    }

    const fn minimum_cross_domain_calls(self) -> u64 {
        match self {
            Self::RootSuccess
            | Self::ExactOutOfGas
            | Self::CrossTransactionScrubAndReadonlyCache => 0,
            Self::A1B1A2 => 3,
            Self::ReadWriteOneStore | Self::CreateTransferLookupUpdate | Self::InTransactionResidentVsEvicted => 2,
            _ => 1,
        }
    }

    const fn is_failure(self) -> bool {
        matches!(
            self,
            Self::ChildPanic
                | Self::ChildCrossSlotJalr
                | Self::ChildPrivilegedHcall
                | Self::ExactOutOfGas
                | Self::MemoryBeforePublish
                | Self::ContextBeforeInstall
        )
    }

    fn expected_path(self) -> String {
        format!(
            "{} executes contract-examples -> KCALL -> compiled kernel -> HCALL -> VM -> LedgerBridge/chain -> VM -> HCALL_CONTEXT -> kernel -> user continuation -> terminal effect/direct fault -> cleanup -> chain decision",
            self.name()
        )
    }

    fn expected_guest_events(self) -> &'static [&'static str] {
        match self {
            Self::RootSuccess | Self::CrossTransactionScrubAndReadonlyCache => {
                &["before-chain", "after-chain"]
            }
            Self::ReadOnly
            | Self::ReadWriteNoStore
            | Self::ReadWriteOneStore
            | Self::CreateTransferLookupUpdate
            | Self::TransferImportedDelete
            | Self::CommitConflictThenRetry => &["A-before", "B-enter", "B-after-chain", "A-after"],
            Self::A1B1A2 => &[
                "A1-before",
                "B1-before",
                "A2-before-chain",
                "A2-after-chain",
                "B1-after",
                "A1-after",
            ],
            Self::InTransactionResidentVsEvicted => {
                &["A-before", "B1-enter", "A-between", "B2-enter", "A-after"]
            }
            Self::ChildPanic
            | Self::ChildCrossSlotJalr
            | Self::ChildPrivilegedHcall
            | Self::ExactOutOfGas
            | Self::MemoryBeforePublish
            | Self::ContextBeforeInstall => &[],
        }
    }

    fn required_observations(
        self,
        evict_retired_backing_before_reuse: bool,
    ) -> &'static [TrustedObservationKind] {
        use TrustedObservationKind as O;
        const ROOT: &[O] = &[
            O::UserKcall,
            O::ContextInstalled,
            O::UserResumed,
            O::EffectStage,
            O::PermitConsumed,
            O::ReclaimFinished,
        ];
        const CROSS_SUCCESS: &[O] = &[
            O::UserKcall,
            O::MemoryPublished,
            O::ContextInstalled,
            O::ContextInstalled,
            O::UserResumed,
            O::GrantConverged,
            O::EffectStage,
            O::PermitConsumed,
            O::ReclaimFinished,
        ];
        const CROSS_WRITE: &[O] = &[
            O::UserKcall,
            O::MemoryPublished,
            O::ContextInstalled,
            O::ContextInstalled,
            O::UserResumed,
            O::WriteEpochOpened,
            O::GrantConverged,
            O::EffectStage,
            O::PermitConsumed,
            O::ReclaimFinished,
        ];
        const GUEST_ABORT: &[O] = &[
            O::UserKcall,
            O::ContextInstalled,
            O::UserResumed,
            O::EffectAbort,
            O::PermitConsumed,
            O::ReclaimFinished,
        ];
        match self {
            Self::RootSuccess | Self::CrossTransactionScrubAndReadonlyCache => ROOT,
            Self::ChildPrivilegedHcall => &[
                O::UserKcall,
                O::ContextInstalled,
                O::UserResumed,
                O::UserHcallRejected,
                O::EffectAbort,
                O::PermitConsumed,
                O::ReclaimFinished,
            ],
            Self::ChildPanic | Self::ChildCrossSlotJalr => GUEST_ABORT,
            Self::ExactOutOfGas => &[O::UserKcall, O::DirectReclaim, O::ReclaimFinished],
            Self::MemoryBeforePublish | Self::ContextBeforeInstall => {
                &[O::UserKcall, O::DirectReclaim, O::ReclaimFinished]
            }
            Self::ReadOnly => CROSS_SUCCESS,
            Self::ReadWriteNoStore | Self::ReadWriteOneStore | Self::A1B1A2 => CROSS_WRITE,
            Self::CreateTransferLookupUpdate => &[
                O::UserKcall,
                O::MemoryPublished,
                O::ContextInstalled,
                O::ObjectCreated,
                O::GrantTransferred,
                O::ObjectLookupByKey,
                O::ObjectLookupById,
                O::WriteEpochOpened,
                O::GrantConverged,
                O::EffectStage,
                O::PermitConsumed,
                O::ReclaimFinished,
            ],
            Self::TransferImportedDelete => &[
                O::UserKcall,
                O::MemoryPublished,
                O::ContextInstalled,
                O::GrantTransferred,
                O::ObjectLookupByKey,
                O::ObjectLookupById,
                O::ObjectDeleted,
                O::GrantConverged,
                O::EffectStage,
                O::PermitConsumed,
                O::ReclaimFinished,
            ],
            Self::CommitConflictThenRetry => CROSS_WRITE,
            Self::InTransactionResidentVsEvicted if evict_retired_backing_before_reuse => &[
                O::UserKcall,
                O::MemoryPublished,
                O::ContextInstalled,
                O::BackingRetired,
                O::BackingEvicted,
                O::MemoryPublished,
                O::ContextInstalled,
                O::GrantConverged,
                O::EffectStage,
                O::PermitConsumed,
                O::ReclaimFinished,
            ],
            Self::InTransactionResidentVsEvicted => &[
                O::UserKcall,
                O::MemoryPublished,
                O::ContextInstalled,
                O::BackingRetired,
                O::MemoryPublished,
                O::BackingRestored,
                O::ContextInstalled,
                O::GrantConverged,
                O::EffectStage,
                O::PermitConsumed,
                O::ReclaimFinished,
            ],
        }
    }
}

fn execute_scenario(scenario: FoundationScenario) -> Result<(), AcceptanceFailure> {
    let artifacts = FoundationArtifacts::from_environment()?;
    artifacts.assert_runtime_integrity()?;
    match scenario {
        FoundationScenario::ExactOutOfGas => execute_exact_out_of_gas(artifacts),
        FoundationScenario::CrossTransactionScrubAndReadonlyCache => {
            execute_cross_transaction(artifacts)
        }
        FoundationScenario::MemoryBeforePublish | FoundationScenario::ContextBeforeInstall => {
            execute_candidate_publication_fault(artifacts, scenario)
        }
        FoundationScenario::CommitConflictThenRetry => execute_commit_conflict_retry(artifacts),
        FoundationScenario::InTransactionResidentVsEvicted => {
            execute_resident_evicted_variants(artifacts)
        }
        _ => execute_standard(artifacts, scenario),
    }
}

fn execute_standard(
    artifacts: FoundationArtifacts,
    scenario: FoundationScenario,
) -> Result<(), AcceptanceFailure> {
    let mut harness = FoundationE2eHarness::new(artifacts, scenario)?;
    harness.deploy_via_transactions()?;
    let receipt = harness.invoke(scenario.arguments())?;
    harness.assert_real_path(&receipt)
}

fn execute_candidate_publication_fault(
    artifacts: FoundationArtifacts,
    scenario: FoundationScenario,
) -> Result<(), AcceptanceFailure> {
    let (point, prerequisite, forbidden) = match scenario {
        FoundationScenario::MemoryBeforePublish => (
            TxPlaneFaultPoint::MemoryBeforePublish,
            TxPlaneObservationKind::MemoryCandidateReady,
            TxPlaneObservationKind::MemoryPublished,
        ),
        FoundationScenario::ContextBeforeInstall => (
            TxPlaneFaultPoint::ContextBeforeInstall,
            TxPlaneObservationKind::ContextValidated,
            TxPlaneObservationKind::ContextInstalled,
        ),
        _ => unreachable!("only candidate publication fault rows are dispatched here"),
    };
    let mut harness = FoundationE2eHarness::new(artifacts.clone(), scenario)?;
    harness.deploy_via_transactions()?;
    let before = harness.ledger_snapshot();
    harness.observer.clear();
    harness.probe.clear();
    let child_slot = SLOT_ID_ROOT + 1;
    harness.controller.arm_fault_for_owner(point, child_slot);
    let receipt = harness.invoke(scenario.arguments())?;
    let transaction_id = receipt.transaction_id;
    let events = typed_events_for_transaction(&harness.observer, transaction_id);
    let mut errors = Vec::new();
    if let Err(error) = harness.assert_real_path(&receipt) {
        errors.push(format!("injected path: {}", error.compact()));
    }
    if harness.controller.fault_hits(point) != 1 {
        errors.push(format!(
            "{point:?} hit count is {}, expected exactly one",
            harness.controller.fault_hits(point)
        ));
    }
    let fault_sequences: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            TxPlaneRv32ObservedEvent::Vm(event)
                if event.kind == TxPlaneObservationKind::FaultInjected
                    && event.fault_point == Some(point)
                    && event.owner_slot == Some(child_slot) =>
            {
                Some(event.sequence)
            }
            _ => None,
        })
        .collect();
    if fault_sequences.len() != 1 {
        errors.push(format!(
            "typed {point:?} fault checkpoints={fault_sequences:?}, raw={events:?}"
        ));
    }
    if let Some(fault_sequence) = fault_sequences.first().copied() {
        let first_vm_after = |kind: TxPlaneObservationKind,
                              call_id: Option<u32>,
                              mode: Option<DiagnosticExecutionMode>,
                              after: u64| {
            events.iter().find_map(|event| match event {
                TxPlaneRv32ObservedEvent::Vm(vm)
                    if vm.sequence > after
                        && vm.kind == kind
                        && call_id.is_none_or(|id| vm.call_id == Some(id))
                        && mode.is_none_or(|expected| vm.mode == Some(expected)) =>
                {
                    Some(vm.sequence)
                }
                _ => None,
            })
        };
        let event_round_trip = first_vm_after(
            TxPlaneObservationKind::UserToKernel,
            Some(KCALL_EVENT),
            None,
            0,
        );
        let resume = event_round_trip.and_then(|after| {
            first_vm_after(
                TxPlaneObservationKind::ContextInstalled,
                None,
                Some(DiagnosticExecutionMode::User),
                after,
            )
        });
        let call = resume.and_then(|after| {
            first_vm_after(
                TxPlaneObservationKind::UserToKernel,
                Some(KCALL_CALL),
                None,
                after,
            )
        });
        let prerequisite_sequence = call.and_then(|after| {
            events.iter().find_map(|event| match event {
                TxPlaneRv32ObservedEvent::Vm(vm)
                    if vm.sequence > after
                        && vm.kind == prerequisite
                        && vm.owner_slot == Some(child_slot) =>
                {
                    Some(vm.sequence)
                }
                _ => None,
            })
        });
        if !prerequisite_sequence.is_some_and(|sequence| sequence < fault_sequence) {
            errors.push(format!(
                "{point:?} lacks child-slot {child_slot} candidate checkpoint {prerequisite:?} before sequence {fault_sequence}"
            ));
        }
        if events.iter().any(|event| {
            matches!(event, TxPlaneRv32ObservedEvent::Vm(vm) if vm.kind == forbidden && vm.owner_slot == Some(child_slot))
        }) {
            errors.push(format!(
                "child-slot {child_slot} {forbidden:?} was observed in a before-publication/install fault run: {events:?}"
            ));
        }

        let before_fault = [
            event_round_trip,
            resume,
            call,
            prerequisite_sequence,
            Some(fault_sequence),
        ];
        if !matches!(before_fault, [Some(event), Some(resume), Some(call), Some(candidate), Some(fault)] if event < resume && resume < call && call < candidate && candidate < fault)
        {
            errors.push(format!(
                "candidate fault did not follow A EVENT round-trip -> resume -> CALL B -> child candidate: checkpoints={before_fault:?} raw={events:?}"
            ));
        }
    }
    if events.iter().any(|event| {
        matches!(event, TxPlaneRv32ObservedEvent::Host(host) if matches!(host.kind, TxPlaneRv32HostObservationKind::LedgerStage | TxPlaneRv32HostObservationKind::LedgerAbort | TxPlaneRv32HostObservationKind::LedgerReclaimBegin | TxPlaneRv32HostObservationKind::ChainCommitBegin))
    }) {
        errors.push(format!(
            "trusted candidate fault reached effect/permit/commit publication: {events:?}"
        ));
    }
    let direct_reclaims = events
        .iter()
        .filter(|event| {
            matches!(event, TxPlaneRv32ObservedEvent::Host(host) if host.kind == TxPlaneRv32HostObservationKind::LedgerDirectReclaimBegin)
        })
        .count();
    if direct_reclaims != 1 {
        errors.push(format!(
            "trusted fault direct-reclaim count={direct_reclaims}, expected one; raw={events:?}"
        ));
    }
    if !harness.ledger_snapshot().durable_eq(&before) {
        errors.push("candidate fault changed durable chain state (opaque gas-lock handle allocation is excluded)".to_owned());
    }

    // The same real workload, in an independent harness with no armed hook, must not
    // accidentally inherit the one-shot control.
    let mut normal = FoundationE2eHarness::new(artifacts, scenario)?;
    normal.deploy_via_transactions()?;
    normal.observer.clear();
    normal.probe.clear();
    let normal_receipt = normal.invoke(scenario.arguments())?;
    let normal_events =
        typed_events_for_transaction(&normal.observer, normal_receipt.transaction_id);
    if normal.controller.fault_hits(point) != 0
        || normal_events.iter().any(|event| {
            matches!(event, TxPlaneRv32ObservedEvent::Vm(vm) if vm.kind == TxPlaneObservationKind::FaultInjected && vm.fault_point == Some(point))
        })
    {
        errors.push(format!(
            "unarmed independent run inherited {point:?}: {normal_events:?}"
        ));
    }
    if normal_receipt.status != ReceiptStatus::Committed {
        errors.push(format!(
            "same workload with hook disabled did not take the normal production path: {}",
            receipt_diagnostic(&normal_receipt)
        ));
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(AcceptanceFailure::from_errors(
            "candidate-publication-controlled-run",
            "one typed fault occurs after candidate validation and before publication; ledger stays S0, direct reclaim runs, and an unarmed independent run commits",
            "[VM][Kernel][Chain][contract-examples]",
            errors,
        ))
    }
}

fn execute_commit_conflict_retry(artifacts: FoundationArtifacts) -> Result<(), AcceptanceFailure> {
    let scenario = FoundationScenario::CommitConflictThenRetry;
    let arguments = scenario.arguments();
    let mut errors = Vec::new();

    let mut direct = FoundationE2eHarness::new(artifacts.clone(), scenario)?;
    direct.deploy_via_transactions()?;
    let direct_s0 = direct.ledger_snapshot();
    direct.observer.clear();
    direct.probe.clear();
    let direct_receipt = direct.invoke(arguments.clone())?;
    if let Err(error) = direct.assert_real_path(&direct_receipt) {
        errors.push(format!("direct baseline: {}", error.compact()));
    }

    let mut controlled = FoundationE2eHarness::new(artifacts, scenario)?;
    controlled.deploy_via_transactions()?;
    let s0 = controlled.ledger_snapshot();
    if !s0.durable_eq(&direct_s0) {
        errors.push("direct and controlled harnesses did not freeze the same S0".to_owned());
    }
    controlled.observer.clear();
    controlled.probe.clear();
    controlled
        .controller
        .arm_fault(TxPlaneFaultPoint::LedgerBeforeAtomicCommit);
    let retry_transaction_id = controlled.next_transaction_id;
    let conflict = controlled.invoke(arguments.clone())?;
    let conflict_events =
        typed_events_for_transaction(&controlled.observer, conflict.transaction_id);
    if conflict.status != ReceiptStatus::Rejected(ErrorCode::ObjectVersionMismatch)
        || conflict.fee_settlement.is_some()
        || !conflict.changed_objects.is_empty()
        || !conflict.created_objects.is_empty()
        || !conflict.deleted_objects.is_empty()
        || !conflict.events.is_empty()
        || !conflict.event_materials.is_empty()
    {
        errors.push(format!(
            "injected version conflict did not reject without object/event/fee publication: {} event_materials={:?}",
            receipt_diagnostic(&conflict),
            conflict.event_materials,
        ));
    }
    if !controlled.ledger_snapshot().durable_eq(&s0) {
        errors.push("LedgerBeforeAtomicCommit did not leave durable ledger state at S0".to_owned());
    }
    if controlled
        .controller
        .fault_hits(TxPlaneFaultPoint::LedgerBeforeAtomicCommit)
        != 1
    {
        errors.push(format!(
            "LedgerBeforeAtomicCommit hit count={}, expected one",
            controlled
                .controller
                .fault_hits(TxPlaneFaultPoint::LedgerBeforeAtomicCommit)
        ));
    }
    assert_commit_conflict_order(&conflict_events, &mut errors);

    controlled
        .runner
        .restore(&s0)
        .map_err(|error| AcceptanceFailure::chain("commit-conflict/restore-s0", error))?;
    controlled.next_transaction_id = retry_transaction_id;
    controlled.before_invoke = None;
    controlled.observer.clear();
    controlled.probe.clear();
    let retry = controlled.invoke(arguments)?;
    let retry_events = typed_events_for_transaction(&controlled.observer, retry.transaction_id);
    let sequence = |kind| {
        retry_events.iter().find_map(|event| match event {
            TxPlaneRv32ObservedEvent::Host(host) if host.kind == kind => Some(host.sequence),
            _ => None,
        })
    };
    if !matches!((sequence(TxPlaneRv32HostObservationKind::ChainCommitBegin),
        sequence(TxPlaneRv32HostObservationKind::ChainCommitFinish)),
        (Some(begin), Some(end)) if begin < end)
    {
        errors.push("retry must publish one ordered begin/finish commit pair".to_owned());
    }
    if controlled.runner.receipt(retry.transaction_id) != Some(&retry) {
        errors.push("stored receipt differs from the successful fresh-session retry".to_owned());
    }
    if let Err(error) = controlled.assert_real_path(&retry) {
        errors.push(format!("fresh-session retry: {}", error.compact()));
    }
    if retry.status != ReceiptStatus::Committed {
        errors.push(format!(
            "fresh-session retry did not commit: {}",
            receipt_diagnostic(&retry)
        ));
    }
    if controlled
        .controller
        .fault_hits(TxPlaneFaultPoint::LedgerBeforeAtomicCommit)
        != 1
        || retry_events.iter().any(|event| {
            matches!(event, TxPlaneRv32ObservedEvent::Host(host) if host.kind == TxPlaneRv32HostObservationKind::FaultInjected && host.fault_point == Some(TxPlaneFaultPoint::LedgerBeforeAtomicCommit))
        })
    {
        errors.push(format!(
            "one-shot commit fault leaked into retry: {retry_events:?}"
        ));
    }
    if !canonical_receipts_equal(&direct_receipt, &retry) {
        errors.push(format!(
            "retry canonical result differs from direct S0 baseline: direct={} retry={}",
            receipt_diagnostic(&direct_receipt),
            receipt_diagnostic(&retry)
        ));
    }
    if !direct
        .ledger_snapshot()
        .durable_eq(&controlled.ledger_snapshot())
    {
        errors.push(
            "retry durable ledger state differs from a direct success from the same S0".to_owned(),
        );
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(AcceptanceFailure::from_errors(
            "ledger-before-atomic-commit-controlled-run",
            "stage and cleanup precede one commit conflict, S0 remains exact, and the same canonical transaction succeeds in a fresh VM/session with one fee",
            "[VM][Kernel][Chain][contract-examples]",
            errors,
        ))
    }
}

fn assert_commit_conflict_order(events: &[TxPlaneRv32ObservedEvent], errors: &mut Vec<String>) {
    assert_reclaim_exactly_once(events, false, "pre-commit conflict attempt", errors);
    let sequence = |kind| {
        events.iter().find_map(|event| match event {
            TxPlaneRv32ObservedEvent::Host(host) if host.kind == kind => Some(host.sequence),
            _ => None,
        })
    };
    let checkpoints = [
        sequence(TxPlaneRv32HostObservationKind::LedgerStage),
        sequence(TxPlaneRv32HostObservationKind::CleanupFinish),
        sequence(TxPlaneRv32HostObservationKind::ChainCommitBegin),
        events.iter().find_map(|event| match event {
            TxPlaneRv32ObservedEvent::Host(host)
                if host.kind == TxPlaneRv32HostObservationKind::FaultInjected
                    && host.fault_point == Some(TxPlaneFaultPoint::LedgerBeforeAtomicCommit) =>
            {
                Some(host.sequence)
            }
            _ => None,
        }),
        sequence(TxPlaneRv32HostObservationKind::ChainCommitRejected),
    ];
    if !matches!(checkpoints, [Some(stage), Some(cleanup), Some(commit), Some(fault), Some(rejected)] if stage < cleanup && cleanup < commit && commit < fault && fault < rejected)
    {
        errors.push(format!(
            "commit conflict checkpoints are not stage < cleanup < commit-begin < fault < rejected: checkpoints={checkpoints:?} raw={events:?}"
        ));
    }
    if events.iter().any(|event| {
        matches!(event, TxPlaneRv32ObservedEvent::Host(host) if host.kind == TxPlaneRv32HostObservationKind::ChainCommitFinish)
    }) {
        errors.push(format!(
            "injected pre-commit conflict reached a successful ledger commit: {events:?}"
        ));
    }
}

fn execute_resident_evicted_variants(
    artifacts: FoundationArtifacts,
) -> Result<(), AcceptanceFailure> {
    let scenario = FoundationScenario::InTransactionResidentVsEvicted;
    let arguments = scenario.arguments();
    let mut errors = Vec::new();

    let mut resident = FoundationE2eHarness::new(artifacts.clone(), scenario)?;
    resident.deploy_via_transactions()?;
    let resident_s0 = resident.ledger_snapshot();
    resident.observer.clear();
    resident.probe.clear();
    let resident_receipt = resident.invoke(arguments.clone())?;
    let resident_events =
        typed_events_for_transaction(&resident.observer, resident_receipt.transaction_id);
    if let Err(error) = resident.assert_real_path(&resident_receipt) {
        errors.push(format!("resident variant: {}", error.compact()));
    }

    let mut evicted = FoundationE2eHarness::new_with_retired_backing_eviction(artifacts, scenario)?;
    evicted.deploy_via_transactions()?;
    let evicted_s0 = evicted.ledger_snapshot();
    if !resident_s0.durable_eq(&evicted_s0) {
        errors.push(
            "resident and eviction variants did not start from the same durable S0".to_owned(),
        );
    }
    evicted.observer.clear();
    evicted.probe.clear();
    // The factory configures a host residency policy. The test does not reach
    // into MemoryViewTable or directly invoke its reclamation primitive.
    let evicted_receipt = evicted.invoke(arguments)?;
    let evicted_events =
        typed_events_for_transaction(&evicted.observer, evicted_receipt.transaction_id);
    if let Err(error) = evicted.assert_real_path(&evicted_receipt) {
        errors.push(format!("forced-eviction variant: {}", error.compact()));
    }

    let resident_evictions =
        typed_vm_events(&resident_events, TxPlaneObservationKind::BackingEvicted);
    let evicted_retirements =
        typed_vm_events(&evicted_events, TxPlaneObservationKind::BackingRetired);
    let evicted_evictions =
        typed_vm_events(&evicted_events, TxPlaneObservationKind::BackingEvicted);
    if !resident_evictions.is_empty() {
        errors.push(format!(
            "resident variant unexpectedly evicted a backing: events={resident_evictions:?}"
        ));
    }
    if evicted_evictions.len() != 1 {
        errors.push(format!(
            "eviction variant did not expose exactly one production-policy eviction: events={evicted_evictions:?}; no test-only direct eviction is accepted, so a missing host pressure/watermark input remains a [VM][Kernel] capability failure"
        ));
    } else if !evicted_retirements.iter().any(|retired| {
        retired.owner_slot == evicted_evictions[0].owner_slot
            && retired.sequence < evicted_evictions[0].sequence
    }) {
        errors.push(format!(
            "evicted backing has no earlier RETIRED checkpoint for the same owner: retired={evicted_retirements:?} evicted={evicted_evictions:?}"
        ));
    }
    for (label, events) in [
        ("resident", resident_events.as_slice()),
        ("evicted", evicted_events.as_slice()),
    ] {
        let publications = typed_vm_events(events, TxPlaneObservationKind::MemoryPublished).len();
        let contexts = typed_vm_events(events, TxPlaneObservationKind::ContextInstalled).len();
        if publications < 2 || contexts < 2 {
            errors.push(format!(
                "{label} variant did not publish two call generations: memory={publications} context={contexts} raw={events:?}"
            ));
        }
    }
    if !canonical_receipts_equal(&resident_receipt, &evicted_receipt) {
        errors.push(format!(
            "resident and forced-eviction canonical results differ: resident={} evicted={}",
            receipt_diagnostic(&resident_receipt),
            receipt_diagnostic(&evicted_receipt)
        ));
    }
    if !resident
        .ledger_snapshot()
        .durable_eq(&evicted.ledger_snapshot())
    {
        errors.push(
            "resident and forced-eviction variants produced different chain snapshots".to_owned(),
        );
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(AcceptanceFailure::from_errors(
            "resident-and-evicted-production-runs",
            "same S0/input executes resident and host-pressure-driven eviction variants; typed RETIRED/EVICTED order differs while canonical receipt and durable chain state remain equal",
            "[VM][Kernel][Chain][contract-examples]",
            errors,
        ))
    }
}

fn typed_vm_events(
    events: &[TxPlaneRv32ObservedEvent],
    kind: TxPlaneObservationKind,
) -> Vec<&riscv32_vm::core::test_support::TxPlaneExecutionEvent> {
    events
        .iter()
        .filter_map(|event| match event {
            TxPlaneRv32ObservedEvent::Vm(event) if event.kind == kind => Some(event),
            _ => None,
        })
        .collect()
}

fn execute_exact_out_of_gas(artifacts: FoundationArtifacts) -> Result<(), AcceptanceFailure> {
    // The exact and one-short runs must execute byte-identical guest input.  The
    // terminal expectation changes in the harness, not in the encoded operation.
    let arguments = FoundationScenario::RootSuccess.arguments();
    let mut errors = Vec::new();

    let mut measured_harness =
        FoundationE2eHarness::new(artifacts.clone(), FoundationScenario::RootSuccess)?;
    measured_harness.deploy_via_transactions()?;
    let measured_receipt = measured_harness.invoke_with_limit(arguments.clone(), RESOURCE_LIMIT)?;
    if let Err(error) = measured_harness.assert_real_path(&measured_receipt) {
        errors.push(format!("measurement run: {}", error.compact()));
    }
    if measured_receipt.status != ReceiptStatus::Committed {
        errors.push(format!(
            "measurement run did not commit: {}",
            receipt_diagnostic(&measured_receipt)
        ));
    }
    let exact_limit = measured_receipt.resource_usage.gas_consumed;
    if exact_limit == 0 || exact_limit > RESOURCE_LIMIT {
        errors.push(format!(
            "measurement produced unusable gas boundary {exact_limit}"
        ));
    }
    if !errors.is_empty()
        && (exact_limit == 0 || measured_receipt.status != ReceiptStatus::Committed)
    {
        return Err(AcceptanceFailure::from_errors(
            "oog-measurement",
            "one high-budget real round trip supplies a non-zero deterministic GasUsed boundary",
            "[VM][Kernel][Chain]",
            errors,
        ));
    }

    let mut exact_harness =
        FoundationE2eHarness::new(artifacts.clone(), FoundationScenario::RootSuccess)?;
    exact_harness.deploy_via_transactions()?;
    let exact_receipt = exact_harness.invoke_with_limit(arguments.clone(), exact_limit)?;
    if let Err(error) = exact_harness.assert_real_path(&exact_receipt) {
        errors.push(format!("exact-budget run: {}", error.compact()));
    }
    if !canonical_receipts_equal(&measured_receipt, &exact_receipt) {
        errors.push(format!(
            "exact-budget result differs from measured baseline: measured={} exact={}",
            receipt_diagnostic(&measured_receipt),
            receipt_diagnostic(&exact_receipt)
        ));
    }

    let one_short = exact_limit.saturating_sub(1);
    let mut short_harness =
        FoundationE2eHarness::new(artifacts, FoundationScenario::ExactOutOfGas)?;
    short_harness.deploy_via_transactions()?;
    let short_receipt = short_harness.invoke_with_limit(arguments, one_short)?;
    if let Err(error) = short_harness.assert_real_path(&short_receipt) {
        errors.push(format!("one-short run: {}", error.compact()));
    }
    if short_receipt.status != ReceiptStatus::Rejected(ErrorCode::ResourceExhausted) {
        errors.push(format!(
            "one-short budget {one_short} did not produce OOG: {}",
            receipt_diagnostic(&short_receipt)
        ));
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(AcceptanceFailure::from_errors(
            "oog-exact-one-short",
            "same real operation commits at exact GasUsed and fails atomically at GasUsed-1",
            "[VM][Kernel][Chain]",
            errors,
        ))
    }
}

fn execute_cross_transaction(artifacts: FoundationArtifacts) -> Result<(), AcceptanceFailure> {
    let scenario = FoundationScenario::CrossTransactionScrubAndReadonlyCache;
    let mut harness = FoundationE2eHarness::new(artifacts, scenario)?;
    harness.deploy_via_transactions()?;
    let mut errors = Vec::new();

    let arguments = scenario.arguments();
    let first = harness.invoke(arguments.clone())?;
    if let Err(error) = harness.assert_real_path(&first) {
        errors.push(format!("first transaction: {}", error.compact()));
    }
    let after_first_object = harness.runner.object(ARG_OBJECT_ID).cloned();
    let second = harness.invoke(arguments)?;
    if let Err(error) = harness.assert_real_path(&second) {
        errors.push(format!("second transaction: {}", error.compact()));
    }
    if !canonical_receipts_equal(&first, &second) {
        errors.push(format!(
            "cross-transaction canonical results differ: first={} second={}",
            receipt_diagnostic(&first),
            receipt_diagnostic(&second)
        ));
    }
    if harness.runner.object(ARG_OBJECT_ID).cloned() != after_first_object {
        errors.push("second transaction observed or changed prior private object state".to_owned());
    }
    let probe = harness.probe.snapshot();
    if probe.packages.len() != 2 {
        errors.push(format!(
            "same factory must create two fresh execution packages/sessions, observed {}",
            probe.packages.len()
        ));
    }
    let host_events = harness.observer.host_events();
    let count_cache = |transaction_id, kind| {
        host_events
            .iter()
            .filter(|event| event.transaction_id == transaction_id && event.kind == kind)
            .count()
    };
    let first_misses = count_cache(
        first.transaction_id,
        TxPlaneRv32HostObservationKind::ReadonlyArtifactCacheMiss,
    );
    let first_hits = count_cache(
        first.transaction_id,
        TxPlaneRv32HostObservationKind::ReadonlyArtifactCacheHit,
    );
    let second_misses = count_cache(
        second.transaction_id,
        TxPlaneRv32HostObservationKind::ReadonlyArtifactCacheMiss,
    );
    let second_hits = count_cache(
        second.transaction_id,
        TxPlaneRv32HostObservationKind::ReadonlyArtifactCacheHit,
    );
    if first_misses == 0 || first_hits != 0 {
        errors.push(format!(
            "first transaction did not populate a cold digest-keyed readonly cache: misses={first_misses} hits={first_hits}"
        ));
    }
    if second_hits == 0 || second_misses != 0 {
        errors.push(format!(
            "second transaction did not exclusively reuse verified readonly artifacts: misses={second_misses} hits={second_hits}"
        ));
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(AcceptanceFailure::from_errors(
            "two-real-transactions-completed",
            "two canonical runs match while private state is scrubbed and only digest-keyed readonly cache state survives",
            "[VM][Chain]",
            errors,
        ))
    }
}

fn canonical_receipts_equal(first: &TransactionReceipt, second: &TransactionReceipt) -> bool {
    let canonical_events = |receipt: &TransactionReceipt| {
        receipt
            .event_materials
            .iter()
            .map(|event| {
                (
                    event.event_type,
                    event.topics.clone(),
                    event.payload.clone(),
                )
            })
            .collect::<Vec<_>>()
    };
    let canonical_failure = |receipt: &TransactionReceipt| {
        receipt
            .failure
            .as_ref()
            .map(|failure| (failure.kind, failure.error_code, failure.message.clone()))
    };
    fn canonical_trace(receipt: &TransactionReceipt) -> Vec<&str> {
        receipt
            .trace
            .iter()
            // Cache hit/miss counts and host timings are diagnostic evidence, not
            // consensus output. Cold/warm cache equivalence is asserted separately
            // through typed host observations in the Foundation scenarios.
            .filter(|entry| !entry.starts_with("txplane-suite4-cache-v1;"))
            .map(String::as_str)
            .collect::<Vec<_>>()
    }
    let first_usage = &first.resource_usage;
    let second_usage = &second.resource_usage;
    first.status == second.status
        && first.effect_authority == second.effect_authority
        && first.changed_objects == second.changed_objects
        && first.created_objects == second.created_objects
        && first.deleted_objects == second.deleted_objects
        && first.events == second.events
        && canonical_events(first) == canonical_events(second)
        && canonical_failure(first) == canonical_failure(second)
        && first.fee_settlement == second.fee_settlement
        && first_usage.native_unit == second_usage.native_unit
        && first_usage.native_instructions == second_usage.native_instructions
        && first_usage.gas_consumed == second_usage.gas_consumed
        && first_usage.kcalls == second_usage.kcalls
        && first_usage.hcalls == second_usage.hcalls
        && first_usage.cross_domain_calls == second_usage.cross_domain_calls
        && canonical_trace(first) == canonical_trace(second)
}

/// Execute every row independently, print one stable result line per row, and only then
/// fail the enclosing Rust method.
pub fn run_scenario_rows(rows: &[FoundationScenario]) {
    let mut failures = Vec::new();
    for scenario in rows {
        reset_runtime_metric(*scenario);
        let result = execute_scenario(*scenario);
        let metric = runtime_metric(*scenario);
        println!(
            "FOUNDATION_FLOW_RESULT name={} started={} reached_chain={} fallback_count={}",
            scenario.name(),
            u8::from(metric.started),
            u8::from(metric.reached_chain),
            metric.fallback_count
        );
        match result {
            Ok(()) => println!(
                "FOUNDATION_CASE_RESULT name={} status=PASS reason_hex=-",
                scenario.name()
            ),
            Err(error) => {
                println!(
                    "FOUNDATION_CASE_RESULT name={} status=FAIL reason_hex={}",
                    scenario.name(),
                    error.reason_hex()
                );
                println!(
                    "FOUNDATION_CASE_DETAIL name={} {}",
                    scenario.name(),
                    error.compact()
                );
                failures.push(format!("{}: {}", scenario.name(), error.compact()));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "foundation scenario matrix failed:\n\n{}",
        failures.join("\n\n")
    );
}

/// E06 keeps the existing real-path assertions (Grant convergence, permissions,
/// ledger effects, event provenance, reclaim) and additionally pairs transports.
#[cfg(feature = "e06-transport")]
pub fn assert_transport_equivalence() {
    use riscv32_vm::core::e06_transport::{Mode, Session};
    let artifacts = FoundationArtifacts::from_environment().unwrap();
    artifacts.assert_runtime_integrity().unwrap();
    let mut actual_reads = [0u64; 3];
    let mut actual_writes = [0u64; 3];
    let mut write_gas = 0;
    for scenario in [
        FoundationScenario::ReadOnly,
        FoundationScenario::ReadWriteNoStore,
        FoundationScenario::ReadWriteOneStore,
        FoundationScenario::A1B1A2,
        FoundationScenario::CreateTransferLookupUpdate,
        FoundationScenario::TransferImportedDelete,
        FoundationScenario::ChildPanic,
        FoundationScenario::ChildCrossSlotJalr,
        FoundationScenario::ChildPrivilegedHcall,
    ] {
        let mut baseline = None;
        for (index, mode) in [Mode::Reference, Mode::DirectCopy, Mode::IpcCopy]
            .into_iter()
            .enumerate()
        {
            let session = Session::start(mode).unwrap();
            let mut harness = FoundationE2eHarness::new(artifacts.clone(), scenario).unwrap();
            harness.deploy_via_transactions().unwrap();
            let receipt = harness.invoke(scenario.arguments()).unwrap();
            harness.assert_real_path(&receipt).unwrap();
            if mode == Mode::Reference && scenario == FoundationScenario::ReadWriteOneStore {
                write_gas = receipt.resource_usage.gas_consumed;
            }
            let snapshot = harness.ledger_snapshot();
            for record in session.finish() {
                actual_reads[index] += record.stats.receiver_reads.get();
                actual_writes[index] += record.stats.writeback_bytes;
            }
            if let Some((ref r, ref state)) = baseline {
                assert!(
                    canonical_receipts_equal(r, &receipt),
                    "{scenario:?} {mode:?}: receipt differs"
                );
                assert!(
                    snapshot.durable_eq(state),
                    "{scenario:?} {mode:?}: ledger differs"
                );
            } else {
                baseline = Some((receipt, snapshot));
            }
            println!("E06_TRANSPORT_EQUIVALENCE scenario={scenario:?} mode={mode:?} status=PASS");
        }
    }
    assert_eq!(actual_reads[0], 0);
    assert!(
        actual_reads[1] > 0 && actual_reads[2] > 0,
        "copy was never consumed"
    );
    assert!(actual_writes[2] > 0, "IPC writeback never exercised");
    // Root-only OOG does not exercise IPC. Freeze a common late boundary from
    // the reference RW workload, then require real copied writes followed by
    // OOG to roll back at the ledger (fees still follow the production policy).
    assert!(write_gas > 1);
    let mut failed_baseline = None;
    for mode in [Mode::Reference, Mode::DirectCopy, Mode::IpcCopy] {
        let session = Session::start(mode).unwrap();
        let scenario = FoundationScenario::ReadWriteOneStore;
        let mut harness = FoundationE2eHarness::new(artifacts.clone(), scenario).unwrap();
        harness.deploy_via_transactions().unwrap();
        let before = harness.runner.object(ARG_OBJECT_ID).cloned();
        let bound_before = harness.runner.object(BOUND_STATE_ID).cloned();
        let receipt = harness
            .invoke_with_limit(scenario.arguments(), write_gas - 1)
            .unwrap();
        assert_eq!(
            receipt.status,
            ReceiptStatus::Rejected(ErrorCode::ResourceExhausted)
        );
        assert_eq!(harness.runner.object(ARG_OBJECT_ID).cloned(), before);
        assert_eq!(harness.runner.object(BOUND_STATE_ID).cloned(), bound_before);
        assert!(
            receipt.changed_objects.is_empty()
                && receipt.created_objects.is_empty()
                && receipt.deleted_objects.is_empty()
                && receipt.events.is_empty()
                && receipt.event_materials.is_empty()
        );
        let records = session.finish();
        if mode == Mode::IpcCopy {
            assert!(
                records
                    .iter()
                    .any(|record| record.stats.receiver_writes > 0 && record.stats.writeback_bytes > 0),
                "late OOG did not occur after real IPC writeback"
            );
        }
        let snapshot = harness.ledger_snapshot();
        if let Some((ref r, ref state)) = failed_baseline {
            assert!(
                canonical_receipts_equal(r, &receipt),
                "late OOG receipt differs: {mode:?}"
            );
            assert!(
                snapshot.durable_eq(state),
                "late OOG ledger/fees differ: {mode:?}"
            );
        } else {
            failed_baseline = Some((receipt, snapshot));
        }
        println!("E06_TRANSPORT_EQUIVALENCE scenario=WritebackThenOog mode={mode:?} status=PASS");
    }
    // Existing independent atomicity oracles include a write followed by a real
    // ledger commit conflict, retry, OOG, publication failure and engine reuse.
    for mode in [Mode::Reference, Mode::DirectCopy, Mode::IpcCopy] {
        let session = Session::start(mode).unwrap();
        run_scenario_rows(&[
            FoundationScenario::CommitConflictThenRetry,
            FoundationScenario::ExactOutOfGas,
            FoundationScenario::MemoryBeforePublish,
            FoundationScenario::ContextBeforeInstall,
            FoundationScenario::InTransactionResidentVsEvicted,
            FoundationScenario::CrossTransactionScrubAndReadonlyCache,
        ]);
        session.finish();
    }
}

pub fn assert_gate(name: &str, result: Result<(), AcceptanceFailure>) {
    match result {
        Ok(()) => println!("FOUNDATION_GATE_RESULT name={name} status=PASS reason_hex=-"),
        Err(error) => {
            println!(
                "FOUNDATION_GATE_RESULT name={name} status=FAIL reason_hex={}",
                error.reason_hex()
            );
            println!("FOUNDATION_GATE_DETAIL name={name} {}", error.compact());
            panic!("{error}");
        }
    }
}
