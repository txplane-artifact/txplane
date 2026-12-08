//! The real mini-kernel and a real contract, brought up in-process.
//!
//! Everything else in the L1–L5 suite drives a hand-assembled probe kernel, which is
//! what makes those layers precise. This one runs the artifacts the product actually
//! ships, and it does so through the same library bring-up the binary uses, so the
//! assertions read the structured [`VmExitStatus`] rather than matching text a
//! subprocess printed.
//!
//! Acceptance uses the Kernel and contracts built from the current source. Environment variables may select
//! isolated build directories.
//!
//! # Required-artifact policy
//!
//! The default Kernel is kernel/kernel.elf. The strict suite passes its verified Suite 7 artifact explicitly. The
//! Kernel must meet stable identity, address layout and loader W^X checks.
//! Missing or incompatible artifacts are test failures, never ignored tests or
//! early-returning successes.

use std::path::PathBuf;
mod stable_ledger;
mod stable_member;
mod e04_txin;

use riscv32_vm::core::{
    BaseVM, BaseVMImpl, ExecutionStrategy, KernelEntryConfigV1, StableRuntimeImage, VmExitClass,
    bootstrap_txplane,
};
use txplane_abi::suite::stable_v1::{
    artifact::sha256_digest,
    execution_profile::{
        COST_KEY_EFFECT_OBSERVE_V1, CodeDigestV1, ExecutionProfileV5, HostWorkCostEntryV1,
        KCallTableEntryV2, ProfileTableRefV1, ResourceLimitsV1, seal_execution_profile,
    },
    kcall::BUILTIN_KCALL_IDS,
};
use txplane_abi::suite::stable_v1::{
    core as abi_core, domain_image as abi_domain_image, effect as abi_effect, kcall as abi_kcall,
    layout as abi_layout, status as abi_status, term as abi_term, trap as abi_trap,
};

/// 4 GiB of sparse address space: TxPlane puts kernel memory at the top.
const MEMORY_SIZE: usize = 0x1_0000_0000;
const MAX_STEPS: u32 = 10_000_000;

/// Where the kernel image is, overridable so a different build tree can be used.
///
/// The default is the current source-built Kernel, never the historical asset.
fn kernel_path() -> String {
    std::env::var("TXPLANE_KERNEL_ELF")
        .unwrap_or_else(|_| format!("{}/../../kernel/kernel.elf", env!("CARGO_MANIFEST_DIR")))
}

fn contract_path(name: &str) -> String {
    if name == "basic_fibonacci.txplane.elf" && std::env::var_os("TXPLANE_CONTRACT_DIR").is_none() {
        return format!(
            "{}/../../contract-examples/txplane_fib_entry/modules/fib/out/fib.so",
            env!("CARGO_MANIFEST_DIR")
        );
    }
    std::env::var("TXPLANE_CONTRACT_DIR")
        .map(|dir| format!("{dir}/{name}"))
        .unwrap_or_else(|_| format!("{}/assets/{name}", env!("CARGO_MANIFEST_DIR")))
}

fn require_artifact(path: &str, role: &str, override_hint: &str) {
    let metadata = std::fs::metadata(path).unwrap_or_else(|error| {
        panic!("required T1 {role} artifact is unavailable at `{path}`: {error}; {override_hint}")
    });
    assert!(
        metadata.is_file(),
        "required T1 {role} artifact path is not a file: `{path}`; {override_hint}"
    );
    assert!(
        metadata.len() > 0,
        "required T1 {role} artifact is empty: `{path}`; {override_hint}"
    );
}

fn require_kernel_artifact(path: &str) {
    require_artifact(
        path,
        "CallGate kernel",
        "build a kernel for the frozen FC00 profile and set TXPLANE_KERNEL_ELF",
    );
}

fn require_contract_artifact(path: &str) {
    require_artifact(
        path,
        "RV32 contract",
        "set TXPLANE_CONTRACT_DIR to a directory containing the required contract",
    );
}

/// Build the smallest sealed Suite 4 profile that admits the built-in Kernel API.
///
/// This is test deployment metadata, not a second production profile builder. The
/// real chain derives the same tables from its active KernelRelease/config snapshot;
/// the VM-only ledger fixture has no chain database, so it publishes the minimal
/// equivalent explicitly.
fn module_runtime_fixture(kernel: &riscv32_vm::core::elf_loader::ElfFile) -> StableRuntimeImage {
    use riscv32_vm::core::{RuntimeModule, module_runtime::MODULE_IMAGE_POOL_ADDRESS};
    use txplane_abi::suite::stable_v1::{
        artifact::canonical_module_digest, kernel_module::KernelModuleDescriptorV1,
    };
    // An admitted, unbound FUNCTION image exercises the real GK seal binding
    // even though the baseline Fib transaction does not dispatch this module.
    let module = RuntimeModule {
        required_services: std::sync::Arc::from([]),
        module_id: 7,
        module_kind: 3,
        abi_version: 1,
        image_offset: 0,
        entry_offset: 0,
        exported_entries: vec![0].into(),
        required_hcalls: Vec::new().into(),
        stack_budget: 256,
        trace_requirement: 1,
        image: vec![0x13, 0x05, 0x00, 0x00, 0x67, 0x80, 0x00, 0x00].into(),
        executable_pages: vec![true].into(),
    };
    let kernel_digest = sha256_digest(kernel.data());
    let module_digest = canonical_module_digest(&module.image, 0, &[]);
    let mut digests = [kernel_digest, module_digest];
    digests.sort();
    let descriptor = KernelModuleDescriptorV1 {
        module_id: 7,
        module_kind: 3,
        abi_version: 1,
        code_digest_ref: 1 + digests
            .iter()
            .position(|digest| *digest == module_digest)
            .unwrap() as u32,
        entry_offset: MODULE_IMAGE_POOL_ADDRESS - abi_layout::KERNEL_BASE,
        stack_budget: 256,
        trace_requirement: 1,
    };
    let digest_offset = ExecutionProfileV5::BYTE_LEN + KernelModuleDescriptorV1::BYTE_LEN;
    let kcall_offset = digest_offset + 2 * CodeDigestV1::BYTE_LEN;
    let cost_offset = kcall_offset + BUILTIN_KCALL_IDS.len() * KCallTableEntryV2::BYTE_LEN;
    let limits_offset = cost_offset + HostWorkCostEntryV1::BYTE_LEN;
    let total = limits_offset + ResourceLimitsV1::BYTE_LEN;

    let mut profile = ExecutionProfileV5::empty(total as u32);
    profile.config_version_lo = 1;
    profile.kernel_release_digest_ref = 1 + digests
        .iter()
        .position(|digest| *digest == kernel_digest)
        .unwrap() as u32;
    profile.module_descriptor_table = ProfileTableRefV1::new(
        ExecutionProfileV5::BYTE_LEN as u32,
        1,
        KernelModuleDescriptorV1::BYTE_LEN as u32,
    );
    profile.code_digest_table =
        ProfileTableRefV1::new(digest_offset as u32, 2, CodeDigestV1::BYTE_LEN as u32);
    profile.kcall_table = ProfileTableRefV1::new(
        kcall_offset as u32,
        BUILTIN_KCALL_IDS.len() as u32,
        KCallTableEntryV2::BYTE_LEN as u32,
    );
    profile.cost_schedule_table =
        ProfileTableRefV1::new(cost_offset as u32, 1, HostWorkCostEntryV1::BYTE_LEN as u32);
    profile.resource_limits_table =
        ProfileTableRefV1::new(limits_offset as u32, 1, ResourceLimitsV1::BYTE_LEN as u32);

    let mut blob = vec![0; total];
    blob[ExecutionProfileV5::BYTE_LEN..digest_offset].copy_from_slice(&descriptor.to_le_bytes());
    blob[digest_offset..digest_offset + 32].copy_from_slice(&digests[0]);
    blob[digest_offset + 32..kcall_offset].copy_from_slice(&digests[1]);
    for (index, kcall_id) in BUILTIN_KCALL_IDS.into_iter().enumerate() {
        let start = kcall_offset + index * KCallTableEntryV2::BYTE_LEN;
        blob[start..start + KCallTableEntryV2::BYTE_LEN].copy_from_slice(
            &KCallTableEntryV2 {
                kcall_id,
                ..KCallTableEntryV2::default()
            }
            .to_le_bytes(),
        );
    }
    blob[cost_offset..limits_offset].copy_from_slice(
        &HostWorkCostEntryV1 {
            cost_key: COST_KEY_EFFECT_OBSERVE_V1,
            base: 64,
            per_input_unit: 8,
            per_output_byte: 4,
        }
        .to_le_bytes(),
    );
    blob[limits_offset..].copy_from_slice(&ResourceLimitsV1::demo_limits().to_le_bytes());
    blob[..ExecutionProfileV5::BYTE_LEN].copy_from_slice(&profile.to_le_bytes());
    seal_execution_profile(&mut blob).expect("the stable fixture profile can be sealed");

    let runtime = StableRuntimeImage {
        profile: blob.into(),
        modules: vec![module].into(),
    };
    runtime
        .validate()
        .expect("the VM ledger fixture publishes a valid Suite 4 runtime");
    runtime
}

/// Bring up a transaction host with every requested artifact present and valid.
///
/// Required acceptance tests must fail closed. In particular, returning `Option::None`
/// here would turn a missing product artifact into a successful Rust test.
fn boot(contracts: &[String]) -> BaseVMImpl {
    if let [contract] = contracts {
        // Real Suite 4 execution requires admitted runtime and domain-load metadata.
        // HostEncoded is only used below to exercise the empty-import boundary.
        return ledger_supplied_vm_for(contract);
    }
    assert!(
        contracts.is_empty(),
        "this fixture admits one root contract"
    );
    let kernel = kernel_path();
    require_kernel_artifact(&kernel);
    for contract in contracts {
        require_contract_artifact(contract);
    }

    let mut vm = BaseVMImpl::new(
        "txplane-real".to_string(),
        "1.0".to_string(),
        "Real kernel end-to-end".to_string(),
        ExecutionStrategy::ComplianceFocused,
        MEMORY_SIZE,
    );
    let report = bootstrap_txplane(&mut vm, &kernel, contracts, &[]).unwrap_or_else(|error| {
        panic!(
            "required T1 real-kernel bring-up failed; kernel=`{kernel}`, contracts={contracts:?}: {error}"
        )
    });
    // The bring-up installs the entry configuration, so the VM is already at the
    // kernel entry with the guest's own stack preserved.
    assert_eq!(vm.get_state().pc, report.start_pc);
    assert_ne!(
        report.start_pc, report.kernel_entry.entry_pc,
        "the image's _start and the unified trap entry are different addresses"
    );
    assert_eq!(
        report.verified.len(),
        contracts.len(),
        "every contract must pass deployment verification"
    );
    vm
}

/// The whole loop, asserted structurally: the transaction completes, its effects are
/// sealable, and the guest's own exit code comes back.
#[test]
fn a_deployed_contract_completes_the_transaction() {
    let contract = contract_path("basic_fibonacci.txplane.elf");
    let mut vm = boot(std::slice::from_ref(&contract));

    let expected_entry = KernelEntryConfigV1::from_frozen_layout();
    let mut entry_stamp = Vec::new();
    vm.get_state_mut()
        .load_bytes(
            &mut entry_stamp,
            KernelEntryConfigV1::control_page_stamp_address(),
            KernelEntryConfigV1::BYTE_LEN as u32,
        )
        .expect("the kernel-only control page exposes the host stamp to KERNEL mode");
    assert_eq!(
        KernelEntryConfigV1::from_le_bytes(&entry_stamp),
        Some(expected_entry),
        "bootstrap must publish the exact frozen KernelEntryConfig before guest entry"
    );

    let status = vm.run_to_exit_status(MAX_STEPS);
    assert_eq!(
        status.class,
        VmExitClass::Completed,
        "the transaction must complete: {}",
        status.detail
    );
    assert!(
        status.effects_are_committable(),
        "a completed transaction's effects must be sealable"
    );

    let state = vm.get_state();
    // fib(10) with this contract's seeds is 144, and the kernel passes the guest's
    // own code through `KCALL_RETURN` → root termination.
    assert_eq!(state.exit_code, Some(144));
    assert_eq!(
        state.guest_termination,
        Some(VmExitClass::Completed),
        "the guest ended the transaction itself, in a committable class"
    );

    // The materials the guest handed to the EFFECT call reached the ledger, and the
    // class — not the materials — decided they may be sealed.
    let ended = state
        .termination
        .as_ref()
        .expect("the guest staged candidate effects");
    assert!(ended.committable());
    assert_eq!(ended.status, 144);
    assert_eq!(
        ended.cause,
        abi_term::TERM_CAUSE_ROOT_EXIT,
        "a root KCALL_RETURN is a root exit, not an internal abort"
    );
    assert!(
        ended.reclaim_permitted,
        "staged material must leave a permit behind, or the VM could never be reclaimed"
    );
}

/// The real kernel independently checks the host-owned entry stamp before it can
/// activate USER. Corrupting the stamp must therefore produce its stable internal
/// fail-stop instead of reaching the contract or returning an opaque error.
#[test]
fn a_corrupted_entry_config_stamp_fails_stop_before_user() {
    const ENTRY_CONFIG_EXIT_STATUS: u32 = 36;

    let contract = contract_path("basic_fibonacci.txplane.elf");
    let mut vm = boot(std::slice::from_ref(&contract));
    let stamp_address = KernelEntryConfigV1::control_page_stamp_address();
    let mut original_stamp = Vec::new();
    vm.get_state_mut()
        .load_bytes(
            &mut original_stamp,
            stamp_address,
            KernelEntryConfigV1::BYTE_LEN as u32,
        )
        .expect("bootstrap publishes a readable entry stamp before corruption");
    assert_eq!(
        KernelEntryConfigV1::from_le_bytes(&original_stamp),
        Some(KernelEntryConfigV1::from_frozen_layout())
    );
    vm.corrupt_published_byte_for_test(stamp_address)
        .expect("the test controller corrupts the authoritative entry stamp backing");

    let status = vm.run_to_exit_status(MAX_STEPS);
    assert_eq!(status.class, VmExitClass::KernelFault);
    let state = vm.get_state();
    assert!(
        status
            .detail
            .contains("KernelEntryConfig stamp SSOT mismatch"),
        "expected the entry configuration rejection reason: {}",
        status.detail
    );
    assert!(
        status.kernel_fail_stop.is_none(),
        "Suite 4 retires the public typed fail-stop HCALL"
    );
    assert!(!status.effects_are_committable());
    assert_eq!(
        state.registers[17], 0,
        "Suite 4 fail-stop uses invalid a7=0"
    );
    assert_eq!(state.registers[10], ENTRY_CONFIG_EXIT_STATUS);
    assert_eq!(state.exit_code, None);
    assert_eq!(state.guest_termination, None);
    assert_eq!(state.kernel_fail_stop, None);
    assert!(
        state.termination.is_none(),
        "trusted fail-stop must not stage or abort ledger materials"
    );
}

/// The embedder's bring-up: a ledger that already holds the transaction.
///
/// This is the shape a chain uses — its adapter encodes the transaction execution input
/// from its own package and chooses each `domain_image_handle`, so the host may neither
/// encode an input nor number the artifacts. Everything after that is identical, which
/// is what the port is for; running it here, against the real kernel, pins the API a
/// chain depends on without needing the chain.
fn ledger_supplied_vm() -> BaseVMImpl {
    ledger_supplied_vm_for(&contract_path("basic_fibonacci.txplane.elf"))
}

fn ledger_supplied_vm_for(contract: &str) -> BaseVMImpl {
    observed_vm_for(contract).0
}

fn observed_vm_for(contract: &str) -> (BaseVMImpl, stable_ledger::ResultProbe) {
    use riscv32_vm::core::{
        DeployedImage, DeploymentPolicyV1, DomainImageCache, EnvironmentSpec, ResourceRequestV1,
        RootCallSpec, Submission, TransactionSource, bootstrap_txplane_with,
        build_tx_execution_input, verify_deployment,
    };
    use txplane_abi::suite::stable_v1::{
        entry_abi::EntryAbiRecordV1,
        layout::TXPLANE_SLOT_IMAGE_OFFSET,
        ledger::{
            ContractImportV1, validate_tx_execution_input, validate_tx_execution_input_ready,
        },
    };

    let kernel = kernel_path();
    require_kernel_artifact(&kernel);
    require_contract_artifact(&contract);
    let kernel_elf =
        riscv32_vm::core::elf_loader::ElfParser::parse_file(&kernel).unwrap_or_else(|error| {
            panic!("required T1 kernel `{kernel}` is not a valid ELF: {error}")
        });
    let contract_elf = riscv32_vm::core::elf_loader::ElfParser::parse_file(&contract)
        .unwrap_or_else(|error| {
            panic!("required T1 contract `{contract}` is not a valid ELF: {error}")
        });

    let (artifact, mut plan) = stable_member::image(&contract_elf);
    let encoded = stable_member::transaction_input(
        &artifact,
        &mut plan,
        2,
        txplane_chain::sdk::encode_dynamic_entry_arguments(
            "fib",
            "fib_boot_with_params",
            &12u32.to_le_bytes(),
        ),
    );
    let input = validate_tx_execution_input(&encoded).unwrap();
    let import = input.contract_import(0).unwrap();

    let entry_abi_records = [EntryAbiRecordV1::demo_u32_in_u32_out(0, 2)];
    let runtime = riscv32_vm::core::ValidatedStableRuntimeImage::try_from(module_runtime_fixture(
        &kernel_elf,
    ))
    .expect("valid Suite 4 runtime");
    let image_handle = import.host_contract_record_handle;
    plan.domain_id = import.domain_id;
    plan.members[0].image_handle = image_handle;
    let result = stable_ledger::ResultProbe::default();

    const BUDGET: u64 = 500_000_000;
    let mut vm = BaseVMImpl::new(
        "txplane-embedded".to_string(),
        "1.0".to_string(),
        "Ledger-supplied transaction".to_string(),
        ExecutionStrategy::ComplianceFocused,
        MEMORY_SIZE,
    );
    let report = bootstrap_txplane_with(
        &mut vm,
        &kernel_elf,
        TransactionSource::Ledger {
            images: &[DeployedImage {
                domain_id: import.domain_id,
                image_handle,
                domain_load_handle: import.domain_load_handle,
                member_index: import.member_index,
                member_base_offset: import.member_base_offset,
                is_root: true,
                entry_abi_records: &entry_abi_records,
                creatable_object_types: &[],
                service_capability_bits: 0,
                artifact,
                label: "chain artifact 1".to_string(),
            }],
            domain_loads: &[plan],
            module_runtime: Some(riscv32_vm::core::module_runtime::RuntimeImageRef::Validated(&runtime)),
            ledger: Box::new(stable_ledger::ObservedLedger {
                ledger: ledger_mock::LedgerMock::new(encoded.clone(), BUDGET),
                result: result.clone(),
                imported: Default::default(),
            }),
            gas_limit: BUDGET,
        },
    )
    .unwrap_or_else(|error| {
        panic!(
            "required T1 ledger-supplied bring-up failed; kernel=`{kernel}`, contract=`{contract}`: {error}"
        )
    });

    assert_eq!(
        report.tx_input_bytes as usize,
        encoded.len(),
        "the report describes the ledger's input, not one the host made"
    );
    assert_eq!(report.domains, vec![(import.domain_id, image_handle)]);

    (vm, result)
}

#[test]
fn a_ledger_supplied_transaction_boots_the_same_way() {
    let mut vm = ledger_supplied_vm();

    let status = vm.run_to_exit_status(MAX_STEPS);
    assert_eq!(
        status.class,
        VmExitClass::Completed,
        "the transaction must complete: {}",
        status.detail
    );
    assert_eq!(vm.get_state().exit_code, Some(144));
    // The budget was the ledger's, and the interpreter spent from that one.
    assert!(
        vm.get_state().gas_left() < 500_000_000,
        "the interpreter must meter against the transaction's own budget"
    );
}

#[test]
fn raw_security_boot_rejects_unknown_target_before_module_publication() {
    use riscv32_vm::core::{TransactionSource, ValidatedStableRuntimeImage, bootstrap_txplane_with,
        module_runtime::{RuntimeImageRef, MODULE_IMAGE_POOL_ADDRESS}};
    use txplane_abi::suite::stable_v1::{artifact::canonical_module_digest,
        kernel_module::{KernelModuleDescriptorV1, KERNEL_MODULE_KIND_SECURITY}};
    let kernel = riscv32_vm::core::elf_loader::ElfParser::parse_file(&kernel_path()).unwrap();
    let mut raw = module_runtime_fixture(&kernel);
    let module = &mut std::sync::Arc::make_mut(&mut raw.modules)[0];
    module.module_kind = KERNEL_MODULE_KIND_SECURITY;
    module.abi_version = txplane_abi::suite::stable_v1::SECURITY_MODULE_ABI;
    std::sync::Arc::make_mut(&mut module.image)[..4].copy_from_slice(&0x00068067u32.to_le_bytes());
    let module_digest = canonical_module_digest(&module.image, 0, &[]);
    let kernel_digest = sha256_digest(kernel.data());
    let mut digests = [kernel_digest, module_digest];
    digests.sort_unstable();
    let mut header = ExecutionProfileV5::from_le_bytes(&raw.profile).unwrap();
    header.kernel_release_digest_ref = 1 + digests.iter().position(|digest| *digest == kernel_digest).unwrap() as u32;
    let offset = header.module_descriptor_table.offset as usize;
    let mut descriptor = KernelModuleDescriptorV1::from_le_bytes(&raw.profile[offset..]).unwrap();
    descriptor.module_kind = module.module_kind;
    descriptor.abi_version = module.abi_version;
    descriptor.code_digest_ref = 1 + digests.iter().position(|digest| *digest == module_digest).unwrap() as u32;
    raw.profile[offset..offset + KernelModuleDescriptorV1::BYTE_LEN].copy_from_slice(&descriptor.to_le_bytes());
    for (index, digest) in digests.iter().enumerate() {
        let offset = header.code_digest_table.offset as usize + index * CodeDigestV1::BYTE_LEN;
        raw.profile[offset..offset + CodeDigestV1::BYTE_LEN].copy_from_slice(digest);
    }
    let helper = txplane_abi::suite::stable_v1::hook::SecurityModuleHelperTableV2::canonical().to_le_bytes();
    let helper_offset = header.cost_schedule_table.offset;
    raw.profile.splice(helper_offset as usize..helper_offset as usize, helper);
    header.helper_table = ProfileTableRefV1::new(helper_offset, 1, helper.len() as u32);
    header.cost_schedule_table.offset += helper.len() as u32;
    header.resource_limits_table.offset += helper.len() as u32;
    header.total_size = raw.profile.len() as u32;
    raw.profile[..ExecutionProfileV5::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
    seal_execution_profile(&mut raw.profile).unwrap();
    let unbound = ValidatedStableRuntimeImage::try_from(raw.clone()).unwrap();
    for runtime in [RuntimeImageRef::Raw(&raw), RuntimeImageRef::Validated(&unbound)] {
        let mut vm = BaseVMImpl::new("raw-security".into(), "1".into(), "reject an unproven entry".into(),
            ExecutionStrategy::ComplianceFocused, MEMORY_SIZE);
        // No contract artifact is needed. Reject an invalid module before processing subsequent USER input.
        let error = bootstrap_txplane_with(&mut vm, &kernel, TransactionSource::Ledger {
            images: &[], domain_loads: &[], module_runtime: Some(runtime),
            ledger: Box::new(ledger_mock::LedgerMock::new(vec![], 1000)), gas_limit: 1000,
        }).unwrap_err();
        assert!(error.contains("static proof"), "{error}");
        assert!(vm.get_state().memory_views.global_binding(MODULE_IMAGE_POOL_ADDRESS).is_none());
    }
}

#[path = "../../../kernel/kernel_abi/src/l2/module_image_seal.rs"]
mod k20_image_seal;

#[test]
fn k20_real_kernel_rejects_corrupt_seal_and_table_before_user() {
    use riscv32_vm::core::test_support::{
        DiagnosticExecutionMode, TxPlaneExecutionObserver, TxPlaneTestController,
    };
    use riscv32_vm::core::{
        TransactionSource, ValidatedStableRuntimeImage, bootstrap_txplane_with,
        memory_view::KernelPageClass,
        module_runtime::{
            RuntimeImageRef, ACTIVE_PROFILE_ADDRESS, MODULE_IMAGE_POOL_ADDRESS,
        },
    };
    use txplane_abi::suite::stable_v1::execution_profile::{
        EXECUTION_PROFILE_ACTIVE_DIGEST_OFFSET, EXECUTION_PROFILE_SEAL_DIGEST_OFFSET,
    };
    let seal = k20_image_seal::ADDRESS;
    let row = k20_image_seal::HEADER_LEN as u32;

    // Both digests are checked before raw bytes become a trusted immutable
    // publication. A test-only Host overwrite of active_revision_digest after
    // publication bypasses that trust boundary; it is not a Guest write and
    // does not require the Kernel to hash the whole Profile again each boot.
    let kernel = riscv32_vm::core::elf_loader::ElfParser::parse_file(&kernel_path()).unwrap();
    let original = module_runtime_fixture(&kernel);
    let module_count = ExecutionProfileV5::decode_and_validate(&original.profile)
        .expect("the fixture Profile is valid")
        .module_descriptor_table
        .count as usize;
    assert!(module_count < k20_image_seal::MAX_ENTRIES);
    let seal_tail = k20_image_seal::HEADER_LEN + module_count * k20_image_seal::ROW_LEN;
    let table_tail = 16 + module_count * k20_image_seal::LOADED_ROW_LEN;
    let table_len = 16 + k20_image_seal::MAX_ENTRIES * k20_image_seal::LOADED_ROW_LEN;
    let table_address = riscv32_vm::core::module_runtime::LOADED_MODULE_TABLE_ADDRESS;
    assert!(seal_tail + 16 <= k20_image_seal::BYTE_LEN && table_tail + 16 <= table_len);
    for (name, offsets, expected_error) in [
        (
            "active-revision-digest",
            &[EXECUTION_PROFILE_ACTIVE_DIGEST_OFFSET][..],
            "DigestMismatch",
        ),
        (
            "profile-seal-digest",
            &[EXECUTION_PROFILE_SEAL_DIGEST_OFFSET][..],
            "ProfileSealMismatch",
        ),
        (
            "both-profile-digests",
            &[
                EXECUTION_PROFILE_ACTIVE_DIGEST_OFFSET,
                EXECUTION_PROFILE_SEAL_DIGEST_OFFSET,
            ][..],
            "DigestMismatch",
        ),
    ] {
        let mut raw = original.clone();
        for &offset in offsets {
            raw.profile[offset] ^= 1;
        }
        ExecutionProfileV5::decode_and_validate(&raw.profile)
            .expect("digest corruption leaves the raw Profile structurally valid");
        let error = ValidatedStableRuntimeImage::try_from(raw.clone()).unwrap_err();
        assert!(error.contains(expected_error), "{name}: {error}");

        let observer = TxPlaneExecutionObserver::new();
        let result = stable_ledger::ResultProbe::default();
        let mut vm = BaseVMImpl::new(
            "k20-raw-profile".into(),
            "1".into(),
            "Profile admission boundary".into(),
            ExecutionStrategy::ComplianceFocused,
            MEMORY_SIZE,
        );
        vm.attach_test_support(1, observer.clone(), TxPlaneTestController::new());
        let error = bootstrap_txplane_with(
            &mut vm,
            &kernel,
            TransactionSource::Ledger {
                images: &[],
                domain_loads: &[],
                module_runtime: Some(RuntimeImageRef::Raw(&raw)),
                ledger: Box::new(stable_ledger::ObservedLedger {
                    ledger: ledger_mock::LedgerMock::new(vec![], 1000),
                    result: result.clone(),
                    imported: Default::default(),
                }),
                gas_limit: 1000,
            },
        )
        .unwrap_err();
        assert!(error.contains(expected_error), "{name}: {error}");
        // Bootstrap may reserve writable metadata pages, but must not publish
        // a sealed Profile/KMS3 mapping or any module before admission succeeds.
        for address in [ACTIVE_PROFILE_ADDRESS, seal] {
            assert!(
                !vm.get_state()
                    .memory_views
                    .global_binding(address)
                    .is_some_and(|binding| binding.kernel_page == Some(KernelPageClass::ReadOnly)),
                "{name}: rejected Profile acquired a trusted publication"
            );
        }
        assert!(
            vm.get_state()
                .memory_views
                .global_binding(MODULE_IMAGE_POOL_ADDRESS)
                .is_none(),
            "{name}: rejected Profile published module bytes"
        );
        assert!(
            vm.get_state().termination.is_none() && result.borrow().is_none(),
            "{name}: must not stage effects"
        );
        assert!(
            observer
                .snapshot()
                .iter()
                .all(|event| event.mode != Some(DiagnosticExecutionMode::User)),
            "{name}: USER ran"
        );
    }

    // The validated publication keeps both fields immutable through ordinary
    // VM memory APIs. Exercise the actual write path, not the Host-only
    // corruption hook used by the independent binding checks below.
    let mut vm = ledger_supplied_vm();
    for offset in [
        EXECUTION_PROFILE_ACTIVE_DIGEST_OFFSET,
        EXECUTION_PROFILE_SEAL_DIGEST_OFFSET,
    ] {
        let address = ACTIVE_PROFILE_ADDRESS + offset as u32;
        let mut before = Vec::new();
        vm.get_state_mut()
            .load_bytes(&mut before, address, 1)
            .unwrap();
        assert!(
            vm.get_state_mut()
                .store_bytes(&[before[0] ^ 1], address, 1)
                .is_err(),
            "Profile digest at +{offset} must be read-only"
        );
        let mut after = Vec::new();
        vm.get_state_mut()
            .load_bytes(&mut after, address, 1)
            .unwrap();
        assert_eq!(
            after, before,
            "denied write changed Profile digest at +{offset}"
        );
    }
    assert!(
        vm.get_state_mut()
            .memory_views
            .unbind_global(ACTIVE_PROFILE_ADDRESS, 1)
            .is_err(),
        "the Profile publication must remain pinned"
    );

    // Header/version, readiness, both generations, revision/config identity,
    // entry, length, full SHA and the independently carried loaded directory.
    // KMS3 binds profile_seal_digest (+268); active_revision_digest (+32) is
    // checked at raw admission and protected by the immutable mapping above.
    for (name, address) in [
        ("magic", seal),
        ("version", seal + 4),
        ("ready", seal + 24),
        ("table-generation", seal + 16),
        ("seal-generation", seal + 20),
        ("revision", seal + 32),
        ("config-version", seal + 64),
        ("entry", seal + row + 20),
        ("length", seal + row + 40),
        ("full-sha", seal + row + 48),
        (
            "loaded-row",
            riscv32_vm::core::module_runtime::LOADED_MODULE_TABLE_ADDRESS + 16,
        ),
        (
            "profile-seal-digest",
            ACTIVE_PROFILE_ADDRESS + EXECUTION_PROFILE_SEAL_DIGEST_OFFSET as u32,
        ),
        // The real RV32 implementation must reject nonzero unused bytes at
        // the start/end of a four-word group and at the final byte. Derive the
        // unused ranges from this fixture, not an assumed module count.
        ("seal-tail-first", seal + seal_tail as u32),
        ("seal-tail-four-word-end", seal + seal_tail as u32 + 15),
        ("seal-tail-last", seal + k20_image_seal::BYTE_LEN as u32 - 1),
        ("loaded-tail-first", table_address + table_tail as u32),
        (
            "loaded-tail-four-word-end",
            table_address + table_tail as u32 + 15,
        ),
        ("loaded-tail-last", table_address + table_len as u32 - 1),
    ] {
        let mut vm = ledger_supplied_vm();
        let observer = TxPlaneExecutionObserver::new();
        vm.attach_test_support(1, observer.clone(), TxPlaneTestController::new());
        // Explicit test-only Host corruption; ordinary guest APIs cannot write
        // or replace the sealed mapping. This is not a compatibility fallback.
        vm.corrupt_published_byte_for_test(address)
            .expect("corrupt the authoritative sealed mapping");
        let status = vm.run_to_exit_status(MAX_STEPS);
        assert_eq!(
            status.class,
            VmExitClass::KernelFault,
            "{name}: {}",
            status.detail
        );
        assert!(
            vm.get_state().termination.is_none(),
            "{name}: must not stage effects"
        );
        assert!(
            observer
                .snapshot()
                .iter()
                .all(|event| event.mode != Some(DiagnosticExecutionMode::User)),
            "{name}: USER ran"
        );
    }
}

#[test]
fn k20_real_kernel_replay_preserves_result_and_stack_margin() {
    use riscv32_vm::core::test_support::{TxPlaneExecutionObserver, TxPlaneTestController};
    let mut baseline = None;
    let mut peak = 0;
    for _ in 0..20 {
        let (mut vm, result_probe) = observed_vm_for(&contract_path("basic_fibonacci.txplane.elf"));
        let observer = TxPlaneExecutionObserver::new();
        vm.attach_test_support(1, observer.clone(), TxPlaneTestController::new());
        let status = vm.run_to_exit_status(MAX_STEPS);
        assert_eq!(
            status.class,
            VmExitClass::Completed,
            "{}; terminal={:?}",
            status.detail,
            result_probe.borrow()
        );
        let result = (vm.get_state().exit_code, vm.get_state().gas_left());
        assert_eq!(result.0, Some(144));
        let terminal = result_probe.borrow();
        let terminal = terminal
            .as_ref()
            .expect("real ledger staged the root result");
        assert_eq!(terminal.class, ledger_mock::TerminalClass::Staged);
        let effects = abi_effect::validate_effect_stage_request(&terminal.request).unwrap();
        let events = effects.event_materials().collect::<Vec<_>>();
        assert_eq!(events.len(), 1, "Fib println must survive real Kernel event admission");
        assert_eq!((events[0].source_frame_id, events[0].emitter_contract_handle,
                    events[0].event_type), (0, 0, 1));
        assert_eq!(terminal.borrowed, vec![
            b"txplane-runtime.println".to_vec(),
            b"Fibonacci 12 is 144\n".to_vec(),
            144u32.to_le_bytes().to_vec(),
        ], "the declared event and root result must reach the Ledger unchanged");
        assert_eq!(
            terminal.borrowed.last().expect("Fib result"),
            &144u32.to_le_bytes()
        );
        assert_eq!(*baseline.get_or_insert(result), result);
        peak = peak.max(
            observer
                .kernel_stack_peak_bytes()
                .expect("real instruction samples"),
        );
    }
    let capacity = txplane_abi::suite::stable_v1::layout::gate::KERNEL_IMAGE_LAYOUT_V1.stack_size;
    eprintln!(
        "K20_REAL_REPLAY runs=20 peak_bytes={peak} capacity={capacity} margin_bytes={}",
        i64::from(capacity) - i64::from(peak)
    );
    assert!(
        peak <= capacity - 256,
        "fixed GK stack needs at least 256 B observed margin: {peak}"
    );
}

/// L5, the simplest closed loop: every leg of the round trip, on the real kernel.
///
/// The other cases here assert the *outcome*. This one asserts the *path*, because a
/// transaction could in principle report 144 while skipping a leg — the exit code
/// alone does not say that user code ever ran, or that its KCALL crossed the gate.
/// Each leg is asserted through the evidence it necessarily leaves behind:
///
/// ```text
/// HCALL_STATE_IMPORT_TX  -> the host's import was consumed
/// HCALL_MEMORY_BATCH     -> a view owns slot 0, with the image projected U|R|X
///   (incl. MAP_IMAGE)
/// HCALL_CONTEXT          -> mode became USER; the contract's own bytes executed
/// user KCALL -> gate     -> TrapRecordV1 on the control page: cause=Kcall, a7=KCALL_RETURN
/// HCALL_EFFECT_STAGE     -> materials staged in a committable class
/// ```
#[test]
fn the_round_trip_crosses_every_leg_of_the_gate() {
    let contract = contract_path("basic_fibonacci.txplane.elf");
    let mut vm = boot(std::slice::from_ref(&contract));

    let status = vm.run_to_exit_status(MAX_STEPS);
    assert_eq!(
        status.class,
        VmExitClass::Completed,
        "the round trip must finish: {}",
        status.detail
    );
    let state = vm.get_state();

    // Leg 1 — the kernel claimed the transaction execution input. The one import is
    // consumed, so the kernel learned what was deployed through the documented
    // channel rather than by reading its own memory.
    let ledger = state
        .ledger
        .as_ref()
        .expect("the host installed a ledger for the transaction");
    assert!(
        !ledger.can_import(),
        "the kernel never claimed HCALL_STATE_IMPORT_TX"
    );

    // Leg 2 — the kernel prepared the root slot through the memory family. The view
    // it asked for exists, owns slot 0, and carries the image the host verified.
    let profile = abi_layout::ADDRESS_SPACE_PROFILE_V1;
    let slot_base = profile.slot_base(abi_core::SLOT_ID_ROOT).unwrap();
    let root_view = (1..16)
        .find(|view| {
            state
                .memory_views
                .resolve_view(*view)
                .is_some_and(|meta| meta.owner_slot == abi_core::SLOT_ID_ROOT)
        })
        .expect("the kernel created a view owning the root slot");
    let submission = riscv32_vm::core::elf_loader::ElfParser::parse_file(&contract)
        .expect("source member parses");
    let (artifact, plan) = stable_member::image(&submission);
    let image_base = slot_base + plan.members[0].member_base_offset;
    assert!(
        state
            .memory_views
            .validate_user_range(
                root_view,
                image_base,
                4,
                riscv32_vm::core::AccessKind::Execute
            )
            .is_ok(),
        "the contract's code is not executable in the slot's own view"
    );
    assert!(
        state
            .memory_views
            .validate_user_range(
                root_view,
                image_base,
                4,
                riscv32_vm::core::AccessKind::Write
            )
            .is_err(),
        "W^X: the code page must not be writable"
    );
    let stack_window = state.memory_views.resolve_view(root_view).unwrap();
    assert!(
        stack_window.stack_top > stack_window.stack_base,
        "MAP_IMAGE must have recorded the slot's stack window on its view"
    );

    // Leg 3 — what the slot would fetch is the deployed artifact's code, byte for
    // byte. Re-verifying the submission here is the point: the comparison is against
    // the canonical artifact, not against whatever the host happened to place.
    let (_, code) = artifact
        .section(abi_domain_image::section_kind::CODE)
        .expect("the artifact has code");
    // Contract pages are not identity-mapped: MAP_IMAGE binds the artifact's own
    // span at the slot VA, so the bytes are read through that binding. Resolving it
    // is part of the assertion — an unbound VA has no backend address at all.
    let backend = state
        .memory_views
        .kernel_backend_address(image_base, 64)
        .expect("the slot's code VA resolves to a backend page")[0]
        .0;
    for (offset, expected) in code.iter().enumerate().take(64) {
        assert_eq!(
            state.memory.load_byte(backend + offset as u32).unwrap(),
            *expected,
            "code byte {offset} differs from the artifact"
        );
    }
    // And the entry the kernel was told to jump to is inside that code.
    assert!(
        artifact.header.domain_entry_offset < artifact.header.layout.code_size,
        "the domain entry must land in the code region"
    );

    // Leg 4 — the contract's KCALL crossed the gate. The interpreter, not the kernel,
    // wrote this record, and it is the only authority on the delivery.
    let control_page =
        abi_layout::derive_kernel_entry(profile.kernel_base, &abi_layout::KERNEL_IMAGE_LAYOUT_V1)
            .expect("layout derives")
            .control_page_va;
    let mut record_bytes = Vec::new();
    vm.get_state_mut()
        .load_bytes(
            &mut record_bytes,
            control_page,
            abi_trap::TrapRecordV1::BYTE_LEN as u32,
        )
        .expect("the control page is backed");
    let record =
        abi_trap::TrapRecordV1::from_le_bytes(&record_bytes).expect("a record was delivered");
    assert_eq!(
        record.cause,
        abi_trap::TrapCause::Kcall as u32,
        "the last delivery was not a KCALL"
    );
    // The named KCall identifier comes from the frozen ABI. The
    // interpreter never interprets them — it classifies on A7[31] alone (§8 invariant 11).
    // So this asserts *what the contract sent*, which is evidence the gate delivered the
    // guest's own register file, and it follows the frozen ABI rather than a literal.
    assert_eq!(
        record.gpr[17],
        abi_kcall::KCALL_RETURN,
        "the KCALL that reached the kernel was not KCALL_RETURN"
    );
    assert!(
        record.trap_pc >= image_base && record.trap_pc < slot_base + profile.slot_span,
        "the KCALL came from outside the root slot: 0x{:08X}",
        record.trap_pc
    );
    assert_eq!(record.gpr[0], 0, "x0 is always written as zero");

    // Leg 5 — the kernel ended the transaction through the effect family, the ledger
    // took the materials, and the class it chose is what makes them sealable.
    let ended = vm
        .get_state()
        .termination
        .as_ref()
        .expect("the kernel staged candidate effects");
    assert!(ended.committable());
    assert_eq!(ended.status, 144, "the guest's own exit code");
    assert_eq!(
        ended.cause,
        abi_term::TERM_CAUSE_ROOT_EXIT,
        "a root KCALL_RETURN is a root exit"
    );
    assert_ne!(
        ended.receipt, [0u8; 32],
        "the ledger acknowledged what it took"
    );

    // And the run was metered: the real kernel's own instructions and HCALLs came out
    // of the transaction's balance, not just the probe's (T1 §4.2).
    let state = vm.get_state();
    assert!(
        state.gas_left() > 0 && state.gas_left() < u64::MAX,
        "the balance must have moved: 0x{:X}",
        state.gas_left()
    );
    assert!(
        ended.gas_spent > 0,
        "and the chain's share of it must be accounted for"
    );

    // Leg 6 — and the VM goes back to the ledger through the barrier, which only the
    // permit that effect call issued admits (T4 §7.3).
    assert!(ended.reclaim_permitted);
    vm.reclaim().expect("the permit admits reclamation");
}

/// A transaction with nothing deployed still boots, and the kernel finds no input to
/// claim rather than reading a deployment header out of its own memory.
#[test]
fn a_host_with_no_contracts_leaves_the_import_empty() {
    let mut vm = boot(&[]);
    assert!(
        vm.get_state().ledger.is_none(),
        "no contracts means no transaction to serve"
    );

    // The kernel claims nothing, falls through to its legacy path and stops there;
    // what matters is that it never reached USER mode on an empty transaction.
    let status = vm.run_to_exit_status(MAX_STEPS);
    assert_ne!(
        status.class,
        VmExitClass::Completed,
        "an empty transaction must not report a completed one"
    );
}

/// The control page is kernel read-only: the interpreter publishes `TrapRecordV1`
/// through the backend binding, so a writable one would let the kernel forge the
/// record it is about to be handed.
#[test]
fn the_control_page_is_read_only_to_the_kernel() {
    let vm = boot(&[]);
    let control_page = abi_layout::derive_kernel_entry(
        abi_layout::ADDRESS_SPACE_PROFILE_V1.kernel_base,
        &abi_layout::KERNEL_IMAGE_LAYOUT_V1,
    )
    .expect("layout derives")
    .control_page_va;

    let binding = vm
        .get_state()
        .memory_views
        .global_binding(control_page)
        .expect("the control page is bound");
    assert_eq!(binding.perm, abi_core::PAGE_R);
    assert!(
        vm.get_state()
            .memory_views
            .validate_kernel_range(control_page, 4, riscv32_vm::core::AccessKind::Write)
            .is_err(),
        "KERNEL must not be able to write the control page"
    );
}

/// A real ET_DYN contract with a valid NOP entry followed by an all-zero trap
/// word. Zero padding is deployable but faults if executed; a zero entry itself
/// is correctly rejected before a USER view exists.
struct TemporaryContract(PathBuf);

impl TemporaryContract {
    fn faulting_entry_from(source: &str) -> Self {
        require_contract_artifact(source);
        let mut bytes = std::fs::read(source).unwrap_or_else(|error| {
            panic!("failed to read required T1 contract `{source}`: {error}")
        });
        patch_elf_entry_instructions(&mut bytes, &[0x0000_0013, 0]).unwrap_or_else(|error| {
            panic!("cannot build the T1 USER-fault contract from `{source}`: {error}")
        });

        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock must be after the Unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "txplane-t1-user-fault-{}-{unique}.elf",
            std::process::id()
        ));
        std::fs::write(&path, bytes).unwrap_or_else(|error| {
            panic!(
                "failed to write temporary T1 USER-fault contract `{}`: {error}",
                path.display()
            )
        });
        Self(path)
    }

    fn as_string(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for TemporaryContract {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn patch_elf_entry_instructions(bytes: &mut [u8], instructions: &[u32]) -> Result<(), String> {
    const ELF32_HEADER_SIZE: usize = 52;
    const PROGRAM_HEADER_SIZE: usize = 32;
    const PT_LOAD: u32 = 1;
    const PF_X: u32 = 1;

    if bytes.len() < ELF32_HEADER_SIZE
        || bytes.get(0..4) != Some(b"\x7fELF")
        || bytes[4] != 1
        || bytes[5] != 1
    {
        return Err("expected an ELF32 little-endian image".to_string());
    }

    let word = |offset: usize| -> Result<u32, String> {
        let raw: [u8; 4] = bytes
            .get(offset..offset + 4)
            .ok_or_else(|| format!("ELF word at offset {offset} is truncated"))?
            .try_into()
            .expect("four-byte slice");
        Ok(u32::from_le_bytes(raw))
    };
    let half = |offset: usize| -> Result<u16, String> {
        let raw: [u8; 2] = bytes
            .get(offset..offset + 2)
            .ok_or_else(|| format!("ELF half-word at offset {offset} is truncated"))?
            .try_into()
            .expect("two-byte slice");
        Ok(u16::from_le_bytes(raw))
    };

    let patch_len = u32::try_from(instructions.len())
        .ok()
        .and_then(|len| len.checked_mul(4))
        .ok_or_else(|| "entry patch is too large".to_string())?;
    let entry = word(24)?;
    let phoff = usize::try_from(word(28)?)
        .map_err(|_| "program-header offset does not fit the host".to_string())?;
    let phentsize = usize::from(half(42)?);
    let phnum = usize::from(half(44)?);
    if phentsize < PROGRAM_HEADER_SIZE {
        return Err(format!(
            "ELF program-header entry is {phentsize} bytes, expected at least {PROGRAM_HEADER_SIZE}"
        ));
    }

    for index in 0..phnum {
        let base = phoff
            .checked_add(
                index
                    .checked_mul(phentsize)
                    .ok_or_else(|| "program-header table overflows".to_string())?,
            )
            .ok_or_else(|| "program-header table overflows".to_string())?;
        let p_type = word(base)?;
        let file_offset = word(base + 4)?;
        let vaddr = word(base + 8)?;
        let file_size = word(base + 16)?;
        let flags = word(base + 24)?;
        let Some(entry_end) = entry.checked_add(patch_len) else {
            return Err("ELF entry instruction wraps the RV32 address space".to_string());
        };
        let Some(segment_end) = vaddr.checked_add(file_size) else {
            return Err(format!("PT_LOAD {index} wraps the RV32 address space"));
        };
        if p_type != PT_LOAD || flags & PF_X == 0 || entry < vaddr || entry_end > segment_end {
            continue;
        }

        let within_segment = entry - vaddr;
        let patch_offset_u32 = file_offset
            .checked_add(within_segment)
            .ok_or_else(|| "entry file offset overflows".to_string())?;
        let patch_offset = usize::try_from(patch_offset_u32)
            .map_err(|_| "entry file offset does not fit the host".to_string())?;
        let destination = bytes
            .get_mut(patch_offset..patch_offset + patch_len as usize)
            .ok_or_else(|| "entry instruction lies outside the ELF file".to_string())?;
        for (word, instruction) in destination.chunks_exact_mut(4).zip(instructions) {
            word.copy_from_slice(&instruction.to_le_bytes());
        }
        return Ok(());
    }

    Err(format!(
        "entry 0x{entry:08X} is not backed by an executable PT_LOAD"
    ))
}

/// A real USER physical fault must cross the same trusted gate and end through the
/// kernel's abort HCALL. It must never be misreported as a successful transaction.
#[test]
fn t1_real_kernel_user_fault_round_trip() {
    let source = contract_path("basic_fibonacci.txplane.elf");
    let fault_contract = TemporaryContract::faulting_entry_from(&source);
    let contract = fault_contract.as_string();
    let mut vm = boot(std::slice::from_ref(&contract));

    let status = vm.run_to_exit_status(MAX_STEPS);
    assert_eq!(
        status.class,
        VmExitClass::UserError,
        "the real kernel must normalize the USER illegal instruction: {}",
        status.detail
    );
    assert!(
        !status.effects_are_committable(),
        "a USER physical fault must never leave committable effects"
    );

    let state = vm.get_state();
    assert_eq!(state.guest_termination, Some(VmExitClass::UserError));
    let ended = state
        .termination
        .as_ref()
        .expect("the real kernel must end a USER fault through HCALL_EFFECT_ABORT");
    assert!(!ended.committable());
    assert_eq!(
        ended.cause,
        abi_effect::FAILURE_USER_TRAP,
        "the abort material must identify a USER trap"
    );
    assert_eq!(
        ended.status,
        abi_status::STATUS_USER_FAULT as u32,
        "the kernel must preserve the frozen USER-fault status"
    );
    assert_eq!(state.exit_code, Some(ended.status));
}
