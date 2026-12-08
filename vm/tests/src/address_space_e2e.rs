//! Mandatory real-artifact acceptance test for T2.
//!
//! Missing or incompatible artifacts are product acceptance failures. This target
//! deliberately has no `ignore`, early-success return, address relocation, or mock
//! kernel fallback.

mod stable_member;
use std::path::{Path, PathBuf};

use riscv32_vm::core::elf_loader::{ElfParser, loadable_va_mappings};
use riscv32_vm::core::{
    AccessKind, BaseVM, BaseVMImpl, DeployedImage, DeploymentPolicyV1, DomainImageCache,
    EnvironmentSpec, ExecutionStrategy, ResourceRequestV1, RootCallSpec, StableRuntimeImage,
    Submission, TransactionSource, VmExitClass, bootstrap_txplane_with, build_tx_execution_input,
    kernel_image_shape_ok, verify_deployment,
};
use txplane_abi::suite::stable_v1::core::{PAGE_W, PAGE_X, SLOT_ID_ROOT};
use txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1;
use txplane_abi::suite::stable_v1::{
    artifact::sha256_digest,
    entry_abi::EntryAbiRecordV1,
    execution_profile::{
        COST_KEY_EFFECT_OBSERVE_V1, CodeDigestV1, ExecutionProfileV5, HostWorkCostEntryV1,
        KCallTableEntryV2, ProfileTableRefV1, ResourceLimitsV1, seal_execution_profile,
    },
    kcall::BUILTIN_KCALL_IDS,
    layout::TXPLANE_SLOT_IMAGE_OFFSET,
    ledger::{ContractImportV1, validate_tx_execution_input, validate_tx_execution_input_ready},
};

const MEMORY_SIZE: usize = 0x1_0000_0000;
const MAX_STEPS: u32 = 10_000_000;
const GAS_BUDGET: u64 = 500_000_000;

/// Build the smallest sealed Suite 4 runtime accepted by the current Kernel.
///
/// This belongs to the VM-only Ledger fixture. The real chain derives the same
/// information from its active KernelRelease/configuration and remains covered by
/// the separate chain end-to-end suite.
fn module_runtime_fixture(kernel: &riscv32_vm::core::elf_loader::ElfFile) -> StableRuntimeImage {
    let digest_offset = ExecutionProfileV5::BYTE_LEN;
    let kcall_offset = digest_offset + CodeDigestV1::BYTE_LEN;
    let cost_offset = kcall_offset + BUILTIN_KCALL_IDS.len() * KCallTableEntryV2::BYTE_LEN;
    let limits_offset = cost_offset + HostWorkCostEntryV1::BYTE_LEN;
    let total = limits_offset + ResourceLimitsV1::BYTE_LEN;

    let mut profile = ExecutionProfileV5::empty(total as u32);
    profile.config_version_lo = 1;
    profile.kernel_release_digest_ref = 1;
    profile.code_digest_table =
        ProfileTableRefV1::new(digest_offset as u32, 1, CodeDigestV1::BYTE_LEN as u32);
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
    blob[digest_offset..kcall_offset].copy_from_slice(&sha256_digest(kernel.data()));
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
        modules: Vec::new().into(),
    };
    runtime
        .validate()
        .expect("the T2 Ledger fixture publishes a valid Suite 4 runtime");
    runtime
}

fn required_file(path: &Path, role: &str, hint: &str) {
    let metadata = std::fs::metadata(path).unwrap_or_else(|error| {
        panic!(
            "required T2 {role} artifact unavailable at `{}`: {error}; {hint}",
            path.display()
        )
    });
    assert!(
        metadata.is_file(),
        "required T2 {role} is not a file: `{}`; {hint}",
        path.display()
    );
    assert!(
        metadata.len() > 0,
        "required T2 {role} is empty: `{}`; {hint}",
        path.display()
    );
}

fn artifact_paths() -> (PathBuf, PathBuf) {
    let kernel = std::env::var_os("TXPLANE_KERNEL_ELF")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../kernel/kernel.elf")
        });
    let contract = std::env::var_os("TXPLANE_CONTRACT_ELF")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("TXPLANE_CONTRACT_DIR")
                .map(|directory| PathBuf::from(directory).join("basic_fibonacci.txplane.elf"))
        })
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../contract-examples/txplane_fib_entry/modules/fib/out/fib.so")
        });
    (kernel, contract)
}

#[derive(Debug, PartialEq, Eq)]
struct RunEvidence {
    class: VmExitClass,
    exit_code: Option<u32>,
    gas_left: u64,
    root_view: u32,
    root_code_backend: u32,
}

fn run_once(kernel: &Path, contract: &Path) -> RunEvidence {
    let kernel_elf = ElfParser::parse_file(kernel)
        .unwrap_or_else(|error| panic!("required T2 Kernel ELF does not parse: {error}"));
    let contract_elf = ElfParser::parse_file(contract)
        .unwrap_or_else(|error| panic!("required T2 PIC ELF does not parse: {error}"));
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
    let member_base_offset = import.member_base_offset;

    let runtime = riscv32_vm::core::ValidatedStableRuntimeImage::try_from(module_runtime_fixture(
        &kernel_elf,
    ))
    .expect("valid Suite 4 runtime");
    let entry_abi_records = [EntryAbiRecordV1::demo_u32_in_u32_out(0, 2)];
    let image_handle = import.host_contract_record_handle;
    let mut vm = BaseVMImpl::new(
        "t2-real".into(),
        "1".into(),
        "mandatory Kernel + PIC round trip".into(),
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
                label: contract.display().to_string(),
            }],
            domain_loads: &[plan],
            module_runtime: Some(
                riscv32_vm::core::module_runtime::RuntimeImageRef::Validated(&runtime),
            ),
            ledger: Box::new(ledger_mock::LedgerMock::new(encoded, GAS_BUDGET)),
            gas_limit: GAS_BUDGET,
        },
    )
    .unwrap_or_else(|error| {
        panic!(
            "required T2 bring-up failed; kernel=`{}`, PIC=`{}`: {error}",
            kernel.display(),
            contract.display()
        )
    });
    assert_eq!(
        report.verified.len(),
        1,
        "the real PIC bypassed deployment verification"
    );
    assert_eq!(
        report.domains.len(),
        1,
        "the execution package did not publish one image handle"
    );

    let status = vm.run_to_exit_status(MAX_STEPS);
    assert_eq!(
        status.class,
        VmExitClass::Completed,
        "real Kernel/PIC round trip did not complete: {}",
        status.detail
    );
    assert!(status.effects_are_committable());
    let state = vm.get_state();
    let slot_base = ADDRESS_SPACE_PROFILE_V1.slot_base(SLOT_ID_ROOT).unwrap();
    let root_view = (1..64)
        .find(|view| {
            state
                .memory_views
                .resolve_view(*view)
                .is_some_and(|metadata| metadata.owner_slot == SLOT_ID_ROOT)
        })
        .expect("Kernel did not CREATE the root MemoryView");
    let image_base = slot_base + member_base_offset;
    assert!(
        state
            .memory_views
            .validate_user_range(root_view, image_base, 4, AccessKind::Execute)
            .is_ok()
    );
    assert!(
        state
            .memory_views
            .validate_user_range(root_view, image_base, 4, AccessKind::Write)
            .is_err()
    );
    let root_code_backend = state
        .memory_views
        .global_binding(image_base)
        .expect("root code binding")
        .backend_page;
    let termination = state
        .termination
        .as_ref()
        .expect("effect path did not terminate transaction");
    assert!(termination.committable());
    assert_ne!(termination.receipt, [0u8; 32]);
    RunEvidence {
        class: status.class,
        exit_code: state.exit_code,
        gas_left: state.gas_left(),
        root_view,
        root_code_backend,
    }
}

#[test]
fn t2_real_kernel_pic_round_trip_is_mandatory() {
    let (kernel_path, contract_path) = artifact_paths();
    required_file(
        &kernel_path,
        "CallGate Kernel",
        "build the current kernel for the frozen 0xFC000000 profile and set TXPLANE_KERNEL_ELF",
    );
    required_file(
        &contract_path,
        "ET_DYN PIC",
        "set TXPLANE_CONTRACT_ELF or TXPLANE_CONTRACT_DIR",
    );

    let kernel = ElfParser::parse_file(&kernel_path)
        .unwrap_or_else(|error| panic!("required T2 Kernel ELF does not parse: {error}"));
    let contract = ElfParser::parse_file(&contract_path)
        .unwrap_or_else(|error| panic!("required T2 PIC ELF does not parse: {error}"));
    assert_eq!(
        contract.header_type(),
        3,
        "required domain artifact is not ET_DYN/PIC"
    );
    kernel_image_shape_ok(&kernel_path.to_string_lossy()).unwrap_or_else(|error| {
        panic!(
            "required T2 Kernel does not match frozen AddressSpaceProfileV1: {error}; \
             do not relocate it in the test"
        )
    });
    let mappings = loadable_va_mappings(&kernel, 0);
    assert!(!mappings.is_empty(), "Kernel has no PT_LOAD mapping");
    assert!(
        mappings
            .iter()
            .all(|(_, _, perm)| perm & (PAGE_W as u32 | PAGE_X as u32)
                != (PAGE_W as u32 | PAGE_X as u32)),
        "Kernel contains a writable+executable PT_LOAD"
    );
    assert!(
        mappings.iter().map(|(start, _, _)| *start).min().unwrap()
            >= ADDRESS_SPACE_PROFILE_V1.kernel_base,
        "Kernel mappings start below the frozen kernel region"
    );

    let cold = run_once(&kernel_path, &contract_path);
    let repeat = run_once(&kernel_path, &contract_path);
    assert_eq!(
        cold.class, repeat.class,
        "repeat execution changed exit class"
    );
    assert_eq!(
        cold.exit_code, repeat.exit_code,
        "repeat execution changed guest result"
    );
    assert_eq!(
        cold.gas_left, repeat.gas_left,
        "repeat execution changed logical gas"
    );
    assert_eq!(
        cold.root_view, repeat.root_view,
        "opaque-id allocation became nondeterministic"
    );
    assert_eq!(
        cold.root_code_backend, repeat.root_code_backend,
        "immutable placement became nondeterministic"
    );
}
