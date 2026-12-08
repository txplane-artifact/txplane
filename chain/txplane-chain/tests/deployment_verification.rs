//! Chain-side RV32 deployment verification.

#[path = "../../../vm/tests/fixtures/source.rs"]
mod source;

use chain_vm_mock::NeverRuns;
use std::collections::BTreeMap;

use txplane_chain::{
    ErrorCode, RunnerConfig, TransactionRunner,
    abi::{
        ArgumentLayout, Artifact, ArtifactFormat, ArtifactKind, EffectAuthority, EntryAbi,
        ExecutionProfile, ExecutionTarget, ReceiptStatus, VmKind,
    },
    sdk::TransactionBuilder,
};

const LIMIT: u64 = 10_000;

fn runner() -> TransactionRunner<NeverRuns> {
    let mut runner = TransactionRunner::new(
        NeverRuns,
        RunnerConfig {
            max_resource_limit: LIMIT,
            ..RunnerConfig::default()
        },
    )
    .expect("runner");
    runner
        .register_artifact(Artifact::new(
            1,
            ArtifactKind::KernelImage,
            ArtifactFormat::FakeBytesV1,
            b"deployment-verifier-kernel-fixture".to_vec(),
        ))
        .expect("kernel");
    runner
        .register_profile(ExecutionProfile {
            id: 1,
            target: ExecutionTarget {
                vm_kind: VmKind::TxPlaneRv32,
                vm_abi_version: 1,
                effect_authority: EffectAuthority::TxPlaneGuestSealed,
            },
            kernel_artifact_id: Some(1),
            service_artifact_ids: Vec::new(),
            security_module_ids: Vec::new(),
            kcall_catalog: BTreeMap::new(),
            error_catalog: BTreeMap::new(),
            cost_schedule: BTreeMap::new(),
            ..ExecutionProfile::default()
        })
        .expect("profile");
    runner.activate_profile(1).expect("activate");
    runner
}

fn deploy(transaction_id: u64, id: u64, code: Vec<u8>) -> Vec<u8> {
    TransactionBuilder::deploy(
        transaction_id,
        id,
        ArtifactFormat::RiscvElf32Le,
        code,
        EntryAbi::single_elf(ArgumentLayout::RawBytes {
            min_len: 0,
            max_len: 0,
        }),
    )
    .caller(42)
    .resource_limit(LIMIT)
    .encode()
    .expect("encode")
}

fn writable_executable_elf() -> Vec<u8> {
    const EHDR: usize = 52;
    const PHDR: usize = 32;
    let mut elf = vec![0; EHDR + PHDR + 4];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4] = 1;
    elf[5] = 1;
    elf[16..18].copy_from_slice(&3u16.to_le_bytes());
    elf[18..20].copy_from_slice(&243u16.to_le_bytes());
    elf[28..32].copy_from_slice(&(EHDR as u32).to_le_bytes());
    elf[42..44].copy_from_slice(&(PHDR as u16).to_le_bytes());
    elf[44..46].copy_from_slice(&1u16.to_le_bytes());
    let ph = EHDR;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[ph + 4..ph + 8].copy_from_slice(&((EHDR + PHDR) as u32).to_le_bytes());
    elf[ph + 16..ph + 20].copy_from_slice(&4u32.to_le_bytes());
    elf[ph + 20..ph + 24].copy_from_slice(&4u32.to_le_bytes());
    elf[ph + 24..ph + 28].copy_from_slice(&3u32.to_le_bytes());
    elf[ph + 28..ph + 32].copy_from_slice(&4u32.to_le_bytes());
    elf
}

#[test]
fn verifier_rejection_does_not_claim_the_artifact_id() {
    let mut runner = runner();
    runner
        .submit_transaction(&deploy(1, 99, writable_executable_elf()))
        .expect("submit invalid deployment");
    assert_eq!(
        runner.run_next().expect("rejection").status,
        ReceiptStatus::Rejected(ErrorCode::DeploymentVerificationFailed)
    );

    let runtime = source::contract_bytes().to_vec();
    runner
        .submit_transaction(&deploy(2, 99, runtime))
        .expect("submit trusted deployment");
    assert_eq!(
        runner.run_next().expect("commit").status,
        ReceiptStatus::Committed
    );
}

#[test]
fn static_entry_and_successor_rejections_preserve_the_deployment_id() {
    let mut runner = runner();
    for (index, (word, diagnostic)) in [
        (0x13u32, "E-CFI-001"),    // NOP falls off its mapped RX extent.
        (0, "E-ISA-003"),          // Zero padding is not a published entry.
        (0xc0001073, "E-ISA-003"), // Nor is LLVM's abort sentinel.
        (0x00001463, "E-CFI-001"), // Never-taken BNE still has an illegal target.
    ]
    .into_iter()
    .enumerate()
    {
        let mut elf = writable_executable_elf();
        elf[76..80].copy_from_slice(&1u32.to_le_bytes()); // RX, not the old W+X negative.
        elf[84..88].copy_from_slice(&word.to_le_bytes());
        runner
            .submit_transaction(&deploy(index as u64 + 1, 99, elf))
            .unwrap();
        let receipt = runner.run_next().unwrap();
        assert_eq!(
            receipt.status,
            ReceiptStatus::Rejected(ErrorCode::DeploymentVerificationFailed)
        );
        assert!(
            receipt.trace.join(" ").contains(diagnostic),
            "{:?}",
            receipt.trace
        );
    }
    runner
        .submit_transaction(&deploy(
            5,
            99,
            source::contract_bytes().to_vec(),
        ))
        .unwrap();
    assert_eq!(runner.run_next().unwrap().status, ReceiptStatus::Committed);
}

/// A refusal has to say why on the receipt.
///
/// The verifier produces high-resolution diagnostics — bad ELF, a forbidden instruction,
/// an unauthorised CSR each have their own code — and all of it used to collapse into an
/// opaque `DeploymentVerificationFailed` with `failure: None`. Diagnosing a rejected
/// deployment then meant writing a throwaway probe, because the receipt, the only thing
/// the caller gets, had nothing in it.
#[test]
fn a_rejected_deployment_says_why_on_the_receipt() {
    let mut runner = runner();
    runner
        .submit_transaction(&deploy(1, 99, writable_executable_elf()))
        .expect("submit invalid deployment");
    let receipt = runner.run_next().expect("rejection");

    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::DeploymentVerificationFailed)
    );
    let failure = receipt
        .failure
        .expect("a rejection must carry failure material");
    assert_eq!(
        failure.error_code,
        u32::from(ErrorCode::DeploymentVerificationFailed as u16),
        "the structured code is what a caller branches on"
    );
    // The verifier's own diagnostic, which is the part that names the actual problem.
    let diagnostic = receipt.trace.join(" ");
    assert!(
        diagnostic.contains("W+X") || diagnostic.contains("E-MEM"),
        "the receipt must name the violation, got {:?}",
        receipt.trace
    );
}
