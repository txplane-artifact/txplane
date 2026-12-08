//! Sweep real publication boundaries, including late revoke/parent recovery.
//! The unmodified positive path defines occurrences, not guessed offsets.
use super::*;

pub fn run() {
    let artifacts = FoundationArtifacts::from_environment().unwrap();
    for scenario in [
        FoundationScenario::ReadWriteOneStore,
        FoundationScenario::A1B1A2,
        FoundationScenario::CreateTransferLookupUpdate,
        FoundationScenario::TransferImportedDelete,
    ] {
        let mut positive = FoundationE2eHarness::new(artifacts.clone(), scenario).unwrap();
        positive.deploy_via_transactions().unwrap();
        positive.observer.clear();
        let receipt = positive.invoke(scenario.arguments()).unwrap();
        positive.assert_real_path(&receipt).unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Committed);
        let baseline: Vec<_> = positive
            .observer
            .vm_events()
            .into_iter()
            .filter(|e| e.transaction_id == receipt.transaction_id)
            .collect();
        let first_user = baseline
            .iter()
            .find(|e| {
                e.kind == TxPlaneObservationKind::ContextInstalled
                    && e.mode == Some(DiagnosticExecutionMode::User)
            })
            .expect("real USER entry")
            .sequence;
        for (point, ready) in [
            (
                TxPlaneFaultPoint::MemoryBeforePublish,
                TxPlaneObservationKind::MemoryCandidateReady,
            ),
            (
                TxPlaneFaultPoint::ContextBeforeInstall,
                TxPlaneObservationKind::ContextValidated,
            ),
        ] {
            let candidates: Vec<_> = baseline.iter().filter(|e| e.kind == ready).collect();
            // Include each late boundary, not just a bootstrap/first-child fault.
            let selected: Vec<_> = candidates
                .iter()
                .enumerate()
                .filter(|(_, e)| e.sequence > first_user)
                .collect();
            assert!(
                !selected.is_empty(),
                "{} {point:?} missing lifecycle targets",
                scenario.name()
            );
            for (ordinal, expected) in selected {
                let mut h = FoundationE2eHarness::new(artifacts.clone(), scenario).unwrap();
                h.deploy_via_transactions().unwrap();
                let before = h.ledger_snapshot();
                h.observer.clear();
                h.controller
                    .arm_fault_after(point, ordinal.try_into().unwrap());
                let failed = h.invoke(scenario.arguments()).unwrap();
                let events: Vec<_> = h
                    .observer
                    .vm_events()
                    .into_iter()
                    .filter(|e| e.transaction_id == failed.transaction_id)
                    .collect();
                let faults: Vec<_> = events
                    .iter()
                    .filter(|e| {
                        e.kind == TxPlaneObservationKind::FaultInjected
                            && e.fault_point == Some(point)
                    })
                    .collect();
                assert_eq!(
                    faults.len(),
                    1,
                    "{} {point:?} occurrence {ordinal}",
                    scenario.name()
                );
                assert_eq!(h.controller.fault_hits(point), 1);
                let actual: Vec<_> = events.iter().filter(|e| e.kind == ready).collect();
                assert_eq!(
                    actual.len(),
                    ordinal + 1,
                    "must reach the selected real boundary"
                );
                assert_eq!(actual[ordinal].owner_slot, expected.owner_slot);
                assert_ne!(failed.status, ReceiptStatus::Committed);
                assert!(
                    events.iter().all(|e| !(e.sequence > faults[0].sequence
                        && e.kind == TxPlaneObservationKind::ContextInstalled
                        && e.mode == Some(DiagnosticExecutionMode::User))),
                    "USER after terminal failure"
                );
                // Opaque gas-lock handles are monotonic even on abort. The
                // existing durable comparator still checks fees and live locks.
                assert!(
                    h.ledger_snapshot().durable_eq(&before),
                    "host publication fault must not commit business or fees or leak locks"
                );
                // Trusted VM faults use direct reclaim, not the Guest effect
                // abort/permit protocol (execute_candidate_publication_fault).
                let host: Vec<_> = h
                    .observer
                    .host_events()
                    .into_iter()
                    .filter(|e| e.transaction_id == failed.transaction_id)
                    .collect();
                assert_eq!(
                    host.iter()
                        .filter(
                            |e| e.kind == TxPlaneRv32HostObservationKind::LedgerDirectReclaimBegin
                        )
                        .count(),
                    1
                );
                assert_eq!(
                    host.iter()
                        .filter(|e| e.kind == TxPlaneRv32HostObservationKind::LedgerReclaimFinish)
                        .count(),
                    1
                );
                assert!(!host.iter().any(|e| matches!(
                    e.kind,
                    TxPlaneRv32HostObservationKind::LedgerStage
                        | TxPlaneRv32HostObservationKind::LedgerAbort
                        | TxPlaneRv32HostObservationKind::LedgerReclaimBegin
                        | TxPlaneRv32HostObservationKind::ChainCommitBegin
                )));
                h.controller.disarm_fault(point);
                let recovery = h.invoke(scenario.arguments()).unwrap();
                assert_eq!(
                    recovery.status,
                    ReceiptStatus::Committed,
                    "failed transaction poisons recovery"
                );
                assert_eq!(h.controller.fault_hits(point), 1);
                println!(
                    "OPT008_LIFECYCLE_FAULT scenario={} point={point:?} occurrence={ordinal} owner={:?} status={:?} recovery={:?}",
                    scenario.name(),
                    expected.owner_slot,
                    failed.status,
                    recovery.status
                );
            }
        }
    }
}

pub fn return_faults() {
    use riscv32_vm::core::test_support::KernelStateFault;
    let artifacts = FoundationArtifacts::from_environment().unwrap();
    // Same checked ELF that the real harness executes, never a Cargo companion.
    artifacts
        .read_checked(&artifacts.manifest.kernel, "fault Kernel")
        .unwrap();
    let output = std::process::Command::new("llvm-nm")
        .args(["-S", "-C"])
        .arg(artifacts.resolve(&artifacts.manifest.kernel))
        .output()
        .unwrap();
    assert!(output.status.success());
    let symbols = String::from_utf8(output.stdout).unwrap();
    let symbol = |name: &str| {
        let rows: Vec<_> = symbols.lines().filter(|l| l.ends_with(name)).collect();
        assert_eq!(rows.len(), 1, "unique executed Kernel symbol {name}");
        let words: Vec<_> = rows[0].split_whitespace().collect();
        (
            u32::from_str_radix(words[0], 16).unwrap(),
            u32::from_str_radix(words[1], 16).unwrap(),
        )
    };
    let (completed, _) = symbol("minikernel::hcall::context::resume_completed_kcall");
    let (ordinary, _) = symbol("minikernel::hcall::context::resume_kcall_return");
    let (write_output, _) = symbol("minikernel::grant::write_object_value_view");
    let (slots, slots_len) = symbol("minikernel::slot_context::SLOTS");
    let scenario = FoundationScenario::CreateTransferLookupUpdate;
    for case in [
        "missing_saved_context",
        "output_range_error",
        "output_store_fault",
    ] {
        let mut h = FoundationE2eHarness::new(artifacts.clone(), scenario).unwrap();
        h.deploy_via_transactions().unwrap();
        h.observer.clear();
        h.controller.watch_kernel_instruction(completed, 801);
        h.controller.watch_kernel_instruction(ordinary, 802);
        h.controller.watch_kernel_instruction(write_output, 803);
        let (pc, fault) = match case {
            "missing_saved_context" => (
                completed,
                KernelStateFault::ZeroMemory {
                    address: slots,
                    len: slots_len,
                },
            ),
            "output_range_error" => (
                write_output,
                KernelStateFault::Register {
                    index: 10,
                    value: u32::MAX - 1,
                },
            ),
            _ => (
                write_output,
                KernelStateFault::Register {
                    index: 10,
                    value: 0x4000_0000,
                },
            ),
        };
        h.controller.arm_kernel_state_fault(pc, fault);
        let before = h.ledger_snapshot();
        let receipt = h.invoke(scenario.arguments()).unwrap();
        let events: Vec<_> = h
            .observer
            .vm_events()
            .into_iter()
            .filter(|e| e.transaction_id == receipt.transaction_id)
            .collect();
        let injected: Vec<_> = events
            .iter()
            .filter(|e| {
                e.kind == TxPlaneObservationKind::FaultInjected
                    && e.fault_point.is_none()
                    && e.call_id == Some(pc)
            })
            .collect();
        assert_eq!(
            injected.len(),
            1,
            "{case} must execute exact Kernel boundary"
        );
        let after = |e: &&riscv32_vm::core::test_support::TxPlaneExecutionEvent| {
            e.sequence > injected[0].sequence
        };
        let later: Vec<_> = events.iter().filter(after).collect();
        if case == "missing_saved_context" {
            assert_eq!(receipt.status, ReceiptStatus::Committed);
            h.assert_real_path(&receipt).unwrap();
            assert!(
                later
                    .iter()
                    .any(|e| e.kind == TxPlaneObservationKind::KernelCheckpoint
                        && e.call_id == Some(802))
            );
            assert!(
                later
                    .iter()
                    .any(|e| e.kind == TxPlaneObservationKind::ContextInstalled
                        && e.mode == Some(DiagnosticExecutionMode::User))
            );
        } else {
            assert_ne!(receipt.status, ReceiptStatus::Committed);
            assert!(
                !later
                    .iter()
                    .any(|e| e.kind == TxPlaneObservationKind::KernelCheckpoint
                        && e.call_id == Some(801)),
                "failed output produced successful completion"
            );
            assert!(
                h.ledger_snapshot().rollback_state_eq(&before),
                "output failure committed business state or leaked locks"
            );
            if receipt.fee_settlement.is_some() {
                let mut errors = Vec::new();
                h.assert_fee(&receipt, h.before_invoke.as_ref().unwrap(), &mut errors);
                assert!(errors.is_empty(), "{errors:?}");
            } else {
                assert!(h.ledger_snapshot().durable_eq(&before));
            }
            if case == "output_range_error" {
                assert!(
                    receipt.fee_settlement.is_some(),
                    "recoverable errno then contract PANIC retains Gas settlement"
                );
                assert!(
                    later
                        .iter()
                        .any(|e| e.kind == TxPlaneObservationKind::KernelCheckpoint
                            && e.call_id == Some(802))
                );
            } else {
                assert!(
                    later.iter().any(|e| matches!(
                        e.kind,
                        TxPlaneObservationKind::MemoryAccessFault
                            | TxPlaneObservationKind::TrustedMemoryAccessFault
                    ) && e.fault_address == Some(0x4000_0000)
                        && e.mode == Some(DiagnosticExecutionMode::Kernel)),
                    "must be real checked Kernel store failure at injected output address"
                );
                assert!(
                    receipt.fee_settlement.is_none(),
                    "trusted store fault must not charge business fees"
                );
                assert!(
                    !later
                        .iter()
                        .any(|e| e.kind == TxPlaneObservationKind::ContextInstalled
                            && e.mode == Some(DiagnosticExecutionMode::User))
                );
            }
            let recovery = h.invoke(scenario.arguments()).unwrap();
            assert_eq!(
                recovery.status,
                ReceiptStatus::Committed,
                "{case} poisons next transaction"
            );
        }
        println!(
            "OPT008_RETURN_FAULT case={case} pc={pc:#x} status={:?} fee={:?}",
            receipt.status, receipt.fee_settlement
        );
    }
}
