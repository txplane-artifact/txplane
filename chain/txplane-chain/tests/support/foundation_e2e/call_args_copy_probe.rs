//! Source-built diagnostic only: bounded memory watches, no clock per byte.
use super::*;
use riscv32_vm::core::test_support::TxPlaneObservationKind;
use std::process::Command;

const RAW: u32 = 701;
const VALIDATED: u32 = 702;
const LENGTH: u32 = 703;
const CHILD: u32 = 704;
const FACTS: u32 = 705;
const TYPED: u32 = 706;
const NORMALIZATION: u32 = 707;
const CROSS_ENTER: u32 = 711;
const CROSS_EXIT: u32 = 712;
const COPY_ENTER: u32 = 713;
const COPY_EXIT: u32 = 714;
const PRIMITIVE_ENTER: u32 = 715;
const PRIMITIVE_EXIT: u32 = 716;

fn symbol(symbols: &str, name: &str) -> (u32, u32) {
    let lines: Vec<_> = symbols
        .lines()
        .filter(|line| line.ends_with(name))
        .collect();
    assert_eq!(lines.len(), 1, "exact executed ELF symbol {name}");
    let words: Vec<_> = lines[0].split_whitespace().collect();
    (
        u32::from_str_radix(words[0], 16).unwrap(),
        u32::from_str_radix(words[1], 16).unwrap(),
    )
}

fn instruction(kernel: &[u8], address: u32) -> u32 {
    let word = |at| u32::from_le_bytes(kernel[at..at + 4].try_into().unwrap()) as usize;
    let half = |at| u16::from_le_bytes(kernel[at..at + 2].try_into().unwrap()) as usize;
    for index in 0..half(44) {
        let ph = word(28) + index * half(42);
        let va = word(ph + 8);
        if word(ph) == 1 && address as usize >= va && address as usize + 4 <= va + word(ph + 16) {
            return u32::from_le_bytes(
                kernel[word(ph + 4) + address as usize - va..][..4]
                    .try_into()
                    .unwrap(),
            );
        }
    }
    panic!("checkpoint outside ELF file-backed PT_LOAD");
}

fn install(artifacts: &FoundationArtifacts, controller: &TxPlaneTestController) {
    let kernel = artifacts
        .read_checked(&artifacts.manifest.kernel, "coverage Kernel")
        .unwrap();
    let path = artifacts.resolve(&artifacts.manifest.kernel);
    let output = Command::new("llvm-nm")
        .args(["-S", "-C"])
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success());
    let symbols = String::from_utf8(output.stdout).unwrap();
    for (name, tag, limit) in [
        ("minikernel::syscall::orch_trap::PINNED_CALL_ARGS", RAW, 256),
        (
            "minikernel::syscall::orch_trap::PINNED_CALL_ARGS_LENGTH",
            LENGTH,
            4,
        ),
        (
            "minikernel::syscall::orch_trap::PINNED_CALL_CHILD_PID",
            CHILD,
            4,
        ),
        (
            "minikernel::call_enter_facts::CALL_ENTER_FACTS",
            FACTS,
            1024,
        ),
        (
            "minikernel::call_enter_facts::TYPED_CALL_ENTER_FACTS",
            TYPED,
            2048,
        ),
    ] {
        let (address, size) = symbol(&symbols, name);
        assert_eq!(size, limit, "source-defined inventory changed: {name}");
        controller.watch_kernel_memory(address, size, tag);
    }
    let candidate = !symbols
        .lines()
        .any(|line| line.ends_with("::PINNED_CALL_VALIDATED_ARGS"));
    let inventory = if candidate {
        vec![(
            "minikernel::syscall::orch_trap::PINNED_CALL_NORMALIZATION",
            NORMALIZATION,
            4,
        )]
    } else {
        vec![(
            "minikernel::syscall::orch_trap::PINNED_CALL_VALIDATED_ARGS",
            VALIDATED,
            256,
        )]
    };
    for (name, tag, expected_size) in inventory {
        let (address, size) = symbol(&symbols, name);
        assert_eq!(size, expected_size);
        controller.watch_kernel_memory(address, size, tag);
    }
    for (name, enter, exit) in [
        (
            "minikernel::call_enter_facts::build_cross_domain",
            CROSS_ENTER,
            CROSS_EXIT,
        ),
        (
            "minikernel::syscall::orch_trap::copy_pinned_validated_args",
            COPY_ENTER,
            COPY_EXIT,
        ),
        (
            "gkostd::mm::guest::copy_between",
            PRIMITIVE_ENTER,
            PRIMITIVE_EXIT,
        ),
    ] {
        let (address, size) = symbol(&symbols, name);
        controller.watch_kernel_instruction(address, enter);
        let returns: Vec<_> = (address..address + size)
            .step_by(4)
            .filter(|pc| instruction(&kernel, *pc) == 0x0000_8067)
            .collect();
        assert!(!returns.is_empty(), "no exact ret checkpoint in {name}");
        for pc in returns {
            controller.watch_kernel_instruction(pc, exit);
        }
    }
}

/// Measure exact Guest instruction boundaries, never infer them from wall time.
/// This is deliberately separate from the normal scenario acceptance oracle:
/// ReadOnly normally commits, whereas these runs must exhaust their budget.
#[allow(dead_code)]
pub(super) fn run_oog_boundaries() {
    let artifacts = FoundationArtifacts::from_environment().unwrap();
    artifacts.assert_runtime_integrity().unwrap();
    let scenario = FoundationScenario::ReadOnly;
    let mut measured = FoundationE2eHarness::new(artifacts.clone(), scenario).unwrap();
    measured.deploy_via_transactions().unwrap();
    install(&artifacts, &measured.controller);
    measured.observer.clear();
    let complete = measured.invoke(scenario.arguments()).unwrap();
    measured.assert_real_path(&complete).unwrap();
    let events: Vec<_> = measured
        .observer
        .vm_events()
        .into_iter()
        .filter(|e| e.transaction_id == complete.transaction_id)
        .collect();
    let output = Command::new("llvm-nm")
        .args(["-S", "-C"])
        .arg(artifacts.resolve(&artifacts.manifest.kernel))
        .output()
        .unwrap();
    assert!(output.status.success());
    let symbols = String::from_utf8(output.stdout).unwrap();
    let raw = symbol(&symbols, "minikernel::syscall::orch_trap::PINNED_CALL_ARGS").0;
    let facts = symbol(&symbols, "minikernel::call_enter_facts::CALL_ENTER_FACTS").0;
    let raw_writes: Vec<_> = events
        .iter()
        .filter(|e| e.kernel_write.as_ref().is_some_and(|w| w.tag == RAW))
        .collect();
    assert!(!raw_writes.is_empty());
    let checkpoint = |tag| {
        events
            .iter()
            .find(|e| e.kind == TxPlaneObservationKind::KernelCheckpoint && e.call_id == Some(tag))
            .unwrap()
    };
    let child_copy = events
        .iter()
        .find(|e| {
            e.kind == TxPlaneObservationKind::KernelCheckpoint
                && e.call_id == Some(PRIMITIVE_ENTER)
                && e.checkpoint_a1 == Some(raw)
                && e.checkpoint_a0 != Some(facts + 100)
        })
        .unwrap();
    let copy_enter = checkpoint(COPY_ENTER);
    let copy_exit = checkpoint(COPY_EXIT);
    let parameter_writes: Vec<_> = events
        .iter()
        .filter(|e| {
            e.kernel_write
                .as_ref()
                .is_some_and(|w| w.tag == FACTS && w.offset >= 100 && w.offset < 128)
                && e.gas_remaining <= copy_enter.gas_remaining
                && e.gas_remaining >= copy_exit.gas_remaining
        })
        .collect();
    assert!(
        parameter_writes.len() >= 4,
        "actual parameter copy and slot zero stores"
    );
    assert!(
        parameter_writes
            .last()
            .unwrap()
            .kernel_write
            .as_ref()
            .unwrap()
            .bytes
            .iter()
            .all(|b| *b == 0)
    );
    let boundaries = [
        ("pin_first_store", raw_writes[0]),
        ("pin_last_store", *raw_writes.last().unwrap()),
        ("facts_enter", copy_enter),
        ("facts_copy_mid_store", parameter_writes[2]),
        ("facts_zero_last_store", *parameter_writes.last().unwrap()),
        ("facts_exit", copy_exit),
        ("child_copy_enter", child_copy),
    ];
    for (phase, event) in boundaries {
        let consumed = RESOURCE_LIMIT
            .checked_sub(event.gas_remaining.unwrap())
            .unwrap();
        assert!(consumed > 1 && consumed < complete.resource_usage.gas_consumed);
        for offset in [-1i64, 0, 1] {
            let limit = (consumed as i64 + offset) as u64;
            let mut harness = FoundationE2eHarness::new(artifacts.clone(), scenario).unwrap();
            harness.deploy_via_transactions().unwrap();
            install(&artifacts, &harness.controller);
            let objects = [ARG_OBJECT_ID, BOUND_STATE_ID]
                .map(|id| harness.runner.object(id).unwrap().clone());
            harness.observer.clear();
            let receipt = harness
                .invoke_with_limit(scenario.arguments(), limit)
                .unwrap();
            assert_eq!(
                receipt.status,
                ReceiptStatus::Rejected(ErrorCode::ResourceExhausted),
                "{phase}/{offset}: {receipt:?}"
            );
            assert!(receipt.failure.is_none());
            assert_eq!(receipt.resource_usage.gas_consumed, limit);
            assert!(
                receipt.changed_objects.is_empty()
                    && receipt.created_objects.is_empty()
                    && receipt.deleted_objects.is_empty()
                    && receipt.event_materials.is_empty()
            );
            for object in &objects {
                assert_eq!(harness.runner.object(object.id), Some(object));
            }
            let failed_events = harness.observer.vm_events();
            assert!(
                !failed_events
                    .iter()
                    .any(|e| e.transaction_id == receipt.transaction_id
                        && e.kind == TxPlaneObservationKind::ContextInstalled
                        && e.owner_slot == Some(SLOT_ID_ROOT + 1)),
                "{phase}: child entered with incomplete CALL"
            );
            if phase != "child_copy_enter" {
                assert!(
                    !failed_events
                        .iter()
                        .any(|e| e.transaction_id == receipt.transaction_id
                            && e.kind == TxPlaneObservationKind::MemoryPublished
                            && e.owner_slot == Some(SLOT_ID_ROOT + 1)),
                    "{phase}: premature child publication"
                );
            }
            // Reuse the same runner after failure: no stale pin/plan may leak.
            harness.observer.clear();
            harness.probe.clear();
            let retry = harness.invoke(scenario.arguments()).unwrap();
            harness.assert_real_path(&retry).unwrap();
            assert_eq!(retry.status, ReceiptStatus::Committed);
            println!(
                "CALL_ARGS_OOG_BOUNDARY {}",
                serde_json::json!({
                    "phase":phase, "offset":offset, "limit":limit, "gas":receipt.resource_usage.gas_consumed,
                    "backend":env::var("TXPLANE_MEMORY_BACKEND").unwrap(),
                    "kernel_sha256":artifacts.manifest.kernel.sha256, "retry_gas":retry.resource_usage.gas_consumed,
                "reference_pc":event.pc, "reference_remaining":event.gas_remaining,
                    "atomic":true, "retry_committed":true
                })
            );
        }
    }
}

#[allow(dead_code)]
pub(super) fn run() {
    let artifacts = FoundationArtifacts::from_environment().unwrap();
    artifacts.assert_runtime_integrity().unwrap();
    let output = Command::new("llvm-nm")
        .args(["-S", "-C"])
        .arg(artifacts.resolve(&artifacts.manifest.kernel))
        .output()
        .unwrap();
    assert!(output.status.success());
    let symbols = String::from_utf8(output.stdout).unwrap();
    let raw_address = symbol(&symbols, "minikernel::syscall::orch_trap::PINNED_CALL_ARGS").0;
    let candidate = !symbols
        .lines()
        .any(|line| line.ends_with("::PINNED_CALL_VALIDATED_ARGS"));
    let validated_address = if candidate {
        None
    } else {
        Some(
            symbol(
                &symbols,
                "minikernel::syscall::orch_trap::PINNED_CALL_VALIDATED_ARGS",
            )
            .0,
        )
    };
    let facts_address = symbol(&symbols, "minikernel::call_enter_facts::CALL_ENTER_FACTS").0;
    for scenario in [
        FoundationScenario::RootSuccess,
        FoundationScenario::ReadOnly,
        FoundationScenario::ReadWriteNoStore,
        FoundationScenario::ReadWriteOneStore,
        FoundationScenario::A1B1A2,
        FoundationScenario::CreateTransferLookupUpdate,
    ] {
        let mut harness = FoundationE2eHarness::new(artifacts.clone(), scenario).unwrap();
        harness.deploy_via_transactions().unwrap();
        install(&artifacts, &harness.controller);
        harness.observer.clear();
        let receipt = harness.invoke(scenario.arguments()).unwrap();
        harness.assert_real_path(&receipt).unwrap();
        let events = harness.observer.vm_events();
        let mut totals: BTreeMap<u32, u64> = BTreeMap::new();
        let mut lengths = Vec::new();
        let mut child = 0;
        let mut length = 0;
        let mut cross = false;
        let mut cross_count = 0;
        let mut facts_argument_bytes = 0u64;
        let mut copy_start = None;
        let mut copy_gas = Vec::new();
        let mut primitive_start = None;
        let mut primitive_gas: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
        let mut zero_cursor = 0;
        let mut typed_zero_sweeps = 0;
        let mut raw = [0u8; 256];
        let mut facts = [0u8; 1024];
        let mut normalization = 0u32;
        let mut normalized_slots = 0u64;
        for event in events
            .iter()
            .filter(|e| e.transaction_id == receipt.transaction_id)
        {
            if event.kind == TxPlaneObservationKind::KernelCheckpoint {
                match event.call_id.unwrap() {
                    CROSS_ENTER => {
                        assert!(!cross);
                        cross = true;
                        cross_count += 1;
                    }
                    CROSS_EXIT => {
                        assert!(cross);
                        if candidate {
                            let mut expected = raw[..length as usize].to_vec();
                            let mut recipe = normalization;
                            let mut slot_count = 0u64;
                            while recipe != 0 {
                                let offset = ((recipe & 255) - 1) as usize;
                                expected[offset..offset + 24].fill(0);
                                recipe >>= 8;
                                slot_count += 1;
                            }
                            assert!(slot_count <= 4);
                            assert_eq!(
                                &facts[100..100 + length as usize],
                                expected.as_slice(),
                                "final V1 parameter image; original pin unchanged"
                            );
                            normalized_slots += slot_count;
                        }
                        cross = false;
                    }
                    COPY_ENTER => {
                        assert!(copy_start.is_none());
                        copy_start = event.gas_remaining;
                    }
                    COPY_EXIT => {
                        copy_gas.push(
                            copy_start
                                .take()
                                .unwrap()
                                .checked_sub(event.gas_remaining.unwrap())
                                .unwrap(),
                        );
                    }
                    PRIMITIVE_ENTER => {
                        let dst = event.checkpoint_a0.unwrap();
                        let src = event.checkpoint_a1.unwrap();
                        let kind = if dst == raw_address {
                            Some("caller_to_pin")
                        } else if Some(dst) == validated_address && src == raw_address {
                            Some("pin_to_validated")
                        } else if dst == facts_address + 100 && src == raw_address {
                            Some("pin_to_facts")
                        } else if dst == facts_address + 100 && Some(src) == validated_address {
                            Some("validated_to_facts")
                        } else if src == raw_address {
                            Some("pin_to_child")
                        } else {
                            None
                        };
                        assert!(primitive_start.is_none());
                        primitive_start = kind.map(|kind| (kind, event.gas_remaining.unwrap()));
                    }
                    PRIMITIVE_EXIT => {
                        if let Some((kind, gas)) = primitive_start.take() {
                            primitive_gas
                                .entry(kind)
                                .or_default()
                                .push(gas.checked_sub(event.gas_remaining.unwrap()).unwrap());
                        }
                    }
                    _ => {}
                }
            }
            let Some(write) = event.kernel_write.as_ref() else {
                continue;
            };
            *totals.entry(write.tag).or_default() += write.bytes.len() as u64;
            let at = write.offset as usize;
            match write.tag {
                RAW => raw[at..at + write.bytes.len()].copy_from_slice(&write.bytes),
                FACTS => facts[at..at + write.bytes.len()].copy_from_slice(&write.bytes),
                NORMALIZATION => {
                    normalization = u32::from_le_bytes(write.bytes[..].try_into().unwrap())
                }
                _ => {}
            }
            if write.tag == CHILD {
                assert_eq!(write.bytes.len(), 4);
                child = u32::from_le_bytes(write.bytes[..].try_into().unwrap());
            }
            if write.tag == LENGTH {
                assert_eq!(write.bytes.len(), 4);
                length = u32::from_le_bytes(write.bytes[..].try_into().unwrap());
                if child != 0 {
                    lengths.push(length);
                }
            }
            if cross && write.tag == FACTS {
                let begin = write.offset.max(100);
                let end = (write.offset + write.bytes.len() as u32).min(100 + length);
                facts_argument_bytes += end.saturating_sub(begin) as u64;
            }
            if write.tag == TYPED {
                if write.offset == zero_cursor && write.bytes.iter().all(|b| *b == 0) {
                    zero_cursor += write.bytes.len() as u32;
                    if zero_cursor == 2048 {
                        typed_zero_sweeps += 1;
                        zero_cursor = 0;
                    }
                } else {
                    zero_cursor = if write.offset == 0 && write.bytes.iter().all(|b| *b == 0) {
                        write.bytes.len() as u32
                    } else {
                        0
                    };
                }
            }
        }
        assert!(!cross && copy_start.is_none() && primitive_start.is_none());
        let value = |tag| totals.get(&tag).copied().unwrap_or(0);
        let argument_bytes: u64 = lengths.iter().map(|n| u64::from(*n)).sum();
        assert_eq!(lengths.len() as u64, scenario.minimum_cross_domain_calls());
        assert_eq!(cross_count, scenario.minimum_cross_domain_calls());
        assert_eq!(value(RAW), argument_bytes);
        assert_eq!(facts_argument_bytes, argument_bytes + normalized_slots * 24);
        assert_eq!(copy_gas.len(), lengths.len());
        let stages = if candidate {
            vec!["caller_to_pin", "pin_to_facts", "pin_to_child"]
        } else {
            vec![
                "caller_to_pin",
                "pin_to_validated",
                "validated_to_facts",
                "pin_to_child",
            ]
        };
        for kind in stages {
            assert_eq!(
                primitive_gas.get(kind).map_or(0, Vec::len),
                lengths.len(),
                "actual {kind} coverage"
            );
        }
        let slot_zero_bytes = if candidate {
            normalized_slots * 24
        } else {
            value(VALIDATED).checked_sub(argument_bytes).unwrap()
        };
        assert_eq!(slot_zero_bytes % 24, 0);
        println!(
            "CALL_ARGS_COPY_DIAGNOSTIC {}",
            serde_json::json!({
                "schema":2, "candidate_direct_facts":candidate, "scenario":scenario.name(), "kernel_sha256":artifacts.manifest.kernel.sha256,
                "backend":env::var("TXPLANE_MEMORY_BACKEND").unwrap(), "calls":cross_count,
                "lengths":lengths, "raw_pin_written_bytes":value(RAW),
                "validated_written_bytes":value(VALIDATED), "slot_zero_bytes":slot_zero_bytes,
                "cross_v1_argument_written_bytes":facts_argument_bytes,
                "typed_total_written_bytes":value(TYPED), "typed_complete_zero_sweeps":typed_zero_sweeps,
                "validated_to_facts_entry_to_ret_guest_gas":copy_gas,
                "copy_primitive_entry_to_ret_guest_gas":primitive_gas,
                "transaction_guest_instructions":receipt.resource_usage.native_instructions,
                "transaction_gas":receipt.resource_usage.gas_consumed,
                "logical_copied_bytes":receipt.resource_usage.copied_bytes,
                "host_timing":"NOT_MEASURED", "test_support":true
            })
        );
    }
}
