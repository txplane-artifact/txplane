//! Real kernel/VM/chain smoke tests. These are not full T9 invariant acceptance.
#![cfg(feature = "foundation-e2e")]
#![recursion_limit = "256"]
mod t9_grant_observation;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt::Write as _, path::PathBuf, time::Instant};
use txplane_abi::suite::stable_v1::kcall::BUILTIN_KCALL_IDS;
use txplane_chain::{
    RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{
        ArgumentLayout, ArtifactFormat, EffectAuthority, EntryAbi, EntryLoader, ExecutionProfile,
        ExecutionTarget, FailureKind, FeeTerms, LedgerObject, NativeUnit, ObjectTransferPolicy,
        ObjectType, OwnerIdentity, ReceiptStatus, TraceLevel, VmKind,
    },
    bpa::read_verified_package,
    bpa_artifact_ids,
    chain::ledger::GasObject,
    encode_prelink_call_arguments,
    sdk::TransactionBuilder,
    runtime_bootstrap::{
        BootstrapIds, install_kernel_domain_with_object_types_and_trace_level,
    },
    vm::{
        TxPlaneObservationKind as VmKindEvent, TxPlaneRv32HostObservationKind as HostKind,
        TxPlaneRv32Observer, TxPlaneTestController, VmRouter,
    },
};

// Share test mode encoding with the guest. Encode it as u32 only at the transaction argument boundary.
include!("../../../contract-examples/txplane_t9_serial_callback/fixture_codes.rs");

const CALLER: u64 = 42;
const GAS: u64 = 90;
const LIMIT: u64 = 50_000_000;

// Frozen fresh-ledger allocation order; each returned registration is checked.
// Expected typed-guard inputs are fixed before any guest transaction executes.
const T9_POSITION_TYPE: u32 = 0x8000_0000;
const T9_SETTLEMENT_TYPE: u32 = 0x8000_0001;
const T9_WRONG_TYPE: u32 = 0x8000_0002;
const T9_ROOT_ONLY_TYPE: u32 = 0x8000_0003;
const T9_ALT_TYPE: u32 = 0x8000_0004;

#[repr(u32)]
enum LifecycleSymbol {
    SlotStates = 1,
    SlotFrames = 2,
    CallFacts = 3,
    CallEnterEnd = 4,
    CommitStagedGrants = 5,
    TypedCallFacts = 8,
    ValidateOnly = 9,
    SecurityEvidence = 10,
    ContractDirectory = 11,
    PinnedCaller = 13,
    ValidateRoot = 14,
}

/// Identity fields used by the lifecycle join. A Hook wire payload is optional;
/// the unbound path is reconstructed from observed Kernel-owned state instead.
#[derive(Clone, Copy, Debug)]
struct CallIdentity {
    source_domain_id: u32,
    destination_domain_id: u32,
    caller_contract_handle: u32,
    callee_contract_handle: u32,
    entry_id: u32,
}

impl From<txplane_abi::suite::stable_v1::hook::CallEnterPayloadV1> for CallIdentity {
    fn from(p: txplane_abi::suite::stable_v1::hook::CallEnterPayloadV1) -> Self {
        Self {
            source_domain_id: p.source_domain_id,
            destination_domain_id: p.destination_domain_id,
            caller_contract_handle: p.caller_contract_handle,
            callee_contract_handle: p.callee_contract_handle,
            entry_id: p.entry_id,
        }
    }
}

type ObservedCall = (
    u64,
    bool,
    CallIdentity,
    Vec<txplane_abi::suite::stable_v1::hook::CallAncestorViewV1>,
    Vec<txplane_abi::suite::stable_v1::hook::ProposedGrantViewV1>,
);

/// Read symbols from the exact executed ELF, which acceptance builds unstripped.
/// No address, build companion or Rust struct layout is guessed by the fixture.
fn install_kernel_lifecycle_watches(kernel: &[u8], controller: &TxPlaneTestController) {
    let temporary = std::env::temp_dir().join(format!(
        "t9-symbol-check-{}-{}.elf",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&temporary, kernel).unwrap();
    let output = std::process::Command::new("llvm-nm")
        .args(["-S", "-C"])
        .arg(&temporary)
        .output()
        .unwrap();
    std::fs::remove_file(&temporary).unwrap();
    assert!(output.status.success());
    let symbols = String::from_utf8(output.stdout).unwrap();
    let mut watches = vec![
        (
            "minikernel::resource_ledger::SLOT_STATE",
            Some(txplane_abi::suite::stable_v1::layout::shared::POOL_USER_PID_MAX + 1),
            LifecycleSymbol::SlotStates,
            0u8,
        ),
        (
            "minikernel::frame_table::SLOT_FRAME",
            Some((txplane_abi::suite::stable_v1::layout::shared::POOL_USER_PID_MAX + 1) * 4),
            LifecycleSymbol::SlotFrames,
            255u8,
        ),
        (
            "minikernel::call_enter_facts::CALL_ENTER_FACTS",
            None,
            LifecycleSymbol::CallFacts,
            0u8,
        ),
    ];
    watches.push((
        "minikernel::syscall::orch_trap::PINNED_CALL_CALLER_HANDLE",
        Some(4),
        LifecycleSymbol::PinnedCaller,
        255u8,
    ));
    if kernel
        .windows(19)
        .any(|bytes| bytes == b"TXPLANE_ABI_SUITE_7")
    {
        watches.push((
            "minikernel::call_enter_facts::TYPED_CALL_ENTER_FACTS",
            None,
            LifecycleSymbol::TypedCallFacts,
            0,
        ));
    }
    for (name, expected_size, tag, initial) in watches {
        let matches: Vec<_> = symbols
            .lines()
            .filter(|line| line.ends_with(name))
            .collect();
        assert_eq!(matches.len(), 1, "unique Kernel symbol {name}");
        let words: Vec<_> = matches[0].split_whitespace().collect();
        let address = u32::from_str_radix(words[0], 16).unwrap();
        let size = u32::from_str_radix(words[1], 16).unwrap();
        if let Some(expected_size) = expected_size {
            assert_eq!(size, expected_size, "Kernel symbol {name}");
        } else {
            // Fact scratch capacity is private Kernel storage, not a wire ABI
            // length. Watch the whole executed symbol; decode logical lengths
            // from the observed headers below.
            assert!(
                size >= txplane_abi::suite::stable_v1::hook::SecurityHookInputHeaderV1::BYTE_LEN
                    as u32
            );
        }
        // Validate the replay's initial state against the actual ELF PT_LOAD
        // bytes; do not seed a convenient state unrelated to the executed image.
        let word =
            |offset| u32::from_le_bytes(kernel[offset..offset + 4].try_into().unwrap()) as usize;
        let half =
            |offset| u16::from_le_bytes(kernel[offset..offset + 2].try_into().unwrap()) as usize;
        assert_eq!(&kernel[..5], b"\x7fELF\x01");
        let mut found = false;
        for index in 0..half(44) {
            let ph = word(28) + index * half(42);
            if word(ph) != 1 {
                continue;
            }
            let va = word(ph + 8);
            if (address as usize) < va || address as usize + size as usize > va + word(ph + 20) {
                continue;
            }
            for offset in 0..size as usize {
                let relative = address as usize + offset - va;
                let byte = if relative < word(ph + 16) {
                    kernel[word(ph + 4) + relative]
                } else {
                    0
                };
                assert_eq!(byte, initial, "initial {name} differs from replay seed");
            }
            found = true;
        }
        assert!(found, "symbol must be inside a loaded segment");
        controller.watch_kernel_memory(address, size, tag as u32);
        eprintln!("T9_KERNEL_WATCH symbol={name} address={address:#x} size={size}");
    }
    let matches: Vec<_> = symbols
        .lines()
        .filter(|line| line.ends_with("minikernel::security_evidence::call_enter_end"))
        .collect();
    assert_eq!(matches.len(), 1, "unique CALL_ENTER completion symbol");
    let address = u32::from_str_radix(matches[0].split_whitespace().next().unwrap(), 16).unwrap();
    controller.watch_kernel_instruction(address, LifecycleSymbol::CallEnterEnd as u32);
    let matches: Vec<_> = symbols
        .lines()
        .filter(|line| line.ends_with("minikernel::call_enter_facts::validate_cross_domain"))
        .collect();
    assert_eq!(matches.len(), 1, "unique validation-only CALL_ENTER symbol");
    let address = u32::from_str_radix(matches[0].split_whitespace().next().unwrap(), 16).unwrap();
    controller.watch_kernel_instruction(address, LifecycleSymbol::ValidateOnly as u32);
    let roots: Vec<_> = symbols
        .lines()
        .filter(|line| line.ends_with("minikernel::call_enter_facts::validate_root"))
        .collect();
    assert_eq!(roots.len(), 1, "unique validation-only root symbol");
    let address = u32::from_str_radix(roots[0].split_whitespace().next().unwrap(), 16).unwrap();
    controller.watch_kernel_instruction(address, LifecycleSymbol::ValidateRoot as u32);
    use txplane_abi::suite::stable_v1::{
        contract_table::ContractTableV1, hook::SecurityExecutionEvidenceV1,
    };
    controller.watch_kernel_memory(
        SecurityExecutionEvidenceV1::metadata_page_address(),
        SecurityExecutionEvidenceV1::BYTE_LEN as u32,
        LifecycleSymbol::SecurityEvidence as u32,
    );
    controller.watch_kernel_memory(
        ContractTableV1::reservation_address(),
        ContractTableV1::BYTE_LEN,
        LifecycleSymbol::ContractDirectory as u32,
    );
    let matches: Vec<_> = symbols
        .lines()
        .filter(|line| line.ends_with("minikernel::grant::commit_staged_call"))
        .collect();
    assert_eq!(matches.len(), 1, "unique staged Grant commit symbol");
    let address = u32::from_str_radix(matches[0].split_whitespace().next().unwrap(), 16).unwrap();
    controller.watch_kernel_instruction(address, LifecycleSymbol::CommitStagedGrants as u32);
    t9_grant_observation::GrantReplay::install(kernel, &symbols, controller);
    #[cfg(feature = "workload-measurement")]
    e05_comp::install_watches(kernel, &symbols, controller);
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TopologyBinding {
    Disabled,
    FaultProbe,
    Full,
    DomainOnly,
    FullWithGrantShape,
    FullWithGrantCountMismatch,
    FullWithGrantRightsMismatch,
    FullWithGrantEffect,
    EffectOnSettled,
    EpochCapacity,
}

/// Replay actual writes to the Kernel's two scalar arrays. Zero RUNNING is
/// allowed inside a Kernel handoff, never at a USER ContextInstalled boundary.
#[test]
fn t9_kernel_slot_frame_lifecycle_evidence() {
    for (mode, expected_frames) in [
        (TestMode::Settled, Some(3)),
        (TestMode::SameDomainDirect, Some(1)),
        (TestMode::SlotReuseProbe, Some(4)),
        (TestMode::DeepCallback, None),
    ] {
        let (mut runner, ids, observer) = setup_with_lifecycle_observation(
            25,
            Some((
                t9_validation_contracts::Scope::Domain,
                &[],
                TopologyBinding::Full,
            )),
            TraceLevel::Lineage,
            "lending_market",
            true,
        );
        let receipt = submit_lending_mode(&mut runner, &ids, 9830, mode);
        verify_call_enter_stream(&observer, 9830, expected_frames.is_some());
        if mode == TestMode::Settled {
            // Mutate detached evidence only: prove that the oracle cannot pass
            // merely because the unmodified transaction committed.
            for missing in [
                VmKindEvent::KernelCheckpoint,
                VmKindEvent::MemoryCandidateReady,
                VmKindEvent::MemoryPublished,
            ] {
                let mut events = observer.vm_events();
                let index = events
                    .iter()
                    .rposition(|e| {
                        e.transaction_id == 9830
                            && e.kind == missing
                            && if missing == VmKindEvent::KernelCheckpoint {
                                e.call_id == Some(LifecycleSymbol::CallEnterEnd as u32)
                            } else {
                                e.owner_slot.is_some()
                            }
                    })
                    .unwrap();
                events.remove(index);
                assert!(
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        verify_call_enter_events(&observer, 9830, Some(true), events);
                    }))
                    .is_err(),
                    "missing {missing:?} evidence was accepted"
                );
            }
            // The unbound fast path must have its own current evidence. It
            // cannot silently fall back to the preceding materialized Hook.
            for tag in [
                LifecycleSymbol::ValidateOnly as u32,
                LifecycleSymbol::ValidateRoot as u32,
                t9_grant_observation::PENDING_TAG,
                LifecycleSymbol::PinnedCaller as u32,
            ] {
                let mut events = observer.vm_events();
                let before = events.len();
                events.retain(|e| {
                    e.transaction_id != 9830
                        || !(e.kind == VmKindEvent::KernelCheckpoint && e.call_id == Some(tag)
                            || e.kernel_write.as_ref().is_some_and(|w| w.tag == tag))
                });
                assert!(events.len() < before, "missing native candidate control");
                assert!(
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        verify_call_enter_events(&observer, 9830, Some(true), events);
                    }))
                    .is_err(),
                    "missing candidate evidence tag {tag} was accepted"
                );
            }
        }
        if let Some(expected) = expected_frames {
            assert_eq!(receipt.status, ReceiptStatus::Committed);
            assert_eq!(
                observer
                    .grant_snapshots()
                    .iter()
                    .find(|s| s.transaction_id == 9830)
                    .unwrap()
                    .frames
                    .as_ref()
                    .unwrap()
                    .len(),
                expected
            );
        } else {
            assert_ne!(receipt.status, ReceiptStatus::Committed);
        }
    }
}

/// Reconcile Kernel facts with every user view publication and USER entry.
/// A denied candidate may have an internal slot reservation, never a user view.
fn verify_call_enter_stream(observer: &TxPlaneRv32Observer, transaction_id: u64, committed: bool) {
    verify_call_enter_stream_outcome(observer, transaction_id, Some(committed));
}

/// None denotes termination before CALL_ENTER (N14/N17), not a hook DENY.
fn verify_call_enter_stream_outcome(
    observer: &TxPlaneRv32Observer,
    transaction_id: u64,
    outcome: Option<bool>,
) {
    verify_call_enter_events(observer, transaction_id, outcome, observer.vm_events());
}

/// Scratch symbols are checked to contain zeroes in the executed ELF. Grow
/// their replay as successful watched writes arrive, without duplicating the
/// Kernel's private backing capacity in the observation fixture.
fn replay_fact_write(scratch: &mut Vec<u8>, offset: usize, bytes: &[u8]) {
    let end = offset.checked_add(bytes.len()).unwrap();
    if end > scratch.len() {
        scratch.resize(end, 0);
    }
    scratch[offset..end].copy_from_slice(bytes);
}

fn verify_call_enter_events(
    observer: &TxPlaneRv32Observer,
    transaction_id: u64,
    outcome: Option<bool>,
    events: Vec<txplane_chain::vm::TxPlaneExecutionEvent>,
) {
    use txplane_abi::suite::stable_v1::resource_ledger::{
        SlotStateV1, slot_state_transition_allowed,
    };
    use txplane_abi::suite::stable_v1::{core::FRAME_ID_NONE, frame_history::FRAME_STATE_RETURNED};
    const PID_ROWS: usize =
        txplane_abi::suite::stable_v1::layout::shared::POOL_USER_PID_MAX as usize + 1;
    let mut states = [0u8; PID_ROWS];
    let mut bindings = [255u8; PID_ROWS * 4];
    let mut identities = BTreeMap::new();
    let mut installs = 0;
    let mut state_writes = 0;
    let mut publications = 0u32;
    let mut ready = BTreeMap::new();
    let mut published_views = BTreeMap::new();
    let mut grant_commits = std::collections::BTreeSet::new();
    let mut grant_replay = t9_grant_observation::GrantReplay::new();
    let mut entered_frames = std::collections::BTreeSet::new();
    let mut facts = Vec::new();
    let mut security = [0u8; 80];
    let mut pinned_caller = [255u8; 4];
    let mut directory = vec![
        0u8;
        txplane_abi::suite::stable_v1::contract_table::ContractTableV1::BYTE_LEN
            as usize
    ];
    let mut validation_only = None;
    let mut validated_root = None;
    let mut hooks: BTreeMap<u32, ObservedCall> = BTreeMap::new();
    for event in events
        .into_iter()
        .filter(|e| e.transaction_id == transaction_id)
    {
        if let Some(write) = &event.kernel_write {
            let offset = write.offset as usize;
            if write.tag == LifecycleSymbol::SlotStates as u32 {
                let before = states;
                states[offset..offset + write.bytes.len()].copy_from_slice(&write.bytes);
                for (from, to) in before.into_iter().zip(states) {
                    let from = SlotStateV1::from_u8(from).unwrap();
                    let to = SlotStateV1::from_u8(to).unwrap();
                    assert!(
                        from == to || slot_state_transition_allowed(from, to),
                        "illegal observed slot edge {from:?}->{to:?}"
                    );
                }
                assert!(
                    states
                        .iter()
                        .filter(|s| **s == SlotStateV1::Running as u8)
                        .count()
                        <= 1,
                    "two running slots: {states:?}"
                );
                state_writes += 1;
                eprintln!(
                    "T9_SLOT_STATE tx={transaction_id} seq={} states={states:?}",
                    event.sequence
                );
            } else if write.tag == LifecycleSymbol::SlotFrames as u32 {
                let before = bindings;
                bindings[offset..offset + write.bytes.len()].copy_from_slice(&write.bytes);
                for pid in 1..PID_ROWS {
                    let frame =
                        u32::from_le_bytes(bindings[pid * 4..pid * 4 + 4].try_into().unwrap());
                    let old = u32::from_le_bytes(before[pid * 4..pid * 4 + 4].try_into().unwrap());
                    if frame == old || frame == FRAME_ID_NONE {
                        continue;
                    }
                    assert_eq!(old, FRAME_ID_NONE, "rebind occupied slot");
                    let parent = states
                        .iter()
                        .position(|s| *s == SlotStateV1::Running as u8)
                        .map(|p| u32::from_le_bytes(before[p * 4..p * 4 + 4].try_into().unwrap()))
                        .unwrap_or(FRAME_ID_NONE);
                    assert_eq!(frame as usize, identities.len(), "FrameID reused/skipped");
                    assert!(identities.insert(frame, (parent, pid)).is_none());
                }
            } else if write.tag == LifecycleSymbol::CallFacts as u32 {
                replay_fact_write(&mut facts, offset, &write.bytes);
            } else if write.tag == LifecycleSymbol::TypedCallFacts as u32 {
                // Separate V3 projection is checked by the typed-fact oracle;
                // legacy CALL_ENTER/Grant replay still uses the unchanged V1 facts.
            } else if write.tag == LifecycleSymbol::SecurityEvidence as u32 {
                security[offset..offset + write.bytes.len()].copy_from_slice(&write.bytes);
            } else if write.tag == LifecycleSymbol::ContractDirectory as u32 {
                directory[offset..offset + write.bytes.len()].copy_from_slice(&write.bytes);
            } else if write.tag == LifecycleSymbol::PinnedCaller as u32 {
                pinned_caller[offset..offset + write.bytes.len()].copy_from_slice(&write.bytes);
            } else if grant_replay.apply(write.tag, offset, &write.bytes) {
                // Successful stores into the fixed Kernel-private tables.
            } else {
                panic!("unknown lifecycle symbol");
            }
        }
        if event.kind == VmKindEvent::KernelCheckpoint
            && event.call_id == Some(LifecycleSymbol::ValidateRoot as u32)
        {
            assert!(
                validated_root
                    .replace((
                        event.checkpoint_a0.expect("root contract"),
                        event.checkpoint_a1.expect("root entry")
                    ))
                    .is_none(),
                "duplicate root validation"
            );
        }
        if event.kind == VmKindEvent::KernelCheckpoint
            && event.call_id == Some(LifecycleSymbol::ValidateOnly as u32)
        {
            let evidence =
                txplane_abi::suite::stable_v1::hook::SecurityExecutionEvidenceV1::from_le_bytes(
                    &security,
                )
                .unwrap();
            let parent_pid = event.checkpoint_a0.expect("validation parent pid") as usize;
            let child_pid = event.checkpoint_a1.expect("validation child pid") as usize;
            assert!((1..PID_ROWS).contains(&parent_pid) && (1..PID_ROWS).contains(&child_pid));
            let bound =
                |pid: usize| u32::from_le_bytes(bindings[pid * 4..pid * 4 + 4].try_into().unwrap());
            assert_eq!(bound(child_pid), evidence.last_frame_id);
            assert_eq!(bound(parent_pid), identities[&evidence.last_frame_id].0);
            assert!(
                validation_only.replace(evidence.last_frame_id).is_none(),
                "overlapping candidates"
            );
        }
        if event.kind == VmKindEvent::KernelCheckpoint
            && event.call_id == Some(LifecycleSymbol::CallEnterEnd as u32)
        {
            use txplane_abi::suite::stable_v1::hook::{
                CallAncestorViewV1, CallEnterPayloadV1, ProposedGrantViewV1,
                SecurityHookInputHeaderV1,
            };
            let evidence =
                txplane_abi::suite::stable_v1::hook::SecurityExecutionEvidenceV1::from_le_bytes(
                    &security,
                )
                .unwrap();
            let allowed = match event.checkpoint_a0 {
                Some(0) => false,
                Some(1) => true,
                other => panic!("invalid hook outcome {other:?}"),
            };
            if let Some((contract, entry)) = validated_root.take() {
                assert_eq!(evidence.last_frame_id, 0);
                assert_eq!(evidence.last_contract_handle, contract);
                assert_eq!(evidence.last_entry_id, entry);
                assert_eq!(identities[&0].0, FRAME_ID_NONE);
                use txplane_abi::suite::stable_v1::contract_table::{
                    CONTRACT_TABLE_MAGIC, CONTRACT_TABLE_MAX_ENTRIES, CONTRACT_TABLE_VERSION,
                };
                let word = |o| u32::from_le_bytes(directory[o..o + 4].try_into().unwrap());
                assert_eq!(word(0), CONTRACT_TABLE_MAGIC);
                assert_eq!(word(4), CONTRACT_TABLE_VERSION);
                let count = word(8) as usize;
                assert!((1..=CONTRACT_TABLE_MAX_ENTRIES).contains(&count));
                let targets: Vec<_> = (0..count)
                    .map(|i| 16 + i * 24)
                    .filter(|&o| word(o) == contract)
                    .collect();
                assert_eq!(targets.len(), 1);
                let identity = CallIdentity {
                    source_domain_id: u32::MAX,
                    destination_domain_id: word(targets[0] + 12),
                    caller_contract_handle: u32::MAX,
                    callee_contract_handle: contract,
                    entry_id: entry,
                };
                assert!(
                    hooks
                        .insert(
                            0,
                            (
                                event.sequence,
                                allowed,
                                identity,
                                Vec::new(),
                                grant_replay.root_candidate()
                            )
                        )
                        .is_none()
                );
                continue;
            }
            if let Some(frame) = validation_only.take() {
                assert_eq!(
                    frame, evidence.last_frame_id,
                    "validation belongs to another candidate"
                );
                assert!(
                    allowed,
                    "validation-only rejection needs explicit failure evidence"
                );
                let parent = identities[&frame].0;
                let caller_handle = u32::from_le_bytes(pinned_caller);
                use txplane_abi::suite::stable_v1::contract_table::{
                    CONTRACT_TABLE_MAGIC, CONTRACT_TABLE_MAX_ENTRIES, CONTRACT_TABLE_VERSION,
                };
                let word = |offset: usize| {
                    u32::from_le_bytes(directory[offset..offset + 4].try_into().unwrap())
                };
                assert_eq!(word(0), CONTRACT_TABLE_MAGIC);
                assert_eq!(word(4), CONTRACT_TABLE_VERSION);
                let count = word(8) as usize;
                assert!((1..=CONTRACT_TABLE_MAX_ENTRIES).contains(&count));
                let targets: Vec<_> = (0..count)
                    .map(|i| 16 + i * 24)
                    .filter(|&offset| {
                        // CTT0 is the loaded-member directory. Entry identity
                        // comes from the current CALL_ENTER evidence; the
                        // Kernel resolves every admitted entry of this member
                        // to the same domain (contract_table::resolve).
                        word(offset) == evidence.last_contract_handle
                    })
                    .collect();
                assert_eq!(
                    targets.len(),
                    1,
                    "candidate must resolve in the actual CTT0"
                );
                let source_domains: std::collections::BTreeSet<_> = (0..count)
                    .map(|i| 16 + i * 24)
                    .filter(|&offset| word(offset) == caller_handle)
                    .map(|offset| word(offset + 12))
                    .collect();
                assert_eq!(
                    source_domains.len(),
                    1,
                    "pinned caller must resolve to one domain"
                );
                let identity = CallIdentity {
                    source_domain_id: *source_domains.first().unwrap(),
                    destination_domain_id: word(targets[0] + 12),
                    caller_contract_handle: caller_handle,
                    callee_contract_handle: evidence.last_contract_handle,
                    entry_id: evidence.last_entry_id,
                };
                let mut ancestors = Vec::new();
                let mut ancestor = parent;
                while ancestor != FRAME_ID_NONE {
                    let caller = hooks[&ancestor].2;
                    ancestors.push(CallAncestorViewV1 {
                        frame_id: ancestor,
                        domain_id: caller.destination_domain_id,
                        entry_contract_handle: caller.callee_contract_handle,
                        entry_id: caller.entry_id,
                    });
                    ancestor = identities[&ancestor].0;
                }
                assert!(
                    hooks
                        .insert(
                            frame,
                            (
                                event.sequence,
                                allowed,
                                identity,
                                ancestors,
                                grant_replay.pending_candidate()
                            )
                        )
                        .is_none(),
                    "duplicate CALL_ENTER candidate"
                );
                continue;
            }
            let header = SecurityHookInputHeaderV1::from_le_bytes(
                &facts[..SecurityHookInputHeaderV1::BYTE_LEN],
            )
            .unwrap();
            assert_eq!(
                header.current_frame_id, evidence.last_frame_id,
                "stale CALL_ENTER scratch"
            );
            let offset = header.payload_offset as usize;
            let payload = CallEnterPayloadV1::from_le_bytes(
                &facts[offset..offset + CallEnterPayloadV1::BYTE_LEN],
            )
            .unwrap();
            assert!(header.total_length as usize <= facts.len());
            assert_eq!(header.payload_length as usize, CallEnterPayloadV1::BYTE_LEN);
            assert!(
                payload.ancestors_offset as usize
                    + payload.ancestor_count as usize * CallAncestorViewV1::BYTE_LEN
                    <= header.total_length as usize
            );
            let mut ancestors = Vec::new();
            for index in 0..payload.ancestor_count as usize {
                let offset =
                    payload.ancestors_offset as usize + index * CallAncestorViewV1::BYTE_LEN;
                ancestors.push(
                    CallAncestorViewV1::from_le_bytes(
                        &facts[offset..offset + CallAncestorViewV1::BYTE_LEN],
                    )
                    .unwrap(),
                );
            }
            assert!(
                payload.proposed_grants_offset as usize
                    + payload.proposed_grant_count as usize * ProposedGrantViewV1::BYTE_LEN
                    <= header.total_length as usize
            );
            let grants: Vec<_> = (0..payload.proposed_grant_count as usize)
                .map(|index| {
                    let offset = payload.proposed_grants_offset as usize
                        + index * ProposedGrantViewV1::BYTE_LEN;
                    ProposedGrantViewV1::from_le_bytes(
                        &facts[offset..offset + ProposedGrantViewV1::BYTE_LEN],
                    )
                    .unwrap()
                })
                .collect();
            assert!(
                hooks
                    .insert(
                        header.current_frame_id,
                        (event.sequence, allowed, payload.into(), ancestors, grants)
                    )
                    .is_none(),
                "duplicate CALL_ENTER candidate"
            );
        }
        if event.kind == VmKindEvent::KernelCheckpoint
            && event.call_id == Some(LifecycleSymbol::CommitStagedGrants as u32)
        {
            // Observe the actual child_pid argument, not the last requested
            // target. Entering this function is not proof it later succeeded.
            let pid = event.checkpoint_a0.expect("child pid") as usize;
            assert!((1..PID_ROWS).contains(&pid));
            let frame = u32::from_le_bytes(bindings[pid * 4..pid * 4 + 4].try_into().unwrap());
            let (sequence, allowed, _, _, _) =
                hooks.get(&frame).expect("Grant commit without hook");
            assert!(
                *allowed && *sequence < event.sequence,
                "Grant commit before allow"
            );
            assert!(grant_commits.insert(frame), "duplicate staged Grant commit");
        }
        if event.kind == VmKindEvent::MemoryCandidateReady && event.owner_slot.is_some() {
            let pid = event.owner_slot.unwrap() as usize + 1;
            let frame = u32::from_le_bytes(bindings[pid * 4..pid * 4 + 4].try_into().unwrap());
            assert!(
                identities.contains_key(&frame),
                "memory batch has no bound FrameID"
            );
            assert!(
                ready
                    .insert(frame, (event.sequence, event.owner_slot))
                    .is_none(),
                "duplicate user batch"
            );
            // The Kernel orders CALL_ENTER before MEMORY publication. The
            // host observer may flush the instruction checkpoint after the
            // following HCALL event, so reconcile the frame join below rather
            // than treating event-buffer order as the security decision order.
            if let Some((sequence, allowed, _, _, _)) = hooks.get(&frame) {
                assert!(*allowed, "memory batch prepared after hook deny");
                assert!(
                    *sequence < event.sequence,
                    "memory batch precedes hook completion"
                );
            }
        }
        if event.kind == VmKindEvent::MemoryPublished && event.owner_slot.is_some() {
            // Ownerless bootstrap memory is Kernel infrastructure, not a
            // user Frame publication. Root and child user views both wait
            // for their actual CALL_ENTER allow decision.
            let pid = event.owner_slot.unwrap() as usize + 1;
            let frame = u32::from_le_bytes(bindings[pid * 4..pid * 4 + 4].try_into().unwrap());
            let (prepared, owner) = ready.get(&frame).expect("publish without prepared batch");
            assert!(*prepared < event.sequence);
            assert_eq!(*owner, event.owner_slot);
            assert_eq!(identities[&frame].1, event.owner_slot.unwrap() as usize + 1);
            assert!(event.memory_view.is_some() && event.generation.is_some());
            published_views.insert(frame, (event.memory_view, event.generation));
            publications += 1;
            if let Some((sequence, allowed, _, _, _)) = hooks.get(&frame) {
                assert!(*allowed, "publish after hook deny");
                assert!(
                    *sequence < event.sequence,
                    "publish precedes hook completion"
                );
            }
        }
        if event.kind == VmKindEvent::ContextInstalled {
            let pid = event.owner_slot.unwrap() as usize + 1;
            assert_eq!(
                states
                    .iter()
                    .filter(|s| **s == SlotStateV1::Running as u8)
                    .count(),
                1
            );
            assert_eq!(states[pid], SlotStateV1::Running as u8);
            let frame = u32::from_le_bytes(bindings[pid * 4..pid * 4 + 4].try_into().unwrap());
            assert_eq!(
                published_views.get(&frame),
                Some(&(event.memory_view, event.generation)),
                "USER context differs from published view/generation"
            );
            let (_, _, payload, _, proposed) = &hooks[&frame];
            grant_replay.user_entry(
                frame,
                payload.destination_domain_id,
                event.memory_view.unwrap(),
                entered_frames.insert(frame),
                proposed,
                (identities[&frame].0, payload.source_domain_id),
            );
            let (hook_sequence, allowed, _, _, _) = &hooks[&frame];
            assert!(
                *allowed && *hook_sequence < event.sequence,
                "USER entry bypassed CALL_ENTER"
            );
            let mut parent = identities[&frame].0;
            while parent != FRAME_ID_NONE {
                let (next, parent_pid) = identities[&parent];
                assert_eq!(states[parent_pid], SlotStateV1::Suspended as u8);
                parent = next;
            }
            installs += 1;
        }
    }
    assert!(state_writes > 0 && installs > 0, "no source observations");
    assert!(grant_replay.writes > 0);
    for frame in ready.keys() {
        let (_, allowed, _, _, _) = hooks
            .get(frame)
            .expect("memory batch without completed CALL_ENTER");
        assert!(*allowed, "memory batch belongs to denied CALL_ENTER");
    }
    assert_eq!(grant_replay.first_entries, publications as usize);
    if outcome != Some(true) {
        grant_replay.refused_target(
            &published_views
                .values()
                .map(|(view, _)| view.unwrap())
                .collect(),
        );
    }
    for (id, (_, _, payload, ancestors, _)) in &hooks {
        let mut parent = identities[id].0;
        if parent != FRAME_ID_NONE {
            let (_, _, caller, _, _) = &hooks[&parent];
            assert_eq!(
                payload.caller_contract_handle,
                caller.callee_contract_handle
            );
            assert_eq!(payload.source_domain_id, caller.destination_domain_id);
        }
        for ancestor in ancestors {
            assert_eq!(ancestor.frame_id, parent);
            let (_, _, caller, _, _) = &hooks[&parent];
            assert_eq!(ancestor.domain_id, caller.destination_domain_id);
            assert_eq!(
                ancestor.entry_contract_handle,
                caller.callee_contract_handle
            );
            assert_eq!(ancestor.entry_id, caller.entry_id);
            parent = identities[&parent].0;
        }
        assert_eq!(parent, FRAME_ID_NONE, "incomplete observed ancestor chain");
    }
    assert_eq!(
        ready.len(),
        publications as usize,
        "unmatched prepared user batch"
    );
    assert_eq!(
        grant_commits,
        (1..publications).collect(),
        "staged Grant commits differ from published children"
    );
    if outcome == Some(true) {
        assert_eq!(hooks.len(), identities.len());
        assert_eq!(publications as usize, identities.len());
        let snapshots = observer.grant_snapshots();
        let snapshot = snapshots
            .iter()
            .find(|s| s.transaction_id == transaction_id)
            .unwrap();
        let frames = snapshot
            .frames
            .as_ref()
            .expect("trusted final FrameHistory");
        assert_eq!(frames.len(), identities.len());
        for (id, (frame, domain)) in frames.iter().enumerate() {
            assert_eq!(frame.parent_frame_id, identities[&(id as u32)].0);
            assert_eq!(frame.final_state, FRAME_STATE_RETURNED);
            let (_, allowed, payload, ancestors, proposed) = &hooks[&(id as u32)];
            assert!(*allowed);
            assert_eq!(payload.destination_domain_id, *domain);
            assert_eq!(payload.callee_contract_handle, frame.contract_handle);
            assert_eq!(payload.entry_id, frame.entry_id);
            let mut parent = frame.parent_frame_id;
            for ancestor in ancestors {
                assert_eq!(ancestor.frame_id, parent, "Kernel ancestor chain mismatch");
                let (row, ancestor_domain) = &frames[parent as usize];
                assert_eq!(ancestor.entry_contract_handle, row.contract_handle);
                assert_eq!(ancestor.entry_id, row.entry_id);
                assert_eq!(ancestor.domain_id, *ancestor_domain);
                parent = row.parent_frame_id;
            }
            assert_eq!(parent, FRAME_ID_NONE, "truncated ancestor chain");
            let final_grants = snapshot.records.as_ref().unwrap();
            let mut proposed_ids = std::collections::BTreeSet::new();
            for grant in proposed {
                assert!(
                    proposed_ids.insert(grant.effective_grant_id),
                    "duplicate candidate GrantID"
                );
                let final_grant = &final_grants[grant.effective_grant_id as usize];
                assert_eq!(grant.object_id, final_grant.object_id);
                assert_eq!(grant.rights, final_grant.rights);
                assert_eq!(grant.parent_grant_id, final_grant.parent_grant_id);
                // Return/ownership settlement can promote a frame grant to a
                // domain grant. Final subject is not publication-time scope.
                use txplane_abi::suite::stable_v1::ledger::GRANT_ID_NONE;
                if grant.parent_grant_id != GRANT_ID_NONE {
                    let parent = &final_grants[grant.parent_grant_id as usize];
                    assert_eq!(parent.object_id, grant.object_id);
                    assert_eq!(
                        grant.rights & !parent.rights,
                        0,
                        "derived rights amplification"
                    );
                }
            }
            // Reverse join detects extra frame grants absent from CALL_ENTER;
            // this is final authority, not evidence of exact activation time.
            for (grant_id, grant) in final_grants.iter().enumerate() {
                if grant.subject_kind == txplane_abi::suite::stable_v1::ledger::GRANT_SUBJECT_FRAME
                    && grant.subject_id == id as u32
                {
                    assert!(
                        proposed_ids.contains(&(grant_id as u32)),
                        "unannounced frame grant"
                    );
                }
            }
        }
    } else if outcome == Some(false) {
        let (frame, (_, allowed, _, _, _)) = hooks.last_key_value().unwrap();
        assert!(!allowed, "expected a real hook denial");
        // The Kernel may reserve/bind the candidate internally before its
        // hook. Reservation is not USER/View publication: its ordinal must
        // remain beyond all published user Frames and the slot is freed.
        assert_eq!(publications, *frame, "denied target was published");
        if let Some((_, pid)) = identities.get(frame) {
            assert_eq!(states[*pid], SlotStateV1::Free as u8);
        }
    } else {
        assert!(hooks.values().all(|(_, allowed, _, _, _)| *allowed));
        assert_eq!(
            hooks.len(),
            publications as usize,
            "interrupted target must not publish or fake a completed hook"
        );
    }
    eprintln!(
        "T9_CALL_ENTER_RECONCILED tx={transaction_id} hooks={} publications={publications} outcome={outcome:?}",
        hooks.len()
    );
}

#[derive(Clone, Copy, Debug)]
enum DeterminismCase {
    H01,
    H04a,
    H04b,
    N01,
    N05a,
    N08,
    R01,
}

#[derive(Clone, Copy, Debug)]
enum PerformanceConfig {
    Base,
    DomainDenyAll,
    CallbackEntryDeny,
    ControlledCallback,
    ControlledGrantEffect,
    LiquidationControlled,
}

#[derive(Clone, Copy, Debug)]
struct PerformanceScenario {
    case_id: &'static str,
    variant: &'static str,
    mode: TestMode,
    config: PerformanceConfig,
    allow: bool,
}

fn performance_binding(
    config: PerformanceConfig,
) -> Option<(
    t9_validation_contracts::Scope,
    &'static [u32],
    TopologyBinding,
)> {
    use t9_validation_contracts::Scope;
    match config {
        PerformanceConfig::Base => None,
        PerformanceConfig::DomainDenyAll => {
            Some((Scope::Domain, &[0, 1, 2, 3, 4], TopologyBinding::Disabled))
        }
        PerformanceConfig::CallbackEntryDeny => {
            Some((Scope::Domain, &[1], TopologyBinding::Disabled))
        }
        PerformanceConfig::ControlledCallback => Some((Scope::Domain, &[], TopologyBinding::Full)),
        PerformanceConfig::ControlledGrantEffect => {
            Some((Scope::Domain, &[], TopologyBinding::FullWithGrantEffect))
        }
        PerformanceConfig::LiquidationControlled => {
            Some((Scope::Domain, &[0, 3, 4], TopologyBinding::Full))
        }
    }
}

/// Hash only protocol-visible decisions and effects. Transaction IDs, event
/// sequence numbers, ViewIDs, slot generations and timing/resource counters
/// are deliberately excluded because they are physical execution details.
fn t9_semantic_digest(
    runner: &TransactionRunner<VmRouter>,
    receipt: &txplane_chain::abi::TransactionReceipt,
    observer: &TxPlaneRv32Observer,
) -> [u8; 32] {
    let mut canonical = String::new();
    writeln!(&mut canonical, "status={:?}", receipt.status).unwrap();
    writeln!(&mut canonical, "failure={:?}", receipt.failure).unwrap();
    writeln!(&mut canonical, "changed={:?}", receipt.changed_objects).unwrap();
    writeln!(&mut canonical, "created={:?}", receipt.created_objects).unwrap();
    writeln!(&mut canonical, "deleted={:?}", receipt.deleted_objects).unwrap();
    writeln!(&mut canonical, "events={:?}", receipt.event_materials).unwrap();
    writeln!(
        &mut canonical,
        "logical_calls={}",
        receipt.resource_usage.cross_domain_calls
    )
    .unwrap();

    // Include all frozen T9 application objects, but not the fee object. This
    // captures committed contents, versions, types and ownership while keeping
    // fee accounting outside the application-effect oracle.
    for object_id in [
        59001_u64, 59002, 59003, 59004, 59005, 59006, 59007, 59008, 59015,
    ] {
        if let Some(object) = runner.object(object_id) {
            writeln!(&mut canonical, "object={object:?}").unwrap();
        }
    }
    for stage in observer
        .effect_stages()
        .into_iter()
        .filter(|stage| stage.transaction_id == receipt.transaction_id)
    {
        writeln!(&mut canonical, "trace_level={}", stage.trace_level).unwrap();
        writeln!(&mut canonical, "typed_objects={:?}", stage.object_materials).unwrap();
        writeln!(&mut canonical, "typed_events={:?}", stage.event_materials).unwrap();
    }
    Sha256::digest(canonical.as_bytes()).into()
}

fn t9_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn setup(
    settlement_amount: u32,
) -> (
    TransactionRunner<VmRouter>,
    BTreeMap<String, u64>,
    TxPlaneRv32Observer,
) {
    setup_with_bindings(settlement_amount, None)
}

fn setup_with_bindings(
    settlement_amount: u32,
    binding: Option<(t9_validation_contracts::Scope, &[u32], TopologyBinding)>,
) -> (
    TransactionRunner<VmRouter>,
    BTreeMap<String, u64>,
    TxPlaneRv32Observer,
) {
    // Suite 4 persistent configuration supports the two T9 reporting modes.
    // LINEAGE preserves the behavior that the bootstrap used before trace-level
    // parameterization; H04b opts into EFFECT explicitly.
    setup_with_bindings_and_trace(settlement_amount, binding, TraceLevel::Lineage)
}

fn setup_with_bindings_and_trace(
    settlement_amount: u32,
    binding: Option<(t9_validation_contracts::Scope, &[u32], TopologyBinding)>,
    trace_level: TraceLevel,
) -> (
    TransactionRunner<VmRouter>,
    BTreeMap<String, u64>,
    TxPlaneRv32Observer,
) {
    setup_with_bindings_and_trace_for_target(
        settlement_amount,
        binding,
        trace_level,
        "lending_market",
    )
}

fn setup_with_bindings_and_trace_for_target(
    settlement_amount: u32,
    binding: Option<(t9_validation_contracts::Scope, &[u32], TopologyBinding)>,
    trace_level: TraceLevel,
    no_reentry_target: &str,
) -> (
    TransactionRunner<VmRouter>,
    BTreeMap<String, u64>,
    TxPlaneRv32Observer,
) {
    setup_with_lifecycle_observation(
        settlement_amount,
        binding,
        trace_level,
        no_reentry_target,
        false,
    )
}

fn setup_with_lifecycle_observation(
    settlement_amount: u32,
    binding: Option<(t9_validation_contracts::Scope, &[u32], TopologyBinding)>,
    trace_level: TraceLevel,
    no_reentry_target: &str,
    observe_lifecycle: bool,
) -> (
    TransactionRunner<VmRouter>,
    BTreeMap<String, u64>,
    TxPlaneRv32Observer,
) {
    setup_with_runtime_suite(
        settlement_amount,
        binding,
        trace_level,
        no_reentry_target,
        observe_lifecycle,
        stable_runtime(),
        false,
        None,
        None,
        None,
    )
}

fn stable_runtime() -> bool {
    match std::env::var("TXPLANE_T9_SUITE").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("7") => true,
        other => panic!("unsupported T9 acceptance Suite: {other:?}"),
    }
}

/// Candidate Suite 6 must be requested explicitly. The positive type control
/// changes only the bound expected type, never the object or projected facts.
fn setup_with_runtime_suite(
    settlement_amount: u32,
    binding: Option<(t9_validation_contracts::Scope, &[u32], TopologyBinding)>,
    trace_level: TraceLevel,
    no_reentry_target: &str,
    observe_lifecycle: bool,
    _stable: bool,
    matching_type: bool,
    shared_proofs: Option<&txplane_chain::vm::SharedImmutableRuntimeCache>,
    shared_admission: Option<&txplane_chain::chain::ledger::SharedSecurityAdmissionCache>,
    prepared_bpa: Option<&[u8]>,
) -> (
    TransactionRunner<VmRouter>,
    BTreeMap<String, u64>,
    TxPlaneRv32Observer,
) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let kernel_path = std::env::var_os("TXPLANE_RISCV32_KERNEL")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("../../kernel/kernel.elf"));
    let kernel = std::fs::read(&kernel_path).expect("read real kernel ELF");
    eprintln!(
        "T9_SMOKE kernel_path={} kernel_sha256={:x}",
        kernel_path.display(),
        Sha256::digest(&kernel)
    );
    let observer = TxPlaneRv32Observer::new();
    let controller = TxPlaneTestController::new();
    if observe_lifecycle {
        install_kernel_lifecycle_watches(&kernel, &controller);
    }
    let mut factory = TxPlaneRv32Factory::from_environment().expect("selected memory backend");
    #[cfg(feature = "workload-measurement")]
    if std::env::var_os("TXPLANE_E05_COMP_REQUEST").is_some() {
        factory = factory.with_full_workload_observations();
    }
    if let Some(proofs) = shared_proofs {
        factory = factory.with_shared_immutable_runtime_cache(proofs.clone());
    }
    let router = VmRouter::new().with_backend(
        VmKind::TxPlaneRv32,
        factory
            .with_observer(observer.clone())
            .with_test_controller(controller.clone()),
    );
    let config = RunnerConfig {
        max_resource_limit: LIMIT,
        ..Default::default()
    };
    let mut runner = TransactionRunner::new(router, config).unwrap();
    runner.install_foundation_test_support(observer.clone(), controller);
    if let Some(proofs) = shared_admission {
        runner.install_shared_security_admission_cache(proofs.clone());
    }
    runner
        .register_object_type(ObjectType {
            id: 1,
            layout_ref: 1,
            max_logical_length: 4096,
            transfer_policy: ObjectTransferPolicy::default(),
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
    for (id, length) in [(59011, 8), (59012, 4), (59013, 4), (59014, 4), (59015, 4)] {
        runner
            .register_object_type(ObjectType {
                id,
                layout_ref: 1,
                max_logical_length: length,
                transfer_policy: ObjectTransferPolicy::default(),
            })
            .unwrap();
    }
    // Defer initial objects until the exact BPA determines member identities.
    let mut fixture_objects = Vec::new();
    for (id, local_type, data) in [
        (
            59001,
            59011,
            [100u32.to_le_bytes(), 0u32.to_le_bytes()].concat(),
        ),
        (59002, 59012, settlement_amount.to_le_bytes().to_vec()),
        (59003, 59012, settlement_amount.to_le_bytes().to_vec()),
        (59004, 59015, settlement_amount.to_le_bytes().to_vec()),
        (59006, 59012, 7u32.to_le_bytes().to_vec()),
        (59007, 59013, settlement_amount.to_le_bytes().to_vec()),
        (59008, 59014, 9u32.to_le_bytes().to_vec()),
        (59015, 59012, settlement_amount.to_le_bytes().to_vec()),
    ] {
        fixture_objects.push(LedgerObject {
            id,
            version: 1,
            owner: OwnerIdentity::Account(CALLER),
            object_type_id: local_type,
            data,
        });
    }
    if binding.is_some_and(|(_, _, topology)| topology == TopologyBinding::EpochCapacity) {
        for id in [59009, 59010, 59014] {
            fixture_objects.push(LedgerObject {
                id,
                version: 1,
                owner: OwnerIdentity::Account(CALLER),
                object_type_id: 59014,
                data: (id as u32).to_le_bytes().to_vec(),
            });
        }
    }
    install_kernel_domain_with_object_types_and_trace_level(
        &mut runner,
        &kernel,
        CALLER,
        1,
        &[1, 59011, 59012, 59013, 59014, 59015],
        BootstrapIds::STANDALONE,
        trace_level as u32,
    )
    .unwrap();
    runner
        .register_profile(ExecutionProfile {
            id: 900,
            target: ExecutionTarget {
                vm_kind: VmKind::TxPlaneRv32,
                vm_abi_version: 1,
                effect_authority: EffectAuthority::TxPlaneGuestSealed,
            },
            kernel_artifact_id: Some(1),
            trace_level,
            policy_set: vec![txplane_chain::abi::PolicySetEntry {
                policy_id: 1,
                artifact_id: None,
                abi_version: 1,
                entry_offset: 0,
                stack_budget: 0,
                trace_requirement: trace_level,
            }],
            kcall_catalog: BUILTIN_KCALL_IDS
                .into_iter()
                .map(|id| (id, format!("KCALL_{id}")))
                .collect(),
            ..Default::default()
        })
        .unwrap();
    runner.activate_profile(900).unwrap();
    let bpa = if let Some((scope, entries, topology)) = binding {
        activate_guard_modules(
            &mut runner,
            binding.is_some_and(|(_, _, topology)| topology == TopologyBinding::FaultProbe),
        );
        prepared_bpa.map_or_else(
            || {
                build_configured_bpa_with_type_control(
                    scope,
                    entries,
                    topology,
                    no_reentry_target,
                    matching_type,
                )
            },
            <[u8]>::to_vec,
        )
    } else {
        assert!(
            prepared_bpa.is_none(),
            "base BPA must use the checked fixture"
        );
        std::fs::read(root.join(
            "../../contract-examples/txplane_t9_serial_callback/out/txplane_t9_serial_callback.bpa",
        ))
        .expect("make verify-bpa first")
    };
    eprintln!("T9_SMOKE bpa_sha256={:x}", Sha256::digest(&bpa));
    let ids = bpa_artifact_ids(&read_verified_package(&bpa).unwrap(), 910).unwrap();
    let mut type_ids = BTreeMap::new();
    for (member, local, expected) in [
        ("lending_market", 59011, T9_POSITION_TYPE),
        ("liquidation_adapter", 59012, T9_SETTLEMENT_TYPE),
        ("liquidation_adapter", 59013, T9_WRONG_TYPE),
        ("lending_market", 59014, T9_ROOT_ONLY_TYPE),
        ("liquidation_adapter_alt_domain", 59015, T9_ALT_TYPE),
    ] {
        let registered = runner
            .register_genesis_type_definition(ids[member], local)
            .unwrap();
        assert_eq!(
            registered, expected,
            "frozen T9 type allocation: {member}/{local}"
        );
        type_ids.insert(local, registered);
    }
    for mut object in fixture_objects {
        object.object_type_id = type_ids[&object.object_type_id];
        runner.put_genesis_object(object).unwrap();
    }

    let entry = EntryAbi {
        abi_version: 1,
        argument_layout: ArgumentLayout::RawBytes {
            min_len: 0,
            max_len: u32::MAX,
        },
        loader: EntryLoader::PrelinkDynamic {
            symbol: "__txplane_entry_placeholder".into(),
            module: "lending_market".into(),
            function: "liquidate".into(),
        },
        entry_id: u32::MAX,
        ..Default::default()
    };
    let deploy = TransactionBuilder::deploy(9000, 910, ArtifactFormat::RiscvElf32Le, bpa, entry)
        .caller(CALLER)
        .resource_limit(LIMIT)
        .encode()
        .unwrap();
    runner.submit_transaction(&deploy).unwrap();
    let receipt = runner.run_next().unwrap();
    assert_eq!(
        receipt.status,
        ReceiptStatus::Committed,
        "deployment: {receipt:?}"
    );
    (runner, ids, observer)
}

#[test]
fn t9_real_base_call_paths_smoke() {
    run_object_paths(25);
    // Use a separate amount to show A2 reads the actual object instead of returning the original sample constant.
    run_object_paths(37);
}

#[test]
fn t9_p01_executes_one_cross_domain_leg_without_callback() {
    const TX_ID: u64 = 9810;
    let (mut runner, ids, observer) = setup(25);
    let mode = TestMode::NoCallbackBaseline as u32;
    let mut tx = TransactionBuilder::new(TX_ID, ids["lending_market"])
        .caller(CALLER)
        .arguments(encode_prelink_call_arguments(
            "lending_market",
            "liquidate",
            &mode.to_le_bytes(),
        ))
        .gas_payment(GAS, 1)
        .expected_gas_version(runner.gas_object(GAS).unwrap().version)
        .resource_limit(LIMIT);
    for (name, id) in &ids {
        if name != "lending_market" {
            tx = tx.contract_dependency(*id);
        }
    }
    runner.submit_transaction(&tx.encode().unwrap()).unwrap();
    let receipt = runner.run_next().unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:?}");
    assert_eq!(receipt.resource_usage.cross_domain_calls, 1);
    let published_slots = observer
        .vm_events()
        .into_iter()
        .filter(|event| event.transaction_id == TX_ID && event.kind == VmKindEvent::MemoryPublished)
        .filter_map(|event| event.owner_slot)
        .collect::<Vec<_>>();
    assert_eq!(published_slots, [0, 1], "P01 must not create A2/S2");
    assert!(
        receipt
            .event_materials
            .iter()
            .all(|event| event.source_frame_id <= 1),
        "P01 contains a callback-sourced event: {receipt:?}"
    );
}

fn submit_lending_mode(
    runner: &mut TransactionRunner<VmRouter>,
    ids: &BTreeMap<String, u64>,
    transaction_id: u64,
    mode: TestMode,
) -> txplane_chain::abi::TransactionReceipt {
    submit_lending_mode_with_limit(runner, ids, transaction_id, mode, LIMIT)
}

fn submit_lending_mode_with_limit(
    runner: &mut TransactionRunner<VmRouter>,
    ids: &BTreeMap<String, u64>,
    transaction_id: u64,
    mode: TestMode,
    resource_limit: u64,
) -> txplane_chain::abi::TransactionReceipt {
    let mut tx = TransactionBuilder::new(transaction_id, ids["lending_market"])
        .caller(CALLER)
        .arguments(encode_prelink_call_arguments(
            "lending_market",
            "liquidate",
            &(mode as u32).to_le_bytes(),
        ))
        .gas_payment(GAS, 1)
        .expected_gas_version(runner.gas_object(GAS).unwrap().version)
        .resource_limit(LIMIT);
    for (name, id) in ids {
        if name != "lending_market" {
            tx = tx.contract_dependency(*id);
        }
    }
    tx = tx.resource_limit(resource_limit);
    runner.submit_transaction(&tx.encode().unwrap()).unwrap();
    runner.run_next().unwrap()
}

/// N16 uses the same finite budget for a successful control and an infinite
/// callback. This proves the budget admits A1/B1/A2 and fails inside A2.
#[test]
fn t9_n16_callback_exhausts_transaction_budget() {
    const CALLBACK_BUDGET: u64 = 2_000_000;
    for mode in [TestMode::Settled, TestMode::CallbackResourceExhaustion] {
        let (mut runner, ids, observer) = setup(25);
        let before = [59001, 59002, 59003, 59004, 59006, 59007, 59008]
            .map(|id| runner.object(id).unwrap().clone());
        let receipt =
            submit_lending_mode_with_limit(&mut runner, &ids, 9820, mode, CALLBACK_BUDGET);
        eprintln!(
            "T9_N16 mode={mode:?} status={:?} gas={}",
            receipt.status, receipt.resource_usage.gas_consumed
        );
        if mode == TestMode::Settled {
            assert_eq!(receipt.status, ReceiptStatus::Committed);
            continue;
        }
        assert_eq!(
            receipt.status,
            ReceiptStatus::Rejected(txplane_chain::error::ErrorCode::ResourceExhausted)
        );
        assert_eq!(receipt.resource_usage.gas_consumed, CALLBACK_BUDGET);
        assert!(
            receipt
                .trace
                .iter()
                .any(|row| row == "txplane-rv32:out-of-gas")
        );
        let vm = observer.vm_events();
        assert!(vm.iter().any(|e| e.transaction_id == 9820
            && e.kind == VmKindEvent::ContextInstalled
            && e.owner_slot == Some(2)));
        let a2 = vm
            .iter()
            .rfind(|e| e.transaction_id == 9820 && e.kind == VmKindEvent::ContextInstalled)
            .unwrap();
        assert_eq!(
            a2.owner_slot,
            Some(2),
            "parents must not resume after exhaustion"
        );
        for object in before {
            assert_eq!(runner.object(object.id), Some(&object));
        }
        assert!(receipt.changed_objects.is_empty());
        assert!(receipt.created_objects.is_empty());
        assert!(receipt.deleted_objects.is_empty());
        assert!(receipt.event_materials.is_empty());
        assert!(
            !observer
                .host_events()
                .iter()
                .any(|e| e.transaction_id == 9820 && e.kind == HostKind::ChainCommitFinish)
        );
    }
}

/// N17 activates a valid, separately packaged test module whose result violates
/// the existing hook ABI. The candidate must never enter USER execution.
#[test]
fn t9_n17_invalid_security_module_result_aborts() {
    let (mut runner, ids, observer) = setup_with_lifecycle_observation(
        25,
        Some((
            t9_validation_contracts::Scope::Domain,
            &[],
            TopologyBinding::FaultProbe,
        )),
        TraceLevel::Lineage,
        "lending_market",
        true,
    );
    let before = [59001, 59002, 59003, 59004, 59006, 59007, 59008]
        .map(|id| runner.object(id).unwrap().clone());
    let receipt = submit_lending_mode(&mut runner, &ids, 9821, TestMode::Settled);
    verify_call_enter_stream_outcome(&observer, 9821, None);
    eprintln!("T9_N17 receipt={receipt:?}");
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(txplane_chain::error::ErrorCode::VmExecutionFailed)
    );
    assert!(
        receipt.failure.is_none(),
        "module faults cannot masquerade as semantic DENY"
    );
    assert!(
        receipt
            .trace
            .iter()
            .any(|row| row.contains("KernelFault")
                && row.contains("typed CALL_ENTER MODULE_BAD_RETURN")),
        "must execute the hook and reject its actual output: {receipt:?}"
    );
    let vm = observer.vm_events();
    assert!(vm.iter().any(|e| e.transaction_id == 9821
        && e.kind == VmKindEvent::MemoryPublished
        && e.owner_slot == Some(1)));
    assert!(!vm.iter().any(|e| e.transaction_id == 9821
        && e.kind == VmKindEvent::MemoryPublished
        && e.owner_slot == Some(2)));
    for object in before {
        assert_eq!(runner.object(object.id), Some(&object));
    }
    assert!(receipt.changed_objects.is_empty());
    assert!(receipt.created_objects.is_empty());
    assert!(receipt.deleted_objects.is_empty());
    assert!(receipt.event_materials.is_empty());
    assert!(
        !observer
            .host_events()
            .iter()
            .any(|e| e.transaction_id == 9821 && e.kind == HostKind::ChainCommitFinish)
    );
}

/// H03 executes a real T6 group export in A's second member. The only active
/// identity remains F1/S0: no KCALL_CALL, child MemoryView, or child source Frame.
#[test]
fn t9_h03_same_domain_member_uses_direct_group_link() {
    use txplane_abi::suite::stable_v1::kcall::KCALL_CALL;

    const TX_ID: u64 = 9811;
    let (mut runner, ids, observer) = setup(25);
    let receipt = submit_lending_mode(&mut runner, &ids, TX_ID, TestMode::SameDomainDirect);
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:?}");
    assert_eq!(receipt.resource_usage.cross_domain_calls, 0, "{receipt:?}");
    assert!(
        receipt
            .events
            .iter()
            .any(|event| event == b"t9 A.peer scope_probe mode=20\n"),
        "peer group export did not execute: {receipt:?}"
    );
    assert!(
        receipt
            .event_materials
            .iter()
            .all(|event| event.source_frame_id == 0),
        "same-domain direct call created a child source frame: {receipt:?}"
    );
    let vm = observer.vm_events();
    assert!(
        !vm.iter().any(|event| event.transaction_id == TX_ID
            && event.kind == VmKindEvent::EcallEnter
            && event.call_id == Some(KCALL_CALL)),
        "same-domain direct call entered KCALL_CALL"
    );
    let published = vm
        .iter()
        .filter(|event| event.transaction_id == TX_ID && event.kind == VmKindEvent::MemoryPublished)
        .filter_map(|event| event.owner_slot)
        .collect::<Vec<_>>();
    assert_eq!(published, [0], "H03 published a child slot/view");
}

fn run_object_paths(settlement_amount: u32) {
    let (mut runner, ids, observer) = setup(settlement_amount);
    for scenario in [
        TestMode::Settled,
        TestMode::ReadPosition,
        TestMode::WithdrawCollateral,
        TestMode::Borrow,
        TestMode::WrongCallerContract,
        TestMode::WrongCallerDomain,
        TestMode::WrongCallerEntry,
        TestMode::CallbackPanic,
        TestMode::ReadOnlyStoreProbe,
    ] {
        let mode = scenario as u32;
        let all_before = [59001, 59002, 59003, 59004, 59006, 59007, 59008]
            .map(|id| runner.object(id).unwrap().clone());
        let before = runner.object(59001).unwrap().clone();
        let settlement_before = [59002, 59003, 59004].map(|id| runner.object(id).unwrap().clone());
        let mut tx = TransactionBuilder::new(9100 + mode as u64, ids["lending_market"])
            .caller(CALLER)
            .arguments(encode_prelink_call_arguments(
                "lending_market",
                "liquidate",
                &mode.to_le_bytes(),
            ))
            .gas_payment(GAS, 1)
            .expected_gas_version(runner.gas_object(GAS).unwrap().version)
            .resource_limit(LIMIT);
        for (name, id) in &ids {
            if name != "lending_market" {
                tx = tx.contract_dependency(*id);
            }
        }
        runner.submit_transaction(&tx.encode().unwrap()).unwrap();
        let r = runner.run_next().unwrap();
        eprintln!(
            "T9_BASE_EFFECTS mode={scenario:?} changed={:?} created={:?} deleted={:?}",
            r.changed_objects, r.created_objects, r.deleted_objects
        );
        for object in &settlement_before {
            let actual = runner.object(object.id).unwrap();
            // B's domain-wide RW view can conservatively bump the version without a store. A2's READ must preserve
            // contents and owner. A failed transaction must also restore the version.
            assert_eq!(actual.data, object.data, "settlement content changed");
            assert_eq!(actual.owner, object.owner);
            assert_eq!(actual.object_type_id, object.object_type_id);
            if r.status != ReceiptStatus::Committed {
                assert_eq!(actual, object, "settlement rollback");
            }
        }
        let host: Vec<_> = observer
            .host_events()
            .into_iter()
            .filter(|e| e.transaction_id == r.transaction_id)
            .collect();
        let vm: Vec<_> = observer
            .vm_events()
            .into_iter()
            .filter(|e| e.transaction_id == r.transaction_id)
            .collect();
        assert!(
            vm.iter().any(|e| e.kind == VmKindEvent::MemoryPublished),
            "missing real memory publication evidence"
        );
        if scenario == TestMode::CallbackPanic || scenario == TestMode::ReadOnlyStoreProbe {
            let expect_failure = match scenario {
                TestMode::CallbackPanic => FailureKind::UserPanic,
                TestMode::ReadOnlyStoreProbe => FailureKind::UserTrap,
                _ => unreachable!(),
            };
            assert_eq!(
                runner.object(59001).unwrap(),
                &before,
                "A1 and A2 writes must roll back"
            );
            for object in all_before {
                assert_eq!(
                    runner.object(object.id),
                    Some(&object),
                    "failed transaction changed object {}",
                    object.id
                );
            }
            assert!(matches!(r.status, ReceiptStatus::Rejected(_)), "{r:?}");
            let failure = r.failure.as_ref().expect("callback panic failure material");
            assert_eq!(failure.kind, expect_failure, "{r:?}");
            assert_eq!(
                failure.source_frame_id, 2,
                "panic must originate in A2: {r:?}"
            );
            assert!(
                r.events.is_empty() && r.event_materials.is_empty(),
                "failed execution must not commit prior print events: {r:?}"
            );
            assert!(
                host.iter().any(|e| e.kind == HostKind::LedgerAbort),
                "missing abort evidence"
            );
            assert!(
                !host.iter().any(|e| e.kind == HostKind::ChainCommitFinish),
                "panic committed application effects"
            );
            continue;
        }
        assert_eq!(r.status, ReceiptStatus::Committed, "mode={mode}: {r:?}");
        assert_eq!(r.resource_usage.native_unit, NativeUnit::RiscvInstruction);
        assert!(r.resource_usage.native_instructions > 0);
        assert_eq!(
            r.resource_usage.cross_domain_calls,
            if scenario == TestMode::DeepCallback {
                4
            } else {
                2
            },
            "mode={mode}: {r:?}"
        );
        assert!(r.failure.is_none());
        let after = runner.object(59001).unwrap();
        let debt = u32::from_le_bytes(before.data[..4].try_into().unwrap());
        if scenario == TestMode::ReadPosition {
            let hex: String = (debt - 1)
                .to_le_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert!(
                r.trace
                    .iter()
                    .any(|s| s == &format!("txplane-suite4-result-v1;returned={hex}")),
                "read must return actual debt through B and A1: {r:?}"
            );
            assert_eq!(
                host.iter()
                    .filter(|e| e.kind == HostKind::WriteEpochOpened)
                    .count(),
                1,
                "only A1 stores: B conservative RW material is not a host dirty-write event"
            );
            assert_eq!(
                &after.data[4..],
                &before.data[4..],
                "read cannot change settled"
            );
        }
        assert_eq!(&after.data[..4], &(debt - 1).to_le_bytes());
        assert!(after.version > before.version);
        if scenario != TestMode::ReadPosition
            && scenario != TestMode::WithdrawCollateral
            && scenario != TestMode::Borrow
        {
            assert_eq!(&after.data[4..], &settlement_amount.to_le_bytes());
        }
        assert!(r.changed_objects.contains(&59001));
        let sources: std::collections::BTreeSet<_> = r
            .event_materials
            .iter()
            .map(|e| e.source_frame_id)
            .collect();
        assert_eq!(
            sources.len(),
            if scenario == TestMode::DeepCallback {
                5
            } else {
                3
            },
            "each executed frame emitted a diagnostic event: {r:?}"
        );
        assert_eq!(
            sources,
            (0..if scenario == TestMode::DeepCallback {
                5
            } else {
                3
            })
                .collect(),
            "unexpected source identities"
        );
        assert_eq!(
            host.iter()
                .filter(|e| e.kind == HostKind::ChainCommitFinish)
                .count(),
            1,
            "missing or duplicate real commit"
        );
    }
}

// Activate immutable Suite 4 modules; actual entry selection lives in the BPA.
fn activate_guard_modules(runner: &mut TransactionRunner<VmRouter>, fault_probe: bool) {
    let diagnostic_timing = std::env::var_os("TXPLANE_T9_DIAGNOSTIC_TIMING").is_some();
    use txplane_abi::suite::stable_v1::{
        artifact::ModuleRefV1, kernel_config::ActivatedErrorCodeV1,
    };
    use txplane_chain::{
        abi::{Artifact, ArtifactKind},
        chain::ledger::{GovernanceCapability, SecurityModuleRegistration},
        runtime_bootstrap::GOVERNANCE_CAPABILITY_ID,
    };
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for (artifact_id, name) in [
        (59021, "no_reentry"),
        (59022, "callback_topology_guard"),
        (59023, "grant_shape_guard"),
        (59024, "effect_commitment_guard"),
    ] {
        // The N17 deployment activates a separate artifact in topology's slot.
        // Ordinary deployments continue to use the original four artifacts.
        let name = if fault_probe && name == "callback_topology_guard" {
            "fault_probe"
        } else {
            name
        };
        let security_root = std::env::var_os("TXPLANE_T9_SECURITY_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                root.join("../../contract-examples/txplane_t9_serial_callback/security-modules/out")
            });
        let bytes = std::fs::read(security_root.join(format!("{name}.txar")))
            .expect("build T9 security modules");
        let registration_started = Instant::now();
        runner
            .register_artifact(Artifact::new(
                artifact_id,
                ArtifactKind::SecurityModule,
                ArtifactFormat::TxPlaneArtifactV1,
                bytes,
            ))
            .unwrap();
        if diagnostic_timing {
            eprintln!(
                "T9_SETUP_TIMING phase=register_security module={name} elapsed_ns={}",
                registration_started.elapsed().as_nanos()
            );
        }
        let governance_started = Instant::now();
        runner
            .schedule_security_module(
                None,
                GovernanceCapability {
                    id: GOVERNANCE_CAPABILITY_ID,
                },
                artifact_id - 59020,
                SecurityModuleRegistration {
                    module_ref: ModuleRefV1::new(artifact_id, 1),
                    contract_selectable: true,
                    kcall_security_bindings: vec![],
                    system_hook_bindings: vec![],
                    error_codes: if artifact_id == 59021 {
                        vec![ActivatedErrorCodeV1 {
                            error_code: GuardError::PolicyDenied as u32,
                            error_class: 1,
                            message_ref: 0,
                        }]
                    } else if artifact_id == 59023 {
                        [
                            GuardError::GrantShapeDenied,
                            GuardError::GrantTypeFactUnavailable,
                            GuardError::GrantTypeMismatch,
                        ]
                        .into_iter()
                        .map(|error| ActivatedErrorCodeV1 {
                            error_code: error as u32,
                            error_class: 1,
                            message_ref: 0,
                        })
                        .collect()
                    } else if artifact_id == 59024 {
                        [
                            GuardError::EffectCommitmentDenied,
                            GuardError::EffectCommitmentEventLimit,
                            GuardError::EffectCommitmentObjectMismatch,
                        ]
                        .into_iter()
                        .map(|error| ActivatedErrorCodeV1 {
                            error_code: error as u32,
                            error_class: 1,
                            message_ref: 0,
                        })
                        .collect()
                    } else {
                        vec![]
                    },
                },
            )
            .unwrap();
        if diagnostic_timing {
            eprintln!(
                "T9_SETUP_TIMING phase=governance_security module={name} elapsed_ns={}",
                governance_started.elapsed().as_nanos()
            );
        }
    }
    for height in 1..=4 {
        let activation_started = Instant::now();
        runner.set_block_height(height).unwrap();
        if diagnostic_timing {
            eprintln!(
                "T9_SETUP_TIMING phase=activate height={height} elapsed_ns={} candidate={:?}",
                activation_started.elapsed().as_nanos(),
                runner.last_candidate_activation()
            );
        }
    }
}

/// Build a separate deployment artifact, never mutate an installed manifest.
/// The existing canonical packer verifies metadata, hashes and ELF linkage.
fn build_configured_bpa(
    scope: t9_validation_contracts::Scope,
    entries: &[u32],
    topology: TopologyBinding,
) -> Vec<u8> {
    build_configured_bpa_for_target(scope, entries, topology, "lending_market")
}

fn build_configured_bpa_for_target(
    scope: t9_validation_contracts::Scope,
    entries: &[u32],
    topology: TopologyBinding,
    no_reentry_target: &str,
) -> Vec<u8> {
    build_configured_bpa_with_type_control(scope, entries, topology, no_reentry_target, false)
}

fn build_configured_bpa_with_type_control(
    scope: t9_validation_contracts::Scope,
    entries: &[u32],
    topology: TopologyBinding,
    no_reentry_target: &str,
    matching_type: bool,
) -> Vec<u8> {
    use std::{
        fs,
        process::Command,
        sync::atomic::{AtomicU32, Ordering},
    };
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fixture = root.join("contract-examples/txplane_t9_serial_callback");
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "t9-bindings-{stamp}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    let mut pack = Command::new("bash");
    pack.arg(root.join("sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh"))
        .arg("pack");
    for name in [
        "lending_market",
        "lending_market_peer",
        "liquidation_adapter",
        "liquidation_adapter_alt_contract",
        "liquidation_adapter_alt_domain",
    ] {
        let source = fixture.join("modules").join(name);
        let member = dir.join(name);
        fs::create_dir_all(member.join("out")).unwrap();
        for file in [
            "Cargo.toml".to_string(),
            format!("out/{name}.so"),
            // The ELF is unchanged: preserve its original build identity and
            // hash instead of re-stamping a copied artifact as a fresh build.
            format!("out/{name}.so.provenance.json"),
            format!("out/{name}_struct_layouts.yaml"),
        ] {
            fs::copy(source.join(&file), member.join(&file)).unwrap();
        }
        let mut abi: serde_json::Value =
            serde_json::from_slice(&fs::read(source.join("out/package.abi")).unwrap()).unwrap();
        if name == "lending_market"
            || name == no_reentry_target
            || (topology == TopologyBinding::EpochCapacity && name == "liquidation_adapter")
        {
            for record in abi[0]["metadata"].as_array_mut().unwrap() {
                let key: Vec<u8> = serde_json::from_value(record["key"].clone()).unwrap();
                if key != b"txplane.contract-manifest.v1" {
                    continue;
                }
                let bytes: Vec<u8> = serde_json::from_value(record["value"].clone()).unwrap();
                let mut envelope: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let capacity_slots = || {
                    serde_json::json!([11, 12, 13].map(|key| {
                        serde_json::json!({"position": key - 11, "direction": "input",
                        "policy_id": u32::MAX, "source": "domain_bound",
                        "bound_state_key": key, "object_type_id": 59014, "layout_ref": 1})
                    }))
                };
                if name == "lending_market" && topology == TopologyBinding::EpochCapacity {
                    let objects = envelope["manifest"]["bound_objects"]
                        .as_array_mut()
                        .unwrap();
                    for (id, key) in [(59009, 11), (59010, 12), (59014, 13)] {
                        objects.push(serde_json::json!({"object_id":id,"bound_state_key":key,"access":"write"}));
                    }
                }
                if name == "liquidation_adapter" && topology == TopologyBinding::EpochCapacity {
                    for import in envelope["manifest"]["call_imports"].as_array_mut().unwrap() {
                        if import["target_contract"] == "self::lending_market"
                            && import["target_entry_id"] == MarketEntry::Borrow as u32
                        {
                            import["object_slots"] = capacity_slots();
                        }
                    }
                }
                for entry in envelope["manifest"]["entries"].as_array_mut().unwrap() {
                    let id = entry["entry_id"].as_u64().unwrap() as u32;
                    if name == "lending_market"
                        && topology == TopologyBinding::EpochCapacity
                        && id == MarketEntry::Borrow as u32
                    {
                        // Declare the extra domain slots on an entry this case
                        // never invokes; liquidate keeps its real argument ABI.
                        entry["object_slots"] = capacity_slots();
                    }
                    entry["security_bindings"] = if name == no_reentry_target
                        && entries.contains(&id)
                    {
                        serde_json::json!([{
                            "binding_id":0,"module_id":91,"hook_mask":1,"config":scope.encode().to_vec()
                        }])
                    } else {
                        serde_json::json!([])
                    };
                    if name != "lending_market" {
                        continue;
                    }
                    let is_callback_entry = id == MarketEntry::Settled as u32
                        || id == MarketEntry::SettledExtra as u32
                        || id == MarketEntry::SettledWrongType as u32;
                    let topology_enabled = is_callback_entry
                        && !matches!(
                            topology,
                            TopologyBinding::Disabled
                                | TopologyBinding::EffectOnSettled
                                | TopologyBinding::EpochCapacity
                        );
                    if topology_enabled {
                        use txplane_artifact::config_refs::{
                            IdentityKind, ReferenceV1, ReferencesV1,
                        };
                        let domain_only = topology == TopologyBinding::DomainOnly;
                        let template = t9_validation_contracts::Topology {
                            mask: if domain_only { 4 } else { 7 },
                            caller_contract: 0,
                            caller_entry: if id == MarketEntry::SettledExtra as u32 {
                                AdapterEntry::ProbeCallback as u32
                            } else if id == MarketEntry::SettledWrongType as u32 {
                                AdapterEntry::ExecuteSaleWrongType as u32
                            } else {
                                AdapterEntry::ExecuteSale as u32
                            },
                            caller_domain: 0,
                            ancestor_contract: 0,
                            ancestor_entry: 0,
                            max_depth: 3,
                        }
                        .encode();
                        let mut rows = Vec::new();
                        if !domain_only {
                            rows.push(ReferenceV1 {
                                offset: 8,
                                kind: IdentityKind::ContractHandle,
                                target: "self::liquidation_adapter",
                            });
                        }
                        rows.push(ReferenceV1 {
                            offset: 16,
                            kind: IdentityKind::DomainId,
                            target: "self::liquidation_adapter",
                        });
                        rows.push(ReferenceV1 {
                            offset: 20,
                            kind: IdentityKind::ContractHandle,
                            target: "self::lending_market",
                        });
                        let bindings = entry["security_bindings"].as_array_mut().unwrap();
                        bindings.push(serde_json::json!({"binding_id":bindings.len(),"module_id":92,"hook_mask":1,
                            "config":template.to_vec(),"config_refs":ReferencesV1 {version:1,rows}}));
                        // The regular callback has two rows. The dedicated
                        // SettledExtra ABI produces a third, real candidate.
                        let typed_words = [
                            2,
                            2,
                            T9_POSITION_TYPE,
                            3,
                            if matching_type {
                                T9_WRONG_TYPE
                            } else {
                                T9_SETTLEMENT_TYPE
                            },
                            1,
                        ];
                        let words: Option<&[u32]> = match (topology, id) {
                            (TopologyBinding::FullWithGrantShape, 6) => {
                                // V2 rows are (expected ObjectTypeID, rights).
                                // Legacy ABI V2 fails closed; Suite 6 obtains actual
                                // types from the Kernel's ABI V3 projection.
                                Some(&typed_words)
                            }
                            (TopologyBinding::FullWithGrantShape, _) => Some(&[1, 2, 3, 1]),
                            (TopologyBinding::FullWithGrantCountMismatch, _) => Some(&[1, 0]),
                            (TopologyBinding::FullWithGrantRightsMismatch, _) => {
                                Some(&[1, 2, 3, 2])
                            }
                            (TopologyBinding::FullWithGrantEffect, _) => Some(&[1, 2, 3, 1]),
                            _ => None,
                        };
                        if let Some(words) = words {
                            // V1 = version, row count, allowed rights per row.
                            // The real callback proposes Position RW and settlement READ.
                            let config: Vec<u8> =
                                words.iter().flat_map(|w| w.to_le_bytes()).collect();
                            bindings.push(serde_json::json!({"binding_id":bindings.len(),
                                "module_id":93,"hook_mask":1,"config":config}));
                        }
                    }
                    if id == MarketEntry::Liquidate as u32
                        && topology == TopologyBinding::FullWithGrantEffect
                    {
                        // EffectCommitment V1: version, pair count, max events,
                        // then allowed (transaction-local ObjectID,
                        // LedgerOperation) pairs. The canonical object-import
                        // plan assigns the normal conservative write set to
                        // local IDs 0,1,2,4,5. These are not ledger object IDs.
                        // N08 enters an otherwise inactive domain and stages
                        // local ID 3, which is intentionally absent here.
                        let words = [1u32, 5, 3, 0, 2, 1, 2, 2, 2, 4, 2, 5, 2];
                        let config: Vec<u8> =
                            words.iter().flat_map(|word| word.to_le_bytes()).collect();
                        let bindings = entry["security_bindings"].as_array_mut().unwrap();
                        bindings.push(serde_json::json!({"binding_id":0,
                            "module_id":94,"hook_mask":4,"config":config}));
                    }
                    if id == MarketEntry::Settled as u32
                        && topology == TopologyBinding::EffectOnSettled
                    {
                        // Non-root effect policy used to prove event limits are
                        // scoped to this entered callback subtree. Keep the
                        // existing whole-transaction object allow-list intact
                        // so event counting is the only variable under test.
                        let words = [1u32, 5, 1, 0, 2, 1, 2, 2, 2, 4, 2, 5, 2];
                        let config: Vec<u8> =
                            words.iter().flat_map(|word| word.to_le_bytes()).collect();
                        let bindings = entry["security_bindings"].as_array_mut().unwrap();
                        bindings.push(serde_json::json!({"binding_id":bindings.len(),
                            "module_id":94,"hook_mask":4,"config":config}));
                    }
                }
                record["value"] =
                    serde_json::to_value(serde_json::to_vec(&envelope).unwrap()).unwrap();
            }
        }
        fs::write(
            member.join("out/package.abi"),
            serde_json::to_vec(&abi).unwrap(),
        )
        .unwrap();
        pack.arg("--module").arg(member);
    }
    let output = dir.join("configured.bpa");
    let result = pack.arg("-o").arg(&output).output().unwrap();
    assert!(
        result.status.success(),
        "pack: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    eprintln!("T9_BINDING_ARTIFACT {}", output.display());
    let bytes = fs::read(output).unwrap();
    let verified = read_verified_package(&bytes).unwrap();
    let a = verified
        .modules
        .iter()
        .find(|m| m.name == "lending_market")
        .unwrap();
    for entry in &a.contract_manifest.entries {
        assert_eq!(
            entry.security_bindings.len(),
            usize::from(no_reentry_target == "lending_market" && entries.contains(&entry.entry_id),)
                + usize::from(
                    matches!(entry.entry_id, 1 | 5 | 6)
                        && !matches!(
                            topology,
                            TopologyBinding::Disabled
                                | TopologyBinding::EffectOnSettled
                                | TopologyBinding::EpochCapacity
                        ),
                )
                + usize::from(
                    matches!(entry.entry_id, 1 | 5 | 6)
                        && matches!(
                            topology,
                            TopologyBinding::FullWithGrantShape
                                | TopologyBinding::FullWithGrantCountMismatch
                                | TopologyBinding::FullWithGrantRightsMismatch
                                | TopologyBinding::FullWithGrantEffect
                        )
                )
                + usize::from(
                    entry.entry_id == MarketEntry::Liquidate as u32
                        && topology == TopologyBinding::FullWithGrantEffect
                )
                + usize::from(
                    entry.entry_id == MarketEntry::Settled as u32
                        && topology == TopologyBinding::EffectOnSettled
                )
        );
        if no_reentry_target == "lending_market" && entries.contains(&entry.entry_id) {
            assert_eq!(entry.security_bindings[0].config, scope.encode());
        }
    }
    if no_reentry_target != "lending_market" {
        let target = verified
            .modules
            .iter()
            .find(|module| module.name == no_reentry_target)
            .unwrap_or_else(|| panic!("missing NoReentry target {no_reentry_target}"));
        for entry in &target.contract_manifest.entries {
            assert_eq!(
                entry.security_bindings.len(),
                usize::from(entries.contains(&entry.entry_id)),
                "unexpected binding count for {no_reentry_target}/{}",
                entry.entry_id
            );
            if entries.contains(&entry.entry_id) {
                assert_eq!(entry.security_bindings[0].config, scope.encode());
            }
        }
    }
    bytes
}

#[test]
fn t9_real_entry_bindings() {
    use TopologyBinding::{Disabled, DomainOnly, Full};
    use t9_validation_contracts::Scope;
    for (profile, scope, entries, topology, scenario, allow) in [
        (
            "grant-shape-allow",
            Scope::Domain,
            &[][..],
            TopologyBinding::FullWithGrantShape,
            TestMode::Settled,
            true,
        ),
        (
            "grant-shape-count-config-probe",
            Scope::Domain,
            &[][..],
            TopologyBinding::FullWithGrantCountMismatch,
            TestMode::Settled,
            false,
        ),
        (
            "grant-shape-rights-config-probe",
            Scope::Domain,
            &[][..],
            TopologyBinding::FullWithGrantRightsMismatch,
            TestMode::Settled,
            false,
        ),
        (
            "callback-entry-deny",
            Scope::Domain,
            &[1][..],
            Disabled,
            TestMode::Settled,
            false,
        ),
        (
            "callback-entry-deny",
            Scope::Domain,
            &[1][..],
            Disabled,
            TestMode::ReadPosition,
            true,
        ),
        (
            "domain-deny-all",
            Scope::Domain,
            &[0, 1, 2, 3, 4][..],
            Disabled,
            TestMode::ReadPosition,
            false,
        ),
        (
            "entry-read-probe",
            Scope::Entry,
            &[2][..],
            Disabled,
            TestMode::ReadPosition,
            true,
        ),
        (
            "contract-read-probe",
            Scope::Contract,
            &[2][..],
            Disabled,
            TestMode::ReadPosition,
            false,
        ),
        (
            "controlled-callback",
            Scope::Domain,
            &[][..],
            Full,
            TestMode::Settled,
            true,
        ),
        (
            "controlled-callback",
            Scope::Domain,
            &[][..],
            Full,
            TestMode::WrongCallerContract,
            false,
        ),
        (
            "controlled-domain-only",
            Scope::Domain,
            &[][..],
            DomainOnly,
            TestMode::WrongCallerDomain,
            false,
        ),
        (
            "controlled-callback",
            Scope::Domain,
            &[][..],
            Full,
            TestMode::WrongCallerEntry,
            false,
        ),
        (
            "controlled-callback",
            Scope::Domain,
            &[][..],
            Full,
            TestMode::DeepCallback,
            false,
        ),
        (
            "liquidation-controlled",
            Scope::Domain,
            &[0, 3, 4][..],
            Full,
            TestMode::Settled,
            true,
        ),
        (
            "liquidation-controlled",
            Scope::Domain,
            &[0, 3, 4][..],
            Full,
            TestMode::ReadPosition,
            true,
        ),
        (
            "liquidation-controlled",
            Scope::Domain,
            &[0, 3, 4][..],
            Full,
            TestMode::WithdrawCollateral,
            false,
        ),
        (
            "liquidation-controlled",
            Scope::Domain,
            &[0, 3, 4][..],
            Full,
            TestMode::Borrow,
            false,
        ),
    ] {
        let (mut runner, ids, observer) = setup_with_lifecycle_observation(
            25,
            Some((scope, entries, topology)),
            TraceLevel::Lineage,
            "lending_market",
            true,
        );
        let before = [59001, 59002, 59003, 59004].map(|id| runner.object(id).unwrap().clone());
        let mut tx = TransactionBuilder::new(9200, ids["lending_market"])
            .caller(CALLER)
            .arguments(encode_prelink_call_arguments(
                "lending_market",
                "liquidate",
                &(scenario as u32).to_le_bytes(),
            ))
            .gas_payment(GAS, 1)
            .expected_gas_version(runner.gas_object(GAS).unwrap().version)
            .resource_limit(LIMIT);
        for (name, id) in &ids {
            if name != "lending_market" {
                tx = tx.contract_dependency(*id);
            }
        }
        runner.submit_transaction(&tx.encode().unwrap()).unwrap();
        let receipt = runner.run_next().unwrap();
        eprintln!(
            "T9_BINDING {profile:?} {scenario:?} status={:?} failure={:?}",
            receipt.status, receipt.failure
        );
        verify_call_enter_stream(&observer, 9200, allow);
        if allow {
            assert_eq!(
                receipt.status,
                ReceiptStatus::Committed,
                "{profile:?}/{scenario:?}: {receipt:?}"
            );
        } else {
            assert_ne!(receipt.status, ReceiptStatus::Committed);
            let failure = receipt
                .failure
                .as_ref()
                .expect("typed policy failure, not KernelFault");
            assert_eq!(failure.kind, FailureKind::SemanticError);
            let expected_error = if matches!(
                topology,
                TopologyBinding::FullWithGrantCountMismatch
                    | TopologyBinding::FullWithGrantRightsMismatch
            ) {
                GuardError::GrantShapeDenied
            } else {
                GuardError::PolicyDenied
            };
            assert_eq!(failure.error_code, expected_error as u32);
            let denied_slot = if scenario == TestMode::DeepCallback {
                4
            } else {
                2
            };
            assert_eq!(
                failure.source_frame_id, denied_slot,
                "denied candidate identity"
            );
            let events = observer.vm_events();
            assert!(
                events.iter().any(|e| e.transaction_id == 9200
                    && e.kind == VmKindEvent::MemoryPublished
                    && e.owner_slot == Some(1)),
                "B must really run before the denial"
            );
            assert!(
                !events.iter().any(|e| e.transaction_id == 9200
                    && e.kind == VmKindEvent::MemoryPublished
                    && e.owner_slot == Some(denied_slot)),
                "denied candidate must never publish a view"
            );
            for object in &before {
                assert_eq!(runner.object(object.id), Some(object));
            }
            let host = observer.host_events();
            assert!(
                host.iter()
                    .any(|e| e.transaction_id == 9200 && e.kind == HostKind::LedgerAbort)
            );
            assert!(
                !host
                    .iter()
                    .any(|e| e.transaction_id == 9200 && e.kind == HostKind::ChainCommitFinish)
            );
            assert!(receipt.event_materials.is_empty());
        }
    }
}

/// NR-E/C/D cases vary only the NoReentry comparison scope and target identity.
/// Every row executes from a fresh deployment so no prior state can satisfy it.
#[test]
fn t9_no_reentry_entry_contract_domain_scopes() {
    use t9_validation_contracts::Scope;

    struct Case {
        id: &'static str,
        scope: Scope,
        target: &'static str,
        target_entry: u32,
        mode: TestMode,
        allow: bool,
        tx_id: u64,
    }

    for case in [
        Case {
            id: "NR-E01",
            scope: Scope::Entry,
            target: "lending_market",
            target_entry: MarketEntry::Liquidate as u32,
            mode: TestMode::ReenterLiquidate,
            allow: false,
            tx_id: 9401,
        },
        Case {
            id: "NR-E02",
            scope: Scope::Entry,
            target: "lending_market",
            target_entry: MarketEntry::ReadPosition as u32,
            mode: TestMode::ReadPosition,
            allow: true,
            tx_id: 9402,
        },
        Case {
            id: "NR-C01",
            scope: Scope::Contract,
            target: "lending_market",
            target_entry: MarketEntry::ReadPosition as u32,
            mode: TestMode::ReadPosition,
            allow: false,
            tx_id: 9403,
        },
        Case {
            id: "NR-C02",
            scope: Scope::Contract,
            target: "lending_market_peer",
            target_entry: 0,
            mode: TestMode::DifferentContractSameDomain,
            allow: true,
            tx_id: 9404,
        },
        Case {
            id: "NR-D01",
            scope: Scope::Domain,
            target: "lending_market_peer",
            target_entry: 0,
            mode: TestMode::DifferentContractSameDomain,
            allow: false,
            tx_id: 9405,
        },
        Case {
            id: "NR-D02",
            scope: Scope::Domain,
            target: "liquidation_adapter_alt_domain",
            target_entry: 0,
            mode: TestMode::DifferentDomain,
            allow: true,
            tx_id: 9406,
        },
    ] {
        let (mut runner, ids, observer) = setup_with_lifecycle_observation(
            25,
            Some((case.scope, &[case.target_entry], TopologyBinding::Disabled)),
            TraceLevel::Lineage,
            case.target,
            true,
        );
        let before = [59001, 59002, 59003, 59004].map(|id| runner.object(id).unwrap().clone());
        let receipt = submit_lending_mode(&mut runner, &ids, case.tx_id, case.mode);
        eprintln!(
            "T9_NO_REENTRY_SCOPE case={} scope={:?} target={} status={:?} failure={:?}",
            case.id, case.scope, case.target, receipt.status, receipt.failure
        );
        verify_call_enter_stream(&observer, case.tx_id, case.allow);
        if case.allow {
            assert_eq!(
                receipt.status,
                ReceiptStatus::Committed,
                "{}: {receipt:?}",
                case.id
            );
            assert_eq!(receipt.resource_usage.cross_domain_calls, 2, "{}", case.id);
            let published = observer
                .vm_events()
                .iter()
                .filter(|event| {
                    event.transaction_id == case.tx_id && event.kind == VmKindEvent::MemoryPublished
                })
                .filter_map(|event| event.owner_slot)
                .collect::<Vec<_>>();
            assert_eq!(published, [0, 1, 2], "{}", case.id);
        } else {
            let failure = receipt
                .failure
                .as_ref()
                .unwrap_or_else(|| panic!("{} must be rejected", case.id));
            assert_eq!(failure.kind, FailureKind::SemanticError, "{}", case.id);
            assert_eq!(
                failure.error_code,
                GuardError::PolicyDenied as u32,
                "{}",
                case.id
            );
            assert_eq!(failure.source_frame_id, 2, "{}", case.id);
            assert!(
                !observer
                    .vm_events()
                    .iter()
                    .any(|event| event.transaction_id == case.tx_id
                        && event.kind == VmKindEvent::MemoryPublished
                        && event.owner_slot == Some(2)),
                "{} published its denied target",
                case.id
            );
            for object in before {
                assert_eq!(runner.object(object.id), Some(&object), "{}", case.id);
            }
            assert!(receipt.event_materials.is_empty(), "{}", case.id);
        }
    }
}

/// NR-B01/B02 prove that comparison scope and binding coverage are independent:
/// a DOMAIN comparison on one entry does not silently become a domain-wide hook.
/// "All" means A's frozen business entries 0..=4, excluding adversarial-only
/// fixture entries 5..=8.
#[test]
fn t9_no_reentry_binding_expansion_is_entry_local() {
    use t9_validation_contracts::Scope;

    for (id, entries, mode, allow, tx_id) in [
        ("NR-B01-callback", &[1][..], TestMode::Settled, false, 9410),
        ("NR-B01-read", &[1][..], TestMode::ReadPosition, true, 9411),
        (
            "NR-B02-callback",
            &[0, 1, 2, 3, 4][..],
            TestMode::Settled,
            false,
            9412,
        ),
        (
            "NR-B02-read",
            &[0, 1, 2, 3, 4][..],
            TestMode::ReadPosition,
            false,
            9413,
        ),
        (
            "NR-B02-withdraw",
            &[0, 1, 2, 3, 4][..],
            TestMode::WithdrawCollateral,
            false,
            9414,
        ),
        (
            "NR-B02-borrow",
            &[0, 1, 2, 3, 4][..],
            TestMode::Borrow,
            false,
            9415,
        ),
    ] {
        let (mut runner, ids, observer) = setup_with_lifecycle_observation(
            25,
            Some((Scope::Domain, entries, TopologyBinding::Disabled)),
            TraceLevel::Lineage,
            "lending_market",
            true,
        );
        let receipt = submit_lending_mode(&mut runner, &ids, tx_id, mode);
        eprintln!(
            "T9_NO_REENTRY_BINDING case={id} mode={mode:?} status={:?} failure={:?}",
            receipt.status, receipt.failure
        );
        verify_call_enter_stream(&observer, tx_id, allow);
        if allow {
            assert_eq!(
                receipt.status,
                ReceiptStatus::Committed,
                "{id}: {receipt:?}"
            );
        } else {
            let failure = receipt
                .failure
                .as_ref()
                .unwrap_or_else(|| panic!("{id} must be rejected: {receipt:?}"));
            assert_eq!(failure.kind, FailureKind::SemanticError, "{id}");
            assert_eq!(failure.error_code, GuardError::PolicyDenied as u32, "{id}");
            assert_eq!(failure.source_frame_id, 2, "{id}");
            assert!(
                !observer
                    .vm_events()
                    .iter()
                    .any(|event| event.transaction_id == tx_id
                        && event.kind == VmKindEvent::MemoryPublished
                        && event.owner_slot == Some(2)),
                "{id} published its denied target"
            );
            assert!(receipt.event_materials.is_empty(), "{id}");
        }
    }
}

#[test]
fn t9_real_grant_shape_negative_paths() {
    use TestMode::{GrantShapeCountProbe, GrantShapeRightsProbe, GrantShapeTypeProbe};
    let cases = [
        // N05a reaches the dedicated three-slot callback ABI while the guard
        // permits only the normal Position + settlement shape.
        (
            GrantShapeCountProbe as u32,
            TopologyBinding::FullWithGrantShape,
            9400,
        ),
        (
            GrantShapeRightsProbe as u32,
            TopologyBinding::FullWithGrantRightsMismatch,
            9401,
        ),
        // N05c scaffold: the real wrong-type request reaches the single trusted
        // type seam, which must fail closed until shared T7 support exists.
        (
            GrantShapeTypeProbe as u32,
            TopologyBinding::FullWithGrantShape,
            9402,
        ),
    ];
    for (mode, topology, tx_id) in cases {
        let (mut runner, ids, observer) = setup_with_lifecycle_observation(
            25,
            Some((t9_validation_contracts::Scope::Domain, &[][..], topology)),
            TraceLevel::Lineage,
            "lending_market",
            true,
        );
        let before =
            [59001, 59002, 59003, 59004, 59006, 59007].map(|id| runner.object(id).unwrap().clone());
        let mut tx = TransactionBuilder::new(tx_id, ids["lending_market"])
            .caller(CALLER)
            .arguments(encode_prelink_call_arguments(
                "lending_market",
                "liquidate",
                &mode.to_le_bytes(),
            ))
            .gas_payment(GAS, 1)
            .expected_gas_version(runner.gas_object(GAS).unwrap().version)
            .resource_limit(LIMIT);
        for (name, id) in &ids {
            if name != "lending_market" {
                tx = tx.contract_dependency(*id);
            }
        }
        runner.submit_transaction(&tx.encode().unwrap()).unwrap();
        let receipt = runner.run_next().unwrap();
        verify_call_enter_stream(&observer, tx_id, false);
        assert_ne!(receipt.status, ReceiptStatus::Committed, "mode={mode}");
        let failure = receipt
            .failure
            .as_ref()
            .expect("grant-shape rejection expected");
        assert_eq!(failure.kind, FailureKind::SemanticError, "mode={mode}");
        let expected_error = if mode == GrantShapeTypeProbe as u32 {
            if stable_runtime() {
                GuardError::GrantTypeMismatch as u32
            } else {
                GuardError::GrantTypeFactUnavailable as u32
            }
        } else {
            GuardError::GrantShapeDenied as u32
        };
        assert_eq!(failure.error_code, expected_error, "mode={mode}");
        assert_eq!(failure.source_frame_id, 2, "mode={mode}");
        let events = observer.vm_events();
        assert!(
            events.iter().any(|e| e.transaction_id == tx_id
                && e.kind == VmKindEvent::MemoryPublished
                && e.owner_slot == Some(1)),
            "mode={mode}: callback should reach B"
        );
        assert!(
            !events.iter().any(|e| e.transaction_id == tx_id
                && e.kind == VmKindEvent::MemoryPublished
                && e.owner_slot == Some(2)),
            "mode={mode}: denied candidate must not publish"
        );
        for object in before {
            assert_eq!(runner.object(object.id), Some(&object), "mode={mode}");
        }
        let host = observer.host_events();
        assert!(
            host.iter()
                .any(|e| e.transaction_id == tx_id && e.kind == HostKind::LedgerAbort)
        );
        assert!(
            !host
                .iter()
                .any(|e| e.transaction_id == tx_id && e.kind == HostKind::ChainCommitFinish)
        );
        assert!(receipt.event_materials.is_empty());
    }
}

/// Stable V1 requires trusted type projection for both positive and negative controls.
#[test]
fn t9_stable_n05c_trusted_type_projection() {
    for matching_type in [true, false] {
        let (mut runner, ids, observer) = setup_with_runtime_suite(
            25,
            Some((
                t9_validation_contracts::Scope::Domain,
                &[],
                TopologyBinding::FullWithGrantShape,
            )),
            TraceLevel::Lineage,
            "lending_market",
            true,
            true,
            matching_type,
            None,
            None,
            None,
        );
        let before =
            [59001, 59002, 59003, 59004, 59006, 59007].map(|id| runner.object(id).unwrap().clone());
        let tx_id = 9490 + u64::from(matching_type);
        let receipt = submit_lending_mode(&mut runner, &ids, tx_id, TestMode::GrantShapeTypeProbe);
        verify_call_enter_stream(&observer, tx_id, matching_type);
        let typed_rows = verify_typed_candidate_rows(
            &observer.vm_events(),
            tx_id,
            [
                runner.object(59001).unwrap().object_type_id,
                runner.object(59007).unwrap().object_type_id,
            ],
        );
        if matching_type {
            let missing: Vec<_> = observer
                .vm_events()
                .into_iter()
                .filter(|event| {
                    event
                        .kernel_write
                        .as_ref()
                        .is_none_or(|write| write.tag != LifecycleSymbol::TypedCallFacts as u32)
                })
                .collect();
            assert!(
                std::panic::catch_unwind(|| verify_typed_candidate_rows(
                    &missing,
                    tx_id,
                    [T9_POSITION_TYPE, T9_WRONG_TYPE]
                ))
                .is_err(),
                "missing trusted projection must fail its oracle"
            );
            assert!(
                std::panic::catch_unwind(|| verify_typed_candidate_rows(
                    &observer.vm_events(),
                    tx_id,
                    [T9_POSITION_TYPE, T9_SETTLEMENT_TYPE]
                ))
                .is_err(),
                "projection must match independent ledger types"
            );
        }
        if matching_type {
            assert_eq!(
                receipt.status,
                ReceiptStatus::Committed,
                "matching nominal type: {receipt:?}"
            );
        } else {
            assert_ne!(receipt.status, ReceiptStatus::Committed);
            let failure = receipt
                .failure
                .as_ref()
                .unwrap_or_else(|| panic!("type rejection: {receipt:?}"));
            assert_eq!(failure.kind, FailureKind::SemanticError, "{receipt:?}");
            assert_eq!(failure.error_code, GuardError::GrantTypeMismatch as u32);
            assert_eq!(failure.source_frame_id, 2);
            assert!(
                receipt.changed_objects.is_empty()
                    && receipt.created_objects.is_empty()
                    && receipt.deleted_objects.is_empty()
                    && receipt.events.is_empty(),
                "partial receipt effects after type denial"
            );
            for object in &before {
                assert_eq!(runner.object(object.id), Some(object));
            }
            assert!(receipt.event_materials.is_empty());
            assert!(
                !observer
                    .vm_events()
                    .iter()
                    .any(|event| event.transaction_id == tx_id
                        && event.kind == VmKindEvent::MemoryPublished
                        && event.owner_slot == Some(2)),
                "denied A2 must not publish"
            );
            assert!(
                observer
                    .host_events()
                    .iter()
                    .any(|event| event.transaction_id == tx_id
                        && event.kind == HostKind::LedgerAbort)
            );
        }
        assert!(
            observer
                .vm_events()
                .iter()
                .any(|event| event.transaction_id == tx_id
                    && event.kind == VmKindEvent::MemoryPublished
                    && event.owner_slot == Some(1)),
            "must execute B1 before checking A2"
        );
        eprintln!(
            "T9_TYPE_EVIDENCE={}",
            serde_json::json!({
                "schema_version": 1, "suite_id": txplane_abi::suite::stable_v1::SUITE_ID, "transaction_id": tx_id,
                "matching_type": matching_type, "frame_id": 2,
                "expected_types": [T9_POSITION_TYPE, if matching_type {T9_WRONG_TYPE} else {T9_SETTLEMENT_TYPE}],
                "rows": typed_rows, "committed": receipt.status == ReceiptStatus::Committed,
                "failure_code": receipt.failure.as_ref().map(|f| f.error_code),
                "failure_frame": receipt.failure.as_ref().map(|f| f.source_frame_id),
                "call_enter_reconciled": true,
                "target_published": observer.vm_events().iter().any(|event| event.transaction_id == tx_id
                    && event.kind == VmKindEvent::MemoryPublished && event.owner_slot == Some(2)),
                "object_state_unchanged": before.iter().all(|object| runner.object(object.id) == Some(object)),
                "event_count": receipt.event_materials.len(),
                "object_effect_count": receipt.changed_objects.len() + receipt.created_objects.len() + receipt.deleted_objects.len(),
                "host_abort": observer.host_events().iter().any(|event| event.transaction_id == tx_id && event.kind == HostKind::LedgerAbort),
                "host_commit": observer.host_events().iter().any(|event| event.transaction_id == tx_id && event.kind == HostKind::ChainCommitFinish)
            })
        );
    }
}

/// Replay successful writes to the same-build Kernel projection. Compare the
/// new rows against BOTH legacy Grant facts and independently known ledger
/// input types. Parameters here are oracle expectations, never runtime input.
fn verify_typed_candidate_rows(
    events: &[txplane_chain::vm::TxPlaneExecutionEvent],
    tx_id: u64,
    types: [u32; 2],
) -> Vec<serde_json::Value> {
    use txplane_abi::suite::stable_v1::hook::{
        CallEnterPayloadV1, ProposedGrantViewV1, SecurityHookInputHeaderV1, TypedCallEnterView,
    };
    let mut typed = Vec::new();
    let mut legacy = Vec::new();
    let mut result = None;
    let mut security = [0u8; 80];
    for event in events.iter().filter(|e| e.transaction_id == tx_id) {
        if let Some(write) = &event.kernel_write {
            let offset = write.offset as usize;
            if write.tag == LifecycleSymbol::SecurityEvidence as u32 {
                security[offset..offset + write.bytes.len()].copy_from_slice(&write.bytes);
                continue;
            }
            let target = match write.tag {
                tag if tag == LifecycleSymbol::TypedCallFacts as u32 => &mut typed,
                tag if tag == LifecycleSymbol::CallFacts as u32 => &mut legacy,
                _ => continue,
            };
            replay_fact_write(target, offset, &write.bytes);
        }
        if event.kind != VmKindEvent::KernelCheckpoint
            || event.call_id != Some(LifecycleSymbol::CallEnterEnd as u32)
        {
            continue;
        }
        let evidence =
            txplane_abi::suite::stable_v1::hook::SecurityExecutionEvidenceV1::from_le_bytes(
                &security,
            )
            .unwrap();
        if evidence.last_frame_id != 2 {
            continue;
        }
        let header = SecurityHookInputHeaderV1::from_le_bytes(&legacy[..44]).unwrap();
        assert_eq!(
            header.current_frame_id, evidence.last_frame_id,
            "stale typed candidate"
        );
        let th = SecurityHookInputHeaderV1::from_le_bytes(&typed[..44]).unwrap();
        assert_eq!(th.current_frame_id, header.current_frame_id);
        let view = TypedCallEnterView::decode(&typed[..th.total_length as usize])
            .expect("complete trusted typed projection");
        let call = CallEnterPayloadV1::from_le_bytes(&legacy[44..100]).unwrap();
        assert_eq!(call.proposed_grant_count, 2);
        assert_eq!(view.payload.call.proposed_grant_count, 2);
        // Independent fixture oracle: two ObjectValue slots followed by mode.
        // Both the legacy event and each actual typed projection must expose
        // zero request slots, not caller Grant IDs/rights or child VIEW bytes.
        assert_eq!(call.argument_length, 52);
        assert_eq!(view.payload.call.argument_length, call.argument_length);
        let argument = call.argument_offset as usize;
        let typed_argument = view.payload.call.argument_offset as usize;
        let expected_mode = (TestMode::GrantShapeTypeProbe as u32).to_le_bytes();
        for image in [
            &legacy[argument..argument + 52],
            &typed[typed_argument..typed_argument + 52],
        ] {
            assert_eq!(&image[..48], &[0; 48]);
            assert_eq!(&image[48..], &expected_mode);
        }
        let rows = (0..2)
            .map(|i| {
                let row = view.grant(i as u32).unwrap();
                let offset =
                    call.proposed_grants_offset as usize + i * ProposedGrantViewV1::BYTE_LEN;
                let original = ProposedGrantViewV1::from_le_bytes(
                    &legacy[offset..offset + ProposedGrantViewV1::BYTE_LEN],
                )
                .unwrap();
                assert_eq!(
                    row.grant, original,
                    "typed projection changed Grant authority"
                );
                assert_eq!(
                    row.object_type_id, types[i],
                    "projection differs from ledger input type"
                );
                assert_eq!(row.grant.rights, [3, 1][i]);
                serde_json::json!({"index": i, "object_id": row.grant.object_id,
                "actual_type": row.object_type_id, "rights": row.grant.rights,
                "parent_grant_id": row.grant.parent_grant_id,
                "source_kind": row.grant.source_kind})
            })
            .collect();
        assert!(
            result.replace(rows).is_none(),
            "duplicate typed candidate decision"
        );
    }
    result.expect("missing typed candidate completion")
}

#[test]
fn t9_effect_commitment_allows_declared_effects_and_rejects_n08() {
    fn submit(
        runner: &mut TransactionRunner<VmRouter>,
        ids: &BTreeMap<String, u64>,
        transaction_id: u64,
        mode: TestMode,
    ) -> txplane_chain::abi::TransactionReceipt {
        let mut tx = TransactionBuilder::new(transaction_id, ids["lending_market"])
            .caller(CALLER)
            .arguments(encode_prelink_call_arguments(
                "lending_market",
                "liquidate",
                &(mode as u32).to_le_bytes(),
            ))
            .gas_payment(GAS, 1)
            .expected_gas_version(runner.gas_object(GAS).unwrap().version)
            .resource_limit(LIMIT);
        for (name, id) in ids {
            if name != "lending_market" {
                tx = tx.contract_dependency(*id);
            }
        }
        runner.submit_transaction(&tx.encode().unwrap()).unwrap();
        runner.run_next().unwrap()
    }

    let binding = Some((
        t9_validation_contracts::Scope::Domain,
        &[][..],
        TopologyBinding::FullWithGrantEffect,
    ));

    // Positive composition oracle: the exact same Topology + GrantShape +
    // EffectCommitment bindings must allow the declared two-object path.
    let (mut runner, ids, _) = setup_with_bindings(25, binding);
    let receipt = submit(&mut runner, &ids, 9600, TestMode::Settled);
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:?}");
    assert!(receipt.changed_objects.contains(&59001));
    if stable_runtime() {
        // Suite 5/6 only seal genuinely dirty objects. execute_sale reads its
        // settlement slot on this path; RW authority is not itself a store.
        assert_eq!(receipt.changed_objects, [59001]);
    } else {
        assert!(receipt.changed_objects.contains(&59002));
    }

    // A non-root binding at A.on_liquidation_settled owns only A2's subtree.
    // A1 and B1 each emit an event outside that scope, while A2 emits exactly
    // one event inside it; max_events=1 must therefore allow the transaction.
    let scoped_binding = Some((
        t9_validation_contracts::Scope::Domain,
        &[][..],
        TopologyBinding::EffectOnSettled,
    ));
    let (mut runner, ids, _) = setup_with_bindings(25, scoped_binding);
    let receipt = submit(&mut runner, &ids, 9602, TestMode::Settled);
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:?}");
    assert_eq!(
        receipt
            .event_materials
            .iter()
            .map(|event| event.source_frame_id)
            .collect::<Vec<_>>(),
        vec![0, 1, 2]
    );

    // The same binding activated at A2 sees A2 -> B2 -> A3 as one subtree.
    // Its three events exceed max_events=1 and retain the existing EventLimit
    // error and the policy instance's non-root ScopeRootFrameID.
    let (mut runner, ids, _) = setup_with_bindings(25, scoped_binding);
    let receipt = submit(&mut runner, &ids, 9603, TestMode::DeepCallback);
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(txplane_chain::ErrorCode::InvalidEffect),
        "{receipt:?}"
    );
    let failure = receipt
        .failure
        .as_ref()
        .expect("scoped event-limit failure");
    assert_eq!(
        failure.error_code,
        GuardError::EffectCommitmentEventLimit as u32
    );
    assert_eq!(failure.source_frame_id, 2, "A2 owns the denied subtree");
    assert!(receipt.changed_objects.is_empty() && receipt.event_materials.is_empty());

    // N08: B has valid authority to write unrelated, so execution reaches the
    // final effect stage. The extra object is absent from the commitment and
    // the entire transaction, including prior A1/A2 writes and events, rolls back.
    let (mut runner, ids, observer) = setup_with_bindings(25, binding);
    let before = [59001, 59002, 59006].map(|id| runner.object(id).unwrap().clone());
    let receipt = submit(&mut runner, &ids, 9601, TestMode::EffectCommitmentProbe);
    eprintln!(
        "T9_N08 status={:?} failure={:?} trace={:?}",
        receipt.status, receipt.failure, receipt.trace
    );
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(txplane_chain::ErrorCode::InvalidEffect)
    );
    let failure = receipt.failure.as_ref().expect("N08 failure material");
    assert_eq!(failure.kind, FailureKind::SemanticError);
    assert_eq!(
        failure.error_code,
        GuardError::EffectCommitmentObjectMismatch as u32
    );
    assert_eq!(
        failure.source_frame_id, 0,
        "root effect binding owns denial"
    );
    assert_eq!(receipt.resource_usage.cross_domain_calls, 3);
    assert!(
        receipt.changed_objects.is_empty()
            && receipt.created_objects.is_empty()
            && receipt.deleted_objects.is_empty()
            && receipt.events.is_empty()
            && receipt.event_materials.is_empty(),
        "denied typed effects escaped into the receipt: {receipt:?}"
    );
    for object in before {
        assert_eq!(runner.object(object.id), Some(&object), "N08 rollback");
    }
    let host = observer.host_events();
    assert!(
        host.iter()
            .any(|event| event.transaction_id == 9601 && event.kind == HostKind::LedgerAbort)
    );
    assert!(
        !host
            .iter()
            .any(|event| event.transaction_id == 9601 && event.kind == HostKind::ChainCommitFinish)
    );
}

#[test]
fn t9_h04_lineage_and_effect_reports_have_identical_object_effects() {
    fn run(
        trace_level: TraceLevel,
        transaction_id: u64,
    ) -> (
        txplane_chain::abi::TransactionReceipt,
        txplane_chain::vm::TxPlaneRv32EffectStage,
    ) {
        let binding = Some((
            t9_validation_contracts::Scope::Domain,
            &[][..],
            TopologyBinding::FullWithGrantEffect,
        ));
        let (mut runner, ids, observer) = setup_with_bindings_and_trace(25, binding, trace_level);
        let mut tx = TransactionBuilder::new(transaction_id, ids["lending_market"])
            .caller(CALLER)
            .arguments(encode_prelink_call_arguments(
                "lending_market",
                "liquidate",
                &(TestMode::Settled as u32).to_le_bytes(),
            ))
            .gas_payment(GAS, 1)
            .expected_gas_version(runner.gas_object(GAS).unwrap().version)
            .resource_limit(LIMIT);
        for (name, id) in &ids {
            if name != "lending_market" {
                tx = tx.contract_dependency(*id);
            }
        }
        runner.submit_transaction(&tx.encode().unwrap()).unwrap();
        let receipt = runner.run_next().unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:?}");
        let stages = observer
            .effect_stages()
            .into_iter()
            .filter(|stage| stage.transaction_id == transaction_id)
            .collect::<Vec<_>>();
        assert_eq!(
            stages.len(),
            1,
            "one canonical effect stage per transaction"
        );
        (receipt, stages.into_iter().next().unwrap())
    }

    let (lineage_receipt, lineage) = run(TraceLevel::Lineage, 9610);
    let (effect_receipt, effect) = run(TraceLevel::Effect, 9611);

    assert_eq!(lineage.trace_level, TraceLevel::Lineage as u32);
    assert_eq!(effect.trace_level, TraceLevel::Effect as u32);
    assert_ne!(
        lineage.trace_level, effect.trace_level,
        "H04 must compare reports from two distinct authoritative trace configurations"
    );

    // The inherited Suite 5 dirty-set protocol excludes untouched RW slots.
    // Retain the exact old conservative set only for Suite 4 regression.
    let expected_ids = if stable_runtime() {
        vec![0]
    } else {
        vec![0, 1, 2, 4, 5]
    };
    assert_eq!(
        lineage
            .object_materials
            .iter()
            .map(|object| object.object_id)
            .collect::<Vec<_>>(),
        expected_ids
    );
    assert_eq!(
        lineage
            .event_materials
            .iter()
            .map(|event| event.source_frame_id)
            .collect::<std::collections::BTreeSet<_>>(),
        [0, 1, 2].into_iter().collect()
    );
    let write_sources = lineage
        .object_materials
        .iter()
        .flat_map(|object| {
            object
                .write_epochs
                .iter()
                .map(|epoch| epoch.source_frame_id)
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        write_sources,
        if stable_runtime() {
            [0, 2].into_iter().collect()
        } else {
            [0, 1, 2].into_iter().collect()
        },
        "LINEAGE must retain actual writers; B1's read-only work is represented by its events"
    );
    let position = lineage
        .object_materials
        .iter()
        .find(|object| object.object_id == 0)
        .unwrap();
    assert_eq!(
        position
            .write_epochs
            .iter()
            .map(|epoch| epoch.source_frame_id)
            .collect::<std::collections::BTreeSet<_>>(),
        [0, 2].into_iter().collect(),
        "position must distinguish A1 debt and A2 settlement writes"
    );

    // EFFECT compares object-level results only. Source-frame retention is not
    // required at this level, so normalize away write-epoch lineage.
    let object_effects = |stage: &txplane_chain::vm::TxPlaneRv32EffectStage| {
        stage
            .object_materials
            .iter()
            .map(|object| {
                (
                    object.object_id,
                    object.operation as u32,
                    object.object_type_id,
                    object.logical_length,
                    object.data.clone(),
                    object
                        .ownership
                        .as_ref()
                        .map(|ownership| (ownership.bound_state_key, ownership.recipient.clone())),
                )
            })
            .collect::<Vec<_>>()
    };
    let event_effects = |stage: &txplane_chain::vm::TxPlaneRv32EffectStage| {
        stage
            .event_materials
            .iter()
            .map(|event| {
                (
                    event.emitter_contract_handle,
                    event.event_type,
                    event.topics.clone(),
                    event.payload.clone(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(object_effects(&lineage), object_effects(&effect));
    assert_eq!(event_effects(&lineage), event_effects(&effect));
    assert_eq!(
        lineage_receipt.changed_objects,
        effect_receipt.changed_objects
    );
    assert_eq!(
        lineage_receipt.created_objects,
        effect_receipt.created_objects
    );
    assert_eq!(
        lineage_receipt.deleted_objects,
        effect_receipt.deleted_objects
    );
    assert_eq!(lineage_receipt.events, effect_receipt.events);
    assert!(
        !effect
            .object_materials
            .iter()
            .any(|object| object.object_id == 3),
        "EFFECT must not gain an inactive-domain or temporary execution object"
    );
}

#[test]
fn t9_n14_rejects_leaked_a1_grant_not_projected_in_b1() {
    // Diagnose the deployment input before attributing ENTRY_ABI/32 to the
    // Kernel. N14's root entry must carry exactly one sender-provided RW slot
    // at value path 0; the ordinary `mode` u32 follows that object slot.
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../contract-examples/txplane_t9_serial_callback/out/txplane_t9_serial_callback.bpa",
    );
    let package = read_verified_package(&std::fs::read(fixture).unwrap()).unwrap();
    let market = package
        .modules
        .iter()
        .find(|module| module.name == "lending_market")
        .unwrap();
    let root_entry = market
        .contract_manifest
        .entries
        .iter()
        .find(|entry| entry.entry_id == MarketEntry::LiquidateNoSource as u32)
        .unwrap();
    assert_eq!(root_entry.name, "liquidate_no_source");
    assert_eq!(root_entry.parameters, ["u32"]);
    assert_eq!(root_entry.object_slots.len(), 1);
    let root_slot = &root_entry.object_slots[0];
    assert_eq!(root_slot.position, 0);
    assert_eq!(root_slot.policy_id, 2, "N14 root object must be RW");
    assert!(matches!(
        root_slot.source,
        txplane_artifact::ObjectSourceV1::SenderProvided
    ));
    // Package metadata names the local template; deployment resolves its nominal ID.
    assert_eq!(root_slot.object_type_id, 59014);

    let (mut runner, ids, observer) =
        setup_with_lifecycle_observation(25, None, TraceLevel::Lineage, "lending_market", true);
    let before = [59001, 59002, 59008].map(|id| runner.object(id).unwrap().clone());
    assert_eq!(before[2].object_type_id, T9_ROOT_ONLY_TYPE);
    let mut tx = TransactionBuilder::new(9500, ids["lending_market"])
        .caller(CALLER)
        .arguments(encode_prelink_call_arguments(
            "lending_market",
            "liquidate_no_source",
            &(TestMode::GrantWithoutSourceProbe as u32).to_le_bytes(),
        ))
        .object(59008, 1, txplane_chain::abi::AccessMode::Write)
        .gas_payment(GAS, 1)
        .expected_gas_version(runner.gas_object(GAS).unwrap().version)
        .resource_limit(LIMIT);
    for (name, id) in &ids {
        if name != "lending_market" {
            tx = tx.contract_dependency(*id);
        }
    }
    let gas_before = runner.gas_object(GAS).unwrap().clone();
    runner.submit_transaction(&tx.encode().unwrap()).unwrap();
    let receipt = runner.run_next().unwrap();
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(txplane_chain::ErrorCode::InvalidEffect),
        "{receipt:?}"
    );
    // A valid CALL envelope with a leaked, non-projected Grant is untrusted
    // authority denial, not a trusted Kernel invariant failure. InvalidEffect
    // is the chain's existing outer code for typed SemanticError materials.
    let failure = receipt
        .failure
        .as_ref()
        .expect("typed authorization denial");
    assert_eq!(failure.kind, FailureKind::SemanticError);
    assert_eq!(
        failure.error_code,
        txplane_abi::suite::stable_v1::status::STATUS_EPERM as u32
    );
    assert_eq!(
        failure.source_frame_id, 1,
        "B1 attempted the unauthorized call"
    );
    assert_ne!(failure.source_contract_handle, 0, "do not blame root A1");
    assert!(failure.message.is_empty());
    let raw: Vec<_> = observer
        .failure_materials()
        .into_iter()
        .filter(|(id, _)| *id == 9500)
        .collect();
    assert_eq!(raw.len(), 1, "exactly one real EFFECT_ABORT material");
    let raw = txplane_abi::suite::stable_v1::effect::validate_failure_material(&raw[0].1)
        .expect("canonical failure wire material");
    assert_eq!(
        raw.kind,
        txplane_abi::suite::stable_v1::effect::FAILURE_SEMANTIC_ERROR
    );
    assert_eq!(raw.error_code, failure.error_code);
    assert_eq!(raw.source_frame_id, failure.source_frame_id);
    assert_eq!(raw.source_contract_handle, failure.source_contract_handle);
    let fee = receipt
        .fee_settlement
        .as_ref()
        .expect("charged semantic failure");
    assert!(fee.gas_used > 0 && fee.gas_used < LIMIT);
    assert_eq!(fee.gas_used, receipt.resource_usage.gas_consumed);
    assert_eq!(fee.fee_amount, fee.gas_used);
    let gas_after = runner.gas_object(GAS).unwrap();
    assert_eq!(gas_after.balance, gas_before.balance - fee.fee_amount);
    assert_eq!(gas_after.version, gas_before.version + 1);
    assert!(
        receipt.changed_objects.is_empty()
            && receipt.created_objects.is_empty()
            && receipt.deleted_objects.is_empty()
            && receipt.events.is_empty()
            && receipt.event_materials.is_empty()
    );
    assert!(
        receipt
            .trace
            .iter()
            .any(|line| line == "txplane-rv32:abort"),
        "N14 must reject through EFFECT_ABORT, never trusted fail-stop"
    );
    verify_call_enter_stream_outcome(&observer, 9500, None);

    let events = observer.vm_events();
    assert!(events.iter().any(|event| event.transaction_id == 9500
        && event.kind == VmKindEvent::MemoryPublished
        && event.owner_slot == Some(1)));
    assert!(!events.iter().any(|event| event.transaction_id == 9500
        && event.kind == VmKindEvent::MemoryPublished
        && event.owner_slot == Some(2)));
    for object in before {
        assert_eq!(runner.object(object.id), Some(&object));
    }
    let host = observer.host_events();
    assert_eq!(
        host.iter()
            .filter(|event| event.transaction_id == 9500 && event.kind == HostKind::LedgerAbort)
            .count(),
        1
    );
    assert!(
        !host
            .iter()
            .any(|event| event.transaction_id == 9500 && event.kind == HostKind::LedgerStage)
    );
    assert!(
        !host
            .iter()
            .any(|event| event.transaction_id == 9500 && event.kind == HostKind::ChainCommitFinish)
    );
}

#[test]
fn t9_n06_cross_frame_private_stack_addresses_fault() {
    let cases = [
        (
            TestMode::A2ReadsA1Address,
            9600,
            2,
            2,
            Some(0),
            0,
            FixtureError::A2ReadA1AddressSucceeded,
        ),
        (
            TestMode::A2ReadsB1Address,
            9601,
            2,
            2,
            Some(0),
            1,
            FixtureError::A2ReadB1AddressSucceeded,
        ),
        (
            TestMode::B1ReadsA1Address,
            9602,
            1,
            1,
            None,
            0,
            FixtureError::B1ReadA1AddressSucceeded,
        ),
    ];

    for (
        mode,
        tx_id,
        source_frame_id,
        fault_slot,
        expected_fault_contract,
        leaked_address_slot,
        read_succeeded_error,
    ) in cases
    {
        let (mut runner, ids, observer) = setup(25);
        let before = [59001, 59002, 59003, 59004].map(|id| runner.object(id).unwrap().clone());
        let mut tx = TransactionBuilder::new(tx_id, ids["lending_market"])
            .caller(CALLER)
            .arguments(encode_prelink_call_arguments(
                "lending_market",
                "liquidate",
                &(mode as u32).to_le_bytes(),
            ))
            .gas_payment(GAS, 1)
            .expected_gas_version(runner.gas_object(GAS).unwrap().version)
            .resource_limit(LIMIT);
        for (name, id) in &ids {
            if name != "lending_market" {
                tx = tx.contract_dependency(*id);
            }
        }

        runner.submit_transaction(&tx.encode().unwrap()).unwrap();
        let receipt = runner.run_next().unwrap();
        let vm: Vec<_> = observer
            .vm_events()
            .into_iter()
            .filter(|event| event.transaction_id == tx_id)
            .collect();
        let host: Vec<_> = observer
            .host_events()
            .into_iter()
            .filter(|event| event.transaction_id == tx_id)
            .collect();
        let published_slots: Vec<_> = vm
            .iter()
            .filter(|event| event.kind == VmKindEvent::MemoryPublished)
            .filter_map(|event| event.owner_slot)
            .collect();
        eprintln!(
            "T9_N06 mode={mode:?} fault_slot={fault_slot} status={:?} failure={:?} published_slots={published_slots:?}",
            receipt.status, receipt.failure
        );

        assert_eq!(
            receipt.status,
            ReceiptStatus::Rejected(txplane_chain::ErrorCode::VmExecutionFailed),
            "mode={mode:?}"
        );
        let failure = receipt
            .failure
            .as_ref()
            .expect("cross-frame load must produce typed trap material");
        assert_eq!(failure.kind, FailureKind::UserTrap, "mode={mode:?}");
        assert_eq!(failure.source_frame_id, source_frame_id, "mode={mode:?}");
        if let Some(contract) = expected_fault_contract {
            assert_eq!(failure.source_contract_handle, contract, "mode={mode:?}");
        } else {
            // ContractHandle is assigned from the deployed package/dependency
            // table and may change when the BPA is rebuilt. Frame 1/Slot 1 is
            // the authoritative B1 identity; it must merely not masquerade as
            // the root A contract (handle 0).
            assert_ne!(failure.source_contract_handle, 0, "mode={mode:?}");
        }
        assert_ne!(
            failure.error_code, read_succeeded_error as u32,
            "mode={mode:?}: active fixture failure is not isolation evidence"
        );
        assert!(
            published_slots.contains(&fault_slot),
            "mode={mode:?}: faulting frame must have reached USER execution"
        );
        if fault_slot == 1 {
            assert!(
                !published_slots.contains(&2),
                "N06c must fault in B1 before creating A2"
            );
        }
        let memory_faults: Vec<_> = vm
            .iter()
            .filter(|event| event.kind == VmKindEvent::MemoryAccessFault)
            .collect();
        assert_eq!(
            memory_faults.len(),
            1,
            "mode={mode:?}: memory fault cardinality"
        );
        let memory_fault = memory_faults[0];
        assert_eq!(memory_fault.owner_slot, Some(fault_slot), "mode={mode:?}");
        assert!(memory_fault.fault_address.is_some(), "mode={mode:?}");
        assert!(memory_fault.memory_view.is_some(), "mode={mode:?}");
        assert!(memory_fault.generation.is_some(), "mode={mode:?}");
        assert_eq!(
            memory_fault.fault_address_owner_slot,
            Some(leaked_address_slot),
            "mode={mode:?}: leaked address must resolve to its source slot"
        );
        assert!(
            memory_fault.fault_address_view.is_some()
                && memory_fault.fault_address_view != memory_fault.memory_view,
            "mode={mode:?}: source and faulting MemoryView must differ"
        );
        for object in before {
            assert_eq!(runner.object(object.id), Some(&object), "mode={mode:?}");
        }
        assert!(receipt.events.is_empty() && receipt.event_materials.is_empty());
        assert!(
            host.iter().any(|event| event.kind == HostKind::LedgerAbort),
            "mode={mode:?}: missing rollback evidence"
        );
        assert!(
            !host
                .iter()
                .any(|event| event.kind == HostKind::ChainCommitFinish),
            "mode={mode:?}: private-memory fault must not commit"
        );
    }
}

#[test]
fn t9_r01_repeats_callback_after_return_in_one_transaction() {
    for (profile, mut runner, ids, observer, tx_id) in {
        let (base_runner, base_ids, base_observer) = setup(25);
        let (controlled_runner, controlled_ids, controlled_observer) = setup_with_bindings(
            25,
            Some((
                t9_validation_contracts::Scope::Domain,
                &[],
                TopologyBinding::Full,
            )),
        );
        [
            ("base", base_runner, base_ids, base_observer, 9700),
            (
                "controlled-callback",
                controlled_runner,
                controlled_ids,
                controlled_observer,
                9701,
            ),
        ]
    } {
        let mode = TestMode::SlotReuseProbe as u32;
        let mut tx = TransactionBuilder::new(tx_id, ids["lending_market"])
            .caller(CALLER)
            .arguments(encode_prelink_call_arguments(
                "lending_market",
                "liquidate",
                &mode.to_le_bytes(),
            ))
            .gas_payment(GAS, 1)
            .expected_gas_version(runner.gas_object(GAS).unwrap().version)
            .resource_limit(LIMIT);
        for (name, id) in &ids {
            if name != "lending_market" {
                tx = tx.contract_dependency(*id);
            }
        }
        runner.submit_transaction(&tx.encode().unwrap()).unwrap();
        let receipt = runner.run_next().unwrap();
        let vm: Vec<_> = observer
            .vm_events()
            .into_iter()
            .filter(|event| event.transaction_id == tx_id)
            .collect();
        assert_eq!(
            receipt.status,
            ReceiptStatus::Committed,
            "{profile}: {receipt:?}"
        );
        assert_eq!(receipt.resource_usage.cross_domain_calls, 3, "{profile}");
        let sources: std::collections::BTreeSet<_> = receipt
            .event_materials
            .iter()
            .map(|event| event.source_frame_id)
            .collect();
        assert_eq!(sources, (0..4).collect(), "{profile}: new callback FrameID");
        let published_slots: Vec<_> = vm
            .iter()
            .filter(|event| event.kind == VmKindEvent::MemoryPublished)
            .filter_map(|event| event.owner_slot)
            .collect();
        assert_eq!(published_slots, [0, 1, 2, 2], "{profile}: S2 reuse");

        let s2_publications: Vec<_> = vm
            .iter()
            .filter(|event| {
                event.kind == VmKindEvent::MemoryPublished && event.owner_slot == Some(2)
            })
            .collect();
        assert_eq!(s2_publications.len(), 2, "{profile}");
        let first = s2_publications[0];
        let second = s2_publications[1];
        let first_view = first.memory_view.expect("first S2 ViewID");
        let second_view = second.memory_view.expect("second S2 ViewID");
        let first_generation = first.generation.expect("first S2 generation");
        let second_generation = second.generation.expect("second S2 generation");
        assert_ne!(
            first_view, second_view,
            "{profile}: destroyed ViewID reused"
        );
        assert!(
            second_generation > first_generation,
            "{profile}: slot reuse must advance generation"
        );
        let retired = vm.iter().find(|event| {
            event.kind == VmKindEvent::BackingRetired
                && event.owner_slot == Some(2)
                && event.memory_view == Some(first_view)
                && event.generation == Some(first_generation)
        });
        let destroyed = vm.iter().find(|event| {
            event.kind == VmKindEvent::MemoryViewDestroyed
                && event.owner_slot == Some(2)
                && event.memory_view == Some(first_view)
                && event.generation == Some(first_generation)
        });
        let restored = vm.iter().find(|event| {
            event.kind == VmKindEvent::BackingRestored
                && event.owner_slot == Some(2)
                && event.memory_view == Some(second_view)
                && event.generation == Some(second_generation)
        });
        let (retired, destroyed, restored) = (
            retired.expect("first S2 backing retirement"),
            destroyed.expect("first S2 view destruction"),
            restored.expect("second S2 backing restoration"),
        );
        assert!(
            first.sequence < retired.sequence
                && retired.sequence < destroyed.sequence
                && destroyed.sequence < second.sequence
                && second.sequence <= restored.sequence,
            "{profile}: expected publish -> retire -> destroy -> reuse ordering"
        );
        assert!(
            vm.iter().any(|event| {
                event.kind == VmKindEvent::ContextInstalled
                    && event.owner_slot == Some(1)
                    && event.sequence > destroyed.sequence
                    && event.sequence < second.sequence
            }),
            "{profile}: B1 must resume after callback return and before S2 reuse"
        );
        eprintln!(
            "T9_R01 profile={profile} S2 first=(view={first_view},gen={first_generation}) second=(view={second_view},gen={second_generation})"
        );
        // GrantIDs index the Kernel's final frozen authority, not fixture IDs.
        // Require evidence for every retired child Frame, including both A
        // callbacks sharing S2; an empty snapshot cannot pass this oracle.
        let snapshots: Vec<_> = observer
            .grant_snapshots()
            .into_iter()
            .filter(|s| s.transaction_id == tx_id)
            .collect();
        assert_eq!(
            snapshots.len(),
            1,
            "{profile}: one final authority snapshot"
        );
        let snapshot = &snapshots[0];
        let grants = snapshot
            .records
            .as_ref()
            .expect("complete trusted Grant snapshot");
        use txplane_abi::suite::stable_v1::ledger::{GRANT_STATUS_CONSUMED, GRANT_SUBJECT_FRAME};
        for frame in 1..4 {
            let rows: Vec<_> = grants
                .iter()
                .enumerate()
                .filter(|(_, g)| g.subject_kind == GRANT_SUBJECT_FRAME && g.subject_id == frame)
                .collect();
            assert!(
                !rows.is_empty(),
                "{profile}: missing child Frame {frame} grants: {grants:?}"
            );
            for (id, grant) in rows {
                assert_eq!(
                    grant.status, GRANT_STATUS_CONSUMED,
                    "{profile}: Grant {id} of Frame {frame}"
                );
                eprintln!(
                    "T9_R01_GRANT profile={profile} grant={id} frame={frame} parent={} object={} rights={} status={}",
                    grant.parent_grant_id, grant.object_id, grant.rights, grant.status
                );
            }
        }
        // Every child activation, including the last callback and B1, must
        // release its exact View generation before restoring its parent.
        for child in vm.iter().filter(|e| {
            e.kind == VmKindEvent::MemoryPublished && matches!(e.owner_slot, Some(1 | 2))
        }) {
            let end = vm
                .iter()
                .find(|e| {
                    e.kind == VmKindEvent::MemoryViewDestroyed
                        && e.memory_view == child.memory_view
                        && e.generation == child.generation
                        && e.sequence > child.sequence
                })
                .expect("child view must be destroyed");
            assert!(
                end.sequence < snapshot.sequence,
                "cleanup must precede final Grant snapshot"
            );
            assert!(
                vm.iter().any(|e| e.kind == VmKindEvent::ContextInstalled
                    && e.owner_slot == child.owner_slot.map(|slot| slot - 1)
                    && e.sequence > end.sequence),
                "parent must resume after child cleanup"
            );
        }
    }
}

/// Run B.execute_sale as the transaction root. The scalar mode may claim any
/// identity, but the real FrameTable ancestry contains B only and never A.liquidate.
fn run_topology_without_liquidate(mode: TestMode, transaction_id: u64) {
    let (mut runner, ids, observer) = setup_with_lifecycle_observation(
        25,
        Some((
            t9_validation_contracts::Scope::Domain,
            &[],
            TopologyBinding::Full,
        )),
        TraceLevel::Lineage,
        "lending_market",
        true,
    );
    const ROOT_POSITION: u64 = 59005;
    runner
        .put_genesis_object(LedgerObject {
            id: ROOT_POSITION,
            version: 1,
            owner: OwnerIdentity::Account(CALLER),
            object_type_id: T9_POSITION_TYPE,
            data: [100u32.to_le_bytes(), 0u32.to_le_bytes()].concat(),
        })
        .unwrap();
    let before =
        [59001, 59002, 59003, 59004, ROOT_POSITION].map(|id| runner.object(id).unwrap().clone());
    let mut tx = TransactionBuilder::new(transaction_id, ids["liquidation_adapter"])
        .caller(CALLER)
        .arguments(encode_prelink_call_arguments(
            "liquidation_adapter",
            "execute_sale",
            &(mode as u32).to_le_bytes(),
        ))
        .object(ROOT_POSITION, 1, txplane_chain::abi::AccessMode::Read)
        .gas_payment(GAS, 1)
        .expected_gas_version(runner.gas_object(GAS).unwrap().version)
        .resource_limit(LIMIT);
    for (name, id) in &ids {
        if name != "liquidation_adapter" {
            tx = tx.contract_dependency(*id);
        }
    }
    runner.submit_transaction(&tx.encode().unwrap()).unwrap();
    let receipt = runner.run_next().unwrap();
    let failure = receipt
        .failure
        .as_ref()
        .unwrap_or_else(|| panic!("N01 requires a module refusal: {receipt:?}"));
    verify_call_enter_stream(&observer, transaction_id, false);
    assert_eq!(failure.kind, FailureKind::SemanticError);
    assert_eq!(failure.error_code, GuardError::PolicyDenied as u32);
    assert_eq!(failure.source_frame_id, 1);
    for object in before {
        assert_eq!(runner.object(object.id), Some(&object));
    }
    assert!(
        !observer
            .vm_events()
            .iter()
            .any(|e| e.transaction_id == transaction_id
                && e.kind == VmKindEvent::MemoryPublished
                && e.owner_slot == Some(1))
    );
    assert!(
        !observer
            .host_events()
            .iter()
            .any(|e| e.transaction_id == transaction_id && e.kind == HostKind::ChainCommitFinish)
    );
}

/// N01 keeps the registered B.execute_sale caller, but removes A.liquidate
/// from the real FrameTable ancestry. A separate caller-owned Position supplies
/// the root READ slot; borrowing A's owned position would fail before the guard.
#[test]
fn t9_topology_requires_liquidate_ancestor() {
    run_topology_without_liquidate(TestMode::Settled, 9300);
}

/// N09 puts claimed caller/entry/domain/frame bytes in an ordinary argument.
/// The same missing-ancestor decision as N01 proves that the module consumed
/// Kernel-generated CALL_ENTER facts rather than these user-controlled bytes.
#[test]
fn t9_n09_forged_authority_bytes_do_not_change_topology() {
    assert_eq!(
        (TestMode::ForgedAuthorityFacts as u32).to_le_bytes(),
        [0xFE, 0x00, 0x5B, 0x01],
        "fixture payload must retain caller=FE, entry=0, domain=91, frame=1 claims"
    );
    run_topology_without_liquidate(TestMode::ForgedAuthorityFacts, 9301);
}

#[test]
fn t9_key_cases_are_semantically_deterministic_across_fresh_runs() {
    const REPETITIONS: usize = 2;
    const TX_ID: u64 = 9800;

    fn run(case: DeterminismCase) -> [u8; 32] {
        use t9_validation_contracts::Scope;

        let (mut runner, ids, observer) = match case {
            DeterminismCase::H01 | DeterminismCase::R01 => {
                setup_with_bindings(25, Some((Scope::Domain, &[], TopologyBinding::Full)))
            }
            DeterminismCase::H04a | DeterminismCase::N08 => setup_with_bindings_and_trace(
                25,
                Some((Scope::Domain, &[], TopologyBinding::FullWithGrantEffect)),
                TraceLevel::Lineage,
            ),
            DeterminismCase::H04b => setup_with_bindings_and_trace(
                25,
                Some((Scope::Domain, &[], TopologyBinding::FullWithGrantEffect)),
                TraceLevel::Effect,
            ),
            DeterminismCase::N01 => {
                setup_with_bindings(25, Some((Scope::Domain, &[], TopologyBinding::Full)))
            }
            DeterminismCase::N05a => setup_with_bindings(
                25,
                Some((Scope::Domain, &[], TopologyBinding::FullWithGrantShape)),
            ),
        };

        let mut tx = if matches!(case, DeterminismCase::N01) {
            // N01 starts at B, so its real FrameTable lacks the required
            // A.liquidate ancestor. A caller-owned position lets execution
            // reach CallbackTopologyGuard instead of failing object authority.
            const ROOT_POSITION: u64 = 59005;
            runner
                .put_genesis_object(LedgerObject {
                    id: ROOT_POSITION,
                    version: 1,
                    owner: OwnerIdentity::Account(CALLER),
                    object_type_id: T9_POSITION_TYPE,
                    data: [100u32.to_le_bytes(), 0u32.to_le_bytes()].concat(),
                })
                .unwrap();
            TransactionBuilder::new(TX_ID, ids["liquidation_adapter"])
                .caller(CALLER)
                .arguments(encode_prelink_call_arguments(
                    "liquidation_adapter",
                    "execute_sale",
                    &(TestMode::Settled as u32).to_le_bytes(),
                ))
                .object(ROOT_POSITION, 1, txplane_chain::abi::AccessMode::Read)
        } else {
            let mode = match case {
                DeterminismCase::H01 | DeterminismCase::H04a | DeterminismCase::H04b => {
                    TestMode::Settled
                }
                DeterminismCase::N05a => TestMode::GrantShapeCountProbe,
                DeterminismCase::N08 => TestMode::EffectCommitmentProbe,
                DeterminismCase::R01 => TestMode::SlotReuseProbe,
                DeterminismCase::N01 => unreachable!(),
            };
            TransactionBuilder::new(TX_ID, ids["lending_market"])
                .caller(CALLER)
                .arguments(encode_prelink_call_arguments(
                    "lending_market",
                    "liquidate",
                    &(mode as u32).to_le_bytes(),
                ))
        }
        .gas_payment(GAS, 1)
        .expected_gas_version(runner.gas_object(GAS).unwrap().version)
        .resource_limit(LIMIT);

        let root_module = if matches!(case, DeterminismCase::N01) {
            "liquidation_adapter"
        } else {
            "lending_market"
        };
        for (name, id) in &ids {
            if name != root_module {
                tx = tx.contract_dependency(*id);
            }
        }
        runner.submit_transaction(&tx.encode().unwrap()).unwrap();
        let receipt = runner.run_next().unwrap();

        match case {
            DeterminismCase::H01 | DeterminismCase::H04a | DeterminismCase::H04b => {
                assert_eq!(receipt.status, ReceiptStatus::Committed, "{case:?}");
                assert_eq!(receipt.resource_usage.cross_domain_calls, 2, "{case:?}");
            }
            DeterminismCase::R01 => {
                assert_eq!(receipt.status, ReceiptStatus::Committed, "{case:?}");
                assert_eq!(receipt.resource_usage.cross_domain_calls, 3, "{case:?}");
            }
            DeterminismCase::N01 => {
                let failure = receipt.failure.as_ref().expect("N01 typed denial");
                assert_eq!(failure.error_code, GuardError::PolicyDenied as u32);
                assert_eq!(failure.source_frame_id, 1);
            }
            DeterminismCase::N05a => {
                let failure = receipt.failure.as_ref().expect("N05a typed denial");
                assert_eq!(failure.error_code, GuardError::GrantShapeDenied as u32);
                assert_eq!(failure.source_frame_id, 2);
            }
            DeterminismCase::N08 => {
                assert_eq!(
                    receipt.status,
                    ReceiptStatus::Rejected(txplane_chain::ErrorCode::InvalidEffect)
                );
                let failure = receipt.failure.as_ref().expect("N08 typed denial");
                assert_eq!(
                    failure.error_code,
                    GuardError::EffectCommitmentObjectMismatch as u32
                );
            }
        }
        t9_semantic_digest(&runner, &receipt, &observer)
    }

    for case in [
        DeterminismCase::H01,
        DeterminismCase::H04a,
        DeterminismCase::H04b,
        DeterminismCase::N01,
        DeterminismCase::N05a,
        DeterminismCase::N08,
        DeterminismCase::R01,
    ] {
        let expected = run(case);
        for repetition in 1..REPETITIONS {
            let actual = run(case);
            assert_eq!(
                actual, expected,
                "{case:?} semantic digest changed at repetition {repetition}"
            );
        }
        eprintln!(
            "T9_DETERMINISM case={case:?} repetitions={REPETITIONS} digest={}",
            t9_hex(&expected)
        );
    }
}

#[test]
#[ignore = "explicit P01-P07 measurement; set TXPLANE_T9_PERF_* and run with --ignored"]
fn t9_p01_p07_emit_machine_readable_measurements() {
    const TX_ID: u64 = 9900;
    let diagnostic_timing = std::env::var_os("TXPLANE_T9_DIAGNOSTIC_TIMING").is_some();
    let repetitions = std::env::var("TXPLANE_T9_PERF_REPETITIONS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(3);
    let warmup = std::env::var("TXPLANE_T9_PERF_WARMUP")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1);
    assert!(repetitions > 0, "performance repetitions must be non-zero");

    let scenarios = [
        PerformanceScenario {
            case_id: "P01",
            variant: "no-callback",
            mode: TestMode::NoCallbackBaseline,
            config: PerformanceConfig::Base,
            allow: true,
        },
        PerformanceScenario {
            case_id: "P02",
            variant: "callback",
            mode: TestMode::Settled,
            config: PerformanceConfig::Base,
            allow: true,
        },
        PerformanceScenario {
            case_id: "P02",
            variant: "read",
            mode: TestMode::ReadPosition,
            config: PerformanceConfig::Base,
            allow: true,
        },
        PerformanceScenario {
            case_id: "P03",
            variant: "callback-deny",
            mode: TestMode::Settled,
            config: PerformanceConfig::DomainDenyAll,
            allow: false,
        },
        PerformanceScenario {
            case_id: "P03",
            variant: "read-deny",
            mode: TestMode::ReadPosition,
            config: PerformanceConfig::DomainDenyAll,
            allow: false,
        },
        PerformanceScenario {
            case_id: "P04",
            variant: "callback-deny",
            mode: TestMode::Settled,
            config: PerformanceConfig::CallbackEntryDeny,
            allow: false,
        },
        PerformanceScenario {
            case_id: "P04",
            variant: "read-allow",
            mode: TestMode::ReadPosition,
            config: PerformanceConfig::CallbackEntryDeny,
            allow: true,
        },
        PerformanceScenario {
            case_id: "P05",
            variant: "callback-allow",
            mode: TestMode::Settled,
            config: PerformanceConfig::ControlledCallback,
            allow: true,
        },
        PerformanceScenario {
            case_id: "P06",
            variant: "grant-effect-allow",
            mode: TestMode::Settled,
            config: PerformanceConfig::ControlledGrantEffect,
            allow: true,
        },
        PerformanceScenario {
            case_id: "P07",
            variant: "base",
            mode: TestMode::Settled,
            config: PerformanceConfig::Base,
            allow: true,
        },
        PerformanceScenario {
            case_id: "P07",
            variant: "domain-deny-all",
            mode: TestMode::Settled,
            config: PerformanceConfig::DomainDenyAll,
            allow: false,
        },
        PerformanceScenario {
            case_id: "P07",
            variant: "liquidation-controlled",
            mode: TestMode::Settled,
            config: PerformanceConfig::LiquidationControlled,
            allow: true,
        },
    ];

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let kernel_path = std::env::var_os("TXPLANE_RISCV32_KERNEL")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("../../kernel/kernel.elf"));
    let base_bpa_path = root.join(
        "../../contract-examples/txplane_t9_serial_callback/out/txplane_t9_serial_callback.bpa",
    );
    let kernel_sha256 = format!("{:x}", Sha256::digest(std::fs::read(&kernel_path).unwrap()));
    let cpus_allowed = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("Cpus_allowed_list:\t"))
                .map(str::to_owned)
        });
    let require_pinned = std::env::var_os("TXPLANE_T9_PERF_REQUIRE_PINNED").is_some();
    if require_pinned {
        let affinity = cpus_allowed
            .as_deref()
            .expect("formal measurement requires Linux Cpus_allowed_list");
        assert!(
            affinity.parse::<u32>().is_ok(),
            "formal measurement must be bound to exactly one CPU, got {affinity:?}"
        );
    }
    let cpu_model = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|info| {
            info.lines()
                .find_map(|line| line.strip_prefix("model name\t: "))
                .map(str::to_owned)
        });
    let mut samples = Vec::new();
    let shared_proofs = txplane_chain::vm::SharedImmutableRuntimeCache::default();
    let shared_admission = txplane_chain::chain::ledger::SharedSecurityAdmissionCache::default();

    for scenario in scenarios {
        let binding = performance_binding(scenario.config);
        let configured_bpa = match binding {
            Some((scope, entries, topology)) => build_configured_bpa(scope, entries, topology),
            None => std::fs::read(&base_bpa_path).unwrap(),
        };
        let bpa_sha256 = format!("{:x}", Sha256::digest(&configured_bpa));
        let input_sha256 = format!("{:x}", Sha256::digest((scenario.mode as u32).to_le_bytes()));
        let profile_sha256 = format!(
            "{:x}",
            Sha256::digest(format!("{:?}", scenario.config).as_bytes())
        );

        for iteration in 0..(warmup + repetitions) {
            // Setup/deployment is deliberately outside the timed interval. A
            // fresh runner preserves an identical object/version pre-state for
            // every sample and avoids cross-sample cache/state contamination.
            let setup_started = Instant::now();
            let (mut runner, ids, observer) = setup_with_runtime_suite(
                25,
                binding,
                TraceLevel::Lineage,
                "lending_market",
                false,
                stable_runtime(),
                false,
                Some(&shared_proofs),
                Some(&shared_admission),
                binding.map(|_| configured_bpa.as_slice()),
            );
            let setup_ns = setup_started.elapsed().as_nanos();
            let build_started = Instant::now();
            let mode = scenario.mode as u32;
            let mut tx = TransactionBuilder::new(TX_ID, ids["lending_market"])
                .caller(CALLER)
                .arguments(encode_prelink_call_arguments(
                    "lending_market",
                    "liquidate",
                    &mode.to_le_bytes(),
                ))
                .gas_payment(GAS, 1)
                .expected_gas_version(runner.gas_object(GAS).unwrap().version)
                .resource_limit(LIMIT);
            for (name, id) in &ids {
                if name != "lending_market" {
                    tx = tx.contract_dependency(*id);
                }
            }
            let encoded = tx.encode().unwrap();
            let build_ns = build_started.elapsed().as_nanos();
            let submit_started = Instant::now();
            runner.submit_transaction(&encoded).unwrap();
            let submit_ns = submit_started.elapsed().as_nanos();
            let started = Instant::now();
            let receipt = runner.run_next().unwrap();
            let elapsed_ns = started.elapsed().as_nanos();
            if std::env::var_os("TXPLANE_SECURITY_BINDING_DIAGNOSTIC").is_some() {
                let events = observer.vm_events();
                let security_elision = riscv32_vm::core::SECURITY_CFI_ELISION;
                eprintln!("T9_SECURITY_CFI_ELISION security={security_elision}");
                let selected: Vec<_> = events
                    .iter()
                    .filter(|event| event.kind == VmKindEvent::SecurityLoopSelected)
                    .collect();
                assert!(!selected.is_empty(), "missing evidence of the selected execution loop");
                let optimized_loops = selected
                    .iter()
                    .filter(|event| event.status == Some(1))
                    .count();
                eprintln!(
                    "T9_SECURITY_LOOP case={} variant={} optimized={optimized_loops} total={}",
                    scenario.case_id,
                    scenario.variant,
                    selected.len()
                );
                if security_elision && binding.is_some() {
                    assert!(optimized_loops > 0, "expected the bound loop for a nonempty security module");
                } else {
                    assert_eq!(optimized_loops, 0, "the module-free or reference path must not select the bound loop");
                }
                let kernel_bound = events
                    .iter()
                    .filter(|event| {
                        event.kind == VmKindEvent::KernelCfiPageBindingChecked
                            && event.status == Some(1)
                    })
                    .count();
                eprintln!(
                    "T9_KERNEL_CFI_BINDING case={} variant={} bound={kernel_bound}",
                    scenario.case_id, scenario.variant
                );
                if security_elision && binding.is_some() {
                    assert!(kernel_bound > 0, "the SECURITY configuration did not bind any kernel pages");
                }
                if !security_elision {
                    assert_eq!(kernel_bound, 0);
                }
                let module_bound = events
                    .iter()
                    .filter(|event| {
                        event.kind == VmKindEvent::ModuleCfiPageBindingChecked
                            && event.status == Some(1)
                    })
                    .count();
                eprintln!(
                    "T9_MODULE_CFI_BINDING case={} variant={} bound={module_bound}",
                    scenario.case_id, scenario.variant
                );
                // CallbackEntryDeny binds only entry 1, which ReadPosition does not call.
                let invokes_security = !matches!(
                    (scenario.config, scenario.mode),
                    (PerformanceConfig::Base, _)
                        | (PerformanceConfig::CallbackEntryDeny, TestMode::ReadPosition)
                );
                if security_elision && invokes_security {
                    assert!(module_bound > 0, "the active SECURITY path did not bind any module pages");
                } else {
                    assert_eq!(module_bound, 0, "a path without module calls must not bind module pages");
                }
            }
            // Emit diagnostics outside the original transaction timing interval, preserving report fields and
            // sample criteria.
            if diagnostic_timing {
                eprintln!(
                    "T9_SAMPLE_TIMING case={} variant={} iteration={iteration} warmup={} setup_ns={setup_ns} build_ns={build_ns} submit_ns={submit_ns} execute_ns={elapsed_ns}",
                    scenario.case_id,
                    scenario.variant,
                    iteration < warmup
                );
            }
            assert_eq!(
                receipt.status == ReceiptStatus::Committed,
                scenario.allow,
                "{} / {}: {receipt:?}",
                scenario.case_id,
                scenario.variant
            );
            let callback_published = observer.vm_events().iter().any(|event| {
                event.transaction_id == TX_ID
                    && event.kind == VmKindEvent::MemoryPublished
                    && event.owner_slot == Some(2)
            });
            if !scenario.allow {
                assert!(
                    !callback_published,
                    "{} / {} published denied callback",
                    scenario.case_id, scenario.variant
                );
            }
            if iteration < warmup {
                continue;
            }
            let digest = t9_semantic_digest(&runner, &receipt, &observer);
            samples.push(serde_json::json!({
                "case_id": scenario.case_id,
                "variant": scenario.variant,
                "outcome": if scenario.allow { "allow" } else { "deny" },
                "repetition": iteration - warmup,
                "elapsed_ns": elapsed_ns,
                "native_unit": format!("{:?}", receipt.resource_usage.native_unit),
                "native_instructions": receipt.resource_usage.native_instructions,
                "kcalls": receipt.resource_usage.kcalls,
                "hcalls": receipt.resource_usage.hcalls,
                "copied_bytes": receipt.resource_usage.copied_bytes,
                "cross_domain_calls": receipt.resource_usage.cross_domain_calls,
                "peak_memory_bytes": receipt.resource_usage.peak_memory_bytes,
                "semantic_sha256": t9_hex(&digest),
                "input_sha256": input_sha256,
                "profile_sha256": profile_sha256,
                "bpa_sha256": bpa_sha256,
            }));
        }
    }

    let (proof_hits, proof_entries) = shared_proofs.stats();
    eprintln!("T9_IMMUTABLE_PROOF_CACHE hits={proof_hits} entries={proof_entries}");
    assert!(
        proof_hits > 0,
        "formal samples did not reuse immutable proofs"
    );
    let (admission_hits, admission_entries) = shared_admission.stats();
    eprintln!("T9_SECURITY_ADMISSION_CACHE hits={admission_hits} entries={admission_entries}");
    assert!(
        admission_hits > 0,
        "security samples repeated static admission analysis"
    );

    let security_root =
        root.join("../../contract-examples/txplane_t9_serial_callback/security-modules/out");
    // Hash the artifact actually installed by setup_with_bindings. A Suite 4
    // report must never be used as performance evidence for Suite 6.
    let security_modules = [
        "callback_topology_guard.txar",
        "no_reentry.txar",
        if stable_runtime() {
            "grant_shape_guard.txar"
        } else {
            "grant_shape_guard.txar"
        },
        "effect_commitment_guard.txar",
    ]
    .into_iter()
    .map(|name| {
        let path = security_root.join(name);
        (
            name,
            format!("{:x}", Sha256::digest(std::fs::read(path).unwrap())),
        )
    })
    .collect::<BTreeMap<_, _>>();
    let report = serde_json::json!({
        "schema_version": 1,
        "abi_suite_id": txplane_abi::suite::stable_v1::SUITE_ID,
        "measurement_class": if require_pinned { "formal-candidate" } else { "diagnostic" },
        "warmup": warmup,
        "repetitions": repetitions,
        "hardware": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "cpu_model": cpu_model,
            "cpus_allowed_list": cpus_allowed,
            "single_cpu_pinned": require_pinned,
        },
        "artifacts": {
            "kernel_path": kernel_path,
            "kernel_sha256": kernel_sha256,
            "base_bpa_path": base_bpa_path,
            "security_modules_sha256": security_modules,
        },
        "samples": samples,
    });
    if let Some(output) = std::env::var_os("TXPLANE_T9_PERF_OUTPUT") {
        let output = PathBuf::from(output);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&output)
            .unwrap_or_else(|error| {
                panic!(
                    "create new performance report {} without overwrite: {error}",
                    output.display()
                )
            });
        let bytes = serde_json::to_vec_pretty(&report).unwrap();
        std::io::Write::write_all(&mut file, &bytes).unwrap();
        std::io::Write::write_all(&mut file, b"\n").unwrap();
        file.sync_all().unwrap();
        println!("T9_PERF_REPORT_PATH={}", output.display());
    }
    println!("T9_PERF_REPORT={report}");
}

// E05's raw producer consumes measurement-only observer snapshots. Its build
// recipe enables this feature explicitly; ordinary T9 acceptance stays separate.
#[cfg(feature = "workload-measurement")]
#[path = "support/e05_comp.rs"]
mod e05_comp;

/// Four retained parent objects, eight real calls carrying none of them.
/// The callee's own domain object remains admitted; its eight distinct source
/// frames must still be represented in provenance.
#[test]
fn t9_parent_write_log_capacity_survives_eight_plain_calls() {
    for level in [TraceLevel::Effect, TraceLevel::Lineage] {
        let (mut runner, ids, observer) = setup_with_lifecycle_observation(
            25,
            Some((
                t9_validation_contracts::Scope::Domain,
                &[],
                TopologyBinding::EpochCapacity,
            )),
            level,
            "lending_market",
            true,
        );
        let before = [59009, 59010, 59014].map(|id| runner.object(id).unwrap().clone());
        let receipt = submit_lending_mode(&mut runner, &ids, 9840, TestMode::EpochCapacity);
        eprintln!(
            "T9_EPOCH_CAPACITY trace={level:?} status={:?} calls={} failure={:?}",
            receipt.status, receipt.resource_usage.cross_domain_calls, receipt.failure
        );
        let entries = observer
            .vm_events()
            .into_iter()
            .filter(|event| {
                event.transaction_id == 9840
                    && event.kind == VmKindEvent::KernelCheckpoint
                    && event.call_id == Some(LifecycleSymbol::CommitStagedGrants as u32)
            })
            .count();
        eprintln!("T9_EPOCH_CAPACITY child_commit_attempts={entries}");
        let stages: Vec<_> = observer
            .effect_stages()
            .into_iter()
            .filter(|s| s.transaction_id == 9840)
            .collect();
        for stage in &stages {
            eprintln!("T9_EPOCH_CAPACITY objects={:?}", stage.object_materials);
        }
        assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:?}");
        assert_eq!(receipt.resource_usage.cross_domain_calls, 8);
        assert_eq!(
            entries, 8,
            "fixture must call the one-object domain directly"
        );
        assert_eq!(stages.len(), 1);
        assert_eq!(
            stages[0]
                .object_materials
                .iter()
                .map(|m| m.object_id)
                .collect::<Vec<_>>(),
            [0, 3]
        );
        assert_eq!(
            stages[0].object_materials[0]
                .write_epochs
                .iter()
                .map(|e| e.source_frame_id)
                .collect::<Vec<_>>(),
            [0]
        );
        assert_eq!(
            stages[0].object_materials[1]
                .write_epochs
                .iter()
                .map(|e| e.source_frame_id)
                .collect::<Vec<_>>(),
            (1..=8).collect::<Vec<_>>(),
            "all eight writers, including seven same-value stores, retain their own provenance"
        );
        assert_eq!(runner.object(59004).unwrap().data, 8u32.to_le_bytes());
        assert!(
            receipt
                .trace
                .iter()
                .any(|s| s == "txplane-suite4-result-v1;returned=08000000")
        );
        for object in before {
            assert_eq!(runner.object(object.id), Some(&object));
        }
        verify_call_enter_stream(&observer, 9840, true);
    }
}
