//! L03 fixed/dynamic value budgets through source-built Guest, Kernel and VM.
use super::opt010_l02::{ObservedFactory, Probe, assert_real_execution, assert_returned};
use super::*;
use sha2::Digest;
use txplane_chain::abi::AccessMode;
use txplane_chain::error::ErrorCode;

const LIMIT: u64 = 200_000_000;
const MAX_VALUE: usize = 16_384;

fn setup() -> (
    TransactionRunner<ObservedFactory>,
    BTreeMap<String, u64>,
    Probe,
) {
    let bytes = package();
    let package = txplane_chain::bpa::read_verified_package(&bytes).unwrap();
    let ids = txplane_chain::bpa_artifact_ids(&package, 10).unwrap();
    let module = package
        .modules
        .iter()
        .find(|module| module.name == "bytes_l03")
        .unwrap();
    for (index, parameters, returns) in [
        (0, vec!["fixed_bytes:16384"], vec!["fixed_bytes:16384"]),
        (1, vec!["bytes:16376"], vec!["bytes:16376"]),
        (2, vec!["bytes:16384"], vec!["bytes:16384"]),
        (4, vec!["fixed_bytes:16"], vec!["bytes:16"]),
    ] {
        let entry = module
            .contract_manifest
            .entries
            .iter()
            .find(|entry| entry.entry_id == index)
            .unwrap();
        assert_eq!(entry.parameters, parameters);
        assert_eq!(entry.returns, returns);
    }
    let probe = Probe::default();
    let factory = ObservedFactory {
        inner: TxPlaneRv32Factory::from_environment().expect("strict selected real backend"),
        probe: probe.clone(),
    };
    (
        runner_with_factory(bytes, factory, LIMIT, 10_000_000_000).unwrap(),
        ids,
        probe,
    )
}

fn dynamic(body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(body.len() + 8);
    bytes.extend_from_slice(&8u32.to_le_bytes());
    bytes.extend_from_slice(&(body.len() as u32).to_le_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn invoke(
    runner: &mut TransactionRunner<ObservedFactory>,
    ids: &BTreeMap<String, u64>,
    module: &str,
    function: &str,
    payload: &[u8],
    nonce: u64,
    object: bool,
) -> TransactionReceipt {
    let gas_before = runner.gas_object(90).unwrap().clone();
    let object_before = runner.object(100).unwrap().clone();
    let second_before = runner.object(101).cloned();
    let mixed_return = matches!(function, "mixed_return" | "mixed_roundtrip");
    let before = mixed_return.then(|| runner.snapshot());
    let mut tx = TransactionBuilder::new(nonce, ids[module])
        .caller(42)
        .arguments(txplane_chain::sdk::encode_dynamic_entry_arguments(
            module, function, payload,
        ))
        .resource_limit(LIMIT)
        .gas_payment(90, 1)
        .expected_gas_version(gas_before.version);
    if module == "bytes_l03_caller" {
        tx = tx.contract_dependency(ids["bytes_l03"]);
    }
    if object {
        tx = tx.object(100, 0, AccessMode::Read);
        if mixed_return {
            tx = tx.object(101, 0, AccessMode::Read);
        }
    }
    runner.submit_transaction(&tx.encode().unwrap()).unwrap();
    let receipt = runner.run_next().unwrap();
    let gas_after = runner.gas_object(90).unwrap();
    if let Some(fee) = &receipt.fee_settlement {
        assert_eq!(fee.gas_object_id, 90);
        assert_eq!(fee.gas_used, receipt.resource_usage.gas_consumed);
        assert_eq!(fee.fee_amount, fee.gas_used);
        assert_eq!(gas_after.balance, gas_before.balance - fee.fee_amount);
        assert_eq!(gas_after.version, gas_before.version + 1);
    } else {
        assert_eq!(
            gas_after, &gas_before,
            "no fee must not mutate the gas object"
        );
    }
    assert_eq!(
        runner.object(100).unwrap(),
        &object_before,
        "read-only object unchanged"
    );
    assert_eq!(
        runner.object(101),
        second_before.as_ref(),
        "second read-only object unchanged"
    );
    if let Some(before) = before {
        assert!(
            before.rollback_state_eq(&runner.snapshot()),
            "mixed return altered business state"
        );
        let mode = u32::from_le_bytes(payload[..4].try_into().unwrap());
        if module == "bytes_l03_caller" && matches!(mode, 1 | 2) {
            // A KernelFault returns Err rather than a measured ExecutionResult.
            // Match this established failure path exactly; semantic aborts below
            // must still settle their nonzero measured gas.
            assert_eq!(
                receipt.status,
                ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed)
            );
            assert!(receipt.fee_settlement.is_none());
            assert_eq!(receipt.resource_usage.native_instructions, 0);
            assert_eq!(receipt.resource_usage.gas_consumed, 0);
            assert_eq!(gas_after, &gas_before);
        } else {
            assert!(
                receipt.fee_settlement.is_some(),
                "measured mixed result must settle gas"
            );
            assert!(receipt.resource_usage.gas_consumed > 0);
        }
        assert!(receipt.resource_usage.gas_consumed <= LIMIT);
    }
    assert!(
        receipt.created_objects.is_empty()
            && receipt.changed_objects.is_empty()
            && receipt.deleted_objects.is_empty()
    );
    eprintln!(
        "L03_RAW {}",
        serde_json::json!({
            "transaction_id": receipt.transaction_id, "module": module, "function": function,
            "payload_length": payload.len(), "payload_sha256": format!("{:x}", sha2::Sha256::digest(payload)),
            "status": format!("{:?}", receipt.status), "resource_limit": LIMIT,
            "native_instructions": receipt.resource_usage.native_instructions,
            "gas_consumed": receipt.resource_usage.gas_consumed,
            "cross_domain_calls": receipt.resource_usage.cross_domain_calls,
            "host_transport_copied_bytes": receipt.resource_usage.copied_bytes,
            "gas_version_before": gas_before.version, "gas_version_after": gas_after.version,
            "gas_balance_before": gas_before.balance, "gas_balance_after": gas_after.balance,
        })
    );
    receipt
}

fn assert_preflight_rejection(probe: &Probe, receipt: &TransactionReceipt) {
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::InvalidAbi),
        "{receipt:#?}"
    );
    assert!(
        !probe
            .0
            .lock()
            .unwrap()
            .executions
            .contains_key(&receipt.transaction_id),
        "invalid root values reached VM"
    );
    assert!(receipt.event_materials.is_empty() && receipt.fee_settlement.is_none());
}

fn assert_kernel_rejection(probe: &Probe, receipt: &TransactionReceipt, reason: &str) {
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed),
        "{receipt:#?}"
    );
    assert!(
        receipt
            .trace
            .iter()
            .any(|line| line.contains("KernelFault") && line.contains(reason)),
        "wrong rejection stage: {receipt:#?}"
    );
    assert!(
        receipt.event_materials.is_empty(),
        "failed child published its staged event"
    );
    assert_real_execution(probe, receipt);
}

#[test]
fn real_l03_root_fixed_dynamic_boundaries_and_recovery() {
    let (mut runner, ids, probe) = setup();
    let pattern: Vec<_> = (0..MAX_VALUE)
        .map(|i| (i as u8).wrapping_mul(17).wrapping_add(3))
        .collect();
    let mut nonce = 1200;
    for (function, payload) in [
        ("dynamic", dynamic(&[])),
        ("fixed", pattern.clone()),
        ("dynamic", dynamic(&pattern[..MAX_VALUE - 8])),
        ("dynamic_wide", dynamic(&pattern[..MAX_VALUE - 8])),
        ("dynamic", dynamic(&pattern[..1])),
    ] {
        nonce += 1;
        let receipt = invoke(
            &mut runner,
            &ids,
            "bytes_l03",
            function,
            &payload,
            nonce,
            false,
        );
        assert_returned(&probe, &receipt, &payload);
    }
    let mut bad_offset = dynamic(&pattern[..MAX_VALUE - 8]);
    bad_offset[..4].copy_from_slice(&4u32.to_le_bytes());
    let mut bad_length = dynamic(&pattern[..MAX_VALUE - 8]);
    bad_length[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    for (function, payload) in [
        ("fixed", vec![0; MAX_VALUE - 1]),
        ("fixed", vec![0; MAX_VALUE + 1]),
        ("dynamic_wide", dynamic(&vec![0; MAX_VALUE - 7])),
        ("dynamic", bad_offset),
        ("dynamic", bad_length),
        // The input is fixed16, even though this entry returns dynamic16.
        ("direction", dynamic(&pattern[..16])),
    ] {
        nonce += 1;
        let receipt = invoke(
            &mut runner,
            &ids,
            "bytes_l03",
            function,
            &payload,
            nonce,
            false,
        );
        assert_preflight_rejection(&probe, &receipt);
    }
    for mode in [1u32, 2, 3, 4] {
        nonce += 1;
        let receipt = invoke(
            &mut runner,
            &ids,
            "bytes_l03",
            "malformed_return",
            &mode.to_le_bytes(),
            nonce,
            false,
        );
        assert_real_execution(&probe, &receipt);
        assert!(
            matches!(receipt.status, ReceiptStatus::Rejected(_)),
            "{receipt:#?}"
        );
        assert!(receipt.event_materials.is_empty());
        if mode == 3 {
            assert_kernel_rejection(&probe, &receipt, "resource_return");
        } else {
            assert_eq!(
                receipt.failure.as_ref().map(|failure| failure.kind),
                Some(txplane_chain::abi::FailureKind::SemanticError),
                "root dynamic return ABI must reject: {receipt:#?}"
            );
        }
    }
    nonce += 1;
    let receipt = invoke(
        &mut runner,
        &ids,
        "bytes_l03",
        "direction",
        &pattern[..16],
        nonce,
        false,
    );
    assert_returned(&probe, &receipt, &dynamic(&pattern[..16]));
}

#[test]
fn real_l03_child_fixed_dynamic_validation_and_recovery() {
    let (mut runner, ids, probe) = setup();
    for (nonce, mode) in [(1301, 0u32), (1302, 1), (1303, 2), (1304, 3)] {
        let receipt = invoke(
            &mut runner,
            &ids,
            "bytes_l03_caller",
            "run",
            &mode.to_le_bytes(),
            nonce,
            false,
        );
        assert_returned(&probe, &receipt, &mode.to_le_bytes());
        assert_eq!(receipt.resource_usage.cross_domain_calls, 2);
        assert!(
            receipt
                .event_materials
                .iter()
                .any(|event| event.payload == b"l03-child-complete")
        );
    }
    for (nonce, mode, reason) in [
        (1311, 101u32, "entry_abi_call_data"),
        (1312, 102, "entry_abi_param_layout"),
        (1313, 103, "entry_abi_param_layout"),
        (1314, 104, "entry_abi_ret_cap"),
        (1315, 105, "entry_abi_param_layout"),
        (1316, 106, "return_capacity"),
        (1321, 111, "return_ref_invalid"),
        (1322, 112, "return_ref_invalid"),
        (1323, 113, "entry_abi_ret_layout"),
        (1324, 114, "return_ref_invalid"),
    ] {
        let receipt = invoke(
            &mut runner,
            &ids,
            "bytes_l03_caller",
            "run",
            &mode.to_le_bytes(),
            nonce,
            false,
        );
        assert_kernel_rejection(&probe, &receipt, reason);
        let recovery = invoke(
            &mut runner,
            &ids,
            "bytes_l03_caller",
            "run",
            &1u32.to_le_bytes(),
            nonce + 100,
            false,
        );
        assert_returned(&probe, &recovery, &1u32.to_le_bytes());
        assert_eq!(recovery.resource_usage.cross_domain_calls, 2);
    }
}

#[test]
fn real_l03_mixed_bytes_object_value_path_projection() {
    let (mut runner, ids, probe) = setup();
    runner
        .put_genesis_object(LedgerObject {
            id: 101,
            version: 0,
            owner: OwnerIdentity::Account(42),
            object_type_id: runner.object(100).unwrap().object_type_id,
            data: b"borrowed child".to_vec(),
        })
        .unwrap();
    for (nonce, body) in [(1501, vec![]), (1502, vec![0x31; 32]), (1503, vec![0xa5])] {
        let mut value = 7u32.to_le_bytes().to_vec();
        value.extend_from_slice(&12u32.to_le_bytes());
        value.extend_from_slice(&(body.len() as u32).to_le_bytes());
        value.extend_from_slice(&body);
        let receipt = invoke(&mut runner, &ids, "bytes_l03", "mixed", &value, nonce, true);
        let expected = body.iter().fold(7u32, |sum, byte| sum + *byte as u32);
        assert_returned(&probe, &receipt, &expected.to_le_bytes());
        assert_eq!(receipt.resource_usage.cross_domain_calls, 0);
    }
    let mut nonce = 1600;
    for (module, function, child) in [
        ("bytes_l03", "mixed_return", false),
        ("bytes_l03_caller", "mixed_roundtrip", true),
    ] {
        for body in [vec![], vec![0xa5], vec![0x31; 32]] {
            nonce += 1;
            let receipt = invoke(
                &mut runner,
                &ids,
                module,
                function,
                &mixed_payload(0, &body),
                nonce,
                true,
            );
            assert_mixed_return(&probe, &receipt, &body, child);
        }
        for mode in 1..=if child { 3 } else { 2 } {
            nonce += 1;
            let body = [0x5a; 7];
            let receipt = invoke(
                &mut runner,
                &ids,
                module,
                function,
                &mixed_payload(mode, &body),
                nonce,
                true,
            );
            assert_mixed_rejection(&probe, &receipt, child, mode);
            nonce += 1;
            let recovery = invoke(
                &mut runner,
                &ids,
                module,
                function,
                &mixed_payload(0, &body),
                nonce,
                true,
            );
            assert_mixed_return(&probe, &recovery, &body, child);
        }
    }
}

fn mixed_payload(mode: u32, body: &[u8]) -> Vec<u8> {
    let mut value = mode.to_le_bytes().to_vec();
    value.extend_from_slice(&12u32.to_le_bytes());
    value.extend_from_slice(&(body.len() as u32).to_le_bytes());
    value.extend_from_slice(body);
    value
}

fn assert_mixed_return(probe: &Probe, receipt: &TransactionReceipt, body: &[u8], child: bool) {
    use txplane_abi::suite::stable_v1::entry_abi::ObjectValueSlotV1;
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
    assert_real_execution(probe, receipt);
    assert!(
        receipt.resource_usage.native_instructions > 0 && receipt.resource_usage.gas_consumed > 0
    );
    assert_eq!(receipt.resource_usage.cross_domain_calls, u64::from(child));
    assert_eq!(receipt.event_materials.len(), 1);
    assert_eq!(
        receipt.event_materials[0].payload,
        b"l03-mixed-return-started"
    );
    let observations = probe.0.lock().unwrap();
    let returned = &observations.returned[&receipt.transaction_id];
    assert_eq!(returned.len(), 60 + body.len());
    assert_eq!(&returned[..4], &0u32.to_le_bytes());
    assert_eq!(&returned[28..32], &60u32.to_le_bytes());
    assert_eq!(&returned[32..36], &(body.len() as u32).to_le_bytes());
    assert_eq!(&returned[60..], body);
    let refs: Vec<_> = [4usize, 36]
        .into_iter()
        .map(|start| {
            let value =
                ObjectValueSlotV1::from_le_bytes(returned[start..start + 24].try_into().unwrap());
            assert!(value.return_ref_is_well_formed());
            value.word0
        })
        .collect();
    assert_ne!(refs[0], refs[1]);
    let projections = &observations.root_projections[&receipt.transaction_id];
    assert_eq!(projections.len(), 2);
    let imports = &observations.imported_objects[&receipt.transaction_id];
    for (projection, (path, ledger_id)) in projections.iter().zip([(1, 100), (3, 101)]) {
        assert_eq!(projection.value_path_id, path);
        assert_eq!(imports[projection.object_id as usize], ledger_id);
        assert_eq!((projection.range_offset, projection.range_length), (0, 0));
    }
    eprintln!(
        "L03_MIXED_RETURN_RAW {}",
        serde_json::json!({
            "transaction_id": receipt.transaction_id, "child": child,
            "body_length": body.len(), "returned_sha256": format!("{:x}", sha2::Sha256::digest(returned)),
            "grant_ids": refs, "projections": projections.iter().map(|p| serde_json::json!({
                "value_path_id":p.value_path_id,"object_id":p.object_id,
                "ledger_object_id":imports[p.object_id as usize],"range_offset":p.range_offset,"range_length":p.range_length
            })).collect::<Vec<_>>()
        })
    );
}

fn assert_mixed_rejection(probe: &Probe, receipt: &TransactionReceipt, child: bool, mode: u32) {
    if child && mode != 3 {
        assert_kernel_rejection(probe, receipt, "return_ref_invalid");
        let observations = probe.0.lock().unwrap();
        assert!(!observations.returned.contains_key(&receipt.transaction_id));
        assert!(
            !observations
                .root_projections
                .contains_key(&receipt.transaction_id)
        );
    } else {
        assert_eq!(
            receipt.status,
            ReceiptStatus::Rejected(ErrorCode::InvalidEffect),
            "{receipt:#?}"
        );
        let failure = receipt.failure.as_ref().unwrap();
        assert_eq!(failure.kind, txplane_chain::abi::FailureKind::SemanticError);
        assert_eq!(failure.error_code, 0);
        assert_eq!(failure.source_frame_id, 0);
        // stage_root_success uses an explicitly unknown contract for invalid result material.
        assert_eq!(failure.source_contract_handle, u32::MAX);
        assert!(failure.message.is_empty());
        assert!(
            receipt.resource_usage.native_instructions > 0
                && receipt.resource_usage.gas_consumed > 0
        );
        assert_eq!(receipt.resource_usage.cross_domain_calls, u64::from(child));
        assert_real_execution(probe, receipt);
        let observations = probe.0.lock().unwrap();
        assert!(observations.returned[&receipt.transaction_id].is_empty());
        assert!(observations.root_projections[&receipt.transaction_id].is_empty());
    }
    assert!(receipt.event_materials.is_empty() && receipt.events.is_empty());
    eprintln!(
        "L03_MIXED_REJECTION_RAW {}",
        serde_json::json!({
            "transaction_id": receipt.transaction_id, "child": child, "mode": mode,
            "status": format!("{:?}", receipt.status), "failure": format!("{:?}", receipt.failure),
            "fee_settlement": format!("{:?}", receipt.fee_settlement),
            "fault_trace": receipt.trace.iter().filter(|line| line.contains("KernelFault")).collect::<Vec<_>>()
        })
    );
}
