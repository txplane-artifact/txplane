//! OPT-010 L02 through the real fixed-byte BPA and the production VM factory.
//!
//! The wrapper observes the VM→chain result and cleanup without changing either.
//! Receipt copied_bytes is Host transport work, not the private Kernel 1 MiB
//! inter-frame ledger; exact boundary success/failure is its external oracle.
use super::*;
use chain_vm_api::{HostBackend, PreparedExecutionMaterials, VmFactory, VmInstance};
use sha2::Digest;
use std::sync::{Arc, Mutex};
use txplane_chain::{ChainError, abi::ExecutionPackage, error::ErrorCode};

const LIMIT: u64 = 200_000_000;
const MAX_BYTES: usize = 16_384;

#[derive(Default)]
pub(super) struct Observations {
    pub(super) returned: BTreeMap<u64, Vec<u8>>,
    pub(super) root_projections: BTreeMap<u64, Vec<txplane_chain::abi::RootObjectProjection>>,
    pub(super) imported_objects: BTreeMap<u64, Vec<u64>>,
    pub(super) executions: BTreeMap<u64, usize>,
    pub(super) cleanups: BTreeMap<u64, usize>,
    pub(super) capacity: BTreeMap<u64, chain_vm_api::CapacityObservation>,
}

#[derive(Clone, Default)]
pub(super) struct Probe(pub(super) Arc<Mutex<Observations>>);

pub(super) struct ObservedFactory {
    pub(super) inner: TxPlaneRv32Factory,
    pub(super) probe: Probe,
}

impl ObservedFactory {
    fn observe(
        &self,
        package: &ExecutionPackage,
        inner: Box<dyn VmInstance>,
    ) -> Box<dyn VmInstance> {
        let transaction_id = package.transaction_id;
        self.probe.0.lock().unwrap().imported_objects.insert(
            transaction_id,
            package
                .object_imports
                .iter()
                .map(|import| import.ledger_object_id)
                .collect(),
        );
        Box::new(ObservedInstance {
            inner,
            transaction_id,
            probe: self.probe.clone(),
        })
    }
}

impl VmFactory for ObservedFactory {
    fn create(&mut self, package: &ExecutionPackage) -> Result<Box<dyn VmInstance>, ChainError> {
        let instance = self.inner.create(package)?;
        Ok(self.observe(package, instance))
    }

    fn create_preloaded(
        &mut self,
        package: &ExecutionPackage,
        materials: PreparedExecutionMaterials,
    ) -> Result<Box<dyn VmInstance>, ChainError> {
        let instance = self.inner.create_preloaded(package, materials)?;
        Ok(self.observe(package, instance))
    }

    fn prepare_candidate(
        &mut self,
        suite: u32,
        candidate: chain_vm_api::RuntimeCandidate,
    ) -> Result<(), ChainError> {
        self.inner.prepare_candidate(suite, candidate)
    }

    fn activate_candidate(
        &mut self,
        suite: u32,
        candidate: &chain_vm_api::RuntimeCandidate,
    ) -> Result<chain_vm_api::CandidateActivation, ChainError> {
        self.inner.activate_candidate(suite, candidate)
    }

    fn clear_cached_materials(&mut self) {
        self.inner.clear_cached_materials();
    }
    fn cancel_candidate(&mut self) {
        self.inner.cancel_candidate();
    }
}

struct ObservedInstance {
    inner: Box<dyn VmInstance>,
    transaction_id: u64,
    probe: Probe,
}

impl VmInstance for ObservedInstance {
    fn needs_encoded_package(&self) -> bool {
        self.inner.needs_encoded_package()
    }

    fn capacity_observation(&self) -> chain_vm_api::CapacityObservation {
        self.inner.capacity_observation()
    }

    fn execute(
        &mut self,
        encoded: &[u8],
        host: &mut dyn HostBackend,
    ) -> Result<Vec<u8>, ChainError> {
        *self
            .probe
            .0
            .lock()
            .unwrap()
            .executions
            .entry(self.transaction_id)
            .or_default() += 1;
        let result = self.inner.execute(encoded, host)?;
        self.probe
            .0
            .lock()
            .unwrap()
            .capacity
            .insert(self.transaction_id, self.inner.capacity_observation());
        let decoded = txplane_chain::abi::decode_execution_result(&result)?;
        self.probe
            .0
            .lock()
            .unwrap()
            .returned
            .insert(self.transaction_id, decoded.returned);
        self.probe
            .0
            .lock()
            .unwrap()
            .root_projections
            .insert(self.transaction_id, decoded.root_object_projections);
        Ok(result)
    }

    fn cleanup(&mut self) -> Result<(), ChainError> {
        self.inner.cleanup()?;
        *self
            .probe
            .0
            .lock()
            .unwrap()
            .cleanups
            .entry(self.transaction_id)
            .or_default() += 1;
        Ok(())
    }
}

fn setup() -> (
    TransactionRunner<ObservedFactory>,
    BTreeMap<String, u64>,
    Probe,
) {
    let bytes = package();
    let package = txplane_chain::bpa::read_verified_package(&bytes).unwrap();
    let ids = txplane_chain::bpa_artifact_ids(&package, 10).unwrap();
    let probe = Probe::default();
    let factory = ObservedFactory {
        inner: TxPlaneRv32Factory::from_environment().expect("selected real memory backend"),
        probe: probe.clone(),
    };
    (
        runner_with_factory(bytes, factory, LIMIT, 10_000_000_000).unwrap(),
        ids,
        probe,
    )
}

fn invoke(
    runner: &mut TransactionRunner<ObservedFactory>,
    ids: &BTreeMap<String, u64>,
    module: &str,
    function: &str,
    payload: &[u8],
    nonce: u64,
) -> TransactionReceipt {
    #[cfg(feature = "workload-measurement")]
    let work = txplane_abi::support::host_cost::Session::start();
    let mut tx = TransactionBuilder::new(nonce, ids[module])
        .caller(42)
        .arguments(txplane_chain::sdk::encode_dynamic_entry_arguments(
            module, function, payload,
        ))
        .resource_limit(LIMIT)
        .gas_payment(90, 1)
        .expected_gas_version(runner.gas_object(90).unwrap().version);
    if module == "bytes_caller" {
        tx = tx
            .contract_dependency(ids["bytes_echo"])
            .contract_dependency(ids["bytes_group"]);
    }
    runner.submit_transaction(&tx.encode().unwrap()).unwrap();
    let receipt = runner.run_next().unwrap();
    #[cfg(feature = "workload-measurement")]
    eprintln!(
        "L02_WORK {}",
        serde_json::json!({
            "nonce": nonce, "function": function, "payload": payload,
            "counters": work.finish(),
        })
    );
    eprintln!(
        "L02_RAW {}",
        serde_json::json!({
            "transaction_id": receipt.transaction_id,
            "module": module,
            "function": function,
            "payload_length": payload.len(),
            "payload_sha256": format!("{:x}", sha2::Sha256::digest(payload)),
            "scalar_input": (payload.len() == 4).then(|| u32::from_le_bytes(payload.try_into().unwrap())),
            "resource_limit": LIMIT,
            "status": format!("{:?}", receipt.status),
            "failure": receipt.failure.as_ref().map(|f| serde_json::json!({
                "kind": format!("{:?}", f.kind), "error_code": f.error_code,
                "message": String::from_utf8_lossy(&f.message),
            })),
            "native_instructions": receipt.resource_usage.native_instructions,
            "gas_consumed": receipt.resource_usage.gas_consumed,
            "cross_domain_calls": receipt.resource_usage.cross_domain_calls,
            "host_transport_copied_bytes": receipt.resource_usage.copied_bytes,
        })
    );
    receipt
}

pub(super) fn assert_real_execution(probe: &Probe, receipt: &TransactionReceipt) {
    let observed = probe.0.lock().unwrap();
    assert_eq!(
        observed.executions.get(&receipt.transaction_id),
        Some(&1),
        "one real VM attempt: {receipt:#?}"
    );
    assert_eq!(
        observed.cleanups.get(&receipt.transaction_id),
        Some(&1),
        "one successful VM cleanup: {receipt:#?}"
    );
}

pub(super) fn assert_returned(probe: &Probe, receipt: &TransactionReceipt, expected: &[u8]) {
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
    assert!(
        receipt.resource_usage.native_instructions > 0,
        "{receipt:#?}"
    );
    assert!(receipt.resource_usage.gas_consumed > 0, "{receipt:#?}");
    assert_real_execution(probe, receipt);
    assert_eq!(
        probe
            .0
            .lock()
            .unwrap()
            .returned
            .get(&receipt.transaction_id)
            .map(Vec::as_slice),
        Some(expected)
    );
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
        "failed transaction published staged events: {receipt:#?}"
    );
    assert!(
        receipt.created_objects.is_empty()
            && receipt.changed_objects.is_empty()
            && receipt.deleted_objects.is_empty()
    );
    assert_real_execution(probe, receipt);
}

#[test]
fn real_l02_root_value_boundaries_and_recovery() {
    let (mut runner, ids, probe) = setup();
    // Selector bytes stay outside the 16 KiB business value. Compare every
    // returned byte at the actual VM→chain boundary, including short→large→short.
    for (nonce, size) in [(1001, 256), (1002, MAX_BYTES), (1003, 256)] {
        let input: Vec<u8> = (0..size)
            .map(|i| (i as u8).wrapping_mul(17).wrapping_add(3))
            .collect();
        let function = if size == 256 { "echo" } else { "echo_max" };
        let receipt = invoke(&mut runner, &ids, "bytes_echo", function, &input, nonce);
        let expected: Vec<_> = input.iter().map(|b| b ^ 0xa5).collect();
        assert_returned(&probe, &receipt, &expected);
    }

    for (nonce, length) in [(1004, MAX_BYTES - 1), (1005, MAX_BYTES + 1)] {
        let receipt = invoke(
            &mut runner,
            &ids,
            "bytes_echo",
            "echo_max",
            &vec![0; length],
            nonce,
        );
        assert_eq!(
            receipt.status,
            ReceiptStatus::Rejected(ErrorCode::InvalidAbi),
            "{receipt:#?}"
        );
        assert_eq!(
            probe.0.lock().unwrap().executions.get(&nonce),
            None,
            "bad fixed values must fail before VM execution"
        );
    }
    let oversized = invoke(
        &mut runner,
        &ids,
        "bytes_echo",
        "return_boundary",
        &2u32.to_le_bytes(),
        1006,
    );
    assert_kernel_rejection(&probe, &oversized, "resource_return");
    let short = invoke(
        &mut runner,
        &ids,
        "bytes_echo",
        "return_boundary",
        &1u32.to_le_bytes(),
        1008,
    );
    assert!(
        matches!(short.status, ReceiptStatus::Rejected(_)),
        "{short:#?}"
    );
    assert_eq!(
        short.failure.as_ref().map(|failure| failure.kind),
        Some(txplane_chain::abi::FailureKind::SemanticError),
        "short fixed result must fail the root ABI check: {short:#?}"
    );
    assert!(short.event_materials.is_empty() && short.created_objects.is_empty());
    assert_real_execution(&probe, &short);
    let restored = invoke(&mut runner, &ids, "bytes_echo", "echo", &[0x3d; 256], 1007);
    assert_returned(&probe, &restored, &[0x3d ^ 0xa5; 256]);
}

#[test]
fn real_l02_child_copy_budget_and_root_return_charge() {
    let (mut runner, ids, probe) = setup();
    // Independent acceptance cases: the reduced configuration must encounter
    // the copy ledger before frame, payload, event or Gas limits.
    let (below, at, above) =
        match txplane_abi::suite::stable_v1::resource_budget::COPIED_BYTES_PER_TX {
            1_048_576 => (31u32, 32u32, 33u32),
            524_288 => (15u32, 16u32, 17u32),
            other => panic!("unvalidated ENG-003 copy budget: {other}"),
        };
    // Each round has one 16 KiB logical CALL and RETURN; neither internal pin
    // copies, root transaction input, nor unused return capacity is charged.
    for (nonce, rounds) in [(1101, below), (1102, at)] {
        let receipt = invoke(
            &mut runner,
            &ids,
            "bytes_caller",
            "copy_budget",
            &rounds.to_le_bytes(),
            nonce,
        );
        assert_returned(&probe, &receipt, &[]);
        assert_eq!(receipt.resource_usage.cross_domain_calls, rounds as u64);
        assert!(
            receipt
                .event_materials
                .iter()
                .any(|e| e.payload == b"copy-budget-complete")
        );
    }
    let over = invoke(
        &mut runner,
        &ids,
        "bytes_caller",
        "copy_budget",
        &above.to_le_bytes(),
        1103,
    );
    assert_kernel_rejection(&probe, &over, "resource_copied");

    let root = invoke(
        &mut runner,
        &ids,
        "bytes_caller",
        "copy_budget_return",
        &below.to_le_bytes(),
        1104,
    );
    assert_returned(&probe, &root, &vec![0x6b; MAX_BYTES]);
    let root_over = invoke(
        &mut runner,
        &ids,
        "bytes_caller",
        "copy_budget_return",
        &at.to_le_bytes(),
        1105,
    );
    assert_kernel_rejection(&probe, &root_over, "resource_copied");

    for (nonce, mode, reason) in [
        (1106, 101u32, "entry_abi_call_data"),
        (1107, 102, "entry_abi_ret_cap"),
        (1108, 103, "entry_abi_ret_layout"),
    ] {
        let receipt = invoke(
            &mut runner,
            &ids,
            "bytes_caller",
            "copy_budget",
            &mode.to_le_bytes(),
            nonce,
        );
        assert_kernel_rejection(&probe, &receipt, reason);
    }
    let restored = invoke(
        &mut runner,
        &ids,
        "bytes_caller",
        "copy_budget",
        &1u32.to_le_bytes(),
        1109,
    );
    assert_returned(&probe, &restored, &[]);
    assert_eq!(restored.resource_usage.cross_domain_calls, 1);

    let event_limit = match txplane_abi::suite::stable_v1::capacity_observation::EVENT_COUNT_LIMIT {
        64 => 64u32,
        4 => 4u32,
        other => panic!("unvalidated ENG-003 event count: {other}"),
    };
    for (nonce, count) in [(1110, event_limit - 1), (1111, event_limit)] {
        let receipt = invoke(
            &mut runner,
            &ids,
            "bytes_caller",
            "event_budget",
            &count.to_le_bytes(),
            nonce,
        );
        assert_returned(&probe, &receipt, &count.to_le_bytes());
        assert_eq!(receipt.event_materials.len(), count as usize);
        assert!(
            receipt
                .event_materials
                .iter()
                .enumerate()
                .all(|(i, event)| event.payload == [i as u8])
        );
    }
    let over = invoke(
        &mut runner,
        &ids,
        "bytes_caller",
        "event_budget",
        &(event_limit + 1).to_le_bytes(),
        1112,
    );
    assert!(
        matches!(over.status, ReceiptStatus::Rejected(_)),
        "{over:#?}"
    );
    // EVENT's existing EPERM path terminates as UserTrap before the Guest can
    // continue; it is neither a successful partial log nor an OOG outcome.
    assert_eq!(
        over.failure.as_ref().map(|f| f.kind),
        Some(txplane_chain::abi::FailureKind::UserTrap),
        "{over:#?}"
    );
    assert!(
        over.event_materials.is_empty()
            && over.changed_objects.is_empty()
            && over.created_objects.is_empty()
            && over.deleted_objects.is_empty(),
        "{over:#?}"
    );
    assert_real_execution(&probe, &over);
    let recovered = invoke(
        &mut runner,
        &ids,
        "bytes_caller",
        "event_budget",
        &1u32.to_le_bytes(),
        1113,
    );
    assert_returned(&probe, &recovered, &1u32.to_le_bytes());
    assert_eq!(recovered.event_materials.len(), 1);
}
