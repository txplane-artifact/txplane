//! D01: production Kernel/guest/MemoryView under each independently built MMU.
use super::opt010_l02::{ObservedFactory, Probe, assert_real_execution, assert_returned};
use super::*;
const LIMIT: u64 = 500_000_000;

#[test]
fn type_authority_forwarding_faults_create_and_ownership_returns() {
    exercise(false);
}

#[test]
fn type_authority_same_local_number_does_not_qualify_the_relay() {
    exercise(true);
}

fn exercise(qualified: bool) {
    let variable = if qualified {
        "TXPLANE_TYPE_AUTHORITY_WRITER_BPA"
    } else {
        "TXPLANE_TYPE_AUTHORITY_BPA"
    };
    let bpa =
        std::fs::read(std::env::var(variable).expect("run regression-type-authority.sh")).unwrap();
    let package = txplane_chain::bpa::read_verified_package(&bpa).unwrap();
    if qualified {
        let other = std::fs::read(std::env::var("TXPLANE_TYPE_AUTHORITY_BPA").unwrap()).unwrap();
        let other = txplane_chain::bpa::read_verified_package(&other).unwrap();
        assert_eq!(package.modules.len(), other.modules.len());
        for (a, b) in package.modules.iter().zip(&other.modules) {
            assert_eq!(a.name, b.name);
            assert_eq!(
                a.elf, b.elf,
                "configuration arm changed executable guest code: {}",
                a.name
            );
        }
    }
    let ids = txplane_chain::bpa_artifact_ids(&package, 10).unwrap();
    let probe = Probe::default();
    let factory = ObservedFactory {
        inner: TxPlaneRv32Factory::from_environment().unwrap(),
        probe: probe.clone(),
    };
    let rule = ObjectTypeRuntimeEntryV1 {
        object_type_id: 7,
        object_layout_ref: 1,
        owner_access_rights: 3,
        transfer_flags: 0,
        delete_policy: OBJECT_DELETE_OWNER,
        effect_projection: 0,
        max_logical_length: 4096,
        capacity_length: 4096,
    };
    let mut runner = runner_with_factory_and_types_and_trace(
        bpa,
        factory,
        LIMIT,
        100_000_000_000,
        &[rule],
        true,
        2,
    )
    .unwrap();
    for (i, mode) in [0u32, 1, 2, 3, 4, 5, 6, 0].into_iter().enumerate() {
        let nonce = 7000 + i as u64;
        let before = runner.snapshot();
        let gas = runner.gas_object(90).unwrap().clone();
        let mut tx = TransactionBuilder::new(nonce, ids["type_owner"])
            .caller(42)
            .resource_limit(LIMIT)
            .gas_payment(90, 1)
            .expected_gas_version(gas.version)
            .arguments(txplane_chain::sdk::encode_dynamic_entry_arguments(
                "type_owner",
                "run",
                &mode.to_le_bytes(),
            ));
        for id in runner.contract_dependency_ids(ids["type_owner"]).unwrap() {
            tx = tx.contract_dependency(id);
        }
        runner.submit_transaction(&tx.encode().unwrap()).unwrap();
        let receipt = runner.run_next().unwrap();
        assert_real_execution(&probe, &receipt);
        if matches!(mode, 0 | 5 | 6) || (qualified && mode == 4) {
            assert_returned(
                &probe,
                &receipt,
                &1u32.to_le_bytes(),
            );
            assert_eq!(
                receipt.created_objects.len(),
                if mode == 4 { 2 } else { 1 },
                "mode={mode}: {receipt:#?}"
            );
            let object = runner.object(receipt.created_objects[0]).unwrap();
            assert_eq!(
                object.data,
                (match mode {
                    4 => 55u32,
                    5 | 6 => 99,
                    _ => 88,
                })
                .to_le_bytes()
            );
        } else {
            assert_ne!(
                receipt.status,
                ReceiptStatus::Committed,
                "mode={mode}: {receipt:#?}"
            );
            assert!(
                before.rollback_state_eq(&runner.snapshot()),
                "mode={mode}: rollback"
            );
            assert!(receipt.created_objects.is_empty() && receipt.changed_objects.is_empty());
            let failure = receipt
                .failure
                .as_ref()
                .unwrap_or_else(|| panic!("not an executed failure, mode={mode}: {receipt:#?}"));
            assert_ne!(
                failure.error_code, 0xD001,
                "fixture assertion instead of the intended rejection: {receipt:#?}"
            );
            if matches!(mode, 1 | 3) {
                assert_eq!(
                    failure.kind,
                    txplane_chain::abi::FailureKind::UserTrap,
                    "must be the real USER store fault, not an SDK assertion: {receipt:#?}"
                );
            }
        }
        println!(
            "D01 qualified={qualified} mode={mode} status={:?}",
            receipt.status
        );
    }
}
