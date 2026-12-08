//! Real RV32 transitions, including stale raw-memory access under each MMU.
use super::opt010_l02::{ObservedFactory, Probe, assert_real_execution, assert_returned};
use super::*;
use txplane_chain::vm::TxPlaneRv32Observer;
const LIMIT: u64 = 500_000_000;

#[test]
fn lineage_old_loans_revoked_successor_usable_and_rejections_roll_back() {
    exercise(2);
}

#[test]
fn effect_old_loans_revoked_successor_usable_and_rejections_roll_back() {
    exercise(1);
}

fn exercise(trace_level: u32) {
    let bpa = std::fs::read(
        std::env::var("TXPLANE_GRANT_FAMILY_BPA").expect("run build-grant-family-fixture.py"),
    )
    .unwrap();
    let package = txplane_chain::bpa::read_verified_package(&bpa).unwrap();
    let ids = txplane_chain::bpa_artifact_ids(&package, 10).unwrap();
    let observer = TxPlaneRv32Observer::new();
    let probe = Probe::default();
    let factory = ObservedFactory {
        inner: TxPlaneRv32Factory::from_environment()
            .unwrap()
            .with_observer(observer.clone()),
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
        trace_level,
    )
    .unwrap();
    // Alias cases run both before and after mode 11 installs natural domain
    // authority: exercise the read-only fast commit and the general commit.
    // D03's CALL->RETURN roundtrip uses key 42 on input; run it before
    // mode 11 intentionally persists a different object in that named slot.
    for (i, mode) in [0u32, 1, 0, 2, 3, 4, 3, 5, 0, 7, 3, 8, 9, 0, 10,
        12, 13, 14, 20, 21, 22, 23, 24, 25, 26, 27, 11, 12, 13, 14].into_iter().enumerate() {
        let nonce = 5000 + i as u64;
        let before = runner.snapshot();
        let gas = runner.gas_object(90).unwrap().clone();
        let mut tx = TransactionBuilder::new(nonce, ids["family_owner"])
            .caller(42)
            .resource_limit(LIMIT)
            .gas_payment(90, 1)
            .expected_gas_version(gas.version)
            .arguments(txplane_chain::sdk::encode_dynamic_entry_arguments(
                "family_owner",
                "run",
                &mode.to_le_bytes(),
            ));
        for id in runner.contract_dependency_ids(ids["family_owner"]).unwrap() {
            tx = tx.contract_dependency(id);
        }
        runner.submit_transaction(&tx.encode().unwrap()).unwrap();
        let receipt = runner.run_next().unwrap();
        assert_real_execution(&probe, &receipt);
        if matches!(mode, 0 | 3 | 10 | 11 | 12 | 20 | 21 | 23 | 25 | 26) {
            assert_returned(&probe, &receipt, &1u32.to_le_bytes());
            assert_eq!(receipt.created_objects.len(), 1, "{receipt:#?}");
            let object = runner.object(receipt.created_objects[0]).unwrap();
            assert_eq!(object.owner, if mode == 25 {
                OwnerIdentity::Contract(ids["family_owner"])
            } else if mode == 11 {
                OwnerIdentity::Contract(ids["family_borrower"])
            } else {
                OwnerIdentity::Address([7; 32])
            });
            assert_eq!(
                object.data,
                if mode >= 20 {88u32} else if mode == 3 || mode == 11 { 77u32 } else { 55u32 }.to_le_bytes()
            );
            let snapshots = observer.grant_snapshots();
            let records = snapshots
                .iter()
                .find(|s| s.transaction_id == nonce)
                .unwrap()
                .records
                .as_ref()
                .unwrap();
            if mode < 20 || mode == 26 { assert!(
                records.iter().any(|r| r.status == 4),
                "old loan must be Revoked, not resurrected or silently consumed"
            ); }
            // Mode 11 leaves a different entry-bound object in the borrower
            // domain. Later transactions legitimately import its natural
            // authority: only the object transferred by this transaction may
            // lose its old loans, not every object in the snapshot.
            let transferred = records.iter().find(|r| r.status == 4)
                // This fixture creates one final object after imported state.
                // EFFECT intentionally strips consumed Grant parent actions.
                .or_else(|| records.iter().max_by_key(|r| r.object_id)).unwrap().object_id;
            assert!(records.iter().filter(|r| r.status == 4)
                .all(|r| r.object_id == transferred), "unrelated object was revoked");
            if mode == 11 || mode == 25 {
                assert_eq!(records.iter().filter(|r| r.object_id == transferred && r.status == 1).count(), 1,
                    "successor remains usable; no stale old loan");
            } else {
                assert!(
                    !records.iter().any(|r| r.object_id == transferred && matches!(r.status, 1 | 2)),
                    "no live authority after address handoff: {records:#?}"
                );
            }
        } else {
            assert_ne!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
            assert!(
                before.rollback_state_eq(&runner.snapshot()),
                "rejected transfer changed business state"
            );
            assert!(receipt.created_objects.is_empty() && receipt.changed_objects.is_empty());
            if matches!(mode, 7 | 22 | 24) {
                // Typed RETURN rejects before a terminal effect receipt exists.
                // Require its exact Kernel rejection, not any generic VM error.
                assert!(
                    receipt
                        .trace
                        .iter()
                        .any(|line| line.contains("event=return_ref_invalid")),
                    "{receipt:#?}"
                );
            } else {
                let failure = receipt.failure.as_ref().unwrap_or_else(|| {
                    panic!("executed rejection, not admission skip: {receipt:#?}")
                });
                // Raw read must be the MMU's access fault. The other cases are
                // rejected by Kernel authority/typed RETURN, never fixture panic.
                assert_ne!(failure.error_code, 0xF501, "{receipt:#?}");
                if mode == 1 || mode == 13 {
                    assert_eq!(failure.kind, txplane_chain::abi::FailureKind::UserTrap);
                }
                if mode == 8 || mode == 9 {
                    assert_eq!(failure.kind, txplane_chain::abi::FailureKind::UserTrap);
                    assert_eq!(failure.error_code, u32::MAX, "legacy CREATE must fail at Kernel boundary");
                }
            }
        }
        println!(
            "GRANT_FAMILY mode={mode} status={:?} instructions={} gas={}",
            receipt.status,
            receipt.resource_usage.native_instructions,
            receipt.resource_usage.gas_consumed
        );
    }
}
