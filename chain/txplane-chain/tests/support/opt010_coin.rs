//! Real mixed ordinary/Coin cumulative creation and rollback boundaries.
use super::opt010_l02::{ObservedFactory, Probe, assert_real_execution, assert_returned};
use super::opt010_objects::unchanged_on_failure;
use super::*;
use sha2::{Digest, Sha256};
use txplane_abi::suite::stable_v1::coin::{
    CURRENCY_REGISTRY_TYPE, METADATA_TYPE, TREASURY_TYPE, TX_COIN_TYPE,
};
const LIMIT: u64 = 500_000_000;
fn setup() -> (
    TransactionRunner<ObservedFactory>,
    BTreeMap<String, u64>,
    Probe,
) {
    let path = PathBuf::from(
        std::env::var_os("TXPLANE_OPT010_COIN_FIXTURE").expect("prepare opt010_objects.py --coin"),
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(manifest["coin"], true);
    assert_eq!(manifest["policies"], false);
    let bytes = std::fs::read(path.parent().unwrap().join("objects-4.bpa")).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&bytes)),
        manifest["files"]["objects-4.bpa"]
    );
    let kernel = std::fs::read(std::env::var_os("TXPLANE_RISCV32_KERNEL").unwrap()).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(kernel)),
        manifest["kernel"]["sha256"]
    );
    let ids = txplane_chain::bpa_artifact_ids(
        &txplane_chain::bpa::read_verified_package(&bytes).unwrap(),
        10,
    )
    .unwrap();
    let mut types = manifest["type_ids"].as_array().unwrap()[..4]
        .iter()
        .map(|v| v.as_u64().unwrap() as u32)
        .collect::<Vec<_>>();
    types.extend([
        TX_COIN_TYPE,
        TREASURY_TYPE,
        METADATA_TYPE,
        CURRENCY_REGISTRY_TYPE,
    ]);
    types.sort_unstable();
    let rules = types
        .into_iter()
        .map(|object_type_id| ObjectTypeRuntimeEntryV1 {
            object_type_id,
            object_layout_ref: 1,
            owner_access_rights: 3,
            transfer_flags: 0,
            delete_policy: OBJECT_DELETE_OWNER,
            effect_projection: 0,
            max_logical_length: 4096,
            capacity_length: 4096,
        })
        .collect::<Vec<_>>();
    let probe = Probe::default();
    let factory = ObservedFactory {
        inner: TxPlaneRv32Factory::from_environment().unwrap(),
        probe: probe.clone(),
    };
    (
        runner_with_factory_and_types(bytes, factory, LIMIT, 100_000_000_000, &rules, true)
            .unwrap(),
        ids,
        probe,
    )
}
fn invoke(
    r: &mut TransactionRunner<ObservedFactory>,
    ids: &BTreeMap<String, u64>,
    p: &Probe,
    pairs: u32,
    mode: u32,
    nonce: u64,
) -> TransactionReceipt {
    let gas = r.gas_object(90).unwrap().clone();
    let mut tx = TransactionBuilder::new(nonce, ids["objects_root"])
        .caller(0)
        .resource_limit(LIMIT)
        .gas_payment(90, 1)
        .expected_gas_version(gas.version)
        .arguments(txplane_chain::sdk::encode_dynamic_entry_arguments(
            "objects_root",
            "mixed_coin",
            &[pairs.to_le_bytes(), mode.to_le_bytes()].concat(),
        ));
    for id in r.contract_dependency_ids(ids["objects_root"]).unwrap() {
        tx = tx.contract_dependency(id);
    }
    r.submit_transaction(&tx.encode().unwrap()).unwrap();
    let receipt = r.run_next().unwrap();
    assert_real_execution(p, &receipt);
    let fee = receipt
        .fee_settlement
        .as_ref()
        .expect("executed transaction must settle Gas");
    assert_eq!(fee.gas_used, receipt.resource_usage.gas_consumed);
    assert_eq!(fee.fee_amount, fee.gas_used);
    assert_eq!(
        r.gas_object(90).unwrap().balance,
        gas.balance - fee.fee_amount
    );
    assert_eq!(r.gas_object(90).unwrap().version, gas.version + 1);
    println!(
        "OPT010_COIN_RESULT nonce={nonce} pairs={pairs} mode={mode} status={:?} failure={:?} capacity={:?}",
        receipt.status,
        receipt.failure,
        p.0.lock().unwrap().capacity.get(&nonce)
    );
    receipt
}
#[test]
fn mixed_coin_64_65_deleted_identities_cross_domain_and_failure_recovery() {
    for mode in [0, 1, 2, 3] {
        let (mut r, ids, p) = setup();
        let before = r.snapshot();
        let receipt = invoke(&mut r, &ids, &p, 30, mode, 5000);
        let result = if mode != 0 {
            unchanged_on_failure(&r, &receipt, &before);
            use txplane_chain::abi::FailureKind;
            let failure = receipt.failure.as_ref().expect("terminal failure material");
            let expected = match mode {
                1 => (
                    FailureKind::UserTrap,
                    txplane_abi::suite::stable_v1::status::STATUS_EPERM as u32,
                ),
                2 => (
                    FailureKind::SemanticError,
                    txplane_abi::suite::stable_v1::coin::COIN_ERROR_CAPACITY,
                ),
                3 => (FailureKind::UserPanic, 0xC301),
                _ => unreachable!(),
            };
            assert_eq!((failure.kind, failure.error_code), expected);
            assert_eq!(p.0.lock().unwrap().capacity[&5000].frames, Some(32));
            let recovery = invoke(&mut r, &ids, &p, 1, 0, 5001);
            assert_returned(&p, &recovery, &6u32.to_le_bytes());
            recovery
        } else {
            assert_returned(&p, &receipt, &64u32.to_le_bytes());
            receipt
        };
        // All transient ordinary objects and split children are deleted; only
        // registry, metadata, treasury and the 100-unit Coin can survive.
        assert_eq!(result.created_objects.len(), 4);
        let mut kinds = result
            .created_objects
            .iter()
            .map(|id| {
                let obj = r.object(*id).unwrap();
                if [TX_COIN_TYPE, TREASURY_TYPE].contains(&obj.object_type_id) {
                    assert_eq!(
                        u64::from_le_bytes(obj.data[32..40].try_into().unwrap()),
                        100
                    );
                }
                if obj.object_type_id == TX_COIN_TYPE {
                    assert_eq!(obj.owner, OwnerIdentity::Address([0; 32]));
                } else if obj.object_type_id == TREASURY_TYPE {
                    assert_eq!(obj.owner, OwnerIdentity::Contract(ids["objects_root"]));
                }
                obj.object_type_id
            })
            .collect::<Vec<_>>();
        kinds.sort_unstable();
        assert_eq!(
            kinds,
            vec![
                TX_COIN_TYPE,
                TREASURY_TYPE,
                METADATA_TYPE,
                CURRENCY_REGISTRY_TYPE
            ]
        );
    }
}
