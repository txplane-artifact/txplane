//! Observe normal settlement from the two E02 ingress layouts on independent ledgers.
use serde_json::{Value, json};
use std::{collections::BTreeSet, env, fs, io::Write, path::Path};
use txplane_chain::{
    RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{
        AccessMode, ArgumentLayout, ArtifactFormat, EntryAbi, FeeTerms, LedgerObject,
        ObjectTransferPolicy, ObjectType, OwnerIdentity, OwnerKind, ReceiptStatus, TraceLevel,
    },
    bpa, bpa_artifact_ids,
    chain::ledger::GasObject,
    sdk::{TransactionBuilder, encode_dynamic_entry_arguments},
    vm::{TxPlaneRv32Observer, TxPlaneTestController},
};
use txplane_experiment_driver::{
    LIMIT, Result, TYPE, install_profile_with_trace, native_state, observed, receipt, sha, watch,
};

fn observe(kernel: &[u8], symbols: &str, guest: &[u8]) -> Result<Value> {
    let observer = TxPlaneRv32Observer::new();
    let controller = TxPlaneTestController::new();
    controller.enable_functional_evidence();
    let watches = watch(kernel, symbols, &controller)?;
    let factory = TxPlaneRv32Factory::default()
        .with_control_reference_loop()?
        .with_full_workload_observations()
        .with_observer(observer.clone())
        .with_test_controller(controller.clone());
    let mut runner = TransactionRunner::new(
        factory,
        RunnerConfig {
            max_resource_limit: LIMIT,
            block_height: 11,
            epoch: 22,
            timestamp: 33,
        },
    )?;
    runner.install_foundation_test_support(observer.clone(), controller);
    runner.register_object_type(ObjectType {
        id: TYPE,
        layout_ref: 1,
        max_logical_length: 8192,
        transfer_policy: ObjectTransferPolicy {
            transferable: true,
            allowed_recipient_kinds: vec![
                OwnerKind::Account,
                OwnerKind::Contract,
                OwnerKind::Address,
            ],
            ..Default::default()
        },
    })?;
    runner.register_fee_terms(FeeTerms {
        id: 1,
        gas_price: 1,
        fee_asset: 1,
    })?;
    runner.put_gas_object(GasObject {
        id: 90,
        version: 0,
        owner: 42,
        balance: 1_000_000_000,
        object_type_id: TYPE,
    })?;
    install_profile_with_trace(&mut runner, kernel, &[], TraceLevel::Lineage)?;
    let package = bpa::read_verified_package(guest)?;
    let members = bpa_artifact_ids(&package, 100)?;
    let definitions = runner.register_genesis_package_types(&package, &members)?;
    let object_type = *definitions.get(&TYPE).ok_or("missing writer definition")?;
    runner.put_genesis_object(LedgerObject {
        id: 101,
        owner: OwnerIdentity::Account(42),
        version: 0,
        object_type_id: object_type,
        data: 7u32.to_le_bytes().to_vec(),
    })?;
    let bytes = TransactionBuilder::deploy(
        1,
        100,
        ArtifactFormat::RiscvElf32Le,
        guest.to_vec(),
        EntryAbi {
            abi_version: 1,
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: u32::MAX,
            },
            entry_id: u32::MAX,
            ..Default::default()
        },
    )
    .caller(42)
    .resource_limit(LIMIT)
    .encode()?;
    runner.submit_transaction(&bytes)?;
    let deployed = runner.run_next().ok_or("missing deployment receipt")?;
    if deployed.status != ReceiptStatus::Committed {
        return Err(format!("writer deployment: {deployed:?}").into());
    }
    let ids = BTreeSet::from([101]);
    let mut bindings = Vec::new();
    for member in &package.modules {
        let id = members[&member.name];
        let published = runner
            .contract_manifest(id)
            .ok_or("unpublished ingress member")?;
        let types: Vec<_> = member
            .contract_manifest
            .creatable_object_types
            .iter()
            .map(|local| (*local, runner.declared_object_type(id, *local)))
            .collect();
        bindings.push(json!({"name":member.name,"artifact":id,"definitions":types,"create_set":published.creatable_object_types}));
    }
    let deployment = json!({"input":bytes,"receipt":receipt(&deployed),"members":bindings,
        "watches":watches,"state":native_state(&runner,&ids,90)});
    let bound = runner.snapshot();
    let mut sender = bound.clone();
    sender.unbind_genesis_for_experiment(100, 1, 42)?;
    let mut cases = Vec::new();
    for (entry, start) in [("bound", bound), ("owned", sender)] {
        runner.restore(&start)?;
        if runner.snapshot() != start {
            return Err("restored native ingress prestate differs".into());
        }
        // Each failed settlement must recover using the same layout and fee payer.
        for (index, operation) in [1u32, 0].into_iter().enumerate() {
            observer.clear();
            let before = native_state(&runner, &ids, 90);
            let mut tx = TransactionBuilder::new(10 + index as u64, 100)
                .caller(42)
                .resource_limit(LIMIT)
                .gas_payment(90, 1)
                .expected_gas_version(runner.gas_object(90).ok_or("missing payer")?.version)
                .contract_dependency(members["exp_worker"])
                .arguments(encode_dynamic_entry_arguments(
                    "exp_root",
                    entry,
                    &operation.to_le_bytes(),
                ));
            if entry == "owned" {
                tx = tx.object(
                    101,
                    runner.object(101).ok_or("missing caller object")?.version,
                    AccessMode::WriteDelete,
                );
            }
            let input = tx.encode()?;
            runner.submit_transaction(&input)?;
            let response = runner.run_next().ok_or("missing ingress receipt")?;
            cases.push(json!({"entry":entry,"operation":operation,"input":input,"input_sha256":sha(&input),"limit":LIMIT,
                "receipt":receipt(&response),"before":before,"after":native_state(&runner,&ids,90),"observations":observed(&observer)}));
        }
    }
    Ok(
        json!({"schema":"txplane.e02.registered-writer-ingress.v1","kernel_sha256":sha(kernel),
        "symbols_sha256":sha(symbols.as_bytes()),"bpa_sha256":sha(guest),
        "driver_sha256":sha(&fs::read(env::current_exe()?)?),"deployment":deployment,"cases":cases}),
    )
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 4 {
        return Err("usage: e02-writer-ingress KERNEL SYMBOLS GUEST NEW-OUTPUT".into());
    }
    let raw = observe(
        &fs::read(&args[0])?,
        &fs::read_to_string(&args[1])?,
        &fs::read(&args[2])?,
    )?;
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(Path::new(&args[3]))?;
    serde_json::to_writer(&mut file, &raw)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}
