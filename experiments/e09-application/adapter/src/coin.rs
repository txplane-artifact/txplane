//! Continuous application use of the existing G4 A -> B -> A Coin fixture.
use super::*;
use txplane_abi::suite::stable_v1::coin::{
    CURRENCY_REGISTRY_TYPE, METADATA_TYPE, TREASURY_TYPE, TX_COIN_TYPE,
};
use txplane_chain::abi::{
    EffectAuthority, ExecutionProfile, ExecutionTarget, PolicySetEntry, TraceLevel, VmKind,
};
use txplane_chain::runtime_bootstrap::{
    BootstrapIds, install_kernel_domain_with_object_types,
};

const COIN_LIMIT: u64 = 50_000_000;
const SOURCE: u64 = 10_000;
fn uid(batch: u32, slot: u32) -> Vec<u8> {
    [
        b"E7G4".as_slice(),
        &batch.to_le_bytes(),
        &slot.to_le_bytes(),
        &[0; 20],
    ]
    .concat()
}
fn state(r: &Runner) -> Value {
    let ids = BTreeSet::from([SOURCE, 9001, 9002, 9003]);
    let a = native_state(r, &ids, 90);
    let b = native_state(r, &ids, 89);
    json!({"objects":a["objects"],"bindings":a["bindings"],"gas":[a["gas"],b["gas"]]})
}
fn setup(kernel: &[u8], bpa: &[u8], tracing: bool) -> Result<(Runner, Probes, Value)> {
    let backend = format!("{:?}", TxPlaneRv32Factory::default().memory_backend_kind());
    let (mut r, probes) = Probes::runner(
        RunnerConfig {
            max_resource_limit: COIN_LIMIT,
            block_height: 11,
            epoch: 22,
            timestamp: 33,
        },
        tracing,
        tracing,
    )?;
    let types = [
        TX_COIN_TYPE,
        TREASURY_TYPE,
        METADATA_TYPE,
        CURRENCY_REGISTRY_TYPE,
    ];
    for kind in [
        TYPE,
        TX_COIN_TYPE,
        TREASURY_TYPE,
        METADATA_TYPE,
        CURRENCY_REGISTRY_TYPE,
    ] {
        r.register_object_type(ObjectType {
            id: kind,
            layout_ref: 1,
            max_logical_length: 4096,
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
    }
    r.register_fee_terms(FeeTerms {
        id: 1,
        gas_price: 1,
        fee_asset: 1,
    })?;
    for (id, owner) in [(90, 42), (89, 43)] {
        r.put_gas_object(GasObject {
            id,
            version: 0,
            owner,
            balance: 1_000_000_000_000,
            object_type_id: TYPE,
        })?;
    }
    let treasury = [uid(u32::MAX, 0), 1000u64.to_le_bytes().to_vec()].concat();
    let metadata = [uid(u32::MAX, 1), vec![9, 0, 0, 0, 0]].concat();
    let mut registry = uid(u32::MAX, 2);
    registry.extend(uid(u32::MAX, 0));
    registry.extend(uid(u32::MAX, 1));
    registry.extend([0; 66]);
    let source = [uid(0, 0), 1000u64.to_le_bytes().to_vec()].concat();
    for (id, kind, data) in [
        (9001, TREASURY_TYPE, treasury),
        (9002, METADATA_TYPE, metadata),
        (9003, CURRENCY_REGISTRY_TYPE, registry),
        (SOURCE, TX_COIN_TYPE, source),
    ] {
        r.put_genesis_object(LedgerObject {
            id,
            version: 0,
            owner: OwnerIdentity::Account(42),
            object_type_id: kind,
            data,
        })?;
    }
    install_kernel_domain_with_object_types(
        &mut r,
        kernel,
        42,
        TYPE,
        &types,
        BootstrapIds::STANDALONE,
    )?;
    r.register_profile(ExecutionProfile {
        id: 1,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        kernel_artifact_id: Some(BootstrapIds::STANDALONE.kernel_artifact),
        trace_level: TraceLevel::Lineage,
        policy_set: (1..=3)
            .map(|policy_id| PolicySetEntry {
                policy_id,
                artifact_id: None,
                abi_version: 1,
                entry_offset: 0,
                stack_budget: 0,
                trace_requirement: TraceLevel::Lineage,
            })
            .collect(),
        kcall_catalog: txplane_abi::suite::stable_v1::kcall::BUILTIN_KCALL_IDS
            .into_iter()
            .map(|id| (id, format!("KCALL_{id}")))
            .collect(),
        ..Default::default()
    })?;
    r.activate_profile(1)?;
    let tx = TransactionBuilder::deploy(
        1,
        100,
        ArtifactFormat::RiscvElf32Le,
        bpa.to_vec(),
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
    .resource_limit(COIN_LIMIT)
    .encode()?;
    r.submit_transaction(&tx)?;
    let deployed = r.run_next().ok_or("Coin deployment missing")?;
    if deployed.status != txplane_chain::abi::ReceiptStatus::Committed {
        return Err(format!("Coin deploy: {deployed:?}").into());
    }
    let proof = json!({"receipt":receipt(&deployed),"transaction_bytes":tx,"kernel_sha256":sha(kernel),
        "bpa_sha256":sha(bpa),"suite":7,"memory_backend":backend,"backend_fallback":false,
        "kernel_config":format!("{:?}",r.kernel_artifact_config()),
        "dependencies":txplane_experiment_driver::contract_closure(&r,100)?});
    Ok((r, probes, proof))
}
fn variant(
    kernel: &[u8],
    bpa: &[u8],
    spec: &Value,
    n: u32,
    mode: &str,
    timed: bool,
) -> Result<Value> {
    if !matches!(n, 1 | 8) || (timed && mode != "off") {
        return Err("Coin scale/probe invalid".into());
    }
    let tracing = mode == "trace";
    let origin = Instant::now();
    let (mut r, probes, deployment) = setup(kernel, bpa, tracing)?;
    let initial = state(&r);
    let setup_ns = origin.elapsed().as_nanos() as u64;
    let dependencies = txplane_experiment_driver::contract_closure(&r, 100)?;
    let steps = spec["steps"].as_array().ok_or("Coin steps")?;
    let warm = spec["sampling"]["warmup"].as_u64().ok_or("warmup")? as usize;
    let steady = spec["sampling"]["steady"].as_u64().ok_or("steady")? as usize;
    let selected = if timed {
        &steps[..1 + warm + steady]
    } else {
        steps.as_slice()
    };
    let mut rows = Vec::with_capacity(selected.len());
    let mut batch_start = 0;
    let mut batch_end = 0;
    for (index, step) in selected.iter().enumerate() {
        if tracing {
            probes.clear();
        }
        let before = if timed { Value::Null } else { state(&r) };
        let start = origin.elapsed().as_nanos() as u64;
        let caller = step["caller"].as_u64().ok_or("caller")?;
        let gas = if caller == 42 { 90 } else { 89 };
        let operation = step["operation"].as_u64().ok_or("operation")? as u32;
        let version = step["version"]
            .as_u64()
            .unwrap_or(r.object(SOURCE).ok_or("source Coin missing")?.version);
        let payload = [operation.to_le_bytes(), n.to_le_bytes(), 0u32.to_le_bytes()].concat();
        let mut builder = TransactionBuilder::new(index as u64 + 2, 100)
            .caller(caller)
            .resource_limit(COIN_LIMIT)
            .gas_payment(gas, 1)
            .expected_gas_version(r.gas_object(gas).ok_or("gas missing")?.version)
            .arguments(encode_dynamic_entry_arguments("g4_coin_a", "run", &payload))
            .object(SOURCE, version, AccessMode::Write);
        for &dependency in &dependencies {
            if dependency != 100 {
                builder = builder.contract_dependency(dependency);
            }
        }
        let tx = builder.encode()?;
        r.submit_transaction(&tx)?;
        let service_start = origin.elapsed().as_nanos() as u64;
        let (rc, counts) = probes::run_next(&mut r, mode, index as u64 + 2)?;
        let end = origin.elapsed().as_nanos() as u64;
        if index == 1 + warm {
            batch_start = start;
        }
        if index == warm + steady {
            batch_end = end;
        }
        rows.push((
            step["name"].as_str().ok_or("name")?,
            before,
            if timed { Value::Null } else { state(&r) },
            tx,
            rc,
            probes.observation(),
            start,
            service_start,
            end,
            counts,
        ));
    }
    let finish = origin.elapsed().as_nanos() as u64;
    let rows=rows.into_iter().map(|(name,before,after,tx,rc,observation,start,service_start,end,counts)|
        json!({"name":name,"before":before,"after":after,"transaction_bytes":tx,"receipt":receipt(&rc),
            "observation":observation,"start_ns":start,"service_start_ns":service_start,"end_ns":end,"probe_counts":counts})).collect::<Vec<_>>();
    Ok(
        json!({"probe":mode,"observer_attached":tracing,"controller_attached":tracing,
        "timed":timed,"per_transaction_body_capture":!timed,"json_assembly_after_sequence_ns":finish,
        "initial":initial,"final":state(&r),"transactions":rows,"deployment":deployment,"setup_ns":setup_ns,
        "steady_start_ns":batch_start,"steady_end_ns":batch_end,"total_ns":finish}),
    )
}
pub(super) fn execute(
    kernel: &[u8],
    bpa: &[u8],
    spec: &Value,
    sequences: Sequences,
) -> Result<Value> {
    let mut scales = Vec::new();
    for rounds in [1, 8] {
        let mut row =
            sequences.collect(|mode, timed| variant(kernel, bpa, spec, rounds, mode, timed))?;
        row["rounds"] = json!(rounds);
        row["business_semantics"] = json!("specified");
        scales.push(row);
    }
    Ok(json!({"scales": scales}))
}
