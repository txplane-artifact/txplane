//! G4 uses the shared real TransactionRunner and service clock, never a model VM.
use super::evidence::{checked_bytes, execute_next, ns, receipt_json};
use super::*;
use serde::Deserialize;
use serde_json::{Value, json};
use txplane_abi::suite::stable_v1::coin::{
    CURRENCY_REGISTRY_TYPE, METADATA_TYPE, TREASURY_TYPE, TX_COIN_TYPE,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    bpa: PathBuf,
    kernel: PathBuf,
    bpa_sha256: String,
    kernel_sha256: String,
    coin_module: Option<PathBuf>,
    coin_module_sha256: Option<String>,
    operation: u32,
    count: u32,
    measured_transactions: u32,
    warmup_transactions: u32,
    resource_limit: u64,
    diagnostic: bool,
}
fn uid(batch: u32, slot: u32) -> [u8; 32] {
    let mut id = [0; 32];
    id[..4].copy_from_slice(b"E7G4");
    id[4..8].copy_from_slice(&batch.to_le_bytes());
    id[8..12].copy_from_slice(&slot.to_le_bytes());
    id
}
fn object_id(batch: u32, slot: u32) -> u64 {
    10000 + u64::from(batch) * 128 + u64::from(slot)
}
fn record(uid: [u8; 32], amount: u64) -> Vec<u8> {
    let mut data = uid.to_vec();
    data.extend(amount.to_le_bytes());
    data
}
fn state(runner: &TransactionRunner<VmRouter>, ids: impl Iterator<Item = u64>) -> Value {
    json!(
        ids.filter_map(|id| runner.object(id))
            .map(|o| json!({"id":o.id,"version":o.version,
        "type":o.object_type_id,"owner":o.owner.to_string(),"data_hex":hex_bytes(&o.data)}))
            .collect::<Vec<_>>()
    )
}
fn produce(r: &Request) -> Result<Value, DynError> {
    let r05 = r.schema == "txplane.e07.coin-sequence.v2";
    let cross = r05 && matches!(r.operation, 30..=35);
    let recovery = cfg!(feature = "coin-lifecycle-acceptance") && r.operation == 28;
    let reuse = matches!(r.operation, 20..=27) || recovery || cross;
    let member = if cross { "g4_coin_a" } else { "basic_probe" };
    let entry = if cross {
        "run"
    } else if reuse {
        "split_join_reuse"
    } else {
        "g4_run"
    };
    if (!r05 && r.schema != "txplane.e07.coin-sequence.v1")
        || !(matches!(r.operation,0..=3|10|11|20..=27) || recovery || cross)
        || !(if cross {
            matches!(r.count, 1 | 8)
        } else if reuse {
            matches!(r.count, 1 | 4 | 8)
        } else {
            matches!(r.count, 1 | 8 | 64)
        })
        || !(1..=100).contains(&r.measured_transactions)
        || r.warmup_transactions > 2
        || r.resource_limit != 50_000_000
        || (r.diagnostic && !cfg!(feature = "workload-measurement"))
    {
        return Err("invalid frozen Coin sequence request".into());
    }
    let code = checked_bytes(&r.bpa, &r.bpa_sha256)?;
    let kernel = checked_bytes(&r.kernel, &r.kernel_sha256)?;
    if let Some(path) = &r.coin_module {
        checked_bytes(
            path,
            r.coin_module_sha256
                .as_deref()
                .ok_or("missing module hash")?,
        )?;
    }
    let package = bpa::read_verified_package(&code)?;
    let artifacts = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
    let selected_id = *artifacts.get(member).ok_or("missing Coin root member")?;
    let indexes = package
        .modules
        .iter()
        .enumerate()
        .map(|(i, m)| (artifacts[&m.name], i))
        .collect();
    let dependencies = contract_closure(&package, &artifacts, member)?;
    let total = 1 + r.warmup_transactions + r.measured_transactions;
    let slots = match r.operation {
        1 => r.count,
        2 | 10 | 20..=27 | 30..=35 => 1,
        #[cfg(feature = "coin-lifecycle-acceptance")]
        28 => 1,
        3 | 11 => r.count + 1,
        _ => 0,
    };
    let amount = |slot: u32| {
        if r.operation == 2 || r.operation == 10 || reuse {
            1000
        } else if r.operation == 1 || slot == 0 {
            1000
        } else {
            1
        }
    };
    let types = [
        TX_COIN_TYPE,
        TREASURY_TYPE,
        METADATA_TYPE,
        CURRENCY_REGISTRY_TYPE,
    ];
    let preparation = Instant::now();
    let mut runner = build_runner_with_genesis_and_coin_module(
        &kernel,
        r.resource_limit,
        CALLER,
        false,
        None,
        false,
        &types,
        r.diagnostic,
        "reference-with-step-quiet",
        "full",
        r.coin_module.as_deref(),
        |runner| {
            for kind in types {
                runner.register_object_type(ObjectType {
                    id: kind,
                    layout_ref: 1,
                    max_logical_length: 4096,
                    transfer_policy: ObjectTransferPolicy {
                        transferable: true,
                        allowed_recipient_kinds: vec![OwnerKind::Contract, OwnerKind::Address],
                        allowed_recipient_object_types: vec![],
                        policy_id: None,
                    },
                })?;
            }
            // Frozen public genesis. No live state is reset between transactions.
            let supply: u64 = (0..slots).map(amount).sum::<u64>() * u64::from(total);
            for (id, kind, data) in [
                (9001, TREASURY_TYPE, record(uid(u32::MAX, 0), supply)),
                (9002, METADATA_TYPE, {
                    let mut d = uid(u32::MAX, 1).to_vec();
                    d.extend([9, 0, 0, 0, 0]);
                    d
                }),
                (9003, CURRENCY_REGISTRY_TYPE, {
                    let mut d = uid(u32::MAX, 2).to_vec();
                    let mut body = [0; 130];
                    body[..32].copy_from_slice(&uid(u32::MAX, 0));
                    body[32..64].copy_from_slice(&uid(u32::MAX, 1));
                    d.extend(body);
                    d
                }),
            ] {
                runner.put_genesis_object(LedgerObject {
                    id,
                    version: 0,
                    owner: OwnerIdentity::Account(CALLER),
                    object_type_id: kind,
                    data,
                })?;
            }
            for batch in 0..total {
                for slot in 0..slots {
                    runner.put_genesis_object(LedgerObject {
                        id: object_id(batch, slot),
                        version: 0,
                        owner: OwnerIdentity::Account(CALLER),
                        object_type_id: TX_COIN_TYPE,
                        data: record(uid(batch, slot), amount(slot)),
                    })?;
                }
            }
            Ok(())
        },
    )?;
    let genesis_ns = ns(preparation);
    #[cfg(feature = "workload-measurement")]
    let stage_session = r.diagnostic.then(crate::workload_stages::Session::start);
    let clock = Instant::now();
    let deployment = TransactionBuilder::deploy(
        1,
        DEFAULT_CONTRACT_ID,
        ArtifactFormat::RiscvElf32Le,
        code,
        metadata_placeholder_abi(),
    )
    .caller(CALLER)
    .resource_limit(r.resource_limit)
    .encode()?;
    runner.submit_transaction(&deployment)?;
    let (ds, de, deploy) = execute_next(&mut runner, clock)?;
    if !matches!(deploy.status, ReceiptStatus::Committed) {
        return Err(format!("deployment failed: {:?}", deploy.failure).into());
    }
    ensure_deployed_selected_entry(&runner, selected_id, member, entry)?;
    let mut rows = Vec::new();
    let mut start = 0;
    let mut end = 0;
    for batch in 0..total {
        let inputs = (0..slots)
            .map(|slot| {
                (
                    object_id(batch, slot),
                    0,
                    if r.operation == 1 || (matches!(r.operation, 3 | 11) && slot > 0) {
                        AccessMode::WriteDelete
                    } else {
                        AccessMode::Write
                    },
                )
            })
            .collect::<Vec<_>>();
        // R13 correctness-only sequence: reject after a real split/join write,
        // then reuse this exact runner/Factory for successful transactions.
        // Historical operation IDs and the performance matrix are unchanged.
        #[cfg(not(feature = "coin-lifecycle-acceptance"))]
        let operation = r.operation;
        #[cfg(feature = "coin-lifecycle-acceptance")]
        let operation = if r.operation == 28 {
            if batch == 0 { 21u32 } else { 20u32 }
        } else {
            r.operation
        };
        let operation = if cross && r.operation == 35 {
            if batch == 0 { 31 } else { 30 }
        } else {
            operation
        };
        let payload = [
            operation.to_le_bytes(),
            r.count.to_le_bytes(),
            batch.to_le_bytes(),
        ]
        .concat();
        let role = if batch == 0 {
            "cold"
        } else if batch <= r.warmup_transactions {
            "warmup"
        } else {
            "measure"
        };
        if batch == 1 + r.warmup_transactions {
            start = ns(clock);
        }
        let before = if batch == 0 || reuse {
            Some(runner.snapshot())
        } else {
            None
        };
        let prep_start = ns(clock);
        submit_contract_with_objects(
            &mut runner,
            u64::from(batch) + 2,
            selected_id,
            CALLER,
            r.resource_limit,
            member,
            entry,
            &payload,
            &dependencies,
            &inputs,
        )?;
        let (s, e, receipt) = execute_next(&mut runner, clock)?;
        if role == "measure" {
            end = e;
        }
        let ok = matches!(receipt.status, ReceiptStatus::Committed);
        let rollback_equal = before
            .as_ref()
            .map(|before| before.rollback_state_eq(&runner.snapshot()));
        rows.push((batch, role, prep_start, s, e, receipt, rollback_equal));
        // Common resource exhaustion has no successful steady-state population.
        if !ok && !reuse {
            break;
        }
    }
    let sequence_end = ns(clock);
    #[cfg(feature = "workload-measurement")]
    let diagnostic_stages = stage_session.map(|session| session.finish());
    #[cfg(not(feature = "workload-measurement"))]
    let diagnostic_stages: Option<Value> = None;
    // R07 reuses the common monotonic recorder and validator. Keep the older
    // bare stage vector for its frozen readers, and publish its actual clock,
    // thread and bounds rather than having an adapter invent these fields.
    #[cfg(feature = "workload-measurement")]
    let host_stages = diagnostic_stages.as_ref().map(|stages| {
        json!({
            "schema": crate::workload_stages::STAGE_SCHEMA,
            "span_capacity": crate::workload_stages::MAX_SPANS,
            "count_capacity": crate::workload_stages::MAX_STAGE_NAMES,
            "probe": "coarse-v1", "thread_id": format!("{:?}", std::thread::current().id()),
            "clock": "sequence-relative std::time::Instant nanoseconds",
            "background": "not-observed", "transactions": stages,
        })
    });
    #[cfg(not(feature = "workload-measurement"))]
    let host_stages: Option<Value> = None;
    let transactions=rows.iter().map(|(batch,role,prep,s,e,receipt,rollback)| {
        Ok(json!({"batch":batch,"role":role,"rollback_equal":rollback,"request_start_ns":prep,"service_start_ns":s,"service_end_ns":e,
            "after":state(&runner,(0..slots).map(|slot|object_id(*batch,slot)).chain(receipt.created_objects.iter().copied())),
            "receipt":receipt_json(receipt,&indexes,dependencies.len(),false)?}))
    }).collect::<Result<Vec<Value>,DynError>>()?;
    Ok(json!({"schema":r.schema,"pid":std::process::id(),
        "operation":r.operation,"count":r.count,"diagnostic":r.diagnostic,
        "probe_compiled":{"chain":cfg!(feature="workload-measurement"),"vm":riscv32_vm::EXECUTION_OBSERVATION_COMPILED,
            "host_cost":txplane_abi::support::HOST_COST_OBSERVATION_COMPILED},
        "driver_sha256":hex_bytes(&Sha256::digest(std::fs::read(std::env::current_exe()?)?)),
        "backend":sequence_backend::selected().as_str(),"formal_loop":"reference-with-step-quiet","fallback_count":0,
        "genesis_objects":total*slots+3,
        "genesis_ns":genesis_ns,"deploy_start_ns":ds,"deploy_end_ns":de,
        "diagnostic_stages":diagnostic_stages,"host_stages":host_stages,
        "deployment":{"role":"deploy","service_start_ns":ds,"service_end_ns":de,
            "receipt":receipt_json(&deploy,&indexes,dependencies.len(),true)?},
        "sequence_end_ns":sequence_end,"measure_start_ns":start,"measure_end_ns":end,"transactions":transactions,
        "kernel_sha256":r.kernel_sha256,"bpa_sha256":r.bpa_sha256,
        "unavailable_metrics":["resident-code-pages","exclusive-coin-body-ns","exclusive-kernel-boundary-ns"]}))
}
pub(super) fn main(args: &[String]) -> Result<(), DynError> {
    if args.len() != 2 {
        return Err("usage: --coin-sequence REQUEST NEW-OUTPUT".into());
    }
    let r: Request = serde_json::from_slice(&std::fs::read(&args[0])?)?;
    let value = produce(&r)?;
    use std::io::Write;
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[1])?;
    serde_json::to_writer(&mut output, &value)?;
    output.write_all(b"\n")?;
    Ok(())
}
