//! Production transaction driver. Verdicts live in the independent Python oracle.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, env, fs, path::Path};
use txplane_chain::{
    RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{
        AccessMode, ArgumentLayout, ArtifactFormat, EffectAuthority, EntryAbi, ExecutionProfile,
        ExecutionTarget, FeeTerms, LedgerObject, ObjectType, OwnerIdentity, PolicySetEntry,
        TraceLevel, TransactionReceipt, VmKind,
    },
    chain::ledger::GasObject,
    sdk::{TransactionBuilder, encode_dynamic_entry_arguments},
    runtime_bootstrap::{BootstrapIds, install_kernel_domain},
    vm::{TxPlaneFaultPoint, TxPlaneRv32Observer, TxPlaneTestController},
};

const CALLER: u64 = 42;
const CONTRACT: u64 = 100;
const OBJECT: u64 = 101;
const GAS: u64 = 90;
const TYPE: u32 = 0xF007;
pub(crate) const LIMIT: u64 = 5_000_000;
pub(crate) type Runner = TransactionRunner<TxPlaneRv32Factory>;
pub(crate) type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn build_runner(
    kernel: &[u8],
    bpa: &[u8],
) -> Result<(Runner, TxPlaneRv32Observer, TxPlaneTestController, Value)> {
    build_runner_observed(kernel, bpa, true)
}

pub(crate) fn build_runner_observed(
    kernel: &[u8],
    bpa: &[u8],
    observed: bool,
) -> Result<(Runner, TxPlaneRv32Observer, TxPlaneTestController, Value)> {
    let observer = TxPlaneRv32Observer::new();
    let controller = TxPlaneTestController::new();
    let mut factory = TxPlaneRv32Factory::default();
    let backend = format!("{:?}", factory.memory_backend_kind());
    if observed {
        controller.enable_functional_evidence();
        factory = factory
            .with_observer(observer.clone())
            .with_test_controller(controller.clone());
    }
    let mut r = TransactionRunner::new(
        factory,
        RunnerConfig {
            max_resource_limit: LIMIT,
            block_height: 11,
            epoch: 22,
            timestamp: 33,
        },
    )?;
    if observed {
        r.install_foundation_test_support(observer.clone(), controller.clone());
    }
    r.register_object_type(ObjectType {
        id: TYPE,
        layout_ref: 1,
        max_logical_length: 4096,
        transfer_policy: Default::default(),
    })?;
    r.register_fee_terms(FeeTerms {
        id: 1,
        gas_price: 1,
        fee_asset: 1,
    })?;
    r.put_gas_object(GasObject {
        id: GAS,
        version: 0,
        owner: CALLER,
        balance: 100_000_000,
        object_type_id: TYPE,
    })?;
    install_kernel_domain(&mut r, kernel, CALLER, TYPE, BootstrapIds::STANDALONE)?;
    r.register_profile(ExecutionProfile {
        id: 1,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        kernel_artifact_id: Some(BootstrapIds::STANDALONE.kernel_artifact),
        policy_set: [
            txplane_abi::suite::stable_v1::entry_abi::OBJECT_POLICY_READ_ONLY,
            txplane_abi::suite::stable_v1::entry_abi::OBJECT_POLICY_READ_WRITE,
        ]
        .into_iter()
        .map(|policy_id| PolicySetEntry {
            policy_id,
            artifact_id: None,
            abi_version: 1,
            entry_offset: 0,
            stack_budget: 0,
            trace_requirement: TraceLevel::Effect,
        })
        .collect(),
        trace_level: TraceLevel::Effect,
        kcall_catalog: txplane_abi::suite::stable_v1::kcall::BUILTIN_KCALL_IDS
            .into_iter()
            .map(|id| (id, format!("KCALL_{id}")))
            .collect::<BTreeMap<_, _>>(),
        ..ExecutionProfile::default()
    })?;
    r.activate_profile(1)?;
    let tx = TransactionBuilder::deploy(
        1,
        CONTRACT,
        ArtifactFormat::RiscvElf32Le,
        bpa.to_vec(),
        EntryAbi {
            abi_version: 1,
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: u32::MAX,
            },
            entry_id: u32::MAX,
            ..EntryAbi::default()
        },
    )
    .caller(CALLER)
    .resource_limit(LIMIT)
    .encode()?;
    r.submit_transaction(&tx)?;
    let receipt = r.run_next().ok_or("deployment missing receipt")?;
    if receipt.status != txplane_chain::abi::ReceiptStatus::Committed {
        return Err(format!("deploy failed: {receipt:?}").into());
    }
    let registered_type = r
        .declared_object_type(CONTRACT, TYPE)
        .ok_or("W-SMOKE defining type was not registered by deployment")?;
    r.put_genesis_object(LedgerObject {
        id: OBJECT,
        version: 0,
        owner: OwnerIdentity::Account(CALLER),
        object_type_id: registered_type,
        data: vec![0; 16],
    })?;
    let manifest = r
        .contract_manifest(CONTRACT)
        .ok_or("deployment missing manifest")?;
    let proof = json!({"receipt": receipt_json(&receipt), "transaction_sha256": sha(&tx),
        "bpa_sha256": sha(bpa), "kernel_sha256": sha(kernel), "suite_id": 7,
        "manifest": format!("{manifest:?}"), "dependencies": manifest.dependencies,
        "entry_metadata_derived": manifest.entry_abi.entry_id != u32::MAX,
        "memory_backend": backend, "backend_fallback": false,
        "input_type_binding": {"defining_contract": CONTRACT, "local_type": TYPE,
            "deployed_type": registered_type}});
    Ok((r, observer, controller, proof))
}

pub(crate) fn state(r: &Runner) -> Value {
    let object = r.object(OBJECT).unwrap();
    let gas = r.gas_object(GAS).unwrap();
    json!({"object": {"id": object.id, "version": object.version, "owner": format!("{:?}", object.owner),
        "type": object.object_type_id, "data": object.data},
        "gas": {"id": gas.id, "version": gas.version, "balance": gas.balance, "owner": gas.owner}})
}
pub(crate) fn receipt_json(r: &TransactionReceipt) -> Value {
    json!({"status": format!("{:?}", r.status), "transaction_id": r.transaction_id,
        "changed_objects": r.changed_objects, "created_objects": r.created_objects, "deleted_objects": r.deleted_objects,
        "events": r.event_materials.iter().map(|e| json!({"frame":e.source_frame_id,"contract":e.emitter_contract_handle,"type":e.event_type,"topics":e.topics,"payload":e.payload})).collect::<Vec<_>>(),
        "failure": r.failure.as_ref().map(|f| json!({"kind": f.kind as u32, "code":f.error_code,"frame":f.source_frame_id,"contract":f.source_contract_handle,"message":f.message})),
        "fee": r.fee_settlement.as_ref().map(|f| json!({"gas_object":f.gas_object_id,"gas_used":f.gas_used,"amount":f.fee_amount})),
        "gas_consumed": r.resource_usage.gas_consumed, "instructions": r.resource_usage.native_instructions,
        "trace": r.trace})
}

// Shared transaction path for E01 traces and E08's genuinely unobserved run.
pub(crate) fn transact(
    r: &mut Runner,
    scenario: u32,
    limit: u64,
    id: u64,
) -> Result<(Vec<u8>, TransactionReceipt, Value)> {
    let before = state(r);
    let args = encode_dynamic_entry_arguments("e01_root", "run", &scenario.to_le_bytes());
    let mut b = TransactionBuilder::new(id, CONTRACT)
        .caller(CALLER)
        .arguments(args)
        .resource_limit(limit)
        .gas_payment(GAS, 1)
        .expected_gas_version(r.gas_object(GAS).unwrap().version)
        .object(OBJECT, r.object(OBJECT).unwrap().version, AccessMode::Write);
    for dep in &r.contract_manifest(CONTRACT).unwrap().dependencies {
        b = b.contract_dependency(*dep);
    }
    let tx = b.encode()?;
    r.submit_transaction(&tx)?;
    let receipt = r.run_next().ok_or("invoke missing receipt")?;
    Ok((tx, receipt, before))
}

pub(crate) fn invoke(
    r: &mut Runner,
    o: &TxPlaneRv32Observer,
    scenario: u32,
    limit: u64,
    id: u64,
) -> Result<Value> {
    o.clear();
    let (tx, receipt, before) = transact(r, scenario, limit, id)?;
    let terminal = o.terminations();
    let meter = o.functional_evidence();
    let m = meter
        .get(&id)
        .ok_or("missing independent metering observation")?;
    let (tid, status, left) = terminal.last().ok_or("missing typed VM termination")?;
    if *tid != id {
        return Err("wrong terminal transaction".into());
    }
    let vm_events = o.vm_events().into_iter().map(|e| json!({"sequence": e.sequence,
        "kind":format!("{:?}",e.kind),"call_id":e.call_id,"status":e.status,"pc":e.pc,
        "mode":e.mode.map(|v|format!("{v:?}")),"view":e.memory_view,"owner":e.owner_slot,"generation":e.generation,
        "fault":e.fault_point.map(|v|format!("{v:?}")),"a0":e.checkpoint_a0,"a1":e.checkpoint_a1,
        "gas_remaining":e.gas_remaining,"old_views":e.object_ids,"revoked":e.write_bits,
        "output_before":e.output_before,"output_after":e.output_bytes,
        "reset_counts": e.reset_counts.into_iter().collect::<BTreeMap<_,_>>() })).collect::<Vec<_>>();
    let host_events = o
        .host_events()
        .into_iter()
        .map(|e| {
            json!({"sequence":e.sequence,"kind":format!("{:?}",e.kind),
        "digest":e.material_digest.map(|d|d.to_vec())})
        })
        .collect::<Vec<_>>();
    Ok(
        json!({"transaction_sha256":sha(&tx),"transaction_bytes":tx,"scenario":scenario,"gas_limit":limit,"before":before,"after":state(r),
        "receipt":receipt_json(&receipt),"terminal":{"class":status.class.as_str(),"detail":status.detail,"gas_left":left},
        "meter":{"instructions":m.instruction_classes,"instruction_failed":m.instruction_charge_failed,"failed_instruction":m.failed_instruction,"hcalls":m.hcall_charges},
        "traps": m.traps.iter().map(|t|json!({"cause":t.cause,"pc":t.trap_pc,"value":t.trap_value,"gpr":t.gpr})).collect::<Vec<_>>(),
        "failure_materials":o.failure_materials().into_iter().map(|(_,b)|b).collect::<Vec<_>>(),
        "security_evidence":o.security_evidence().into_iter().map(|(_,b)|b).collect::<Vec<_>>(),
        "authority":o.grant_snapshots().into_iter().map(|s|json!({"sequence":s.sequence,
            "grants":format!("{:?}",s.records),"frames":format!("{:?}",s.frames),
            "frame_rows":s.frames.as_ref().map(|rows|rows.iter().enumerate().map(|(id,(f,_))|
                json!({"id":id,"parent":f.parent_frame_id,"contract":f.contract_handle,
                    "entry":f.entry_id,"state":f.final_state})).collect::<Vec<_>>()).ok()})).collect::<Vec<_>>(),
        "vm_events":vm_events,"host_events":host_events,
        "effect_stages":o.effect_stages().iter().map(|s|json!({"trace_level":s.trace_level,
            "objects":s.object_materials.iter().map(|m|json!({"object_id":m.object_id,"operation":format!("{:?}",m.operation),
                "type":m.object_type_id,"length":m.logical_length,"data":m.data,"ownership":format!("{:?}",m.ownership),
                "write_epochs":m.write_epochs.iter().map(|w|json!({"grant":w.grant_id,"frame":w.source_frame_id})).collect::<Vec<_>>() })).collect::<Vec<_>>(),
            "events":s.event_materials.iter().map(|e|json!({"frame":e.source_frame_id,"contract":e.emitter_contract_handle,
                "type":e.event_type,"topics":e.topics,"payload":e.payload})).collect::<Vec<_>>() })).collect::<Vec<_>>() }),
    )
}

fn main() -> Result<()> {
    let arguments = env::args().skip(1).collect::<Vec<_>>();
    if arguments.len() != 4 {
        return Err("usage: txplane-e01 <kernel> <bpa> <case-id> <output.json>".into());
    }
    let kernel = fs::read(&arguments[0])?;
    if !kernel
        .windows(b"TXPLANE_ABI_SUITE_7".len())
        .any(|b| b == b"TXPLANE_ABI_SUITE_7")
    {
        return Err("wrong Kernel suite".into());
    }
    let bpa = fs::read(&arguments[1])?;
    let case = arguments[2].as_str();
    let variants: Vec<(&str, u32, Option<TxPlaneFaultPoint>)> = match case {
        "E01-SUCCESS" => vec![("success", 0, None)],
        "E01-PANIC" => vec![("root", 1, None), ("worker", 2, None)],
        "E01-USER-TRAP" => vec![
            (
                "illegal",
                3,
                Some(TxPlaneFaultPoint::UserInstructionCorrupted),
            ),
            ("access", 4, None),
            ("nx", 5, None),
            ("cross-domain", 6, None),
            ("buffer", 7, None),
        ],
        "E01-OOG" => vec![("instruction", 8, None), ("hcall", 0, None)],
        "E01-HCALL-STATUS" => vec![(
            "logical-limit",
            0,
            Some(TxPlaneFaultPoint::MemoryServiceExhausted),
        )],
        "E01-KERNEL-FAULT" => vec![(
            "context",
            0,
            Some(TxPlaneFaultPoint::KernelContextMalformed),
        )],
        "E01-HOST-FAULT" => vec![("publish", 0, Some(TxPlaneFaultPoint::MemoryBeforePublish))],
        "E01-HOST-RESOURCE" => vec![(
            "allocation",
            0,
            Some(TxPlaneFaultPoint::HostResponseAllocation),
        )],
        _ => return Err("unknown executable E01 case (RESET is the batch postcondition)".into()),
    };
    let mut rows = Vec::new();
    for (name, scenario, fault) in variants {
        let (mut r, observer, controller, deployment) = build_runner(&kernel, &bpa)?;
        let mut calibration = Value::Null;
        let mut limit = LIMIT;
        if case == "E01-OOG" && name == "hcall" {
            let (mut cr, co, _, _) = build_runner(&kernel, &bpa)?;
            calibration = invoke(&mut cr, &co, 0, LIMIT, 2)?;
            let events = calibration["vm_events"].as_array().unwrap();
            let e = events
                .iter()
                .find(|e| e["kind"] == "HcallCharge" && e["call_id"] == 0x82000001u32)
                .ok_or("import HCALL charge not observed")?;
            let cost =
                256 + (e["a0"].as_u64().unwrap() + 3) / 4 + (e["a1"].as_u64().unwrap() + 3) / 4;
            limit = LIMIT - e["gas_remaining"].as_u64().unwrap() + cost - 1;
        }
        if let Some(point) = fault {
            controller.arm_fault_for_owner(point, 1);
        }
        let execution = invoke(&mut r, &observer, scenario, limit, 2)?;
        let after = r.snapshot();
        let fault_hits = fault.map(|p| controller.fault_hits(p));
        let followup = invoke(&mut r, &observer, 0, LIMIT, 3)?;
        let (mut cold, co, _, _) = build_runner(&kernel, &bpa)?;
        cold.restore(&after)?;
        let reference = invoke(&mut cold, &co, 0, LIMIT, 3)?;
        rows.push(json!({"variant":name,"deployment":deployment,"fault_hits":fault_hits,"execution":execution,
            "followup":followup,"fresh_engine":reference,"calibration":calibration}));
    }
    let result = json!({"schema_version":1,"case_id":case,"run_kind":"production-real","fixture_kind":"production-deploy",
        "seed":env::var("TXPLANE_SEED").unwrap_or("0".into()).parse::<i64>()?,
        "iteration":env::var("TXPLANE_ITERATION").unwrap_or("0".into()).parse::<i64>()?,
        "terminal_status":"recorded","variants":rows});
    use std::io::Write;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(Path::new(&arguments[3]))?;
    output.write_all(serde_json::to_string_pretty(&result)?.as_bytes())?;
    Ok(())
}
