//! Real cross-domain object lifecycle acceptance; separate from timed G7 loads.
use super::evidence::{checked_bytes, execute_next, ns, receipt_json};
use super::*;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{fs::OpenOptions, io::Write};
use txplane_abi::suite::stable_v1::coin::{
    CURRENCY_REGISTRY_TYPE, METADATA_TYPE, TREASURY_TYPE, TX_COIN_TYPE,
};

const GAS: u64 = 50_000_000;
const FIRST_OBJECT: u64 = 70801;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    sequence_id: String,
    bpa: PathBuf,
    bpa_sha256: String,
    kernel: PathBuf,
    kernel_sha256: String,
    scenario: u32,
    // V2 extends this correctness-only runner to a declared MMU and a real
    // independently installed Coin provider. V1 remains software-only.
    #[serde(default)]
    memory_backend: Option<String>,
    #[serde(default)]
    coin_module: Option<GuardArtifact>,
    #[serde(default)]
    effect_guard: Option<GuardArtifact>,
    #[serde(default)]
    call_guard: Option<GuardArtifact>,
    #[serde(default)]
    diagnostics: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardArtifact {
    path: PathBuf,
    sha256: String,
}
fn uid(index: u32) -> [u8; 32] {
    let mut uid = [0; 32];
    uid[..8].copy_from_slice(b"E07G7UID");
    uid[8..12].copy_from_slice(&index.to_le_bytes());
    uid
}
fn resources() -> Value {
    #[cfg(all(
        feature = "e07-execution",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    return riscv32_vm::e07_execution_probe::snapshot();
    #[cfg(not(all(
        feature = "e07-execution",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    )))]
    Value::Null
}
fn produce(req: &Request) -> Result<Value, DynError> {
    let extended = req.schema == "txplane.execution-lifecycle.request.v2";
    let backend = match (extended, req.memory_backend.as_deref()) {
        (false, None) if req.coin_module.is_none() => "software-mmu",
        (true, Some(name @ ("software-mmu" | "host-mmu"))) => name,
        _ => return Err("invalid lifecycle version/backend/provider selection".into()),
    };
    if (!extended && req.schema != "txplane.execution-lifecycle.request.v1")
        || req.sequence_id.is_empty()
        || req.scenario > 12
        || req.effect_guard.is_some() != (req.scenario == 10)
        || req.call_guard.is_some() != (req.scenario == 12)
    {
        return Err("invalid G7 lifecycle acceptance request".into());
    }
    if req.diagnostics
        && !cfg!(all(
            feature = "foundation-e2e",
            feature = "workload-measurement"
        ))
    {
        return Err("lifecycle observer requires diagnostic build".into());
    }
    #[cfg(all(feature = "foundation-e2e", feature = "workload-measurement"))]
    let observer = crate::vm::TxPlaneRv32Observer::default();
    let clock = Instant::now();
    let code = checked_bytes(&req.bpa, &req.bpa_sha256)?;
    let kernel = protocol::checked_kernel(&req.kernel, &req.kernel_sha256)?;
    for guard in req
        .effect_guard
        .iter()
        .chain(req.call_guard.iter())
        .chain(req.coin_module.iter())
    {
        checked_bytes(&guard.path, &guard.sha256)?;
    }
    let package = bpa::read_verified_package(&code)?;
    let artifacts = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
    let dependencies = contract_closure(&package, &artifacts, "g7_lifecycle_a")?;
    let indexes = package
        .modules
        .iter()
        .enumerate()
        .map(|(i, m)| (artifacts[&m.name], i))
        .collect();
    let types = [
        TX_COIN_TYPE,
        TREASURY_TYPE,
        METADATA_TYPE,
        CURRENCY_REGISTRY_TYPE,
    ];
    let new_runner = || {
        #[cfg(all(feature = "foundation-e2e", feature = "workload-measurement"))]
        let probe = if req.diagnostics {
            WorkloadProbe::Capture(observer.clone())
        } else {
            WorkloadProbe::Off
        };
        #[cfg(not(all(feature = "foundation-e2e", feature = "workload-measurement")))]
        let probe = WorkloadProbe::Off;
        let mut runner = build_runner_with_genesis_and_coin_module(
            &kernel,
            GAS,
            CALLER,
            false,
            None,
            false,
            &types,
            probe,
            "reference-with-step-quiet",
            "full",
            req.coin_module.as_ref().map(|module| module.path.as_path()),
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
                // Three distinct inputs, frozen before deployment. Live state is
                // never reset between the cold, failing and recovery transactions.
                for i in 0..3 {
                    runner.put_genesis_object(LedgerObject {
                        id: FIRST_OBJECT + u64::from(i),
                        version: 0,
                        owner: OwnerIdentity::Account(CALLER),
                        object_type_id: TX_COIN_TYPE,
                        data: [uid(i).as_slice(), &1000u64.to_le_bytes()].concat(),
                    })?;
                }
                Ok(())
            },
        )?;
        if let Some(guard) = &req.effect_guard {
            // One immutable TX_EFFECT_CHECK configuration is active for the
            // cold, rejecting and recovery transactions. Never unbind the hook
            // to make recovery succeed.
            activate_security_module(
                &mut runner,
                &guard.path,
                SYSTEM_HOOK_TX_EFFECT_CHECK_V1,
                None,
                2,
                true,
            )?;
        }
        if let Some(guard) = &req.call_guard {
            // Same system hook throughout: C entry 1 denies; ordinary entry 0
            // remains allowed for the cold and recovery transactions.
            activate_security_module(
                &mut runner,
                &guard.path,
                SYSTEM_HOOK_CALL_ENTER_V1,
                None,
                2,
                true,
            )?;
        }
        Ok::<_, DynError>(runner)
    };
    let engine = TxPlaneRv32Factory::interpreter_configuration();
    if engine.get("memory_backend").map(String::as_str) != Some(backend) {
        return Err("lifecycle backend differs from the declared request".into());
    }
    let mut deployment_runner = new_runner()?;
    let deployment = TransactionBuilder::deploy(
        1,
        DEFAULT_CONTRACT_ID,
        ArtifactFormat::RiscvElf32Le,
        code,
        metadata_placeholder_abi(),
    )
    .caller(CALLER)
    .resource_limit(GAS)
    .encode()?;
    deployment_runner.submit_transaction(&deployment)?;
    let (s, e, deploy) = execute_next(&mut deployment_runner, clock)?;
    if deploy.status != ReceiptStatus::Committed {
        return Err(format!(
            "G7 lifecycle deployment rejected: {:?}; {:?}",
            deploy.failure, deploy.trace
        )
        .into());
    }
    ensure_deployed_selected_entry(
        &deployment_runner,
        artifacts["g7_lifecycle_a"],
        "g7_lifecycle_a",
        "run",
    )?;
    let mut rows = vec![json!({"role":"deploy", "service_ns":e-s,
        "receipt":receipt_json(&deploy,&indexes,0,true)?,
        "state":deployment_runner.snapshot().durable_evidence()})];
    let snapshot = deployment_runner.snapshot();
    drop(deployment_runner);
    let mut runner = new_runner()?;
    runner.restore(&snapshot)?;
    let preparation_ns = ns(clock);
    let sequence_clock = Instant::now();
    let roles = [
        "cold",
        if req.scenario == 0 {
            "measure"
        } else {
            "failure"
        },
        "recovery",
    ];
    let mut ok = true;
    for (i, role) in roles.iter().enumerate() {
        #[cfg(all(
            feature = "e07-execution",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        riscv32_vm::e07_execution_probe::reset();
        let scenario = if *role == "failure" { req.scenario } else { 0 };
        #[cfg(all(feature = "foundation-e2e", feature = "workload-measurement"))]
        observer.clear();
        let before = runner.snapshot();
        submit_contract_with_objects(
            &mut runner,
            i as u64 + 2,
            artifacts["g7_lifecycle_a"],
            CALLER,
            GAS,
            "g7_lifecycle_a",
            "run",
            &scenario.to_le_bytes(),
            &dependencies,
            &[(FIRST_OBJECT + i as u64, 0, AccessMode::WriteDelete)],
        )?;
        let (s, e, receipt) = execute_next(&mut runner, sequence_clock)?;
        let execution_resources = resources();
        #[cfg(all(feature = "foundation-e2e", feature = "workload-measurement"))]
        let diagnostics = if req.diagnostics {
            json!({"terminal_workloads":observer.terminal_workloads(),"terminations":format!("{:?}",observer.terminations())})
        } else {
            Value::Null
        };
        #[cfg(not(all(feature = "foundation-e2e", feature = "workload-measurement")))]
        let diagnostics = Value::Null;
        let after = runner.snapshot();
        ok = (receipt.status == ReceiptStatus::Committed) == (*role != "failure");
        rows.push(json!({"role":role,"scenario":scenario,"gas_budget":GAS,
            "service_start_ns":s,"service_end_ns":e,"service_ns":e-s,
            "receipt":receipt_json(&receipt,&indexes,dependencies.len(),false)?,
            "before":before.durable_evidence(),"state":after.durable_evidence(),
            "rollback_equal":before.rollback_state_eq(&after),"execution_resources":execution_resources,"diagnostics":diagnostics,
            "fee_settlement":receipt.fee_settlement.as_ref().map(|f|json!({"gas_used":f.gas_used,"fee_amount":f.fee_amount}))}));
        if !ok {
            break;
        }
    }
    let sequence_ns = ns(sequence_clock);
    let cleanup = Instant::now();
    drop(runner);
    let deferred_cleanup_ns = ns(cleanup);
    let mut result = json!({"schema":"txplane.execution-lifecycle.sequence.v1","sequence_id":req.sequence_id,
        "terminal_status":if ok {"completed"} else {"unexpected-outcome"},"scenario":req.scenario,
        "compiled":super::execution_organization::build_info(),"engine":engine,
        "bpa_sha256":req.bpa_sha256,"kernel_sha256":req.kernel_sha256,
        "effect_guard_sha256":req.effect_guard.as_ref().map(|g| &g.sha256),
        "call_guard_sha256":req.call_guard.as_ref().map(|g| &g.sha256),
        "driver_sha256":hex_bytes(&Sha256::digest(std::fs::read(std::env::current_exe()?)?)),
        "member_artifact_ids":artifacts,"transactions":rows,"gas_budget":GAS,
        "cold_factory":"new-after-deployment-ledger-snapshot","readonly_preparation":"empty-factory-caches",
        "preparation_ns":preparation_ns,"sequence_ns":sequence_ns,"deferred_cleanup_ns":deferred_cleanup_ns,
        "full_sequence_ns":preparation_ns+sequence_ns+deferred_cleanup_ns,
        "resources_after_factory_drop":resources(),"qualification":"semantic-diagnostic-only"});
    if extended {
        result["schema"] = json!("txplane.execution-lifecycle.sequence.v2");
        result["memory_backend"] = json!(backend);
        result["coin_module_sha256"] = json!(req.coin_module.as_ref().map(|module| &module.sha256));
    }
    Ok(result)
}
pub(super) fn main(args: &[String]) -> Result<(), DynError> {
    if args.len() != 2 {
        return Err("usage: --execution-lifecycle-sequence REQUEST.json NEW-OUTPUT.json".into());
    }
    let bytes = std::fs::read(&args[0])?;
    let req: Request = serde_json::from_slice(&bytes)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[1])?;
    let mut result = produce(&req)?;
    result["request_sha256"] = json!(hex_bytes(&Sha256::digest(&bytes)));
    serde_json::to_writer_pretty(&mut output, &result)?;
    output.write_all(b"\n")?;
    if result["terminal_status"] != "completed" {
        return Err("G7 lifecycle failed; raw retained".into());
    }
    Ok(())
}
