//! Bounded POLICY and transaction-governed activation experiments.
//! Shared ledger/VM, receipt encoder and service clock; no host governance shortcut.
use super::{
    evidence::{checked_bytes, execute_next, receipt_json},
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;

mod e05_function;
mod e05_security;
mod governance;
mod journal;
mod policy;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    path: PathBuf,
    sha256: String,
}
impl Input {
    fn read(&self) -> Result<Vec<u8>, DynError> {
        checked_bytes(&self.path, &self.sha256)
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Scenario {
    #[serde(rename = "e05-function")]
    E05Function {
        bpa: Input,
        business: Input,
        function: Input,
    },
    #[serde(rename = "e05-security")]
    E05Security {
        bpa: Input,
        business: Input,
        security: Input,
        variant: String,
    },
    #[serde(rename = "policy")]
    Policy {
        bpa: Input,
        policy_elf: Input,
        route: String,
        outcome: String,
    },
    #[serde(rename = "governance")]
    Governance {
        bpa: Input,
        business: Input,
        function: Input,
        upgrade_kernel: Input,
        #[serde(default)]
        extra_kernel_activations: u32,
        #[serde(default)]
        extra_function_activations: u32,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    execution: protocol::ExecutionRequest,
    kernel: Input,
    samples: u32,
    #[serde(default)]
    stream: Option<journal::Limits>,
    scenario: Scenario,
}
impl Request {
    fn validate(&self) -> Result<(), DynError> {
        if matches!(
            self.scenario,
            Scenario::E05Function { .. } | Scenario::E05Security { .. }
        ) && !cfg!(feature = "foundation-e2e")
        {
            return Err("E05 requires foundation-e2e observation support".into());
        }
        let max = if self.stream.is_some() { 2048 } else { 64 };
        if self.schema != "txplane.authorization.request.v1" || !(2..=max).contains(&self.samples) {
            return Err("authorization schema/sample bound mismatch".into());
        }
        if let Some(limits) = &self.stream {
            limits.validate()?;
            if !matches!(self.scenario, Scenario::Governance { .. }) {
                return Err("stream requires governance".into());
            }
        }
        if self.execution.configuration["state_readbacks"]
            != "authorization-oracles-outside-service"
        {
            return Err("authorization oracle boundary must be explicitly recorded".into());
        }
        let mut common = self.execution.clone();
        common.configuration["state_readbacks"] = json!("endpoints-only");
        common.validate(42, false)?;
        if self.execution.stages()
            || self.execution.formal_loop()?
                != if self.stream.is_some() {
                    "reference-with-step-quiet"
                } else if self.execution.configuration["engine"]["memory_backend"] == "host-mmu" {
                    "host-bounded-segment"
                } else {
                    "reference-with-step"
                }
            || self.execution.static_validation()? != "full"
        {
            return Err("authorization v1 supports the reference configuration only".into());
        }
        if let Scenario::Policy { route, outcome, .. } = &self.scenario {
            if !matches!(route.as_str(), "root" | "child")
                || !matches!(outcome.as_str(), "builtin" | "allow" | "deny" | "escalate")
            {
                return Err("unsupported POLICY route/outcome".into());
            }
        }
        if let Scenario::Governance {
            extra_kernel_activations,
            extra_function_activations,
            ..
        } = &self.scenario
        {
            if *extra_kernel_activations > 4 || *extra_function_activations > 3 {
                return Err("at most four extra Kernel activations per bounded sequence".into());
            }
        }
        Ok(())
    }
}

pub(super) fn main(args: &[String]) -> Result<(), DynError> {
    if args == ["--capabilities"] {
        println!(
            "{}",
            json!({"schema":"txplane.authorization.capabilities.v1",
            "request_schema":"txplane.authorization.request.v1", "max_samples":64,
            "max_stream_samples":2048, "stream_schema":"txplane.governance-stream.v1",
            "policy":["root","child"], "governance":["FUNCTION","Kernel"],
            "e05_cases":if cfg!(feature="foundation-e2e") { vec!["e05-function","e05-security"] } else { vec![] },
            "e05_scope":"append-only FUNCTION and CALL_ENTER SECURITY activation with historical replay",
            "historical_replay":"canonical-transaction-bytes-from-pre-governance-snapshot",
            "unsupported":["POLICY-hot-update","SECURITY-binding-replacement-or-deactivation","FUNCTION-existing-binding-replacement","tail-admission"]})
        );
        return Ok(());
    }
    if args.len() != 2 {
        return Err("usage: --authorization-sequence REQUEST.json NEW-RESULT.json".into());
    }
    let bytes = std::fs::read(&args[0])?;
    if bytes.len() > 65536 {
        return Err("authorization request too large".into());
    }
    let request: Request = serde_json::from_slice(&bytes)?;
    request.validate()?;
    protocol::publish(
        Path::new(&args[1]),
        &bytes,
        &request.execution,
        "authorization",
        || {
            let kernel = request.kernel.read()?;
            let mut result = match &request.scenario {
                Scenario::E05Function {
                    bpa,
                    business,
                    function,
                } => e05_function::run(
                    &kernel,
                    &bpa.read()?,
                    &business.read()?,
                    &function.read()?,
                    &request.execution,
                )?,
                Scenario::E05Security {
                    bpa,
                    business,
                    security,
                    variant,
                } => e05_security::run(
                    &kernel,
                    &bpa.read()?,
                    &business.read()?,
                    &security.read()?,
                    variant,
                    &request.execution,
                )?,
                Scenario::Policy {
                    bpa,
                    policy_elf,
                    route,
                    outcome,
                } => policy::run(
                    &kernel,
                    &bpa.read()?,
                    &policy_elf.read()?,
                    route,
                    outcome,
                    request.samples,
                )?,
                Scenario::Governance {
                    bpa,
                    business,
                    function,
                    upgrade_kernel,
                    extra_kernel_activations,
                    extra_function_activations,
                } => governance::run(
                    &kernel,
                    &upgrade_kernel.read()?,
                    &bpa.read()?,
                    &business.read()?,
                    &function.read()?,
                    request.samples,
                    *extra_kernel_activations,
                    *extra_function_activations,
                    &request.execution,
                    request
                        .stream
                        .clone()
                        .map(|limits| (Path::new(&args[1]).with_extension("segments"), limits)),
                )?,
            };
            result["caller"] = json!(42);
            result["backend"] = json!("TxPlaneRv32");
            result["fallback_count"] = json!(0);
            result["process_id"] = json!(std::process::id());
            result["driver_sha256"] = json!(hex_bytes(&Sha256::digest(std::fs::read(
                std::env::current_exe()?
            )?)));
            result["diagnostic"] = json!(false);
            result["terminal_status"] = json!("completed");
            result["unavailable_metrics"] = json!({"module_only_ns":"service covers complete transaction; no invented POLICY-only duration",
            "tails":"requires separate sample/stability admission", "candidate_background_ns":"not observed separately"});
            Ok(result)
        },
    )
}

fn deploy(
    runner: &mut TransactionRunner<VmRouter>,
    code: &[u8],
    id: u64,
    tx: u64,
) -> Result<(), DynError> {
    let bytes = TransactionBuilder::deploy(
        tx,
        id,
        ArtifactFormat::RiscvElf32Le,
        code.to_vec(),
        metadata_placeholder_abi(),
    )
    .caller(42)
    .resource_limit(8_000_000)
    .encode()?;
    runner.submit_transaction(&bytes)?;
    ensure_committed(
        "authorization deployment",
        &runner.run_next().ok_or("missing deploy receipt")?,
    )
}

fn encode(
    runner: &TransactionRunner<VmRouter>,
    tx: u64,
    contract: u64,
    module: &str,
    function: &str,
    objects: &[(u64, u64, AccessMode)],
    dependencies: &[u64],
) -> Result<Vec<u8>, DynError> {
    encode_payload(
        runner,
        tx,
        contract,
        module,
        function,
        objects,
        dependencies,
        &[],
    )
}

fn encode_payload(
    runner: &TransactionRunner<VmRouter>,
    tx: u64,
    contract: u64,
    module: &str,
    function: &str,
    objects: &[(u64, u64, AccessMode)],
    dependencies: &[u64],
    payload: &[u8],
) -> Result<Vec<u8>, DynError> {
    let gas = runner.gas_object(90).ok_or("missing gas")?;
    let mut builder = TransactionBuilder::new(tx, contract)
        .caller(42)
        .resource_limit(8_000_000)
        .gas_payment(90, 1)
        .expected_gas_version(gas.version)
        .arguments(encode_prelink_call_arguments(module, function, payload));
    for (id, version, access) in objects {
        builder = builder.object(*id, *version, *access);
    }
    for id in dependencies {
        builder = builder.contract_dependency(*id);
    }
    Ok(builder.encode()?)
}

fn execute(
    runner: &mut TransactionRunner<VmRouter>,
    bytes: &[u8],
    ids: &BTreeMap<u64, usize>,
    deps: usize,
    clock: Instant,
    phase: &str,
) -> Result<(Value, crate::abi::TransactionReceipt), DynError> {
    let before = runner.gas_object(90).ok_or("missing gas")?.clone();
    runner.submit_transaction(bytes)?;
    let (start, end, receipt) = execute_next(runner, clock)?;
    let after = runner.gas_object(90).ok_or("missing gas after execution")?;
    let conserved = match &receipt.fee_settlement {
        Some(fee) => {
            before.balance.checked_sub(after.balance) == Some(fee.fee_amount)
                && fee.gas_used == receipt.resource_usage.gas_consumed
                && after.version == before.version + 1
        }
        None => receipt.status != ReceiptStatus::Committed && &before == after,
    };
    if !conserved {
        return Err("fee/version conservation failed".into());
    }
    let row = json!({"phase":phase,"service_start_ns":start,"service_end_ns":end,
        "service_ns":end-start,"transaction_hex":hex_bytes(bytes),
        "transaction_sha256":hex_bytes(&Sha256::digest(bytes)),
        "semantic_sha256":hex_bytes(&receipt_semantic_digest(&receipt)),
        "gas_before":{"version":before.version,"balance":before.balance},
        "gas_after":{"version":after.version,"balance":after.balance},
        "receipt":receipt_json(&receipt,ids,deps,false)?});
    Ok((row, receipt))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(samples: u32) -> Value {
        let mut configuration = protocol::configuration(42, false);
        configuration["state_readbacks"] = json!("authorization-oracles-outside-service");
        json!({"schema":"txplane.authorization.request.v1","samples":samples,
            "execution":{"logical_sequence_id":"unit","attempt_id":1,"configuration":configuration},
            "kernel":{"path":"kernel","sha256":"hash"},
            "scenario":{"kind":"policy","route":"root","outcome":"allow",
                "bpa":{"path":"bpa","sha256":"hash"},"policy_elf":{"path":"elf","sha256":"hash"}}})
    }

    #[test]
    fn streaming_requires_governance_quiet_loop_and_positive_budget() {
        let mut data = request(2048);
        data["stream"] = json!({"segment_transactions":128,"max_duration_ms":3600000,
            "max_rss_kib":524288,"max_output_bytes":268435456,"max_history_ids":20000});
        assert!(
            serde_json::from_value::<Request>(data.clone())
                .unwrap()
                .validate()
                .is_err()
        );
        let input = json!({"path":"input","sha256":"hash"});
        data["scenario"] = json!({"kind":"governance","bpa":input,"business":input,"function":input,"upgrade_kernel":input});
        data["execution"]["configuration"]["engine"]["interpreter_loop"] =
            json!("reference-with-step-quiet");
        data["execution"]["configuration"]["engine"]["vm_logging"] = json!("quiet");
        assert!(
            serde_json::from_value::<Request>(data.clone())
                .unwrap()
                .validate()
                .is_ok()
        );
        data["stream"]["segment_transactions"] = json!(0);
        assert!(
            serde_json::from_value::<Request>(data)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn bounded_samples_and_configuration_fail_closed() {
        for samples in [0, 1, 65, u32::MAX] {
            assert!(
                serde_json::from_value::<Request>(request(samples))
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        assert!(
            serde_json::from_value::<Request>(request(64))
                .unwrap()
                .validate()
                .is_ok()
        );
        for (field, value) in [("route", "host"), ("outcome", "unknown")] {
            let mut data = request(2);
            data["scenario"][field] = json!(value);
            assert!(
                serde_json::from_value::<Request>(data)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        let mut data = request(2);
        data["execution"]["configuration"]["candidate_background"] = json!(false);
        assert!(
            serde_json::from_value::<Request>(data)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn reject_unknown_fields_and_unsupported_scenario() {
        let mut data = request(2);
        data["scenario"]["hot_update"] = json!(true);
        assert!(serde_json::from_value::<Request>(data).is_err());
        let mut data = request(2);
        data["scenario"]["kind"] = json!("host-governance");
        assert!(serde_json::from_value::<Request>(data).is_err());
    }
}
