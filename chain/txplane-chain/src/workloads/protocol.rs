//! Host-only execution protocol. This does not change guest wire or receipt ABI.
use super::{Digest, DynError, Sha256, TxPlaneRv32Factory, evidence::checked_bytes, hex_bytes};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs::OpenOptions, io::Write, path::Path};

pub(super) const SCHEMA: &str = "txplane.measurement.sequence.v2";
pub(super) const DEFINED_WRITER: &str = "defined-writer-v1";
pub(super) const CAPABILITIES: &[&str] = &[
    "execution-configuration-v1",
    "logical-operation-and-attempt-v1",
    "transaction-role-and-receipt-v1",
    "same-process-factory-and-ledger",
    "monotonic-service-and-sequence-ns",
    "frozen-artifact-inputs",
    "observed-member-load-set",
    "optional-host-stages-v1",
    "formal-loop-comparison-v1",
    "verified-arc-validation-comparison-v1",
    "optional-e06-clocks-v1",
    "optional-e06-host-execution-v1",
    "optional-e06-cold-rebuild-v1",
    "optional-e06-guest-symbols-and-host-service-v1",
    "optional-e06-byte-transport-v1",
    "optional-e06-execution-partition-v1",
    "optional-e06-symbol-timing-diagnostic-v1",
    "optional-e06-caller-context-v1",
];

/// A first-invoke sequence executes a hidden deployment before every fresh
/// invocation, while publishing only the first deployment plus all invokes.
/// Keep the instrumentation rows aligned with that published transaction list:
/// retain the first deployment row and the invoke row from each subsequent
/// deployment/invoke pair.
#[cfg(feature = "workload-measurement")]
fn retain_first_invoke_rows<T>(
    rows: Vec<T>,
    published_transactions: usize,
) -> Result<Vec<T>, DynError> {
    let expected = published_transactions
        .checked_sub(1)
        .and_then(|invokes| invokes.checked_mul(2))
        .ok_or("invalid first-invoke transaction count")?;
    if rows.len() == published_transactions {
        return Ok(rows);
    }
    if rows.len() != expected {
        return Err("first-invoke instrumentation transaction mismatch".into());
    }
    Ok(rows
        .into_iter()
        .enumerate()
        .filter_map(|(index, row)| (index == 0 || index % 2 == 1).then_some(row))
        .collect())
}

fn workload_capabilities(mode: &str) -> Vec<&'static str> {
    let mut result = CAPABILITIES.to_vec();
    // Workload capability versions describe the frozen workload semantics, not
    // the version of its host request/envelope encoding.
    if mode == "authorization" {
        result.truncate(7); // no optional stage/loop/static-validation variants in this matrix
        result.push("policy-and-governance-sequence-v1");
    } else if mode == "domain" {
        result.extend([
            "domain-tradeoff-sequence-v1",
            "shared-group-memory-v1",
            "expected-rejection-recovery",
            "cold-instance-identities-v1",
            "process-cpu-ns-v1",
        ]);
    } else if mode == "t6" {
        result.push("t6-scan-sequence-v1");
    } else {
        result.extend([
            "workload-sequence-v1",
            "separate-state-diagnostic",
            "expected-rejection-recovery",
            "bounded-zero-object-set-v1",
            "bounded-open-arrival-v1",
        ]);
    }
    if mode == "workload" && cfg!(feature = "workload-measurement") {
        result.push("optional-e06-lifecycle-v1");
        result.push("optional-e06-deployment-proof-v1");
    }
    if !cfg!(feature = "workload-measurement") {
        result.retain(|c| {
            !c.starts_with("optional-e06-")
                && !matches!(
                    *c,
                    "observed-member-load-set"
                        | "optional-host-stages-v1"
                        | "verified-arc-validation-comparison-v1"
                        | "separate-state-diagnostic"
                )
        });
    }
    result
}

fn observer_build() -> Value {
    // Read each crate's own cfg, including features unified by Cargo dependencies.
    json!({"chain": cfg!(any(feature = "workload-measurement", feature = "foundation-e2e")),
        "vm": riscv32_vm::EXECUTION_OBSERVATION_COMPILED,
        "host_cost": txplane_abi::support::HOST_COST_OBSERVATION_COMPILED})
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExecutionRequest {
    /// Stable across infrastructure retries; never derived from a transaction ID.
    pub logical_sequence_id: String,
    /// Infrastructure retry ordinal; each attempt starts a fresh ledger/factory.
    pub attempt_id: u32,
    pub configuration: Value,
}

pub(super) fn configuration(caller: u64, diagnostic: bool) -> Value {
    let mut value = json!({"abi_suite_id": txplane_abi::suite::stable_v1::SUITE_ID, "engine": TxPlaneRv32Factory::interpreter_configuration_for_memory_backend(super::sequence_backend::selected()),
        "trace_level": "LINEAGE", "probe_policy": "workload-measurement",
        "state_readbacks": if diagnostic {"per-transaction-diagnostic"} else {"endpoints-only"},
        "security_invocation_observer": if diagnostic {"bounded-pic-transitions-and-config-loads-v1"} else {"disabled"},
        "function_invocation_observer": if diagnostic {"bounded-pic-transitions-and-sha256-v1"} else {"disabled"},
        "user_execution_observer": if diagnostic {"retired-memory-zlib-candidate-and-oog-v1"} else {"disabled"},
        "receipt_buffer_limit": 4096, "vm_residency": "not-assumed", "fee_terms_id": 1,
        "gas_price": 1, "caller": caller, "candidate_background": true,
        "retired_backing_eviction": false, "fallback_policy": "reject", "itext": false});
    if !cfg!(feature = "workload-measurement") {
        value["probe_policy"] = json!("production-no-observers");
        value["observer_build"] = observer_build();
    }
    value
}

fn host_backend() -> bool {
    super::sequence_backend::selected()
        == riscv32_vm::core::memory_backend::MemoryBackendKind::HostMmu
}

fn supported_formal_loops() -> Vec<&'static str> {
    if host_backend() {
        vec!["host-bounded-segment", "reference-with-step-quiet"]
    } else if cfg!(feature = "workload-measurement") {
        vec![
            "reference-with-step",
            "reference-with-step-quiet",
            "formal-specialized-quiet",
        ]
    } else {
        vec!["reference-with-step", "reference-with-step-quiet"]
    }
}

fn execution_partition_symbols(value: &Value) -> Result<(&str, &str), DynError> {
    let object = value
        .as_object()
        .ok_or("invalid execution partition binding")?;
    let symbols = value["kernel_symbols"]
        .as_object()
        .ok_or("missing partition symbols")?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "kernel_symbols" | "symbol_timing" | "caller_context"
        )
    }) || symbols.len() != 2
        || object
            .get("symbol_timing")
            .is_some_and(|value| value != "exclusive-diagnostic-v1")
        || object
            .get("caller_context")
            .is_some_and(|value| value != "verified-calls-v1")
    {
        return Err("unknown execution partition binding fields".into());
    }
    let path = symbols
        .get("path")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("invalid partition symbol path")?;
    let hash = symbols
        .get("sha256")
        .and_then(Value::as_str)
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or("invalid partition symbol hash")?;
    Ok((path, hash))
}

impl ExecutionRequest {
    #[cfg(feature = "workload-measurement")]
    pub fn validate_domain(&self, probe: &str) -> Result<(), DynError> {
        let mut base = self.clone();
        if probe == "count" {
            if self.configuration["domain_probe"] != "count-v1"
                || self.configuration["user_execution_observer"]
                    != "counted-control-transfers-and-views-v1"
            {
                return Err("domain count probe configuration mismatch".into());
            }
            base.configuration
                .as_object_mut()
                .ok_or("configuration must be an object")?
                .remove("domain_probe");
            base.configuration["user_execution_observer"] = json!("disabled");
        }
        base.validate(42, probe == "trace")
    }
    #[cfg(feature = "workload-measurement")]
    pub fn validate_long_run(&self, receipt_limit: usize) -> Result<(), DynError> {
        if self.e06_clocks() {
            return Err("E06 clocks use bounded sequence mode, not long-run mode".into());
        }
        let mut bounded = self.clone();
        if bounded.configuration["receipt_buffer_limit"] != json!(receipt_limit) {
            return Err("long-run receipt bound differs from segment size".into());
        }
        bounded.configuration["receipt_buffer_limit"] =
            configuration(42, false)["receipt_buffer_limit"].clone();
        bounded.validate(42, false)
    }
    pub fn static_validation(&self) -> Result<&str, DynError> {
        match self.configuration.get("static_validation") {
            None => Ok("full"),
            Some(value) if value.as_str() == Some("verified-arc-identity") => {
                Ok("verified-arc-identity")
            }
            _ => Err("unsupported static validation configuration".into()),
        }
    }
    pub fn formal_loop(&self) -> Result<&str, DynError> {
        match self.configuration["engine"]["interpreter_loop"].as_str() {
            Some(mode) if supported_formal_loops().contains(&mode) => Ok(mode),
            _ => Err("unsupported interpreter loop; no fallback".into()),
        }
    }

    fn actual_configuration(&self, caller: u64, diagnostic: bool) -> Result<Value, DynError> {
        let mut result = configuration(caller, diagnostic);
        if self.configuration.get("e06_transport").is_some() {
            // The existing copy experiment replaces GuestMemory byte transport,
            // not Host-MMU aliases. Never label Host execution as that baseline.
            if host_backend() {
                return Err("E06 byte transport requires software-mmu; no fallback".into());
            }
            if diagnostic
                || !self.e06_clocks()
                || !matches!(
                    self.configuration["host_stage_probe"].as_str(),
                    Some("coarse-v1" | "count")
                )
                || self.formal_loop()? != "reference-with-step-quiet"
            {
                return Err("E06 transport requires clocked, staged reference-quiet execution; no diagnostic mixing".into());
            }
            #[cfg(feature = "e06-transport")]
            {
                let value = &self.configuration["e06_transport"];
                riscv32_vm::core::e06_transport::Mode::parse(
                    value.as_str().ok_or("invalid transport")?,
                )?;
                result["e06_transport"] = value.clone();
            }
            #[cfg(not(feature = "e06-transport"))]
            return Err("rebuild with explicit e06-transport feature; no fallback".into());
        }
        if self.configuration.get("e06_diagnostics").is_some() {
            if !diagnostic {
                return Err("E06 fine diagnostics require separate diagnostic execution".into());
            }
            #[cfg(feature = "workload-measurement")]
            {
                let value = &self.configuration["e06_diagnostics"];
                super::e06_diagnostics::Config::parse(value)?;
                result["e06_diagnostics"] = value.clone();
            }
            #[cfg(not(feature = "workload-measurement"))]
            return Err("E06 diagnostics require workload-measurement".into());
        }
        if let Some(value) = self.configuration.get("e06_execution_partition") {
            if !cfg!(feature = "workload-measurement")
                || diagnostic
                || !self.e06_clocks()
                || self.configuration.get("e06_diagnostics").is_some()
                || !matches!(
                    self.configuration["host_stage_probe"].as_str(),
                    Some("coarse-v1" | "trace")
                )
            {
                return Err(
                    "execution partition requires separate clocked stage spans and symbol binding"
                        .into(),
                );
            }
            execution_partition_symbols(value)?;
            result["e06_execution_partition"] = value.clone();
        }
        if self.e06_clocks() {
            result["cost_measurement"] = json!("e06-clock-v1");
        }
        if let Some(value) = self.configuration.get("e06_path_proof") {
            if value != "deployment-v1"
                || diagnostic
                || !cfg!(feature = "workload-measurement")
                || !matches!(
                    self.configuration["host_stage_probe"].as_str(),
                    Some("count" | "coarse-v1" | "trace")
                )
            {
                return Err(
                    "deployment proof requires explicit count/trace measurement profile".into(),
                );
            }
            result["e06_path_proof"] = value.clone();
        }
        if let Some(value) = self.configuration.get("host_execution_diagnostics") {
            if value != "thread-perf-v1"
                || !self.e06_clocks()
                || diagnostic
                || !cfg!(all(feature = "workload-measurement", target_os = "linux"))
            {
                return Err(
                    "host execution diagnostics require explicit Linux E06 clocked execution"
                        .into(),
                );
            }
            result["host_execution_diagnostics"] = value.clone();
        }
        if self.cold_rebuild() {
            result["execution_condition"] = json!("cold-rebuild-v1");
        }
        if let Some(probe) = self.configuration.get("domain_probe") {
            if diagnostic || probe != "count-v1" {
                return Err("invalid domain count probe".into());
            }
            result["domain_probe"] = probe.clone();
            result["user_execution_observer"] = json!("counted-control-transfers-and-views-v1");
        }
        if self.static_validation()? != "full" {
            result["static_validation"] = json!(self.static_validation()?);
        }
        let mode = self.formal_loop()?;
        result["engine"]["interpreter_loop"] = json!(mode);
        if matches!(
            mode,
            "reference-with-step-quiet" | "formal-specialized-quiet"
        ) {
            result["engine"]["vm_logging"] = json!("quiet");
        }
        Ok(result)
    }

    pub fn stages(&self) -> bool {
        matches!(
            self.configuration["host_stage_probe"].as_str(),
            Some("coarse-v1" | "count" | "trace")
        )
    }

    pub fn e06_clocks(&self) -> bool {
        self.configuration.get("cost_measurement") == Some(&json!("e06-clock-v1"))
    }

    pub fn cold_rebuild(&self) -> bool {
        self.configuration.get("execution_condition") == Some(&json!("cold-rebuild-v1"))
    }

    pub fn validate(&self, caller: u64, diagnostic: bool) -> Result<(), DynError> {
        if !cfg!(feature = "workload-measurement")
            && (diagnostic
                || self.configuration.get("host_stage_probe").is_some()
                || [
                    "cost_measurement",
                    "e06_diagnostics",
                    "e06_execution_partition",
                    "e06_transport",
                    "execution_condition",
                ]
                .iter()
                .any(|key| self.configuration.get(*key).is_some())
                || self.static_validation()? != "full"
                || self.formal_loop()? == "formal-specialized-quiet"
                || observer_build() != json!({"chain": false, "vm": false, "host_cost": false}))
        {
            return Err("production sequence requires a build without observers, the reference loop and full validation".into());
        }
        if self.configuration.get("domain_probe").is_some() {
            return Err("count probe requires the versioned domain sequence".into());
        }
        if self.logical_sequence_id.is_empty()
            || self.logical_sequence_id.len() > 256
            || self.logical_sequence_id.chars().any(char::is_control)
            || self.attempt_id == 0
        {
            return Err("invalid logical sequence / attempt identity".into());
        }
        let mut expected = self.actual_configuration(caller, diagnostic)?;
        if self.cold_rebuild()
            && (diagnostic
                || !self.e06_clocks()
                || !matches!(
                    self.configuration["host_stage_probe"].as_str(),
                    Some("coarse-v1" | "count")
                ))
        {
            return Err(
                "cold baseline requires E06 clocks and stages, no instruction diagnostics".into(),
            );
        }
        if diagnostic && self.e06_clocks() {
            return Err("E06 clocks must be separate from instruction diagnostics".into());
        }
        if self.stages() && !diagnostic {
            expected["host_stage_probe"] = self.configuration["host_stage_probe"].clone();
        }
        if self.configuration != expected {
            return Err("unsupported execution configuration; inspect --capabilities (no implicit fallback)".into());
        }
        Ok(())
    }
}

fn expected_vm_observer(mode: &str) -> bool {
    (cfg!(any(feature = "e07-probe-count", feature = "e07-probe-trace"))
        && (matches!(mode, "--private-reset-sequence" | "--ipc-object-sequence")
            || (cfg!(feature = "e07-execution")
                && matches!(mode, "--execution-organization-sequence" | "--execution-lifecycle-sequence"))))
        // Boundary clocks are a separately declared G2 diagnostic build. They
        // never authorize observers on ordinary production sequence entrypoints.
        || (cfg!(feature = "e07-phase-timing") && mode == "--ipc-object-sequence")
}

#[test]
fn g2_observer_admission_is_specific_to_the_declared_experiment() {
    assert_eq!(expected_vm_observer("--ipc-object-sequence"), cfg!(any(
        feature = "e07-probe-count", feature = "e07-probe-trace", feature = "e07-phase-timing"
    )));
    assert_eq!(expected_vm_observer("--private-reset-sequence"), cfg!(any(
        feature = "e07-probe-count", feature = "e07-probe-trace"
    )));
    assert!(!expected_vm_observer("--workload-sequence"));
    assert!(!expected_vm_observer("--domain-sequence"));
}

pub(super) fn check_environment(
    mode: &str,
) -> Result<super::runtime_configuration::Selection, DynError> {
    if !cfg!(feature = "workload-measurement")
        && observer_build()
            != json!({"chain": false, "vm": expected_vm_observer(mode), "host_cost": false})
    {
        return Err("production sequence cannot use transitive observation features".into());
    }
    // Environment-controlled prelink/watchpoint/I-text settings must not silently
    // override the recorded profile. Presence, including an empty value, is rejected.
    if let Some((key, _)) = std::env::vars_os().find(|(key, _)| {
        key.to_str().is_some_and(|key| {
            // Sidecars are admitted only by their opt-in binary and active session.
            #[cfg(feature = "e06-clock-export")]
            if crate::e06_clocks::active()
                && (key == "TXPLANE_E06_CLOCKS"
                    || (cfg!(feature = "transaction-breakdown")
                        && matches!(key, "TXPLANE_E06_FINE" | "TXPLANE_E06_SYMBOLS"))
                    || (cfg!(feature = "e06-sparse")
                        && matches!(
                            key,
                            "TXPLANE_E06_MAP" | "TXPLANE_E06_GROUP" | "TXPLANE_E06_HOST_SPANS"
                        )))
            {
                return false;
            }
            (key.starts_with("TXPLANE_")
                && !matches!(
                    key,
                    "TXPLANE_MEMORY_BACKEND"
                        | "TXPLANE_RUNTIME_MANIFEST"
                        | "TXPLANE_RUNTIME_MANIFEST_SHA256"
                ))
                || key == "RISCV_ITEXT"
        })
    }) {
        return Err(format!(
            "unrecorded execution environment override: {}",
            key.to_string_lossy()
        )
        .into());
    }
    super::runtime_configuration::Selection::from_environment()
}

pub(super) fn capabilities(mode: &str) -> Value {
    json!({"schema": "txplane.measurement.capabilities.v2", "producer": "txplane-chain::workloads",
        "mode": mode, "request_schema": if mode == "domain" {"txplane.domain-sequence.request.v1"} else if mode == "t6" {"txplane.t6-sequence.request.v2"} else {"txplane.workload-sequence.request.v2"},
        "envelope_schema": SCHEMA, "capabilities": workload_capabilities(mode),
        "runtime_configuration_schema": super::runtime_configuration::SCHEMA,
        "configuration": configuration(42, false), "max_transactions": if mode == "domain" {1089} else {4096},
        "supported_roles": if mode == "t6" {vec!["deploy", "warmup", "measure"]}
            else if mode == "domain" {vec!["deploy", "warmup", "measure", "recovery", "seed-deploy"]}
            else {vec!["deploy", "warmup", "measure", "recovery"]},
        "caller_policy": if mode == "t6" || mode == "domain" {"fixed-42"} else {"genesis-selected-42-or-659918"},
        "state_diagnostics": cfg!(feature = "workload-measurement"),
        "activation_policy": if mode == "t6" {"none"} else if mode == "workload" && cfg!(feature = "workload-measurement") {"host-setup-before-clock-or-explicit-lifecycle-v2"} else {"host-setup-before-clock"},
        "supported_formal_loops": supported_formal_loops(),
        "supported_static_validation": if cfg!(feature = "workload-measurement") {
            vec!["full", "verified-arc-identity"]
        } else { vec!["full"] },
        "unsupported": ["non-stable-v1-suite", if host_backend() {"software-mmu"} else {"hardware-mmu"}, "multi-caller",
            "arbitrary-multi-object-genesis", "governance-transaction-sequence", "resident-vm-claim"]})
}

pub(super) fn timing_policy() -> Value {
    json!({"service": "run_next-only", "throughput": "first-measured-input-resolution-through-last-measured-run_next",
        "numerator": "measure-role-committed-only", "rejections": "reported-separately",
        "excluded_roles": ["deploy", "warmup", "recovery"],
        "serialization": "after-sequence", "process_wall_time": "diagnostic-only"})
}

#[cfg(feature = "workload-measurement")]
fn deployment_proof_request(
    request: &[u8],
    execution: &ExecutionRequest,
    mode: &str,
) -> Result<Option<(Value, Value)>, DynError> {
    let request: Value = serde_json::from_slice(request)?;
    if execution.configuration.get("e06_path_proof").is_none() {
        if request.get("e06_path_registry").is_some()
            || request.get("e06_deployment_input").is_some()
        {
            return Err("unrequested deployment proof binding".into());
        }
        return Ok(None);
    }
    if mode != "workload"
        || request
            .get("e06_first_invoke_sequence")
            .is_some_and(|v| !v.is_null())
        || request.get("arrival").is_some_and(|v| !v.is_null())
    {
        return Err("deployment proof currently requires bounded continuous workload".into());
    }
    let registry = &request["e06_path_registry"];
    let input = &request["e06_deployment_input"];
    let valid_hash = |v: &Value| {
        v.as_str().is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    };
    if registry.as_object().map_or(0, |v| v.len()) != 7
        || registry["schema"] != "txplane.e06-deployment-registry.v2"
        || registry["scope"] != "deployment-only"
        || registry["paths"]
            != json!([
                "chain.deploy_validate",
                "chain.deploy_normalize",
                "chain.deploy_publish"
            ])
        || [
            "driver_sha256",
            "kernel_sha256",
            "source_files_sha256",
            "runner_source_sha256",
        ]
        .iter()
        .any(|k| !valid_hash(&registry[k]))
        || registry["runner_source_sha256"]
            != json!(hex_bytes(&Sha256::digest(include_bytes!(
                "../chain/execution_core.rs"
            ))))
        || registry["kernel_sha256"] != request["kernel_sha256"]
    {
        return Err("invalid deployment registry or compiled source/Kernel binding".into());
    }
    if input.as_object().map_or(0, |v| v.len()) != 3
        || !valid_hash(&input["artifact_sha256"])
        || input["artifact_sha256"] != request["bpa_sha256"]
        || !matches!(input["kind"].as_str(), Some("single" | "bpa"))
        || !input["member_count"]
            .as_u64()
            .is_some_and(|n| (1..=4096).contains(&n))
        || (input["kind"] == "single" && input["member_count"] != 1)
    {
        return Err("invalid frozen deployment input".into());
    }
    Ok(Some((registry.clone(), input.clone())))
}

/// Reserve output before execution; never truncate a report, input or symlink.
/// All JSON enrichment/encoding is outside the service and measurement windows.
pub(super) fn publish(
    path: &Path,
    request_bytes: &[u8],
    execution: &ExecutionRequest,
    mode: &str,
    produce: impl FnOnce() -> Result<Value, DynError>,
) -> Result<(), DynError> {
    if mode == "authorization" && execution.e06_clocks() {
        return Err("authorization sequence does not advertise E06 clocks".into());
    }
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    #[cfg(feature = "workload-measurement")]
    let deployment_proof = deployment_proof_request(request_bytes, execution, mode)?;
    #[cfg(feature = "e06-transport")]
    let transport_session = execution
        .configuration
        .get("e06_transport")
        .map(|value| {
            let mode = riscv32_vm::core::e06_transport::Mode::parse(
                value.as_str().ok_or("invalid transport")?,
            )?;
            riscv32_vm::core::e06_transport::Session::start(mode)
        })
        .transpose()?;
    #[cfg(feature = "workload-measurement")]
    let _symbols = if let Some(value) = execution.configuration.get("e06_diagnostics") {
        let config = super::e06_diagnostics::Config::parse(value)?;
        let bytes = checked_bytes(
            &config.kernel_symbols.path.into(),
            &config.kernel_symbols.sha256,
        )?;
        Some(riscv32_vm::core::workload_observation::guest::SymbolSession::start(&bytes)?)
    } else if let Some(value) = execution.configuration.get("e06_execution_partition") {
        let (path, hash) = execution_partition_symbols(value)?;
        let bytes = checked_bytes(&path.into(), hash)?;
        Some(
            if value.get("symbol_timing").is_some() || value.get("caller_context").is_some() {
                riscv32_vm::core::workload_observation::guest::SymbolSession::start_with_symbol_timing(
                &bytes,
            )?
            } else {
                riscv32_vm::core::workload_observation::guest::SymbolSession::start(&bytes)?
            },
        )
    } else {
        None
    };
    #[cfg(feature = "workload-measurement")]
    let symbol_metadata = execution.configuration["e06_execution_partition"]
        .get("symbol_timing")
        .map(|_| {
            _symbols
                .as_ref()
                .expect("validated Kernel symbol session")
                .symbols()
        });
    #[cfg(feature = "workload-measurement")]
    let caller_helpers = execution.configuration["e06_execution_partition"]
        .get("caller_context")
        .map(|_| {
            _symbols
                .as_ref()
                .expect("validated caller symbol session")
                .caller_context_helper_ids()
        });
    #[cfg(feature = "workload-measurement")]
    let _cold = execution
        .cold_rebuild()
        .then(crate::workload_stages::ColdRebuild::start);
    #[cfg(feature = "workload-measurement")]
    let cost_session = execution
        .e06_clocks()
        .then(super::cost_measurement::Session::start)
        .transpose()?;
    #[cfg(all(feature = "workload-measurement", target_os = "linux"))]
    let host_session = execution
        .configuration
        .get("host_execution_diagnostics")
        .map(|_| super::host_execution_diagnostics::Session::start())
        .transpose()?;
    #[cfg(feature = "workload-measurement")]
    let stage_session = execution.stages().then(|| {
        if execution.configuration["host_stage_probe"] == "count" {
            crate::workload_stages::Session::start_count()
        } else if let Some(helpers) = &caller_helpers {
            crate::workload_stages::Session::start_caller_context(
                symbol_metadata.as_ref().map(Vec::len),
                helpers.clone(),
            )
        } else if let Some(symbols) = &symbol_metadata {
            crate::workload_stages::Session::start_symbols(symbols.len())
        } else {
            crate::workload_stages::Session::start()
        }
    });
    #[cfg(feature = "workload-measurement")]
    if deployment_proof.is_some() {
        crate::workload_stages::enable_deployment_proof();
    }
    #[cfg(feature = "workload-measurement")]
    let reset_session = (execution.e06_clocks()
        || execution.configuration.get("e06_diagnostics").is_some()
        || cfg!(all(
            any(
                feature = "e07-lifetime-retain",
                feature = "e07-lifetime-reclaim"
            ),
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        )))
    .then(riscv32_vm::core::workload_observation::reset::Session::start);
    #[cfg(all(feature = "workload-measurement", feature = "mmu-flow-profile"))]
    let _ = super::mmu_sequence_profile::take();
    let result = produce();
    #[cfg(feature = "e06-transport")]
    let transport = transport_session.map(|s| s.finish());
    #[cfg(feature = "workload-measurement")]
    let mut stages = stage_session.map(crate::workload_stages::Session::finish);
    #[cfg(feature = "workload-measurement")]
    let reset_rows =
        reset_session.map(riscv32_vm::core::workload_observation::reset::Session::finish);
    #[cfg(feature = "workload-measurement")]
    let mut clocks = cost_session.map(super::cost_measurement::Session::finish);
    #[cfg(all(feature = "workload-measurement", target_os = "linux"))]
    let host_diagnostics = host_session.map(super::host_execution_diagnostics::Session::finish);
    let mut value = result.as_ref().cloned().unwrap_or_else(|error| {
        json!({
        "terminal_status": "infrastructure-fail", "error": error.to_string()})
    });
    #[cfg(feature = "workload-measurement")]
    if result.is_ok() && value.get("fresh_session_ids").is_some() {
        let published_transactions = value["transactions"]
            .as_array()
            .ok_or("missing first-invoke transactions")?
            .len();
        if let Some(rows) = stages.take() {
            stages = Some(retain_first_invoke_rows(rows, published_transactions)?);
        }
        if let Some(mut clock_rows) = clocks.take() {
            if let Some(rows) = clock_rows
                .get_mut("transactions")
                .and_then(Value::as_array_mut)
            {
                *rows = retain_first_invoke_rows(std::mem::take(rows), published_transactions)?;
            }
            clocks = Some(clock_rows);
        }
    }
    value["schema"] = json!(SCHEMA);
    if let Some(runtime) = super::runtime_configuration::metadata() {
        value["runtime_configuration"] = runtime;
    }
    #[cfg(all(feature = "workload-measurement", feature = "mmu-flow-profile"))]
    {
        value["mmu_profile"] = json!({"scope": "separate diagnostic execution; not production timing",
            "transactions": super::mmu_sequence_profile::take()});
    }
    value["execution_request"] = json!(execution);
    value["request_sha256"] = json!(hex_bytes(&Sha256::digest(request_bytes)));
    #[cfg(feature = "workload-measurement")]
    if let Some((registry, input)) = deployment_proof {
        if registry["driver_sha256"] != value["driver_sha256"]
            || registry["kernel_sha256"] != value["kernel_sha256"]
        {
            return Err("deployment proof differs from executing driver/Kernel".into());
        }
        value["e06_path_registry"] = registry;
        value["e06_deployment_input"] = input;
    }
    #[cfg(feature = "workload-measurement")]
    if let Some(symbols) = symbol_metadata {
        value["execution_symbol_timing"] = json!({
            "schema":if caller_helpers.is_some() {"txplane.execution-symbol-map.v2"} else {"txplane.execution-symbol-map.v1"}, "scope":"diagnostic-only",
            "kernel_sha256":execution.configuration["e06_execution_partition"]["kernel_symbols"]["sha256"],
            "symbols":symbols.into_iter().map(|symbol| json!({
                "id":symbol.id, "start":symbol.start, "end":symbol.end, "symbol":symbol.symbol,
            })).collect::<Vec<_>>()
        });
        if let Some(helpers) = caller_helpers {
            value["execution_symbol_timing"]["caller_context"] = json!("verified-calls-v1");
            value["execution_symbol_timing"]["caller_context_helper_ids"] = json!(helpers);
        }
    }
    #[cfg(feature = "e06-transport")]
    if let Some(records) = transport {
        let fresh = value.get("fresh_session_ids").is_some();
        value["e06_transport"] = json!({"schema": if fresh {
                "txplane.e06-byte-transport.v2"
            } else { "txplane.e06-byte-transport.v1" },
            "mode":execution.configuration["e06_transport"],
            "scope":"validated temporary KCALL input / object projection at cross-view CONTEXT; ecall-bounded receiver; canonical permissions and write authority unchanged",
            "budget_bytes":16*1024*1024, "transactions":records.into_iter().map(|record| {
                let s = record.stats;
                let mut row = json!({
                "transaction_id":record.transaction_id,"installations":s.installations,"source_bytes":s.source_bytes,
                "intermediate_bytes":s.intermediate_bytes,"receiver_reads":s.receiver_reads.get(),
                "receiver_writes":s.receiver_writes,"writeback_bytes":s.writeback_bytes,
                "discarded_bytes":s.discarded_bytes,"peak_live_bytes":s.peak_live_bytes,
                });
                if let Some(session) = record.session_instance_id {
                    row["session_instance_id"] = json!(session);
                }
                row
            }).collect::<Vec<_>>()});
    }
    #[cfg(feature = "workload-measurement")]
    if let Some(clocks) = clocks {
        value["cost_measurement"] = clocks;
    }
    #[cfg(all(feature = "workload-measurement", target_os = "linux"))]
    if let Some(observations) = host_diagnostics {
        value["host_execution_diagnostics"] = observations;
    }
    #[cfg(feature = "workload-measurement")]
    if let Some(rows) = reset_rows {
        value["e06_reset_observation"] = json!({
            "schema": "txplane.e06-reset-observation.v1",
            "scope": "post-reclaim VM authority/container snapshot; retained immutable caches excluded",
            "transactions": rows.into_iter().map(|(id, counts)| json!({
                "transaction_id": id,
                "counts": counts.into_iter().map(|(name, value)| json!({"name": name, "value": value})).collect::<Vec<_>>()
            })).collect::<Vec<_>>(),
            "unavailable": ["physical reclaimed bytes", "OS/CPU cache state"]
        });
    }
    if result.is_ok() {
        #[cfg(feature = "workload-measurement")]
        if execution.configuration.get("e06_diagnostics").is_some() {
            value["e06_host_path"] = super::e06_diagnostics::measure(&value)?;
        }
        value["configuration"] = execution.actual_configuration(
            if mode == "t6" {
                42
            } else {
                value["caller"].as_u64().ok_or("missing actual caller")?
            },
            value["diagnostic"].as_bool().unwrap_or(false),
        )?;
        if mode == "authorization" {
            value["configuration"]["state_readbacks"] =
                json!("authorization-oracles-outside-service");
        }
        if execution.stages() {
            value["configuration"]["host_stage_probe"] =
                execution.configuration["host_stage_probe"].clone();
            #[cfg(feature = "workload-measurement")]
            {
                let stages = stages.ok_or("missing stage recording session")?;
                let rows = value["transactions"]
                    .as_array()
                    .ok_or("missing transactions")?;
                if stages.len() != rows.len()
                    || stages.iter().zip(rows).any(|(stage, row)| {
                        Some(stage.transaction_id) != row["receipt"]["transaction_id"].as_u64()
                    })
                {
                    return Err("stage/receipt transaction mismatch".into());
                }
                value["host_stages"] = json!({"schema": crate::workload_stages::STAGE_SCHEMA,
                    "span_capacity": crate::workload_stages::MAX_SPANS,
                    "count_capacity": crate::workload_stages::MAX_STAGE_NAMES,
                    "probe": execution.configuration["host_stage_probe"], "thread_id": format!("{:?}", std::thread::current().id()),
                    "clock": if execution.configuration["host_stage_probe"] == "count" { "count-only; no stage clock" } else { "sequence-relative std::time::Instant nanoseconds" },
                    "background": "not-observed", "transactions": stages});
                if execution.configuration["host_stage_probe"] != "count" {
                    value["unavailable_metrics"]
                        .as_object_mut()
                        .ok_or("missing unavailable metrics")?
                        .remove("exclusive_stages");
                    value["unavailable_metrics"]
                        .as_object_mut()
                        .unwrap()
                        .remove("vm_ns");
                }
            }
        }
        value["capabilities"] = json!(workload_capabilities(mode));
        value["timing_policy"] = if mode == "authorization" {
            json!({"service":"run_next-only", "aggregation":"per-phase-independent-process-means",
                "excluded":["deployment","historical-replay"], "activation":"separate-height-barrier",
                "process_wall_time":"diagnostic-only"})
        } else {
            timing_policy()
        };
        if mode == "domain" && value["cold_setup"] == "ledger-snapshot" {
            value["timing_policy"]["excluded_roles"] =
                json!(["deploy", "warmup", "recovery", "seed-deploy"]);
            value["timing_policy"]["serialization"] =
                json!("after-sequence; seed receipt digest before measurements");
        }
        for (i, tx) in value["transactions"]
            .as_array_mut()
            .ok_or("missing transactions")?
            .iter_mut()
            .enumerate()
        {
            tx["logical_operation_id"] = json!(format!("{}:tx:{i}", execution.logical_sequence_id));
            tx["attempt_id"] = json!(execution.attempt_id);
        }
    }
    serde_json::to_writer(&mut file, &value)?;
    file.write_all(b"\n")?;
    result?;
    if value["terminal_status"] != "completed" {
        return Err("unexpected workload outcome; raw receipt retained".into());
    }
    Ok(())
}

pub(super) fn checked_kernel(path: &std::path::PathBuf, hash: &str) -> Result<Vec<u8>, DynError> {
    let kernel = checked_bytes(path, hash)?;
    let marker = b"TXPLANE_ABI_SUITE_7";
    if !kernel.windows(marker.len()).any(|s| s == marker)
        || [
            b"TXPLANE_ABI_SUITE_4",
            b"TXPLANE_ABI_SUITE_5",
            b"TXPLANE_ABI_SUITE_6",
        ]
        .iter()
        .any(|other| kernel.windows(other.len()).any(|s| s == *other))
    {
        return Err("expected a Stable V1 kernel with ABI compatibility ID 7".into());
    }
    Ok(kernel)
}

/// Positive request fixtures also run in conformance builds, whose compiled
/// test hooks deliberately make the unobserved sequence profile unavailable.
#[cfg(test)]
pub(super) fn test_sequence_profile_available() -> bool {
    cfg!(feature = "workload-measurement")
        || (!cfg!(feature = "foundation-e2e")
            && !riscv32_vm::EXECUTION_OBSERVATION_COMPILED
            && !txplane_abi::support::HOST_COST_OBSERVATION_COMPILED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(feature = "workload-measurement")]
    fn lifecycle_partition_symbols_require_timed_spans_and_explicit_binding() {
        let mut request = ExecutionRequest {
            logical_sequence_id: "partition-symbols".into(),
            attempt_id: 1,
            configuration: configuration(42, false),
        };
        request.configuration["e06_execution_partition"] = json!({
            "kernel_symbols": {"path": "kernel-symbols.elf", "sha256": "a".repeat(64)}});
        request.configuration["cost_measurement"] = json!("e06-clock-v1");
        request.configuration["host_stage_probe"] = json!("coarse-v1");
        assert!(request.validate(42, false).is_ok());
        for probe in ["trace", "count", "off"] {
            request.configuration["host_stage_probe"] = json!(probe);
            assert_eq!(request.validate(42, false).is_ok(), probe == "trace");
        }
        request.configuration["host_stage_probe"] = json!("coarse-v1");
        request.configuration["e06_execution_partition"]["kernel_symbols"]["sha256"] = json!("bad");
        assert!(request.validate(42, false).is_err());
        request.configuration["e06_execution_partition"]["kernel_symbols"]["sha256"] =
            json!("a".repeat(64));
        request
            .configuration
            .as_object_mut()
            .unwrap()
            .remove("cost_measurement");
        assert!(request.validate(42, false).is_err());
    }

    #[test]
    #[cfg(feature = "workload-measurement")]
    fn diagnostic_symbol_timing_requires_explicit_version_and_trace_profile() {
        let mut request = ExecutionRequest {
            logical_sequence_id: "symbol-timing".into(),
            attempt_id: 1,
            configuration: configuration(42, false),
        };
        request.configuration["e06_execution_partition"] = json!({
            "kernel_symbols": {"path":"kernel.elf", "sha256":"a".repeat(64)},
            "symbol_timing":"exclusive-diagnostic-v1"});
        request.configuration["cost_measurement"] = json!("e06-clock-v1");
        request.configuration["host_stage_probe"] = json!("trace");
        assert!(request.validate(42, false).is_ok());
        request.configuration["e06_execution_partition"]["symbol_timing"] = json!("estimated-time");
        assert!(request.validate(42, false).is_err());
        request.configuration["e06_execution_partition"]["symbol_timing"] =
            json!("exclusive-diagnostic-v1");
        request.configuration["host_stage_probe"] = json!("count");
        assert!(request.validate(42, false).is_err());
        request.configuration["host_stage_probe"] = json!("trace");
        request.configuration["e06_execution_partition"]["unknown"] = json!(true);
        assert!(request.validate(42, false).is_err());
    }

    #[test]
    #[cfg(feature = "workload-measurement")]
    fn host_diagnostics_require_explicit_clocked_request() {
        let mut request = ExecutionRequest {
            logical_sequence_id: "host-pmu".into(),
            attempt_id: 1,
            configuration: configuration(42, false),
        };
        request.configuration["host_execution_diagnostics"] = json!("thread-perf-v1");
        assert!(request.validate(42, false).is_err());
        request.configuration["cost_measurement"] = json!("e06-clock-v1");
        assert!(request.validate(42, false).is_ok());
        request.configuration["host_execution_diagnostics"] = json!("unknown");
        assert!(request.validate(42, false).is_err());
    }

    #[test]
    #[cfg(all(feature = "host-mmu-only", feature = "workload-measurement"))]
    fn host_profile_rejects_software_e06_transport() {
        let mut request = ExecutionRequest {
            logical_sequence_id: "host-copy".into(),
            attempt_id: 1,
            configuration: configuration(42, false),
        };
        request.configuration["engine"]["interpreter_loop"] = json!("reference-with-step-quiet");
        request.configuration["host_stage_probe"] = json!("coarse-v1");
        request.configuration["cost_measurement"] = json!("e06-clock-v1");
        for mode in ["reference", "direct-copy", "ipc-copy"] {
            request.configuration["e06_transport"] = json!(mode);
            assert_eq!(
                request.validate(42, false).unwrap_err().to_string(),
                "E06 byte transport requires software-mmu; no fallback"
            );
        }
    }

    #[test]
    #[cfg(feature = "workload-measurement")]
    fn cold_condition_requires_clock_and_stage_evidence_and_rejects_unknown_modes() {
        let mut request = ExecutionRequest {
            logical_sequence_id: "cold".into(),
            attempt_id: 1,
            configuration: configuration(42, false),
        };
        request.configuration["execution_condition"] = json!("cold-rebuild-v1");
        assert!(request.validate(42, false).is_err());
        request.configuration["cost_measurement"] = json!("e06-clock-v1");
        assert!(request.validate(42, false).is_err());
        request.configuration["host_stage_probe"] = json!("coarse-v1");
        request.validate(42, false).unwrap();
        assert!(request.validate(42, true).is_err());
        assert!(request.validate_long_run(1089).is_err());
        request.configuration["execution_condition"] = json!("pretend-cold");
        assert!(request.validate(42, false).is_err());
    }

    #[test]
    #[cfg(all(
        feature = "workload-measurement",
        feature = "e06-transport",
        not(feature = "host-mmu-only")
    ))]
    fn count_controls_preserve_cold_reset_and_transport_conditions() {
        for condition in ["cold-rebuild", "reference", "direct-copy", "ipc-copy"] {
            let mut request = ExecutionRequest {
                logical_sequence_id: "independent-count-control".into(),
                attempt_id: 1,
                configuration: configuration(42, false),
            };
            request.configuration["cost_measurement"] = json!("e06-clock-v1");
            request.configuration["host_stage_probe"] = json!("count");
            request.configuration["engine"]["interpreter_loop"] =
                json!("reference-with-step-quiet");
            request.configuration["engine"]["vm_logging"] = json!("quiet");
            if condition == "cold-rebuild" {
                request.configuration["execution_condition"] = json!("cold-rebuild-v1");
            } else {
                request.configuration["e06_transport"] = json!(condition);
            }
            request.validate(42, false).unwrap();
            assert_eq!(request.cold_rebuild(), condition == "cold-rebuild");
            assert!(request.stages());
            assert!(request.validate(42, true).is_err());
            request
                .configuration
                .as_object_mut()
                .unwrap()
                .remove("cost_measurement");
            assert!(request.validate(42, false).is_err());
        }
    }

    #[test]
    #[cfg(feature = "host-mmu-only")]
    fn host_sequence_admits_bounded_and_reference_loops_but_rejects_backend_substitution() {
        let mut request = ExecutionRequest {
            logical_sequence_id: "host-production".into(),
            attempt_id: 1,
            configuration: configuration(42, false),
        };
        assert_eq!(
            request.configuration["engine"]["memory_backend"],
            "host-mmu"
        );
        assert_eq!(
            request.configuration["engine"]["interpreter_loop"],
            "host-bounded-segment"
        );
        assert_eq!(request.configuration["engine"]["vm_logging"], "quiet");
        assert_eq!(
            request.validate(42, false).is_ok(),
            test_sequence_profile_available()
        );
        request.configuration["engine"]["interpreter_loop"] = json!("reference-with-step-quiet");
        assert_eq!(
            request.validate(42, false).is_ok(),
            test_sequence_profile_available()
        );
        request.configuration["engine"]["memory_backend"] = json!("software-mmu");
        assert!(request.validate(42, false).is_err());
    }

    #[test]
    #[cfg(not(feature = "workload-measurement"))]
    fn production_sequence_accepts_quiet_without_observers() {
        let mut request = ExecutionRequest {
            logical_sequence_id: "production".into(),
            attempt_id: 1,
            configuration: configuration(42, false),
        };
        request.configuration["probe_policy"] = json!("production-no-observers");
        request.configuration["observer_build"] =
            json!({"chain": false, "vm": false, "host_cost": false});
        request.configuration["engine"]["interpreter_loop"] = json!("reference-with-step-quiet");
        request.configuration["engine"]["vm_logging"] = json!("quiet");
        assert_eq!(
            request.validate(42, false).is_ok(),
            test_sequence_profile_available()
        );
        request.configuration["observer_build"]["vm"] = json!(true);
        assert!(request.validate(42, false).is_err());
    }

    #[test]
    #[cfg(not(feature = "workload-measurement"))]
    fn production_sequence_rejects_diagnostics_and_candidate_modes() {
        let mut request = ExecutionRequest {
            logical_sequence_id: "production".into(),
            attempt_id: 1,
            configuration: configuration(42, true),
        };
        assert!(request.validate(42, true).is_err());
        for (key, value) in [
            ("host_stage_probe", "coarse-v1"),
            ("static_validation", "verified-arc-identity"),
            ("cost_measurement", "e06-clock-v1"),
            ("e06_diagnostics", "guest-symbols-v1"),
            ("e06_transport", "direct-copy"),
            ("execution_condition", "cold-rebuild-v1"),
        ] {
            request.configuration = configuration(42, false);
            request.configuration[key] = json!(value);
            assert!(request.validate(42, false).is_err());
        }
        request.configuration = configuration(42, false);
        request.configuration["engine"]["interpreter_loop"] = json!("formal-specialized-quiet");
        request.configuration["engine"]["vm_logging"] = json!("quiet");
        assert!(request.validate(42, false).is_err());
    }

    #[test]
    #[cfg(feature = "workload-measurement")]
    fn domain_count_capability_cannot_silently_change_other_consumers() {
        assert!(
            capabilities("domain")["supported_roles"]
                .as_array()
                .unwrap()
                .contains(&json!("seed-deploy"))
        );
        for mode in ["t6", "authorization", "workload"] {
            assert!(
                !capabilities(mode)["supported_roles"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("seed-deploy"))
            );
        }
        let mut request = ExecutionRequest {
            logical_sequence_id: "domain-count".into(),
            attempt_id: 1,
            configuration: configuration(42, false),
        };
        request.configuration["domain_probe"] = json!("count-v1");
        request.configuration["user_execution_observer"] =
            json!("counted-control-transfers-and-views-v1");
        assert!(request.validate_domain("count").is_ok());
        assert!(request.validate(42, false).is_err());
        assert!(request.validate_domain("off").is_err());
        assert!(request.validate_domain("trace").is_err());
        request.configuration["domain_probe"] = json!("unknown");
        assert!(request.validate_domain("count").is_err());
    }

    #[test]
    fn formal_loop_selection_is_explicit_and_keeps_metrics_and_logging_equal() {
        let modes = if host_backend() {
            vec!["host-bounded-segment", "reference-with-step-quiet"]
        } else {
            vec!["reference-with-step-quiet", "formal-specialized-quiet"]
        };
        for mode in modes {
            let mut request = ExecutionRequest {
                logical_sequence_id: "loop".into(),
                attempt_id: 1,
                configuration: configuration(42, false),
            };
            request.configuration["engine"]["interpreter_loop"] = json!(mode);
            request.configuration["engine"]["vm_logging"] = json!("progress-stdout");
            assert!(request.validate(42, false).is_err()); // logging must be explicit
            request.configuration["engine"]["vm_logging"] = json!("quiet");
            if mode == "formal-specialized-quiet" && !cfg!(feature = "workload-measurement") {
                assert!(request.validate(42, false).is_err());
            } else {
                assert_eq!(
                    request.validate(42, false).is_ok(),
                    test_sequence_profile_available()
                );
            }
            request.configuration["engine"]["execution_strategy"] = json!("PerformanceOptimized");
            assert!(request.validate(42, false).is_err());
            request.configuration["engine"]["interpreter_loop"] = json!("dense-fast");
            assert!(request.formal_loop().is_err());
        }
    }

    #[test]
    fn rejects_configuration_and_identity_drift() {
        let request = ExecutionRequest {
            logical_sequence_id: "operation".into(),
            attempt_id: 1,
            configuration: configuration(42, false),
        };
        assert_eq!(
            request.validate(42, false).is_ok(),
            test_sequence_profile_available()
        );
        assert!(request.validate(42, true).is_err());
        assert!(request.validate(0xA11CE, false).is_err());
        for (key, value) in [
            ("abi_suite_id", json!(5)),
            ("itext", json!(true)),
            ("trace_level", json!("NONE")),
            ("unknown", json!(1)),
            ("caller", json!(42.0)),
        ] {
            let mut invalid = request.clone();
            invalid.configuration[key] = value;
            assert!(invalid.validate(42, false).is_err(), "{key}");
        }
        let mut invalid = request;
        invalid.attempt_id = 0;
        assert!(invalid.validate(42, false).is_err());
    }

    #[test]
    fn frontends_share_capabilities_but_do_not_claim_future_features() {
        let t6 = capabilities("t6");
        let workload = capabilities("workload");
        assert_eq!(t6["configuration"], workload["configuration"]);
        for capability in workload_capabilities("t6")
            .into_iter()
            .filter(|c| *c != "t6-scan-sequence-v1")
        {
            assert!(
                t6["capabilities"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(capability))
            );
            assert!(
                workload["capabilities"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(capability))
            );
        }
        assert!(
            t6["unsupported"]
                .as_array()
                .unwrap()
                .contains(&json!("multi-caller"))
        );
        assert_eq!(
            t6["state_diagnostics"],
            cfg!(feature = "workload-measurement")
        );
        assert_eq!(
            workload["state_diagnostics"],
            cfg!(feature = "workload-measurement")
        );
    }

    #[test]
    #[cfg(feature = "workload-measurement")]
    fn stage_probe_is_explicit_and_cannot_mix_with_instruction_diagnostics() {
        let mut request = ExecutionRequest {
            logical_sequence_id: "stages".into(),
            attempt_id: 1,
            configuration: configuration(42, false),
        };
        for mode in ["coarse-v1", "count", "trace"] {
            request.configuration["host_stage_probe"] = json!(mode);
            request.validate(42, false).unwrap();
            assert!(request.validate(42, true).is_err());
        }
        for invalid in [json!(true), json!("off"), json!("unknown"), Value::Null] {
            request.configuration["host_stage_probe"] = invalid;
            assert!(request.validate(42, false).is_err());
        }
        request.configuration = configuration(42, true);
        request.configuration["host_stage_probe"] = json!("coarse-v1");
        assert!(request.validate(42, true).is_err());
    }
}
