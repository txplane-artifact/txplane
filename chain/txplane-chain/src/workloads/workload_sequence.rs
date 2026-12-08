//! Batch 2/3 sequences through the same runner, deployment and timing boundaries as the trust-group workload.
//! Diagnostic sequences read back every state; measured sequences only read endpoints.
use super::evidence::{checked_bytes, execute_next, execute_observed, ns, receipt_json};
use super::protocol::{self, ExecutionRequest};
use super::*;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::SystemTime;
#[cfg(feature = "e07-artifact-cache")]
mod artifact_cache;
mod business;
mod counter;
mod fresh_lifecycle;

// A sequence may contain one deploy record in addition to its steps.  Keep
// the total below the 4096-record stage/clock/transport buffers.
const MAX_TRANSACTIONS: usize = 4095;
// Bounded ordinary transaction packets (e.g. candidate allocation arrays).
// Actual size and padding are checked against the verified entry ABI below.
const MAX_WORKLOAD_PAYLOAD_BYTES: usize = 8192;

fn valid_fixed_step_payload(parameters: &[String], payload: &[u8]) -> bool {
    use txplane_artifact::entry_abi::{self, EntryAbiRecordV1, EntryAbiWireView, EntryAbiPlanWireView};
    if parameters.len() > txplane_artifact::MAX_SCALAR_POSITIONS
        || payload.len() > MAX_WORKLOAD_PAYLOAD_BYTES {
        return false;
    }
    let mut record = EntryAbiRecordV1::default();
    record.param_type_count = parameters.len() as u32;
    record.return_type_count = 1;
    record.return_types[0] = entry_abi::ABI_TY_U32;
    for (i, parameter) in parameters.iter().enumerate() {
        if parameter != "u32" && parameter != "bytes256"
            && !parameter.starts_with("fixed_bytes:") {
            return false;
        }
        let Some(tag) = entry_abi::ordinary_type_tag(parameter) else { return false; };
        record.param_types[i] = tag;
    }
    // Parameterized byte types use the counted plan, including padding rules;
    // the legacy fixed-capacity plan intentionally rejects them.
    let bytes = record.to_le_bytes();
    let Some(view) = EntryAbiWireView::parse(&bytes) else { return false; };
    let mut plan_bytes = vec![0; view.compact_plan_len()];
    view.write_compact_plan(|at, data| plan_bytes[at..at+data.len()].copy_from_slice(data));
    let Some(plan) = EntryAbiPlanWireView::from_validated(&plan_bytes) else { return false; };
    entry_abi::validate_call(&plan, payload.len() as u32, 4, Some(payload)).is_ok()
}

const FOUNDATION_TYPE: u32 = 0xF007;
const BOUND_ID: u64 = 0xF005;
const ARG_ID: u64 = 0xF006;
const STATE_ID: u64 = 97;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleInput {
    path: PathBuf,
    sha256: String,
    kind: String,
    event: u32,
    kcall_id: Option<u32>,
    #[serde(default)]
    companions: Vec<SecurityCompanion>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecurityCompanion {
    path: PathBuf,
    sha256: String,
    bound: bool,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Step {
    module: String,
    function: String,
    entry_id: u32,
    payload_hex: String,
    role: String,
    resource_limit: u64,
    access: Option<String>,
    expected: String,
    #[serde(default)]
    object_index: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct E06FailureSequence {
    warmup: usize,
    measure: usize,
    recovery: usize,
    order: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct E06SuccessSequence {
    warmup: usize,
    measure: usize,
    order: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct E06FirstInvokeSequence {
    warmup: usize,
    measure: usize,
    order: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    execution: ExecutionRequest,
    sequence_id: String,
    cell_id: String,
    seed: i64,
    repetition: u32,
    workload: String,
    diagnostic: bool,
    bpa: PathBuf,
    kernel: PathBuf,
    bpa_sha256: String,
    kernel_sha256: String,
    genesis: String,
    object_bytes: u32,
    #[serde(default)]
    object_count: Option<u32>,
    /// Separate extension: existing wallet population, plus optional retained
    /// business records. Never interpreted as increased transaction repetitions.
    market_population: Option<u32>,
    market_mode: Option<String>,
    /// Explicit opt-in to bounded lifecycle pilots, not unbounded stress.
    #[serde(default)]
    lifecycle_pilot: bool,
    /// Frozen repeated rejection plus recovery plan, not a generic relaxation
    /// of step ordering or expected-failure validation.
    e06_failure_sequence: Option<E06FailureSequence>,
    /// Same-operation success sampling on a continuous ledger. Limited to
    /// bounded-state fixtures; never a permission to reset/erase effects.
    e06_success_sequence: Option<E06SuccessSequence>,
    /// Every measured step is deployed and invoked on a newly built runner.
    e06_first_invoke_sequence: Option<E06FirstInvokeSequence>,
    /// Versioned opt-in: complete workload lifecycle, with explicit measured IDs.
    lifecycle_cost_plan: Option<Value>,
    /// Source-bound deployment proof; protocol::publish validates the registry
    /// and frozen input before starting the producer.
    e06_path_registry: Option<Value>,
    e06_deployment_input: Option<Value>,
    module_input: Option<ModuleInput>,
    steps: Vec<Step>,
    #[serde(default)]
    arrival: Option<super::open_arrival::Plan>,
    #[cfg(feature = "e07-artifact-cache")]
    artifact_cache_experiment: Option<artifact_cache::Plan>,
}

impl Request {
    fn validate(&self) -> Result<(), DynError> {
        #[cfg(feature = "e07-artifact-cache")]
        artifact_cache::validate(self)?;
        if self.workload == "counter" || self.genesis == "shared-counter" {
            return counter::validate(self);
        }
        if self.workload == "business" || self.genesis.starts_with("business-") {
            return business::validate(self);
        }
        let deployment_proof = self.execution.configuration.get("e06_path_proof").is_some();
        if deployment_proof != self.e06_path_registry.is_some()
            || deployment_proof != self.e06_deployment_input.is_some()
        {
            return Err("deployment proof must bind both registry and input explicitly".into());
        }
        if let Some(plan) = &self.lifecycle_cost_plan {
            if plan["schema"] == "txplane.e06-lifecycle-plan.v3" {
                fresh_lifecycle::validate(self, plan)?;
            } else {
                if !cfg!(feature = "workload-measurement")
                    || self.diagnostic
                    || self.e06_first_invoke_sequence.is_some()
                    || self.arrival.is_some()
                {
                    return Err(
                        "unsupported lifecycle mode: requires a timed bounded continuous ledger"
                            .into(),
                    );
                }
                let ids = self
                    .steps
                    .iter()
                    .enumerate()
                    .filter(|(_, step)| step.role == "measure")
                    .map(|(index, _)| index as u64 + 2)
                    .collect::<Vec<_>>();
                let expected = json!({"schema": "txplane.e06-lifecycle-plan.v2",
                "boundary": "artifact-read-through-runner-drop",
                "numerator_includes": ["setup", "module-prepare", "activate", "deploy", "first-invoke", "warmup", "measure", "recovery", "finish"],
                "numerator_excludes": ["request-decode-and-validation", "measurement-session-setup-and-finalization", "output-publication-and-serialization"],
                "denominator": {"policy": "measure-role-all-outcomes", "transaction_ids": ids}});
                if ids.is_empty() || *plan != expected {
                    return Err("invalid lifecycle boundary or denominator transaction IDs".into());
                }
            }
        }
        if self.e06_success_sequence.is_some() {
            self.validate_e06_success_sequence()?;
        }
        if self.e06_first_invoke_sequence.is_some() {
            self.validate_e06_first_invoke_sequence()?;
        }
        if self.e06_failure_sequence.is_some() {
            self.validate_e06_failure_sequence()?;
        }
        if self.market_population.is_some() || self.market_mode.is_some() {
            self.validate_market_extension()?;
        }
        if let Some(plan) = &self.arrival {
            let market = self.workload == "application"
                && self.genesis == "market"
                && self.object_count == Some(3)
                && !self.lifecycle_pilot;
            if !plan.validate(self.steps.len())
                || self.diagnostic
                || (!market
                    && (self.workload != "sensitive"
                        || self.genesis != "rw-zero"
                        || self.object_bytes != 4096
                        || self.object_count.is_some()
                        || !self.lifecycle_pilot))
                || self.module_input.is_some()
                || self.steps.iter().any(|s| {
                    s.module != if market { "market" } else { "state" }
                        || s.function != if market { "swap" } else { "update" }
                        || s.payload_hex != "01000000"
                        || s.role != "measure"
                        || s.expected != "Committed"
                        || s.access.as_deref() != Some("Write")
                        || s.object_index.is_some()
                })
            {
                return Err(
                    "arrival supports bounded one-page updates or existing-asset market swaps"
                        .into(),
                );
            }
        }
        let count = self.object_count.unwrap_or(1);
        let valid_count = if matches!(
            self.genesis.as_str(),
            "existing-assets" | "market" | "market-healthy" | "market-boundary"
        ) {
            matches!(count, 1..=3)
        } else {
            matches!(count, 1 | 4 | 8)
        };
        if !valid_count
            || (self.object_count.is_some()
                && !matches!(
                    self.genesis.as_str(),
                    "rw-zero" | "existing-assets" | "market" | "market-healthy" | "market-boundary"
                ))
        {
            return Err("unsupported bounded object genesis".into());
        }
        for step in &self.steps {
            if step.object_index.is_some_and(|i| {
                if let Some(population) = self.market_population {
                    i >= population || step.access.as_deref() != Some("Write")
                } else {
                    i >= count || self.genesis != "rw-zero" || step.access.is_none()
                }
            }) {
                return Err("invalid imported object index".into());
            }
        }
        self.execution.validate(
            if self.genesis == "foundation" {
                0xA11CE
            } else {
                CALLER
            },
            self.diagnostic,
        )?;
        if self.schema != "txplane.workload-sequence.request.v2"
            || self.sequence_id.is_empty()
            || self.cell_id.is_empty()
            || !matches!(
                self.workload.as_str(),
                "normal" | "sensitive" | "application"
            )
            || !matches!(
                self.genesis.as_str(),
                "plain"
                    | "foundation"
                    | "rw-zero"
                    | "existing-assets"
                    | "market"
                    | "market-healthy"
                    | "market-boundary"
            )
            || (self.genesis == "rw-zero"
                && !matches!(self.object_bytes, 4096 | 16384 | 65536 | 262144))
            || (self.genesis != "rw-zero" && self.object_bytes != 0)
            || (self.genesis == "rw-zero"
                && (self.workload != "sensitive"
                    || self.steps.len()
                        > if self.e06_failure_sequence.is_some()
                            || self.e06_success_sequence.is_some()
                            || self.e06_first_invoke_sequence.is_some()
                        {
                            MAX_TRANSACTIONS
                        } else if self.lifecycle_pilot {
                            1024
                        } else {
                            8
                        }))
            || (self.genesis == "foundation"
                && (self.workload != "normal" || self.steps.len() != 1))
            || self.steps.is_empty()
            || self.steps.len() > MAX_TRANSACTIONS
        {
            return Err("invalid workload sequence identity/genesis/size".into());
        }
        if matches!(
            self.genesis.as_str(),
            "market" | "market-healthy" | "market-boundary"
        ) {
            self.validate_market()?;
        } else if self.workload == "application" || self.genesis == "existing-assets" {
            let function = match count {
                1 => "transfer_one",
                2 => "transfer_two",
                _ => "transfer_three",
            };
            if self.workload != "application"
                || self.genesis != "existing-assets"
                || self.module_input.is_some()
                || self.lifecycle_pilot
                || self.object_count.is_none()
                || self.steps.len() > 2
                || self.steps.iter().any(|s| {
                    s.module != "state"
                        || s.function != function
                        || s.access.as_deref() != Some("WriteDelete")
                        || s.object_index.is_some()
                })
                || !(self.steps.len() == 1
                    && self.steps[0].payload_hex == "00000000"
                    && self.steps[0].expected == "Committed"
                    && self.steps[0].role == "measure"
                    || self.steps.len() == 2
                        && self.steps[0].payload_hex == "01000000"
                        && self.steps[0].expected == "Deny77"
                        && self.steps[0].role == "measure"
                        && self.steps[1].payload_hex == "00000000"
                        && self.steps[1].expected == "Committed"
                        && self.steps[1].role == "recovery")
            {
                return Err("invalid existing-asset application schedule".into());
            }
        }
        let mut measured = false;
        let mut recovering = false;
        for (index, step) in self.steps.iter().enumerate() {
            if !matches!(step.role.as_str(), "warmup" | "measure" | "recovery")
                || (measured && step.role == "warmup")
                || (!matches!(
                    step.expected.as_str(),
                    "Committed" | "Deny77" | "Deny78" | "OutOfGas"
                ) && !(cfg!(any(
                    feature = "e07-lifetime-retain",
                    feature = "e07-lifetime-reclaim"
                )) && matches!(step.expected.as_str(), "UserPanic77" | "UserTrap")))
                || (step.expected == "Deny78" && self.workload != "application")
                || !(1..=20_000_000).contains(&step.resource_limit)
                || step.payload_hex.len() > MAX_WORKLOAD_PAYLOAD_BYTES * 2
                || !matches!(
                    step.access.as_deref(),
                    None | Some("Read" | "Write" | "WriteDelete")
                )
                || !matches!(
                    step.module.as_str(),
                    "root_a" | "fib" | "function_caller" | "bench" | "state" | "depth0" | "market"
                )
                || (step.role != "measure"
                    && step.expected != "Committed"
                    && !(self.e06_failure_sequence.is_some() && step.role == "warmup"))
                || (step.role == "recovery"
                    && (!measured
                        || (!self.lifecycle_pilot
                            && self.e06_failure_sequence.is_none()
                            && self.market_population.is_none()
                            && index + 1 != self.steps.len())))
                || (recovering && step.role != "recovery" && self.e06_failure_sequence.is_none())
                || (self.genesis == "plain" && step.access.is_some())
            {
                return Err("invalid workload step/role/budget".into());
            }
            parse_hex(&step.payload_hex, "step payload")?;
            measured |= step.role == "measure";
            recovering |= step.role == "recovery";
        }
        if !measured {
            return Err("sequence has no measurement role".into());
        }
        if let Some(module) = &self.module_input {
            if !matches!(module.kind.as_str(), "security" | "function")
                || (module.kind == "security" && !matches!(module.event, 1 | 2 | 3))
                || (module.kind == "function" && module.kcall_id != Some(0x830))
                || (module.kind == "security" && (module.event == 2) != module.kcall_id.is_some())
                || module.companions.len() > 3
                || (!module.companions.is_empty()
                    && (module.kind != "security" || module.event != 1))
            {
                return Err("invalid activated module request".into());
            }
        }
        Ok(())
    }

    fn validate_e06_success_sequence(&self) -> Result<(), DynError> {
        let Some(plan) = &self.e06_success_sequence else {
            return Ok(());
        };
        if self.workload != "sensitive"
            || !matches!(self.genesis.as_str(), "plain" | "rw-zero")
            || self.e06_failure_sequence.is_some()
            || self.lifecycle_pilot
            || self.arrival.is_some()
            || self.market_population.is_some()
            || self.market_mode.is_some()
            || self.object_count.is_some()
            || plan.warmup > 64
            || !(2..=4095).contains(&plan.measure)
            || plan.warmup + plan.measure > MAX_TRANSACTIONS
            || plan.order != "warmup-then-measure"
            || self.steps.len() != plan.warmup + plan.measure
        {
            return Err("invalid E06 success sequence capacity/scope".into());
        }
        let primary = &self.steps[0];
        let imported = matches!(
            (
                primary.module.as_str(),
                primary.function.as_str(),
                primary.entry_id
            ),
            ("state", "update", 1) | ("state", "ipc_forward", 9)
        );
        let bounded = imported
            || matches!(
                (
                    primary.module.as_str(),
                    primary.function.as_str(),
                    primary.entry_id
                ),
                ("bench", "minimal", 0)
                    | ("bench", "compute", 1)
                    | ("bench", "memory", 2)
                    | ("bench", "events", 3)
                    | ("bench", "function_scale", 5)
                    | ("bench", "return_one", 6)
                    | ("bench", "return_two", 7)
                    | ("bench", "return_four", 8)
                    | ("depth0", "walk", 0)
            );
        if !bounded
            || primary.expected != "Committed"
            || primary.object_index.is_some()
            || (imported
                && (self.genesis != "rw-zero" || primary.access.as_deref() != Some("Write")))
            || (!imported && (self.genesis != "plain" || primary.access.is_some()))
        {
            return Err("E06 success sampling requires a bounded-state operation".into());
        }
        for (index, step) in self.steps.iter().enumerate() {
            if step.role
                != if index < plan.warmup {
                    "warmup"
                } else {
                    "measure"
                }
                || step.module != primary.module
                || step.function != primary.function
                || step.entry_id != primary.entry_id
                || step.payload_hex != primary.payload_hex
                || step.resource_limit != primary.resource_limit
                || step.expected != primary.expected
                || step.access != primary.access
                || step.object_index != primary.object_index
            {
                return Err("E06 success sampling changed operation/input/budget/order".into());
            }
        }
        Ok(())
    }

    fn validate_e06_first_invoke_sequence(&self) -> Result<(), DynError> {
        let Some(plan) = &self.e06_first_invoke_sequence else {
            return Ok(());
        };
        if self.workload != "sensitive"
            || self.genesis != "plain"
            || self.module_input.is_some()
            || self.e06_success_sequence.is_some()
            || self.e06_failure_sequence.is_some()
            || self.lifecycle_pilot
            || self.arrival.is_some()
            || self.market_population.is_some()
            || self.market_mode.is_some()
            || self.object_count.is_some()
            || plan.warmup > 64
            || !(2..=4095).contains(&plan.measure)
            || plan.warmup + plan.measure > MAX_TRANSACTIONS
            || plan.order != "fresh-ledger-per-invoke"
            || self.steps.len() != plan.warmup + plan.measure
        {
            return Err("invalid E06 first-invoke sequence capacity/scope".into());
        }
        let primary = &self.steps[0];
        if primary.module != "bench"
            || !matches!(
                primary.function.as_str(),
                "minimal" | "compute" | "return_one" | "return_two" | "return_four"
            )
            || primary.expected != "Committed"
            || primary.access.is_some()
        {
            return Err("E06 first-invoke requires a bounded plain bench operation".into());
        }
        for (index, step) in self.steps.iter().enumerate() {
            if step.role
                != if index < plan.warmup {
                    "warmup"
                } else {
                    "measure"
                }
                || step.module != primary.module
                || step.function != primary.function
                || step.entry_id != primary.entry_id
                || step.payload_hex != primary.payload_hex
                || step.resource_limit != primary.resource_limit
                || step.expected != primary.expected
                || step.access != primary.access
            {
                return Err("E06 first-invoke changed operation/input/budget/order".into());
            }
        }
        Ok(())
    }

    fn validate_e06_failure_sequence(&self) -> Result<(), DynError> {
        let Some(plan) = &self.e06_failure_sequence else {
            return Ok(());
        };
        if self.workload != "sensitive"
            || self.lifecycle_pilot
            || self.arrival.is_some()
            || self.market_population.is_some()
            || self.market_mode.is_some()
            || plan.warmup > 64
            || !(2..=2047).contains(&plan.measure)
            || plan.recovery != plan.measure
            || plan.order != "failure-recovery-pairs"
            || plan.warmup + plan.measure + plan.recovery + 1 > 4096
            || self.steps.len() != plan.warmup + plan.measure + plan.recovery
        {
            return Err("invalid E06 failure sequence capacity/scope".into());
        }
        let primary = &self.steps[0];
        if !matches!(primary.expected.as_str(), "Deny77" | "OutOfGas") {
            return Err("E06 repeated operation must reject deterministically".into());
        }
        for (index, step) in self.steps.iter().enumerate() {
            if index < plan.warmup || (index - plan.warmup).is_multiple_of(2) {
                if step.role
                    != if index < plan.warmup {
                        "warmup"
                    } else {
                        "measure"
                    }
                    || step.module != primary.module
                    || step.function != primary.function
                    || step.entry_id != primary.entry_id
                    || step.payload_hex != primary.payload_hex
                    || step.resource_limit != primary.resource_limit
                    || step.expected != primary.expected
                    || step.access != primary.access
                    || step.object_index != primary.object_index
                {
                    return Err("E06 retry changed operation/input/budget".into());
                }
            } else if step.role != "recovery"
                || step.module != "bench"
                || step.function != "minimal"
                || step.entry_id != 0
                || !step.payload_hex.is_empty()
                || step.expected != "Committed"
                || step.resource_limit != 5_000_000
                || step.access.is_some()
                || step.object_index.is_some()
            {
                return Err("invalid E06 same-ledger minimal recovery".into());
            }
        }
        Ok(())
    }

    fn validate_market(&self) -> Result<(), DynError> {
        if self.market_population.is_some() {
            return self.validate_market_extension();
        }
        if self.workload != "application"
            || self.object_count != Some(3)
            || self.module_input.is_some()
            || self.lifecycle_pilot
            || self.steps.iter().any(|s| {
                s.module != "market"
                    || s.access.as_deref() != Some("Write")
                    || s.object_index.is_some()
            })
        {
            return Err("invalid market genesis or authority".into());
        }
        let tuples = self
            .steps
            .iter()
            .map(|s| {
                (
                    s.function.as_str(),
                    s.payload_hex.as_str(),
                    s.role.as_str(),
                    s.expected.as_str(),
                )
            })
            .collect::<Vec<_>>();
        let swap = ("swap", "0a000000", "recovery", "Committed");
        let liquidate = ("liquidate", "14000000", "recovery", "Committed");
        let allowed = if self.genesis != "market" {
            tuples == [("liquidate", "14000000", "measure", "Deny78"), swap]
        } else {
            ((matches!(tuples.len(), 8 | 32)
                || (self.arrival.is_some() && (1..=256).contains(&tuples.len())))
                && tuples
                    .iter()
                    .all(|t| *t == ("swap", "01000000", "measure", "Committed")))
                || tuples == [("swap", "0a000000", "measure", "Committed")]
                || tuples == [("liquidate", "14000000", "measure", "Committed")]
                || tuples == [("swap_then_abort", "0a000000", "measure", "Deny77"), swap]
                || tuples
                    == [
                        ("liquidate_then_abort", "14000000", "measure", "Deny77"),
                        liquidate,
                    ]
                || tuples == [("swap", "00000000", "measure", "Deny78"), swap]
        };
        if !allowed {
            return Err("market schedule differs from frozen business cases".into());
        }
        Ok(())
    }

    fn validate_market_extension(&self) -> Result<(), DynError> {
        let population = self.market_population.unwrap_or(0) as usize;
        let mode = self.market_mode.as_deref().unwrap_or("");
        let deferred = matches!(mode, "control" | "early" | "late" | "oog");
        if self.workload != "application"
            || self.genesis != "market"
            || self.object_count != Some(3)
            || self.module_input.is_some()
            || self.lifecycle_pilot
            || self.arrival.is_some()
            || !matches!(population, 1 | 4 | 16 | 64)
            || (!deferred && !matches!(mode, "fixed" | "growth"))
            || (deferred && population != 1)
            || self.steps.len() != if deferred { 6 } else { 1 + population * 2 }
        {
            return Err("invalid market observation extension".into());
        }
        for (i, step) in self.steps.iter().enumerate() {
            let (function, entry_id, payload, expected) = match (mode, i) {
                ("control", 1) => ("observe", 4, "00000000", "Committed"),
                ("early", 1) => ("swap", 0, "00000000", "Deny78"),
                ("late", 1) => ("swap_then_abort", 1, "01000000", "Deny77"),
                ("oog", 1) => ("deep_oog", 6, "03000000", "OutOfGas"),
                ("growth", 1..) => ("swap_and_record", 5, "01000000", "Committed"),
                _ => ("swap", 0, "01000000", "Committed"),
            };
            let role = if i == 0 {
                "warmup"
            } else if deferred && i > 1 {
                "recovery"
            } else {
                "measure"
            };
            let wallet = if i == 0 || deferred {
                0
            } else {
                (i - 1) % population
            };
            if step.module != "market"
                || step.function != function
                || step.entry_id != entry_id
                || step.payload_hex != payload
                || step.expected != expected
                || step.role != role
                || step.access.as_deref() != Some("Write")
                || step.object_index != Some(wallet as u32)
                || step.resource_limit != 5_000_000
            {
                return Err("market observation schedule or authority differs".into());
            }
        }
        Ok(())
    }
}

fn market_wallet_id(index: u32) -> u64 {
    if index == 0 {
        STATE_ID
    } else {
        1000 + u64::from(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_workload_packets_require_exact_abi_and_bounded_size() {
        let schema = |types: &[&str]| types.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(valid_fixed_step_payload(&schema(&["u32", "u32"]), &[0;8]));
        assert!(!valid_fixed_step_payload(&schema(&["u32"]), &[0;8]));
        assert!(valid_fixed_step_payload(&schema(&["fixed_bytes:8192"]), &[0;8192]));
        for length in [0,4,8191,8193] {
            assert!(!valid_fixed_step_payload(&schema(&["fixed_bytes:8192"]), &vec![0;length]));
        }
        for types in [vec!["fixed_bytes:8193"],vec!["fixed_bytes:0"],vec!["object"],vec!["bounded_bytes:8"]] {
            assert!(!valid_fixed_step_payload(&schema(&types), &[0;8]));
        }
        // A non-word-sized fixed value must preserve ABI alignment padding.
        assert!(valid_fixed_step_payload(&schema(&["fixed_bytes:3", "u32"]), &[0;8]));
        let mut bad=[0;8];bad[3]=1;
        assert!(!valid_fixed_step_payload(&schema(&["fixed_bytes:3", "u32"]), &bad));
        let mut value=request();
        value["steps"][0]["payload_hex"]=json!("00".repeat(MAX_WORKLOAD_PAYLOAD_BYTES));
        assert_e06_request_profile(value.clone());
        value["steps"][0]["payload_hex"]=json!("00".repeat(MAX_WORKLOAD_PAYLOAD_BYTES+1));
        assert!(serde_json::from_value::<Request>(value).unwrap().validate().is_err());
    }


    #[test]
    fn deployment_proof_bindings_survive_strict_request_decoding() {
        let mut value = request();
        value["execution"]["configuration"]["host_stage_probe"] = json!("count");
        value["execution"]["configuration"]["e06_path_proof"] = json!("deployment-v1");
        value["e06_path_registry"] = json!({"schema":"checked-by-publish"});
        value["e06_deployment_input"] = json!({"kind":"checked-by-publish"});
        let decoded: Request = serde_json::from_value(value.clone()).unwrap();
        if cfg!(feature = "workload-measurement") {
            decoded.validate().unwrap();
        } else {
            assert_eq!(
                decoded.validate().unwrap_err().to_string(),
                "production sequence requires a build without observers, the reference loop and full validation"
            );
        }
        value["execution"]["configuration"]
            .as_object_mut()
            .unwrap()
            .remove("e06_path_proof");
        let unrequested: Request = serde_json::from_value(value).unwrap();
        assert!(unrequested.validate().is_err());
    }

    #[test]
    fn fresh_lifecycle_plan_binds_published_ids_and_hidden_deployment_capacity() {
        let mut value = request();
        let step = value["steps"][0].clone();
        value["steps"] = json!([step.clone(), step]);
        value["e06_first_invoke_sequence"] =
            json!({"warmup":0,"measure":2,"order":"fresh-ledger-per-invoke"});
        value["lifecycle_cost_plan"] = json!({
            "schema":"txplane.e06-lifecycle-plan.v3", "mode":"fresh-ledger-per-invoke",
            "boundary":"artifact-read-through-all-fresh-runner-drops",
            "numerator_includes":["setup","session-setup","module-prepare","activate","deploy","first-invoke","warmup","measure","recovery","session-finish","finish"],
            "numerator_excludes":["request-decode-and-validation","measurement-session-setup-and-finalization","output-publication-and-serialization","receipt-decoding-and-row-construction"],
            "session_policy":{"module_input":"unsupported","recovery":"unsupported","deployments_per_session":1,"invocations_per_session":1,"maximum_sessions":2048},
            "sessions":[{"published_transaction_id":2,"role":"measure","deploy_receipt_transaction_id":1,"invoke_receipt_transaction_id":2},
                        {"published_transaction_id":3,"role":"measure","deploy_receipt_transaction_id":1,"invoke_receipt_transaction_id":2}],
            "denominator":{"policy":"published-measure-role-all-outcomes","transaction_ids":[2,3]}});
        let result = serde_json::from_value::<Request>(value.clone())
            .unwrap()
            .validate();
        if !cfg!(feature = "workload-measurement") {
            assert!(result.is_err());
            return;
        }
        assert!(
            result.is_ok(),
            "explicit bounded fresh lifecycle must be accepted: {result:?}"
        );
        for ids in [json!([2]), json!([2, 2]), json!([1, 2]), json!([2, 3, 4])] {
            let mut bad = value.clone();
            bad["lifecycle_cost_plan"]["denominator"]["transaction_ids"] = ids;
            assert!(
                serde_json::from_value::<Request>(bad)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        let mut bad = value.clone();
        bad["lifecycle_cost_plan"]["sessions"][1]["invoke_receipt_transaction_id"] = json!(3);
        assert!(
            serde_json::from_value::<Request>(bad)
                .unwrap()
                .validate()
                .is_err()
        );
        let mut capacity = value.clone();
        let primary = capacity["steps"][0].clone();
        capacity["steps"] = json!(vec![primary; 2049]);
        capacity["e06_first_invoke_sequence"]["measure"] = json!(2049);
        capacity["lifecycle_cost_plan"]["sessions"] = json!((2..=2050).map(|id| json!({
            "published_transaction_id":id,"role":"measure","deploy_receipt_transaction_id":1,"invoke_receipt_transaction_id":2
        })).collect::<Vec<_>>());
        capacity["lifecycle_cost_plan"]["denominator"]["transaction_ids"] =
            json!((2..=2050).collect::<Vec<_>>());
        assert!(
            serde_json::from_value::<Request>(capacity)
                .unwrap()
                .validate()
                .is_err()
        );
        let mut bad = value;
        bad["e06_first_invoke_sequence"] = Value::Null;
        assert!(
            serde_json::from_value::<Request>(bad)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn lifecycle_plan_requires_explicit_complete_boundaries_and_exact_measure_ids() {
        let mut value = request();
        value["lifecycle_cost_plan"] = json!({
            "schema": "txplane.e06-lifecycle-plan.v2",
            "boundary": "artifact-read-through-runner-drop",
            "numerator_includes": ["setup", "module-prepare", "activate", "deploy", "first-invoke", "warmup", "measure", "recovery", "finish"],
            "numerator_excludes": ["request-decode-and-validation", "measurement-session-setup-and-finalization", "output-publication-and-serialization"],
            "denominator": {"policy": "measure-role-all-outcomes", "transaction_ids": [2]}
        });
        let parsed = serde_json::from_value::<Request>(value.clone());
        assert!(
            parsed.is_ok(),
            "explicit lifecycle request must deserialize"
        );
        if cfg!(feature = "workload-measurement") {
            assert_e06_request_profile(value.clone());
        } else {
            assert!(parsed.unwrap().validate().is_err());
        }
        for bad_ids in [json!([]), json!([1]), json!([2, 2]), json!([3])] {
            let mut bad = value.clone();
            bad["lifecycle_cost_plan"]["denominator"]["transaction_ids"] = bad_ids;
            assert!(
                serde_json::from_value::<Request>(bad)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        for (key, bad_value) in [
            ("boundary", json!("invoke-only")),
            ("numerator_includes", json!(["measure"])),
            ("numerator_excludes", json!(["setup"])),
        ] {
            let mut bad = value.clone();
            bad["lifecycle_cost_plan"][key] = bad_value;
            assert!(
                serde_json::from_value::<Request>(bad)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        let mut bad = value;
        bad["diagnostic"] = json!(true);
        bad["execution"]["configuration"] = protocol::configuration(42, true);
        assert!(
            serde_json::from_value::<Request>(bad)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn market_extension_population_growth_and_recovery_are_explicit() {
        let mut value = request();
        value["workload"] = json!("application");
        value["genesis"] = json!("market");
        value["object_count"] = json!(3);
        value["market_population"] = json!(4);
        value["market_mode"] = json!("growth");
        value["steps"] = json!((0..9).map(|i| json!({
            "module":"market", "function": if i==0 {"swap"} else {"swap_and_record"},
            "entry_id": if i==0 {0} else {5}, "payload_hex":"01000000",
            "role":if i==0 {"warmup"} else {"measure"}, "resource_limit":5_000_000,
            "access":"Write", "expected":"Committed", "object_index":if i==0 {0} else {(i-1)%4}
        })).collect::<Vec<_>>());
        let valid = |v: &Value| {
            serde_json::from_value::<Request>(v.clone())
                .unwrap()
                .validate()
                .is_ok()
        };
        assert_eq!(valid(&value), protocol::test_sequence_profile_available());
        for (key, bad) in [
            ("object_index", json!(4)),
            ("entry_id", json!(1)),
            ("access", json!("WriteDelete")),
            ("resource_limit", json!(1)),
        ] {
            let mut wrong = value.clone();
            wrong["steps"][1][key] = bad;
            assert!(!valid(&wrong));
        }
        for (key, bad) in [
            ("market_population", json!(0)),
            ("market_mode", json!("early")),
            ("genesis", json!("rw-zero")),
            ("lifecycle_pilot", json!(true)),
        ] {
            let mut wrong = value.clone();
            wrong[key] = bad;
            assert!(!valid(&wrong));
        }
        assert_eq!(market_wallet_id(0), 97);
        assert_eq!(market_wallet_id(63), 1063);
        value["market_population"] = json!(1);
        value["market_mode"] = json!("control");
        value["steps"] = json!((0..6).map(|i| json!({
            "module":"market", "function": if i==1 {"observe"} else {"swap"},
            "entry_id": if i==1 {4} else {0}, "payload_hex": if i==1 {"00000000"} else {"01000000"},
            "role":if i==0 {"warmup"} else if i==1 {"measure"} else {"recovery"}, "resource_limit":5_000_000,
            "access":"Write", "expected":"Committed", "object_index":0
        })).collect::<Vec<_>>());
        assert_eq!(valid(&value), protocol::test_sequence_profile_available());
        value["steps"].as_array_mut().unwrap().pop();
        assert!(!valid(&value));
    }

    #[test]
    fn resource_samples_stay_outside_timed_runs_and_are_bounded() {
        for index in 0..100 {
            assert!(!diagnostic_resource_sample_due(
                false, index, 100, "measure"
            ));
        }
        assert!(diagnostic_resource_sample_due(true, 0, 100, "measure"));
        assert!(!diagnostic_resource_sample_due(true, 1, 100, "measure"));
        assert!(diagnostic_resource_sample_due(true, 16, 100, "measure"));
        assert!(diagnostic_resource_sample_due(true, 99, 100, "measure"));
        assert!(diagnostic_resource_sample_due(true, 1, 100, "recovery"));
    }

    #[test]
    fn market_scale_and_open_arrival_keep_exact_business_authority() {
        let mut v = request();
        v["workload"] = json!("application");
        v["genesis"] = json!("market");
        v["object_count"] = json!(3);
        v["steps"][0]["module"] = json!("market");
        v["steps"][0]["function"] = json!("swap");
        v["steps"][0]["payload_hex"] = json!("01000000");
        v["steps"][0]["access"] = json!("Write");
        let step = v["steps"][0].clone();
        let valid = |v: &Value| {
            serde_json::from_value::<Request>(v.clone())
                .unwrap()
                .validate()
                .is_ok()
        };
        for count in [8, 32] {
            v["steps"] = json!(vec![step.clone(); count]);
            assert_eq!(valid(&v), protocol::test_sequence_profile_available());
        }
        v["steps"] = json!(vec![step.clone(); 128]);
        assert!(!valid(&v));
        v["arrival"] =
            json!({"interval_ns": 1_000_000, "capacity": 8, "drain_ns": 2_000_000_000u64});
        assert_eq!(valid(&v), protocol::test_sequence_profile_available());
        v["steps"][1]["payload_hex"] = json!("0a000000");
        assert!(!valid(&v));
        v["steps"] = json!(vec![step; 257]);
        assert!(!valid(&v));
    }

    #[test]
    fn market_requires_exact_authority_and_recovery_schedule() {
        let mut v = request();
        v["workload"] = json!("application");
        v["genesis"] = json!("market");
        v["object_count"] = json!(3);
        v["steps"][0]["module"] = json!("market");
        v["steps"][0]["function"] = json!("swap");
        v["steps"][0]["payload_hex"] = json!("0a000000");
        v["steps"][0]["access"] = json!("Write");
        let valid = |v: &Value| {
            serde_json::from_value::<Request>(v.clone())
                .unwrap()
                .validate()
                .is_ok()
        };
        assert_eq!(valid(&v), protocol::test_sequence_profile_available());
        for (key, value) in [
            ("access", json!("WriteDelete")),
            ("payload_hex", json!("00000000")),
            ("module", json!("state")),
            ("expected", json!("Deny78")),
        ] {
            let mut wrong = v.clone();
            wrong["steps"][0][key] = value;
            assert!(!valid(&wrong));
        }
        let mut recovery = v["steps"][0].clone();
        recovery["role"] = json!("recovery");
        v["steps"][0]["function"] = json!("swap_then_abort");
        v["steps"][0]["expected"] = json!("Deny77");
        assert!(!valid(&v));
        v["steps"].as_array_mut().unwrap().push(recovery);
        assert_eq!(valid(&v), protocol::test_sequence_profile_available());
        v["genesis"] = json!("market-boundary");
        assert!(!valid(&v));
        v["steps"][0]["function"] = json!("liquidate");
        v["steps"][0]["payload_hex"] = json!("14000000");
        v["steps"][0]["expected"] = json!("Deny78");
        assert_eq!(valid(&v), protocol::test_sequence_profile_available());
        v["steps"][1]["function"] = json!("liquidate");
        assert!(!valid(&v));
    }

    #[test]
    fn existing_assets_require_frozen_batch_and_rollback_retry_order() {
        let mut v = request();
        v["workload"] = json!("application");
        v["genesis"] = json!("existing-assets");
        v["object_count"] = json!(2);
        v["steps"][0]["module"] = json!("state");
        v["steps"][0]["function"] = json!("transfer_two");
        v["steps"][0]["payload_hex"] = json!("00000000");
        v["steps"][0]["access"] = json!("WriteDelete");
        let valid = |v: &Value| {
            serde_json::from_value::<Request>(v.clone())
                .unwrap()
                .validate()
                .is_ok()
        };
        assert_eq!(valid(&v), protocol::test_sequence_profile_available());
        let success = v["steps"][0].clone();
        v["steps"][0]["payload_hex"] = json!("01000000");
        v["steps"][0]["expected"] = json!("Deny77");
        assert!(!valid(&v));
        v["steps"].as_array_mut().unwrap().push(success);
        v["steps"][1]["role"] = json!("recovery");
        assert_eq!(valid(&v), protocol::test_sequence_profile_available());
        for (key, value) in [
            ("genesis", json!("rw-zero")),
            ("object_count", json!(8)),
            ("object_bytes", json!(16)),
            ("lifecycle_pilot", json!(true)),
        ] {
            let mut changed = v.clone();
            changed[key] = value;
            assert!(!valid(&changed), "{key}");
        }
        v["steps"][1]["payload_hex"] = json!("01000000");
        assert!(!valid(&v));
    }

    #[test]
    fn lifecycle_pilot_is_explicit_and_recovery_is_a_contiguous_suffix() {
        let mut v = request();
        v["genesis"] = json!("rw-zero");
        v["object_bytes"] = json!(4096);
        v["steps"][0]["access"] = json!("Write");
        v["steps"] = json!(vec![v["steps"][0].clone(); 32]);
        assert!(
            serde_json::from_value::<Request>(v.clone())
                .unwrap()
                .validate()
                .is_err()
        );
        v["lifecycle_pilot"] = json!(true);
        assert_eq!(
            serde_json::from_value::<Request>(v.clone())
                .unwrap()
                .validate()
                .is_ok(),
            protocol::test_sequence_profile_available()
        );
        for i in 1..32 {
            v["steps"][i]["role"] = json!("recovery");
        }
        assert_eq!(
            serde_json::from_value::<Request>(v.clone())
                .unwrap()
                .validate()
                .is_ok(),
            protocol::test_sequence_profile_available()
        );
        v["steps"][15]["role"] = json!("measure");
        assert!(
            serde_json::from_value::<Request>(v)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn security_companions_are_bounded_and_cannot_attach_to_function_or_other_hooks() {
        let mut value = request();
        value["module_input"] = json!({"path": "guard.txar", "sha256": "00", "kind": "security", "event": 1,
            "kcall_id": null, "companions": [{"path": "unbound.txar", "sha256": "00", "bound": false}]});
        assert_eq!(
            serde_json::from_value::<Request>(value.clone())
                .unwrap()
                .validate()
                .is_ok(),
            protocol::test_sequence_profile_available()
        );
        value["module_input"]["kind"] = json!("function");
        value["module_input"]["kcall_id"] = json!(0x830);
        assert!(
            serde_json::from_value::<Request>(value.clone())
                .unwrap()
                .validate()
                .is_err()
        );
        value["module_input"]["kind"] = json!("security");
        value["module_input"]["kcall_id"] = Value::Null;
        value["module_input"]["companions"] = json!(
            (0..4)
                .map(|_| json!({"path": "g", "sha256": "00", "bound": true}))
                .collect::<Vec<_>>()
        );
        assert!(
            serde_json::from_value::<Request>(value)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn bounded_multi_object_genesis_rejects_unselected_or_out_of_range_inputs() {
        let mut value = request();
        value["genesis"] = json!("rw-zero");
        value["object_bytes"] = json!(4096);
        value["object_count"] = json!(4);
        value["steps"][0]["access"] = json!("Write");
        value["steps"][0]["object_index"] = json!(3);
        assert_eq!(
            serde_json::from_value::<Request>(value.clone())
                .unwrap()
                .validate()
                .is_ok(),
            protocol::test_sequence_profile_available()
        );
        value["steps"][0]["object_index"] = json!(4);
        assert!(
            serde_json::from_value::<Request>(value.clone())
                .unwrap()
                .validate()
                .is_err()
        );
        value["steps"][0]["object_index"] = json!(0);
        value["object_count"] = json!(1024);
        assert!(
            serde_json::from_value::<Request>(value.clone())
                .unwrap()
                .validate()
                .is_err()
        );
        value["object_count"] = json!(4);
        value["genesis"] = json!("plain");
        assert!(
            serde_json::from_value::<Request>(value)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    fn request() -> Value {
        json!({"schema":"txplane.workload-sequence.request.v2", "sequence_id":"unit", "cell_id":"minimal",
            "seed":0, "repetition":0, "execution": {"logical_sequence_id":"unit","attempt_id":1,"configuration":protocol::configuration(42,false)}, "workload":"sensitive", "diagnostic":false,
            "bpa":"unit.bpa", "kernel":"unit.elf", "bpa_sha256":"00", "kernel_sha256":"00",
            "genesis":"plain", "object_bytes":0, "module_input":null,
            "steps":[{"module":"bench", "function":"minimal", "entry_id":0, "payload_hex":"",
                "role":"measure", "resource_limit":5000000, "access":null, "expected":"Committed"}]})
    }

    // Conformance builds compile test hooks without enabling measurement.
    // Valid E06 request shapes must still respect the production profile gate.
    fn assert_e06_request_profile(value: Value) {
        let result = serde_json::from_value::<Request>(value).unwrap().validate();
        if protocol::test_sequence_profile_available() {
            result.unwrap();
        } else {
            assert_eq!(
                result.unwrap_err().to_string(),
                "production sequence requires a build without observers, the reference loop and full validation"
            );
        }
    }

    #[test]
    fn e06_success_sampling_is_bounded_identical_and_continuous() {
        let mut value = request();
        value["genesis"] = json!("rw-zero");
        value["object_bytes"] = json!(4096);
        let mut primary = value["steps"][0].clone();
        primary["module"] = json!("state");
        primary["function"] = json!("update");
        primary["entry_id"] = json!(1);
        primary["payload_hex"] = json!("01000000");
        primary["access"] = json!("Write");
        let mut warm = primary.clone();
        warm["role"] = json!("warmup");
        value["steps"] = json!(
            std::iter::repeat_n(warm.clone(), 5)
                .chain(std::iter::repeat_n(primary.clone(), 2000))
                .collect::<Vec<_>>()
        );
        value["e06_success_sequence"] =
            json!({"warmup":5,"measure":2000,"order":"warmup-then-measure"});
        let valid = |v: Value| {
            serde_json::from_value::<Request>(v)
                .unwrap()
                .validate()
                .is_ok()
        };
        assert_e06_request_profile(value.clone());
        let mut ipc = value.clone();
        for step in ipc["steps"].as_array_mut().unwrap() {
            step["function"] = json!("ipc_forward");
            step["entry_id"] = json!(9);
            step["payload_hex"] = json!("00000000");
        }
        assert_e06_request_profile(ipc);
        let mut function = value.clone();
        function["genesis"] = json!("plain");
        function["object_bytes"] = json!(0);
        function["module_input"] = json!({"path": "function.txar", "sha256": "00", "kind": "function",
            "event": 0, "kcall_id": 0x830, "companions": []});
        for step in function["steps"].as_array_mut().unwrap() {
            step["module"] = json!("bench");
            step["function"] = json!("function_scale");
            step["entry_id"] = json!(5);
            step["payload_hex"] = json!("4000000001000000");
            step["access"] = Value::Null;
        }
        assert_e06_request_profile(function);
        for (key, change) in [
            ("role", json!("recovery")),
            ("role", json!("warmup")),
            ("payload_hex", json!("02000000")),
            ("entry_id", json!(0)),
            ("expected", json!("Deny77")),
            ("access", json!("Read")),
            ("resource_limit", json!(999)),
            ("object_index", json!(0)),
        ] {
            let mut invalid = value.clone();
            invalid["steps"][100][key] = change;
            assert!(!valid(invalid));
        }
        for (key, change) in [
            (
                "e06_failure_sequence",
                json!({"warmup":5,"measure":2000,"recovery":2000,"order":"failure-recovery-pairs"}),
            ),
            ("lifecycle_pilot", json!(true)),
            ("object_count", json!(1)),
            ("market_population", json!(1)),
            ("workload", json!("normal")),
        ] {
            let mut invalid = value.clone();
            invalid[key] = change;
            assert!(!valid(invalid));
        }
        let mut invalid = value.clone();
        for step in invalid["steps"].as_array_mut().unwrap() {
            step["function"] = json!("create");
            step["entry_id"] = json!(0);
        }
        assert!(!valid(invalid));
        let mut invalid = value.clone();
        invalid["e06_success_sequence"]["measure"] = json!(usize::MAX);
        assert!(!valid(invalid));
        let mut maximum = value.clone();
        maximum["e06_success_sequence"]["measure"] = json!(4090);
        maximum["steps"] = json!(
            std::iter::repeat_n(warm, 5)
                .chain(std::iter::repeat_n(primary.clone(), 4090))
                .collect::<Vec<_>>()
        );
        assert_e06_request_profile(maximum.clone()); // 4095 steps + deployment == 4096.
        maximum["e06_success_sequence"]["measure"] = json!(4091);
        maximum["steps"].as_array_mut().unwrap().push(primary);
        assert!(!valid(maximum));
        value
            .as_object_mut()
            .unwrap()
            .remove("e06_success_sequence");
        assert!(!valid(value)); // old rw-zero bound is unchanged.
    }

    #[test]
    fn e06_long_failure_sequence_keeps_retry_identity_and_capacity() {
        let mut value = request();
        let mut primary = value["steps"][0].clone();
        primary["expected"] = json!("Deny77");
        let mut warmup = primary.clone();
        warmup["role"] = json!("warmup");
        let mut recovery = value["steps"][0].clone();
        recovery["role"] = json!("recovery");
        let steps: Vec<_> = std::iter::repeat_n(warmup, 5)
            .chain((0..2000).flat_map(|_| [primary.clone(), recovery.clone()]))
            .collect();
        value["steps"] = json!(steps);
        value["e06_failure_sequence"] =
            json!({"warmup":5,"measure":2000,"recovery":2000,"order":"failure-recovery-pairs"});
        assert_e06_request_profile(value.clone());
        let mut imported = value.clone();
        imported["genesis"] = json!("rw-zero");
        imported["object_bytes"] = json!(4096);
        for step in imported["steps"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .filter(|s| s["expected"] == "Deny77")
        {
            step["access"] = json!("Write");
        }
        assert_e06_request_profile(imported);
        for (key, changed) in [
            ("payload_hex", json!("ffffffff")),
            ("resource_limit", json!(123)),
            ("expected", json!("Committed")),
            ("entry_id", json!(1)),
        ] {
            let mut invalid = value.clone();
            invalid["steps"][1001][key] = changed;
            assert!(
                serde_json::from_value::<Request>(invalid)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        let mut invalid = value.clone();
        invalid["e06_failure_sequence"]["measure"] = json!(usize::MAX);
        assert!(
            serde_json::from_value::<Request>(invalid)
                .unwrap()
                .validate()
                .is_err()
        );
        value
            .as_object_mut()
            .unwrap()
            .remove("e06_failure_sequence");
        assert!(
            serde_json::from_value::<Request>(value)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn bounded_request_and_no_implicit_defaults() {
        let valid = request();
        assert_eq!(
            serde_json::from_value::<Request>(valid.clone())
                .unwrap()
                .validate()
                .is_ok(),
            protocol::test_sequence_profile_available()
        );
        for (key, value) in [
            ("schema", json!("legacy")),
            ("workload", json!("t6")),
            ("object_bytes", json!(4096)),
            ("steps", json!([])),
        ] {
            let mut invalid = valid.clone();
            invalid[key] = value;
            assert!(
                serde_json::from_value::<Request>(invalid)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        let mut invalid = valid;
        invalid["unexpected_option"] = json!(true);
        assert!(serde_json::from_value::<Request>(invalid).is_err());
    }

    #[test]
    fn recovery_cannot_be_first_rejected_or_followed_by_warmup() {
        for (key, value) in [
            ("role", json!("recovery")),
            ("expected", json!("any-error")),
            ("resource_limit", json!(20000001)),
            ("access", json!("Write")),
            ("payload_hex", json!("x")),
        ] {
            let mut invalid = request();
            invalid["steps"][0][key] = value;
            assert!(
                serde_json::from_value::<Request>(invalid)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
    }

    #[test]
    fn expected_deny_is_not_an_arbitrary_rejection() {
        use crate::abi::{FailureKind, FailureMaterial, ResourceUsage, TransactionReceipt};
        let mut receipt = TransactionReceipt {
            transaction_id: 2,
            status: ReceiptStatus::Rejected(ChainErrorCode::InvalidEffect),
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
            changed_objects: vec![],
            created_objects: vec![],
            deleted_objects: vec![],
            events: vec![],
            event_materials: vec![],
            failure: Some(FailureMaterial {
                kind: FailureKind::UserPanic,
                error_code: 77,
                source_frame_id: 0,
                source_contract_handle: 0,
                message: vec![],
            }),
            fee_settlement: None,
            resource_usage: ResourceUsage::default(),
            trace: vec![],
        };
        assert!(outcome(&receipt, "Deny77"));
        #[cfg(any(feature = "e07-lifetime-retain", feature = "e07-lifetime-reclaim"))]
        {
            assert!(outcome(&receipt, "UserPanic77"));
            assert!(!outcome(&receipt, "UserTrap"));
            receipt.failure.as_mut().unwrap().kind = FailureKind::SemanticError;
            assert!(!outcome(&receipt, "UserPanic77"));
            receipt.failure.as_mut().unwrap().kind = FailureKind::UserTrap;
            assert!(!outcome(&receipt, "UserTrap"));
            receipt.status = ReceiptStatus::Rejected(ChainErrorCode::VmExecutionFailed);
            assert!(outcome(&receipt, "UserTrap"));
            assert!(!outcome(&receipt, "UserPanic77"));
            receipt.status = ReceiptStatus::Rejected(ChainErrorCode::InvalidEffect);
            receipt.failure.as_mut().unwrap().kind = FailureKind::UserPanic;
        }
        assert!(!outcome(&receipt, "Committed"));
        receipt.failure.as_mut().unwrap().error_code = 78;
        assert!(!outcome(&receipt, "Deny77"));
        receipt.status = ReceiptStatus::Rejected(ChainErrorCode::VmExecutionFailed);
        assert!(!outcome(&receipt, "OutOfGas"));
        receipt.status = ReceiptStatus::Rejected(ChainErrorCode::ResourceExhausted);
        assert!(outcome(&receipt, "OutOfGas"));
    }
}

fn objects(runner: &TransactionRunner<VmRouter>, ids: &BTreeSet<u64>) -> Vec<LedgerObject> {
    ids.iter()
        .filter_map(|id| runner.object(*id).cloned())
        .collect()
}

fn object_json(object: &LedgerObject) -> Value {
    let owner = match object.owner {
        OwnerIdentity::Account(id) => json!({"kind": "Account", "id": id}),
        OwnerIdentity::Contract(id) => json!({"kind": "Contract", "id": id}),
        OwnerIdentity::Address(address) => json!({"kind": "Address", "hex": hex_bytes(&address)}),
        _ => json!({"kind": "Other", "raw": format!("{:?}", object.owner)}),
    };
    json!({"id": object.id, "version": object.version, "owner": owner,
        "type_id": object.object_type_id, "length": object.data.len(),
        "data_hex": hex_bytes(&object.data), "data_sha256": hex_bytes(&Sha256::digest(&object.data))})
}

fn gas_json(runner: &TransactionRunner<VmRouter>) -> Result<Value, DynError> {
    let gas = runner
        .gas_object(GAS_OBJECT_ID)
        .ok_or("gas object disappeared")?;
    Ok(
        json!({"id": gas.id, "version": gas.version, "owner": gas.owner,
        "balance": gas.balance, "type_id": gas.object_type_id}),
    )
}

fn outcome(receipt: &crate::abi::TransactionReceipt, expected: &str) -> bool {
    match expected {
        "Committed" => receipt.status == ReceiptStatus::Committed,
        "OutOfGas" => receipt.status == ReceiptStatus::Rejected(ChainErrorCode::ResourceExhausted),
        #[cfg(any(feature = "e07-lifetime-retain", feature = "e07-lifetime-reclaim"))]
        "UserPanic77" | "UserTrap" => {
            receipt.status
                == ReceiptStatus::Rejected(if expected == "UserPanic77" {
                    ChainErrorCode::InvalidEffect
                } else {
                    ChainErrorCode::VmExecutionFailed
                })
                && receipt.failure.as_ref().is_some_and(|f| {
                    if expected == "UserPanic77" {
                        f.kind == crate::abi::FailureKind::UserPanic && f.error_code == 77
                    } else {
                        f.kind == crate::abi::FailureKind::UserTrap
                    }
                })
        }
        "Deny77" | "Deny78" => {
            matches!(
                receipt.status,
                ReceiptStatus::Rejected(ChainErrorCode::InvalidEffect)
            ) && receipt
                .failure
                .as_ref()
                .is_some_and(|f| f.error_code == if expected == "Deny77" { 77 } else { 78 })
        }
        _ => false,
    }
}

fn diagnostic_resource_sample_due(
    diagnostic: bool,
    index: usize,
    count: usize,
    role: &str,
) -> bool {
    diagnostic && (index % 16 == 0 || index + 1 == count || role == "recovery")
}

fn resource_sample(runner: &TransactionRunner<VmRouter>, tx: u64, buffered: usize) -> Value {
    #[cfg(feature = "workload-measurement")]
    let history = Some(runner.workload_history_counts());
    #[cfg(not(feature = "workload-measurement"))]
    let history: Option<(usize, usize)> = None;
    let status = std::fs::read_to_string("/proc/self/status").ok();
    let kib = |key: &str| {
        status.as_ref().and_then(|s| {
            s.lines().find_map(|line| {
                let rest = line.strip_prefix(key)?;
                rest.split_whitespace().next()?.parse::<u64>().ok()
            })
        })
    };
    json!({"transaction_id": tx, "process_rss_kib": kib("VmRSS:"), "process_hwm_kib": kib("VmHWM:"),
        "runner_history_counts": history, "driver_buffered_receipts": buffered,
        "preparation_build_counts": runner.preparation_build_counts(),
        "scope": "diagnostic process including runner/ledger/driver; not VM-only RSS"})
}

/// Execute the formal cold arm. Each sample gets a new factory, a new ledger,
/// a fresh deployment, and then exactly one first invocation. The deployment
/// receipts are retained inside the corresponding row so the evidence cannot
/// be confused with a relabelled steady-state sequence.
fn declared_type_count(package: &bpa::VerifiedBpaPackage) -> usize {
    package.modules.iter().map(|member| member.contract_manifest.creatable_object_types.len()).sum()
}

fn deployment_configuration(declarations: usize, bytes: &[u8]) -> Value {
    json!({"declared_types": declarations, "configuration_sha256": hex_bytes(&Sha256::digest(bytes))})
}

fn produce_first_invoke(
    request: &Request,
    code: &[u8],
    kernel: &[u8],
    package: &bpa::VerifiedBpaPackage,
    artifacts: &BTreeMap<String, ArtifactId>,
    indexes: &BTreeMap<ArtifactId, usize>,
    dependency: &[ArtifactId],
) -> Result<Value, DynError> {
    let _plan = request
        .e06_first_invoke_sequence
        .as_ref()
        .ok_or("missing first-invoke plan")?;
    let step = request.steps.first().ok_or("missing first-invoke step")?;
    let process = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_nanos()
    );
    let clock = Instant::now();
    let mut rows = Vec::with_capacity(request.steps.len() + 1);
    let mut first_deploy = None;
    let mut first_activation = None;
    let declarations = declared_type_count(package);
    let mut measure_start = 0;
    let mut measure_end = 0;
    let mut sessions = Vec::with_capacity(request.steps.len());
    for (index, scheduled) in request.steps.iter().enumerate() {
        let session = format!("{process}:invoke:{index}");
        #[cfg(feature = "e06-transport")]
        let _transport_scope = riscv32_vm::core::e06_transport::InvocationScope::start(&session)?;
        let mut runner = build_runner_with_genesis(
            kernel,
            step.resource_limit,
            CALLER,
            true,
            None,
            false,
            &[],
            request.diagnostic,
            request.execution.formal_loop()?,
            request.execution.static_validation()?,
            |_| Ok(()),
        )?;
        let config_before = runner.encode_kernel_artifact_config()?;
        let deployment = TransactionBuilder::deploy(
            1,
            DEFAULT_CONTRACT_ID,
            ArtifactFormat::RiscvElf32Le,
            code.to_vec(),
            metadata_placeholder_abi(),
        )
        .caller(CALLER)
        .resource_limit(step.resource_limit)
        .encode()?;
        runner.submit_transaction(&deployment)?;
        let (deploy_start, deploy_end, deployed) = execute_next(&mut runner, clock)?;
        if deployed.status != ReceiptStatus::Committed {
            return Err("fresh first-invoke deployment rejected".into());
        }
        let config_deployed = runner.encode_kernel_artifact_config()?;
        ensure_deployed_selected_entry(
            &runner,
            artifacts[&step.module],
            &step.module,
            &step.function,
        )?;
        let payload = parse_hex(&step.payload_hex, "payload")?;
        submit_contract_with_objects(
            &mut runner,
            2,
            artifacts[&step.module],
            CALLER,
            step.resource_limit,
            &step.module,
            &step.function,
            &payload,
            dependency,
            &[],
        )?;
        let (start, end, receipt) = execute_next(&mut runner, clock)?;
        if !outcome(&receipt, &step.expected) {
            return Err("fresh first-invoke sample rejected".into());
        }
        let config_final = runner.encode_kernel_artifact_config()?;
        if config_final != config_deployed {
            return Err("first invocation changed the published configuration".into());
        }
        let activation = json!({"before_hex":hex_bytes(&config_before), "active_hex":hex_bytes(&config_before),
            "deployment":deployment_configuration(declarations, &config_deployed),
            "final_hex":hex_bytes(&config_final), "module_sha256":null, "companion_sha256":[]});
        if first_activation.get_or_insert_with(|| activation.clone()) != &activation {
            return Err("fresh sessions published different configurations".into());
        }
        let deploy_json = receipt_json(&deployed, indexes, dependency.len(), true)?;
        let mut invoke_json = receipt_json(&receipt, indexes, dependency.len(), false)?;
        if let Some(trace) = receipt
            .trace
            .iter()
            .find_map(|item| item.strip_prefix("txplane-workload-observation-v1;"))
        {
            invoke_json["workload_observation"] =
                serde_json::from_str(trace).unwrap_or(Value::Null);
        }
        if first_deploy.is_none() {
            first_deploy = Some(json!({"role":"deploy", "service_start_ns":deploy_start,
                "service_end_ns":deploy_end, "lifecycle_phase":"deploy", "receipt":deploy_json}));
        }
        if scheduled.role == "measure" {
            if measure_start == 0 {
                measure_start = start;
            }
            measure_end = end;
        }
        sessions.push(session.clone());
        rows.push(
            json!({"role": scheduled.role, "service_start_ns": start, "service_end_ns": end,
            "module": step.module, "function": step.function, "entry_id": step.entry_id,
            "payload_hex": step.payload_hex, "resource_limit": step.resource_limit,
            "lifecycle_phase": "first-invoke", "session_instance_id": session,
            "ledger_instance_id": format!("{session}:ledger"),
            "factory_instance_id": format!("{session}:factory"),
            "deployment_receipt": deploy_json, "imports": [],
            "objects_before": if request.diagnostic {json!([])} else {Value::Null},
            "objects_after": if request.diagnostic {json!([])} else {Value::Null},
            "receipt": invoke_json}),
        );
    }
    let mut transactions = Vec::with_capacity(rows.len() + 1);
    transactions.push(first_deploy.ok_or("missing first deployment evidence")?);
    transactions.extend(rows);
    Ok(
        json!({"schema": protocol::SCHEMA, "test_only": false, "workload_id": request.workload,
        "sequence_id": request.sequence_id, "cell_id": request.cell_id, "seed": request.seed,
        "repetition": request.repetition, "terminal_status": "completed", "diagnostic": request.diagnostic,
        "process_instance_id": process, "ledger_instance_id": format!("{process}:ledger"),
        "factory_instance_id": format!("{process}:factory"), "backend": "TxPlaneRv32",
        "fallback_count": FALLBACK_COUNT, "bpa_sha256": request.bpa_sha256, "kernel_sha256": request.kernel_sha256,
        "driver_sha256": hex_bytes(&Sha256::digest(std::fs::read(std::env::current_exe()?)?)),
        "objects_before": [], "objects_after": [], "member_artifact_ids": artifacts,
        "transactions": transactions, "measure_start_ns": measure_start, "measure_end_ns": measure_end,
        "resource_samples": [], "arrivals": null, "gas_before": null, "gas_after": null,
        "clock": "process-relative std::time::Instant nanoseconds", "caller": CALLER,
        "activation": first_activation.ok_or("missing first published configuration")?,
        "fresh_session_ids": sessions,
        "unavailable_metrics": {"exclusive_stages":"not-collected", "host_rss":"not-collected", "pmu":"not-collected"}}),
    )
}

fn produce(request: &Request) -> Result<Value, DynError> {
    request.validate()?;
    if request.workload == "business" {
        return business::produce(request);
    }
    if request.workload == "counter" {
        return counter::produce(request);
    }
    // One clock for artifact loading, runner construction, activation, every
    // transaction and runner teardown. Legacy requests keep their original clock.
    let lifecycle_clock = request.lifecycle_cost_plan.as_ref().map(|_| Instant::now());
    // Read-only G5 diagnostics; reset/snapshot are outside run_next service timing.
    #[cfg(all(
        any(feature = "e07-lifetime-retain", feature = "e07-lifetime-reclaim"),
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    riscv32_vm::e07_cleanup::reset();
    let code = checked_bytes(&request.bpa, &request.bpa_sha256)?;
    let kernel = protocol::checked_kernel(&request.kernel, &request.kernel_sha256)?;
    let package = bpa::read_verified_package(&code)?;
    let artifacts = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
    let indexes = package
        .modules
        .iter()
        .enumerate()
        .map(|(i, m)| (artifacts[&m.name], i))
        .collect();
    if request.e06_first_invoke_sequence.is_some() {
        let step = request.steps.first().ok_or("missing first-invoke step")?;
        let dependencies = contract_closure(&package, &artifacts, &step.module)?;
        if let Some(clock) = lifecycle_clock {
            return fresh_lifecycle::produce(
                request,
                &code,
                &kernel,
                &artifacts,
                &indexes,
                &dependencies,
                declared_type_count(&package),
                clock,
            );
        }
        return produce_first_invoke(
            &request,
            &code,
            &kernel,
            &package,
            &artifacts,
            &indexes,
            &dependencies,
        );
    }
    let mut dependencies = Vec::new();
    let mut input_templates = BTreeSet::new();
    for step in &request.steps {
        let member = package
            .modules
            .iter()
            .find(|m| m.name == step.module)
            .ok_or("missing member")?;
        let entry = member
            .contract_manifest
            .entries
            .iter()
            .find(|e| e.name == step.function)
            .ok_or("missing entry")?;
        if entry.entry_id != step.entry_id
            || !valid_fixed_step_payload(&entry.parameters, &parse_hex(&step.payload_hex, "step payload")?)
        {
            return Err("step metadata identity/signature mismatch".into());
        }
        if step.access.is_some() {
            for slot in &entry.object_slots {
                if slot.direction == txplane_artifact::ObjectDirectionV1::Input
                    && slot.source == txplane_artifact::ObjectSourceV1::SenderProvided
                {
                    input_templates.insert(slot.object_type_id);
                }
            }
        }
        dependencies.push(contract_closure(&package, &artifacts, &step.module)?);
    }
    let caller = if request.genesis == "foundation" {
        0xA11CE
    } else {
        CALLER
    };
    let limit = request
        .steps
        .iter()
        .map(|s| s.resource_limit)
        .max()
        .unwrap();
    let mut business_ids = BTreeSet::new();
    if request.genesis == "foundation" {
        business_ids.extend([BOUND_ID, ARG_ID]);
    }
    if matches!(
        request.genesis.as_str(),
        "rw-zero" | "existing-assets" | "market" | "market-healthy" | "market-boundary"
    ) {
        business_ids
            .extend((0..request.object_count.unwrap_or(1)).map(|i| STATE_ID + u64::from(i)));
    }
    let extra_types = if request.genesis == "foundation" {
        vec![FOUNDATION_TYPE]
    } else {
        package.modules.iter().flat_map(|m| m.contract_manifest.creatable_object_types.iter().copied())
            .filter(|id| *id != OBJECT_TYPE_ID).collect()
    };
    if let Some(population) = request.market_population {
        business_ids.extend((0..population).map(market_wallet_id));
    }
    let object_capacity = if request.genesis == "rw-zero" {
        request.object_bytes.max(SMALL_OBJECT_CAPACITY)
    } else {
        SMALL_OBJECT_CAPACITY
    };
    let mut runner = build_runner_with_type_capacity(
        &kernel,
        limit,
        caller,
        true,
        None,
        false,
        &extra_types,
        request.diagnostic,
        request.execution.formal_loop()?,
        request.execution.static_validation()?,
        None,
        object_capacity,
        DEFAULT_MAX_EFFECT_MATERIAL_BYTES,
        |runner| {
            if request.genesis == "foundation" {
                runner.register_object_type(ObjectType {
                    id: FOUNDATION_TYPE,
                    layout_ref: 1,
                    max_logical_length: 4096,
                    transfer_policy: ObjectTransferPolicy {
                        transferable: true,
                        allowed_recipient_kinds: vec![OwnerKind::Contract],
                        allowed_recipient_object_types: vec![],
                        policy_id: Some(3),
                    },
                })?;
            }
            // The imported state predates transaction one. Seed the same
            // artifact-owned definition that the real deployment will publish.
            let registered_types = runner.register_genesis_package_types(&package, &artifacts)?;
            let genesis_type = |local: u32| {
                registered_types.get(&local).copied().ok_or("genesis object needs a unique package type definition")
            };
            if request.genesis == "foundation" {
                let object_type_id = genesis_type(FOUNDATION_TYPE)?;
                for (id, data) in [
                    (BOUND_ID, b"foundation-bound-state-v0".as_slice()),
                    (ARG_ID, b"foundation-state-v0".as_slice()),
                ] {
                    runner.put_genesis_object(LedgerObject {
                        id,
                        version: 0,
                        owner: OwnerIdentity::Account(caller),
                        object_type_id,
                        data: data.to_vec(),
                    })?;
                }
            } else if matches!(
                request.genesis.as_str(),
                "market" | "market-healthy" | "market-boundary"
            ) {
                let object_type_id = genesis_type(OBJECT_TYPE_ID)?;
                let debt = if request.genesis == "market-healthy" {
                    40u64
                } else {
                    100
                };
                for index in 1..request.market_population.unwrap_or(1) {
                    runner.put_genesis_object(LedgerObject {
                        id: market_wallet_id(index),
                        version: 0,
                        owner: OwnerIdentity::Account(caller),
                        object_type_id,
                        data: [100u64, 1200]
                            .iter()
                            .flat_map(|v| v.to_le_bytes())
                            .collect(),
                    })?;
                }
                let collateral = if request.genesis == "market-boundary" {
                    75u64
                } else {
                    50
                };
                for (index, values) in [
                    vec![100u64, 1200],
                    vec![600, 2000],
                    vec![debt, collateral, 2, 0],
                ]
                .iter()
                .enumerate()
                {
                    runner.put_genesis_object(LedgerObject {
                        id: STATE_ID + index as u64,
                        version: 0,
                        owner: if index == 0 {
                            OwnerIdentity::Account(caller)
                        } else {
                            OwnerIdentity::Contract(artifacts["market"])
                        },
                        object_type_id,
                        data: values.iter().flat_map(|v| v.to_le_bytes()).collect(),
                    })?;
                }
            } else if matches!(request.genesis.as_str(), "rw-zero" | "existing-assets") {
                let local = match input_templates.len() {
                    0 => OBJECT_TYPE_ID,
                    1 => *input_templates.first().unwrap(),
                    _ => return Err("one genesis state cannot represent incompatible entry slot types".into()),
                };
                let object_type_id = genesis_type(local)?;
                for index in 0..request.object_count.unwrap_or(1) {
                    let data = if request.genesis == "existing-assets" {
                        [
                            (1200 / u64::from(request.object_count.unwrap())).to_le_bytes(),
                            u64::from(index).to_le_bytes(),
                        ]
                        .concat()
                    } else {
                        vec![0; request.object_bytes as usize]
                    };
                    runner.put_genesis_object(LedgerObject {
                        id: STATE_ID + u64::from(index),
                        version: 0,
                        owner: OwnerIdentity::Account(caller),
                        object_type_id,
                        data,
                    })?;
                }
            }
            Ok(())
        },
    )?;
    let config_before = runner.encode_kernel_artifact_config()?;
    let setup_end = lifecycle_clock.map(ns);
    let mut module_prepare = Value::Null;
    let activation_observation = Value::Null;
    #[cfg(feature = "workload-measurement")]
    let mut activation_observation = activation_observation;
    if let Some(module) = &request.module_input {
        let prepare_start = lifecycle_clock.map(ns);
        checked_bytes(&module.path, &module.sha256)?;
        if module.kind == "security" {
            // Setup identity is already bound in request.module_input; keep the
            // structured sequence CLI quiet as well as its service intervals.
            activate_security_module_at_with_reporting(
                &mut runner,
                &module.path,
                module.event,
                module.kcall_id,
                2,
                false,
                SECURITY_MODULE_ARTIFACT_ID,
                true,
                false,
            )?;
            for (index, companion) in module.companions.iter().enumerate() {
                checked_bytes(&companion.path, &companion.sha256)?;
                activate_security_module_at_with_reporting(
                    &mut runner,
                    &companion.path,
                    u32::from(companion.bound),
                    None,
                    2,
                    false,
                    SECURITY_MODULE_ARTIFACT_ID + index as u64 + 1,
                    false,
                    false,
                )?;
            }
        } else {
            // The opt-in path schedules exactly the same update, then measures
            // its real height barrier separately from registration/preparation.
            activate_function_module_with_reporting(
                &mut runner,
                &module.path,
                0x830,
                0,
                2,
                lifecycle_clock.is_none(),
                false,
            )?;
        }
        if let Some(clock) = lifecycle_clock {
            module_prepare = json!({"start_ns": prepare_start, "end_ns": ns(clock)});
            #[cfg(feature = "workload-measurement")]
            {
                activation_observation = observe_module_activation(&mut runner, clock, 2)?;
            }
        } else if module.kind == "security" {
            runner.set_block_height(2)?;
        }
    }
    let config_after = runner.encode_kernel_artifact_config()?;
    let before = objects(&runner, &business_ids);
    let gas_before = gas_json(&runner)?;
    let clock = lifecycle_clock.unwrap_or_else(Instant::now);
    let deploy_start = lifecycle_clock.map(ns);
    let deployment = TransactionBuilder::deploy(
        1,
        DEFAULT_CONTRACT_ID,
        ArtifactFormat::RiscvElf32Le,
        code,
        metadata_placeholder_abi(),
    )
    .caller(caller)
    .resource_limit(limit)
    .encode()?;
    runner.submit_transaction(&deployment)?;
    let (start, end, deployed, cost) = execute_observed(&mut runner, clock, request.diagnostic)?;
    let mut costs = vec![cost];
    let mut prepare_starts = deploy_start.map(|start| vec![start]);
    let deploy_end = end;
    // Registration may extend the type directory during deployment. Freeze
    // the execution configuration here, not before the deployment transaction.
    let mut ok = deployed.status == ReceiptStatus::Committed;
    let config_deployed = runner.encode_kernel_artifact_config()?;
    let mut type_bindings = Vec::new();
    if ok && request.diagnostic {
        for member in &package.modules {
            let code_id = artifacts[&member.name];
            let deployed = runner.contract_manifest(code_id).ok_or("published member missing")?;
            let definitions = member.contract_manifest.creatable_object_types.iter()
                .map(|&local| runner.declared_object_type(code_id, local)
                     .map(|id| (local, id)).ok_or("published type missing"))
                .collect::<Result<Vec<_>, _>>()?;
            type_bindings.push(json!({"name":member.name, "artifact_id":code_id,
                "type_bindings":definitions, "create_set":deployed.creatable_object_types}));
        }
    }
    let mut rows = vec![("deploy", start, end, deployed)];
    let mut resources = Vec::new();
    // Outside execute_observed/run_next. All ordinary workload diagnostics now
    // carry a process RSS budget observation; timed runs still collect none.
    if request.diagnostic {
        resources.push(resource_sample(&runner, 1, rows.len()));
    }
    let mut states = Vec::new();
    let mut imports = Vec::new();
    let mut gas_states = Vec::new();
    let mut measure_start = 0;
    let mut measure_end = 0;
    let arrival = if ok {
        request
            .arrival
            .clone()
            .map(|p| super::open_arrival::Queue::start(p, request.steps.len(), clock))
    } else {
        None
    };
    let mut executed = Vec::new();
    #[cfg(feature = "e07-artifact-cache")]
    let mut artifact_cache_rows = Vec::new();
    if ok {
        let mut regular = 0;
        loop {
            let index = if let Some(queue) = &arrival {
                let Some(index) = queue.next() else {
                    break;
                };
                index
            } else {
                if regular == request.steps.len() {
                    break;
                }
                let index = regular;
                regular += 1;
                index
            };
            let step = &request.steps[index];
            #[cfg(feature = "e07-artifact-cache")]
            let cache_before = request.artifact_cache_experiment.as_ref().map(|plan| {
                TxPlaneRv32Factory::g6_snapshot(plan.clear_before_steps.contains(&index))
            });
            if let Some(starts) = &mut prepare_starts {
                starts.push(ns(clock));
            }
            if step.role == "measure" && measure_start == 0 {
                measure_start = ns(clock);
            }
            let payload = parse_hex(&step.payload_hex, "payload")?;
            let mut input = Vec::new();
            if let Some(access) = step.access.as_deref() {
                let id = if request.genesis == "foundation" {
                    ARG_ID
                } else if request.market_population.is_some() {
                    market_wallet_id(step.object_index.unwrap_or(0))
                } else {
                    STATE_ID + u64::from(step.object_index.unwrap_or(0))
                };
                let object = runner
                    .object(id)
                    .ok_or("import object missing between transactions")?;
                let access = match access {
                    "Read" => AccessMode::Read,
                    "Write" => AccessMode::Write,
                    _ => AccessMode::WriteDelete,
                };
                input.push((id, object.version, access));
                if request.genesis == "existing-assets" {
                    for offset in 1..request.object_count.unwrap() {
                        let id = STATE_ID + u64::from(offset);
                        let object = runner.object(id).ok_or("existing asset disappeared")?;
                        input.push((id, object.version, access));
                    }
                }
            }
            let gas_start = request.diagnostic.then(|| gas_json(&runner)).transpose()?;
            let diagnostic_before = request.diagnostic.then(|| objects(&runner, &business_ids));
            submit_contract_with_objects(
                &mut runner,
                rows.len() as u64 + 1,
                artifacts[&step.module],
                caller,
                step.resource_limit,
                &step.module,
                &step.function,
                &payload,
                &dependencies[index],
                &input,
            )?;
            let (start, end, receipt, cost) =
                execute_observed(&mut runner, clock, request.diagnostic)?;
            #[cfg(feature = "e07-artifact-cache")]
            if let Some(before) = cache_before {
                artifact_cache_rows.push(json!({"step":index,"before":before,
                    "after":TxPlaneRv32Factory::g6_snapshot(false)}));
            }
            costs.push(cost);
            if step.role == "measure" {
                measure_end = end;
            }
            business_ids.extend(receipt.created_objects.iter().copied());
            let diagnostic_after = request.diagnostic.then(|| objects(&runner, &business_ids));
            gas_states.push((
                gas_start,
                request.diagnostic.then(|| gas_json(&runner)).transpose()?,
            ));
            ok = outcome(&receipt, &step.expected);
            if let Some(queue) = &arrival {
                queue.complete(index, rows.len() as u64 + 1, end, ok);
            }
            executed.push(index);
            states.push((diagnostic_before, diagnostic_after));
            imports.push(input);
            rows.push((step.role.as_str(), start, end, receipt));
            if diagnostic_resource_sample_due(
                request.diagnostic,
                index,
                request.steps.len(),
                &step.role,
            ) {
                resources.push(resource_sample(&runner, index as u64 + 2, rows.len()));
            }
            if !ok {
                break;
            }
        }
    }
    let finish_start = lifecycle_clock.map(ns);
    let arrivals = arrival.map(|queue| queue.finish());
    let after = objects(&runner, &business_ids);
    let gas_after = gas_json(&runner)?;
    let config_final = runner.encode_kernel_artifact_config()?;
    let lifecycle_end = if let Some(clock) = lifecycle_clock {
        // Final endpoint readbacks and all owned runner teardown are in the
        // numerator; receipt conversion and publication happen afterwards.
        drop(runner);
        Some(ns(clock))
    } else {
        None
    };
    let transactions = rows.iter().enumerate().map(|(i, (role, start, end, receipt))| {
        let mut record = receipt_json(receipt, &indexes, if i == 0 { 0 } else { dependencies[executed[i-1]].len() }, i == 0)
            .unwrap_or_else(|error| json!({"observation_error": error.to_string(), "trace": receipt.trace,
                "raw_status": format!("{:?}", receipt.status), "canonical_receipt_hex": crate::abi::encode_receipt(receipt).map(|b| hex_bytes(&b)).ok()}));
        if let Some(trace) = receipt.trace.iter().find_map(|s| s.strip_prefix("txplane-workload-observation-v1;")) {
            record["workload_observation"] = serde_json::from_str(trace).unwrap_or(Value::Null);
        }
        let step = i.checked_sub(1).map(|index| &request.steps[executed[index]]);
        json!({"role": role, "service_start_ns": start, "service_end_ns": end, "receipt": record,
            "host_cost": costs[i],
            "fee_settlement": receipt.fee_settlement.as_ref().map(|f| json!({
                "gas_object_id": f.gas_object_id, "gas_used": f.gas_used, "fee_amount": f.fee_amount})),
            "gas_before": if i==0 {None} else {gas_states[i-1].0.as_ref()},
            "gas_after": if i==0 {None} else {gas_states[i-1].1.as_ref()},
            "module": step.map(|s| &s.module), "function": step.map(|s| &s.function),
            "payload_hex": step.map(|s| &s.payload_hex), "resource_limit": step.map_or(limit, |s| s.resource_limit),
            "entry_id": step.map(|s| s.entry_id), "lifecycle_phase": if i==0 {"deploy"} else if i==1 {"first-invoke"} else {"materials-reused-new-session"},
            "imports": if i==0 {vec![]} else {imports[i-1].iter().map(|(id, version, access)| json!({"id": id, "version": version, "access": format!("{access:?}")})).collect()},
            "objects_before": if i==0 {None} else {states[i-1].0.as_ref().map(|v| v.iter().map(object_json).collect::<Vec<_>>())},
            "objects_after": if i==0 {None} else {states[i-1].1.as_ref().map(|v| v.iter().map(object_json).collect::<Vec<_>>())},
        })
    }).enumerate().map(|(index, mut tx)| {
        if let Some(starts) = &prepare_starts {
            tx["prepare_start_ns"] = json!(starts[index]);
        }
        tx
    }).collect::<Vec<_>>();
    let process = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_nanos()
    );
    let mut value = json!({"schema": protocol::SCHEMA, "test_only": false, "workload_id": request.workload,
        "sequence_id": request.sequence_id, "cell_id": request.cell_id, "seed": request.seed, "repetition": request.repetition,
        "terminal_status": if ok {"completed"} else {"unexpected-rejection"}, "diagnostic": request.diagnostic,
        "process_instance_id": process, "ledger_instance_id": format!("{process}:ledger"), "factory_instance_id": format!("{process}:factory"),
        "backend": "TxPlaneRv32", "fallback_count": FALLBACK_COUNT, "bpa_sha256": request.bpa_sha256, "kernel_sha256": request.kernel_sha256,
        "driver_sha256": hex_bytes(&Sha256::digest(std::fs::read(std::env::current_exe()?)?)),
        "objects_before": before.iter().map(object_json).collect::<Vec<_>>(), "objects_after": after.iter().map(object_json).collect::<Vec<_>>(),
        "type_identity_scheme": "code-local-v1",
        "type_protocol":protocol::DEFINED_WRITER,
        "member_artifact_ids": artifacts, "deployed_type_bindings":type_bindings,
        "transactions": transactions, "measure_start_ns": measure_start, "measure_end_ns": measure_end,
        "resource_samples": resources,
        "arrivals": arrivals,
        "gas_before": gas_before, "gas_after": gas_after,
        "clock": "process-relative std::time::Instant nanoseconds", "caller": caller,
        "activation": {"before_hex": hex_bytes(&config_before), "active_hex": hex_bytes(&config_after), "final_hex": hex_bytes(&config_final),
            "deployment": deployment_configuration(declared_type_count(&package), &config_deployed),
            "module_sha256": request.module_input.as_ref().map(|m| &m.sha256),
            "companion_sha256": request.module_input.as_ref().map(|m| m.companions.iter().map(|c| &c.sha256).collect::<Vec<_>>()).unwrap_or_default()},
        "unavailable_metrics": {"exclusive_stages": "not-collected", "host_rss": "not-collected", "pmu": "not-collected",
            "per_access_memory_work": "VM step callback exposes PC only, no retired address trace",
            "candidate_writes": "not exposed by receipt", "function_request_result": "not exposed by receipt"}});
    #[cfg(feature = "e07-artifact-cache")]
    if request.artifact_cache_experiment.is_some() {
        value["artifact_cache_experiment"] = json!({
            "mode":TxPlaneRv32Factory::g6_mode(),
            "probe":TxPlaneRv32Factory::g6_probe(),"rows":artifact_cache_rows});
    }
    if let Some(plan) = &request.lifecycle_cost_plan {
        value["lifecycle_cost_plan"] = plan.clone();
        value["activation_observation"] = activation_observation;
        value["lifecycle_observation"] = json!({
            "schema": "txplane.e06-lifecycle-observation.v1",
            "clock": "process-relative std::time::Instant nanoseconds",
            "sequence_start_ns": 0, "sequence_end_ns": lifecycle_end,
            "setup": {"start_ns": 0, "end_ns": setup_end},
            "module_prepare": module_prepare,
            "deploy": {"start_ns": deploy_start, "end_ns": deploy_end},
            "finish": {"start_ns": finish_start, "end_ns": lifecycle_end},
            "transaction_ids": rows.iter().map(|(_, _, _, receipt)| receipt.transaction_id).collect::<Vec<_>>(),
            "denominator_transaction_ids": rows.iter().filter(|(role, _, _, _)| *role == "measure")
                .map(|(_, _, _, receipt)| receipt.transaction_id).collect::<Vec<_>>()});
    }
    #[cfg(all(
        any(feature = "e07-lifetime-retain", feature = "e07-lifetime-reclaim"),
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    {
        value["e07_cleanup_observation"] = riscv32_vm::e07_cleanup::snapshot();
    }
    Ok(value)
}

pub(super) fn main(args: &[String]) -> Result<(), DynError> {
    if args == ["--capabilities"] {
        println!("{}", protocol::capabilities("workload"));
        return Ok(());
    }
    if args.len() != 2 {
        return Err("usage: --workload-sequence REQUEST.json NEW-OUTPUT.json".into());
    }
    let bytes = std::fs::read(&args[0])?;
    let request: Request = serde_json::from_slice(&bytes)?;
    request.validate()?;
    protocol::publish(
        std::path::Path::new(&args[1]),
        &bytes,
        &request.execution,
        "workload",
        || produce(&request),
    )
}
