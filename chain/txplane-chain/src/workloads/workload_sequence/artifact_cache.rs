//! Bounded G6 diagnostics between transactions. The request validates the
//! compiled policy; it cannot switch the executor or clear another cache.
use super::{DynError, Request};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub mode: String,
    pub clear_before_steps: Vec<usize>,
}

pub(super) fn validate(request: &Request) -> Result<(), DynError> {
    let Some(plan) = &request.artifact_cache_experiment else {
        return Ok(()); // Same bytes as clean for integration/gate calibration.
    };
    if plan.mode != crate::vm::TxPlaneRv32Factory::g6_mode()
        || request.execution.static_validation()? != "full"
        || !plan
            .clear_before_steps
            .windows(2)
            .all(|pair| pair[0] < pair[1])
        || plan
            .clear_before_steps
            .iter()
            .any(|&index| index >= request.steps.len())
        || request.workload != "sensitive"
        || request.genesis != "plain"
        || request.diagnostic
        || request.arrival.is_some()
        || request.e06_first_invoke_sequence.is_some()
        || request.lifecycle_cost_plan.is_some()
        || request.module_input.is_some()
        || request
            .steps
            .iter()
            .any(|step| step.access.is_some() || step.expected != "Committed")
    {
        return Err("invalid G6 mode, identity policy or cache-clear schedule".into());
    }
    Ok(())
}
