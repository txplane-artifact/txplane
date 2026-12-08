//! Matched native SHA-256 service replay, outside all transaction timing windows.
//! Only operation/partial equivalence: no guest authorization, Gas, or atomicity.
use super::{DynError, hex_bytes};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, hint::black_box, time::Instant};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub kernel_symbols: Symbols,
    pub host_path: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Symbols {
    pub path: String,
    pub sha256: String,
}
impl Config {
    pub fn parse(value: &Value) -> Result<Self, DynError> {
        let v: Self = serde_json::from_value(value.clone())?;
        if v.host_path != "sha256-v1"
            || v.kernel_symbols.path.is_empty()
            || v.kernel_symbols.sha256.len() != 64
            || !v
                .kernel_symbols
                .sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err("unsupported E06 diagnostics configuration".into());
        }
        Ok(v)
    }
}
fn decode(value: &Value) -> Result<Vec<u8>, DynError> {
    let text = value.as_str().ok_or("missing SHA256 bytes")?;
    if text.len() % 2 != 0 || text.len() > 2 * 1024 * 1024 {
        return Err("invalid SHA256 byte length".into());
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

pub fn measure(sequence: &Value) -> Result<Value, DynError> {
    let mut inputs: BTreeMap<Vec<u8>, (Vec<u8>, Vec<Value>)> = BTreeMap::new();
    for tx in sequence["transactions"]
        .as_array()
        .ok_or("missing diagnostic transactions")?
    {
        let observation = &tx["receipt"]["workload_observation"]["function_invocations"];
        if observation.is_null() {
            continue;
        }
        if !observation["error"].is_null() {
            return Err("incomplete FUNCTION observation".into());
        }
        for (call_index, call) in observation["calls"]
            .as_array()
            .ok_or("missing FUNCTION calls")?
            .iter()
            .enumerate()
        {
            for (service_index, service) in call["sha256"]
                .as_array()
                .ok_or("missing SHA256 calls")?
                .iter()
                .enumerate()
            {
                if service["hcall_id"].as_u64()
                    != Some(u64::from(
                        txplane_abi::suite::stable_v1::hcall::HCALL_COMPUTE_SHA256,
                    ))
                {
                    return Err("not a SHA256 service invocation".into());
                }
                let input = decode(&service["input_hex"])?;
                let output = decode(&service["output_hex"])?;
                if output.len() != 32 {
                    return Err("invalid SHA256 output".into());
                }
                let value = inputs
                    .entry(input)
                    .or_insert_with(|| (output.clone(), Vec::new()));
                if value.0 != output {
                    return Err("same service input yielded different output".into());
                }
                value
                    .1
                    .push(json!({"transaction_id":tx["receipt"]["transaction_id"],
                    "role":tx["role"], "call_index":call_index,"service_index":service_index}));
                if inputs.len() > 128 {
                    return Err("native service replay capacity exceeded".into());
                }
            }
        }
    }
    let mut cases = Vec::new();
    let service = riscv32_vm::core::workload_observation::host_path_sha256;
    for (input, (expected, matches)) in inputs {
        let actual = service(&input)?;
        if actual != expected {
            return Err("native/guest SHA256 result mismatch".into());
        }
        for _ in 0..8 {
            black_box(service(black_box(&input))?);
        }
        let mut samples = Vec::new();
        for _ in 0..32 {
            let cpu = super::cost_measurement::cpu_now()?;
            let wall = Instant::now();
            for _ in 0..32 {
                black_box(service(black_box(&input))?);
            }
            let wall_ns = super::evidence::ns(wall);
            let cpu_ns = super::cost_measurement::cpu_now()?
                .checked_sub(cpu)
                .ok_or("CPU clock regressed")?;
            samples.push(json!({"wall_ns":wall_ns,"thread_cpu_ns":cpu_ns}));
        }
        cases.push(
            json!({"input_hex":hex_bytes(&input),"output_hex":hex_bytes(&actual),
            "matches":matches,"samples":samples}),
        );
    }
    Ok(
        json!({"schema":"txplane.e06-host-path.v1", "service":"host_call::compute::host_call_sha256_impl",
        "equivalence_scope":"operation", "semantic_equivalence":"partial",
        "timing":"after guest sequence; allocation and digest included; no CallGate/transport/Gas/ledger",
        "warmup_operations":8,"samples_per_case":32,"batch_size":32,
        "cpu_clock":"CLOCK_THREAD_CPUTIME_ID","wall_clock":"std::time::Instant",
        "independent_processes":1,"science_pass":false,"cases":cases}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_uses_matching_inputs_and_rejects_false_guest_outputs() {
        let digest = riscv32_vm::core::workload_observation::host_path_sha256(b"abc").unwrap();
        let mut v = json!({"transactions":[{"receipt":{"transaction_id":2,"workload_observation":{
            "function_invocations":{"error":null,"calls":[{"sha256":[{
                "hcall_id":txplane_abi::suite::stable_v1::hcall::HCALL_COMPUTE_SHA256,
                "input_hex":"616263","output_hex":hex_bytes(&digest)}]}]}}}}]});
        let measured = measure(&v).unwrap();
        assert_eq!(
            measured["cases"][0]["samples"].as_array().unwrap().len(),
            32
        );
        v["transactions"][0]["receipt"]["workload_observation"]["function_invocations"]["calls"]
            [0]["sha256"][0]["output_hex"] = json!("00".repeat(32));
        assert!(measure(&v).is_err());
        assert!(Config::parse(&json!({"host_path":"fake"})).is_err());
        assert!(decode(&json!("é")).is_err());
    }
}
