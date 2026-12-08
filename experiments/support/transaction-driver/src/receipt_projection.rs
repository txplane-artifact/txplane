//! Detached receipt projection shared by the experiment driver and COMP.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use txplane_chain::abi::TransactionReceipt;

pub fn sha(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
pub fn receipt(r: &TransactionReceipt) -> Value {
    json!({"status":format!("{:?}",r.status),"transaction":r.transaction_id,
        "gas":r.resource_usage.gas_consumed,"fee":r.fee_settlement.as_ref().map(|f|json!({"object":f.gas_object_id,"gas":f.gas_used,"amount":f.fee_amount})),
        "cross_domain_calls":r.resource_usage.cross_domain_calls,
        "changed":r.changed_objects,"created":r.created_objects,"deleted":r.deleted_objects,
        "failure":r.failure.as_ref().map(|f|json!({"kind":f.kind as u32,"code":f.error_code,"frame":f.source_frame_id,"contract":f.source_contract_handle,"message":f.message})),
        "events":r.event_materials.iter().map(|e|json!({"frame":e.source_frame_id,"contract":e.emitter_contract_handle,"type":e.event_type,"topics":e.topics,"payload":e.payload})).collect::<Vec<_>>(),"trace":r.trace})
}
