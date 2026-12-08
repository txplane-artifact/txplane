//! Detached VM observations for builds with a functional observer.
use super::receipt_projection::sha;
use serde_json::{Value, json};
use txplane_chain::vm::TxPlaneRv32Observer;

fn ownership(value: &txplane_chain::abi::OwnershipMaterial) -> Value {
    use txplane_chain::abi::OwnershipRecipient;
    let recipient = match &value.recipient {
        OwnershipRecipient::Contract(id) => json!({"contract":id}),
        OwnershipRecipient::Object(id) => json!({"object":id}),
        OwnershipRecipient::Encoded(bytes) => json!({"address":bytes}),
        OwnershipRecipient::Shared(version) => json!({"shared":version}),
        OwnershipRecipient::Immutable => json!({"immutable":true}),
    };
    json!({"grant":value.source_grant_id,"frame":value.source_frame_id,
           "contract":value.source_contract_handle,"status":value.source_grant_status,
           "key":value.bound_state_key,"recipient":recipient})
}

pub fn observed(o: &TxPlaneRv32Observer) -> Value {
    json!({"input":o.prepared_input().map(|p|json!({"suite":p.abi_suite_id,"root_entry":p.contract_manifests[0].entry_abi.entry_id,
        "profile_sha256":sha(format!("{:?}",p.profile).as_bytes()),
        "config_sha256":sha(format!("{:?}",p.kernel_config).as_bytes()),
        "environment":format!("{:?}",p.environment),
        "entry_metadata":p.entry_metadata,
        "call_bindings":p.call_binding_imports.iter().map(|v|json!({"contract":v.target_contract_handle,"entry":v.target_entry_id})).collect::<Vec<_>>(),
        "objects":p.object_imports.iter().map(|v|json!({"id":v.ledger_object_id,"version":v.input_version,"type":v.object_type_id,"layout":v.object_layout_ref,"length":v.logical_length})).collect::<Vec<_>>(),
        "bound":p.bound_state_access.iter().map(|v|json!({"object":v.object_import_ref,"contract":v.contract_handle,"key":v.bound_state_key,"rights":v.rights.0})).collect::<Vec<_>>(),
        "arguments":p.root_argument_access.iter().map(|v|json!({"object":v.object_import_ref,"path":v.value_path_id,"rights":v.rights.0})).collect::<Vec<_>>(),
        "contracts":p.contract_imports.iter().enumerate().map(|(i,v)|json!({"id":i,"artifact":p.contract_manifests[i].contract_artifact_id,"domain":v.domain_id,"first_entry":v.entry_first,"call_binding_first":v.call_binding_first,
            "name":p.contract_manifests[i].prelink_entry_signatures.first().map(|s|s.module.as_str()),"entry_ids":p.contract_manifests[i].prelink_entry_signatures.iter().map(|s|s.entry_id).collect::<Vec<_>>()})).collect::<Vec<_>>()})),
        "termination":o.terminations().into_iter().map(|(id,s,left)|json!({"transaction":id,"class":s.class.as_str(),"detail":s.detail,"gas_left":left})).collect::<Vec<_>>(),
        "meters":o.functional_evidence().iter().map(|(id,m)| {
            #[cfg(any(feature="e07-sec-trace", feature="e08-sec-trace"))]
            let stages = {let c=&m.g3_stage_clock; json!({"exclusive_ns":c.exclusive_ns,"entries":c.entries,
                "stack":c.stack,"errors":c.errors,"marker_count":c.marker_count,
                "counters":c.counters,"counter_samples":c.counter_samples,"counter_marker_count":c.counter_marker_count,"first_ns":c.first_ns,"last_ns":c.last_ns})};
            #[cfg(not(any(feature="e07-sec-trace", feature="e08-sec-trace")))]
            let stages = Value::Null;
            json!({"transaction":id,"instructions":m.instruction_classes,"instruction_failed":m.instruction_charge_failed,"failed_instruction":m.failed_instruction,"hcalls":m.hcall_charges,
            "g3_host_phases":m.g3_host_phases,"g3_stages":stages,
            "g3_pc_counts":m.g3_pc_counts.iter().map(|((mode,view,pc),count)|json!([mode,view,pc,count])).collect::<Vec<_>>(),
            "traps":m.traps.iter().map(|t|json!({"cause":t.cause,"pc":t.trap_pc,"value":t.trap_value,"gpr":t.gpr})).collect::<Vec<_>>()})}).collect::<Vec<_>>(),
        "user_transfers":o.user_transfers().iter().map(|(view,source,target,rd,count)|json!({
            "view":view,"source_pc":source,"target_pc":target,"rd":rd,"count":count
        })).collect::<Vec<_>>(),
        "vm":o.vm_events().into_iter().map(|e|json!({"sequence":e.sequence,"transaction":e.transaction_id,"pc":e.pc,"kind":format!("{:?}",e.kind),"call":e.call_id,"request_selector":e.request_selector,"request_value":e.request_value,"a0":e.checkpoint_a0,"a1":e.checkpoint_a1,
            "status":e.status,"mode":e.mode.map(|m|format!("{m:?}")),"view":e.memory_view,"owner":e.owner_slot,"generation":e.generation,
            "gas_left":e.gas_remaining,"fault":e.fault_point.map(|f|format!("{f:?}")),"fault_address":e.fault_address,"fault_address_view":e.fault_address_view,"fault_address_owner_slot":e.fault_address_owner_slot,"access_address":e.access_address,"output_address":e.output_address,"dirty_backend_pages":e.dirty_backend_pages,
            "ids":e.object_ids,"bits":e.write_bits,"before":e.output_before,"output":e.output_bytes,"copy_bytes":e.copied_bytes,
            "object_words":e.object_words.into_iter().map(|(object,va,backing,word,dirty)|json!({"object":object,"va":va,"backing":backing,"word":word,"dirty":dirty})).collect::<Vec<_>>(),
            "reset":e.reset_counts.into_iter().collect::<std::collections::BTreeMap<_,_>>(),
            "write":e.kernel_write.map(|w|json!({"tag":w.tag,"offset":w.offset,"address":w.address,"bytes":w.bytes})),
            "pages":e.object_pages.map(|ps|ps.into_iter().map(|p|json!({"object":p.object_handle,"view":p.view,"slot":p.owner_slot,"generation":p.generation,"va":p.virtual_page,"backing":p.backend_page,"perm":p.perm,"immutable":p.immutable_backing})).collect::<Vec<_>>())})).collect::<Vec<_>>(),
        "host":o.host_events().iter().map(|e|json!({"sequence":e.sequence,"transaction":e.transaction_id,"kind":format!("{:?}",e.kind),"fault":e.fault_point.map(|f|format!("{f:?}")),"digest":e.material_digest})).collect::<Vec<_>>(),
        "terminal_stage_retries":o.terminal_stage_retries().iter().map(|e|json!({
            "sequence":e.sequence,"transaction":e.transaction_id,"attempt":e.attempt,
            "error":format!("{:?}",e.error_code),"digest":e.staged_request_digest,
            "gas_left_before":e.gas_left_before,"gas_left_after":e.gas_left_after,
            "gas_used_before":e.gas_used_before,"gas_used_after":e.gas_used_after,
            "service_gas_before":e.service_gas_before,"service_gas_after":e.service_gas_after,
            "copied_before":e.copied_bytes_before,"copied_after":e.copied_bytes_after,
            "read_calls":e.read_calls,"materialize_calls":e.materialize_calls})).collect::<Vec<_>>(),
        "grant_snapshots":o.grant_snapshots().into_iter().map(|s|json!({"sequence":s.sequence,"transaction":s.transaction_id,
            "dirty":s.dirty.map(|rows|rows.into_iter().map(|r|json!({"handle":r.dirty_set_handle,"object":r.object_id,"grant":r.grant_id,"frame":r.source_frame_id})).collect::<Vec<_>>()),
            "records":s.records.map(|rows|rows.into_iter().map(|r|json!({"parent":r.parent_grant_id,"object":r.object_id,"subject_kind":r.subject_kind,"subject":r.subject_id,"offset":r.range_offset,"length":r.range_length,"rights":r.rights,"status":r.status})).collect::<Vec<_>>()),
            "frames":s.frames.map(|rows|rows.into_iter().map(|(r,domain)|json!({"parent":r.parent_frame_id,"contract":r.contract_handle,"entry":r.entry_id,"state":r.final_state,"domain":domain})).collect::<Vec<_>>())})).collect::<Vec<_>>(),
        "failure_materials":o.failure_materials().into_iter().map(|(_,b)|b).collect::<Vec<_>>(),
        "security":o.security_evidence().into_iter().map(|(_,b)|b).collect::<Vec<_>>(),
            "effects":o.effect_stages().iter().map(|s|json!({"trace_level":s.trace_level,
            "projections":s.root_object_projections.iter().map(|p|json!({"path":p.value_path_id,"object":p.object_id,"offset":p.range_offset,"length":p.range_length})).collect::<Vec<_>>(),
            "events":s.event_materials.iter().map(|e|json!({"frame":e.source_frame_id,"contract":e.emitter_contract_handle,"type":e.event_type,"topics":e.topics,"payload":e.payload})).collect::<Vec<_>>(),
            "objects":s.object_materials.iter().map(|v|json!({"id":v.object_id,"operation":format!("{:?}",v.operation),"type":v.object_type_id,"length":v.logical_length,"data":v.data,"ownership":v.ownership.as_ref().map(ownership),
            "writes":v.write_epochs.iter().map(|w|json!({"grant":w.grant_id,"frame":w.source_frame_id})).collect::<Vec<_>>()})).collect::<Vec<_>>() })).collect::<Vec<_>>()})
}
