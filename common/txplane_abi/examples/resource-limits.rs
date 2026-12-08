//! Export the selected protocol's limits; this is not a runtime tuning interface.
use txplane_abi::suite::stable_v1 as wire;
use wire::resource_budget as budget;

fn main() {
    // Unit and accounting lifetime belong to each field, not to its backing array.
    // Counts below exclude invalid/sentinel identities; frame history includes root.
    let rows = [
        ("event_payload_bytes", budget::EVENT_PAYLOAD_BYTES, "bytes", "per_event"),
        ("event_topics_bytes", budget::EVENT_TOPICS_BYTES, "bytes", "per_event"),
        ("events", budget::EVENTS_PER_TX, "events", "transaction"),
        ("event_body_bytes", budget::EVENT_BODY_BYTES_PER_TX, "bytes", "transaction_topics_plus_payload"),
        ("active_tx_policies", budget::ACTIVE_TX_POLICIES, "instances", "cumulative_scope_root_and_binding"),
        ("kcall_facts_bytes", budget::KCALL_FACTS_BYTES, "bytes", "security_invocation"),
        ("effect_facts_bytes", budget::EFFECT_FACTS_BYTES, "bytes", "transaction"),
        ("effect_metadata_bytes", budget::EFFECT_METADATA_BYTES, "bytes", "transaction_excluding_bodies"),
        (
            "process_slot_stride",
            wire::layout::POOL_PROCESS_SLOT_STRIDE,
            "bytes",
            "address_geometry",
        ),
        (
            "active_slots",
            wire::resource_ledger::MAX_SLOTS,
            "slots",
            "active_including_root",
        ),
        (
            "loaded_members",
            budget::LOADED_MEMBERS,
            "members",
            "transaction_root_closure",
        ),
        (
            "loaded_domains",
            budget::LOADED_DOMAINS,
            "domains",
            "transaction_root_closure",
        ),
        (
            "external_entries",
            budget::EXTERNAL_ENTRIES,
            "entries",
            "transaction_root_closure",
        ),
        (
            "call_bindings",
            budget::CALL_BINDINGS,
            "rows",
            "transaction",
        ),
        (
            "entry_security_bindings",
            budget::ENTRY_SECURITY_BINDINGS,
            "rows",
            "transaction",
        ),
        (
            "profile_bytes",
            budget::PROFILE_BYTES,
            "bytes",
            "transaction",
        ),
        (
            "module_config_bytes",
            budget::MODULE_CONFIG_BYTES,
            "bytes",
            "profile_total",
        ),
        (
            "execution_input_bytes",
            budget::EXECUTION_INPUT_BYTES,
            "bytes",
            "transaction",
        ),
        (
            "entry_metadata_bytes",
            budget::ENTRY_METADATA_BYTES,
            "bytes",
            "transaction",
        ),
        (
            "call_facts_bytes",
            budget::CALL_FACTS_BYTES,
            "bytes",
            "security_invocation",
        ),
        (
            "call_bytes",
            budget::CALL_BYTES,
            "bytes",
            "per_call_excluding_envelope",
        ),
        ("return_bytes", budget::RETURN_BYTES, "bytes", "per_return"),
        (
            "copied_bytes",
            budget::COPIED_BYTES_PER_TX,
            "bytes",
            "transaction_actual_copies",
        ),
        (
            "abi_positions_each",
            budget::ABI_POSITIONS_PER_DIRECTION,
            "positions",
            "per_direction",
        ),
        (
            "object_positions_each",
            budget::OBJECT_POSITIONS_PER_DIRECTION,
            "positions",
            "per_direction",
        ),
        (
            "frame_history",
            budget::FRAME_HISTORY_ROWS,
            "frames",
            "transaction_including_root",
        ),
        (
            "objects",
            budget::DISTINCT_OBJECTS_PER_TX,
            "objects",
            "transaction",
        ),
        (
            "grant_history",
            budget::GRANT_HISTORY_ROWS,
            "records",
            "transaction",
        ),
        (
            "effect_candidates",
            budget::EFFECT_CANDIDATES,
            "objects",
            "transaction",
        ),
        (
            "active_projections",
            budget::ACTIVE_PROJECTIONS,
            "records",
            "active",
        ),
        (
            "active_borrows",
            budget::ACTIVE_BORROWS,
            "records",
            "active",
        ),
        (
            "pending_grants",
            budget::PENDING_GRANTS,
            "records",
            "call_candidate",
        ),
        (
            "typed_candidate_grants",
            budget::TYPED_CANDIDATE_GRANTS,
            "records",
            "call_candidate",
        ),
        (
            "write_epochs",
            wire::ledger::DIRTY_SET_AUTHORITY_SNAPSHOT_CAPACITY as u32,
            "epochs",
            "transaction",
        ),
    ];
    println!(
        "{{\"schema\":\"txplane.resource-limits.v1\",\"suite\":{},\"effect_family\":{},\"resource_ledger_family\":{},\"runtime_acceptance\":false,\"counts_exclude_sentinels\":true,\"limits\":[",
        wire::SUITE_ID,
        wire::DESCRIPTOR.effect,
        wire::DESCRIPTOR.resource_ledger
    );
    for (index, (name, value, unit, lifetime)) in rows.iter().enumerate() {
        let comma = if index + 1 == rows.len() { "" } else { "," };
        println!(
            "{{\"name\":\"{name}\",\"value\":{value},\"unit\":\"{unit}\",\"accounting\":\"{lifetime}\"}}{comma}"
        );
    }
    println!("]}}");
}
