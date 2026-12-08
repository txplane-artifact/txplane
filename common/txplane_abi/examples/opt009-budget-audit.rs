//! Machine-readable migration gate. This checks selected shared capacities,
//! not runtime behavior; passing this gate alone is NOT GS acceptance.
use txplane_abi::suite::stable_v1 as wire;
use wire::resource_budget as target;

fn main() {
    let rows = [
        (
            "call_bytes",
            wire::resource_ledger::MAX_CALL_DATA_BYTES,
            target::CALL_BYTES,
        ),
        (
            "return_bytes",
            wire::resource_ledger::MAX_RETURN_BYTES,
            target::RETURN_BYTES,
        ),
        (
            "abi_positions_each",
            wire::entry_abi::ENTRY_ABI_MAX_TYPES as u32,
            target::ABI_POSITIONS_PER_DIRECTION,
        ),
        // The current array combines directions; R1 requires 64 + 64 slots.
        (
            "object_positions_combined_storage",
            wire::entry_abi::ENTRY_ABI_MAX_OBJECT_SLOTS as u32,
            2 * target::OBJECT_POSITIONS_PER_DIRECTION,
        ),
        (
            "copied_bytes",
            wire::resource_ledger::MAX_COPIED_BYTES,
            target::COPIED_BYTES_PER_TX,
        ),
        (
            "import_objects",
            wire::ledger::MAX_IMPORTED_OBJECTS as u32,
            target::DISTINCT_OBJECTS_PER_TX,
        ),
        (
            "grant_history_rows",
            wire::ledger::MAX_GRANTS as u32,
            target::GRANT_HISTORY_ROWS,
        ),
        (
            "profile_grant_rows",
            wire::execution_profile::PROFILE_MAX_GRANT_COUNT,
            target::GRANT_HISTORY_ROWS,
        ),
        (
            "effect_candidates",
            wire::ledger::EFFECT_OBSERVE_MAX_CANDIDATES_V1,
            target::EFFECT_CANDIDATES,
        ),
        (
            "profile_effect_candidates",
            wire::execution_profile::PROFILE_MAX_EFFECT_CANDIDATE_COUNT,
            target::EFFECT_CANDIDATES,
        ),
        (
            "frame_history_rows",
            wire::resource_ledger::MAX_FRAMES,
            target::FRAME_HISTORY_ROWS,
        ),
        (
            "call_envelope_bytes",
            wire::ledger::SUITE4_CALL_ENVELOPE_MAX_BYTES,
            target::CALL_ENVELOPE_BYTES,
        ),
        (
            "profile_call_envelope_bytes",
            wire::execution_profile::PROFILE_MAX_CALL_ENVELOPE_BYTES,
            target::CALL_ENVELOPE_BYTES,
        ),
        (
            "artifact_call_envelope_bytes",
            wire::artifact::MEMBER_ENVELOPE_CAPACITY_V1,
            target::CALL_ENVELOPE_BYTES,
        ),
        (
            "memory_call_envelope_bytes",
            wire::memory::MEMBER_ENVELOPE_CAPACITY_V1,
            target::CALL_ENVELOPE_BYTES,
        ),
    ];
    let matches = rows
        .iter()
        .all(|(_, current, required)| current == required);
    println!(
        "{{\"schema\":\"txplane.opt009.capacity-audit.v1\",\"runtime_acceptance\":false,\"shared_capacities_match\":{matches},\"rows\":["
    );
    for (index, (name, current, required)) in rows.iter().enumerate() {
        let comma = if index + 1 == rows.len() { "" } else { "," };
        println!(
            "{{\"name\":\"{name}\",\"selected\":{current},\"target\":{required},\"matches\":{}}}{comma}",
            current == required
        );
    }
    println!("]}}");
    if std::env::args().any(|arg| arg == "--require-migrated") && !matches {
        std::process::exit(1);
    }
}
