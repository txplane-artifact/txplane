// SPDX-License-Identifier: MPL-2.0

//! One-shot trusted `CALL_ENTER` fact block from the frozen T7 hook ABI.
//!
//! The block is built after fixed CALL checks and candidate-Grant staging, but
//! before a target MemoryView, child arguments or active Grants are published.
//! It is kernel-private RW/NX scratch; the eventual typed module dispatcher
//! receives its address in `a0` and may only read it during that invocation.

use kernel_abi::{
    contract_table::CONTRACT_HANDLE_INVALID,
    gate::{
        CallAncestorViewV1, CallEnterPayloadV1, FRAME_ID_NONE, ProposedGrantViewV1, SECURITY_EVENT_CALL_ENTER,
        SecurityHookInputHeaderV1, is_assigned_frame_id,
    },
    hook::CALL_ENTER_MAX_ANCESTORS,
    security_profile::SystemHookBindingV1,
};

const INVALID_DOMAIN_ID: u32 = u32::MAX;

use crate::entry_abi::ResolvedEntrySecurityBinding;

/// Bounded backing for actual arguments, ancestors and proposed Grant rows.
/// Root import candidates may exceed the 64 positions of a nested CALL.
pub const CALL_ENTER_FACTS_CAPACITY: usize = kernel_abi::selected_suite::resource_budget::CALL_FACTS_BYTES as usize;

#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct CallEnterFactsScratch([u8; CALL_ENTER_FACTS_CAPACITY]);

#[gkostd::link_section(".call_facts")]
static CALL_ENTER_FACTS: gkostd::cell::PinnedStorage<CallEnterFactsScratch> =
    gkostd::cell::PinnedStorage::new(CallEnterFactsScratch([0; CALL_ENTER_FACTS_CAPACITY]));

// Both projections have the same total byte budget. Table limits are independent
// maxima, not a promise that all maximum tables and arguments fit simultaneously.
const TYPED_CALL_ENTER_FACTS_CAPACITY: usize = CALL_ENTER_FACTS_CAPACITY;
// A full ordinary argument region plus every legal child object position and
// active ancestor fits. Root/import-only projections are checked by actual size.
const _: () = assert!(
    TYPED_CALL_ENTER_FACTS_CAPACITY
        >= SecurityHookInputHeaderV1::BYTE_LEN
            + kernel_abi::wire::hook::CallEnterPayloadV2::BYTE_LEN
            + kernel_abi::entry_abi::MAX_CALL_DATA_BYTES as usize
            + kernel_abi::selected_suite::resource_budget::ACTIVE_SLOTS as usize * CallAncestorViewV1::BYTE_LEN
            + kernel_abi::entry_abi::ENTRY_ABI_MAX_OBJECT_SLOTS * kernel_abi::wire::hook::ProposedGrantViewV2::BYTE_LEN
            + 4
);

#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct TypedFactsScratch([u8; TYPED_CALL_ENTER_FACTS_CAPACITY]);

static TYPED_CALL_ENTER_FACTS: gkostd::cell::PinnedStorage<TypedFactsScratch> =
    gkostd::cell::PinnedStorage::new(TypedFactsScratch([0; TYPED_CALL_ENTER_FACTS_CAPACITY]));

fn read_call_payload(address: u32) -> Result<CallEnterPayloadV1, ()> {
    let mut bytes = [0; CallEnterPayloadV1::BYTE_LEN];
    gkostd::mm::guest::copy_in(address, &mut bytes)?;
    CallEnterPayloadV1::from_le_bytes(&bytes).ok_or(())
}

fn read_proposed_grant(address: u32) -> Result<ProposedGrantViewV1, ()> {
    let mut bytes = [0; ProposedGrantViewV1::BYTE_LEN];
    gkostd::mm::guest::copy_in(address, &mut bytes)?;
    ProposedGrantViewV1::from_le_bytes(&bytes).ok_or(())
}

/// Build the V3 view after binding fields have been installed, before entering
/// the module. It never publishes a Grant, MemoryView or user mapping.
pub fn project_typed_call(facts_va: u32) -> Result<u32, ()> {
    #[cfg(feature = "e07-stage-trace")]
    gkostd::measurement::count::<8>(1);
    use kernel_abi::wire::hook::{CallEnterPayloadV2, ProposedGrantViewV2};

    // The only CALL_ENTER producer is this module's trusted V1 scratch.
    if facts_va != base() {
        return Err(());
    }
    let header = read_header(facts_va);
    if header.event_kind != SECURITY_EVENT_CALL_ENTER
        || header.payload_offset != SecurityHookInputHeaderV1::BYTE_LEN as u32
        || header.payload_length != CallEnterPayloadV1::BYTE_LEN as u32
        || header.total_length as usize > CALL_ENTER_FACTS_CAPACITY
    {
        return Err(());
    }
    let payload_address = facts_va.checked_add(header.payload_offset).ok_or(())?;
    let mut call = read_call_payload(payload_address)?;
    if !kernel_abi::gate::call_enter_projection_ranges_well_formed(call, header.total_length)
        || call.proposed_grant_count > kernel_abi::wire::hook::MAX_TYPED_CANDIDATE_GRANTS as u32
    {
        return Err(());
    }
    let extra = CallEnterPayloadV2::BYTE_LEN - CallEnterPayloadV1::BYTE_LEN;
    let total = (header.total_length as usize)
        .checked_add(extra)
        .and_then(|length| length.checked_add(call.proposed_grant_count as usize * size_of::<u32>()))
        .ok_or(())?;
    if total > TYPED_CALL_ENTER_FACTS_CAPACITY {
        return Err(());
    }
    let source_grants = call.proposed_grants_offset;
    for offset in [
        &mut call.argument_offset,
        &mut call.ancestors_offset,
        &mut call.proposed_grants_offset,
    ] {
        if *offset != 0 {
            *offset = offset.checked_add(extra as u32).ok_or(())?;
        }
    }
    let payload = CallEnterPayloadV2::new(call);
    // The source scratch is word-aligned even when arguments are the last
    // region. V3 publishes the logical end, not those private padding bytes.
    let logical_length = kernel_abi::gate::typed_call_enter_projection_len(payload).ok_or(())?;
    if logical_length as usize > total {
        return Err(());
    }
    let typed_base = TYPED_CALL_ENTER_FACTS.address() as u32;
    // No references to the static survive a module call. Scrub stale tails too.
    gkostd::mm::guest::zero(typed_base, total as u32)?;
    gkostd::mm::guest::copy_between(
        typed_base.checked_add(extra as u32).ok_or(())?,
        facts_va,
        header.total_length,
    )?;
    let mut typed_header = header;
    typed_header.payload_length = CallEnterPayloadV2::BYTE_LEN as u32;
    typed_header.total_length = logical_length;
    if !kernel_abi::gate::security_hook_input_is_well_formed(typed_header)
        || CallEnterPayloadV2::from_le_bytes(&payload.to_le_bytes()).is_none()
    {
        return Err(());
    }
    gkostd::mm::guest::copy_out(typed_base, &typed_header.to_le_bytes())?;
    gkostd::mm::guest::copy_out(
        typed_base.checked_add(typed_header.payload_offset).ok_or(())?,
        &payload.to_le_bytes(),
    )?;
    for index in 0..call.proposed_grant_count {
        let address = facts_va
            .checked_add(source_grants)
            .and_then(|value| value.checked_add(index * ProposedGrantViewV1::BYTE_LEN as u32))
            .ok_or(())?;
        let grant = read_proposed_grant(address)?;
        if !kernel_abi::gate::proposed_grant_is_well_formed(grant) {
            return Err(());
        }
        let object = crate::object_table::get(grant.object_id).ok_or(())?;
        if object.object_type_id == 0 {
            return Err(());
        }
        let row = ProposedGrantViewV2 {
            grant,
            object_type_id: object.object_type_id,
        };
        let bytes = row.to_le_bytes();
        if ProposedGrantViewV2::from_le_bytes(&bytes).is_none() {
            return Err(());
        }
        let offset = call
            .proposed_grants_offset
            .checked_add(index * ProposedGrantViewV2::BYTE_LEN as u32)
            .ok_or(())?;
        gkostd::mm::guest::copy_out(typed_base.checked_add(offset).ok_or(())?, &bytes)?;
    }
    Ok(typed_base)
}

#[inline]
fn base() -> u32 {
    CALL_ENTER_FACTS.address() as u32
}

#[inline]
fn align4(value: u32) -> Option<u32> {
    value.checked_add(3).map(|v| v & !3)
}

fn validate_value_range(offset: u32, length: u32) -> Result<(), ()> {
    let end = offset.checked_add(length).ok_or(())?;
    if end as usize > CALL_ENTER_FACTS_CAPACITY || offset & 3 != 0 {
        return Err(());
    }
    Ok(())
}

fn write_value(offset: u32, bytes: &[u8]) -> Result<(), ()> {
    validate_value_range(offset, bytes.len() as u32)?;
    gkostd::mm::guest::copy_out(base().wrapping_add(offset), bytes).map_err(|_| ())
}

/// Keep the destination checks in both paths, but encode only when a Hook will
/// consume the facts. The closure is never evaluated for validation-only calls.
#[inline]
fn write_candidate_value<const EMIT: bool, const N: usize>(
    offset: u32,
    encode: impl FnOnce() -> [u8; N],
) -> Result<(), ()> {
    validate_value_range(offset, N as u32)?;
    let destination = base().wrapping_add(offset);
    // copy_out checked this absolute end too. Keep that check even when the
    // corresponding private scratch write is omitted.
    destination.checked_add(N as u32).ok_or(())?;
    if EMIT {
        gkostd::mm::guest::copy_out(destination, &encode())?;
    }
    Ok(())
}

fn copy_bytes(offset: u32, bytes: &[u8]) -> Result<(), ()> {
    let end = offset.checked_add(bytes.len() as u32).ok_or(())?;
    if end as usize > CALL_ENTER_FACTS_CAPACITY {
        return Err(());
    }
    gkostd::mm::guest::copy_out(base().wrapping_add(offset), bytes).map_err(|_| ())?;
    Ok(())
}

fn read_header(address: u32) -> SecurityHookInputHeaderV1 {
    let word = |offset| gkostd::mm::guest::read_u32(address.wrapping_add(offset));
    SecurityHookInputHeaderV1 {
        event_kind: word(0),
        binding_id: word(4),
        current_frame_id: word(8),
        scope_root_frame_id: word(12),
        payload_offset: word(16),
        payload_length: word(20),
        metadata_base: word(24),
        config_ref: word(28),
        config_length: word(32),
        total_length: word(36),
        reserved: word(40),
    }
}

fn destination_domain(contract_handle: u32, entry_id: u32) -> Option<u32> {
    let row = crate::contract_table::resolve(contract_handle, entry_id)?;
    crate::domain_table::domain_id_for_target(row.target_id)
        .or_else(|| (row.domain_id != INVALID_DOMAIN_ID).then_some(row.domain_id))
}

/// Build one immutable logical event image and return its kernel scratch VA.
/// Per-binding header fields remain zero here and are updated by the typed
/// dispatcher immediately before each module invocation.
#[inline]
pub fn build_cross_domain(
    parent_pid: u32,
    child_pid: u32,
    plan: &crate::entry_abi::RuntimeEntryPlan,
) -> Result<u32, ()> {
    let (callee_contract_handle, entry_id) = (plan.contract_handle, plan.entry_id);
    if let Some(mask) = crate::borrowed_dispatch::call_demand(callee_contract_handle, entry_id) {
        let _stage = gkostd::measurement::StageGuard::<2>::enter();
        return with_borrowed_call(parent_pid, child_pid, plan, mask, |frame, facts| {
            crate::borrowed_dispatch::publish_call(frame, mask, facts)
        })?;
    }
    #[cfg(feature = "opt011-borrowed-audit")]
    let audit = with_borrowed_call(
        parent_pid,
        child_pid,
        plan,
        kernel_abi::wire::hook::borrowed::CALL_FACTS,
        |_, facts| crate::borrowed_facts_audit::call(facts),
    )?;
    #[cfg(feature = "e07-stage-trace")]
    gkostd::measurement::count::<8>(1);
    let result = prepare_cross_domain::<true>(parent_pid, child_pid, plan)?;
    #[cfg(feature = "opt011-borrowed-audit")]
    crate::borrowed_facts_audit::check_call(audit, crate::borrowed_facts_audit::legacy_call(result));
    Ok(result)
}

/// Check the same candidate facts without copying or encoding Hook-only data.
/// This does not authorize execution: the dispatcher must still enforce the
/// bound Profile and stage effect policies before allowing the candidate.
// The lifecycle observer distinguishes this path from materialized Hook input.
#[inline(never)]
pub fn validate_cross_domain(
    parent_pid: u32,
    child_pid: u32,
    plan: &crate::entry_abi::RuntimeEntryPlan,
) -> Result<(), ()> {
    prepare_cross_domain::<false>(parent_pid, child_pid, plan).map(|_| ())
}

struct PreparedCallIdentity {
    child_frame_id: u32,
    parent_frame_id: u32,
    source_domain_id: u32,
    destination_domain_id: u32,
    caller_contract_handle: u32,
    entry_visibility: u32,
    entry_abi_ref: u32,
    entry_abi_length: u32,
}

// V4 audit preparation is separate from the unchanged V3 production serializer.
fn prepare_call_identity(
    parent_pid: u32,
    child_pid: u32,
    plan: &crate::entry_abi::RuntimeEntryPlan,
) -> Result<PreparedCallIdentity, ()> {
    let (callee_contract_handle, entry_id) = (plan.contract_handle, plan.entry_id);
    let child_frame_id = crate::frame_table::slot_frame(child_pid);
    let parent_frame_id = crate::frame_table::parent_frame(child_frame_id);
    if !is_assigned_frame_id(child_frame_id) || !is_assigned_frame_id(parent_frame_id) {
        return Err(());
    }
    let caller_contract_handle = crate::syscall::orch_trap::pinned_call_caller_handle();
    let parent_entry_contract = crate::frame_table::contract_handle_on_slot(parent_pid);
    let caller_load_handle = crate::contract_table::domain_load_handle_for_contract(caller_contract_handle);
    let parent_load_handle = crate::contract_table::domain_load_handle_for_contract(parent_entry_contract);
    // A sealed group may enter through member A and later trap from member B.
    // The trusted trap PC selects B, while the Frame retains external-entry A.
    // Bind provenance to their immutable DomainLoadHandle, not handle equality.
    if caller_contract_handle == CONTRACT_HANDLE_INVALID
        || caller_load_handle.is_none()
        || caller_load_handle != parent_load_handle
    {
        return Err(());
    }
    let source_domain_id = crate::domain::domain_id_for_active_slot(parent_pid).ok_or(())?;
    let destination_domain_id = destination_domain(callee_contract_handle, entry_id).ok_or(())?;
    if source_domain_id == INVALID_DOMAIN_ID || destination_domain_id == INVALID_DOMAIN_ID {
        return Err(());
    }
    let (entry_visibility, entry_abi_ref, entry_abi_length) = plan.hook_metadata().ok_or(())?;

    Ok(PreparedCallIdentity {
        child_frame_id,
        parent_frame_id,
        source_domain_id,
        destination_domain_id,
        caller_contract_handle,
        entry_visibility,
        entry_abi_ref,
        entry_abi_length,
    })
}

#[inline(never)]
fn prepare_cross_domain<const EMIT: bool>(
    parent_pid: u32,
    child_pid: u32,
    plan: &crate::entry_abi::RuntimeEntryPlan,
) -> Result<u32, ()> {
    let (callee_contract_handle, entry_id) = (plan.contract_handle, plan.entry_id);
    let child_frame_id = crate::frame_table::slot_frame(child_pid);
    let parent_frame_id = crate::frame_table::parent_frame(child_frame_id);
    if !is_assigned_frame_id(child_frame_id) || !is_assigned_frame_id(parent_frame_id) {
        return Err(());
    }
    let caller_contract_handle = crate::syscall::orch_trap::pinned_call_caller_handle();
    let parent_entry_contract = crate::frame_table::contract_handle_on_slot(parent_pid);
    let caller_load_handle = crate::contract_table::domain_load_handle_for_contract(caller_contract_handle);
    let parent_load_handle = crate::contract_table::domain_load_handle_for_contract(parent_entry_contract);
    // A sealed group may enter through member A and later trap from member B.
    // The trusted trap PC selects B, while the Frame retains external-entry A.
    // Bind provenance to their immutable DomainLoadHandle, not handle equality.
    if caller_contract_handle == CONTRACT_HANDLE_INVALID
        || caller_load_handle.is_none()
        || caller_load_handle != parent_load_handle
    {
        return Err(());
    }
    let source_domain_id = crate::domain::domain_id_for_active_slot(parent_pid).ok_or(())?;
    let destination_domain_id = destination_domain(callee_contract_handle, entry_id).ok_or(())?;
    if source_domain_id == INVALID_DOMAIN_ID || destination_domain_id == INVALID_DOMAIN_ID {
        return Err(());
    }
    let (entry_visibility, entry_abi_ref, entry_abi_length) = plan.hook_metadata().ok_or(())?;

    let fixed_end = (SecurityHookInputHeaderV1::BYTE_LEN + CallEnterPayloadV1::BYTE_LEN) as u32;
    let mut cursor = fixed_end;
    let argument_capacity = (CALL_ENTER_FACTS_CAPACITY as u32).checked_sub(cursor).ok_or(())?;
    let argument_length = crate::syscall::orch_trap::prepare_pinned_validated_args::<EMIT>(
        base().checked_add(cursor).ok_or(())?,
        argument_capacity,
    )
    .map_err(|_| ())?;
    let argument_offset = if argument_length == 0 { 0 } else { cursor };
    cursor = align4(cursor.checked_add(argument_length).ok_or(())?).ok_or(())?;

    let ancestors_offset = cursor;
    let mut ancestor_count = 0u32;
    let mut frame_id = parent_frame_id;
    while is_assigned_frame_id(frame_id) && (ancestor_count as usize) < CALL_ENTER_MAX_ANCESTORS {
        let record = crate::frame_table::record(frame_id).ok_or(())?;
        let domain_id = destination_domain(record.contract_handle, record.entry_id).ok_or(())?;
        write_candidate_value::<EMIT, { CallAncestorViewV1::BYTE_LEN }>(cursor, || {
            CallAncestorViewV1 {
                frame_id,
                domain_id,
                entry_contract_handle: record.contract_handle,
                entry_id: record.entry_id,
            }
            .to_le_bytes()
        })?;
        cursor = cursor.checked_add(CallAncestorViewV1::BYTE_LEN as u32).ok_or(())?;
        ancestor_count += 1;
        if record.parent_frame_id == FRAME_ID_NONE || record.parent_frame_id == frame_id {
            break;
        }
        frame_id = record.parent_frame_id;
    }
    let ancestors_offset = if ancestor_count == 0 { 0 } else { ancestors_offset };

    let proposed_grants_offset = cursor;
    let proposed_grant_count = crate::grant::candidate_grant_count();
    crate::grant::with_candidate_grants(|grants| {
        for grant in grants {
            let grant = grant?;
            write_candidate_value::<EMIT, { ProposedGrantViewV1::BYTE_LEN }>(cursor, || grant.to_le_bytes())?;
            cursor = cursor.checked_add(ProposedGrantViewV1::BYTE_LEN as u32).ok_or(())?;
        }
        Ok::<(), ()>(())
    })?;
    let proposed_grants_offset = if proposed_grant_count == 0 {
        0
    } else {
        proposed_grants_offset
    };

    let payload = CallEnterPayloadV1 {
        source_domain_id,
        destination_domain_id,
        caller_contract_handle,
        callee_contract_handle,
        entry_id,
        entry_visibility,
        entry_abi_ref,
        entry_abi_length,
        argument_offset,
        argument_length,
        ancestors_offset,
        ancestor_count,
        proposed_grants_offset,
        proposed_grant_count,
    };
    if !kernel_abi::gate::call_enter_projection_ranges_well_formed(payload, cursor) {
        return Err(());
    }
    let header = SecurityHookInputHeaderV1 {
        event_kind: SECURITY_EVENT_CALL_ENTER,
        binding_id: 0,
        current_frame_id: child_frame_id,
        scope_root_frame_id: FRAME_ID_NONE,
        payload_offset: SecurityHookInputHeaderV1::BYTE_LEN as u32,
        payload_length: CallEnterPayloadV1::BYTE_LEN as u32,
        metadata_base: crate::entry_abi::entry_security_metadata_base(),
        config_ref: 0,
        config_length: 0,
        total_length: cursor,
        reserved: 0,
    };
    if !kernel_abi::gate::security_hook_input_is_well_formed(header) || cursor as usize > CALL_ENTER_FACTS_CAPACITY {
        return Err(());
    }
    write_candidate_value::<EMIT, { SecurityHookInputHeaderV1::BYTE_LEN }>(0, || header.to_le_bytes())?;
    write_candidate_value::<EMIT, { CallEnterPayloadV1::BYTE_LEN }>(
        SecurityHookInputHeaderV1::BYTE_LEN as u32,
        || payload.to_le_bytes(),
    )?;
    Ok(base())
}

/// Build the V4 CALL facts directly from authoritative state. Existing V3
/// scratch is reused only as bounded storage for public derived rows; no V3
/// header/argument packet is built or converted. Not a provider activation API.
pub(crate) fn with_borrowed_call<R>(
    parent_pid: u32,
    child_pid: u32,
    plan: &crate::entry_abi::RuntimeEntryPlan,
    requested: u32,
    consume: impl FnOnce(u32, kernel_abi::wire::hook::borrowed::CallFactsV4) -> R,
) -> Result<R, ()> {
    use kernel_abi::wire::hook::borrowed::*;
    if requested & !CALL_FACTS != 0 {
        return Err(());
    }
    let identity = prepare_call_identity(parent_pid, child_pid, plan)?;
    let raw = crate::syscall::orch_trap::borrowed_pinned_arguments(child_pid).map_err(|_| ())?;
    let facts = prepare_borrowed_call_rows(
        identity.source_domain_id,
        identity.destination_domain_id,
        identity.caller_contract_handle,
        plan,
        identity.entry_visibility,
        identity.entry_abi_ref,
        identity.entry_abi_length,
        raw,
        Some(identity.parent_frame_id),
        requested,
    )?;
    Ok(consume(identity.child_frame_id, facts))
}

/// Root input is already pinned by the transaction import. Borrow it only for
/// this callback; derive descriptor masks from the same admitted entry plan.
pub(crate) fn with_borrowed_root<R>(
    callee: u32,
    entry_id: u32,
    arguments: &[u8],
    requested: u32,
    consume: impl FnOnce(u32, kernel_abi::wire::hook::borrowed::CallFactsV4) -> R,
) -> Result<R, ()> {
    use kernel_abi::wire::hook::borrowed::*;
    if requested & !CALL_FACTS != 0 {
        return Err(());
    }
    let domain = destination_domain(callee, entry_id).ok_or(())?;
    if domain == INVALID_DOMAIN_ID {
        return Err(());
    }
    let plan = crate::entry_abi::plan_for(callee, entry_id).ok_or(())?;
    let (visibility, reference, length) = plan.hook_metadata().ok_or(())?;
    let raw = ByteSpanV4 {
        guest_va: if arguments.is_empty() {
            0
        } else {
            arguments.as_ptr() as u32
        },
        byte_len: u32::try_from(arguments.len()).map_err(|_| ())?,
    };
    let facts = prepare_borrowed_call_rows(
        INVALID_DOMAIN_ID,
        domain,
        CONTRACT_HANDLE_INVALID,
        &plan,
        visibility,
        reference,
        length,
        raw,
        None,
        requested,
    )?;
    Ok(consume(kernel_abi::gate::FRAME_ID_ROOT, facts))
}

#[cfg_attr(feature = "e07-stage-trace", gkostd::link_section_fn(".text.g3_trace_facts"))]
#[cfg_attr(
    all(
        not(feature = "e07-stage-trace"),
        any(
            feature = "e07-gs-builtin",
            feature = "e07-gs-host",
            feature = "e07-gs-static",
            feature = "e07-static-context-missing",
            feature = "e07-static-context-corrupt"
        )
    ),
    gkostd::link_section_fn(".text.g3_reference_adapters")
)]
fn prepare_borrowed_call_rows(
    source: u32,
    destination: u32,
    caller: u32,
    plan: &crate::entry_abi::RuntimeEntryPlan,
    visibility: u32,
    abi_ref: u32,
    abi_len: u32,
    raw: kernel_abi::wire::hook::borrowed::ByteSpanV4,
    parent: Option<u32>,
    requested: u32,
) -> Result<kernel_abi::wire::hook::borrowed::CallFactsV4, ()> {
    use kernel_abi::wire::hook::{ProposedGrantViewV2, borrowed::*};
    let (callee, entry) = (plan.contract_handle, plan.entry_id);
    if !raw.is_valid() || raw.byte_len > kernel_abi::entry_abi::MAX_CALL_DATA_BYTES {
        return Err(());
    }
    let table = |offset: u32, count: u32, stride: u32, version: u32| -> Result<RecordSpanV4, ()> {
        Ok(RecordSpanV4 {
            guest_va: if count == 0 {
                0
            } else {
                base().checked_add(offset).ok_or(())?
            },
            count,
            stride,
            record_version: version,
        })
    };
    let mut cursor = 0u32;
    let arguments = if requested & FACT_ARGUMENTS != 0 {
        let mut count = 0u32;
        let mut previous_end = 0u32;
        for index in 0..plan.object_slot_count as usize {
            let Some(offset) =
                kernel_abi::entry_abi::call_normalization_offset(&plan.slot(index), raw.byte_len).map_err(|_| ())?
            else {
                continue;
            };
            let length = kernel_abi::entry_abi::OBJECT_VALUE_SLOT_BYTES;
            if offset < previous_end
                || count >= kernel_abi::shared::support::opt009_budget::OBJECT_POSITIONS_PER_DIRECTION
            {
                return Err(());
            }
            previous_end = offset.checked_add(length).ok_or(())?;
            write_value(cursor, &offset.to_le_bytes())?;
            write_value(cursor + 4, &length.to_le_bytes())?;
            #[cfg(feature = "e07-stage-trace")]
            gkostd::measurement::count::<2>(1);
            #[cfg(feature = "e07-stage-trace")]
            gkostd::measurement::count::<3>(8);
            cursor = cursor.checked_add(8).ok_or(())?;
            count += 1;
        }
        ArgumentViewV4 {
            raw,
            object_ranges: table(0, count, 8, 1)?,
        }
    } else {
        ArgumentViewV4::default()
    };
    let ancestors = if requested & FACT_ANCESTORS != 0 {
        let start = cursor;
        let mut count = 0u32;
        let mut current = parent;
        while let Some(frame) = current {
            if count as usize >= CALL_ENTER_MAX_ANCESTORS {
                return Err(());
            }
            let row = crate::frame_table::record(frame).ok_or(())?;
            let domain = destination_domain(row.contract_handle, row.entry_id).ok_or(())?;
            write_value(
                cursor,
                &CallAncestorViewV1 {
                    frame_id: frame,
                    domain_id: domain,
                    entry_contract_handle: row.contract_handle,
                    entry_id: row.entry_id,
                }
                .to_le_bytes(),
            )?;
            #[cfg(feature = "e07-stage-trace")]
            gkostd::measurement::count::<2>(1);
            #[cfg(feature = "e07-stage-trace")]
            gkostd::measurement::count::<3>(ANCESTOR_STRIDE_V4);
            cursor = cursor.checked_add(ANCESTOR_STRIDE_V4).ok_or(())?;
            count += 1;
            current = if row.parent_frame_id == FRAME_ID_NONE || row.parent_frame_id == frame {
                None
            } else {
                Some(row.parent_frame_id)
            };
        }
        table(start, count, ANCESTOR_STRIDE_V4, 1)?
    } else {
        RecordSpanV4::default()
    };
    let proposed_grants = if requested & (FACT_PROPOSED_GRANTS | FACT_OBJECT_BODIES) != 0 {
        let start = cursor;
        let mut count = 0u32;
        let mut emit = |grant: ProposedGrantViewV1| -> Result<(), ()> {
            if count as usize >= kernel_abi::wire::hook::MAX_TYPED_CANDIDATE_GRANTS
                || !kernel_abi::gate::proposed_grant_is_well_formed(grant)
            {
                return Err(());
            }
            let object = crate::object_table::get(grant.object_id).ok_or(())?;
            if object.object_type_id == 0 {
                return Err(());
            }
            write_value(
                cursor,
                &ProposedGrantViewV2 {
                    grant,
                    object_type_id: object.object_type_id,
                }
                .to_le_bytes(),
            )?;
            #[cfg(feature = "e07-stage-trace")]
            gkostd::measurement::count::<2>(1);
            #[cfg(feature = "e07-stage-trace")]
            gkostd::measurement::count::<3>(PROPOSED_GRANT_STRIDE_V4);
            cursor = cursor.checked_add(PROPOSED_GRANT_STRIDE_V4).ok_or(())?;
            count += 1;
            Ok(())
        };
        if parent.is_some() {
            crate::grant::with_candidate_grants(|grants| {
                for grant in grants {
                    emit(grant?)?;
                }
                Ok::<(), ()>(())
            })?;
        } else {
            for id in 0..crate::grant::count() {
                emit(crate::grant::root_grant_view(id).ok_or(())?)?;
            }
        }
        table(start, count, PROPOSED_GRANT_STRIDE_V4, 2)?
    } else {
        RecordSpanV4::default()
    };
    let entry_abi = if requested & FACT_ENTRY_ABI != 0 {
        if !crate::entry_abi::entry_security_metadata_ref_is_valid(abi_ref, abi_len) {
            return Err(());
        }
        ByteSpanV4 {
            guest_va: crate::entry_abi::entry_security_metadata_base()
                .checked_add(abi_ref)
                .ok_or(())?,
            byte_len: abi_len,
        }
    } else {
        ByteSpanV4::default()
    };
    #[cfg(feature = "e07-stage-trace")]
    gkostd::measurement::count::<4>(arguments.raw.byte_len);
    Ok(CallFactsV4 {
        source_domain_id: source,
        destination_domain_id: destination,
        caller_contract_handle: caller,
        callee_contract_handle: callee,
        entry_id: entry,
        entry_visibility: visibility,
        entry_abi,
        arguments,
        ancestors,
        proposed_grants,
    })
}

/// Build the root candidate event after root Frame/Grant staging and before a
/// USER view or CONTEXT exists. Root has no caller or ancestor identity.
#[inline(never)]
pub fn build_root(callee_contract_handle: u32, entry_id: u32, arguments: &[u8]) -> Result<u32, ()> {
    if let Some(mask) = crate::borrowed_dispatch::call_demand(callee_contract_handle, entry_id) {
        let _stage = gkostd::measurement::StageGuard::<2>::enter();
        return with_borrowed_root(callee_contract_handle, entry_id, arguments, mask, |frame, facts| {
            crate::borrowed_dispatch::publish_call(frame, mask, facts)
        })?;
    }

    #[cfg(feature = "opt011-borrowed-audit")]
    let audit = with_borrowed_root(
        callee_contract_handle,
        entry_id,
        arguments,
        kernel_abi::wire::hook::borrowed::CALL_FACTS,
        |_, facts| crate::borrowed_facts_audit::call(facts),
    )?;

    #[cfg(feature = "e07-stage-trace")]
    gkostd::measurement::count::<8>(1);
    let facts = prepare_legacy_root::<true>(callee_contract_handle, entry_id, arguments)?;
    #[cfg(feature = "opt011-borrowed-audit")]
    crate::borrowed_facts_audit::check_call(audit, crate::borrowed_facts_audit::legacy_call(facts));
    Ok(facts)
}

/// Preserve the same dynamic root admission as the selected wire path, while
/// omitting scratch serialization when no CALL_ENTER consumer can observe it.
/// Effect-only policies are staged by the dispatcher after this validation.
#[cfg_attr(feature = "security-evidence", inline(never))]
pub(crate) fn validate_root(callee: u32, entry: u32, arguments: &[u8]) -> Result<(), ()> {
    #[cfg(feature = "security-evidence")]
    crate::security_evidence::root_validation_begin(callee, entry);
    if crate::execution_profile::has_security_providers() {
        with_borrowed_root(callee, entry, arguments, 0, |_, _| ())
    } else {
        prepare_legacy_root::<false>(callee, entry, arguments).map(|_| ())
    }
}

fn prepare_legacy_root<const EMIT: bool>(
    callee_contract_handle: u32,
    entry_id: u32,
    arguments: &[u8],
) -> Result<u32, ()> {
    let destination_domain_id = destination_domain(callee_contract_handle, entry_id).ok_or(())?;
    if destination_domain_id == INVALID_DOMAIN_ID {
        return Err(());
    }
    let (entry_visibility, entry_abi_ref, entry_abi_length) =
        crate::entry_abi::plan_for(callee_contract_handle, entry_id)
            .and_then(|plan| plan.hook_metadata())
            .ok_or(())?;
    let fixed_end = (SecurityHookInputHeaderV1::BYTE_LEN + CallEnterPayloadV1::BYTE_LEN) as u32;
    let argument_offset = if arguments.is_empty() { 0 } else { fixed_end };
    if EMIT {
        copy_bytes(fixed_end, arguments)?;
    } else {
        validate_value_range(fixed_end, arguments.len() as u32)?;
        base()
            .checked_add(fixed_end)
            .and_then(|p| p.checked_add(arguments.len() as u32))
            .ok_or(())?;
    }
    let mut cursor = align4(fixed_end.checked_add(arguments.len() as u32).ok_or(())?).ok_or(())?;
    let grant_count = crate::grant::count();
    let proposed_grants_offset = if grant_count == 0 { 0 } else { cursor };
    let mut grant_id = 0u32;
    while grant_id < grant_count {
        let grant = crate::grant::root_grant_view(grant_id).ok_or(())?;
        write_candidate_value::<EMIT, { ProposedGrantViewV1::BYTE_LEN }>(cursor, || grant.to_le_bytes())?;
        cursor = cursor.checked_add(ProposedGrantViewV1::BYTE_LEN as u32).ok_or(())?;
        grant_id = grant_id.checked_add(1).ok_or(())?;
    }
    let payload = CallEnterPayloadV1 {
        source_domain_id: INVALID_DOMAIN_ID,
        destination_domain_id,
        caller_contract_handle: CONTRACT_HANDLE_INVALID,
        callee_contract_handle,
        entry_id,
        entry_visibility,
        entry_abi_ref,
        entry_abi_length,
        argument_offset,
        argument_length: arguments.len() as u32,
        ancestors_offset: 0,
        ancestor_count: 0,
        proposed_grants_offset,
        proposed_grant_count: grant_count,
    };
    if !kernel_abi::gate::call_enter_projection_ranges_well_formed(payload, cursor) {
        return Err(());
    }
    let header = SecurityHookInputHeaderV1 {
        event_kind: SECURITY_EVENT_CALL_ENTER,
        binding_id: 0,
        current_frame_id: kernel_abi::gate::FRAME_ID_ROOT,
        scope_root_frame_id: FRAME_ID_NONE,
        payload_offset: SecurityHookInputHeaderV1::BYTE_LEN as u32,
        payload_length: CallEnterPayloadV1::BYTE_LEN as u32,
        metadata_base: crate::entry_abi::entry_security_metadata_base(),
        config_ref: 0,
        config_length: 0,
        total_length: cursor,
        reserved: 0,
    };
    if !kernel_abi::gate::security_hook_input_is_well_formed(header) || cursor as usize > CALL_ENTER_FACTS_CAPACITY {
        return Err(());
    }
    write_candidate_value::<EMIT, { SecurityHookInputHeaderV1::BYTE_LEN }>(0, || header.to_le_bytes())?;
    write_candidate_value::<EMIT, { CallEnterPayloadV1::BYTE_LEN }>(
        SecurityHookInputHeaderV1::BYTE_LEN as u32,
        || payload.to_le_bytes(),
    )?;
    Ok(base())
}

/// Select one immutable entry binding over the already-built logical event.
/// Only the four binding-owned header words change between module invocations;
/// the payload, arguments, ancestry and proposed-Grant projection are reused.
#[inline]
#[cfg_attr(feature = "e07-stage-trace", gkostd::link_section_fn(".text.g3_trace_facts"))]
pub fn select_entry_binding(facts_va: u32, binding: ResolvedEntrySecurityBinding) -> Result<(), ()> {
    if crate::borrowed_dispatch::owns(facts_va) {
        return crate::borrowed_dispatch::select(
            facts_va,
            SECURITY_EVENT_CALL_ENTER,
            binding.binding_id,
            kernel_abi::gate::FRAME_ID_NONE,
            binding.config_ref,
            binding.config_length,
        );
    }

    if facts_va != base()
        // Stable V1 entry BindingIDs are dense from zero; only the shared
        // invalid sentinel is forbidden (zero is the first real binding).
        || binding.binding_id == kernel_abi::wire::hook::INVALID_BINDING_ID
        || binding.module_id == 0
        || binding.hook_mask & kernel_abi::gate::SECURITY_HOOK_CALL_ENTER == 0
        || !crate::entry_abi::entry_security_metadata_ref_is_valid(
            binding.config_ref,
            binding.config_length,
        )
    {
        return Err(());
    }
    let mut header = read_header(facts_va);
    if !kernel_abi::gate::security_hook_input_is_well_formed(header) || header.event_kind != SECURITY_EVENT_CALL_ENTER {
        return Err(());
    }
    header.binding_id = binding.binding_id;
    header.config_ref = binding.config_ref;
    header.config_length = binding.config_length;
    if !kernel_abi::gate::security_hook_input_is_well_formed(header) {
        return Err(());
    }
    write_value(0, &header.to_le_bytes())
}

/// Select one Profile-owned system binding over the same immutable CALL facts.
pub fn select_system_binding(facts_va: u32, binding: SystemHookBindingV1) -> Result<(), ()> {
    if crate::borrowed_dispatch::owns(facts_va) {
        return crate::borrowed_dispatch::select(
            facts_va,
            SECURITY_EVENT_CALL_ENTER,
            binding.binding_id,
            kernel_abi::gate::FRAME_ID_NONE,
            binding.config_ref,
            binding.config_length,
        );
    }

    if facts_va != base()
        || !binding.is_well_formed()
        || binding.event_kind != SECURITY_EVENT_CALL_ENTER
        || !crate::entry_abi::entry_security_metadata_ref_is_valid(binding.config_ref, binding.config_length)
    {
        return Err(());
    }
    let mut header = read_header(facts_va);
    if !kernel_abi::gate::security_hook_input_is_well_formed(header) || header.event_kind != SECURITY_EVENT_CALL_ENTER {
        return Err(());
    }
    header.binding_id = binding.binding_id;
    header.config_ref = binding.config_ref;
    header.config_length = binding.config_length;
    write_value(0, &header.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_only_facts_keep_record_bounds_without_encoding() {
        assert_eq!(
            write_candidate_value::<false, 4>(CALL_ENTER_FACTS_CAPACITY as u32 - 4, || {
                panic!("validation-only path must not encode or access scratch")
            }),
            Ok(()),
        );
        for offset in [1, CALL_ENTER_FACTS_CAPACITY as u32, u32::MAX - 3] {
            assert_eq!(
                write_candidate_value::<false, 4>(offset, || { panic!("invalid destination must not encode") }),
                Err(()),
            );
            assert_eq!(
                write_candidate_value::<true, 4>(offset, || { panic!("invalid destination must not encode") }),
                Err(()),
            );
        }
    }
}
