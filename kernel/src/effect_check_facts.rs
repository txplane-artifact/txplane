// SPDX-License-Identifier: MPL-2.0

//! One-shot typed `TX_EFFECT_CHECK` facts from the frozen T7 hook ABI.
//!
//! The existing canonical `EffectStageRequestV1` bytes are copied unchanged
//! into this kernel-private event block, followed by append-only Frame and
//! Grant history projections. No second effect-material format is introduced;
//! the Host receives the same canonical bytes after all policies allow.

use kernel_abi::{
    gate::{
        FRAME_HISTORY_CAPACITY, FRAME_ID_NONE, FRAME_STATE_FAILED, FRAME_STATE_RETURNED, FRAME_STATE_UNFINISHED,
        FrameHistoryViewV1, GRANT_HISTORY_VIEW_V1_SIZE, GrantHistoryViewV1, MAX_GRANTS, SECURITY_EVENT_TX_EFFECT_CHECK,
        SecurityHookInputHeaderV1, TX_EFFECT_CHECK_PAYLOAD_V1_SIZE, TxEffectCheckPayloadV1,
    },
    security_profile::SystemHookBindingV1,
};

const INVALID_DOMAIN_ID: u32 = u32::MAX;

use crate::{active_tx_policy::ActivePolicy, frame_table::FrameFinalState};

const FIXED_BYTES: usize = SecurityHookInputHeaderV1::BYTE_LEN + TX_EFFECT_CHECK_PAYLOAD_V1_SIZE;
const MAX_FRAME_HISTORY_BYTES: usize = FRAME_HISTORY_CAPACITY * FrameHistoryViewV1::BYTE_LEN;
const MAX_GRANT_HISTORY_BYTES: usize = MAX_GRANTS * GRANT_HISTORY_VIEW_V1_SIZE;
pub const EFFECT_CHECK_FACTS_CAPACITY: usize = kernel_abi::selected_suite::resource_budget::EFFECT_FACTS_BYTES as usize;
const _: () = assert!(
    FIXED_BYTES + MAX_FRAME_HISTORY_BYTES + MAX_GRANT_HISTORY_BYTES + crate::hcall::MAX_STAGE_BYTES
        <= EFFECT_CHECK_FACTS_CAPACITY
);

#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct EffectCheckFactsScratch([u8; EFFECT_CHECK_FACTS_CAPACITY]);

#[gkostd::link_section(".capacity_state")]
static EFFECT_CHECK_FACTS: gkostd::cell::PinnedStorage<EffectCheckFactsScratch> =
    gkostd::cell::PinnedStorage::new(EffectCheckFactsScratch([0; EFFECT_CHECK_FACTS_CAPACITY]));

#[inline]
fn base() -> u32 {
    EFFECT_CHECK_FACTS.address() as u32
}

fn write_value(offset: u32, bytes: &[u8]) -> Result<(), ()> {
    let end = offset.checked_add(bytes.len() as u32).ok_or(())?;
    if offset & 3 != 0 || end as usize > EFFECT_CHECK_FACTS_CAPACITY {
        return Err(());
    }
    gkostd::mm::guest::copy_out(base().wrapping_add(offset), bytes).map_err(|_| ())
}

fn copy_bytes(offset: u32, source: u32, length: u32) -> Result<(), ()> {
    let end = offset.checked_add(length).ok_or(())?;
    if source == 0 || length == 0 || end as usize > EFFECT_CHECK_FACTS_CAPACITY {
        return Err(());
    }
    gkostd::mm::guest::copy_between(base().wrapping_add(offset), source, length).map_err(|_| ())?;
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

fn frame_domain_id(contract_handle: u32, entry_id: u32) -> Option<u32> {
    let row = crate::contract_table::resolve(contract_handle, entry_id)?;
    crate::domain_table::domain_id_for_target(row.target_id)
        .or_else(|| (row.domain_id != INVALID_DOMAIN_ID).then_some(row.domain_id))
}

struct PreparedHistory {
    frame_history_offset: u32,
    frame_history_count: u32,
    grant_history_offset: u32,
    grant_history_count: u32,
}

/// Project actual authoritative rows once. Private Frame/Grant struct layouts
/// never cross the boundary. V3 retains its compatibility serializer.
fn prepare_history(requested: u32) -> Result<PreparedHistory, ()> {
    use kernel_abi::wire::hook::borrowed::{FACT_FRAME_HISTORY, FACT_GRANT_HISTORY};
    let mut cursor = FIXED_BYTES as u32;
    let frame_history_offset = cursor;
    let frame_history_count = if requested & FACT_FRAME_HISTORY != 0 {
        crate::frame_table::frame_count()
    } else {
        0
    };
    if (requested & FACT_FRAME_HISTORY != 0 && frame_history_count == 0)
        || frame_history_count as usize > FRAME_HISTORY_CAPACITY
    {
        return Err(());
    }
    let mut frame_id = 0u32;
    while frame_id < frame_history_count {
        let record = crate::frame_table::record(frame_id).ok_or(())?;
        let final_state = match record.final_state {
            FrameFinalState::Unfinished => FRAME_STATE_UNFINISHED,
            FrameFinalState::Returned => FRAME_STATE_RETURNED,
            FrameFinalState::Failed => FRAME_STATE_FAILED,
        };
        write_value(
            cursor,
            &FrameHistoryViewV1 {
                parent_frame_id: record.parent_frame_id,
                domain_id: frame_domain_id(record.contract_handle, record.entry_id).ok_or(())?,
                entry_contract_handle: record.contract_handle,
                entry_id: record.entry_id,
                final_state,
            }
            .to_le_bytes(),
        )?;
        #[cfg(feature = "e07-stage-trace")]
        gkostd::measurement::count::<2>(1);
        #[cfg(feature = "e07-stage-trace")]
        gkostd::measurement::count::<3>(FrameHistoryViewV1::BYTE_LEN as u32);
        cursor = cursor.checked_add(FrameHistoryViewV1::BYTE_LEN as u32).ok_or(())?;
        frame_id = frame_id.checked_add(1).ok_or(())?;
    }

    let grant_history_count = if requested & FACT_GRANT_HISTORY != 0 {
        crate::grant::count()
    } else {
        0
    };
    if grant_history_count as usize > MAX_GRANTS {
        return Err(());
    }
    let grant_history_offset = if grant_history_count == 0 { 0 } else { cursor };
    let mut grant_id = 0u32;
    while grant_id < grant_history_count {
        let record = crate::grant::record(grant_id).ok_or(())?;
        let view = GrantHistoryViewV1 {
            parent_grant_id: record.parent_grant_id,
            object_id: record.object_id,
            subject_kind: record.subject_kind,
            subject_id: record.subject_id,
            rights: record.rights,
            policy_id: record.policy_id,
            issued_by_frame_id: record.issued_by_frame_id,
            parent_action: record.parent_action,
        };
        if !kernel_abi::gate::grant_history_is_well_formed(view) {
            return Err(());
        }
        write_value(cursor, &view.to_le_bytes())?;
        #[cfg(feature = "e07-stage-trace")]
        gkostd::measurement::count::<2>(1);
        #[cfg(feature = "e07-stage-trace")]
        gkostd::measurement::count::<3>(GrantHistoryViewV1::BYTE_LEN as u32);
        cursor = cursor.checked_add(GrantHistoryViewV1::BYTE_LEN as u32).ok_or(())?;
        grant_id = grant_id.checked_add(1).ok_or(())?;
    }

    Ok(PreparedHistory {
        frame_history_offset,
        frame_history_count,
        grant_history_offset,
        grant_history_count,
    })
}

/// Build the immutable logical event once, before any effect policy executes.
pub fn build(effect_material_ptr: u32, effect_material_length: u32) -> Result<u32, ()> {
    if let Some(mask) = crate::borrowed_dispatch::effect_demand() {
        let _stage = gkostd::measurement::StageGuard::<2>::enter();
        return with_borrowed_effect(effect_material_ptr, effect_material_length, mask, |facts| {
            crate::borrowed_dispatch::publish(
                SECURITY_EVENT_TX_EFFECT_CHECK,
                crate::borrowed_dispatch::effect_frame(),
                mask,
                &facts.to_le_bytes(),
            )
        })?;
    }

    #[cfg(feature = "opt011-borrowed-audit")]
    let audit = with_borrowed_effect(
        effect_material_ptr,
        effect_material_length,
        kernel_abi::wire::hook::borrowed::EFFECT_FACTS,
        crate::borrowed_facts_audit::effect,
    )?;

    #[cfg(feature = "e07-stage-trace")]
    gkostd::measurement::count::<8>(1);
    if effect_material_length == 0 || effect_material_length as usize > crate::hcall::MAX_STAGE_BYTES {
        return Err(());
    }
    let mut cursor = FIXED_BYTES as u32;
    let frame_history_offset = cursor;
    let frame_history_count = crate::frame_table::frame_count();
    if frame_history_count == 0 || frame_history_count as usize > FRAME_HISTORY_CAPACITY {
        return Err(());
    }
    let mut frame_id = 0u32;
    while frame_id < frame_history_count {
        let record = crate::frame_table::record(frame_id).ok_or(())?;
        let final_state = match record.final_state {
            FrameFinalState::Unfinished => FRAME_STATE_UNFINISHED,
            FrameFinalState::Returned => FRAME_STATE_RETURNED,
            FrameFinalState::Failed => FRAME_STATE_FAILED,
        };
        write_value(
            cursor,
            &FrameHistoryViewV1 {
                parent_frame_id: record.parent_frame_id,
                domain_id: frame_domain_id(record.contract_handle, record.entry_id).ok_or(())?,
                entry_contract_handle: record.contract_handle,
                entry_id: record.entry_id,
                final_state,
            }
            .to_le_bytes(),
        )?;
        cursor = cursor.checked_add(FrameHistoryViewV1::BYTE_LEN as u32).ok_or(())?;
        frame_id = frame_id.checked_add(1).ok_or(())?;
    }

    let grant_history_count = crate::grant::count();
    if grant_history_count as usize > MAX_GRANTS {
        return Err(());
    }
    let grant_history_offset = if grant_history_count == 0 { 0 } else { cursor };
    let mut grant_id = 0u32;
    while grant_id < grant_history_count {
        let record = crate::grant::record(grant_id).ok_or(())?;
        let view = GrantHistoryViewV1 {
            parent_grant_id: record.parent_grant_id,
            object_id: record.object_id,
            subject_kind: record.subject_kind,
            subject_id: record.subject_id,
            rights: record.rights,
            policy_id: record.policy_id,
            issued_by_frame_id: record.issued_by_frame_id,
            parent_action: record.parent_action,
        };
        if !kernel_abi::gate::grant_history_is_well_formed(view) {
            return Err(());
        }
        write_value(cursor, &view.to_le_bytes())?;
        cursor = cursor.checked_add(GrantHistoryViewV1::BYTE_LEN as u32).ok_or(())?;
        grant_id = grant_id.checked_add(1).ok_or(())?;
    }

    let effect_material_offset = cursor;
    copy_bytes(effect_material_offset, effect_material_ptr, effect_material_length)?;
    cursor = cursor.checked_add(effect_material_length).ok_or(())?;
    let payload = TxEffectCheckPayloadV1 {
        effect_material_offset,
        effect_material_length,
        frame_history_offset,
        frame_history_count,
        grant_history_offset,
        grant_history_count,
        flags: 0,
        reserved: 0,
    };
    if !kernel_abi::gate::effect_check_projection_ranges_well_formed(payload, cursor) {
        return Err(());
    }
    let header = SecurityHookInputHeaderV1 {
        event_kind: SECURITY_EVENT_TX_EFFECT_CHECK,
        binding_id: 0,
        current_frame_id: kernel_abi::gate::FRAME_ID_ROOT,
        scope_root_frame_id: FRAME_ID_NONE,
        payload_offset: SecurityHookInputHeaderV1::BYTE_LEN as u32,
        payload_length: TxEffectCheckPayloadV1::BYTE_LEN as u32,
        metadata_base: crate::entry_abi::entry_security_metadata_base(),
        config_ref: 0,
        config_length: 0,
        total_length: cursor,
        reserved: 0,
    };
    if !kernel_abi::gate::security_hook_input_is_well_formed(header) || cursor as usize > EFFECT_CHECK_FACTS_CAPACITY {
        return Err(());
    }
    write_value(0, &header.to_le_bytes())?;
    write_value(SecurityHookInputHeaderV1::BYTE_LEN as u32, &payload.to_le_bytes())?;
    #[cfg(feature = "opt011-borrowed-audit")]
    if audit != crate::borrowed_facts_audit::legacy_effect(base()) {
        crate::gate_error::terminate_internal(
            crate::gate_error::exit::MODULE_BAD_REFERENCE,
            "OPT011 producer mismatch\n",
        );
    }
    Ok(base())
}

/// V4 producer: directly borrows canonical effect material and emits only the
/// requested derived histories. Not activated until versioned provider admission
/// and module entry/Observe bindings are installed together.
pub(crate) fn with_borrowed_effect<R>(
    material_ptr: u32,
    material_length: u32,
    requested: u32,
    consume: impl FnOnce(kernel_abi::wire::hook::borrowed::EffectFactsV4) -> R,
) -> Result<R, ()> {
    use kernel_abi::wire::hook::borrowed::*;
    if requested & !EFFECT_FACTS != 0 {
        return Err(());
    }
    let source = effect_source(material_ptr, material_length)?;
    let history = prepare_history(requested)?;
    let table = |offset: u32, count: u32, stride: u32, present: bool| -> Result<RecordSpanV4, ()> {
        if !present {
            return Ok(RecordSpanV4::default());
        }
        Ok(RecordSpanV4 {
            guest_va: if count == 0 {
                0
            } else {
                base().checked_add(offset).ok_or(())?
            },
            count,
            stride,
            record_version: 1,
        })
    };
    let facts = EffectFactsV4 {
        material: if requested & FACT_EFFECT_MATERIAL != 0 {
            source
        } else {
            ByteSpanV4::default()
        },
        frame_history: table(
            history.frame_history_offset,
            history.frame_history_count,
            FRAME_HISTORY_STRIDE_V4,
            requested & FACT_FRAME_HISTORY != 0,
        )?,
        grant_history: table(
            history.grant_history_offset,
            history.grant_history_count,
            GRANT_HISTORY_STRIDE_V4,
            requested & FACT_GRANT_HISTORY != 0,
        )?,
        flags: 0,
        reserved: 0,
    };
    // The descriptor and scratch are invocation-local. No effect publication,
    // mutable callback or recursive facts preparation may run in consume.
    Ok(consume(facts))
}

fn effect_source(ptr: u32, length: u32) -> Result<kernel_abi::wire::hook::borrowed::ByteSpanV4, ()> {
    let span = kernel_abi::wire::hook::borrowed::ByteSpanV4 {
        guest_va: ptr,
        byte_len: length,
    };
    if length == 0 || length as usize > crate::hcall::MAX_STAGE_BYTES || !span.is_valid() {
        return Err(());
    }
    Ok(span)
}

#[cfg(test)]
mod borrowed_tests {
    use super::*;
    #[test]
    fn effect_bytes_keep_the_canonical_source_identity() {
        let span = effect_source(0x1234, 128).unwrap();
        assert_eq!((span.guest_va, span.byte_len), (0x1234, 128));
        for (ptr, len) in [
            (0, 8),
            (4, 0),
            (u32::MAX - 4, 8),
            (4, crate::hcall::MAX_STAGE_BYTES as u32 + 1),
        ] {
            assert!(effect_source(ptr, len).is_err());
        }
    }
}

/// Select one already-published entry policy over the immutable effect event.
pub fn select_entry_policy(facts_va: u32, policy: ActivePolicy) -> Result<(), ()> {
    if crate::borrowed_dispatch::owns(facts_va) {
        return crate::borrowed_dispatch::select(
            facts_va,
            SECURITY_EVENT_TX_EFFECT_CHECK,
            policy.binding_id,
            policy.root_frame_id,
            policy.config_ref,
            policy.config_length,
        );
    }

    if facts_va != base()
        || policy.module_id == 0
        || !kernel_abi::gate::is_assigned_frame_id(policy.root_frame_id)
        || !crate::entry_abi::entry_security_metadata_ref_is_valid(policy.config_ref, policy.config_length)
    {
        return Err(());
    }
    let mut header = read_header(facts_va);
    if !kernel_abi::gate::security_hook_input_is_well_formed(header)
        || header.event_kind != SECURITY_EVENT_TX_EFFECT_CHECK
    {
        return Err(());
    }
    header.binding_id = policy.binding_id;
    header.scope_root_frame_id = policy.root_frame_id;
    header.config_ref = policy.config_ref;
    header.config_length = policy.config_length;
    if !kernel_abi::gate::security_hook_input_is_well_formed(header) {
        return Err(());
    }
    write_value(0, &header.to_le_bytes())
}

/// Select a Profile-owned whole-transaction effect binding before any active
/// entry policy. The system scope is always the root frame.
pub fn select_system_binding(facts_va: u32, binding: SystemHookBindingV1) -> Result<(), ()> {
    if crate::borrowed_dispatch::owns(facts_va) {
        return crate::borrowed_dispatch::select(
            facts_va,
            SECURITY_EVENT_TX_EFFECT_CHECK,
            binding.binding_id,
            kernel_abi::gate::FRAME_ID_ROOT,
            binding.config_ref,
            binding.config_length,
        );
    }

    if facts_va != base()
        || !binding.is_well_formed()
        || binding.event_kind != SECURITY_EVENT_TX_EFFECT_CHECK
        || !crate::entry_abi::entry_security_metadata_ref_is_valid(binding.config_ref, binding.config_length)
    {
        return Err(());
    }
    let mut header = read_header(facts_va);
    if !kernel_abi::gate::security_hook_input_is_well_formed(header)
        || header.event_kind != SECURITY_EVENT_TX_EFFECT_CHECK
    {
        return Err(());
    }
    header.binding_id = binding.binding_id;
    header.scope_root_frame_id = kernel_abi::gate::FRAME_ID_ROOT;
    header.config_ref = binding.config_ref;
    header.config_length = binding.config_length;
    write_value(0, &header.to_le_bytes())
}
