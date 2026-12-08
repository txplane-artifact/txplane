// SPDX-License-Identifier: MPL-2.0

//! `HCALL_EFFECT_STAGE` / `HCALL_EFFECT_ABORT` (T4 §6–§7). Does not return on success.
//!
//! Root success: close write epochs, collect materials, `TX_EFFECT_SEAL`, then STAGE.
//! PANIC / user trap use ABORT. A SEAL deny halts before STAGE (T57 7c).

use kernel_abi::{
    entry_abi::{ENTRY_ABI_MAX_OBJECT_SLOTS, OBJECT_VALUE_SLOT_BYTES, ObjectValueSlotV1},
    gate::{
        EFFECT_ABORT_A1, EFFECT_ABORT_A2, EFFECT_ABORT_A3, EFFECT_STAGE_A2, EFFECT_STAGE_A3, FRAME_ID_ROOT,
        HCALL_EFFECT_ABORT, HCALL_EFFECT_STAGE, HCALL_OK, INVALID_CONTRACT_HANDLE, INVALID_FRAME_ID,
    },
    wire::ledger::{
        EFFECT_STAGE_REQUEST_V1_SIZE, EVENT_MATERIAL_V1_SIZE, EventMaterialV1, FAILURE_MATERIAL_V1_SIZE,
        FAILURE_SEMANTIC_ERROR, FAILURE_USER_PANIC, FAILURE_USER_TRAP, FailureMaterialV1, OBJECT_MATERIAL_V1_SIZE,
        OWNERSHIP_MATERIAL_V1_SIZE, ObjectMaterialV1, OwnershipMaterialV1, ROOT_OBJECT_PROJECTION_V1_SIZE,
        ROOT_RESULT_MATERIAL_V1_SIZE, RootObjectProjectionV1, RootResultMaterialV1, WRITE_EPOCH_MATERIAL_V1_SIZE,
        WriteEpochMaterialV1, encode_effect_stage_with_ownership_into,
    },
};

use crate::{
    event_log::MAX_EVENTS,
    gate_error::{self, exit},
    object_table::{MAX_LIVE_OBJECTS, MAX_RECIPIENT_BYTES},
    write_epoch::MAX_WRITE_EPOCHS,
};

pub(crate) const MAX_STAGE_BYTES: usize = EFFECT_STAGE_REQUEST_V1_SIZE
    + MAX_LIVE_OBJECTS * OBJECT_MATERIAL_V1_SIZE
    + MAX_WRITE_EPOCHS * WRITE_EPOCH_MATERIAL_V1_SIZE
    + MAX_LIVE_OBJECTS * OWNERSHIP_MATERIAL_V1_SIZE
    + MAX_EVENTS * EVENT_MATERIAL_V1_SIZE
    + ROOT_RESULT_MATERIAL_V1_SIZE
    + ENTRY_ABI_MAX_OBJECT_SLOTS * ROOT_OBJECT_PROJECTION_V1_SIZE
    + MAX_LIVE_OBJECTS * MAX_RECIPIENT_BYTES;
const _: () =
    assert!(MAX_STAGE_BYTES <= kernel_abi::shared::suite::stable_v1::resource_budget::EFFECT_METADATA_BYTES as usize);

/// The gate reads an effect payload one word at a time and drops the low address
/// bits, so a payload pointer that is not 4-byte aligned is silently read from the
/// containing word instead. A bare `[u8; N]` static has alignment 1, which lets the
/// linker place these anywhere and makes STAGE / ABORT succeed or fail depending on
/// unrelated code size.
#[repr(C, align(4))]
struct WordAligned<const N: usize>([u8; N]);

static STAGE_BUF: gkostd::cell::PinnedBuffer<WordAligned<MAX_STAGE_BYTES>> =
    gkostd::cell::PinnedBuffer::new(WordAligned([0u8; MAX_STAGE_BYTES]));
static FAIL_BUF: gkostd::cell::PinnedBuffer<WordAligned<FAILURE_MATERIAL_V1_SIZE>> =
    gkostd::cell::PinnedBuffer::new(WordAligned([0u8; FAILURE_MATERIAL_V1_SIZE]));

const ZERO_OBJECT: ObjectMaterialV1 = ObjectMaterialV1 {
    object_id: 0,
    operation: 0,
    object_type_id: 0,
    materialization_ref: 0,
    logical_length: 0,
    write_epoch_first: 0,
    write_epoch_count: 0,
    ownership_ref: 0,
    // This is unpublished scratch, not an effect record. Collectors replace
    // complete rows before exposing the initialized prefix to the encoder.
    lifecycle_grant_id: 0,
    lifecycle_frame_id: 0,
};
const ZERO_OWNERSHIP: OwnershipMaterialV1 = OwnershipMaterialV1 {
    source_grant_id: 0,
    source_frame_id: 0,
    bound_state_key: 0,
    recipient_form: 0,
    recipient_offset: 0,
    recipient_length: 0,
};
const ZERO_EPOCH: WriteEpochMaterialV1 = WriteEpochMaterialV1 {
    grant_id: 0,
    source_frame_id: 0,
};
const ZERO_EVENT: EventMaterialV1 = EventMaterialV1 {
    source_frame_id: 0,
    emitter_contract_handle: 0,
    event_type: 0,
    topics_address: 0,
    topics_length: 0,
    payload_address: 0,
    payload_length: 0,
};
const ZERO_PROJECTION: RootObjectProjectionV1 = RootObjectProjectionV1 {
    value_path_id: 0,
    object_id: 0,
};

// The whole `EffectMaterialSet` (~1.1 KiB) would not fit on the 4 KiB SoftTrap
// stack next to the T57 7c SEAL frames, so it lives in .bss like `STAGE_BUF`.
struct EffectScratch {
    objects: [ObjectMaterialV1; MAX_LIVE_OBJECTS],
    epochs: [WriteEpochMaterialV1; MAX_WRITE_EPOCHS],
    ownerships: [OwnershipMaterialV1; MAX_LIVE_OBJECTS],
    recipient_handles: [[u8; MAX_RECIPIENT_BYTES]; MAX_LIVE_OBJECTS],
    events: [EventMaterialV1; MAX_EVENTS],
    projections: [RootObjectProjectionV1; ENTRY_ABI_MAX_OBJECT_SLOTS],
}

static SCRATCH: gkostd::cell::SingleHartCell<EffectScratch> = gkostd::cell::SingleHartCell::new(EffectScratch {
    objects: [ZERO_OBJECT; MAX_LIVE_OBJECTS],
    epochs: [ZERO_EPOCH; MAX_WRITE_EPOCHS],
    ownerships: [ZERO_OWNERSHIP; MAX_LIVE_OBJECTS],
    recipient_handles: [[0; MAX_RECIPIENT_BYTES]; MAX_LIVE_OBJECTS],
    events: [ZERO_EVENT; MAX_EVENTS],
    projections: [ZERO_PROJECTION; ENTRY_ABI_MAX_OBJECT_SLOTS],
});

fn halt_if_returned(status: u32, what: &'static str) -> ! {
    let _ = status;
    gate_error::terminate_internal(exit::EFFECT_HCALL, what);
}

/// Parse root RETURN object slots before their user view is revoked.
///
/// A root result names only a transaction-local ObjectRef/GrantID through a
/// canonical RETURN_REF. The Kernel resolves ObjectID/address/length/rights from
/// its private authority; those values are never accepted from USER bytes.
fn root_return_projections(out: &mut [RootObjectProjectionV1], result_ptr: u32, result_len: u32) -> Result<usize, ()> {
    let rec = crate::frame_table::record(FRAME_ID_ROOT).ok_or(())?;
    let plan = crate::entry_abi::plan_for(rec.contract_handle, rec.entry_id).ok_or(())?;
    plan.with_plan(|plan| kernel_abi::entry_abi::validate_return(plan, result_len))
        .map_err(|_| ())?;
    plan.validate_value_layout_at(kernel_abi::entry_abi::OBJECT_DIR_RETURN, result_ptr, result_len)
        .map_err(|_| ())?;
    let mut n = 0usize;
    plan.for_each_return_object(|value_path_id, slot| {
        if n >= out.len() {
            return Err(());
        }
        let end = slot
            .offset
            .checked_add(OBJECT_VALUE_SLOT_BYTES)
            .filter(|end| *end <= result_len)
            .ok_or(())?;
        let _ = end;
        let addr = result_ptr.checked_add(slot.offset).ok_or(())?;
        let value = ObjectValueSlotV1 {
            kind: gkostd::mm::guest::read_u32(addr),
            word0: gkostd::mm::guest::read_u32(addr.wrapping_add(4)),
            word1: gkostd::mm::guest::read_u32(addr.wrapping_add(8)),
            word2: gkostd::mm::guest::read_u32(addr.wrapping_add(12)),
            word3: gkostd::mm::guest::read_u32(addr.wrapping_add(16)),
            word4: gkostd::mm::guest::read_u32(addr.wrapping_add(20)),
        };
        if !value.return_ref_is_well_formed() {
            return Err(());
        }
        let object_id = crate::grant::return_object_for_frame(value.word0, FRAME_ID_ROOT).map_err(|_| ())?;
        let object = crate::object_table::get(object_id).ok_or(())?;
        if object.is_deleted() {
            return Err(());
        }
        out[n] = RootObjectProjectionV1 {
            value_path_id,
            object_id,
        };
        n += 1;
        Ok(())
    })?;
    Ok(n)
}

/// Close epochs, collect materials, `TX_EFFECT_SEAL`, deliver compact STAGE (never returns).
pub fn stage_root_success(view_id: u32, result_ptr: u32, result_len: u32) -> ! {
    crate::resource_ledger::on_root_result_copied(result_len);
    // Resolve the selected Suite's root object reference before projection
    // retirement, then carry only stable ObjectIDs into Host-owned material.
    let n_proj =
        SCRATCH.with_mut(
            |scratch| match root_return_projections(&mut scratch.projections, result_ptr, result_len) {
                Ok(n) => n,
                Err(()) => abort_failure(FailureMaterialV1 {
                    kind: FAILURE_SEMANTIC_ERROR,
                    source_frame_id: FRAME_ID_ROOT,
                    source_contract_handle: INVALID_CONTRACT_HANDLE,
                    ..FailureMaterialV1::default()
                }),
            },
        );
    if crate::grant::on_root_frame_return().is_err() || crate::grant::revoke_all_projections().is_err() {
        abort_failure(FailureMaterialV1 {
            kind: FAILURE_SEMANTIC_ERROR,
            source_frame_id: FRAME_ID_ROOT,
            source_contract_handle: INVALID_CONTRACT_HANDLE,
            ..FailureMaterialV1::default()
        });
    }
    crate::write_epoch::close_all();
    if crate::boot::oprs::depth() != 0 || crate::frame_table::has_unfinished_child_frame() {
        abort_failure(FailureMaterialV1 {
            kind: FAILURE_SEMANTIC_ERROR,
            source_frame_id: INVALID_FRAME_ID,
            source_contract_handle: INVALID_CONTRACT_HANDLE,
            ..FailureMaterialV1::default()
        });
    }
    let (stage_total, n_obj) = SCRATCH.with_mut(|scratch| {
        let EffectScratch {
            objects,
            epochs,
            ownerships,
            recipient_handles,
            events,
            projections,
        } = scratch;
        let n_obj = match crate::object_table::collect_current_effect_object_materials(objects) {
            Ok(count) => count,
            Err(_) => abort_failure(FailureMaterialV1 {
                kind: FAILURE_SEMANTIC_ERROR,
                source_frame_id: INVALID_FRAME_ID,
                source_contract_handle: INVALID_CONTRACT_HANDLE,
                ..FailureMaterialV1::default()
            }),
        };
        let n_we = match crate::write_epoch::attach_current_effect_compact(&mut objects[..n_obj], epochs) {
            Ok(count) => count,
            Err(_) => abort_failure(FailureMaterialV1 {
                kind: FAILURE_SEMANTIC_ERROR,
                source_frame_id: INVALID_FRAME_ID,
                source_contract_handle: INVALID_CONTRACT_HANDLE,
                ..FailureMaterialV1::default()
            }),
        };
        let n_own = match crate::object_table::collect_current_effect_ownership_materials(ownerships, recipient_handles)
        {
            Ok(count) => count,
            Err(_) => abort_failure(FailureMaterialV1 {
                kind: FAILURE_SEMANTIC_ERROR,
                source_frame_id: INVALID_FRAME_ID,
                source_contract_handle: INVALID_CONTRACT_HANDLE,
                ..FailureMaterialV1::default()
            }),
        };
        let n_ev = crate::event_log::collect_event_materials(events);
        for i in 0..n_own {
            let len = ownerships[i].recipient_length as usize;
            if len == 0 || len > MAX_RECIPIENT_BYTES {
                abort_failure(FailureMaterialV1 {
                    kind: FAILURE_SEMANTIC_ERROR,
                    source_frame_id: INVALID_FRAME_ID,
                    source_contract_handle: INVALID_CONTRACT_HANDLE,
                    ..FailureMaterialV1::default()
                });
            }
        }
        let mut recipients = gkostd::cell::InitializedPrefix::<&[u8], MAX_LIVE_OBJECTS>::new();
        for index in 0..n_own {
            let length = ownerships[index].recipient_length as usize;
            recipients.push(&recipient_handles[index][..length]);
        }
        let root = RootResultMaterialV1 {
            root_memory_view_id: view_id,
            result_address: if result_len == 0 { 0 } else { result_ptr },
            result_length: result_len,
            ..RootResultMaterialV1::default()
        };
        let total = STAGE_BUF.with_mut(|buf| {
            match encode_effect_stage_with_ownership_into(
                &mut buf.0,
                &objects[..n_obj],
                &epochs[..n_we],
                &ownerships[..n_own],
                recipients.as_slice(),
                &events[..n_ev],
                root,
                &projections[..n_proj],
            ) {
                Ok(n) => n,
                Err(_) => abort_failure(FailureMaterialV1 {
                    kind: FAILURE_SEMANTIC_ERROR,
                    source_frame_id: INVALID_FRAME_ID,
                    source_contract_handle: INVALID_CONTRACT_HANDLE,
                    ..FailureMaterialV1::default()
                }),
            }
        });
        if super::current_design::begin_effect_observe(&objects[..n_obj]).is_err() {
            abort_failure(FailureMaterialV1 {
                kind: FAILURE_SEMANTIC_ERROR,
                source_frame_id: INVALID_FRAME_ID,
                source_contract_handle: INVALID_CONTRACT_HANDLE,
                ..FailureMaterialV1::default()
            });
        }
        (total, n_obj)
    });
    let stage_ptr = STAGE_BUF.address() as u32;
    let _ = n_obj;

    // T57 7c: materials are complete, nothing is committed yet (paper §3.3).
    match crate::hook::dispatch_tx_effect_seal(stage_ptr, stage_total) {
        Ok(()) => {}
        Err(crate::hook::EffectSealDeny::TypedSystem { error_code }) => {
            abort_failure(FailureMaterialV1 {
                kind: FAILURE_SEMANTIC_ERROR,
                error_code,
                source_frame_id: FRAME_ID_ROOT,
                source_contract_handle: crate::frame_table::record(FRAME_ID_ROOT)
                    .map(|record| record.contract_handle)
                    .unwrap_or(INVALID_CONTRACT_HANDLE),
                ..FailureMaterialV1::default()
            });
        }
        Err(crate::hook::EffectSealDeny::TypedEntry {
            scope_root_frame_id,
            error_code,
        }) => {
            let source_contract_handle = crate::frame_table::record(scope_root_frame_id)
                .map(|record| record.contract_handle)
                .unwrap_or(INVALID_CONTRACT_HANDLE);
            abort_failure(FailureMaterialV1 {
                kind: FAILURE_SEMANTIC_ERROR,
                error_code,
                source_frame_id: scope_root_frame_id,
                source_contract_handle,
                ..FailureMaterialV1::default()
            });
        }
    }

    super::current_design::end_effect_observe();

    crate::grant::stamp_authority_to_metadata_page();
    crate::frame_table::stamp_history_to_metadata_page();

    crate::security_evidence::effect_stage();
    crate::capacity_observation::stamp(kernel_abi::selected_suite::capacity_observation::CAPACITY_BOUNDARY_STAGE);

    let (st, _) = gkostd::hcall::invoke_pinned_input(
        gkostd::hcall::Operation::from_abi(HCALL_EFFECT_STAGE).expect("frozen EFFECT_STAGE HCALL"),
        &STAGE_BUF,
        stage_total,
        EFFECT_STAGE_A2,
        EFFECT_STAGE_A3,
    );
    halt_if_returned(st, "txplane: EFFECT_STAGE returned\n");
}

pub fn abort_user_panic(
    error_code: u32,
    source_frame_id: u32,
    source_contract_handle: u32,
    message_view: u32,
    message_addr: u32,
    message_len: u32,
) -> ! {
    abort_failure(FailureMaterialV1 {
        kind: FAILURE_USER_PANIC,
        error_code,
        source_frame_id,
        source_contract_handle,
        message_memory_view_id: if message_len == 0 { 0 } else { message_view },
        message_address: if message_len == 0 { 0 } else { message_addr },
        message_length: message_len,
        reserved: 0,
    })
}

pub fn abort_user_trap(error_code: u32, source_frame_id: u32, source_contract_handle: u32) -> ! {
    abort_failure(FailureMaterialV1 {
        kind: FAILURE_USER_TRAP,
        error_code,
        source_frame_id,
        source_contract_handle,
        ..FailureMaterialV1::default()
    })
}

/// A trusted GK/Profile rule rejected an otherwise well-formed request.
/// Unlike a physical USER trap, this is a charged protocol semantic failure.
pub fn abort_semantic_error(error_code: u32, source_frame_id: u32, source_contract_handle: u32) -> ! {
    abort_failure(FailureMaterialV1 {
        kind: FAILURE_SEMANTIC_ERROR,
        error_code,
        source_frame_id,
        source_contract_handle,
        ..FailureMaterialV1::default()
    })
}

/// Keep a symbol-delimited safe routine for opt-in Host instruction diagnostics.
/// Includes this routine's call/return overhead, not the complete transaction rollback.
#[inline(never)]
fn discard_failed_effects() {
    crate::event_log::discard();
    crate::write_epoch::discard();
}

pub fn abort_failure(mat: FailureMaterialV1) -> ! {
    super::current_design::end_effect_observe();
    crate::capacity_observation::stamp(kernel_abi::selected_suite::capacity_observation::CAPACITY_BOUNDARY_ABORT);
    discard_failed_effects();
    // Failure provenance is checked by the host from the same append-only
    // FrameHistory as success materials.  Freeze it after the failing frame
    // has been marked and before handing the material to the VM.
    crate::frame_table::stamp_history_to_metadata_page();
    let bytes = mat.to_le_bytes();
    FAIL_BUF.with_mut(|buffer| buffer.0.copy_from_slice(&bytes));
    let (st, _) = gkostd::hcall::invoke_pinned_input(
        gkostd::hcall::Operation::from_abi(HCALL_EFFECT_ABORT).expect("frozen EFFECT_ABORT HCALL"),
        &FAIL_BUF,
        EFFECT_ABORT_A1,
        EFFECT_ABORT_A2,
        EFFECT_ABORT_A3,
    );
    let _ = st;
    halt_if_returned(HCALL_OK, "txplane: EFFECT_ABORT returned\n");
}
