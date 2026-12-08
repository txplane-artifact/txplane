// SPDX-License-Identifier: MPL-2.0

//! Live object table (T4-K2 / T57 **5a**).
//!
//! Imported rows come from [`plan_object_materialization`] (`ObjectID =
//! ObjectImportRef`). `KCALL_OBJECT_CREATE` appends **Created** rows with
//! monotonic IDs that are never reused. `Deleted` is a flag on the same row.
//!
//! CREATE still KERNEL BIND at allocation; 5b adds USER projection + VIEW.
//! DELETE goes through [`crate::grant::delete_object_by_grant`] (no object_id hook).

use kernel_abi::{
    entry_abi::{
        OBJECT_DIR_INPUT, OBJECT_POLICY_LINEAR_TRANSFER, OBJECT_SOURCE_DOMAIN_BOUND, OBJECT_SOURCE_SENDER_PROVIDED,
        OBJECT_VALUE_NONE, OBJECT_VALUE_SLOT_BYTES, ObjectValueSlotV1,
    },
    gate::{
        BOUND_STATE_KEY_NONE, FRAME_ID_ROOT, MAX_IMPORTED_OBJECTS, PAGE_SIZE, RECIPIENT_ADDRESS,
        RECIPIENT_CONTRACT_LEN, is_assigned_frame_id,
    },
    layout::{ArenaRangeV1, KERNEL_SPAWN_ADDRESS_SPACE_V1, ObjectArenaAllocator},
    wire::{
        effect as current_effect,
        ledger::{
            LEDGER_CREATE, LEDGER_DELETE, LEDGER_UPDATE, ObjectMaterialV1, OwnershipMaterialV1, RECIPIENT_CONTRACT,
        },
    },
};

use crate::{
    abi_suite::{TxExecutionInputV1, plan_object_materialization},
    gate_error::{self, exit},
};

/// Demo `ObjectTypeID` (CreateTypeSet identity). Admit is DomainTable, not this constant.
#[cfg(test)]
pub const DEMO_OBJECT_TYPE_BYTES: u32 = kernel_abi::domain_table::CREATE_OBJECT_TYPE_BYTES;
pub const MAX_LIVE_OBJECTS: usize = MAX_IMPORTED_OBJECTS;
/// Bounded P3 recipient encoding kept in kernel-owned state until SEAL.
pub const MAX_RECIPIENT_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub enum ObjectOrigin {
    Imported,
    Created,
}

/// Final object ownership is independent of bytes in the object body.  It is
/// only changed by CREATE/TRANSFER/DELETE, never by a USER store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub enum ObjectDisposition {
    Unchanged,
    Owned {
        recipient_form: u32,
        recipient_len: u32,
        /// Index into [`OWNERSHIP_RECIPIENTS`]. Keeping the variable-sized
        /// recipient outside `LiveTable` is essential: boot constructs that
        /// table on the fixed 4 KiB kernel stack.
        recipient_slot: u32,
        bound_state_key: u32,
        /// CREATE retains its original creation authority while the final
        /// recipient changes. Imported UPDATE records the last transfer source.
        source_grant_id: u32,
        source_frame_id: u32,
    },
    Deleted {
        delete_grant_id: u32,
        source_frame_id: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct LiveObject {
    pub object_id: u32,
    /// Stable catalogue identity carried by imports and creates alike. The strict
    /// effect ABI requires it on CREATE, UPDATE, and DELETE.
    pub object_type_id: u32,
    pub origin: ObjectOrigin,
    pub disposition: ObjectDisposition,
    pub arena: ArenaRangeV1,
    /// P3 V1 `ObjectMaterialV1.materialization_ref`: opaque PageSpanHandle,
    /// never an Arena virtual address.
    pub materialization_span: u32,
    pub logical_length: u32,
    pub host_object_handle: u32,
}

impl LiveObject {
    const EMPTY: Self = Self {
        object_id: 0,
        object_type_id: 0,
        origin: ObjectOrigin::Imported,
        disposition: ObjectDisposition::Unchanged,
        arena: ArenaRangeV1 { base: 0, len: 0 },
        materialization_span: 0,
        logical_length: 0,
        host_object_handle: 0,
    };

    #[inline]
    pub fn is_deleted(self) -> bool {
        matches!(self.disposition, ObjectDisposition::Deleted { .. })
    }

    /// K1 material kind, if this row produces an object material.
    ///
    /// Created-then-deleted emits **nothing**. Imported objects emit UPDATE
    /// after any opened writable epoch or final ownership change.
    #[inline]
    pub fn ledger_operation(self) -> Option<u32> {
        match self.origin {
            ObjectOrigin::Created if matches!(self.disposition, ObjectDisposition::Deleted { .. }) => None,
            ObjectOrigin::Created => Some(LEDGER_CREATE),
            ObjectOrigin::Imported if matches!(self.disposition, ObjectDisposition::Deleted { .. }) => {
                Some(LEDGER_DELETE)
            }
            ObjectOrigin::Imported
                if !matches!(self.disposition, ObjectDisposition::Unchanged)
                    || crate::write_epoch::object_has_epoch(self.object_id) =>
            {
                Some(LEDGER_UPDATE)
            }
            ObjectOrigin::Imported => None,
        }
    }

    #[cfg(test)]
    fn to_material(self, operation: u32) -> ObjectMaterialV1 {
        match operation {
            LEDGER_CREATE => ObjectMaterialV1 {
                object_id: self.object_id,
                operation: LEDGER_CREATE,
                object_type_id: self.object_type_id,
                materialization_ref: self.materialization_span,
                logical_length: self.logical_length,
                write_epoch_first: 0,
                write_epoch_count: 0,
                // Filled in by `collect_object_materials`, which is the only place that
                // knows where this row lands in the ownership array.
                ownership_ref: 0,
                lifecycle_grant_id: current_effect::INVALID_GRANT_ID,
                lifecycle_frame_id: current_effect::INVALID_FRAME_ID,
            },
            LEDGER_DELETE => ObjectMaterialV1 {
                object_id: self.object_id,
                operation: LEDGER_DELETE,
                object_type_id: self.object_type_id,
                materialization_ref: 0,
                logical_length: 0,
                write_epoch_first: 0,
                write_epoch_count: 0,
                ownership_ref: 0,
                lifecycle_grant_id: match self.disposition {
                    ObjectDisposition::Deleted { delete_grant_id, .. } => delete_grant_id,
                    _ => current_effect::INVALID_GRANT_ID,
                },
                lifecycle_frame_id: match self.disposition {
                    ObjectDisposition::Deleted { source_frame_id, .. } => source_frame_id,
                    _ => current_effect::INVALID_FRAME_ID,
                },
            },
            LEDGER_UPDATE => ObjectMaterialV1 {
                object_id: self.object_id,
                operation: LEDGER_UPDATE,
                object_type_id: self.object_type_id,
                materialization_ref: self.materialization_span,
                logical_length: self.logical_length,
                write_epoch_first: 0,
                write_epoch_count: 0,
                ownership_ref: 0,
                lifecycle_grant_id: current_effect::INVALID_GRANT_ID,
                lifecycle_frame_id: current_effect::INVALID_FRAME_ID,
            },
            _ => ObjectMaterialV1::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectLifeError {
    UnknownType,
    EmptyObject,
    TooLong,
    TooMany,
    Arena,
    NotFound,
    AlreadyDeleted,
    GrantsFull,
}

/// Kernel-private failure while projecting the authoritative object/epoch
/// tables into the unactivated current-design Effect carrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CurrentEffectBuildError {
    Capacity,
    IntegerOverflow,
    InvalidRecipient,
    InvalidRecord(current_effect::EffectRecordError),
}

#[derive(Clone, Copy)]
// Kernel-private layout for same-build, read-only experimental observation.
// This is not a shared wire record or a consumer execution interface.
#[repr(C)]
struct LiveTable {
    objects: [LiveObject; MAX_LIVE_OBJECTS],
    count: u32,
    imported_count: u32,
    arena_next: u32,
}

impl LiveTable {
    const fn empty() -> Self {
        Self {
            objects: [LiveObject::EMPTY; MAX_LIVE_OBJECTS],
            count: 0,
            imported_count: 0,
            arena_next: 0,
        }
    }
}

static TABLE: gkostd::cell::SingleHartCell<LiveTable> = gkostd::cell::SingleHartCell::new(LiveTable::empty());
/// Bounded ownership destination encodings, kept separate from [`LiveTable`]
/// so a copy of the live table remains safe on the fixed boot/SoftTrap stack.
/// The slot is the ObjectID and is only read while its row is `Owned`.
static OWNERSHIP_RECIPIENTS: gkostd::cell::SingleHartCell<[[u8; MAX_RECIPIENT_BYTES]; MAX_LIVE_OBJECTS]> =
    gkostd::cell::SingleHartCell::new([[0; MAX_RECIPIENT_BYTES]; MAX_LIVE_OBJECTS]);

fn halt(msg: &'static str) -> ! {
    gate_error::terminate_internal(exit::NEST_OR_BOOT, msg);
}

#[cfg(test)]
fn load() -> LiveTable {
    TABLE.with(|table| *table)
}

#[cfg(test)]
fn store(t: LiveTable) {
    TABLE.set(t);
}

fn create_domain_id() -> u32 {
    #[cfg(test)]
    {
        1
    }
    #[cfg(not(test))]
    {
        crate::domain::domain_id_for_active_slot(crate::kernel_state::current_slot_id()).unwrap_or(0)
    }
}

fn type_allowed(object_type_id: u32) -> bool {
    crate::domain_table::allows_create(create_domain_id(), object_type_id)
}

#[cfg(test)]
static TEST_TYPE_CAPACITY: gkostd::cell::SingleHartCell<(u32, u32)> =
    gkostd::cell::SingleHartCell::new((PAGE_SIZE, PAGE_SIZE));

pub(crate) fn execution_capacity(object_type_id: u32, logical_length: u32) -> Result<u32, ObjectLifeError> {
    type_rule(object_type_id)?
        .execution_capacity_for(logical_length)
        .ok_or(ObjectLifeError::TooLong)
}

fn type_rule(
    object_type_id: u32,
) -> Result<kernel_abi::wire::execution_profile::ObjectTypeRuntimeEntryV1, ObjectLifeError> {
    #[cfg(not(test))]
    let rule = crate::execution_profile::object_type_rule(object_type_id).ok_or(ObjectLifeError::UnknownType)?;
    #[cfg(test)]
    let rule = TEST_TYPE_CAPACITY.with(|&(max_logical_length, capacity_length)| {
        kernel_abi::wire::execution_profile::ObjectTypeRuntimeEntryV1 {
            object_type_id,
            max_logical_length,
            capacity_length,
            owner_access_rights: crate::grant::test_owner_access_rights(),
            ..Default::default()
        }
    });
    Ok(rule)
}

fn arena_base() -> u32 {
    KERNEL_SPAWN_ADDRESS_SPACE_V1.object_arena_base
}

// Private boot scratch. Only the validated prefix is consumed, and no USER
// or module runs while this borrow is held. Capacity is not per-call work.
static IMPORT_PLAN: gkostd::cell::SingleHartCell<kernel_abi::gate::ObjectTablePlan> =
    gkostd::cell::SingleHartCell::new(kernel_abi::gate::ObjectTablePlan {
        objects: [kernel_abi::gate::ObjectMaterializationV1 {
            object_id: 0,
            host_object_handle: 0,
            source_span: 0,
            arena: ArenaRangeV1 { base: 0, len: 0 },
            logical_length: 0,
            writable: false,
        }; kernel_abi::gate::MAX_IMPORTED_OBJECTS],
        count: 0,
    });

// Every consumed span is overwritten by the current plan before publication.
static IMPORT_SPANS: gkostd::cell::SingleHartCell<[u32; MAX_IMPORTED_OBJECTS]> =
    gkostd::cell::SingleHartCell::new([0; MAX_IMPORTED_OBJECTS]);

/// Plan + KERNEL materialize of **imported** objects. CREATE appends later.
pub fn materialize_from_input(input: &TxExecutionInputV1<'_>, gas_host_object_handle: u32) {
    IMPORT_PLAN.with_mut(|plan| {
        if plan_object_materialization(input, gas_host_object_handle, plan).is_err() {
            halt("txplane: object table rejected\n");
        }
        // Service-managed state has no ordinary USER AccessPlan clause. Its
        // admitted helper still needs a private writable clone; the Grant bridge
        // and read-only USER projection remain the authority boundary.
        if plan.count != 0
            && matches!(
                crate::execution_profile::admitted_kcall(kernel_abi::selected_suite::coin::basic::Service::Bind as u32),
                Some(
                    crate::execution_profile::AdmittedKCallV1::CoreService
                        | crate::execution_profile::AdmittedKCallV1::Function { .. }
                )
            )
        {
            for index in 0..plan.count {
                if input.object_import(index).is_some_and(|object| {
                    matches!(
                        object.object_type_id,
                        kernel_abi::selected_suite::coin::CURRENCY_REGISTRY_TYPE
                            | kernel_abi::selected_suite::coin::DYNAMIC_FIELD_TYPE
                    )
                }) || crate::coin::owner_fact(index)
                    .is_some_and(|fact| fact.rights & kernel_abi::gate::GRANT_WRITE != 0)
                {
                    plan.objects[index as usize].writable = true;
                }
            }
        }
        IMPORT_SPANS.with_mut(|spans| {
            crate::hcall::materialize_object_plan(plan, &mut spans[..plan.count as usize]);

            // Do not construct a `LiveTable` on the boot stack.  Import immediately
            // mints root grants below, whose table operation itself needs a bounded
            // stack frame.  Keeping a full object-table copy live across that path
            // breaches the fixed 4 KiB kernel stack for normal Demo imports.
            TABLE.with_mut(|table| {
                table.count = 0;
                table.imported_count = 0;
                table.arena_next = arena_base();
            });
            for i in 0..plan.count {
                let o = plan.objects[i as usize];
                let Some(import) = input.object_import(i) else {
                    halt("txplane: object import missing\n");
                };
                let row = LiveObject {
                    object_id: o.object_id,
                    object_type_id: import.object_type_id,
                    origin: ObjectOrigin::Imported,
                    disposition: ObjectDisposition::Unchanged,
                    arena: o.arena,
                    materialization_span: spans[i as usize],
                    logical_length: o.logical_length,
                    host_object_handle: o.host_object_handle,
                };
                TABLE.with_mut(|table| {
                    table.objects[i as usize] = row;
                    table.count = i + 1;
                    table.imported_count = i + 1;
                    table.arena_next = o.arena.end();
                });
            }
        });
    });

    for i in 0..input.header().bound_state_access_count {
        let Some(a) = input.bound_state_access(i) else {
            halt("txplane: bound-state access\n");
        };
        let domain = crate::contract_table::domain_id_for_contract(a.contract_handle)
            .unwrap_or_else(|| halt("txplane: bound-state domain\n"));
        if crate::grant::mint_bound_state_root(a.object_import_ref, a.rights, domain, a.bound_state_key).is_err() {
            halt("txplane: bound-state grant\n");
        }
        if let Some(gid) = crate::grant::first_active_grant(a.object_import_ref) {
            crate::grant::set_bound_state_key(gid, a.bound_state_key);
        }
    }
    let root_argument_count = input.header().root_argument_access_count;
    if root_argument_count == 0 {
        return;
    }
    let root = input.root_call();
    let root_domain = crate::contract_table::domain_id_for_contract(root.root_contract_handle)
        .unwrap_or_else(|| halt("txplane: root-arg domain\n"));
    for i in 0..root_argument_count {
        let Some(a) = input.root_argument_access(i) else {
            halt("txplane: root-arg access\n");
        };
        let minted = {
            let Some((slot_index, slot)) = crate::entry_abi::input_object_slot_for_value_path(
                root.root_contract_handle,
                root.entry_id,
                a.value_path_id,
            ) else {
                halt("txplane: root-arg value path\n");
            };
            if slot.direction != OBJECT_DIR_INPUT || slot.source != OBJECT_SOURCE_SENDER_PROVIDED {
                halt("txplane: root-arg binding\n");
            }
            if slot.policy_id == OBJECT_POLICY_LINEAR_TRANSFER {
                crate::grant::mint_root_argument_owner(a.object_import_ref, a.rights, root_domain).map(|grant_id| {
                    // Root by-value acquisition is already an ownership
                    // transition; it has no Kernel parent to consume.
                    crate::grant::set_bound_state_key(grant_id, slot.bound_state_key);
                    if set_owned(
                        a.object_import_ref,
                        RECIPIENT_CONTRACT,
                        &root.root_contract_handle.to_le_bytes(),
                        slot.bound_state_key,
                        grant_id,
                        FRAME_ID_ROOT,
                    )
                    .is_err()
                    {
                        halt("txplane: root ownership disposition\n");
                    }
                    grant_id
                })
            } else if !kernel_abi::entry_abi::is_builtin_object_policy(slot.policy_id) {
                crate::grant::mint_root_argument_policy(
                    a.object_import_ref,
                    a.rights,
                    slot.policy_id,
                    root.root_contract_handle,
                    root_domain,
                    root.entry_id,
                    slot_index,
                )
            } else {
                crate::grant::mint_root_argument_in_domain(a.object_import_ref, a.rights, root_domain)
            }
        };
        if let Err(error) = minted {
            if error == crate::grant::GrantError::PolicyDeny {
                gate_error::terminate_policy_deny("txplane: root argument POLICY denied\n");
            }
            halt("txplane: root-arg grant\n");
        }
    }
}

/// Replace the canonical zero placeholders in the root typed payload with
/// Kernel-produced object views after all root Grants and mappings exist.
pub fn write_root_argument_views(input: &TxExecutionInputV1<'_>, args_ptr: u32, args_len: u32) -> Result<(), ()> {
    let root = input.root_call();
    let plan = crate::entry_abi::plan_for(root.root_contract_handle, root.entry_id).ok_or(())?;
    // Root entries may belong to a secondary member. Resolve its domain once
    // before looking up domain-scoped Grants; the two IDs need not coincide.
    let root_domain = crate::contract_table::domain_id_for_contract(root.root_contract_handle).ok_or(())?;
    plan.validate_value_layout_at(OBJECT_DIR_INPUT, args_ptr, args_len)
        .map_err(|_| ())?;
    if plan.object_slot_count == 0 {
        return Ok(());
    }
    if (!plan.input_value_rules && plan.param_max_len != 0) || plan.param_exact_len > args_len {
        return Err(());
    }
    let typed_base = args_ptr
        .checked_add(if plan.input_value_rules {
            0
        } else {
            args_len - plan.param_exact_len
        })
        .ok_or(())?;

    plan.for_each_input_object(|value_path_id, slot| {
        if slot.direction != OBJECT_DIR_INPUT {
            return Err(());
        }
        let slot_ptr = typed_base.checked_add(slot.offset).ok_or(())?;
        let slot_end = slot.offset.checked_add(OBJECT_VALUE_SLOT_BYTES).ok_or(())?;
        if slot_end > plan.param_exact_len {
            return Err(());
        }
        let placeholder = ObjectValueSlotV1 {
            kind: gkostd::mm::guest::read_u32(slot_ptr),
            word0: gkostd::mm::guest::read_u32(slot_ptr.wrapping_add(4)),
            word1: gkostd::mm::guest::read_u32(slot_ptr.wrapping_add(8)),
            word2: gkostd::mm::guest::read_u32(slot_ptr.wrapping_add(12)),
            word3: gkostd::mm::guest::read_u32(slot_ptr.wrapping_add(16)),
            word4: gkostd::mm::guest::read_u32(slot_ptr.wrapping_add(20)),
        };
        if placeholder.kind != OBJECT_VALUE_NONE
            || placeholder.word0 != 0
            || placeholder.word1 != 0
            || placeholder.word2 != 0
            || placeholder.word3 != 0
            || placeholder.word4 != 0
        {
            return Err(());
        }

        let grant_id = match slot.source {
            OBJECT_SOURCE_SENDER_PROVIDED => {
                let mut access = None;
                for index in 0..input.header().root_argument_access_count {
                    let candidate = input.root_argument_access(index).ok_or(())?;
                    if candidate.value_path_id == value_path_id {
                        access = Some(candidate);
                        break;
                    }
                }
                let access = access.ok_or(())?;
                crate::grant::lookup_root_argument_by_object_id(access.object_import_ref)
                    .or_else(|| crate::grant::lookup_by_object_id(root_domain, access.object_import_ref))
                    .ok_or(())?
            }
            OBJECT_SOURCE_DOMAIN_BOUND => {
                crate::grant::lookup_by_bound_state_key(root_domain, slot.bound_state_key).ok_or(())?
            }
            _ => return Err(()),
        };
        let view = crate::grant::encode_view(grant_id).map_err(|_| ())?;
        let bytes = view.to_le_bytes();
        gkostd::mm::guest::copy_out(slot_ptr, &bytes).map_err(|_| ())?;
        Ok(())
    })
}

#[inline]
pub(crate) fn parent_object(object_id: u32) -> Option<u32> {
    let object = get(object_id)?;
    let ObjectDisposition::Owned {
        recipient_form: 3,
        recipient_slot,
        recipient_len: 4,
        ..
    } = object.disposition
    else {
        return None;
    };
    OWNERSHIP_RECIPIENTS.with(|recipients| {
        Some(u32::from_le_bytes(
            recipients.get(recipient_slot as usize)?[..4].try_into().ok()?,
        ))
    })
}

pub fn count() -> u32 {
    TABLE.with(|table| table.count)
}

#[inline]
#[cfg(test)]
pub fn imported_count() -> u32 {
    TABLE.with(|table| table.imported_count)
}

#[inline]
pub fn get(object_id: u32) -> Option<LiveObject> {
    TABLE.with(|table| {
        if object_id >= table.count {
            return None;
        }
        Some(table.objects[object_id as usize])
    })
}

/// Read the immutable projection range without copying lifecycle/ownership
/// metadata. Admission rejects missing/deleted identities before MEMORY.
pub(crate) fn live_arena(object_id: u32) -> Option<ArenaRangeV1> {
    TABLE.with(|table| {
        if object_id >= table.count {
            return None;
        }
        let row = &table.objects[object_id as usize];
        (!row.is_deleted()).then_some(row.arena)
    })
}

/// Compact `ObjectMaterialV1[]` in `ObjectID` order (table order is monotonic).
///
/// Every final `Owned` disposition produces an ownership material; `ownership_ref` is its one-based index in
/// `ownerships`, which [`collect_ownership_materials`] fills with the matching rows in
/// the same order.
#[inline(never)]
#[cfg(test)]
pub fn collect_object_materials(out: &mut [ObjectMaterialV1]) -> usize {
    // Row at a time: a whole `LiveTable` copy would not fit on the SoftTrap stack next
    // to the frame `stage_root_success` already holds.
    let live = count();
    let mut n = 0usize;
    let mut owned = 0u32;
    for i in 0..live {
        let Some(row) = get(i) else {
            break;
        };
        let Some(op) = row.ledger_operation() else {
            continue;
        };
        if n >= out.len() {
            break;
        }
        out[n] = row.to_material(op);
        if matches!(row.disposition, ObjectDisposition::Owned { .. }) {
            owned += 1;
            out[n].ownership_ref = owned;
        }
        n += 1;
    }
    n
}

/// Build the unactivated 40-byte current-design object rows from the same
/// Kernel-owned table used by the selected producer.
///
/// This is a projection adapter, not a second object authority. It remains
/// separate from [`collect_object_materials`] because the selected producer
/// consumes a distinct effect-row projection.
#[inline(never)]
pub fn collect_current_effect_object_materials(out: &mut [ObjectMaterialV1]) -> Result<usize, CurrentEffectBuildError> {
    let live = count();
    let mut written = 0usize;
    let mut ownership_ref = 0u32;
    for object_id in 0..live {
        let Some(row) = get(object_id) else {
            return Err(CurrentEffectBuildError::InvalidRecord(
                current_effect::EffectRecordError::InvalidObject,
            ));
        };
        let Some(operation) = row.ledger_operation() else {
            continue;
        };
        let Some(slot) = out.get_mut(written) else {
            return Err(CurrentEffectBuildError::Capacity);
        };
        let owned = matches!(row.disposition, ObjectDisposition::Owned { .. });
        if owned {
            ownership_ref = ownership_ref
                .checked_add(1)
                .ok_or(CurrentEffectBuildError::IntegerOverflow)?;
        }
        let (lifecycle_grant_id, lifecycle_frame_id) = match row.disposition {
            ObjectDisposition::Deleted {
                delete_grant_id,
                source_frame_id,
            } => {
                let Some(grant) = crate::grant::record(delete_grant_id) else {
                    return Err(CurrentEffectBuildError::InvalidRecord(
                        current_effect::EffectRecordError::InvalidLifecycle,
                    ));
                };
                if grant.object_id != row.object_id
                    || grant.status != kernel_abi::gate::GRANT_STATUS_CONSUMED
                    || !crate::grant::carries_ownership(delete_grant_id)
                {
                    return Err(CurrentEffectBuildError::InvalidRecord(
                        current_effect::EffectRecordError::InvalidLifecycle,
                    ));
                }
                (delete_grant_id, source_frame_id)
            }
            _ => (current_effect::INVALID_GRANT_ID, current_effect::INVALID_FRAME_ID),
        };
        let material = ObjectMaterialV1 {
            object_id: row.object_id,
            operation,
            object_type_id: row.object_type_id,
            materialization_ref: if operation == LEDGER_DELETE {
                0
            } else {
                row.materialization_span
            },
            logical_length: if operation == LEDGER_DELETE {
                0
            } else {
                row.logical_length
            },
            write_epoch_first: 0,
            write_epoch_count: 0,
            ownership_ref: if owned { ownership_ref } else { 0 },
            lifecycle_grant_id,
            lifecycle_frame_id,
        };
        material
            .validate_fixed()
            .map_err(CurrentEffectBuildError::InvalidRecord)?;
        *slot = material;
        written += 1;
    }
    Ok(written)
}

/// `OwnershipMaterialV1[]` paired one-to-one with all final Owned rows of
/// [`collect_object_materials`], plus the recipient handle bytes each one borrows.
#[inline(never)]
#[cfg(test)]
pub fn collect_ownership_materials(
    out: &mut [OwnershipMaterialV1],
    recipients: &mut [[u8; MAX_RECIPIENT_BYTES]],
) -> usize {
    let live = count();
    let mut n = 0usize;
    for i in 0..live {
        let Some(row) = get(i) else {
            break;
        };
        if row.ledger_operation().is_none() {
            continue;
        }
        let ObjectDisposition::Owned {
            recipient_form,
            recipient_len,
            recipient_slot,
            bound_state_key,
            source_grant_id,
            source_frame_id,
        } = row.disposition
        else {
            continue;
        };
        if n >= out.len()
            || n >= recipients.len()
            || recipient_len as usize > MAX_RECIPIENT_BYTES
            || recipient_slot as usize >= MAX_LIVE_OBJECTS
        {
            break;
        }
        OWNERSHIP_RECIPIENTS.with(|stored| {
            recipients[n][..recipient_len as usize]
                .copy_from_slice(&stored[recipient_slot as usize][..recipient_len as usize]);
        });
        out[n] = OwnershipMaterialV1 {
            source_grant_id,
            source_frame_id,
            bound_state_key,
            recipient_form,
            // `encode_effect_stage_with_ownership_into` owns the offsets; it is the only
            // side that knows where the recipient segment starts.
            recipient_offset: 0,
            recipient_length: recipient_len,
        };
        n += 1;
    }
    n
}

/// Project final ownership into the current fixed recipient forms.
///
/// Historical `RECIPIENT_ADDRESS` accepted arbitrary bytes. In the current
/// design the same numeric tag names exactly one 32-byte `AddressV1`; treating
/// an older short payload as an address would silently change ledger identity.
/// The candidate projection therefore fails closed instead of padding,
/// truncating, or retrying another format. `RECIPIENT_OBJECT` is likewise a
/// reserved value and never reaches the current Effect wire.
#[inline(never)]
pub fn collect_current_effect_ownership_materials(
    out: &mut [OwnershipMaterialV1],
    recipients: &mut [[u8; MAX_RECIPIENT_BYTES]],
) -> Result<usize, CurrentEffectBuildError> {
    let live = count();
    let mut written = 0usize;
    for object_id in 0..live {
        let Some(row) = get(object_id) else {
            return Err(CurrentEffectBuildError::InvalidRecipient);
        };
        if row.ledger_operation().is_none() {
            continue;
        }
        let ObjectDisposition::Owned {
            recipient_form,
            recipient_len,
            recipient_slot,
            bound_state_key,
            source_grant_id,
            source_frame_id,
        } = row.disposition
        else {
            continue;
        };
        let Some(material) = out.get_mut(written) else {
            return Err(CurrentEffectBuildError::Capacity);
        };
        let Some(recipient) = recipients.get_mut(written) else {
            return Err(CurrentEffectBuildError::Capacity);
        };
        let expected_length = match recipient_form {
            RECIPIENT_ADDRESS => {
                if bound_state_key != BOUND_STATE_KEY_NONE {
                    return Err(CurrentEffectBuildError::InvalidRecipient);
                }
                current_effect::RECIPIENT_ADDRESS_LEN
            }
            RECIPIENT_CONTRACT => RECIPIENT_CONTRACT_LEN,
            current_effect::RECIPIENT_OBJECT | current_effect::RECIPIENT_IMMUTABLE => 4,
            current_effect::RECIPIENT_SHARED => 8,
            _ => return Err(CurrentEffectBuildError::InvalidRecipient),
        };
        if recipient_len != expected_length
            || recipient_len as usize > MAX_RECIPIENT_BYTES
            || recipient_slot as usize >= MAX_LIVE_OBJECTS
            || source_grant_id == current_effect::INVALID_GRANT_ID
            || source_frame_id == current_effect::INVALID_FRAME_ID
        {
            return Err(CurrentEffectBuildError::InvalidRecipient);
        }
        OWNERSHIP_RECIPIENTS.with(|stored| {
            recipient[..recipient_len as usize]
                .copy_from_slice(&stored[recipient_slot as usize][..recipient_len as usize]);
        });
        *material = OwnershipMaterialV1 {
            source_grant_id,
            source_frame_id,
            bound_state_key,
            recipient_form,
            recipient_offset: 0,
            recipient_length: recipient_len,
        };
        written += 1;
    }
    Ok(written)
}

/// CREATE: KERNEL BIND + created-root Grant. Caller (KCALL) publishes USER VIEW (5b).
///
/// The Kernel allocates a fresh transaction-local ObjectID. The new object goes
/// to the code object that created it, without a named state binding.
#[cfg(test)]
pub fn create_object(
    object_type_id: u32,
    logical_length: u32,
    source_frame_id: u32,
    materialize: bool,
) -> Result<u32, ObjectLifeError> {
    let owner_contract_handle = crate::frame_table::record(source_frame_id)
        .map(|record| record.contract_handle)
        .unwrap_or(0);
    create_object_for_contract(
        object_type_id,
        logical_length,
        source_frame_id,
        owner_contract_handle,
        materialize,
    )
    .map(|(object_id, _)| object_id)
}

/// CREATE using the member identity derived from the trusted USER trap PC.
///
/// A Frame identifies a protection domain, not the member currently executing
/// inside a multi-member domain. Production KCALL dispatch therefore supplies
/// the independently resolved contract handle instead of attributing CREATE to
/// the frame entry contract. Return the newly minted Grant with its object;
/// the admitted fresh projection is installed as part of this CREATE.
#[cfg(test)]
pub fn create_object_for_contract(
    object_type_id: u32,
    logical_length: u32,
    source_frame_id: u32,
    owner_contract_handle: u32,
    materialize: bool,
) -> Result<(u32, u32), ObjectLifeError> {
    create_object_in_kcall(
        object_type_id,
        logical_length,
        source_frame_id,
        owner_contract_handle,
        materialize,
        None,
    )
    .map(|view| (view.word1, view.word0))
}

pub(crate) fn create_object_in_kcall(
    object_type_id: u32,
    logical_length: u32,
    source_frame_id: u32,
    owner_contract_handle: u32,
    materialize: bool,
    current: Option<&crate::grant::CurrentKcall>,
) -> Result<ObjectValueSlotV1, ObjectLifeError> {
    create_object_inner(
        object_type_id,
        logical_length,
        source_frame_id,
        owner_contract_handle,
        materialize,
        false,
        current,
    )
}
/// A selected coin FUNCTION has a separate, Kernel-owned create authority;
/// ordinary contracts still require their protection domain's CreateTypeSet.
pub(crate) fn create_coin_object(
    object_type_id: u32,
    logical_length: u32,
    source_frame_id: u32,
    owner_contract_handle: u32,
) -> Result<u32, ObjectLifeError> {
    if !crate::policy::type_authority::kernel_type(object_type_id) {
        return Err(ObjectLifeError::UnknownType);
    }
    create_object_inner(
        object_type_id,
        logical_length,
        source_frame_id,
        owner_contract_handle,
        true,
        true,
        None,
    )
    .map(|view| view.word1)
}

fn create_object_inner(
    object_type_id: u32,
    logical_length: u32,
    source_frame_id: u32,
    owner_contract_handle: u32,
    materialize: bool,
    coin_service: bool,
    current: Option<&crate::grant::CurrentKcall>,
) -> Result<ObjectValueSlotV1, ObjectLifeError> {
    if !coin_service && !type_allowed(object_type_id) {
        return Err(ObjectLifeError::UnknownType);
    }
    if logical_length == 0 {
        return Err(ObjectLifeError::EmptyObject);
    }
    // One frozen rule supplies both capacity and the new owner's L. No second
    // Profile lookup in Grant preparation; USER set membership above also
    // supplies its M qualification.
    let rule = type_rule(object_type_id)?;
    let capacity = rule
        .execution_capacity_for(logical_length)
        .ok_or(ObjectLifeError::TooLong)?;

    // CREATE runs on the SoftTrap stack.  Do not copy `LiveTable` here: the
    // following grant mint may need its own bounded table frame.
    let mut next = TABLE.with(|table| table.arena_next);
    if next == 0 {
        next = arena_base();
    }
    let id = count();
    // Imported and created rows share one cumulative budget. A separate
    // created-count comparison to that same budget cannot reject anything else.
    if id as usize >= MAX_LIVE_OBJECTS {
        return Err(ObjectLifeError::TooMany);
    }

    let range = alloc_from_cursor(next, capacity)?;
    let src = if is_assigned_frame_id(source_frame_id) {
        source_frame_id
    } else {
        FRAME_ID_ROOT
    };
    let prepared_grant = crate::grant::prepare_created_root(
        object_type_id,
        rule.owner_access_rights,
        src,
        current,
        !coin_service,
        !coin_service,
    )
    .map_err(|_| ObjectLifeError::GrantsFull)?;
    let mapping_rights = prepared_grant.mapping_rights();
    let materialization_span = prepared_grant
        .materialize(range, materialize)
        .map_err(|_| ObjectLifeError::GrantsFull)?;

    let row = LiveObject {
        object_id: id,
        object_type_id,
        origin: ObjectOrigin::Created,
        disposition: ObjectDisposition::Unchanged,
        arena: range,
        materialization_span,
        logical_length,
        host_object_handle: 0,
    };
    TABLE.with_mut(|table| {
        table.objects[id as usize] = row;
        table.count = id + 1;
        table.arena_next = range.end();
    });
    let gid = prepared_grant.publish(id, range);
    // The new ObjectID and fixed-width contract recipient are already admitted.
    // Do not zero a maximum-size recipient or rediscover the new object's state.
    publish_owned(
        id,
        RECIPIENT_CONTRACT,
        &owner_contract_handle.to_le_bytes(),
        BOUND_STATE_KEY_NONE,
        gid,
        src,
    );
    // The just-published identity, address and permissions are already known;
    // do not reload a complete Grant/Object pair merely to encode CREATE output.
    Ok(ObjectValueSlotV1::view(
        gid,
        id,
        range.base,
        logical_length,
        mapping_rights,
    ))
}

fn alloc_from_cursor(next: u32, logical_len: u32) -> Result<ArenaRangeV1, ObjectLifeError> {
    let mut a = ObjectArenaAllocator::new(&KERNEL_SPAWN_ADDRESS_SPACE_V1);
    let base = arena_base();
    if next > base {
        let gap = next.saturating_sub(base);
        a.alloc(gap).map_err(|_| ObjectLifeError::Arena)?;
    }
    a.alloc(logical_len).map_err(|_| ObjectLifeError::Arena)
}

/// Mark `Deleted` after Grant checks (`grant::delete_object_by_grant`).
pub(crate) fn mark_deleted(object_id: u32, delete_grant_id: u32, source_frame_id: u32) -> Result<(), ObjectLifeError> {
    let Some(mut row) = get(object_id) else {
        return Err(ObjectLifeError::NotFound);
    };
    if matches!(row.disposition, ObjectDisposition::Deleted { .. }) {
        return Err(ObjectLifeError::AlreadyDeleted);
    }
    row.disposition = ObjectDisposition::Deleted {
        delete_grant_id,
        source_frame_id,
    };
    TABLE.with_mut(|table| table.objects[object_id as usize] = row);
    Ok(())
}

/// Record final ownership after all recipient validation has succeeded.
pub(crate) fn set_owned(
    object_id: u32,
    recipient_form: u32,
    recipient: &[u8],
    bound_state_key: u32,
    source_grant_id: u32,
    source_frame_id: u32,
) -> Result<(), ObjectLifeError> {
    if recipient.is_empty() || recipient.len() > MAX_RECIPIENT_BYTES {
        return Err(ObjectLifeError::NotFound);
    }
    let Some(object) = get(object_id) else {
        return Err(ObjectLifeError::NotFound);
    };
    if matches!(object.disposition, ObjectDisposition::Deleted { .. }) {
        return Err(ObjectLifeError::AlreadyDeleted);
    }
    publish_owned(
        object_id,
        recipient_form,
        recipient,
        bound_state_key,
        source_grant_id,
        source_frame_id,
    );
    Ok(())
}

/// Infallible publication for a transition whose recipient and live ObjectID
/// were admitted before MEMORY. Bytes beyond recipient_len are not observable.
pub(crate) fn publish_owned(
    object_id: u32,
    recipient_form: u32,
    recipient: &[u8],
    bound_state_key: u32,
    source_grant_id: u32,
    source_frame_id: u32,
) {
    let mut object = TABLE.with(|table| table.objects[object_id as usize]);
    // A transaction-local object still emits CREATE after any number of
    // ownership moves. Chain revalidates the original creator's type set,
    // not the last intermediary's. Reuse the existing disposition fields;
    // no provenance table, extra LiveObject fields or ancestor scan is needed.
    let (source_grant_id, source_frame_id) = match (object.origin, object.disposition) {
        (
            ObjectOrigin::Created,
            ObjectDisposition::Owned {
                source_grant_id,
                source_frame_id,
                ..
            },
        ) => (source_grant_id, source_frame_id),
        _ => (source_grant_id, source_frame_id),
    };
    let recipient_slot = object_id as usize;
    OWNERSHIP_RECIPIENTS.with_mut(|stored| {
        stored[recipient_slot][..recipient.len()].copy_from_slice(recipient);
    });
    object.disposition = ObjectDisposition::Owned {
        recipient_form,
        recipient_len: recipient.len() as u32,
        recipient_slot: object_id,
        bound_state_key,
        source_grant_id,
        source_frame_id,
    };
    TABLE.with_mut(|table| table.objects[object_id as usize] = object);
}

/// Source frame for CREATE (current slot), or root if unbound (unit tests).
pub fn current_source_frame() -> u32 {
    let pid = crate::pmp::current_active_pid();
    let fid = crate::frame_table::slot_frame(pid);
    if is_assigned_frame_id(fid) { fid } else { FRAME_ID_ROOT }
}

fn life_fail(e: ObjectLifeError) -> i32 {
    let _ = e;
    kernel_abi::gate::STATUS_EPERM
}

/// Map lifecycle errors to a terminal status (paper: no catchable object errors).
#[inline]
pub fn status_for(err: ObjectLifeError) -> i32 {
    life_fail(err)
}

#[cfg(test)]
pub fn reset_for_test() {
    TEST_TYPE_CAPACITY.set((PAGE_SIZE, PAGE_SIZE));
    // A fresh object fixture must not inherit the root contract from a previous
    // FrameTable test (which has no corresponding host-mapped contract table).
    crate::frame_table::reset_for_test();
    crate::contract_table::set_test_contracts(&[crate::contract_table::ContractTableEntryV1 {
        contract_handle: 1,
        target_id: 1,
        domain_id: 0,
        ..Default::default()
    }]);
    assert!(crate::frame_table::publish_root(1, 1, 0));
    crate::kernel_state::set_current_slot(1);
    store(LiveTable::empty());
    crate::write_epoch::reset_for_test();
    crate::grant::reset_for_test();
    crate::domain_table::set_test_table(None);
}

#[cfg(test)]
pub fn seed_imported_for_test(len: u32) -> u32 {
    seed_imported_type_for_test(len, DEMO_OBJECT_TYPE_BYTES)
}

#[cfg(test)]
pub fn seed_imported_type_for_test(len: u32, object_type_id: u32) -> u32 {
    let mut t = load();
    let id = t.count;
    t.objects[id as usize] = LiveObject {
        object_id: id,
        object_type_id,
        origin: ObjectOrigin::Imported,
        disposition: ObjectDisposition::Unchanged,
        arena: ArenaRangeV1 {
            base: 0xF800_0000,
            len: (len + PAGE_SIZE - 1) & !(PAGE_SIZE - 1),
        },
        materialization_span: 1,
        logical_length: len,
        host_object_handle: 1,
    };
    t.count = id + 1;
    t.imported_count = t.count;
    store(t);
    crate::grant::mint_imported_root(id, kernel_abi::gate::GRANT_READ).expect("seed grant");
    id
}

#[cfg(test)]
pub fn seed_imported_rw_for_test(len: u32) -> u32 {
    let mut t = load();
    let id = t.count;
    t.objects[id as usize] = LiveObject {
        object_id: id,
        object_type_id: DEMO_OBJECT_TYPE_BYTES,
        origin: ObjectOrigin::Imported,
        disposition: ObjectDisposition::Unchanged,
        arena: ArenaRangeV1 {
            base: 0xF800_0000,
            len: (len + PAGE_SIZE - 1) & !(PAGE_SIZE - 1),
        },
        materialization_span: 1,
        logical_length: len,
        host_object_handle: 1,
    };
    t.count = id + 1;
    t.imported_count = t.count;
    store(t);
    crate::grant::mint_imported_root(id, kernel_abi::gate::GRANT_READ | kernel_abi::gate::GRANT_WRITE)
        .expect("seed rw grant");
    id
}

#[cfg(test)]
mod tests {
    use kernel_abi::{domain_table::DomainTableV1, gate::BOUND_STATE_KEY_NONE};

    use super::*;

    #[test]
    fn same_build_object_observation_layout_is_explicit() {
        use core::mem::{offset_of, size_of};
        assert_eq!(size_of::<ObjectOrigin>(), 4);
        assert_eq!(size_of::<ObjectDisposition>(), 28);
        assert_eq!(size_of::<LiveObject>(), 60);
        assert_eq!(offset_of!(LiveObject, origin), 8);
        assert_eq!(offset_of!(LiveObject, disposition), 12);
        assert_eq!(offset_of!(LiveObject, arena), 40);
        assert_eq!(offset_of!(LiveObject, logical_length), 52);
        assert_eq!(offset_of!(LiveTable, count), MAX_LIVE_OBJECTS * 60);
        assert_eq!(size_of::<LiveTable>(), MAX_LIVE_OBJECTS * 60 + 12);
    }

    fn create_ok(ty: u32, len: u32) -> u32 {
        create_object(ty, len, FRAME_ID_ROOT, false).unwrap()
    }

    #[test]
    fn multipage_create_reserves_frozen_capacity_without_overlap_or_reject_side_effects() {
        for logical in [4096u32, 4097, 65536, 65552, 1_048_576] {
            reset_for_test();
            let capacity = logical.div_ceil(PAGE_SIZE) * PAGE_SIZE;
            TEST_TYPE_CAPACITY.set((logical, capacity));
            let a = create_ok(DEMO_OBJECT_TYPE_BYTES, 1);
            let b = create_ok(DEMO_OBJECT_TYPE_BYTES, logical);
            let a = get(a).unwrap();
            let b = get(b).unwrap();
            assert_eq!(a.logical_length, 1);
            assert_eq!(b.logical_length, logical);
            assert_eq!(a.arena.len, capacity);
            assert_eq!(b.arena.len, capacity);
            assert_eq!(a.arena.end(), b.arena.base);
            let before = load();
            assert_eq!(
                create_object(DEMO_OBJECT_TYPE_BYTES, logical + 1, FRAME_ID_ROOT, false),
                Err(ObjectLifeError::TooLong)
            );
            assert_eq!(count(), before.count);
            assert_eq!(TABLE.with(|t| t.arena_next), before.arena_next);
        }
        reset_for_test();
    }

    #[test]
    fn create_twice_monotonic_ids() {
        reset_for_test();
        let a = create_ok(DEMO_OBJECT_TYPE_BYTES, 16);
        let b = create_ok(DEMO_OBJECT_TYPE_BYTES, 16);
        assert_eq!(a, 0);
        assert_eq!(b, 1);
        assert_eq!(count(), 2);
        assert_eq!(get(0).unwrap().object_id, 0);
        assert_eq!(get(1).unwrap().object_id, 1);
        assert!(matches!(get(0).unwrap().origin, ObjectOrigin::Created));
        assert!(get(0).unwrap().arena.base < get(1).unwrap().arena.base);
        assert!(!get(0).unwrap().is_deleted());
    }

    #[test]
    fn imports_and_cumulative_creates_share_64_identities_without_delete_refund() {
        for imported in [0, 21, 63, 64] {
            reset_for_test();
            for _ in 0..imported {
                seed_imported_for_test(16);
            }
            for expected in imported..64 {
                let id = create_ok(DEMO_OBJECT_TYPE_BYTES, 16);
                assert_eq!(id, expected);
                let gid = crate::grant::first_active_grant(id).unwrap();
                crate::grant::delete_object_by_grant_for_test(
                    gid,
                    kernel_abi::wire::execution_profile::OBJECT_DELETE_OWNER,
                )
                .unwrap();
                assert_eq!(count(), expected + 1);
            }
            let before = load();
            assert_eq!(count(), 64);
            assert_eq!(
                create_object(DEMO_OBJECT_TYPE_BYTES, 16, FRAME_ID_ROOT, false),
                Err(ObjectLifeError::TooMany)
            );
            assert_eq!(count(), before.count);
            assert_eq!(TABLE.with(|t| t.arena_next), before.arena_next);
            assert_eq!(imported_count(), imported);
        }
        reset_for_test();
        assert_eq!(create_ok(DEMO_OBJECT_TYPE_BYTES, 16), 0);
    }

    #[test]
    fn ordinary_and_service_creation_use_the_same_cumulative_budget() {
        reset_for_test();
        // Exercise the common resource path after service authorization. This
        // does not stand in for Coin's separate capability/supply integration.
        for id in 0..64 {
            let created =
                create_object_inner(DEMO_OBJECT_TYPE_BYTES, 16, FRAME_ID_ROOT, 1, false, id % 2 == 0, None).unwrap();
            assert_eq!(created.word1, id);
            assert_eq!(crate::grant::record(created.word0).unwrap().object_id, id);
        }
        for service in [false, true] {
            assert_eq!(
                create_object_inner(DEMO_OBJECT_TYPE_BYTES, 16, FRAME_ID_ROOT, 1, false, service, None),
                Err(ObjectLifeError::TooMany)
            );
            assert_eq!(count(), 64);
        }
        reset_for_test();
    }

    #[test]
    fn exhausted_grant_history_rejects_create_before_identity_or_arena_publication() {
        reset_for_test();
        let object = seed_imported_for_test(16);
        for _ in 1..kernel_abi::gate::MAX_GRANTS {
            crate::grant::mint_imported_root(object, kernel_abi::gate::GRANT_READ).unwrap();
        }
        let before = load();
        assert_eq!(
            create_object(DEMO_OBJECT_TYPE_BYTES, 16, FRAME_ID_ROOT, false),
            Err(ObjectLifeError::GrantsFull)
        );
        assert_eq!(count(), before.count);
        assert_eq!(TABLE.with(|t| t.arena_next), before.arena_next);
        assert!(get(before.count).is_none());
        assert_eq!(crate::grant::count(), 256);
        reset_for_test();
        assert_eq!(create_ok(DEMO_OBJECT_TYPE_BYTES, 16), 0);
    }

    #[test]
    fn create_returns_its_minted_grant_when_object_and_grant_ids_diverge() {
        reset_for_test();
        let (first, first_grant) =
            create_object_for_contract(DEMO_OBJECT_TYPE_BYTES, 16, FRAME_ID_ROOT, 1, false).unwrap();
        let extra = crate::grant::mint_imported_root(first, kernel_abi::gate::GRANT_READ).unwrap();
        assert_ne!(extra, first_grant);
        let (second, second_grant) =
            create_object_for_contract(DEMO_OBJECT_TYPE_BYTES, 16, FRAME_ID_ROOT, 1, false).unwrap();
        assert_ne!(second_grant, second);
        assert_eq!(crate::grant::record(second_grant).unwrap().object_id, second);
        assert_eq!(crate::grant::first_active_grant(second), Some(second_grant));
        assert_eq!(crate::grant::lookup_by_object_id(0, second), Some(second_grant));
        assert_eq!(crate::grant::record(first_grant).unwrap().object_id, first);
    }

    #[test]
    fn create_allocates_ids_without_binding_keys_and_never_reuses_deleted_ids() {
        reset_for_test();
        let first = create_ok(DEMO_OBJECT_TYPE_BYTES, 16);
        let grant = crate::grant::first_active_grant(first).unwrap();
        assert_eq!(crate::grant::lookup_by_object_id(0, first), Some(grant));
        assert_eq!(crate::grant::lookup_by_object_id(1, first), None);
        assert_eq!(crate::grant::lookup_by_bound_state_key(0, 0x51), None);
        assert!(matches!(
            get(first).unwrap().disposition,
            ObjectDisposition::Owned {
                bound_state_key: BOUND_STATE_KEY_NONE,
                ..
            }
        ));
        crate::grant::delete_object_by_grant_for_test(grant, kernel_abi::wire::execution_profile::OBJECT_DELETE_OWNER)
            .unwrap();
        let second = create_ok(DEMO_OBJECT_TYPE_BYTES, 16);
        assert_eq!(second, first + 1);
        assert!(get(second).unwrap().arena.base > get(first).unwrap().arena.base);
        assert_eq!(
            crate::grant::lookup_by_object_id(0, second),
            crate::grant::first_active_grant(second)
        );
        assert_eq!(crate::grant::lookup_by_object_id(0, first), None);
        assert_eq!(crate::grant::lookup_by_bound_state_key(0, 0x51), None);
    }

    #[test]
    fn delete_created_emits_no_create_material() {
        reset_for_test();
        let id = create_ok(DEMO_OBJECT_TYPE_BYTES, 8);
        assert_eq!(get(id).unwrap().ledger_operation(), Some(LEDGER_CREATE));
        let gid = crate::grant::first_active_grant(id).unwrap();
        crate::grant::delete_object_by_grant_for_test(gid, kernel_abi::wire::execution_profile::OBJECT_DELETE_OWNER)
            .unwrap();
        let row = get(id).unwrap();
        assert!(row.is_deleted());
        assert_eq!(row.object_id, id);
        assert_eq!(row.ledger_operation(), None);
        assert_eq!(count(), 1);
        let next = create_ok(DEMO_OBJECT_TYPE_BYTES, 8);
        assert_eq!(next, id + 1);
    }

    #[test]
    fn unknown_type_does_not_mutate_table() {
        reset_for_test();
        let _ = create_ok(DEMO_OBJECT_TYPE_BYTES, 16);
        assert_eq!(count(), 1);
        assert_eq!(
            create_object(99, 16, FRAME_ID_ROOT, false),
            Err(ObjectLifeError::UnknownType)
        );
        assert_eq!(count(), 1);
        assert!(!get(0).unwrap().is_deleted());
        assert_eq!(imported_count(), 0);
    }

    #[test]
    fn empty_create_type_set_denies_demo_type() {
        reset_for_test();
        let dt = DomainTableV1::from_records(
            &[kernel_abi::domain_table::DomainRecordV1 {
                domain_id: 1,
                create_type_set_ref: 0,
                publisher_auth: 0,
                member_begin: 0,
                member_count: 1,
                reserved: 0,
            }],
            &[kernel_abi::domain_table::DomainMemberV1 {
                target_id: 1,
                domain_id: 1,
                contract_handle: 1,
                code_digest: 0,
            }],
            &[],
        )
        .expect("DomainTable fixture");
        crate::domain_table::set_test_table(Some(dt));
        assert_eq!(
            create_object(DEMO_OBJECT_TYPE_BYTES, 16, FRAME_ID_ROOT, false),
            Err(ObjectLifeError::UnknownType)
        );
        crate::domain_table::set_test_table(None);
        assert!(create_ok(DEMO_OBJECT_TYPE_BYTES, 16) == 0);
    }

    #[test]
    fn create_uses_only_admitted_domain_types_not_a_coin_name_blacklist() {
        use kernel_abi::domain_table::{CreateTypeSetV1, DomainMemberV1, DomainRecordV1};
        reset_for_test();
        let user_coin = 0x8a12_0001;
        let table = DomainTableV1::from_records(
            &[DomainRecordV1 {
                domain_id: 1,
                create_type_set_ref: 1,
                member_count: 2,
                ..Default::default()
            }],
            &[
                DomainMemberV1 {
                    target_id: 1,
                    domain_id: 1,
                    contract_handle: 1,
                    code_digest: 0,
                },
                DomainMemberV1 {
                    target_id: 2,
                    domain_id: 1,
                    contract_handle: 2,
                    code_digest: 0,
                },
            ],
            &[CreateTypeSetV1::from_types(&[user_coin]).unwrap()],
        )
        .unwrap();
        crate::domain_table::set_test_table(Some(table));
        assert_eq!(create_ok(user_coin, 40), 0);
        assert_eq!(get(0).unwrap().object_type_id, user_coin);
        for ty in [DEMO_OBJECT_TYPE_BYTES, kernel_abi::selected_suite::coin::TX_COIN_TYPE] {
            assert_eq!(
                create_object(ty, 40, FRAME_ID_ROOT, false),
                Err(ObjectLifeError::UnknownType)
            );
        }
        assert_eq!(count(), 1);
        crate::domain_table::set_test_table(None);
    }

    #[test]
    fn materials_skip_clean_import_and_created_then_deleted() {
        reset_for_test();
        let imported = seed_imported_for_test(16);
        assert_eq!(get(imported).unwrap().ledger_operation(), None);
        let created = create_ok(DEMO_OBJECT_TYPE_BYTES, 16);
        let gone = create_ok(DEMO_OBJECT_TYPE_BYTES, 16);
        let gone_g = crate::grant::first_active_grant(gone).unwrap();
        crate::grant::delete_object_by_grant_for_test(gone_g, kernel_abi::wire::execution_profile::OBJECT_DELETE_OWNER)
            .unwrap();
        let mut buf = [ObjectMaterialV1::default(); MAX_LIVE_OBJECTS];
        let n = collect_object_materials(&mut buf);
        assert_eq!(n, 1);
        assert_eq!(buf[0].object_id, created);
        assert_eq!(buf[0].operation, LEDGER_CREATE);
        assert_eq!(buf[0].object_type_id, DEMO_OBJECT_TYPE_BYTES);
        assert_eq!(buf[0].write_epoch_count, 0);

        let g_ro = crate::grant::first_active_grant(imported).unwrap();
        crate::grant::revoke_for_test(g_ro);
        let g_del = crate::grant::mint_imported_root(imported, kernel_abi::gate::GRANT_READ).unwrap();
        crate::grant::delete_object_by_grant_for_test(g_del, kernel_abi::wire::execution_profile::OBJECT_DELETE_OWNER)
            .unwrap();
        let n = collect_object_materials(&mut buf);
        assert_eq!(n, 2);
        assert_eq!(buf[0].object_id, imported);
        assert_eq!(buf[0].operation, LEDGER_DELETE);
        assert_eq!(buf[0].object_type_id, DEMO_OBJECT_TYPE_BYTES);
        assert_eq!(buf[0].materialization_ref, 0);
        assert_eq!(buf[1].object_id, created);
        assert_eq!(buf[1].operation, LEDGER_CREATE);
        assert_ne!(buf[0].operation, LEDGER_UPDATE);
        assert_ne!(buf[1].operation, LEDGER_UPDATE);

        {
            let mut current = [current_effect::ObjectMaterialV1::default(); MAX_LIVE_OBJECTS];
            let n = collect_current_effect_object_materials(&mut current).unwrap();
            assert_eq!(n, 2);
            assert_eq!(current[0].object_id, imported);
            assert_eq!(current[0].operation, current_effect::LEDGER_DELETE);
            assert_eq!(current[0].lifecycle_grant_id, g_del);
            assert_eq!(current[0].lifecycle_frame_id, FRAME_ID_ROOT);
            assert_eq!(current[0].materialization_ref, 0);
            assert_eq!(current[1].object_id, created);
            assert_eq!(current[1].operation, current_effect::LEDGER_CREATE);
            assert_eq!(current[1].lifecycle_grant_id, current_effect::INVALID_GRANT_ID);
            assert_eq!(current[1].lifecycle_frame_id, current_effect::INVALID_FRAME_ID);
        }
    }

    #[test]
    fn transfer_replaces_create_owner_with_final_owned_material() {
        reset_for_test();
        let object_id = create_ok(DEMO_OBJECT_TYPE_BYTES, 16);
        let source = crate::grant::first_active_grant(object_id).unwrap();
        crate::grant::transfer_object(
            source,
            kernel_abi::gate::RECIPIENT_ADDRESS,
            &[0xA5; current_effect::RECIPIENT_ADDRESS_LEN as usize],
        )
        .unwrap();

        let mut objects = [ObjectMaterialV1::default(); MAX_LIVE_OBJECTS];
        let n = collect_object_materials(&mut objects);
        assert_eq!(n, 1);
        assert_eq!(objects[0].operation, LEDGER_CREATE);
        assert_eq!(objects[0].ownership_ref, 1);

        let mut ownerships = [OwnershipMaterialV1::default(); MAX_LIVE_OBJECTS];
        let mut recipients = [[0u8; MAX_RECIPIENT_BYTES]; MAX_LIVE_OBJECTS];
        let n_own = collect_ownership_materials(&mut ownerships, &mut recipients);
        assert_eq!(n_own, 1);
        assert_eq!(ownerships[0].source_grant_id, source);
        assert_eq!(ownerships[0].recipient_length, current_effect::RECIPIENT_ADDRESS_LEN);
        assert_eq!(&recipients[0][..32], &[0xA5; 32]);
    }

    #[test]
    fn ownership_moves_keep_create_authority_but_update_imported_source() {
        reset_for_test();
        let created = create_ok(DEMO_OBJECT_TYPE_BYTES, 16);
        let creator = crate::grant::first_active_grant(created).unwrap();
        let imported = seed_imported_rw_for_test(16);
        for object in [created, imported] {
            publish_owned(
                object,
                RECIPIENT_CONTRACT,
                &9u32.to_le_bytes(),
                BOUND_STATE_KEY_NONE,
                41,
                21,
            );
            publish_owned(
                object,
                RECIPIENT_CONTRACT,
                &15u32.to_le_bytes(),
                BOUND_STATE_KEY_NONE,
                42,
                22,
            );
        }
        let mut ownerships = [OwnershipMaterialV1::default(); 2];
        let mut recipients = [[0u8; MAX_RECIPIENT_BYTES]; 2];
        assert_eq!(
            collect_current_effect_ownership_materials(&mut ownerships, &mut recipients),
            Ok(2)
        );
        assert_eq!(
            (ownerships[0].source_grant_id, ownerships[0].source_frame_id),
            (creator, FRAME_ID_ROOT)
        );
        assert_eq!((ownerships[1].source_grant_id, ownerships[1].source_frame_id), (42, 22));
        assert_eq!(&recipients[0][..4], &15u32.to_le_bytes());
        assert_eq!(&recipients[1][..4], &15u32.to_le_bytes());
    }

    #[test]
    fn current_ownership_projection_rejects_retired_arbitrary_recipient_bytes() {
        reset_for_test();
        let object_id = create_ok(DEMO_OBJECT_TYPE_BYTES, 16);
        let source = crate::grant::first_active_grant(object_id).unwrap();
        // Corrupt the private carrier directly: the public transfer API now
        // rejects this before changing the source Grant. Projection must still
        // independently reject an invalid trusted material.
        set_owned(
            object_id,
            kernel_abi::gate::RECIPIENT_ADDRESS,
            b"native-recipient",
            BOUND_STATE_KEY_NONE,
            source,
            FRAME_ID_ROOT,
        )
        .unwrap();

        let mut ownerships = [OwnershipMaterialV1::default(); MAX_LIVE_OBJECTS];
        let mut recipients = [[0u8; MAX_RECIPIENT_BYTES]; MAX_LIVE_OBJECTS];
        assert_eq!(
            collect_current_effect_ownership_materials(&mut ownerships, &mut recipients),
            Err(CurrentEffectBuildError::InvalidRecipient)
        );
    }

    #[test]
    fn current_ownership_projection_preserves_exact_address_v1() {
        reset_for_test();
        let object_id = create_ok(DEMO_OBJECT_TYPE_BYTES, 16);
        let source = crate::grant::first_active_grant(object_id).unwrap();
        let address = [0xA5; current_effect::RECIPIENT_ADDRESS_LEN as usize];
        crate::grant::transfer_object(source, kernel_abi::gate::RECIPIENT_ADDRESS, &address).unwrap();

        let mut ownerships = [OwnershipMaterialV1::default(); MAX_LIVE_OBJECTS];
        let mut recipients = [[0u8; MAX_RECIPIENT_BYTES]; MAX_LIVE_OBJECTS];
        assert_eq!(
            collect_current_effect_ownership_materials(&mut ownerships, &mut recipients),
            Ok(1)
        );
        assert_eq!(ownerships[0].source_grant_id, source);
        assert_eq!(ownerships[0].recipient_form, current_effect::RECIPIENT_ADDRESS);
        assert_eq!(ownerships[0].recipient_length, current_effect::RECIPIENT_ADDRESS_LEN);
        assert_eq!(&recipients[0][..address.len()], &address);
    }
}
