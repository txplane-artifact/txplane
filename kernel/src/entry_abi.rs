// SPDX-License-Identifier: MPL-2.0

//! Transaction-local Entry ABI metadata projection (T3-4/R4.1).
//!
//! The selected Stable V1 entry-metadata bundle imports its ABI rows into the
//! Kernel-private metadata arena before the root Frame exists. CALL/RETURN
//! then reads that projection and never follows a Host-private deployment
//! table.

use gkostd::{
    cell::{PinnedBuffer, SingleHartCell},
    mm::guest,
};
#[cfg(test)]
pub use kernel_abi::entry_abi::{ABI_TY_OBJECT, EntryAbiAccessPlanV1, EntryAbiRecordV1};
pub use kernel_abi::entry_abi::{ENTRY_METADATA_MAX_ENTRIES, EntryAbiError, validate_return};
use kernel_abi::entry_abi::{EntryAbiPlanWireView, EntryPlanAccess};

/// Caller rows are counted arena bytes; the wire metadata budget bounds them.
const ENTRY_CALLER_HANDLE_MAX: usize = kernel_abi::selected_suite::resource_budget::ENTRY_METADATA_BYTES as usize / 4;
pub const ENTRY_SECURITY_BINDING_MAX: usize =
    kernel_abi::selected_suite::resource_budget::ENTRY_SECURITY_BINDINGS as usize;

/// Bounded private projection of actual metadata. The canonical transaction
/// bundle already contains both compact ABI records and their derived plans;
/// the importer copies those actual bytes and deduplicates configuration.
/// Caller rows and policy references have no separate maximum-capacity matrix.
/// This reservation never determines a per-import copy or clear extent.
pub const ENTRY_SECURITY_CONFIG_ARENA_CAPACITY: usize = 256 * 1024;

/// Profile config preserves its relative ConfigRefs at the arena prefix.
/// Entry data begins after the actual aligned prefix, not its 16 KiB limit.
const PROFILE_SECURITY_CONFIG_BYTES: u32 = kernel_abi::selected_suite::resource_budget::MODULE_CONFIG_BYTES;
const ENTRY_ABI_METADATA_FIRST: u32 = 4;
#[cfg(test)]
const ENTRY_ABI_METADATA_END: u32 = ENTRY_SECURITY_CONFIG_ARENA_CAPACITY as u32;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResolvedEntrySecurityBinding {
    /// Stable row index in the transaction-bound shared Profile descriptor table.
    pub module_row: u32,
    pub binding_id: u32,
    pub module_id: u32,
    pub hook_mask: u32,
    /// Relative to [`entry_security_metadata_base`]; zero means no config.
    pub config_ref: u32,
    pub config_length: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResolvedPolicyConfig {
    /// Relative to [`entry_security_metadata_base`]; zero means no config.
    pub config_ref: u32,
    pub config_length: u32,
}

const EMPTY_RESOLVED_BINDING: ResolvedEntrySecurityBinding = ResolvedEntrySecurityBinding {
    module_row: 0,
    binding_id: 0,
    module_id: 0,
    hook_mask: 0,
    config_ref: 0,
    config_length: 0,
};
#[cfg(test)]
const EMPTY_POLICY_CONFIG: ResolvedPolicyConfig = ResolvedPolicyConfig {
    config_ref: 0,
    config_length: 0,
};

/// Transaction-local projection populated before the first root USER context.
/// gkOSTD enforces non-reentrant single-hart access to the complete state.
struct EntryState {
    external_offsets: [u32; ENTRY_METADATA_MAX_ENTRIES],
    visibility_active: u32,
    metadata_count: u32,
    visibilities: [u32; ENTRY_METADATA_MAX_ENTRIES],
    caller_first: [u32; ENTRY_METADATA_MAX_ENTRIES],
    caller_count: [u32; ENTRY_METADATA_MAX_ENTRIES],
    caller_offset: u32,
    caller_handle_count: u32,
    security_active: u32,
    security_binding_count: u32,
    security_config_length: u32,
    profile_config_length: u32,
    staged_metadata_count: u32,
    staged_caller_handle_count: u32,
    staged_security_binding_count: u32,
    staged_security_config_length: u32,
    metadata_staged: u32,
    // Includes unpublished and partially written rows, independently of the
    // active/staged counts. Fresh storage and every previously cleared tail
    // are zero, so restaging need only erase this actual written prefix.
    written_entry_rows: usize,
    binding_first: [u32; ENTRY_METADATA_MAX_ENTRIES],
    binding_count: [u32; ENTRY_METADATA_MAX_ENTRIES],
    security_bindings: [ResolvedEntrySecurityBinding; ENTRY_SECURITY_BINDING_MAX],
}

static ENTRY_STATE: SingleHartCell<EntryState> = SingleHartCell::new(EntryState {
    external_offsets: [0; ENTRY_METADATA_MAX_ENTRIES],
    visibility_active: 0,
    metadata_count: 0,
    visibilities: [0; ENTRY_METADATA_MAX_ENTRIES],
    caller_first: [0; ENTRY_METADATA_MAX_ENTRIES],
    caller_count: [0; ENTRY_METADATA_MAX_ENTRIES],
    caller_offset: 0,
    caller_handle_count: 0,
    security_active: 0,
    security_binding_count: 0,
    security_config_length: 0,
    profile_config_length: 0,
    staged_metadata_count: 0,
    staged_caller_handle_count: 0,
    staged_security_binding_count: 0,
    staged_security_config_length: 0,
    metadata_staged: 0,
    written_entry_rows: 0,
    binding_first: [0; ENTRY_METADATA_MAX_ENTRIES],
    binding_count: [0; ENTRY_METADATA_MAX_ENTRIES],
    security_bindings: [EMPTY_RESOLVED_BINDING; ENTRY_SECURITY_BINDING_MAX],
});

/// Independent legacy lookup oracle for unit tests only. Production keeps
/// compact bytes plus small indices, never a maximum-size decoded record array.
#[cfg(test)]
static ENTRY_RECORDS: SingleHartCell<[EntryAbiRecordV1; ENTRY_METADATA_MAX_ENTRIES]> = SingleHartCell::new(
    [EntryAbiRecordV1 {
        contract_handle: 0,
        entry_id: 0,
        param_type_count: 0,
        return_type_count: 0,
        param_types: [0; kernel_abi::entry_abi::ENTRY_ABI_MAX_TYPES],
        return_types: [0; kernel_abi::entry_abi::ENTRY_ABI_MAX_TYPES],
        object_policy_ids: [0; kernel_abi::entry_abi::ENTRY_ABI_MAX_OBJECT_SLOTS],
        object_sources: [0; kernel_abi::entry_abi::ENTRY_ABI_MAX_OBJECT_SLOTS],
        object_bound_state_keys: [0; kernel_abi::entry_abi::ENTRY_ABI_MAX_OBJECT_SLOTS],
        object_layout_constraint_refs: [0; kernel_abi::entry_abi::ENTRY_ABI_MAX_OBJECT_SLOTS],
        object_policy_config_refs: [kernel_abi::entry_abi::PolicyConfigRefV1::none();
            kernel_abi::entry_abi::ENTRY_ABI_MAX_OBJECT_SLOTS],
    }; ENTRY_METADATA_MAX_ENTRIES],
);

// The arena starts zeroed. On restaging clear only bytes previously written,
// including partially materialized failed imports, before publishing new refs.
static ENTRY_WRITTEN_END: SingleHartCell<u32> = SingleHartCell::new(ENTRY_ABI_METADATA_FIRST);

#[repr(C, align(4))]
struct MetadataArena([u8; ENTRY_SECURITY_CONFIG_ARENA_CAPACITY]);
static ENTRY_SECURITY_CONFIG_ARENA: PinnedBuffer<MetadataArena> =
    PinnedBuffer::new(MetadataArena([0; ENTRY_SECURITY_CONFIG_ARENA_CAPACITY]));

#[derive(Clone, Copy, Default)]
struct EntryIndex {
    contract_handle: u32,
    entry_id: u32,
    abi_offset: u32,
    abi_length: u32,
    plan_offset: u32,
    plan_length: u32,
    param_type_count: u32,
    object_slot_count: u32,
    param_exact_len: u32,
    param_max_len: u32,
    input_value_rules: bool,
    return_value_rules: bool,
    valid: bool,
}
const EMPTY_ENTRY_INDEX: EntryIndex = EntryIndex {
    contract_handle: 0,
    entry_id: 0,
    abi_offset: 0,
    abi_length: 0,
    plan_offset: 0,
    plan_length: 0,
    param_type_count: 0,
    object_slot_count: 0,
    param_exact_len: 0,
    param_max_len: 0,
    input_value_rules: false,
    return_value_rules: false,
    valid: false,
};
static ENTRY_INDEX: SingleHartCell<[EntryIndex; ENTRY_METADATA_MAX_ENTRIES]> =
    SingleHartCell::new([EMPTY_ENTRY_INDEX; ENTRY_METADATA_MAX_ENTRIES]);

/// Copy only the admitted Profile bytes, and clear only the previous prefix
/// high-water mark. Oversized input fails before reading or publishing bytes.
#[inline(never)]
pub fn import_stable_profile_security_config(source: u32, length: u32) {
    assert!(
        length <= PROFILE_SECURITY_CONFIG_BYTES,
        "Profile config exceeds ABI budget"
    );
    assert!(source.checked_add(length).is_some(), "Profile config address overflow");
    let old_end = ENTRY_WRITTEN_END
        .get()
        .max(ENTRY_STATE.with(|state| state.profile_config_length));
    ENTRY_SECURITY_CONFIG_ARENA.with_mut(|arena| {
        for offset in 0..length {
            arena.0[offset as usize] = guest::read_u8(source + offset);
        }
        arena.0[length as usize..old_end.max(length) as usize].fill(0);
    });
    let first = length
        .max(ENTRY_ABI_METADATA_FIRST)
        .checked_add(3)
        .expect("Profile config bound")
        & !3;
    ENTRY_WRITTEN_END.set(first);
    ENTRY_STATE.with_mut(|state| {
        state.profile_config_length = length;
        state.security_config_length = length;
    });
}

fn entry_metadata_first() -> u32 {
    (ENTRY_STATE
        .with(|state| state.profile_config_length)
        .max(ENTRY_ABI_METADATA_FIRST)
        + 3)
        & !3
}

fn eab_header_ok() -> Option<u32> {
    let count = ENTRY_STATE.with(|state| state.metadata_count);
    if count == 0 || count as usize > ENTRY_METADATA_MAX_ENTRIES {
        None
    } else {
        Some(count)
    }
}

// Keep records and cached plans synchronized for imports and test fixtures.
#[cfg(test)]
fn write_eab_record(index: usize, record: EntryAbiRecordV1) {
    ENTRY_RECORDS.with_mut(|records| records[index] = record);
    let bytes = record.to_le_bytes();
    if let Some(view) = kernel_abi::entry_abi::EntryAbiWireView::parse(&bytes) {
        let mut cursor = ENTRY_WRITTEN_END.get();
        write_metadata_abi(index, view, &mut cursor).unwrap();
    } else {
        mark_entry_row_written(index);
        ENTRY_INDEX.with_mut(|entries| {
            entries[index] = EntryIndex {
                contract_handle: record.contract_handle,
                entry_id: record.entry_id,
                ..EMPTY_ENTRY_INDEX
            }
        });
    }
}

/// Kernel-private compact plans. No reference is retained across a domain
/// switch; CALL carries only this small handle into the admitted byte arena.

#[derive(Clone, Copy)]
pub struct RuntimeEntryPlan {
    index: usize,
    pub contract_handle: u32,
    pub entry_id: u32,
    pub object_slot_count: u32,
    pub param_exact_len: u32,
    pub param_max_len: u32,
    pub input_value_rules: bool,
    pub return_value_rules: bool,
}
impl RuntimeEntryPlan {
    /// Occupied top-level input positions in this admitted Entry, not its
    /// public capacity. Return-only objects do not require an input scan.
    #[cfg(test)]
    pub fn param_type_count(&self) -> u32 {
        ENTRY_INDEX.with(|entries| entries[self.index].param_type_count)
    }
    /// Walk the admitted signature once. ValuePath is the parameter position,
    /// not the object ordinal. No entry re-lookup or repeated prefix scan.
    pub fn for_each_input_object<E>(
        &self,
        mut f: impl FnMut(u32, kernel_abi::entry_abi::ObjectSlotPlanV1) -> Result<(), E>,
    ) -> Result<(), E> {
        self.with_plan(|plan| {
            for i in 0..plan.lengths.object_slot_count as usize {
                let slot = plan.object_slot(i).unwrap();
                if slot.direction != kernel_abi::entry_abi::OBJECT_DIR_INPUT {
                    break;
                }
                f(plan.value_path(i).unwrap(), slot)?;
            }
            Ok(())
        })
    }
    pub fn with_plan<R>(&self, f: impl FnOnce(&EntryAbiPlanWireView<'_>) -> R) -> R {
        let row = ENTRY_INDEX.with(|entries| entries[self.index]);
        ENTRY_SECURITY_CONFIG_ARENA.with(|arena| {
            let bytes = &arena.0[row.plan_offset as usize..(row.plan_offset + row.plan_length) as usize];
            let decoded = EntryAbiPlanWireView::from_validated(bytes);
            f(decoded.as_ref().expect("admitted private plan"))
        })
    }
    /// Return paths index all ABI results, including ordinary values. Read the
    /// admitted compact plan once instead of treating object ordinals as paths.
    pub fn for_each_return_object<E>(
        &self,
        mut f: impl FnMut(u32, kernel_abi::entry_abi::ObjectSlotPlanV1) -> Result<(), E>,
    ) -> Result<(), E> {
        if self.object_slot_count == 0 {
            return Ok(());
        }
        self.with_plan(|plan| {
            for i in 0..plan.lengths.object_slot_count as usize {
                let slot = plan.object_slot(i).unwrap();
                if slot.direction == kernel_abi::entry_abi::OBJECT_DIR_RETURN {
                    f(plan.value_path(i).unwrap(), slot)?;
                }
            }
            Ok(())
        })
    }
    pub fn slot(&self, index: usize) -> kernel_abi::entry_abi::ObjectSlotPlanV1 {
        assert!(index < self.object_slot_count as usize);
        self.with_plan(|plan| plan.object_slot(index).unwrap())
    }
    pub fn validate_value_layout_at(&self, direction: u32, pointer: u32, length: u32) -> Result<(), EntryAbiError> {
        let needed = if direction == kernel_abi::entry_abi::OBJECT_DIR_INPUT {
            self.input_value_rules
        } else {
            self.return_value_rules
        };
        if !needed {
            return Ok(());
        }
        if pointer == 0 || pointer.checked_add(length).is_none() {
            return Err(EntryAbiError::ParamLayout);
        }
        self.with_plan(|plan| {
            kernel_abi::entry_abi::validate_value_layout_with_read(plan, direction, length, |offset| {
                (offset < length).then(|| guest::read_u8(pointer + offset))
            })
        })
    }
    pub fn external_offset(&self) -> u32 {
        ENTRY_STATE.with(|state| state.external_offsets[self.index])
    }

    pub fn hook_metadata(&self) -> Option<(u32, u32, u32)> {
        let visibility =
            ENTRY_STATE.with(|state| (state.visibility_active != 0).then(|| state.visibilities[self.index]))?;
        let (offset, length) = ENTRY_INDEX.with(|entries| {
            let row = &entries[self.index];
            (row.abi_offset, row.abi_length)
        });
        entry_security_metadata_ref_is_valid(offset, length).then_some((visibility, offset, length))
    }

    pub fn allows_caller(&self, caller_handle: u32) -> bool {
        caller_can_see_row(self.index, caller_handle)
    }
}

#[inline(never)]
pub fn plan_for(contract_handle: u32, entry_id: u32) -> Option<RuntimeEntryPlan> {
    let count = eab_header_ok()? as usize;
    ENTRY_INDEX.with(|records| {
        let mut found = None;
        for (index, record) in records[..count].iter().enumerate() {
            if record.contract_handle == contract_handle && record.entry_id == entry_id {
                if found.is_some() {
                    return None;
                }
                if !record.valid {
                    return None;
                }
                let plan = Some(RuntimeEntryPlan {
                    index,
                    contract_handle,
                    entry_id,
                    object_slot_count: record.object_slot_count,
                    param_exact_len: record.param_exact_len,
                    param_max_len: record.param_max_len,
                    input_value_rules: record.input_value_rules,
                    return_value_rules: record.return_value_rules,
                })?;
                found = Some(plan);
            }
        }
        found
    })
}

/// Resolve one flattened parameter path to its canonical object-slot row.
///
/// `value_path_id` indexes all top-level parameters, while `object_slots`
/// contains only object parameters followed by object returns. Keeping this
/// translation here prevents callers from confusing those two index spaces.
pub fn input_object_slot_for_value_path(
    contract_handle: u32,
    entry_id: u32,
    value_path_id: u32,
) -> Option<(u32, kernel_abi::entry_abi::ObjectSlotPlanV1)> {
    let count = eab_header_ok()? as usize;
    ENTRY_INDEX.with(|records| {
        let index = records[..count]
            .iter()
            .position(|record| record.contract_handle == contract_handle && record.entry_id == entry_id)?;
        let record = &records[index];
        if !record.valid || value_path_id >= record.param_type_count {
            return None;
        }
        ENTRY_SECURITY_CONFIG_ARENA.with(|arena| {
            let bytes = &arena.0[record.plan_offset as usize..(record.plan_offset + record.plan_length) as usize];
            let plan = EntryAbiPlanWireView::from_validated(bytes)?;
            for i in 0..record.object_slot_count as usize {
                let slot = plan.object_slot(i)?;
                if slot.direction != kernel_abi::entry_abi::OBJECT_DIR_INPUT {
                    break;
                }
                if plan.value_path(i)? == value_path_id {
                    return Some((i as u32, slot));
                }
            }
            None
        })
    })
}

/// Resolve the deployment-verified external entry offset paired with one
/// imported metadata row.
#[inline]
pub fn external_entry_offset_for(contract_handle: u32, entry_id: u32) -> Option<u32> {
    let count = eab_header_ok()? as usize;
    let index = ENTRY_INDEX.with(|records| {
        records[..count]
            .iter()
            .position(|record| record.contract_handle == contract_handle && record.entry_id == entry_id)
    })?;
    Some(ENTRY_STATE.with(|state| state.external_offsets[index]))
}

fn visibility_row_for(contract_handle: u32, entry_id: u32) -> Option<usize> {
    Some(plan_for(contract_handle, entry_id)?.index)
}

/// Enforce the fixed visibility lower bound for a transaction root. Once
/// metadata is active, absence or an unknown rule fails closed.
#[inline]
pub fn root_visibility_allows(contract_handle: u32, entry_id: u32) -> bool {
    if ENTRY_STATE.with(|state| state.visibility_active) == 0 {
        return false;
    }
    let Some(index) = visibility_row_for(contract_handle, entry_id) else {
        return false;
    };
    matches!(
        ENTRY_STATE.with(|state| state.visibilities[index]),
        kernel_abi::gate::ENTRY_VISIBILITY_PUBLIC | kernel_abi::gate::ENTRY_VISIBILITY_ROOT_ONLY
    )
}

/// Enforce the fixed visibility lower bound for a cross-domain CALL.  The
/// caller handle must be derived from trusted trap provenance by the caller;
/// no request field is accepted as identity.
#[inline]
#[cfg(test)]
pub fn call_visibility_allows(contract_handle: u32, entry_id: u32, caller_handle: u32) -> bool {
    plan_for(contract_handle, entry_id).is_some_and(|plan| plan.allows_caller(caller_handle))
}

fn caller_can_see_row(index: usize, caller_handle: u32) -> bool {
    if caller_handle == kernel_abi::contract_table::CONTRACT_HANDLE_INVALID {
        return false;
    }
    if ENTRY_STATE.with(|state| state.visibility_active) == 0 {
        return false;
    }
    let visibility = ENTRY_STATE.with(|state| state.visibilities[index]);
    match visibility {
        kernel_abi::gate::ENTRY_VISIBILITY_PUBLIC => true,
        kernel_abi::gate::ENTRY_VISIBILITY_ROOT_ONLY => false,
        kernel_abi::gate::ENTRY_VISIBILITY_CALLER_SET => {
            let (first, count, total) = ENTRY_STATE.with(|state| {
                (
                    state.caller_first[index],
                    state.caller_count[index],
                    state.caller_handle_count,
                )
            });
            let Some(end) = first.checked_add(count) else {
                return false;
            };
            if end > total || end as usize > ENTRY_CALLER_HANDLE_MAX {
                return false;
            }
            let mut cursor = first;
            while cursor < end {
                let base = ENTRY_STATE.with(|state| state.caller_offset);
                let handle = read_metadata_word(base + cursor * 4);
                if handle == caller_handle {
                    return true;
                }
                // Canonical caller sets are strictly increasing.
                if handle > caller_handle {
                    return false;
                }
                cursor += 1;
            }
            false
        }
        _ => false,
    }
}

/// Whether the importer resolved at least one latest-ABI entry binding.
///
/// The current boot path uses this to retain fail-closed behavior until the
/// typed 44-byte/8-byte dispatcher replaces the incompatible legacy HookTable
/// module ABI.  It must never be used to silently treat a bound entry as
/// unbound.
#[inline]
pub fn has_resolved_entry_security_bindings() -> bool {
    ENTRY_STATE.with(|state| state.security_active != 0 && state.security_binding_count != 0)
}

/// Fixed base advertised as `metadata_base` by the future typed dispatcher.
#[inline]
pub fn entry_security_metadata_base() -> u32 {
    ENTRY_SECURITY_CONFIG_ARENA.address() as u32
}

/// Validate one dispatcher-visible reference against the exact transaction
/// metadata extent, not merely the physical arena capacity.
#[inline]
pub fn entry_security_metadata_ref_is_valid(reference: u32, length: u32) -> bool {
    if (reference == 0) != (length == 0) {
        return false;
    }
    if reference == 0 {
        return true;
    }
    let Some(end) = reference.checked_add(length) else {
        return false;
    };
    let active_length = ENTRY_STATE.with(|state| state.security_config_length);
    reference & 3 == 0 && end <= active_length && end <= ENTRY_SECURITY_CONFIG_ARENA_CAPACITY as u32
}

/// Metadata-arena reference and exact byte length for one canonical Entry ABI.
/// The returned reference is relative to [`entry_security_metadata_base`].
#[inline]
#[cfg(test)]
pub fn entry_abi_metadata_ref_for(contract_handle: u32, entry_id: u32) -> Option<(u32, u32)> {
    let index = visibility_row_for(contract_handle, entry_id)?;
    let row = ENTRY_INDEX.with(|entries| entries[index]);
    entry_security_metadata_ref_is_valid(row.abi_offset, row.abi_length).then_some((row.abi_offset, row.abi_length))
}

/// Frozen entry visibility projected with the same metadata-row identity.
#[inline]
#[cfg(test)]
pub fn entry_visibility_for(contract_handle: u32, entry_id: u32) -> Option<u32> {
    if ENTRY_STATE.with(|state| state.visibility_active) == 0 {
        return None;
    }
    let index = visibility_row_for(contract_handle, entry_id)?;
    Some(ENTRY_STATE.with(|state| state.visibilities[index]))
}

/// An event-local range into the admitted, immutable binding directory.
/// No EntryState borrow is held across rule execution. Do not retain the range
/// across transaction staging/rebinding; normal dispatch is synchronous.
pub(crate) struct EntrySecurityBindings(core::ops::Range<u32>);

impl Iterator for EntrySecurityBindings {
    type Item = ResolvedEntrySecurityBinding;
    fn next(&mut self) -> Option<Self::Item> {
        self.0
            .next()
            .map(|index| ENTRY_STATE.with(|state| state.security_bindings[index as usize]))
    }
}

pub(crate) fn resolved_entry_security_bindings(contract_handle: u32, entry_id: u32) -> EntrySecurityBindings {
    let empty = || EntrySecurityBindings(0..0);
    if !has_resolved_entry_security_bindings() {
        return empty();
    }
    let Some(row) = visibility_row_for(contract_handle, entry_id) else {
        return empty();
    };
    ENTRY_STATE.with(|state| {
        let first = state.binding_first[row];
        let Some(end) = first.checked_add(state.binding_count[row]) else {
            return empty();
        };
        assert!(
            end <= state.security_binding_count && end as usize <= ENTRY_SECURITY_BINDING_MAX,
            "admitted entry binding range invalid"
        );
        EntrySecurityBindings(first..end)
    })
}

#[cfg(test)]
pub fn resolved_entry_security_binding(
    contract_handle: u32,
    entry_id: u32,
    local_index: u32,
) -> Option<ResolvedEntrySecurityBinding> {
    resolved_entry_security_bindings(contract_handle, entry_id).nth(local_index as usize)
}

/// Resolve one binding-local Policy configuration from the Kernel-private
/// metadata arena. The returned pointer is never a transaction-input address.
pub fn resolved_policy_config(contract_handle: u32, entry_id: u32, slot_index: u32) -> Option<(u32, u32)> {
    if slot_index as usize >= kernel_abi::entry_abi::ENTRY_ABI_MAX_OBJECT_SLOTS {
        return None;
    }
    let row = visibility_row_for(contract_handle, entry_id)?;
    // Preserve the historical no-config result for an unused slot without
    // clearing all 128 private cache cells on every small entry import.
    if slot_index >= ENTRY_INDEX.with(|entries| entries[row].object_slot_count) {
        return Some((0, 0));
    }
    let resolved = read_resolved_policy_config(row, slot_index as usize)?;
    resolved_plan_policy_config(kernel_abi::entry_abi::PolicyConfigRefV1 {
        config_offset: resolved.config_ref,
        config_length: resolved.config_length,
    })
}

/// A slot copied from the admitted private plan already contains the resolved
/// reference. CALL and RETURN use this without resolving the entry again.
pub(crate) fn resolved_plan_policy_config(resolved: kernel_abi::entry_abi::PolicyConfigRefV1) -> Option<(u32, u32)> {
    if !entry_security_metadata_ref_is_valid(resolved.config_offset, resolved.config_length) {
        return None;
    }
    let pointer = if resolved.config_offset == 0 {
        0
    } else {
        entry_security_metadata_base().checked_add(resolved.config_offset)?
    };
    Some((pointer, resolved.config_length))
}

/// Invalidate the active Entry projection before a new transaction candidate
/// is constructed. Profile config imported earlier in boot remains available;
/// no Entry reader accepts staged rows while the active flags/count are zero.
#[inline(never)]
pub fn begin_root_entry_staging() {
    let written = ENTRY_STATE.with_mut(|state| {
        // Revoke publication before clearing either rows or arena bytes.
        state.visibility_active = 0;
        state.metadata_count = 0;
        state.caller_handle_count = 0;
        state.security_active = 0;
        state.security_binding_count = 0;
        state.staged_metadata_count = 0;
        state.staged_caller_handle_count = 0;
        state.staged_security_binding_count = 0;
        state.staged_security_config_length = state.profile_config_length;
        state.metadata_staged = 0;
        state.security_config_length = state.profile_config_length;
        state.written_entry_rows
    });
    if written != 0 {
        ENTRY_INDEX.with_mut(|entries| {
            for row in &mut entries[..written] {
                row.valid = false;
            }
        });
        ENTRY_STATE.with_mut(|state| {
            state.external_offsets[..written].fill(0);
            state.visibilities[..written].fill(0);
            state.caller_first[..written].fill(0);
            state.caller_count[..written].fill(0);
            state.binding_first[..written].fill(0);
            state.binding_count[..written].fill(0);
            // Reset only after both index and metadata rows have been erased.
            state.written_entry_rows = 0;
        });
    }
    let previous_end = ENTRY_WRITTEN_END.get();
    let first = entry_metadata_first();
    if previous_end > first {
        zero_security_config(first, previous_end);
        ENTRY_WRITTEN_END.set(first);
    }
}

/// Stage the transaction-scoped R4.1 authority bundle in the fixed private
/// index. The bundle must cover only members in the not-yet-published CTT0
/// candidate; malformed or inconsistent input is rejected before root Frame
/// or any active directory is published.
///
/// The ABI parser has already checked its byte layout and derived access plans.
/// This boundary rechecks the Guest-relevant identity relation and copies only
/// actual ABI/plan/config bytes, avoiding a borrowed transaction buffer on the
/// CALL/RETURN path.
#[inline(never)]
pub fn import_from_tx_input(input: kernel_abi::wire::ledger::TxExecutionInputV1<'_>) -> Result<bool, ()> {
    begin_root_entry_staging();
    let bundle = validate_import_bundle(input)?;
    let count = bundle.header().entry_record_count;
    let caller_count = bundle.header().caller_handle_count;
    let binding_count = bundle.header().binding_count;

    let root = input.root_call();
    let mut root_found = false;
    let mut previous: Option<(u32, u32)> = None;
    // Offset zero is the canonical no-config sentinel used by
    // `SecurityHookInputHeaderV1`, so real bytes start at four.
    let mut config_cursor = entry_metadata_first();
    let caller_offset = config_cursor;
    config_cursor = config_cursor
        .checked_add(caller_count.checked_mul(4).ok_or(())?)
        .ok_or(())?;
    if config_cursor as usize > ENTRY_SECURITY_CONFIG_ARENA_CAPACITY {
        return Err(());
    }
    ENTRY_STATE.with_mut(|state| state.caller_offset = caller_offset);
    for index in 0..caller_count {
        write_security_config(
            caller_offset + index * 4,
            &bundle.caller_handle(index).ok_or(())?.to_le_bytes(),
        );
    }
    for index in 0..count {
        let checked = validate_import_entry(
            bundle,
            index,
            previous,
            (root.root_contract_handle, root.entry_id),
            &mut root_found,
            caller_count,
        );
        // Borrow the successful payload in its return slot. Moving the large
        // candidate out of Result would copy the decoded records and access
        // plan again before any staging work uses them.
        let candidate = checked.as_ref().map_err(|_| ())?;
        let record = &candidate.record;
        write_binding_row(index as usize, record.binding_first, record.binding_count);
        // Cache exact ABI/plan first, then relocate policy refs in-place. This
        // uses only actual metadata bytes and no entries × object-slots matrix.
        materialize_import_entry(index, candidate.record, candidate.abi, &mut config_cursor)?;
        materialize_policy_configs(bundle, index, &candidate.abi, &mut config_cursor)?;
        let binding_end = record.binding_first.checked_add(record.binding_count).ok_or(())?;
        for binding_index in record.binding_first..binding_end {
            let binding = bundle.binding(binding_index).ok_or(())?;
            let module_row = admit_import_binding_module(binding.module_id)?;
            if crate::execution_profile::has_security_providers()
                && !crate::security_provider::admit_entry_binding(
                    binding.module_id,
                    binding.hook_mask,
                    binding.config_length,
                )
            {
                return Err(());
            }

            let config_ref = materialize_binding_config(bundle, binding_index, binding, &mut config_cursor)?;
            write_resolved_binding(
                binding_index as usize,
                ResolvedEntrySecurityBinding {
                    module_row,
                    binding_id: binding.binding_id,
                    module_id: binding.module_id,
                    hook_mask: binding.hook_mask,
                    config_ref,
                    config_length: binding.config_length,
                },
            );
        }
        previous = Some(candidate.key);
    }
    if !root_found {
        return Err(());
    }
    publish_import_metadata(bundle, count, caller_count, binding_count, config_cursor)?;
    Ok(true)
}

/// Validate wire/identity projections before any input-dependent staging.
#[inline(never)]
fn validate_import_bundle(
    input: kernel_abi::wire::ledger::TxExecutionInputV1<'_>,
) -> Result<kernel_abi::gate::EntryMetadataBundleV1<'_>, ()> {
    let metadata = input.entry_metadata();
    if metadata.is_empty() {
        // Stable V1 has no reservation-table fallback: the full Entry ABI and its
        // binding-local policy configuration are one transaction input unit.
        return Err(());
    }
    let bundle = kernel_abi::gate::EntryMetadataBundleV1::from_tx_input(input).map_err(|_| ())?;
    let count = bundle.header().entry_record_count;
    let caller_count = bundle.header().caller_handle_count;
    let binding_count = bundle.header().binding_count;
    if count == 0
        || (count as usize) > ENTRY_METADATA_MAX_ENTRIES
        || (caller_count as usize) > ENTRY_CALLER_HANDLE_MAX
        || (binding_count as usize) > ENTRY_SECURITY_BINDING_MAX
    {
        return Err(());
    }
    if !entry_slices_match_imports(input, bundle) {
        return Err(());
    }
    for binding_index in 0..input.header().call_binding_count {
        let binding = input.call_binding(binding_index).ok_or(())?;
        if !bundle_has_entry(bundle, binding.target_contract_handle, binding.entry_id) {
            return Err(());
        }
    }

    Ok(bundle)
}

/// Values decoded and checked at the Entry boundary, before staging any row.
struct ImportEntryCandidate<'a> {
    record: kernel_abi::gate::EntryMetadataRecordV1,
    abi: kernel_abi::entry_abi::EntryAbiWireView<'a>,
    key: (u32, u32),
}

/// Keep the original decode/check order, including the point that observes the
/// root. This reads only the candidate directories; it publishes no Entry rows
/// and does not resolve or admit a security module.
#[inline(never)]
fn validate_import_entry<'a>(
    bundle: kernel_abi::gate::EntryMetadataBundleV1<'a>,
    index: u32,
    previous: Option<(u32, u32)>,
    root: (u32, u32),
    root_found: &mut bool,
    caller_count: u32,
) -> Result<ImportEntryCandidate<'a>, ()> {
    let entry = bundle.entry_view(index).ok_or(())?;
    let record = entry.record();
    let abi = entry.abi_wire().ok_or(())?;
    if previous.is_some_and(|prior| prior >= (abi.contract_handle, abi.entry_id))
        || !crate::contract_table::staged_has_contract_handle(abi.contract_handle)
    {
        return Err(());
    }
    if abi.contract_handle == root.0 && abi.entry_id == root.1 {
        *root_found = true;
    }
    // `entry_record` is intentionally read: a valid bundle must retain a
    // stable entry-id projection alongside its embedded ABI fact.
    if record.entry_id != abi.entry_id {
        return Err(());
    }
    let caller_end = record.caller_first.checked_add(record.caller_count).ok_or(())?;
    if caller_end > caller_count {
        return Err(());
    }
    for caller_index in record.caller_first..caller_end {
        let caller_handle = bundle.caller_handle(caller_index).ok_or(())?;
        if !crate::contract_table::staged_has_contract_handle(caller_handle) {
            return Err(());
        }
    }
    Ok(ImportEntryCandidate {
        record: *record,
        abi,
        key: (abi.contract_handle, abi.entry_id),
    })
}

/// Admission completes before configuration bytes or resolved binding rows
/// are materialized. Preserve the original fail-closed missing-module result.
#[inline(never)]
fn admit_import_binding_module(module_id: u32) -> Result<u32, ()> {
    let module_row = crate::execution_profile::admit_entry_security_module(module_id).ok_or(())?;
    Ok(module_row)
}

/// Relocate/deduplicate policy configuration into the private metadata arena.
#[inline(never)]
fn materialize_policy_configs(
    bundle: kernel_abi::gate::EntryMetadataBundleV1<'_>,
    index: u32,
    configs: &kernel_abi::entry_abi::EntryAbiWireView<'_>,
    config_cursor: &mut u32,
) -> Result<(), ()> {
    for slot_index in 0..configs.object_slot_count {
        let reference = configs.policy_config(slot_index as usize).ok_or(())?;
        let config_ref = if reference.config_length == 0 {
            0
        } else if let Some(shared_ref) = shared_policy_config_ref(bundle, index, slot_index, reference) {
            shared_ref
        } else {
            let config = bundle.policy_config(index, slot_index).ok_or(())?;
            let end = config_cursor.checked_add(reference.config_length).ok_or(())?;
            let aligned_end = end.checked_add(3).ok_or(())? & !3;
            if aligned_end as usize > ENTRY_SECURITY_CONFIG_ARENA_CAPACITY {
                return Err(());
            }
            write_security_config(*config_cursor, config);
            zero_security_config(end, aligned_end);
            let config_ref = *config_cursor;
            *config_cursor = aligned_end;
            config_ref
        };
        write_resolved_policy_config(
            index as usize,
            slot_index as usize,
            ResolvedPolicyConfig {
                config_ref,
                config_length: reference.config_length,
            },
        );
    }
    Ok(())
}

/// Module admission stays at the call site; this boundary only relocates bytes.
#[inline(never)]
fn materialize_binding_config(
    bundle: kernel_abi::gate::EntryMetadataBundleV1<'_>,
    binding_index: u32,
    binding: kernel_abi::gate::EntrySecurityBindingImportV1,
    config_cursor: &mut u32,
) -> Result<u32, ()> {
    let config_ref = if binding.config_length == 0 {
        0
    } else if let Some(shared_ref) = shared_config_ref(bundle, binding_index, binding) {
        shared_ref
    } else {
        let config = bundle.binding_config(binding_index).ok_or(())?;
        let end = config_cursor.checked_add(binding.config_length).ok_or(())?;
        let aligned_end = end.checked_add(3).ok_or(())? & !3;
        if aligned_end as usize > ENTRY_SECURITY_CONFIG_ARENA_CAPACITY {
            return Err(());
        }
        write_security_config(*config_cursor, config);
        zero_security_config(end, aligned_end);
        let config_ref = *config_cursor;
        *config_cursor = aligned_end;
        config_ref
    };
    Ok(config_ref)
}

/// Reuse this row's decoded values after all of its checks. These writes
/// remain private staging: active counts are zero and metadata_staged is set
/// only after every row, the root check and tail clearing succeed. A later
/// rejection therefore cannot publish a partial Entry directory.
#[inline(never)]
fn materialize_import_entry(
    index: u32,
    record: kernel_abi::gate::EntryMetadataRecordV1,
    abi: kernel_abi::entry_abi::EntryAbiWireView<'_>,
    cursor: &mut u32,
) -> Result<(), ()> {
    write_metadata_abi(index as usize, abi, cursor)?;
    write_external_entry_offset(index as usize, record.external_entry_offset);
    write_visibility_row(
        index as usize,
        record.visibility,
        record.caller_first,
        record.caller_count,
    );
    Ok(())
}

/// Complete the staged projection after all rows and the root are validated.
/// Entry records have already been materialized from their decoded candidates.
#[inline(never)]
fn publish_import_metadata(
    bundle: kernel_abi::gate::EntryMetadataBundleV1<'_>,
    count: u32,
    caller_count: u32,
    binding_count: u32,
    config_cursor: u32,
) -> Result<(), ()> {
    // Unwritten cache rows are already zero from initialization / restaging;
    // clearing the maximum-capacity tail here would charge small imports for
    // unused rows. Active counts remain zero until final publication.
    let _ = bundle;
    ENTRY_STATE.with_mut(|state| {
        // Inactive entries are hidden by metadata_count; unused policy slots
        // resolve to no-config through the validated object count.

        state.staged_caller_handle_count = caller_count;
        state.staged_metadata_count = count;
        state.staged_security_binding_count = binding_count;
        state.staged_security_config_length = config_cursor;
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        state.metadata_staged = 1;
    });
    Ok(())
}

fn entry_slices_match_imports(
    input: kernel_abi::wire::ledger::TxExecutionInputV1<'_>,
    bundle: kernel_abi::gate::EntryMetadataBundleV1<'_>,
) -> bool {
    let contracts = input.header().contract_import_count;
    if contracts == 0 {
        return false;
    }
    let mut contract_handle = 0u32;
    while contract_handle < contracts {
        let Some(import) = input.contract_import(contract_handle) else {
            return false;
        };
        let end = if contract_handle + 1 < contracts {
            let Some(next) = input.contract_import(contract_handle + 1) else {
                return false;
            };
            next.entry_first
        } else {
            bundle.header().entry_record_count
        };
        if import.entry_first > end || end > bundle.header().entry_record_count {
            return false;
        }
        let mut previous_entry_id = None;
        let mut index = import.entry_first;
        while index < end {
            let Some(entry) = bundle.entry_view(index) else {
                return false;
            };
            let record = entry.record();
            let Some((abi_contract_handle, abi_entry_id)) = entry.abi_identity() else {
                return false;
            };
            if abi_contract_handle != contract_handle
                || abi_entry_id != record.entry_id
                || previous_entry_id.is_some_and(|previous| record.entry_id <= previous)
            {
                return false;
            }
            previous_entry_id = Some(record.entry_id);
            index += 1;
        }
        contract_handle += 1;
    }
    true
}

fn bundle_has_entry(bundle: kernel_abi::gate::EntryMetadataBundleV1<'_>, contract_handle: u32, entry_id: u32) -> bool {
    let mut index = 0u32;
    while index < bundle.header().entry_record_count {
        if bundle
            .entry_view(index)
            .and_then(|entry| entry.abi_identity())
            .is_some_and(|identity| identity == (contract_handle, entry_id))
        {
            return true;
        }
        index += 1;
    }
    false
}

pub fn staged_root_entries_ready() -> bool {
    ENTRY_STATE.with(|state| state.metadata_staged == 1)
}

/// Publish a complete staged Entry candidate. All counts become visible only
/// after the caller has also committed CTT0 and CallBindings in the same
/// single-hart boot critical section.
pub fn publish_staged_root_entries() -> bool {
    ENTRY_STATE.with_mut(|state| {
        if state.metadata_staged != 1 {
            return false;
        }
        let count = state.staged_metadata_count;
        let caller_count = state.staged_caller_handle_count;
        let binding_count = state.staged_security_binding_count;
        let config_length = state.staged_security_config_length;
        if count == 0
            || count as usize > ENTRY_METADATA_MAX_ENTRIES
            || caller_count as usize > ENTRY_CALLER_HANDLE_MAX
            || binding_count as usize > ENTRY_SECURITY_BINDING_MAX
            || config_length as usize > ENTRY_SECURITY_CONFIG_ARENA_CAPACITY
        {
            return false;
        }
        state.caller_handle_count = caller_count;
        state.metadata_count = count;
        state.security_binding_count = binding_count;
        state.security_config_length = config_length;
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        state.visibility_active = 1;
        state.security_active = u32::from(binding_count != 0);
        state.metadata_staged = 0;
        true
    })
}

fn shared_config_ref(
    bundle: kernel_abi::gate::EntryMetadataBundleV1<'_>,
    binding_index: u32,
    binding: kernel_abi::gate::EntrySecurityBindingImportV1,
) -> Option<u32> {
    let mut previous = 0u32;
    while previous < binding_index {
        let prior = bundle.binding(previous)?;
        if prior.config_length != 0
            && prior.config_offset == binding.config_offset
            && prior.config_length == binding.config_length
        {
            let resolved = ENTRY_STATE.with(|state| state.security_bindings[previous as usize]);
            return (resolved.config_ref != 0).then_some(resolved.config_ref);
        }
        previous = previous.saturating_add(1);
    }
    None
}

fn shared_policy_config_ref(
    bundle: kernel_abi::gate::EntryMetadataBundleV1<'_>,
    entry_index: u32,
    slot_index: u32,
    reference: kernel_abi::entry_abi::PolicyConfigRefV1,
) -> Option<u32> {
    let mut prior_entry = 0u32;
    while prior_entry <= entry_index {
        let prior_abi = bundle.entry_view(prior_entry)?.abi_wire()?;
        let limit = if prior_entry == entry_index {
            slot_index
        } else {
            prior_abi.object_slot_count
        };
        let mut prior_slot = 0u32;
        while prior_slot < limit {
            let prior = prior_abi.policy_config(prior_slot as usize)?;
            if prior.config_length != 0
                && prior.config_offset == reference.config_offset
                && prior.config_length == reference.config_length
            {
                let resolved = read_resolved_policy_config(prior_entry as usize, prior_slot as usize)?;
                return (resolved.config_ref != 0).then_some(resolved.config_ref);
            }
            prior_slot += 1;
        }
        prior_entry += 1;
    }
    None
}

#[inline(never)]
fn write_resolved_binding(index: usize, binding: ResolvedEntrySecurityBinding) {
    ENTRY_STATE.with_mut(|state| state.security_bindings[index] = binding);
}

#[inline(never)]
fn write_binding_row(index: usize, first: u32, count: u32) {
    ENTRY_STATE.with_mut(|state| {
        // This is the production importer's first write to a candidate row.
        // ABI/config validation may still fail, so record it before either
        // field changes rather than waiting for successful publication.
        assert!(index < ENTRY_METADATA_MAX_ENTRIES);
        state.written_entry_rows = state.written_entry_rows.max(index + 1);
        state.binding_first[index] = first;
        state.binding_count[index] = count;
    });
}

fn mark_entry_row_written(index: usize) {
    assert!(index < ENTRY_METADATA_MAX_ENTRIES);
    ENTRY_STATE.with_mut(|state| {
        state.written_entry_rows = state.written_entry_rows.max(index + 1);
    });
}

fn read_metadata_word(offset: u32) -> u32 {
    ENTRY_SECURITY_CONFIG_ARENA.with(|arena| {
        u32::from_le_bytes(
            arena.0[offset as usize..offset as usize + 4]
                .try_into()
                .expect("admitted word"),
        )
    })
}

fn read_resolved_policy_config(entry_index: usize, slot_index: usize) -> Option<ResolvedPolicyConfig> {
    let row = ENTRY_INDEX.with(|entries| entries[entry_index]);
    if !row.valid || slot_index >= row.object_slot_count as usize {
        return None;
    }
    let offset = row.plan_offset
        + if read_metadata_word(row.plan_offset + 8) == kernel_abi::entry_abi::ENTRY_PLAN_STRING_TAG {
            kernel_abi::entry_abi::COMPACT_STRING_PLAN_HEADER_BYTES as u32
        } else {
            kernel_abi::entry_abi::COMPACT_PLAN_HEADER_BYTES as u32
        }
        + slot_index as u32 * kernel_abi::entry_abi::COMPACT_PLAN_SLOT_BYTES as u32
        + 28;
    Some(ResolvedPolicyConfig {
        config_ref: read_metadata_word(offset),
        config_length: read_metadata_word(offset + 4),
    })
}

fn write_resolved_policy_config(entry_index: usize, slot_index: usize, config: ResolvedPolicyConfig) {
    let row = ENTRY_INDEX.with(|entries| entries[entry_index]);
    assert!(row.valid && slot_index < row.object_slot_count as usize);
    ENTRY_SECURITY_CONFIG_ARENA.with_mut(|arena| {
        let abi_types = u32::from_le_bytes(
            arena.0[row.abi_offset as usize + 12..row.abi_offset as usize + 16]
                .try_into()
                .unwrap(),
        ) + u32::from_le_bytes(
            arena.0[row.abi_offset as usize + 16..row.abi_offset as usize + 20]
                .try_into()
                .unwrap(),
        );
        let abi_ref = row.abi_offset as usize
            + kernel_abi::entry_abi::COMPACT_ABI_HEADER_BYTES
            + abi_types as usize * 4
            + slot_index * 24
            + 16;
        let plan_ref = row.plan_offset as usize
            + if u32::from_le_bytes(
                arena.0[row.plan_offset as usize + 8..row.plan_offset as usize + 12]
                    .try_into()
                    .unwrap(),
            ) == kernel_abi::entry_abi::ENTRY_PLAN_STRING_TAG
            {
                kernel_abi::entry_abi::COMPACT_STRING_PLAN_HEADER_BYTES
            } else {
                kernel_abi::entry_abi::COMPACT_PLAN_HEADER_BYTES
            }
            + slot_index * kernel_abi::entry_abi::COMPACT_PLAN_SLOT_BYTES
            + 28;
        for at in [abi_ref, plan_ref] {
            arena.0[at..at + 4].copy_from_slice(&config.config_ref.to_le_bytes());
            arena.0[at + 4..at + 8].copy_from_slice(&config.config_length.to_le_bytes());
        }
    });
}

fn write_security_config(offset: u32, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let end = offset.checked_add(bytes.len() as u32).expect("metadata extent");
    assert!(end <= ENTRY_SECURITY_CONFIG_ARENA_CAPACITY as u32);
    ENTRY_WRITTEN_END.with_mut(|old| *old = (*old).max(end));
    ENTRY_SECURITY_CONFIG_ARENA.with_mut(|arena| arena.0[offset as usize..end as usize].copy_from_slice(bytes));
}

fn write_metadata_abi(
    index: usize,
    abi: kernel_abi::entry_abi::EntryAbiWireView<'_>,
    cursor: &mut u32,
) -> Result<(), ()> {
    let offset = *cursor;
    let abi_length = u32::try_from(abi.compact_abi_len()).map_err(|_| ())?;
    let plan_length = u32::try_from(abi.compact_plan_len()).map_err(|_| ())?;
    let plan_offset = offset.checked_add(abi_length).ok_or(())?;
    let end = plan_offset.checked_add(plan_length).ok_or(())?;
    if end as usize > ENTRY_SECURITY_CONFIG_ARENA_CAPACITY {
        return Err(());
    }
    // Also cover direct candidate construction (including native fixtures),
    // independently of the production importer's earlier binding-row write.
    mark_entry_row_written(index);
    // Mark the entire destination before any write: an abandoned import must
    // clean its partial bytes as well. No public count is installed here.
    ENTRY_WRITTEN_END.with_mut(|old| *old = (*old).max(end));
    ENTRY_SECURITY_CONFIG_ARENA.with_mut(|arena| {
        abi.write_compact_abi(|start, bytes| {
            let start = offset as usize + start;
            arena.0[start..start + bytes.len()].copy_from_slice(bytes);
        });
        abi.write_compact_plan(|start, bytes| {
            let start = plan_offset as usize + start;
            arena.0[start..start + bytes.len()].copy_from_slice(bytes);
        });
    });
    ENTRY_INDEX.with_mut(|entries| {
        entries[index] = EntryIndex {
            contract_handle: abi.contract_handle,
            entry_id: abi.entry_id,
            abi_offset: offset,
            abi_length,
            plan_offset,
            plan_length,
            param_type_count: abi.param_type_count,
            object_slot_count: abi.object_slot_count,
            param_exact_len: abi.param_exact_len,
            param_max_len: abi.param_max_len,
            input_value_rules: abi.param_rule_count != 0,
            return_value_rules: abi.return_rule_count != 0,
            valid: true,
        }
    });
    *cursor = end;
    Ok(())
}

fn zero_security_config(start: u32, end: u32) {
    assert!(start <= end && end as usize <= ENTRY_SECURITY_CONFIG_ARENA_CAPACITY);
    ENTRY_SECURITY_CONFIG_ARENA.with_mut(|arena| arena.0[start as usize..end as usize].fill(0));
}

fn write_external_entry_offset(index: usize, offset: u32) {
    ENTRY_STATE.with_mut(|state| state.external_offsets[index] = offset);
}

fn write_visibility_row(index: usize, visibility: u32, caller_first: u32, caller_count: u32) {
    ENTRY_STATE.with_mut(|state| {
        state.visibilities[index] = visibility;
        state.caller_first[index] = caller_first;
        state.caller_count[index] = caller_count;
    });
}

/// Freeze the admitted extent in private storage and validate that same image.
#[inline(never)]
pub fn check_call(
    plan: &RuntimeEntryPlan,
    args_len: u32,
    ret_cap: u32,
    args_ptr: u32,
    pinned: &mut [u8],
) -> Result<(), EntryAbiError> {
    use kernel_abi::entry_abi::{OBJECT_DIR_INPUT, validate_call_input, validate_call_lengths};

    plan.with_plan(|plan| {
        // Preserve the missing REQUEST/dynamic-input error before length checks.
        if (args_len == 0 || args_ptr == 0)
            && (plan.dynamic_kind() != 0
                || plan
                    .object_slot(0)
                    .is_some_and(|slot| slot.direction == OBJECT_DIR_INPUT))
        {
            return Err(EntryAbiError::ObjectSlotShape);
        }
        validate_call_lengths(plan, args_len, ret_cap)?;
        let bytes = pinned
            .get_mut(..args_len as usize)
            .ok_or(EntryAbiError::CallDataTooLarge)?;
        if !bytes.is_empty() {
            if args_ptr == 0 {
                return Err(EntryAbiError::ParamLayout);
            }
            guest::copy_in(args_ptr, bytes).map_err(|_| EntryAbiError::ObjectSlotShape)?;
        }
        validate_call_input(plan, bytes)
    })
}

/// RETURN-time check using the live frame identity on `slot`.
#[inline(never)]
pub fn check_return_on_slot(slot: u32, result_len: u32) -> Result<RuntimeEntryPlan, EntryAbiError> {
    let Some((handle, entry_id)) = crate::frame_table::identity_on_slot(slot) else {
        return Err(EntryAbiError::MissingAbi);
    };
    let Some(plan) = plan_for(handle, entry_id) else {
        return Err(EntryAbiError::MissingAbi);
    };
    plan.with_plan(|wire| validate_return(wire, result_len))?;
    Ok(plan)
}

#[cfg(test)]
mod tests {
    fn return_status(slot: u32, len: u32) -> Result<(), super::EntryAbiError> {
        super::check_return_on_slot(slot, len).map(|_| ())
    }
    #[test]
    fn compact_arena_preserves_full_legacy_entry_and_config_capacity() {
        use kernel_abi::entry_abi::{ABI_TY_U32, OBJECT_POLICY_READ_ONLY, OBJECT_SOURCE_SENDER_PROVIDED};

        use super::*;
        begin_root_entry_staging();
        let legacy_config_capacity = 128 * 1024 - (512 + EntryAbiRecordV1::BYTE_LEN * 16);
        let mut cursor = ENTRY_ABI_METADATA_FIRST + legacy_config_capacity;
        let mut record = EntryAbiRecordV1::default();
        record.param_type_count = 128;
        record.return_type_count = 128;
        for types in [&mut record.param_types, &mut record.return_types] {
            for (i, kind) in types.iter_mut().enumerate() {
                *kind = if i % 2 == 0 { ABI_TY_U32 } else { ABI_TY_OBJECT };
            }
        }
        record.object_policy_ids.fill(OBJECT_POLICY_READ_ONLY);
        record.object_sources.fill(OBJECT_SOURCE_SENDER_PROVIDED);
        for index in 0..16 {
            record.entry_id = index as u32;
            let bytes = record.to_le_bytes();
            let view = kernel_abi::entry_abi::EntryAbiWireView::parse(&bytes).unwrap();
            write_metadata_abi(index, view, &mut cursor).unwrap();
        }
        assert!(cursor > 128 * 1024);
        assert!(cursor <= ENTRY_SECURITY_CONFIG_ARENA_CAPACITY as u32);
        begin_root_entry_staging();
    }

    #[test]
    fn compact_arena_uses_actual_extents_and_erases_abandoned_staging() {
        use super::*;
        begin_root_entry_staging();
        let record = EntryAbiRecordV1::demo_u32_in_u32_out(4, 0);
        write_eab_record(0, record);
        assert_eq!(ENTRY_STATE.with(|state| state.written_entry_rows), 1);
        assert_eq!(ENTRY_WRITTEN_END.get(), ENTRY_ABI_METADATA_FIRST + 32 + 32);
        let previous_end = ENTRY_WRITTEN_END.get();
        assert!(!staged_root_entries_ready());
        assert!(plan_for(4, 0).is_none());
        begin_root_entry_staging();
        ENTRY_SECURITY_CONFIG_ARENA.with(|arena| {
            assert!(
                arena.0[ENTRY_ABI_METADATA_FIRST as usize..previous_end as usize]
                    .iter()
                    .all(|v| *v == 0)
            );
        });
        assert_eq!(ENTRY_WRITTEN_END.get(), ENTRY_ABI_METADATA_FIRST);
        assert_eq!(ENTRY_STATE.with(|state| state.written_entry_rows), 0);
        // Capacity failure cannot advance the cursor or expose a partial row.
        let bytes = record.to_le_bytes();
        let view = kernel_abi::entry_abi::EntryAbiWireView::parse(&bytes).unwrap();
        let mut cursor = ENTRY_SECURITY_CONFIG_ARENA_CAPACITY as u32 - 4;
        assert!(write_metadata_abi(0, view, &mut cursor).is_err());
        assert_eq!(cursor, ENTRY_SECURITY_CONFIG_ARENA_CAPACITY as u32 - 4);
        assert!(plan_for(4, 0).is_none());
        begin_root_entry_staging();

        // Production writes the binding fields before the ABI arena capacity
        // check. Even this otherwise empty, failed candidate must be erased.
        let last = ENTRY_METADATA_MAX_ENTRIES - 1;
        write_binding_row(last, 7, 2);
        assert_eq!(
            ENTRY_STATE.with(|state| state.written_entry_rows),
            ENTRY_METADATA_MAX_ENTRIES,
        );
        assert!(write_metadata_abi(last, view, &mut cursor).is_err());
        assert!(!ENTRY_INDEX.with(|rows| rows[last].valid));
        assert!(!publish_staged_root_entries());
        assert!(plan_for(4, 0).is_none());
        begin_root_entry_staging();
        ENTRY_STATE.with(|state| {
            assert_eq!(state.written_entry_rows, 0);
            assert_eq!(state.binding_first[last], 0);
            assert_eq!(state.binding_count[last], 0);
        });

        // A later row may fail after earlier ABI/plan/config bytes have been
        // copied. Keep both dirty extents until restaging cleans them all.
        write_eab_record(0, record);
        let config_start = ENTRY_WRITTEN_END.get();
        write_security_config(config_start, &[0xa5; 12]);
        let dirty_end = ENTRY_WRITTEN_END.get();
        write_binding_row(1, 3, 1);
        assert!(write_metadata_abi(1, view, &mut cursor).is_err());
        assert_eq!(ENTRY_STATE.with(|state| state.written_entry_rows), 2);
        assert!(!staged_root_entries_ready());
        assert!(!publish_staged_root_entries());
        assert!(plan_for(4, 0).is_none());
        begin_root_entry_staging();
        ENTRY_SECURITY_CONFIG_ARENA.with(|arena| {
            assert!(
                arena.0[ENTRY_ABI_METADATA_FIRST as usize..dirty_end as usize]
                    .iter()
                    .all(|v| *v == 0)
            );
        });
        ENTRY_STATE.with(|state| {
            assert_eq!(state.written_entry_rows, 0);
            assert_eq!(state.binding_first[1], 0);
            assert_eq!(state.binding_count[1], 0);
        });
        assert!(!ENTRY_INDEX.with(|rows| rows[0].valid));
        assert_eq!(ENTRY_WRITTEN_END.get(), ENTRY_ABI_METADATA_FIRST);
        // Recovery writes only the new small candidate; the old arena tail
        // remains erased and no public reader can see it before publication.
        write_eab_record(0, record);
        assert_eq!(ENTRY_STATE.with(|state| state.written_entry_rows), 1);
        assert_eq!(ENTRY_WRITTEN_END.get(), config_start);
        assert!(plan_for(4, 0).is_none());
        begin_root_entry_staging();
        begin_root_entry_staging();
        assert_eq!(ENTRY_STATE.with(|state| state.written_entry_rows), 0);
    }

    #[test]
    fn compact_private_abi_and_plan_share_relocated_policy_config() {
        use super::*;
        begin_root_entry_staging();
        let mut record = EntryAbiRecordV1::object_in_u32_out(4, 0, kernel_abi::entry_abi::OBJECT_POLICY_READ_ONLY);
        record.object_policy_config_refs[0] = kernel_abi::entry_abi::PolicyConfigRefV1 {
            config_offset: 100000,
            config_length: 4,
        };
        write_security_config(ENTRY_ABI_METADATA_FIRST, &[1, 2, 3, 4]);
        let bytes = record.to_le_bytes();
        let view = kernel_abi::entry_abi::EntryAbiWireView::parse(&bytes).unwrap();
        let mut cursor = ENTRY_ABI_METADATA_FIRST + 4;
        write_metadata_abi(0, view, &mut cursor).unwrap();
        write_resolved_policy_config(
            0,
            0,
            ResolvedPolicyConfig {
                config_ref: ENTRY_ABI_METADATA_FIRST,
                config_length: 4,
            },
        );
        let row = ENTRY_INDEX.with(|rows| rows[0]);
        ENTRY_SECURITY_CONFIG_ARENA.with(|arena| {
            let abi = kernel_abi::entry_abi::EntryAbiWireView::parse(
                &arena.0[row.abi_offset as usize..(row.abi_offset + row.abi_length) as usize],
            )
            .unwrap();
            let plan = &arena.0[row.plan_offset as usize..(row.plan_offset + row.plan_length) as usize];
            assert!(abi.plan_matches(plan));
            assert_eq!(abi.policy_config(0).unwrap().config_offset, ENTRY_ABI_METADATA_FIRST);
        });
        write_resolved_policy_config(0, 0, EMPTY_POLICY_CONFIG);
        begin_root_entry_staging();
    }

    #[test]
    fn full_metadata_byte_budget_materializes_actual_rows_and_rejects_overflow_before_publication() {
        use kernel_abi::gate::{
            ENTRY_VISIBILITY_PUBLIC, EntryMetadataBundleHeaderV1, EntryMetadataBundleV1, EntryMetadataRecordV1,
        };

        use super::*;
        fn bundle(total: usize) -> std::vec::Vec<u8> {
            let mut record = EntryAbiRecordV1::object_in_u32_out(0, 0, kernel_abi::entry_abi::OBJECT_POLICY_READ_ONLY);
            let initial = record.to_le_bytes();
            let view = kernel_abi::entry_abi::EntryAbiWireView::parse(&initial).unwrap();
            let start = EntryMetadataBundleHeaderV1::BYTE_LEN + EntryMetadataRecordV1::BYTE_LEN;
            let config_offset = start + view.compact_abi_len() + view.compact_plan_len();
            record.object_policy_config_refs[0] = kernel_abi::entry_abi::PolicyConfigRefV1 {
                config_offset: config_offset as u32,
                config_length: (total - config_offset) as u32,
            };
            let encoded = record.to_le_bytes();
            let view = kernel_abi::entry_abi::EntryAbiWireView::parse(&encoded).unwrap();
            let mut bytes = std::vec![0x5a; total];
            let header = EntryMetadataBundleHeaderV1 {
                header_size: 32,
                total_size: total as u32,
                entry_records_offset: 32,
                entry_record_count: 1,
                ..Default::default()
            };
            let row = EntryMetadataRecordV1 {
                entry_id: 0,
                visibility: ENTRY_VISIBILITY_PUBLIC,
                entry_abi_offset: start as u32,
                entry_abi_length: view.compact_abi_len() as u32,
                access_plan_offset: (start + view.compact_abi_len()) as u32,
                access_plan_length: view.compact_plan_len() as u32,
                ..Default::default()
            };
            bytes[..32].copy_from_slice(&header.to_le_bytes());
            bytes[32..start].copy_from_slice(&row.to_le_bytes());
            view.write_compact_abi(|at, value| bytes[start + at..start + at + value.len()].copy_from_slice(value));
            view.write_compact_plan(|at, value| {
                let start = start + view.compact_abi_len() + at;
                bytes[start..start + value.len()].copy_from_slice(value);
            });
            bytes
        }
        ENTRY_STATE.with_mut(|state| state.profile_config_length = 0);
        begin_root_entry_staging();
        let bytes = bundle(kernel_abi::selected_suite::resource_budget::ENTRY_METADATA_BYTES as usize);
        let admitted = EntryMetadataBundleV1::parse(&bytes).unwrap();
        let entry = admitted.entry_view(0).unwrap();
        let abi = entry.abi_wire().unwrap();
        let mut cursor = entry_metadata_first();
        materialize_import_entry(0, *entry.record(), abi, &mut cursor).unwrap();
        materialize_policy_configs(admitted, 0, &abi, &mut cursor).unwrap();
        assert_eq!(cursor, bytes.len() as u32 - 80 + 4);
        assert!(cursor <= ENTRY_SECURITY_CONFIG_ARENA_CAPACITY as u32);
        assert!(plan_for(0, 0).is_none());
        publish_import_metadata(admitted, 1, 0, 0, cursor).unwrap();
        assert!(publish_staged_root_entries());
        let resolved = read_resolved_policy_config(0, 0).unwrap();
        assert!(entry_security_metadata_ref_is_valid(
            resolved.config_ref,
            resolved.config_length
        ));
        ENTRY_SECURITY_CONFIG_ARENA.with(|arena| {
            assert!(
                arena.0[resolved.config_ref as usize..cursor as usize]
                    .iter()
                    .all(|byte| *byte == 0x5a)
            )
        });
        assert!(EntryMetadataBundleV1::parse(&bundle(bytes.len() + 1)).is_err());
        begin_root_entry_staging();
        ENTRY_SECURITY_CONFIG_ARENA.with(|arena| assert!(arena.0[4..cursor as usize].iter().all(|byte| *byte == 0)));
        // Individual maxima do not promise that both independent arenas' data
        // fit together: a failed combined import never publishes partial rows.
        ENTRY_STATE.with_mut(|state| state.profile_config_length = PROFILE_SECURITY_CONFIG_BYTES);
        begin_root_entry_staging();
        let mut cursor = entry_metadata_first();
        materialize_import_entry(0, *entry.record(), abi, &mut cursor).unwrap();
        assert!(materialize_policy_configs(admitted, 0, &abi, &mut cursor).is_err());
        assert!(!staged_root_entries_ready());
        assert!(plan_for(0, 0).is_none());
        ENTRY_STATE.with_mut(|state| state.profile_config_length = 0);
        begin_root_entry_staging();
    }

    /// Native lookup fixture: deliberately permits malformed/duplicate rows to
    /// exercise reader semantics independently of the Guest importer/arena.
    struct LookupFixture;

    impl LookupFixture {
        fn new(rows: &[super::EntryAbiRecordV1]) -> Self {
            use super::*;

            assert!(rows.len() <= ENTRY_METADATA_MAX_ENTRIES);
            begin_root_entry_staging();
            ENTRY_RECORDS.with_mut(|records| records.fill(EntryAbiRecordV1::default()));
            for (index, row) in rows.iter().enumerate() {
                write_eab_record(index, *row);
                write_external_entry_offset(index, (index as u32 + 1) * 64);
                write_visibility_row(index, kernel_abi::gate::ENTRY_VISIBILITY_PUBLIC, 0, 0);
            }
            ENTRY_STATE.with_mut(|state| {
                state.staged_metadata_count = rows.len() as u32;
                state.staged_security_config_length = ENTRY_ABI_METADATA_END;
                state.metadata_staged = 1;
            });
            assert!(publish_staged_root_entries());
            Self
        }
    }

    impl Drop for LookupFixture {
        fn drop(&mut self) {
            super::begin_root_entry_staging();
            super::ENTRY_RECORDS.with_mut(|records| records.fill(super::EntryAbiRecordV1::default()));
        }
    }

    struct FrameFixture;

    impl FrameFixture {
        fn new() -> Self {
            crate::frame_table::reset_for_test();
            Self
        }
    }

    impl Drop for FrameFixture {
        fn drop(&mut self) {
            crate::frame_table::reset_for_test();
        }
    }

    /// Preserve the old derive-while-scanning algorithm independently of the
    /// production lookup so both new paths can be checked against it.
    fn copied_plan_lookup(handle: u32, entry_id: u32) -> Option<super::EntryAbiAccessPlanV1> {
        use super::*;

        let count = eab_header_ok()? as usize;
        ENTRY_RECORDS.with(|records| {
            let mut found = None;
            for rec in &records[..count] {
                if rec.contract_handle == handle && rec.entry_id == entry_id {
                    let plan = EntryAbiAccessPlanV1::derive(rec)?;
                    if found.is_some() {
                        return None;
                    }
                    found = Some(plan);
                }
            }
            found
        })
    }

    /// The previous RETURN implementation remains an independent oracle for
    /// both ABI rejection and error precedence in the local-consumption path.
    fn full_plan_return_check(slot: u32, result_len: u32) -> Result<(), super::EntryAbiError> {
        use super::*;

        let (handle, entry_id) = crate::frame_table::identity_on_slot(slot).ok_or(EntryAbiError::MissingAbi)?;
        let plan = copied_plan_lookup(handle, entry_id).ok_or(EntryAbiError::MissingAbi)?;
        validate_return(&plan, result_len)
    }

    #[test]
    fn runtime_input_extent_preserves_high_object_positions() {
        use super::*;
        let mut record = EntryAbiRecordV1::object_in_u32_out(7, 0, kernel_abi::entry_abi::OBJECT_POLICY_READ_ONLY);
        record.param_type_count = kernel_abi::entry_abi::ENTRY_ABI_MAX_TYPES as u32;
        record.param_types.fill(kernel_abi::entry_abi::ABI_TY_U32);
        let last = record.param_type_count - 1;
        record.param_types[last as usize] = ABI_TY_OBJECT;
        {
            let _fixture = LookupFixture::new(&[record]);
            let plan = plan_for(7, 0).unwrap();
            assert_eq!(plan.param_type_count(), 128);
            let mut visited = std::vec::Vec::new();
            plan.for_each_input_object(|path, slot| {
                visited.push((path, slot.offset));
                Ok::<(), ()>(())
            })
            .unwrap();
            assert_eq!(visited, [(127, 127 * 4)]);
            assert_eq!(plan.for_each_input_object(|_, _| Err(17)), Err(17));
            assert!(input_object_slot_for_value_path(7, 0, last).is_some());
            assert!(input_object_slot_for_value_path(7, 0, last + 1).is_none());
        }
        record.param_type_count = 0;
        record.param_types.fill(0);
        record.return_types[0] = ABI_TY_OBJECT;
        let _fixture = LookupFixture::new(&[record]);
        let plan = plan_for(7, 0).unwrap();
        assert_eq!(plan.param_type_count(), 0);
        assert_eq!(plan.object_slot_count, 1);
        assert_eq!(check_call(&plan, 0, 24, 0, &mut []), Ok(()));
        plan.for_each_input_object(|_, _| -> Result<(), ()> { panic!("return is not input") })
            .unwrap();
    }

    #[test]
    fn runtime_return_extent_preserves_interleaved_value_paths_in_both_directions() {
        use super::*;
        let mut record = EntryAbiRecordV1::default();
        record.contract_handle = 7;
        record.param_type_count = 128;
        record.return_type_count = 128;
        for types in [&mut record.param_types, &mut record.return_types] {
            for (index, kind) in types.iter_mut().enumerate() {
                *kind = if index % 2 == 0 {
                    kernel_abi::entry_abi::ABI_TY_U32
                } else {
                    ABI_TY_OBJECT
                };
            }
        }
        record
            .object_policy_ids
            .fill(kernel_abi::entry_abi::OBJECT_POLICY_READ_ONLY);
        let _fixture = LookupFixture::new(&[record]);
        let plan = plan_for(7, 0).unwrap();
        assert_eq!(plan.object_slot_count, 128);
        let mut visited = std::vec::Vec::new();
        plan.for_each_return_object(|path, slot| {
            assert_eq!(slot.direction, kernel_abi::entry_abi::OBJECT_DIR_RETURN);
            visited.push((path, slot.offset));
            Ok::<(), ()>(())
        })
        .unwrap();
        assert_eq!(
            visited,
            (0..64)
                .map(|index| (2 * index + 1, 28 * index + 4))
                .collect::<std::vec::Vec<_>>()
        );
        assert_eq!(plan.for_each_return_object(|_, _| Err(17)), Err(17));
    }

    #[test]
    fn unique_record_lookup_matches_previous_plan_derivation() {
        use super::*;

        let object = EntryAbiRecordV1::object_in_u32_out(7, 0, kernel_abi::entry_abi::OBJECT_POLICY_READ_ONLY);
        let scalar = EntryAbiRecordV1::demo_u32_in_u32_out(7, 9);
        let mut bad_match = object;
        bad_match.param_types[1] = kernel_abi::entry_abi::ABI_TY_U32;
        let mut bad_other = bad_match;
        bad_other.contract_handle = 8;
        for rows in [
            &[object, scalar][..],
            &[scalar, object][..],
            &[object, object][..],
            &[bad_match, object][..],
            &[object, bad_match][..],
            &[bad_other, object, scalar][..],
        ] {
            let _fixture = LookupFixture::new(rows);
            for (handle, entry_id) in [(7, 0), (7, 9), (7, 1), (8, 0), (9, 0)] {
                assert_eq!(
                    plan_for(handle, entry_id).map(|p| p.with_plan(|v| v.to_record())),
                    copied_plan_lookup(handle, entry_id)
                );
            }
            for count in [0, 1, ENTRY_METADATA_MAX_ENTRIES as u32 + 1] {
                ENTRY_STATE.with_mut(|state| state.metadata_count = count);
                for (handle, entry_id) in [(7, 0), (7, 9), (8, 0)] {
                    assert_eq!(
                        plan_for(handle, entry_id).map(|p| p.with_plan(|v| v.to_record())),
                        copied_plan_lookup(handle, entry_id)
                    );
                }
            }
            begin_root_entry_staging();
            assert_eq!(
                plan_for(7, 0).map(|p| p.with_plan(|v| v.to_record())),
                copied_plan_lookup(7, 0)
            );
        }
    }

    #[test]
    fn local_return_check_matches_full_abi_validation_and_error_precedence() {
        use kernel_abi::entry_abi::{MAX_RETURN_BYTES, OBJECT_POLICY_NONE, OBJECT_POLICY_READ_ONLY};

        use super::*;

        let _frames = FrameFixture::new();
        let scalar = EntryAbiRecordV1::demo_u32_in_u32_out(7, 0);
        let object = EntryAbiRecordV1::object_in_u32_out(8, 0, OBJECT_POLICY_READ_ONLY);
        let mut bad_param = EntryAbiRecordV1::demo_u32_in_u32_out(9, 0);
        // High-bit words now encode struct schemas; use an actually unknown type.
        bad_param.param_types[0] = 0x7fff_ffff;
        let mut bad_policy = EntryAbiRecordV1::object_in_u32_out(10, 0, OBJECT_POLICY_READ_ONLY);
        bad_policy.object_policy_ids[0] = OBJECT_POLICY_NONE;
        let mut bad_padding = EntryAbiRecordV1::demo_u32_in_u32_out(11, 0);
        bad_padding.return_types[1] = kernel_abi::entry_abi::ABI_TY_U32;
        let mut empty_return = EntryAbiRecordV1::demo_u32_in_u32_out(12, 9);
        empty_return.return_type_count = 0;
        empty_return.return_types[0] = 0;
        let chain = EntryAbiRecordV1::demo_u32_chain_in_u32_out(13, 0);
        {
            let _fixture =
                LookupFixture::new(&[scalar, object, bad_param, bad_policy, bad_padding, empty_return, chain]);
            for (handle, entry_id) in [
                (7, 0),
                (8, 0),
                (9, 0),
                (10, 0),
                (11, 0),
                (12, 9),
                (13, 0),
                (7, 1),
                (14, 0),
            ] {
                crate::frame_table::reset_for_test();
                assert!(crate::frame_table::publish_root(1, handle, entry_id));
                assert_eq!(
                    plan_for(handle, entry_id).map(|p| p.with_plan(|v| v.to_record())),
                    copied_plan_lookup(handle, entry_id)
                );
                if let Some(plan) = plan_for(handle, entry_id)
                    && plan.object_slot_count == 0
                {
                    plan.for_each_return_object(|_, _| -> Result<(), ()> {
                        panic!("empty object extent must not visit a projection")
                    })
                    .unwrap();
                }
                for result_len in [0, 1, 4, 8, MAX_RETURN_BYTES, MAX_RETURN_BYTES + 1, u32::MAX] {
                    assert_eq!(
                        return_status(1, result_len),
                        full_plan_return_check(1, result_len),
                        "handle={handle} entry={entry_id} length={result_len}",
                    );
                }
                // RETURN still validates parameter/object metadata even when
                // the callee returns an otherwise valid four-byte result.
                if (9..=11).contains(&handle) {
                    assert_eq!(return_status(1, 4), Err(EntryAbiError::MissingAbi));
                }
            }
        }
        {
            let _fixture = LookupFixture::new(&[scalar, scalar]);
            crate::frame_table::reset_for_test();
            assert!(crate::frame_table::publish_root(1, 7, 0));
            assert_eq!(
                plan_for(7, 0).map(|p| p.with_plan(|v| v.to_record())),
                copied_plan_lookup(7, 0)
            );
            for result_len in [0, 4, u32::MAX] {
                assert_eq!(return_status(1, result_len), Err(EntryAbiError::MissingAbi));
                assert_eq!(return_status(1, result_len), full_plan_return_check(1, result_len));
            }
        }
    }

    #[test]
    fn local_return_check_observes_current_frame_and_published_directory() {
        use super::*;

        let _frames = FrameFixture::new();
        let scalar = EntryAbiRecordV1::demo_u32_in_u32_out(7, 0);
        let mut empty_return = EntryAbiRecordV1::demo_u32_in_u32_out(7, 9);
        empty_return.return_type_count = 0;
        empty_return.return_types[0] = 0;
        let _fixture = LookupFixture::new(&[scalar, empty_return]);
        assert!(crate::frame_table::publish_root(1, 7, 0));
        assert_eq!(return_status(0, 4), Err(EntryAbiError::MissingAbi));
        assert_eq!(return_status(u32::MAX, 4), Err(EntryAbiError::MissingAbi));
        assert_eq!(return_status(2, 4), Err(EntryAbiError::MissingAbi));
        assert_eq!(crate::frame_table::publish_cross_domain(1, 2, 7, 0), 1);
        assert_eq!(return_status(2, 4), Ok(()));
        assert_eq!(crate::frame_table::complete_returned_on_slot(2), 1);
        assert_eq!(return_status(2, 4), Err(EntryAbiError::MissingAbi));
        // The same slot and handle now carry a different EntryID/return ABI.
        assert_eq!(crate::frame_table::publish_cross_domain(1, 2, 7, 9), 2);
        assert_eq!(return_status(2, 0), Ok(()));
        assert_eq!(return_status(2, 4), Err(EntryAbiError::ReturnLayout));

        for count in [0, 1, ENTRY_METADATA_MAX_ENTRIES as u32 + 1] {
            ENTRY_STATE.with_mut(|state| state.metadata_count = count);
            assert_eq!(
                plan_for(7, 9).map(|p| p.with_plan(|v| v.to_record())),
                copied_plan_lookup(7, 9)
            );
            assert_eq!(return_status(2, 0), Err(EntryAbiError::MissingAbi));
            assert_eq!(return_status(2, 0), full_plan_return_check(2, 0));
        }
        ENTRY_STATE.with_mut(|state| state.metadata_count = 2);
        assert_eq!(return_status(2, 0), Ok(()));
        begin_root_entry_staging();
        assert_eq!(return_status(2, 0), Err(EntryAbiError::MissingAbi));
        assert_eq!(return_status(2, 0), full_plan_return_check(2, 0));
        // Merely preparing candidate rows cannot make them readable.
        // Restaging now erases the old compact arena, not just its directory.
        write_eab_record(0, scalar);
        write_eab_record(1, empty_return);
        ENTRY_STATE.with_mut(|state| {
            state.staged_metadata_count = 2;
            state.staged_security_config_length = ENTRY_ABI_METADATA_END;
            state.metadata_staged = 1;
        });
        assert_eq!(return_status(2, 0), Err(EntryAbiError::MissingAbi));
        assert!(publish_staged_root_entries());
        assert_eq!(return_status(2, 0), Ok(()));
        assert_eq!(crate::frame_table::complete_failed_on_slot(2), 2);
        assert_eq!(return_status(2, 0), Err(EntryAbiError::MissingAbi));
    }

    #[test]
    fn borrowed_entry_lookup_preserves_duplicate_and_first_match_semantics() {
        use super::*;

        let object = EntryAbiRecordV1::object_in_u32_out(7, 0, kernel_abi::entry_abi::OBJECT_POLICY_READ_ONLY);
        let scalar = EntryAbiRecordV1::demo_u32_in_u32_out(7, 0);
        let other_entry = EntryAbiRecordV1::demo_u32_in_u32_out(7, 9);
        let _fixture = LookupFixture::new(&[object, scalar, other_entry]);

        // Unique-identity readers must scan past the first match and fail closed.
        assert!(plan_for(7, 0).is_none());
        assert!(entry_visibility_for(7, 0).is_none());
        assert!(entry_abi_metadata_ref_for(7, 0).is_none());
        assert!(!root_visibility_allows(7, 0));
        assert!(!call_visibility_allows(7, 0, 1));
        // These two APIs deliberately keep their original first-match behavior.
        assert_eq!(external_entry_offset_for(7, 0), Some(64));
        assert!(input_object_slot_for_value_path(7, 0, 0).is_some());
        // A different EntryID on the same handle is a distinct complete key.
        let plan = plan_for(7, 9).unwrap();
        assert_eq!(plan.entry_id, 9);
        assert_eq!(plan.external_offset(), 192);
        assert_eq!(
            crate::syscall::candidate::call_enter_hook(1, 2, &plan),
            crate::hook::CallEnterDecision::Allow
        );
        assert_eq!(external_entry_offset_for(7, 9), Some(192));
        assert!(input_object_slot_for_value_path(7, 9, 0).is_none());
        assert!(root_visibility_allows(7, 9));
        assert!(plan_for(7, 8).is_none());

        // An ineligible first match must not fall through to a later object row.
        write_eab_record(0, scalar);
        write_eab_record(1, object);
        assert!(input_object_slot_for_value_path(7, 0, 0).is_none());
        assert!(plan_for(7, 0).is_none());
    }

    #[test]
    fn borrowed_entry_lookup_keeps_matching_abi_validation_and_active_count_bounds() {
        use super::*;

        let object = EntryAbiRecordV1::object_in_u32_out(7, 0, kernel_abi::entry_abi::OBJECT_POLICY_READ_ONLY);
        let mut bad_policy = object;
        bad_policy.contract_handle = 8;
        bad_policy.object_policy_ids[0] = kernel_abi::entry_abi::OBJECT_POLICY_NONE;
        let mut bad_padding = EntryAbiRecordV1::demo_u32_in_u32_out(9, 0);
        bad_padding.param_types[1] = kernel_abi::entry_abi::ABI_TY_U32;
        let _fixture = LookupFixture::new(&[bad_policy, bad_padding, object]);

        assert!(plan_for(8, 0).is_none());
        assert!(input_object_slot_for_value_path(8, 0, 0).is_none());
        assert!(plan_for(9, 0).is_none());
        // Nonmatching malformed rows were never part of another key's derive.
        assert!(plan_for(7, 0).is_some());
        assert!(input_object_slot_for_value_path(7, 0, 0).is_some());

        // Every query observes the current active range, not a cached hit.
        ENTRY_STATE.with_mut(|state| state.metadata_count = 2);
        assert!(plan_for(7, 0).is_none());
        assert!(external_entry_offset_for(7, 0).is_none());
        ENTRY_STATE.with_mut(|state| state.metadata_count = ENTRY_METADATA_MAX_ENTRIES as u32 + 1);
        assert!(plan_for(7, 0).is_none());
        assert!(input_object_slot_for_value_path(7, 0, 0).is_none());
        assert!(entry_visibility_for(7, 0).is_none());
        begin_root_entry_staging();
        assert!(plan_for(7, 0).is_none());
        assert!(external_entry_offset_for(7, 0).is_none());
    }

    #[test]
    fn unused_entry_wire_encoding_is_zero() {
        // Bulk arena clearing depends on the wire default, not native struct
        // layout. A future nonzero default must change the clearing path too.
        assert_eq!(
            super::EntryAbiRecordV1::default().to_le_bytes(),
            [0; super::EntryAbiRecordV1::BYTE_LEN as usize]
        );
    }

    #[test]
    fn staged_entry_rows_require_publication_and_rebinding_revokes_old_rows() {
        use super::*;

        // This exercises the public readers and the real staging/publication
        // state machine on native hosts. It deliberately does not dereference
        // the guest arena or pretend to cover the complete importer.
        fn reset() {
            begin_root_entry_staging();
            for index in 0..ENTRY_METADATA_MAX_ENTRIES {
                ENTRY_INDEX.with_mut(|rows| rows[index] = EMPTY_ENTRY_INDEX);
                ENTRY_RECORDS.with_mut(|rows| rows[index] = EntryAbiRecordV1::default());
            }
            ENTRY_STATE.with_mut(|state| {
                state.external_offsets.fill(0);
                state.visibilities.fill(0);
                state.caller_first.fill(0);
                state.caller_count.fill(0);
                state.caller_offset = 0;
                state.binding_first.fill(0);
                state.binding_count.fill(0);
                state.security_bindings.fill(EMPTY_RESOLVED_BINDING);
            });
        }

        struct Cleanup;
        impl Drop for Cleanup {
            fn drop(&mut self) {
                reset();
            }
        }

        fn write_candidate_row(index: usize, handle: u32, offset: u32) {
            // Same decoded row/offset/visibility destinations as the importer;
            // skip only its guest-arena byte copy in this native state test.
            write_eab_record(
                index,
                EntryAbiRecordV1::object_in_u32_out(handle, 0, kernel_abi::entry_abi::OBJECT_POLICY_READ_ONLY),
            );
            write_external_entry_offset(index, offset);
            write_visibility_row(index, kernel_abi::gate::ENTRY_VISIBILITY_PUBLIC, 0, 0);
        }

        fn assert_hidden(handle: u32) {
            assert!(plan_for(handle, 0).is_none());
            assert!(input_object_slot_for_value_path(handle, 0, 0).is_none());
            assert!(external_entry_offset_for(handle, 0).is_none());
            assert!(!root_visibility_allows(handle, 0));
            assert!(!call_visibility_allows(handle, 0, 1));
            assert!(entry_visibility_for(handle, 0).is_none());
            assert!(entry_abi_metadata_ref_for(handle, 0).is_none());
            assert!(resolved_entry_security_binding(handle, 0, 0).is_none());
            assert!(resolved_policy_config(handle, 0, 0).is_none());
        }

        fn ready(count: u32, bindings: u32) {
            ENTRY_STATE.with_mut(|state| {
                state.staged_metadata_count = count;
                state.staged_security_binding_count = bindings;
                state.staged_security_config_length = ENTRY_ABI_METADATA_END;
                state.metadata_staged = 1;
            });
        }

        reset();
        let cleanup = Cleanup;
        write_candidate_row(0, 7, 64);
        write_candidate_row(1, 8, 96);
        let binding = ResolvedEntrySecurityBinding {
            module_row: 0,
            binding_id: 1,
            module_id: 42,
            hook_mask: 1,
            config_ref: 0,
            config_length: 0,
        };
        write_binding_row(0, 0, 1);
        write_resolved_binding(0, binding);
        assert_hidden(7);
        assert_hidden(8);
        assert!(!has_resolved_entry_security_bindings());
        assert!(!staged_root_entries_ready());
        assert!(!publish_staged_root_entries());
        assert!(!entry_security_metadata_ref_is_valid(
            ENTRY_ABI_METADATA_FIRST,
            EntryAbiRecordV1::BYTE_LEN,
        ));

        ready(2, 1);
        assert!(staged_root_entries_ready());
        assert_hidden(7);
        assert!(publish_staged_root_entries());
        assert!(plan_for(7, 0).is_some());
        assert!(input_object_slot_for_value_path(7, 0, 0).is_some());
        assert_eq!(external_entry_offset_for(8, 0), Some(96));
        assert_eq!(resolved_entry_security_binding(7, 0, 0), Some(binding));
        assert_eq!(resolved_policy_config(7, 0, 0), Some((0, 0)));

        begin_root_entry_staging();
        assert_hidden(7);
        assert_hidden(8);
        assert!(!has_resolved_entry_security_bindings());
        write_candidate_row(0, 9, 128);
        // A candidate abandoned before the final ready word cannot publish.
        assert!(!publish_staged_root_entries());
        assert_hidden(9);

        begin_root_entry_staging();
        write_candidate_row(0, 3, 160);
        write_binding_row(0, 0, 0);
        // Old index identities and resolved bindings remain physically stored,
        // but invalid rows/counts must never make them readable again.
        ready(1, 0);
        assert_hidden(3);
        assert!(publish_staged_root_entries());
        assert!(plan_for(3, 0).is_some());
        assert!(input_object_slot_for_value_path(3, 0, 0).is_some());
        assert_eq!(external_entry_offset_for(3, 0), Some(160));
        assert!(root_visibility_allows(3, 0));
        assert!(call_visibility_allows(3, 0, 1));
        assert_eq!(entry_abi_metadata_ref_for(3, 0), Some((ENTRY_ABI_METADATA_FIRST, 56)),);
        assert!(!has_resolved_entry_security_bindings());
        assert!(resolved_entry_security_binding(3, 0, 0).is_none());
        for handle in [7, 8, 9] {
            assert_hidden(handle);
        }
        assert!(!staged_root_entries_ready());
        assert!(!publish_staged_root_entries());
        assert_eq!(external_entry_offset_for(3, 0), Some(160));

        // Exercise real row writers and publication through large -> small ->
        // large candidates. Clearing must include abandoned rows, not just the
        // previous published count, and no never-written capacity is required.
        for count in [ENTRY_METADATA_MAX_ENTRIES, 1, ENTRY_METADATA_MAX_ENTRIES] {
            let old_written = ENTRY_STATE.with(|state| state.written_entry_rows);
            begin_root_entry_staging();
            ENTRY_STATE.with(|state| {
                assert_eq!(state.written_entry_rows, 0);
                for values in [
                    &state.external_offsets,
                    &state.visibilities,
                    &state.caller_first,
                    &state.caller_count,
                    &state.binding_first,
                    &state.binding_count,
                ] {
                    assert!(values[..old_written].iter().all(|value| *value == 0));
                }
            });
            ENTRY_INDEX.with(|rows| {
                assert!(rows[..old_written].iter().all(|row| !row.valid));
            });
            assert_hidden(3);
            for index in 0..ENTRY_METADATA_MAX_ENTRIES {
                assert_hidden(100 + index as u32);
            }
            // Repeated empty staging does not invent a dirty row prefix.
            begin_root_entry_staging();
            assert_eq!(ENTRY_STATE.with(|state| state.written_entry_rows), 0);
            for index in 0..count {
                let handle = 100 + index as u32;
                write_candidate_row(index, handle, 32 * (index as u32 + 1));
                write_binding_row(index, 0, 0);
                assert_eq!(ENTRY_STATE.with(|state| state.written_entry_rows), index + 1);
                assert_hidden(handle);
            }
            ready(count as u32, 0);
            for index in 0..count {
                assert_hidden(100 + index as u32);
            }
            assert!(publish_staged_root_entries());
            for index in 0..ENTRY_METADATA_MAX_ENTRIES {
                let handle = 100 + index as u32;
                if index < count {
                    assert!(plan_for(handle, 0).is_some());
                    assert_eq!(external_entry_offset_for(handle, 0), Some(32 * (index as u32 + 1)),);
                } else {
                    assert_hidden(handle);
                }
            }
        }
        drop(cleanup);
        assert_hidden(3);
        for index in 0..ENTRY_METADATA_MAX_ENTRIES {
            assert_hidden(100 + index as u32);
        }
    }
}
