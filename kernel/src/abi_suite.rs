// SPDX-License-Identifier: MPL-2.0

//! Stable ABI V1 TxPlane boundary.
//!
//! This module translates the selected shared Stable V1 records into the
//! kernel-private tables and plans used by the implementation. It is not a
//! runtime negotiator.

pub use kernel_abi::wire::ledger::TxExecutionInputV1;
use kernel_abi::{
    contract_table::{CONTRACT_TABLE_MAX_ENTRIES, ContractTableEntryV1, ENTRY_ID_PRIMARY},
    gate::{CallEnvelopeRegs, CallEnvelopeV1, GRANT_WRITE, PAGE_SIZE},
    layout::{KERNEL_SPAWN_ADDRESS_SPACE_V1, ObjectArenaAllocator},
    slot_allocator::{ROOT_SLOT_ID, slot_id_to_pid},
};

// Build-time artifact marker. It is deliberately a symbol, not a Guest wire or
// runtime negotiation record; the Makefile checks it before stripping.
#[used]
#[gkostd::exported]
pub static TXPLANE_ABI_SUITE_7: u32 = kernel_abi::ABI_SUITE_ID;

// `llvm-strip` removes the symbol names above. Keep the selected textual note in
// the loadable read-only image as well, so a test or deploy adapter can reject a
// wrong stripped ELF before execution without introducing runtime negotiation.
#[used]
#[gkostd::link_section(".rodata.txplane_suite")]
static TXPLANE_ABI_SUITE_NOTE: [u8; 19] = *b"TXPLANE_ABI_SUITE_7";

// Independent from release selection: both release variants use this layout.
#[used]
#[gkostd::link_section(".rodata.txplane_layout")]
static KERNEL_PLACEMENT_COMPATIBILITY_NOTE: [u8; 24] = kernel_abi::selected_suite::layout::KERNEL_LAYOUT_NOTE;

#[used]
#[gkostd::link_section(".rodata.txplane_execution_config")]
static EXECUTION_CONFIGURATION_NOTE: [u8; kernel_abi::shared::configuration::EXECUTION_CONFIG_NOTE.len()] =
    kernel_abi::shared::configuration::EXECUTION_CONFIG_NOTE;

// Correctness observers and borrowed audits must never enter formal timings.
#[cfg(any(
    feature = "capacity-observation",
    feature = "security-evidence",
    feature = "e07-stage-trace",
    feature = "opt011-borrowed-audit",
    feature = "e07-context-missing",
    feature = "e07-context-corrupt",
    feature = "e07-context-stale",
    feature = "e07-static-context-missing",
    feature = "e07-static-context-corrupt"
))]
#[used]
#[gkostd::link_section(".rodata.txplane_diagnostics")]
static KERNEL_DIAGNOSTIC_NOTE: [u8; 28] = *b"TXPLANE_KERNEL_DIAGNOSTIC_V1";

// Kernel release identity is an artifact property, not a wire ABI family or
// runtime-negotiated profile. Keeping it in a loadable read-only note gives T8
// two reproducible, byte-distinct Stable V1 releases without changing the
// selected ABI or KCALL table.
#[cfg(not(feature = "kernel-release-v2"))]
#[used]
#[gkostd::link_section(".rodata.txplane_kernel_release")]
static TXPLANE_KERNEL_RELEASE_NOTE: [u8; 24] = *b"TXPLANE_KERNEL_RELEASE_1";
#[cfg(feature = "kernel-release-v2")]
#[used]
#[gkostd::link_section(".rodata.txplane_kernel_release")]
static TXPLANE_KERNEL_RELEASE_NOTE: [u8; 24] = *b"TXPLANE_KERNEL_RELEASE_2";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootEnterPlan {
    pub root_contract_handle: u32,
    pub root_pid: u32,
    pub member_index: u32,
    pub entry_id: u32,
    pub args_length: u32,
}

/// Suite-neutral projection of the selected transaction input into the
/// kernel-private CTT0. The load/image handle remains opaque.
pub fn plan_root_enter(input: &TxExecutionInputV1<'_>) -> Result<RootEnterPlan, ()> {
    let count = input.header().contract_import_count;
    if count == 0 || count as usize > CONTRACT_TABLE_MAX_ENTRIES {
        return Err(());
    }
    let root = input.root_call();
    if root.root_contract_handle >= count {
        return Err(());
    }
    let row = contract_row(input, root.root_contract_handle).ok_or(())?;
    let packet = CallEnvelopeV1::BYTE_LEN.checked_add(root.args_length).ok_or(())?;
    if packet > kernel_abi::wire::ledger::SUITE4_CALL_ENVELOPE_MAX_BYTES {
        return Err(());
    }
    Ok(RootEnterPlan {
        root_contract_handle: root.root_contract_handle,
        root_pid: slot_id_to_pid(ROOT_SLOT_ID),
        member_index: row.member_index,
        entry_id: root.entry_id,
        args_length: root.args_length,
    })
}

/// Derive one directory row without constructing a maximum-capacity table.
/// The borrowed transaction input has already passed the shared wire checks.
pub(crate) fn contract_row(input: &TxExecutionInputV1<'_>, index: u32) -> Option<ContractTableEntryV1> {
    let import = input.contract_import(index)?;
    let root = input.root_call();
    let is_root = index == root.root_contract_handle;
    let runtime_handle = contract_runtime_handle(import);
    Some(ContractTableEntryV1 {
        contract_handle: index,
        entry_id: if is_root { root.entry_id } else { ENTRY_ID_PRIMARY },
        target_id: if runtime_handle == 0 {
            index.saturating_add(1)
        } else {
            runtime_handle
        },
        domain_id: import.domain_id,
        deploy_pid: if is_root { slot_id_to_pid(ROOT_SLOT_ID) } else { 0 },
        member_index: import.member_index,
    })
}

/// Reserve one fresh-entry envelope at the top of the selected member stack.
///
/// Stable V1 has no historical slot boot prefix, while its current wire only
/// projects member base and initial SP to GK (not the member heap offset). Keep
/// this bounded handoff inside the entry member's writable private pages and
/// start the user stack below it.
pub fn entry_envelope_regs(
    pid: u32,
    slot_base: u32,
    initial_sp: u32,
    packet_len: u32,
    member_index: u32,
    entry_id: u32,
) -> Result<(CallEnvelopeRegs, u32), ()> {
    if packet_len == 0 || packet_len > kernel_abi::wire::ledger::SUITE4_CALL_ENVELOPE_MAX_BYTES {
        return Err(());
    }
    let region = crate::hcall::member_envelope_region(pid, member_index).ok_or(())?;
    let envelope_end = region.envelope_base.checked_add(region.envelope_capacity).ok_or(())?;
    if packet_len > region.envelope_capacity
        || region.envelope_base < slot_base
        || envelope_end
            > slot_base
                .checked_add(KERNEL_SPAWN_ADDRESS_SPACE_V1.slot_span)
                .ok_or(())?
        || region.envelope_base & 3 != 0
    {
        return Err(());
    }
    Ok((
        CallEnvelopeRegs::packet(region.envelope_base, packet_len, member_index, entry_id),
        initial_sp,
    ))
}

#[inline]
pub fn contract_runtime_handle(import: kernel_abi::wire::ledger::ContractImportV1) -> u32 {
    import.domain_load_handle
}

#[inline]
pub const fn contract_member_layout(import: kernel_abi::wire::ledger::ContractImportV1) -> (u32, u32) {
    (import.member_base_offset, import.initial_sp_offset)
}

/// Build the existing kernel-private object plan from either selected input
/// wire. Object import/access records are semantically common across Suites,
/// but their Rust type identity is intentionally not transmuted.
pub fn plan_object_materialization(
    input: &TxExecutionInputV1<'_>,
    gas_host_object_handle: u32,
    plan: &mut kernel_abi::gate::ObjectTablePlan,
) -> Result<(), ()> {
    plan.count = 0;
    let count = input.header().object_import_count;
    if count as usize > plan.objects.len() {
        return Err(());
    }
    let mut arena = ObjectArenaAllocator::new(&KERNEL_SPAWN_ADDRESS_SPACE_V1);
    for index in 0..count {
        let import = input.object_import(index).ok_or(())?;
        if import.host_object_handle == 0
            || import.page_span_handle == 0
            || import.page_span_handle == kernel_abi::gate::PAGE_SPAN_HANDLE_INVALID
            || import.logical_length == 0
            || (gas_host_object_handle != 0 && import.host_object_handle == gas_host_object_handle)
        {
            return Err(());
        }
        for prior_index in 0..index {
            let prior = input.object_import(prior_index).ok_or(())?;
            if prior.host_object_handle == import.host_object_handle {
                return Err(());
            }
        }
        let capacity =
            crate::object_table::execution_capacity(import.object_type_id, import.logical_length).map_err(|_| ())?;
        let range = arena.alloc(capacity).map_err(|_| ())?;
        let writable = import_needs_write(input, index);
        plan.objects[index as usize] = kernel_abi::gate::ObjectMaterializationV1 {
            object_id: index,
            host_object_handle: import.host_object_handle,
            source_span: import.page_span_handle,
            arena: range,
            logical_length: import.logical_length,
            writable,
        };
    }
    // Publish the prefix only after every import has passed validation.
    plan.count = count;
    Ok(())
}

fn import_needs_write(input: &TxExecutionInputV1<'_>, object_ref: u32) -> bool {
    let header = input.header();
    for index in 0..header.bound_state_access_count {
        if input
            .bound_state_access(index)
            .is_some_and(|access| access.object_import_ref == object_ref && access.rights & GRANT_WRITE != 0)
        {
            return true;
        }
    }
    for index in 0..header.root_argument_access_count {
        if input
            .root_argument_access(index)
            .is_some_and(|access| access.object_import_ref == object_ref && access.rights & GRANT_WRITE != 0)
        {
            return true;
        }
    }
    false
}

const _: () = assert!(PAGE_SIZE == 4096);
