// SPDX-License-Identifier: MPL-2.0

//! Guest read of the transaction-local [`ContractTableV1`] (T3-2).

pub use kernel_abi::contract_table::{
    CONTRACT_HANDLE_INVALID, CONTRACT_TABLE_MAX_ENTRIES, ContractTableEntryV1, ContractTableV1,
};
use kernel_abi::{
    layout::{
        gk::{gk_process_slot_base, gk_slot_end},
        shared::{POOL_PROCESS_SLOT_STRIDE, is_valid_user_pid},
    },
    wire::ledger::{CallBindingImportV1, TxExecutionInputV1},
};

/// R1 imported external-call bindings are copied once during boot.  They are
/// kernel-private thereafter: a USER CALL supplies only an index local to the
/// active member and cannot name a contract, entry, domain, or PC.
const MAX_CALL_BINDINGS: usize = kernel_abi::selected_suite::ledger::MAX_CALL_BINDINGS;
const EMPTY_CALL_BINDING: CallBindingImportV1 = CallBindingImportV1 {
    target_contract_handle: 0,
    entry_id: 0,
};
/// Transaction-local `DomainLoadHandle` projection, indexed by
/// `ContractHandle`.  The complete member layout remains Host-owned; this is
/// only the opaque identity that GK must pass unchanged into CREATE_VIEW.
/// SlotBase-relative member bases copied from the sealed transaction input.
///
/// A frame records only its external entry member. Group-local `jalr` may move
/// execution to another member without involving GK, so later KCALLs and
/// faults must derive the current member from trusted `trap_pc`.
/// SlotBase-relative initial stack pointers paired with
/// [`CONTRACT_MEMBER_BASE_OFFSET`]. A member base may be zero, but every
/// imported current-Suite projection carries a nonzero canonical stack offset.

const EMPTY_CONTRACT_TABLE_ENTRY: ContractTableEntryV1 = ContractTableEntryV1 {
    contract_handle: 0,
    entry_id: 0,
    target_id: 0,
    domain_id: 0,
    deploy_pid: 0,
    member_index: 0,
};

/// Transaction directory candidate. Its magic never becomes visible through
/// CTT0 until Entry metadata and every CallBinding target have also passed.
const EMPTY_CONTRACT_TABLE: ContractTableV1 = ContractTableV1 {
    magic: 0,
    version: 0,
    entry_count: 0,
    root_contract_handle: 0,
    entries: [EMPTY_CONTRACT_TABLE_ENTRY; CONTRACT_TABLE_MAX_ENTRIES],
};

struct DirectoryState {
    call_binding_count: u32,
    call_bindings: [CallBindingImportV1; MAX_CALL_BINDINGS],
    call_binding_first: [u32; CONTRACT_TABLE_MAX_ENTRIES],
    contract_count: u32,
    domain_load_handles: [u32; CONTRACT_TABLE_MAX_ENTRIES],
    member_base_offsets: [u32; CONTRACT_TABLE_MAX_ENTRIES],
    initial_sp_offsets: [u32; CONTRACT_TABLE_MAX_ENTRIES],
    staged_table: ContractTableV1,
    staged_binding_count: u32,
    staged_contract_count: u32,
    installed_contract_count: u32,
    staged: bool,
}

static STATE: gkostd::cell::SingleHartCell<DirectoryState> = gkostd::cell::SingleHartCell::new(DirectoryState {
    call_binding_count: 0,
    call_bindings: [EMPTY_CALL_BINDING; MAX_CALL_BINDINGS],
    call_binding_first: [0; CONTRACT_TABLE_MAX_ENTRIES],
    contract_count: 0,
    domain_load_handles: [0; CONTRACT_TABLE_MAX_ENTRIES],
    member_base_offsets: [0; CONTRACT_TABLE_MAX_ENTRIES],
    initial_sp_offsets: [0; CONTRACT_TABLE_MAX_ENTRIES],
    staged_table: EMPTY_CONTRACT_TABLE,
    staged_binding_count: 0,
    staged_contract_count: 0,
    installed_contract_count: 0,
    staged: false,
});

/// Immutable member coordinates imported before root USER.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportedMemberLayout {
    pub member_base_offset: u32,
    pub initial_sp_offset: u32,
}

/// Validate the frozen table header without copying the maximum-capacity
/// table onto the 4 KiB trap stack.
#[inline]
#[cfg(not(test))]
fn active_entry_count() -> Option<u32> {
    let base = ContractTableV1::reservation_address();
    let magic = gkostd::mm::guest::read_u32(base);
    let version = gkostd::mm::guest::read_u32(base.wrapping_add(4));
    let count = gkostd::mm::guest::read_u32(base.wrapping_add(8));
    (magic == kernel_abi::contract_table::CONTRACT_TABLE_MAGIC
        && version == kernel_abi::contract_table::CONTRACT_TABLE_VERSION
        && count > 0
        && count as usize <= CONTRACT_TABLE_MAX_ENTRIES)
        .then_some(count)
}

#[inline]
#[cfg(not(test))]
fn active_entry(index: u32) -> Option<ContractTableEntryV1> {
    let count = active_entry_count()?;
    if index >= count {
        return None;
    }
    let address = ContractTableV1::reservation_address()
        .wrapping_add(16)
        .wrapping_add(index.wrapping_mul(ContractTableEntryV1::BYTE_LEN));
    let word = |offset| gkostd::mm::guest::read_u32(address.wrapping_add(offset));
    Some(ContractTableEntryV1 {
        contract_handle: word(0),
        entry_id: word(4),
        target_id: word(8),
        domain_id: word(12),
        deploy_pid: word(16),
        member_index: word(20),
    })
}

#[cfg(test)]
static TEST_CONTRACTS: gkostd::cell::SingleHartCell<ContractTableV1> =
    gkostd::cell::SingleHartCell::new(EMPTY_CONTRACT_TABLE);

#[cfg(test)]
pub(crate) fn set_test_contracts(entries: &[ContractTableEntryV1]) {
    TEST_CONTRACTS.set(ContractTableV1::from_entries(0, entries));
}

#[cfg(test)]
fn active_entry_count() -> Option<u32> {
    TEST_CONTRACTS.with(|table| (table.entry_count > 0).then_some(table.entry_count))
}

#[cfg(test)]
fn active_entry(index: u32) -> Option<ContractTableEntryV1> {
    TEST_CONTRACTS.with(|table| table.entries[..table.entry_count as usize].get(index as usize).copied())
}

/// Whether the sealed CTT0 contains any export for `contract_handle`.
#[inline]
pub fn has_contract_handle(contract_handle: u32) -> bool {
    if contract_handle == CONTRACT_HANDLE_INVALID {
        return false;
    }
    let Some(count) = active_entry_count() else {
        return false;
    };
    let mut index = 0;
    while index < count {
        if active_entry(index).is_some_and(|row| row.contract_handle == contract_handle) {
            return true;
        }
        index += 1;
    }
    false
}

/// Resolve the first sealed CTT0 row for an internal target identity.
#[inline]
pub fn row_for_target(target_id: u32) -> Option<ContractTableEntryV1> {
    if target_id == 0 {
        return None;
    }
    let count = active_entry_count()?;
    let mut index = 0;
    while index < count {
        let row = active_entry(index)?;
        if row.target_id == target_id {
            return Some(row);
        }
        index += 1;
    }
    None
}

#[inline]
pub fn domain_id_for_target(target_id: u32) -> Option<u32> {
    // Current Stable V1 transaction-local DomainIDs are dense and may begin at zero.
    row_for_target(target_id).map(|row| row.domain_id)
}

#[inline]
pub fn domain_id_for_contract_entry(contract_handle: u32, _entry_id: u32) -> Option<u32> {
    let count = active_entry_count()?;
    let mut index = 0;
    while index < count {
        let row = active_entry(index)?;
        if row.contract_handle == contract_handle {
            return Some(row.domain_id);
        }
        index += 1;
    }
    None
}

/// Resolve the protection domain shared by every entry of one frozen
/// transaction-local contract handle.
#[inline]
pub fn domain_id_for_contract(contract_handle: u32) -> Option<u32> {
    let count = active_entry_count()?;
    let mut index = 0;
    while index < count {
        let row = active_entry(index)?;
        if row.contract_handle == contract_handle {
            return Some(row.domain_id);
        }
        index += 1;
    }
    None
}

#[inline]
pub fn deploy_pid_for_target(target_id: u32) -> Option<u32> {
    row_for_target(target_id)
        .map(|row| row.deploy_pid)
        .filter(|pid| *pid != 0)
}

#[inline]
pub fn domain_id_for_deploy_pid(deploy_pid: u32) -> Option<u32> {
    if deploy_pid == 0 {
        return None;
    }
    let count = active_entry_count()?;
    let mut index = 0;
    while index < count {
        let row = active_entry(index)?;
        if row.deploy_pid == deploy_pid {
            return Some(row.domain_id);
        }
        index += 1;
    }
    None
}

/// Install a Kernel-built ContractTable over the CTT0 reservation after the
/// transaction input has been imported.
#[inline]
fn install(table: &ContractTableV1, previous_count: u32) {
    let base = ContractTableV1::reservation_address();
    gkostd::mm::guest::write_words(base, &[0, table.version, table.entry_count, table.root_contract_handle])
        .expect("CTT0 header reservation");
    for index in 0..table.entry_count.max(previous_count) as usize {
        let entry = if index < table.entry_count as usize {
            table.entries[index]
        } else {
            EMPTY_CONTRACT_TABLE_ENTRY
        };
        gkostd::mm::guest::write_words(
            base.wrapping_add(16 + index as u32 * ContractTableEntryV1::BYTE_LEN),
            &[
                entry.contract_handle,
                entry.entry_id,
                entry.target_id,
                entry.domain_id,
                entry.deploy_pid,
                entry.member_index,
            ],
        )
        .expect("CTT0 row reservation");
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    gkostd::mm::guest::write_u32(base, table.magic);
}

/// Invalidate every active transaction directory before constructing a new
/// candidate.
pub fn begin_root_directory_staging() {
    // Revoke publication before touching candidate storage. Old rows are
    // inaccessible while magic is zero and are cleared up to their high-water
    // mark when a new candidate is installed.
    gkostd::mm::guest::write_u32(ContractTableV1::reservation_address(), 0);
    STATE.with_mut(|state| {
        state.call_binding_count = 0;
        state.contract_count = 0;
        state.staged_binding_count = 0;
        state.staged_contract_count = 0;
        state.staged = false;
    });
}

/// Copy a validated member/CallBinding candidate while all active counts stay
/// zero. Publication is a separate, infallible boot step after Entry metadata
/// has validated every target `<ContractHandle, EntryID>`.
pub fn stage_root_directories(input: &TxExecutionInputV1<'static>) -> bool {
    STATE.with_mut(|state| {
        state.staged = false;
        state.staged_contract_count = 0;
        state.staged_binding_count = 0;
    });
    let contracts = input.header().contract_import_count;
    let bindings = input.header().call_binding_count;
    if crate::abi_suite::plan_root_enter(input).is_err()
        || contracts == 0
        || contracts as usize > CONTRACT_TABLE_MAX_ENTRIES
        || bindings as usize > MAX_CALL_BINDINGS
        || !validate_current_member_projection(input)
    {
        return false;
    }
    STATE.with_mut(|state| {
        for index in 0..contracts {
            let Some(contract) = input.contract_import(index) else {
                return false;
            };
            let Some(row) = crate::abi_suite::contract_row(input, index) else {
                return false;
            };
            state.staged_table.entries[index as usize] = row;
            state.call_binding_first[index as usize] = contract.call_binding_first;
            state.domain_load_handles[index as usize] = contract.domain_load_handle;
            state.member_base_offsets[index as usize] = contract.member_base_offset;
            state.initial_sp_offsets[index as usize] = contract.initial_sp_offset;
        }
        for index in 0..bindings {
            let Some(binding) = input.call_binding(index) else {
                return false;
            };
            state.call_bindings[index as usize] = binding;
        }
        crate::event_log::stage_catalog(input);
        state.staged_table.magic = kernel_abi::contract_table::CONTRACT_TABLE_MAGIC;
        state.staged_table.version = kernel_abi::contract_table::CONTRACT_TABLE_VERSION;
        state.staged_table.entry_count = contracts;
        state.staged_table.root_contract_handle = input.root_call().root_contract_handle;
        state.staged_binding_count = bindings;
        state.staged_contract_count = contracts;
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        state.staged = true;
        true
    })
}

/// Whether `contract_handle` belongs to the not-yet-published member candidate.
pub fn staged_has_contract_handle(contract_handle: u32) -> bool {
    if contract_handle == CONTRACT_HANDLE_INVALID {
        return false;
    }
    STATE.with(|state| state.staged && state.staged_table.has_contract_handle(contract_handle))
}

pub fn staged_root_directories_ready() -> bool {
    STATE.with(|state| state.staged)
}

/// Publish the already-validated CTT0 and CallBinding projections. This is
/// called only after Entry metadata reports a complete staged candidate.
pub fn publish_staged_root_directories() -> bool {
    STATE.with_mut(|state| {
        let contracts = state.staged_contract_count;
        let bindings = state.staged_binding_count;
        if !state.staged
            || !state.staged_table.is_valid()
            || state.staged_table.entry_count != contracts
            || contracts == 0
            || contracts as usize > CONTRACT_TABLE_MAX_ENTRIES
            || bindings as usize > MAX_CALL_BINDINGS
        {
            return false;
        }
        install(&state.staged_table, state.installed_contract_count);
        state.installed_contract_count = contracts;
        state.call_binding_count = bindings;
        state.contract_count = contracts;
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        state.staged = false;
        true
    })
}

/// Validate the current-design member projection without publishing Kernel state.
///
/// Shared TrustGroup V4 permits the first member to start at offset zero when the group
/// has no link prefix. Therefore `{base=0, sp>0}` is canonical, while the retired
/// `{0,0}` legacy single-image sentinel is forbidden on the Stable V1 path.
pub fn validate_current_member_projection(input: &TxExecutionInputV1<'_>) -> bool {
    let contracts = input.header().contract_import_count;
    if contracts == 0 || contracts as usize > CONTRACT_TABLE_MAX_ENTRIES {
        return false;
    }
    let mut index = 0;
    while index < contracts {
        let Some(current) = input.contract_import(index) else {
            return false;
        };
        if !member_coordinates_valid(&current) {
            return false;
        }
        let mut prior_index = 0;
        while prior_index < index {
            let Some(prior) = input.contract_import(prior_index) else {
                return false;
            };
            if !members_compatible(&prior, &current) {
                return false;
            }
            prior_index += 1;
        }
        index += 1;
    }
    true
}

fn member_coordinates_valid(contract: &kernel_abi::wire::ledger::ContractImportV1) -> bool {
    contract.domain_load_handle != 0
        && contract.initial_sp_offset != 0
        && kernel_abi::gate::plan_member_user_context(
            0,
            POOL_PROCESS_SLOT_STRIDE,
            contract.member_base_offset,
            contract.initial_sp_offset,
            0,
        )
        .is_ok()
}

fn members_compatible(
    prior: &kernel_abi::wire::ledger::ContractImportV1,
    current: &kernel_abi::wire::ledger::ContractImportV1,
) -> bool {
    prior.domain_load_handle != current.domain_load_handle
        || (prior.domain_id == current.domain_id
            && prior.member_index != current.member_index
            && prior.member_base_offset != current.member_base_offset)
}

/// Return the transaction-imported member coordinate pair for one contract.
///
/// A multi-member caller passes this pair to `plan_member_user_context`; it
/// must never combine these offsets with a catalog RVA or generic slot stack.
#[inline]
pub fn imported_member_layout(contract_handle: u32) -> Option<ImportedMemberLayout> {
    STATE.with(|state| {
        if contract_handle >= state.contract_count {
            return None;
        }
        Some(ImportedMemberLayout {
            member_base_offset: state.member_base_offsets[contract_handle as usize],
            initial_sp_offset: state.initial_sp_offsets[contract_handle as usize],
        })
    })
}

/// Opaque load-plan identity admitted with one `ContractImportV1`.
///
/// This deliberately exposes no member layout or Host address.  A missing
/// entry is an import failure at the caller; it must never fall back to a
/// catalog image-anchor when the transaction has already installed CTT0.
#[inline]
pub fn domain_load_handle_for_contract(contract_handle: u32) -> Option<u32> {
    STATE.with(|state| {
        if contract_handle >= state.contract_count {
            return None;
        }
        let handle = state.domain_load_handles[contract_handle as usize];
        (handle != 0).then_some(handle)
    })
}

/// Resolve `CallImportID` relative to the active caller's imported slice.
#[inline]
pub fn resolve_call_import(caller_contract_handle: u32, call_import_id: u32) -> Option<CallBindingImportV1> {
    STATE.with(|state| {
        if caller_contract_handle >= state.contract_count {
            return None;
        }
        let first = state.call_binding_first[caller_contract_handle as usize];
        let end = if caller_contract_handle + 1 < state.contract_count {
            state.call_binding_first[(caller_contract_handle + 1) as usize]
        } else {
            state.call_binding_count
        };
        let index = first.checked_add(call_import_id)?;
        if index >= end {
            return None;
        }
        Some(state.call_bindings[index as usize])
    })
}

/// Derive the caller member identity from the trusted trap provenance.
///
/// A `CallRequestV1` deliberately contains only a member-local import index.
/// The interpreter stamps the USER instruction address after proving that it
/// was fetched from the active View with U+X permission. Member bases are
/// immutable SlotBase-relative coordinates copied before root USER. Per T3/T6,
/// the member with the greatest base not exceeding `trap_pc` is the unique
/// source; the frame entry handle only selects the active sealed domain.
#[inline]
pub fn caller_contract_handle_for_trap(active_pid: u32, trap_pc: u32) -> u32 {
    if !is_valid_user_pid(active_pid) || trap_pc == 0 || trap_pc & 3 != 0 {
        return CONTRACT_HANDLE_INVALID;
    }
    let slot_base = gk_process_slot_base(active_pid);
    let slot_end = gk_slot_end(active_pid);
    if trap_pc < slot_base || trap_pc >= slot_end {
        return CONTRACT_HANDLE_INVALID;
    }

    let entry_handle = crate::frame_table::contract_handle_on_slot(active_pid);
    let Some(active_load_handle) = domain_load_handle_for_contract(entry_handle) else {
        return CONTRACT_HANDLE_INVALID;
    };

    STATE.with(|state| {
        let mut found = false;
        let mut best_base = 0u32;
        let mut best_handle = CONTRACT_HANDLE_INVALID;
        let mut handle = 0u32;
        while handle < state.contract_count {
            let load_handle = state.domain_load_handles[handle as usize];
            if load_handle == active_load_handle {
                let member_base = state.member_base_offsets[handle as usize];
                let Some(member_pc) = slot_base.checked_add(member_base) else {
                    return CONTRACT_HANDLE_INVALID;
                };
                if member_pc <= trap_pc {
                    if !found || member_base > best_base {
                        found = true;
                        best_base = member_base;
                        best_handle = handle;
                    } else if member_base == best_base {
                        return CONTRACT_HANDLE_INVALID;
                    }
                }
            }
            handle += 1;
        }
        if found { best_handle } else { CONTRACT_HANDLE_INVALID }
    })
}

/// Resolve `<handle, entry_id>` → table row.
#[inline]
pub fn resolve(contract_handle: u32, entry_id: u32) -> Option<ContractTableEntryV1> {
    if contract_handle == CONTRACT_HANDLE_INVALID {
        return None;
    }
    let count = active_entry_count()?;
    let mut index = 0;
    while index < count {
        let row = active_entry(index)?;
        if row.contract_handle == contract_handle {
            return Some(ContractTableEntryV1 { entry_id, ..row });
        }
        index += 1;
    }
    None
}

#[cfg(test)]
mod current_member_projection_tests {
    use super::*;

    fn import(
        domain_id: u32,
        member_index: u32,
        load_handle: u32,
        member_base_offset: u32,
        initial_sp_offset: u32,
    ) -> kernel_abi::wire::ledger::ContractImportV1 {
        kernel_abi::wire::ledger::ContractImportV1 {
            host_contract_record_handle: member_index + 1,
            domain_id,
            member_index,
            domain_load_handle: load_handle,
            entry_first: 0,
            call_binding_first: 0,
            create_type_set_ref: 0,
            bound_state_key_set_ref: 0,
            member_base_offset,
            initial_sp_offset,
        }
    }

    #[test]
    fn current_projection_accepts_a_zero_base_first_member_but_not_the_legacy_zero_pair() {
        let first = import(3, 0, 9, 0, 3 * 4096);
        assert!(member_coordinates_valid(&first));
        assert!(!member_coordinates_valid(&import(3, 0, 9, 0, 0)));
        assert!(!member_coordinates_valid(&import(3, 0, 9, 1, 3 * 4096)));
        assert!(!member_coordinates_valid(&import(
            3,
            0,
            9,
            0,
            POOL_PROCESS_SLOT_STRIDE + 16
        )));
    }

    #[test]
    fn current_projection_requires_unique_members_and_bases_inside_one_load_identity() {
        let first = import(3, 0, 9, 0, 3 * 4096);
        assert!(members_compatible(&first, &import(3, 1, 9, 3 * 4096, 6 * 4096)));
        assert!(!members_compatible(&first, &import(3, 0, 9, 3 * 4096, 6 * 4096)));
        assert!(!members_compatible(&first, &import(3, 1, 9, 0, 6 * 4096)));
        assert!(!members_compatible(&first, &import(4, 1, 9, 3 * 4096, 6 * 4096)));
        assert!(members_compatible(&first, &import(4, 0, 10, 0, 3 * 4096)));
    }
}
