// SPDX-License-Identifier: MPL-2.0

//! TxPlane boot: import → ContractTable → paper SlotID 0 → T2 envelope → USER.
//!
//! Unique guest `main` entry ([`run`]). KCALL table profile is selected separately.

use kernel_abi::{
    gate::{CallEnvelopeV1, plan_member_user_context},
    layout::{KERNEL_SPAWN_ADDRESS_SPACE_V1, gk::gk_process_slot_base},
};

use crate::{
    abi_suite::{TxExecutionInputV1, entry_envelope_regs, plan_root_enter},
    boot::oprs,
    contract_table, frame_table,
    gate_error::{self, exit},
    hcall::{import_and_validate_or_halt, resume_boot_user},
    pmp, resource_ledger, slot_alloc,
};

fn halt(msg: &'static str) -> ! {
    gate_error::terminate_internal(exit::NEST_OR_BOOT, msg);
}

/// Import once, install CTT0 from the input (not DCT0), prepare SlotID 0, enter USER.
pub fn run() -> ! {
    crate::capacity_observation::init();
    crate::security_evidence::init();
    crate::boot::verify_kernel_entry_config_ssot();
    crate::boot::verify_txplane_geometry_seal();
    crate::policy::hook::validate_at_seal();
    let input = import_and_validate_or_halt();
    crate::coin::begin_transaction(input);
    // 7e: the tx now has its configuration; nothing may swap a hook/module table.
    crate::execution_profile::bind_for_transaction();
    prepare_root_directories(input);
    import_root_entry_metadata(input);
    publish_root_directories();
    enter_root(input);
}

/// Build transaction directories as an unpublished candidate. The complete
/// directory candidate stays in private storage throughout admission; the
/// fixed 4 KiB Kernel service stack only carries individual rows.
#[inline(never)]
fn prepare_root_directories(input: TxExecutionInputV1<'static>) {
    contract_table::begin_root_directory_staging();
    crate::entry_abi::begin_root_entry_staging();
    if !contract_table::stage_root_directories(&input) {
        gate_error::terminate_internal(exit::IMPORT_TX, "txplane: bad call binding/member projection import\n");
    }
}

/// Stage metadata only after directory construction has returned and released
/// its table/planning temporaries.
#[inline(never)]
fn import_root_entry_metadata(input: TxExecutionInputV1<'static>) {
    match crate::entry_abi::import_from_tx_input(input) {
        Ok(true) => {}
        Ok(false) => gate_error::terminate_internal(exit::IMPORT_TX, "txplane: missing entry metadata candidate\n"),
        // The metadata bytes were delivered through `HCALL_STATE_IMPORT_TX`.
        // A structurally canonical but semantically inadmissible entry binding
        // is therefore an import-boundary rejection, not a generic boot fault.
        // This preserves the root-before-USER invariant and gives Host/V&V a
        // stable failure class while the full binding dispatcher is pending.
        Err(()) => gate_error::terminate_internal(exit::IMPORT_TX, "txplane: bad entry metadata import\n"),
    }
}

#[inline(never)]
fn publish_root_directories() {
    if !contract_table::staged_root_directories_ready() || !crate::entry_abi::staged_root_entries_ready() {
        gate_error::terminate_internal(exit::IMPORT_TX, "txplane: incomplete root directory candidate\n");
    }
    // Boot is single-hart and USER does not exist yet. CTT0/CallBinding rows
    // become valid first; Entry active flags are the final publication word.
    if !contract_table::publish_staged_root_directories() || !crate::entry_abi::publish_staged_root_entries() {
        gate_error::terminate_internal(exit::IMPORT_TX, "txplane: root directory candidate publish failed\n");
    }
}

fn enter_root(input: TxExecutionInputV1<'static>) -> ! {
    let plan = match plan_root_enter(&input) {
        Ok(p) => p,
        Err(_) => halt("txplane: cannot plan root enter\n"),
    };
    // T7 §3.2: fixed visibility is a non-bypassable lower bound and is
    // checked before object materialization, root Slot/View/Frame publication,
    // or any configurable security module.  A transaction root has no caller
    // identity, so CALLER_SET cannot admit it.
    if !crate::entry_abi::root_visibility_allows(plan.root_contract_handle, plan.entry_id) {
        gate_error::terminate_policy_deny("txplane: root entry visibility denied\n");
    }
    crate::object_table::materialize_from_input(&input, 0);

    let root_pid = plan.root_pid;
    slot_alloc::init_for_paper_root();

    let slot_base = gk_process_slot_base(root_pid);
    let slot_span = KERNEL_SPAWN_ADDRESS_SPACE_V1.slot_span;
    let root_import = match input.contract_import(plan.root_contract_handle) {
        Some(import) => import,
        None => halt("txplane: missing root import\n"),
    };
    let (root_member_base, root_initial_sp) = crate::abi_suite::contract_member_layout(root_import);
    let external_entry_offset =
        match crate::entry_abi::external_entry_offset_for(plan.root_contract_handle, plan.entry_id) {
            Some(offset) => offset,
            None => halt("txplane: missing root entry metadata\n"),
        };
    let user = match plan_member_user_context(
        slot_base,
        slot_span,
        root_member_base,
        root_initial_sp,
        external_entry_offset,
    ) {
        Ok(context) => context,
        Err(_) => halt("txplane: bad member PC/SP layout\n"),
    };

    if pmp::activate(root_pid).is_err() {
        halt("txplane: activate root slot failed\n");
    }
    // Root activation consumes the opaque load-plan identity imported with the
    // root ContractImport.  Do not re-derive it from the legacy root image.
    let root_load_handle = crate::abi_suite::contract_runtime_handle(root_import);
    oprs::init_boot();
    if !frame_table::publish_root(root_pid, plan.root_contract_handle, plan.entry_id) {
        halt("txplane: frame_root_publish_fail\n");
    }
    resource_ledger::init_root(root_pid);
    if let crate::hook::CallEnterDecision::Deny(error_code) =
        crate::hook::dispatch_root_call_enter(input.root_args(), root_pid, plan.root_contract_handle, plan.entry_id)
    {
        gate_error::terminate_security_deny(error_code, "txplane: root CALL_ENTER denied\n");
    }

    // Only an allowed root candidate may publish its USER MemoryView. Module
    // code above runs in the Kernel window with CurrentSlot set, but no USER
    // CONTEXT or user-visible view exists yet.
    let root_view = crate::hcall::try_ensure_slot_user_view_for_sealed_domain_load(root_pid, root_load_handle);
    if let Err(error) = root_view {
        let reason = match error {
            crate::hcall::MemoryViewError::InvalidPid => "txplane: root MEMORY invalid pid\n",
            crate::hcall::MemoryViewError::LayoutInvalid => "txplane: root MEMORY invalid layout\n",
            crate::hcall::MemoryViewError::EmptyViewId => "txplane: root MEMORY empty view id\n",
            crate::hcall::MemoryViewError::HcallInvalidArgument => "txplane: root MEMORY hcall invalid argument\n",
            crate::hcall::MemoryViewError::HcallInvalidHandle => "txplane: root MEMORY hcall invalid handle\n",
            crate::hcall::MemoryViewError::HcallOutOfBounds => "txplane: root MEMORY hcall out of bounds\n",
            crate::hcall::MemoryViewError::HcallPermissionDenied => "txplane: root MEMORY hcall permission denied\n",
            crate::hcall::MemoryViewError::HcallResourceExhausted => "txplane: root MEMORY hcall resource exhausted\n",
            crate::hcall::MemoryViewError::HcallNotFound => "txplane: root MEMORY hcall load not found\n",
            crate::hcall::MemoryViewError::HcallConflict => "txplane: root MEMORY hcall conflict\n",
            crate::hcall::MemoryViewError::BatchFailed => "txplane: root MEMORY batch failed\n",
            crate::hcall::MemoryViewError::ResponseInvalid => "txplane: root MEMORY response invalid\n",
            crate::hcall::MemoryViewError::MemberRegionCountInvalid => {
                "txplane: root MEMORY member-region count invalid\n"
            }
            crate::hcall::MemoryViewError::MemberRegionMissing => "txplane: root MEMORY member-region missing\n",
            crate::hcall::MemoryViewError::MemberRegionSetInvalid => "txplane: root MEMORY member-region set invalid\n",
            crate::hcall::MemoryViewError::MemberRegionOutOfSlot => "txplane: root MEMORY member-region outside slot\n",
            crate::hcall::MemoryViewError::SpanListInvalid => "txplane: root MEMORY span list invalid\n",
        };
        gate_error::terminate_internal(exit::MEMORY_HCALL, reason);
    }
    if crate::grant::converge_grant_view().is_err() {
        halt("txplane: grant projection failed\n");
    }

    let packet_len = CallEnvelopeV1::BYTE_LEN.saturating_add(plan.args_length);
    let (envelope, entry_sp) = entry_envelope_regs(
        root_pid,
        slot_base,
        user.user_sp,
        packet_len,
        plan.member_index,
        plan.entry_id,
    )
    .unwrap_or_else(|()| halt("txplane: root envelope does not fit entry stack\n"));
    let env_base = envelope.ptr;
    gkostd::mm::guest::write_u32(env_base, CallEnvelopeV1::root().caller_contract_handle);
    let args = input.root_args();
    if plan.args_length > kernel_abi::resource_ledger::MAX_CALL_DATA_BYTES {
        halt("txplane: root input byte limit exceeded\n");
    }
    if !args.is_empty() && gkostd::mm::guest::copy_out(env_base.wrapping_add(CallEnvelopeV1::BYTE_LEN), args).is_err() {
        halt("txplane: root argument copy overflow\n");
    }
    // OPT-010 §11.3: root transaction input is admitted by its own value-byte
    // limit, not charged again as an inter-frame CALL. Child CALL/RETURN and
    // the actual root result staging copy retain their cumulative charges.
    if crate::object_table::write_root_argument_views(
        &input,
        env_base.wrapping_add(CallEnvelopeV1::BYTE_LEN),
        plan.args_length,
    )
    .is_err()
    {
        halt("txplane: root object view projection failed\n");
    }
    resume_boot_user(user.next_pc, entry_sp, 0, 0, envelope);
}
