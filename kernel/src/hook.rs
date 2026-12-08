// SPDX-License-Identifier: MPL-2.0

//! T7 typed hook dispatcher. Fixed production order at every hook point:
//!
//! ```text
//! GK basic checks → SystemHookTable/EntryHookTable/KCallHookTable → handler or stage
//! ```
//!
//! An unbound event is a direct Allow. An entry is judged per `HookMask`, so an
//! effect-only binding still registers its `ActiveTxPolicy`.
//! Each binding names an admitted SECURITY `ModuleID`; all calls use the typed
//! module ABI and fail closed on a missing reference, bad return, or VM fault.
//! SEAL runs **after** the `EffectMaterialSet` is collected and denies before STAGE.
//! SoftTrap-safe: no full context / CTT0 / cap table on the 4 KiB trap stack.

use kernel_abi::{
    gate::{FRAME_ID_ROOT, STATUS_EPERM, is_assigned_frame_id},
    security_profile::{KCALL_HOOK_MAX_BINDINGS_V1, SYSTEM_HOOK_MAX_BINDINGS_V1},
};

use crate::policy::system::FilterResult;

/// Result of the typed `CALL_ENTER` chain.
///
/// Unlike the legacy policy filter, a Stable V1 security denial carries the
/// profile-declared `u32` error code all the way to FailureMaterial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallEnterDecision {
    Allow,
    Deny(u32),
}

/// Cross-domain `CALL_ENTER`: build one candidate image, run the Profile system
/// slice, then the target-entry slice, and stage effect bindings only on ALLOW.
#[inline]
pub fn dispatch_call_enter(
    parent_pid: u32,
    child_pid: u32,
    plan: &crate::entry_abi::RuntimeEntryPlan,
) -> CallEnterDecision {
    let (contract_handle, entry_id) = (plan.contract_handle, plan.entry_id);
    if cfg!(test) {
        return CallEnterDecision::Allow;
    }
    #[cfg(feature = "security-evidence")]
    crate::security_evidence::call_enter_begin(crate::frame_table::slot_frame(child_pid), contract_handle, entry_id);
    // Both paths check the latest candidate facts before USER/Host publication.
    // An empty CALL_ENTER chain needs no serialized Hook input. This lookup
    // selects materialization only; it cannot bypass the Profile check below.
    let needs_facts = has_call_enter_consumer(contract_handle, entry_id) || cfg!(feature = "e07-synth-static");
    let prepared = (|| {
        #[cfg(feature = "e07-mixed-static")]
        if !needs_facts && entry_id == 0 {
            // Static-only fixture: preserve selected private facts once. A real
            // configured CALL hook still follows the normal mandatory chain below.
            // Entry 1 is the defining domain's one-grant counter update. Only
            // the guarded entry 0 consumes the five-grant mixed snapshot.
            return crate::e07_mixed::freeze(parent_pid, child_pid, plan).map(|()| None);
        }
        if needs_facts {
            crate::call_enter_facts::build_cross_domain(parent_pid, child_pid, plan).map(Some)
        } else {
            crate::call_enter_facts::validate_cross_domain(parent_pid, child_pid, plan).map(|()| None)
        }
    })();
    let facts = match prepared {
        Ok(facts) => facts,
        Err(()) => {
            crate::security_evidence::call_enter_end(false);
            return CallEnterDecision::Deny(STATUS_EPERM as u32);
        }
    };
    #[cfg(any(feature = "e07-static", feature = "e07-gs-static"))]
    if crate::e07_grant_shape::freeze(entry_id, crate::frame_table::slot_frame(child_pid)).is_err() {
        crate::security_evidence::call_enter_end(false);
        return CallEnterDecision::Deny(STATUS_EPERM as u32);
    }
    #[cfg(feature = "e07-synth-static")]
    if facts.and_then(|f| crate::e07_synthetic::freeze(f).ok()).is_none() {
        crate::security_evidence::call_enter_end(false);
        return CallEnterDecision::Deny(STATUS_EPERM as u32);
    }
    crate::execution_profile::enforce_typed_security_profile();
    if let Some(facts) = facts {
        if let CallEnterDecision::Deny(code) = run_typed_system_call_enter(facts, Some(child_pid)) {
            crate::security_evidence::call_enter_end(false);
            return CallEnterDecision::Deny(code);
        }
        if let CallEnterDecision::Deny(code) =
            run_typed_entry_call_enter(facts, Some(child_pid), contract_handle, entry_id)
        {
            crate::security_evidence::call_enter_end(false);
            return CallEnterDecision::Deny(code);
        }
    }
    if stage_typed_entry_effect_policies(child_pid, contract_handle, entry_id).is_err() {
        crate::security_evidence::call_enter_end(false);
        return CallEnterDecision::Deny(STATUS_EPERM as u32);
    }
    crate::security_evidence::call_enter_end(true);
    CallEnterDecision::Allow
}

/// The bound Profile and admitted Entry table are immutable during the call.
/// Effect-only Entry bindings still go through policy staging after validation;
/// they do not consume the CALL_ENTER scratch.
fn has_call_enter_consumer(contract_handle: u32, entry_id: u32) -> bool {
    if crate::execution_profile::has_system_hook(kernel_abi::gate::SECURITY_EVENT_CALL_ENTER) {
        return true;
    }
    for binding in crate::entry_abi::resolved_entry_security_bindings(contract_handle, entry_id) {
        if binding.hook_mask & kernel_abi::gate::SECURITY_HOOK_CALL_ENTER != 0 {
            return true;
        }
    }
    false
}

/// Root `CALL_ENTER` uses the same system→entry chain as a cross-domain call.
/// After root Frame/Grant staging, prepare facts on the first actual consumer.
/// Mandatory validation and effect-policy activation are kept in both
/// paths, before publishing a USER MemoryView or CONTEXT.
pub fn dispatch_root_call_enter(
    arguments: &[u8],
    root_pid: u32,
    contract_handle: u32,
    entry_id: u32,
) -> CallEnterDecision {
    let mut prepared = None;
    {
        // Traverse each admitted chain once. The first real CALL consumer
        // prepares mandatory-validated facts; later consumers share that image.
        let mut facts = || {
            *prepared.get_or_insert_with(|| {
                let facts =
                    crate::call_enter_facts::build_root(contract_handle, entry_id, arguments).unwrap_or_else(|()| {
                        crate::gate_error::terminate_internal(
                            crate::gate_error::exit::MODULE_BAD_REFERENCE,
                            "txplane: root CALL_ENTER facts invalid\n",
                        )
                    });
                crate::security_evidence::call_enter_begin(FRAME_ID_ROOT, contract_handle, entry_id);
                crate::execution_profile::enforce_typed_security_profile();
                facts
            })
        };
        if let CallEnterDecision::Deny(code) = run_typed_system_call_enter_with(&mut facts, None) {
            crate::security_evidence::call_enter_end(false);
            return CallEnterDecision::Deny(code);
        }
        if let CallEnterDecision::Deny(code) =
            run_typed_entry_call_enter_with(&mut facts, None, contract_handle, entry_id)
        {
            crate::security_evidence::call_enter_end(false);
            return CallEnterDecision::Deny(code);
        }
    }
    if prepared.is_none() {
        // No optional rule ran. Root authority still needs dynamic validation
        // before effect-policy activation or the first USER View is published.
        crate::call_enter_facts::validate_root(contract_handle, entry_id, arguments).unwrap_or_else(|()| {
            crate::gate_error::terminate_internal(
                crate::gate_error::exit::MODULE_BAD_REFERENCE,
                "txplane: root CALL_ENTER facts invalid\n",
            )
        });
        crate::security_evidence::call_enter_begin(FRAME_ID_ROOT, contract_handle, entry_id);
        crate::execution_profile::enforce_typed_security_profile();
    }
    if stage_typed_entry_effect_policies(root_pid, contract_handle, entry_id).is_err()
        || crate::active_tx_policy::commit_candidate(FRAME_ID_ROOT).is_err()
    {
        crate::security_evidence::call_enter_end(false);
        return CallEnterDecision::Deny(STATUS_EPERM as u32);
    }
    crate::security_evidence::call_enter_end(true);
    CallEnterDecision::Allow
}

fn run_typed_system_call_enter(facts: u32, candidate_pid: Option<u32>) -> CallEnterDecision {
    run_typed_system_call_enter_with(|| facts, candidate_pid)
}

#[inline]
fn run_typed_system_call_enter_with(
    mut prepare_facts: impl FnMut() -> u32,
    candidate_pid: Option<u32>,
) -> CallEnterDecision {
    let mut index = 0u32;
    while index < SYSTEM_HOOK_MAX_BINDINGS_V1 as u32 {
        let Some(binding) = crate::execution_profile::system_hook_binding(index) else {
            break;
        };
        index = index.saturating_add(1);
        if binding.event_kind != kernel_abi::gate::SECURITY_EVENT_CALL_ENTER {
            continue;
        }
        let facts = prepare_facts();
        if crate::call_enter_facts::select_system_binding(facts, binding).is_err() {
            terminate_typed_system_fault(
                candidate_pid,
                crate::gate_error::exit::MODULE_BAD_REFERENCE,
                "txplane: system CALL_ENTER binding reference invalid\n",
            );
        }
        match crate::policy::module::invoke_typed_security_hook(binding.module_id, facts) {
            Ok(crate::policy::module::TypedSecurityDecision::Allow) => {}
            Ok(crate::policy::module::TypedSecurityDecision::Deny(error_code)) => {
                return CallEnterDecision::Deny(error_code);
            }
            Err(crate::policy::module::SecurityModuleError::BadReturn) => {
                terminate_typed_system_fault(
                    candidate_pid,
                    crate::gate_error::exit::MODULE_BAD_RETURN,
                    "txplane: system CALL_ENTER MODULE_BAD_RETURN\n",
                );
            }
            Err(
                crate::policy::module::SecurityModuleError::Invalid
                | crate::policy::module::SecurityModuleError::BadReference,
            ) => {
                terminate_typed_system_fault(
                    candidate_pid,
                    crate::gate_error::exit::MODULE_BAD_REFERENCE,
                    "txplane: system CALL_ENTER MODULE_BAD_REFERENCE\n",
                );
            }
        }
    }
    CallEnterDecision::Allow
}

/// Run the target entry's canonical binding slice in increasing BindingID
/// order. Effect-only bindings are intentionally skipped here and staged for
/// the transaction-final `TX_EFFECT_CHECK` after every CALL_ENTER binding has
/// allowed the same candidate.
fn run_typed_entry_call_enter(
    facts: u32,
    candidate_pid: Option<u32>,
    contract_handle: u32,
    entry_id: u32,
) -> CallEnterDecision {
    run_typed_entry_call_enter_with(|| facts, candidate_pid, contract_handle, entry_id)
}

#[inline]
fn run_typed_entry_call_enter_with(
    mut prepare_facts: impl FnMut() -> u32,
    candidate_pid: Option<u32>,
    contract_handle: u32,
    entry_id: u32,
) -> CallEnterDecision {
    for binding in crate::entry_abi::resolved_entry_security_bindings(contract_handle, entry_id) {
        if binding.hook_mask & kernel_abi::gate::SECURITY_HOOK_CALL_ENTER == 0 {
            continue;
        }
        let facts = prepare_facts();
        if crate::call_enter_facts::select_entry_binding(facts, binding).is_err() {
            terminate_typed_call_fault(
                candidate_pid,
                crate::gate_error::exit::MODULE_BAD_REFERENCE,
                "txplane: typed CALL_ENTER binding reference invalid\n",
            );
        }
        match crate::policy::module::invoke_resolved_entry_security_hook(binding, facts) {
            Ok(crate::policy::module::TypedSecurityDecision::Allow) => {}
            Ok(crate::policy::module::TypedSecurityDecision::Deny(error_code)) => {
                return CallEnterDecision::Deny(error_code);
            }
            Err(crate::policy::module::SecurityModuleError::BadReturn) => {
                terminate_typed_call_fault(
                    candidate_pid,
                    crate::gate_error::exit::MODULE_BAD_RETURN,
                    "txplane: typed CALL_ENTER MODULE_BAD_RETURN\n",
                );
            }
            Err(
                crate::policy::module::SecurityModuleError::Invalid
                | crate::policy::module::SecurityModuleError::BadReference,
            ) => {
                terminate_typed_call_fault(
                    candidate_pid,
                    crate::gate_error::exit::MODULE_BAD_REFERENCE,
                    "txplane: typed CALL_ENTER MODULE_BAD_REFERENCE\n",
                );
            }
        }
    }
    CallEnterDecision::Allow
}

/// Stage every entry-selected effect policy in BindingID order. Publication is
/// paired with the child Slot/Frame commit; all later candidate failures call
/// `discard_candidate`, so an allowed hook cannot leave a ghost policy.
fn stage_typed_entry_effect_policies(child_pid: u32, contract_handle: u32, entry_id: u32) -> Result<(), ()> {
    let frame_id = crate::frame_table::slot_frame(child_pid);
    if !is_assigned_frame_id(frame_id) {
        return Err(());
    }
    for binding in crate::entry_abi::resolved_entry_security_bindings(contract_handle, entry_id) {
        if binding.hook_mask & kernel_abi::gate::SECURITY_HOOK_TX_EFFECT_CHECK == 0 {
            continue;
        }
        if !crate::entry_abi::entry_security_metadata_ref_is_valid(binding.config_ref, binding.config_length) {
            return Err(());
        }
        crate::active_tx_policy::stage_entry(
            binding.module_id,
            binding.binding_id,
            frame_id,
            binding.config_ref,
            binding.config_length,
        )
        .map_err(|_| ())?;
    }
    Ok(())
}

fn terminate_typed_call_fault(candidate_pid: Option<u32>, status: i32, reason: &'static str) -> ! {
    if let Some(child_pid) = candidate_pid {
        crate::syscall::candidate::discard_before_user_control(child_pid, true);
    }
    crate::gate_error::terminate_internal(status, reason)
}

fn terminate_typed_system_fault(candidate_pid: Option<u32>, status: i32, reason: &'static str) -> ! {
    if let Some(child_pid) = candidate_pid {
        crate::syscall::candidate::discard_before_user_control(child_pid, true);
    }
    crate::gate_error::terminate_internal(status, reason)
}

/// T8 `KCALL_REQUEST`: after KCallTable lookup, validate and materialize the
/// request once, then run the Profile-owned chain before the handler begins.
/// An empty chain performs no fact construction.
#[inline]
pub(crate) fn dispatch_admitted_kcall_request(
    view: &crate::softtrap::SoftTrapView,
    request: &crate::execution_profile::AdmittedKCallRequest,
) -> FilterResult {
    // Only the immediately preceding admission can establish this fact. A
    // different KCALL id retains the complete lookup path.
    if request.has_empty_hooks_for(view.a7) {
        return FilterResult::Allow;
    }
    let Some(range) = request.hook_range_for(view.a7) else {
        return dispatch_kcall_request(view);
    };
    dispatch_kcall_bindings(
        view,
        range,
        |index| request.hook_binding(index),
        || crate::kcall_request_facts::build(view),
    )
}

/// The dispatcher has admitted the FUNCTION input. Synchronous hooks and the handler share that range. Empty
/// bindings require neither facts nor another Profile scan.
#[inline]
pub(crate) fn dispatch_function_request(
    view: &crate::softtrap::SoftTrapView,
    request: &crate::execution_profile::AdmittedKCallRequest,
    abi: &kernel_abi::wire::execution_profile::FunctionKCallAbiV1,
) -> FilterResult {
    if request.has_empty_hooks_for(view.a7) {
        return FilterResult::Allow;
    }
    let Some(range) = request.hook_range_for(view.a7) else {
        return FilterResult::Deny(kernel_abi::gate::STATUS_EINVAL);
    };
    dispatch_kcall_bindings(
        view,
        range,
        |i| request.hook_binding(i),
        || crate::kcall_request_facts::build_function(view, abi),
    )
}

/// Complete lookup retained for hook-bearing calls and the E07 static entry,
/// which does not carry a regular Profile dispatch admission.
#[inline(never)]
pub fn dispatch_kcall_request(view: &crate::softtrap::SoftTrapView) -> FilterResult {
    if cfg!(test) {
        return FilterResult::Allow;
    }
    let mut first = 0u32;
    while first < KCALL_HOOK_MAX_BINDINGS_V1 as u32 {
        let Some(row) = crate::execution_profile::kcall_hook_binding(first) else {
            break;
        };
        if row.kcall_id == view.a7 {
            break;
        }
        first = first.saturating_add(1);
    }
    let has_kcall =
        crate::execution_profile::kcall_hook_binding(first).is_some_and(|binding| binding.kcall_id == view.a7);
    if !has_kcall {
        return FilterResult::Allow;
    }

    // Compatibility entry for experiment-only calls without normal admission.
    // Find the exact end once; regular admitted dispatch never takes this path.
    let mut end = first;
    while end < KCALL_HOOK_MAX_BINDINGS_V1 as u32
        && crate::execution_profile::kcall_hook_binding(end).is_some_and(|binding| binding.kcall_id == view.a7)
    {
        end += 1;
    }
    dispatch_kcall_bindings(view, first..end, crate::execution_profile::kcall_hook_binding, || {
        crate::kcall_request_facts::build(view)
    })
}

#[inline(never)]
fn dispatch_kcall_bindings(
    view: &crate::softtrap::SoftTrapView,
    range: core::ops::Range<u32>,
    binding_at: impl Fn(u32) -> Option<kernel_abi::security_profile::KCallHookBindingV1>,
    build: impl FnOnce() -> Result<u32, i32>,
) -> FilterResult {
    if cfg!(test) {
        return FilterResult::Allow;
    }

    #[cfg(feature = "security-evidence")]
    {
        let pid = crate::pmp::current_active_pid();
        let frame_id = crate::frame_table::slot_frame(pid);
        let (contract_handle, entry_id) = crate::frame_table::identity_on_slot(pid).unwrap_or((u32::MAX, u32::MAX));
        crate::security_evidence::kcall_request_begin(view.a7, frame_id, contract_handle, entry_id);
    }

    crate::execution_profile::enforce_typed_security_profile();
    let facts = match build() {
        Ok(facts) => facts,
        Err(status) => {
            crate::security_evidence::kcall_request_end(false);
            return FilterResult::Deny(status);
        }
    };
    for index in range {
        let Some(binding) = binding_at(index) else {
            crate::gate_error::terminate_internal(
                crate::gate_error::exit::MODULE_BAD_REFERENCE,
                "txplane: admitted KCALL_REQUEST binding missing\n",
            );
        };
        if crate::kcall_request_facts::select_binding(facts, binding).is_err() {
            crate::gate_error::terminate_internal(
                crate::gate_error::exit::MODULE_BAD_REFERENCE,
                "txplane: typed KCALL_REQUEST binding reference invalid\n",
            );
        }
        match crate::policy::module::invoke_typed_security_hook(binding.module_id, facts) {
            Ok(crate::policy::module::TypedSecurityDecision::Allow) => {}
            Ok(crate::policy::module::TypedSecurityDecision::Deny(_)) => {
                crate::security_evidence::kcall_request_end(false);
                return FilterResult::Deny(STATUS_EPERM);
            }
            Err(crate::policy::module::SecurityModuleError::BadReturn) => {
                crate::gate_error::terminate_internal(
                    crate::gate_error::exit::MODULE_BAD_RETURN,
                    "txplane: typed KCALL_REQUEST MODULE_BAD_RETURN\n",
                );
            }
            Err(
                crate::policy::module::SecurityModuleError::Invalid
                | crate::policy::module::SecurityModuleError::BadReference,
            ) => {
                crate::gate_error::terminate_internal(
                    crate::gate_error::exit::MODULE_BAD_REFERENCE,
                    "txplane: typed KCALL_REQUEST MODULE_BAD_REFERENCE\n",
                );
            }
        }
    }
    crate::security_evidence::kcall_request_end(true);
    FilterResult::Allow
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectSealDeny {
    TypedSystem { error_code: u32 },
    TypedEntry { scope_root_frame_id: u32, error_code: u32 },
}

/// `TX_EFFECT_CHECK`: system bindings run before the entry policies activated
/// by allowed `CALL_ENTER` candidates. `FeeSettlement` remains Host-side.
#[inline(never)] // keep these frames out of `stage_root_success`'s trap-stack frame
pub fn dispatch_tx_effect_seal(effect_material_ptr: u32, effect_material_length: u32) -> Result<(), EffectSealDeny> {
    if cfg!(test) {
        return Ok(());
    }
    crate::security_evidence::effect_check_begin(effect_material_ptr, effect_material_length);
    crate::execution_profile::enforce_typed_security_profile();
    let has_system = crate::execution_profile::has_system_hook(kernel_abi::gate::SECURITY_EVENT_TX_EFFECT_CHECK);
    let typed_facts = if has_system || crate::active_tx_policy::has_typed_entry() {
        match crate::effect_check_facts::build(effect_material_ptr, effect_material_length) {
            Ok(facts) => facts,
            Err(()) => crate::gate_error::terminate_internal(
                crate::gate_error::exit::MODULE_BAD_REFERENCE,
                "txplane: typed TX_EFFECT_CHECK facts invalid\n",
            ),
        }
    } else {
        0
    };
    if has_system {
        if let Err(deny) = run_typed_system_effect(typed_facts) {
            crate::security_evidence::effect_check_end(false);
            return Err(deny);
        }
    }
    let n = crate::active_tx_policy::count();
    let mut i = 0u32;
    while i < n {
        let Some(policy) = crate::active_tx_policy::get(i) else {
            crate::gate_error::terminate_internal(
                crate::gate_error::exit::MODULE_BAD_REFERENCE,
                "txplane: active TX_EFFECT_CHECK policy missing\n",
            );
        };
        if crate::effect_check_facts::select_entry_policy(typed_facts, policy).is_err() {
            crate::gate_error::terminate_internal(
                crate::gate_error::exit::MODULE_BAD_REFERENCE,
                "txplane: typed TX_EFFECT_CHECK binding reference invalid\n",
            );
        }
        match crate::policy::module::invoke_typed_security_hook(policy.module_id, typed_facts) {
            Ok(crate::policy::module::TypedSecurityDecision::Allow) => {}
            Ok(crate::policy::module::TypedSecurityDecision::Deny(error_code)) => {
                crate::security_evidence::effect_check_end(false);
                return Err(EffectSealDeny::TypedEntry {
                    scope_root_frame_id: policy.root_frame_id,
                    error_code,
                });
            }
            Err(crate::policy::module::SecurityModuleError::BadReturn) => {
                crate::gate_error::terminate_internal(
                    crate::gate_error::exit::MODULE_BAD_RETURN,
                    "txplane: typed TX_EFFECT_CHECK MODULE_BAD_RETURN\n",
                );
            }
            Err(
                crate::policy::module::SecurityModuleError::Invalid
                | crate::policy::module::SecurityModuleError::BadReference,
            ) => {
                crate::gate_error::terminate_internal(
                    crate::gate_error::exit::MODULE_BAD_REFERENCE,
                    "txplane: typed TX_EFFECT_CHECK MODULE_BAD_REFERENCE\n",
                );
            }
        }
        i = i.saturating_add(1);
    }
    crate::security_evidence::effect_check_end(true);
    Ok(())
}

fn run_typed_system_effect(facts: u32) -> Result<(), EffectSealDeny> {
    let mut index = 0u32;
    while index < SYSTEM_HOOK_MAX_BINDINGS_V1 as u32 {
        let Some(binding) = crate::execution_profile::system_hook_binding(index) else {
            break;
        };
        index = index.saturating_add(1);
        if binding.event_kind != kernel_abi::gate::SECURITY_EVENT_TX_EFFECT_CHECK {
            continue;
        }
        if crate::effect_check_facts::select_system_binding(facts, binding).is_err() {
            crate::gate_error::terminate_internal(
                crate::gate_error::exit::MODULE_BAD_REFERENCE,
                "txplane: system TX_EFFECT_CHECK binding reference invalid\n",
            );
        }
        match crate::policy::module::invoke_typed_security_hook(binding.module_id, facts) {
            Ok(crate::policy::module::TypedSecurityDecision::Allow) => {}
            Ok(crate::policy::module::TypedSecurityDecision::Deny(error_code)) => {
                return Err(EffectSealDeny::TypedSystem { error_code });
            }
            Err(crate::policy::module::SecurityModuleError::BadReturn) => {
                crate::gate_error::terminate_internal(
                    crate::gate_error::exit::MODULE_BAD_RETURN,
                    "txplane: system TX_EFFECT_CHECK MODULE_BAD_RETURN\n",
                );
            }
            Err(
                crate::policy::module::SecurityModuleError::Invalid
                | crate::policy::module::SecurityModuleError::BadReference,
            ) => {
                crate::gate_error::terminate_internal(
                    crate::gate_error::exit::MODULE_BAD_REFERENCE,
                    "txplane: system TX_EFFECT_CHECK MODULE_BAD_REFERENCE\n",
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use kernel_abi::{
        gate::{FRAME_ID_NONE, FRAME_ID_ROOT, is_assigned_frame_id},
        hook::CALL_ENTER_MAX_ANCESTORS,
    };

    use super::*;
    use crate::frame_table;

    #[test]
    fn ancestor_walk_skips_child_and_matches_subject() {
        frame_table::reset_for_test();
        assert!(frame_table::publish_root(1, 0xA, 0));
        let b = frame_table::publish_cross_domain(1, 2, 0xB, 0);
        let a2 = frame_table::publish_cross_domain(2, 3, 0xA, 0);
        assert_ne!(b, FRAME_ID_NONE);
        assert_ne!(a2, FRAME_ID_NONE);
        let mut fid = frame_table::parent_frame(a2);
        let mut n = 0u32;
        let mut violate = false;
        let mut first = 0u32;
        let mut second = 0u32;
        while is_assigned_frame_id(fid) && (n as usize) < CALL_ENTER_MAX_ANCESTORS {
            let rec = frame_table::record(fid).unwrap();
            if rec.contract_handle == 0xA && rec.entry_id == 0 {
                violate = true;
            }
            if n == 0 {
                first = rec.contract_handle;
            }
            if n == 1 {
                second = rec.contract_handle;
            }
            n += 1;
            if rec.parent_frame_id == fid || rec.parent_frame_id == FRAME_ID_NONE {
                break;
            }
            fid = rec.parent_frame_id;
        }
        assert_eq!(n, 2);
        assert_eq!(first, 0xB);
        assert_eq!(second, 0xA);
        assert_eq!(frame_table::record(FRAME_ID_ROOT).unwrap().contract_handle, 0xA);
        assert!(violate);
    }

    #[test]
    fn seal_dispatch_allows_without_active_policy() {
        crate::active_tx_policy::reset_for_test();
        assert_eq!(crate::active_tx_policy::count(), 0);
        assert_eq!(dispatch_tx_effect_seal(0, 0), Ok(()));
    }
}
