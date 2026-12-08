// SPDX-License-Identifier: MPL-2.0

//! In-kernel PIC modules: Host-stamped [`LoadedKernelModuleTableL2`], GK `jalr`, transaction Gas.
//!
//! Same Module ABI for Grant policies (T57 5e, `kind = POLICY`) and security
//! hooks (7d, `kind = SECURITY`); only the `a0` context differs. SoftTrap-safe:
//! per-row reads only.

use kernel_abi::{
    gate::SecurityHookOutputV1,
    kernel_module::{
        FUNCTION_MODULE_ABI_V1, KERNEL_MODULE_FLAG_PRESENT, KERNEL_MODULE_KIND_POLICY, KERNEL_MODULE_KIND_SECURITY,
        LOADED_KERNEL_MODULE_TABLE_L2_MAGIC, LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES,
        LOADED_KERNEL_MODULE_TABLE_L2_VERSION, LoadedKernelModuleEntryL2, LoadedKernelModuleTableL2,
    },
    l2::kernel_module_validation::{validate_grant_policy_input, validate_grant_policy_output},
    wire::kernel_module::{GrantPolicyInputV1, GrantPolicyOutputV1},
};
#[cfg(test)]
use kernel_abi::{
    l2::kernel_module_validation::{validate_grant_mapping_input, validate_grant_mapping_output},
    wire::kernel_module::{GrantMappingInputV1, GrantMappingOutputV1},
};

use crate::grant::GrantError;

/// SECURITY PIC failure class visible to the hook dispatcher.
///
/// A malformed descriptor/image remains a fail-closed hook refusal, while a
/// module that *did* return through the trampoline but violated the frozen
/// return ABI is a control-plane fault (`MODULE_BAD_RETURN`).  VM-enforced
/// entry/RA/stack/image faults never reach this enum: the interpreter stops
/// before control can return to GK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SecurityModuleError {
    Invalid,
    BadReturn,
    BadReference,
}

/// Canonical result of the frozen 44-byte-input / 8-byte-output Security
/// Module ABI.  The current F2 profile admits one stable semantic-deny code;
/// a future Profile error directory must replace this singleton check rather
/// than widening it implicitly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TypedSecurityDecision {
    Allow,
    Deny(u32),
}

/// Invoke a Profile-resolved FUNCTION export with the frozen register ABI.
///
/// Address ownership and descriptor/image integrity are checked by
/// `execution_profile_v4` immediately before this call. The raw two-word
/// result is deliberately decoded by the KCALL dispatcher, which owns the
/// active Function ABI and error bitmap.
pub(crate) fn invoke_function_export(
    handler_va: u32,
    entry: LoadedKernelModuleEntryL2,
    request_ptr: u32,
    request_len: u32,
    result_ptr: u32,
    result_capacity: u32,
) -> Option<(u32, u32)> {
    if entry.kind != kernel_abi::kernel_module::KERNEL_MODULE_KIND_FUNCTION
        || entry.abi_version != FUNCTION_MODULE_ABI_V1
        || entry.stack_budget > kernel_abi::kernel_module::KERNEL_MODULE_STACK_SIZE
    {
        return None;
    }
    let module = sealed_tcb_module(handler_va, entry)?;
    Some(gkostd::module::enter_function(
        module,
        request_ptr,
        request_len,
        result_ptr,
        result_capacity,
    ))
}

/// Invoke an entry-selected module with the latest typed Security Hook ABI.
///
/// Unlike the legacy `CallEnterContext` adapter, `a0` points at the immutable
/// typed event and `a1` at an independently cleared 8-byte output.  A nonzero
/// return or any non-canonical output is a trusted-module fault.
#[inline(never)]
pub(crate) fn invoke_typed_security_hook(
    module_id: u32,
    facts_va: u32,
) -> Result<TypedSecurityDecision, SecurityModuleError> {
    if crate::execution_profile::has_security_providers() {
        let index = crate::security_provider::provider_index(module_id).ok_or(SecurityModuleError::BadReference)?;
        return crate::security_provider::invoke(index, facts_va);
    }
    let entry = lookup_unscoped_security_entry(module_id).ok_or(SecurityModuleError::Invalid)?;
    invoke_security_entry(entry, facts_va)
}

/// Entry import already resolved this immutable loaded-directory row. Consume
/// that resolution rather than searching the directory again for each binding.
pub(crate) fn invoke_resolved_entry_security_hook(
    binding: crate::entry_abi::ResolvedEntrySecurityBinding,
    facts_va: u32,
) -> Result<TypedSecurityDecision, SecurityModuleError> {
    crate::execution_profile::enforce_typed_security_profile();
    if crate::execution_profile::has_security_providers() {
        return crate::security_provider::invoke(binding.module_row, facts_va);
    }
    if binding.module_row as usize >= LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES {
        return Err(SecurityModuleError::Invalid);
    }
    let address = LoadedKernelModuleTableL2::reservation_address()
        + 16
        + binding.module_row * size_of::<LoadedKernelModuleEntryL2>() as u32;
    let entry = read_loaded_entry(address);
    debug_assert_eq!(entry.module_id, binding.module_id);
    debug_assert_eq!(entry.kind, KERNEL_MODULE_KIND_SECURITY);
    invoke_security_entry(entry, facts_va)
}

fn invoke_security_entry(
    entry: LoadedKernelModuleEntryL2,
    facts_va: u32,
) -> Result<TypedSecurityDecision, SecurityModuleError> {
    let supported = entry.abi_version == kernel_abi::wire::hook::SECURITY_HOOK_ABI_V3;
    if !supported || entry.stack_budget > kernel_abi::kernel_module::KERNEL_MODULE_STACK_SIZE {
        return Err(SecurityModuleError::Invalid);
    }
    // V5 bindings always select their actual ABI3 module. Builtin/Host exports
    // require an admitted V6 provider; compilation alone never activates one.
    let entry_va = LoadedKernelModuleTableL2::empty_active()
        .entry_va(entry)
        .ok_or(SecurityModuleError::Invalid)?;
    let output_va = LoadedKernelModuleTableL2::decision_address();
    write_u32(output_va, 0);
    write_u32(output_va.wrapping_add(4), 0);
    let facts_va = {
        let event_kind = gkostd::mm::guest::read_u32(facts_va);
        if event_kind == kernel_abi::gate::SECURITY_EVENT_CALL_ENTER {
            crate::call_enter_facts::project_typed_call(facts_va).map_err(|_| SecurityModuleError::BadReference)?
        } else {
            facts_va
        }
    };
    let helper_table_ptr = core::ptr::addr_of!(SECURITY_HELPERS) as u32;
    crate::context_ref::clear_helper_fault();
    let module = sealed_tcb_module(entry_va, entry).ok_or(SecurityModuleError::Invalid)?;
    let rc = gkostd::module::enter(module, facts_va, output_va, helper_table_ptr);
    if crate::context_ref::take_helper_fault() {
        return Err(SecurityModuleError::BadReference);
    }
    if rc != 0 {
        return Err(SecurityModuleError::BadReturn);
    }
    let output = SecurityHookOutputV1 {
        decision: read_u32(output_va),
        error_code: read_u32(output_va.wrapping_add(4)),
    };
    decode_typed_security_output(output)
}

// Public repr(C) u32-only record: 32 bytes, no padding; RV32 is little endian.
// Its read-only storage cannot be overwritten by the POLICY context scratch.
static SECURITY_HELPERS: kernel_abi::wire::hook::SecurityModuleHelperTableV2 =
    kernel_abi::wire::hook::SecurityModuleHelperTableV2::canonical();

pub(crate) fn validate_security_helpers_for_installation() {
    if !kernel_abi::wire::hook::validate_security_module_helper_table_v2(
        SECURITY_HELPERS,
        kernel_abi::layout::POOL_KERNEL_RESERVE,
    ) {
        crate::gate_error::terminate_internal(
            crate::gate_error::exit::MODULE_BAD_REFERENCE,
            "txplane: Security helper V2 invalid\n",
        );
    }
}

/// Convert the Kernel-local hook output carrier field by field and validate it
/// with shared Hook V4; no layout cast or alternate wire parser is used.
fn decode_typed_security_output(output: SecurityHookOutputV1) -> Result<TypedSecurityDecision, SecurityModuleError> {
    use kernel_abi::wire::hook as candidate;

    let candidate_output = SecurityHookOutputV1 {
        decision: output.decision,
        error_code: output.error_code,
    };
    if !candidate::validate_security_hook_output(candidate_output.decision, candidate_output.error_code) {
        return Err(SecurityModuleError::BadReturn);
    }
    match candidate_output.decision {
        candidate::SECURITY_DECISION_ALLOW => Ok(TypedSecurityDecision::Allow),
        candidate::SECURITY_DECISION_DENY if crate::execution_profile::security_error_is_active(output.error_code) => {
            Ok(TypedSecurityDecision::Deny(output.error_code))
        }
        _ => Err(SecurityModuleError::BadReturn),
    }
}

#[inline(always)]
fn write_u32(addr: u32, value: u32) {
    gkostd::mm::guest::write_u32(addr, value)
}

#[inline(always)]
fn read_u32(addr: u32) -> u32 {
    gkostd::mm::guest::read_u32(addr)
}

/// Invoke the Stable V1 52-byte input / 12-byte output Policy ABI. The input is a
/// complete Kernel-built fact record; the module cannot recover GrantTable or
/// ObjectTable addresses and cannot write the immutable input.
pub fn invoke_grant_policy(
    policy_id: u32,
    input: GrantPolicyInputV1,
    object_id: u32,
) -> Result<PicDecision, GrantError> {
    if validate_grant_policy_input(input).is_err()
        || !crate::entry_abi::entry_security_metadata_ref_is_valid(
            input
                .config_ptr
                .checked_sub(crate::entry_abi::entry_security_metadata_base())
                .unwrap_or(0),
            input.config_len,
        )
    {
        return Err(GrantError::PolicyDeny);
    }
    let Some(entry) = lookup_module_entry(KERNEL_MODULE_KIND_POLICY, policy_id) else {
        return Err(GrantError::PolicyDeny);
    };
    let Some(entry_va) = LoadedKernelModuleTableL2::empty_active().entry_va(entry) else {
        return Err(GrantError::PolicyDeny);
    };
    if entry.abi_version != kernel_abi::kernel_module::GRANT_POLICY_ABI_V1
        || entry.stack_budget > kernel_abi::kernel_module::KERNEL_MODULE_STACK_SIZE
    {
        return Err(GrantError::PolicyDeny);
    }

    let ctx_va = LoadedKernelModuleTableL2::ctx_address();
    for (index, word) in input.to_le_bytes().chunks_exact(4).enumerate() {
        write_u32(
            ctx_va.wrapping_add(index as u32 * 4),
            u32::from_le_bytes([word[0], word[1], word[2], word[3]]),
        );
    }
    let output_va = LoadedKernelModuleTableL2::decision_address();
    write_u32(output_va, 0);
    write_u32(output_va.wrapping_add(4), 0);
    write_u32(output_va.wrapping_add(8), 0);
    let Some(module) = sealed_tcb_module(entry_va, entry) else {
        return Err(GrantError::PolicyDeny);
    };
    let rc = gkostd::module::enter(module, ctx_va, output_va, 0);
    if rc != 0 {
        return Err(GrantError::PolicyDeny);
    }
    let output = GrantPolicyOutputV1 {
        child_rights: read_u32(output_va),
        receiver_scope: read_u32(output_va.wrapping_add(4)),
        parent_action: read_u32(output_va.wrapping_add(8)),
    };
    validate_grant_policy_output(input, output).map_err(|_| GrantError::PolicyDeny)?;
    Ok(PicDecision {
        child_rights: output.child_rights,
        object_id,
        receiver: output.receiver_scope,
        parent_action: output.parent_action,
    })
}

/// Invoke the versioned mapping POLICY ABI after logical authorization has
/// already succeeded. The result is an effective mapping permission M, never
/// a new logical Grant right. Callers persist it on the pending/new Grant and
/// must not invoke this function during VIEW rebuild, lookup or return.
#[inline(never)]
#[cfg(test)] // Keep extension ABI coverage; no production type-to-PIC binding exists yet.
pub fn invoke_grant_mapping(policy_id: u32, input: GrantMappingInputV1) -> Result<u32, GrantError> {
    validate_grant_mapping_input(input).map_err(|_| GrantError::PolicyDeny)?;
    let Some(entry) = lookup_module_entry(KERNEL_MODULE_KIND_POLICY, policy_id) else {
        return Err(GrantError::PolicyDeny);
    };
    let Some(entry_va) = LoadedKernelModuleTableL2::empty_active().entry_va(entry) else {
        return Err(GrantError::PolicyDeny);
    };
    if entry.abi_version != kernel_abi::kernel_module::GRANT_MAPPING_ABI_V1
        || entry.stack_budget > kernel_abi::kernel_module::KERNEL_MODULE_STACK_SIZE
    {
        return Err(GrantError::PolicyDeny);
    }

    let ctx_va = LoadedKernelModuleTableL2::ctx_address();
    for (index, word) in input.to_le_bytes().chunks_exact(4).enumerate() {
        write_u32(
            ctx_va.wrapping_add(index as u32 * 4),
            u32::from_le_bytes([word[0], word[1], word[2], word[3]]),
        );
    }
    let output_va = LoadedKernelModuleTableL2::decision_address();
    // An ABI-compliant module must explicitly write a non-zero output. This
    // prevents stale scratch from becoming an implicit allow after a fault.
    write_u32(output_va, 0);
    let Some(module) = sealed_tcb_module(entry_va, entry) else {
        return Err(GrantError::PolicyDeny);
    };
    if gkostd::module::enter(module, ctx_va, output_va, 0) != 0 {
        return Err(GrantError::PolicyDeny);
    }
    let output = GrantMappingOutputV1 {
        mapping_rights: read_u32(output_va),
    };
    validate_grant_mapping_output(input, output).map_err(|_| GrantError::PolicyDeny)?;
    Ok(output.mapping_rights)
}

/// Explicit Direct/PIC extension adapter, not the production default.
/// Production uses type_authority's frozen domain set without wire/scratch
/// marshaling. Keep this ABI for explicitly bound future mapping providers.
#[cfg(test)]
pub fn resolve_grant_mapping(mapping_policy_id: Option<u32>, input: GrantMappingInputV1) -> Result<u32, GrantError> {
    match mapping_policy_id {
        None => {
            validate_grant_mapping_input(input).map_err(|_| GrantError::PolicyDeny)?;
            let output = GrantMappingOutputV1 {
                mapping_rights: input.rights,
            };
            validate_grant_mapping_output(input, output).map_err(|_| GrantError::PolicyDeny)?;
            Ok(output.mapping_rights)
        }
        Some(policy_id) => invoke_grant_mapping(policy_id, input),
    }
}

/// Convert a installation-admitted loaded row into the only executable
/// module capability accepted by gkOSTD. The immutable directory was matched to its Profile at installation;
/// this geometry check still selects the actual primary or nested stack.
fn sealed_tcb_module(entry_va: u32, entry: LoadedKernelModuleEntryL2) -> Option<gkostd::module::SealedTcbModule> {
    let (image_start, image_end) = LoadedKernelModuleTableL2::empty_active().image_range(entry)?;
    gkostd::module::SealedTcbModule::admit(
        entry_va,
        image_start,
        image_end.checked_sub(image_start)?,
        if entry.kind == kernel_abi::kernel_module::KERNEL_MODULE_KIND_FUNCTION {
            LoadedKernelModuleTableL2::stack_top_address()
        } else {
            crate::coin::services::nested_stack_top().unwrap_or_else(LoadedKernelModuleTableL2::stack_top_address)
        },
        kernel_abi::kernel_module::KERNEL_MODULE_STACK_SIZE,
    )
}

/// Wire decision after a successful ALLOW return.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PicDecision {
    pub child_rights: u32,
    pub object_id: u32,
    pub receiver: u32,
    pub parent_action: u32,
}

/// First present row of `kind` with `module_id`; header + one row at a time.
///
/// The directory and image have been validated and made immutable at binding.
fn lookup_module_entry(kind: u32, module_id: u32) -> Option<LoadedKernelModuleEntryL2> {
    if kind == KERNEL_MODULE_KIND_POLICY {
        return crate::execution_profile::policy_module_entry(module_id);
    }
    if module_id == 0 {
        return None;
    }
    let base = LoadedKernelModuleTableL2::reservation_address();
    let magic = read_u32(base);
    if magic != LOADED_KERNEL_MODULE_TABLE_L2_MAGIC {
        return None;
    }
    let version = read_u32(base.wrapping_add(4));
    if version != LOADED_KERNEL_MODULE_TABLE_L2_VERSION {
        return None;
    }
    let count = read_u32(base.wrapping_add(8));
    let n = (count as usize).min(LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES);
    let rows = base.wrapping_add(16);
    for i in 0..n {
        let addr = rows.wrapping_add((i as u32).wrapping_mul(size_of::<LoadedKernelModuleEntryL2>() as u32));
        let entry = read_loaded_entry(addr);
        if entry.flags & KERNEL_MODULE_FLAG_PRESENT == 0 {
            continue;
        }
        if !LoadedKernelModuleTableL2::entry_well_formed(entry) {
            continue;
        }
        if entry.kind == kind && entry.module_id == module_id && entry.image_len > 0 {
            let domain = crate::domain::domain_id_for_active_slot(crate::kernel_state::current_slot_id()).unwrap_or(0);
            if domain != 0 && !crate::domain_table::admits_module_row(domain, i) {
                continue;
            }
            crate::execution_profile::enforce_typed_security_profile();
            return Some(entry);
        }
    }
    None
}

/// Entry-selected SECURITY modules are admitted by the transaction Profile,
/// not by the caller domain's legacy DomainTable row.  Resolve the same sealed
/// descriptor globally within the admitted immutable installation.
fn lookup_unscoped_security_entry(module_id: u32) -> Option<LoadedKernelModuleEntryL2> {
    if module_id == 0 {
        return None;
    }
    let base = LoadedKernelModuleTableL2::reservation_address();
    if read_u32(base) != LOADED_KERNEL_MODULE_TABLE_L2_MAGIC
        || read_u32(base.wrapping_add(4)) != LOADED_KERNEL_MODULE_TABLE_L2_VERSION
    {
        return None;
    }
    let count = read_u32(base.wrapping_add(8));
    let n = (count as usize).min(LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES);
    let rows = base.wrapping_add(16);
    for i in 0..n {
        let addr = rows.wrapping_add((i as u32).wrapping_mul(size_of::<LoadedKernelModuleEntryL2>() as u32));
        let entry = read_loaded_entry(addr);
        if entry.flags & KERNEL_MODULE_FLAG_PRESENT != 0
            && LoadedKernelModuleTableL2::entry_well_formed(entry)
            && entry.kind == KERNEL_MODULE_KIND_SECURITY
            && entry.module_id == module_id
            && entry.image_len != 0
        {
            crate::execution_profile::enforce_typed_security_profile();
            return Some(entry);
        }
    }
    None
}

fn read_loaded_entry(address: u32) -> LoadedKernelModuleEntryL2 {
    let word = |offset| read_u32(address.wrapping_add(offset));
    LoadedKernelModuleEntryL2 {
        module_id: word(0),
        kind: word(4),
        flags: word(8),
        abi_version: word(12),
        digest: word(16),
        entry_off: word(20),
        stack_budget: word(24),
        image_off: word(28),
        image_len: word(32),
        trace_requirement: word(36),
    }
}

#[cfg(test)]
mod tests {
    use kernel_abi::wire::hook::{SECURITY_DECISION_ALLOW, SECURITY_DECISION_DENY};

    use super::*;

    #[test]
    fn typed_security_output_rejects_illegal_decision() {
        let output = SecurityHookOutputV1 {
            decision: 99,
            error_code: 0,
        };
        assert_eq!(
            decode_typed_security_output(output),
            Err(SecurityModuleError::BadReturn)
        );
    }

    #[test]
    fn typed_security_output_accepts_canonical_allow_only() {
        let allow = SecurityHookOutputV1 {
            decision: SECURITY_DECISION_ALLOW,
            error_code: 0,
        };
        assert_eq!(decode_typed_security_output(allow), Ok(TypedSecurityDecision::Allow));
        let malformed_deny = SecurityHookOutputV1 {
            decision: SECURITY_DECISION_DENY,
            error_code: 0,
        };
        assert_eq!(
            decode_typed_security_output(malformed_deny),
            Err(SecurityModuleError::BadReturn)
        );
    }
}

/// Called only during Profile bind, after the whole directory/image seal check.
/// It deliberately does not require publication of the not-yet-bound Profile.
pub(crate) fn lookup_v4_security_entry(module_id: u32) -> Option<LoadedKernelModuleEntryL2> {
    let base = LoadedKernelModuleTableL2::reservation_address();
    for i in 0..read_u32(base + 8).min(LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES as u32) {
        let entry = read_loaded_entry(base + 16 + i * size_of::<LoadedKernelModuleEntryL2>() as u32);
        if entry.module_id == module_id
            && entry.kind == KERNEL_MODULE_KIND_SECURITY
            && entry.abi_version == kernel_abi::wire::hook::borrowed::SECURITY_HOOK_ABI_V4
        {
            return Some(entry);
        }
    }
    None
}
pub(crate) fn invoke_v4_security_entry(
    entry: LoadedKernelModuleEntryL2,
    facts: u32,
) -> Result<TypedSecurityDecision, SecurityModuleError> {
    if entry.abi_version != kernel_abi::wire::hook::borrowed::SECURITY_HOOK_ABI_V4 {
        return Err(SecurityModuleError::BadReference);
    }
    let pc = LoadedKernelModuleTableL2::empty_active()
        .entry_va(entry)
        .ok_or(SecurityModuleError::BadReference)?;
    let module = sealed_tcb_module(pc, entry).ok_or(SecurityModuleError::BadReference)?;
    let output = LoadedKernelModuleTableL2::decision_address();
    write_u32(output, 0);
    write_u32(output + 4, 0);
    crate::context_ref::clear_helper_fault();
    let rc = gkostd::module::enter(module, facts, output, core::ptr::addr_of!(SECURITY_HELPERS) as u32);
    if crate::context_ref::take_helper_fault() {
        return Err(SecurityModuleError::BadReference);
    }
    if rc != 0 {
        return Err(SecurityModuleError::BadReturn);
    }
    let _stage = gkostd::measurement::StageGuard::<6>::enter();
    decode_typed_security_output(SecurityHookOutputV1 {
        decision: read_u32(output),
        error_code: read_u32(output + 4),
    })
}
pub(crate) fn validate_provider_decision(
    decision: TypedSecurityDecision,
) -> Result<TypedSecurityDecision, SecurityModuleError> {
    let _stage = gkostd::measurement::StageGuard::<6>::enter();
    let output = match decision {
        TypedSecurityDecision::Allow => SecurityHookOutputV1 {
            decision: kernel_abi::wire::hook::SECURITY_DECISION_ALLOW,
            error_code: 0,
        },
        TypedSecurityDecision::Deny(error_code) => SecurityHookOutputV1 {
            decision: kernel_abi::wire::hook::SECURITY_DECISION_DENY,
            error_code,
        },
    };
    decode_typed_security_output(output)
}
