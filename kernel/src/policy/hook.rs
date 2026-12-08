// SPDX-License-Identifier: MPL-2.0

//! L2 method C: look up host-stamped check programs and `jalr` them.
//!
//! Absent / inactive registry / missing name → Allow.
//! Check ELF/blob ABI: `a0` = `*PolicyInvokeCtx`; return `a0==0` Allow else Deny.
//! Callee must preserve `s0` (GK stack restore).

use kernel_abi::{
    gate::STATUS_EPERM,
    policy_hook::{
        POLICY_INVOKE_KIND_COPY, POOL_POLICY_HOOK_MAX_ENTRIES, POOL_POLICY_HOOK_STACK_SIZE, PolicyHookEntry,
        PolicyHookRegistry, PolicyInvokeCtx, hook_pre_invoke_copy_hash,
    },
};

use crate::policy::system::FilterResult;

/// Reads the host-stamped registry.
#[inline]
pub fn read_registry() -> PolicyHookRegistry {
    let base = PolicyHookRegistry::reservation_address();
    let word = |address| gkostd::mm::guest::read_u32(address);
    let mut registry = PolicyHookRegistry::default();
    registry.magic = word(base);
    registry.version = word(base.wrapping_add(4));
    registry.entry_count = word(base.wrapping_add(8));
    registry.reserved = word(base.wrapping_add(12));
    for index in 0..POOL_POLICY_HOOK_MAX_ENTRIES {
        let row = base.wrapping_add(16 + (index as u32) * 24);
        registry.entries[index] = PolicyHookEntry {
            name_hash: word(row),
            flags: word(row.wrapping_add(4)),
            image_off: word(row.wrapping_add(8)),
            image_len: word(row.wrapping_add(12)),
            entry_off: word(row.wrapping_add(16)),
            reserved: word(row.wrapping_add(20)),
        };
    }
    registry
}

/// Seal-time probe: log bad magic; never abort (Allow-by-default).
pub fn validate_at_seal() {
    let _ = read_registry().probe();
}

/// Copy-invoke L2 gate.
#[inline]
pub fn pre_invoke_copy(caller_pid: u32, target_id: u32, args_len: u32, result_len: u32) -> FilterResult {
    run_hook(
        hook_pre_invoke_copy_hash(),
        PolicyInvokeCtx {
            caller_pid,
            target_id,
            kind: POLICY_INVOKE_KIND_COPY,
            args_len,
            result_len,
            shared_len: 0,
            reserved0: 0,
            reserved1: 0,
        },
    )
}

/// Runs named hook if present; otherwise Allow.
pub fn run_hook(name_hash: u32, ctx: PolicyInvokeCtx) -> FilterResult {
    let reg = read_registry();
    let Some(entry) = reg.lookup(name_hash) else {
        return FilterResult::Allow;
    };
    let Some(entry_va) = reg.entry_va(entry) else {
        return FilterResult::Deny(STATUS_EPERM);
    };

    gkostd::mm::guest::write_words(
        PolicyHookRegistry::ctx_address(),
        &[
            ctx.caller_pid,
            ctx.target_id,
            ctx.kind,
            ctx.args_len,
            ctx.result_len,
            ctx.shared_len,
            ctx.reserved0,
            ctx.reserved1,
        ],
    )
    .expect("fixed policy-hook context window");

    let image_start = PolicyHookRegistry::image_pool_address().wrapping_add(entry.image_off);
    let Some(module) = gkostd::module::SealedTcbModule::admit(
        entry_va,
        image_start,
        entry.image_len,
        PolicyHookRegistry::stack_top_address(),
        POOL_POLICY_HOOK_STACK_SIZE,
    ) else {
        return FilterResult::Deny(STATUS_EPERM);
    };
    let rc = gkostd::module::enter_policy(module, PolicyHookRegistry::ctx_address());
    if rc == 0 {
        FilterResult::Allow
    } else {
        FilterResult::Deny(if rc < 0 { rc } else { STATUS_EPERM })
    }
}
