//! Independent Stable ABI V1 candidate implementation.
//!
//! Each protocol family owns its records in this module.

pub(crate) mod records;

pub const SUITE_ID: u32 = 7;
pub const RELEASE_NAME: &str = "TxPlane Stable ABI V1";
pub const DEVELOPMENT: bool = true;
pub const REVIEWED: bool = false;
pub const FROZEN: bool = false;
pub const E2E_READY: bool = false;

pub const DESCRIPTOR: crate::suite::AbiSuiteDescriptor = crate::suite::AbiSuiteDescriptor {
    suite_id: SUITE_ID,
    abi_image: 1,
    artifact: 3,
    buffer: 1,
    call_id: 1,
    core: 1,
    compute: 1,
    context: 2,
    contract_table: 3,
    domain: 2,
    domain_table: 5,
    domain_image: 2,
    effect: 3,
    entry: 1,
    entry_abi: 5,
    envelope: 1,
    execution_profile: 10,
    frame_history: 4,
    hcall: 2,
    hrac: 1,
    hook: 8,
    kcall: 6,
    kernel_config: 2,
    kernel_module: 5,
    layout: 5,
    ledger: 11,
    memory: 6,
    policy_hook: 0,
    pool: 2,
    resource_ledger: 5,
    saved_context: 1,
    service_cap: 2,
    settle: 1,
    slot: 3,
    slot_user_views: 2,
    status: 2,
    term: 1,
    trap: 1,
    trust_group: 5,
    view: 1,
};

pub use records::abi_image;
pub use records::artifact;
pub use records::buffer;
pub use records::call_id;
pub use records::capacity_observation;
pub use records::coin;
pub use records::compute;
pub use records::context;
pub use records::contract_table;
pub use records::core;
pub use records::domain;
pub use records::domain_image;
pub use records::domain_table;
pub use records::effect;
pub use records::entry;
pub use records::entry_abi;
pub use records::envelope;
pub use records::execution_profile;
pub use records::frame_history;
pub use records::hcall;
pub use records::hook;
pub use records::hrac;
pub use records::kcall;
pub use records::kernel_config;
pub use records::kernel_module;
pub use records::layout;
pub use records::ledger;
pub use records::memory;
pub use records::pool;
pub use records::resource_budget;
pub use records::resource_ledger;
pub use records::saved_context;
pub use records::service_cap;
pub use records::settle;
pub use records::slot;
pub use records::slot_user_views;
pub use records::status;
pub use records::term;
pub use records::trap;
pub use records::trust_group;
pub use records::view;

/// Module invocation ABI and helper ABI are independent wire identities.
pub const SECURITY_MODULE_ABI: u32 = hook::SECURITY_HOOK_ABI_V3;
pub const SECURITY_HELPER_ABI: u32 = 2;

/// Existing artifact requirement encoding: major 1, selected Suite/family minor.
/// Hook family 8 additionally binds module consumers to EntryAbi family 5's
/// parameterized byte values; Security invocation/helper ABIs remain 3/2.
/// KCALL family 6 removes CREATE's caller-supplied state key (exact 8-byte input).
pub const MODULE_REQUIREMENT: artifact::ModuleAbiRequirementV1 = artifact::ModuleAbiRequirementV1 {
    txplane_abi: (1 << 16) | SUITE_ID,
    kcall_abi: (1 << 16) | DESCRIPTOR.kcall as u32,
    hcall_abi: (1 << 16) | DESCRIPTOR.hcall as u32,
    hook_abi: (1 << 16) | DESCRIPTOR.hook as u32,
    kernel_module_abi: (1 << 16) | DESCRIPTOR.kernel_module as u32,
};

/// An omitted hook requirement is allowed only for a non-Security module.
/// Suite identity is exact, not a minimum-version compatibility promise.
pub const fn accepts_module_requirement(
    req: artifact::ModuleAbiRequirementV1,
    security: bool,
) -> bool {
    req.txplane_abi == MODULE_REQUIREMENT.txplane_abi
        && req.kcall_abi == MODULE_REQUIREMENT.kcall_abi
        && req.hcall_abi == MODULE_REQUIREMENT.hcall_abi
        && req.kernel_module_abi == MODULE_REQUIREMENT.kernel_module_abi
        && (req.hook_abi == MODULE_REQUIREMENT.hook_abi || (security && req.hook_abi == ((1 << 16) | 9)) || (!security && req.hook_abi == 0))
}

pub const ARTIFACT_VERSION: u16 = DESCRIPTOR.artifact;
pub const EFFECT_VERSION: u16 = DESCRIPTOR.effect;
pub const ENTRY_ABI_VERSION: u16 = DESCRIPTOR.entry_abi;
pub const EXECUTION_PROFILE_VERSION: u16 = DESCRIPTOR.execution_profile;
pub const KERNEL_CONFIG_VERSION: u16 = DESCRIPTOR.kernel_config;
pub const KERNEL_MODULE_VERSION: u16 = DESCRIPTOR.kernel_module;
pub const HOOK_VERSION: u16 = DESCRIPTOR.hook;
pub const HCALL_VERSION: u16 = DESCRIPTOR.hcall;
pub const KCALL_VERSION: u16 = DESCRIPTOR.kcall;
pub const LEDGER_VERSION: u16 = DESCRIPTOR.ledger;
pub const MEMORY_VERSION: u16 = DESCRIPTOR.memory;
pub const TRUST_GROUP_VERSION: u16 = DESCRIPTOR.trust_group;

pub const fn accepts_suite(suite_id: u32) -> bool {
    suite_id == SUITE_ID
}

pub const fn accepts_security_module(module_abi: u32, helper_abi: u32) -> bool {
    module_abi == SECURITY_MODULE_ABI && helper_abi == SECURITY_HELPER_ABI
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_create_module_requirement_is_rejected() {
        let old = artifact::ModuleAbiRequirementV1 {
            kcall_abi: (1 << 16) | 5,
            ..MODULE_REQUIREMENT
        };
        assert_eq!(KCALL_VERSION, 6);
        assert!(!accepts_module_requirement(old, false));
        assert!(!accepts_module_requirement(old, true));
        assert!(accepts_module_requirement(MODULE_REQUIREMENT, false));
        assert!(accepts_module_requirement(MODULE_REQUIREMENT, true));
    }

    #[test]
    fn stable_selects_the_complete_t1_t10_family_set() {
        assert_eq!(DESCRIPTOR.suite_id, 7);
        assert_eq!(
            (
                DESCRIPTOR.execution_profile,
                DESCRIPTOR.ledger,
                DESCRIPTOR.hook
            ),
            (10, 11, 8)
        );
        assert_eq!(
            (
                DESCRIPTOR.memory,
                DESCRIPTOR.trust_group,
                DESCRIPTOR.kernel_module
            ),
            (6, 5, 5)
        );
        assert_eq!((SECURITY_MODULE_ABI, SECURITY_HELPER_ABI), (3, 2));
        assert_eq!(ledger::MAX_IMPORTED_OBJECTS, 64);
        for old in 1..=6 {
            assert!(!accepts_suite(old));
        }
    }

    #[test]
    fn stable_candidate_identity_is_not_a_release_approval() {
        assert_eq!(crate::suite::CURRENT_SUITE_ID, SUITE_ID);
        assert_eq!(RELEASE_NAME, "TxPlane Stable ABI V1");
        assert!(DEVELOPMENT && !FROZEN && !REVIEWED && !E2E_READY);
        assert!(!accepts_security_module(2, 2));
        assert!(accepts_module_requirement(MODULE_REQUIREMENT, true));
    }
}

#[cfg(test)]
mod security_family_admission_tests {
    use super::*;
    #[test]
    fn borrowed_family_is_explicit_and_old_family_unchanged() {
        assert_eq!(MODULE_REQUIREMENT.hook_abi, (1 << 16) | 8);
        assert!(accepts_module_requirement(MODULE_REQUIREMENT, true));
        let mut v4=MODULE_REQUIREMENT;v4.hook_abi=(1 << 16)|9;
        assert!(accepts_module_requirement(v4,true));
        assert!(!accepts_module_requirement(v4,false));
        for invalid in [0,3,4,(1<<16)|3,(1<<16)|4,(1<<16)|10,(2<<16)|9] {
            v4.hook_abi=invalid;assert!(!accepts_module_requirement(v4,true));
        }
        v4=MODULE_REQUIREMENT;v4.hook_abi=(1<<16)|9;
        assert!(!v4.is_compatible_with(MODULE_REQUIREMENT));
    }
}
