#![no_std]

//! Kernel-local ABI facade for TxPlane Stable ABI V1.
//!
//! Kernel sources depend on this facade instead of selecting protocol families
//! themselves. Every ELF contains Stable ABI V1 (machine Suite ID 7); no
//! historical Suite feature, guest-controlled negotiation, or fallback parser
//! exists.

#[cfg(test)]
extern crate std;

#[cfg(not(feature = "stable-v1"))]
compile_error!("the Kernel requires Stable ABI V1");

/// Shared owner of every cross-component TxPlane ABI family.
pub use txplane_abi as shared;
pub mod l2;
pub use txplane_abi::suite::stable_v1 as selected_suite;

pub const ABI_SUITE_ID: u32 = selected_suite::SUITE_ID;

/// Exact TxPlane protocol families selected for this kernel artifact.
///
/// Selected records keep their shared type identity. Host/Guest boundary code
/// imports records through this module, so one build cannot accidentally parse
/// or emit another Suite's byte layout. [`l2`] contains only Kernel-private
/// runtime carriers and contextual validation layered on those shared records.
pub mod wire {
    pub use crate::selected_suite::{
        artifact, effect, entry_abi, execution_profile, hcall, hook, kcall, kernel_module, ledger, memory, trust_group,
    };
}

// The Kernel-local surface below supplies TxPlane kernel's local target packing and
// pool-layout records. Cross-component wire types come from the shared crate
// selected above; Kernel-only carriers remain scoped to this facade.

pub mod contract_table;
/// Kernel-private DomainID sentinel and validation helpers.  This is not a
/// shared wire owner; cross-component records remain under [`wire`].
pub mod domain_identity;
pub mod domain {
    pub use crate::selected_suite::domain::domain::*;
}
pub mod domain_table;
pub mod elf_segments;
pub mod entry_abi {
    pub use crate::wire::entry_abi::*;
}
/// Kernel-local execution profile. The public Execution Profile wire remains
/// selected through [`wire::execution_profile`].
pub mod execution_profile;
pub mod gate;
/// Kernel-local typed hook carrier used by the Stable V1 runtime.
pub mod hook;
pub mod hrac {
    pub use crate::selected_suite::hrac::*;
}
/// Local directory carrier; the upstream fixed-width table remains pending.
pub mod kcall_hook_l2;
/// Kernel-local module placement/table carrier; public module wire is selected
/// through [`wire::kernel_module`].
pub mod kernel_module;
pub mod layout;
/// Existing policy implementation carrier; not an independent wire freeze.
pub mod policy_hook;
pub mod pool_contract_path_registry {
    pub use crate::selected_suite::pool::pool_contract_path_registry::*;
}
pub mod pool_deploy;
pub mod pool_elf_load;
pub mod pool_floor_csr {
    pub use crate::selected_suite::pool::pool_floor_csr::*;
}
pub mod pool_ipc;
pub mod pool_layout;
pub mod pool_pmp;
pub mod pool_process;
pub mod pool_resident_manifest;
pub mod pool_slot_cache;
pub mod pool_soft_syscall;
pub mod pool_user_return;
pub mod resource_ledger {
    pub use crate::selected_suite::resource_ledger::*;
}
/// Immutable execution profile and typed security directories. The V1
/// suffix is the first Kernel-local candidate encoding, not an upstream ABI
/// publication or a second cross-component wire owner.
pub mod security_profile;
pub mod slot_allocator;
pub mod slot_boot_info;
/// Kernel-private SlotState transition checks layered on the selected Stable V1
/// resource ledger record; this module owns no wire encoding.
pub mod slot_lifecycle;
pub mod target_catalog {
    pub use txplane_abi::support::demo::target_catalog::*;
}

/// TXDI load artifact.
///
/// Lives in [`gate::domain_image`] with the rest of the frozen wire; re-exported
/// here because that is the path host, guest and packer already import. There is
/// deliberately no second definition: a 136-byte copy under this path once
/// shadowed the canonical 132-byte one.
pub use crate::gate::domain_image;

/// ABI Image wire is selected from the shared suite. Compatibility spellings
/// at the crate root remain aliases, not second definitions.
pub mod abi_image {
    pub use crate::selected_suite::abi_image::*;
}

pub use abi_image::{
    AT_TXPLANE_ABI_BASE, AT_TXPLANE_ABI_FLAGS, AT_TXPLANE_ABI_SIZE, AT_TXPLANE_ABI_VERSION,
    SYNTHETIC_ENVP_PADDING_WORDS, USER_STACK_TOP, abi_probe_flags, synthetic_auxv_start,
};
