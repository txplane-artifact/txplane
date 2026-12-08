//! VM Generator Core Module
//!
//! This module provides the common core functionality for all VM templates.

pub mod backing_store;
pub mod base_vm;
#[cfg(feature = "e06-sparse")]
pub mod e06_sparse;
#[cfg(all(
    test,
    feature = "host-mmu",
    feature = "mock-ledger",
    target_os = "linux",
    target_arch = "x86_64"
))]
mod bootstrap_tests;
pub mod call_gate;
pub mod csr;
pub mod domain_image;
pub mod domain_load;
#[cfg(feature = "e06-transport")]
pub mod e06_transport;
pub mod ecall;
#[cfg(feature="e07-mixed-host")]
mod e07_mixed_host;
#[cfg(feature="e07-function-host")]
mod e07_function_host;
pub mod elf_loader;
#[cfg(feature = "e07-execution-boundaries")]
pub mod execution_boundary;
#[cfg(feature = "e07-execution")]
pub mod execution_organization;
pub mod exit_status;
pub mod extension_dispatch;
pub mod gas;
pub mod guest_memory;
#[cfg(feature = "workload-measurement")]
pub mod host_cost;
pub mod host_kernel_content;
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
pub mod host_mmu;
pub mod instruction_executor;
#[cfg(feature = "jump-target-counts")]
pub mod jump_target_diagnostics;
#[cfg(feature = "restore-lookup-diagnostics")]
pub mod restore_lookup_diagnostics;
#[cfg(feature = "page-restore-copy-diagnostics")]
pub mod page_restore_copy_diagnostics;
// Keep static decode, identity and budget regression coverage for the cache that measured slower. Production uses
// the existing path.
pub mod itext;
mod material_access;
pub mod member_image;
pub mod memory_access;
pub mod memory_backend;
pub mod memory_txn;
pub mod memory_view;
pub mod metrics_collector;
#[cfg(feature = "mmu-flow-profile")]
pub mod mmu_flow_profile;
pub mod object_plane;
#[cfg(any(test, feature = "instruction-predecode"))]
mod predecode;
pub mod prelink;
pub mod module_runtime;
pub mod t7_reservation;
#[cfg(feature = "test-support")]
pub mod test_support;
#[cfg(feature = "transaction-breakdown")]
pub mod transaction_breakdown;
pub mod tx_input;
pub mod txplane_boot;
pub mod txplane_loader;
pub mod vm_state;
#[cfg(feature = "workload-measurement")]
pub mod workload_observation;
#[cfg(feature = "workload-measurement")]
pub mod workload_stage;
#[cfg(feature = "workload-measurement")]
pub mod workload_user;

pub use base_vm::*;
#[cfg(feature = "standalone")]
pub mod standalone;
pub use call_gate::*;
pub use domain_image::{
    DeployError, DeploymentPolicyV1, DomainArtifact, DomainArtifactError, DomainImageCache,
    DomainLoadMemberPlan, DomainLoadPlan, ResourceRequestV1, materialize_artifacts,
    verify_deployment,
};
pub use domain_load::{
    BackingId, DomainLoadError, DomainLoadRegistrationV1, DomainLoadRegistry, MemberDirectory,
    MemberDirectoryBlueprint, MemberDirectoryEntry, MemberIndex, MemberPageBlueprint,
    MemberPageClass, MemberPageInstance, PageResetBaseV1, PageResetRecipeV1, PrivatePageOwner,
    RegisteredDomainLoad, RelocationPatchV1, RuntimePatchV1, VerifiedArtifactProjectionV1,
    VerifiedTemplatePageV1,
};
#[allow(unused_imports)]
pub use ecall::{EcallDispatcher, EcallOutcome, syscall};
pub use exit_status::*;
pub use gas::{GasCost, GasScheduleV1, TXPLANE_GAS_SCHEDULE_V1};
pub use instruction_executor::*;
pub use memory_access::{AccessFault, AccessOutcome};
pub use memory_backend::{MemoryBackendBuildPolicy, MemoryBackendKind, MemoryBackendUnavailable};
pub use memory_view::*;
pub use metrics_collector::*;
pub use module_runtime::{StableRuntimeImage, RuntimeModule, ValidatedStableRuntimeImage};
pub use tx_input::{
    EnvironmentSpec, ObjectSpec, RootCallSpec, Submission, build_tx_execution_input,
};
/// Shared V1 ABI items embedders need when building a TxPlane VM.
pub use txplane_abi::suite::stable_v1::core::{MEMORY_VIEW_ID_INVALID, SLOT_ID_NONE};
pub use txplane_abi::suite::stable_v1::layout::{
    ADDRESS_SPACE_PROFILE_V1, AddressSpaceProfileV1, KERNEL_BASE, KERNEL_IMAGE_LAYOUT_V1,
    KernelImageLayoutV1, derive_kernel_entry,
};
pub use txplane_boot::{
    DeployedDomainLoadPlan, DeployedImage, TransactionSource, TxPlaneBootReport, TxPlaneHost,
    VerifiedContract, bootstrap_txplane, bootstrap_txplane_with, kernel_image_shape_ok,
};
pub use txplane_loader::{
    KernelPageRole, LoadError, SlotPlacement, publish_contract, publish_kernel_image,
    publish_kernel_image_with_empty_directories, validate_kernel_artifact,
};
pub use vm_state::*;

#[cfg(test)]
mod t10_tests {
    #[test]
    fn suite5_runtime_publication_binds_full_seal_and_rejects_mixed_inputs() {
        super::module_runtime::assert_runtime_publication();
    }
}

#[cfg(test)]
mod t9_tests {
    #[test]
    fn suite6_requires_explicit_kernel_and_never_downgrades_security_v3() {
        super::module_runtime::assert_suite6_runtime_admission();
    }
}

#[cfg(feature = "g5-metadata-diagnostics")]
pub mod metadata_diagnostics;

#[cfg(all(feature = "test-support", feature = "e07-security-attribution"))]
pub mod g3_stage_clock;
