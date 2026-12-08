//! Opt-in, bounded B/C flow-attribution state.
//!
//! This module deliberately owns no VM, Host-MMU, signal, or Chain state.  It
//! records only the current thread's diagnostic timeline while the
//! `mmu-flow-profile` feature is enabled.  The collection path never changes
//! a product operation's return value: a malformed nesting or a full buffer
//! marks the snapshot unusable instead.

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::rc::Rc;
use std::time::Instant;

#[cfg(feature = "host-mmu")]
mod kernel_access;
#[cfg(feature = "host-mmu")]
pub(crate) use kernel_access::{
    KernelAccessSample, KernelAccessSpan, KernelAccessStage, kernel_access_succeeded,
};

/// Maximum completed low-frequency phase events in one transaction snapshot.
///
/// The Stable Fib path reached the original 64-event ceiling after the
/// bootstrap publication interval was split into prepare/install children.
/// Cross-domain/create panels and publication subphases exceed 96 events.
/// Host d1 exceeds 1024 events with execution-delta install subphases. Keep a
/// bounded 2048-event Host collector; Software diagnostics retain 1024 events.
/// Overflow still invalidates the entire cohort. Release builds omit this module.
pub const MAX_EVENTS: usize = if cfg!(feature = "host-mmu") {
    2048
} else {
    1024
};
/// Maximum nested phase scopes in one transaction snapshot.
pub const MAX_DEPTH: usize = 16;

/// Low-frequency transaction phases shared by the B/C flow contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    RunNext,
    CommonPackage,
    CommonPreload,
    Factory,
    Execute,
    SoftwareLoop,
    HostLoop,
    ExecuteTail,
    Cleanup,
    CommonCommitTail,
    HostPrepare,
    HostInstall,
    HostReclaim,
    HostSessionAcquire,
    HostSessionClose,
    CleanupRevokeWindows,
    CleanupExportPages,
    CleanupRuntimeReclaim,
    ReclaimExecutionClose,
    ReclaimCacheReturn,
    ReclaimCanonicalClose,
    CleanupMemoryViews,
    CleanupPublishHandoff,
    CleanupLedgerFinish,
    CleanupPoolCache,
    InstallRevokeWindows,
    InstallExecutionDeltas,
    InstallWholeWindows,
    InstallDeltaValidate,
    InstallDeltaStructural,
    InstallDeltaIndex,
    InstallDeltaProtect,
    InstallWholeRestore,
    InstallWholeBookkeeping,
    InstallCanonicalClose,
    FactoryVmAcquire,
    FactoryVmInit,
    FactoryHostRuntimeInit,
    FactoryPackageAssembly,
    FactoryDeploymentAssembly,
    FactoryBootstrap,
    FactoryBootstrapPreflight,
    FactoryBootstrapMemoryViews,
    FactoryBootstrapKernelPublish,
    FactoryBootstrapLedgerAssembly,
    FactoryBootstrapDomainMaterialize,
    FactoryBootstrapMetadataPublish,
    FactoryBootstrapInitialStaging,
    FactoryInitialStagingBegin,
    FactoryInitialStagingPrepare,
    FactoryInitialStagingCommit,
    InitialStagingResolveCreate,
    InitialStagingLookup,
    InitialStagingActivate,
    InitialStagingRetire,
    InitialStagingCommitInit,
    InitialStagingMemoryPrepare,
    InitialStagingPublish,
    InitialStagingPagePlan,
    InitialStagingStagePages,
    InitialStagingApplyWrites,
    InitialStagingFinalize,
    CanonicalCloseRestore,
    CanonicalCloseAliasDetach,
    CanonicalCloseReservation,
    CanonicalCloseLeaseRelease,
    CanonicalCloseLeaseRetire,
    CanonicalCloseHandoff,
    CanonicalReleaseInventory,
    FactoryBootstrapCanonicalImport,
    FactoryBootstrapGateEnable,
    FactoryGateThreadAcquire,
    FactoryGateConfigure,
    FactoryHostBootstrapPublish,
    FactoryHostBootstrapPrepareTransaction,
    FactoryHostBootstrapRuntimeInstall,
    FactoryCanonicalStoreCreate,
    FactoryCanonicalPageImport,
    FactoryReservationAcquire,
    FactoryReservationReuse,
    FactoryExecutionAliasInstall,
    FactoryPublication,
    FactoryCanonicalPageMaterialize,
    FactoryMaterializeLeaseAssembly,
    FactoryMaterializeLeaseSample,
    FactoryMaterializeMetadataSample,
    FactoryMaterializeRunPlan,
    FactoryMaterializeRunValidate,
    FactoryMaterializeBackingWrite,
    FactoryMaintenanceAliasInstall,
    CleanupExportSnapshot,
    HostProjectionPrepare,
    HostPublicationSnapshot,
    HostPublicationPrepare,
}

impl Phase {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RunNext => "run_next",
            Self::CommonPackage => "common_package",
            Self::CommonPreload => "common_preload",
            Self::Factory => "factory",
            Self::Execute => "execute",
            Self::SoftwareLoop => "software_loop",
            Self::HostLoop => "host_loop",
            Self::ExecuteTail => "execute_tail",
            Self::Cleanup => "cleanup",
            Self::CommonCommitTail => "common_commit_tail",
            Self::HostPrepare => "host_prepare",
            Self::HostInstall => "host_install",
            Self::HostReclaim => "host_reclaim",
            Self::HostSessionAcquire => "host_session_acquire",
            Self::HostSessionClose => "host_session_close",
            Self::CleanupRevokeWindows => "cleanup_revoke_windows",
            Self::CleanupExportPages => "cleanup_export_pages",
            Self::CleanupRuntimeReclaim => "cleanup_runtime_reclaim",
            Self::ReclaimExecutionClose => "reclaim_execution_close",
            Self::ReclaimCacheReturn => "reclaim_cache_return",
            Self::ReclaimCanonicalClose => "reclaim_canonical_close",
            Self::CleanupMemoryViews => "cleanup_memory_views",
            Self::CleanupPublishHandoff => "cleanup_publish_handoff",
            Self::CleanupLedgerFinish => "cleanup_ledger_finish",
            Self::CleanupPoolCache => "cleanup_pool_cache",
            Self::InstallRevokeWindows => "install_revoke_windows",
            Self::InstallExecutionDeltas => "install_execution_deltas",
            Self::InstallWholeWindows => "install_whole_windows",
            Self::InstallDeltaValidate => "install_delta_validate",
            Self::InstallDeltaStructural => "install_delta_structural",
            Self::InstallDeltaIndex => "install_delta_index",
            Self::InstallDeltaProtect => "install_delta_protect",
            Self::InstallWholeRestore => "install_whole_restore",
            Self::InstallWholeBookkeeping => "install_whole_bookkeeping",
            Self::InstallCanonicalClose => "install_canonical_close",
            Self::FactoryVmAcquire => "factory_vm_acquire",
            Self::FactoryVmInit => "factory_vm_init",
            Self::FactoryHostRuntimeInit => "factory_host_runtime_init",
            Self::FactoryPackageAssembly => "factory_package_assembly",
            Self::FactoryDeploymentAssembly => "factory_deployment_assembly",
            Self::FactoryBootstrap => "factory_bootstrap",
            Self::FactoryBootstrapPreflight => "factory_bootstrap_preflight",
            Self::FactoryBootstrapMemoryViews => "factory_bootstrap_memory_views",
            Self::FactoryBootstrapKernelPublish => "factory_bootstrap_kernel_publish",
            Self::FactoryBootstrapLedgerAssembly => "factory_bootstrap_ledger_assembly",
            Self::FactoryBootstrapDomainMaterialize => "factory_bootstrap_domain_materialize",
            Self::FactoryBootstrapMetadataPublish => "factory_bootstrap_metadata_publish",
            Self::FactoryBootstrapInitialStaging => "factory_bootstrap_initial_staging",
            Self::FactoryInitialStagingBegin => "factory_initial_staging_begin",
            Self::FactoryInitialStagingPrepare => "factory_initial_staging_prepare",
            Self::FactoryInitialStagingCommit => "factory_initial_staging_commit",
            Self::InitialStagingResolveCreate => "initial_staging_resolve_create",
            Self::InitialStagingLookup => "initial_staging_lookup",
            Self::InitialStagingActivate => "initial_staging_activate",
            Self::InitialStagingRetire => "initial_staging_retire",
            Self::InitialStagingCommitInit => "initial_staging_commit_init",
            Self::InitialStagingMemoryPrepare => "initial_staging_memory_prepare",
            Self::InitialStagingPublish => "initial_staging_publish",
            Self::InitialStagingPagePlan => "initial_staging_page_plan",
            Self::InitialStagingStagePages => "initial_staging_stage_pages",
            Self::InitialStagingApplyWrites => "initial_staging_apply_writes",
            Self::InitialStagingFinalize => "initial_staging_finalize",
            Self::CanonicalCloseRestore => "canonical_close_restore",
            Self::CanonicalCloseAliasDetach => "canonical_close_alias_detach",
            Self::CanonicalCloseReservation => "canonical_close_reservation",
            Self::CanonicalCloseLeaseRelease => "canonical_close_lease_release",
            Self::CanonicalCloseLeaseRetire => "canonical_close_lease_retire",
            Self::CanonicalCloseHandoff => "canonical_close_handoff",
            Self::CanonicalReleaseInventory => "canonical_release_inventory",
            Self::FactoryBootstrapCanonicalImport => "factory_bootstrap_canonical_import",
            Self::FactoryBootstrapGateEnable => "factory_bootstrap_gate_enable",
            Self::FactoryGateThreadAcquire => "factory_gate_thread_acquire",
            Self::FactoryGateConfigure => "factory_gate_configure",
            Self::FactoryHostBootstrapPublish => "factory_host_bootstrap_publish",
            Self::FactoryHostBootstrapPrepareTransaction => {
                "factory_host_bootstrap_prepare_transaction"
            }
            Self::FactoryHostBootstrapRuntimeInstall => "factory_host_bootstrap_runtime_install",
            Self::FactoryCanonicalStoreCreate => "factory_canonical_store_create",
            Self::FactoryCanonicalPageImport => "factory_canonical_page_import",
            Self::FactoryReservationAcquire => "factory_reservation_acquire",
            Self::FactoryReservationReuse => "factory_reservation_reuse",
            Self::FactoryExecutionAliasInstall => "factory_execution_alias_install",
            Self::FactoryPublication => "factory_publication",
            Self::FactoryCanonicalPageMaterialize => "factory_canonical_page_materialize",
            Self::FactoryMaterializeLeaseAssembly => "factory_materialize_lease_assembly",
            Self::FactoryMaterializeLeaseSample => "factory_materialize_lease_sample",
            Self::FactoryMaterializeMetadataSample => "factory_materialize_metadata_sample",
            Self::FactoryMaterializeRunPlan => "factory_materialize_run_plan",
            Self::FactoryMaterializeRunValidate => "factory_materialize_run_validate",
            Self::FactoryMaterializeBackingWrite => "factory_materialize_backing_write",
            Self::FactoryMaintenanceAliasInstall => "factory_maintenance_alias_install",
            Self::CleanupExportSnapshot => "cleanup_export_snapshot",
            Self::HostProjectionPrepare => "host_projection_prepare",
            Self::HostPublicationSnapshot => "host_publication_snapshot",
            Self::HostPublicationPrepare => "host_publication_prepare",
        }
    }
}

/// Source is captured when an operation starts. Recursive work therefore
/// returns to its caller's source without a mutable global stage label.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub enum CostStage {
    Factory,
    Loop,
    Cleanup,
    Other,
    Unknown,
}

impl CostStage {
    pub const COUNT: usize = 5;
    pub const ALL: [Self; Self::COUNT] = [
        Self::Factory,
        Self::Loop,
        Self::Cleanup,
        Self::Other,
        Self::Unknown,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Factory => "factory",
            Self::Loop => "loop",
            Self::Cleanup => "cleanup",
            Self::Other => "other",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub enum CostOperation {
    BindGlobal,
    UnbindGlobal,
    SetViewPerm,
    ClearViewPerm,
    Reserve,
    Map,
    Protect,
    Restore,
    Unmap,
    Release,
}

impl CostOperation {
    pub const COUNT: usize = 10;
    pub const ALL: [Self; Self::COUNT] = [
        Self::BindGlobal,
        Self::UnbindGlobal,
        Self::SetViewPerm,
        Self::ClearViewPerm,
        Self::Reserve,
        Self::Map,
        Self::Protect,
        Self::Restore,
        Self::Unmap,
        Self::Release,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::BindGlobal => "bind_global",
            Self::UnbindGlobal => "unbind_global",
            Self::SetViewPerm => "set_view_perm",
            Self::ClearViewPerm => "clear_view_perm",
            Self::Reserve => "reserve",
            Self::Map => "map",
            Self::Protect => "protect",
            Self::Restore => "restore",
            Self::Unmap => "unmap",
            Self::Release => "release",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OperationCost {
    pub calls: u64,
    pub success_calls: u64,
    pub failure_calls: u64,
    pub requested_pages: u64,
    pub applied_pages: u64,
    pub elapsed_ns: u64,
}

impl OperationCost {
    const ZERO: Self = Self {
        calls: 0,
        success_calls: 0,
        failure_calls: 0,
        requested_pages: 0,
        applied_pages: 0,
        elapsed_ns: 0,
    };
}

/// High-frequency counters.  Call sites are added only by MMU-FLOW-03; the
/// collector has no clocks around individual memory operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub enum Counter {
    SoftwareRetiredSteps,
    HostRetiredSteps,
    HostScopeFastSkips,
    HostSegments,
    HostSegmentRollover,
    HostSegmentSystemDrops,
    HostSegmentFetchFaults,
    HostLoopSegmentAccountingSamples,
    HostLoopSegmentAccountingSampleNs,
    HostLoopScopeContextSamples,
    HostLoopScopeContextSampleNs,
    HostLoopScopeBindingSamples,
    HostLoopScopeBindingSampleNs,
    HostLoopScopeInstallSamples,
    HostLoopScopeInstallSampleNs,
    HostLoopScopeSignalPrepareSamples,
    HostLoopScopeSignalPrepareSampleNs,
    HostLoopScopeLeaseAcquireSamples,
    HostLoopScopeLeaseAcquireSampleNs,
    HostLoopScopeBindingClearSamples,
    HostLoopScopeBindingClearSampleNs,
    HostLoopScopeSignalClearSamples,
    HostLoopScopeSignalClearSampleNs,
    HostLoopScopeLeaseDepthClearSamples,
    HostLoopScopeLeaseDepthClearSampleNs,
    HostLoopScopeLeaseReleaseSamples,
    HostLoopScopeLeaseReleaseSampleNs,
    HostLoopSegmentCloseSamples,
    HostLoopSegmentCloseSampleNs,
    HostLoopFetchPrepareSamples,
    HostLoopFetchPrepareSampleNs,
    HostLoopScopeOpenSamples,
    HostLoopScopeOpenSampleNs,
    HostLoopFetchBatchOpenSamples,
    HostLoopFetchBatchOpenSampleNs,
    HostLoopSegmentExecuteSamples,
    HostLoopSegmentExecuteSampleNs,
    HostLoopInstructionFetchSamples,
    HostLoopInstructionFetchSampleNs,
    HostLoopContinuationCheckSamples,
    HostLoopContinuationCheckSampleNs,
    HostLoopFunctionInstructionFetchSamples,
    HostLoopFunctionInstructionFetchSampleNs,
    HostLoopFunctionSampleTargets,
    HostLoopFunctionSampleMisses,
    HostLoopBackendReadySamples,
    HostLoopBackendReadySampleNs,
    HostLoopInstructionChargeSamples,
    HostLoopInstructionChargeSampleNs,
    HostLoopUserPreflightSamples,
    HostLoopUserPreflightSampleNs,
    HostLoopInstructionBodySamples,
    HostLoopInstructionBodySampleNs,
    HostLoopInstructionSampleTargets,
    HostLoopInstructionSampleMisses,
    HostLoopGuardedInstructionExecuteSamples,
    HostLoopGuardedInstructionExecuteSampleNs,
    HostLoopUnguardedMemoryInstructionExecuteSamples,
    HostLoopUnguardedMemoryInstructionExecuteSampleNs,
    HostLoopNonMemoryInstructionExecuteSamples,
    HostLoopNonMemoryInstructionExecuteSampleNs,
    SoftwareRoutes,
    HostRoutes,
    HostBoundAccesses,
    HostDynamicAccesses,
    Fetches,
    Loads,
    Stores,
    ScalarBytes,
    SoftwareTranslations,
    TranslationCacheHits,
    TranslationCacheMisses,
    RangeSlowPaths,
    MappingContextScopes,
    GuardedReadCalls,
    GuardedWriteCalls,
    GuardedReadBytes,
    GuardedWriteBytes,
    HostDeltaPlanCalls,
    HostDeltaPlanPages,
    HostDeltaPlanAliases,
    HostDeltaPlanLookupComparisons,
    HostDeltaPlanOffsetSetBuilds,
    HostDeltaPlanNs,
    MappingDeltaExact,
    MappingDeltaPermissionOnly,
    MappingDeltaAdd,
    MappingDeltaRemove,
    MappingDeltaReplace,
    MappingDeltaFresh,
    HostExecutionDeltaRestoreRuns,
    HostExecutionDeltaRestorePages,
    HostExecutionDeltaMapRuns,
    HostExecutionDeltaMapPages,
    AliasesDetached,
    RestoreReservationCalls,
    RestoreReservationBytes,
    CanonicalPagesSnapshotted,
    CanonicalBytesSnapshotted,
    CanonicalResetPagesElided,
    CanonicalResetBytesElided,
    CanonicalSnapshotBatches,
    CanonicalPageReleaseRuns,
    CanonicalPagesReleasedInRuns,
    ExecutionWindowsRecycled,
    ProcessCacheHits,
    ProcessCacheMisses,
    ProcessCacheEvictions,
    CanonicalWindowCacheHits,
    CanonicalWindowCacheMisses,
    CanonicalWindowCacheEvictions,
    FactoryVmPoolReuses,
    FactoryVmPoolBuilds,
    FactoryRuntimeInitializations,
    FactoryCanonicalStoreCreates,
    FactoryCanonicalReservationReuses,
    FactoryCanonicalReservationAcquires,
    FactoryCanonicalPagesImported,
    HostMaterialCacheHits,
    HostMaterialCacheMisses,
    HostMaterialCacheStagedPages,
    HostMaterialCacheReturnedPages,
    HostMaterialCacheReplacedPages,
    HostMaterialCacheBudgetSkips,
    HostMaterialStoreReuses,
    HostMaterialStoreChecks,
    HostMaterialStoreRejectActive,
    HostMaterialStoreRejectEmpty,
    HostMaterialStoreRejectLength,
    HostMaterialStoreRejectMixed,
    HostMaterialStoreRejectOffset,
    HostMaterialStoreRejectMissing,
    HostMaterialStoreRejectInvalid,
    HostMaterialStoreRejectOccupied,
    HostMaterialStoreCheckErrors,
    HostMaintenanceMapRuns,
    HostMaintenanceMapPages,
    HostMaintenanceMapBatches,
    HostMaintenanceGapSplits,
    HostMaintenanceStoreSplits,
    HostMaintenanceOffsetSplits,
    HostExecutionPlanMapRuns,
    HostExecutionPlanMapPages,
    HostMaterialCacheLookupCalls,
    HostMaterialCacheLookupPages,
    HostMaterialCacheLookupNs,
    HostMaterialCacheStageCalls,
    HostMaterialCacheStagePages,
    HostMaterialCacheStageNs,
    HostMaterialCacheCloseCalls,
    HostMaterialCacheClosePages,
    HostMaterialCacheCloseNs,
    HostMaterialCacheCloseLockAcquisitions,
    HostMaterialCacheCloseCheckedPages,
    HostMaterialCacheRetireCalls,
    HostMaterialCacheRetirePages,
    HostMaterialCacheRetireNs,
    HostMaterialDirectoryRetainedEntries,
    HostMaterialDirectoryInsertedEntries,
    HostMaterialDirectoryRemovedEntries,
    HostMaterialDirectoryFastPaths,
    HostMaterialDirectoryRebuilds,
    HostMaterialDirectoryCheckedEntries,
    HostMaterialPageBudgetClaimAttempts,
    HostMaterialPageBudgetReleases,
    HostMaterialStoreBudgetClaimAttempts,
    HostMaterialStoreBudgetReleases,
    FactoryMaintenanceAliasesInstalled,
    FactoryMaintenanceAliasMapCalls,
    FactoryExecutionReservationReuses,
    FactoryExecutionReservationAcquires,
    FactoryExecutionAliasesInstalled,
    FactoryExecutionAliasMapCalls,
    FactoryPublications,
    FactoryPublishedReservedBytes,
    FactoryPublishedVmas,
    FactoryPublishedFds,
    FactoryPublishedPages,
    FactoryPublishedAliases,
    FactoryCanonicalPageInitializations,
    FactoryCanonicalPageMaterializeWriteCalls,
    FactoryCanonicalPageGenerationClones,
    HostCanonicalPrepareFactoryTotalCalls,
    HostCanonicalPrepareFactoryTotalFailures,
    HostCanonicalPrepareFactoryTotalPages,
    HostCanonicalPrepareFactoryTotalNs,
    HostCanonicalPrepareFactoryAssemblyCalls,
    HostCanonicalPrepareFactoryAssemblyFailures,
    HostCanonicalPrepareFactoryAssemblyPages,
    HostCanonicalPrepareFactoryAssemblyNs,
    HostCanonicalPrepareFactoryRunPlanCalls,
    HostCanonicalPrepareFactoryRunPlanFailures,
    HostCanonicalPrepareFactoryRunPlanPages,
    HostCanonicalPrepareFactoryRunPlanNs,
    HostCanonicalPrepareFactoryRunValidateCalls,
    HostCanonicalPrepareFactoryRunValidateFailures,
    HostCanonicalPrepareFactoryRunValidatePages,
    HostCanonicalPrepareFactoryRunValidateNs,
    HostCanonicalPrepareFactoryBackingWriteCalls,
    HostCanonicalPrepareFactoryBackingWriteFailures,
    HostCanonicalPrepareFactoryBackingWritePages,
    HostCanonicalPrepareFactoryBackingWriteNs,
    HostCanonicalPrepareFactoryMaterialPages,
    HostCanonicalPrepareFactoryMaterialAcquireSamples,
    HostCanonicalPrepareFactoryMaterialAcquireFailures,
    HostCanonicalPrepareFactoryMaterialAcquireNs,
    HostCanonicalPrepareFactoryMaterialInsertSamples,
    HostCanonicalPrepareFactoryMaterialInsertFailures,
    HostCanonicalPrepareFactoryMaterialInsertNs,
    HostCanonicalPrepareFactoryUpdatePages,
    HostCanonicalPrepareFactoryUpdateAcquireSamples,
    HostCanonicalPrepareFactoryUpdateAcquireFailures,
    HostCanonicalPrepareFactoryUpdateAcquireNs,
    HostCanonicalPrepareFactoryUpdateInsertSamples,
    HostCanonicalPrepareFactoryUpdateInsertFailures,
    HostCanonicalPrepareFactoryUpdateInsertNs,
    HostCanonicalPrepareFactoryRetainedPages,
    HostCanonicalPrepareFactoryRetainedAcquireSamples,
    HostCanonicalPrepareFactoryRetainedAcquireFailures,
    HostCanonicalPrepareFactoryRetainedAcquireNs,
    HostCanonicalPrepareFactoryRetainedInsertSamples,
    HostCanonicalPrepareFactoryRetainedInsertFailures,
    HostCanonicalPrepareFactoryRetainedInsertNs,
    HostCanonicalPrepareLoopTotalCalls,
    HostCanonicalPrepareLoopTotalFailures,
    HostCanonicalPrepareLoopTotalPages,
    HostCanonicalPrepareLoopTotalNs,
    HostCanonicalPrepareLoopAssemblyCalls,
    HostCanonicalPrepareLoopAssemblyFailures,
    HostCanonicalPrepareLoopAssemblyPages,
    HostCanonicalPrepareLoopAssemblyNs,
    HostCanonicalPrepareLoopRunPlanCalls,
    HostCanonicalPrepareLoopRunPlanFailures,
    HostCanonicalPrepareLoopRunPlanPages,
    HostCanonicalPrepareLoopRunPlanNs,
    HostCanonicalPrepareLoopRunValidateCalls,
    HostCanonicalPrepareLoopRunValidateFailures,
    HostCanonicalPrepareLoopRunValidatePages,
    HostCanonicalPrepareLoopRunValidateNs,
    HostCanonicalPrepareLoopBackingWriteCalls,
    HostCanonicalPrepareLoopBackingWriteFailures,
    HostCanonicalPrepareLoopBackingWritePages,
    HostCanonicalPrepareLoopBackingWriteNs,
    HostCanonicalPrepareLoopMaterialPages,
    HostCanonicalPrepareLoopMaterialAcquireSamples,
    HostCanonicalPrepareLoopMaterialAcquireFailures,
    HostCanonicalPrepareLoopMaterialAcquireNs,
    HostCanonicalPrepareLoopMaterialInsertSamples,
    HostCanonicalPrepareLoopMaterialInsertFailures,
    HostCanonicalPrepareLoopMaterialInsertNs,
    HostCanonicalPrepareLoopUpdatePages,
    HostCanonicalPrepareLoopUpdateAcquireSamples,
    HostCanonicalPrepareLoopUpdateAcquireFailures,
    HostCanonicalPrepareLoopUpdateAcquireNs,
    HostCanonicalPrepareLoopUpdateInsertSamples,
    HostCanonicalPrepareLoopUpdateInsertFailures,
    HostCanonicalPrepareLoopUpdateInsertNs,
    HostCanonicalPrepareLoopRetainedPages,
    HostCanonicalPrepareLoopRetainedAcquireSamples,
    HostCanonicalPrepareLoopRetainedAcquireFailures,
    HostCanonicalPrepareLoopRetainedAcquireNs,
    HostCanonicalPrepareLoopRetainedInsertSamples,
    HostCanonicalPrepareLoopRetainedInsertFailures,
    HostCanonicalPrepareLoopRetainedInsertNs,
    HostCanonicalPrepareOtherTotalCalls,
    HostCanonicalPrepareOtherTotalFailures,
    HostCanonicalPrepareOtherTotalPages,
    HostCanonicalPrepareOtherTotalNs,
    HostCanonicalPrepareOtherAssemblyCalls,
    HostCanonicalPrepareOtherAssemblyFailures,
    HostCanonicalPrepareOtherAssemblyPages,
    HostCanonicalPrepareOtherAssemblyNs,
    HostCanonicalPrepareOtherRunPlanCalls,
    HostCanonicalPrepareOtherRunPlanFailures,
    HostCanonicalPrepareOtherRunPlanPages,
    HostCanonicalPrepareOtherRunPlanNs,
    HostCanonicalPrepareOtherRunValidateCalls,
    HostCanonicalPrepareOtherRunValidateFailures,
    HostCanonicalPrepareOtherRunValidatePages,
    HostCanonicalPrepareOtherRunValidateNs,
    HostCanonicalPrepareOtherBackingWriteCalls,
    HostCanonicalPrepareOtherBackingWriteFailures,
    HostCanonicalPrepareOtherBackingWritePages,
    HostCanonicalPrepareOtherBackingWriteNs,
    HostCanonicalPrepareOtherMaterialPages,
    HostCanonicalPrepareOtherMaterialAcquireSamples,
    HostCanonicalPrepareOtherMaterialAcquireFailures,
    HostCanonicalPrepareOtherMaterialAcquireNs,
    HostCanonicalPrepareOtherMaterialInsertSamples,
    HostCanonicalPrepareOtherMaterialInsertFailures,
    HostCanonicalPrepareOtherMaterialInsertNs,
    HostCanonicalPrepareOtherUpdatePages,
    HostCanonicalPrepareOtherUpdateAcquireSamples,
    HostCanonicalPrepareOtherUpdateAcquireFailures,
    HostCanonicalPrepareOtherUpdateAcquireNs,
    HostCanonicalPrepareOtherUpdateInsertSamples,
    HostCanonicalPrepareOtherUpdateInsertFailures,
    HostCanonicalPrepareOtherUpdateInsertNs,
    HostCanonicalPrepareOtherRetainedPages,
    HostCanonicalPrepareOtherRetainedAcquireSamples,
    HostCanonicalPrepareOtherRetainedAcquireFailures,
    HostCanonicalPrepareOtherRetainedAcquireNs,
    HostCanonicalPrepareOtherRetainedInsertSamples,
    HostCanonicalPrepareOtherRetainedInsertFailures,
    HostCanonicalPrepareOtherRetainedInsertNs,
    HostPublicationsPrepared,
    HostPublicationViewsScanned,
    HostPublicationPagesScanned,
    HostWriteDirectoriesAllocated,
    HostWriteLeavesAllocated,
    HostWriteLeavesReused,
    HostWriteTrackedLeavesRebuilt,
    HostEvidenceBindings,
    HostWritePrepareBindings,
    HostWritePrepareKernelBindings,
    HostWritePrepareUserBindings,
    HostWritePrepareUniqueBackendPages,
    HostWritePrepareRepeatedBackendPages,
    HostWritePrepareCrossDirectoryBindings,
    HostWritePrepareKernelPrivateBindings,
    HostWritePrepareKernelObjectBindings,
    HostWritePrepareKernelUntrackedBindings,
    HostWritePrepareUserPrivateBindings,
    HostWritePrepareUserObjectBindings,
    HostWritePrepareUserUntrackedBindings,
    HostWritePrepareTrackedResults,
    HostWritePrepareUntrackedResults,
    HostWritePrepareFailures,
    HostWritePrepareOwnerScanRows,
    HostWritePrepareBinaryComparisons,
    HostWritePrepareEvidenceArcClones,
    HostWritePrepareTemporaryVectors,
    HostWritePrepareCapacityGrowths,
    HostWritePrepareGrowthLiveEntries,
    HostWritePreparePushedEntries,
    HostWritePrepareReusedBindingEntries,
    HostWritePrepareFilledBindingEntries,
    HostWritePrepareDiscardedBindingEntries,
    HostWritePrepareDeniedEntriesInitialized,
    HostWritePrepareReuseChecks,
    HostWritePrepareReuseBindingChecks,
    HostWritePrepareBindingCalls,
    HostWritePrepareBindingSamples,
    HostWritePrepareBindingSampleNs,
    HostWritePrepareOwnerCalls,
    HostWritePrepareOwnerSamples,
    HostWritePrepareOwnerSampleNs,
    HostWritePrepareBackingCalls,
    HostWritePrepareBackingSamples,
    HostWritePrepareBackingSampleNs,
    HostWritePrepareMemberCalls,
    HostWritePrepareMemberSamples,
    HostWritePrepareMemberSampleNs,
    HostWritePrepareBitmapCalls,
    HostWritePrepareBitmapSamples,
    HostWritePrepareBitmapSampleNs,
    HostWritePrepareBinarySearchCalls,
    HostWritePrepareBinarySearchSamples,
    HostWritePrepareBinarySearchSampleNs,
    HostWritePrepareViewCalls,
    HostWritePrepareViewSamples,
    HostWritePrepareViewSampleNs,
    HostWritePreparePermitCalls,
    HostWritePreparePermitSamples,
    HostWritePreparePermitSampleNs,
    HostWritePrepareArcCloneCalls,
    HostWritePrepareArcCloneSamples,
    HostWritePrepareArcCloneSampleNs,
    HostWritePreparePushCalls,
    HostWritePreparePushSamples,
    HostWritePreparePushSampleNs,
    HostWritePrepareDirectoryAllocateCalls,
    HostWritePrepareDirectoryAllocateSamples,
    HostWritePrepareDirectoryAllocateSampleNs,
    HostWritePrepareReuseCheckCalls,
    HostWritePrepareReuseCheckSamples,
    HostWritePrepareReuseCheckSampleNs,
    HostWritePrepareLeafInitializeCalls,
    HostWritePrepareLeafInitializeSamples,
    HostWritePrepareLeafInitializeSampleNs,
    HostWritePrepareLeafFillCalls,
    HostWritePrepareLeafFillSamples,
    HostWritePrepareLeafFillSampleNs,
    HostWritePrepareLeafInstallCalls,
    HostWritePrepareLeafInstallSamples,
    HostWritePrepareLeafInstallSampleNs,
    HostWritePrepareTemporaryDropCalls,
    HostWritePrepareTemporaryDropSamples,
    HostWritePrepareTemporaryDropSampleNs,
    HostWritePrepareDirectoryTotalCalls,
    HostWritePrepareDirectoryTotalSamples,
    HostWritePrepareDirectoryTotalSampleNs,
    HostReclaimGroupCalls,
    HostReclaimGroupPages,
    HostReclaimGroupNs,
    HostReclaimSortCalls,
    HostReclaimSortPages,
    HostReclaimSortNs,
    HostReclaimRunFindCalls,
    HostReclaimRunFindPages,
    HostReclaimRunFindNs,
    HostReclaimRunLockCalls,
    HostReclaimRunLockPages,
    HostReclaimRunLockNs,
    HostReclaimRunValidateCalls,
    HostReclaimRunValidatePages,
    HostReclaimRunValidateNs,
    HostReclaimStateRemoveCalls,
    HostReclaimStateRemovePages,
    HostReclaimStateRemoveNs,
    HostReclaimBudgetReturnCalls,
    HostReclaimBudgetReturnPages,
    HostReclaimBudgetReturnNs,
    HostReclaimLeaseLookupCalls,
    HostReclaimLeaseLookupSamples,
    HostReclaimLeaseLookupSampleNs,
    HostReclaimLeaseUniqueCheckCalls,
    HostReclaimLeaseUniqueCheckSamples,
    HostReclaimLeaseUniqueCheckSampleNs,
    HostReclaimLeaseRemoveCalls,
    HostReclaimLeaseRemoveSamples,
    HostReclaimLeaseRemoveSampleNs,
    HostReclaimLeaseDropCalls,
    HostReclaimLeaseDropSamples,
    HostReclaimLeaseDropSampleNs,
    HostReclaimImmutableRemoveCalls,
    HostReclaimImmutableRemoveSamples,
    HostReclaimImmutableRemoveSampleNs,
    HostReclaimAlreadyReleasedLeases,
    HostReclaimUniqueLeases,
    HostReclaimSharedLeases,
    HostReclaimImmutableRemoved,
    HostBbJalPreparedControlBodies,
    HostBbJalFallbackControlBodies,
    HostBbJalrPreparedControlBodies,
    HostBbJalrFallbackControlBodies,
    HostPublicationSnapshots,
    ContextInstallAttempts,
    ContextBoundaryHits,
    AuthorityProjectionPages,
    PlanProjectionPagesScanned,
    PlanPagesTranslated,
    PreparedListHits,
    PreparedListRebuilds,
    ObjectBackingPlanHits,
    ObjectBackingPlanRebuilds,
    ViewObjectPlanHits,
    ViewObjectPlanRebuilds,
    PreparedTemporaryVecAllocations,
    AuthorityPlanHits,
    AuthorityPlanRebuilds,
    SoftwarePermissionBatchAttempts,
    SoftwarePermissionStagedPages,
    SoftwarePermissionNoopBatches,
    SoftwarePermissionBatches,
    SoftwarePermissionRuns,
    SoftwarePermissionPages,
    HostObjectAliasPlanHits,
    HostObjectAliasPlanRebuilds,
    HostObjectAliasExactReuses,
    HostDeferredWindows,
    HostDeferredConvergences,
    HostDeferredExactResumes,
    HostPermissionBatches,
    HostPermissionRuns,
    HostPermissionRollbacks,
    HostProjectionPlans,
    HostProjectionPagesScanned,
    HostMaintenanceDeferredPages,
    HostMaintenanceDemandPages,
    HostMaintenanceDemandMapCalls,
    HostCandidateResidentPages,
    HostCandidateWrittenPages,
    HostCandidateNewPages,
    HostDonorCandidatesExamined,
    HostDonorSelections,
    HostDonorExactSelections,
    HostCanonicalAliasDetachCalls,
    HostCanonicalAliasDetachPages,
    HostCanonicalAliasDetachNs,
    HostCanonicalLeaseScanCalls,
    HostCanonicalLeaseScanPages,
    HostCanonicalLeaseScanNs,
    HostCanonicalLeaseReleaseCalls,
    HostCanonicalLeaseReleasePages,
    HostCanonicalLeaseReleaseNs,
    HostCanonicalLeaseRetireCalls,
    HostCanonicalLeaseRetirePages,
    HostCanonicalLeaseRetireNs,
    HostCanonicalAliasLockAcquisitions,
    HostCostRevokeWalkCalls,
    HostCostRevokeWalkPages,
    HostCostRevokeWalkNs,
    HostCostCanonicalCloseWalkCalls,
    HostCostCanonicalCloseWalkPages,
    HostCostCanonicalCloseWalkNs,
    HostCostPrepareWalkCalls,
    HostCostPrepareWalkPages,
    HostCostPrepareWalkNs,
    HostCostPrepareAllocateCopyCalls,
    HostCostPrepareAllocateCopyPages,
    HostCostPrepareAllocateCopyNs,
    HostCostRestoreSyscallCalls,
    HostCostRestoreSyscallPages,
    HostCostRestoreSyscallNs,
    HostCostMapSyscallCalls,
    HostCostMapSyscallPages,
    HostCostMapSyscallNs,
    HostCostReserveSyscallCalls,
    HostCostReserveSyscallPages,
    HostCostReserveSyscallNs,
    HostCostUnmapSyscallCalls,
    HostCostUnmapSyscallPages,
    HostCostUnmapSyscallNs,
    HostCostProtectSyscallCalls,
    HostCostProtectSyscallPages,
    HostCostProtectSyscallNs,
    HostCostReleaseSyscallCalls,
    HostCostReleaseSyscallPages,
    HostCostReleaseSyscallNs,
    HostCostMaterializeCopyCalls,
    HostCostMaterializeCopyPages,
    HostCostMaterializeCopyNs,
    HostPrepareReservationReuseHits,
    HostBbCacheHits,
    HostBbCacheMisses,
    HostBbBlocks,
    HostBbStraightFastOps,
    HostBbKernelLoads,
    HostBbKernelStores,
    HostBbUserLoads,
    HostBbUserStores,
    HostBbLookupSamples,
    HostBbLookupSampleNs,
    HostBbBlockProofSamples,
    HostBbBlockProofSampleNs,
    HostBbColdFillSamples,
    HostBbColdFillSampleNs,
    HostBbGuardSamples,
    HostBbGuardSampleNs,
    HostBbChargeSamples,
    HostBbChargeSampleNs,
    HostBbClassifySamples,
    HostBbClassifySampleNs,
    HostBbPreflightSamples,
    HostBbPreflightSampleNs,
    HostBbBodySamples,
    HostBbBodySampleNs,
    HostBbExecuteSamples,
    HostBbExecuteSampleNs,
    HostBbLookupCalls,
    HostBbLookupEmpty,
    HostBbLookupPcConflict,
    HostBbLookupIdentityConflict,
    HostBbStaticClassifications,
    HostScopedLoadAttempts,
    HostScopedStoreAttempts,
    HostScopedShapeChecks,
    HostScopedShapeFaults,
    HostScopedGuardReads,
    HostScopedGuardWrites,
    HostStaticScopeReadChecks,
    HostStaticScopeWriteChecks,
    HostBbUserStoreAttempts,
    HostBbUserStore8Attempts,
    HostBbUserStore16Attempts,
    HostBbUserStore32Attempts,
    HostBbFetchCurrentAttempts,
    HostBbFetchLookaheadAttempts,
    HostBbFetchJumpAttempts,
    HostBbLookaheadExistingRefetches,
    HostBbLookaheadStopOnCached,
    HostBbCacheLookupOuterAttempts,
    HostBbCacheLookupInnerAttempts,
    HostBbCacheLookupLookaheadAttempts,
    BackendFullChecks,
    BackendBoundFastChecks,
    BackendBoundFastRejects,
    BackendBoundFetchProofs,
    BackendBoundFetchProofRejects,
    BackendBoundDataProofs,
    BackendBoundDataFallbacks,
    Hm2UserLoadGuards,
    Hm2UserLoadCharged,
    Hm2UserLoadHandled,
    Hm2UserLoadBodyOk,
    Hm2UserLoadBodyError,
    Hm2UserStoreGuards,
    Hm2UserStoreCharged,
    Hm2UserStoreHandled,
    Hm2UserStoreBodyOk,
    Hm2UserStoreBodyError,
    Hm2KernelLoadGuards,
    Hm2KernelLoadCharged,
    Hm2KernelLoadHandled,
    Hm2KernelLoadBodyOk,
    Hm2KernelLoadBodyError,
    Hm2KernelStoreGuards,
    Hm2KernelStoreCharged,
    Hm2KernelStoreHandled,
    Hm2KernelStoreBodyOk,
    Hm2KernelStoreBodyError,
    HostBbProfileRuns,
    HostBbSampleTargets,
    HostBbSampleMisses,
    HostBbInstructionSamples,
    HostBbScopeCloseSamples,
    HostBbScopeCloseSampleNs,
    HostBbFetchPrepareSamples,
    HostBbFetchPrepareSampleNs,
    HostBbScopeOpenSamples,
    HostBbScopeOpenSampleNs,
    HostBbCacheLookupSamples,
    HostBbCacheLookupSampleNs,
    HostBbChargeProofSamples,
    HostBbChargeProofSampleNs,
    HostBbColdFetchSamples,
    HostBbColdFetchSampleNs,
    HostBbColdLookaheadFetchSamples,
    HostBbColdLookaheadFetchSampleNs,
    HostBbColdDecodeSamples,
    HostBbColdDecodeSampleNs,
    HostBbColdInsertSamples,
    HostBbColdInsertSampleNs,
    HostBbExecutionGuardSamples,
    HostBbExecutionGuardSampleNs,
    HostBbRetireSamples,
    HostBbRetireSampleNs,
    HostBbSystemSamples,
    HostBbSystemSampleNs,
    HostBbLoadBodySamples,
    HostBbLoadBodySampleNs,
    HostBbStoreBodySamples,
    HostBbStoreBodySampleNs,
    HostBbAluBodySamples,
    HostBbAluBodySampleNs,
    HostBbControlBodySamples,
    HostBbControlBodySampleNs,
    HostBbUnsupportedBodySamples,
    HostBbUnsupportedBodySampleNs,
    HostKernelLoadAttempts,
    HostKernelLoadSampleTargets,
    HostKernelLoadSuccessSamples,
    HostKernelLoadFailedSamples,
    HostKernelLoadMissedSamples,
    HostKernelLoadEnvelopeSampleNs,
    HostKernelLoadIdentitySampleNs,
    HostKernelLoadBindingSampleNs,
    HostKernelLoadShapeSampleNs,
    HostKernelLoadAddressSampleNs,
    HostKernelLoadAccessSampleNs,
    HostKernelLoadWriteTargetSampleNs,
    HostKernelLoadEvidenceSampleNs,
    HostKernelLoadResultSampleNs,
    HostKernelStoreAttempts,
    HostKernelStoreSampleTargets,
    HostKernelStoreSuccessSamples,
    HostKernelStoreFailedSamples,
    HostKernelStoreMissedSamples,
    HostKernelStoreEnvelopeSampleNs,
    HostKernelStoreIdentitySampleNs,
    HostKernelStoreBindingSampleNs,
    HostKernelStoreShapeSampleNs,
    HostKernelStoreAddressSampleNs,
    HostKernelStoreAccessSampleNs,
    HostKernelStoreWriteTargetSampleNs,
    HostKernelStoreEvidenceSampleNs,
    HostKernelStoreResultSampleNs,
    InstallDeltaAdds,
    InstallDeltaReplaces,
    InstallDeltaRemoves,
    InstallDeltaProtects,
    InstallAddEligibleRuns,
    InstallAddEligiblePages,
    InstallAddSingletonPages,
    InitialStagingFresh,
    InitialStagingRetained,
    InitialStagingPendingWrites,
    InitialStagingZeroOps,
    InitialStagingZeroBytes,
    InitialStagingCopyOps,
    InitialStagingCopyBytes,
    InitialStagingBytesOps,
    InitialStagingBytesBytes,
    InitialStagingTouchedPages,
    InitialStagingWrittenPages,
    InitialStagingAdoptedPages,
    ReclaimReleaseInventoryStores,
    ReclaimReleaseInventoryRuns,
    ReclaimReleaseInventoryPages,
    ReclaimReleaseSharedLeases,
    ReclaimReleaseGapIntervals,
    ReclaimReleaseGapSpanPages,
    ReclaimReleaseEmptyGapIntervals,
    ReclaimReleaseEmptyGapSpanPages,
    ReclaimReleaseOccupiedGapIntervals,
    ReclaimReleaseGapStatePages,
    ReclaimReleaseGapLeasedPages,
    ReclaimReleaseGapQuarantinedPages,
    ReclaimReleaseGapAliasedPages,
    ReclaimReleaseSmallEmptyGaps,
    ReclaimReleaseLargeEmptyGaps,
    ReclaimReleaseSingletonRuns,
    ReclaimReleaseSmallRuns,
    ReclaimReleaseLargeRuns,
    ReclaimReleaseSelectedSpanPages,
    ReclaimReleaseInventoryErrors,
}

impl Counter {
    pub const COUNT: usize = Self::ReclaimReleaseInventoryErrors as usize + 1;

    pub const ALL: [Self; Self::COUNT] = [
        Self::SoftwareRetiredSteps,
        Self::HostRetiredSteps,
        Self::HostScopeFastSkips,
        Self::HostSegments,
        Self::HostSegmentRollover,
        Self::HostSegmentSystemDrops,
        Self::HostSegmentFetchFaults,
        Self::HostLoopSegmentAccountingSamples,
        Self::HostLoopSegmentAccountingSampleNs,
        Self::HostLoopScopeContextSamples,
        Self::HostLoopScopeContextSampleNs,
        Self::HostLoopScopeBindingSamples,
        Self::HostLoopScopeBindingSampleNs,
        Self::HostLoopScopeInstallSamples,
        Self::HostLoopScopeInstallSampleNs,
        Self::HostLoopScopeSignalPrepareSamples,
        Self::HostLoopScopeSignalPrepareSampleNs,
        Self::HostLoopScopeLeaseAcquireSamples,
        Self::HostLoopScopeLeaseAcquireSampleNs,
        Self::HostLoopScopeBindingClearSamples,
        Self::HostLoopScopeBindingClearSampleNs,
        Self::HostLoopScopeSignalClearSamples,
        Self::HostLoopScopeSignalClearSampleNs,
        Self::HostLoopScopeLeaseDepthClearSamples,
        Self::HostLoopScopeLeaseDepthClearSampleNs,
        Self::HostLoopScopeLeaseReleaseSamples,
        Self::HostLoopScopeLeaseReleaseSampleNs,
        Self::HostLoopSegmentCloseSamples,
        Self::HostLoopSegmentCloseSampleNs,
        Self::HostLoopFetchPrepareSamples,
        Self::HostLoopFetchPrepareSampleNs,
        Self::HostLoopScopeOpenSamples,
        Self::HostLoopScopeOpenSampleNs,
        Self::HostLoopFetchBatchOpenSamples,
        Self::HostLoopFetchBatchOpenSampleNs,
        Self::HostLoopSegmentExecuteSamples,
        Self::HostLoopSegmentExecuteSampleNs,
        Self::HostLoopInstructionFetchSamples,
        Self::HostLoopInstructionFetchSampleNs,
        Self::HostLoopContinuationCheckSamples,
        Self::HostLoopContinuationCheckSampleNs,
        Self::HostLoopFunctionInstructionFetchSamples,
        Self::HostLoopFunctionInstructionFetchSampleNs,
        Self::HostLoopFunctionSampleTargets,
        Self::HostLoopFunctionSampleMisses,
        Self::HostLoopBackendReadySamples,
        Self::HostLoopBackendReadySampleNs,
        Self::HostLoopInstructionChargeSamples,
        Self::HostLoopInstructionChargeSampleNs,
        Self::HostLoopUserPreflightSamples,
        Self::HostLoopUserPreflightSampleNs,
        Self::HostLoopInstructionBodySamples,
        Self::HostLoopInstructionBodySampleNs,
        Self::HostLoopInstructionSampleTargets,
        Self::HostLoopInstructionSampleMisses,
        Self::HostLoopGuardedInstructionExecuteSamples,
        Self::HostLoopGuardedInstructionExecuteSampleNs,
        Self::HostLoopUnguardedMemoryInstructionExecuteSamples,
        Self::HostLoopUnguardedMemoryInstructionExecuteSampleNs,
        Self::HostLoopNonMemoryInstructionExecuteSamples,
        Self::HostLoopNonMemoryInstructionExecuteSampleNs,
        Self::SoftwareRoutes,
        Self::HostRoutes,
        Self::HostBoundAccesses,
        Self::HostDynamicAccesses,
        Self::Fetches,
        Self::Loads,
        Self::Stores,
        Self::ScalarBytes,
        Self::SoftwareTranslations,
        Self::TranslationCacheHits,
        Self::TranslationCacheMisses,
        Self::RangeSlowPaths,
        Self::MappingContextScopes,
        Self::GuardedReadCalls,
        Self::GuardedWriteCalls,
        Self::GuardedReadBytes,
        Self::GuardedWriteBytes,
        Self::HostDeltaPlanCalls,
        Self::HostDeltaPlanPages,
        Self::HostDeltaPlanAliases,
        Self::HostDeltaPlanLookupComparisons,
        Self::HostDeltaPlanOffsetSetBuilds,
        Self::HostDeltaPlanNs,
        Self::MappingDeltaExact,
        Self::MappingDeltaPermissionOnly,
        Self::MappingDeltaAdd,
        Self::MappingDeltaRemove,
        Self::MappingDeltaReplace,
        Self::MappingDeltaFresh,
        Self::HostExecutionDeltaRestoreRuns,
        Self::HostExecutionDeltaRestorePages,
        Self::HostExecutionDeltaMapRuns,
        Self::HostExecutionDeltaMapPages,
        Self::AliasesDetached,
        Self::RestoreReservationCalls,
        Self::RestoreReservationBytes,
        Self::CanonicalPagesSnapshotted,
        Self::CanonicalBytesSnapshotted,
        Self::CanonicalResetPagesElided,
        Self::CanonicalResetBytesElided,
        Self::CanonicalSnapshotBatches,
        Self::CanonicalPageReleaseRuns,
        Self::CanonicalPagesReleasedInRuns,
        Self::ExecutionWindowsRecycled,
        Self::ProcessCacheHits,
        Self::ProcessCacheMisses,
        Self::ProcessCacheEvictions,
        Self::CanonicalWindowCacheHits,
        Self::CanonicalWindowCacheMisses,
        Self::CanonicalWindowCacheEvictions,
        Self::FactoryVmPoolReuses,
        Self::FactoryVmPoolBuilds,
        Self::FactoryRuntimeInitializations,
        Self::FactoryCanonicalStoreCreates,
        Self::FactoryCanonicalReservationReuses,
        Self::FactoryCanonicalReservationAcquires,
        Self::FactoryCanonicalPagesImported,
        Self::HostMaterialCacheHits,
        Self::HostMaterialCacheMisses,
        Self::HostMaterialCacheStagedPages,
        Self::HostMaterialCacheReturnedPages,
        Self::HostMaterialCacheReplacedPages,
        Self::HostMaterialCacheBudgetSkips,
        Self::HostMaterialStoreReuses,
        Self::HostMaterialStoreChecks,
        Self::HostMaterialStoreRejectActive,
        Self::HostMaterialStoreRejectEmpty,
        Self::HostMaterialStoreRejectLength,
        Self::HostMaterialStoreRejectMixed,
        Self::HostMaterialStoreRejectOffset,
        Self::HostMaterialStoreRejectMissing,
        Self::HostMaterialStoreRejectInvalid,
        Self::HostMaterialStoreRejectOccupied,
        Self::HostMaterialStoreCheckErrors,
        Self::HostMaintenanceMapRuns,
        Self::HostMaintenanceMapPages,
        Self::HostMaintenanceMapBatches,
        Self::HostMaintenanceGapSplits,
        Self::HostMaintenanceStoreSplits,
        Self::HostMaintenanceOffsetSplits,
        Self::HostExecutionPlanMapRuns,
        Self::HostExecutionPlanMapPages,
        Self::HostMaterialCacheLookupCalls,
        Self::HostMaterialCacheLookupPages,
        Self::HostMaterialCacheLookupNs,
        Self::HostMaterialCacheStageCalls,
        Self::HostMaterialCacheStagePages,
        Self::HostMaterialCacheStageNs,
        Self::HostMaterialCacheCloseCalls,
        Self::HostMaterialCacheClosePages,
        Self::HostMaterialCacheCloseNs,
        Self::HostMaterialCacheCloseLockAcquisitions,
        Self::HostMaterialCacheCloseCheckedPages,
        Self::HostMaterialCacheRetireCalls,
        Self::HostMaterialCacheRetirePages,
        Self::HostMaterialCacheRetireNs,
        Self::HostMaterialDirectoryRetainedEntries,
        Self::HostMaterialDirectoryInsertedEntries,
        Self::HostMaterialDirectoryRemovedEntries,
        Self::HostMaterialDirectoryFastPaths,
        Self::HostMaterialDirectoryRebuilds,
        Self::HostMaterialDirectoryCheckedEntries,
        Self::HostMaterialPageBudgetClaimAttempts,
        Self::HostMaterialPageBudgetReleases,
        Self::HostMaterialStoreBudgetClaimAttempts,
        Self::HostMaterialStoreBudgetReleases,
        Self::FactoryMaintenanceAliasesInstalled,
        Self::FactoryMaintenanceAliasMapCalls,
        Self::FactoryExecutionReservationReuses,
        Self::FactoryExecutionReservationAcquires,
        Self::FactoryExecutionAliasesInstalled,
        Self::FactoryExecutionAliasMapCalls,
        Self::FactoryPublications,
        Self::FactoryPublishedReservedBytes,
        Self::FactoryPublishedVmas,
        Self::FactoryPublishedFds,
        Self::FactoryPublishedPages,
        Self::FactoryPublishedAliases,
        Self::FactoryCanonicalPageInitializations,
        Self::FactoryCanonicalPageMaterializeWriteCalls,
        Self::FactoryCanonicalPageGenerationClones,
        Self::HostCanonicalPrepareFactoryTotalCalls,
        Self::HostCanonicalPrepareFactoryTotalFailures,
        Self::HostCanonicalPrepareFactoryTotalPages,
        Self::HostCanonicalPrepareFactoryTotalNs,
        Self::HostCanonicalPrepareFactoryAssemblyCalls,
        Self::HostCanonicalPrepareFactoryAssemblyFailures,
        Self::HostCanonicalPrepareFactoryAssemblyPages,
        Self::HostCanonicalPrepareFactoryAssemblyNs,
        Self::HostCanonicalPrepareFactoryRunPlanCalls,
        Self::HostCanonicalPrepareFactoryRunPlanFailures,
        Self::HostCanonicalPrepareFactoryRunPlanPages,
        Self::HostCanonicalPrepareFactoryRunPlanNs,
        Self::HostCanonicalPrepareFactoryRunValidateCalls,
        Self::HostCanonicalPrepareFactoryRunValidateFailures,
        Self::HostCanonicalPrepareFactoryRunValidatePages,
        Self::HostCanonicalPrepareFactoryRunValidateNs,
        Self::HostCanonicalPrepareFactoryBackingWriteCalls,
        Self::HostCanonicalPrepareFactoryBackingWriteFailures,
        Self::HostCanonicalPrepareFactoryBackingWritePages,
        Self::HostCanonicalPrepareFactoryBackingWriteNs,
        Self::HostCanonicalPrepareFactoryMaterialPages,
        Self::HostCanonicalPrepareFactoryMaterialAcquireSamples,
        Self::HostCanonicalPrepareFactoryMaterialAcquireFailures,
        Self::HostCanonicalPrepareFactoryMaterialAcquireNs,
        Self::HostCanonicalPrepareFactoryMaterialInsertSamples,
        Self::HostCanonicalPrepareFactoryMaterialInsertFailures,
        Self::HostCanonicalPrepareFactoryMaterialInsertNs,
        Self::HostCanonicalPrepareFactoryUpdatePages,
        Self::HostCanonicalPrepareFactoryUpdateAcquireSamples,
        Self::HostCanonicalPrepareFactoryUpdateAcquireFailures,
        Self::HostCanonicalPrepareFactoryUpdateAcquireNs,
        Self::HostCanonicalPrepareFactoryUpdateInsertSamples,
        Self::HostCanonicalPrepareFactoryUpdateInsertFailures,
        Self::HostCanonicalPrepareFactoryUpdateInsertNs,
        Self::HostCanonicalPrepareFactoryRetainedPages,
        Self::HostCanonicalPrepareFactoryRetainedAcquireSamples,
        Self::HostCanonicalPrepareFactoryRetainedAcquireFailures,
        Self::HostCanonicalPrepareFactoryRetainedAcquireNs,
        Self::HostCanonicalPrepareFactoryRetainedInsertSamples,
        Self::HostCanonicalPrepareFactoryRetainedInsertFailures,
        Self::HostCanonicalPrepareFactoryRetainedInsertNs,
        Self::HostCanonicalPrepareLoopTotalCalls,
        Self::HostCanonicalPrepareLoopTotalFailures,
        Self::HostCanonicalPrepareLoopTotalPages,
        Self::HostCanonicalPrepareLoopTotalNs,
        Self::HostCanonicalPrepareLoopAssemblyCalls,
        Self::HostCanonicalPrepareLoopAssemblyFailures,
        Self::HostCanonicalPrepareLoopAssemblyPages,
        Self::HostCanonicalPrepareLoopAssemblyNs,
        Self::HostCanonicalPrepareLoopRunPlanCalls,
        Self::HostCanonicalPrepareLoopRunPlanFailures,
        Self::HostCanonicalPrepareLoopRunPlanPages,
        Self::HostCanonicalPrepareLoopRunPlanNs,
        Self::HostCanonicalPrepareLoopRunValidateCalls,
        Self::HostCanonicalPrepareLoopRunValidateFailures,
        Self::HostCanonicalPrepareLoopRunValidatePages,
        Self::HostCanonicalPrepareLoopRunValidateNs,
        Self::HostCanonicalPrepareLoopBackingWriteCalls,
        Self::HostCanonicalPrepareLoopBackingWriteFailures,
        Self::HostCanonicalPrepareLoopBackingWritePages,
        Self::HostCanonicalPrepareLoopBackingWriteNs,
        Self::HostCanonicalPrepareLoopMaterialPages,
        Self::HostCanonicalPrepareLoopMaterialAcquireSamples,
        Self::HostCanonicalPrepareLoopMaterialAcquireFailures,
        Self::HostCanonicalPrepareLoopMaterialAcquireNs,
        Self::HostCanonicalPrepareLoopMaterialInsertSamples,
        Self::HostCanonicalPrepareLoopMaterialInsertFailures,
        Self::HostCanonicalPrepareLoopMaterialInsertNs,
        Self::HostCanonicalPrepareLoopUpdatePages,
        Self::HostCanonicalPrepareLoopUpdateAcquireSamples,
        Self::HostCanonicalPrepareLoopUpdateAcquireFailures,
        Self::HostCanonicalPrepareLoopUpdateAcquireNs,
        Self::HostCanonicalPrepareLoopUpdateInsertSamples,
        Self::HostCanonicalPrepareLoopUpdateInsertFailures,
        Self::HostCanonicalPrepareLoopUpdateInsertNs,
        Self::HostCanonicalPrepareLoopRetainedPages,
        Self::HostCanonicalPrepareLoopRetainedAcquireSamples,
        Self::HostCanonicalPrepareLoopRetainedAcquireFailures,
        Self::HostCanonicalPrepareLoopRetainedAcquireNs,
        Self::HostCanonicalPrepareLoopRetainedInsertSamples,
        Self::HostCanonicalPrepareLoopRetainedInsertFailures,
        Self::HostCanonicalPrepareLoopRetainedInsertNs,
        Self::HostCanonicalPrepareOtherTotalCalls,
        Self::HostCanonicalPrepareOtherTotalFailures,
        Self::HostCanonicalPrepareOtherTotalPages,
        Self::HostCanonicalPrepareOtherTotalNs,
        Self::HostCanonicalPrepareOtherAssemblyCalls,
        Self::HostCanonicalPrepareOtherAssemblyFailures,
        Self::HostCanonicalPrepareOtherAssemblyPages,
        Self::HostCanonicalPrepareOtherAssemblyNs,
        Self::HostCanonicalPrepareOtherRunPlanCalls,
        Self::HostCanonicalPrepareOtherRunPlanFailures,
        Self::HostCanonicalPrepareOtherRunPlanPages,
        Self::HostCanonicalPrepareOtherRunPlanNs,
        Self::HostCanonicalPrepareOtherRunValidateCalls,
        Self::HostCanonicalPrepareOtherRunValidateFailures,
        Self::HostCanonicalPrepareOtherRunValidatePages,
        Self::HostCanonicalPrepareOtherRunValidateNs,
        Self::HostCanonicalPrepareOtherBackingWriteCalls,
        Self::HostCanonicalPrepareOtherBackingWriteFailures,
        Self::HostCanonicalPrepareOtherBackingWritePages,
        Self::HostCanonicalPrepareOtherBackingWriteNs,
        Self::HostCanonicalPrepareOtherMaterialPages,
        Self::HostCanonicalPrepareOtherMaterialAcquireSamples,
        Self::HostCanonicalPrepareOtherMaterialAcquireFailures,
        Self::HostCanonicalPrepareOtherMaterialAcquireNs,
        Self::HostCanonicalPrepareOtherMaterialInsertSamples,
        Self::HostCanonicalPrepareOtherMaterialInsertFailures,
        Self::HostCanonicalPrepareOtherMaterialInsertNs,
        Self::HostCanonicalPrepareOtherUpdatePages,
        Self::HostCanonicalPrepareOtherUpdateAcquireSamples,
        Self::HostCanonicalPrepareOtherUpdateAcquireFailures,
        Self::HostCanonicalPrepareOtherUpdateAcquireNs,
        Self::HostCanonicalPrepareOtherUpdateInsertSamples,
        Self::HostCanonicalPrepareOtherUpdateInsertFailures,
        Self::HostCanonicalPrepareOtherUpdateInsertNs,
        Self::HostCanonicalPrepareOtherRetainedPages,
        Self::HostCanonicalPrepareOtherRetainedAcquireSamples,
        Self::HostCanonicalPrepareOtherRetainedAcquireFailures,
        Self::HostCanonicalPrepareOtherRetainedAcquireNs,
        Self::HostCanonicalPrepareOtherRetainedInsertSamples,
        Self::HostCanonicalPrepareOtherRetainedInsertFailures,
        Self::HostCanonicalPrepareOtherRetainedInsertNs,
        Self::HostPublicationsPrepared,
        Self::HostPublicationViewsScanned,
        Self::HostPublicationPagesScanned,
        Self::HostWriteDirectoriesAllocated,
        Self::HostWriteLeavesAllocated,
        Self::HostWriteLeavesReused,
        Self::HostWriteTrackedLeavesRebuilt,
        Self::HostEvidenceBindings,
        Self::HostWritePrepareBindings,
        Self::HostWritePrepareKernelBindings,
        Self::HostWritePrepareUserBindings,
        Self::HostWritePrepareUniqueBackendPages,
        Self::HostWritePrepareRepeatedBackendPages,
        Self::HostWritePrepareCrossDirectoryBindings,
        Self::HostWritePrepareKernelPrivateBindings,
        Self::HostWritePrepareKernelObjectBindings,
        Self::HostWritePrepareKernelUntrackedBindings,
        Self::HostWritePrepareUserPrivateBindings,
        Self::HostWritePrepareUserObjectBindings,
        Self::HostWritePrepareUserUntrackedBindings,
        Self::HostWritePrepareTrackedResults,
        Self::HostWritePrepareUntrackedResults,
        Self::HostWritePrepareFailures,
        Self::HostWritePrepareOwnerScanRows,
        Self::HostWritePrepareBinaryComparisons,
        Self::HostWritePrepareEvidenceArcClones,
        Self::HostWritePrepareTemporaryVectors,
        Self::HostWritePrepareCapacityGrowths,
        Self::HostWritePrepareGrowthLiveEntries,
        Self::HostWritePreparePushedEntries,
        Self::HostWritePrepareReusedBindingEntries,
        Self::HostWritePrepareFilledBindingEntries,
        Self::HostWritePrepareDiscardedBindingEntries,
        Self::HostWritePrepareDeniedEntriesInitialized,
        Self::HostWritePrepareReuseChecks,
        Self::HostWritePrepareReuseBindingChecks,
        Self::HostWritePrepareBindingCalls,
        Self::HostWritePrepareBindingSamples,
        Self::HostWritePrepareBindingSampleNs,
        Self::HostWritePrepareOwnerCalls,
        Self::HostWritePrepareOwnerSamples,
        Self::HostWritePrepareOwnerSampleNs,
        Self::HostWritePrepareBackingCalls,
        Self::HostWritePrepareBackingSamples,
        Self::HostWritePrepareBackingSampleNs,
        Self::HostWritePrepareMemberCalls,
        Self::HostWritePrepareMemberSamples,
        Self::HostWritePrepareMemberSampleNs,
        Self::HostWritePrepareBitmapCalls,
        Self::HostWritePrepareBitmapSamples,
        Self::HostWritePrepareBitmapSampleNs,
        Self::HostWritePrepareBinarySearchCalls,
        Self::HostWritePrepareBinarySearchSamples,
        Self::HostWritePrepareBinarySearchSampleNs,
        Self::HostWritePrepareViewCalls,
        Self::HostWritePrepareViewSamples,
        Self::HostWritePrepareViewSampleNs,
        Self::HostWritePreparePermitCalls,
        Self::HostWritePreparePermitSamples,
        Self::HostWritePreparePermitSampleNs,
        Self::HostWritePrepareArcCloneCalls,
        Self::HostWritePrepareArcCloneSamples,
        Self::HostWritePrepareArcCloneSampleNs,
        Self::HostWritePreparePushCalls,
        Self::HostWritePreparePushSamples,
        Self::HostWritePreparePushSampleNs,
        Self::HostWritePrepareDirectoryAllocateCalls,
        Self::HostWritePrepareDirectoryAllocateSamples,
        Self::HostWritePrepareDirectoryAllocateSampleNs,
        Self::HostWritePrepareReuseCheckCalls,
        Self::HostWritePrepareReuseCheckSamples,
        Self::HostWritePrepareReuseCheckSampleNs,
        Self::HostWritePrepareLeafInitializeCalls,
        Self::HostWritePrepareLeafInitializeSamples,
        Self::HostWritePrepareLeafInitializeSampleNs,
        Self::HostWritePrepareLeafFillCalls,
        Self::HostWritePrepareLeafFillSamples,
        Self::HostWritePrepareLeafFillSampleNs,
        Self::HostWritePrepareLeafInstallCalls,
        Self::HostWritePrepareLeafInstallSamples,
        Self::HostWritePrepareLeafInstallSampleNs,
        Self::HostWritePrepareTemporaryDropCalls,
        Self::HostWritePrepareTemporaryDropSamples,
        Self::HostWritePrepareTemporaryDropSampleNs,
        Self::HostWritePrepareDirectoryTotalCalls,
        Self::HostWritePrepareDirectoryTotalSamples,
        Self::HostWritePrepareDirectoryTotalSampleNs,
        Self::HostReclaimGroupCalls,
        Self::HostReclaimGroupPages,
        Self::HostReclaimGroupNs,
        Self::HostReclaimSortCalls,
        Self::HostReclaimSortPages,
        Self::HostReclaimSortNs,
        Self::HostReclaimRunFindCalls,
        Self::HostReclaimRunFindPages,
        Self::HostReclaimRunFindNs,
        Self::HostReclaimRunLockCalls,
        Self::HostReclaimRunLockPages,
        Self::HostReclaimRunLockNs,
        Self::HostReclaimRunValidateCalls,
        Self::HostReclaimRunValidatePages,
        Self::HostReclaimRunValidateNs,
        Self::HostReclaimStateRemoveCalls,
        Self::HostReclaimStateRemovePages,
        Self::HostReclaimStateRemoveNs,
        Self::HostReclaimBudgetReturnCalls,
        Self::HostReclaimBudgetReturnPages,
        Self::HostReclaimBudgetReturnNs,
        Self::HostReclaimLeaseLookupCalls,
        Self::HostReclaimLeaseLookupSamples,
        Self::HostReclaimLeaseLookupSampleNs,
        Self::HostReclaimLeaseUniqueCheckCalls,
        Self::HostReclaimLeaseUniqueCheckSamples,
        Self::HostReclaimLeaseUniqueCheckSampleNs,
        Self::HostReclaimLeaseRemoveCalls,
        Self::HostReclaimLeaseRemoveSamples,
        Self::HostReclaimLeaseRemoveSampleNs,
        Self::HostReclaimLeaseDropCalls,
        Self::HostReclaimLeaseDropSamples,
        Self::HostReclaimLeaseDropSampleNs,
        Self::HostReclaimImmutableRemoveCalls,
        Self::HostReclaimImmutableRemoveSamples,
        Self::HostReclaimImmutableRemoveSampleNs,
        Self::HostReclaimAlreadyReleasedLeases,
        Self::HostReclaimUniqueLeases,
        Self::HostReclaimSharedLeases,
        Self::HostReclaimImmutableRemoved,
        Self::HostBbJalPreparedControlBodies,
        Self::HostBbJalFallbackControlBodies,
        Self::HostBbJalrPreparedControlBodies,
        Self::HostBbJalrFallbackControlBodies,
        Self::HostPublicationSnapshots,
        Self::ContextInstallAttempts,
        Self::ContextBoundaryHits,
        Self::AuthorityProjectionPages,
        Self::PlanProjectionPagesScanned,
        Self::PlanPagesTranslated,
        Self::PreparedListHits,
        Self::PreparedListRebuilds,
        Self::ObjectBackingPlanHits,
        Self::ObjectBackingPlanRebuilds,
        Self::ViewObjectPlanHits,
        Self::ViewObjectPlanRebuilds,
        Self::PreparedTemporaryVecAllocations,
        Self::AuthorityPlanHits,
        Self::AuthorityPlanRebuilds,
        Self::SoftwarePermissionBatchAttempts,
        Self::SoftwarePermissionStagedPages,
        Self::SoftwarePermissionNoopBatches,
        Self::SoftwarePermissionBatches,
        Self::SoftwarePermissionRuns,
        Self::SoftwarePermissionPages,
        Self::HostObjectAliasPlanHits,
        Self::HostObjectAliasPlanRebuilds,
        Self::HostObjectAliasExactReuses,
        Self::HostDeferredWindows,
        Self::HostDeferredConvergences,
        Self::HostDeferredExactResumes,
        Self::HostPermissionBatches,
        Self::HostPermissionRuns,
        Self::HostPermissionRollbacks,
        Self::HostProjectionPlans,
        Self::HostProjectionPagesScanned,
        Self::HostMaintenanceDeferredPages,
        Self::HostMaintenanceDemandPages,
        Self::HostMaintenanceDemandMapCalls,
        Self::HostCandidateResidentPages,
        Self::HostCandidateWrittenPages,
        Self::HostCandidateNewPages,
        Self::HostDonorCandidatesExamined,
        Self::HostDonorSelections,
        Self::HostDonorExactSelections,
        Self::HostCanonicalAliasDetachCalls,
        Self::HostCanonicalAliasDetachPages,
        Self::HostCanonicalAliasDetachNs,
        Self::HostCanonicalLeaseScanCalls,
        Self::HostCanonicalLeaseScanPages,
        Self::HostCanonicalLeaseScanNs,
        Self::HostCanonicalLeaseReleaseCalls,
        Self::HostCanonicalLeaseReleasePages,
        Self::HostCanonicalLeaseReleaseNs,
        Self::HostCanonicalLeaseRetireCalls,
        Self::HostCanonicalLeaseRetirePages,
        Self::HostCanonicalLeaseRetireNs,
        Self::HostCanonicalAliasLockAcquisitions,
        Self::HostCostRevokeWalkCalls,
        Self::HostCostRevokeWalkPages,
        Self::HostCostRevokeWalkNs,
        Self::HostCostCanonicalCloseWalkCalls,
        Self::HostCostCanonicalCloseWalkPages,
        Self::HostCostCanonicalCloseWalkNs,
        Self::HostCostPrepareWalkCalls,
        Self::HostCostPrepareWalkPages,
        Self::HostCostPrepareWalkNs,
        Self::HostCostPrepareAllocateCopyCalls,
        Self::HostCostPrepareAllocateCopyPages,
        Self::HostCostPrepareAllocateCopyNs,
        Self::HostCostRestoreSyscallCalls,
        Self::HostCostRestoreSyscallPages,
        Self::HostCostRestoreSyscallNs,
        Self::HostCostMapSyscallCalls,
        Self::HostCostMapSyscallPages,
        Self::HostCostMapSyscallNs,
        Self::HostCostReserveSyscallCalls,
        Self::HostCostReserveSyscallPages,
        Self::HostCostReserveSyscallNs,
        Self::HostCostUnmapSyscallCalls,
        Self::HostCostUnmapSyscallPages,
        Self::HostCostUnmapSyscallNs,
        Self::HostCostProtectSyscallCalls,
        Self::HostCostProtectSyscallPages,
        Self::HostCostProtectSyscallNs,
        Self::HostCostReleaseSyscallCalls,
        Self::HostCostReleaseSyscallPages,
        Self::HostCostReleaseSyscallNs,
        Self::HostCostMaterializeCopyCalls,
        Self::HostCostMaterializeCopyPages,
        Self::HostCostMaterializeCopyNs,
        Self::HostPrepareReservationReuseHits,
        Self::HostBbCacheHits,
        Self::HostBbCacheMisses,
        Self::HostBbBlocks,
        Self::HostBbStraightFastOps,
        Self::HostBbKernelLoads,
        Self::HostBbKernelStores,
        Self::HostBbUserLoads,
        Self::HostBbUserStores,
        Self::HostBbLookupSamples,
        Self::HostBbLookupSampleNs,
        Self::HostBbBlockProofSamples,
        Self::HostBbBlockProofSampleNs,
        Self::HostBbColdFillSamples,
        Self::HostBbColdFillSampleNs,
        Self::HostBbGuardSamples,
        Self::HostBbGuardSampleNs,
        Self::HostBbChargeSamples,
        Self::HostBbChargeSampleNs,
        Self::HostBbClassifySamples,
        Self::HostBbClassifySampleNs,
        Self::HostBbPreflightSamples,
        Self::HostBbPreflightSampleNs,
        Self::HostBbBodySamples,
        Self::HostBbBodySampleNs,
        Self::HostBbExecuteSamples,
        Self::HostBbExecuteSampleNs,
        Self::HostBbLookupCalls,
        Self::HostBbLookupEmpty,
        Self::HostBbLookupPcConflict,
        Self::HostBbLookupIdentityConflict,
        Self::HostBbStaticClassifications,
        Self::HostScopedLoadAttempts,
        Self::HostScopedStoreAttempts,
        Self::HostScopedShapeChecks,
        Self::HostScopedShapeFaults,
        Self::HostScopedGuardReads,
        Self::HostScopedGuardWrites,
        Self::HostStaticScopeReadChecks,
        Self::HostStaticScopeWriteChecks,
        Self::HostBbUserStoreAttempts,
        Self::HostBbUserStore8Attempts,
        Self::HostBbUserStore16Attempts,
        Self::HostBbUserStore32Attempts,
        Self::HostBbFetchCurrentAttempts,
        Self::HostBbFetchLookaheadAttempts,
        Self::HostBbFetchJumpAttempts,
        Self::HostBbLookaheadExistingRefetches,
        Self::HostBbLookaheadStopOnCached,
        Self::HostBbCacheLookupOuterAttempts,
        Self::HostBbCacheLookupInnerAttempts,
        Self::HostBbCacheLookupLookaheadAttempts,
        Self::BackendFullChecks,
        Self::BackendBoundFastChecks,
        Self::BackendBoundFastRejects,
        Self::BackendBoundFetchProofs,
        Self::BackendBoundFetchProofRejects,
        Self::BackendBoundDataProofs,
        Self::BackendBoundDataFallbacks,
        Self::Hm2UserLoadGuards,
        Self::Hm2UserLoadCharged,
        Self::Hm2UserLoadHandled,
        Self::Hm2UserLoadBodyOk,
        Self::Hm2UserLoadBodyError,
        Self::Hm2UserStoreGuards,
        Self::Hm2UserStoreCharged,
        Self::Hm2UserStoreHandled,
        Self::Hm2UserStoreBodyOk,
        Self::Hm2UserStoreBodyError,
        Self::Hm2KernelLoadGuards,
        Self::Hm2KernelLoadCharged,
        Self::Hm2KernelLoadHandled,
        Self::Hm2KernelLoadBodyOk,
        Self::Hm2KernelLoadBodyError,
        Self::Hm2KernelStoreGuards,
        Self::Hm2KernelStoreCharged,
        Self::Hm2KernelStoreHandled,
        Self::Hm2KernelStoreBodyOk,
        Self::Hm2KernelStoreBodyError,
        Self::HostBbProfileRuns,
        Self::HostBbSampleTargets,
        Self::HostBbSampleMisses,
        Self::HostBbInstructionSamples,
        Self::HostBbScopeCloseSamples,
        Self::HostBbScopeCloseSampleNs,
        Self::HostBbFetchPrepareSamples,
        Self::HostBbFetchPrepareSampleNs,
        Self::HostBbScopeOpenSamples,
        Self::HostBbScopeOpenSampleNs,
        Self::HostBbCacheLookupSamples,
        Self::HostBbCacheLookupSampleNs,
        Self::HostBbChargeProofSamples,
        Self::HostBbChargeProofSampleNs,
        Self::HostBbColdFetchSamples,
        Self::HostBbColdFetchSampleNs,
        Self::HostBbColdLookaheadFetchSamples,
        Self::HostBbColdLookaheadFetchSampleNs,
        Self::HostBbColdDecodeSamples,
        Self::HostBbColdDecodeSampleNs,
        Self::HostBbColdInsertSamples,
        Self::HostBbColdInsertSampleNs,
        Self::HostBbExecutionGuardSamples,
        Self::HostBbExecutionGuardSampleNs,
        Self::HostBbRetireSamples,
        Self::HostBbRetireSampleNs,
        Self::HostBbSystemSamples,
        Self::HostBbSystemSampleNs,
        Self::HostBbLoadBodySamples,
        Self::HostBbLoadBodySampleNs,
        Self::HostBbStoreBodySamples,
        Self::HostBbStoreBodySampleNs,
        Self::HostBbAluBodySamples,
        Self::HostBbAluBodySampleNs,
        Self::HostBbControlBodySamples,
        Self::HostBbControlBodySampleNs,
        Self::HostBbUnsupportedBodySamples,
        Self::HostBbUnsupportedBodySampleNs,
        Self::HostKernelLoadAttempts,
        Self::HostKernelLoadSampleTargets,
        Self::HostKernelLoadSuccessSamples,
        Self::HostKernelLoadFailedSamples,
        Self::HostKernelLoadMissedSamples,
        Self::HostKernelLoadEnvelopeSampleNs,
        Self::HostKernelLoadIdentitySampleNs,
        Self::HostKernelLoadBindingSampleNs,
        Self::HostKernelLoadShapeSampleNs,
        Self::HostKernelLoadAddressSampleNs,
        Self::HostKernelLoadAccessSampleNs,
        Self::HostKernelLoadWriteTargetSampleNs,
        Self::HostKernelLoadEvidenceSampleNs,
        Self::HostKernelLoadResultSampleNs,
        Self::HostKernelStoreAttempts,
        Self::HostKernelStoreSampleTargets,
        Self::HostKernelStoreSuccessSamples,
        Self::HostKernelStoreFailedSamples,
        Self::HostKernelStoreMissedSamples,
        Self::HostKernelStoreEnvelopeSampleNs,
        Self::HostKernelStoreIdentitySampleNs,
        Self::HostKernelStoreBindingSampleNs,
        Self::HostKernelStoreShapeSampleNs,
        Self::HostKernelStoreAddressSampleNs,
        Self::HostKernelStoreAccessSampleNs,
        Self::HostKernelStoreWriteTargetSampleNs,
        Self::HostKernelStoreEvidenceSampleNs,
        Self::HostKernelStoreResultSampleNs,
        Self::InstallDeltaAdds,
        Self::InstallDeltaReplaces,
        Self::InstallDeltaRemoves,
        Self::InstallDeltaProtects,
        Self::InstallAddEligibleRuns,
        Self::InstallAddEligiblePages,
        Self::InstallAddSingletonPages,
        Self::InitialStagingFresh,
        Self::InitialStagingRetained,
        Self::InitialStagingPendingWrites,
        Self::InitialStagingZeroOps,
        Self::InitialStagingZeroBytes,
        Self::InitialStagingCopyOps,
        Self::InitialStagingCopyBytes,
        Self::InitialStagingBytesOps,
        Self::InitialStagingBytesBytes,
        Self::InitialStagingTouchedPages,
        Self::InitialStagingWrittenPages,
        Self::InitialStagingAdoptedPages,
        Self::ReclaimReleaseInventoryStores,
        Self::ReclaimReleaseInventoryRuns,
        Self::ReclaimReleaseInventoryPages,
        Self::ReclaimReleaseSharedLeases,
        Self::ReclaimReleaseGapIntervals,
        Self::ReclaimReleaseGapSpanPages,
        Self::ReclaimReleaseEmptyGapIntervals,
        Self::ReclaimReleaseEmptyGapSpanPages,
        Self::ReclaimReleaseOccupiedGapIntervals,
        Self::ReclaimReleaseGapStatePages,
        Self::ReclaimReleaseGapLeasedPages,
        Self::ReclaimReleaseGapQuarantinedPages,
        Self::ReclaimReleaseGapAliasedPages,
        Self::ReclaimReleaseSmallEmptyGaps,
        Self::ReclaimReleaseLargeEmptyGaps,
        Self::ReclaimReleaseSingletonRuns,
        Self::ReclaimReleaseSmallRuns,
        Self::ReclaimReleaseLargeRuns,
        Self::ReclaimReleaseSelectedSpanPages,
        Self::ReclaimReleaseInventoryErrors,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SoftwareRetiredSteps => "software_retired_steps",
            Self::HostRetiredSteps => "host_retired_steps",
            Self::HostScopeFastSkips => "host_scope_fast_skips",
            Self::HostSegments => "host_segments",
            Self::HostSegmentRollover => "host_segment_rollover",
            Self::HostSegmentSystemDrops => "host_segment_system_drops",
            Self::HostSegmentFetchFaults => "host_segment_fetch_faults",
            Self::HostLoopSegmentAccountingSamples => "host_loop_segment_accounting_samples",
            Self::HostLoopSegmentAccountingSampleNs => "host_loop_segment_accounting_sample_ns",
            Self::HostLoopScopeContextSamples => "host_loop_scope_context_samples",
            Self::HostLoopScopeContextSampleNs => "host_loop_scope_context_sample_ns",
            Self::HostLoopScopeBindingSamples => "host_loop_scope_binding_samples",
            Self::HostLoopScopeBindingSampleNs => "host_loop_scope_binding_sample_ns",
            Self::HostLoopScopeInstallSamples => "host_loop_scope_install_samples",
            Self::HostLoopScopeInstallSampleNs => "host_loop_scope_install_sample_ns",
            Self::HostLoopScopeSignalPrepareSamples => "host_loop_scope_signal_prepare_samples",
            Self::HostLoopScopeSignalPrepareSampleNs => "host_loop_scope_signal_prepare_sample_ns",
            Self::HostLoopScopeLeaseAcquireSamples => "host_loop_scope_lease_acquire_samples",
            Self::HostLoopScopeLeaseAcquireSampleNs => "host_loop_scope_lease_acquire_sample_ns",
            Self::HostLoopScopeBindingClearSamples => "host_loop_scope_binding_clear_samples",
            Self::HostLoopScopeBindingClearSampleNs => "host_loop_scope_binding_clear_sample_ns",
            Self::HostLoopScopeSignalClearSamples => "host_loop_scope_signal_clear_samples",
            Self::HostLoopScopeSignalClearSampleNs => "host_loop_scope_signal_clear_sample_ns",
            Self::HostLoopScopeLeaseDepthClearSamples => {
                "host_loop_scope_lease_depth_clear_samples"
            }
            Self::HostLoopScopeLeaseDepthClearSampleNs => {
                "host_loop_scope_lease_depth_clear_sample_ns"
            }
            Self::HostLoopScopeLeaseReleaseSamples => "host_loop_scope_lease_release_samples",
            Self::HostLoopScopeLeaseReleaseSampleNs => "host_loop_scope_lease_release_sample_ns",
            Self::HostLoopSegmentCloseSamples => "host_loop_segment_close_samples",
            Self::HostLoopSegmentCloseSampleNs => "host_loop_segment_close_sample_ns",
            Self::HostLoopFetchPrepareSamples => "host_loop_fetch_prepare_samples",
            Self::HostLoopFetchPrepareSampleNs => "host_loop_fetch_prepare_sample_ns",
            Self::HostLoopScopeOpenSamples => "host_loop_scope_open_samples",
            Self::HostLoopScopeOpenSampleNs => "host_loop_scope_open_sample_ns",
            Self::HostLoopFetchBatchOpenSamples => "host_loop_fetch_batch_open_samples",
            Self::HostLoopFetchBatchOpenSampleNs => "host_loop_fetch_batch_open_sample_ns",
            Self::HostLoopSegmentExecuteSamples => "host_loop_segment_execute_samples",
            Self::HostLoopSegmentExecuteSampleNs => "host_loop_segment_execute_sample_ns",
            Self::HostLoopInstructionFetchSamples => "host_loop_instruction_fetch_samples",
            Self::HostLoopInstructionFetchSampleNs => "host_loop_instruction_fetch_sample_ns",
            Self::HostLoopContinuationCheckSamples => "host_loop_continuation_check_samples",
            Self::HostLoopContinuationCheckSampleNs => "host_loop_continuation_check_sample_ns",
            Self::HostLoopFunctionInstructionFetchSamples => {
                "host_loop_function_instruction_fetch_samples"
            }
            Self::HostLoopFunctionInstructionFetchSampleNs => {
                "host_loop_function_instruction_fetch_sample_ns"
            }
            Self::HostLoopFunctionSampleTargets => "host_loop_function_sample_targets",
            Self::HostLoopFunctionSampleMisses => "host_loop_function_sample_misses",
            Self::HostLoopBackendReadySamples => "host_loop_backend_ready_samples",
            Self::HostLoopBackendReadySampleNs => "host_loop_backend_ready_sample_ns",
            Self::HostLoopInstructionChargeSamples => "host_loop_instruction_charge_samples",
            Self::HostLoopInstructionChargeSampleNs => "host_loop_instruction_charge_sample_ns",
            Self::HostLoopUserPreflightSamples => "host_loop_user_preflight_samples",
            Self::HostLoopUserPreflightSampleNs => "host_loop_user_preflight_sample_ns",
            Self::HostLoopInstructionBodySamples => "host_loop_instruction_body_samples",
            Self::HostLoopInstructionBodySampleNs => "host_loop_instruction_body_sample_ns",
            Self::HostLoopInstructionSampleTargets => "host_loop_instruction_sample_targets",
            Self::HostLoopInstructionSampleMisses => "host_loop_instruction_sample_misses",
            Self::HostLoopGuardedInstructionExecuteSamples => {
                "host_loop_guarded_instruction_execute_samples"
            }
            Self::HostLoopGuardedInstructionExecuteSampleNs => {
                "host_loop_guarded_instruction_execute_sample_ns"
            }
            Self::HostLoopUnguardedMemoryInstructionExecuteSamples => {
                "host_loop_unguarded_memory_instruction_execute_samples"
            }
            Self::HostLoopUnguardedMemoryInstructionExecuteSampleNs => {
                "host_loop_unguarded_memory_instruction_execute_sample_ns"
            }
            Self::HostLoopNonMemoryInstructionExecuteSamples => {
                "host_loop_non_memory_instruction_execute_samples"
            }
            Self::HostLoopNonMemoryInstructionExecuteSampleNs => {
                "host_loop_non_memory_instruction_execute_sample_ns"
            }
            Self::SoftwareRoutes => "software_routes",
            Self::HostRoutes => "host_routes",
            Self::HostBoundAccesses => "host_bound_accesses",
            Self::HostDynamicAccesses => "host_dynamic_accesses",
            Self::Fetches => "fetches",
            Self::Loads => "loads",
            Self::Stores => "stores",
            Self::ScalarBytes => "scalar_bytes",
            Self::SoftwareTranslations => "software_translations",
            Self::TranslationCacheHits => "translation_cache_hits",
            Self::TranslationCacheMisses => "translation_cache_misses",
            Self::RangeSlowPaths => "range_slow_paths",
            Self::MappingContextScopes => "mapping_context_scopes",
            Self::GuardedReadCalls => "guarded_read_calls",
            Self::GuardedWriteCalls => "guarded_write_calls",
            Self::GuardedReadBytes => "guarded_read_bytes",
            Self::GuardedWriteBytes => "guarded_write_bytes",
            Self::HostDeltaPlanCalls => "host_delta_plan_calls",
            Self::HostDeltaPlanPages => "host_delta_plan_pages",
            Self::HostDeltaPlanAliases => "host_delta_plan_aliases",
            Self::HostDeltaPlanLookupComparisons => "host_delta_plan_lookup_comparisons",
            Self::HostDeltaPlanOffsetSetBuilds => "host_delta_plan_offset_set_builds",
            Self::HostDeltaPlanNs => "host_delta_plan_ns",
            Self::MappingDeltaExact => "mapping_delta_exact",
            Self::MappingDeltaPermissionOnly => "mapping_delta_permission_only",
            Self::MappingDeltaAdd => "mapping_delta_add",
            Self::MappingDeltaRemove => "mapping_delta_remove",
            Self::MappingDeltaReplace => "mapping_delta_replace",
            Self::MappingDeltaFresh => "mapping_delta_fresh",
            Self::HostExecutionDeltaRestoreRuns => "host_execution_delta_restore_runs",
            Self::HostExecutionDeltaRestorePages => "host_execution_delta_restore_pages",
            Self::HostExecutionDeltaMapRuns => "host_execution_delta_map_runs",
            Self::HostExecutionDeltaMapPages => "host_execution_delta_map_pages",
            Self::AliasesDetached => "aliases_detached",
            Self::RestoreReservationCalls => "restore_reservation_calls",
            Self::RestoreReservationBytes => "restore_reservation_bytes",
            Self::CanonicalPagesSnapshotted => "canonical_pages_snapshotted",
            Self::CanonicalBytesSnapshotted => "canonical_bytes_snapshotted",
            Self::CanonicalResetPagesElided => "canonical_reset_pages_elided",
            Self::CanonicalResetBytesElided => "canonical_reset_bytes_elided",
            Self::CanonicalSnapshotBatches => "canonical_snapshot_batches",
            Self::CanonicalPageReleaseRuns => "canonical_page_release_runs",
            Self::CanonicalPagesReleasedInRuns => "canonical_pages_released_in_runs",
            Self::ExecutionWindowsRecycled => "execution_windows_recycled",
            Self::ProcessCacheHits => "process_cache_hits",
            Self::ProcessCacheMisses => "process_cache_misses",
            Self::ProcessCacheEvictions => "process_cache_evictions",
            Self::CanonicalWindowCacheHits => "canonical_window_cache_hits",
            Self::CanonicalWindowCacheMisses => "canonical_window_cache_misses",
            Self::CanonicalWindowCacheEvictions => "canonical_window_cache_evictions",
            Self::FactoryVmPoolReuses => "factory_vm_pool_reuses",
            Self::FactoryVmPoolBuilds => "factory_vm_pool_builds",
            Self::FactoryRuntimeInitializations => "factory_runtime_initializations",
            Self::FactoryCanonicalStoreCreates => "factory_canonical_store_creates",
            Self::FactoryCanonicalReservationReuses => "factory_canonical_reservation_reuses",
            Self::FactoryCanonicalReservationAcquires => "factory_canonical_reservation_acquires",
            Self::FactoryCanonicalPagesImported => "factory_canonical_pages_imported",
            Self::HostMaterialCacheHits => "host_material_cache_hits",
            Self::HostMaterialCacheMisses => "host_material_cache_misses",
            Self::HostMaterialCacheStagedPages => "host_material_cache_staged_pages",
            Self::HostMaterialCacheReturnedPages => "host_material_cache_returned_pages",
            Self::HostMaterialCacheReplacedPages => "host_material_cache_replaced_pages",
            Self::HostMaterialCacheBudgetSkips => "host_material_cache_budget_skips",
            Self::HostMaterialStoreReuses => "host_material_store_reuses",
            Self::HostMaterialStoreChecks => "host_material_store_checks",
            Self::HostMaterialStoreRejectActive => "host_material_store_reject_active",
            Self::HostMaterialStoreRejectEmpty => "host_material_store_reject_empty",
            Self::HostMaterialStoreRejectLength => "host_material_store_reject_length",
            Self::HostMaterialStoreRejectMixed => "host_material_store_reject_mixed",
            Self::HostMaterialStoreRejectOffset => "host_material_store_reject_offset",
            Self::HostMaterialStoreRejectMissing => "host_material_store_reject_missing",
            Self::HostMaterialStoreRejectInvalid => "host_material_store_reject_invalid",
            Self::HostMaterialStoreRejectOccupied => "host_material_store_reject_occupied",
            Self::HostMaterialStoreCheckErrors => "host_material_store_check_errors",
            Self::HostMaintenanceMapRuns => "host_maintenance_map_runs",
            Self::HostMaintenanceMapPages => "host_maintenance_map_pages",
            Self::HostMaintenanceMapBatches => "host_maintenance_map_batches",
            Self::HostMaintenanceGapSplits => "host_maintenance_gap_splits",
            Self::HostMaintenanceStoreSplits => "host_maintenance_store_splits",
            Self::HostMaintenanceOffsetSplits => "host_maintenance_offset_splits",
            Self::HostExecutionPlanMapRuns => "host_execution_plan_map_runs",
            Self::HostExecutionPlanMapPages => "host_execution_plan_map_pages",
            Self::HostMaterialCacheLookupCalls => "host_material_cache_lookup_calls",
            Self::HostMaterialCacheLookupPages => "host_material_cache_lookup_pages",
            Self::HostMaterialCacheLookupNs => "host_material_cache_lookup_ns",
            Self::HostMaterialCacheStageCalls => "host_material_cache_stage_calls",
            Self::HostMaterialCacheStagePages => "host_material_cache_stage_pages",
            Self::HostMaterialCacheStageNs => "host_material_cache_stage_ns",
            Self::HostMaterialCacheCloseCalls => "host_material_cache_close_calls",
            Self::HostMaterialCacheClosePages => "host_material_cache_close_pages",
            Self::HostMaterialCacheCloseNs => "host_material_cache_close_ns",
            Self::HostMaterialCacheCloseLockAcquisitions => {
                "host_material_cache_close_lock_acquisitions"
            }
            Self::HostMaterialCacheCloseCheckedPages => "host_material_cache_close_checked_pages",
            Self::HostMaterialCacheRetireCalls => "host_material_cache_retire_calls",
            Self::HostMaterialCacheRetirePages => "host_material_cache_retire_pages",
            Self::HostMaterialCacheRetireNs => "host_material_cache_retire_ns",
            Self::HostMaterialDirectoryRetainedEntries => {
                "host_material_directory_retained_entries"
            }
            Self::HostMaterialDirectoryInsertedEntries => {
                "host_material_directory_inserted_entries"
            }
            Self::HostMaterialDirectoryRemovedEntries => "host_material_directory_removed_entries",
            Self::HostMaterialDirectoryFastPaths => "host_material_directory_fast_paths",
            Self::HostMaterialDirectoryRebuilds => "host_material_directory_rebuilds",
            Self::HostMaterialDirectoryCheckedEntries => "host_material_directory_checked_entries",
            Self::HostMaterialPageBudgetClaimAttempts => "host_material_page_budget_claim_attempts",
            Self::HostMaterialPageBudgetReleases => "host_material_page_budget_releases",
            Self::HostMaterialStoreBudgetClaimAttempts => {
                "host_material_store_budget_claim_attempts"
            }
            Self::HostMaterialStoreBudgetReleases => "host_material_store_budget_releases",
            Self::FactoryMaintenanceAliasesInstalled => "factory_maintenance_aliases_installed",
            Self::FactoryMaintenanceAliasMapCalls => "factory_maintenance_alias_map_calls",
            Self::FactoryExecutionReservationReuses => "factory_execution_reservation_reuses",
            Self::FactoryExecutionReservationAcquires => "factory_execution_reservation_acquires",
            Self::FactoryExecutionAliasesInstalled => "factory_execution_aliases_installed",
            Self::FactoryExecutionAliasMapCalls => "factory_execution_alias_map_calls",
            Self::FactoryPublications => "factory_publications",
            Self::FactoryPublishedReservedBytes => "factory_published_reserved_bytes",
            Self::FactoryPublishedVmas => "factory_published_vmas",
            Self::FactoryPublishedFds => "factory_published_fds",
            Self::FactoryPublishedPages => "factory_published_pages",
            Self::FactoryPublishedAliases => "factory_published_aliases",
            Self::FactoryCanonicalPageInitializations => "factory_canonical_page_initializations",
            Self::FactoryCanonicalPageMaterializeWriteCalls => {
                "factory_canonical_page_materialize_write_calls"
            }
            Self::FactoryCanonicalPageGenerationClones => {
                "factory_canonical_page_generation_clones"
            }
            Self::HostPublicationsPrepared => "host_publications_prepared",
            Self::HostCanonicalPrepareFactoryTotalCalls => "host_canonical_prepare_factory_total_calls",
            Self::HostCanonicalPrepareFactoryTotalFailures => "host_canonical_prepare_factory_total_failures",
            Self::HostCanonicalPrepareFactoryTotalPages => "host_canonical_prepare_factory_total_pages",
            Self::HostCanonicalPrepareFactoryTotalNs => "host_canonical_prepare_factory_total_ns",
            Self::HostCanonicalPrepareFactoryAssemblyCalls => "host_canonical_prepare_factory_assembly_calls",
            Self::HostCanonicalPrepareFactoryAssemblyFailures => "host_canonical_prepare_factory_assembly_failures",
            Self::HostCanonicalPrepareFactoryAssemblyPages => "host_canonical_prepare_factory_assembly_pages",
            Self::HostCanonicalPrepareFactoryAssemblyNs => "host_canonical_prepare_factory_assembly_ns",
            Self::HostCanonicalPrepareFactoryRunPlanCalls => "host_canonical_prepare_factory_run_plan_calls",
            Self::HostCanonicalPrepareFactoryRunPlanFailures => "host_canonical_prepare_factory_run_plan_failures",
            Self::HostCanonicalPrepareFactoryRunPlanPages => "host_canonical_prepare_factory_run_plan_pages",
            Self::HostCanonicalPrepareFactoryRunPlanNs => "host_canonical_prepare_factory_run_plan_ns",
            Self::HostCanonicalPrepareFactoryRunValidateCalls => "host_canonical_prepare_factory_run_validate_calls",
            Self::HostCanonicalPrepareFactoryRunValidateFailures => "host_canonical_prepare_factory_run_validate_failures",
            Self::HostCanonicalPrepareFactoryRunValidatePages => "host_canonical_prepare_factory_run_validate_pages",
            Self::HostCanonicalPrepareFactoryRunValidateNs => "host_canonical_prepare_factory_run_validate_ns",
            Self::HostCanonicalPrepareFactoryBackingWriteCalls => "host_canonical_prepare_factory_backing_write_calls",
            Self::HostCanonicalPrepareFactoryBackingWriteFailures => "host_canonical_prepare_factory_backing_write_failures",
            Self::HostCanonicalPrepareFactoryBackingWritePages => "host_canonical_prepare_factory_backing_write_pages",
            Self::HostCanonicalPrepareFactoryBackingWriteNs => "host_canonical_prepare_factory_backing_write_ns",
            Self::HostCanonicalPrepareFactoryMaterialPages => "host_canonical_prepare_factory_material_pages",
            Self::HostCanonicalPrepareFactoryMaterialAcquireSamples => "host_canonical_prepare_factory_material_acquire_samples",
            Self::HostCanonicalPrepareFactoryMaterialAcquireFailures => "host_canonical_prepare_factory_material_acquire_failures",
            Self::HostCanonicalPrepareFactoryMaterialAcquireNs => "host_canonical_prepare_factory_material_acquire_ns",
            Self::HostCanonicalPrepareFactoryMaterialInsertSamples => "host_canonical_prepare_factory_material_insert_samples",
            Self::HostCanonicalPrepareFactoryMaterialInsertFailures => "host_canonical_prepare_factory_material_insert_failures",
            Self::HostCanonicalPrepareFactoryMaterialInsertNs => "host_canonical_prepare_factory_material_insert_ns",
            Self::HostCanonicalPrepareFactoryUpdatePages => "host_canonical_prepare_factory_update_pages",
            Self::HostCanonicalPrepareFactoryUpdateAcquireSamples => "host_canonical_prepare_factory_update_acquire_samples",
            Self::HostCanonicalPrepareFactoryUpdateAcquireFailures => "host_canonical_prepare_factory_update_acquire_failures",
            Self::HostCanonicalPrepareFactoryUpdateAcquireNs => "host_canonical_prepare_factory_update_acquire_ns",
            Self::HostCanonicalPrepareFactoryUpdateInsertSamples => "host_canonical_prepare_factory_update_insert_samples",
            Self::HostCanonicalPrepareFactoryUpdateInsertFailures => "host_canonical_prepare_factory_update_insert_failures",
            Self::HostCanonicalPrepareFactoryUpdateInsertNs => "host_canonical_prepare_factory_update_insert_ns",
            Self::HostCanonicalPrepareFactoryRetainedPages => "host_canonical_prepare_factory_retained_pages",
            Self::HostCanonicalPrepareFactoryRetainedAcquireSamples => "host_canonical_prepare_factory_retained_acquire_samples",
            Self::HostCanonicalPrepareFactoryRetainedAcquireFailures => "host_canonical_prepare_factory_retained_acquire_failures",
            Self::HostCanonicalPrepareFactoryRetainedAcquireNs => "host_canonical_prepare_factory_retained_acquire_ns",
            Self::HostCanonicalPrepareFactoryRetainedInsertSamples => "host_canonical_prepare_factory_retained_insert_samples",
            Self::HostCanonicalPrepareFactoryRetainedInsertFailures => "host_canonical_prepare_factory_retained_insert_failures",
            Self::HostCanonicalPrepareFactoryRetainedInsertNs => "host_canonical_prepare_factory_retained_insert_ns",
            Self::HostCanonicalPrepareLoopTotalCalls => "host_canonical_prepare_loop_total_calls",
            Self::HostCanonicalPrepareLoopTotalFailures => "host_canonical_prepare_loop_total_failures",
            Self::HostCanonicalPrepareLoopTotalPages => "host_canonical_prepare_loop_total_pages",
            Self::HostCanonicalPrepareLoopTotalNs => "host_canonical_prepare_loop_total_ns",
            Self::HostCanonicalPrepareLoopAssemblyCalls => "host_canonical_prepare_loop_assembly_calls",
            Self::HostCanonicalPrepareLoopAssemblyFailures => "host_canonical_prepare_loop_assembly_failures",
            Self::HostCanonicalPrepareLoopAssemblyPages => "host_canonical_prepare_loop_assembly_pages",
            Self::HostCanonicalPrepareLoopAssemblyNs => "host_canonical_prepare_loop_assembly_ns",
            Self::HostCanonicalPrepareLoopRunPlanCalls => "host_canonical_prepare_loop_run_plan_calls",
            Self::HostCanonicalPrepareLoopRunPlanFailures => "host_canonical_prepare_loop_run_plan_failures",
            Self::HostCanonicalPrepareLoopRunPlanPages => "host_canonical_prepare_loop_run_plan_pages",
            Self::HostCanonicalPrepareLoopRunPlanNs => "host_canonical_prepare_loop_run_plan_ns",
            Self::HostCanonicalPrepareLoopRunValidateCalls => "host_canonical_prepare_loop_run_validate_calls",
            Self::HostCanonicalPrepareLoopRunValidateFailures => "host_canonical_prepare_loop_run_validate_failures",
            Self::HostCanonicalPrepareLoopRunValidatePages => "host_canonical_prepare_loop_run_validate_pages",
            Self::HostCanonicalPrepareLoopRunValidateNs => "host_canonical_prepare_loop_run_validate_ns",
            Self::HostCanonicalPrepareLoopBackingWriteCalls => "host_canonical_prepare_loop_backing_write_calls",
            Self::HostCanonicalPrepareLoopBackingWriteFailures => "host_canonical_prepare_loop_backing_write_failures",
            Self::HostCanonicalPrepareLoopBackingWritePages => "host_canonical_prepare_loop_backing_write_pages",
            Self::HostCanonicalPrepareLoopBackingWriteNs => "host_canonical_prepare_loop_backing_write_ns",
            Self::HostCanonicalPrepareLoopMaterialPages => "host_canonical_prepare_loop_material_pages",
            Self::HostCanonicalPrepareLoopMaterialAcquireSamples => "host_canonical_prepare_loop_material_acquire_samples",
            Self::HostCanonicalPrepareLoopMaterialAcquireFailures => "host_canonical_prepare_loop_material_acquire_failures",
            Self::HostCanonicalPrepareLoopMaterialAcquireNs => "host_canonical_prepare_loop_material_acquire_ns",
            Self::HostCanonicalPrepareLoopMaterialInsertSamples => "host_canonical_prepare_loop_material_insert_samples",
            Self::HostCanonicalPrepareLoopMaterialInsertFailures => "host_canonical_prepare_loop_material_insert_failures",
            Self::HostCanonicalPrepareLoopMaterialInsertNs => "host_canonical_prepare_loop_material_insert_ns",
            Self::HostCanonicalPrepareLoopUpdatePages => "host_canonical_prepare_loop_update_pages",
            Self::HostCanonicalPrepareLoopUpdateAcquireSamples => "host_canonical_prepare_loop_update_acquire_samples",
            Self::HostCanonicalPrepareLoopUpdateAcquireFailures => "host_canonical_prepare_loop_update_acquire_failures",
            Self::HostCanonicalPrepareLoopUpdateAcquireNs => "host_canonical_prepare_loop_update_acquire_ns",
            Self::HostCanonicalPrepareLoopUpdateInsertSamples => "host_canonical_prepare_loop_update_insert_samples",
            Self::HostCanonicalPrepareLoopUpdateInsertFailures => "host_canonical_prepare_loop_update_insert_failures",
            Self::HostCanonicalPrepareLoopUpdateInsertNs => "host_canonical_prepare_loop_update_insert_ns",
            Self::HostCanonicalPrepareLoopRetainedPages => "host_canonical_prepare_loop_retained_pages",
            Self::HostCanonicalPrepareLoopRetainedAcquireSamples => "host_canonical_prepare_loop_retained_acquire_samples",
            Self::HostCanonicalPrepareLoopRetainedAcquireFailures => "host_canonical_prepare_loop_retained_acquire_failures",
            Self::HostCanonicalPrepareLoopRetainedAcquireNs => "host_canonical_prepare_loop_retained_acquire_ns",
            Self::HostCanonicalPrepareLoopRetainedInsertSamples => "host_canonical_prepare_loop_retained_insert_samples",
            Self::HostCanonicalPrepareLoopRetainedInsertFailures => "host_canonical_prepare_loop_retained_insert_failures",
            Self::HostCanonicalPrepareLoopRetainedInsertNs => "host_canonical_prepare_loop_retained_insert_ns",
            Self::HostCanonicalPrepareOtherTotalCalls => "host_canonical_prepare_other_total_calls",
            Self::HostCanonicalPrepareOtherTotalFailures => "host_canonical_prepare_other_total_failures",
            Self::HostCanonicalPrepareOtherTotalPages => "host_canonical_prepare_other_total_pages",
            Self::HostCanonicalPrepareOtherTotalNs => "host_canonical_prepare_other_total_ns",
            Self::HostCanonicalPrepareOtherAssemblyCalls => "host_canonical_prepare_other_assembly_calls",
            Self::HostCanonicalPrepareOtherAssemblyFailures => "host_canonical_prepare_other_assembly_failures",
            Self::HostCanonicalPrepareOtherAssemblyPages => "host_canonical_prepare_other_assembly_pages",
            Self::HostCanonicalPrepareOtherAssemblyNs => "host_canonical_prepare_other_assembly_ns",
            Self::HostCanonicalPrepareOtherRunPlanCalls => "host_canonical_prepare_other_run_plan_calls",
            Self::HostCanonicalPrepareOtherRunPlanFailures => "host_canonical_prepare_other_run_plan_failures",
            Self::HostCanonicalPrepareOtherRunPlanPages => "host_canonical_prepare_other_run_plan_pages",
            Self::HostCanonicalPrepareOtherRunPlanNs => "host_canonical_prepare_other_run_plan_ns",
            Self::HostCanonicalPrepareOtherRunValidateCalls => "host_canonical_prepare_other_run_validate_calls",
            Self::HostCanonicalPrepareOtherRunValidateFailures => "host_canonical_prepare_other_run_validate_failures",
            Self::HostCanonicalPrepareOtherRunValidatePages => "host_canonical_prepare_other_run_validate_pages",
            Self::HostCanonicalPrepareOtherRunValidateNs => "host_canonical_prepare_other_run_validate_ns",
            Self::HostCanonicalPrepareOtherBackingWriteCalls => "host_canonical_prepare_other_backing_write_calls",
            Self::HostCanonicalPrepareOtherBackingWriteFailures => "host_canonical_prepare_other_backing_write_failures",
            Self::HostCanonicalPrepareOtherBackingWritePages => "host_canonical_prepare_other_backing_write_pages",
            Self::HostCanonicalPrepareOtherBackingWriteNs => "host_canonical_prepare_other_backing_write_ns",
            Self::HostCanonicalPrepareOtherMaterialPages => "host_canonical_prepare_other_material_pages",
            Self::HostCanonicalPrepareOtherMaterialAcquireSamples => "host_canonical_prepare_other_material_acquire_samples",
            Self::HostCanonicalPrepareOtherMaterialAcquireFailures => "host_canonical_prepare_other_material_acquire_failures",
            Self::HostCanonicalPrepareOtherMaterialAcquireNs => "host_canonical_prepare_other_material_acquire_ns",
            Self::HostCanonicalPrepareOtherMaterialInsertSamples => "host_canonical_prepare_other_material_insert_samples",
            Self::HostCanonicalPrepareOtherMaterialInsertFailures => "host_canonical_prepare_other_material_insert_failures",
            Self::HostCanonicalPrepareOtherMaterialInsertNs => "host_canonical_prepare_other_material_insert_ns",
            Self::HostCanonicalPrepareOtherUpdatePages => "host_canonical_prepare_other_update_pages",
            Self::HostCanonicalPrepareOtherUpdateAcquireSamples => "host_canonical_prepare_other_update_acquire_samples",
            Self::HostCanonicalPrepareOtherUpdateAcquireFailures => "host_canonical_prepare_other_update_acquire_failures",
            Self::HostCanonicalPrepareOtherUpdateAcquireNs => "host_canonical_prepare_other_update_acquire_ns",
            Self::HostCanonicalPrepareOtherUpdateInsertSamples => "host_canonical_prepare_other_update_insert_samples",
            Self::HostCanonicalPrepareOtherUpdateInsertFailures => "host_canonical_prepare_other_update_insert_failures",
            Self::HostCanonicalPrepareOtherUpdateInsertNs => "host_canonical_prepare_other_update_insert_ns",
            Self::HostCanonicalPrepareOtherRetainedPages => "host_canonical_prepare_other_retained_pages",
            Self::HostCanonicalPrepareOtherRetainedAcquireSamples => "host_canonical_prepare_other_retained_acquire_samples",
            Self::HostCanonicalPrepareOtherRetainedAcquireFailures => "host_canonical_prepare_other_retained_acquire_failures",
            Self::HostCanonicalPrepareOtherRetainedAcquireNs => "host_canonical_prepare_other_retained_acquire_ns",
            Self::HostCanonicalPrepareOtherRetainedInsertSamples => "host_canonical_prepare_other_retained_insert_samples",
            Self::HostCanonicalPrepareOtherRetainedInsertFailures => "host_canonical_prepare_other_retained_insert_failures",
            Self::HostCanonicalPrepareOtherRetainedInsertNs => "host_canonical_prepare_other_retained_insert_ns",
            Self::HostPublicationViewsScanned => "host_publication_views_scanned",
            Self::HostPublicationPagesScanned => "host_publication_pages_scanned",
            Self::HostWriteDirectoriesAllocated => "host_write_directories_allocated",
            Self::HostWriteLeavesAllocated => "host_write_leaves_allocated",
            Self::HostWriteLeavesReused => "host_write_leaves_reused",
            Self::HostWriteTrackedLeavesRebuilt => "host_write_tracked_leaves_rebuilt",
            Self::HostEvidenceBindings => "host_evidence_bindings",
            Self::HostWritePrepareBindings => "host_write_prepare_bindings",
            Self::HostWritePrepareKernelBindings => "host_write_prepare_kernel_bindings",
            Self::HostWritePrepareUserBindings => "host_write_prepare_user_bindings",
            Self::HostWritePrepareUniqueBackendPages => "host_write_prepare_unique_backend_pages",
            Self::HostWritePrepareRepeatedBackendPages => "host_write_prepare_repeated_backend_pages",
            Self::HostWritePrepareCrossDirectoryBindings => "host_write_prepare_cross_directory_bindings",
            Self::HostWritePrepareKernelPrivateBindings => "host_write_prepare_kernel_private_bindings",
            Self::HostWritePrepareKernelObjectBindings => "host_write_prepare_kernel_object_bindings",
            Self::HostWritePrepareKernelUntrackedBindings => "host_write_prepare_kernel_untracked_bindings",
            Self::HostWritePrepareUserPrivateBindings => "host_write_prepare_user_private_bindings",
            Self::HostWritePrepareUserObjectBindings => "host_write_prepare_user_object_bindings",
            Self::HostWritePrepareUserUntrackedBindings => "host_write_prepare_user_untracked_bindings",
            Self::HostWritePrepareTrackedResults => "host_write_prepare_tracked_results",
            Self::HostWritePrepareUntrackedResults => "host_write_prepare_untracked_results",
            Self::HostWritePrepareFailures => "host_write_prepare_failures",
            Self::HostWritePrepareOwnerScanRows => "host_write_prepare_owner_scan_rows",
            Self::HostWritePrepareBinaryComparisons => "host_write_prepare_binary_comparisons",
            Self::HostWritePrepareEvidenceArcClones => "host_write_prepare_evidence_arc_clones",
            Self::HostWritePrepareTemporaryVectors => "host_write_prepare_temporary_vectors",
            Self::HostWritePrepareCapacityGrowths => "host_write_prepare_capacity_growths",
            Self::HostWritePrepareGrowthLiveEntries => "host_write_prepare_growth_live_entries",
            Self::HostWritePreparePushedEntries => "host_write_prepare_pushed_entries",
            Self::HostWritePrepareReusedBindingEntries => "host_write_prepare_reused_binding_entries",
            Self::HostWritePrepareFilledBindingEntries => "host_write_prepare_filled_binding_entries",
            Self::HostWritePrepareDiscardedBindingEntries => "host_write_prepare_discarded_binding_entries",
            Self::HostWritePrepareDeniedEntriesInitialized => "host_write_prepare_denied_entries_initialized",
            Self::HostWritePrepareReuseChecks => "host_write_prepare_reuse_checks",
            Self::HostWritePrepareReuseBindingChecks => "host_write_prepare_reuse_binding_checks",
            Self::HostWritePrepareBindingCalls => "host_write_prepare_binding_calls",
            Self::HostWritePrepareBindingSamples => "host_write_prepare_binding_samples",
            Self::HostWritePrepareBindingSampleNs => "host_write_prepare_binding_sample_ns",
            Self::HostWritePrepareOwnerCalls => "host_write_prepare_owner_calls",
            Self::HostWritePrepareOwnerSamples => "host_write_prepare_owner_samples",
            Self::HostWritePrepareOwnerSampleNs => "host_write_prepare_owner_sample_ns",
            Self::HostWritePrepareBackingCalls => "host_write_prepare_backing_calls",
            Self::HostWritePrepareBackingSamples => "host_write_prepare_backing_samples",
            Self::HostWritePrepareBackingSampleNs => "host_write_prepare_backing_sample_ns",
            Self::HostWritePrepareMemberCalls => "host_write_prepare_member_calls",
            Self::HostWritePrepareMemberSamples => "host_write_prepare_member_samples",
            Self::HostWritePrepareMemberSampleNs => "host_write_prepare_member_sample_ns",
            Self::HostWritePrepareBitmapCalls => "host_write_prepare_bitmap_calls",
            Self::HostWritePrepareBitmapSamples => "host_write_prepare_bitmap_samples",
            Self::HostWritePrepareBitmapSampleNs => "host_write_prepare_bitmap_sample_ns",
            Self::HostWritePrepareBinarySearchCalls => "host_write_prepare_binary_search_calls",
            Self::HostWritePrepareBinarySearchSamples => "host_write_prepare_binary_search_samples",
            Self::HostWritePrepareBinarySearchSampleNs => "host_write_prepare_binary_search_sample_ns",
            Self::HostWritePrepareViewCalls => "host_write_prepare_view_calls",
            Self::HostWritePrepareViewSamples => "host_write_prepare_view_samples",
            Self::HostWritePrepareViewSampleNs => "host_write_prepare_view_sample_ns",
            Self::HostWritePreparePermitCalls => "host_write_prepare_permit_calls",
            Self::HostWritePreparePermitSamples => "host_write_prepare_permit_samples",
            Self::HostWritePreparePermitSampleNs => "host_write_prepare_permit_sample_ns",
            Self::HostWritePrepareArcCloneCalls => "host_write_prepare_arc_clone_calls",
            Self::HostWritePrepareArcCloneSamples => "host_write_prepare_arc_clone_samples",
            Self::HostWritePrepareArcCloneSampleNs => "host_write_prepare_arc_clone_sample_ns",
            Self::HostWritePreparePushCalls => "host_write_prepare_push_calls",
            Self::HostWritePreparePushSamples => "host_write_prepare_push_samples",
            Self::HostWritePreparePushSampleNs => "host_write_prepare_push_sample_ns",
            Self::HostWritePrepareDirectoryAllocateCalls => "host_write_prepare_directory_allocate_calls",
            Self::HostWritePrepareDirectoryAllocateSamples => "host_write_prepare_directory_allocate_samples",
            Self::HostWritePrepareDirectoryAllocateSampleNs => "host_write_prepare_directory_allocate_sample_ns",
            Self::HostWritePrepareReuseCheckCalls => "host_write_prepare_reuse_check_calls",
            Self::HostWritePrepareReuseCheckSamples => "host_write_prepare_reuse_check_samples",
            Self::HostWritePrepareReuseCheckSampleNs => "host_write_prepare_reuse_check_sample_ns",
            Self::HostWritePrepareLeafInitializeCalls => "host_write_prepare_leaf_initialize_calls",
            Self::HostWritePrepareLeafInitializeSamples => "host_write_prepare_leaf_initialize_samples",
            Self::HostWritePrepareLeafInitializeSampleNs => "host_write_prepare_leaf_initialize_sample_ns",
            Self::HostWritePrepareLeafFillCalls => "host_write_prepare_leaf_fill_calls",
            Self::HostWritePrepareLeafFillSamples => "host_write_prepare_leaf_fill_samples",
            Self::HostWritePrepareLeafFillSampleNs => "host_write_prepare_leaf_fill_sample_ns",
            Self::HostWritePrepareLeafInstallCalls => "host_write_prepare_leaf_install_calls",
            Self::HostWritePrepareLeafInstallSamples => "host_write_prepare_leaf_install_samples",
            Self::HostWritePrepareLeafInstallSampleNs => "host_write_prepare_leaf_install_sample_ns",
            Self::HostWritePrepareTemporaryDropCalls => "host_write_prepare_temporary_drop_calls",
            Self::HostWritePrepareTemporaryDropSamples => "host_write_prepare_temporary_drop_samples",
            Self::HostWritePrepareTemporaryDropSampleNs => "host_write_prepare_temporary_drop_sample_ns",
            Self::HostWritePrepareDirectoryTotalCalls => "host_write_prepare_directory_total_calls",
            Self::HostWritePrepareDirectoryTotalSamples => "host_write_prepare_directory_total_samples",
            Self::HostWritePrepareDirectoryTotalSampleNs => "host_write_prepare_directory_total_sample_ns",
            Self::HostReclaimGroupCalls => "host_reclaim_group_calls",
            Self::HostReclaimGroupPages => "host_reclaim_group_pages",
            Self::HostReclaimGroupNs => "host_reclaim_group_ns",
            Self::HostReclaimSortCalls => "host_reclaim_sort_calls",
            Self::HostReclaimSortPages => "host_reclaim_sort_pages",
            Self::HostReclaimSortNs => "host_reclaim_sort_ns",
            Self::HostReclaimRunFindCalls => "host_reclaim_run_find_calls",
            Self::HostReclaimRunFindPages => "host_reclaim_run_find_pages",
            Self::HostReclaimRunFindNs => "host_reclaim_run_find_ns",
            Self::HostReclaimRunLockCalls => "host_reclaim_run_lock_calls",
            Self::HostReclaimRunLockPages => "host_reclaim_run_lock_pages",
            Self::HostReclaimRunLockNs => "host_reclaim_run_lock_ns",
            Self::HostReclaimRunValidateCalls => "host_reclaim_run_validate_calls",
            Self::HostReclaimRunValidatePages => "host_reclaim_run_validate_pages",
            Self::HostReclaimRunValidateNs => "host_reclaim_run_validate_ns",
            Self::HostReclaimStateRemoveCalls => "host_reclaim_state_remove_calls",
            Self::HostReclaimStateRemovePages => "host_reclaim_state_remove_pages",
            Self::HostReclaimStateRemoveNs => "host_reclaim_state_remove_ns",
            Self::HostReclaimBudgetReturnCalls => "host_reclaim_budget_return_calls",
            Self::HostReclaimBudgetReturnPages => "host_reclaim_budget_return_pages",
            Self::HostReclaimBudgetReturnNs => "host_reclaim_budget_return_ns",
            Self::HostReclaimLeaseLookupCalls => "host_reclaim_lease_lookup_calls",
            Self::HostReclaimLeaseLookupSamples => "host_reclaim_lease_lookup_samples",
            Self::HostReclaimLeaseLookupSampleNs => "host_reclaim_lease_lookup_sample_ns",
            Self::HostReclaimLeaseUniqueCheckCalls => "host_reclaim_lease_unique_check_calls",
            Self::HostReclaimLeaseUniqueCheckSamples => "host_reclaim_lease_unique_check_samples",
            Self::HostReclaimLeaseUniqueCheckSampleNs => "host_reclaim_lease_unique_check_sample_ns",
            Self::HostReclaimLeaseRemoveCalls => "host_reclaim_lease_remove_calls",
            Self::HostReclaimLeaseRemoveSamples => "host_reclaim_lease_remove_samples",
            Self::HostReclaimLeaseRemoveSampleNs => "host_reclaim_lease_remove_sample_ns",
            Self::HostReclaimLeaseDropCalls => "host_reclaim_lease_drop_calls",
            Self::HostReclaimLeaseDropSamples => "host_reclaim_lease_drop_samples",
            Self::HostReclaimLeaseDropSampleNs => "host_reclaim_lease_drop_sample_ns",
            Self::HostReclaimImmutableRemoveCalls => "host_reclaim_immutable_remove_calls",
            Self::HostReclaimImmutableRemoveSamples => "host_reclaim_immutable_remove_samples",
            Self::HostReclaimImmutableRemoveSampleNs => "host_reclaim_immutable_remove_sample_ns",
            Self::HostReclaimAlreadyReleasedLeases => "host_reclaim_already_released_leases",
            Self::HostReclaimUniqueLeases => "host_reclaim_unique_leases",
            Self::HostReclaimSharedLeases => "host_reclaim_shared_leases",
            Self::HostReclaimImmutableRemoved => "host_reclaim_immutable_removed",
            Self::HostBbJalPreparedControlBodies => "host_bb_jal_prepared_control_bodies",
            Self::HostBbJalFallbackControlBodies => "host_bb_jal_fallback_control_bodies",
            Self::HostBbJalrPreparedControlBodies => "host_bb_jalr_prepared_control_bodies",
            Self::HostBbJalrFallbackControlBodies => "host_bb_jalr_fallback_control_bodies",
            Self::HostPublicationSnapshots => "host_publication_snapshots",
            Self::ContextInstallAttempts => "context_install_attempts",
            Self::ContextBoundaryHits => "context_boundary_hits",
            Self::AuthorityProjectionPages => "authority_projection_pages",
            Self::PlanProjectionPagesScanned => "plan_projection_pages_scanned",
            Self::PlanPagesTranslated => "plan_pages_translated",
            Self::PreparedListHits => "prepared_list_hits",
            Self::PreparedListRebuilds => "prepared_list_rebuilds",
            Self::ObjectBackingPlanHits => "object_backing_plan_hits",
            Self::ObjectBackingPlanRebuilds => "object_backing_plan_rebuilds",
            Self::ViewObjectPlanHits => "view_object_plan_hits",
            Self::ViewObjectPlanRebuilds => "view_object_plan_rebuilds",
            Self::PreparedTemporaryVecAllocations => "prepared_temporary_vec_allocations",
            Self::AuthorityPlanHits => "authority_plan_hits",
            Self::AuthorityPlanRebuilds => "authority_plan_rebuilds",
            Self::SoftwarePermissionBatchAttempts => "software_permission_batch_attempts",
            Self::SoftwarePermissionStagedPages => "software_permission_staged_pages",
            Self::SoftwarePermissionNoopBatches => "software_permission_noop_batches",
            Self::SoftwarePermissionBatches => "software_permission_batches",
            Self::SoftwarePermissionRuns => "software_permission_runs",
            Self::SoftwarePermissionPages => "software_permission_pages",
            Self::HostObjectAliasPlanHits => "host_object_alias_plan_hits",
            Self::HostObjectAliasPlanRebuilds => "host_object_alias_plan_rebuilds",
            Self::HostObjectAliasExactReuses => "host_object_alias_exact_reuses",
            Self::HostDeferredWindows => "host_deferred_windows",
            Self::HostDeferredConvergences => "host_deferred_convergences",
            Self::HostDeferredExactResumes => "host_deferred_exact_resumes",
            Self::HostPermissionBatches => "host_permission_batches",
            Self::HostPermissionRuns => "host_permission_runs",
            Self::HostPermissionRollbacks => "host_permission_rollbacks",
            Self::HostProjectionPlans => "host_projection_plans",
            Self::HostProjectionPagesScanned => "host_projection_pages_scanned",
            Self::HostMaintenanceDeferredPages => "host_maintenance_deferred_pages",
            Self::HostMaintenanceDemandPages => "host_maintenance_demand_pages",
            Self::HostMaintenanceDemandMapCalls => "host_maintenance_demand_map_calls",
            Self::HostCandidateResidentPages => "host_candidate_resident_pages",
            Self::HostCandidateWrittenPages => "host_candidate_written_pages",
            Self::HostCandidateNewPages => "host_candidate_new_pages",
            Self::HostDonorCandidatesExamined => "host_donor_candidates_examined",
            Self::HostDonorSelections => "host_donor_selections",
            Self::HostDonorExactSelections => "host_donor_exact_selections",
            Self::HostCanonicalAliasDetachCalls => "host_canonical_alias_detach_calls",
            Self::HostCanonicalAliasDetachPages => "host_canonical_alias_detach_pages",
            Self::HostCanonicalAliasDetachNs => "host_canonical_alias_detach_ns",
            Self::HostCanonicalLeaseScanCalls => "host_canonical_lease_scan_calls",
            Self::HostCanonicalLeaseScanPages => "host_canonical_lease_scan_pages",
            Self::HostCanonicalLeaseScanNs => "host_canonical_lease_scan_ns",
            Self::HostCanonicalLeaseReleaseCalls => "host_canonical_lease_release_calls",
            Self::HostCanonicalLeaseReleasePages => "host_canonical_lease_release_pages",
            Self::HostCanonicalLeaseReleaseNs => "host_canonical_lease_release_ns",
            Self::HostCanonicalLeaseRetireCalls => "host_canonical_lease_retire_calls",
            Self::HostCanonicalLeaseRetirePages => "host_canonical_lease_retire_pages",
            Self::HostCanonicalLeaseRetireNs => "host_canonical_lease_retire_ns",
            Self::HostCanonicalAliasLockAcquisitions => "host_canonical_alias_lock_acquisitions",
            Self::HostCostRevokeWalkCalls => "host_cost_revoke_walk_calls",
            Self::HostCostRevokeWalkPages => "host_cost_revoke_walk_pages",
            Self::HostCostRevokeWalkNs => "host_cost_revoke_walk_ns",
            Self::HostCostCanonicalCloseWalkCalls => "host_cost_canonical_close_walk_calls",
            Self::HostCostCanonicalCloseWalkPages => "host_cost_canonical_close_walk_pages",
            Self::HostCostCanonicalCloseWalkNs => "host_cost_canonical_close_walk_ns",
            Self::HostCostPrepareWalkCalls => "host_cost_prepare_walk_calls",
            Self::HostCostPrepareWalkPages => "host_cost_prepare_walk_pages",
            Self::HostCostPrepareWalkNs => "host_cost_prepare_walk_ns",
            Self::HostCostPrepareAllocateCopyCalls => "host_cost_prepare_allocate_copy_calls",
            Self::HostCostPrepareAllocateCopyPages => "host_cost_prepare_allocate_copy_pages",
            Self::HostCostPrepareAllocateCopyNs => "host_cost_prepare_allocate_copy_ns",
            Self::HostCostRestoreSyscallCalls => "host_cost_restore_syscall_calls",
            Self::HostCostRestoreSyscallPages => "host_cost_restore_syscall_pages",
            Self::HostCostRestoreSyscallNs => "host_cost_restore_syscall_ns",
            Self::HostCostMapSyscallCalls => "host_cost_map_syscall_calls",
            Self::HostCostMapSyscallPages => "host_cost_map_syscall_pages",
            Self::HostCostMapSyscallNs => "host_cost_map_syscall_ns",
            Self::HostCostReserveSyscallCalls => "host_cost_reserve_syscall_calls",
            Self::HostCostReserveSyscallPages => "host_cost_reserve_syscall_pages",
            Self::HostCostReserveSyscallNs => "host_cost_reserve_syscall_ns",
            Self::HostCostUnmapSyscallCalls => "host_cost_unmap_syscall_calls",
            Self::HostCostUnmapSyscallPages => "host_cost_unmap_syscall_pages",
            Self::HostCostUnmapSyscallNs => "host_cost_unmap_syscall_ns",
            Self::HostCostProtectSyscallCalls => "host_cost_protect_syscall_calls",
            Self::HostCostProtectSyscallPages => "host_cost_protect_syscall_pages",
            Self::HostCostProtectSyscallNs => "host_cost_protect_syscall_ns",
            Self::HostCostReleaseSyscallCalls => "host_cost_release_syscall_calls",
            Self::HostCostReleaseSyscallPages => "host_cost_release_syscall_pages",
            Self::HostCostReleaseSyscallNs => "host_cost_release_syscall_ns",
            Self::HostCostMaterializeCopyCalls => "host_cost_materialize_copy_calls",
            Self::HostCostMaterializeCopyPages => "host_cost_materialize_copy_pages",
            Self::HostCostMaterializeCopyNs => "host_cost_materialize_copy_ns",
            Self::HostPrepareReservationReuseHits => "host_prepare_reservation_reuse_hits",
            Self::HostBbCacheHits => "host_bb_cache_hits",
            Self::HostBbCacheMisses => "host_bb_cache_misses",
            Self::HostBbBlocks => "host_bb_blocks",
            Self::HostBbStraightFastOps => "host_bb_straight_fast_ops",
            Self::HostBbKernelLoads => "host_bb_kernel_loads",
            Self::HostBbKernelStores => "host_bb_kernel_stores",
            Self::HostBbUserLoads => "host_bb_user_loads",
            Self::HostBbUserStores => "host_bb_user_stores",
            Self::HostBbLookupSamples => "host_bb_lookup_samples",
            Self::HostBbLookupSampleNs => "host_bb_lookup_sample_ns",
            Self::HostBbBlockProofSamples => "host_bb_block_proof_samples",
            Self::HostBbBlockProofSampleNs => "host_bb_block_proof_sample_ns",
            Self::HostBbColdFillSamples => "host_bb_cold_fill_samples",
            Self::HostBbColdFillSampleNs => "host_bb_cold_fill_sample_ns",
            Self::HostBbGuardSamples => "host_bb_guard_samples",
            Self::HostBbGuardSampleNs => "host_bb_guard_sample_ns",
            Self::HostBbChargeSamples => "host_bb_charge_samples",
            Self::HostBbChargeSampleNs => "host_bb_charge_sample_ns",
            Self::HostBbClassifySamples => "host_bb_classify_samples",
            Self::HostBbClassifySampleNs => "host_bb_classify_sample_ns",
            Self::HostBbPreflightSamples => "host_bb_preflight_samples",
            Self::HostBbPreflightSampleNs => "host_bb_preflight_sample_ns",
            Self::HostBbBodySamples => "host_bb_body_samples",
            Self::HostBbBodySampleNs => "host_bb_body_sample_ns",
            Self::HostBbExecuteSamples => "host_bb_execute_samples",
            Self::HostBbExecuteSampleNs => "host_bb_execute_sample_ns",
            Self::HostBbLookupCalls => "host_bb_lookup_calls",
            Self::HostBbLookupEmpty => "host_bb_lookup_empty",
            Self::HostBbLookupPcConflict => "host_bb_lookup_pc_conflict",
            Self::HostBbLookupIdentityConflict => "host_bb_lookup_identity_conflict",
            Self::HostBbStaticClassifications => "host_bb_static_classifications",
            Self::HostScopedLoadAttempts => "host_scoped_load_attempts",
            Self::HostScopedStoreAttempts => "host_scoped_store_attempts",
            Self::HostScopedShapeChecks => "host_scoped_shape_checks",
            Self::HostScopedShapeFaults => "host_scoped_shape_faults",
            Self::HostScopedGuardReads => "host_scoped_guard_reads",
            Self::HostScopedGuardWrites => "host_scoped_guard_writes",
            Self::HostStaticScopeReadChecks => "host_static_scope_read_checks",
            Self::HostStaticScopeWriteChecks => "host_static_scope_write_checks",
            Self::HostBbUserStoreAttempts => "host_bb_user_store_attempts",
            Self::HostBbUserStore8Attempts => "host_bb_user_store8_attempts",
            Self::HostBbUserStore16Attempts => "host_bb_user_store16_attempts",
            Self::HostBbUserStore32Attempts => "host_bb_user_store32_attempts",
            Self::HostBbFetchCurrentAttempts => "host_bb_fetch_current_attempts",
            Self::HostBbFetchLookaheadAttempts => "host_bb_fetch_lookahead_attempts",
            Self::HostBbFetchJumpAttempts => "host_bb_fetch_jump_attempts",
            Self::HostBbLookaheadExistingRefetches => "host_bb_lookahead_existing_refetches",
            Self::HostBbLookaheadStopOnCached => "host_bb_lookahead_stop_on_cached",
            Self::HostBbCacheLookupOuterAttempts => "host_bb_cache_lookup_outer_attempts",
            Self::HostBbCacheLookupInnerAttempts => "host_bb_cache_lookup_inner_attempts",
            Self::HostBbCacheLookupLookaheadAttempts => "host_bb_cache_lookup_lookahead_attempts",
            Self::BackendFullChecks => "backend_full_checks",
            Self::BackendBoundFastChecks => "backend_bound_fast_checks",
            Self::BackendBoundFastRejects => "backend_bound_fast_rejects",
            Self::BackendBoundFetchProofs => "backend_bound_fetch_proofs",
            Self::BackendBoundFetchProofRejects => "backend_bound_fetch_proof_rejects",
            Self::BackendBoundDataProofs => "backend_bound_data_proofs",
            Self::BackendBoundDataFallbacks => "backend_bound_data_fallbacks",
            Self::Hm2UserLoadGuards => "hm2_user_load_guards",
            Self::Hm2UserLoadCharged => "hm2_user_load_charged",
            Self::Hm2UserLoadHandled => "hm2_user_load_handled",
            Self::Hm2UserLoadBodyOk => "hm2_user_load_body_ok",
            Self::Hm2UserLoadBodyError => "hm2_user_load_body_error",
            Self::Hm2UserStoreGuards => "hm2_user_store_guards",
            Self::Hm2UserStoreCharged => "hm2_user_store_charged",
            Self::Hm2UserStoreHandled => "hm2_user_store_handled",
            Self::Hm2UserStoreBodyOk => "hm2_user_store_body_ok",
            Self::Hm2UserStoreBodyError => "hm2_user_store_body_error",
            Self::Hm2KernelLoadGuards => "hm2_kernel_load_guards",
            Self::Hm2KernelLoadCharged => "hm2_kernel_load_charged",
            Self::Hm2KernelLoadHandled => "hm2_kernel_load_handled",
            Self::Hm2KernelLoadBodyOk => "hm2_kernel_load_body_ok",
            Self::Hm2KernelLoadBodyError => "hm2_kernel_load_body_error",
            Self::Hm2KernelStoreGuards => "hm2_kernel_store_guards",
            Self::Hm2KernelStoreCharged => "hm2_kernel_store_charged",
            Self::Hm2KernelStoreHandled => "hm2_kernel_store_handled",
            Self::Hm2KernelStoreBodyOk => "hm2_kernel_store_body_ok",
            Self::Hm2KernelStoreBodyError => "hm2_kernel_store_body_error",
            Self::HostBbProfileRuns => "host_bb_profile_runs",
            Self::HostBbSampleTargets => "host_bb_sample_targets",
            Self::HostBbSampleMisses => "host_bb_sample_misses",
            Self::HostBbInstructionSamples => "host_bb_instruction_samples",
            Self::HostBbScopeCloseSamples => "host_bb_scope_close_samples",
            Self::HostBbScopeCloseSampleNs => "host_bb_scope_close_sample_ns",
            Self::HostBbFetchPrepareSamples => "host_bb_fetch_prepare_samples",
            Self::HostBbFetchPrepareSampleNs => "host_bb_fetch_prepare_sample_ns",
            Self::HostBbScopeOpenSamples => "host_bb_scope_open_samples",
            Self::HostBbScopeOpenSampleNs => "host_bb_scope_open_sample_ns",
            Self::HostBbCacheLookupSamples => "host_bb_cache_lookup_samples",
            Self::HostBbCacheLookupSampleNs => "host_bb_cache_lookup_sample_ns",
            Self::HostBbChargeProofSamples => "host_bb_charge_proof_samples",
            Self::HostBbChargeProofSampleNs => "host_bb_charge_proof_sample_ns",
            Self::HostBbColdFetchSamples => "host_bb_cold_fetch_samples",
            Self::HostBbColdFetchSampleNs => "host_bb_cold_fetch_sample_ns",
            Self::HostBbColdLookaheadFetchSamples => "host_bb_cold_lookahead_fetch_samples",
            Self::HostBbColdLookaheadFetchSampleNs => "host_bb_cold_lookahead_fetch_sample_ns",
            Self::HostBbColdDecodeSamples => "host_bb_cold_decode_samples",
            Self::HostBbColdDecodeSampleNs => "host_bb_cold_decode_sample_ns",
            Self::HostBbColdInsertSamples => "host_bb_cold_insert_samples",
            Self::HostBbColdInsertSampleNs => "host_bb_cold_insert_sample_ns",
            Self::HostBbExecutionGuardSamples => "host_bb_execution_guard_samples",
            Self::HostBbExecutionGuardSampleNs => "host_bb_execution_guard_sample_ns",
            Self::HostBbRetireSamples => "host_bb_retire_samples",
            Self::HostBbRetireSampleNs => "host_bb_retire_sample_ns",
            Self::HostBbSystemSamples => "host_bb_system_samples",
            Self::HostBbSystemSampleNs => "host_bb_system_sample_ns",
            Self::HostBbLoadBodySamples => "host_bb_load_body_samples",
            Self::HostBbLoadBodySampleNs => "host_bb_load_body_sample_ns",
            Self::HostBbStoreBodySamples => "host_bb_store_body_samples",
            Self::HostBbStoreBodySampleNs => "host_bb_store_body_sample_ns",
            Self::HostBbAluBodySamples => "host_bb_alu_body_samples",
            Self::HostBbAluBodySampleNs => "host_bb_alu_body_sample_ns",
            Self::HostBbControlBodySamples => "host_bb_control_body_samples",
            Self::HostBbControlBodySampleNs => "host_bb_control_body_sample_ns",
            Self::HostBbUnsupportedBodySamples => "host_bb_unsupported_body_samples",
            Self::HostBbUnsupportedBodySampleNs => "host_bb_unsupported_body_sample_ns",
            Self::HostKernelLoadAttempts => "host_kernel_load_attempts",
            Self::HostKernelLoadSampleTargets => "host_kernel_load_sample_targets",
            Self::HostKernelLoadSuccessSamples => "host_kernel_load_success_samples",
            Self::HostKernelLoadFailedSamples => "host_kernel_load_failed_samples",
            Self::HostKernelLoadMissedSamples => "host_kernel_load_missed_samples",
            Self::HostKernelLoadEnvelopeSampleNs => "host_kernel_load_envelope_sample_ns",
            Self::HostKernelLoadIdentitySampleNs => "host_kernel_load_identity_sample_ns",
            Self::HostKernelLoadBindingSampleNs => "host_kernel_load_binding_sample_ns",
            Self::HostKernelLoadShapeSampleNs => "host_kernel_load_shape_sample_ns",
            Self::HostKernelLoadAddressSampleNs => "host_kernel_load_address_sample_ns",
            Self::HostKernelLoadAccessSampleNs => "host_kernel_load_access_sample_ns",
            Self::HostKernelLoadWriteTargetSampleNs => "host_kernel_load_write_target_sample_ns",
            Self::HostKernelLoadEvidenceSampleNs => "host_kernel_load_evidence_sample_ns",
            Self::HostKernelLoadResultSampleNs => "host_kernel_load_result_sample_ns",
            Self::HostKernelStoreAttempts => "host_kernel_store_attempts",
            Self::HostKernelStoreSampleTargets => "host_kernel_store_sample_targets",
            Self::HostKernelStoreSuccessSamples => "host_kernel_store_success_samples",
            Self::HostKernelStoreFailedSamples => "host_kernel_store_failed_samples",
            Self::HostKernelStoreMissedSamples => "host_kernel_store_missed_samples",
            Self::HostKernelStoreEnvelopeSampleNs => "host_kernel_store_envelope_sample_ns",
            Self::HostKernelStoreIdentitySampleNs => "host_kernel_store_identity_sample_ns",
            Self::HostKernelStoreBindingSampleNs => "host_kernel_store_binding_sample_ns",
            Self::HostKernelStoreShapeSampleNs => "host_kernel_store_shape_sample_ns",
            Self::HostKernelStoreAddressSampleNs => "host_kernel_store_address_sample_ns",
            Self::HostKernelStoreAccessSampleNs => "host_kernel_store_access_sample_ns",
            Self::HostKernelStoreWriteTargetSampleNs => "host_kernel_store_write_target_sample_ns",
            Self::HostKernelStoreEvidenceSampleNs => "host_kernel_store_evidence_sample_ns",
            Self::HostKernelStoreResultSampleNs => "host_kernel_store_result_sample_ns",
            Self::InstallDeltaAdds => "install_delta_adds",
            Self::InstallDeltaReplaces => "install_delta_replaces",
            Self::InstallDeltaRemoves => "install_delta_removes",
            Self::InstallDeltaProtects => "install_delta_protects",
            Self::InstallAddEligibleRuns => "install_add_eligible_runs",
            Self::InstallAddEligiblePages => "install_add_eligible_pages",
            Self::InstallAddSingletonPages => "install_add_singleton_pages",
            Self::InitialStagingFresh => "initial_staging_fresh",
            Self::InitialStagingRetained => "initial_staging_retained",
            Self::InitialStagingPendingWrites => "initial_staging_pending_writes",
            Self::InitialStagingZeroOps => "initial_staging_zero_ops",
            Self::InitialStagingZeroBytes => "initial_staging_zero_bytes",
            Self::InitialStagingCopyOps => "initial_staging_copy_ops",
            Self::InitialStagingCopyBytes => "initial_staging_copy_bytes",
            Self::InitialStagingBytesOps => "initial_staging_bytes_ops",
            Self::InitialStagingBytesBytes => "initial_staging_bytes_bytes",
            Self::InitialStagingTouchedPages => "initial_staging_touched_pages",
            Self::InitialStagingWrittenPages => "initial_staging_written_pages",
            Self::InitialStagingAdoptedPages => "initial_staging_adopted_pages",
            Self::ReclaimReleaseInventoryStores => "reclaim_release_inventory_stores",
            Self::ReclaimReleaseInventoryRuns => "reclaim_release_inventory_runs",
            Self::ReclaimReleaseInventoryPages => "reclaim_release_inventory_pages",
            Self::ReclaimReleaseSharedLeases => "reclaim_release_shared_leases",
            Self::ReclaimReleaseGapIntervals => "reclaim_release_gap_intervals",
            Self::ReclaimReleaseGapSpanPages => "reclaim_release_gap_span_pages",
            Self::ReclaimReleaseEmptyGapIntervals => "reclaim_release_empty_gap_intervals",
            Self::ReclaimReleaseEmptyGapSpanPages => "reclaim_release_empty_gap_span_pages",
            Self::ReclaimReleaseOccupiedGapIntervals => "reclaim_release_occupied_gap_intervals",
            Self::ReclaimReleaseGapStatePages => "reclaim_release_gap_state_pages",
            Self::ReclaimReleaseGapLeasedPages => "reclaim_release_gap_leased_pages",
            Self::ReclaimReleaseGapQuarantinedPages => "reclaim_release_gap_quarantined_pages",
            Self::ReclaimReleaseGapAliasedPages => "reclaim_release_gap_aliased_pages",
            Self::ReclaimReleaseSmallEmptyGaps => "reclaim_release_small_empty_gaps",
            Self::ReclaimReleaseLargeEmptyGaps => "reclaim_release_large_empty_gaps",
            Self::ReclaimReleaseSingletonRuns => "reclaim_release_singleton_runs",
            Self::ReclaimReleaseSmallRuns => "reclaim_release_small_runs",
            Self::ReclaimReleaseLargeRuns => "reclaim_release_large_runs",
            Self::ReclaimReleaseSelectedSpanPages => "reclaim_release_selected_span_pages",
            Self::ReclaimReleaseInventoryErrors => "reclaim_release_inventory_errors",
        }
    }
}

/// A completed low-frequency interval, relative to the current transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    pub id: u64,
    pub parent_id: Option<u64>,
    pub phase: Phase,
    pub start_ns: u64,
    pub elapsed_ns: u64,
    pub success: bool,
}

/// Immutable transaction-local diagnostic data.  `overflowed` means the
/// sample must be rejected by a later runner; it never affects VM execution.
/// Cached LOAD/STORE population, not a permission or successful shim proof.
#[derive(Clone, Copy)]
pub(crate) enum HostDataPopulation {
    UserLoad,
    UserStore,
    KernelLoad,
    KernelStore,
}

#[derive(Clone, Copy)]
pub(crate) enum HostDataStage {
    Guard,
    Charged,
    Handled,
    BodyOk,
    BodyError,
}

impl HostDataPopulation {
    pub(crate) fn record(self, stage: HostDataStage) {
        use Counter::*;
        let counters = match self {
            Self::UserLoad => [
                Hm2UserLoadGuards,
                Hm2UserLoadCharged,
                Hm2UserLoadHandled,
                Hm2UserLoadBodyOk,
                Hm2UserLoadBodyError,
            ],
            Self::UserStore => [
                Hm2UserStoreGuards,
                Hm2UserStoreCharged,
                Hm2UserStoreHandled,
                Hm2UserStoreBodyOk,
                Hm2UserStoreBodyError,
            ],
            Self::KernelLoad => [
                Hm2KernelLoadGuards,
                Hm2KernelLoadCharged,
                Hm2KernelLoadHandled,
                Hm2KernelLoadBodyOk,
                Hm2KernelLoadBodyError,
            ],
            Self::KernelStore => [
                Hm2KernelStoreGuards,
                Hm2KernelStoreCharged,
                Hm2KernelStoreHandled,
                Hm2KernelStoreBodyOk,
                Hm2KernelStoreBodyError,
            ],
        };
        increment(counters[stage as usize]);
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub events: Vec<Event>,
    pub counters: [u64; Counter::COUNT],
    pub operation_costs: [[OperationCost; CostStage::COUNT]; CostOperation::COUNT],
    pub overflowed: bool,
}

impl Snapshot {
    #[must_use]
    pub fn counter(&self, counter: Counter) -> u64 {
        self.counters[counter as usize]
    }
}

#[derive(Clone, Copy)]
struct ActiveScope {
    id: u64,
    phase: Phase,
}

struct State {
    origin: Instant,
    next_id: u64,
    stack: [Option<ActiveScope>; MAX_DEPTH],
    depth: usize,
    events: [Option<Event>; MAX_EVENTS],
    event_count: usize,
    counters: [u64; Counter::COUNT],
    operation_costs: [[OperationCost; CostStage::COUNT]; CostOperation::COUNT],
    overflowed: bool,
    cost_total_ns: u64,
    cost_depth: usize,
    detail_total_ns: u64,
    detail_depth: usize,
    batch_depth: usize,
}

impl State {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
            next_id: 0,
            stack: [None; MAX_DEPTH],
            depth: 0,
            events: [const { None }; MAX_EVENTS],
            event_count: 0,
            counters: [0; Counter::COUNT],
            operation_costs: [[OperationCost::ZERO; CostStage::COUNT]; CostOperation::COUNT],
            overflowed: false,
            cost_total_ns: 0,
            cost_depth: 0,
            detail_total_ns: 0,
            detail_depth: 0,
            batch_depth: 0,
        }
    }

    fn elapsed_ns(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn clear(&mut self, overflowed: bool) {
        self.origin = Instant::now();
        self.next_id = 0;
        self.stack = [None; MAX_DEPTH];
        self.depth = 0;
        self.events = [const { None }; MAX_EVENTS];
        self.event_count = 0;
        self.counters = [0; Counter::COUNT];
        self.operation_costs = [[OperationCost::ZERO; CostStage::COUNT]; CostOperation::COUNT];
        self.overflowed = overflowed;
        self.cost_total_ns = 0;
        self.cost_depth = 0;
        self.detail_total_ns = 0;
        self.detail_depth = 0;
        self.batch_depth = 0;
    }
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::new());
    static HOST_BOUNDARY_SAMPLE: Cell<bool> = const { Cell::new(false) };
}

/// Select the already sparse HostLoop boundary probe for nested helpers.
/// The !Send guard restores the previous selection, including during unwind;
/// it never changes a product operation, owns no VM, and adds no timeline event.
pub(crate) struct HostBoundarySample {
    previous: bool,
    _thread_local: PhantomData<Rc<()>>,
}

pub(crate) fn host_boundary_sampling(enabled: bool) -> HostBoundarySample {
    HostBoundarySample {
        previous: HOST_BOUNDARY_SAMPLE.with(|slot| slot.replace(enabled)),
        _thread_local: PhantomData,
    }
}

impl Drop for HostBoundarySample {
    fn drop(&mut self) {
        HOST_BOUNDARY_SAMPLE.with(|slot| slot.set(self.previous));
    }
}

/// Inclusive ns/sample inside a selected boundary, not an exclusive Phase or
/// cost span. These probes overlap their enclosing scope_open/segment_close;
/// never sum them or extrapolate sampled time to all segment transitions.
pub(crate) struct HostBoundaryProbe {
    started: Instant,
    samples: Counter,
    ns: Counter,
    _thread_local: PhantomData<Rc<()>>,
}

pub(crate) fn host_boundary_probe(samples: Counter, ns: Counter) -> Option<HostBoundaryProbe> {
    sampled_probe(HOST_BOUNDARY_SAMPLE.with(|slot| slot.get()), samples, ns)
}

/// Explicit BB1 sparse selection: no clock or timeline event for unselected work.
pub(crate) fn sampled_probe(
    enabled: bool,
    samples: Counter,
    ns: Counter,
) -> Option<HostBoundaryProbe> {
    enabled.then(|| HostBoundaryProbe {
        started: Instant::now(),
        samples,
        ns,
        _thread_local: PhantomData,
    })
}

impl Drop for HostBoundaryProbe {
    fn drop(&mut self) {
        let elapsed = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        increment(self.samples);
        increment_by(self.ns, elapsed);
    }
}

/// Begin a new transaction-local profile.  Resetting while an interval is
/// active is a diagnostic fault and leaves the new snapshot marked unusable.
pub fn reset() {
    #[cfg(feature = "host-mmu")]
    let kernel_active = kernel_access::reset() || WRITE_BINDING.with(|slot| slot.get().is_some());
    #[cfg(not(feature = "host-mmu"))]
    let kernel_active = false;
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        let had_active_scope = state.depth != 0
            || state.cost_depth != 0
            || state.detail_depth != 0
            || state.batch_depth != 0;
        state.clear(had_active_scope || kernel_active);
    });
}

/// Copy the completed profile after the measured transaction latency stopped.
#[must_use]
pub fn snapshot() -> Snapshot {
    #[cfg(feature = "host-mmu")]
    let kernel_active = kernel_access::active() || WRITE_BINDING.with(|slot| slot.get().is_some());
    #[cfg(not(feature = "host-mmu"))]
    let kernel_active = false;
    STATE.with(|state| {
        let state = state.borrow();
        let mut events = Vec::with_capacity(state.event_count);
        for event in state.events[..state.event_count].iter().flatten() {
            events.push(event.clone());
        }
        Snapshot {
            events,
            counters: state.counters,
            operation_costs: state.operation_costs,
            overflowed: state.overflowed
                || kernel_active
                || state.depth != 0
                || state.cost_depth != 0
                || state.detail_depth != 0
                || state.batch_depth != 0,
        }
    })
}

fn current_cost_stage(state: &State) -> CostStage {
    let phases = state.stack[..state.depth]
        .iter()
        .flatten()
        .map(|scope| scope.phase);
    let mut stage = if state.depth == 0 {
        CostStage::Unknown
    } else {
        CostStage::Other
    };
    for phase in phases {
        stage = match phase {
            Phase::Factory => CostStage::Factory,
            Phase::SoftwareLoop | Phase::HostLoop => CostStage::Loop,
            Phase::Cleanup => CostStage::Cleanup,
            _ => stage,
        };
    }
    stage
}

fn add_operation_cost(
    state: &mut State,
    operation: CostOperation,
    stage: CostStage,
    delta: OperationCost,
) {
    let slot = &mut state.operation_costs[operation as usize][stage as usize];
    let next = (
        slot.calls.checked_add(delta.calls),
        slot.success_calls.checked_add(delta.success_calls),
        slot.failure_calls.checked_add(delta.failure_calls),
        slot.requested_pages.checked_add(delta.requested_pages),
        slot.applied_pages.checked_add(delta.applied_pages),
        slot.elapsed_ns.checked_add(delta.elapsed_ns),
    );
    if let (
        Some(calls),
        Some(success_calls),
        Some(failure_calls),
        Some(requested_pages),
        Some(applied_pages),
        Some(elapsed_ns),
    ) = next
    {
        *slot = OperationCost {
            calls,
            success_calls,
            failure_calls,
            requested_pages,
            applied_pages,
            elapsed_ns,
        };
    } else {
        state.overflowed = true;
    }
}

/// One logical mapping batch. Requested pages are API inputs; applied pages
/// are recorded only when the batch returns success. On an early error the
/// guard records a failed attempt without inventing a partial page count.
pub struct BatchCostSpan {
    started: Instant,
    operation: CostOperation,
    stage: CostStage,
    requested_pages: u64,
    applied_pages: Option<u64>,
    _thread_local: PhantomData<Rc<()>>,
}

pub fn batch_cost(operation: CostOperation, requested_pages: u32) -> BatchCostSpan {
    let stage = STATE.with(|state| {
        let mut state = state.borrow_mut();
        state.batch_depth += 1;
        current_cost_stage(&state)
    });
    BatchCostSpan {
        started: Instant::now(),
        operation,
        stage,
        requested_pages: u64::from(requested_pages),
        applied_pages: None,
        _thread_local: PhantomData,
    }
}

impl BatchCostSpan {
    pub fn succeeded(&mut self, applied_pages: u32) {
        if u64::from(applied_pages) > self.requested_pages {
            STATE.with(|state| state.borrow_mut().overflowed = true);
        } else {
            self.applied_pages = Some(u64::from(applied_pages));
        }
    }
}

impl Drop for BatchCostSpan {
    fn drop(&mut self) {
        let elapsed_ns = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        STATE.with(|state| {
            let mut state = state.borrow_mut();
            if state.batch_depth == 0 {
                state.overflowed = true;
            } else {
                state.batch_depth -= 1;
            }
            add_operation_cost(
                &mut state,
                self.operation,
                self.stage,
                OperationCost {
                    calls: 1,
                    success_calls: u64::from(self.applied_pages.is_some()),
                    failure_calls: u64::from(self.applied_pages.is_none()),
                    requested_pages: self.requested_pages,
                    applied_pages: self.applied_pages.unwrap_or(0),
                    elapsed_ns,
                },
            );
        });
    }
}

/// Aggregate canonical candidate diagnostics. All durations are inclusive and
/// overlap the enclosing transaction Phase; sparse samples are never scaled to
/// a whole-directory cost. No new timeline events or per-page clocks are added.
/// This helper and every caller are absent from non-Host diagnostic builds and
/// from both uninstrumented release backends.
#[cfg(feature = "host-mmu")]
#[derive(Clone, Copy)]
pub(crate) enum CanonicalPreparePart {
    Total,
    Assembly,
    RunPlan,
    RunValidate,
    BackingWrite,
}

#[cfg(feature = "host-mmu")]
#[derive(Clone, Copy)]
pub(crate) enum CanonicalLeaseSource {
    Material,
    Update,
    Retained,
}

#[cfg(feature = "host-mmu")]
#[derive(Clone, Copy)]
struct CanonicalPrepareCounters {
    base: usize,
}

#[cfg(feature = "host-mmu")]
impl CanonicalPrepareCounters {
    fn current() -> Self {
        let stage = STATE.with(|state| current_cost_stage(&state.borrow()));
        let first = match stage {
            CostStage::Factory => Counter::HostCanonicalPrepareFactoryTotalCalls,
            CostStage::Loop => Counter::HostCanonicalPrepareLoopTotalCalls,
            _ => Counter::HostCanonicalPrepareOtherTotalCalls,
        };
        Self { base: first as usize }
    }

    // The three contiguous Counter groups have the same 5 * 4 + 3 * 7 layout:
    // part {calls, failures, pages, ns}, then source {pages, acquisition sample
    // count/failures/ns, insertion sample count/failures/ns}. Names are serialized
    // by Counter::ALL; no additional product state or output plumbing is needed.
    fn part(self, part: CanonicalPreparePart, pages: usize) -> CanonicalPrepareSpan {
        let index = self.base + part as usize * 4;
        CanonicalPrepareSpan::new(
            Counter::ALL[index],
            Counter::ALL[index + 1],
            Some(Counter::ALL[index + 2]),
            Counter::ALL[index + 3],
            pages,
        )
    }

    fn source_base(self, source: CanonicalLeaseSource) -> usize {
        self.base + 20 + source as usize * 7
    }
}

#[cfg(feature = "host-mmu")]
pub(crate) struct CanonicalPrepareProfile {
    counters: CanonicalPrepareCounters,
    source_ordinals: [usize; 3],
    whole: CanonicalPrepareSpan,
}

#[cfg(feature = "host-mmu")]
impl CanonicalPrepareProfile {
    pub(crate) fn begin(resident_pages: usize) -> Self {
        let counters = CanonicalPrepareCounters::current();
        Self {
            counters,
            source_ordinals: [0; 3],
            whole: counters.part(CanonicalPreparePart::Total, resident_pages),
        }
    }

    pub(crate) fn span(
        &self,
        part: CanonicalPreparePart,
        pages: usize,
    ) -> CanonicalPrepareSpan {
        self.counters.part(part, pages)
    }

    pub(crate) fn current_span(
        part: CanonicalPreparePart,
        pages: usize,
    ) -> CanonicalPrepareSpan {
        CanonicalPrepareCounters::current().part(part, pages)
    }

    /// Sample the first and every 64th following attempt in each source
    /// population, independently within this candidate. Full source page counts
    /// include attempts that fail; material/retained are reference moves/clones,
    /// never copies of the physical 4 KiB page.
    pub(crate) fn lease_source(
        &mut self,
        source: CanonicalLeaseSource,
    ) -> Option<CanonicalLeaseSample> {
        let ordinal = &mut self.source_ordinals[source as usize];
        let selected = *ordinal % 64 == 0;
        *ordinal += 1;
        let base = self.counters.source_base(source);
        increment(Counter::ALL[base]);
        selected.then(|| CanonicalLeaseSample {
            base,
            acquisition: CanonicalPrepareSpan::new(
                Counter::ALL[base + 1],
                Counter::ALL[base + 2],
                None,
                Counter::ALL[base + 3],
                0,
            ),
        })
    }

    pub(crate) fn finish(&mut self, success: bool) {
        self.whole.finish(success);
    }
}

#[cfg(feature = "host-mmu")]
pub(crate) struct CanonicalLeaseSample {
    base: usize,
    acquisition: CanonicalPrepareSpan,
}

#[cfg(feature = "host-mmu")]
impl CanonicalLeaseSample {
    pub(crate) fn acquired(&mut self) {
        self.acquisition.finish(true);
    }

    /// This includes BTreeMap insertion and any node allocation it triggers.
    /// It does not claim to isolate allocator time or count malloc calls.
    pub(crate) fn insertion(&self) -> CanonicalPrepareSpan {
        CanonicalPrepareSpan::new(
            Counter::ALL[self.base + 4],
            Counter::ALL[self.base + 5],
            None,
            Counter::ALL[self.base + 6],
            0,
        )
    }
}

#[cfg(feature = "host-mmu")]
pub(crate) struct CanonicalPrepareSpan {
    started: Option<Instant>,
    calls: Counter,
    failures: Counter,
    pages_counter: Option<Counter>,
    ns: Counter,
    pages: usize,
    _thread_local: PhantomData<Rc<()>>,
}

#[cfg(feature = "host-mmu")]
impl CanonicalPrepareSpan {
    fn new(
        calls: Counter,
        failures: Counter,
        pages_counter: Option<Counter>,
        ns: Counter,
        pages: usize,
    ) -> Self {
        Self {
            started: Some(Instant::now()),
            calls,
            failures,
            pages_counter,
            ns,
            pages,
            _thread_local: PhantomData,
        }
    }

    pub(crate) fn set_pages(&mut self, pages: usize) {
        self.pages = pages;
    }

    pub(crate) fn finish(&mut self, success: bool) {
        if let Some(started) = self.started.take() {
            let ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            increment(self.calls);
            increment_by(self.failures, u64::from(!success));
            if let Some(counter) = self.pages_counter {
                increment_by(counter, self.pages as u64);
            }
            increment_by(self.ns, ns);
        }
    }
}

#[cfg(feature = "host-mmu")]
impl Drop for CanonicalPrepareSpan {
    fn drop(&mut self) {
        // Early returns, including validation/lease/write failures, retain the
        // attempted work instead of silently omitting it from the denominator.
        self.finish(false);
    }
}


/// Publication-only write-directory attribution. All clocks and state compile
/// out of formal builds. Sparse page timers are inclusive samples, not estimated
/// transaction totals. Whole-leaf timers overlap DirectoryTotal and the phase.
/// No operation here emits a timeline event or carries an authorization proof.
#[cfg(feature = "host-mmu")]
#[derive(Clone, Copy)]
pub(crate) enum WritePreparePart {
    Binding,
    Owner,
    Backing,
    Member,
    Bitmap,
    BinarySearch,
    View,
    Permit,
    ArcClone,
    Push,
    DirectoryAllocate,
    ReuseCheck,
    LeafInitialize,
    LeafFill,
    LeafInstall,
    TemporaryDrop,
    DirectoryTotal,
}

#[cfg(feature = "host-mmu")]
#[derive(Clone, Copy)]
struct WriteBindingContext {
    selected: bool,
    user: bool,
    classified: bool,
}

#[cfg(feature = "host-mmu")]
thread_local! {
    static WRITE_BINDING: Cell<Option<WriteBindingContext>> = const { Cell::new(None) };
}

#[cfg(feature = "host-mmu")]
#[derive(Default)]
pub(crate) struct WritePublicationProfile {
    // Observation only, scoped to one candidate publication. The first
    // directory identity lets repeated aliases within a directory remain
    // distinct from a backend page also seen in another directory.
    first_directories: std::collections::BTreeMap<u32, Option<u32>>,
}

#[cfg(feature = "host-mmu")]
impl WritePublicationProfile {
    pub(crate) fn binding(&mut self, view: Option<u32>, backend: u32) -> WriteBindingProfile {
        use std::collections::btree_map::Entry;
        match self.first_directories.entry(backend) {
            Entry::Vacant(entry) => {
                entry.insert(view);
                increment(Counter::HostWritePrepareUniqueBackendPages);
            }
            Entry::Occupied(entry) => {
                increment(Counter::HostWritePrepareRepeatedBackendPages);
                if *entry.get() != view {
                    increment(Counter::HostWritePrepareCrossDirectoryBindings);
                }
            }
        }
        WriteBindingProfile::begin(view.is_some())
    }
}

#[cfg(feature = "host-mmu")]
pub(crate) struct WriteBindingProfile {
    previous: Option<WriteBindingContext>,
    succeeded: bool,
    whole: Option<WritePrepareSpan>,
    _thread_local: PhantomData<Rc<()>>,
}

#[cfg(feature = "host-mmu")]
impl WriteBindingProfile {
    fn begin(user: bool) -> Self {
        let population = if user {
            Counter::HostWritePrepareUserBindings
        } else {
            Counter::HostWritePrepareKernelBindings
        };
        let selected = counter_value(population) % 64 == 0;
        increment(population);
        increment(Counter::HostWritePrepareBindings);
        let previous = WRITE_BINDING.with(|slot| {
            slot.replace(Some(WriteBindingContext {
                selected,
                user,
                classified: false,
            }))
        });
        Self {
            previous,
            succeeded: false,
            whole: write_prepare_part(WritePreparePart::Binding),
            _thread_local: PhantomData,
        }
    }

    pub(crate) fn succeeded(&mut self, tracked: bool) {
        if !self.succeeded {
            self.succeeded = true;
            increment(if tracked {
                Counter::HostWritePrepareTrackedResults
            } else {
                Counter::HostWritePrepareUntrackedResults
            });
            // Stop binding time before Vec push; keep the selection alive so
            // that Push uses exactly the same sparse page population.
            drop(self.whole.take());
        }
    }
}

#[cfg(feature = "host-mmu")]
impl Drop for WriteBindingProfile {
    fn drop(&mut self) {
        drop(self.whole.take());
        if !self.succeeded {
            increment(Counter::HostWritePrepareFailures);
        }
        WRITE_BINDING.with(|slot| slot.set(self.previous));
    }
}

/// Classify once, including the nested USER permit-to-target fallback. This
/// labels the authority inspected, not a successful authorization outcome.
#[cfg(feature = "host-mmu")]
pub(crate) fn write_prepare_class(private: bool, object: bool) {
    WRITE_BINDING.with(|slot| {
        let Some(mut context) = slot.get() else {
            return;
        };
        if context.classified {
            return;
        }
        context.classified = true;
        slot.set(Some(context));
        increment(match (context.user, private, object) {
            (false, true, _) => Counter::HostWritePrepareKernelPrivateBindings,
            (false, false, true) => Counter::HostWritePrepareKernelObjectBindings,
            (false, false, false) => Counter::HostWritePrepareKernelUntrackedBindings,
            (true, true, _) => Counter::HostWritePrepareUserPrivateBindings,
            (true, false, true) => Counter::HostWritePrepareUserObjectBindings,
            (true, false, false) => Counter::HostWritePrepareUserUntrackedBindings,
        });
    });
}

/// Called only by private Host preparation instrumentation, never by the
/// shared owner lookup or Software permit path.
#[cfg(feature = "host-mmu")]
pub(crate) fn write_prepare_increment(counter: Counter) {
    write_prepare_increment_by(counter, 1);
}

#[cfg(feature = "host-mmu")]
pub(crate) fn write_prepare_increment_by(counter: Counter, count: u64) {
    if WRITE_BINDING.with(|slot| slot.get().is_some()) {
        increment_by(counter, count);
    }
}

#[cfg(feature = "host-mmu")]
pub(crate) struct WritePrepareSpan {
    started: Option<Instant>,
    base: usize,
    _thread_local: PhantomData<Rc<()>>,
}

#[cfg(feature = "host-mmu")]
pub(crate) fn write_prepare_part(part: WritePreparePart) -> Option<WritePrepareSpan> {
    let whole_leaf = part as usize >= WritePreparePart::DirectoryAllocate as usize;
    let selected = if whole_leaf {
        true
    } else {
        WRITE_BINDING.with(|slot| slot.get().map(|context| context.selected))?
    };
    Some(WritePrepareSpan {
        started: selected.then(Instant::now),
        base: Counter::HostWritePrepareBindingCalls as usize + part as usize * 3,
        _thread_local: PhantomData,
    })
}

#[cfg(feature = "host-mmu")]
impl Drop for WritePrepareSpan {
    fn drop(&mut self) {
        let ns = self
            .started
            .map(|start| u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX));
        increment(Counter::ALL[self.base]);
        if let Some(ns) = ns {
            increment(Counter::ALL[self.base + 1]);
            increment_by(Counter::ALL[self.base + 2], ns);
        }
    }
}

/// Aggregated, exclusive cost scopes: no per-page timeline events or allocation.
/// Calls/pages describe attempted work (including failures), not successful pages.
/// Nested cost scopes subtract their measured work from the enclosing scope;
/// these counters overlap the separate inclusive Phase timeline. Never sum both.
/// The !Send guard must be dropped in lexical order on its originating thread.
pub(crate) struct CostSpan {
    started: Instant,
    prior_total_ns: u64,
    depth: usize,
    counter: Counter,
    operation: Option<CostOperation>,
    stage: CostStage,
    requested_pages: u64,
    applied_pages: Option<u64>,
    _thread_local: PhantomData<Rc<()>>,
}

pub(crate) fn cost(calls: Counter, pages: Counter, ns: Counter, count: usize) -> CostSpan {
    increment(calls);
    increment_by(pages, count as u64);
    let operation = match ns {
        Counter::HostCostReserveSyscallNs => Some(CostOperation::Reserve),
        Counter::HostCostMapSyscallNs => Some(CostOperation::Map),
        Counter::HostCostProtectSyscallNs => Some(CostOperation::Protect),
        Counter::HostCostRestoreSyscallNs => Some(CostOperation::Restore),
        Counter::HostCostUnmapSyscallNs => Some(CostOperation::Unmap),
        Counter::HostCostReleaseSyscallNs => Some(CostOperation::Release),
        _ => None,
    };
    let (prior_total_ns, depth, stage) = STATE.with(|state| {
        let mut state = state.borrow_mut();
        state.cost_depth += 1;
        (
            state.cost_total_ns,
            state.cost_depth,
            current_cost_stage(&state),
        )
    });
    CostSpan {
        started: Instant::now(),
        prior_total_ns,
        depth,
        counter: ns,
        operation,
        stage,
        requested_pages: count as u64,
        applied_pages: None,
        _thread_local: PhantomData,
    }
}

impl CostSpan {
    /// Record wrapper success after its return value has been checked.
    pub(crate) fn succeeded(&mut self) {
        self.applied_pages = Some(self.requested_pages);
    }
}

impl Drop for CostSpan {
    fn drop(&mut self) {
        let elapsed = u64::try_from(self.started.elapsed().as_nanos()).ok();
        STATE.with(|state| {
            let mut state = state.borrow_mut();
            let exclusive = elapsed.and_then(|elapsed| {
                state
                    .cost_total_ns
                    .checked_sub(self.prior_total_ns)
                    .and_then(|children| elapsed.checked_sub(children))
            });
            if state.cost_depth != self.depth || exclusive.is_none() {
                state.overflowed = true;
                return;
            }
            state.cost_depth -= 1;
            let ns = exclusive.unwrap();
            let total = state.cost_total_ns.checked_add(ns);
            let counter = state.counters[self.counter as usize].checked_add(ns);
            if let (Some(total), Some(counter)) = (total, counter) {
                state.cost_total_ns = total;
                state.counters[self.counter as usize] = counter;
                if let Some(operation) = self.operation {
                    add_operation_cost(
                        &mut state,
                        operation,
                        self.stage,
                        OperationCost {
                            calls: 1,
                            requested_pages: self.requested_pages,
                            elapsed_ns: ns,
                            success_calls: u64::from(self.applied_pages.is_some()),
                            failure_calls: u64::from(self.applied_pages.is_none()),
                            applied_pages: self.applied_pages.unwrap_or(0),
                            ..OperationCost::ZERO
                        },
                    );
                }
            } else {
                state.overflowed = true;
            }
        });
    }
}

/// Fine breakdown nested inside a cost scope. Subtract child details and
/// ordinary costs (e.g. syscalls), but do NOT subtract from the enclosing cost:
/// canonical_close_walk retains its pre-breakdown meaning. Details must never
/// be added to that parent a second time. No per-page timestamps are required.
pub(crate) struct CostDetailSpan {
    started: Instant,
    prior_cost_ns: u64,
    prior_detail_ns: u64,
    depth: usize,
    cost_depth: usize,
    counter: Counter,
    _thread_local: PhantomData<Rc<()>>,
}

pub(crate) fn cost_detail(
    calls: Counter,
    pages: Counter,
    ns: Counter,
    count: usize,
) -> CostDetailSpan {
    increment(calls);
    increment_by(pages, count as u64);
    let (prior_cost_ns, prior_detail_ns, depth, cost_depth) = STATE.with(|state| {
        let mut state = state.borrow_mut();
        state.detail_depth += 1;
        (
            state.cost_total_ns,
            state.detail_total_ns,
            state.detail_depth,
            state.cost_depth,
        )
    });
    CostDetailSpan {
        started: Instant::now(),
        prior_cost_ns,
        prior_detail_ns,
        depth,
        cost_depth,
        counter: ns,
        _thread_local: PhantomData,
    }
}

impl Drop for CostDetailSpan {
    fn drop(&mut self) {
        let elapsed = u64::try_from(self.started.elapsed().as_nanos()).ok();
        STATE.with(|state| {
            let mut state = state.borrow_mut();
            let exclusive = elapsed.and_then(|elapsed| {
                let costs = state.cost_total_ns.checked_sub(self.prior_cost_ns)?;
                let details = state.detail_total_ns.checked_sub(self.prior_detail_ns)?;
                elapsed.checked_sub(costs)?.checked_sub(details)
            });
            if state.detail_depth != self.depth
                || state.cost_depth != self.cost_depth
                || exclusive.is_none()
            {
                state.overflowed = true;
                return;
            }
            state.detail_depth -= 1;
            let ns = exclusive.unwrap();
            match (
                state.detail_total_ns.checked_add(ns),
                state.counters[self.counter as usize].checked_add(ns),
            ) {
                (Some(total), Some(counter)) => {
                    state.detail_total_ns = total;
                    state.counters[self.counter as usize] = counter;
                }
                _ => state.overflowed = true,
            }
        });
    }
}

/// BB diagnostic samples are durations, not additive flow events or authority.
pub(crate) const BB_SAMPLE_STRIDE: u64 = 512;

#[inline(always)]
pub(crate) fn bb_sample_next(ordinal: &mut u64) -> bool {
    let selected = *ordinal % BB_SAMPLE_STRIDE == 0;
    *ordinal = ordinal.saturating_add(1);
    selected
}

#[derive(Clone, Copy)]
pub(crate) enum BbStage {
    ScopeClose,
    FetchPrepare,
    ScopeOpen,
    CacheLookup,
    BlockProof,
    ChargeProof,
    ColdFetch,
    #[cfg(not(feature = "test-support"))]
    ColdLookaheadFetch,
    #[cfg(not(feature = "test-support"))]
    ColdDecode,
    #[cfg(not(feature = "test-support"))]
    ColdInsert,
    ExecutionGuard,
    Charge,
    Preflight,
    Retire,
    System,
    LoadBody,
    StoreBody,
    AluBody,
    ControlBody,
    UnsupportedBody,
}

impl BbStage {
    #[inline(always)]
    fn counters(self) -> (Counter, Counter) {
        match self {
            Self::ScopeClose => (
                Counter::HostBbScopeCloseSamples,
                Counter::HostBbScopeCloseSampleNs,
            ),
            Self::FetchPrepare => (
                Counter::HostBbFetchPrepareSamples,
                Counter::HostBbFetchPrepareSampleNs,
            ),
            Self::ScopeOpen => (
                Counter::HostBbScopeOpenSamples,
                Counter::HostBbScopeOpenSampleNs,
            ),
            Self::CacheLookup => (
                Counter::HostBbCacheLookupSamples,
                Counter::HostBbCacheLookupSampleNs,
            ),
            Self::BlockProof => (
                Counter::HostBbBlockProofSamples,
                Counter::HostBbBlockProofSampleNs,
            ),
            Self::ChargeProof => (
                Counter::HostBbChargeProofSamples,
                Counter::HostBbChargeProofSampleNs,
            ),
            Self::ColdFetch => (
                Counter::HostBbColdFetchSamples,
                Counter::HostBbColdFetchSampleNs,
            ),
            #[cfg(not(feature = "test-support"))]
            Self::ColdLookaheadFetch => (
                Counter::HostBbColdLookaheadFetchSamples,
                Counter::HostBbColdLookaheadFetchSampleNs,
            ),
            #[cfg(not(feature = "test-support"))]
            Self::ColdDecode => (
                Counter::HostBbColdDecodeSamples,
                Counter::HostBbColdDecodeSampleNs,
            ),
            #[cfg(not(feature = "test-support"))]
            Self::ColdInsert => (
                Counter::HostBbColdInsertSamples,
                Counter::HostBbColdInsertSampleNs,
            ),
            Self::ExecutionGuard => (
                Counter::HostBbExecutionGuardSamples,
                Counter::HostBbExecutionGuardSampleNs,
            ),
            Self::Charge => (Counter::HostBbChargeSamples, Counter::HostBbChargeSampleNs),
            Self::Preflight => (
                Counter::HostBbPreflightSamples,
                Counter::HostBbPreflightSampleNs,
            ),
            Self::Retire => (Counter::HostBbRetireSamples, Counter::HostBbRetireSampleNs),
            Self::System => (Counter::HostBbSystemSamples, Counter::HostBbSystemSampleNs),
            Self::LoadBody => (
                Counter::HostBbLoadBodySamples,
                Counter::HostBbLoadBodySampleNs,
            ),
            Self::StoreBody => (
                Counter::HostBbStoreBodySamples,
                Counter::HostBbStoreBodySampleNs,
            ),
            Self::AluBody => (
                Counter::HostBbAluBodySamples,
                Counter::HostBbAluBodySampleNs,
            ),
            Self::ControlBody => (
                Counter::HostBbControlBodySamples,
                Counter::HostBbControlBodySampleNs,
            ),
            Self::UnsupportedBody => (
                Counter::HostBbUnsupportedBodySamples,
                Counter::HostBbUnsupportedBodySampleNs,
            ),
        }
    }
}

/// Takes the end timestamp before any counter writes, including early returns.
pub(crate) struct BbSampleSpan {
    started: Option<Instant>,
    stage: BbStage,
    _thread_local: PhantomData<Rc<()>>,
}

impl BbSampleSpan {
    #[inline(always)]
    pub(crate) fn new(selected: bool, stage: BbStage) -> Self {
        Self {
            started: selected.then(Instant::now),
            stage,
            _thread_local: PhantomData,
        }
    }

    #[inline(always)]
    pub(crate) fn finish(&mut self) {
        if let Some(started) = self.started.take() {
            let ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            let (calls, time) = self.stage.counters();
            increment(calls);
            increment_by(time, ns);
            if matches!(
                self.stage,
                BbStage::LoadBody
                    | BbStage::StoreBody
                    | BbStage::AluBody
                    | BbStage::ControlBody
                    | BbStage::UnsupportedBody
            ) {
                increment(Counter::HostBbBodySamples);
                increment_by(Counter::HostBbBodySampleNs, ns);
            }
        }
    }
}

impl Drop for BbSampleSpan {
    #[inline(always)]
    fn drop(&mut self) {
        self.finish();
    }
}

/// No span object, clock or drop bookkeeping on the unselected hot path.
#[inline(always)]
pub(crate) fn bb_sample_with<T>(
    selected: bool,
    stage: BbStage,
    operation: impl FnOnce() -> T,
) -> T {
    if !selected {
        return operation();
    }
    let mut span = BbSampleSpan::new(true, stage);
    let result = operation();
    span.finish();
    result
}

/// Entry and instruction-detail groups do not overlap. Rotate the selected
/// instruction offset; a short block records a miss rather than fabricating data.
pub(crate) struct BbBlockSample {
    pub(crate) entry: bool,
    target: Option<usize>,
    visited: bool,
}

impl BbBlockSample {
    #[inline(always)]
    pub(crate) fn new(ordinal: &mut u64) -> Self {
        let index = *ordinal;
        *ordinal = ordinal.saturating_add(1);
        let target =
            (index % BB_SAMPLE_STRIDE == 0).then_some((index / BB_SAMPLE_STRIDE % 16) as usize);
        if target.is_some() {
            increment(Counter::HostBbSampleTargets);
        }
        Self {
            entry: index % BB_SAMPLE_STRIDE == BB_SAMPLE_STRIDE / 2,
            target,
            visited: false,
        }
    }

    #[inline(always)]
    pub(crate) fn is_target(&self, offset: usize) -> bool {
        self.target == Some(offset) && !self.visited
    }

    #[inline(always)]
    pub(crate) fn take_target(&mut self, offset: usize) -> bool {
        let selected = self.is_target(offset);
        self.visited |= selected;
        selected
    }
}

impl Drop for BbBlockSample {
    #[inline(always)]
    fn drop(&mut self) {
        if self.target.is_some() && !self.visited {
            increment(Counter::HostBbSampleMisses);
        }
    }
}

/// Add one to a counter. Saturation is diagnosed as overflow rather than wrap.
pub fn increment(counter: Counter) {
    increment_by(counter, 1);
}

/// Add a bounded amount to a counter.  This remains diagnostic-only and is
/// intentionally unavailable to the signal handler.
pub fn increment_by(counter: Counter, amount: u64) {
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        let slot = &mut state.counters[counter as usize];
        match slot.checked_add(amount) {
            Some(next) => *slot = next,
            None => state.overflowed = true,
        }
    });
}

/// Start a low-frequency interval.  `Span` is intentionally `!Send`: a TLS
/// event must be closed on the thread that opened it.
#[must_use]
pub fn begin(phase: Phase) -> Span {
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        let id = state.next_id;
        match state.next_id.checked_add(1) {
            Some(next) => state.next_id = next,
            None => state.overflowed = true,
        }
        let recorded = state.depth < MAX_DEPTH && state.event_count < MAX_EVENTS;
        if state.depth == MAX_DEPTH {
            state.overflowed = true;
        } else {
            let depth = state.depth;
            state.stack[depth] = Some(ActiveScope { id, phase });
            state.depth += 1;
        }
        if state.event_count == MAX_EVENTS {
            state.overflowed = true;
        }
        Span {
            id,
            phase,
            start_ns: state.elapsed_ns(),
            recorded,
            active: true,
            _thread_bound: PhantomData,
        }
    })
}

/// Whether `phase` is an ancestor of the current diagnostic scope.  This is
/// for low-frequency instrumentation that is meaningful only during Factory
/// construction; it never changes product control flow.
#[must_use]
pub fn is_active(phase: Phase) -> bool {
    STATE.with(|state| {
        let state = state.borrow();
        state.stack[..state.depth]
            .iter()
            .flatten()
            .any(|scope| scope.phase == phase)
    })
}

/// Return one diagnostic counter without taking a snapshot.  This is reserved
/// for sparse classification probes; hot paths must not read profile state.
#[must_use]
pub fn counter_value(counter: Counter) -> u64 {
    STATE.with(|state| state.borrow().counters[counter as usize])
}

/// RAII boundary interval.  An uncompleted span records `success = false`.
pub struct Span {
    id: u64,
    phase: Phase,
    start_ns: u64,
    recorded: bool,
    active: bool,
    _thread_bound: PhantomData<Rc<()>>,
}

impl Span {
    /// Close the interval using the original operation outcome.
    pub fn finish(&mut self, success: bool) {
        if !self.active {
            return;
        }
        self.active = false;
        STATE.with(|state| {
            let mut state = state.borrow_mut();
            let parent_id = if state.depth == 0 {
                state.overflowed = true;
                None
            } else {
                state.depth -= 1;
                let depth = state.depth;
                let current = state.stack[depth].take();
                match current {
                    Some(ActiveScope { id, .. }) if id == self.id => state.stack[..state.depth]
                        .iter()
                        .rev()
                        .flatten()
                        .next()
                        .map(|scope| scope.id),
                    _ => {
                        state.overflowed = true;
                        None
                    }
                }
            };
            if !self.recorded || state.event_count == MAX_EVENTS {
                state.overflowed = true;
                return;
            }
            let elapsed_ns = state.elapsed_ns().saturating_sub(self.start_ns);
            let event_count = state.event_count;
            state.events[event_count] = Some(Event {
                id: self.id,
                parent_id,
                phase: self.phase,
                start_ns: self.start_ns,
                elapsed_ns,
                success,
            });
            state.event_count += 1;
        });
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        self.finish(false);
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "host-mmu")]
    #[test]
    fn canonical_prepare_aggregates_keep_sources_sparse_and_failures_visible() {
        // Counter layout is shared by the compact selector and JSON names.
        for (first, stage) in [
            (Counter::HostCanonicalPrepareFactoryTotalCalls, "factory"),
            (Counter::HostCanonicalPrepareLoopTotalCalls, "loop"),
            (Counter::HostCanonicalPrepareOtherTotalCalls, "other"),
        ] {
            let fields = [
                "total_calls",
                "total_failures",
                "total_pages",
                "total_ns",
                "assembly_calls",
                "assembly_failures",
                "assembly_pages",
                "assembly_ns",
                "run_plan_calls",
                "run_plan_failures",
                "run_plan_pages",
                "run_plan_ns",
                "run_validate_calls",
                "run_validate_failures",
                "run_validate_pages",
                "run_validate_ns",
                "backing_write_calls",
                "backing_write_failures",
                "backing_write_pages",
                "backing_write_ns",
                "material_pages",
                "material_acquire_samples",
                "material_acquire_failures",
                "material_acquire_ns",
                "material_insert_samples",
                "material_insert_failures",
                "material_insert_ns",
                "update_pages",
                "update_acquire_samples",
                "update_acquire_failures",
                "update_acquire_ns",
                "update_insert_samples",
                "update_insert_failures",
                "update_insert_ns",
                "retained_pages",
                "retained_acquire_samples",
                "retained_acquire_failures",
                "retained_acquire_ns",
                "retained_insert_samples",
                "retained_insert_failures",
                "retained_insert_ns",
            ];
            for (offset, field) in fields.iter().enumerate() {
                assert_eq!(
                    Counter::ALL[first as usize + offset].name(),
                    format!("host_canonical_prepare_{stage}_{field}"),
                );
            }
        }
        reset();
        let mut factory = begin(Phase::Factory);
        let mut profile = CanonicalPrepareProfile::begin(195);
        let mut assembly = profile.span(CanonicalPreparePart::Assembly, 195);
        for source in [
            CanonicalLeaseSource::Material,
            CanonicalLeaseSource::Update,
            CanonicalLeaseSource::Retained,
        ] {
            for _ in 0..65 {
                if let Some(mut sample) = profile.lease_source(source) {
                    sample.acquired();
                    let mut insertion = sample.insertion();
                    insertion.finish(true);
                }
            }
        }
        assembly.finish(true);
        profile.finish(true);
        factory.finish(true);
        let mut loop_span = begin(Phase::HostLoop);
        {
            let mut failed = CanonicalPrepareProfile::begin(1);
            // Dropping an acquisition before success must count the attempted
            // source page and sampled failure, without manufacturing insertion.
            drop(failed.lease_source(CanonicalLeaseSource::Retained));
        }
        loop_span.finish(false);
        let result = snapshot();
        assert!(!result.overflowed);
        assert_eq!(result.events.len(), 2, "aggregation must not consume timeline capacity");
        assert_eq!(result.counter(Counter::HostCanonicalPrepareFactoryTotalCalls), 1);
        assert_eq!(result.counter(Counter::HostCanonicalPrepareFactoryTotalFailures), 0);
        assert_eq!(result.counter(Counter::HostCanonicalPrepareFactoryTotalPages), 195);
        for counter in [
            Counter::HostCanonicalPrepareFactoryMaterialPages,
            Counter::HostCanonicalPrepareFactoryUpdatePages,
            Counter::HostCanonicalPrepareFactoryRetainedPages,
        ] {
            assert_eq!(result.counter(counter), 65);
        }
        for counter in [
            Counter::HostCanonicalPrepareFactoryMaterialAcquireSamples,
            Counter::HostCanonicalPrepareFactoryUpdateAcquireSamples,
            Counter::HostCanonicalPrepareFactoryRetainedAcquireSamples,
            Counter::HostCanonicalPrepareFactoryMaterialInsertSamples,
            Counter::HostCanonicalPrepareFactoryUpdateInsertSamples,
            Counter::HostCanonicalPrepareFactoryRetainedInsertSamples,
        ] {
            assert_eq!(result.counter(counter), 2, "sample each source at 1 and 65, not every page");
        }
        assert_eq!(result.counter(Counter::HostCanonicalPrepareLoopTotalFailures), 1);
        assert_eq!(result.counter(Counter::HostCanonicalPrepareLoopRetainedPages), 1);
        assert_eq!(result.counter(Counter::HostCanonicalPrepareLoopRetainedAcquireSamples), 1);
        assert_eq!(result.counter(Counter::HostCanonicalPrepareLoopRetainedAcquireFailures), 1);
        assert_eq!(result.counter(Counter::HostCanonicalPrepareLoopRetainedInsertSamples), 0);
        assert_eq!(result.counter(Counter::HostCanonicalPrepareOtherTotalCalls), 0);

        // The write-directory collector uses no timeline slots, keeps sparse
        // counts exact, and cannot invent timing for an unvisited operation.
        reset();
        let mut publication = WritePublicationProfile::default();
        for user in [false, true] {
            for page in 0..65 {
                let mut binding = publication.binding(user.then_some(7), page);
                write_prepare_class(page % 3 == 0, page % 3 == 1);
                // Re-entering the USER fallback must not classify twice.
                write_prepare_class(false, false);
                drop(write_prepare_part(WritePreparePart::Owner));
                write_prepare_increment_by(Counter::HostWritePrepareOwnerScanRows, 3);
                if !(user && page == 64) {
                    binding.succeeded(page % 3 != 2);
                    binding.succeeded(page % 3 != 2);
                }
            }
        }
        let result = snapshot();
        assert!(!result.overflowed);
        assert!(result.events.is_empty());
        assert_eq!(result.counter(Counter::HostWritePrepareBindings), 130);
        assert_eq!(
            result.counter(Counter::HostWritePrepareUniqueBackendPages),
            65
        );
        assert_eq!(
            result.counter(Counter::HostWritePrepareRepeatedBackendPages),
            65
        );
        assert_eq!(
            result.counter(Counter::HostWritePrepareCrossDirectoryBindings),
            65
        );
        assert_eq!(result.counter(Counter::HostWritePrepareFailures), 1);
        assert_eq!(result.counter(Counter::HostWritePrepareOwnerScanRows), 390);
        assert_eq!(result.counter(Counter::HostWritePrepareOwnerCalls), 130);
        assert_eq!(result.counter(Counter::HostWritePrepareOwnerSamples), 4);
        assert_eq!(result.counter(Counter::HostWritePrepareBindingCalls), 130);
        assert_eq!(result.counter(Counter::HostWritePrepareBindingSamples), 4);
        assert_eq!(
            result.counter(Counter::HostWritePrepareBinarySearchCalls),
            0
        );
        assert_eq!(
            result.counter(Counter::HostWritePrepareBinarySearchSamples),
            0
        );
        assert_eq!(
            result.counter(Counter::HostWritePrepareBinarySearchSampleNs),
            0
        );
        assert_eq!(
            result.counter(Counter::HostWritePrepareTrackedResults)
                + result.counter(Counter::HostWritePrepareUntrackedResults)
                + result.counter(Counter::HostWritePrepareFailures),
            130
        );
        assert_eq!(
            [
                Counter::HostWritePrepareKernelPrivateBindings,
                Counter::HostWritePrepareKernelObjectBindings,
                Counter::HostWritePrepareKernelUntrackedBindings,
                Counter::HostWritePrepareUserPrivateBindings,
                Counter::HostWritePrepareUserObjectBindings,
                Counter::HostWritePrepareUserUntrackedBindings,
            ]
            .iter()
            .map(|c| result.counter(*c))
            .sum::<u64>(),
            130
        );
        // Child calls outside publication binding cannot contaminate Software
        // or unrelated direct permit measurements.
        assert!(write_prepare_part(WritePreparePart::Owner).is_none());
        write_prepare_increment(Counter::HostWritePrepareOwnerScanRows);
        assert_eq!(
            snapshot().counter(Counter::HostWritePrepareOwnerScanRows),
            390
        );
        for (index, counter) in Counter::ALL.iter().enumerate() {
            assert_eq!(*counter as usize, index);
        }
        for (offset, name) in [
            "binding",
            "owner",
            "backing",
            "member",
            "bitmap",
            "binary_search",
            "view",
            "permit",
            "arc_clone",
            "push",
            "directory_allocate",
            "reuse_check",
            "leaf_initialize",
            "leaf_fill",
            "leaf_install",
            "temporary_drop",
            "directory_total",
        ]
        .iter()
        .enumerate()
        {
            for (field, suffix) in ["calls", "samples", "sample_ns"].iter().enumerate() {
                assert_eq!(
                    Counter::ALL
                        [Counter::HostWritePrepareBindingCalls as usize + offset * 3 + field]
                        .name(),
                    format!("host_write_prepare_{name}_{suffix}")
                );
            }
        }
        // Snapshot/reset during an active diagnostic guard is visibly invalid.
        let binding = publication.binding(None, 99);
        assert!(snapshot().overflowed);
        reset();
        assert!(snapshot().overflowed);
        drop(binding);
        reset();
        assert!(!snapshot().overflowed);
    }

    #[test]
    fn operation_costs_keep_batch_outcomes_and_restore_nested_source() {
        use super::{CostOperation as Op, CostStage as Stage, Phase};
        super::reset();
        let mut run = super::begin(Phase::RunNext);
        let mut factory = super::begin(Phase::Factory);
        {
            let mut batch = super::batch_cost(Op::BindGlobal, 3);
            batch.succeeded(3);
        }
        {
            let _batch = super::batch_cost(Op::SetViewPerm, 2);
        }
        factory.finish(true);
        let mut loop_span = super::begin(Phase::SoftwareLoop);
        {
            let mut batch = super::batch_cost(Op::ClearViewPerm, 2);
            batch.succeeded(0);
        }
        loop_span.finish(true);
        run.finish(true);
        let snapshot = super::snapshot();
        assert!(!snapshot.overflowed);
        let bound = snapshot.operation_costs[Op::BindGlobal as usize][Stage::Factory as usize];
        assert_eq!(
            (bound.calls, bound.success_calls, bound.applied_pages),
            (1, 1, 3)
        );
        let failed = snapshot.operation_costs[Op::SetViewPerm as usize][Stage::Factory as usize];
        assert_eq!(
            (failed.calls, failed.failure_calls, failed.requested_pages),
            (1, 1, 2)
        );
        let empty = snapshot.operation_costs[Op::ClearViewPerm as usize][Stage::Loop as usize];
        assert_eq!(
            (empty.calls, empty.success_calls, empty.applied_pages),
            (1, 1, 0)
        );
        assert_eq!(
            snapshot.operation_costs[Op::ClearViewPerm as usize][Stage::Factory as usize].calls,
            0
        );
    }
    use super::*;

    #[test]
    fn host_boundary_sampling_is_lexical_and_restored_after_unwind() {
        reset();
        let sample = Counter::HostLoopScopeContextSamples;
        let ns = Counter::HostLoopScopeContextSampleNs;
        assert!(host_boundary_probe(sample, ns).is_none());
        {
            let _selected = host_boundary_sampling(true);
            drop(host_boundary_probe(sample, ns));
            {
                let _disabled = host_boundary_sampling(false);
                assert!(host_boundary_probe(sample, ns).is_none());
            }
            let failed = std::panic::catch_unwind(|| {
                let _disabled = host_boundary_sampling(false);
                panic!("diagnostic selection must unwind safely");
            });
            assert!(failed.is_err());
            drop(host_boundary_probe(sample, ns));
        }
        assert!(host_boundary_probe(sample, ns).is_none());
        let result = snapshot();
        assert!(!result.overflowed);
        assert_eq!(result.counter(sample), 2);
        assert!(result.events.is_empty());
    }

    #[test]
    fn bb_sampling_rotates_and_records_short_block_misses() {
        reset();
        let mut ordinal = 0;
        for index in 0..1024 {
            let mut sample = BbBlockSample::new(&mut ordinal);
            assert!(!sample.entry || index % 512 == 256);
            if index == 0 {
                assert!(sample.take_target(0));
                assert!(!sample.take_target(0));
            }
            if index == 512 {
                assert!(sample.is_target(1));
            }
        }
        let state = snapshot();
        assert_eq!(state.counter(Counter::HostBbSampleTargets), 2);
        assert_eq!(state.counter(Counter::HostBbSampleMisses), 1);
    }

    #[test]
    fn bb_spans_record_once_and_body_categories_share_the_same_duration() {
        reset();
        drop(BbSampleSpan::new(false, BbStage::Charge));
        let mut span = BbSampleSpan::new(true, BbStage::LoadBody);
        span.finish();
        span.finish();
        drop(span);
        let state = snapshot();
        assert_eq!(state.counter(Counter::HostBbChargeSamples), 0);
        assert_eq!(state.counter(Counter::HostBbBodySamples), 1);
        assert_eq!(state.counter(Counter::HostBbLoadBodySamples), 1);
        assert_eq!(
            state.counter(Counter::HostBbBodySampleNs),
            state.counter(Counter::HostBbLoadBodySampleNs)
        );
    }

    #[test]
    fn detail_scopes_preserve_parent_cost_and_exclude_nested_costs() {
        reset();
        let parent = cost(
            Counter::HostCostCanonicalCloseWalkCalls,
            Counter::HostCostCanonicalCloseWalkPages,
            Counter::HostCostCanonicalCloseWalkNs,
            3,
        );
        let scan = cost_detail(
            Counter::HostCanonicalLeaseScanCalls,
            Counter::HostCanonicalLeaseScanPages,
            Counter::HostCanonicalLeaseScanNs,
            3,
        );
        let release = cost_detail(
            Counter::HostCanonicalLeaseReleaseCalls,
            Counter::HostCanonicalLeaseReleasePages,
            Counter::HostCanonicalLeaseReleaseNs,
            2,
        );
        let syscall = cost(
            Counter::HostCostReleaseSyscallCalls,
            Counter::HostCostReleaseSyscallPages,
            Counter::HostCostReleaseSyscallNs,
            2,
        );
        std::hint::black_box(42);
        drop(syscall);
        drop(release);
        drop(scan);
        drop(parent);
        let result = snapshot();
        assert!(!result.overflowed);
        assert!(result.events.is_empty());
        let details = result.counter(Counter::HostCanonicalLeaseScanNs)
            + result.counter(Counter::HostCanonicalLeaseReleaseNs);
        assert!(result.counter(Counter::HostCostCanonicalCloseWalkNs) >= details);
        STATE.with(|state| {
            let state = state.borrow();
            assert_eq!(state.detail_total_ns, details);
            assert_eq!(
                state.cost_total_ns,
                result.counter(Counter::HostCostCanonicalCloseWalkNs)
                    + result.counter(Counter::HostCostReleaseSyscallNs)
            );
        });
        assert_eq!(result.counter(Counter::HostCanonicalLeaseScanPages), 3);
        assert_eq!(result.counter(Counter::HostCanonicalLeaseReleasePages), 2);
    }

    #[test]
    fn unfinished_or_out_of_order_details_invalidate_evidence() {
        reset();
        let outer = cost_detail(
            Counter::HostCanonicalLeaseScanCalls,
            Counter::HostCanonicalLeaseScanPages,
            Counter::HostCanonicalLeaseScanNs,
            1,
        );
        let inner = cost_detail(
            Counter::HostCanonicalLeaseReleaseCalls,
            Counter::HostCanonicalLeaseReleasePages,
            Counter::HostCanonicalLeaseReleaseNs,
            1,
        );
        assert!(snapshot().overflowed);
        drop(outer);
        drop(inner);
        assert!(snapshot().overflowed);
        reset();
        reset();
    }

    #[test]
    fn cost_scopes_subtract_children_without_filling_event_buffer() {
        reset();
        let outer = cost(
            Counter::HostCostPrepareWalkCalls,
            Counter::HostCostPrepareWalkPages,
            Counter::HostCostPrepareWalkNs,
            12,
        );
        for _ in 0..(MAX_EVENTS + 1) {
            let _inner = cost(
                Counter::HostCostMapSyscallCalls,
                Counter::HostCostMapSyscallPages,
                Counter::HostCostMapSyscallNs,
                2,
            );
            std::hint::black_box(7);
        }
        let inclusive = outer.started.elapsed().as_nanos() as u64;
        drop(outer);
        let result = snapshot();
        assert!(!result.overflowed);
        assert!(result.events.is_empty());
        assert_eq!(result.counter(Counter::HostCostPrepareWalkCalls), 1);
        assert_eq!(result.counter(Counter::HostCostPrepareWalkPages), 12);
        assert_eq!(
            result.counter(Counter::HostCostMapSyscallCalls),
            (MAX_EVENTS + 1) as u64
        );
        assert_eq!(
            result.counter(Counter::HostCostMapSyscallPages),
            2 * (MAX_EVENTS + 1) as u64
        );
        let children = result.counter(Counter::HostCostMapSyscallNs);
        assert!(children > 0);
        assert!(result.counter(Counter::HostCostPrepareWalkNs) + children >= inclusive);
        STATE.with(|state| {
            assert_eq!(
                state.borrow().cost_total_ns,
                result.counter(Counter::HostCostPrepareWalkNs) + children
            )
        });
    }

    #[test]
    fn cost_scope_out_of_order_drop_invalidates_evidence() {
        reset();
        let outer = cost(
            Counter::HostCostPrepareWalkCalls,
            Counter::HostCostPrepareWalkPages,
            Counter::HostCostPrepareWalkNs,
            1,
        );
        let inner = cost(
            Counter::HostCostMapSyscallCalls,
            Counter::HostCostMapSyscallPages,
            Counter::HostCostMapSyscallNs,
            1,
        );
        drop(outer);
        drop(inner);
        assert!(snapshot().overflowed);
        reset();
        reset();
    }

    #[test]
    fn records_nested_parentage_and_explicit_success() {
        reset();
        let mut outer = begin(Phase::RunNext);
        let mut inner = begin(Phase::CommonPackage);
        inner.finish(true);
        outer.finish(true);

        let snapshot = snapshot();
        assert!(!snapshot.overflowed);
        assert_eq!(snapshot.events.len(), 2);
        assert_eq!(snapshot.events[0].phase, Phase::CommonPackage);
        assert_eq!(snapshot.events[0].parent_id, Some(snapshot.events[1].id));
        assert!(snapshot.events.iter().all(|event| event.success));
    }

    #[test]
    fn reports_an_active_ancestor_without_recording_an_extra_event() {
        reset();
        let mut factory = begin(Phase::Factory);
        assert!(is_active(Phase::Factory));
        assert!(!is_active(Phase::Execute));
        let mut execute = begin(Phase::Execute);
        assert!(is_active(Phase::Factory));
        assert!(is_active(Phase::Execute));
        execute.finish(true);
        factory.finish(true);
    }

    #[test]
    fn drop_records_failure_without_changing_the_call_site() {
        reset();
        {
            let _span = begin(Phase::Cleanup);
        }
        let snapshot = snapshot();
        assert!(!snapshot.overflowed);
        assert_eq!(snapshot.events.len(), 1);
        assert!(!snapshot.events[0].success);
    }

    #[test]
    fn records_non_overlapping_repeated_phases() {
        reset();
        for _ in 0..2 {
            let mut span = begin(Phase::Execute);
            span.finish(true);
        }
        let snapshot = snapshot();
        assert!(!snapshot.overflowed);
        assert_eq!(snapshot.events.len(), 2);
        assert!(
            snapshot
                .events
                .iter()
                .all(|event| event.phase == Phase::Execute)
        );
        assert_eq!(snapshot.events[0].parent_id, None);
        assert_eq!(snapshot.events[1].parent_id, None);
    }

    #[test]
    fn initial_staging_children_are_sequential_and_preserve_population() {
        reset();
        let mut parent = begin(Phase::FactoryBootstrapInitialStaging);
        for phase in [
            Phase::FactoryInitialStagingBegin,
            Phase::FactoryInitialStagingPrepare,
            Phase::FactoryInitialStagingCommit,
        ] {
            let mut child = begin(phase);
            child.finish(true);
        }
        parent.finish(true);
        increment(Counter::InitialStagingFresh);
        increment_by(Counter::InitialStagingPendingWrites, 7);
        let result = snapshot();
        assert!(!result.overflowed);
        assert_eq!(result.events.len(), 4);
        let parent = result.events.last().unwrap();
        for child in &result.events[..3] {
            assert_eq!(child.parent_id, Some(parent.id));
            assert!(child.start_ns >= parent.start_ns);
            assert!(child.start_ns + child.elapsed_ns <= parent.start_ns + parent.elapsed_ns);
        }
        for pair in result.events[..3].windows(2) {
            assert!(pair[0].start_ns + pair[0].elapsed_ns <= pair[1].start_ns);
        }
        assert_eq!(result.counter(Counter::InitialStagingFresh), 1);
        assert_eq!(result.counter(Counter::InitialStagingRetained), 0);
        assert_eq!(result.counter(Counter::InitialStagingPendingWrites), 7);
    }

    #[test]
    fn event_capacity_overflow_marks_the_snapshot_unusable() {
        reset();
        for _ in 0..=MAX_EVENTS {
            let mut span = begin(Phase::HostInstall);
            span.finish(true);
        }
        let snapshot = snapshot();
        assert!(snapshot.overflowed);
        assert_eq!(snapshot.events.len(), MAX_EVENTS);
    }

    #[test]
    fn reset_with_an_active_span_marks_the_new_snapshot_unusable() {
        reset();
        let span = begin(Phase::Factory);
        reset();
        assert!(snapshot().overflowed);
        drop(span);
    }

    #[test]
    fn counter_overflow_marks_the_snapshot_unusable() {
        reset();
        STATE.with(|state| {
            state.borrow_mut().counters[Counter::Fetches as usize] = u64::MAX;
        });
        increment(Counter::Fetches);
        let snapshot = snapshot();
        assert_eq!(snapshot.counter(Counter::Fetches), u64::MAX);
        assert!(snapshot.overflowed);
    }

    #[test]
    fn state_is_isolated_between_threads() {
        reset();
        increment(Counter::Loads);
        let other = std::thread::spawn(|| {
            reset();
            increment(Counter::Stores);
            snapshot()
        })
        .join()
        .expect("profile worker should not panic");
        let here = snapshot();
        assert_eq!(here.counter(Counter::Loads), 1);
        assert_eq!(here.counter(Counter::Stores), 0);
        assert_eq!(other.counter(Counter::Loads), 0);
        assert_eq!(other.counter(Counter::Stores), 1);
    }
}
