// SPDX-License-Identifier: MPL-2.0

//! Stable V1 sealed Profile admission and L1-to-L2 module binding.
//!
//! The public authority is one `SelectedExecutionProfile` blob. The loaded 40-byte
//! module directory remains a placement/cache carrier and is accepted only
//! after every row is matched to its public descriptor and Host-sealed full
//! SHA-256 image identity. Historical XPF1 rows and independent hook/config
//! reservations are not parsed by this build.

#[cfg(not(feature = "coin-module"))]
use kernel_abi::kernel_module::KERNEL_MODULE_KIND_FUNCTION;
use kernel_abi::{
    execution_profile::ACTIVE_PROFILE_BLOB_ADDRESS,
    gate::{KERNEL_BASE, STATUS_EPERM, grant_rights_ok},
    hook::{
        SERVICE_CAP_KNOWN_BITS, SERVICE_CAP_MAX_ENTRIES, SERVICE_CAP_TABLE_MAGIC, SERVICE_CAP_TABLE_VERSION,
        ServiceCapEntryV1, ServiceCapTableV1,
    },
    kernel_module::{
        KERNEL_MODULE_FLAG_PRESENT, LOADED_KERNEL_MODULE_TABLE_L2_MAGIC, LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES,
        LOADED_KERNEL_MODULE_TABLE_L2_VERSION, LoadedKernelModuleEntryL2, LoadedKernelModuleTableL2,
    },
    l2::module_image_seal,
    security_profile::{
        ERROR_CLASS_SEMANTIC_SECURITY, KCALL_HOOK_MAX_BINDINGS_V1, KCallHookBindingV1, SYSTEM_HOOK_MAX_BINDINGS_V1,
        SystemHookBindingV1,
    },
    wire::{
        execution_profile::{
            EXECUTION_PROFILE_HEADER_SIZE_U32, EXECUTION_PROFILE_MAX_BYTES_U32,
            EXECUTION_PROFILE_V5_MAGIC as SELECTED_PROFILE_MAGIC,
            EXECUTION_PROFILE_V5_VERSION as SELECTED_PROFILE_VERSION, ErrorCodeRuntimeEntryV1,
            ExecutionProfileV5 as SelectedExecutionProfile, FunctionKCallAbiV1, KCallSecurityRuntimeEntryV1,
            KCallTableEntryV2, ModuleConfigRuntimeEntryV1, ObjectTypeRuntimeEntryV1, PolicyRuntimeEntryV1,
            ProfileTableRefV1, SystemHookRuntimeEntryV1,
        },
        kernel_module::{
            KERNEL_MODULE_KIND_POLICY as KERNEL_MODULE_POLICY, KERNEL_MODULE_KIND_SECURITY as KERNEL_MODULE_SECURITY,
            KernelModuleDescriptorV1,
        },
    },
};

use crate::gate_error::{self, exit};

#[cfg(feature = "coin-module")]
#[path = "bound_function_entries.rs"]
mod bound_function_entries;
#[cfg(feature = "coin-module")]
#[path = "bound_function_services.rs"]
mod bound_function_services;
#[cfg(feature = "coin-module")]
pub(crate) use bound_function_services::BoundFunctionImports;
#[cfg(feature = "coin-module")]
pub(crate) fn bound_function_imports(module: u32) -> Option<BoundFunctionImports> {
    bound_function_services::capture(module)
}

const _: () = assert!(ACTIVE_PROFILE_BLOB_ADDRESS == gkostd::mm::guest::ACTIVE_PROFILE_ADDRESS);
const _: () = assert!(module_image_seal::ADDRESS == gkostd::mm::guest::MODULE_IMAGE_SEAL_ADDRESS);
const _: () = assert!(LoadedKernelModuleTableL2::reservation_address() == gkostd::mm::guest::MODULE_DIRECTORY_ADDRESS);

fn complete_profile_digest(profile: SelectedExecutionProfile) -> [u8; 32] {
    profile.profile_seal_digest
}

fn expected_image_header(profile: SelectedExecutionProfile) -> [u8; module_image_seal::HEADER_LEN] {
    module_image_seal::header(profile)
}

#[derive(Clone, Copy)]
struct ProfileBindingState {
    // Zero revokes publication; 5/6 identify the admitted wire generation.
    published_version: u8,
    digest: [u32; 8],
}

static BINDING: gkostd::cell::SingleHartCell<ProfileBindingState> =
    gkostd::cell::SingleHartCell::new(ProfileBindingState {
        published_version: 0,
        digest: [0; 8],
    });

/// Stable V1 Profile decision for one KCALL id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmittedKCallV1 {
    Builtin,
    CoreService,
    Function {
        handler_entry_offset: u32,
        abi: FunctionKCallAbiV1,
    },
}

/// Facts from the same admitted KCALL row, borrowed only by its synchronous
/// dispatch. Private fields prevent a caller from claiming an empty hook chain.
/// This is not a reusable authority token: do not retain it across dispatches,
/// transaction rebinding, or callbacks that could replace execution state.
pub(crate) struct AdmittedKCallRequest {
    call_id: u32,
    security_first: u32,
    security_count: u32,
}

const _: () = assert!(core::mem::size_of::<AdmittedKCallRequest>() <= 12);

impl AdmittedKCallRequest {
    #[cfg(test)]
    pub(crate) fn for_test(call_id: u32, security_count: u32) -> Self {
        Self {
            call_id,
            security_first: 0,
            security_count,
        }
    }

    fn from_row(row: KCallTableEntryV2) -> Self {
        Self {
            call_id: row.kcall_id,
            security_first: row.security_first,
            security_count: row.security_count,
        }
    }

    pub(crate) fn has_empty_hooks_for(&self, call_id: u32) -> bool {
        self.call_id == call_id && self.security_count == 0
    }

    pub(crate) fn hook_range_for(&self, call_id: u32) -> Option<core::ops::Range<u32>> {
        if self.call_id != call_id {
            return None;
        }
        let end = self.security_first.checked_add(self.security_count)?;
        (end <= KCALL_HOOK_MAX_BINDINGS_V1 as u32).then_some(self.security_first..end)
    }

    /// The admitted row supplies ownership; do not reverse-scan the KCALL
    /// table for every binding. This reference is synchronous and local.
    pub(crate) fn hook_binding(&self, index: u32) -> Option<KCallHookBindingV1> {
        if !self.hook_range_for(self.call_id)?.contains(&index) {
            return None;
        }
        let (blob, profile) = bound_profile()?;
        let row = read_kcall_security(blob, profile.kcall_security_table, index)?;
        let module_id = security_reference_module_id(blob, profile, row.module_descriptor_ref)?;
        let (config_ref, config_length) = resolve_config(blob, profile, row.module_config_ref)?;
        Some(KCallHookBindingV1 {
            kcall_id: self.call_id,
            binding_id: index.checked_add(1)?,
            module_id,
            config_ref,
            config_length,
            reserved: 0,
        })
    }
}

pub fn bind_for_transaction() {
    // Even rebinding the identical Profile starts a new binding lifetime. Revoke
    // before validation, including failed admission; never reuse prior tokens.
    revoke_profile_identity();
    #[cfg(feature = "coin-module")]
    bound_function_services::begin();
    crate::context_ref::begin_transaction();
    let profile = validate_profile_for_binding();
    crate::policy::module::validate_security_helpers_for_installation();
    publish_profile_identity(profile);
    crate::entry_abi::import_stable_profile_security_config(
        ACTIVE_PROFILE_BLOB_ADDRESS.wrapping_add(profile.config_bytes.offset),
        profile.config_bytes.length,
    );
}

// Keep validation distinct from publication and config materialization. These
// real call boundaries also allow same-build observation without guest markers.
#[cfg_attr(
    feature = "security-evidence",
    gkostd::link_section(".text.txplane_diagnostic.profile_binding")
)]
#[inline(never)]
fn validate_profile_for_binding() -> SelectedExecutionProfile {
    if !service_cap_table_canonical() {
        violation("txplane: non-canonical Stable V1 service-cap directory\n");
    }
    if !loaded_module_table_canonical() {
        violation("txplane: non-canonical Stable V1 loaded-module directory\n");
    }
    let Some((blob, profile)) = admitted_profile() else {
        violation("txplane: invalid sealed Stable V1 execution profile\n");
    };
    if !object_type_owner_rights_supported(blob, profile) {
        violation("txplane: unsupported object owner access rights\n");
    }
    if !profile_matches_loaded_modules(blob, profile) {
        violation("txplane: Stable V1 descriptor/image binding mismatch\n");
    }
    if profile.has_security_providers() && !crate::security_provider::admit(blob, profile) {
        violation("txplane: invalid security provider export binding\n");
    }
    if !kcall_hook_bindings_supported(blob, profile) {
        violation("txplane: unsupported KCALL hook binding\n");
    }
    #[cfg(feature = "coin-module")]
    if !bound_function_services::admit(blob, profile) {
        violation("txplane: invalid load-bound FUNCTION service imports\n");
    }
    profile
}

#[inline(never)]
fn publish_profile_identity(profile: SelectedExecutionProfile) {
    store_profile_digest(complete_profile_digest(profile));
    BINDING.with_mut(|binding| binding.published_version = profile.version as u8);
}

/// Installed Profile, module directory and image seal are immutable for this
/// transaction. Full identity validation belongs to bind_for_transaction();
/// event dispatch only requires that admission has completed. Rebinding revokes
/// this state before any fallible work. USER cannot write these mappings.
#[inline]
pub fn enforce_typed_security_profile() {
    if read_bound() == 0 {
        violation("txplane: Stable V1 typed dispatch without bound Profile\n");
    }
}

/// Trace semantics come only from the transaction-bound Stable V1 Profile.
pub fn trace_level() -> u32 {
    bound_profile().map(|(_, profile)| profile.trace_level).unwrap_or(0)
}

/// Resolve deletion policy only from the transaction-bound object-type table.
/// KCALL arguments carry an Object/Grant id and cannot override this value.
pub fn object_delete_policy(object_type_id: u32) -> Option<u32> {
    object_type_rule(object_type_id).map(|row| row.delete_policy)
}

/// Return object layout constraints use the same frozen type table as admission.
pub fn object_layout_ref(object_type_id: u32) -> Option<u32> {
    object_type_rule(object_type_id).map(|row| row.object_layout_ref)
}

/// Resolve natural-owner access only from the transaction-bound object-type
/// table. Unknown types and rights unsupported by this Suite fail closed.
pub fn object_owner_access_rights(object_type_id: u32) -> Option<u32> {
    let row = object_type_rule(object_type_id)?;
    grant_rights_ok(row.owner_access_rights).then_some(row.owner_access_rights)
}

/// Reuse the sorted, admitted table; decode only the selected rule. The bound
/// publication identity is still checked before trusting a type index.
pub(crate) fn object_type_rule(object_type_id: u32) -> Option<ObjectTypeRuntimeEntryV1> {
    let (blob, profile) = bound_profile()?;
    let mut lo = 0;
    let mut hi = profile.object_type_table.count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let at = table_row_offset(profile.object_type_table, mid)?;
        let id = read_blob_u32(blob, at)?;
        if id == object_type_id {
            return read_object_type(blob, profile.object_type_table, mid);
        }
        if id < object_type_id {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    None
}

pub fn system_hook_binding(index: u32) -> Option<SystemHookBindingV1> {
    if has_security_providers() {
        return provider_system_hook_binding(index);
    }
    let (blob, header, table) = bound_system_hook_profile()?;
    read_bound_system_hook_binding(blob, header, table, index)
}

// Keep full V6 Profile/provider decoding out of the V5 table reader's frame.
#[inline(never)]
fn provider_system_hook_binding(index: u32) -> Option<SystemHookBindingV1> {
    let (blob, profile) = bound_profile()?;
    if index >= profile.system_hook_table.count {
        return None;
    }
    let row = read_system_hook(blob, profile.system_hook_table, index)?;
    let provider = profile.security_provider(blob, row.module_descriptor_ref)?;
    let (config_ref, config_length) = resolve_config(blob, profile, row.module_config_ref)?;
    Some(SystemHookBindingV1 {
        event_kind: row.event_kind,
        binding_id: index.checked_add(1)?,
        module_id: provider.module_id,
        config_ref,
        config_length,
        reserved: 0,
    })
}

fn read_bound_system_hook_binding(
    blob: &[u8],
    header: &[u8],
    table: ProfileTableRefV1,
    index: u32,
) -> Option<SystemHookBindingV1> {
    if index >= table.count || index >= SYSTEM_HOOK_MAX_BINDINGS_V1 as u32 {
        return None;
    }
    let row = read_system_hook(blob, table, index)?;
    let descriptor_table = ProfileTableRefV1::from_le_bytes(
        header.get(core::mem::offset_of!(SelectedExecutionProfile, module_descriptor_table)..)?,
    )?;
    if row.module_descriptor_ref == 0 || row.module_descriptor_ref > descriptor_table.count {
        return None;
    }
    let offset = table_row_offset(descriptor_table, row.module_descriptor_ref - 1)?;
    let descriptor = KernelModuleDescriptorV1::from_le_bytes(
        blob.get(offset..offset + KernelModuleDescriptorV1::BYTE_LEN as usize)?,
    )?;
    let (config_ref, config_length) = if row.module_config_ref == 0 {
        (0, 0)
    } else {
        let config_table = ProfileTableRefV1::from_le_bytes(
            header.get(core::mem::offset_of!(SelectedExecutionProfile, module_config_table)..)?,
        )?;
        if row.module_config_ref > config_table.count {
            return None;
        }
        let offset = table_row_offset(config_table, row.module_config_ref - 1)?;
        (read_blob_u32(blob, offset)?, read_blob_u32(blob, offset + 4)?)
    };
    Some(SystemHookBindingV1 {
        event_kind: row.event_kind,
        binding_id: index.checked_add(1)?,
        module_id: descriptor.module_id,
        config_ref,
        config_length,
        reserved: 0,
    })
}

// Keep both event-query callers auditable through the complete bound/header/
// seal guard even when release LTO would otherwise inline this entry point.
#[inline(never)]
pub fn has_system_hook(event: u32) -> bool {
    let Some((blob, _, table)) = bound_system_hook_profile() else {
        return false;
    };
    system_hook_table_has_event(blob, table, event)
}

fn system_hook_table_has_event(blob: &[u8], table: ProfileTableRefV1, event: u32) -> bool {
    let mut index = 0;
    while index < table.count {
        let Some(row) = read_system_hook(blob, table, index) else {
            return false;
        };
        if row.event_kind == event {
            return true;
        }
        if row.event_kind > event {
            return false;
        }
        index = index.saturating_add(1);
    }
    false
}

pub fn kcall_hook_binding(index: u32) -> Option<KCallHookBindingV1> {
    if index >= KCALL_HOOK_MAX_BINDINGS_V1 as u32 {
        return None;
    }
    let (blob, profile) = bound_profile()?;
    let mut kcall_index = 0;
    while kcall_index < profile.kcall_table.count {
        let kcall = read_kcall(blob, profile.kcall_table, kcall_index)?;
        let end = kcall.security_first.checked_add(kcall.security_count)?;
        if index >= kcall.security_first && index < end {
            let row = read_kcall_security(blob, profile.kcall_security_table, index)?;
            let module_id = security_reference_module_id(blob, profile, row.module_descriptor_ref)?;
            let (config_ref, config_length) = resolve_config(blob, profile, row.module_config_ref)?;
            return Some(KCallHookBindingV1 {
                kcall_id: kcall.kcall_id,
                binding_id: index.checked_add(1)?,
                module_id,
                config_ref,
                config_length,
                reserved: 0,
            });
        }
        kcall_index = kcall_index.saturating_add(1);
    }
    None
}

pub fn security_error_is_active(error_code: u32) -> bool {
    let Some((blob, profile)) = bound_profile() else {
        return false;
    };
    let mut index = 0;
    while index < profile.error_code_table.count {
        let Some(row) = read_error(blob, profile.error_code_table, index) else {
            return false;
        };
        if row.error_code == error_code {
            return row.error_class == ERROR_CLASS_SEMANTIC_SECURITY;
        }
        if row.error_code > error_code {
            return false;
        }
        index = index.saturating_add(1);
    }
    false
}

/// Resolve one KCALL exclusively from the transaction-owned sealed Profile.
///
/// Built-ins intentionally return no address: their code pointer remains a GK
/// build invariant. FUNCTION rows carry a Profile-relative ABI reference and
/// a kernel-base-relative linked entry.
pub fn admitted_kcall(kcall_id: u32) -> Option<AdmittedKCallV1> {
    admitted_kcall_for_dispatch(kcall_id).map(|(decision, _request)| decision)
}

/// Keep the already-read hook count with the current dispatch decision. The
/// Profile was admitted and its bytes are pinned R/NX for this transaction;
/// no caller-supplied boolean or identity-only cache may produce this binding.
pub(crate) fn admitted_kcall_for_dispatch(kcall_id: u32) -> Option<(AdmittedKCallV1, AdmittedKCallRequest)> {
    if read_bound() == 0 {
        return None;
    }
    let (blob, kcall_table, function_abi_table) = bound_kcall_profile()?;
    #[cfg(not(feature = "kernel-release-v2"))]
    let row = find_kcall_row_linear(blob, kcall_table, kcall_id)?;
    #[cfg(feature = "kernel-release-v2")]
    let row = find_kcall_row_binary(blob, kcall_table, kcall_id)?;
    if row.provider_kind == kernel_abi::wire::execution_profile::KCALL_PROVIDER_CORE {
        return (kernel_abi::selected_suite::coin::basic::Service::from_kcall(kcall_id).is_some()
            || kernel_abi::selected_suite::context::services::is_service(kcall_id))
        .then(|| (AdmittedKCallV1::CoreService, AdmittedKCallRequest::from_row(row)));
    }
    if row.handler_entry_offset == 0 && row.function_abi_ref == 0 {
        return Some((AdmittedKCallV1::Builtin, AdmittedKCallRequest::from_row(row)));
    }
    let abi = read_function_abi(blob, function_abi_table, row.function_abi_ref)?;
    Some((
        AdmittedKCallV1::Function {
            handler_entry_offset: row.handler_entry_offset,
            abi,
        },
        AdmittedKCallRequest::from_row(row),
    ))
}

/// Release 1 keeps the original forward scan. The Profile validator freezes a
/// strictly increasing table, so the first row above the requested id is a
/// conclusive miss.
#[cfg(not(feature = "kernel-release-v2"))]
#[inline(never)]
fn find_kcall_row_linear(blob: &[u8], table: ProfileTableRefV1, kcall_id: u32) -> Option<KCallTableEntryV2> {
    let mut index = 0;
    while index < table.count {
        let row = read_kcall(blob, table, index)?;
        if row.kcall_id == kcall_id {
            return Some(row);
        }
        if row.kcall_id > kcall_id {
            return None;
        }
        index = index.saturating_add(1);
    }
    None
}

/// Release 2 uses the already-validated ordering as an implementation-level
/// upgrade: lookup is logarithmic while the Stable V1 wire and all decisions
/// remain compatible with release 1. This path is retained out-of-line so the
/// release build can audit that the V2 implementation, not only its note, was
/// linked and executed by post-activation KCALL workloads.
#[cfg(feature = "kernel-release-v2")]
#[inline(never)]
fn find_kcall_row_binary(blob: &[u8], table: ProfileTableRefV1, kcall_id: u32) -> Option<KCallTableEntryV2> {
    let mut first = 0;
    let mut end = table.count;
    while first < end {
        let middle = first + (end - first) / 2;
        let row = read_kcall(blob, table, middle)?;
        match row.kcall_id.cmp(&kcall_id) {
            core::cmp::Ordering::Less => first = middle.saturating_add(1),
            core::cmp::Ordering::Equal => return Some(row),
            core::cmp::Ordering::Greater => end = middle,
        }
    }
    None
}

/// Resolve an exact declared FUNCTION export from the immutable image index.
#[cfg(feature = "coin-module")]
pub fn function_handler_entry(handler_offset: u32) -> Option<(u32, LoadedKernelModuleEntryL2)> {
    if read_bound() == 0 {
        return None;
    }
    bound_function_entries::lookup(handler_offset)
}

/// Legacy A/B lookup keeps the original directory and descriptor checks.
#[cfg(not(feature = "coin-module"))]
pub fn function_handler_entry(handler_offset: u32) -> Option<(u32, LoadedKernelModuleEntryL2)> {
    if read_bound() == 0 || handler_offset == 0 || handler_offset & 3 != 0 {
        return None;
    }
    let handler_va = KERNEL_BASE.checked_add(handler_offset)?;
    let base = LoadedKernelModuleTableL2::reservation_address();
    let count = read_u32(base.wrapping_add(8)).min(LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES as u32);
    let mut index = 0;
    while index < count {
        let entry = loaded_module_row(base, index);
        if entry.kind == KERNEL_MODULE_KIND_FUNCTION {
            let (lo, hi) = LoadedKernelModuleTableL2::empty_active().image_range(entry)?;
            if handler_va >= lo && handler_va < hi {
                enforce_typed_security_profile();
                return Some((handler_va, entry));
            }
        }
        index = index.saturating_add(1);
    }
    None
}

/// Whether `error_code` belongs to the active error slice selected by this
/// shared FUNCTION ABI record.
pub fn function_error_is_allowed(abi: FunctionKCallAbiV1, error_code: u32) -> bool {
    let Some((blob, profile)) = bound_profile() else {
        return false;
    };
    let Some(end) = abi.error_list_end() else {
        return false;
    };
    if end > profile.error_code_table.count {
        return false;
    }
    let mut index = abi.error_list_first;
    while index < end {
        let Some(row) = read_error(blob, profile.error_code_table, index) else {
            return false;
        };
        if row.error_code == error_code {
            return true;
        }
        if row.error_code > error_code {
            return false;
        }
        index = index.saturating_add(1);
    }
    false
}

pub fn admit_entry_security_module(module_id: u32) -> Option<u32> {
    if has_security_providers() {
        let (index, provider) = security_provider(module_id)?;
        return (provider.contract_selectable == 1).then_some(index);
    }
    if module_id == 0 || read_bound() == 0 {
        return None;
    }
    enforce_typed_security_profile();
    let base = LoadedKernelModuleTableL2::reservation_address();
    let count = read_u32(base.wrapping_add(8)).min(LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES as u32);
    let mut index = 0;
    while index < count {
        let entry = loaded_module_row(base, index);
        if entry.kind == KERNEL_MODULE_SECURITY && entry.module_id == module_id {
            enforce_typed_security_profile();
            return Some(index);
        }
        index = index.saturating_add(1);
    }
    None
}

/// Resolve a semantic PolicyID through the transaction-owned Profile policy
/// table and return its corresponding loaded POLICY carrier. Policy IDs are
/// not module IDs; conflating the two would make a valid binding fail whenever
/// the descriptor uses an independently stable ModuleID.
pub fn policy_module_entry(policy_id: u32) -> Option<LoadedKernelModuleEntryL2> {
    if policy_id == u32::MAX || read_bound() == 0 {
        return None;
    }
    let (blob, profile) = bound_profile()?;
    let mut policy_index = 0;
    while policy_index < profile.policy_table.count {
        let row = read_policy(blob, profile.policy_table, policy_index)?;
        if row.policy_id == policy_id {
            let descriptor = read_descriptor(blob, profile, row.module_descriptor_ref)?;
            if descriptor.module_kind != KERNEL_MODULE_POLICY {
                return None;
            }
            let base = LoadedKernelModuleTableL2::reservation_address();
            let count = read_u32(base.wrapping_add(8)).min(LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES as u32);
            let mut index = 0;
            while index < count {
                let entry = loaded_module_row(base, index);
                if entry.kind == kernel_abi::kernel_module::KERNEL_MODULE_KIND_POLICY
                    && entry.module_id == descriptor.module_id
                {
                    enforce_typed_security_profile();
                    return Some(entry);
                }
                index = index.saturating_add(1);
            }
            return None;
        }
        if row.policy_id > policy_id {
            return None;
        }
        policy_index = policy_index.saturating_add(1);
    }
    None
}

fn admitted_profile() -> Option<(&'static [u8], SelectedExecutionProfile)> {
    let header = gkostd::mm::guest::ReadOnlyMappedRegion::active_profile(EXECUTION_PROFILE_HEADER_SIZE_U32)?.as_slice();
    let profile = module_image_seal::profile_from_verified_publication(header, image_seal_bytes())?;
    let blob = gkostd::mm::guest::ReadOnlyMappedRegion::active_profile(profile.total_size)?.as_slice();
    profile_fits_kernel(blob, profile).then_some((blob, profile))
}

/// Fast view of the Profile that was fully validated and sealed at transaction
/// admission. Metadata pages are Kernel-only for the execution lifetime; hot
/// dispatch therefore rechecks the frozen header/digest identity without
/// recursively allocating the full validator's large scratch frame.
// Retain the identity check as a call boundary: the linked-image admission
// audit must be able to prove every dispatch path reaches it under LTO.
#[inline(never)]
fn bound_profile() -> Option<(&'static [u8], SelectedExecutionProfile)> {
    if read_bound() == 0 {
        return None;
    }
    let header_bytes =
        gkostd::mm::guest::ReadOnlyMappedRegion::active_profile(EXECUTION_PROFILE_HEADER_SIZE_U32)?.as_slice();
    let profile = SelectedExecutionProfile::from_le_bytes(header_bytes)?;
    if !profile_version_supported(profile.magic, profile.version)
        || profile.header_size != EXECUTION_PROFILE_HEADER_SIZE_U32
        || !(EXECUTION_PROFILE_HEADER_SIZE_U32..=EXECUTION_PROFILE_MAX_BYTES_U32).contains(&profile.total_size)
        || profile.total_size & 3 != 0
        || !bound_profile_digest_matches(complete_profile_digest(profile))
    {
        return None;
    }
    let blob = gkostd::mm::guest::ReadOnlyMappedRegion::active_profile(profile.total_size)?.as_slice();
    Some((blob, profile))
}

/// Dispatch needs only two table references, not a decoded copy of all 300
/// header bytes. Read the current immutable publication on every lookup; this
/// projection is neither a cache nor an admission API for untrusted bytes.
fn bound_kcall_profile() -> Option<(&'static [u8], ProfileTableRefV1, ProfileTableRefV1)> {
    if read_bound() == 0 {
        return None;
    }
    let header = gkostd::mm::guest::ReadOnlyMappedRegion::active_profile(EXECUTION_PROFILE_HEADER_SIZE_U32)?.as_slice();
    let (total_size, kcall_table, function_abi_table) = bound_kcall_header(header)?;
    let blob = gkostd::mm::guest::ReadOnlyMappedRegion::active_profile(total_size)?.as_slice();
    Some((blob, kcall_table, function_abi_table))
}

/// Match the same current header and full seal as `bound_profile`. The full
/// decoder only checks the fixed span and decodes fields; admission continues
/// to own structural validation and all table/cross-reference checks.
fn bound_kcall_header(bytes: &[u8]) -> Option<(u32, ProfileTableRefV1, ProfileTableRefV1)> {
    if read_bound() == 0 {
        return None;
    }
    let bytes = bytes.get(..SelectedExecutionProfile::BYTE_LEN)?;
    let total_size = read_blob_u32(bytes, core::mem::offset_of!(SelectedExecutionProfile, total_size))?;
    if !profile_version_supported(
        read_blob_u32(bytes, core::mem::offset_of!(SelectedExecutionProfile, magic))?,
        read_blob_u32(bytes, core::mem::offset_of!(SelectedExecutionProfile, version))?,
    ) || read_blob_u32(bytes, core::mem::offset_of!(SelectedExecutionProfile, header_size))?
        != EXECUTION_PROFILE_HEADER_SIZE_U32
        || !(EXECUTION_PROFILE_HEADER_SIZE_U32..=EXECUTION_PROFILE_MAX_BYTES_U32).contains(&total_size)
        || total_size & 3 != 0
    {
        return None;
    }
    let digest_offset = core::mem::offset_of!(SelectedExecutionProfile, profile_seal_digest);
    let digest = bytes.get(digest_offset..digest_offset + 32)?.try_into().ok()?;
    if !bound_profile_digest_matches(digest) {
        return None;
    }
    let kcall_offset = core::mem::offset_of!(SelectedExecutionProfile, kcall_table);
    let abi_offset = core::mem::offset_of!(SelectedExecutionProfile, function_abi_table);
    Some((
        total_size,
        ProfileTableRefV1::from_le_bytes(&bytes[kcall_offset..])?,
        ProfileTableRefV1::from_le_bytes(&bytes[abi_offset..])?,
    ))
}

/// Read only the system-hook table for existence queries. Binding resolution
/// reads descriptor/config references from this same checked immutable header
/// only when it has a hook row to resolve; no decoded Profile is retained.
// Keep the complete bound/header/seal check visible to the linked-image audit,
// just as bound_profile remains visible for the full-header dispatch paths.
#[inline(never)]
fn bound_system_hook_profile() -> Option<(&'static [u8], &'static [u8], ProfileTableRefV1)> {
    if read_bound() == 0 {
        return None;
    }
    let header = gkostd::mm::guest::ReadOnlyMappedRegion::active_profile(EXECUTION_PROFILE_HEADER_SIZE_U32)?.as_slice();
    let (total_size, table) = bound_system_hook_header(header)?;
    let blob = gkostd::mm::guest::ReadOnlyMappedRegion::active_profile(total_size)?.as_slice();
    Some((blob, header, table))
}

/// Match bound_profile's full-header span, identity and seal checks. This is a
/// projection of an admitted publication, never an admission path for raw input.
fn bound_system_hook_header(bytes: &[u8]) -> Option<(u32, ProfileTableRefV1)> {
    if read_bound() == 0 {
        return None;
    }
    let bytes = bytes.get(..SelectedExecutionProfile::BYTE_LEN)?;
    let total_size = read_blob_u32(bytes, core::mem::offset_of!(SelectedExecutionProfile, total_size))?;
    if !profile_version_supported(
        read_blob_u32(bytes, core::mem::offset_of!(SelectedExecutionProfile, magic))?,
        read_blob_u32(bytes, core::mem::offset_of!(SelectedExecutionProfile, version))?,
    ) || read_blob_u32(bytes, core::mem::offset_of!(SelectedExecutionProfile, header_size))?
        != EXECUTION_PROFILE_HEADER_SIZE_U32
        || !(EXECUTION_PROFILE_HEADER_SIZE_U32..=EXECUTION_PROFILE_MAX_BYTES_U32).contains(&total_size)
        || total_size & 3 != 0
    {
        return None;
    }
    let digest_offset = core::mem::offset_of!(SelectedExecutionProfile, profile_seal_digest);
    let digest = bytes.get(digest_offset..digest_offset + 32)?.try_into().ok()?;
    if !bound_profile_digest_matches(digest) {
        return None;
    }
    let table_offset = core::mem::offset_of!(SelectedExecutionProfile, system_hook_table);
    Some((total_size, ProfileTableRefV1::from_le_bytes(&bytes[table_offset..])?))
}

#[cfg(test)]
#[path = "execution_profile/kcall_profile_tests.rs"]
mod kcall_profile_tests;

#[cfg(test)]
#[path = "execution_profile/system_hook_profile_tests.rs"]
mod system_hook_profile_tests;

fn profile_matches_loaded_modules(blob: &[u8], profile: SelectedExecutionProfile) -> bool {
    let base = LoadedKernelModuleTableL2::reservation_address();
    let count = read_u32(base.wrapping_add(8));
    if count != profile.module_descriptor_table.count || !sealed_table_matches(profile) {
        return false;
    }
    let mut index = 0;
    while index < count {
        let entry = loaded_module_row(base, index);
        if !loaded_row_matches_profile(blob, profile, entry, index) {
            return false;
        }
        index = index.saturating_add(1);
    }
    true
}

/// Shared Profile validation owns the wire contract. This pass adds only the
/// current linked Kernel image bound that cannot be decided by a portable ABI
/// decoder.
fn profile_fits_kernel(blob: &[u8], profile: SelectedExecutionProfile) -> bool {
    let mut reference = 1;
    while reference <= profile.module_descriptor_table.count {
        let Some(descriptor) = read_descriptor(blob, profile, reference) else {
            return false;
        };
        if kernel_abi::l2::kernel_module_validation::validate_kernel_module_descriptor(
            descriptor,
            profile.code_digest_table.count,
            kernel_abi::gate::layout::KERNEL_IMAGE_LAYOUT_V1.kernel_span,
        )
        .is_err()
        {
            return false;
        }
        reference = reference.saturating_add(1);
    }
    true
}

/// The shared decoder validates the object table shape. The linked Kernel
/// additionally rejects access-right values it cannot enforce before USER
/// execution starts, instead of widening them to the historical R/W default.
fn object_type_owner_rights_supported(blob: &[u8], profile: SelectedExecutionProfile) -> bool {
    let mut index = 0;
    while index < profile.object_type_table.count {
        let Some(row) = read_object_type(blob, profile.object_type_table, index) else {
            return false;
        };
        if !grant_rights_ok(row.owner_access_rights) {
            return false;
        }
        index = index.saturating_add(1);
    }
    true
}

fn loaded_row_matches_profile(
    blob: &[u8],
    profile: SelectedExecutionProfile,
    entry: LoadedKernelModuleEntryL2,
    index: u32,
) -> bool {
    if !LoadedKernelModuleTableL2::entry_well_formed(entry) || entry.flags & KERNEL_MODULE_FLAG_PRESENT == 0 {
        return false;
    }
    // The shared decoder admitted a strictly ModuleID-sorted directory.
    // Resolve once per loaded row, rather than two linear descriptor scans.
    let mut lo = 0;
    let mut hi = profile.module_descriptor_table.count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let Some(descriptor) = read_descriptor(blob, profile, mid + 1) else {
            return false;
        };
        if descriptor.module_id < entry.module_id {
            lo = mid + 1;
        } else if descriptor.module_id > entry.module_id {
            hi = mid;
        } else {
            let Some(entry_va) = LoadedKernelModuleTableL2::empty_active().entry_va(entry) else {
                return false;
            };
            let Some(actual_sha) = module_image_seal::code_digest(image_seal_bytes(), index as usize) else {
                return false;
            };
            let Some(expected_sha) = read_code_digest(blob, profile, descriptor.code_digest_ref) else {
                return false;
            };
            return descriptor.module_kind == entry.kind
                && descriptor.abi_version == entry.abi_version
                && entry_va.checked_sub(KERNEL_BASE) == Some(descriptor.entry_offset)
                && descriptor.stack_budget == entry.stack_budget
                && descriptor.trace_requirement == entry.trace_requirement
                && kernel_abi::gate::module_trace_admitted(profile.trace_level, descriptor.trace_requirement)
                && actual_sha == expected_sha;
        }
    }
    false
}

fn resolve_config(blob: &[u8], profile: SelectedExecutionProfile, reference: u32) -> Option<(u32, u32)> {
    if reference == 0 {
        return Some((0, 0));
    }
    if reference > profile.module_config_table.count {
        return None;
    }
    let offset = table_row_offset(profile.module_config_table, reference - 1)?;
    let row = ModuleConfigRuntimeEntryV1 {
        offset: read_blob_u32(blob, offset)?,
        length: read_blob_u32(blob, offset + 4)?,
    };
    // V6 directories preserve each provider's configuration slice, including
    // a valid empty entry at a nonzero offset. Invocation spans use canonical
    // absence (0, 0); the admitted directory position is not an address.
    Some(if profile.has_security_providers() && row.length == 0 {
        (0, 0)
    } else {
        (row.offset, row.length)
    })
}

#[cfg(test)]
mod provider_config_tests {
    use super::*;
    #[test]
    fn empty_provider_configuration_has_no_pointer() {
        let mut profile = SelectedExecutionProfile::empty(16);
        profile.module_config_table = ProfileTableRefV1 {
            offset: 0,
            count: 2,
            entry_size: 8,
        };
        let mut blob = [0u8; 16];
        blob[..4].copy_from_slice(&4u32.to_le_bytes());
        blob[8..12].copy_from_slice(&12u32.to_le_bytes());
        blob[12..].copy_from_slice(&8u32.to_le_bytes());
        // V5 projection keeps its historical interpretation; its admission
        // separately rejects empty configuration rows.
        assert_eq!(resolve_config(&blob, profile, 1), Some((4, 0)));
        profile.magic = kernel_abi::wire::execution_profile::EXECUTION_PROFILE_V6_MAGIC;
        profile.version = kernel_abi::wire::execution_profile::EXECUTION_PROFILE_V6_VERSION;
        assert_eq!(resolve_config(&blob, profile, 0), Some((0, 0)));
        assert_eq!(resolve_config(&blob, profile, 1), Some((0, 0)));
        assert_eq!(resolve_config(&blob, profile, 2), Some((12, 8)));
        assert_eq!(resolve_config(&blob, profile, 3), None);
    }
}

fn read_descriptor(blob: &[u8], profile: SelectedExecutionProfile, reference: u32) -> Option<KernelModuleDescriptorV1> {
    if reference == 0 || reference > profile.module_descriptor_table.count {
        return None;
    }
    let offset = table_row_offset(profile.module_descriptor_table, reference - 1)?;
    KernelModuleDescriptorV1::from_le_bytes(blob.get(offset..offset + KernelModuleDescriptorV1::BYTE_LEN as usize)?)
}

fn read_code_digest(blob: &[u8], profile: SelectedExecutionProfile, reference: u32) -> Option<[u8; 32]> {
    if reference == 0 || reference > profile.code_digest_table.count {
        return None;
    }
    let offset = table_row_offset(profile.code_digest_table, reference - 1)?;
    blob.get(offset..offset + 32)?.try_into().ok()
}

fn read_system_hook(blob: &[u8], table: ProfileTableRefV1, index: u32) -> Option<SystemHookRuntimeEntryV1> {
    let offset = table_row_offset(table, index)?;
    Some(SystemHookRuntimeEntryV1 {
        event_kind: read_blob_u32(blob, offset)?,
        module_descriptor_ref: read_blob_u32(blob, offset + 4)?,
        module_config_ref: read_blob_u32(blob, offset + 8)?,
    })
}

fn read_policy(blob: &[u8], table: ProfileTableRefV1, index: u32) -> Option<PolicyRuntimeEntryV1> {
    let offset = table_row_offset(table, index)?;
    Some(PolicyRuntimeEntryV1 {
        policy_id: read_blob_u32(blob, offset)?,
        module_descriptor_ref: read_blob_u32(blob, offset + 4)?,
        reserved: read_blob_u32(blob, offset + 8)?,
    })
}

fn read_kcall(blob: &[u8], table: ProfileTableRefV1, index: u32) -> Option<KCallTableEntryV2> {
    let offset = table_row_offset(table, index)?;
    Some(KCallTableEntryV2 {
        kcall_id: read_blob_u32(blob, offset)?,
        handler_entry_offset: read_blob_u32(blob, offset + 4)?,
        function_abi_ref: read_blob_u32(blob, offset + 8)?,
        security_first: read_blob_u32(blob, offset + 12)?,
        security_count: read_blob_u32(blob, offset + 16)?,
        provider_kind: read_blob_u32(blob, offset + 20)?,
    })
}

fn read_function_abi(blob: &[u8], table: ProfileTableRefV1, reference: u32) -> Option<FunctionKCallAbiV1> {
    if reference == 0 || reference > table.count {
        return None;
    }
    let offset = table_row_offset(table, reference - 1)?;
    FunctionKCallAbiV1::from_le_bytes(blob.get(offset..offset + FunctionKCallAbiV1::BYTE_LEN)?)
}

fn read_kcall_security(blob: &[u8], table: ProfileTableRefV1, index: u32) -> Option<KCallSecurityRuntimeEntryV1> {
    let offset = table_row_offset(table, index)?;
    Some(KCallSecurityRuntimeEntryV1 {
        module_descriptor_ref: read_blob_u32(blob, offset)?,
        module_config_ref: read_blob_u32(blob, offset + 4)?,
    })
}

fn read_error(blob: &[u8], table: ProfileTableRefV1, index: u32) -> Option<ErrorCodeRuntimeEntryV1> {
    let offset = table_row_offset(table, index)?;
    Some(ErrorCodeRuntimeEntryV1 {
        error_code: read_blob_u32(blob, offset)?,
        error_class: read_blob_u32(blob, offset + 4)?,
        message_ref: read_blob_u32(blob, offset + 8)?,
    })
}

fn read_object_type(blob: &[u8], table: ProfileTableRefV1, index: u32) -> Option<ObjectTypeRuntimeEntryV1> {
    let offset = table_row_offset(table, index)?;
    ObjectTypeRuntimeEntryV1::from_le_bytes(blob.get(offset..offset + ObjectTypeRuntimeEntryV1::BYTE_LEN)?)
}

fn table_row_offset(table: ProfileTableRefV1, index: u32) -> Option<usize> {
    table
        .offset
        .checked_add(index.checked_mul(table.entry_size)?)
        .map(|offset| offset as usize)
}

fn image_seal_bytes() -> &'static [u8] {
    gkostd::mm::guest::ReadOnlyMappedRegion::module_image_seal(module_image_seal::BYTE_LEN as u32)
        .expect("fixed image-seal mapping")
        .as_slice()
}

fn sealed_table_matches(profile: SelectedExecutionProfile) -> bool {
    let table_len = 16 + LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES * LoadedKernelModuleEntryL2::BYTE_LEN as usize;
    let Some(table) =
        gkostd::mm::guest::ReadOnlyMappedRegion::module_directory(table_len as u32).map(|region| region.as_slice())
    else {
        return false;
    };
    module_image_seal::matches_table_header(image_seal_bytes(), &expected_image_header(profile), table)
}

fn loaded_module_table_canonical() -> bool {
    let base = LoadedKernelModuleTableL2::reservation_address();
    let count = read_u32(base.wrapping_add(8));
    if read_u32(base) != LOADED_KERNEL_MODULE_TABLE_L2_MAGIC
        || read_u32(base.wrapping_add(4)) != LOADED_KERNEL_MODULE_TABLE_L2_VERSION
        || count > LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES as u32
        || read_u32(base.wrapping_add(12)) != 0
    {
        return false;
    }
    let mut index = 0;
    while index < count {
        let row = loaded_module_row(base, index);
        if !LoadedKernelModuleTableL2::entry_well_formed(row) {
            return false;
        }
        let mut earlier = 0;
        while earlier < index {
            let prior = loaded_module_row(base, earlier);
            if (prior.kind, prior.module_id) >= (row.kind, row.module_id) {
                return false;
            }
            let (Some((lo, hi)), Some((prior_lo, prior_hi))) = (
                LoadedKernelModuleTableL2::empty_active().image_range(row),
                LoadedKernelModuleTableL2::empty_active().image_range(prior),
            ) else {
                return false;
            };
            if lo < prior_hi && prior_lo < hi {
                return false;
            }
            earlier = earlier.saturating_add(1);
        }
        index = index.saturating_add(1);
    }
    true
}

fn service_cap_table_canonical() -> bool {
    let base = ServiceCapTableV1::reservation_address();
    let count = read_u32(base.wrapping_add(8));
    if read_u32(base) != SERVICE_CAP_TABLE_MAGIC
        || read_u32(base.wrapping_add(4)) != SERVICE_CAP_TABLE_VERSION
        || count > SERVICE_CAP_MAX_ENTRIES as u32
        || read_u32(base.wrapping_add(12)) != 0
    {
        return false;
    }
    let mut index = 0;
    let mut previous_domain = 0;
    while index < count {
        let row = service_cap_row(base, index);
        if row.capability_bits == 0
            || row.capability_bits & !SERVICE_CAP_KNOWN_BITS != 0
            || row.reserved0 != 0
            || row.reserved1 != 0
            || (index != 0 && row.domain_id <= previous_domain)
        {
            return false;
        }
        previous_domain = row.domain_id;
        index = index.saturating_add(1);
    }
    true
}

fn kcall_hook_bindings_supported(blob: &[u8], profile: SelectedExecutionProfile) -> bool {
    let mut index = 0;
    while index < profile.kcall_table.count {
        let Some(row) = read_kcall(blob, profile.kcall_table, index) else {
            return false;
        };
        if row.security_count != 0 {
            let supported = if row.provider_kind == kernel_abi::wire::execution_profile::KCALL_PROVIDER_FUNCTION {
                // New FUNCTION capabilities use the frozen V6 borrowing protocol. V5 retains its projection layout.
                profile.has_security_providers()
                    && read_function_abi(blob, profile.function_abi_table, row.function_abi_ref)
                        .is_some_and(crate::kcall_request_facts::function_binding_supported)
            } else {
                crate::kcall_request_facts::profile_binding_supported(row.kcall_id)
            };
            if !supported {
                return false;
            }
        }
        if profile.has_security_providers() {
            for i in row.security_first..row.security_first + row.security_count {
                let Some(binding) = read_kcall_security(blob, profile.kcall_security_table, i) else {
                    return false;
                };
                let Some(provider) = profile.security_provider(blob, binding.module_descriptor_ref) else {
                    return false;
                };
                if provider.fact_mask & kernel_abi::wire::hook::borrowed::FACT_KCALL_CANDIDATE != 0 {
                    return false;
                }
            }
        }
        index = index.saturating_add(1);
    }
    true
}

fn store_profile_digest(digest: [u8; 32]) {
    BINDING.with_mut(|binding| {
        for (index, word) in binding.digest.iter_mut().enumerate() {
            let offset = index * 4;
            *word = u32::from_le_bytes([
                digest[offset],
                digest[offset + 1],
                digest[offset + 2],
                digest[offset + 3],
            ]);
        }
    });
}

fn bound_profile_digest_matches(digest: [u8; 32]) -> bool {
    let mut index = 0;
    while index < 8 {
        let offset = index * 4;
        let expected = u32::from_le_bytes([
            digest[offset],
            digest[offset + 1],
            digest[offset + 2],
            digest[offset + 3],
        ]);
        let actual = BINDING.with(|binding| binding.digest[index]);
        if actual != expected {
            return false;
        }
        index += 1;
    }
    true
}

fn read_bound() -> u32 {
    u32::from(BINDING.with(|binding| binding.published_version))
}

fn read_blob_u32(blob: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        blob.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u32(address: u32) -> u32 {
    gkostd::mm::guest::read_u32(address)
}

fn loaded_module_row(base: u32, index: u32) -> LoadedKernelModuleEntryL2 {
    let address = base
        .wrapping_add(16)
        .wrapping_add(index.wrapping_mul(LoadedKernelModuleEntryL2::BYTE_LEN as u32));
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

fn service_cap_row(base: u32, index: u32) -> ServiceCapEntryV1 {
    let address = base
        .wrapping_add(16)
        .wrapping_add(index.wrapping_mul(ServiceCapEntryV1::BYTE_LEN));
    ServiceCapEntryV1 {
        domain_id: read_u32(address),
        capability_bits: read_u32(address.wrapping_add(4)),
        reserved0: read_u32(address.wrapping_add(8)),
        reserved1: read_u32(address.wrapping_add(12)),
    }
}

fn violation(message: &'static str) -> ! {
    gate_error::terminate_internal(exit::EXECUTION_PROFILE, message)
}

const _: () = assert!(STATUS_EPERM < 0);

/// Reference resolver for builds without load-bound service tables.
/// A/B preserve their original Profile and descriptor scan here.
/// C gates instead use the transaction-admitted immutable SIB1 slice.
/// This path resolves metadata only, never object authorization.
/// The object gate separately checks invocation, frame, buffers and grants.
#[cfg(not(feature = "coin-module"))]
pub(crate) fn function_service(module_id: u32, import_id: u32, call_abi: u32) -> Option<u32> {
    use kernel_abi::selected_suite::context::object_services::ServiceBindingV1;
    let (blob, profile) = bound_profile()?;
    #[cfg(not(feature = "coin-module"))]
    {
        for index in 0..profile.service_import_table.count {
            let offset = table_row_offset(profile.service_import_table, index)?;
            let row = ServiceBindingV1::from_le_bytes(blob.get(offset..offset + ServiceBindingV1::BYTE_LEN)?)?;
            let module = read_descriptor(blob, profile, row.module_descriptor_ref)?;
            if module.module_id == module_id
                && module.module_kind == KERNEL_MODULE_KIND_FUNCTION
                && row.import.import_id == import_id
                && row.import.valid()
                && row.import.abi == call_abi
            {
                return Some(row.import.service_id);
            }
        }
        None
    }
}

#[cfg(test)]
mod kcall_request_binding_tests {
    use super::*;

    #[test]
    fn dispatch_binding_keeps_empty_chain_bound_to_the_selected_kcall() {
        // Exercise the same ordered table lookup used by each Kernel release.
        // An empty chain on RETURN must not authorize skipping EVENT's hooks.
        let rows = [
            KCallTableEntryV2 {
                kcall_id: 2,
                ..KCallTableEntryV2::default()
            },
            KCallTableEntryV2 {
                kcall_id: 4,
                security_count: 2,
                ..KCallTableEntryV2::default()
            },
            KCallTableEntryV2 {
                kcall_id: 8,
                ..KCallTableEntryV2::default()
            },
        ];
        let mut bytes = [0u8; 3 * KCallTableEntryV2::BYTE_LEN];
        for (index, row) in rows.iter().enumerate() {
            let start = index * KCallTableEntryV2::BYTE_LEN;
            bytes[start..start + KCallTableEntryV2::BYTE_LEN].copy_from_slice(&row.to_le_bytes());
        }
        let table = ProfileTableRefV1::new(0, 3, KCallTableEntryV2::BYTE_LEN as u32);
        #[cfg(not(feature = "kernel-release-v2"))]
        let lookup = find_kcall_row_linear;
        #[cfg(feature = "kernel-release-v2")]
        let lookup = find_kcall_row_binary;

        for call_id in [2, 4, 8] {
            let selected = lookup(&bytes, table, call_id).unwrap();
            let binding = AdmittedKCallRequest::from_row(selected);
            assert_eq!(binding.has_empty_hooks_for(call_id), call_id != 4);
            for different in [0, 1, 2, 4, 8, u32::MAX] {
                if different != call_id {
                    assert!(!binding.has_empty_hooks_for(different));
                }
            }
        }
        for unknown in [0, 1, 3, 5, 9, u32::MAX] {
            assert!(lookup(&bytes, table, unknown).is_none());
        }
    }

    #[test]
    fn admitted_hook_slice_preserves_owner_offset_and_bounds() {
        let make = |first, count| {
            AdmittedKCallRequest::from_row(KCallTableEntryV2 {
                kcall_id: 4,
                security_first: first,
                security_count: count,
                ..KCallTableEntryV2::default()
            })
        };
        assert_eq!(make(3, 2).hook_range_for(4), Some(3..5));
        assert_eq!(make(3, 2).hook_range_for(8), None);
        assert_eq!(make(u32::MAX, 2).hook_range_for(4), None);
        assert_eq!(make(KCALL_HOOK_MAX_BINDINGS_V1 as u32, 1).hook_range_for(4), None);
        assert!(make(3, 2).hook_binding(2).is_none());
        assert!(make(3, 2).hook_binding(5).is_none());
    }

    #[test]
    fn nonempty_hook_chain_never_becomes_an_empty_dispatch_binding() {
        for count in [1, KCALL_HOOK_MAX_BINDINGS_V1 as u32] {
            let binding = AdmittedKCallRequest::from_row(KCallTableEntryV2 {
                kcall_id: 4,
                security_count: count,
                ..KCallTableEntryV2::default()
            });
            assert!(!binding.has_empty_hooks_for(4));
        }
    }
}

fn profile_version_supported(magic: u32, version: u32) -> bool {
    (magic == SELECTED_PROFILE_MAGIC && version == SELECTED_PROFILE_VERSION)
        || (magic == kernel_abi::wire::execution_profile::EXECUTION_PROFILE_V6_MAGIC
            && version == kernel_abi::wire::execution_profile::EXECUTION_PROFILE_V6_VERSION)
}
pub(crate) fn has_security_providers() -> bool {
    BINDING.with(|b| b.published_version == kernel_abi::wire::execution_profile::EXECUTION_PROFILE_V6_VERSION as u8)
}
fn security_reference_module_id(blob: &[u8], profile: SelectedExecutionProfile, reference: u32) -> Option<u32> {
    if profile.has_security_providers() {
        Some(profile.security_provider(blob, reference)?.module_id)
    } else {
        Some(read_descriptor(blob, profile, reference)?.module_id)
    }
}
pub(crate) fn security_provider(module_id: u32) -> Option<(u32, kernel_abi::wire::hook::provider::SecurityProviderV1)> {
    let (blob, profile) = bound_profile()?;
    let mut lo = 0;
    let mut hi = profile.security_provider_table().count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let provider = profile.security_provider(blob, mid + 1)?;
        if provider.module_id < module_id {
            lo = mid + 1
        } else if provider.module_id > module_id {
            hi = mid
        } else {
            return Some((mid, provider));
        }
    }
    None
}

#[inline]
fn revoke_profile_identity() {
    BINDING.with_mut(|binding| binding.published_version = 0);
}

#[cfg(test)]
mod published_version_tests {
    use super::*;
    #[test]
    fn failed_readmission_cannot_reuse_the_prior_provider_generation() {
        let saved = BINDING.with(|binding| *binding);
        let mut profile = SelectedExecutionProfile::empty(300);
        publish_profile_identity(profile);
        assert_ne!(read_bound(), 0);
        assert!(!has_security_providers());
        profile.magic = kernel_abi::wire::execution_profile::EXECUTION_PROFILE_V6_MAGIC;
        profile.version = kernel_abi::wire::execution_profile::EXECUTION_PROFILE_V6_VERSION;
        publish_profile_identity(profile);
        assert!(has_security_providers());
        // This is the same first operation as bind_for_transaction, before
        // fallible admission can return or terminate on a bad directory.
        revoke_profile_identity();
        profile.reserved[1] = LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES as u32 + 1;
        assert!(!crate::security_provider::admit(&[], profile));
        assert_eq!(read_bound(), 0);
        assert!(!has_security_providers());
        publish_profile_identity(SelectedExecutionProfile::empty(300));
        assert_ne!(read_bound(), 0);
        assert!(!has_security_providers());
        BINDING.with_mut(|binding| *binding = saved);
    }
}
