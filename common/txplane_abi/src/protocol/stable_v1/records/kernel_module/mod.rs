//! Suite 4 kernel-module runtime records.
//!
//! V3's 48-byte `KernelModuleEntry` is a historical loaded-table/cache shape.
//! This module owns the normative 28-byte descriptor, complete SHA-256 digest
//! references and the fixed function-module call records selected by the
//! sealed ExecutionProfile.

use core::mem::{offset_of, size_of};

pub use crate::protocol::stable_v1::records::artifact::{
    CodeDigestV1, ModuleAbiRequirementV1, ModuleConfigEntryV1,
};

pub const KERNEL_MODULE_DESCRIPTOR_V1_SIZE: usize = 28;
pub const KERNEL_MODULE_CODE_DIGEST_V1_SIZE: usize = 32;
pub const FUNCTION_KCALL_ABI_V1_SIZE: usize = 24;
/// Fixed Profile V6 borrowed FUNCTION request capability, independent of facts buffers.
pub const FUNCTION_REQUEST_HOOK_MAX_BYTES: u32 = 16_384;
pub const KCALL_RUNTIME_ENTRY_V1_SIZE: usize = 16;
pub const GRANT_POLICY_INPUT_V1_SIZE: usize = 52;
pub const GRANT_POLICY_OUTPUT_V1_SIZE: usize = 12;
/// Calling convention of the unchanged grant-policy input/output records.
pub const GRANT_POLICY_ABI_V1: u32 = 1;
/// Versioned mapping-policy ABI.  It is deliberately distinct from the
/// logical grant-policy ABI: logical rights remain the authority for
/// delegation while this ABI selects only the effective mapping rights.
pub const GRANT_MAPPING_ABI_V1: u32 = 2;
pub const GRANT_MAPPING_INPUT_V1_SIZE: usize = 24;
pub const GRANT_MAPPING_OUTPUT_V1_SIZE: usize = 4;

pub type CodeDigestRefV1 = u32;
pub const CODE_DIGEST_REF_INVALID: CodeDigestRefV1 = 0;
pub const INVALID_MODULE_ID: u32 = u32::MAX;
pub const INVALID_EXPORT_ID: u32 = u32::MAX;
pub const INVALID_GRANT_ID: u32 = u32::MAX;

pub const KERNEL_MODULE_KIND_POLICY: u32 = 1;
pub const KERNEL_MODULE_KIND_SECURITY: u32 = 2;
pub const KERNEL_MODULE_KIND_FUNCTION: u32 = 3;

pub type TraceRequirementV1 = u32;
pub const TRACE_REQUIREMENT_EFFECT: TraceRequirementV1 = 1;
pub const TRACE_REQUIREMENT_LINEAGE: TraceRequirementV1 = 2;

pub const POLICY_SOURCE_EXISTING_GRANT: u32 = 1;
pub const POLICY_SOURCE_ROOT_ARGUMENT: u32 = 2;
pub const POLICY_SOURCE_CARRIES_OWNERSHIP: u32 = 1 << 0;
pub const GRANT_POLICY_RECEIVER_FRAME: u32 = 0;
pub const GRANT_POLICY_RECEIVER_DOMAIN: u32 = 1;
pub const GRANT_POLICY_PARENT_NONE: u32 = 0;
pub const GRANT_POLICY_PARENT_KEEP: u32 = 1;
pub const GRANT_POLICY_PARENT_SUSPEND: u32 = 2;
pub const GRANT_POLICY_PARENT_CONSUME: u32 = 3;
pub const FUNCTION_MODULE_OK: u32 = 0;
pub const FUNCTION_MODULE_ERROR: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KernelModuleDescriptorV1 {
    pub module_id: u32,
    pub module_kind: u32,
    pub code_digest_ref: CodeDigestRefV1,
    pub abi_version: u32,
    pub entry_offset: u32,
    pub stack_budget: u32,
    pub trace_requirement: TraceRequirementV1,
}

impl KernelModuleDescriptorV1 {
    pub const BYTE_LEN: usize = KERNEL_MODULE_DESCRIPTOR_V1_SIZE;

    #[must_use]
    pub const fn is_valid_kind(kind: u32) -> bool {
        matches!(
            kind,
            KERNEL_MODULE_KIND_POLICY | KERNEL_MODULE_KIND_SECURITY | KERNEL_MODULE_KIND_FUNCTION
        )
    }

    #[must_use]
    pub const fn is_valid_trace_requirement(requirement: u32) -> bool {
        matches!(
            requirement,
            TRACE_REQUIREMENT_EFFECT | TRACE_REQUIREMENT_LINEAGE
        )
    }

    #[must_use]
    pub const fn well_formed(self) -> bool {
        self.module_id != INVALID_MODULE_ID
            && Self::is_valid_kind(self.module_kind)
            && self.code_digest_ref != CODE_DIGEST_REF_INVALID
            && self.abi_version != 0
            && (self.module_kind != KERNEL_MODULE_KIND_SECURITY
                || self.abi_version == crate::protocol::stable_v1::SECURITY_MODULE_ABI
                || self.abi_version == crate::protocol::stable_v1::records::hook::borrowed::SECURITY_HOOK_ABI_V4)
            && self.entry_offset % 4 == 0
            && self.stack_budget != 0
            && Self::is_valid_trace_requirement(self.trace_requirement)
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        write_words(
            &[
                self.module_id,
                self.module_kind,
                self.code_digest_ref,
                self.abi_version,
                self.entry_offset,
                self.stack_budget,
                self.trace_requirement,
            ],
            &mut out,
        );
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<7>(bytes)?;
        Some(Self {
            module_id: words[0],
            module_kind: words[1],
            code_digest_ref: words[2],
            abi_version: words[3],
            entry_offset: words[4],
            stack_budget: words[5],
            trace_requirement: words[6],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FunctionKCallAbiV1 {
    pub request_layout_ref: u32,
    pub result_layout_ref: u32,
    pub max_request_bytes: u32,
    pub max_result_bytes: u32,
    pub error_list_first: u32,
    pub error_list_count: u32,
}

impl FunctionKCallAbiV1 {
    pub const BYTE_LEN: usize = FUNCTION_KCALL_ABI_V1_SIZE;

    /// Capacity and canonical form constraints for V6 borrow request projections. Binding restrictions for Core
    /// services are checked separately.
    pub const fn supports_request_hook(self) -> bool {
        self.max_request_bytes <= FUNCTION_REQUEST_HOOK_MAX_BYTES
            && (self.request_layout_ref != 0 || self.max_request_bytes == 0)
            && (self.result_layout_ref != 0 || self.max_result_bytes == 0)
            && self.error_list_end().is_some()
    }


    #[must_use]
    pub const fn error_list_end(self) -> Option<u32> {
        self.error_list_first.checked_add(self.error_list_count)
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        write_words(
            &[
                self.request_layout_ref,
                self.result_layout_ref,
                self.max_request_bytes,
                self.max_result_bytes,
                self.error_list_first,
                self.error_list_count,
            ],
            &mut out,
        );
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<6>(bytes)?;
        Some(Self {
            request_layout_ref: words[0],
            result_layout_ref: words[1],
            max_request_bytes: words[2],
            max_result_bytes: words[3],
            error_list_first: words[4],
            error_list_count: words[5],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KCallRuntimeEntryV1 {
    pub handler_entry_offset: u32,
    pub call_abi_ref: u32,
    pub security_first: u32,
    pub security_count: u32,
}

impl KCallRuntimeEntryV1 {
    pub const BYTE_LEN: usize = KCALL_RUNTIME_ENTRY_V1_SIZE;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        write_words(
            &[
                self.handler_entry_offset,
                self.call_abi_ref,
                self.security_first,
                self.security_count,
            ],
            &mut out,
        );
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<4>(bytes)?;
        Some(Self {
            handler_entry_offset: words[0],
            call_abi_ref: words[1],
            security_first: words[2],
            security_count: words[3],
        })
    }

    #[must_use]
    pub const fn well_formed(self, table_len: u32) -> bool {
        if self.handler_entry_offset % 4 != 0 || self.call_abi_ref == 0 {
            return false;
        }
        match self.security_first.checked_add(self.security_count) {
            Some(end) => end <= table_len,
            None => false,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrantPolicyInputV1 {
    pub source_kind: u32,
    pub source_grant_id: u32,
    pub source_rights: u32,
    pub source_flags: u32,
    pub object_type_id: u32,
    pub object_logical_length: u32,
    pub requested_rights: u32,
    pub caller_domain_id: u32,
    pub callee_domain_id: u32,
    pub callee_entry_id: u32,
    pub candidate_frame_id: u32,
    pub config_ptr: u32,
    pub config_len: u32,
}

impl GrantPolicyInputV1 {
    pub const BYTE_LEN: usize = GRANT_POLICY_INPUT_V1_SIZE;

    #[must_use]
    pub const fn source_is_valid(self) -> bool {
        match self.source_kind {
            POLICY_SOURCE_EXISTING_GRANT => self.source_grant_id != INVALID_GRANT_ID,
            POLICY_SOURCE_ROOT_ARGUMENT => self.source_grant_id == INVALID_GRANT_ID,
            _ => false,
        }
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        write_words(
            &[
                self.source_kind,
                self.source_grant_id,
                self.source_rights,
                self.source_flags,
                self.object_type_id,
                self.object_logical_length,
                self.requested_rights,
                self.caller_domain_id,
                self.callee_domain_id,
                self.callee_entry_id,
                self.candidate_frame_id,
                self.config_ptr,
                self.config_len,
            ],
            &mut out,
        );
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<13>(bytes)?;
        Some(Self {
            source_kind: words[0],
            source_grant_id: words[1],
            source_rights: words[2],
            source_flags: words[3],
            object_type_id: words[4],
            object_logical_length: words[5],
            requested_rights: words[6],
            caller_domain_id: words[7],
            callee_domain_id: words[8],
            callee_entry_id: words[9],
            candidate_frame_id: words[10],
            config_ptr: words[11],
            config_len: words[12],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrantPolicyOutputV1 {
    pub child_rights: u32,
    pub receiver_scope: u32,
    pub parent_action: u32,
}

impl GrantPolicyOutputV1 {
    pub const BYTE_LEN: usize = GRANT_POLICY_OUTPUT_V1_SIZE;

    #[must_use]
    pub const fn well_formed(self, source_kind: u32) -> bool {
        let receiver_ok = matches!(
            self.receiver_scope,
            GRANT_POLICY_RECEIVER_FRAME | GRANT_POLICY_RECEIVER_DOMAIN
        );
        let parent_ok = match source_kind {
            POLICY_SOURCE_ROOT_ARGUMENT => self.parent_action == GRANT_POLICY_PARENT_NONE,
            POLICY_SOURCE_EXISTING_GRANT => matches!(
                self.parent_action,
                GRANT_POLICY_PARENT_KEEP
                    | GRANT_POLICY_PARENT_SUSPEND
                    | GRANT_POLICY_PARENT_CONSUME
            ),
            _ => false,
        };
        self.child_rights != 0 && receiver_ok && parent_ok
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        write_words(
            &[self.child_rights, self.receiver_scope, self.parent_action],
            &mut out,
        );
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<3>(bytes)?;
        Some(Self {
            child_rights: words[0],
            receiver_scope: words[1],
            parent_action: words[2],
        })
    }
}

/// Immutable facts supplied to a mapping POLICY after logical grant approval.
///
/// The two pointer/length pairs name Kernel-validated read-only records.  A
/// mapping POLICY cannot recover GrantTable or ObjectTable addresses from this
/// wire.  `rights` is the already approved logical L; a successful output must
/// be a non-empty subset of it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrantMappingInputV1 {
    pub rights: u32,
    pub object_type_id: u32,
    pub target_identity_ptr: u32,
    pub target_identity_len: u32,
    pub config_ptr: u32,
    pub config_len: u32,
}

impl GrantMappingInputV1 {
    pub const BYTE_LEN: usize = GRANT_MAPPING_INPUT_V1_SIZE;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        write_words(
            &[
                self.rights,
                self.object_type_id,
                self.target_identity_ptr,
                self.target_identity_len,
                self.config_ptr,
                self.config_len,
            ],
            &mut out,
        );
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<6>(bytes)?;
        Some(Self {
            rights: words[0],
            object_type_id: words[1],
            target_identity_ptr: words[2],
            target_identity_len: words[3],
            config_ptr: words[4],
            config_len: words[5],
        })
    }
}

/// Mapping POLICY result.  Zero, write-only, unknown bits and logical-rights
/// escalation are rejected by the Kernel-side validator.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrantMappingOutputV1 {
    pub mapping_rights: u32,
}

impl GrantMappingOutputV1 {
    pub const BYTE_LEN: usize = GRANT_MAPPING_OUTPUT_V1_SIZE;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        self.mapping_rights.to_le_bytes()
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<1>(bytes)?;
        Some(Self {
            mapping_rights: words[0],
        })
    }
}

#[inline]
#[must_use]
pub const fn trace_requirement_is_valid(requirement: TraceRequirementV1) -> bool {
    KernelModuleDescriptorV1::is_valid_trace_requirement(requirement)
}

fn write_words(words: &[u32], out: &mut [u8]) {
    for (index, word) in words.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
}

fn read_words<const N: usize>(bytes: &[u8]) -> Option<[u32; N]> {
    if bytes.len() < N * 4 {
        return None;
    }
    let mut words = [0u32; N];
    for (index, word) in words.iter_mut().enumerate() {
        *word = u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().ok()?);
    }
    Some(words)
}

const _: [(); KERNEL_MODULE_DESCRIPTOR_V1_SIZE] = [(); size_of::<KernelModuleDescriptorV1>()];
const _: [(); KERNEL_MODULE_CODE_DIGEST_V1_SIZE] = [(); size_of::<CodeDigestV1>()];
const _: [(); FUNCTION_KCALL_ABI_V1_SIZE] = [(); size_of::<FunctionKCallAbiV1>()];
const _: [(); KCALL_RUNTIME_ENTRY_V1_SIZE] = [(); size_of::<KCallRuntimeEntryV1>()];
const _: [(); GRANT_POLICY_INPUT_V1_SIZE] = [(); size_of::<GrantPolicyInputV1>()];
const _: [(); GRANT_POLICY_OUTPUT_V1_SIZE] = [(); size_of::<GrantPolicyOutputV1>()];
const _: [(); GRANT_MAPPING_INPUT_V1_SIZE] = [(); size_of::<GrantMappingInputV1>()];
const _: [(); GRANT_MAPPING_OUTPUT_V1_SIZE] = [(); size_of::<GrantMappingOutputV1>()];
const _: () = assert!(offset_of!(KernelModuleDescriptorV1, code_digest_ref) == 8);
const _: () = assert!(offset_of!(KernelModuleDescriptorV1, trace_requirement) == 24);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_security_descriptor_rejects_retired_abi_versions() {
        let mut descriptor = KernelModuleDescriptorV1 {
            module_id: 7,
            module_kind: KERNEL_MODULE_KIND_SECURITY,
            code_digest_ref: 1,
            abi_version: crate::protocol::stable_v1::SECURITY_MODULE_ABI,
            entry_offset: 4,
            stack_budget: 128,
            trace_requirement: TRACE_REQUIREMENT_EFFECT,
        };
        assert!(descriptor.well_formed());
        descriptor.abi_version = 4;
        assert!(descriptor.well_formed());
        for version in [0, 1, 2, 5] {
            descriptor.abi_version = version;
            assert!(!descriptor.well_formed());
        }
    }

    #[test]
    fn descriptor_and_runtime_rows_have_normative_sizes() {
        let descriptor = KernelModuleDescriptorV1 {
            module_id: 7,
            module_kind: KERNEL_MODULE_KIND_FUNCTION,
            code_digest_ref: 1,
            abi_version: 0x0001_0000,
            entry_offset: 4,
            stack_budget: 128,
            trace_requirement: TRACE_REQUIREMENT_EFFECT,
        };
        assert!(descriptor.well_formed());
        assert_eq!(
            KernelModuleDescriptorV1::from_le_bytes(&descriptor.to_le_bytes()),
            Some(descriptor)
        );
        assert_eq!(descriptor.to_le_bytes()[8..12], 1u32.to_le_bytes());
        assert!(
            !KernelModuleDescriptorV1 {
                trace_requirement: 3,
                ..descriptor
            }
            .well_formed()
        );
        assert!(
            !KernelModuleDescriptorV1 {
                code_digest_ref: 0,
                ..descriptor
            }
            .well_formed()
        );
    }

    #[test]
    fn policy_records_follow_the_52_and_12_byte_contract() {
        let input = GrantPolicyInputV1 {
            source_kind: POLICY_SOURCE_ROOT_ARGUMENT,
            source_grant_id: INVALID_GRANT_ID,
            object_type_id: 4,
            requested_rights: 1,
            ..GrantPolicyInputV1::default()
        };
        assert!(input.source_is_valid());
        assert_eq!(
            GrantPolicyInputV1::from_le_bytes(&input.to_le_bytes()),
            Some(input)
        );
        let output = GrantPolicyOutputV1 {
            child_rights: 1,
            receiver_scope: GRANT_POLICY_RECEIVER_DOMAIN,
            parent_action: GRANT_POLICY_PARENT_NONE,
        };
        assert!(output.well_formed(input.source_kind));
        assert_eq!(
            GrantPolicyOutputV1::from_le_bytes(&output.to_le_bytes()),
            Some(output)
        );
    }

    #[test]
    fn mapping_records_have_separate_24_and_4_byte_contract() {
        let input = GrantMappingInputV1 {
            rights: 3,
            object_type_id: 9,
            target_identity_ptr: 0x1000,
            target_identity_len: 12,
            config_ptr: 0x2000,
            config_len: 8,
        };
        assert_eq!(GrantMappingInputV1::BYTE_LEN, 24);
        assert_eq!(
            input.to_le_bytes(),
            [
                3, 0, 0, 0, 9, 0, 0, 0, 0, 0x10, 0, 0, 12, 0, 0, 0, 0, 0x20, 0, 0, 8, 0, 0, 0,
            ]
        );
        assert_eq!(
            GrantMappingInputV1::from_le_bytes(&input.to_le_bytes()),
            Some(input)
        );
        let output = GrantMappingOutputV1 { mapping_rights: 1 };
        assert_eq!(GrantMappingOutputV1::BYTE_LEN, 4);
        assert_eq!(output.to_le_bytes(), [1, 0, 0, 0]);
        assert_eq!(
            GrantMappingOutputV1::from_le_bytes(&output.to_le_bytes()),
            Some(output)
        );
    }

    #[test]
    fn function_runtime_slice_is_checked_without_host_addresses() {
        let entry = KCallRuntimeEntryV1 {
            handler_entry_offset: 4,
            call_abi_ref: 1,
            security_first: 2,
            security_count: 3,
        };
        assert!(entry.well_formed(5));
        assert!(!entry.well_formed(4));
    }
}
