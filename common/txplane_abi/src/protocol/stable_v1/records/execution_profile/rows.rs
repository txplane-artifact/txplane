//! Unchanged candidate Profile V3 table records. The retired Profile V1 header and decoder are excluded.
pub use crate::protocol::stable_v1::records::artifact::CodeDigestV1;
use crate::protocol::stable_v1::records::core::PAGE_SIZE;
pub use crate::protocol::stable_v1::records::hook::SecurityModuleHelperTableV2;
pub use crate::protocol::stable_v1::records::kernel_module::{
    FunctionKCallAbiV1, KernelModuleDescriptorV1,
};
use core::mem::{offset_of, size_of};

/// Stable Profile keeps the 4096-byte protocol capacity.
pub const EXECUTION_PROFILE_MAX_BYTES: usize = EXECUTION_PROFILE_MAX_BYTES_U32 as usize;
pub const EXECUTION_PROFILE_MAX_BYTES_U32: u32 =
    crate::suite::stable_v1::resource_budget::PROFILE_BYTES;
pub const EXECUTION_PROFILE_ALIGNMENT: u32 = 4;
pub const EXECUTION_PROFILE_TABLE_COUNT: usize = 14;
pub const EXECUTION_PROFILE_CONFIG_PREFIX_BYTES: u32 = 4;
pub const EXECUTION_PROFILE_ACTIVE_DIGEST_OFFSET: usize = 32;
pub const EXECUTION_PROFILE_ACTIVE_DIGEST_LEN: usize = 32;
pub const PROFILE_OBJECT_MIN_CAPACITY: u32 = PAGE_SIZE;

/// Object deletion policies for the V1 kernel interface.
pub type ObjectDeletePolicyV1 = u32;
pub const OBJECT_DELETE_OWNER: ObjectDeletePolicyV1 = 1;
pub const OBJECT_DELETE_MODULE_ONLY: ObjectDeletePolicyV1 = 2;
pub const OBJECT_DELETE_FORBIDDEN: ObjectDeletePolicyV1 = 3;

#[must_use]
pub const fn object_delete_policy_is_known(policy: ObjectDeletePolicyV1) -> bool {
    matches!(
        policy,
        OBJECT_DELETE_OWNER | OBJECT_DELETE_MODULE_ONLY | OBJECT_DELETE_FORBIDDEN
    )
}

/// Trace levels for kernel modules and execution profiles.
pub const TRACE_REQUIREMENT_EFFECT: u32 = 1;
pub const TRACE_REQUIREMENT_LINEAGE: u32 = 2;

/// System hook event kinds admitted by the profile system-hook table.  The
/// numeric values are shared with the frozen hook event family, but are kept
/// local here so this low-level decoder does not depend on a legacy hook table.
pub const SYSTEM_HOOK_CALL_ENTER: u32 = 1;
pub const SYSTEM_HOOK_TX_EFFECT_CHECK: u32 = 3;

/// Capacity values selected by the Stable V1 Demo profile.
pub const PROFILE_MAX_MODULE_COUNT: u32 = crate::configuration::TOTAL_MODULES;
pub const PROFILE_MAX_POLICY_MODULE_COUNT: u32 = crate::configuration::POLICY_MODULES;
pub const PROFILE_MAX_SECURITY_MODULE_COUNT: u32 = crate::configuration::SECURITY_MODULES;
pub const PROFILE_MAX_FUNCTION_MODULE_COUNT: u32 = crate::configuration::FUNCTION_MODULES;
pub const PROFILE_MAX_FUNCTION_KCALL_COUNT: u32 = crate::configuration::FUNCTION_KCALLS;
pub const PROFILE_MAX_KCALL_HOOK_COUNT: u32 = crate::configuration::KCALL_HOOKS;
pub const PROFILE_MAX_SYSTEM_HOOK_COUNT: u32 = crate::configuration::SYSTEM_HOOKS;
pub const PROFILE_MAX_ERROR_CODE_COUNT: u32 = crate::configuration::ERROR_CODES;
pub const PROFILE_MAX_MODULE_CONFIG_COUNT: u32 = crate::configuration::MODULE_CONFIGS;
pub const PROFILE_MAX_MODULE_CONFIG_BYTES: u32 =
    crate::suite::stable_v1::resource_budget::MODULE_CONFIG_BYTES;
pub const PROFILE_MAX_EFFECT_CANDIDATE_COUNT: u32 =
    crate::suite::stable_v1::resource_budget::EFFECT_CANDIDATES;
pub const PROFILE_MAX_CALL_ENVELOPE_BYTES: u32 =
    crate::protocol::stable_v1::records::trust_group::MEMBER_ENVELOPE_CAPACITY_V1;
/// Cumulative published frames including root; RETURN does not refund history rows.
pub const PROFILE_MAX_FRAME_COUNT: u32 =
    crate::suite::stable_v1::resource_budget::FRAME_HISTORY_ROWS;
pub const PROFILE_MAX_GRANT_COUNT: u32 =
    crate::suite::stable_v1::resource_budget::GRANT_HISTORY_ROWS;
pub const PROFILE_MAX_OBJECT_TYPE_COUNT: u32 = super::super::resource_budget::OBJECT_TYPES;
pub const PROFILE_ABSOLUTE_MAX_OBJECT_TYPE_COUNT: u32 = PROFILE_MAX_OBJECT_TYPE_COUNT;
/// Marker used by tables without a separate semantic capacity.  Their range
/// multiplication against `total_size` remains the effective bound.
pub const PROFILE_MAX_UNBOUNDED_ROWS: u32 = u32::MAX;

// Short aliases make the constants convenient in host-side capacity checks.
pub const MAX_MODULE_COUNT: u32 = PROFILE_MAX_MODULE_COUNT;
pub const MAX_MODULE_CONFIG_BYTES: u32 = PROFILE_MAX_MODULE_CONFIG_BYTES;
pub const MAX_EFFECT_CANDIDATE_COUNT: u32 = PROFILE_MAX_EFFECT_CANDIDATE_COUNT;
pub const MAX_CALL_ENVELOPE_BYTES: u32 = PROFILE_MAX_CALL_ENVELOPE_BYTES;
pub const MAX_FRAME_COUNT: u32 = PROFILE_MAX_FRAME_COUNT;
pub const MAX_GRANT_COUNT: u32 = PROFILE_MAX_GRANT_COUNT;

pub const COST_KEY_EFFECT_OBSERVE_V1: u32 = 0x8400_0003;

pub const MODULE_KIND_POLICY: u32 = 1;
pub const MODULE_KIND_SECURITY: u32 = 2;
pub const MODULE_KIND_FUNCTION: u32 = 3;
/// `PolicyID=0` is a valid first policy; the common ABI reserves only the
/// all-ones sentinel for an absent policy entry.
pub const POLICY_ID_INVALID: u32 = u32::MAX;

pub const CODE_DIGEST_REF_INVALID: u32 = 0;
pub const MODULE_DESCRIPTOR_REF_INVALID: u32 = 0;

pub const PROFILE_TABLE_REF_V1_SIZE: usize = 12;
pub const PROFILE_SPAN_REF_V1_SIZE: usize = 8;
pub const PROFILE_TABLE_REF_SIZE: usize = PROFILE_TABLE_REF_V1_SIZE;
pub const PROFILE_SPAN_REF_SIZE: usize = PROFILE_SPAN_REF_V1_SIZE;
pub const POLICY_RUNTIME_ENTRY_V1_SIZE: usize = 12;
pub const KCALL_TABLE_ENTRY_V2_SIZE: usize = 24;
pub const KCALL_SECURITY_RUNTIME_ENTRY_V1_SIZE: usize = 8;
pub const SYSTEM_HOOK_RUNTIME_ENTRY_V1_SIZE: usize = 12;
pub const ERROR_CODE_RUNTIME_ENTRY_V1_SIZE: usize = 12;
pub const HELPER_RUNTIME_ENTRY_V1_SIZE: usize = 32;
pub const HOST_WORK_COST_ENTRY_V1_SIZE: usize = 16;
pub const RESOURCE_LIMITS_V1_SIZE: usize = 96;
pub const OBJECT_TYPE_RUNTIME_ENTRY_V1_SIZE: usize = 32;
pub const MODULE_CONFIG_RUNTIME_ENTRY_V1_SIZE: usize = 8;

/// One profile-relative table reference.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProfileTableRefV1 {
    pub offset: u32,
    pub count: u32,
    pub entry_size: u32,
}

impl ProfileTableRefV1 {
    pub const BYTE_LEN: usize = PROFILE_TABLE_REF_V1_SIZE;

    #[must_use]
    pub const fn empty() -> Self {
        Self {
            offset: 0,
            count: 0,
            entry_size: 0,
        }
    }

    #[must_use]
    pub const fn new(offset: u32, count: u32, entry_size: u32) -> Self {
        Self {
            offset,
            count,
            entry_size,
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.offset == 0 && self.count == 0 && self.entry_size == 0
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        out[0..4].copy_from_slice(&self.offset.to_le_bytes());
        out[4..8].copy_from_slice(&self.count.to_le_bytes());
        out[8..12].copy_from_slice(&self.entry_size.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            offset: read_u32(bytes, 0)?,
            count: read_u32(bytes, 4)?,
            entry_size: read_u32(bytes, 8)?,
        })
    }

    #[must_use]
    pub fn byte_range(self, total_size: u32) -> Option<(usize, usize)> {
        if self.count == 0 {
            return None;
        }
        let bytes = self.count.checked_mul(self.entry_size)?;
        let end = self.offset.checked_add(bytes)?;
        if end > total_size {
            return None;
        }
        Some((self.offset as usize, end as usize))
    }
}

/// One profile-relative byte span.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProfileSpanRefV1 {
    pub offset: u32,
    pub length: u32,
}

impl ProfileSpanRefV1 {
    pub const BYTE_LEN: usize = PROFILE_SPAN_REF_V1_SIZE;

    #[must_use]
    pub const fn empty() -> Self {
        Self {
            offset: 0,
            length: 0,
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.offset == 0 && self.length == 0
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        out[0..4].copy_from_slice(&self.offset.to_le_bytes());
        out[4..8].copy_from_slice(&self.length.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            offset: read_u32(bytes, 0)?,
            length: read_u32(bytes, 4)?,
        })
    }

    #[must_use]
    pub fn byte_range(self, total_size: u32) -> Option<(usize, usize)> {
        if self.length == 0 {
            return None;
        }
        let end = self.offset.checked_add(self.length)?;
        if end > total_size {
            return None;
        }
        Some((self.offset as usize, end as usize))
    }
}

/// Profile table record: one active policy module.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyRuntimeEntryV1 {
    pub policy_id: u32,
    pub module_descriptor_ref: u32,
    pub reserved: u32,
}

impl PolicyRuntimeEntryV1 {
    pub const BYTE_LEN: usize = POLICY_RUNTIME_ENTRY_V1_SIZE;
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.policy_id != POLICY_ID_INVALID
            && self.module_descriptor_ref != MODULE_DESCRIPTOR_REF_INVALID
            && self.reserved == 0
    }
    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        words3([self.policy_id, self.module_descriptor_ref, self.reserved])
    }
    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<3>(bytes)?;
        Some(Self {
            policy_id: words[0],
            module_descriptor_ref: words[1],
            reserved: words[2],
        })
    }
}

/// Profile table record: one active KCALL dispatch entry.
pub const KCALL_PROVIDER_FIXED: u32 = 0;
pub const KCALL_PROVIDER_CORE: u32 = 1;
pub const KCALL_PROVIDER_FUNCTION: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KCallTableEntryV2 {
    pub kcall_id: u32,
    pub handler_entry_offset: u32,
    pub function_abi_ref: u32,
    pub security_first: u32,
    pub security_count: u32,
    pub provider_kind: u32,
}

impl KCallTableEntryV2 {
    pub const BYTE_LEN: usize = KCALL_TABLE_ENTRY_V2_SIZE;
    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        words6([
            self.kcall_id,
            self.handler_entry_offset,
            self.function_abi_ref,
            self.security_first,
            self.security_count,
            self.provider_kind,
        ])
    }
    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<6>(bytes)?;
        Some(Self {
            kcall_id: words[0],
            handler_entry_offset: words[1],
            function_abi_ref: words[2],
            security_first: words[3],
            security_count: words[4],
            provider_kind: words[5],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KCallSecurityRuntimeEntryV1 {
    pub module_descriptor_ref: u32,
    pub module_config_ref: u32,
}

impl KCallSecurityRuntimeEntryV1 {
    pub const BYTE_LEN: usize = KCALL_SECURITY_RUNTIME_ENTRY_V1_SIZE;
    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        words2([self.module_descriptor_ref, self.module_config_ref])
    }
    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<2>(bytes)?;
        Some(Self {
            module_descriptor_ref: words[0],
            module_config_ref: words[1],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemHookRuntimeEntryV1 {
    pub event_kind: u32,
    pub module_descriptor_ref: u32,
    pub module_config_ref: u32,
}

impl SystemHookRuntimeEntryV1 {
    pub const BYTE_LEN: usize = SYSTEM_HOOK_RUNTIME_ENTRY_V1_SIZE;
    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        words3([
            self.event_kind,
            self.module_descriptor_ref,
            self.module_config_ref,
        ])
    }
    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<3>(bytes)?;
        Some(Self {
            event_kind: words[0],
            module_descriptor_ref: words[1],
            module_config_ref: words[2],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ErrorCodeRuntimeEntryV1 {
    pub error_code: u32,
    pub error_class: u32,
    pub message_ref: u32,
}

impl ErrorCodeRuntimeEntryV1 {
    pub const BYTE_LEN: usize = ERROR_CODE_RUNTIME_ENTRY_V1_SIZE;
    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        words3([self.error_code, self.error_class, self.message_ref])
    }
    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<3>(bytes)?;
        Some(Self {
            error_code: words[0],
            error_class: words[1],
            message_ref: words[2],
        })
    }
}

/// Alias retained for callers that used the generic runtime-row spelling.
/// Suite 4's actual row is the T7 `SecurityModuleHelperTableV2`.
pub type HelperRuntimeEntryV1 = SecurityModuleHelperTableV2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostWorkCostEntryV1 {
    pub cost_key: u32,
    pub base: u32,
    pub per_input_unit: u32,
    pub per_output_byte: u32,
}

impl HostWorkCostEntryV1 {
    pub const BYTE_LEN: usize = HOST_WORK_COST_ENTRY_V1_SIZE;
    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        words4([
            self.cost_key,
            self.base,
            self.per_input_unit,
            self.per_output_byte,
        ])
    }
    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<4>(bytes)?;
        Some(Self {
            cost_key: words[0],
            base: words[1],
            per_input_unit: words[2],
            per_output_byte: words[3],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResourceLimitsV1 {
    pub max_module_count: u32,
    pub max_policy_module_count: u32,
    pub max_security_module_count: u32,
    pub max_function_module_count: u32,
    pub max_function_kcall_count: u32,
    pub max_kcall_hook_count: u32,
    pub max_system_hook_count: u32,
    pub max_error_code_count: u32,
    pub max_module_config_count: u32,
    pub max_module_config_bytes: u32,
    pub max_effect_candidate_count: u32,
    pub max_call_envelope_bytes: u32,
    /// Cumulative published frames including the root; must equal the selected
    /// FrameHistory capacity. A returned/failed frame still consumes a row.
    pub max_frame_count: u32,
    pub max_grant_count: u32,
    pub max_object_type_count: u32,
    pub max_call_bytes: u32,
    pub max_return_bytes: u32,
    pub max_input_positions: u32,
    pub max_return_positions: u32,
    pub max_input_objects: u32,
    pub max_return_objects: u32,
    pub max_tx_copy_bytes: u32,
    pub max_distinct_objects: u32,
    pub reserved: u32,
}

impl ResourceLimitsV1 {
    pub const BYTE_LEN: usize = RESOURCE_LIMITS_V1_SIZE;

    #[must_use]
    pub const fn demo_limits() -> Self {
        Self {
            max_module_count: PROFILE_MAX_MODULE_COUNT,
            max_policy_module_count: PROFILE_MAX_POLICY_MODULE_COUNT,
            max_security_module_count: PROFILE_MAX_SECURITY_MODULE_COUNT,
            max_function_module_count: PROFILE_MAX_FUNCTION_MODULE_COUNT,
            max_function_kcall_count: PROFILE_MAX_FUNCTION_KCALL_COUNT,
            max_kcall_hook_count: PROFILE_MAX_KCALL_HOOK_COUNT,
            max_system_hook_count: PROFILE_MAX_SYSTEM_HOOK_COUNT,
            max_error_code_count: PROFILE_MAX_ERROR_CODE_COUNT,
            max_module_config_count: PROFILE_MAX_MODULE_CONFIG_COUNT,
            max_module_config_bytes: PROFILE_MAX_MODULE_CONFIG_BYTES,
            max_effect_candidate_count: PROFILE_MAX_EFFECT_CANDIDATE_COUNT,
            max_call_envelope_bytes: PROFILE_MAX_CALL_ENVELOPE_BYTES,
            max_frame_count: PROFILE_MAX_FRAME_COUNT,
            max_grant_count: PROFILE_MAX_GRANT_COUNT,
            max_object_type_count: PROFILE_MAX_OBJECT_TYPE_COUNT,
            max_call_bytes: super::super::resource_budget::CALL_BYTES,
            max_return_bytes: super::super::resource_budget::RETURN_BYTES,
            max_input_positions: super::super::resource_budget::ABI_POSITIONS_PER_DIRECTION,
            max_return_positions: super::super::resource_budget::ABI_POSITIONS_PER_DIRECTION,
            max_input_objects: super::super::resource_budget::OBJECT_POSITIONS_PER_DIRECTION,
            max_return_objects: super::super::resource_budget::OBJECT_POSITIONS_PER_DIRECTION,
            max_tx_copy_bytes: super::super::resource_budget::COPIED_BYTES_PER_TX,
            max_distinct_objects: super::super::resource_budget::DISTINCT_OBJECTS_PER_TX,
            reserved: 0,
        }
    }

    #[must_use]
    pub const fn is_suite4_demo(self) -> bool {
        self.max_module_count == PROFILE_MAX_MODULE_COUNT
            && self.max_policy_module_count == PROFILE_MAX_POLICY_MODULE_COUNT
            && self.max_security_module_count == PROFILE_MAX_SECURITY_MODULE_COUNT
            && self.max_function_module_count == PROFILE_MAX_FUNCTION_MODULE_COUNT
            && self.max_function_kcall_count == PROFILE_MAX_FUNCTION_KCALL_COUNT
            && self.max_kcall_hook_count == PROFILE_MAX_KCALL_HOOK_COUNT
            && self.max_system_hook_count == PROFILE_MAX_SYSTEM_HOOK_COUNT
            && self.max_error_code_count == PROFILE_MAX_ERROR_CODE_COUNT
            && self.max_module_config_count == PROFILE_MAX_MODULE_CONFIG_COUNT
            && self.max_module_config_bytes == PROFILE_MAX_MODULE_CONFIG_BYTES
            && self.max_effect_candidate_count == PROFILE_MAX_EFFECT_CANDIDATE_COUNT
            && self.max_call_envelope_bytes == PROFILE_MAX_CALL_ENVELOPE_BYTES
            && self.max_frame_count == PROFILE_MAX_FRAME_COUNT
            && self.max_grant_count == PROFILE_MAX_GRANT_COUNT
            && self.max_object_type_count == PROFILE_MAX_OBJECT_TYPE_COUNT
            && self.max_call_bytes == super::super::resource_budget::CALL_BYTES
            && self.max_return_bytes == super::super::resource_budget::RETURN_BYTES
            && self.max_input_positions
                == super::super::resource_budget::ABI_POSITIONS_PER_DIRECTION
            && self.max_return_positions
                == super::super::resource_budget::ABI_POSITIONS_PER_DIRECTION
            && self.max_input_objects
                == super::super::resource_budget::OBJECT_POSITIONS_PER_DIRECTION
            && self.max_return_objects
                == super::super::resource_budget::OBJECT_POSITIONS_PER_DIRECTION
            && self.max_tx_copy_bytes == super::super::resource_budget::COPIED_BYTES_PER_TX
            && self.max_distinct_objects == super::super::resource_budget::DISTINCT_OBJECTS_PER_TX
            && self.reserved == 0
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        words24([
            self.max_module_count,
            self.max_policy_module_count,
            self.max_security_module_count,
            self.max_function_module_count,
            self.max_function_kcall_count,
            self.max_kcall_hook_count,
            self.max_system_hook_count,
            self.max_error_code_count,
            self.max_module_config_count,
            self.max_module_config_bytes,
            self.max_effect_candidate_count,
            self.max_call_envelope_bytes,
            self.max_frame_count,
            self.max_grant_count,
            self.max_object_type_count,
            self.max_call_bytes,
            self.max_return_bytes,
            self.max_input_positions,
            self.max_return_positions,
            self.max_input_objects,
            self.max_return_objects,
            self.max_tx_copy_bytes,
            self.max_distinct_objects,
            self.reserved,
        ])
    }
    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<24>(bytes)?;
        Some(Self {
            max_module_count: words[0],
            max_policy_module_count: words[1],
            max_security_module_count: words[2],
            max_function_module_count: words[3],
            max_function_kcall_count: words[4],
            max_kcall_hook_count: words[5],
            max_system_hook_count: words[6],
            max_error_code_count: words[7],
            max_module_config_count: words[8],
            max_module_config_bytes: words[9],
            max_effect_candidate_count: words[10],
            max_call_envelope_bytes: words[11],
            max_frame_count: words[12],
            max_grant_count: words[13],
            max_object_type_count: words[14],
            max_call_bytes: words[15],
            max_return_bytes: words[16],
            max_input_positions: words[17],
            max_return_positions: words[18],
            max_input_objects: words[19],
            max_return_objects: words[20],
            max_tx_copy_bytes: words[21],
            max_distinct_objects: words[22],
            reserved: words[23],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjectTypeRuntimeEntryV1 {
    pub object_type_id: u32,
    pub object_layout_ref: u32,
    pub owner_access_rights: u32,
    pub transfer_flags: u32,
    pub delete_policy: u32,
    pub effect_projection: u32,
    pub max_logical_length: u32,
    pub capacity_length: u32,
}

impl ObjectTypeRuntimeEntryV1 {
    pub const BYTE_LEN: usize = OBJECT_TYPE_RUNTIME_ENTRY_V1_SIZE;
    /// CREATE and IMPORT reserve the same frozen execution capacity. Logical
    /// bytes and virtual capacity are distinct; page size is not an object cap.
    pub const fn execution_capacity_for(self, logical_length: u32) -> Option<u32> {
        if logical_length == 0 || logical_length > self.max_logical_length
            || self.capacity_length < self.max_logical_length
            || self.capacity_length < PAGE_SIZE || self.capacity_length % PAGE_SIZE != 0 {
            None
        } else { Some(self.capacity_length) }
    }
    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        words8([
            self.object_type_id,
            self.object_layout_ref,
            self.owner_access_rights,
            self.transfer_flags,
            self.delete_policy,
            self.effect_projection,
            self.max_logical_length,
            self.capacity_length,
        ])
    }
    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<8>(bytes)?;
        Some(Self {
            object_type_id: words[0],
            object_layout_ref: words[1],
            owner_access_rights: words[2],
            transfer_flags: words[3],
            delete_policy: words[4],
            effect_projection: words[5],
            max_logical_length: words[6],
            capacity_length: words[7],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModuleConfigRuntimeEntryV1 {
    pub offset: u32,
    pub length: u32,
}

impl ModuleConfigRuntimeEntryV1 {
    pub const BYTE_LEN: usize = MODULE_CONFIG_RUNTIME_ENTRY_V1_SIZE;
    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        words2([self.offset, self.length])
    }
    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let words = read_words::<2>(bytes)?;
        Some(Self {
            offset: words[0],
            length: words[1],
        })
    }
}

/// Structural validator failures.  No variant means “repair and continue”;
/// every failure is fail-closed at the profile bind boundary.
fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn read_words<const N: usize>(bytes: &[u8]) -> Option<[u32; N]> {
    if bytes.len() < N * 4 {
        return None;
    }
    let mut words = [0u32; N];
    for (index, word) in words.iter_mut().enumerate() {
        *word = read_u32(bytes, index * 4)?;
    }
    Some(words)
}

fn words2(words: [u32; 2]) -> [u8; 8] {
    let mut out = [0u8; 8];
    for (index, word) in words.into_iter().enumerate() {
        write_u32(&mut out, index * 4, word);
    }
    out
}

fn words3(words: [u32; 3]) -> [u8; 12] {
    let mut out = [0u8; 12];
    for (index, word) in words.into_iter().enumerate() {
        write_u32(&mut out, index * 4, word);
    }
    out
}

fn words4(words: [u32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (index, word) in words.into_iter().enumerate() {
        write_u32(&mut out, index * 4, word);
    }
    out
}

fn words6(words: [u32; 6]) -> [u8; 24] {
    let mut out = [0u8; 24];
    for (index, word) in words.into_iter().enumerate() {
        write_u32(&mut out, index * 4, word);
    }
    out
}

fn words8(words: [u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (index, word) in words.into_iter().enumerate() {
        write_u32(&mut out, index * 4, word);
    }
    out
}

fn words24(words: [u32; 24]) -> [u8; 96] {
    let mut out = [0u8; 96];
    for (index, word) in words.into_iter().enumerate() {
        write_u32(&mut out, index * 4, word);
    }
    out
}

const _: [(); PROFILE_TABLE_REF_V1_SIZE] = [(); size_of::<ProfileTableRefV1>()];
const _: [(); PROFILE_SPAN_REF_V1_SIZE] = [(); size_of::<ProfileSpanRefV1>()];
const _: [(); POLICY_RUNTIME_ENTRY_V1_SIZE] = [(); size_of::<PolicyRuntimeEntryV1>()];
const _: [(); KCALL_TABLE_ENTRY_V2_SIZE] = [(); size_of::<KCallTableEntryV2>()];
const _: [(); KCALL_SECURITY_RUNTIME_ENTRY_V1_SIZE] =
    [(); size_of::<KCallSecurityRuntimeEntryV1>()];
const _: [(); SYSTEM_HOOK_RUNTIME_ENTRY_V1_SIZE] = [(); size_of::<SystemHookRuntimeEntryV1>()];
const _: [(); ERROR_CODE_RUNTIME_ENTRY_V1_SIZE] = [(); size_of::<ErrorCodeRuntimeEntryV1>()];
const _: [(); HELPER_RUNTIME_ENTRY_V1_SIZE] = [(); size_of::<HelperRuntimeEntryV1>()];
const _: [(); HOST_WORK_COST_ENTRY_V1_SIZE] = [(); size_of::<HostWorkCostEntryV1>()];
const _: [(); RESOURCE_LIMITS_V1_SIZE] = [(); size_of::<ResourceLimitsV1>()];
const _: [(); OBJECT_TYPE_RUNTIME_ENTRY_V1_SIZE] = [(); size_of::<ObjectTypeRuntimeEntryV1>()];
const _: [(); MODULE_CONFIG_RUNTIME_ENTRY_V1_SIZE] = [(); size_of::<ModuleConfigRuntimeEntryV1>()];
// Keep every fixed-header coordinate explicit.  The wire contract is consumed
// by no_std guests as offsets, so a future field insertion must fail at compile
// time instead of silently changing the serialized layout.
const _: () = assert!(offset_of!(ProfileTableRefV1, offset) == 0);
const _: () = assert!(offset_of!(ProfileTableRefV1, count) == 4);
const _: () = assert!(offset_of!(ProfileTableRefV1, entry_size) == 8);
const _: () = assert!(offset_of!(ProfileSpanRefV1, offset) == 0);
const _: () = assert!(offset_of!(ProfileSpanRefV1, length) == 4);
const _: () = assert!(offset_of!(PolicyRuntimeEntryV1, policy_id) == 0);
const _: () = assert!(offset_of!(PolicyRuntimeEntryV1, module_descriptor_ref) == 4);
const _: () = assert!(offset_of!(PolicyRuntimeEntryV1, reserved) == 8);
const _: () = assert!(offset_of!(KCallTableEntryV2, kcall_id) == 0);
const _: () = assert!(offset_of!(KCallTableEntryV2, handler_entry_offset) == 4);
const _: () = assert!(offset_of!(KCallTableEntryV2, function_abi_ref) == 8);
const _: () = assert!(offset_of!(KCallTableEntryV2, security_first) == 12);
const _: () = assert!(offset_of!(KCallTableEntryV2, security_count) == 16);
const _: () = assert!(offset_of!(KCallTableEntryV2, provider_kind) == 20);
const _: () = assert!(offset_of!(KCallSecurityRuntimeEntryV1, module_descriptor_ref) == 0);
const _: () = assert!(offset_of!(KCallSecurityRuntimeEntryV1, module_config_ref) == 4);
const _: () = assert!(offset_of!(SystemHookRuntimeEntryV1, event_kind) == 0);
const _: () = assert!(offset_of!(SystemHookRuntimeEntryV1, module_descriptor_ref) == 4);
const _: () = assert!(offset_of!(SystemHookRuntimeEntryV1, module_config_ref) == 8);
const _: () = assert!(offset_of!(ErrorCodeRuntimeEntryV1, error_code) == 0);
const _: () = assert!(offset_of!(ErrorCodeRuntimeEntryV1, error_class) == 4);
const _: () = assert!(offset_of!(ErrorCodeRuntimeEntryV1, message_ref) == 8);
const _: () = assert!(offset_of!(HostWorkCostEntryV1, cost_key) == 0);
const _: () = assert!(offset_of!(HostWorkCostEntryV1, base) == 4);
const _: () = assert!(offset_of!(HostWorkCostEntryV1, per_input_unit) == 8);
const _: () = assert!(offset_of!(HostWorkCostEntryV1, per_output_byte) == 12);
const _: () = assert!(offset_of!(ResourceLimitsV1, max_module_count) == 0);
const _: () = assert!(offset_of!(ResourceLimitsV1, reserved) == 92);
const _: () = assert!(offset_of!(ObjectTypeRuntimeEntryV1, object_type_id) == 0);
const _: () = assert!(offset_of!(ObjectTypeRuntimeEntryV1, capacity_length) == 28);
const _: () = assert!(offset_of!(ModuleConfigRuntimeEntryV1, offset) == 0);
const _: () = assert!(offset_of!(ModuleConfigRuntimeEntryV1, length) == 4);

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn object_execution_capacity_is_frozen_by_type_not_a_global_page_limit() {
        for logical in [4096u32, 4097, 65536, 65552, 1_048_576] {
            let capacity = logical.div_ceil(PAGE_SIZE) * PAGE_SIZE;
            let rule = ObjectTypeRuntimeEntryV1 { max_logical_length: logical, capacity_length: capacity, ..Default::default() };
            assert_eq!(rule.execution_capacity_for(logical), Some(capacity));
            assert_eq!(rule.execution_capacity_for(1), Some(capacity));
            assert_eq!(rule.execution_capacity_for(logical + 1), None);
            assert_eq!(rule.execution_capacity_for(0), None);
            assert_eq!(ObjectTypeRuntimeEntryV1 { capacity_length: capacity - 1, ..rule }.execution_capacity_for(1), None);
        }
        assert_eq!(ObjectTypeRuntimeEntryV1 { max_logical_length: u32::MAX, capacity_length: u32::MAX, ..Default::default() }.execution_capacity_for(1), None);
    }
    #[test]
    fn resource_limits_codec_is_little_endian_and_fixed() {
        let limits = ResourceLimitsV1::demo_limits();
        assert_eq!(limits.to_le_bytes()[0..4], 8u32.to_le_bytes());
        assert_eq!(
            ResourceLimitsV1::from_le_bytes(&limits.to_le_bytes()),
            Some(limits)
        );
        assert!(limits.is_suite4_demo());
    }

    #[test]
    fn policy_id_zero_is_valid_and_all_ones_is_absent() {
        let first = PolicyRuntimeEntryV1 {
            policy_id: 0,
            module_descriptor_ref: 1,
            reserved: 0,
        };
        assert!(first.is_valid());
        assert!(
            !PolicyRuntimeEntryV1 {
                policy_id: POLICY_ID_INVALID,
                ..first
            }
            .is_valid()
        );
    }
}
