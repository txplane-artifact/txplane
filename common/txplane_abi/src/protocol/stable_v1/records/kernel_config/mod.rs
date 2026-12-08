//! Fixed-capacity KernelDomainConfig wire records.
//!
//! KDC2/version 2 remains byte-for-byte unchanged. KDC4/version 4 adds only
//! an explicit builtin activation extension, referenced by the three formerly
//! reserved header words. Its rows carry activation heights and provider/config
//! authority; they never masquerade as SECURITY ModuleRefs.
//!
//! # Encoding status
//!
//! T8 fixes the *semantic* shape of `KernelDomainConfig` and the records in its
//! append-only timeline.  The design document explicitly lists the machine
//! encoding as a release item still to be published.  This implementation is
//! consequently a conservative V1 contract: a 256-byte little-endian header,
//! eight self-describing table references, and fixed-capacity arrays whose
//! unused rows must be zero.  The header has reserved words and every table is
//! referenced by an offset, so a later version can append fields/tables without
//! changing the meaning of existing rows.  The object version is carried only
//! as the chain object's optimistic-concurrency/history version; it is *not* a
//! `ProfileId` and is never used as execution authority.  The authority for
//! execution remains `ExecutionProfile = Derive(config@BlockStart, height)`.
//!
//! All integer fields are encoded little-endian.  No host pointer, cache
//! handle, linked address, or derived profile identifier is representable in
//! these records.

mod builtin;
pub use builtin::*;

use crate::protocol::stable_v1::records::artifact::{
    ArtifactRefV1, KernelReleaseRefV1, ModuleRefV1,
};

use core::mem::{align_of, size_of};

/// Reserved system object and bound slot established by chain genesis. These
/// existing identities are not USER CREATE declarations. The authoritative
/// bound-state access record identifies the sole governance writer domain.
pub const KERNEL_DOMAIN_CONFIG_OBJECT_TYPE_ID: u32 = 0xffff_ff08;
pub const KERNEL_DOMAIN_CONFIG_BOUND_STATE_KEY: u32 = 8;

/// `KDCF` in the byte order used on the wire.
pub const KERNEL_DOMAIN_CONFIG_V2_MAGIC: u32 = u32::from_le_bytes(*b"KDC2");
pub const KERNEL_DOMAIN_CONFIG_V2_VERSION: u32 = 2;
pub const KERNEL_DOMAIN_CONFIG_V2_HEADER_SIZE: usize = 256;
pub const KERNEL_DOMAIN_CONFIG_V2_MAX_BYTES: usize = 65_536;
pub const KERNEL_DOMAIN_CONFIG_V2_HEADER_SIZE_U32: u32 = KERNEL_DOMAIN_CONFIG_V2_HEADER_SIZE as u32;
pub const KERNEL_DOMAIN_CONFIG_V2_MAX_BYTES_U32: u32 = KERNEL_DOMAIN_CONFIG_V2_MAX_BYTES as u32;
pub const KERNEL_DOMAIN_CONFIG_V2_BYTE_LEN: usize = KERNEL_DOMAIN_CONFIG_V2_HEADER_SIZE;
pub const KERNEL_DOMAIN_CONFIG_V2_MAX_SIZE: usize = KERNEL_DOMAIN_CONFIG_V2_MAX_BYTES;
// Short aliases used by host/chain adapters while migrating from the
// historical `KERNEL_DOMAIN_CONFIG_WIRE_*` names.
pub const KERNEL_DOMAIN_CONFIG_MAGIC: u32 = KERNEL_DOMAIN_CONFIG_V2_MAGIC;
pub const KERNEL_DOMAIN_CONFIG_VERSION_V2: u32 = KERNEL_DOMAIN_CONFIG_V2_VERSION;
pub const KERNEL_DOMAIN_CONFIG_HEADER_BYTES_V2: usize = KERNEL_DOMAIN_CONFIG_V2_HEADER_SIZE;

/// A table reference is `<offset, count, capacity, entry_size>`.
pub const CONFIG_TABLE_REF_V1_SIZE: usize = 16;
pub const CONFIG_TABLE_REF_V1_BYTE_LEN: usize = CONFIG_TABLE_REF_V1_SIZE;
pub const POLICY_MODULE_ACTIVATION_V1_SIZE: usize = 16;
pub const POLICY_MODULE_ACTIVATION_V1_BYTE_LEN: usize = POLICY_MODULE_ACTIVATION_V1_SIZE;
pub const SCHEDULED_CONFIG_UPDATE_V1_SIZE: usize = 72;
pub const SCHEDULED_CONFIG_UPDATE_V1_BYTE_LEN: usize = SCHEDULED_CONFIG_UPDATE_V1_SIZE;
pub const FUNCTION_MODULE_ACTIVATION_V1_SIZE: usize = 24;
pub const FUNCTION_MODULE_ACTIVATION_V1_BYTE_LEN: usize = FUNCTION_MODULE_ACTIVATION_V1_SIZE;
pub const FUNCTION_KCALL_BINDING_V1_SIZE: usize = 8;
pub const FUNCTION_KCALL_BINDING_V1_BYTE_LEN: usize = FUNCTION_KCALL_BINDING_V1_SIZE;
pub const KCALL_SECURITY_BINDING_V1_SIZE: usize = 12;
pub const KCALL_SECURITY_BINDING_V1_BYTE_LEN: usize = KCALL_SECURITY_BINDING_V1_SIZE;
/// The wire form is a 16-byte reference, one boolean byte and three reserved
/// zero bytes.  Keeping the boolean byte explicit gives the specified 20-byte
/// record without relying on compiler padding around the naturally 8-aligned
/// `ArtifactRefV1` Rust value.
pub const SECURITY_MODULE_ACTIVATION_V1_SIZE: usize = 20;
pub const SECURITY_MODULE_ACTIVATION_V1_BYTE_LEN: usize = SECURITY_MODULE_ACTIVATION_V1_SIZE;
pub const SYSTEM_HOOK_BINDING_V1_SIZE: usize = 12;
pub const SYSTEM_HOOK_BINDING_V1_BYTE_LEN: usize = SYSTEM_HOOK_BINDING_V1_SIZE;
pub const ACTIVATED_ERROR_CODE_V1_SIZE: usize = 12;
pub const ACTIVATED_ERROR_CODE_V1_BYTE_LEN: usize = ACTIVATED_ERROR_CODE_V1_SIZE;

pub const TRACE_LEVEL_EFFECT_V1: u32 = 1;
pub const TRACE_LEVEL_LINEAGE_V1: u32 = 2;

/// T7 system events that may appear in `SystemHookBindingV1`.
pub const SYSTEM_HOOK_CALL_ENTER_V1: u32 = 1;
pub const SYSTEM_HOOK_TX_EFFECT_CHECK_V1: u32 = 3;

pub const KERNEL_DOMAIN_CONFIG_TABLE_COUNT_V1: usize = 9;
const TABLE_COUNT: usize = KERNEL_DOMAIN_CONFIG_TABLE_COUNT_V1;

const _: [(); CONFIG_TABLE_REF_V1_SIZE] = [(); size_of::<ConfigTableRefV1>()];
const _: [(); POLICY_MODULE_ACTIVATION_V1_SIZE] = [(); size_of::<PolicyModuleActivationV1>()];
const _: [(); FUNCTION_MODULE_ACTIVATION_V1_SIZE] = [(); size_of::<FunctionModuleActivationV1>()];
const _: [(); FUNCTION_KCALL_BINDING_V1_SIZE] = [(); size_of::<FunctionKCallBindingV1>()];
const _: [(); KCALL_SECURITY_BINDING_V1_SIZE] = [(); size_of::<KCallSecurityBindingV1>()];
const _: [(); SECURITY_MODULE_ACTIVATION_V1_SIZE] = [(); size_of::<SecurityModuleActivationV1>()];
const _: [(); SYSTEM_HOOK_BINDING_V1_SIZE] = [(); size_of::<SystemHookBindingV1>()];
const _: [(); ACTIVATED_ERROR_CODE_V1_SIZE] = [(); size_of::<ActivatedErrorCodeV1>()];
const _: [(); SCHEDULED_CONFIG_UPDATE_V1_SIZE] = [(); size_of::<ScheduledConfigUpdateV1>()];
const _: [(); KERNEL_DOMAIN_CONFIG_V2_HEADER_SIZE] = [(); size_of::<KernelDomainConfigV2>()];
const _: () = assert!(align_of::<ConfigTableRefV1>() == 4);
const _: () = assert!(align_of::<SecurityModuleActivationV1>() == 4);
const _: () = assert!(align_of::<ScheduledConfigUpdateV1>() == 4);
const _: () = assert!(align_of::<KernelDomainConfigV2>() == 4);
/// Stable order of the fixed-capacity arrays in the V1 header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ConfigTableKindV1 {
    PolicyModules = 0,
    ScheduledUpdates = 1,
    FunctionModules = 2,
    FunctionKCalls = 3,
    KCallSecurity = 4,
    SecurityModules = 5,
    SystemHooks = 6,
    ErrorCodes = 7,
    CoreServices = 8,
}

impl ConfigTableKindV1 {
    const ALL: [Self; TABLE_COUNT] = [
        Self::PolicyModules,
        Self::ScheduledUpdates,
        Self::FunctionModules,
        Self::FunctionKCalls,
        Self::KCallSecurity,
        Self::SecurityModules,
        Self::SystemHooks,
        Self::ErrorCodes,
        Self::CoreServices,
    ];
}

/// A statically registered Core export. Kernel release identity comes from
/// the configuration's base release; no guest pointer or fabricated ModuleID.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CoreServiceBindingV1 {
    pub kcall_id: u32,
    pub export_id: u32,
}
impl CoreServiceBindingV1 {
    pub const BYTE_LEN: usize = 8;
    pub const fn new(kcall_id: u32) -> Self {
        Self {
            kcall_id,
            export_id: kcall_id,
        }
    }
    pub fn to_le_bytes(self) -> [u8; 8] {
        let mut out = [0; 8];
        out[..4].copy_from_slice(&self.kcall_id.to_le_bytes());
        out[4..].copy_from_slice(&self.export_id.to_le_bytes());
        out
    }
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            kcall_id: read_u32(bytes, 0)?,
            export_id: read_u32(bytes, 4)?,
        })
    }
    pub fn is_known(self) -> bool {
        self.export_id == self.kcall_id
            && (super::coin::basic::Service::from_kcall(self.kcall_id).is_some()
                || super::context::services::is_service(self.kcall_id))
    }
}

/// A fixed-capacity array descriptor inside a configuration object.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ConfigTableRefV1 {
    pub offset: u32,
    pub count: u32,
    pub capacity: u32,
    pub entry_size: u32,
}

impl ConfigTableRefV1 {
    pub const BYTE_LEN: usize = CONFIG_TABLE_REF_V1_SIZE;

    #[must_use]
    pub const fn empty() -> Self {
        Self {
            offset: 0,
            count: 0,
            capacity: 0,
            entry_size: 0,
        }
    }

    #[must_use]
    pub const fn new(offset: u32, count: u32, capacity: u32, entry_size: u32) -> Self {
        Self {
            offset,
            count,
            capacity,
            entry_size,
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.offset == 0 && self.count == 0 && self.capacity == 0 && self.entry_size == 0
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        write_u32(&mut bytes, 0, self.offset);
        write_u32(&mut bytes, 4, self.count);
        write_u32(&mut bytes, 8, self.capacity);
        write_u32(&mut bytes, 12, self.entry_size);
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            offset: read_u32(bytes, 0)?,
            count: read_u32(bytes, 4)?,
            capacity: read_u32(bytes, 8)?,
            entry_size: read_u32(bytes, 12)?,
        })
    }
}

/// A policy module selected in the genesis/fixed policy array.
///
/// `ModuleRefV1` intentionally has the same 16-byte encoding as an artifact
/// reference but remains a distinct semantic type, so a module identity cannot
/// be confused with a kernel-release or transaction-local handle.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PolicyModuleActivationV1 {
    pub module_ref: ModuleRefV1,
}

impl PolicyModuleActivationV1 {
    pub const BYTE_LEN: usize = POLICY_MODULE_ACTIVATION_V1_SIZE;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        self.module_ref.to_le_bytes()
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            module_ref: ModuleRefV1::from_le_bytes(bytes)?,
        })
    }
}

/// A function module and the slice of function KCALL bindings it owns.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FunctionModuleActivationV1 {
    pub module_ref: ModuleRefV1,
    pub kcall_first: u32,
    pub kcall_count: u32,
}

impl FunctionModuleActivationV1 {
    pub const BYTE_LEN: usize = FUNCTION_MODULE_ACTIVATION_V1_SIZE;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        bytes[..16].copy_from_slice(&self.module_ref.to_le_bytes());
        write_u32(&mut bytes, 16, self.kcall_first);
        write_u32(&mut bytes, 20, self.kcall_count);
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            module_ref: ModuleRefV1::from_le_bytes(bytes)?,
            kcall_first: read_u32(bytes, 16)?,
            kcall_count: read_u32(bytes, 20)?,
        })
    }
}

/// A function module's stable KCALL number and logical export identifier.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FunctionKCallBindingV1 {
    pub kcall_id: u32,
    pub handler_export_id: u32,
}

impl FunctionKCallBindingV1 {
    pub const BYTE_LEN: usize = FUNCTION_KCALL_BINDING_V1_SIZE;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        write_u32(&mut bytes, 0, self.kcall_id);
        write_u32(&mut bytes, 4, self.handler_export_id);
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            kcall_id: read_u32(bytes, 0)?,
            handler_export_id: read_u32(bytes, 4)?,
        })
    }
}

/// A security hook chain entry for one KCALL.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KCallSecurityBindingV1 {
    pub kcall_id: u32,
    pub security_module_index: u32,
    pub module_config_index: u32,
}

impl KCallSecurityBindingV1 {
    pub const BYTE_LEN: usize = KCALL_SECURITY_BINDING_V1_SIZE;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        write_u32(&mut bytes, 0, self.kcall_id);
        write_u32(&mut bytes, 4, self.security_module_index);
        write_u32(&mut bytes, 8, self.module_config_index);
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            kcall_id: read_u32(bytes, 0)?,
            security_module_index: read_u32(bytes, 4)?,
            module_config_index: read_u32(bytes, 8)?,
        })
    }
}

/// A security module selected by the configuration timeline.
///
/// `contract_selectable` is one byte on the wire followed by three reserved
/// zero bytes.  The Rust value is explicitly `repr(C, packed(4))` so its
/// alignment matches the wire contract; callers must still use the explicit
/// codec rather than relying on compiler padding for serialization.
#[repr(C, packed(4))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecurityModuleActivationV1 {
    pub module_ref: ModuleRefV1,
    pub contract_selectable: u8,
    pub reserved: [u8; 3],
}

impl Default for SecurityModuleActivationV1 {
    fn default() -> Self {
        Self {
            module_ref: ModuleRefV1::default(),
            contract_selectable: 0,
            reserved: [0; 3],
        }
    }
}

impl SecurityModuleActivationV1 {
    pub const BYTE_LEN: usize = SECURITY_MODULE_ACTIVATION_V1_SIZE;

    #[must_use]
    pub const fn new(module_ref: ModuleRefV1, contract_selectable: bool) -> Self {
        Self {
            module_ref,
            contract_selectable: contract_selectable as u8,
            reserved: [0; 3],
        }
    }

    #[must_use]
    pub const fn is_contract_selectable(self) -> bool {
        self.contract_selectable == 1
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        bytes[..16].copy_from_slice(&self.module_ref.to_le_bytes());
        bytes[16] = self.contract_selectable;
        bytes[17..20].copy_from_slice(&self.reserved);
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            module_ref: ModuleRefV1::from_le_bytes(bytes)?,
            contract_selectable: *bytes.get(16)?,
            reserved: [*bytes.get(17)?, *bytes.get(18)?, *bytes.get(19)?],
        })
    }
}

/// A mandatory system hook binding.  `event_kind` is restricted to
/// `CALL_ENTER` and `TX_EFFECT_CHECK`; `KCALL_REQUEST` belongs to the separate
/// KCALL-security table.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SystemHookBindingV1 {
    pub event_kind: u32,
    pub security_module_index: u32,
    pub module_config_index: u32,
}

impl SystemHookBindingV1 {
    pub const BYTE_LEN: usize = SYSTEM_HOOK_BINDING_V1_SIZE;

    #[must_use]
    pub const fn is_supported_event(event_kind: u32) -> bool {
        matches!(
            event_kind,
            SYSTEM_HOOK_CALL_ENTER_V1 | SYSTEM_HOOK_TX_EFFECT_CHECK_V1
        )
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        write_u32(&mut bytes, 0, self.event_kind);
        write_u32(&mut bytes, 4, self.security_module_index);
        write_u32(&mut bytes, 8, self.module_config_index);
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            event_kind: read_u32(bytes, 0)?,
            security_module_index: read_u32(bytes, 4)?,
            module_config_index: read_u32(bytes, 8)?,
        })
    }
}

/// A stable system/module error catalog entry.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ActivatedErrorCodeV1 {
    pub error_code: u32,
    pub error_class: u32,
    pub message_ref: u32,
}

impl ActivatedErrorCodeV1 {
    pub const BYTE_LEN: usize = ACTIVATED_ERROR_CODE_V1_SIZE;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        write_u32(&mut bytes, 0, self.error_code);
        write_u32(&mut bytes, 4, self.error_class);
        write_u32(&mut bytes, 8, self.message_ref);
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            error_code: read_u32(bytes, 0)?,
            error_class: read_u32(bytes, 4)?,
            message_ref: read_u32(bytes, 8)?,
        })
    }
}

/// One append-only timeline entry.  Its wire size is 14 `u32` words plus one
/// 16-byte `ArtifactRef`: height is split into two words, followed by the
/// optional kernel reference and six `(first,count)` slices.
#[repr(C, packed(4))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScheduledConfigUpdateV1 {
    pub activate_at_height: u64,
    pub kernel_release_ref: KernelReleaseRefV1,
    pub function_first: u32,
    pub function_count: u32,
    pub function_kcall_first: u32,
    pub function_kcall_count: u32,
    pub kcall_security_first: u32,
    pub kcall_security_count: u32,
    pub security_first: u32,
    pub security_count: u32,
    pub system_hook_first: u32,
    pub system_hook_count: u32,
    pub error_first: u32,
    pub error_count: u32,
}

impl ScheduledConfigUpdateV1 {
    pub const BYTE_LEN: usize = SCHEDULED_CONFIG_UPDATE_V1_SIZE;

    #[must_use]
    pub const fn with_height(activate_at_height: u64) -> Self {
        Self {
            activate_at_height,
            kernel_release_ref: KernelReleaseRefV1 {
                artifact_id: 0,
                artifact_version: 0,
            },
            function_first: 0,
            function_count: 0,
            function_kcall_first: 0,
            function_kcall_count: 0,
            kcall_security_first: 0,
            kcall_security_count: 0,
            security_first: 0,
            security_count: 0,
            system_hook_first: 0,
            system_hook_count: 0,
            error_first: 0,
            error_count: 0,
        }
    }

    #[must_use]
    pub const fn is_kernel_replacement(self) -> bool {
        self.kernel_release_ref.is_valid()
    }

    /// `ActivateAtHeight` is valid for a governance append only when it is
    /// strictly greater than the height currently being executed.
    #[must_use]
    pub const fn is_future(self, current_height: u64) -> bool {
        self.activate_at_height > current_height
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        write_u32(&mut bytes, 0, self.activate_at_height as u32);
        write_u32(&mut bytes, 4, (self.activate_at_height >> 32) as u32);
        bytes[8..24].copy_from_slice(&self.kernel_release_ref.to_le_bytes());
        let words = [
            self.function_first,
            self.function_count,
            self.function_kcall_first,
            self.function_kcall_count,
            self.kcall_security_first,
            self.kcall_security_count,
            self.security_first,
            self.security_count,
            self.system_hook_first,
            self.system_hook_count,
            self.error_first,
            self.error_count,
        ];
        for (index, word) in words.into_iter().enumerate() {
            write_u32(&mut bytes, 24 + index * 4, word);
        }
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let low = read_u32(bytes, 0)? as u64;
        let high = read_u32(bytes, 4)? as u64;
        Some(Self {
            activate_at_height: low | (high << 32),
            kernel_release_ref: KernelReleaseRefV1::from_le_bytes(bytes.get(8..24)?)?,
            function_first: read_u32(bytes, 24)?,
            function_count: read_u32(bytes, 28)?,
            function_kcall_first: read_u32(bytes, 32)?,
            function_kcall_count: read_u32(bytes, 36)?,
            kcall_security_first: read_u32(bytes, 40)?,
            kcall_security_count: read_u32(bytes, 44)?,
            security_first: read_u32(bytes, 48)?,
            security_count: read_u32(bytes, 52)?,
            system_hook_first: read_u32(bytes, 56)?,
            system_hook_count: read_u32(bytes, 60)?,
            error_first: read_u32(bytes, 64)?,
            error_count: read_u32(bytes, 68)?,
        })
    }

    fn validate_slices(self, counts: ReplayTableCountsV1) -> Result<(), ConfigError> {
        check_slice(
            self.function_first,
            self.function_count,
            counts.function_modules,
        )?;
        check_slice(
            self.function_kcall_first,
            self.function_kcall_count,
            counts.function_kcalls,
        )?;
        check_slice(
            self.kcall_security_first,
            self.kcall_security_count,
            counts.kcall_security,
        )?;
        check_slice(
            self.security_first,
            self.security_count,
            counts.security_modules,
        )?;
        check_slice(
            self.system_hook_first,
            self.system_hook_count,
            counts.system_hooks,
        )?;
        check_slice(self.error_first, self.error_count, counts.error_codes)?;
        if self.kernel_release_ref.artifact_id == 0 && self.kernel_release_ref.artifact_version != 0
        {
            return Err(ConfigError::InvalidReference);
        }
        Ok(())
    }

    /// Public form used by governance adapters before they append a record.
    pub fn validate_slices_against(self, counts: ReplayTableCountsV1) -> Result<(), ConfigError> {
        self.validate_slices(counts)
    }
}

/// Fixed-capacity header.  The eight table references are in the exact order
/// represented by [`ConfigTableKindV1`].
#[repr(C, packed(4))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelDomainConfigV2 {
    pub magic: u32,
    pub version: u32,
    pub header_size: u32,
    pub total_size: u32,
    pub flags: u32,
    pub object_version_lo: u32,
    pub object_version_hi: u32,
    pub trace_level: u32,
    pub reserved0: u32,
    pub base_kernel_release_ref: KernelReleaseRefV1,
    pub cost_schedule_ref: ArtifactRefV1,
    pub resource_limits_ref: ArtifactRefV1,
    pub object_type_directory_ref: ArtifactRefV1,
    pub policy_modules: ConfigTableRefV1,
    pub scheduled_updates: ConfigTableRefV1,
    pub function_modules: ConfigTableRefV1,
    pub function_kcalls: ConfigTableRefV1,
    pub kcall_security: ConfigTableRefV1,
    pub security_modules: ConfigTableRefV1,
    pub system_hooks: ConfigTableRefV1,
    pub error_codes: ConfigTableRefV1,
    pub core_services: ConfigTableRefV1,
    pub reserved: [u32; 3],
}

impl Default for KernelDomainConfigV2 {
    fn default() -> Self {
        Self {
            magic: KERNEL_DOMAIN_CONFIG_V2_MAGIC,
            version: KERNEL_DOMAIN_CONFIG_V2_VERSION,
            header_size: KERNEL_DOMAIN_CONFIG_V2_HEADER_SIZE as u32,
            total_size: KERNEL_DOMAIN_CONFIG_V2_HEADER_SIZE as u32,
            flags: 0,
            object_version_lo: 0,
            object_version_hi: 0,
            trace_level: TRACE_LEVEL_LINEAGE_V1,
            reserved0: 0,
            base_kernel_release_ref: KernelReleaseRefV1::default(),
            cost_schedule_ref: ArtifactRefV1::default(),
            resource_limits_ref: ArtifactRefV1::default(),
            object_type_directory_ref: ArtifactRefV1::default(),
            policy_modules: ConfigTableRefV1::empty(),
            scheduled_updates: ConfigTableRefV1::empty(),
            function_modules: ConfigTableRefV1::empty(),
            function_kcalls: ConfigTableRefV1::empty(),
            kcall_security: ConfigTableRefV1::empty(),
            security_modules: ConfigTableRefV1::empty(),
            system_hooks: ConfigTableRefV1::empty(),
            error_codes: ConfigTableRefV1::empty(),
            core_services: ConfigTableRefV1::empty(),
            reserved: [0; 3],
        }
    }
}

impl KernelDomainConfigV2 {
    pub const BYTE_LEN: usize = KERNEL_DOMAIN_CONFIG_V2_HEADER_SIZE;

    #[must_use]
    pub const fn object_version(self) -> u64 {
        (self.object_version_lo as u64) | ((self.object_version_hi as u64) << 32)
    }

    #[must_use]
    pub const fn with_object_version(mut self, version: u64) -> Self {
        self.object_version_lo = version as u32;
        self.object_version_hi = (version >> 32) as u32;
        self
    }

    /// Build a header from the semantic base references and table descriptors.
    /// The caller supplies the complete fixed-capacity layout; this constructor
    /// does not derive a profile or silently resize any table.
    #[must_use]
    pub const fn new(
        object_version: u64,
        base_kernel_release_ref: KernelReleaseRefV1,
        cost_schedule_ref: ArtifactRefV1,
        resource_limits_ref: ArtifactRefV1,
        object_type_directory_ref: ArtifactRefV1,
        trace_level: u32,
        tables: [ConfigTableRefV1; KERNEL_DOMAIN_CONFIG_TABLE_COUNT_V1],
        total_size: u32,
    ) -> Self {
        Self {
            magic: KERNEL_DOMAIN_CONFIG_V2_MAGIC,
            version: KERNEL_DOMAIN_CONFIG_V2_VERSION,
            header_size: KERNEL_DOMAIN_CONFIG_V2_HEADER_SIZE as u32,
            total_size,
            flags: 0,
            object_version_lo: object_version as u32,
            object_version_hi: (object_version >> 32) as u32,
            trace_level,
            reserved0: 0,
            base_kernel_release_ref,
            cost_schedule_ref,
            resource_limits_ref,
            object_type_directory_ref,
            policy_modules: tables[0],
            scheduled_updates: tables[1],
            function_modules: tables[2],
            function_kcalls: tables[3],
            kcall_security: tables[4],
            security_modules: tables[5],
            system_hooks: tables[6],
            error_codes: tables[7],
            core_services: tables[8],
            reserved: [0; 3],
        }
    }

    /// Encode the complete fixed-capacity object into a caller-owned buffer.
    ///
    /// `table_payloads` contains only the used rows for each table, in the
    /// [`ConfigTableKindV1::ALL`] order. Unused rows, alignment gaps and the
    /// trailing region are cleared to zero and the resulting object is
    /// validated before returning.
    #[inline]
    pub fn encode_fixed(
        &self,
        destination: &mut [u8],
        table_payloads: [&[u8]; KERNEL_DOMAIN_CONFIG_TABLE_COUNT_V1],
    ) -> Result<(), ConfigError> {
        if destination.len() != self.total_size as usize
            || destination.len() < Self::BYTE_LEN
            || destination.len() > KERNEL_DOMAIN_CONFIG_V2_MAX_BYTES
        {
            return Err(ConfigError::InvalidTotalSize);
        }
        let refs = self.table_refs();
        for (index, (kind, table)) in ConfigTableKindV1::ALL.into_iter().zip(refs).enumerate() {
            if table.capacity == 0 {
                if !table.is_empty() || !table_payloads[index].is_empty() {
                    return Err(ConfigError::InvalidTableRef);
                }
                continue;
            }
            if table.entry_size as usize != Self::table_entry_size(kind) {
                return Err(ConfigError::InvalidTableRef);
            }
            let used_bytes = (table.count as usize)
                .checked_mul(Self::table_entry_size(kind))
                .ok_or(ConfigError::ArithmeticOverflow)?;
            if table_payloads[index].len() != used_bytes {
                return Err(ConfigError::InvalidTableRef);
            }
        }

        destination.fill(0);
        destination[..Self::BYTE_LEN].copy_from_slice(&self.to_le_bytes());
        for (index, table) in refs.into_iter().enumerate() {
            let used_bytes = table_payloads[index].len();
            if used_bytes == 0 {
                continue;
            }
            let start = table.offset as usize;
            let end = start
                .checked_add(used_bytes)
                .ok_or(ConfigError::ArithmeticOverflow)?;
            let target = destination
                .get_mut(start..end)
                .ok_or(ConfigError::InvalidTableRef)?;
            target.copy_from_slice(table_payloads[index]);
        }
        self.validate(destination)
    }

    /// Alias used by serializers that conventionally call this operation
    /// `encode_into`.
    #[inline]
    pub fn encode_into(
        &self,
        destination: &mut [u8],
        table_payloads: [&[u8]; KERNEL_DOMAIN_CONFIG_TABLE_COUNT_V1],
    ) -> Result<(), ConfigError> {
        self.encode_fixed(destination, table_payloads)
    }

    /// Decode and validate a complete object in one operation.
    #[inline]
    pub fn decode_and_validate(blob: &[u8]) -> Result<Self, ConfigError> {
        #[cfg(feature = "host-cost-observation")]
        let _cost = crate::support::host_cost::span("config.decode_and_validate");
        #[cfg(feature = "host-cost-observation")]
        crate::support::host_cost::count("config.decode_input_bytes", blob.len());
        let config = Self::from_le_bytes(blob).ok_or(ConfigError::InvalidHeader)?;
        config.validate(blob)?;
        Ok(config)
    }

    #[must_use]
    pub const fn table(self, kind: ConfigTableKindV1) -> ConfigTableRefV1 {
        match kind {
            ConfigTableKindV1::PolicyModules => self.policy_modules,
            ConfigTableKindV1::ScheduledUpdates => self.scheduled_updates,
            ConfigTableKindV1::FunctionModules => self.function_modules,
            ConfigTableKindV1::FunctionKCalls => self.function_kcalls,
            ConfigTableKindV1::KCallSecurity => self.kcall_security,
            ConfigTableKindV1::SecurityModules => self.security_modules,
            ConfigTableKindV1::SystemHooks => self.system_hooks,
            ConfigTableKindV1::ErrorCodes => self.error_codes,
            ConfigTableKindV1::CoreServices => self.core_services,
        }
    }

    #[must_use]
    pub const fn table_entry_size(kind: ConfigTableKindV1) -> usize {
        match kind {
            ConfigTableKindV1::PolicyModules => PolicyModuleActivationV1::BYTE_LEN,
            ConfigTableKindV1::ScheduledUpdates => ScheduledConfigUpdateV1::BYTE_LEN,
            ConfigTableKindV1::FunctionModules => FunctionModuleActivationV1::BYTE_LEN,
            ConfigTableKindV1::FunctionKCalls => FunctionKCallBindingV1::BYTE_LEN,
            ConfigTableKindV1::KCallSecurity => KCallSecurityBindingV1::BYTE_LEN,
            ConfigTableKindV1::SecurityModules => SecurityModuleActivationV1::BYTE_LEN,
            ConfigTableKindV1::SystemHooks => SystemHookBindingV1::BYTE_LEN,
            ConfigTableKindV1::ErrorCodes => ActivatedErrorCodeV1::BYTE_LEN,
            ConfigTableKindV1::CoreServices => CoreServiceBindingV1::BYTE_LEN,
        }
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        let words = [
            self.magic,
            self.version,
            self.header_size,
            self.total_size,
            self.flags,
            self.object_version_lo,
            self.object_version_hi,
            self.trace_level,
            self.reserved0,
        ];
        for (index, word) in words.into_iter().enumerate() {
            write_u32(&mut bytes, index * 4, word);
        }
        bytes[36..52].copy_from_slice(&self.base_kernel_release_ref.to_le_bytes());
        for (index, reference) in [
            self.cost_schedule_ref,
            self.resource_limits_ref,
            self.object_type_directory_ref,
        ]
        .into_iter()
        .enumerate()
        {
            let offset = 52 + index * 16;
            bytes[offset..offset + 16].copy_from_slice(&reference.to_le_bytes());
        }
        let tables = [
            self.policy_modules,
            self.scheduled_updates,
            self.function_modules,
            self.function_kcalls,
            self.kcall_security,
            self.security_modules,
            self.system_hooks,
            self.error_codes,
            self.core_services,
        ];
        for (index, table) in tables.into_iter().enumerate() {
            let offset = 100 + index * CONFIG_TABLE_REF_V1_SIZE;
            bytes[offset..offset + CONFIG_TABLE_REF_V1_SIZE].copy_from_slice(&table.to_le_bytes());
        }
        // The reserved words were initialized to zero in the value; write them
        // explicitly so a future caller cannot accidentally serialize padding.
        for (index, word) in self.reserved.into_iter().enumerate() {
            write_u32(&mut bytes, 244 + index * 4, word);
        }
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let mut words = [0u32; 9];
        for (index, word) in words.iter_mut().enumerate() {
            *word = read_u32(bytes, index * 4)?;
        }
        let mut refs = [ArtifactRefV1::default(); 4];
        for (index, reference) in refs.iter_mut().enumerate() {
            *reference =
                ArtifactRefV1::from_le_bytes(bytes.get(36 + index * 16..52 + index * 16)?)?;
        }
        let mut tables = [ConfigTableRefV1::empty(); TABLE_COUNT];
        for (index, table) in tables.iter_mut().enumerate() {
            *table = ConfigTableRefV1::from_le_bytes(bytes.get(
                100 + index * CONFIG_TABLE_REF_V1_SIZE
                    ..100 + (index + 1) * CONFIG_TABLE_REF_V1_SIZE,
            )?)?;
        }
        let mut reserved = [0u32; 3];
        for (index, word) in reserved.iter_mut().enumerate() {
            *word = read_u32(bytes, 244 + index * 4)?;
        }
        Some(Self {
            magic: words[0],
            version: words[1],
            header_size: words[2],
            total_size: words[3],
            flags: words[4],
            object_version_lo: words[5],
            object_version_hi: words[6],
            trace_level: words[7],
            reserved0: words[8],
            base_kernel_release_ref: KernelReleaseRefV1::new(
                refs[0].artifact_id,
                refs[0].artifact_version,
            ),
            cost_schedule_ref: refs[1],
            resource_limits_ref: refs[2],
            object_type_directory_ref: refs[3],
            policy_modules: tables[0],
            scheduled_updates: tables[1],
            function_modules: tables[2],
            function_kcalls: tables[3],
            kcall_security: tables[4],
            security_modules: tables[5],
            system_hooks: tables[6],
            error_codes: tables[7],
            core_services: tables[8],
            reserved,
        })
    }

    /// Validate the complete fixed-capacity object and all used records.
    #[inline]
    pub fn validate(&self, blob: &[u8]) -> Result<(), ConfigError> {
        #[cfg(feature = "host-cost-observation")]
        let _cost = crate::support::host_cost::span("config.validate");
        #[cfg(feature = "host-cost-observation")]
        crate::support::host_cost::count("config.validate_input_bytes", blob.len());
        if !((self.magic == KERNEL_DOMAIN_CONFIG_V2_MAGIC && self.version == KERNEL_DOMAIN_CONFIG_V2_VERSION)
                || (self.magic == KERNEL_DOMAIN_CONFIG_V4_MAGIC && self.version == KERNEL_DOMAIN_CONFIG_V4_VERSION))
            || self.header_size as usize != Self::BYTE_LEN
            || self.flags != 0
            || self.reserved0 != 0
            || (self.version == 2 && self.reserved.iter().any(|word| *word != 0))
        {
            return Err(ConfigError::InvalidHeader);
        }
        let total_size =
            usize::try_from(self.total_size).map_err(|_| ConfigError::InvalidTotalSize)?;
        if total_size < Self::BYTE_LEN
            || total_size > KERNEL_DOMAIN_CONFIG_V2_MAX_BYTES
            || total_size != blob.len()
            || total_size % 4 != 0
        {
            return Err(ConfigError::InvalidTotalSize);
        }
        if !matches!(
            self.trace_level,
            TRACE_LEVEL_EFFECT_V1 | TRACE_LEVEL_LINEAGE_V1
        ) {
            return Err(ConfigError::InvalidTraceLevel);
        }
        if !self.base_kernel_release_ref.is_valid() {
            return Err(ConfigError::MissingBaseReference);
        }
        for reference in [
            self.cost_schedule_ref,
            self.resource_limits_ref,
            self.object_type_directory_ref,
        ] {
            if !reference.is_valid() {
                return Err(ConfigError::MissingBaseReference);
            }
        }

        let refs = self.table_refs();
        let mut ranges = [(0u32, 0u32); TABLE_COUNT + 1];
        for (index, (kind, table)) in ConfigTableKindV1::ALL.into_iter().zip(refs).enumerate() {
            ranges[index] = validate_table_ref(
                table,
                Self::table_entry_size(kind),
                self.header_size,
                self.total_size,
                blob,
            )?;
        }
        if self.version == KERNEL_DOMAIN_CONFIG_V4_VERSION {
            self.security_builtins(blob, u64::MAX)?;
            ranges[TABLE_COUNT] = (self.reserved[0], self.reserved[0].checked_add(self.reserved[1]).ok_or(ConfigError::ArithmeticOverflow)?);
        }
        for left in 0..ranges.len() {
            for right in (left + 1)..ranges.len() {
                if ranges_overlap(ranges[left], ranges[right]) {
                    return Err(ConfigError::OverlappingTables);
                }
            }
        }

        // Every byte outside the declared fixed-capacity arrays is reserved and
        // must be zero.  This includes alignment gaps and future-proof trailing
        // bytes, preventing two encodings of the same logical configuration.
        // Bounds, unused rows and overlaps were checked above in table order.
        // Sort only the local capacity ranges; wire tables need not be ordered.
        ranges.sort_unstable_by_key(|range| range.0);
        let mut cursor = Self::BYTE_LEN;
        for (start, end) in ranges {
            if (start, end) == (0, 0) {
                continue;
            }
            if blob[cursor..start as usize].iter().any(|byte| *byte != 0) {
                return Err(ConfigError::NonZeroPadding);
            }
            cursor = end as usize;
        }
        if blob[cursor..total_size].iter().any(|byte| *byte != 0) {
            return Err(ConfigError::NonZeroPadding);
        }

        let counts = ReplayTableCountsV1::from_config(self);
        self.validate_records(blob, refs, counts)?;
        Ok(())
    }

    #[must_use]
    fn table_refs(self) -> [ConfigTableRefV1; TABLE_COUNT] {
        [
            self.policy_modules,
            self.scheduled_updates,
            self.function_modules,
            self.function_kcalls,
            self.kcall_security,
            self.security_modules,
            self.system_hooks,
            self.error_codes,
            self.core_services,
        ]
    }

    fn validate_records(
        &self,
        blob: &[u8],
        refs: [ConfigTableRefV1; TABLE_COUNT],
        counts: ReplayTableCountsV1,
    ) -> Result<(), ConfigError> {
        let policy = table_bytes(blob, refs[0])?;
        for (row_index, row) in
            rows(policy, refs[0], PolicyModuleActivationV1::BYTE_LEN)?.enumerate()
        {
            let record = PolicyModuleActivationV1::from_le_bytes(row)
                .ok_or(ConfigError::InvalidRecordEncoding)?;
            if !record.module_ref.is_valid() {
                return Err(ConfigError::InvalidReference);
            }
            // Policy modules are fixed at genesis and therefore cannot be
            // appended or replaced.  Their PolicyID ordering is resolved from
            // the referenced artifact metadata; the config row itself only
            // carries ModuleRef.  Reject duplicate references here while
            // leaving metadata-level ordering to the chain/host validator.
            for previous_row in policy
                .chunks_exact(PolicyModuleActivationV1::BYTE_LEN)
                .take(row_index)
            {
                let previous = PolicyModuleActivationV1::from_le_bytes(previous_row)
                    .ok_or(ConfigError::InvalidRecordEncoding)?;
                if previous.module_ref == record.module_ref {
                    return Err(ConfigError::InvalidRecordOrder);
                }
            }
        }

        let function_modules = table_bytes(blob, refs[2])?;
        let mut function_rows = rows(
            function_modules,
            refs[2],
            FunctionModuleActivationV1::BYTE_LEN,
        )?;
        for (row_index, row) in function_rows.by_ref().enumerate() {
            let record = FunctionModuleActivationV1::from_le_bytes(row)
                .ok_or(ConfigError::InvalidRecordEncoding)?;
            if !record.module_ref.is_valid() {
                return Err(ConfigError::InvalidReference);
            }
            check_slice(
                record.kcall_first,
                record.kcall_count,
                counts.function_kcalls,
            )?;
            for previous_row in function_modules
                .chunks_exact(FunctionModuleActivationV1::BYTE_LEN)
                .take(row_index)
            {
                let previous = FunctionModuleActivationV1::from_le_bytes(previous_row)
                    .ok_or(ConfigError::InvalidRecordEncoding)?;
                if previous.module_ref == record.module_ref {
                    return Err(ConfigError::InvalidRecordOrder);
                }
            }
            // A function module owns one disjoint slice of the flat KCALL
            // table.  Merely checking each slice against the table length is
            // insufficient: overlapping slices would make one binding belong
            // to two modules and would make replay/order dependent.  Keep the
            // check allocation-free by revisiting the bounded rows already
            // decoded in this table.
            let current_end = record
                .kcall_first
                .checked_add(record.kcall_count)
                .ok_or(ConfigError::ArithmeticOverflow)?;
            for previous_row in function_modules
                .chunks_exact(FunctionModuleActivationV1::BYTE_LEN)
                .take(row_index)
            {
                let previous = FunctionModuleActivationV1::from_le_bytes(previous_row)
                    .ok_or(ConfigError::InvalidRecordEncoding)?;
                let previous_end = previous
                    .kcall_first
                    .checked_add(previous.kcall_count)
                    .ok_or(ConfigError::ArithmeticOverflow)?;
                if ranges_overlap_u32(
                    (record.kcall_first, current_end),
                    (previous.kcall_first, previous_end),
                ) {
                    return Err(ConfigError::InvalidRecordOrder);
                }
            }
        }

        let core_bytes = table_bytes(blob, refs[8])?;
        let mut previous_core = None;
        for bytes in core_bytes.chunks_exact(CoreServiceBindingV1::BYTE_LEN) {
            let row =
                CoreServiceBindingV1::from_le_bytes(bytes).ok_or(ConfigError::InvalidHeader)?;
            if !row.is_known() || previous_core.is_some_and(|previous| previous >= row.kcall_id) {
                return Err(ConfigError::InvalidHeader);
            }
            previous_core = Some(row.kcall_id);
            for binding in
                table_bytes(blob, refs[3])?.chunks_exact(FunctionKCallBindingV1::BYTE_LEN)
            {
                if FunctionKCallBindingV1::from_le_bytes(binding)
                    .is_some_and(|function| function.kcall_id == row.kcall_id)
                {
                    return Err(ConfigError::InvalidHeader);
                }
            }
        }
        let function_kcalls = table_bytes(blob, refs[3])?;
        for (row_index, row) in
            rows(function_kcalls, refs[3], FunctionKCallBindingV1::BYTE_LEN)?.enumerate()
        {
            let record = FunctionKCallBindingV1::from_le_bytes(row)
                .ok_or(ConfigError::InvalidRecordEncoding)?;
            if !is_valid_kcall_id(record.kcall_id) || record.handler_export_id == u32::MAX {
                return Err(ConfigError::InvalidRecordOrder);
            }
            for previous_row in function_kcalls
                .chunks_exact(FunctionKCallBindingV1::BYTE_LEN)
                .take(row_index)
            {
                let previous = FunctionKCallBindingV1::from_le_bytes(previous_row)
                    .ok_or(ConfigError::InvalidRecordEncoding)?;
                if previous.kcall_id == record.kcall_id {
                    return Err(ConfigError::InvalidRecordOrder);
                }
            }
        }

        let security_modules = table_bytes(blob, refs[5])?;
        for (row_index, row) in rows(
            security_modules,
            refs[5],
            SecurityModuleActivationV1::BYTE_LEN,
        )?
        .enumerate()
        {
            let record = SecurityModuleActivationV1::from_le_bytes(row)
                .ok_or(ConfigError::InvalidRecordEncoding)?;
            if !record.module_ref.is_valid() {
                return Err(ConfigError::InvalidReference);
            }
            if record.contract_selectable > 1 || record.reserved != [0; 3] {
                return Err(ConfigError::InvalidRecordEncoding);
            }
            for previous_row in security_modules
                .chunks_exact(SecurityModuleActivationV1::BYTE_LEN)
                .take(row_index)
            {
                let previous = SecurityModuleActivationV1::from_le_bytes(previous_row)
                    .ok_or(ConfigError::InvalidRecordEncoding)?;
                if previous.module_ref == record.module_ref {
                    return Err(ConfigError::InvalidRecordOrder);
                }
            }
        }

        let kcall_security = table_bytes(blob, refs[4])?;
        let mut kcall_security_rows =
            rows(kcall_security, refs[4], KCallSecurityBindingV1::BYTE_LEN)?;
        for (row_index, row) in kcall_security_rows.by_ref().enumerate() {
            let record = KCallSecurityBindingV1::from_le_bytes(row)
                .ok_or(ConfigError::InvalidRecordEncoding)?;
            if record.security_module_index >= counts.security_modules {
                return Err(ConfigError::InvalidRecordReference);
            }
            if !is_valid_kcall_id(record.kcall_id) {
                return Err(ConfigError::InvalidRecordOrder);
            }
            // Rows for one KCALL retain their append order (that order is the
            // hook execution order), so we cannot sort by module index.  We
            // still reject duplicate `(KCallID, SecurityModuleIndex)` pairs,
            // including non-adjacent duplicates, with a bounded look-back.
            for previous_row in kcall_security
                .chunks_exact(KCallSecurityBindingV1::BYTE_LEN)
                .take(row_index)
            {
                let previous = KCallSecurityBindingV1::from_le_bytes(previous_row)
                    .ok_or(ConfigError::InvalidRecordEncoding)?;
                if previous.kcall_id == record.kcall_id
                    && previous.security_module_index == record.security_module_index
                {
                    return Err(ConfigError::InvalidRecordOrder);
                }
            }
        }

        let system_hooks = table_bytes(blob, refs[6])?;
        let mut system_hook_rows = rows(system_hooks, refs[6], SystemHookBindingV1::BYTE_LEN)?;
        for (row_index, row) in system_hook_rows.by_ref().enumerate() {
            let record = SystemHookBindingV1::from_le_bytes(row)
                .ok_or(ConfigError::InvalidRecordEncoding)?;
            if !SystemHookBindingV1::is_supported_event(record.event_kind)
                || record.security_module_index >= counts.security_modules
            {
                return Err(ConfigError::InvalidRecordReference);
            }
            // Preserve per-event append order while rejecting duplicate module
            // bindings for the same event.  A duplicate otherwise invokes the
            // same security module twice and is not a distinct semantic hook.
            for previous_row in system_hooks
                .chunks_exact(SystemHookBindingV1::BYTE_LEN)
                .take(row_index)
            {
                let previous = SystemHookBindingV1::from_le_bytes(previous_row)
                    .ok_or(ConfigError::InvalidRecordEncoding)?;
                if previous.event_kind == record.event_kind
                    && previous.security_module_index == record.security_module_index
                {
                    return Err(ConfigError::InvalidRecordOrder);
                }
            }
        }

        let errors = table_bytes(blob, refs[7])?;
        for (row_index, row) in rows(errors, refs[7], ActivatedErrorCodeV1::BYTE_LEN)?.enumerate() {
            let record = ActivatedErrorCodeV1::from_le_bytes(row)
                .ok_or(ConfigError::InvalidRecordEncoding)?;
            if record.error_code == 0 {
                return Err(ConfigError::InvalidRecordOrder);
            }
            for previous_row in errors
                .chunks_exact(ActivatedErrorCodeV1::BYTE_LEN)
                .take(row_index)
            {
                let previous = ActivatedErrorCodeV1::from_le_bytes(previous_row)
                    .ok_or(ConfigError::InvalidRecordEncoding)?;
                if previous.error_code == record.error_code {
                    return Err(ConfigError::InvalidRecordOrder);
                }
            }
        }

        let schedules = table_bytes(blob, refs[1])?;
        // ScheduleSeq is the physical array index, not an ordering constraint
        // on ActivateAtHeight.  Governance may append a height-15 update after
        // an existing height-20 update; replay sorts by (height, sequence).
        let mut schedule_rows = rows(schedules, refs[1], ScheduledConfigUpdateV1::BYTE_LEN)?;
        for row in schedule_rows.by_ref() {
            let record = ScheduledConfigUpdateV1::from_le_bytes(row)
                .ok_or(ConfigError::InvalidRecordEncoding)?;
            record.validate_slices(counts)?;
        }
        // Scheduled rows are an append-only suffix in physical ScheduleSeq
        // order. Activation heights may be out of order, but gaps, overlaps,
        // or uncovered appended rows make the base/scheduled split ambiguous.
        for table in ReplayTableKindV1::ALL {
            replay_base_count_from(
                rows(schedules, refs[1], ScheduledConfigUpdateV1::BYTE_LEN)?.map(|row| {
                    ScheduledConfigUpdateV1::from_le_bytes(row)
                        .ok_or(ConfigError::InvalidRecordEncoding)
                }),
                table,
                counts,
            )?;
        }
        Ok(())
    }
}

/// Counts used when checking timeline slices and replaying updates.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReplayTableCountsV1 {
    pub function_modules: u32,
    pub function_kcalls: u32,
    pub kcall_security: u32,
    pub security_modules: u32,
    pub system_hooks: u32,
    pub error_codes: u32,
}

impl ReplayTableCountsV1 {
    #[must_use]
    pub const fn from_config(config: &KernelDomainConfigV2) -> Self {
        Self {
            function_modules: config.function_modules.count,
            function_kcalls: config.function_kcalls.count,
            kcall_security: config.kcall_security.count,
            security_modules: config.security_modules.count,
            system_hooks: config.system_hooks.count,
            error_codes: config.error_codes.count,
        }
    }
}

/// The six append-only tables selected by timeline slices.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ReplayTableKindV1 {
    FunctionModules = 0,
    FunctionKCalls = 1,
    KCallSecurity = 2,
    SecurityModules = 3,
    SystemHooks = 4,
    ErrorCodes = 5,
}

impl ReplayTableKindV1 {
    const ALL: [Self; 6] = [
        Self::FunctionModules,
        Self::FunctionKCalls,
        Self::KCallSecurity,
        Self::SecurityModules,
        Self::SystemHooks,
        Self::ErrorCodes,
    ];

    #[must_use]
    const fn available(self, counts: ReplayTableCountsV1) -> u32 {
        match self {
            Self::FunctionModules => counts.function_modules,
            Self::FunctionKCalls => counts.function_kcalls,
            Self::KCallSecurity => counts.kcall_security,
            Self::SecurityModules => counts.security_modules,
            Self::SystemHooks => counts.system_hooks,
            Self::ErrorCodes => counts.error_codes,
        }
    }

    #[must_use]
    const fn slice(self, update: ScheduledConfigUpdateV1) -> (u32, u32) {
        match self {
            Self::FunctionModules => (update.function_first, update.function_count),
            Self::FunctionKCalls => (update.function_kcall_first, update.function_kcall_count),
            Self::KCallSecurity => (update.kcall_security_first, update.kcall_security_count),
            Self::SecurityModules => (update.security_first, update.security_count),
            Self::SystemHooks => (update.system_hook_first, update.system_hook_count),
            Self::ErrorCodes => (update.error_first, update.error_count),
        }
    }
}

/// Allocation-free view of the exact rows selected at one block height.
///
/// Rows not covered by the append-only scheduled suffix belong to the base
/// configuration and are always active. Scheduled rows are active exactly when
/// their owning update is due. This preserves sparse selections when a later
/// governance append has an earlier activation height.
#[derive(Clone, Copy, Debug)]
pub struct ReplayPlanV1<'a> {
    updates: &'a [ScheduledConfigUpdateV1],
    block_height: u64,
    base_kernel_release_ref: KernelReleaseRefV1,
    table_counts: ReplayTableCountsV1,
}

impl<'a> ReplayPlanV1<'a> {
    pub fn new(
        updates: &'a [ScheduledConfigUpdateV1],
        block_height: u64,
        base_kernel_release_ref: KernelReleaseRefV1,
        table_counts: ReplayTableCountsV1,
    ) -> Result<Self, ConfigError> {
        validate_replay_timeline(updates, base_kernel_release_ref, table_counts)?;
        Ok(Self {
            updates,
            block_height,
            base_kernel_release_ref,
            table_counts,
        })
    }

    /// Return whether one global table row is active at the selected height.
    pub fn row_is_active(self, table: ReplayTableKindV1, index: u32) -> Result<bool, ConfigError> {
        if index >= table.available(self.table_counts) {
            return Err(ConfigError::SliceOutOfRange);
        }
        for update in self.updates {
            let (first, count) = table.slice(*update);
            let end = first
                .checked_add(count)
                .ok_or(ConfigError::ArithmeticOverflow)?;
            if index >= first && index < end {
                return Ok(update.activate_at_height <= self.block_height);
            }
        }
        Ok(true)
    }

    /// Return the kernel release selected by `(ActivateAtHeight, ScheduleSeq)`.
    #[must_use]
    pub fn kernel_release_ref(self) -> KernelReleaseRefV1 {
        let mut selected = self.base_kernel_release_ref;
        let mut selected_key = None;
        for (schedule_seq, update) in self.updates.iter().enumerate() {
            if update.activate_at_height > self.block_height
                || !update.kernel_release_ref.is_valid()
            {
                continue;
            }
            let key = (update.activate_at_height, schedule_seq);
            if selected_key.is_none_or(|previous| key > previous) {
                selected = update.kernel_release_ref;
                selected_key = Some(key);
            }
        }
        selected
    }

    fn active_count(self, table: ReplayTableKindV1) -> Result<u32, ConfigError> {
        let mut count = replay_base_count(self.updates, table, self.table_counts)?;
        for update in self.updates {
            if update.activate_at_height <= self.block_height {
                count = count
                    .checked_add(table.slice(*update).1)
                    .ok_or(ConfigError::ArithmeticOverflow)?;
            }
        }
        Ok(count)
    }

    fn state(self) -> Result<ReplayStateV1, ConfigError> {
        Ok(ReplayStateV1 {
            kernel_release_ref: self.kernel_release_ref(),
            function_module_count: self.active_count(ReplayTableKindV1::FunctionModules)?,
            function_kcall_count: self.active_count(ReplayTableKindV1::FunctionKCalls)?,
            kcall_security_count: self.active_count(ReplayTableKindV1::KCallSecurity)?,
            security_module_count: self.active_count(ReplayTableKindV1::SecurityModules)?,
            system_hook_count: self.active_count(ReplayTableKindV1::SystemHooks)?,
            error_code_count: self.active_count(ReplayTableKindV1::ErrorCodes)?,
        })
    }
}

/// Small deterministic state produced by timeline replay.  It contains only
/// chain-authoritative references and effective counts; it is not a profile ID
/// and cannot be used as an execution snapshot by itself.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReplayStateV1 {
    pub kernel_release_ref: KernelReleaseRefV1,
    pub function_module_count: u32,
    pub function_kcall_count: u32,
    pub kcall_security_count: u32,
    pub security_module_count: u32,
    pub system_hook_count: u32,
    pub error_code_count: u32,
}

impl ReplayStateV1 {
    #[must_use]
    pub const fn new(base_kernel_release_ref: KernelReleaseRefV1) -> Self {
        Self {
            kernel_release_ref: base_kernel_release_ref,
            function_module_count: 0,
            function_kcall_count: 0,
            kcall_security_count: 0,
            security_module_count: 0,
            system_hook_count: 0,
            error_code_count: 0,
        }
    }
}

/// Append a timeline record without mutating the destination on failure.
pub fn append_scheduled_update(
    updates: &mut [ScheduledConfigUpdateV1],
    current_len: &mut usize,
    update: ScheduledConfigUpdateV1,
    current_height: u64,
    table_counts: ReplayTableCountsV1,
) -> Result<(), ConfigError> {
    if update.activate_at_height <= current_height {
        return Err(ConfigError::HeightNotFuture);
    }
    if *current_len >= updates.len() {
        return Err(ConfigError::CapacityExceeded);
    }
    update.validate_slices(table_counts)?;
    for previous in updates.iter().take(*current_len) {
        if updates_overlap(*previous, update)? {
            return Err(ConfigError::InvalidScheduleOrder);
        }
    }
    updates[*current_len] = update;
    *current_len += 1;
    Ok(())
}

/// Compatibility alias used by governance adapters.
pub fn append_schedule(
    updates: &mut [ScheduledConfigUpdateV1],
    current_len: &mut usize,
    update: ScheduledConfigUpdateV1,
    current_height: u64,
    table_counts: ReplayTableCountsV1,
) -> Result<(), ConfigError> {
    append_scheduled_update(updates, current_len, update, current_height, table_counts)
}

/// Rebase a governance request's batch-relative slices to global table indexes.
///
/// T8 deliberately makes request slice starts relative to the batch supplied by
/// one governance call.  The persisted object uses global array indexes.  This
/// helper performs that relocation without mutating the caller's record and
/// checks both the batch and resulting global bounds.
pub fn rebase_scheduled_update(
    update: ScheduledConfigUpdateV1,
    existing: ReplayTableCountsV1,
    batch: ReplayTableCountsV1,
) -> Result<ScheduledConfigUpdateV1, ConfigError> {
    check_slice(
        update.function_first,
        update.function_count,
        batch.function_modules,
    )?;
    check_slice(
        update.function_kcall_first,
        update.function_kcall_count,
        batch.function_kcalls,
    )?;
    check_slice(
        update.kcall_security_first,
        update.kcall_security_count,
        batch.kcall_security,
    )?;
    check_slice(
        update.security_first,
        update.security_count,
        batch.security_modules,
    )?;
    check_slice(
        update.system_hook_first,
        update.system_hook_count,
        batch.system_hooks,
    )?;
    check_slice(update.error_first, update.error_count, batch.error_codes)?;

    let mut rebased = update;
    rebased.function_first = existing
        .function_modules
        .checked_add(update.function_first)
        .ok_or(ConfigError::ArithmeticOverflow)?;
    rebased.function_kcall_first = existing
        .function_kcalls
        .checked_add(update.function_kcall_first)
        .ok_or(ConfigError::ArithmeticOverflow)?;
    rebased.kcall_security_first = existing
        .kcall_security
        .checked_add(update.kcall_security_first)
        .ok_or(ConfigError::ArithmeticOverflow)?;
    rebased.security_first = existing
        .security_modules
        .checked_add(update.security_first)
        .ok_or(ConfigError::ArithmeticOverflow)?;
    rebased.system_hook_first = existing
        .system_hooks
        .checked_add(update.system_hook_first)
        .ok_or(ConfigError::ArithmeticOverflow)?;
    rebased.error_first = existing
        .error_codes
        .checked_add(update.error_first)
        .ok_or(ConfigError::ArithmeticOverflow)?;
    rebased.validate_slices_against(ReplayTableCountsV1 {
        function_modules: existing
            .function_modules
            .checked_add(batch.function_modules)
            .ok_or(ConfigError::ArithmeticOverflow)?,
        function_kcalls: existing
            .function_kcalls
            .checked_add(batch.function_kcalls)
            .ok_or(ConfigError::ArithmeticOverflow)?,
        kcall_security: existing
            .kcall_security
            .checked_add(batch.kcall_security)
            .ok_or(ConfigError::ArithmeticOverflow)?,
        security_modules: existing
            .security_modules
            .checked_add(batch.security_modules)
            .ok_or(ConfigError::ArithmeticOverflow)?,
        system_hooks: existing
            .system_hooks
            .checked_add(batch.system_hooks)
            .ok_or(ConfigError::ArithmeticOverflow)?,
        error_codes: existing
            .error_codes
            .checked_add(batch.error_codes)
            .ok_or(ConfigError::ArithmeticOverflow)?,
    })?;
    Ok(rebased)
}

/// Relocate batch-local function KCALL slices without partial mutation.
pub fn rebase_function_module_kcall_slices(
    modules: &mut [FunctionModuleActivationV1],
    existing_function_kcalls: u32,
    batch_function_kcalls: u32,
) -> Result<(), ConfigError> {
    for module in modules.iter() {
        check_slice(
            module.kcall_first,
            module.kcall_count,
            batch_function_kcalls,
        )?;
        existing_function_kcalls
            .checked_add(module.kcall_first)
            .ok_or(ConfigError::ArithmeticOverflow)?;
    }
    for module in modules {
        module.kcall_first += existing_function_kcalls;
    }
    Ok(())
}

/// Relocate bindings that explicitly use batch-local security-module indexes.
///
/// Bindings to modules that already existed before the request use global
/// indexes and must not be passed to this helper.
pub fn rebase_security_module_indices(
    kcall_bindings: &mut [KCallSecurityBindingV1],
    system_hooks: &mut [SystemHookBindingV1],
    existing_security_modules: u32,
    batch_security_modules: u32,
) -> Result<(), ConfigError> {
    for index in kcall_bindings
        .iter()
        .map(|binding| binding.security_module_index)
        .chain(
            system_hooks
                .iter()
                .map(|binding| binding.security_module_index),
        )
    {
        if index >= batch_security_modules {
            return Err(ConfigError::SliceOutOfRange);
        }
        existing_security_modules
            .checked_add(index)
            .ok_or(ConfigError::ArithmeticOverflow)?;
    }
    for binding in kcall_bindings {
        binding.security_module_index += existing_security_modules;
    }
    for binding in system_hooks {
        binding.security_module_index += existing_security_modules;
    }
    Ok(())
}

/// Append a governance request after relocating its batch-relative slices.
pub fn append_rebased_scheduled_update(
    updates: &mut [ScheduledConfigUpdateV1],
    current_len: &mut usize,
    update: ScheduledConfigUpdateV1,
    current_height: u64,
    existing: ReplayTableCountsV1,
    batch: ReplayTableCountsV1,
) -> Result<(), ConfigError> {
    let rebased = rebase_scheduled_update(update, existing, batch)?;
    append_scheduled_update(
        updates,
        current_len,
        rebased,
        current_height,
        ReplayTableCountsV1 {
            function_modules: existing
                .function_modules
                .checked_add(batch.function_modules)
                .ok_or(ConfigError::ArithmeticOverflow)?,
            function_kcalls: existing
                .function_kcalls
                .checked_add(batch.function_kcalls)
                .ok_or(ConfigError::ArithmeticOverflow)?,
            kcall_security: existing
                .kcall_security
                .checked_add(batch.kcall_security)
                .ok_or(ConfigError::ArithmeticOverflow)?,
            security_modules: existing
                .security_modules
                .checked_add(batch.security_modules)
                .ok_or(ConfigError::ArithmeticOverflow)?,
            system_hooks: existing
                .system_hooks
                .checked_add(batch.system_hooks)
                .ok_or(ConfigError::ArithmeticOverflow)?,
            error_codes: existing
                .error_codes
                .checked_add(batch.error_codes)
                .ok_or(ConfigError::ArithmeticOverflow)?,
        },
    )
}

/// Replay all updates due at `block_height` in canonical
/// `(ActivateAtHeight, ScheduleSeq)` order.
///
/// `ScheduleSeq` is the physical index in the append-only array.  Appending a
/// record with a lower activation height than an existing record is valid; the
/// sequence number only breaks ties at the same height.  The implementation
/// deliberately avoids allocation (this module is `no_std`) and performs a
/// bounded selection scan over the fixed-capacity input.
pub fn replay_scheduled_updates(
    updates: &[ScheduledConfigUpdateV1],
    block_height: u64,
    base_kernel_release_ref: KernelReleaseRefV1,
    table_counts: ReplayTableCountsV1,
) -> Result<ReplayStateV1, ConfigError> {
    ReplayPlanV1::new(updates, block_height, base_kernel_release_ref, table_counts)?.state()
}

/// Compatibility alias used by host/profile derivation code.
pub fn replay(
    updates: &[ScheduledConfigUpdateV1],
    block_height: u64,
    base_kernel_release_ref: KernelReleaseRefV1,
    table_counts: ReplayTableCountsV1,
) -> Result<ReplayStateV1, ConfigError> {
    replay_scheduled_updates(updates, block_height, base_kernel_release_ref, table_counts)
}

/// Errors returned by strict config decoding/validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigError {
    InvalidHeader,
    InvalidTotalSize,
    InvalidTraceLevel,
    MissingBaseReference,
    InvalidReference,
    InvalidTableRef,
    InvalidRecordReference,
    InvalidRecordEncoding,
    InvalidRecordOrder,
    InvalidScheduleOrder,
    InvalidEventKind,
    OverlappingTables,
    NonZeroPadding,
    HeightNotFuture,
    CapacityExceeded,
    ArithmeticOverflow,
    SliceOutOfRange,
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

/// KCALL identifiers use the non-zero, bit-31-clear namespace from
/// the shared ABI. The config object stores opaque IDs, not handler
/// addresses; rejecting the reserved HCALL/high-bit range here prevents a
/// malformed module binding from being interpreted as a host call.
const fn is_valid_kcall_id(id: u32) -> bool {
    id != 0 && (id & 0x8000_0000) == 0
}

fn check_slice(first: u32, count: u32, available: u32) -> Result<(), ConfigError> {
    let end = first
        .checked_add(count)
        .ok_or(ConfigError::ArithmeticOverflow)?;
    if end > available {
        return Err(ConfigError::SliceOutOfRange);
    }
    Ok(())
}

/// Half-open overlap check for index slices. Empty slices never overlap;
/// callers have already checked the addition for overflow.
fn ranges_overlap_u32(left: (u32, u32), right: (u32, u32)) -> bool {
    left.1 > left.0 && right.1 > right.0 && left.0 < right.1 && right.0 < left.1
}

/// Return whether two timeline records claim any common row in one of the
/// append-only configuration tables.  The checked additions are intentional:
/// malformed records must fail closed instead of wrapping an index and making
/// an apparently disjoint range alias another record.
fn updates_overlap(
    left: ScheduledConfigUpdateV1,
    right: ScheduledConfigUpdateV1,
) -> Result<bool, ConfigError> {
    let slices = [
        (
            (left.function_first, left.function_count),
            (right.function_first, right.function_count),
        ),
        (
            (left.function_kcall_first, left.function_kcall_count),
            (right.function_kcall_first, right.function_kcall_count),
        ),
        (
            (left.kcall_security_first, left.kcall_security_count),
            (right.kcall_security_first, right.kcall_security_count),
        ),
        (
            (left.security_first, left.security_count),
            (right.security_first, right.security_count),
        ),
        (
            (left.system_hook_first, left.system_hook_count),
            (right.system_hook_first, right.system_hook_count),
        ),
        (
            (left.error_first, left.error_count),
            (right.error_first, right.error_count),
        ),
    ];
    for (left_slice, right_slice) in slices {
        let left_end = left_slice
            .0
            .checked_add(left_slice.1)
            .ok_or(ConfigError::ArithmeticOverflow)?;
        let right_end = right_slice
            .0
            .checked_add(right_slice.1)
            .ok_or(ConfigError::ArithmeticOverflow)?;
        if ranges_overlap_u32((left_slice.0, left_end), (right_slice.0, right_end)) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn validate_replay_timeline(
    updates: &[ScheduledConfigUpdateV1],
    base_kernel_release_ref: KernelReleaseRefV1,
    table_counts: ReplayTableCountsV1,
) -> Result<(), ConfigError> {
    if !base_kernel_release_ref.is_valid() {
        return Err(ConfigError::MissingBaseReference);
    }
    for update in updates {
        update.validate_slices(table_counts)?;
    }
    for table in ReplayTableKindV1::ALL {
        replay_base_count(updates, table, table_counts)?;
    }
    Ok(())
}

fn replay_base_count(
    updates: &[ScheduledConfigUpdateV1],
    table: ReplayTableKindV1,
    table_counts: ReplayTableCountsV1,
) -> Result<u32, ConfigError> {
    replay_base_count_from(updates.iter().copied().map(Ok), table, table_counts)
}

fn replay_base_count_from(
    updates: impl Iterator<Item = Result<ScheduledConfigUpdateV1, ConfigError>>,
    table: ReplayTableKindV1,
    table_counts: ReplayTableCountsV1,
) -> Result<u32, ConfigError> {
    let available = table.available(table_counts);
    let mut base = None;
    let mut next = 0;
    for update in updates {
        let (first, count) = table.slice(update?);
        if count == 0 {
            if first != 0 {
                return Err(ConfigError::InvalidScheduleOrder);
            }
            continue;
        }
        let end = first
            .checked_add(count)
            .ok_or(ConfigError::ArithmeticOverflow)?;
        if end > available {
            return Err(ConfigError::SliceOutOfRange);
        }
        if base.is_some() {
            if first != next {
                return Err(ConfigError::InvalidScheduleOrder);
            }
        } else {
            base = Some(first);
        }
        next = end;
    }
    match base {
        Some(base) if next == available => Ok(base),
        Some(_) => Err(ConfigError::InvalidScheduleOrder),
        None => Ok(available),
    }
}

fn validate_table_ref(
    table: ConfigTableRefV1,
    expected_entry_size: usize,
    header_size: u32,
    total_size: u32,
    blob: &[u8],
) -> Result<(u32, u32), ConfigError> {
    if table.capacity == 0 {
        if !table.is_empty() {
            return Err(ConfigError::InvalidTableRef);
        }
        return Ok((0, 0));
    }
    if table.offset < header_size
        || table.offset % 4 != 0
        || table.count > table.capacity
        || table.entry_size as usize != expected_entry_size
    {
        return Err(ConfigError::InvalidTableRef);
    }
    let bytes = table
        .capacity
        .checked_mul(table.entry_size)
        .ok_or(ConfigError::ArithmeticOverflow)?;
    let end = table
        .offset
        .checked_add(bytes)
        .ok_or(ConfigError::ArithmeticOverflow)?;
    if end > total_size || end as usize > blob.len() {
        return Err(ConfigError::InvalidTableRef);
    }
    let used_end = table
        .offset
        .checked_add(
            table
                .count
                .checked_mul(table.entry_size)
                .ok_or(ConfigError::ArithmeticOverflow)?,
        )
        .ok_or(ConfigError::ArithmeticOverflow)?;
    if used_end > end {
        return Err(ConfigError::InvalidTableRef);
    }
    if blob[table.offset as usize..used_end as usize].len()
        != table.count as usize * expected_entry_size
    {
        return Err(ConfigError::InvalidTableRef);
    }
    if blob[used_end as usize..end as usize]
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(ConfigError::NonZeroPadding);
    }
    Ok((table.offset, end))
}

fn table_bytes<'a>(blob: &'a [u8], table: ConfigTableRefV1) -> Result<&'a [u8], ConfigError> {
    if table.capacity == 0 {
        return Ok(&[]);
    }
    let end = table
        .offset
        .checked_add(
            table
                .count
                .checked_mul(table.entry_size)
                .ok_or(ConfigError::ArithmeticOverflow)?,
        )
        .ok_or(ConfigError::ArithmeticOverflow)?;
    blob.get(table.offset as usize..end as usize)
        .ok_or(ConfigError::InvalidTableRef)
}

fn record_at(
    blob: &[u8],
    table: ConfigTableRefV1,
    index: u32,
    expected_size: usize,
) -> Option<&[u8]> {
    if index >= table.count || table.entry_size as usize != expected_size {
        return None;
    }
    let offset = index.checked_mul(table.entry_size)?;
    let start = table.offset.checked_add(offset)? as usize;
    blob.get(start..start.checked_add(expected_size)?)
}

#[must_use]
pub fn policy_module_at(
    blob: &[u8],
    config: KernelDomainConfigV2,
    index: u32,
) -> Option<PolicyModuleActivationV1> {
    PolicyModuleActivationV1::from_le_bytes(record_at(
        blob,
        config.policy_modules,
        index,
        PolicyModuleActivationV1::BYTE_LEN,
    )?)
}

#[must_use]
pub fn scheduled_update_at(
    blob: &[u8],
    config: KernelDomainConfigV2,
    index: u32,
) -> Option<ScheduledConfigUpdateV1> {
    ScheduledConfigUpdateV1::from_le_bytes(record_at(
        blob,
        config.scheduled_updates,
        index,
        ScheduledConfigUpdateV1::BYTE_LEN,
    )?)
}

#[must_use]
pub fn function_module_at(
    blob: &[u8],
    config: KernelDomainConfigV2,
    index: u32,
) -> Option<FunctionModuleActivationV1> {
    FunctionModuleActivationV1::from_le_bytes(record_at(
        blob,
        config.function_modules,
        index,
        FunctionModuleActivationV1::BYTE_LEN,
    )?)
}

#[must_use]
pub fn function_kcall_at(
    blob: &[u8],
    config: KernelDomainConfigV2,
    index: u32,
) -> Option<FunctionKCallBindingV1> {
    FunctionKCallBindingV1::from_le_bytes(record_at(
        blob,
        config.function_kcalls,
        index,
        FunctionKCallBindingV1::BYTE_LEN,
    )?)
}

#[must_use]
pub fn kcall_security_at(
    blob: &[u8],
    config: KernelDomainConfigV2,
    index: u32,
) -> Option<KCallSecurityBindingV1> {
    KCallSecurityBindingV1::from_le_bytes(record_at(
        blob,
        config.kcall_security,
        index,
        KCallSecurityBindingV1::BYTE_LEN,
    )?)
}

#[must_use]
pub fn security_module_at(
    blob: &[u8],
    config: KernelDomainConfigV2,
    index: u32,
) -> Option<SecurityModuleActivationV1> {
    SecurityModuleActivationV1::from_le_bytes(record_at(
        blob,
        config.security_modules,
        index,
        SecurityModuleActivationV1::BYTE_LEN,
    )?)
}

#[must_use]
pub fn system_hook_at(
    blob: &[u8],
    config: KernelDomainConfigV2,
    index: u32,
) -> Option<SystemHookBindingV1> {
    SystemHookBindingV1::from_le_bytes(record_at(
        blob,
        config.system_hooks,
        index,
        SystemHookBindingV1::BYTE_LEN,
    )?)
}

#[must_use]
pub fn activated_error_code_at(
    blob: &[u8],
    config: KernelDomainConfigV2,
    index: u32,
) -> Option<ActivatedErrorCodeV1> {
    ActivatedErrorCodeV1::from_le_bytes(record_at(
        blob,
        config.error_codes,
        index,
        ActivatedErrorCodeV1::BYTE_LEN,
    )?)
}

fn rows<'a>(
    bytes: &'a [u8],
    table: ConfigTableRefV1,
    expected_size: usize,
) -> Result<impl Iterator<Item = &'a [u8]>, ConfigError> {
    if table.capacity == 0 {
        // `ConfigTableRefV1::empty()` deliberately carries entry_size=0 while
        // callers still know the semantic row size.  Treat it as an empty
        // iterator instead of rejecting every otherwise-valid zero-capacity
        // configuration.
        if !table.is_empty() || !bytes.is_empty() {
            return Err(ConfigError::InvalidTableRef);
        }
        return Ok(bytes.chunks_exact(expected_size));
    }
    let expected_bytes = (table.count as usize)
        .checked_mul(expected_size)
        .ok_or(ConfigError::ArithmeticOverflow)?;
    if table.entry_size as usize != expected_size || bytes.len() != expected_bytes {
        return Err(ConfigError::InvalidTableRef);
    }
    Ok(bytes.chunks_exact(expected_size))
}

fn ranges_overlap(left: (u32, u32), right: (u32, u32)) -> bool {
    left.1 > left.0 && right.1 > right.0 && left.0 < right.1 && right.0 < left.1
}

#[cfg(test)]
mod tests {
    use core::cmp::Ordering;
    use std::{vec, vec::Vec};

    use super::*;

    const REF: ArtifactRefV1 = ArtifactRefV1::new(7, 11);
    const REF2: ArtifactRefV1 = ArtifactRefV1::new(8, 11);
    const MODULE_REF: ModuleRefV1 = ModuleRefV1::new(7, 11);
    const MODULE_REF2: ModuleRefV1 = ModuleRefV1::new(8, 11);
    const KERNEL_REF: KernelReleaseRefV1 = KernelReleaseRefV1::new(7, 11);
    const KERNEL_REF2: KernelReleaseRefV1 = KernelReleaseRefV1::new(8, 11);

    // These fixtures keep a canonical header. Retain the old body-validation
    // order and bytewise padding scan as an independent differential oracle.
    fn legacy_body_validation(
        config: KernelDomainConfigV2,
        blob: &[u8],
    ) -> Result<(), ConfigError> {
        let refs = config.table_refs();
        let mut ranges = [(0u32, 0u32); TABLE_COUNT];
        for (index, (kind, table)) in ConfigTableKindV1::ALL.into_iter().zip(refs).enumerate() {
            ranges[index] = validate_table_ref(
                table,
                KernelDomainConfigV2::table_entry_size(kind),
                config.header_size,
                config.total_size,
                blob,
            )?;
        }
        for left in 0..ranges.len() {
            for right in (left + 1)..ranges.len() {
                if ranges_overlap(ranges[left], ranges[right]) {
                    return Err(ConfigError::OverlappingTables);
                }
            }
        }
        for (offset, byte) in blob.iter().enumerate().skip(KernelDomainConfigV2::BYTE_LEN) {
            if !ranges
                .iter()
                .any(|(start, end)| offset >= *start as usize && offset < *end as usize)
                && *byte != 0
            {
                return Err(ConfigError::NonZeroPadding);
            }
        }
        config.validate_records(blob, refs, ReplayTableCountsV1::from_config(&config))
    }

    fn padding_fixture(
        physical_order: &[usize],
        gap: u32,
        used_rows: bool,
    ) -> (KernelDomainConfigV2, Vec<u8>) {
        let mut tables = [ConfigTableRefV1::empty(); TABLE_COUNT];
        let mut cursor = KernelDomainConfigV2::BYTE_LEN as u32 + gap;
        for &index in physical_order {
            let size = KernelDomainConfigV2::table_entry_size(ConfigTableKindV1::ALL[index]);
            let count = u32::from(used_rows && matches!(index, 0 | 8));
            tables[index] = ConfigTableRefV1::new(cursor, count, 2, size as u32);
            cursor += 2 * size as u32 + gap;
        }
        let config = KernelDomainConfigV2::new(
            0,
            KERNEL_REF,
            REF,
            REF2,
            ArtifactRefV1::new(9, 11),
            TRACE_LEVEL_EFFECT_V1,
            tables,
            cursor,
        );
        let mut blob = vec![0; cursor as usize];
        blob[..KernelDomainConfigV2::BYTE_LEN].copy_from_slice(&config.to_le_bytes());
        if tables[0].count != 0 {
            let start = tables[0].offset as usize;
            blob[start..start + PolicyModuleActivationV1::BYTE_LEN].copy_from_slice(
                &PolicyModuleActivationV1 {
                    module_ref: MODULE_REF,
                }
                .to_le_bytes(),
            );
        }
        if tables[8].count != 0 {
            let start = tables[8].offset as usize;
            let binding =
                CoreServiceBindingV1::new(super::super::coin::basic::Service::Split as u32);
            blob[start..start + CoreServiceBindingV1::BYTE_LEN]
                .copy_from_slice(&binding.to_le_bytes());
        }
        (config, blob)
    }

    #[test]
    fn padding_scan_matches_bytewise_oracle_for_layouts_and_each_body_byte() {
        let mut fixtures = vec![
            padding_fixture(&[], 0, false),
            padding_fixture(&[], 4, false),
        ];
        for index in 0..TABLE_COUNT {
            fixtures.push(padding_fixture(&[index], 4, false));
        }
        let mut order: [usize; TABLE_COUNT] = core::array::from_fn(|index| index);
        for _ in 0..TABLE_COUNT {
            for gap in [0, 4] {
                fixtures.push(padding_fixture(&order, gap, true));
            }
            order.rotate_left(1);
        }
        order.reverse();
        fixtures.push(padding_fixture(&order, 4, true));

        for (layout, (config, mut blob)) in fixtures.into_iter().enumerate() {
            assert_eq!(legacy_body_validation(config, &blob), Ok(()));
            assert_eq!(KernelDomainConfigV2::decode_and_validate(&blob), Ok(config));
            for offset in KernelDomainConfigV2::BYTE_LEN..blob.len() {
                blob[offset] ^= 0x80;
                let expected = legacy_body_validation(config, &blob);
                assert_eq!(
                    config.validate(&blob),
                    expected,
                    "layout={layout} offset={offset}"
                );
                assert_eq!(
                    KernelDomainConfigV2::decode_and_validate(&blob).map(|_| ()),
                    expected,
                    "raw layout={layout} offset={offset}"
                );
                blob[offset] ^= 0x80;
            }
        }
    }

    #[test]
    fn padding_scan_preserves_original_error_precedence() {
        // The first table in protocol order is physically last. Its unused
        // row error must still precede an invalid later table reference.
        let (mut config, mut blob) = padding_fixture(&[8, 0], 4, true);
        let unused = config.policy_modules.offset as usize + PolicyModuleActivationV1::BYTE_LEN;
        blob[unused] = 1;
        config.core_services.entry_size = 0;
        blob[..KernelDomainConfigV2::BYTE_LEN].copy_from_slice(&config.to_le_bytes());
        assert_eq!(config.validate(&blob), Err(ConfigError::NonZeroPadding));
        assert_eq!(
            config.validate(&blob),
            legacy_body_validation(config, &blob)
        );
        blob[unused] = 0;
        blob[KernelDomainConfigV2::BYTE_LEN] = 1;
        assert_eq!(config.validate(&blob), Err(ConfigError::InvalidTableRef));
        assert_eq!(
            config.validate(&blob),
            legacy_body_validation(config, &blob)
        );

        // Overlap is rejected before the outside-padding or record checks.
        let (mut config, mut blob) = padding_fixture(&[0, 8], 4, false);
        config.core_services.offset = config.policy_modules.offset;
        blob[..KernelDomainConfigV2::BYTE_LEN].copy_from_slice(&config.to_le_bytes());
        blob[KernelDomainConfigV2::BYTE_LEN] = 1;
        assert_eq!(config.validate(&blob), Err(ConfigError::OverlappingTables));
        assert_eq!(
            config.validate(&blob),
            legacy_body_validation(config, &blob)
        );

        // A malformed used record is inspected only after all padding.
        let (config, mut blob) = padding_fixture(&[0], 4, true);
        let start = config.policy_modules.offset as usize;
        blob[start..start + PolicyModuleActivationV1::BYTE_LEN].fill(0);
        blob[KernelDomainConfigV2::BYTE_LEN] = 1;
        assert_eq!(config.validate(&blob), Err(ConfigError::NonZeroPadding));
        assert_eq!(
            config.validate(&blob),
            legacy_body_validation(config, &blob)
        );
        blob[KernelDomainConfigV2::BYTE_LEN] = 0;
        assert_eq!(config.validate(&blob), Err(ConfigError::InvalidReference));
        assert_eq!(
            config.validate(&blob),
            legacy_body_validation(config, &blob)
        );
    }

    #[test]
    fn padding_scan_checks_maximum_size_boundaries_and_unused_capacity() {
        let (mut config, mut blob) = padding_fixture(&[0], 4, true);
        config.total_size = KERNEL_DOMAIN_CONFIG_V2_MAX_BYTES as u32;
        blob.resize(KERNEL_DOMAIN_CONFIG_V2_MAX_BYTES, 0);
        blob[..KernelDomainConfigV2::BYTE_LEN].copy_from_slice(&config.to_le_bytes());
        assert_eq!(KernelDomainConfigV2::decode_and_validate(&blob), Ok(config));
        let start = config.policy_modules.offset as usize;
        let unused = start + PolicyModuleActivationV1::BYTE_LEN;
        let end = start + 2 * PolicyModuleActivationV1::BYTE_LEN;
        for offset in [
            KernelDomainConfigV2::BYTE_LEN,
            start - 1,
            unused,
            end - 1,
            end,
            blob.len() - 1,
        ] {
            blob[offset] = 1;
            assert_eq!(config.validate(&blob), Err(ConfigError::NonZeroPadding));
            assert_eq!(
                config.validate(&blob),
                legacy_body_validation(config, &blob)
            );
            blob[offset] = 0;
        }
    }

    #[test]
    fn padding_scan_rejects_invalid_ranges_before_slicing() {
        let (original, mut blob) = padding_fixture(&[0], 4, true);
        let start = original.policy_modules.offset;
        let size = PolicyModuleActivationV1::BYTE_LEN as u32;
        for (table, expected) in [
            (
                ConfigTableRefV1::new(KernelDomainConfigV2::BYTE_LEN as u32 - 4, 0, 1, size),
                ConfigError::InvalidTableRef,
            ),
            (
                ConfigTableRefV1::new(start + 1, 0, 1, size),
                ConfigError::InvalidTableRef,
            ),
            (
                ConfigTableRefV1::new(start, 0, u32::MAX, size),
                ConfigError::ArithmeticOverflow,
            ),
            (
                ConfigTableRefV1::new(u32::MAX - 3, 0, 1, size),
                ConfigError::ArithmeticOverflow,
            ),
            (
                ConfigTableRefV1::new(original.total_size, 0, 1, size),
                ConfigError::InvalidTableRef,
            ),
            (
                ConfigTableRefV1::new(start, 3, 2, size),
                ConfigError::InvalidTableRef,
            ),
            (
                ConfigTableRefV1::new(0, 0, 0, size),
                ConfigError::InvalidTableRef,
            ),
        ] {
            let mut config = original;
            config.policy_modules = table;
            blob[..KernelDomainConfigV2::BYTE_LEN].copy_from_slice(&config.to_le_bytes());
            assert_eq!(legacy_body_validation(config, &blob), Err(expected));
            assert_eq!(config.validate(&blob), Err(expected));
            assert_eq!(
                KernelDomainConfigV2::decode_and_validate(&blob),
                Err(expected)
            );
        }
    }

    #[test]
    fn core_exports_are_explicit_canonical_and_reject_retired_header() {
        let id = super::super::coin::basic::Service::Split as u32;
        let binding = CoreServiceBindingV1::new(id);
        assert_eq!(binding.to_le_bytes(), [4, 1, 79, 67, 4, 1, 79, 67]);
        let config = KernelDomainConfigV2 {
            total_size: 384,
            base_kernel_release_ref: KernelReleaseRefV1::new(1, 0),
            cost_schedule_ref: ArtifactRefV1::new(2, 0),
            resource_limits_ref: ArtifactRefV1::new(3, 0),
            object_type_directory_ref: ArtifactRefV1::new(4, 0),
            core_services: ConfigTableRefV1::new(256, 1, 16, 8),
            ..Default::default()
        };
        let empty: &[u8] = &[];
        let bytes = binding.to_le_bytes();
        let mut blob = [0; 384];
        config
            .encode_fixed(
                &mut blob,
                [
                    empty, empty, empty, empty, empty, empty, empty, empty, &bytes,
                ],
            )
            .unwrap();
        assert_eq!(core_service_at(&blob, config, 0), Some(binding));
        assert_eq!(core_service_at(&blob, config, 1), None);
        let mut old = blob;
        old[..4].copy_from_slice(b"KDCF");
        old[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert!(KernelDomainConfigV2::decode_and_validate(&old).is_err());
        for invalid in [
            CoreServiceBindingV1 {
                kcall_id: id,
                export_id: 0,
            },
            CoreServiceBindingV1::new(0x1234),
        ] {
            let mut malformed = blob;
            malformed[256..264].copy_from_slice(&invalid.to_le_bytes());
            assert!(KernelDomainConfigV2::decode_and_validate(&malformed).is_err());
        }
        let mut duplicate = blob;
        duplicate[232..236].copy_from_slice(&2u32.to_le_bytes());
        duplicate[264..272].copy_from_slice(&bytes);
        assert!(KernelDomainConfigV2::decode_and_validate(&duplicate).is_err());
    }

    #[test]
    fn fixed_record_sizes_and_little_endian_round_trip() {
        assert_eq!(PolicyModuleActivationV1::BYTE_LEN, 16);
        assert_eq!(FunctionModuleActivationV1::BYTE_LEN, 24);
        assert_eq!(FunctionKCallBindingV1::BYTE_LEN, 8);
        assert_eq!(KCallSecurityBindingV1::BYTE_LEN, 12);
        assert_eq!(SecurityModuleActivationV1::BYTE_LEN, 20);
        assert_eq!(SystemHookBindingV1::BYTE_LEN, 12);
        assert_eq!(ActivatedErrorCodeV1::BYTE_LEN, 12);
        assert_eq!(ScheduledConfigUpdateV1::BYTE_LEN, 72);

        let update = ScheduledConfigUpdateV1 {
            activate_at_height: 0x1122_3344_5566_7788,
            kernel_release_ref: KERNEL_REF,
            function_first: 1,
            function_count: 2,
            ..ScheduledConfigUpdateV1::default()
        };
        let bytes = update.to_le_bytes();
        assert_eq!(&bytes[..8], &0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(ScheduledConfigUpdateV1::from_le_bytes(&bytes), Some(update));

        let security = SecurityModuleActivationV1::new(MODULE_REF, true);
        let encoded = security.to_le_bytes();
        assert_eq!(encoded.len(), 20);
        assert_eq!(
            SecurityModuleActivationV1::from_le_bytes(&encoded),
            Some(security)
        );
    }

    #[test]
    fn append_requires_strictly_future_height_and_preserves_on_failure() {
        let mut updates = [ScheduledConfigUpdateV1::default(); 2];
        let mut len = 0;
        let counts = ReplayTableCountsV1::default();
        let invalid = ScheduledConfigUpdateV1::with_height(4);
        assert_eq!(
            append_scheduled_update(&mut updates, &mut len, invalid, 4, counts),
            Err(ConfigError::HeightNotFuture)
        );
        assert_eq!(len, 0);
        let valid = ScheduledConfigUpdateV1::with_height(5);
        append_scheduled_update(&mut updates, &mut len, valid, 4, counts).unwrap();
        assert_eq!(len, 1);
        // A later append may target an earlier (but still future) height.  The
        // physical index is ScheduleSeq and only breaks same-height ties.
        let earlier = ScheduledConfigUpdateV1::with_height(3);
        append_scheduled_update(&mut updates, &mut len, earlier, 1, counts).unwrap();
        assert_eq!(len, 2);
    }

    #[test]
    fn replay_applies_due_updates_in_height_then_sequence_order() {
        let mut first = ScheduledConfigUpdateV1::with_height(10);
        first.kernel_release_ref = KERNEL_REF;
        first.function_count = 1;
        let mut second = ScheduledConfigUpdateV1::with_height(10);
        second.kernel_release_ref = KERNEL_REF2;
        second.security_count = 1;
        let counts = ReplayTableCountsV1 {
            function_modules: 1,
            security_modules: 1,
            ..ReplayTableCountsV1::default()
        };
        let state = replay_scheduled_updates(&[first, second], 10, KERNEL_REF, counts).unwrap();
        assert_eq!(state.kernel_release_ref, KERNEL_REF2);
        assert_eq!(state.function_module_count, 1);
        assert_eq!(state.security_module_count, 1);
        let before = replay_scheduled_updates(&[first], 9, KERNEL_REF, counts).unwrap();
        assert_eq!(before.kernel_release_ref, KERNEL_REF);
        assert_eq!(before.function_module_count, 0);

        // Height ordering takes precedence over append order.  `earlier` is
        // physically second but must become active before `later`.
        let mut later = ScheduledConfigUpdateV1::with_height(20);
        later.kernel_release_ref = KERNEL_REF;
        later.function_count = 1;
        let mut earlier = ScheduledConfigUpdateV1::with_height(15);
        earlier.kernel_release_ref = KERNEL_REF2;
        earlier.security_count = 1;
        let counts = ReplayTableCountsV1 {
            function_modules: 1,
            security_modules: 1,
            ..ReplayTableCountsV1::default()
        };
        let at_14 = replay_scheduled_updates(&[later, earlier], 14, KERNEL_REF, counts).unwrap();
        assert_eq!(at_14.kernel_release_ref, KERNEL_REF);
        assert_eq!(at_14.function_module_count, 0);
        let at_15 = replay_scheduled_updates(&[later, earlier], 15, KERNEL_REF, counts).unwrap();
        assert_eq!(at_15.kernel_release_ref, KERNEL_REF2);
        assert_eq!(at_15.function_module_count, 0);
        assert_eq!(at_15.security_module_count, 1);
        let at_20 = replay_scheduled_updates(&[later, earlier], 20, KERNEL_REF, counts).unwrap();
        assert_eq!(at_20.kernel_release_ref, KERNEL_REF);
        assert_eq!(at_20.function_module_count, 1);
        assert_eq!(at_20.security_module_count, 1);
    }

    #[test]
    fn replay_plan_preserves_sparse_rows_selected_by_height() {
        let later = ScheduledConfigUpdateV1 {
            activate_at_height: 20,
            kernel_release_ref: KERNEL_REF,
            function_first: 1,
            function_count: 1,
            ..ScheduledConfigUpdateV1::default()
        };
        let earlier = ScheduledConfigUpdateV1 {
            activate_at_height: 15,
            kernel_release_ref: KERNEL_REF2,
            function_first: 2,
            function_count: 1,
            ..ScheduledConfigUpdateV1::default()
        };
        let counts = ReplayTableCountsV1 {
            function_modules: 3,
            ..ReplayTableCountsV1::default()
        };
        let updates = [later, earlier];
        let plan = ReplayPlanV1::new(&updates, 15, KERNEL_REF, counts).unwrap();
        assert_eq!(
            [0, 1, 2].map(|index| {
                plan.row_is_active(ReplayTableKindV1::FunctionModules, index)
                    .unwrap()
            }),
            [true, false, true]
        );
        assert_eq!(plan.kernel_release_ref(), KERNEL_REF2);
        assert_eq!(
            replay_scheduled_updates(&updates, 15, KERNEL_REF, counts)
                .unwrap()
                .function_module_count,
            2
        );
    }

    #[test]
    fn nested_batch_rebase_is_atomic() {
        let mut modules = [FunctionModuleActivationV1 {
            module_ref: MODULE_REF,
            kcall_first: 1,
            kcall_count: 1,
        }];
        rebase_function_module_kcall_slices(&mut modules, 5, 2).unwrap();
        assert_eq!(modules[0].kcall_first, 6);

        let mut kcall_bindings = [KCallSecurityBindingV1 {
            kcall_id: 7,
            security_module_index: 1,
            module_config_index: 0,
        }];
        let mut system_hooks = [SystemHookBindingV1 {
            event_kind: SYSTEM_HOOK_CALL_ENTER_V1,
            security_module_index: 0,
            module_config_index: 0,
        }];
        rebase_security_module_indices(&mut kcall_bindings, &mut system_hooks, 7, 2).unwrap();
        assert_eq!(kcall_bindings[0].security_module_index, 8);
        assert_eq!(system_hooks[0].security_module_index, 7);

        let mut invalid = [FunctionModuleActivationV1 {
            module_ref: MODULE_REF2,
            kcall_first: 2,
            kcall_count: 1,
        }];
        let snapshot = invalid;
        assert_eq!(
            rebase_function_module_kcall_slices(&mut invalid, 5, 2),
            Err(ConfigError::SliceOutOfRange)
        );
        assert_eq!(invalid, snapshot);
    }

    #[test]
    fn empty_capacity_is_canonical_and_nonzero_reserved_is_rejected() {
        let table = ConfigTableRefV1::empty();
        assert_eq!(table.to_le_bytes(), [0; 16]);
        let mut security = SecurityModuleActivationV1::new(MODULE_REF, false);
        security.reserved[0] = 1;
        assert_eq!(
            security.to_le_bytes()[17],
            1,
            "reserved bytes stay visible to strict validators"
        );
    }

    #[test]
    fn header_codec_round_trips_without_using_rust_padding() {
        let mut config = KernelDomainConfigV2 {
            base_kernel_release_ref: KERNEL_REF,
            cost_schedule_ref: REF,
            resource_limits_ref: REF,
            object_type_directory_ref: REF,
            policy_modules: ConfigTableRefV1::new(256, 1, 2, 16),
            ..KernelDomainConfigV2::default()
        };
        config.total_size = 288;
        config = config.with_object_version(0x1122_3344_5566_7788);
        let bytes = config.to_le_bytes();
        assert_eq!(bytes.len(), 256);
        let decoded = KernelDomainConfigV2::from_le_bytes(&bytes).unwrap();
        assert_eq!(decoded, config);
        assert_eq!(decoded.object_version(), 0x1122_3344_5566_7788);
    }

    #[test]
    fn fixed_encoder_zeroes_unused_rows_and_round_trips() {
        let config = KernelDomainConfigV2 {
            base_kernel_release_ref: KERNEL_REF,
            cost_schedule_ref: REF,
            resource_limits_ref: REF,
            object_type_directory_ref: REF,
            policy_modules: ConfigTableRefV1::new(256, 1, 2, 16),
            total_size: 288,
            ..KernelDomainConfigV2::default()
        };
        let policy = PolicyModuleActivationV1 {
            module_ref: MODULE_REF,
        }
        .to_le_bytes();
        let empty: &[u8] = &[];
        let mut blob = [0xA5u8; 288];
        config
            .encode_fixed(
                &mut blob,
                [
                    &policy[..],
                    empty,
                    empty,
                    empty,
                    empty,
                    empty,
                    empty,
                    empty,
                    empty,
                ],
            )
            .unwrap();
        assert_eq!(KernelDomainConfigV2::decode_and_validate(&blob), Ok(config));
        assert!(blob[272..].iter().all(|byte| *byte == 0));
        blob[287] = 1;
        assert_eq!(
            KernelDomainConfigV2::decode_and_validate(&blob),
            Err(ConfigError::NonZeroPadding)
        );
    }

    #[test]
    fn duplicate_and_reserved_kcall_ids_are_rejected() {
        assert!(!is_valid_kcall_id(0));
        assert!(!is_valid_kcall_id(0x8000_0001));
        assert!(is_valid_kcall_id(1));

        let left = ScheduledConfigUpdateV1 {
            function_first: 0,
            function_count: 1,
            ..ScheduledConfigUpdateV1::with_height(10)
        };
        let right = ScheduledConfigUpdateV1 {
            function_first: 1,
            function_count: 1,
            ..ScheduledConfigUpdateV1::with_height(11)
        };
        assert_eq!(updates_overlap(left, right), Ok(false));
        let overlap = ScheduledConfigUpdateV1 {
            function_first: 0,
            function_count: 1,
            ..ScheduledConfigUpdateV1::with_height(12)
        };
        assert_eq!(updates_overlap(left, overlap), Ok(true));
    }

    #[test]
    fn append_tables_keep_governance_order_but_reject_duplicate_ids() {
        let first = FunctionKCallBindingV1 {
            kcall_id: 2,
            handler_export_id: 0,
        }
        .to_le_bytes();
        let second = FunctionKCallBindingV1 {
            kcall_id: 1,
            handler_export_id: 1,
        }
        .to_le_bytes();
        let mut payload = [0u8; FUNCTION_KCALL_BINDING_V1_SIZE * 2];
        payload[..8].copy_from_slice(&first);
        payload[8..].copy_from_slice(&second);
        let config = KernelDomainConfigV2 {
            base_kernel_release_ref: KERNEL_REF,
            cost_schedule_ref: REF,
            resource_limits_ref: REF,
            object_type_directory_ref: REF,
            function_kcalls: ConfigTableRefV1::new(256, 2, 2, 8),
            total_size: 272,
            ..KernelDomainConfigV2::default()
        };
        let empty: &[u8] = &[];
        let mut blob = [0u8; 272];
        config
            .encode_fixed(
                &mut blob,
                [
                    empty, empty, empty, &payload, empty, empty, empty, empty, empty,
                ],
            )
            .unwrap();

        let duplicate = FunctionKCallBindingV1 {
            kcall_id: 2,
            handler_export_id: 9,
        }
        .to_le_bytes();
        payload[8..].copy_from_slice(&duplicate);
        let mut duplicate_blob = [0u8; 272];
        assert_eq!(
            config.encode_fixed(
                &mut duplicate_blob,
                [
                    empty, empty, empty, &payload, empty, empty, empty, empty, empty
                ]
            ),
            Err(ConfigError::InvalidRecordOrder)
        );
    }

    #[test]
    fn append_rejects_reusing_an_existing_global_slice() {
        let counts = ReplayTableCountsV1 {
            function_modules: 1,
            ..ReplayTableCountsV1::default()
        };
        let mut updates = [ScheduledConfigUpdateV1::with_height(0); 2];
        let mut len = 0;
        let first = ScheduledConfigUpdateV1 {
            activate_at_height: 10,
            function_first: 0,
            function_count: 1,
            ..ScheduledConfigUpdateV1::default()
        };
        append_scheduled_update(&mut updates, &mut len, first, 0, counts).unwrap();
        let snapshot = updates;
        let duplicate = ScheduledConfigUpdateV1 {
            activate_at_height: 20,
            function_first: 0,
            function_count: 1,
            ..ScheduledConfigUpdateV1::default()
        };
        assert_eq!(
            append_scheduled_update(&mut updates, &mut len, duplicate, 0, counts),
            Err(ConfigError::InvalidScheduleOrder)
        );
        assert_eq!(updates, snapshot);
        assert_eq!(len, 1);
    }

    #[test]
    fn system_hook_rejects_kcall_request_event() {
        assert!(SystemHookBindingV1::is_supported_event(
            SYSTEM_HOOK_CALL_ENTER_V1
        ));
        assert!(SystemHookBindingV1::is_supported_event(
            SYSTEM_HOOK_TX_EFFECT_CHECK_V1
        ));
        assert!(!SystemHookBindingV1::is_supported_event(2));
    }

    #[test]
    fn ordering_is_lexicographic_for_artifact_refs() {
        assert_eq!(REF.cmp(&REF2), Ordering::Less);
        assert_eq!(MODULE_REF.cmp(&MODULE_REF2), Ordering::Less);
        assert_eq!(KERNEL_REF.cmp(&KERNEL_REF2), Ordering::Less);
    }
}

/// Read one explicitly configured Core service row.
pub fn core_service_at(
    blob: &[u8],
    config: KernelDomainConfigV2,
    index: u32,
) -> Option<CoreServiceBindingV1> {
    if index >= config.core_services.count {
        return None;
    }
    let offset = config
        .core_services
        .offset
        .checked_add(index.checked_mul(CoreServiceBindingV1::BYTE_LEN as u32)?)?
        as usize;
    CoreServiceBindingV1::from_le_bytes(blob.get(offset..offset + CoreServiceBindingV1::BYTE_LEN)?)
}
