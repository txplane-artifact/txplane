//! Versioned security-provider activation, resolved Profile rows and Kernel exports.
//!
//! Activation V2 is used only by the explicitly versioned provider configuration.
//! Consumers must not reinterpret existing SecurityModuleActivationV1 records.
//! No PC, runtime address, Host pointer or decision is persisted here. Builtin
//! identities resolve against the CURRENT KernelRelease export directory;
//! independent identities resolve against their exact ModuleRef.

use crate::protocol::stable_v1::records::artifact::ModuleRefV1;

pub const SECURITY_PROVIDER_ACTIVATION_VERSION: u32 = 2;
pub const KERNEL_BUILTIN: u32 = 1;
pub const SECURITY_MODULE: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecurityProviderActivationV2 {
    pub version: u32,
    pub row_size: u32,
    pub module_id: u32,
    pub provider_kind: u32,
    pub rule_contract_version: u32,
    pub contract_selectable: u32,
    pub artifact_id_lo: u32,
    pub artifact_id_hi: u32,
    pub artifact_version_lo: u32,
    pub artifact_version_hi: u32,
    pub builtin_config_first: u32,
    pub builtin_config_count: u32,
}
impl SecurityProviderActivationV2 {
    pub const BYTE_LEN: usize = 48;
    #[inline]
    pub fn module_ref(self) -> ModuleRefV1 {
        ModuleRefV1::new(
            u64::from(self.artifact_id_lo) | (u64::from(self.artifact_id_hi) << 32),
            u64::from(self.artifact_version_lo) | (u64::from(self.artifact_version_hi) << 32),
        )
    }
    /// Geometry only. Export existence, contract/config compatibility, allowed
    /// errors, scopes and governance authority must be checked by admission.
    #[inline]
    pub fn valid_shape(self, config_capacity: u32) -> bool {
        if self.version != SECURITY_PROVIDER_ACTIVATION_VERSION
            || self.row_size != Self::BYTE_LEN as u32
            || self.module_id == 0
            || self.module_id == u32::MAX
            || self.rule_contract_version == 0
            || self.contract_selectable > 1
        {
            return false;
        }
        match self.provider_kind {
            KERNEL_BUILTIN => {
                self.module_ref() == ModuleRefV1::default()
                    && (self.builtin_config_count != 0 || self.builtin_config_first == 0)
                    && self
                        .builtin_config_first
                        .checked_add(self.builtin_config_count)
                        .is_some_and(|end| end <= config_capacity)
            }
            SECURITY_MODULE => {
                self.module_ref().is_valid()
                    && self.builtin_config_first == 0
                    && self.builtin_config_count == 0
            }
            _ => false,
        }
    }
    #[inline]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0; Self::BYTE_LEN];
        for (chunk, value) in bytes.chunks_exact_mut(4).zip([
            self.version,
            self.row_size,
            self.module_id,
            self.provider_kind,
            self.rule_contract_version,
            self.contract_selectable,
            self.artifact_id_lo,
            self.artifact_id_hi,
            self.artifact_version_lo,
            self.artifact_version_hi,
            self.builtin_config_first,
            self.builtin_config_count,
        ]) {
            chunk.copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }
    #[inline]
    pub fn from_le_bytes(bytes: &[u8], config_capacity: u32) -> Option<Self> {
        if bytes.len() != Self::BYTE_LEN {
            return None;
        }
        let word =
            |i: usize| u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().expect("fixed row"));
        let value = Self {
            version: word(0),
            row_size: word(1),
            module_id: word(2),
            provider_kind: word(3),
            rule_contract_version: word(4),
            contract_selectable: word(5),
            artifact_id_lo: word(6),
            artifact_id_hi: word(7),
            artifact_version_lo: word(8),
            artifact_version_hi: word(9),
            builtin_config_first: word(10),
            builtin_config_count: word(11),
        };
        value.valid_shape(config_capacity).then_some(value)
    }
}

/// Canonical order gives one provider per ModuleID, never builtin-first fallback.
/// POLICY/FUNCTION identity conflicts and the actual config rows are checked by
/// the containing configuration's admission, not inferred from this directory.
#[inline]
pub fn valid_provider_directory(
    rows: &[SecurityProviderActivationV2],
    config_capacity: u32,
) -> bool {
    rows.iter().all(|row| row.valid_shape(config_capacity))
        && rows
            .windows(2)
            .all(|pair| pair[0].module_id < pair[1].module_id)
}
const _: () = {
    assert!(core::mem::size_of::<SecurityProviderActivationV2>() == 48);
    assert!(core::mem::align_of::<SecurityProviderActivationV2>() == 4);
    assert!(core::mem::offset_of!(SecurityProviderActivationV2, artifact_id_lo) == 24);
    assert!(core::mem::offset_of!(SecurityProviderActivationV2, builtin_config_first) == 40);
};

#[cfg(test)]
mod tests {
    use super::*;
    fn builtin() -> SecurityProviderActivationV2 {
        SecurityProviderActivationV2 {
            version: 2,
            row_size: 48,
            module_id: 31,
            provider_kind: KERNEL_BUILTIN,
            rule_contract_version: 1,
            contract_selectable: 1,
            builtin_config_count: 2,
            ..Default::default()
        }
    }
    #[test]
    fn persistent_golden_is_not_a_runtime_pointer_or_a_v1_module_record() {
        let expected = [
            2, 0, 0, 0, 48, 0, 0, 0, 31, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0,
        ];
        assert_eq!(builtin().to_le_bytes(), expected);
        assert_eq!(
            SecurityProviderActivationV2::from_le_bytes(&expected, 2),
            Some(builtin())
        );
        for len in 0..48 {
            assert!(SecurityProviderActivationV2::from_le_bytes(&expected[..len], 2).is_none());
        }
        assert!(SecurityProviderActivationV2::from_le_bytes(&expected, 1).is_none());
        let mut legacy = expected;
        legacy[0] = 1;
        assert!(SecurityProviderActivationV2::from_le_bytes(&legacy, 2).is_none());
    }
    #[test]
    fn provider_kinds_cannot_reinterpret_each_others_identity_or_configuration() {
        let b = builtin();
        for bad in [
            SecurityProviderActivationV2 {
                provider_kind: 0,
                ..b
            },
            SecurityProviderActivationV2 {
                provider_kind: 3,
                ..b
            },
            SecurityProviderActivationV2 {
                artifact_id_lo: 1,
                ..b
            },
            SecurityProviderActivationV2 {
                artifact_version_hi: 1,
                ..b
            },
            SecurityProviderActivationV2 {
                builtin_config_first: u32::MAX,
                ..b
            },
            SecurityProviderActivationV2 {
                contract_selectable: 2,
                ..b
            },
        ] {
            assert!(!bad.valid_shape(u32::MAX));
        }
        let module = SecurityProviderActivationV2 {
            provider_kind: SECURITY_MODULE,
            module_id: 32,
            artifact_id_lo: 7,
            artifact_version_hi: 1,
            builtin_config_count: 0,
            ..b
        };
        assert_eq!(module.module_ref(), ModuleRefV1::new(7, 1 << 32));
        assert!(module.valid_shape(0));
        assert!(!SecurityProviderActivationV2 {
            builtin_config_count: 1,
            ..module
        }
        .valid_shape(1));
        assert!(valid_provider_directory(&[b, module], 2));
        assert!(!valid_provider_directory(&[module, b], 2));
        assert!(!valid_provider_directory(
            &[
                b,
                SecurityProviderActivationV2 {
                    module_id: b.module_id,
                    ..module
                }
            ],
            2
        ));
    }
}

/// Explicitly versioned resolved provider row in ExecutionProfile V6. References
/// are one-based indexes; a builtin never occupies a loaded-module table row.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecurityProviderV1 {
    pub version: u32,
    pub row_size: u32,
    pub module_id: u32,
    pub provider_kind: u32,
    pub module_descriptor_ref: u32,
    pub abi_version: u32,
    pub hook_mask: u32,
    pub fact_mask: u32,
    pub rule_contract_version: u32,
    pub contract_selectable: u32,
    pub config_first: u32,
    pub config_count: u32,
    pub config_schema_version: u32,
    pub semantic_position: u32,
    pub reserved: [u32; 2],
}
pub const SEMANTIC_KERNEL_BUILTIN: u32 = 1;
pub const SEMANTIC_KERNEL_MODULE: u32 = 2;
pub const SEMANTIC_HOST_REFERENCE: u32 = 3;
pub const BUILTIN_EXPORT_SECTION: &str = ".txplane.builtin_security_exports";
pub const BUILTIN_ERROR_SECTION: &str = ".txplane.builtin_security_errors";
pub const MODULE_FACTS_SECTION: &str = ".txplane.security_facts";
pub const KERNEL_SECURITY_ABI_SECTION: &str = ".txplane.security_abi";
impl SecurityProviderV1 {
    pub const BYTE_LEN: usize = 64;
    #[inline]
    pub fn valid_shape(self) -> bool {
        self.version == 1
            && self.row_size == Self::BYTE_LEN as u32
            && self.module_id != 0
            && self.module_id != u32::MAX
            && self.abi_version == super::borrowed::SECURITY_HOOK_ABI_V4
            && self.rule_contract_version != 0
            && self.contract_selectable <= 1
            && valid_fact_requirements(self.hook_mask, self.fact_mask)
            && self.config_first.checked_add(self.config_count).is_some()
            && (self.config_count != 0 || self.config_first == 0)
            && self.reserved == [0; 2]
            && match self.provider_kind {
                KERNEL_BUILTIN => {
                    self.module_descriptor_ref == 0
                        && matches!(
                            self.semantic_position,
                            SEMANTIC_KERNEL_BUILTIN | SEMANTIC_HOST_REFERENCE
                        )
                }
                SECURITY_MODULE => {
                    self.module_descriptor_ref != 0
                        && self.semantic_position == SEMANTIC_KERNEL_MODULE
                }
                _ => false,
            }
    }
    #[inline]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        encode_words([
            self.version,
            self.row_size,
            self.module_id,
            self.provider_kind,
            self.module_descriptor_ref,
            self.abi_version,
            self.hook_mask,
            self.fact_mask,
            self.rule_contract_version,
            self.contract_selectable,
            self.config_first,
            self.config_count,
            self.config_schema_version,
            self.semantic_position,
            self.reserved[0],
            self.reserved[1],
        ])
    }
    #[inline]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let w = decode_words(bytes)?;
        let row = Self {
            version: w[0],
            row_size: w[1],
            module_id: w[2],
            provider_kind: w[3],
            module_descriptor_ref: w[4],
            abi_version: w[5],
            hook_mask: w[6],
            fact_mask: w[7],
            rule_contract_version: w[8],
            contract_selectable: w[9],
            config_first: w[10],
            config_count: w[11],
            config_schema_version: w[12],
            semantic_position: w[13],
            reserved: [w[14], w[15]],
        };
        row.valid_shape().then_some(row)
    }
}
/// KernelRelease-bound declaration, emitted beside the typed registry from the
/// same declaration. Error references index the adjacent u32 error directory.
/// No address or executable pointer is an exported admission fact.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BuiltinSecurityExportV1 {
    pub version: u32,
    pub row_size: u32,
    pub module_id: u32,
    pub rule_contract_version: u32,
    pub hook_mask: u32,
    pub fact_mask: u32,
    pub config_schema_version: u32,
    pub config_min_bytes: u32,
    pub config_max_bytes: u32,
    pub error_code_first: u32,
    pub error_code_count: u32,
    pub contract_selectable: u32,
    pub semantic_position: u32,
    pub reserved: [u32; 3],
}
impl BuiltinSecurityExportV1 {
    pub const BYTE_LEN: usize = 64;
    #[inline]
    pub fn valid_shape(self) -> bool {
        self.version == 1
            && self.row_size == Self::BYTE_LEN as u32
            && self.module_id != 0
            && self.module_id != u32::MAX
            && self.rule_contract_version != 0
            && self.contract_selectable <= 1
            && valid_fact_requirements(self.hook_mask, self.fact_mask)
            && self.config_min_bytes <= self.config_max_bytes
            && self
                .error_code_first
                .checked_add(self.error_code_count)
                .is_some()
            && (self.error_code_count != 0 || self.error_code_first == 0)
            && matches!(
                self.semantic_position,
                SEMANTIC_KERNEL_BUILTIN | SEMANTIC_HOST_REFERENCE
            )
            && self.reserved == [0; 3]
    }
    #[inline]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        encode_words([
            self.version,
            self.row_size,
            self.module_id,
            self.rule_contract_version,
            self.hook_mask,
            self.fact_mask,
            self.config_schema_version,
            self.config_min_bytes,
            self.config_max_bytes,
            self.error_code_first,
            self.error_code_count,
            self.contract_selectable,
            self.semantic_position,
            self.reserved[0],
            self.reserved[1],
            self.reserved[2],
        ])
    }
    #[inline]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let w = decode_words(bytes)?;
        let row = Self {
            version: w[0],
            row_size: w[1],
            module_id: w[2],
            rule_contract_version: w[3],
            hook_mask: w[4],
            fact_mask: w[5],
            config_schema_version: w[6],
            config_min_bytes: w[7],
            config_max_bytes: w[8],
            error_code_first: w[9],
            error_code_count: w[10],
            contract_selectable: w[11],
            semantic_position: w[12],
            reserved: [w[13], w[14], w[15]],
        };
        row.valid_shape().then_some(row)
    }
}
#[inline]
pub fn valid_fact_requirements(hooks: u32, facts: u32) -> bool {
    use super::borrowed::*;
    hooks != 0
        && hooks & !7 == 0
        && facts & !(CALL_FACTS | KCALL_FACTS | EFFECT_FACTS) == 0
        && (hooks & super::SECURITY_HOOK_CALL_ENTER != 0 || facts & CALL_FACTS == 0)
        && (hooks & super::SECURITY_HOOK_KCALL_REQUEST != 0 || facts & KCALL_FACTS == 0)
        && (hooks & super::SECURITY_HOOK_TX_EFFECT_CHECK != 0 || facts & EFFECT_FACTS == 0)
}
fn encode_words(words: [u32; 16]) -> [u8; 64] {
    let mut b = [0; 64];
    for (to, w) in b.chunks_exact_mut(4).zip(words) {
        to.copy_from_slice(&w.to_le_bytes());
    }
    b
}
fn decode_words(b: &[u8]) -> Option<[u32; 16]> {
    if b.len() != 64 {
        return None;
    }
    let mut words = [0; 16];
    for (to, from) in words.iter_mut().zip(b.chunks_exact(4)) {
        *to = u32::from_le_bytes(from.try_into().ok()?);
    }
    Some(words)
}
const _: () = {
    assert!(core::mem::size_of::<SecurityProviderV1>() == 64);
    assert!(core::mem::size_of::<BuiltinSecurityExportV1>() == 64);
};
