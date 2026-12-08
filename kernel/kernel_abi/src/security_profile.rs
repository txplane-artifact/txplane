//! Kernel-private resolved security bindings.
//!
//! The canonical directories are part of the shared Stable V1
//! `ExecutionProfileV5`. These records are ordinary Kernel state produced only
//! after that Profile has been decoded and admitted; they have no reservation
//! address, magic, generation or digest of their own.

use crate::gate::{
    KCALL_CALL, KCALL_PANIC, KCALL_RETURN, SECURITY_EVENT_CALL_ENTER, SECURITY_EVENT_KCALL_REQUEST,
    SECURITY_EVENT_TX_EFFECT_CHECK, is_kcall_namespace,
};

pub const SYSTEM_HOOK_MAX_BINDINGS_V1: usize = 8;
pub const KCALL_HOOK_MAX_BINDINGS_V1: usize = 8;
pub const SECURITY_CONFIG_ARENA_CAPACITY_V1: usize =
    txplane_abi::suite::stable_v1::resource_budget::MODULE_CONFIG_BYTES as usize;
pub const ERROR_CLASS_SEMANTIC_SECURITY: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemHookBindingV1 {
    pub event_kind: u32,
    pub binding_id: u32,
    pub module_id: u32,
    pub config_ref: u32,
    pub config_length: u32,
    pub reserved: u32,
}

impl SystemHookBindingV1 {
    #[inline]
    pub const fn is_well_formed(self) -> bool {
        matches!(
            self.event_kind,
            SECURITY_EVENT_CALL_ENTER | SECURITY_EVENT_KCALL_REQUEST | SECURITY_EVENT_TX_EFFECT_CHECK
        ) && self.binding_id != 0
            && self.module_id != 0
            && (self.config_ref == 0) == (self.config_length == 0)
            && self.config_ref & 3 == 0
            && self.reserved == 0
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KCallHookBindingV1 {
    pub kcall_id: u32,
    pub binding_id: u32,
    pub module_id: u32,
    pub config_ref: u32,
    pub config_length: u32,
    pub reserved: u32,
}

impl KCallHookBindingV1 {
    #[inline]
    pub const fn is_well_formed(self) -> bool {
        is_kcall_namespace(self.kcall_id)
            && self.kcall_id != KCALL_CALL
            && self.kcall_id != KCALL_RETURN
            && self.kcall_id != KCALL_PANIC
            && self.binding_id != 0
            && self.module_id != 0
            && (self.config_ref == 0) == (self.config_length == 0)
            && self.config_ref & 3 == 0
            && self.reserved == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::KCALL_SERVICE;

    #[test]
    fn resolved_bindings_reject_noncanonical_values() {
        let system = SystemHookBindingV1 {
            event_kind: SECURITY_EVENT_CALL_ENTER,
            binding_id: 1,
            module_id: 7,
            ..SystemHookBindingV1::default()
        };
        assert!(system.is_well_formed());
        assert!(
            !SystemHookBindingV1 {
                binding_id: 0,
                ..system
            }
            .is_well_formed()
        );

        let kcall = KCallHookBindingV1 {
            kcall_id: KCALL_SERVICE,
            binding_id: 1,
            module_id: 7,
            ..KCallHookBindingV1::default()
        };
        assert!(kcall.is_well_formed());
        assert!(
            !KCallHookBindingV1 {
                kcall_id: KCALL_CALL,
                ..kcall
            }
            .is_well_formed()
        );
    }
}
