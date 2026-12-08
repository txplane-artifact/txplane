//! Kernel-local `KCallHooks[KCallID]` carrier.
//!
//! The table binds kernel calls to their configured hooks.

use crate::{gate::KCALL_SERVICE, layout::shared::POOL_ABI_RESERVATION_BASE};

/// Free ABI-reservation space after `LoadedKernelModuleTableL2` and before module scratch.
pub const KCALL_HOOK_TABLE_L2_OFFSET: u32 = 0x0001_1200;
pub const KCALL_HOOK_MAX_BINDINGS_L2: usize = 8;
pub const KCALL_HOOK_TABLE_L2_MAGIC: u32 = u32::from_le_bytes(*b"KH2L");
pub const KCALL_HOOK_TABLE_L2_VERSION: u32 = 1;

/// One Profile-owned hook binding. Configuration is deliberately empty in the
/// first L2 slice; the upstream SecurityMetadata carrier must be frozen before
/// non-empty system configuration can be published.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KCallHookBindingL2 {
    pub kcall_id: u32,
    pub binding_id: u32,
    pub module_id: u32,
    pub config_ref: u32,
    pub config_length: u32,
    pub reserved: u32,
}

impl KCallHookBindingL2 {
    pub const BYTE_LEN: u32 = 24;

    #[inline]
    pub const fn service(binding_id: u32, module_id: u32) -> Self {
        Self {
            kcall_id: KCALL_SERVICE,
            binding_id,
            module_id,
            config_ref: 0,
            config_length: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub const fn is_well_formed(self) -> bool {
        self.kcall_id == KCALL_SERVICE
            && self.binding_id != 0
            && self.module_id != 0
            && self.config_ref == 0
            && self.config_length == 0
            && self.reserved == 0
    }
}

/// Bounded implementation table. Header word 3 is a GK observation counter and
/// is excluded from the Profile digest.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KCallHookTableL2 {
    pub magic: u32,
    pub version: u32,
    pub binding_count: u32,
    pub dispatch_count: u32,
    pub bindings: [KCallHookBindingL2; KCALL_HOOK_MAX_BINDINGS_L2],
}

impl Default for KCallHookTableL2 {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            binding_count: 0,
            dispatch_count: 0,
            bindings: [KCallHookBindingL2::default(); KCALL_HOOK_MAX_BINDINGS_L2],
        }
    }
}

impl KCallHookTableL2 {
    pub const BYTE_LEN: u32 = 16 + KCallHookBindingL2::BYTE_LEN * KCALL_HOOK_MAX_BINDINGS_L2 as u32;

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(KCALL_HOOK_TABLE_L2_OFFSET)
    }

    #[inline]
    pub const fn empty_active() -> Self {
        Self {
            magic: KCALL_HOOK_TABLE_L2_MAGIC,
            version: KCALL_HOOK_TABLE_L2_VERSION,
            binding_count: 0,
            dispatch_count: 0,
            bindings: [KCallHookBindingL2 {
                kcall_id: 0,
                binding_id: 0,
                module_id: 0,
                config_ref: 0,
                config_length: 0,
                reserved: 0,
            }; KCALL_HOOK_MAX_BINDINGS_L2],
        }
    }

    pub fn from_bindings(bindings: &[KCallHookBindingL2]) -> Self {
        let mut table = Self::empty_active();
        let count = bindings.len().min(KCALL_HOOK_MAX_BINDINGS_L2);
        table.bindings[..count].copy_from_slice(&bindings[..count]);
        table.binding_count = count as u32;
        table
    }

    pub fn is_canonical(self) -> bool {
        if self.magic != KCALL_HOOK_TABLE_L2_MAGIC
            || self.version != KCALL_HOOK_TABLE_L2_VERSION
            || self.binding_count as usize > KCALL_HOOK_MAX_BINDINGS_L2
        {
            return false;
        }
        let count = self.binding_count as usize;
        let mut previous = (0u32, 0u32);
        for (index, binding) in self.bindings.iter().enumerate() {
            if index >= count {
                if *binding != KCallHookBindingL2::default() {
                    return false;
                }
                continue;
            }
            if !binding.is_well_formed() {
                return false;
            }
            let key = (binding.kcall_id, binding.binding_id);
            if index != 0 && key <= previous {
                return false;
            }
            previous = key;
        }
        true
    }
}

const _: [(); KCallHookBindingL2::BYTE_LEN as usize] = [(); size_of::<KCallHookBindingL2>()];
const _: [(); KCallHookTableL2::BYTE_LEN as usize] = [(); size_of::<KCallHookTableL2>()];
const _: () = assert!(
    KCALL_HOOK_TABLE_L2_OFFSET
        >= crate::kernel_module::LOADED_KERNEL_MODULE_TABLE_L2_OFFSET
            + size_of::<crate::kernel_module::LoadedKernelModuleTableL2>() as u32
);
const _: () =
    assert!(KCALL_HOOK_TABLE_L2_OFFSET + KCallHookTableL2::BYTE_LEN <= crate::kernel_module::KERNEL_MODULE_CTX_OFFSET);
const _: () = assert!(
    KCALL_HOOK_TABLE_L2_OFFSET + KCallHookTableL2::BYTE_LEN <= crate::kernel_module::KERNEL_MODULE_IMAGE_OFFSET
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l2_table_is_bounded_sorted_and_not_an_upstream_v1_claim() {
        for count in [0usize, 1, 2, KCALL_HOOK_MAX_BINDINGS_L2] {
            let bindings = core::array::from_fn::<_, KCALL_HOOK_MAX_BINDINGS_L2, _>(|index| {
                KCallHookBindingL2::service(index as u32 + 1, 7)
            });
            let table = KCallHookTableL2::from_bindings(&bindings[..count]);
            assert!(table.is_canonical(), "{count}-binding table");
            assert_eq!(table.binding_count, count as u32);
        }
        assert_eq!(KCallHookBindingL2::BYTE_LEN, 24);
        assert_eq!(KCallHookTableL2::BYTE_LEN, 208);
        assert_eq!(
            KCallHookTableL2::reservation_address(),
            POOL_ABI_RESERVATION_BASE + KCALL_HOOK_TABLE_L2_OFFSET
        );

        let mut duplicate =
            KCallHookTableL2::from_bindings(&[KCallHookBindingL2::service(1, 7), KCallHookBindingL2::service(2, 8)]);
        duplicate.bindings[1].binding_id = 1;
        assert!(!duplicate.is_canonical());

        let mut configured = duplicate;
        configured.bindings[1].binding_id = 2;
        configured.bindings[0].config_ref = 4;
        configured.bindings[0].config_length = 4;
        assert!(!configured.is_canonical());
    }
}
