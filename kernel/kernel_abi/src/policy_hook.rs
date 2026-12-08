//! Kernel-local policy hook registry in the ABI reservation.
//!
//! Host stamps [`PolicyHookRegistry`] + raw/ELF images; GK looks up by name hash.
//! Absent / zero-length image → Allow. Present → GK `jalr`s entry with
//! [`PolicyInvokeCtx`] in `a0`; return `a0 == 0` Allow, else Deny(errno).
//!
use crate::{pool_layout::POOL_ABI_RESERVATION_BASE, pool_resident_manifest::fnv1a_bytes};

/// Wire magic `"PHK0"` (little-endian).
pub const POOL_POLICY_HOOK_REGISTRY_MAGIC: u32 = u32::from_le_bytes(*b"PHK0");
pub const POOL_POLICY_HOOK_REGISTRY_VERSION: u32 = 1;
/// Inactive / skip L2 C (all hooks Allow).
pub const POOL_POLICY_HOOK_REGISTRY_VERSION_INACTIVE: u32 = 0;

/// Between PRM0 (`0x300`) and PCB (`0x1000`).
pub const POOL_POLICY_HOOK_REGISTRY_OFFSET: u32 = 0x400;
pub const POOL_POLICY_HOOK_MAX_ENTRIES: usize = 8;

/// Scratch [`PolicyInvokeCtx`] for the active SoftTrap (before PCB).
pub const POOL_POLICY_HOOK_CTX_OFFSET: u32 = 0x4E0;
/// Dedicated stack for check programs (grows down from top).
pub const POOL_POLICY_HOOK_STACK_OFFSET: u32 = 0x500;
pub const POOL_POLICY_HOOK_STACK_SIZE: u32 = 0x400;

/// Check image pool (after PCB array ~`0x1A00`).
pub const POOL_POLICY_HOOK_IMAGE_OFFSET: u32 = 0x2000;
pub const POOL_POLICY_HOOK_IMAGE_SIZE: u32 = 0xE000;

/// Entry flag: slot is occupied.
pub const POLICY_HOOK_FLAG_PRESENT: u32 = 1 << 0;
/// Image is a flat RV32 blob (`entry_off` relative to image start). Default.
pub const POLICY_HOOK_FLAG_FLAT: u32 = 0;
/// Reserved: host-laid ELF PT_LOAD (still uses absolute `entry_va` in entry_off+image).
pub const POLICY_HOOK_FLAG_ELF: u32 = 1 << 1;

/// Stable hook names (UTF-8).
pub const HOOK_NAME_PRE_INVOKE_COPY: &[u8] = b"pre_invoke_copy";
pub const HOOK_NAME_PRE_INVOKE_SHARED: &[u8] = b"pre_invoke_shared";

/// Invoke kind in [`PolicyInvokeCtx::kind`].
pub const POLICY_INVOKE_KIND_COPY: u32 = 0;
pub const POLICY_INVOKE_KIND_SHARED: u32 = 1;

/// One registry row.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyHookEntry {
    /// FNV-1a of hook name bytes.
    pub name_hash: u32,
    pub flags: u32,
    /// Offset from [`POOL_POLICY_HOOK_IMAGE_OFFSET`].
    pub image_off: u32,
    pub image_len: u32,
    /// Entry offset from image start (flat) or VA offset within image mapping.
    pub entry_off: u32,
    pub reserved: u32,
}

/// Guest-visible hook registry.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyHookRegistry {
    pub magic: u32,
    pub version: u32,
    pub entry_count: u32,
    pub reserved: u32,
    pub entries: [PolicyHookEntry; POOL_POLICY_HOOK_MAX_ENTRIES],
}

impl Default for PolicyHookRegistry {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            entry_count: 0,
            reserved: 0,
            entries: [PolicyHookEntry::default(); POOL_POLICY_HOOK_MAX_ENTRIES],
        }
    }
}

/// Context passed to check programs in `a0` (pointer to this struct).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyInvokeCtx {
    pub caller_pid: u32,
    pub target_id: u32,
    pub kind: u32,
    pub args_len: u32,
    pub result_len: u32,
    pub shared_len: u32,
    pub reserved0: u32,
    pub reserved1: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyHookRegistryProbe {
    Absent,
    Inactive,
    Active,
    BadMagic,
    InvalidHeader,
}

/// FNV-1a 32-bit over name bytes (shared with resident id hashing).
#[inline]
pub const fn policy_hook_name_hash(name: &[u8]) -> u32 {
    fnv1a_bytes(name)
}

#[inline]
pub const fn hook_pre_invoke_copy_hash() -> u32 {
    policy_hook_name_hash(HOOK_NAME_PRE_INVOKE_COPY)
}

#[inline]
pub const fn hook_pre_invoke_shared_hash() -> u32 {
    policy_hook_name_hash(HOOK_NAME_PRE_INVOKE_SHARED)
}

impl PolicyHookRegistry {
    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(POOL_POLICY_HOOK_REGISTRY_OFFSET)
    }

    #[inline]
    pub const fn image_pool_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(POOL_POLICY_HOOK_IMAGE_OFFSET)
    }

    #[inline]
    pub const fn ctx_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(POOL_POLICY_HOOK_CTX_OFFSET)
    }

    /// Initial SP for check programs (stack grows down).
    #[inline]
    pub const fn stack_top_address() -> u32 {
        POOL_ABI_RESERVATION_BASE
            .wrapping_add(POOL_POLICY_HOOK_STACK_OFFSET)
            .wrapping_add(POOL_POLICY_HOOK_STACK_SIZE)
    }

    #[inline]
    pub const fn empty_active() -> Self {
        Self {
            magic: POOL_POLICY_HOOK_REGISTRY_MAGIC,
            version: POOL_POLICY_HOOK_REGISTRY_VERSION,
            entry_count: 0,
            reserved: 0,
            entries: [PolicyHookEntry {
                name_hash: 0,
                flags: 0,
                image_off: 0,
                image_len: 0,
                entry_off: 0,
                reserved: 0,
            }; POOL_POLICY_HOOK_MAX_ENTRIES],
        }
    }

    #[inline]
    pub const fn probe(self) -> PolicyHookRegistryProbe {
        if self.magic == 0 {
            return PolicyHookRegistryProbe::Absent;
        }
        if self.magic != POOL_POLICY_HOOK_REGISTRY_MAGIC {
            return PolicyHookRegistryProbe::BadMagic;
        }
        if self.entry_count as usize > POOL_POLICY_HOOK_MAX_ENTRIES {
            return PolicyHookRegistryProbe::InvalidHeader;
        }
        if self.version == POOL_POLICY_HOOK_REGISTRY_VERSION_INACTIVE {
            return PolicyHookRegistryProbe::Inactive;
        }
        if self.version != POOL_POLICY_HOOK_REGISTRY_VERSION {
            return PolicyHookRegistryProbe::InvalidHeader;
        }
        PolicyHookRegistryProbe::Active
    }

    #[inline]
    pub const fn is_l2_active(self) -> bool {
        matches!(self.probe(), PolicyHookRegistryProbe::Active)
    }

    /// Looks up a present hook by name hash.
    #[inline]
    pub fn lookup(self, name_hash: u32) -> Option<PolicyHookEntry> {
        if !self.is_l2_active() || name_hash == 0 {
            return None;
        }
        let count = (self.entry_count as usize).min(POOL_POLICY_HOOK_MAX_ENTRIES);
        for index in 0..count {
            let entry = self.entries[index];
            if entry.flags & POLICY_HOOK_FLAG_PRESENT == 0 {
                continue;
            }
            if entry.name_hash == name_hash && entry.image_len > 0 {
                return Some(entry);
            }
        }
        None
    }

    /// Absolute entry VA for a flat (or host-relocated) image.
    #[inline]
    pub fn entry_va(self, entry: PolicyHookEntry) -> Option<u32> {
        if entry.image_len == 0
            || entry.image_off.saturating_add(entry.image_len) > POOL_POLICY_HOOK_IMAGE_SIZE
            || entry.entry_off >= entry.image_len
        {
            return None;
        }
        Some(
            Self::image_pool_address()
                .wrapping_add(entry.image_off)
                .wrapping_add(entry.entry_off),
        )
    }
}

const _: [(); 32] = [(); size_of::<PolicyInvokeCtx>()];
const _: [(); 24] = [(); size_of::<PolicyHookEntry>()];
const _: [(); 16 + 24 * POOL_POLICY_HOOK_MAX_ENTRIES] = [(); size_of::<PolicyHookRegistry>()];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_fits_before_pcb_and_images_after() {
        assert!(POOL_POLICY_HOOK_REGISTRY_OFFSET > 0x300);
        let reg_end = POOL_POLICY_HOOK_REGISTRY_OFFSET + size_of::<PolicyHookRegistry>() as u32;
        assert!(reg_end <= POOL_POLICY_HOOK_CTX_OFFSET);
        assert!(POOL_POLICY_HOOK_CTX_OFFSET + 32 <= POOL_POLICY_HOOK_STACK_OFFSET);
        assert!(
            POOL_POLICY_HOOK_STACK_OFFSET + POOL_POLICY_HOOK_STACK_SIZE <= 0x1000,
            "stack must end before PCB"
        );
        assert!(POOL_POLICY_HOOK_IMAGE_OFFSET >= 0x2000);
    }

    #[test]
    fn name_hashes_stable() {
        assert_ne!(hook_pre_invoke_copy_hash(), hook_pre_invoke_shared_hash());
        assert_eq!(policy_hook_name_hash(b"pre_invoke_copy"), hook_pre_invoke_copy_hash());
    }

    #[test]
    fn probe_and_lookup() {
        assert_eq!(PolicyHookRegistry::default().probe(), PolicyHookRegistryProbe::Absent);
        let empty = PolicyHookRegistry::empty_active();
        assert_eq!(empty.probe(), PolicyHookRegistryProbe::Active);
        assert!(empty.lookup(hook_pre_invoke_copy_hash()).is_none());

        let mut reg = empty;
        reg.entry_count = 1;
        reg.entries[0] = PolicyHookEntry {
            name_hash: hook_pre_invoke_copy_hash(),
            flags: POLICY_HOOK_FLAG_PRESENT,
            image_off: 0,
            image_len: 8,
            entry_off: 0,
            reserved: 0,
        };
        let hit = reg.lookup(hook_pre_invoke_copy_hash()).unwrap();
        assert_eq!(reg.entry_va(hit), Some(PolicyHookRegistry::image_pool_address()));
    }
}
