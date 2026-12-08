//! Kernel-local descriptors for loaded policy and security modules.

use crate::layout::shared::POOL_ABI_RESERVATION_BASE;

/// Wire magic `"KMD0"` (little-endian).
pub const LOADED_KERNEL_MODULE_TABLE_L2_MAGIC: u32 = u32::from_le_bytes(*b"KMD0");
pub const LOADED_KERNEL_MODULE_TABLE_L2_VERSION: u32 = 3;

/// After the 4 KiB gate control page (`0x1_0000`); before [`crate::gate::TX_EXECUTION_INPUT_OFFSET`].
pub const LOADED_KERNEL_MODULE_TABLE_L2_OFFSET: u32 = 0x0001_1000;
pub const LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES: usize = 8;

/// Scratch [`GrantPolicyInvokeV1`] for the active SoftTrap.
pub const KERNEL_MODULE_CTX_OFFSET: u32 = 0x0001_1400;
/// Security-hook decision output.  It is separate from the policy input/output
/// scratch so a SECURITY PIC never needs to write its trusted context.
pub const KERNEL_MODULE_DECISION_OFFSET: u32 = 0x0001_1440;
/// Fixed private decision scratch extent. The offset and extent are consumed
/// only by the Kernel's admitted module-call boundary; this is not a public
/// descriptor or KMD0 placement row.
pub const KERNEL_MODULE_DECISION_SIZE: u32 = 16;
/// Dedicated stack for in-kernel modules (grows down from top).
pub const KERNEL_MODULE_STACK_OFFSET: u32 = 0x0001_1500;
pub const KERNEL_MODULE_STACK_SIZE: u32 = 0x400;

/// Flat RV32 image pool (ends at TX input `0x2_0000`).
pub const KERNEL_MODULE_IMAGE_OFFSET: u32 = 0x0001_2000;
pub const KERNEL_MODULE_IMAGE_SIZE: u32 = 0x0000_E000;

/// Entry flag: slot is occupied.
pub const KERNEL_MODULE_FLAG_PRESENT: u32 = 1 << 0;

/// Grant-policy PIC (T57 5e). `module_id` is a [`crate::entry_abi`] PolicyID.
pub const KERNEL_MODULE_KIND_POLICY: u32 = 1;
/// Security-hook PIC (T57 7d). `module_id` is the paper `ModuleID` a
/// [`crate::hook::HookBindingV1`] / [`crate::hook::MandatoryHookEntryV1`] names.
pub const KERNEL_MODULE_KIND_SECURITY: u32 = 2;
/// Function-semantics module kind frozen by T8. The current L2 table does not
/// admit this kind until ABI-12 fixes its descriptor version and export rules.
pub const KERNEL_MODULE_KIND_FUNCTION: u32 = 3;

/// Register ABI used by a FUNCTION module export (`a0..a3` request/result,
/// `a0/a1` status/detail on return).
pub const FUNCTION_MODULE_ABI_V1: u32 = 1;

/// Policy ABI written into [`GrantPolicyInvokeV1`] (5e).
pub const GRANT_POLICY_ABI_V1: u32 = 1;
/// Mapping-policy ABI. A POLICY module with this ABI receives only approved
/// logical rights and may return a narrower effective mapping permission.
pub const GRANT_MAPPING_ABI_V1: u32 = 2;

/// PIC PolicyIDs start here (1/2 remain built-in).
///
/// Defined by the frozen entry-ABI surface, which owns the id space; re-exported
/// here so this module keeps reading as the policy-PIC story.
pub use crate::entry_abi::OBJECT_POLICY_PIC_MIN;
/// Host-admitted ReadOnly PIC used by V5e-1 (same decision as built-in id 1).
pub const OBJECT_POLICY_PIC_READ_ONLY: u32 = OBJECT_POLICY_PIC_MIN;
/// W2-2 `RangeReadOnlyPolicy`: child `R`, Frame, Keep, range clipped to `[0, 8)`.
pub const OBJECT_POLICY_PIC_RANGE_READ_ONLY: u32 = OBJECT_POLICY_PIC_MIN + 1;
/// P3 ReadWrite policy: full-object `R|W`, Frame receiver, parent Suspend.
pub const OBJECT_POLICY_PIC_READ_WRITE: u32 = OBJECT_POLICY_PIC_MIN + 2;
/// P3 LinearTransfer policy: requested rights, Domain receiver, parent Consume.
pub const OBJECT_POLICY_PIC_LINEAR_TRANSFER: u32 = OBJECT_POLICY_PIC_MIN + 3;

/// Receiver scope is always imported from a shared Kernel Module family. The
/// deleted Kernel-local 1/2 encoding is not retained as a compatibility path.
pub use crate::wire::kernel_module::{
    GRANT_POLICY_PARENT_CONSUME, GRANT_POLICY_PARENT_KEEP, GRANT_POLICY_PARENT_NONE, GRANT_POLICY_PARENT_SUSPEND,
    GRANT_POLICY_RECEIVER_DOMAIN, GRANT_POLICY_RECEIVER_FRAME, TRACE_REQUIREMENT_EFFECT, TRACE_REQUIREMENT_LINEAGE,
};

/// SHA-256 of the immutable linked module code image.
///
/// This is not `ModuleRef`: `ModuleRef` identifies the persistent artifact,
/// while this digest binds the code bytes selected for the current kernel image.
pub type ModuleCodeDigestV1 = [u8; 32];

pub const MODULE_CODE_DIGEST_V1_SIZE: usize = 32;

/// Physical placement and local resource derivation used to construct one L2
/// row after artifact verification and deterministic linking have completed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadedKernelModulePlacementL2 {
    pub kernel_base: u32,
    /// Local lookup key: `PolicyID` for POLICY, otherwise `ModuleID`.
    pub dispatch_id: u32,
    pub image_off: u32,
    pub image_len: u32,
    /// Local non-cryptographic cache/check key; never a `ModuleRef` or CodeDigest.
    pub local_cache_key: u32,
    /// Code digest already verified against the source `ModuleArtifact`.
    pub verified_code_digest: ModuleCodeDigestV1,
}

/// Loaded runtime row. This type is intentionally L2: `entry_off` is relative
/// to the local image, `digest` is only a cache key, and image placement may
/// change when the same artifact is relinked with another kernel.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadedKernelModuleEntryL2 {
    /// PolicyID (kind POLICY) or hook-point id (kind SECURITY).
    pub module_id: u32,
    pub kind: u32,
    pub flags: u32,
    pub abi_version: u32,
    /// Legacy placement key; the Stable V1 publisher writes zero and uses KMS3 SHA-256.
    pub digest: u32,
    /// Entry offset from image start.
    pub entry_off: u32,
    /// Verified maximum stack consumption for one invocation.
    pub stack_budget: u32,
    /// Offset from [`KERNEL_MODULE_IMAGE_OFFSET`].
    pub image_off: u32,
    pub image_len: u32,
    /// Paper `TraceRequirement`; the minimum valid value is EFFECT (`1`).
    pub trace_requirement: u32,
}

impl LoadedKernelModuleEntryL2 {
    pub const BYTE_LEN: u32 = 40;

    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; Self::BYTE_LEN as usize] {
        let fields = [
            self.module_id,
            self.kind,
            self.flags,
            self.abi_version,
            self.digest,
            self.entry_off,
            self.stack_budget,
            self.image_off,
            self.image_len,
            self.trace_requirement,
        ];
        let mut bytes = [0; Self::BYTE_LEN as usize];
        let mut index = 0;
        while index < fields.len() {
            let word = fields[index].to_le_bytes();
            let offset = index * 4;
            bytes[offset] = word[0];
            bytes[offset + 1] = word[1];
            bytes[offset + 2] = word[2];
            bytes[offset + 3] = word[3];
            index += 1;
        }
        bytes
    }

    /// Constructs the private loaded row from the Stable V1 28-byte
    /// descriptor and the verified full CodeDigest selected by its Profile.
    ///
    /// The 32-bit `local_cache_key` remains placement-only. It is never widened,
    /// repeated or compared as if it were the descriptor's SHA-256 identity.
    pub fn from_stable_profile_descriptor(
        descriptor: crate::wire::kernel_module::KernelModuleDescriptorV1,
        code_digest: ModuleCodeDigestV1,
        placement: LoadedKernelModulePlacementL2,
    ) -> Option<Self> {
        use crate::l2::kernel_module_validation::validate_kernel_module_descriptor;

        if code_digest == [0; MODULE_CODE_DIGEST_V1_SIZE]
            || code_digest != placement.verified_code_digest
            || descriptor.code_digest_ref == 0
            || validate_kernel_module_descriptor(
                descriptor,
                descriptor.code_digest_ref,
                crate::gate::layout::KERNEL_IMAGE_LAYOUT_V1.kernel_span,
            )
            .is_err()
            || placement.dispatch_id == 0
            || placement.image_len == 0
            || placement.image_off.checked_add(placement.image_len)? > KERNEL_MODULE_IMAGE_SIZE
        {
            return None;
        }
        let entry_va = placement.kernel_base.checked_add(descriptor.entry_offset)?;
        let image_base = LoadedKernelModuleTableL2::image_pool_address().checked_add(placement.image_off)?;
        let entry_off = entry_va.checked_sub(image_base)?;
        if entry_off >= placement.image_len {
            return None;
        }
        let entry = Self {
            module_id: placement.dispatch_id,
            kind: descriptor.module_kind,
            flags: KERNEL_MODULE_FLAG_PRESENT,
            abi_version: descriptor.abi_version,
            digest: placement.local_cache_key,
            entry_off,
            stack_budget: descriptor.stack_budget,
            image_off: placement.image_off,
            image_len: placement.image_len,
            trace_requirement: descriptor.trace_requirement,
        };
        LoadedKernelModuleTableL2::entry_well_formed(entry).then_some(entry)
    }
}

/// Guest-visible module table (PolicySet + future HookTable rows).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedKernelModuleTableL2 {
    pub magic: u32,
    pub version: u32,
    pub entry_count: u32,
    pub reserved: u32,
    pub entries: [LoadedKernelModuleEntryL2; LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES],
}

impl Default for LoadedKernelModuleTableL2 {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            entry_count: 0,
            reserved: 0,
            entries: [LoadedKernelModuleEntryL2::default(); LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES],
        }
    }
}

/// Context passed to a Grant Policy PIC in `a0` (pointer to this struct).
///
/// Inputs occupy the first six words; the PIC writes the decision fields and
/// returns `a0 == 0` for ALLOW. Nonzero `a0` is DENY. Illegal encoding (out-of-range
/// receiver / parent_action, or ALLOW with `child_rights == 0`) is a GK hard fail.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrantPolicyInvokeV1 {
    pub parent_grant_id: u32,
    /// The sole V1 authorization atom. It must agree with `parent_grant_id`.
    pub object_id: u32,
    /// Must be zero. It occupies the former range-length word so legal policy
    /// modules retain their decision-field offsets across the R2.2 migration.
    pub reserved0: u32,
    pub requested_rights: u32,
    pub policy_id: u32,
    pub reserved1: u32,
    pub child_rights: u32,
    /// Must equal the input `object_id` on an ALLOW decision.
    pub object_id_out: u32,
    /// Must be zero; a legacy range-length result lands here and is rejected.
    pub out_reserved0: u32,
    pub receiver: u32,
    pub parent_action: u32,
    pub out_reserved1: u32,
}

impl GrantPolicyInvokeV1 {
    pub const BYTE_LEN: u32 = 48;

    #[inline]
    pub const fn request(parent_grant_id: u32, object_id: u32, requested_rights: u32, policy_id: u32) -> Self {
        Self {
            parent_grant_id,
            object_id,
            reserved0: 0,
            requested_rights,
            policy_id,
            reserved1: 0,
            child_rights: 0,
            object_id_out: 0,
            out_reserved0: 0,
            receiver: 0,
            parent_action: 0,
            out_reserved1: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadedKernelModuleTableProbeL2 {
    Absent,
    Active,
    BadMagic,
    InvalidHeader,
}

impl LoadedKernelModuleTableL2 {
    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(LOADED_KERNEL_MODULE_TABLE_L2_OFFSET)
    }

    #[inline]
    pub const fn image_pool_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(KERNEL_MODULE_IMAGE_OFFSET)
    }

    #[inline]
    pub const fn ctx_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(KERNEL_MODULE_CTX_OFFSET)
    }

    /// Initial SP for module programs (stack grows down).
    #[inline]
    pub const fn stack_top_address() -> u32 {
        POOL_ABI_RESERVATION_BASE
            .wrapping_add(KERNEL_MODULE_STACK_OFFSET)
            .wrapping_add(KERNEL_MODULE_STACK_SIZE)
    }

    #[inline]
    pub const fn decision_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(KERNEL_MODULE_DECISION_OFFSET)
    }

    #[inline]
    pub const fn empty_active() -> Self {
        Self {
            magic: LOADED_KERNEL_MODULE_TABLE_L2_MAGIC,
            version: LOADED_KERNEL_MODULE_TABLE_L2_VERSION,
            entry_count: 0,
            reserved: 0,
            entries: [LoadedKernelModuleEntryL2 {
                module_id: 0,
                kind: 0,
                flags: 0,
                abi_version: 0,
                digest: 0,
                entry_off: 0,
                stack_budget: 0,
                image_off: 0,
                image_len: 0,
                trace_requirement: 0,
            }; LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES],
        }
    }

    #[inline]
    pub fn probe(self) -> LoadedKernelModuleTableProbeL2 {
        if self.magic == 0 {
            return LoadedKernelModuleTableProbeL2::Absent;
        }
        if self.magic != LOADED_KERNEL_MODULE_TABLE_L2_MAGIC {
            return LoadedKernelModuleTableProbeL2::BadMagic;
        }
        if self.entry_count as usize > LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES {
            return LoadedKernelModuleTableProbeL2::InvalidHeader;
        }
        if self.version != LOADED_KERNEL_MODULE_TABLE_L2_VERSION {
            return LoadedKernelModuleTableProbeL2::InvalidHeader;
        }
        if !self.entries_well_formed() {
            return LoadedKernelModuleTableProbeL2::InvalidHeader;
        }
        LoadedKernelModuleTableProbeL2::Active
    }

    #[inline]
    pub fn is_active(self) -> bool {
        matches!(self.probe(), LoadedKernelModuleTableProbeL2::Active)
    }

    /// POLICY-kind row for `policy_id`.
    #[inline]
    pub fn lookup_policy(self, policy_id: u32) -> Option<LoadedKernelModuleEntryL2> {
        self.lookup_kind(KERNEL_MODULE_KIND_POLICY, policy_id)
    }

    /// SECURITY-kind row for `module_id` (7d).
    #[inline]
    pub fn lookup_security(self, module_id: u32) -> Option<LoadedKernelModuleEntryL2> {
        self.lookup_kind(KERNEL_MODULE_KIND_SECURITY, module_id)
    }

    #[inline]
    fn lookup_kind(self, kind: u32, module_id: u32) -> Option<LoadedKernelModuleEntryL2> {
        if !self.is_active() || module_id == 0 {
            return None;
        }
        let count = (self.entry_count as usize).min(LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES);
        for index in 0..count {
            let entry = self.entries[index];
            if entry.flags & KERNEL_MODULE_FLAG_PRESENT == 0 {
                continue;
            }
            if entry.kind == kind && entry.module_id == module_id && Self::entry_well_formed(entry) {
                return Some(entry);
            }
        }
        None
    }

    /// Absolute entry VA for a host-relocated flat image.
    #[inline]
    pub fn entry_va(self, entry: LoadedKernelModuleEntryL2) -> Option<u32> {
        if entry.image_len == 0
            || entry.image_off.saturating_add(entry.image_len) > KERNEL_MODULE_IMAGE_SIZE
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

    /// Half-open immutable module image range `[lo, hi)`.
    #[inline]
    pub fn image_range(self, entry: LoadedKernelModuleEntryL2) -> Option<(u32, u32)> {
        if entry.image_len == 0 || entry.image_off.saturating_add(entry.image_len) > KERNEL_MODULE_IMAGE_SIZE {
            return None;
        }
        let lo = Self::image_pool_address().wrapping_add(entry.image_off);
        Some((lo, lo.wrapping_add(entry.image_len)))
    }

    /// Resource and geometry checks shared by Host admission and GK lookup.
    #[inline]
    pub const fn entry_well_formed(entry: LoadedKernelModuleEntryL2) -> bool {
        entry.flags & KERNEL_MODULE_FLAG_PRESENT != 0
            && entry.flags == KERNEL_MODULE_FLAG_PRESENT
            && (entry.kind == KERNEL_MODULE_KIND_POLICY
                && matches!(entry.abi_version, GRANT_POLICY_ABI_V1 | GRANT_MAPPING_ABI_V1)
                || entry.kind == KERNEL_MODULE_KIND_SECURITY
                    && matches!(
                        entry.abi_version,
                        crate::wire::hook::SECURITY_HOOK_ABI_V3 | crate::wire::hook::borrowed::SECURITY_HOOK_ABI_V4
                    )
                || entry.kind == KERNEL_MODULE_KIND_FUNCTION && entry.abi_version == FUNCTION_MODULE_ABI_V1)
            && entry.module_id != 0
            && entry.entry_off % 4 == 0
            && entry.image_off % 4 == 0
            && entry.image_len != 0
            && entry.entry_off < entry.image_len
            && entry.image_off.saturating_add(entry.image_len) <= KERNEL_MODULE_IMAGE_SIZE
            && entry.stack_budget != 0
            && entry.stack_budget <= KERNEL_MODULE_STACK_SIZE
            && matches!(
                entry.trace_requirement,
                TRACE_REQUIREMENT_EFFECT | TRACE_REQUIREMENT_LINEAGE
            )
    }

    /// Canonical table validation: no malformed present row, duplicate module
    /// identity or overlapping image ranges can reach the hot dispatcher.
    pub fn entries_well_formed(self) -> bool {
        if self.reserved != 0 || self.entry_count as usize > LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES {
            return false;
        }
        let count = self.entry_count as usize;
        for i in 0..count {
            let entry = self.entries[i];
            if !Self::entry_well_formed(entry) {
                return false;
            }
            let Some((lo, hi)) = self.image_range(entry) else {
                return false;
            };
            if i != 0 {
                let previous = self.entries[i - 1];
                if (previous.kind, previous.module_id) >= (entry.kind, entry.module_id) {
                    return false;
                }
            }
            for other in self.entries[..i].iter().copied() {
                if entry.kind == other.kind && entry.module_id == other.module_id {
                    return false;
                }
                let Some((other_lo, other_hi)) = self.image_range(other) else {
                    return false;
                };
                if lo < other_hi && other_lo < hi {
                    return false;
                }
            }
        }
        self.entries[count..]
            .iter()
            .all(|entry| *entry == LoadedKernelModuleEntryL2::default())
    }
}

const _: [(); 48] = [(); size_of::<GrantPolicyInvokeV1>()];
const _: [(); 40] = [(); size_of::<LoadedKernelModuleEntryL2>()];
const _: () = assert!(LoadedKernelModuleEntryL2::BYTE_LEN as usize == size_of::<LoadedKernelModuleEntryL2>());
const _: [(); 16 + 40 * LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES] = [(); size_of::<LoadedKernelModuleTableL2>()];
const _: () = assert!(LOADED_KERNEL_MODULE_TABLE_L2_OFFSET >= 0x0001_1000);
const _: () = assert!(
    LOADED_KERNEL_MODULE_TABLE_L2_OFFSET + size_of::<LoadedKernelModuleTableL2>() as u32 <= KERNEL_MODULE_CTX_OFFSET
);
// Depending on the tag, ctx holds POLICY inputs or the SECURITY helper table. Neither may overlap the output. Check
// the actual wire layout instead of assuming the old 48-byte input, so ABI extensions preserve the analyzer's
// read-only and non-aliasing guarantees.
const _: () =
    assert!(KERNEL_MODULE_CTX_OFFSET + size_of::<GrantPolicyInvokeV1>() as u32 <= KERNEL_MODULE_DECISION_OFFSET);
const _: () = assert!(
    KERNEL_MODULE_CTX_OFFSET + size_of::<crate::wire::kernel_module::GrantPolicyInputV1>() as u32
        <= KERNEL_MODULE_DECISION_OFFSET
);
const _: () = assert!(
    KERNEL_MODULE_CTX_OFFSET + size_of::<crate::wire::hook::SecurityModuleHelperTableV2>() as u32
        <= KERNEL_MODULE_DECISION_OFFSET
);
const _: () =
    assert!(size_of::<crate::wire::kernel_module::GrantPolicyOutputV1>() as u32 <= KERNEL_MODULE_DECISION_SIZE);
const _: () = assert!(size_of::<crate::wire::hook::SecurityHookOutputV1>() as u32 <= KERNEL_MODULE_DECISION_SIZE);
const _: () = assert!(KERNEL_MODULE_CTX_OFFSET % 4 == 0);
const _: () = assert!(KERNEL_MODULE_DECISION_OFFSET % 4 == 0);
const _: () = assert!(KERNEL_MODULE_STACK_OFFSET % 16 == 0);
const _: () = assert!(KERNEL_MODULE_STACK_SIZE % 16 == 0);
const _: () = assert!(KERNEL_MODULE_DECISION_OFFSET + KERNEL_MODULE_DECISION_SIZE <= KERNEL_MODULE_STACK_OFFSET);
const _: () = assert!(KERNEL_MODULE_STACK_OFFSET + KERNEL_MODULE_STACK_SIZE <= KERNEL_MODULE_IMAGE_OFFSET);
/// T57 7a HookTable + CallEnterContext + 7b ServiceCapTable occupy `[stack_top, image)`.
const _: () = assert!(KERNEL_MODULE_STACK_OFFSET + KERNEL_MODULE_STACK_SIZE <= crate::hook::HOOK_CTX_OFFSET);
const _: () = assert!(
    crate::hook::HOOK_CTX_OFFSET + crate::hook::CallEnterContext::BYTE_LEN <= crate::hook::ASSET_POLICY_TABLE_OFFSET
);
const _: () = assert!(
    crate::hook::SERVICE_CAP_TABLE_OFFSET + crate::hook::ServiceCapTableV1::BYTE_LEN
        <= crate::hook::ASSET_POLICY_TABLE_OFFSET
);
/// T57 7c AssetPolicyTable, then 7d MandatoryHookTable + SEAL record buffer,
/// close the reservation window before the module image.
const _: () = assert!(
    crate::hook::ASSET_POLICY_TABLE_OFFSET + crate::hook::AssetPolicyTableV1::BYTE_LEN
        <= crate::hook::MANDATORY_HOOK_TABLE_OFFSET
);
const _: () = assert!(
    crate::hook::MANDATORY_HOOK_TABLE_OFFSET + crate::hook::MandatoryHookTableV1::BYTE_LEN
        <= crate::hook::ASSET_RECORD_BUF_OFFSET
);
const _: () = assert!(
    crate::hook::ASSET_RECORD_BUF_OFFSET
        + crate::hook::AssetOutflowRecordV1::BYTE_LEN * crate::hook::ASSET_RECORD_BUF_MAX_ROWS as u32
        <= KERNEL_MODULE_IMAGE_OFFSET
);
const _: () = assert!(KERNEL_MODULE_IMAGE_OFFSET + KERNEL_MODULE_IMAGE_SIZE <= 0x0002_0000);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t8_module_kind_and_descriptor_boundaries_are_frozen() {
        assert_eq!(KERNEL_MODULE_KIND_POLICY, 1);
        assert_eq!(KERNEL_MODULE_KIND_SECURITY, 2);
        assert_eq!(KERNEL_MODULE_KIND_FUNCTION, 3);

        let function = LoadedKernelModuleEntryL2 {
            module_id: 1,
            kind: KERNEL_MODULE_KIND_FUNCTION,
            flags: KERNEL_MODULE_FLAG_PRESENT,
            abi_version: FUNCTION_MODULE_ABI_V1,
            digest: 1,
            entry_off: 0,
            stack_budget: 4,
            image_off: 0,
            image_len: 4,
            trace_requirement: TRACE_REQUIREMENT_EFFECT,
        };
        assert!(LoadedKernelModuleTableL2::entry_well_formed(function));
        assert!(!LoadedKernelModuleTableL2::entry_well_formed(
            LoadedKernelModuleEntryL2 {
                abi_version: FUNCTION_MODULE_ABI_V1 + 1,
                ..function
            }
        ));
        assert!(!LoadedKernelModuleTableL2::entry_well_formed(
            LoadedKernelModuleEntryL2 {
                trace_requirement: 3,
                ..function
            }
        ));
        let security = LoadedKernelModuleEntryL2 {
            kind: KERNEL_MODULE_KIND_SECURITY,
            abi_version: crate::wire::hook::SECURITY_HOOK_ABI_V3,
            ..function
        };
        assert!(LoadedKernelModuleTableL2::entry_well_formed(security));
        assert!(LoadedKernelModuleTableL2::entry_well_formed(
            LoadedKernelModuleEntryL2 {
                abi_version: crate::wire::hook::borrowed::SECURITY_HOOK_ABI_V4,
                ..security
            }
        ));
        for abi_version in [0, 1, 2, 5, u32::MAX] {
            assert!(!LoadedKernelModuleTableL2::entry_well_formed(
                LoadedKernelModuleEntryL2 {
                    abi_version,
                    ..security
                }
            ));
        }
    }

    #[test]
    fn layout_between_control_page_and_tx_input() {
        assert!(LOADED_KERNEL_MODULE_TABLE_L2_OFFSET >= 0x0001_1000);
        assert!(KERNEL_MODULE_IMAGE_OFFSET + KERNEL_MODULE_IMAGE_SIZE <= 0x0002_0000);
        let empty = LoadedKernelModuleTableL2::empty_active();
        assert_eq!(empty.probe(), LoadedKernelModuleTableProbeL2::Active);
        assert!(empty.lookup_policy(OBJECT_POLICY_PIC_READ_ONLY).is_none());
    }

    #[test]
    fn policy_lookup_and_entry_va() {
        let mut tab = LoadedKernelModuleTableL2::empty_active();
        tab.entry_count = 1;
        tab.entries[0] = LoadedKernelModuleEntryL2 {
            module_id: OBJECT_POLICY_PIC_READ_ONLY,
            kind: KERNEL_MODULE_KIND_POLICY,
            flags: KERNEL_MODULE_FLAG_PRESENT,
            abi_version: GRANT_POLICY_ABI_V1,
            digest: 1,
            entry_off: 0,
            stack_budget: KERNEL_MODULE_STACK_SIZE,
            image_off: 0,
            image_len: 16,
            trace_requirement: TRACE_REQUIREMENT_EFFECT,
        };
        let hit = tab.lookup_policy(OBJECT_POLICY_PIC_READ_ONLY).unwrap();
        assert_eq!(tab.entry_va(hit), Some(LoadedKernelModuleTableL2::image_pool_address()));
        assert_eq!(
            tab.image_range(hit),
            Some((
                LoadedKernelModuleTableL2::image_pool_address(),
                LoadedKernelModuleTableL2::image_pool_address() + 16
            ))
        );
        assert!(tab.lookup_policy(99).is_none());
    }

    #[test]
    fn retired_table_v1_header_is_fail_closed() {
        let mut retired = LoadedKernelModuleTableL2::empty_active();
        retired.version = 1;
        assert_eq!(retired.probe(), LoadedKernelModuleTableProbeL2::InvalidHeader);
    }
}
