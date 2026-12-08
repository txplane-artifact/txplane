//! Kernel-local execution profile and its configuration tables.
//!
//! Host stamps [`ExecutionProfileV1`] **before** execution with the digests of the
//! four configuration tables it also stamped ([`crate::hook::HookTableV1`],
//! [`crate::hook::MandatoryHookTableV1`], [`crate::hook::ServiceCapTableV1`] and
//! [`crate::kernel_module::LoadedKernelModuleTableL2`]). GK binds them at transaction
//! start and re-checks them at every hook point, so the same guest ELF under a
//! different stamp produces a different verdict, while nothing can swap a table
//! *inside* a transaction. The ISA and the HCALL set are not part of a profile.
//!
//! These historical table fingerprints use non-crypto FNV-1a. They are not
//! the Stable V1 SHA-256 CodeDigest or a cryptographic commitment.
//!
//! Counters (`bind_count` / `recheck_count` / `violation_count`) and the
//! `observed_*` digests are GK write-back: Host stamps 0 and reads them after the
//! run, which is also how a Host can learn the digests it should stamp next time.

use crate::{
    hook::{
        ASSET_RECORD_BUF_MAX_ROWS, ASSET_RECORD_BUF_OFFSET, HOOK_TABLE_MAX_ENTRIES, HookTableV1,
        MANDATORY_HOOK_MAX_ENTRIES, MandatoryHookTableV1, SERVICE_CAP_MAX_ENTRIES, ServiceCapTableV1,
    },
    kcall_hook_l2::{KCALL_HOOK_MAX_BINDINGS_L2, KCallHookTableL2},
    kernel_module::{LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES, LoadedKernelModuleTableL2},
    layout::shared::POOL_ABI_RESERVATION_BASE,
};

/// GK-local placement of the one sealed Stable V1 Profile blob.
///
/// This is not part of the public Profile wire: the Host maps the selected
/// Profile at this reservation address before entering the Kernel.  The full
/// 4 KiB window replaces the historical 128-byte row plus five independently
/// mutable directories at `0x25000..0x25fff`.
pub const ACTIVE_PROFILE_BLOB_OFFSET: u32 = crate::layout::shared::ACTIVE_PROFILE_BLOB_OFFSET;
pub const ACTIVE_PROFILE_BLOB_ADDRESS: u32 = POOL_ABI_RESERVATION_BASE.wrapping_add(ACTIVE_PROFILE_BLOB_OFFSET);
pub const ACTIVE_PROFILE_BLOB_CAPACITY: u32 = txplane_abi::suite::stable_v1::resource_budget::PROFILE_BYTES;

/// Wire magic `"XPF0"` (little-endian).
pub const EXECUTION_PROFILE_MAGIC: u32 = u32::from_le_bytes(*b"XPF0");
pub const EXECUTION_PROFILE_VERSION: u32 = 3;

/// Last table in the reservation window before the module image pool.
pub const EXECUTION_PROFILE_OFFSET: u32 = 0x0001_1D80;

/// Bind must match the stamped digests; a mismatch halts before USER runs.
pub const EXECUTION_PROFILE_FLAG_ENFORCE: u32 = 1 << 0;
/// Re-check the bound digests at every hook point (mid-transaction swap = fail-closed).
///
/// GK also locks when the profile row is absent: locking is mechanism, not policy.
pub const EXECUTION_PROFILE_FLAG_LOCK: u32 = 1 << 1;

/// FNV-1a offset basis; shared by Host and GK.
pub const PROFILE_DIGEST_INIT: u32 = 0x811c_9dc5;

/// Folds one little-endian `u32` word into a configuration digest.
///
/// GK reads the same words straight out of the table (all four are `repr(C)`
/// arrays of `u32` with a 16-byte header), so field order **is** the wire order.
/// Shifts rather than `to_le_bytes()`: GK folds this on the hot hook path, and a
/// byte array makes LLVM spill it to the trap stack per call.
#[inline]
pub const fn profile_digest_step(acc: u32, word: u32) -> u32 {
    let mut hash = acc;
    let mut shift = 0u32;
    while shift < 32 {
        hash ^= (word >> shift) & 0xff;
        hash = hash.wrapping_mul(0x0100_0193);
        shift += 8;
    }
    hash
}

/// `magic`, `version` and the clamped row count start every table digest.
///
/// The GK-written counter at header word 3 is deliberately **not** folded: the
/// kernel bumps it while the transaction runs.
#[inline]
fn digest_header(magic: u32, version: u32, clamped_count: u32) -> u32 {
    let acc = profile_digest_step(PROFILE_DIGEST_INIT, magic);
    let acc = profile_digest_step(acc, version);
    profile_digest_step(acc, clamped_count)
}

/// Entry bindings: `<handle, entry, mask, config, module, scope>` per row.
pub fn hook_table_config_digest(table: &HookTableV1) -> u32 {
    let count = (table.entry_count as usize).min(HOOK_TABLE_MAX_ENTRIES);
    let mut acc = digest_header(table.magic, table.version, count as u32);
    for row in table.entries.iter().take(count) {
        acc = profile_digest_step(acc, row.contract_handle);
        acc = profile_digest_step(acc, row.entry_id);
        acc = profile_digest_step(acc, row.hook_mask);
        acc = profile_digest_step(acc, row.config_ref);
        acc = profile_digest_step(acc, row.module_id);
        acc = profile_digest_step(acc, row.scope);
    }
    acc
}

/// Profile-owned KCALL hook directory. The GK observation counter is excluded.
pub fn kcall_hook_config_digest(table: &KCallHookTableL2) -> u32 {
    let count = (table.binding_count as usize).min(KCALL_HOOK_MAX_BINDINGS_L2);
    let mut acc = digest_header(table.magic, table.version, count as u32);
    for row in table.bindings.iter().take(count) {
        acc = profile_digest_step(acc, row.kcall_id);
        acc = profile_digest_step(acc, row.binding_id);
        acc = profile_digest_step(acc, row.module_id);
        acc = profile_digest_step(acc, row.config_ref);
        acc = profile_digest_step(acc, row.config_length);
        acc = profile_digest_step(acc, row.reserved);
    }
    acc
}

/// Combines entry-selected and Profile-owned KCALL hooks without changing the
/// local 64-byte Profile carrier. This remains an L2 identity, not upstream V1.
#[inline]
pub fn profile_hook_config_digest(hooks: &HookTableV1, kcall_hooks: &KCallHookTableL2) -> u32 {
    profile_digest_step(hook_table_config_digest(hooks), kcall_hook_config_digest(kcall_hooks))
}

/// System-forced hooks (7d). `dispatch_count` is excluded, the rows are not.
pub fn mandatory_hook_config_digest(table: &MandatoryHookTableV1) -> u32 {
    let count = (table.entry_count as usize).min(MANDATORY_HOOK_MAX_ENTRIES);
    let mut acc = digest_header(table.magic, table.version, count as u32);
    for row in table.entries.iter().take(count) {
        acc = profile_digest_step(acc, row.module_id);
        acc = profile_digest_step(acc, row.hook_mask);
        acc = profile_digest_step(acc, row.config_ref);
        acc = profile_digest_step(acc, row.scope);
    }
    acc
}

/// Per-domain outbound capabilities (7b).
pub fn service_cap_config_digest(table: &ServiceCapTableV1) -> u32 {
    let count = (table.entry_count as usize).min(SERVICE_CAP_MAX_ENTRIES);
    let mut acc = digest_header(table.magic, table.version, count as u32);
    for row in table.entries.iter().take(count) {
        acc = profile_digest_step(acc, row.domain_id);
        acc = profile_digest_step(acc, row.capability_bits);
        acc = profile_digest_step(acc, row.reserved0);
        acc = profile_digest_step(acc, row.reserved1);
    }
    acc
}

/// Admitted PIC modules (5e / 7d). Row `digest` is folded in, so binding the
/// table transitively binds every module image GK later verifies against it.
pub fn kernel_module_config_digest(table: &LoadedKernelModuleTableL2) -> u32 {
    let count = (table.entry_count as usize).min(LOADED_KERNEL_MODULE_TABLE_L2_MAX_ENTRIES);
    let mut acc = digest_header(table.magic, table.version, count as u32);
    for row in table.entries.iter().take(count) {
        acc = profile_digest_step(acc, row.module_id);
        acc = profile_digest_step(acc, row.kind);
        acc = profile_digest_step(acc, row.flags);
        acc = profile_digest_step(acc, row.abi_version);
        acc = profile_digest_step(acc, row.digest);
        acc = profile_digest_step(acc, row.entry_off);
        acc = profile_digest_step(acc, row.stack_budget);
        acc = profile_digest_step(acc, row.image_off);
        acc = profile_digest_step(acc, row.image_len);
        acc = profile_digest_step(acc, row.trace_requirement);
    }
    acc
}

/// The configuration a transaction is admitted under. Zeroed / bad magic → GK
/// self-binds what it finds and still locks it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecutionProfileV1 {
    pub magic: u32,
    pub version: u32,
    /// Host-chosen id, opaque to GK; only echoed for the run log / tests.
    pub profile_id: u32,
    pub flags: u32,
    /// Expected digests (0 = no expectation for that table).
    pub hook_digest: u32,
    pub mandatory_digest: u32,
    pub service_cap_digest: u32,
    pub module_digest: u32,
    /// GK write-back: one bind per transaction.
    pub bind_count: u32,
    /// GK write-back: hook-point re-checks performed while locked.
    pub recheck_count: u32,
    /// GK write-back: re-checks that found a changed table (each one halts).
    pub violation_count: u32,
    /// GK write-back: what GK actually computed at bind time.
    pub observed_hook_digest: u32,
    pub observed_mandatory_digest: u32,
    pub observed_service_cap_digest: u32,
    pub observed_module_digest: u32,
    /// Paper `TraceLevel` (`TRACE_LEVEL_*`). Host `0` = first-paper LINEAGE.
    pub trace_level: u32,
}

impl ExecutionProfileV1 {
    pub const BYTE_LEN: u32 = 64;

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(EXECUTION_PROFILE_OFFSET)
    }

    /// Active row with no expectation: GK self-binds the tables and locks them.
    #[inline]
    pub const fn empty_active() -> Self {
        Self {
            magic: EXECUTION_PROFILE_MAGIC,
            version: EXECUTION_PROFILE_VERSION,
            profile_id: 0,
            flags: EXECUTION_PROFILE_FLAG_LOCK,
            hook_digest: 0,
            mandatory_digest: 0,
            service_cap_digest: 0,
            module_digest: 0,
            bind_count: 0,
            recheck_count: 0,
            violation_count: 0,
            observed_hook_digest: 0,
            observed_mandatory_digest: 0,
            observed_service_cap_digest: 0,
            observed_module_digest: 0,
            trace_level: 0,
        }
    }

    /// Binds `profile_id` to the tables as currently stamped (ENFORCE + LOCK).
    pub fn bind(
        profile_id: u32,
        hooks: &HookTableV1,
        kcall_hooks: &KCallHookTableL2,
        mandatory: &MandatoryHookTableV1,
        caps: &ServiceCapTableV1,
        modules: &LoadedKernelModuleTableL2,
    ) -> Self {
        Self {
            profile_id,
            flags: EXECUTION_PROFILE_FLAG_ENFORCE | EXECUTION_PROFILE_FLAG_LOCK,
            hook_digest: profile_hook_config_digest(hooks, kcall_hooks),
            mandatory_digest: mandatory_hook_config_digest(mandatory),
            service_cap_digest: service_cap_config_digest(caps),
            module_digest: kernel_module_config_digest(modules),
            ..Self::empty_active()
        }
    }

    #[inline]
    pub const fn is_active(self) -> bool {
        self.magic == EXECUTION_PROFILE_MAGIC && self.version == EXECUTION_PROFILE_VERSION
    }

    #[inline]
    pub const fn enforces(self) -> bool {
        self.flags & EXECUTION_PROFILE_FLAG_ENFORCE != 0
    }

    #[inline]
    pub const fn locks(self) -> bool {
        self.flags & EXECUTION_PROFILE_FLAG_LOCK != 0
    }

    /// Whether the stamped expectations match these tables (Host deploy check).
    ///
    /// A zero expectation is "no expectation": Host may pin a subset.
    pub fn matches(
        self,
        hooks: &HookTableV1,
        kcall_hooks: &KCallHookTableL2,
        mandatory: &MandatoryHookTableV1,
        caps: &ServiceCapTableV1,
        modules: &LoadedKernelModuleTableL2,
    ) -> bool {
        let pinned = [
            (self.hook_digest, profile_hook_config_digest(hooks, kcall_hooks)),
            (self.mandatory_digest, mandatory_hook_config_digest(mandatory)),
            (self.service_cap_digest, service_cap_config_digest(caps)),
            (self.module_digest, kernel_module_config_digest(modules)),
        ];
        pinned
            .iter()
            .all(|(expected, actual)| *expected == 0 || expected == actual)
    }
}

const _: [(); 64] = [(); size_of::<ExecutionProfileV1>()];
const _: () = assert!(ExecutionProfileV1::BYTE_LEN as usize == size_of::<ExecutionProfileV1>());
/// Closes the reservation window: after the 7d record buffer, before the images.
const _: () = assert!(
    ASSET_RECORD_BUF_OFFSET + crate::hook::AssetOutflowRecordV1::BYTE_LEN * ASSET_RECORD_BUF_MAX_ROWS as u32
        <= EXECUTION_PROFILE_OFFSET
);
const _: () = assert!(
    EXECUTION_PROFILE_OFFSET + ExecutionProfileV1::BYTE_LEN <= crate::kernel_module::KERNEL_MODULE_IMAGE_OFFSET
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        contract_table::ENTRY_ID_PRIMARY,
        hook::{HOOK_MODULE_PIC_NO_REENTRY, HookBindingV1, MandatoryHookEntryV1, ServiceCapEntryV1},
        kernel_module::{KERNEL_MODULE_FLAG_PRESENT, KERNEL_MODULE_KIND_SECURITY, LoadedKernelModuleEntryL2},
    };

    fn tables() -> (
        HookTableV1,
        MandatoryHookTableV1,
        ServiceCapTableV1,
        LoadedKernelModuleTableL2,
    ) {
        (
            HookTableV1::from_bindings(&[HookBindingV1::no_reentry(0, ENTRY_ID_PRIMARY)]),
            MandatoryHookTableV1::empty_active(),
            ServiceCapTableV1::empty_active(),
            LoadedKernelModuleTableL2::empty_active(),
        )
    }

    /// V7e-1 ABI: profile row layout + the digest reacts to a binding change.
    #[test]
    fn v7e1_profile_layout_and_binding_digest() {
        let (hooks, mandatory, caps, modules) = tables();
        let kcall_hooks = KCallHookTableL2::empty_active();
        let profile = ExecutionProfileV1::bind(7, &hooks, &kcall_hooks, &mandatory, &caps, &modules);
        assert!(profile.is_active() && profile.enforces() && profile.locks());
        assert_eq!(profile.profile_id, 7);
        assert!(profile.matches(&hooks, &kcall_hooks, &mandatory, &caps, &modules));
        assert_eq!(profile.bind_count, 0, "Host stamps 0; GK bumps");
        assert_eq!(profile.observed_hook_digest, 0, "GK write-back only");

        // Same ELF, different stamp: the pinned digest must move.
        let swapped = HookTableV1::from_bindings(&[HookBindingV1::no_reentry_with_module(
            0,
            ENTRY_ID_PRIMARY,
            HOOK_MODULE_PIC_NO_REENTRY,
        )]);
        assert_ne!(
            hook_table_config_digest(&hooks),
            hook_table_config_digest(&swapped),
            "ModuleID is part of the configuration identity"
        );
        assert!(!profile.matches(&swapped, &kcall_hooks, &mandatory, &caps, &modules));
        assert_ne!(
            hook_table_config_digest(&HookTableV1::empty_active()),
            hook_table_config_digest(&hooks),
            "unbinding a hook must not keep the digest"
        );

        assert_eq!(core::mem::offset_of!(ExecutionProfileV1, profile_id), 8);
        assert_eq!(core::mem::offset_of!(ExecutionProfileV1, flags), 12);
        assert_eq!(core::mem::offset_of!(ExecutionProfileV1, hook_digest), 16);
        assert_eq!(core::mem::offset_of!(ExecutionProfileV1, module_digest), 28);
        assert_eq!(core::mem::offset_of!(ExecutionProfileV1, bind_count), 32);
        assert_eq!(core::mem::offset_of!(ExecutionProfileV1, recheck_count), 36);
        assert_eq!(core::mem::offset_of!(ExecutionProfileV1, violation_count), 40);
        assert_eq!(core::mem::offset_of!(ExecutionProfileV1, observed_hook_digest), 44);
        assert_eq!(
            ExecutionProfileV1::reservation_address(),
            POOL_ABI_RESERVATION_BASE + EXECUTION_PROFILE_OFFSET
        );
        assert!(!ExecutionProfileV1::default().is_active(), "zeroed row = self-bind");
        assert_eq!(core::mem::offset_of!(ExecutionProfileV1, trace_level), 60);
        assert_eq!(core::mem::size_of::<ExecutionProfileV1>(), 64);
        assert!(crate::gate::module_trace_admitted(0, crate::gate::TRACE_LEVEL_LINEAGE));
        assert!(!crate::gate::module_trace_admitted(
            crate::gate::TRACE_LEVEL_EFFECT,
            crate::gate::TRACE_LEVEL_LINEAGE
        ));
    }

    /// V7e-1 ABI: GK counter write-back must not disturb a bound digest.
    #[test]
    fn v7e1_digest_ignores_gk_counters() {
        let (hooks, _, _, modules) = tables();
        let mut mandatory =
            MandatoryHookTableV1::from_entries(&[MandatoryHookEntryV1::no_reentry(HOOK_MODULE_PIC_NO_REENTRY)]);
        let mut caps = ServiceCapTableV1::from_entries(&[ServiceCapEntryV1::compute(1)]);
        let before = (
            mandatory_hook_config_digest(&mandatory),
            service_cap_config_digest(&caps),
        );

        mandatory.dispatch_count = 9;
        caps.dispatch_count = 4;
        assert_eq!(
            (
                mandatory_hook_config_digest(&mandatory),
                service_cap_config_digest(&caps)
            ),
            before,
            "dispatch counters are GK write-back, not configuration"
        );

        let mut cap_swap = caps;
        cap_swap.entries[0].capability_bits ^= 1;
        assert_ne!(service_cap_config_digest(&cap_swap), before.1);

        let mut with_module = modules;
        with_module.entry_count = 1;
        with_module.entries[0] = LoadedKernelModuleEntryL2 {
            module_id: HOOK_MODULE_PIC_NO_REENTRY,
            kind: KERNEL_MODULE_KIND_SECURITY,
            flags: KERNEL_MODULE_FLAG_PRESENT,
            abi_version: 1,
            digest: 0xdead_beef,
            entry_off: 0,
            stack_budget: crate::kernel_module::KERNEL_MODULE_STACK_SIZE,
            image_off: 0,
            image_len: 56,
            trace_requirement: crate::kernel_module::TRACE_REQUIREMENT_EFFECT,
        };
        assert_ne!(
            kernel_module_config_digest(&with_module),
            kernel_module_config_digest(&modules),
            "admitting a module changes the profile"
        );
        let mut tampered = with_module;
        tampered.entries[0].digest ^= 1;
        assert_ne!(
            kernel_module_config_digest(&tampered),
            kernel_module_config_digest(&with_module),
            "CodeDigest is folded in, so an image swap needs a row swap too"
        );
        let kcall_hooks = KCallHookTableL2::empty_active();
        let profile = ExecutionProfileV1::bind(1, &hooks, &kcall_hooks, &mandatory, &caps, &with_module);
        assert!(!profile.matches(&hooks, &kcall_hooks, &mandatory, &caps, &tampered));
    }
}
