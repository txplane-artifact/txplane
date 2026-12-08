//! T57 **7a/7b/7c** hook dispatcher ABI.
//!
//! # Kernel-local hook runtime carrier
//!
//! Stable V1 is the only Kernel composition, so this carrier is always compiled
//! and is not selected by a separate Cargo feature. Public module admission
//! requires the shared Security ABI V3; helper entries use Helper ABI V2.
//!
//! Host stamps [`HookTableV1`] (per-entry [`HookBindingV1::hook_mask`]),
//! [`ServiceCapTableV1`] (per-domain capability bits) and
//! [`AssetPolicyTableV1`] (the `ConfigRef` target of a SEAL binding).
//! GK fills [`CallEnterContext`] / [`ServiceRequestContext`] /
//! [`TxEffectSealContext`] from kernel state (never a user buffer).
//!
//! **7a:** built-in `NoReentry` when the entered export is bound.
//! **7b:** built-in capability check before outbound ledger/COMPUTE HCALLs.
//! CONTEXT / MEMORY / EFFECT STAGE stay off the SERVICE path (whitelist).
//! **7c:** built-in `AssetOutflowGuard` on `TX_EFFECT_SEAL`; the chain adapter
//! defines the canonical asset record ([`AssetOutflowRecordV1`]) and its limits.
//! **7d:** [`HookBindingV1::module_id`] may name a SECURITY descriptor in the
//! transaction-bound shared Profile, so the same decision runs as an in-kernel
//! PIC; [`MandatoryHookTableV1`] is the paper's system-forced layer,
//! which runs before entry bindings at every hook point.

use crate::{
    entry_abi::ENTRY_ABI_MAX_ENTRIES,
    gate::{
        FRAME_HISTORY_CAPACITY, HCALL_COMPUTE_BLAKE2S_256, HCALL_COMPUTE_BLS12381_G2_VERIFY,
        HCALL_COMPUTE_ED25519_VERIFY, HCALL_COMPUTE_SHA256, KcallServiceReqV1,
    },
    layout::shared::POOL_ABI_RESERVATION_BASE,
};

/// Wire magic `"HKT0"` (little-endian).
pub const HOOK_TABLE_MAGIC: u32 = u32::from_le_bytes(*b"HKT0");
pub const HOOK_TABLE_VERSION: u32 = 1;

/// After the Policy-PIC module stack; before [`crate::kernel_module::KERNEL_MODULE_IMAGE_OFFSET`].
pub const HOOK_TABLE_OFFSET: u32 = crate::layout::shared::HOOK_DIRECTORY_OFFSET;
pub const HOOK_TABLE_MAX_ENTRIES: usize = ENTRY_ABI_MAX_ENTRIES;

/// GK-owned hook-context scratch (CALL_ENTER / SERVICE_REQUEST overwrite).
pub const HOOK_CTX_OFFSET: u32 = 0x0001_1A00;
/// Host-stamped per-domain service capabilities (after [`CallEnterContext`]).
pub const SERVICE_CAP_TABLE_OFFSET: u32 = crate::layout::shared::SERVICE_CAP_DIRECTORY_OFFSET;
pub const SERVICE_CAP_MAX_ENTRIES: usize = txplane_abi::suite::stable_v1::resource_budget::LOADED_DOMAINS as usize;

/// Host-stamped SEAL `ConfigRef` target (7c); GK writes the observed totals back.
pub const ASSET_POLICY_TABLE_OFFSET: u32 = 0x0001_1C00;
pub const ASSET_POLICY_MAX_ENTRIES: usize = 4;

/// Host-stamped system-forced hooks (7d); run before any entry binding.
pub const MANDATORY_HOOK_TABLE_OFFSET: u32 = 0x0001_1CA0;
pub const MANDATORY_HOOK_MAX_ENTRIES: usize = 4;

/// GK-owned canonical asset records for the SEAL policy under judgement (7d).
///
/// A Security PIC reads its records here: GK canonicalizes and subtree-scopes
/// them (mechanism), the module sums and compares (policy).
pub const ASSET_RECORD_BUF_OFFSET: u32 = 0x0001_1D00;
pub const ASSET_RECORD_BUF_MAX_ROWS: usize = 8;
// EXECUTION_PROFILE (7e, `XPF0`) closes the window at 0x1_1D80; see
// [`crate::execution_profile`]. Its digests pin the three tables above plus
// the module table, so GK can bind them for the whole transaction.

/// Wire magic `"HCTX"` (little-endian).
pub const HOOK_CONTEXT_MAGIC: u32 = u32::from_le_bytes(*b"HCTX");
pub const HOOK_CONTEXT_VERSION: u32 = 1;

/// Hook-point id in [`HookContextHeader::hook_point`].
pub const HOOK_POINT_CALL_ENTER: u32 = 1;
pub const HOOK_POINT_SERVICE_REQUEST: u32 = 2;
pub const HOOK_POINT_TX_EFFECT_SEAL: u32 = 3;

/// Built-in `NoReentry` on [`HOOK_POINT_CALL_ENTER`].
pub const HOOK_MASK_NO_REENTRY: u32 = 1 << 0;
/// Built-in `AssetOutflowGuard` on [`HOOK_POINT_TX_EFFECT_SEAL`] (7c).
///
/// Entering a bound export registers an `ActiveTxPolicy` (paper §5.1) whose
/// `RootFrameID` is the entered frame; SEAL only scans that subtree.
pub const HOOK_MASK_TX_EFFECT_SEAL: u32 = 1 << 1;

/// Paper `ModuleID` of the built-in guard (7d links it as a PIC instead).
pub const HOOK_MODULE_ASSET_OUTFLOW_GUARD: u32 = 1;
/// Paper `ModuleID` of the built-in `NoReentry`.
pub const HOOK_MODULE_NO_REENTRY: u32 = 2;
/// `ModuleID`s at or above this are SECURITY PIC rows, not built-ins (7d).
pub const HOOK_MODULE_PIC_MIN: u32 = 16;
/// Host-admitted `NoReentry` PIC (same decision as [`HOOK_MODULE_NO_REENTRY`]).
pub const HOOK_MODULE_PIC_NO_REENTRY: u32 = 16;
/// Host-admitted `AssetOutflowGuard` PIC (same decision as the built-in).
pub const HOOK_MODULE_PIC_ASSET_GUARD: u32 = 17;

/// Shared security-module ABI constants used when validating loaded modules.
/// Stable V1 admits V3; V2 remains available only for explicit rejection and
/// migration tests.
///
/// Wire contract: `a0` = GK-filled hook context VA, return `a0 == 0` ALLOW and
/// nonzero DENY. The module may read the context and its own config row; GK
/// ignores anything it writes there, so a module cannot widen a decision.
pub use crate::wire::hook::{SECURITY_HOOK_ABI_V2, SECURITY_HOOK_ABI_V3};

/// SECURITY PIC return values in `a0`.
pub const HOOK_DECISION_ALLOW: u32 = 0;
pub const HOOK_DECISION_DENY: u32 = 1;

/// Bounded detail tags for a denied security decision.
pub const HOOK_DETAIL_NONE: u32 = 0;
pub const HOOK_DETAIL_ENTRY: u32 = 1;
pub const HOOK_DETAIL_ASSET: u32 = 2;
pub const HOOK_DETAIL_BUDGET: u32 = 3;

/// Fixed SECURITY-module helper trampoline PCs.  These three entry points live
/// in the mini-kernel's dedicated `.hook_helpers` linker window.  Keeping the
/// entries fixed lets the VM distinguish a legitimate helper call from a PIC
/// attempting to jump into arbitrary kernel text.
pub const HOOK_HELPER_REF_LEN_PC: u32 = crate::gate::KERNEL_BASE + crate::wire::hook::SECURITY_HELPER_REF_LEN_OFFSET_V2;
pub const HOOK_HELPER_REF_READ_PC: u32 =
    crate::gate::KERNEL_BASE + crate::wire::hook::SECURITY_HELPER_REF_READ_OFFSET_V2;
pub const HOOK_HELPER_AUTHORITY_LOOKUP_PC: u32 =
    crate::gate::KERNEL_BASE + crate::wire::hook::SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2;

pub const HOOK_HELPER_STATUS_OK: u32 = crate::wire::hook::SECURITY_HELPER_STATUS_OK_V2;
pub const HOOK_HELPER_STATUS_BAD_REFERENCE: u32 = crate::wire::hook::SECURITY_HELPER_STATUS_BAD_REFERENCE_V2;

/// Read-only helper vector passed to SECURITY PICs in `a2`.
///
/// The table occupies the SECURITY invocation's module-context scratch.  A
/// POLICY invocation uses the same scratch at a different time, so no new ABI
/// reservation range is required.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HookHelperTableV1 {
    pub magic: u32,
    pub version: u32,
    pub byte_len: u32,
    pub flags: u32,
    pub ref_len_pc: u32,
    pub ref_read_pc: u32,
    pub authority_lookup_pc: u32,
    pub reserved: u32,
}

impl HookHelperTableV1 {
    pub const MAGIC: u32 = u32::from_le_bytes(*b"HHP0");
    pub const VERSION: u32 = 1;
    pub const BYTE_LEN: u32 = 32;

    #[inline]
    pub const fn active() -> Self {
        Self {
            magic: Self::MAGIC,
            version: Self::VERSION,
            byte_len: Self::BYTE_LEN,
            flags: 0,
            ref_len_pc: HOOK_HELPER_REF_LEN_PC,
            ref_read_pc: HOOK_HELPER_REF_READ_PC,
            authority_lookup_pc: HOOK_HELPER_AUTHORITY_LOOKUP_PC,
            reserved: 0,
        }
    }

    #[inline]
    pub const fn is_active(self) -> bool {
        self.magic == Self::MAGIC
            && self.version == Self::VERSION
            && self.byte_len == Self::BYTE_LEN
            && self.flags == 0
            && self.ref_len_pc == HOOK_HELPER_REF_LEN_PC
            && self.ref_read_pc == HOOK_HELPER_REF_READ_PC
            && self.authority_lookup_pc == HOOK_HELPER_AUTHORITY_LOOKUP_PC
            && self.reserved == 0
    }

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE + crate::kernel_module::KERNEL_MODULE_CTX_OFFSET
    }
}

/// Kernel-local historical name for the shared Stable V1 opaque reference.
pub type ContextRefV1 = crate::wire::hook::SecurityOpaqueRefV1;

/// Dedicated writable decision record passed to a SECURITY PIC in `a1`.
///
/// The hook context in `a0` remains GK-owned input.  A zero record paired with
/// `DENY` is the backwards-compatible generic deny used by the existing PIC
/// fixtures; an ALLOW must leave this record fully zeroed.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HookDecisionOutV1 {
    pub error_code: u32,
    pub detail_kind: u32,
    pub detail0: u32,
    pub detail1: u32,
}

impl HookDecisionOutV1 {
    pub const BYTE_LEN: u32 = 16;

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.error_code == 0 && self.detail_kind == 0 && self.detail0 == 0 && self.detail1 == 0
    }

    #[inline]
    pub const fn is_canonical_deny(self) -> bool {
        self.error_code == 0 || (self.detail_kind >= HOOK_DETAIL_ENTRY && self.detail_kind <= HOOK_DETAIL_BUDGET)
    }
}

/// Paper `Scope` on a binding row: judged per entered frame (`NoReentry`).
pub const HOOK_SCOPE_FRAME: u32 = 0;
/// Paper `Scope`: judged over the entered frame's subtree (`ActiveTxPolicy`).
pub const HOOK_SCOPE_SUBTREE: u32 = 1;

/// True when `module_id` names a Host-stamped PIC instead of a built-in.
#[inline]
pub const fn hook_module_is_pic(module_id: u32) -> bool {
    module_id >= HOOK_MODULE_PIC_MIN
}

/// Experimental-chain asset adapter: `EventLog` type carrying [`AssetOutflowRecordV1`].
///
/// Inside the Demo `event_type` range (`1..=16`); the `userSeal*` fixtures and the
/// Host `AssetPolicyTableV1` stamp share these values.
pub const DEMO_ASSET_EVENT_TYPE: u32 = 3;
/// Recipient the adapter accepts in the 7c fixtures.
pub const DEMO_ASSET_RECIPIENT_ID: u32 = 9;
/// Outflow the root frame declares (outside a child-bound policy subtree).
pub const DEMO_ASSET_ROOT_AMOUNT: u32 = 7;
/// Outflow the callee frame declares (inside the policy subtree).
pub const DEMO_ASSET_CHILD_AMOUNT: u32 = 5;

/// Wire magic `"CAP0"` (little-endian).
pub const SERVICE_CAP_TABLE_MAGIC: u32 = u32::from_le_bytes(*b"CAP0");
pub const SERVICE_CAP_TABLE_VERSION: u32 = 1;

/// Wire magic `"APT0"` (little-endian).
pub const ASSET_POLICY_TABLE_MAGIC: u32 = u32::from_le_bytes(*b"APT0");
pub const ASSET_POLICY_TABLE_VERSION: u32 = 1;

/// Profile bit: domain may request COMPUTE-family outbound HCALLs.
pub const SERVICE_CAP_COMPUTE: u32 = 1 << 0;
/// Profile bit: domain may request ledger `HCALL_STATE_READ`.
pub const SERVICE_CAP_LEDGER: u32 = 1 << 1;
/// Capability bits admitted by the V1 service directory.
pub const SERVICE_CAP_KNOWN_BITS: u32 = SERVICE_CAP_COMPUTE | SERVICE_CAP_LEDGER;

/// Hook bits admitted by the V1 hook directory.
pub const HOOK_MASK_KNOWN: u32 = HOOK_MASK_NO_REENTRY | HOOK_MASK_TX_EFFECT_SEAL;

/// Ancestor walk matches FrameHistory capacity (cannot be longer than published frames).
pub const CALL_ENTER_MAX_ANCESTORS: usize = FRAME_HISTORY_CAPACITY;

/// Common header on every hook-point context.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HookContextHeader {
    pub magic: u32,
    pub version: u32,
    pub hook_point: u32,
    pub flags: u32,
}

impl HookContextHeader {
    pub const BYTE_LEN: u32 = 16;

    #[inline]
    pub const fn call_enter() -> Self {
        Self {
            magic: HOOK_CONTEXT_MAGIC,
            version: HOOK_CONTEXT_VERSION,
            hook_point: HOOK_POINT_CALL_ENTER,
            flags: 0,
        }
    }

    #[inline]
    pub const fn is_call_enter(self) -> bool {
        self.magic == HOOK_CONTEXT_MAGIC
            && self.version == HOOK_CONTEXT_VERSION
            && self.hook_point == HOOK_POINT_CALL_ENTER
    }

    #[inline]
    pub const fn service_request() -> Self {
        Self {
            magic: HOOK_CONTEXT_MAGIC,
            version: HOOK_CONTEXT_VERSION,
            hook_point: HOOK_POINT_SERVICE_REQUEST,
            flags: 0,
        }
    }

    #[inline]
    pub const fn is_service_request(self) -> bool {
        self.magic == HOOK_CONTEXT_MAGIC
            && self.version == HOOK_CONTEXT_VERSION
            && self.hook_point == HOOK_POINT_SERVICE_REQUEST
    }

    #[inline]
    pub const fn tx_effect_seal() -> Self {
        Self {
            magic: HOOK_CONTEXT_MAGIC,
            version: HOOK_CONTEXT_VERSION,
            hook_point: HOOK_POINT_TX_EFFECT_SEAL,
            flags: 0,
        }
    }

    #[inline]
    pub const fn is_tx_effect_seal(self) -> bool {
        self.magic == HOOK_CONTEXT_MAGIC
            && self.version == HOOK_CONTEXT_VERSION
            && self.hook_point == HOOK_POINT_TX_EFFECT_SEAL
    }
}

/// One FrameTable ancestor of the candidate (does **not** include the child itself).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AncestorRefV1 {
    pub frame_id: u32,
    /// Paper `SubjectID` = user-visible [`crate::contract_table`] handle.
    pub subject_id: u32,
    pub entry_id: u32,
    pub reserved: u32,
}

impl AncestorRefV1 {
    pub const BYTE_LEN: u32 = 16;
}

// The wire order is independent of the alignment of the input buffer. List
// the payload fields once so the encoder and decoder use the same order.
#[cfg(test)]
fn context_ref_words(reference: ContextRefV1) -> [u32; 5] {
    [
        reference.kind,
        reference.tx_generation,
        reference.invocation_generation,
        reference.row_count,
        reference.opaque_id,
    ]
}

macro_rules! hook_context_codec {
    (words: [$($word:ident),+], refs: [$($reference:ident),+]) => {
        #[inline(always)]
        fn wire_words(&mut self) -> [&mut u32; Self::BYTE_LEN as usize / 4] {
            [
                &mut self.header.magic, &mut self.header.version,
                &mut self.header.hook_point, &mut self.header.flags,
                $(&mut self.$word,)+
                $(&mut self.$reference.kind, &mut self.$reference.tx_generation,
                  &mut self.$reference.invocation_generation, &mut self.$reference.row_count,
                  &mut self.$reference.opaque_id,)+
            ]
        }

        #[inline]
        pub fn to_le_bytes(mut self) -> [u8; Self::BYTE_LEN as usize] {
            gkostd::wire_words::encode(&mut self, Self::wire_words)
        }

        #[inline]
        pub fn from_le_bytes(bytes: &[u8; Self::BYTE_LEN as usize]) -> Self {
            gkostd::wire_words::decode(bytes, Self::empty(), Self::wire_words)
        }
    };
}

/// GK-filled CALL_ENTER context. Grant set is empty in 7a (`grant_count == 0`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallEnterContext {
    pub header: HookContextHeader,
    pub domain_id: u32,
    /// Paper `SubjectID` of the **candidate** (`ContractHandle`).
    pub subject_id: u32,
    pub entry_id: u32,
    pub child_frame_id: u32,
    pub parent_frame_id: u32,
    pub ancestor_count: u32,
    /// Always `0` this wave (do not fake Grants).
    pub grant_count: u32,
    pub grant_set_ref: u32,
    /// P4 typed handles. Variable rows remain GK-private and are exposed only
    /// through the helper vector passed in `a2`.
    pub ancestors_ref: ContextRefV1,
    pub authority_ref: ContextRefV1,
    pub input_ref: ContextRefV1,
}

impl Default for CallEnterContext {
    fn default() -> Self {
        Self::empty()
    }
}

impl CallEnterContext {
    pub const BYTE_LEN: u32 = HookContextHeader::BYTE_LEN + 32 + 3 * ContextRefV1::BYTE_LEN;

    #[inline]
    pub const fn empty() -> Self {
        Self {
            header: HookContextHeader {
                magic: 0,
                version: 0,
                hook_point: 0,
                flags: 0,
            },
            domain_id: 0,
            subject_id: 0,
            entry_id: 0,
            child_frame_id: 0,
            parent_frame_id: 0,
            ancestor_count: 0,
            grant_count: 0,
            grant_set_ref: 0,
            ancestors_ref: ContextRefV1 {
                kind: 0,
                tx_generation: 0,
                invocation_generation: 0,
                row_count: 0,
                opaque_id: 0,
            },
            authority_ref: ContextRefV1 {
                kind: 0,
                tx_generation: 0,
                invocation_generation: 0,
                row_count: 0,
                opaque_id: 0,
            },
            input_ref: ContextRefV1 {
                kind: 0,
                tx_generation: 0,
                invocation_generation: 0,
                row_count: 0,
                opaque_id: 0,
            },
        }
    }

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(HOOK_CTX_OFFSET)
    }

    hook_context_codec!(
        words: [
            domain_id, subject_id, entry_id, child_frame_id,
            parent_frame_id, ancestor_count, grant_count, grant_set_ref
        ],
        refs: [ancestors_ref, authority_ref, input_ref]
    );
}

/// GK-filled SERVICE_REQUEST context. I/O refs and budget are 0 this wave.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceRequestContext {
    pub header: HookContextHeader,
    pub service_id: u32,
    pub domain_id: u32,
    pub source_frame_id: u32,
    pub input_view_ref: u32,
    pub output_view_ref: u32,
    pub request_budget: u32,
    pub input_ref: ContextRefV1,
    pub output_ref: ContextRefV1,
}

impl Default for ServiceRequestContext {
    fn default() -> Self {
        Self::empty()
    }
}

impl ServiceRequestContext {
    pub const BYTE_LEN: u32 = HookContextHeader::BYTE_LEN + 24 + 2 * ContextRefV1::BYTE_LEN;

    #[inline]
    pub const fn empty() -> Self {
        Self {
            header: HookContextHeader {
                magic: 0,
                version: 0,
                hook_point: 0,
                flags: 0,
            },
            service_id: 0,
            domain_id: 0,
            source_frame_id: 0,
            input_view_ref: 0,
            output_view_ref: 0,
            request_budget: 0,
            input_ref: ContextRefV1 {
                kind: 0,
                tx_generation: 0,
                invocation_generation: 0,
                row_count: 0,
                opaque_id: 0,
            },
            output_ref: ContextRefV1 {
                kind: 0,
                tx_generation: 0,
                invocation_generation: 0,
                row_count: 0,
                opaque_id: 0,
            },
        }
    }

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(HOOK_CTX_OFFSET)
    }

    hook_context_codec!(
        words: [service_id, domain_id, source_frame_id, input_view_ref, output_view_ref, request_budget],
        refs: [input_ref, output_ref]
    );
}

/// GK-filled TX_EFFECT_SEAL context: one row per `ActiveTxPolicy` (paper §7.3).
///
/// Counts describe the **already collected** `EffectMaterialSet`; the hook runs
/// after material collection and before `HCALL_EFFECT_STAGE`. `FeeSettlement`
/// is Host-side and never appears here.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxEffectSealContext {
    pub header: HookContextHeader,
    /// Paper `ActiveTxPolicy.RootFrameID`: subtree this policy may judge.
    pub root_frame_id: u32,
    pub module_id: u32,
    /// HookTable row index that activated the policy.
    pub binding_id: u32,
    pub config_ref: u32,
    pub object_count: u32,
    pub write_epoch_count: u32,
    pub event_count: u32,
    /// Canonical asset records found inside `root_frame_id`'s subtree.
    pub asset_record_count: u32,
    pub observed_outflow: u32,
    /// Read-only handle to the authority tables (GrantTable / ObjectTable).
    pub authority_ref: u32,
    /// VA of `asset_record_count` [`AssetOutflowRecordV1`] rows (7d PIC input).
    pub records_ref: u32,
    /// VA of this policy's [`AssetPolicyEntryV1`] row (7d PIC input).
    pub config_row_va: u32,
    pub effects_ref: ContextRefV1,
    pub ancestry_ref: ContextRefV1,
    pub authority_context_ref: ContextRefV1,
}

impl Default for TxEffectSealContext {
    fn default() -> Self {
        Self::empty()
    }
}

impl TxEffectSealContext {
    pub const BYTE_LEN: u32 = HookContextHeader::BYTE_LEN + 48 + 3 * ContextRefV1::BYTE_LEN;

    #[inline]
    pub const fn empty() -> Self {
        Self {
            header: HookContextHeader {
                magic: 0,
                version: 0,
                hook_point: 0,
                flags: 0,
            },
            root_frame_id: 0,
            module_id: 0,
            binding_id: 0,
            config_ref: 0,
            object_count: 0,
            write_epoch_count: 0,
            event_count: 0,
            asset_record_count: 0,
            observed_outflow: 0,
            authority_ref: 0,
            records_ref: 0,
            config_row_va: 0,
            effects_ref: ContextRefV1 {
                kind: 0,
                tx_generation: 0,
                invocation_generation: 0,
                row_count: 0,
                opaque_id: 0,
            },
            ancestry_ref: ContextRefV1 {
                kind: 0,
                tx_generation: 0,
                invocation_generation: 0,
                row_count: 0,
                opaque_id: 0,
            },
            authority_context_ref: ContextRefV1 {
                kind: 0,
                tx_generation: 0,
                invocation_generation: 0,
                row_count: 0,
                opaque_id: 0,
            },
        }
    }

    /// Shares the GK hook-context scratch with CALL_ENTER / SERVICE_REQUEST.
    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(HOOK_CTX_OFFSET)
    }

    hook_context_codec!(
        words: [
            root_frame_id, module_id, binding_id, config_ref,
            object_count, write_epoch_count, event_count, asset_record_count,
            observed_outflow, authority_ref, records_ref, config_row_va
        ],
        refs: [effects_ref, ancestry_ref, authority_context_ref]
    );
}

/// Canonical asset outflow record (experimental chain adapter, paper §8.2).
///
/// GK derives one row per matching event: `source_frame_id` comes from the
/// `EventLog` (kernel-stamped), `recipient_id` / `amount` from the event
/// payload the adapter defined. A contract cannot forge the source frame.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AssetOutflowRecordV1 {
    pub source_frame_id: u32,
    pub recipient_id: u32,
    pub amount: u32,
    pub reserved: u32,
}

impl AssetOutflowRecordV1 {
    pub const BYTE_LEN: u32 = 16;
    /// Adapter payload wire size: `<recipient_id, amount>` little-endian.
    pub const PAYLOAD_LEN: u32 = 8;

    /// Base VA of the GK-written record buffer handed to a SEAL module (7d).
    #[inline]
    pub const fn buffer_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(ASSET_RECORD_BUF_OFFSET)
    }

    /// Parses the adapter payload; `None` when the event is not a full record.
    #[inline]
    pub fn from_payload(source_frame_id: u32, payload: &[u8]) -> Option<Self> {
        if payload.len() < Self::PAYLOAD_LEN as usize {
            return None;
        }
        let recipient_id = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let amount = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
        Some(Self {
            source_frame_id,
            recipient_id,
            amount,
            reserved: 0,
        })
    }

    /// Adapter payload bytes for a record (test fixtures / guest ELFs).
    #[inline]
    pub const fn payload_bytes(recipient_id: u32, amount: u32) -> [u8; 8] {
        let r = recipient_id.to_le_bytes();
        let a = amount.to_le_bytes();
        [r[0], r[1], r[2], r[3], a[0], a[1], a[2], a[3]]
    }
}

/// One Host-stamped `AssetOutflowGuard` config row (paper `ConfigRef` target).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AssetPolicyEntryV1 {
    /// HookTable row index this config belongs to.
    pub binding_id: u32,
    /// `EventLog` type the adapter reserved for asset outflow records.
    pub asset_event_type: u32,
    /// Inclusive net-outflow limit for the policy subtree.
    pub max_outflow: u32,
    /// Only recipient the adapter accepts (`0` = any recipient).
    pub allowed_recipient_id: u32,
    /// GK writeback: summed outflow inside the subtree.
    pub observed_outflow: u32,
    /// GK writeback: records counted inside the subtree.
    pub observed_record_count: u32,
    pub reserved0: u32,
    pub reserved1: u32,
}

impl AssetPolicyEntryV1 {
    pub const BYTE_LEN: u32 = 32;

    #[inline]
    pub const fn new(binding_id: u32, asset_event_type: u32, max_outflow: u32, allowed_recipient_id: u32) -> Self {
        Self {
            binding_id,
            asset_event_type,
            max_outflow,
            allowed_recipient_id,
            observed_outflow: 0,
            observed_record_count: 0,
            reserved0: 0,
            reserved1: 0,
        }
    }

    #[inline]
    pub const fn recipient_ok(self, recipient_id: u32) -> bool {
        self.allowed_recipient_id == 0 || self.allowed_recipient_id == recipient_id
    }
}

/// Guest-visible SEAL configs. Missing / bad magic with a SEAL binding → fail-closed.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetPolicyTableV1 {
    pub magic: u32,
    pub version: u32,
    pub entry_count: u32,
    /// GK increments once per SEAL dispatch (Host stamps 0).
    pub seal_dispatch_count: u32,
    pub entries: [AssetPolicyEntryV1; ASSET_POLICY_MAX_ENTRIES],
}

impl Default for AssetPolicyTableV1 {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            entry_count: 0,
            seal_dispatch_count: 0,
            entries: [AssetPolicyEntryV1::default(); ASSET_POLICY_MAX_ENTRIES],
        }
    }
}

impl AssetPolicyTableV1 {
    pub const BYTE_LEN: u32 = 16 + AssetPolicyEntryV1::BYTE_LEN * ASSET_POLICY_MAX_ENTRIES as u32;

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(ASSET_POLICY_TABLE_OFFSET)
    }

    #[inline]
    pub const fn empty_active() -> Self {
        Self {
            magic: ASSET_POLICY_TABLE_MAGIC,
            version: ASSET_POLICY_TABLE_VERSION,
            entry_count: 0,
            seal_dispatch_count: 0,
            entries: [AssetPolicyEntryV1 {
                binding_id: 0,
                asset_event_type: 0,
                max_outflow: 0,
                allowed_recipient_id: 0,
                observed_outflow: 0,
                observed_record_count: 0,
                reserved0: 0,
                reserved1: 0,
            }; ASSET_POLICY_MAX_ENTRIES],
        }
    }

    #[inline]
    pub fn from_entries(rows: &[AssetPolicyEntryV1]) -> Self {
        let mut out = Self::empty_active();
        let n = rows.len().min(ASSET_POLICY_MAX_ENTRIES);
        out.entry_count = n as u32;
        out.entries[..n].copy_from_slice(&rows[..n]);
        out
    }

    #[inline]
    pub const fn is_active(self) -> bool {
        self.magic == ASSET_POLICY_TABLE_MAGIC
            && self.version == ASSET_POLICY_TABLE_VERSION
            && (self.entry_count as usize) <= ASSET_POLICY_MAX_ENTRIES
    }

    #[inline]
    pub fn lookup(self, binding_id: u32) -> Option<AssetPolicyEntryV1> {
        Some(self.entries[self.row_index(binding_id)?])
    }

    /// Row index of `binding_id`'s config, if the table is active.
    #[inline]
    pub fn row_index(self, binding_id: u32) -> Option<usize> {
        if !self.is_active() {
            return None;
        }
        let n = (self.entry_count as usize).min(ASSET_POLICY_MAX_ENTRIES);
        let mut i = 0;
        while i < n {
            if self.entries[i].binding_id == binding_id {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// VA of row `index` (the `ConfigRef` a Security PIC reads, 7d).
    #[inline]
    pub const fn row_address(index: usize) -> u32 {
        Self::reservation_address()
            .wrapping_add(16)
            .wrapping_add(AssetPolicyEntryV1::BYTE_LEN.wrapping_mul(index as u32))
    }
}

/// One Host-stamped domain capability row.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServiceCapEntryV1 {
    pub domain_id: u32,
    pub capability_bits: u32,
    pub reserved0: u32,
    pub reserved1: u32,
}

impl ServiceCapEntryV1 {
    pub const BYTE_LEN: u32 = 16;

    #[inline]
    pub const fn compute(domain_id: u32) -> Self {
        Self {
            domain_id,
            capability_bits: SERVICE_CAP_COMPUTE,
            reserved0: 0,
            reserved1: 0,
        }
    }

    #[inline]
    pub const fn ledger(domain_id: u32) -> Self {
        Self {
            domain_id,
            capability_bits: SERVICE_CAP_LEDGER,
            reserved0: 0,
            reserved1: 0,
        }
    }

    #[inline]
    pub const fn has(self, bits: u32) -> bool {
        self.capability_bits & bits == bits
    }
}

/// Guest-visible per-domain service capabilities. Missing / bad magic → fail-closed.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceCapTableV1 {
    pub magic: u32,
    pub version: u32,
    pub entry_count: u32,
    /// GK increments on each SERVICE_REQUEST dispatch (Host stamps 0).
    pub dispatch_count: u32,
    pub entries: [ServiceCapEntryV1; SERVICE_CAP_MAX_ENTRIES],
}

impl Default for ServiceCapTableV1 {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            entry_count: 0,
            dispatch_count: 0,
            entries: [ServiceCapEntryV1::default(); SERVICE_CAP_MAX_ENTRIES],
        }
    }
}

impl ServiceCapTableV1 {
    pub const BYTE_LEN: u32 = 16 + ServiceCapEntryV1::BYTE_LEN * SERVICE_CAP_MAX_ENTRIES as u32;

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(SERVICE_CAP_TABLE_OFFSET)
    }

    #[inline]
    pub const fn empty_active() -> Self {
        Self {
            magic: SERVICE_CAP_TABLE_MAGIC,
            version: SERVICE_CAP_TABLE_VERSION,
            entry_count: 0,
            dispatch_count: 0,
            entries: [ServiceCapEntryV1 {
                domain_id: 0,
                capability_bits: 0,
                reserved0: 0,
                reserved1: 0,
            }; SERVICE_CAP_MAX_ENTRIES],
        }
    }

    #[inline]
    pub fn from_entries(rows: &[ServiceCapEntryV1]) -> Self {
        let mut out = Self::empty_active();
        if rows.len() > SERVICE_CAP_MAX_ENTRIES {
            return Self::default();
        }
        let n = rows.len();
        out.entry_count = n as u32;
        out.entries[..n].copy_from_slice(&rows[..n]);
        out
    }

    #[inline]
    pub const fn is_active(&self) -> bool {
        self.magic == SERVICE_CAP_TABLE_MAGIC
            && self.version == SERVICE_CAP_TABLE_VERSION
            && (self.entry_count as usize) <= SERVICE_CAP_MAX_ENTRIES
    }

    #[inline]
    pub fn lookup(&self, domain_id: u32) -> Option<ServiceCapEntryV1> {
        if !self.is_active() {
            return None;
        }
        let n = (self.entry_count as usize).min(SERVICE_CAP_MAX_ENTRIES);
        let mut i = 0;
        while i < n {
            let e = self.entries[i];
            if e.domain_id == domain_id {
                return Some(e);
            }
            i += 1;
        }
        None
    }

    #[inline]
    pub fn domain_has(&self, domain_id: u32, bits: u32) -> bool {
        self.lookup(domain_id).is_some_and(|e| e.has(bits))
    }

    /// Canonical product directory: active header, zero reserved words, known
    /// non-empty capabilities, and strictly increasing unique `domain_id`s.
    pub fn is_canonical(&self) -> bool {
        if !self.is_active() {
            return false;
        }
        let n = self.entry_count as usize;
        for i in 0..n {
            let row = self.entries[i];
            if row.domain_id == 0
                || row.capability_bits == 0
                || row.capability_bits & !SERVICE_CAP_KNOWN_BITS != 0
                || row.reserved0 != 0
                || row.reserved1 != 0
                || (i != 0 && self.entries[i - 1].domain_id >= row.domain_id)
            {
                return false;
            }
        }
        true
    }
}

/// KCALL_SERVICE / hook `service_id` for outbound COMPUTE (T1-E1 still Wave E).
pub const SERVICE_ID_COMPUTE: u32 = KcallServiceReqV1::SERVICE_COMPUTE;
/// KCALL_SERVICE / hook `service_id` for ledger `HCALL_STATE_READ`.
pub const SERVICE_ID_STATE_READ: u32 = KcallServiceReqV1::SERVICE_STATE_READ;

/// Capability bit required for an outbound service id (`None` = not an outbound HCALL).
#[inline]
pub const fn service_cap_bit(service_id: u32) -> Option<u32> {
    match service_id {
        SERVICE_ID_COMPUTE => Some(SERVICE_CAP_COMPUTE),
        SERVICE_ID_STATE_READ => Some(SERVICE_CAP_LEDGER),
        _ => None,
    }
}

/// Maps an outbound HCALL op to the SERVICE_REQUEST `service_id`.
#[inline]
pub const fn service_id_for_outbound_hcall(hcall_op: u32) -> Option<u32> {
    match hcall_op {
        HCALL_COMPUTE_SHA256
        | HCALL_COMPUTE_BLAKE2S_256
        | HCALL_COMPUTE_BLS12381_G2_VERIFY
        | HCALL_COMPUTE_ED25519_VERIFY => Some(SERVICE_ID_COMPUTE),
        _ => None,
    }
}

/// One Host-stamped entry binding (HookMask). Absent table / no row = unbound.
///
/// `BindingID` is the row index, which also fixes the dispatch order (paper §5.1).
/// Entry and module semantics are resolved from the shared Stable V1 Profile;
/// physical image placement is admitted from the existing Kernel-private
/// `KMD0` L2 carrier. This binding does not repeat either source.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HookBindingV1 {
    pub contract_handle: u32,
    pub entry_id: u32,
    pub hook_mask: u32,
    /// Paper `ConfigRef`: [`AssetPolicyEntryV1::binding_id`] for SEAL bindings.
    pub config_ref: u32,
    /// Paper `ModuleID`: built-in below [`HOOK_MODULE_PIC_MIN`], else a PIC row (7d).
    pub module_id: u32,
    /// Paper `Scope`: [`HOOK_SCOPE_FRAME`] or [`HOOK_SCOPE_SUBTREE`].
    pub scope: u32,
}

impl HookBindingV1 {
    pub const BYTE_LEN: u32 = 24;

    #[inline]
    pub const fn no_reentry(contract_handle: u32, entry_id: u32) -> Self {
        Self::no_reentry_with_module(contract_handle, entry_id, HOOK_MODULE_NO_REENTRY)
    }

    /// `NoReentry` judged by `module_id` (built-in id or a SECURITY PIC row).
    #[inline]
    pub const fn no_reentry_with_module(contract_handle: u32, entry_id: u32, module_id: u32) -> Self {
        Self {
            contract_handle,
            entry_id,
            hook_mask: HOOK_MASK_NO_REENTRY,
            config_ref: 0,
            module_id,
            scope: HOOK_SCOPE_FRAME,
        }
    }

    /// Entering this export registers an `ActiveTxPolicy` for `TX_EFFECT_SEAL`.
    #[inline]
    pub const fn tx_effect_seal(contract_handle: u32, entry_id: u32, config_ref: u32) -> Self {
        Self::tx_effect_seal_with_module(contract_handle, entry_id, config_ref, HOOK_MODULE_ASSET_OUTFLOW_GUARD)
    }

    /// SEAL policy judged by `module_id` (built-in id or a SECURITY PIC row).
    #[inline]
    pub const fn tx_effect_seal_with_module(
        contract_handle: u32,
        entry_id: u32,
        config_ref: u32,
        module_id: u32,
    ) -> Self {
        Self {
            contract_handle,
            entry_id,
            hook_mask: HOOK_MASK_TX_EFFECT_SEAL,
            config_ref,
            module_id,
            scope: HOOK_SCOPE_SUBTREE,
        }
    }

    #[inline]
    pub const fn binds_no_reentry(self) -> bool {
        self.hook_mask & HOOK_MASK_NO_REENTRY != 0
    }

    #[inline]
    pub const fn binds_tx_effect_seal(self) -> bool {
        self.hook_mask & HOOK_MASK_TX_EFFECT_SEAL != 0
    }

    #[inline]
    pub const fn uses_pic(self) -> bool {
        hook_module_is_pic(self.module_id)
    }

    /// A binding whose `Scope` does not match its `HookMask` is malformed (7d).
    #[inline]
    pub const fn scope_ok(self) -> bool {
        if self.binds_tx_effect_seal() {
            return self.scope == HOOK_SCOPE_SUBTREE;
        }
        self.scope == HOOK_SCOPE_FRAME
    }
}

/// One Host-stamped system-forced hook (paper §5.1 `MandatoryHooks`).
///
/// Applies to **every** subject at the matching hook point, so there is no
/// `<handle, entry_id>` filter; a contract cannot get out of it by not binding.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MandatoryHookEntryV1 {
    pub module_id: u32,
    pub hook_mask: u32,
    pub config_ref: u32,
    pub scope: u32,
}

impl MandatoryHookEntryV1 {
    pub const BYTE_LEN: u32 = 16;

    #[inline]
    pub const fn no_reentry(module_id: u32) -> Self {
        Self {
            module_id,
            hook_mask: HOOK_MASK_NO_REENTRY,
            config_ref: 0,
            scope: HOOK_SCOPE_FRAME,
        }
    }

    #[inline]
    pub const fn binds_no_reentry(self) -> bool {
        self.hook_mask & HOOK_MASK_NO_REENTRY != 0
    }

    #[inline]
    pub const fn binds_tx_effect_seal(self) -> bool {
        self.hook_mask & HOOK_MASK_TX_EFFECT_SEAL != 0
    }

    #[inline]
    pub const fn uses_pic(self) -> bool {
        hook_module_is_pic(self.module_id)
    }
}

/// Wire magic `"MHT0"` (little-endian).
pub const MANDATORY_HOOK_TABLE_MAGIC: u32 = u32::from_le_bytes(*b"MHT0");
pub const MANDATORY_HOOK_TABLE_VERSION: u32 = 1;

/// Guest-visible system-forced hooks. Zeroed / bad magic → no mandatory layer.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MandatoryHookTableV1 {
    pub magic: u32,
    pub version: u32,
    pub entry_count: u32,
    /// GK increments once per mandatory row it runs (Host stamps 0).
    pub dispatch_count: u32,
    pub entries: [MandatoryHookEntryV1; MANDATORY_HOOK_MAX_ENTRIES],
}

impl Default for MandatoryHookTableV1 {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            entry_count: 0,
            dispatch_count: 0,
            entries: [MandatoryHookEntryV1 {
                module_id: 0,
                hook_mask: 0,
                config_ref: 0,
                scope: 0,
            }; MANDATORY_HOOK_MAX_ENTRIES],
        }
    }
}

impl MandatoryHookTableV1 {
    pub const BYTE_LEN: u32 = 16 + MandatoryHookEntryV1::BYTE_LEN * MANDATORY_HOOK_MAX_ENTRIES as u32;

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(MANDATORY_HOOK_TABLE_OFFSET)
    }

    #[inline]
    pub const fn empty_active() -> Self {
        Self {
            magic: MANDATORY_HOOK_TABLE_MAGIC,
            version: MANDATORY_HOOK_TABLE_VERSION,
            entry_count: 0,
            dispatch_count: 0,
            entries: [MandatoryHookEntryV1 {
                module_id: 0,
                hook_mask: 0,
                config_ref: 0,
                scope: 0,
            }; MANDATORY_HOOK_MAX_ENTRIES],
        }
    }

    #[inline]
    pub fn from_entries(rows: &[MandatoryHookEntryV1]) -> Self {
        let mut out = Self::empty_active();
        let n = rows.len().min(MANDATORY_HOOK_MAX_ENTRIES);
        out.entry_count = n as u32;
        out.entries[..n].copy_from_slice(&rows[..n]);
        out
    }

    #[inline]
    pub const fn is_active(self) -> bool {
        self.magic == MANDATORY_HOOK_TABLE_MAGIC
            && self.version == MANDATORY_HOOK_TABLE_VERSION
            && (self.entry_count as usize) <= MANDATORY_HOOK_MAX_ENTRIES
    }

    /// Canonical mandatory order is the strict lexicographic order of
    /// `<hook_mask,module_id,config_ref,scope>`.  Strict ordering also removes
    /// duplicate rows and makes the profile digest independent of Host map
    /// iteration order.
    pub fn is_canonical(self) -> bool {
        if !self.is_active() {
            return false;
        }
        let n = self.entry_count as usize;
        for i in 0..n {
            let row = self.entries[i];
            let expected_scope = if row.hook_mask & HOOK_MASK_TX_EFFECT_SEAL != 0 {
                HOOK_SCOPE_SUBTREE
            } else {
                HOOK_SCOPE_FRAME
            };
            if row.hook_mask == 0
                || row.hook_mask & !HOOK_MASK_KNOWN != 0
                || row.hook_mask.count_ones() != 1
                || row.module_id == 0
                || row.scope != expected_scope
                || (row.hook_mask == HOOK_MASK_NO_REENTRY && row.config_ref != 0)
            {
                return false;
            }
            if i != 0 {
                let prev = self.entries[i - 1];
                let prev_key = (prev.hook_mask, prev.module_id, prev.config_ref, prev.scope);
                let key = (row.hook_mask, row.module_id, row.config_ref, row.scope);
                if prev_key >= key {
                    return false;
                }
            }
        }
        true
    }
}

/// Guest-visible per-entry hook bindings. Zeroed / bad magic → no bindings (Allow).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HookTableV1 {
    pub magic: u32,
    pub version: u32,
    pub entry_count: u32,
    pub reserved: u32,
    pub entries: [HookBindingV1; HOOK_TABLE_MAX_ENTRIES],
}

impl Default for HookTableV1 {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            entry_count: 0,
            reserved: 0,
            entries: [HookBindingV1::default(); HOOK_TABLE_MAX_ENTRIES],
        }
    }
}

impl HookTableV1 {
    pub const BYTE_LEN: u32 = 16 + HookBindingV1::BYTE_LEN * HOOK_TABLE_MAX_ENTRIES as u32;

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE.wrapping_add(HOOK_TABLE_OFFSET)
    }

    #[inline]
    pub const fn empty_active() -> Self {
        Self {
            magic: HOOK_TABLE_MAGIC,
            version: HOOK_TABLE_VERSION,
            entry_count: 0,
            reserved: 0,
            entries: [HookBindingV1 {
                contract_handle: 0,
                entry_id: 0,
                hook_mask: 0,
                config_ref: 0,
                module_id: 0,
                scope: 0,
            }; HOOK_TABLE_MAX_ENTRIES],
        }
    }

    #[inline]
    pub fn from_bindings(rows: &[HookBindingV1]) -> Self {
        let mut out = Self::empty_active();
        let n = rows.len().min(HOOK_TABLE_MAX_ENTRIES);
        out.entry_count = n as u32;
        out.entries[..n].copy_from_slice(&rows[..n]);
        out
    }

    #[inline]
    pub const fn is_active(self) -> bool {
        self.magic == HOOK_TABLE_MAGIC
            && self.version == HOOK_TABLE_VERSION
            && (self.entry_count as usize) <= HOOK_TABLE_MAX_ENTRIES
    }

    /// Canonical product directory. `BindingID` remains the row index, while
    /// strict `<contract_handle,entry_id>` order removes duplicate targets and
    /// makes profile identity deterministic across Host implementations.
    pub fn is_canonical(self) -> bool {
        if !self.is_active() || self.reserved != 0 {
            return false;
        }
        let n = self.entry_count as usize;
        for i in 0..n {
            let row = self.entries[i];
            if row.hook_mask == 0
                || row.hook_mask & !HOOK_MASK_KNOWN != 0
                || row.hook_mask.count_ones() != 1
                || row.module_id == 0
                || !row.scope_ok()
                || (row.hook_mask == HOOK_MASK_NO_REENTRY && row.config_ref != 0)
                || (row.hook_mask == HOOK_MASK_TX_EFFECT_SEAL && row.config_ref != i as u32)
            {
                return false;
            }
            if i != 0 {
                let prev = self.entries[i - 1];
                if (prev.contract_handle, prev.entry_id) >= (row.contract_handle, row.entry_id) {
                    return false;
                }
            }
        }
        true
    }

    /// First row matching `<handle, entry_id>`, if the table is active.
    #[inline]
    pub fn lookup(self, contract_handle: u32, entry_id: u32) -> Option<HookBindingV1> {
        if !self.is_active() {
            return None;
        }
        let n = (self.entry_count as usize).min(HOOK_TABLE_MAX_ENTRIES);
        let mut i = 0;
        while i < n {
            let e = self.entries[i];
            if e.contract_handle == contract_handle && e.entry_id == entry_id {
                return Some(e);
            }
            i += 1;
        }
        None
    }

    /// First row matching `<handle, entry_id>` with its paper `BindingID` (row index).
    #[inline]
    pub fn lookup_indexed(self, contract_handle: u32, entry_id: u32) -> Option<(u32, HookBindingV1)> {
        if !self.is_active() {
            return None;
        }
        let n = (self.entry_count as usize).min(HOOK_TABLE_MAX_ENTRIES);
        let mut i = 0;
        while i < n {
            let e = self.entries[i];
            if e.contract_handle == contract_handle && e.entry_id == entry_id {
                return Some((i as u32, e));
            }
            i += 1;
        }
        None
    }

    #[inline]
    pub fn binds_no_reentry(self, contract_handle: u32, entry_id: u32) -> bool {
        self.lookup(contract_handle, entry_id)
            .is_some_and(HookBindingV1::binds_no_reentry)
    }

    #[inline]
    pub fn binds_tx_effect_seal(self, contract_handle: u32, entry_id: u32) -> bool {
        self.lookup(contract_handle, entry_id)
            .is_some_and(HookBindingV1::binds_tx_effect_seal)
    }
}

const _: [(); 16] = [(); size_of::<HookContextHeader>()];
const _: [(); 32] = [(); size_of::<HookHelperTableV1>()];
const _: [(); 20] = [(); size_of::<ContextRefV1>()];
const _: [(); HookDecisionOutV1::BYTE_LEN as usize] = [(); size_of::<HookDecisionOutV1>()];
const _: [(); 16] = [(); size_of::<AncestorRefV1>()];
const _: [(); 24] = [(); size_of::<HookBindingV1>()];
const _: [(); 16] = [(); size_of::<MandatoryHookEntryV1>()];
const _: [(); 16] = [(); size_of::<ServiceCapEntryV1>()];
const _: [(); 16] = [(); size_of::<AssetOutflowRecordV1>()];
const _: [(); 32] = [(); size_of::<AssetPolicyEntryV1>()];
const _: [(); 108] = [(); size_of::<CallEnterContext>()];
const _: [(); 80] = [(); size_of::<ServiceRequestContext>()];
const _: [(); 124] = [(); size_of::<TxEffectSealContext>()];
const _: [(); 16 + 24 * HOOK_TABLE_MAX_ENTRIES] = [(); size_of::<HookTableV1>()];
const _: [(); 16 + 16 * MANDATORY_HOOK_MAX_ENTRIES] = [(); size_of::<MandatoryHookTableV1>()];
const _: [(); 16 + 16 * SERVICE_CAP_MAX_ENTRIES] = [(); size_of::<ServiceCapTableV1>()];
const _: [(); 16 + 32 * ASSET_POLICY_MAX_ENTRIES] = [(); size_of::<AssetPolicyTableV1>()];
const _: () = assert!(CallEnterContext::BYTE_LEN as usize == size_of::<CallEnterContext>());
const _: () = assert!(ServiceRequestContext::BYTE_LEN as usize == size_of::<ServiceRequestContext>());
const _: () = assert!(TxEffectSealContext::BYTE_LEN as usize == size_of::<TxEffectSealContext>());
const _: () = assert!(HOOK_TABLE_OFFSET >= SERVICE_CAP_TABLE_OFFSET + ServiceCapTableV1::BYTE_LEN);
const _: () = assert!(HOOK_TABLE_OFFSET + size_of::<HookTableV1>() as u32 <= HOOK_CTX_OFFSET);
const _: () = assert!(HOOK_CTX_OFFSET + size_of::<CallEnterContext>() as u32 <= ASSET_POLICY_TABLE_OFFSET);
const _: () = assert!(HOOK_CTX_OFFSET + CallEnterContext::BYTE_LEN <= ASSET_POLICY_TABLE_OFFSET);
const _: () = assert!(HOOK_CTX_OFFSET + ServiceRequestContext::BYTE_LEN <= ASSET_POLICY_TABLE_OFFSET);
const _: () = assert!(HOOK_CTX_OFFSET + TxEffectSealContext::BYTE_LEN <= ASSET_POLICY_TABLE_OFFSET);
const _: () = assert!(SERVICE_CAP_TABLE_OFFSET + size_of::<ServiceCapTableV1>() as u32 <= ASSET_POLICY_TABLE_OFFSET);
const _: () =
    assert!(ASSET_POLICY_TABLE_OFFSET + size_of::<AssetPolicyTableV1>() as u32 <= MANDATORY_HOOK_TABLE_OFFSET);
const _: () =
    assert!(MANDATORY_HOOK_TABLE_OFFSET + size_of::<MandatoryHookTableV1>() as u32 <= ASSET_RECORD_BUF_OFFSET);
const _: () =
    assert!(ASSET_RECORD_BUF_OFFSET + AssetOutflowRecordV1::BYTE_LEN * ASSET_RECORD_BUF_MAX_ROWS as u32 <= 0x0001_2000);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel_module::{KERNEL_MODULE_IMAGE_OFFSET, KERNEL_MODULE_STACK_OFFSET, KERNEL_MODULE_STACK_SIZE};

    fn check_input_alignments<T: PartialEq + core::fmt::Debug, const N: usize>(
        encoded: &[u8; N],
        expected: &T,
        decode: fn(&[u8; N]) -> T,
    ) {
        let mut buffer = std::vec![0; N + 3];
        for offset in 0..4 {
            let window = &mut buffer[offset..offset + N];
            window.copy_from_slice(encoded);
            assert_eq!(&decode((&*window).try_into().unwrap()), expected);
        }
    }

    #[test]
    fn p4_decision_output_accepts_only_canonical_forms() {
        assert!(HookDecisionOutV1::default().is_zero());
        assert!(HookDecisionOutV1::default().is_canonical_deny());
        assert!(
            HookDecisionOutV1 {
                error_code: 7,
                detail_kind: HOOK_DETAIL_ASSET,
                detail0: 1,
                detail1: 2,
            }
            .is_canonical_deny()
        );
        assert!(
            !HookDecisionOutV1 {
                error_code: 7,
                detail_kind: HOOK_DETAIL_NONE,
                detail0: 0,
                detail1: 0,
            }
            .is_canonical_deny()
        );
        assert!(
            !HookDecisionOutV1 {
                error_code: 7,
                detail_kind: HOOK_DETAIL_BUDGET + 1,
                detail0: 0,
                detail1: 0,
            }
            .is_canonical_deny()
        );
    }

    #[test]
    fn p4_context_ref_golden_bytes_and_generation_rejection() {
        let reference = ContextRefV1 {
            kind: ContextRefV1::KIND_EFFECTS,
            tx_generation: 0x1122_3344,
            invocation_generation: 0x5566_7788,
            row_count: 3,
            opaque_id: 9,
        };
        assert_eq!(ContextRefV1::BYTE_LEN as usize, size_of::<ContextRefV1>());
        let words = context_ref_words(reference).map(u32::to_le_bytes);
        let bytes = words.as_flattened();
        assert_eq!(
            bytes,
            &[
                2, 0, 0, 0, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, 3, 0, 0, 0, 9, 0, 0, 0
            ],
            "ContextRefV1 is frozen little-endian wire bytes"
        );
        assert!(reference.permits(ContextRefV1::KIND_EFFECTS, 0x1122_3344, 0x5566_7788, 2));
        assert!(!reference.permits(ContextRefV1::KIND_AUTHORITY, 0x1122_3344, 0x5566_7788, 0));
        assert!(!reference.permits(ContextRefV1::KIND_EFFECTS, 1, 0x5566_7788, 0));
        assert!(!reference.permits(ContextRefV1::KIND_EFFECTS, 0x1122_3344, 1, 0));
        assert!(!reference.permits(ContextRefV1::KIND_EFFECTS, 0x1122_3344, 0x5566_7788, 3));
    }

    #[test]
    fn v7a1_call_enter_context_roundtrip() {
        let mut ctx = CallEnterContext::empty();
        ctx.header = HookContextHeader::call_enter();
        ctx.domain_id = 3;
        ctx.subject_id = 7;
        ctx.entry_id = 1;
        ctx.child_frame_id = 4;
        ctx.parent_frame_id = 2;
        ctx.ancestor_count = 2;
        ctx.grant_count = 0;
        ctx.grant_set_ref = 0;
        ctx.ancestors_ref = ContextRefV1::new(ContextRefV1::KIND_ANCESTORS, 3, 4, 2, 1);
        ctx.authority_ref = ContextRefV1::new(ContextRefV1::KIND_AUTHORITY, 3, 4, 0, 2);
        ctx.input_ref = ContextRefV1::new(ContextRefV1::KIND_INPUT_VIEW, 3, 4, 0, 3);
        let bytes = ctx.to_le_bytes();
        assert_eq!(
            &bytes[0..16],
            &[b'H', b'C', b'T', b'X', 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            &bytes[48..68],
            &[1, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0]
        );
        check_input_alignments(&bytes, &ctx, CallEnterContext::from_le_bytes);
        let back = CallEnterContext::from_le_bytes(&bytes);
        assert_eq!(back, ctx);
        assert!(back.header.is_call_enter());
        assert_eq!(back.header.version, HOOK_CONTEXT_VERSION);
        assert_eq!(size_of::<CallEnterContext>(), CallEnterContext::BYTE_LEN as usize);
        assert_eq!(core::mem::offset_of!(CallEnterContext, header), 0);
        assert_eq!(core::mem::offset_of!(CallEnterContext, domain_id), 16);
        assert_eq!(core::mem::offset_of!(CallEnterContext, subject_id), 20);
        assert_eq!(core::mem::offset_of!(CallEnterContext, entry_id), 24);
        assert_eq!(core::mem::offset_of!(CallEnterContext, child_frame_id), 28);
        assert_eq!(core::mem::offset_of!(CallEnterContext, parent_frame_id), 32);
        assert_eq!(core::mem::offset_of!(CallEnterContext, ancestor_count), 36);
        assert_eq!(core::mem::offset_of!(CallEnterContext, grant_count), 40);
        assert_eq!(core::mem::offset_of!(CallEnterContext, grant_set_ref), 44);
        assert_eq!(core::mem::offset_of!(CallEnterContext, ancestors_ref), 48);
        assert_eq!(core::mem::offset_of!(CallEnterContext, authority_ref), 68);
        assert_eq!(core::mem::offset_of!(CallEnterContext, input_ref), 88);
        assert_eq!(
            CallEnterContext::reservation_address(),
            POOL_ABI_RESERVATION_BASE + HOOK_CTX_OFFSET
        );
    }

    #[test]
    fn p4_helper_table_is_canonical_and_golden() {
        let table = HookHelperTableV1::active();
        assert!(table.is_active());
        assert_eq!(core::mem::offset_of!(HookHelperTableV1, ref_len_pc), 16);
        assert_eq!(core::mem::offset_of!(HookHelperTableV1, ref_read_pc), 20);
        assert_eq!(core::mem::offset_of!(HookHelperTableV1, authority_lookup_pc), 24);
        assert_eq!(table.ref_len_pc, HOOK_HELPER_REF_LEN_PC);
        assert_eq!(table.ref_read_pc, HOOK_HELPER_REF_READ_PC);
        assert_eq!(table.authority_lookup_pc, HOOK_HELPER_AUTHORITY_LOOKUP_PC);
    }

    #[test]
    fn hook_table_layout_is_disjoint_from_module_stack() {
        assert_eq!(HOOK_TABLE_OFFSET, 0x8000);
        assert!(HOOK_TABLE_OFFSET + HookTableV1::BYTE_LEN <= KERNEL_MODULE_STACK_OFFSET);
        assert!(KERNEL_MODULE_STACK_OFFSET + KERNEL_MODULE_STACK_SIZE <= HOOK_CTX_OFFSET);
        assert!(HOOK_CTX_OFFSET + CallEnterContext::BYTE_LEN <= ASSET_POLICY_TABLE_OFFSET);
        assert!(SERVICE_CAP_TABLE_OFFSET + ServiceCapTableV1::BYTE_LEN <= KERNEL_MODULE_IMAGE_OFFSET);
        let empty = HookTableV1::empty_active();
        assert!(empty.is_active());
        assert!(!empty.binds_no_reentry(0, 0));
        let tab = HookTableV1::from_bindings(&[HookBindingV1::no_reentry(0, 0)]);
        assert!(tab.binds_no_reentry(0, 0));
        assert!(!tab.binds_no_reentry(1, 0));
    }

    #[test]
    fn p4_profile_directories_require_unique_canonical_rows() {
        let first = HookBindingV1::no_reentry(1, 1);
        let second = HookBindingV1::no_reentry(2, 1);
        assert!(HookTableV1::from_bindings(&[first, second]).is_canonical());
        assert!(!HookTableV1::from_bindings(&[second, first]).is_canonical());
        assert!(!HookTableV1::from_bindings(&[first, first]).is_canonical());

        let mandatory = MandatoryHookEntryV1::no_reentry(HOOK_MODULE_NO_REENTRY);
        assert!(MandatoryHookTableV1::from_entries(&[mandatory]).is_canonical());
        assert!(!MandatoryHookTableV1::from_entries(&[mandatory, mandatory]).is_canonical());

        let compute = ServiceCapEntryV1::compute(1);
        let ledger = ServiceCapEntryV1::ledger(2);
        assert!(ServiceCapTableV1::from_entries(&[compute, ledger]).is_canonical());
        assert!(!ServiceCapTableV1::from_entries(&[ledger, compute]).is_canonical());
        assert!(!ServiceCapTableV1::from_entries(&[compute, compute]).is_canonical());
        let mut unknown = compute;
        unknown.capability_bits |= 1 << 31;
        assert!(!ServiceCapTableV1::from_entries(&[unknown]).is_canonical());
    }

    #[test]
    fn v7b_service_request_context_roundtrip() {
        let mut ctx = ServiceRequestContext::empty();
        ctx.header = HookContextHeader::service_request();
        ctx.service_id = SERVICE_ID_COMPUTE;
        ctx.domain_id = 1;
        ctx.source_frame_id = 4;
        ctx.input_view_ref = 0;
        ctx.output_view_ref = 0;
        ctx.request_budget = 0;
        ctx.input_ref = ContextRefV1::new(ContextRefV1::KIND_INPUT_VIEW, 7, 8, 1, 4);
        ctx.output_ref = ContextRefV1::new(ContextRefV1::KIND_OUTPUT_VIEW, 7, 8, 1, 5);
        let bytes = ctx.to_le_bytes();
        assert_eq!(
            &bytes[40..80],
            &[
                4, 0, 0, 0, 7, 0, 0, 0, 8, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 7, 0, 0, 0, 8, 0, 0, 0, 1, 0,
                0, 0, 5, 0, 0, 0,
            ]
        );
        check_input_alignments(&bytes, &ctx, ServiceRequestContext::from_le_bytes);
        let back = ServiceRequestContext::from_le_bytes(&bytes);
        assert_eq!(back, ctx);
        assert!(back.header.is_service_request());
        assert_eq!(
            size_of::<ServiceRequestContext>(),
            ServiceRequestContext::BYTE_LEN as usize
        );
        assert_eq!(core::mem::offset_of!(ServiceRequestContext, header), 0);
        assert_eq!(core::mem::offset_of!(ServiceRequestContext, service_id), 16);
        assert_eq!(core::mem::offset_of!(ServiceRequestContext, domain_id), 20);
        assert_eq!(core::mem::offset_of!(ServiceRequestContext, source_frame_id), 24);
        assert_eq!(core::mem::offset_of!(ServiceRequestContext, input_view_ref), 28);
        assert_eq!(core::mem::offset_of!(ServiceRequestContext, output_view_ref), 32);
        assert_eq!(core::mem::offset_of!(ServiceRequestContext, request_budget), 36);
        assert_eq!(core::mem::offset_of!(ServiceRequestContext, input_ref), 40);
        assert_eq!(core::mem::offset_of!(ServiceRequestContext, output_ref), 60);
        assert_eq!(
            ServiceRequestContext::reservation_address(),
            CallEnterContext::reservation_address()
        );
        assert_eq!(
            service_id_for_outbound_hcall(HCALL_COMPUTE_SHA256),
            Some(SERVICE_ID_COMPUTE)
        );
        assert_eq!(service_id_for_outbound_hcall(0x8000_0001), None);
        let empty = ServiceCapTableV1::empty_active();
        assert!(empty.is_active());
        assert!(!empty.domain_has(1, SERVICE_CAP_COMPUTE));
        let tab = ServiceCapTableV1::from_entries(&[ServiceCapEntryV1::compute(1)]);
        assert!(tab.domain_has(1, SERVICE_CAP_COMPUTE));
        assert!(!tab.domain_has(1, SERVICE_CAP_LEDGER));
        assert!(!tab.domain_has(2, SERVICE_CAP_COMPUTE));
        assert_eq!(service_cap_bit(SERVICE_ID_COMPUTE), Some(SERVICE_CAP_COMPUTE));
        assert_eq!(service_cap_bit(1), None);
    }

    #[test]
    fn v7c1_tx_effect_seal_context_roundtrip() {
        let mut ctx = TxEffectSealContext::empty();
        ctx.header = HookContextHeader::tx_effect_seal();
        ctx.root_frame_id = 2;
        ctx.module_id = HOOK_MODULE_ASSET_OUTFLOW_GUARD;
        ctx.binding_id = 1;
        ctx.config_ref = 1;
        ctx.object_count = 3;
        ctx.write_epoch_count = 1;
        ctx.event_count = 2;
        ctx.asset_record_count = 1;
        ctx.observed_outflow = 5;
        ctx.authority_ref = 0;
        ctx.effects_ref = ContextRefV1::new(ContextRefV1::KIND_EFFECTS, 9, 10, 1, 2);
        ctx.ancestry_ref = ContextRefV1::new(ContextRefV1::KIND_ANCESTORS, 9, 10, 0, 1);
        ctx.authority_context_ref = ContextRefV1::new(ContextRefV1::KIND_AUTHORITY, 9, 10, 1, 3);
        let bytes = ctx.to_le_bytes();
        assert_eq!(
            &bytes[64..124],
            &[
                2, 0, 0, 0, 9, 0, 0, 0, 10, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 9, 0, 0, 0, 10, 0, 0, 0, 0, 0,
                0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 9, 0, 0, 0, 10, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0,
            ]
        );
        check_input_alignments(&bytes, &ctx, TxEffectSealContext::from_le_bytes);
        let back = TxEffectSealContext::from_le_bytes(&bytes);
        assert_eq!(back, ctx);
        assert!(back.header.is_tx_effect_seal());
        assert!(!back.header.is_call_enter());
        assert_eq!(back.header.hook_point, HOOK_POINT_TX_EFFECT_SEAL);
        assert_eq!(size_of::<TxEffectSealContext>(), TxEffectSealContext::BYTE_LEN as usize);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, header), 0);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, root_frame_id), 16);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, module_id), 20);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, binding_id), 24);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, config_ref), 28);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, object_count), 32);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, write_epoch_count), 36);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, event_count), 40);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, asset_record_count), 44);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, observed_outflow), 48);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, authority_ref), 52);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, records_ref), 56);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, config_row_va), 60);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, effects_ref), 64);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, ancestry_ref), 84);
        assert_eq!(core::mem::offset_of!(TxEffectSealContext, authority_context_ref), 104);
        assert_eq!(
            TxEffectSealContext::reservation_address(),
            CallEnterContext::reservation_address()
        );
    }

    /// V7d-1 ABI: binding row carries `ModuleID` / `Scope`; PIC ids are separable.
    #[test]
    fn v7d1_binding_module_and_scope() {
        let builtin = HookBindingV1::no_reentry(0, ENTRY_ID_PRIMARY_FOR_TEST);
        assert_eq!(builtin.module_id, HOOK_MODULE_NO_REENTRY);
        assert_eq!(builtin.scope, HOOK_SCOPE_FRAME);
        assert!(!builtin.uses_pic());
        assert!(builtin.scope_ok());

        let pic = HookBindingV1::no_reentry_with_module(0, ENTRY_ID_PRIMARY_FOR_TEST, HOOK_MODULE_PIC_NO_REENTRY);
        assert!(pic.uses_pic());
        assert!(pic.binds_no_reentry());
        assert_eq!(pic.hook_mask, builtin.hook_mask, "same hook point as built-in");

        let seal =
            HookBindingV1::tx_effect_seal_with_module(1, ENTRY_ID_PRIMARY_FOR_TEST, 1, HOOK_MODULE_PIC_ASSET_GUARD);
        assert!(seal.uses_pic());
        assert_eq!(seal.scope, HOOK_SCOPE_SUBTREE);
        assert!(seal.scope_ok());

        let mut malformed = seal;
        malformed.scope = HOOK_SCOPE_FRAME;
        assert!(!malformed.scope_ok(), "SEAL must be subtree-scoped");

        assert_eq!(size_of::<HookBindingV1>(), HookBindingV1::BYTE_LEN as usize);
        assert_eq!(core::mem::offset_of!(HookBindingV1, module_id), 16);
        assert_eq!(core::mem::offset_of!(HookBindingV1, scope), 20);
        assert!(HOOK_TABLE_OFFSET + HookTableV1::BYTE_LEN <= HOOK_CTX_OFFSET);
        assert!(!hook_module_is_pic(HOOK_MODULE_ASSET_OUTFLOW_GUARD));
        assert!(!hook_module_is_pic(HOOK_MODULE_NO_REENTRY));
        assert!(hook_module_is_pic(HOOK_MODULE_PIC_ASSET_GUARD));
    }

    /// V7d-1 ABI: system-forced layer + the record buffer a SEAL PIC reads.
    #[test]
    fn v7d1_mandatory_table_and_record_buffer() {
        let zeroed = MandatoryHookTableV1::default();
        assert!(!zeroed.is_active(), "zeroed table means no mandatory layer");

        let empty = MandatoryHookTableV1::empty_active();
        assert!(empty.is_active());
        assert_eq!(empty.entry_count, 0);
        assert_eq!(empty.dispatch_count, 0, "Host stamps 0; GK bumps");

        let row = MandatoryHookEntryV1::no_reentry(HOOK_MODULE_PIC_NO_REENTRY);
        let table = MandatoryHookTableV1::from_entries(&[row]);
        assert!(table.is_active());
        assert_eq!(table.entry_count, 1);
        assert!(table.entries[0].binds_no_reentry());
        assert!(!table.entries[0].binds_tx_effect_seal());
        assert!(table.entries[0].uses_pic());

        assert_eq!(
            MandatoryHookTableV1::reservation_address(),
            POOL_ABI_RESERVATION_BASE + MANDATORY_HOOK_TABLE_OFFSET
        );
        assert!(ASSET_POLICY_TABLE_OFFSET + AssetPolicyTableV1::BYTE_LEN <= MANDATORY_HOOK_TABLE_OFFSET);
        assert!(MANDATORY_HOOK_TABLE_OFFSET + MandatoryHookTableV1::BYTE_LEN <= ASSET_RECORD_BUF_OFFSET);
        assert!(
            ASSET_RECORD_BUF_OFFSET + AssetOutflowRecordV1::BYTE_LEN * ASSET_RECORD_BUF_MAX_ROWS as u32
                <= KERNEL_MODULE_IMAGE_OFFSET
        );
        assert_eq!(
            AssetOutflowRecordV1::buffer_address(),
            POOL_ABI_RESERVATION_BASE + ASSET_RECORD_BUF_OFFSET
        );
        assert_eq!(
            AssetPolicyTableV1::row_address(1),
            AssetPolicyTableV1::reservation_address() + 16 + AssetPolicyEntryV1::BYTE_LEN
        );
        let policies = AssetPolicyTableV1::from_entries(&[
            AssetPolicyEntryV1::new(0, 3, 10, 9),
            AssetPolicyEntryV1::new(7, 3, 4, 0),
        ]);
        assert_eq!(policies.row_index(7), Some(1));
        assert_eq!(policies.row_index(9), None);
    }

    #[test]
    fn v7c1_asset_record_and_policy_table() {
        let payload = AssetOutflowRecordV1::payload_bytes(9, 5);
        let rec = AssetOutflowRecordV1::from_payload(4, &payload).expect("full payload");
        assert_eq!(rec.source_frame_id, 4);
        assert_eq!(rec.recipient_id, 9);
        assert_eq!(rec.amount, 5);
        assert_eq!(AssetOutflowRecordV1::from_payload(4, &payload[..7]), None);

        let mask = HookBindingV1::tx_effect_seal(0, ENTRY_ID_PRIMARY_FOR_TEST, 1);
        assert!(mask.binds_tx_effect_seal());
        assert!(!mask.binds_no_reentry());
        assert_eq!(mask.config_ref, 1);
        let nr = HookBindingV1::no_reentry(0, ENTRY_ID_PRIMARY_FOR_TEST);
        assert!(nr.binds_no_reentry());
        assert!(!nr.binds_tx_effect_seal());

        let table = HookTableV1::from_bindings(&[nr, mask]);
        assert_eq!(table.lookup_indexed(0, ENTRY_ID_PRIMARY_FOR_TEST).unwrap().0, 0);
        assert!(table.binds_no_reentry(0, ENTRY_ID_PRIMARY_FOR_TEST));

        let empty = AssetPolicyTableV1::default();
        assert!(!empty.is_active(), "zeroed table is fail-closed");
        let cfg = AssetPolicyEntryV1::new(1, 3, 10, 9);
        let policies = AssetPolicyTableV1::from_entries(&[cfg]);
        assert!(policies.is_active());
        assert_eq!(policies.lookup(1), Some(cfg));
        assert_eq!(policies.lookup(0), None);
        assert!(cfg.recipient_ok(9));
        assert!(!cfg.recipient_ok(8));
        assert!(AssetPolicyEntryV1::new(1, 3, 10, 0).recipient_ok(8), "0 = any");
        assert_eq!(policies.seal_dispatch_count, 0, "Host stamps 0; GK bumps");
        assert!(ASSET_POLICY_TABLE_OFFSET + AssetPolicyTableV1::BYTE_LEN <= KERNEL_MODULE_IMAGE_OFFSET);
    }

    const ENTRY_ID_PRIMARY_FOR_TEST: u32 = 0;
}
