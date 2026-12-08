//! Rust facade for Suite4 TxPlane SECURITY modules.
//!
//! SECURITY modules run in the kernel domain. The frozen entry ABI is:
//! `a0 = typed input`, `a1 = cleared output`, `a2 = helper table`, and the
//! function return is zero only when the output was written successfully.
//! Modules never issue user KCALLs and do not depend on `txplane-runtime`.

#![no_std]

/// Explicit Security ABI V4 borrowed consumer and entry macro.
/// Use a V4 artifact with a matching execution profile and Kernel provider;
/// the default typed entry macro continues to produce Security ABI V3.
pub mod borrowed;

// RV32 security modules are deliberately linked without libc. Rust may still
// lower copies, initialization and slice equality to compiler ABI symbols,
// so the SDK owns their minimal implementation instead of requiring every
// security module to provide a runtime shim.
#[cfg(target_arch = "riscv32")]
#[no_mangle]
#[doc(hidden)]
pub unsafe extern "C" fn memcpy(destination: *mut u8, source: *const u8, length: usize) -> *mut u8 {
    let mut index = 0;
    while index < length {
        // SAFETY: the C ABI contract requires readable/writable non-overlapping
        // ranges of at least `length` bytes.
        unsafe {
            destination
                .add(index)
                .write_volatile(source.add(index).read_volatile());
        }
        index += 1;
    }
    destination
}
#[cfg(target_arch = "riscv32")]
#[no_mangle]
#[doc(hidden)]
pub unsafe extern "C" fn memset(destination: *mut u8, value: i32, length: usize) -> *mut u8 {
    let mut index = 0;
    while index < length {
        // SAFETY: the C ABI contract requires a writable range of at least
        // `length` bytes.
        unsafe {
            destination.add(index).write_volatile(value as u8);
        }
        index += 1;
    }
    destination
}

/// Compiler support for byte-slice equality; not a constant-time comparison.
///
/// # Safety
/// Both pointers must be readable for `length` bytes. Zero length reads neither
/// pointer. Only zero (equal) versus non-zero (different) is part of this ABI.
#[cfg(any(target_arch = "riscv32", test))]
#[cfg_attr(target_arch = "riscv32", no_mangle)]
#[doc(hidden)]
pub unsafe extern "C" fn bcmp(
    left: *const core::ffi::c_void,
    right: *const core::ffi::c_void,
    length: usize,
) -> i32 {
    let (left, right) = (left.cast::<u8>(), right.cast::<u8>());
    let mut index = 0;
    while index < length {
        // Volatile byte reads prevent LLVM from lowering this implementation
        // back into a recursive call to bcmp, and require no pointer alignment.
        // SAFETY: the caller supplies readable ranges of `length` bytes.
        let (lhs, rhs) = unsafe {
            (
                left.add(index).read_volatile(),
                right.add(index).read_volatile(),
            )
        };
        if lhs != rhs {
            return i32::from(lhs) - i32::from(rhs);
        }
        index += 1;
    }
    0
}

/// Shared Suite4 security records and validators.
pub mod typed {
    pub use txplane_abi::suite::stable_v1::core::{FRAME_ID_NONE, FRAME_ID_ROOT};
    pub use txplane_abi::suite::stable_v1::effect;
    pub use txplane_abi::suite::stable_v1::hook::{
        entry_security_hook_mask_is_valid, entry_visibility_is_valid, security_decision_is_valid,
        security_event_kind_is_valid, validate_security_hook_input, validate_security_hook_output,
        CallAncestorViewV1, CallEnterPayloadV1, CallEnterPayloadV2, EntryMetadataBundleHeaderV1,
        EntryMetadataRecordV1, EntrySecurityBindingImportV1, EntryVisibilityV1, FrameHistoryViewV1,
        GrantHistoryViewV1, KCallRequestPayloadV1, ProposedGrantViewV1, ProposedGrantViewV2,
        SecurityDecisionV1, SecurityHookInputHeaderV1, SecurityHookInvocationError,
        SecurityHookMaskV1, SecurityHookOutputV1, SecurityModuleHelperTableV2, SecurityOpaqueRefV1,
        TxEffectCheckPayloadV1, ENTRY_SECURITY_HOOK_MASK_V1, ENTRY_VISIBILITY_CALLER_SET,
        ENTRY_VISIBILITY_PUBLIC, ENTRY_VISIBILITY_ROOT_ONLY, INVALID_BINDING_ID,
        SECURITY_DECISION_ALLOW, SECURITY_DECISION_DENY, SECURITY_EVENT_CALL_ENTER,
        SECURITY_EVENT_KCALL_REQUEST, SECURITY_EVENT_TX_EFFECT_CHECK, SECURITY_HELPER_STATUS_OK_V2,
        SECURITY_HOOK_CALL_ENTER, SECURITY_HOOK_KCALL_REQUEST, SECURITY_HOOK_MASK_V1,
        SECURITY_HOOK_TX_EFFECT_CHECK,
    };
    pub use txplane_abi::suite::stable_v1::layout::KERNEL_BASE;

    /// Construct the canonical ALLOW output.
    #[must_use]
    pub const fn allow() -> SecurityHookOutputV1 {
        SecurityHookOutputV1 {
            decision: SECURITY_DECISION_ALLOW,
            error_code: 0,
        }
    }

    /// Construct the canonical DENY output with a non-zero profile error code.
    #[must_use]
    pub const fn deny(error_code: u32) -> SecurityHookOutputV1 {
        SecurityHookOutputV1 {
            decision: SECURITY_DECISION_DENY,
            error_code,
        }
    }

    /// Encode only a canonical Suite4 decision/error pair.
    #[must_use]
    pub fn encode_output(
        output: SecurityHookOutputV1,
    ) -> Option<[u8; SecurityHookOutputV1::BYTE_LEN]> {
        validate_security_hook_output(output.decision, output.error_code)
            .then(|| output.to_le_bytes())
    }

    /// Decode and validate one fixed-size output.
    #[must_use]
    pub fn decode_output(bytes: &[u8]) -> Option<SecurityHookOutputV1> {
        let output = SecurityHookOutputV1::from_le_bytes(bytes)?;
        validate_security_hook_output(output.decision, output.error_code).then_some(output)
    }
}

/// Validated read-only view of one Suite4 hook invocation.
///
/// Relative payload references are bounded by `total_length`. Metadata
/// references use the separate kernel-owned metadata region: `config_ref` is
/// relative to `metadata_base` and is paired with `config_length`.
#[derive(Debug, PartialEq, Eq)]
pub struct TypedHookContext {
    raw: *const u8,
    header: typed::SecurityHookInputHeaderV1,
    helpers: typed::SecurityModuleHelperTableV2,
    // Valid only for this immutable invocation; never shared across events.
    call_enter: Option<typed::CallEnterPayloadV1>,
}

#[cfg(test)]
mod stable_tests {
    use super::*;
    use txplane_abi::suite::stable_v1::hook;

    fn invocation() -> [u8; 144] {
        let mut bytes = [0; 144];
        let header = hook::SecurityHookInputHeaderV1 {
            event_kind: hook::SECURITY_EVENT_CALL_ENTER,
            current_frame_id: 2,
            scope_root_frame_id: u32::MAX,
            payload_offset: 44,
            payload_length: 64,
            metadata_base: 0x1000,
            total_length: 144,
            ..Default::default()
        };
        bytes[..44].copy_from_slice(&header.to_le_bytes());
        let payload = hook::CallEnterPayloadV2::new(hook::CallEnterPayloadV1 {
            proposed_grants_offset: 108,
            proposed_grant_count: 1,
            ..Default::default()
        });
        bytes[44..108].copy_from_slice(&payload.to_le_bytes());
        let row = hook::ProposedGrantViewV2 {
            grant: hook::ProposedGrantViewV1 {
                object_id: 5,
                rights: 3,
                ..Default::default()
            },
            object_type_id: 59013,
        };
        bytes[108..].copy_from_slice(&row.to_le_bytes());
        bytes
    }

    #[test]
    fn stable_context_reads_the_v3_type_projection() {
        let bytes = invocation();
        let helpers = hook::SecurityModuleHelperTableV2::canonical().to_le_bytes();
        let context =
            unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }.unwrap();
        let grant = context.call_enter_proposed_grant(0).unwrap();
        assert_eq!(grant.object_type_id, 59013);
        assert_eq!(grant.grant.object_id, 5);
        assert!(context.call_enter_proposed_grant(1).is_none());
        assert_eq!(TypedHookContext::MODULE_ABI_VERSION, 3);
    }

    #[test]
    fn cached_accessors_match_checked_view_for_all_candidate_rows() {
        let source = invocation();
        let mut bytes = [0u8; 108 + 4 * 36];
        bytes[..108].copy_from_slice(&source[..108]);
        let total = bytes.len() as u32;
        // Use the decoded records to avoid depending on payload field offsets.
        let mut header = hook::SecurityHookInputHeaderV1::from_le_bytes(&source[..44]).unwrap();
        header.total_length = total;
        bytes[..44].copy_from_slice(&header.to_le_bytes());
        let mut payload = hook::CallEnterPayloadV2::from_le_bytes(&source[44..108]).unwrap();
        payload.call.proposed_grant_count = 4;
        bytes[44..108].copy_from_slice(&payload.to_le_bytes());
        for index in 0..4 {
            let mut grant = hook::ProposedGrantViewV2::from_le_bytes(&source[108..]).unwrap();
            grant.grant.object_id += index as u32;
            bytes[108 + index * 36..108 + (index + 1) * 36].copy_from_slice(&grant.to_le_bytes());
        }
        let helpers = hook::SecurityModuleHelperTableV2::canonical().to_le_bytes();
        let view = hook::TypedCallEnterView::decode(&bytes).unwrap();
        let context =
            unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }.unwrap();
        for _ in 0..3 {
            assert_eq!(context.call_enter_payload(), Some(view.payload.call));
            for index in 0..4 {
                assert_eq!(context.call_enter_proposed_grant(index), view.grant(index));
            }
            assert!(context.call_enter_proposed_grant(4).is_none());
            assert!(context.call_enter_proposed_grant(u32::MAX).is_none());
            assert!(context.call_enter_ancestor(0).is_none());
        }
        // Even a consumer that only reads the header must not admit a bad last row.
        bytes[108 + 3 * 36 + 32..].fill(0);
        assert!(unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }.is_none());
    }

    #[test]
    fn payload_corruption_keeps_the_full_decoder_rejection_boundary() {
        let original = invocation();
        let helpers = hook::SecurityModuleHelperTableV2::canonical().to_le_bytes();
        // The fixed enclosing header is unchanged, so all from_raw reads stay
        // within this allocation, including deliberately malformed offsets.
        for offset in 44..original.len() {
            let mut bytes = original;
            bytes[offset] ^= 0xff;
            let expected = hook::TypedCallEnterView::decode(&bytes);
            let actual = unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) };
            assert_eq!(actual.is_some(), expected.is_some(), "offset {offset}");
            if let (Some(context), Some(view)) = (actual, expected) {
                assert_eq!(context.call_enter_payload(), Some(view.payload.call));
                assert_eq!(context.call_enter_proposed_grant(0), view.grant(0));
            }
        }
    }

    #[test]
    fn context_recreation_does_not_reuse_prior_invocation_facts() {
        let mut bytes = invocation();
        let helpers = hook::SecurityModuleHelperTableV2::canonical().to_le_bytes();
        {
            let context =
                unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }.unwrap();
            assert_eq!(
                context.call_enter_proposed_grant(0).unwrap().object_type_id,
                59013
            );
        }
        bytes[140..144].fill(0);
        assert!(unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }.is_none());
        bytes[140..144].copy_from_slice(&59014u32.to_le_bytes());
        let context =
            unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }.unwrap();
        assert_eq!(
            context.call_enter_proposed_grant(0).unwrap().object_type_id,
            59014
        );
    }

    #[test]
    fn v3_rejects_missing_type_and_legacy_payload_instead_of_downgrading() {
        let helpers = hook::SecurityModuleHelperTableV2::canonical().to_le_bytes();
        for (offset, value) in [(20, 56u32), (104, 32), (140, 0)] {
            let mut bytes = invocation();
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert!(
                unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }.is_none()
            );
        }
    }
}

impl TypedHookContext {
    pub const MODULE_ABI_VERSION: u32 = txplane_abi::suite::stable_v1::SECURITY_MODULE_ABI;

    pub fn call_enter_view(
        &self,
    ) -> Option<txplane_abi::suite::stable_v1::hook::TypedCallEnterView<'_>> {
        // SAFETY: the Kernel-owned invocation remains immutable and readable.
        let bytes =
            unsafe { core::slice::from_raw_parts(self.raw, self.header.total_length as usize) };
        txplane_abi::suite::stable_v1::hook::TypedCallEnterView::decode(bytes)
    }
    /// Read and validate the input header and Suite4 helper table.
    ///
    /// # Safety
    ///
    /// Both pointers must be the kernel-owned values for the active module
    /// invocation and remain readable until the handler returns. The complete
    /// input must remain immutable while this context is used; no pointer or
    /// context may be retained for another invocation.
    #[must_use]
    pub unsafe fn from_raw(input: *const u8, helpers: *const u8) -> Option<Self> {
        if input.is_null() || helpers.is_null() {
            return None;
        }
        let mut header_bytes = [0u8; typed::SecurityHookInputHeaderV1::BYTE_LEN];
        let mut helper_bytes = [0u8; typed::SecurityModuleHelperTableV2::BYTE_LEN];
        // SAFETY: guaranteed by the caller contract above; the fixed records
        // are copied so later validation cannot observe a torn header.
        unsafe {
            core::ptr::copy_nonoverlapping(input, header_bytes.as_mut_ptr(), header_bytes.len());
            core::ptr::copy_nonoverlapping(helpers, helper_bytes.as_mut_ptr(), helper_bytes.len());
        }
        let header = typed::SecurityHookInputHeaderV1::from_le_bytes(&header_bytes)?;
        typed::validate_security_hook_input(header).ok()?;
        let helpers = typed::SecurityModuleHelperTableV2::from_le_bytes(&helper_bytes)?;
        if !helpers.well_formed(u32::MAX) {
            return None;
        }
        let mut context = Self {
            raw: input,
            header,
            helpers,
            call_enter: None,
        };
        if header.event_kind == typed::SECURITY_EVENT_CALL_ENTER {
            context.call_enter = Some(context.call_enter_view()?.payload.call);
        }
        Some(context)
    }

    #[must_use]
    pub const fn header(&self) -> typed::SecurityHookInputHeaderV1 {
        self.header
    }

    /// Return the event-specific fixed payload bytes.
    #[must_use]
    pub fn payload_bytes(&self) -> Option<&[u8]> {
        self.relative_bytes(self.header.payload_offset, self.header.payload_length)
    }

    /// Return immutable binding configuration placed by the chain.
    #[must_use]
    pub fn config_bytes(&self) -> Option<&[u8]> {
        if self.header.config_length == 0 {
            return (self.header.config_ref == 0).then_some(&[]);
        }
        let length = usize::try_from(self.header.config_length).ok()?;
        let address = config_address(self.header)?;
        // SAFETY: Suite4 kernel validation binds this metadata-base-relative
        // range to immutable storage for the duration of this invocation.
        Some(unsafe { core::slice::from_raw_parts(address as *const u8, length) })
    }

    /// Decode one little-endian u32 from the binding configuration.
    #[must_use]
    pub fn config_u32(&self, byte_offset: usize) -> Option<u32> {
        let bytes = self.config_bytes()?;
        let end = byte_offset.checked_add(4)?;
        Some(u32::from_le_bytes(
            bytes.get(byte_offset..end)?.try_into().ok()?,
        ))
    }

    #[must_use]
    pub fn call_enter_payload(&self) -> Option<typed::CallEnterPayloadV1> {
        // The V1 fields are a subrecord of the validated 64-byte V3 payload.
        // This accessor never accepts the retired 56-byte invocation.
        self.call_enter
    }

    /// Return the exact argument region selected by the typed CALL_ENTER payload.
    #[must_use]
    pub fn call_enter_arguments(&self) -> Option<&[u8]> {
        let payload = self.call_enter_payload()?;
        self.optional_relative_bytes(payload.argument_offset, payload.argument_length)
    }

    #[must_use]
    pub fn call_enter_argument_u32(&self) -> Option<u32> {
        let bytes = self.call_enter_arguments()?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    }

    /// Decode one kernel-projected ancestor row by index.
    ///
    /// Ancestors are ordered from the current caller frame toward the root, so
    /// index zero identifies the caller frame's external entry. The target
    /// entry remains `CallEnterPayloadV1::entry_id` and must not be confused
    /// with this caller entry.
    #[must_use]
    pub fn call_enter_ancestor(&self, index: u32) -> Option<typed::CallAncestorViewV1> {
        let payload = self.call_enter_payload()?;
        let bytes = self.call_enter_row(
            payload.ancestors_offset,
            payload.ancestor_count,
            index,
            typed::CallAncestorViewV1::BYTE_LEN,
        )?;
        typed::CallAncestorViewV1::from_le_bytes(bytes)
    }

    /// Decode one kernel-projected candidate Grant row by index.
    #[must_use]
    // Keep this small accessor in its caller: an outlined shared epilogue may
    // otherwise release the caller's frame through t0, which the module's
    // static stack contract deliberately rejects.
    #[inline(always)]
    pub fn call_enter_proposed_grant(
        &self,
        index: u32,
    ) -> Option<txplane_abi::suite::stable_v1::hook::ProposedGrantViewV2> {
        let payload = self.call_enter_payload()?;
        let bytes = self.call_enter_row(
            payload.proposed_grants_offset,
            payload.proposed_grant_count,
            index,
            txplane_abi::suite::stable_v1::hook::ProposedGrantViewV2::BYTE_LEN,
        )?;
        txplane_abi::suite::stable_v1::hook::ProposedGrantViewV2::from_le_bytes(bytes)
    }

    fn call_enter_row(
        &self,
        offset: u32,
        count: u32,
        index: u32,
        row_length: usize,
    ) -> Option<&[u8]> {
        if index >= count || offset & 3 != 0 {
            return None;
        }
        let fixed_end = self
            .header
            .payload_offset
            .checked_add(self.header.payload_length)?;
        if offset < fixed_end {
            return None;
        }
        let row_length = u32::try_from(row_length).ok()?;
        let table_length = count.checked_mul(row_length)?;
        let table = self.relative_bytes(offset, table_length)?;
        let start = usize::try_from(index.checked_mul(row_length)?).ok()?;
        let end = start.checked_add(usize::try_from(row_length).ok()?)?;
        table.get(start..end)
    }

    /// Decode a KCALL_REQUEST and validate its projected byte ranges.
    /// `kcall_abi_ref` is metadata-base-relative, not an input-buffer offset;
    /// this method validates its shape but does not dereference metadata.
    #[must_use]
    pub fn kcall_request_payload(&self) -> Option<typed::KCallRequestPayloadV1> {
        if self.header.event_kind != typed::SECURITY_EVENT_KCALL_REQUEST
            || self.header.payload_length != typed::KCallRequestPayloadV1::BYTE_LEN as u32
        {
            return None;
        }
        let payload = typed::KCallRequestPayloadV1::from_le_bytes(self.payload_bytes()?)?;
        if payload.kcall_abi_ref == 0
            || payload.kcall_abi_ref & 3 != 0
            || payload.kcall_abi_length == 0
        {
            return None;
        }
        self.kcall_projected_bytes(payload.input_offset, payload.input_length)?;
        self.kcall_projected_bytes(payload.candidate_offset, payload.candidate_length)?;
        Some(payload)
    }

    /// Immutable request bytes projected by the Kernel, never the caller's
    /// original writable request buffer. An absent range is an empty slice.
    #[must_use]
    pub fn kcall_request_input(&self) -> Option<&[u8]> {
        let payload = self.kcall_request_payload()?;
        self.kcall_projected_bytes(payload.input_offset, payload.input_length)
    }

    /// Optional candidate bytes. The current base-KCALL projection supplies
    /// none; do not synthesize a candidate when the protocol says it is absent.
    #[must_use]
    pub fn kcall_request_candidate(&self) -> Option<&[u8]> {
        let payload = self.kcall_request_payload()?;
        self.kcall_projected_bytes(payload.candidate_offset, payload.candidate_length)
    }

    fn kcall_projected_bytes(&self, offset: u32, length: u32) -> Option<&[u8]> {
        let fixed_end = self
            .header
            .payload_offset
            .checked_add(self.header.payload_length)?;
        if length != 0 && offset < fixed_end {
            return None;
        }
        self.optional_relative_bytes(offset, length)
    }

    #[must_use]
    pub fn effect_check_payload(&self) -> Option<typed::TxEffectCheckPayloadV1> {
        if self.header.event_kind != typed::SECURITY_EVENT_TX_EFFECT_CHECK
            || self.header.payload_length != typed::TxEffectCheckPayloadV1::BYTE_LEN as u32
        {
            return None;
        }
        let payload = typed::TxEffectCheckPayloadV1::from_le_bytes(self.payload_bytes()?)?;
        if payload.flags != 0
            || payload.reserved != 0
            || payload.effect_material_length == 0
            || payload.frame_history_count == 0
        {
            return None;
        }
        self.effect_projection_bytes(
            payload.effect_material_offset,
            payload.effect_material_length,
            1,
        )?;
        self.effect_projection_bytes(
            payload.frame_history_offset,
            payload.frame_history_count,
            typed::FrameHistoryViewV1::BYTE_LEN as u32,
        )?;
        self.effect_projection_bytes(
            payload.grant_history_offset,
            payload.grant_history_count,
            typed::GrantHistoryViewV1::BYTE_LEN as u32,
        )?;
        Some(payload)
    }

    /// Decode and structurally validate the canonical Suite4 effect material.
    #[must_use]
    pub fn effect_stage(&self) -> Option<typed::effect::EffectStageRequestV1<'_>> {
        let payload = self.effect_check_payload()?;
        let bytes = self.relative_bytes(
            payload.effect_material_offset,
            payload.effect_material_length,
        )?;
        typed::effect::validate_effect_stage_request(bytes).ok()
    }

    /// Decode one Kernel-projected FrameHistory row. FrameID is the row index;
    /// it is deliberately not repeated inside `FrameHistoryViewV1`.
    #[must_use]
    pub fn effect_frame_history(&self, frame_id: u32) -> Option<typed::FrameHistoryViewV1> {
        let payload = self.effect_check_payload()?;
        if payload.frame_history_count == 0
            || payload.frame_history_count as usize
                > txplane_abi::suite::stable_v1::frame_history::FRAME_HISTORY_CAPACITY
            || frame_id >= payload.frame_history_count
        {
            return None;
        }
        let stride = typed::FrameHistoryViewV1::BYTE_LEN as u32;
        let offset = payload
            .frame_history_offset
            .checked_add(frame_id.checked_mul(stride)?)?;
        typed::FrameHistoryViewV1::from_le_bytes(self.relative_bytes(offset, stride)?)
    }

    /// Decide whether an effect source Frame belongs to this policy's subtree.
    ///
    /// `None` means the Kernel projection is malformed and callers must fail
    /// closed. Besides range checks, the complete history must obey the
    /// monotonic FrameID rule: root has no parent and every other parent is an
    /// earlier Frame. This bounds traversal and rejects cycles, forward links,
    /// missing parents and out-of-range references without heap allocation.
    #[must_use]
    pub fn effect_source_is_in_scope(&self, source_frame_id: u32) -> Option<bool> {
        let payload = self.effect_check_payload()?;
        let count = payload.frame_history_count;
        let scope_root = self.header.scope_root_frame_id;
        if count == 0
            || count as usize > txplane_abi::suite::stable_v1::frame_history::FRAME_HISTORY_CAPACITY
            || source_frame_id >= count
            || scope_root >= count
        {
            return None;
        }

        let mut frame_id = 0u32;
        while frame_id < count {
            let parent = self.effect_frame_history(frame_id)?.parent_frame_id;
            if (frame_id == typed::FRAME_ID_ROOT && parent != typed::FRAME_ID_NONE)
                || (frame_id != typed::FRAME_ID_ROOT && parent >= frame_id)
            {
                return None;
            }
            frame_id = frame_id.checked_add(1)?;
        }

        let mut current = source_frame_id;
        let mut remaining = count;
        while remaining != 0 {
            if current == scope_root {
                return Some(true);
            }
            if current == typed::FRAME_ID_ROOT {
                return Some(false);
            }
            current = self.effect_frame_history(current)?.parent_frame_id;
            remaining -= 1;
        }
        None
    }

    fn effect_projection_bytes(&self, offset: u32, count: u32, stride: u32) -> Option<&[u8]> {
        if count == 0 {
            return (offset == 0).then_some(&[]);
        }
        let fixed_end = self
            .header
            .payload_offset
            .checked_add(self.header.payload_length)?;
        if offset < fixed_end || offset & 3 != 0 {
            return None;
        }
        self.relative_bytes(offset, count.checked_mul(stride)?)
    }

    /// Return the row count of one invocation-local opaque reference.
    pub fn ref_len(
        &self,
        reference: &typed::SecurityOpaqueRefV1,
        expected_kind: u32,
    ) -> Result<u32, SecurityHelperError> {
        let target = self.helper_target(self.helpers.ref_len_offset)?;
        let mut count = 0u32;
        let status = call_ref_len(target, reference, expected_kind, &mut count)?;
        helper_status(status)?;
        Ok(count)
    }

    /// Read one frozen projection row from an invocation-local opaque reference.
    pub fn ref_read(
        &self,
        reference: &typed::SecurityOpaqueRefV1,
        index: u32,
        expected_kind: u32,
        output: &mut [u8],
    ) -> Result<(), SecurityHelperError> {
        let output_len =
            u32::try_from(output.len()).map_err(|_| SecurityHelperError::InvalidOutputLength)?;
        let target = self.helper_target(self.helpers.ref_read_offset)?;
        let status = call_ref_read(
            target,
            reference,
            index,
            expected_kind,
            output.as_mut_ptr(),
            output_len,
        )?;
        helper_status(status)
    }

    /// Resolve one authority projection row selected by an opaque reference.
    pub fn authority_lookup(
        &self,
        reference: &typed::SecurityOpaqueRefV1,
        index: u32,
        output: &mut [u8],
    ) -> Result<(), SecurityHelperError> {
        let output_len =
            u32::try_from(output.len()).map_err(|_| SecurityHelperError::InvalidOutputLength)?;
        let target = self.helper_target(self.helpers.authority_lookup_offset)?;
        let status =
            call_authority_lookup(target, reference, index, output.as_mut_ptr(), output_len)?;
        helper_status(status)
    }

    /// Observe the current invocation's frozen effect-write bitmap.
    pub fn observe_effect_writes(&self, output: &mut [u8]) -> Result<usize, SecurityHelperError> {
        let output_capacity =
            u32::try_from(output.len()).map_err(|_| SecurityHelperError::InvalidOutputLength)?;
        let target = self.helper_target(self.helpers.observe_effect_writes_offset)?;
        let output_ptr = if output.is_empty() {
            core::ptr::null_mut()
        } else {
            output.as_mut_ptr()
        };
        let packed = call_observe_effect_writes(target, output_ptr, output_capacity)?;
        helper_status(packed as u32)?;
        let output_len = usize::try_from((packed >> 32) as u32)
            .map_err(|_| SecurityHelperError::InvalidOutputLength)?;
        if output_len > output.len() {
            return Err(SecurityHelperError::InvalidOutputLength);
        }
        Ok(output_len)
    }

    fn helper_target(&self, offset: u32) -> Result<u32, SecurityHelperError> {
        if !self.helpers.has_canonical_offsets() {
            return Err(SecurityHelperError::InvalidTable);
        }
        typed::KERNEL_BASE
            .checked_add(offset)
            .ok_or(SecurityHelperError::InvalidTarget)
    }

    fn optional_relative_bytes(&self, offset: u32, length: u32) -> Option<&[u8]> {
        if length == 0 {
            return (offset == 0).then_some(&[]);
        }
        self.relative_bytes(offset, length)
    }

    fn relative_bytes(&self, offset: u32, length: u32) -> Option<&[u8]> {
        let end = offset.checked_add(length)?;
        if offset < typed::SecurityHookInputHeaderV1::BYTE_LEN as u32
            || end > self.header.total_length
        {
            return None;
        }
        let offset = usize::try_from(offset).ok()?;
        let length = usize::try_from(length).ok()?;
        // SAFETY: the typed header validates the enclosing kernel-owned range.
        Some(unsafe { core::slice::from_raw_parts(self.raw.add(offset), length) })
    }
}

/// Stable SDK-side classification of helper invocation failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityHelperError {
    InvalidTable,
    InvalidTarget,
    InvalidOutputLength,
    UnsupportedArchitecture,
    Status(u32),
}

fn helper_status(status: u32) -> Result<(), SecurityHelperError> {
    if status == typed::SECURITY_HELPER_STATUS_OK_V2 {
        Ok(())
    } else {
        Err(SecurityHelperError::Status(status))
    }
}

#[cfg(target_arch = "riscv32")]
fn call_ref_len(
    target: u32,
    reference: &typed::SecurityOpaqueRefV1,
    expected_kind: u32,
    output_count: &mut u32,
) -> Result<u32, SecurityHelperError> {
    type Helper = unsafe extern "C" fn(*const typed::SecurityOpaqueRefV1, u32, *mut u32) -> u32;
    // SAFETY: the validated V2 table selects one of the frozen RX trampolines.
    let helper: Helper = unsafe { core::mem::transmute(target as usize) };
    Ok(unsafe { helper(reference, expected_kind, output_count) })
}

#[cfg(not(target_arch = "riscv32"))]
fn call_ref_len(
    _target: u32,
    _reference: &typed::SecurityOpaqueRefV1,
    _expected_kind: u32,
    _output_count: &mut u32,
) -> Result<u32, SecurityHelperError> {
    Err(SecurityHelperError::UnsupportedArchitecture)
}

#[cfg(target_arch = "riscv32")]
fn call_ref_read(
    target: u32,
    reference: &typed::SecurityOpaqueRefV1,
    index: u32,
    expected_kind: u32,
    output: *mut u8,
    output_len: u32,
) -> Result<u32, SecurityHelperError> {
    type Helper =
        unsafe extern "C" fn(*const typed::SecurityOpaqueRefV1, u32, u32, *mut u8, u32) -> u32;
    // SAFETY: the validated V2 table selects one of the frozen RX trampolines.
    let helper: Helper = unsafe { core::mem::transmute(target as usize) };
    Ok(unsafe { helper(reference, index, expected_kind, output, output_len) })
}

#[cfg(not(target_arch = "riscv32"))]
fn call_ref_read(
    _target: u32,
    _reference: &typed::SecurityOpaqueRefV1,
    _index: u32,
    _expected_kind: u32,
    _output: *mut u8,
    _output_len: u32,
) -> Result<u32, SecurityHelperError> {
    Err(SecurityHelperError::UnsupportedArchitecture)
}

#[cfg(target_arch = "riscv32")]
fn call_authority_lookup(
    target: u32,
    reference: &typed::SecurityOpaqueRefV1,
    index: u32,
    output: *mut u8,
    output_len: u32,
) -> Result<u32, SecurityHelperError> {
    type Helper = unsafe extern "C" fn(*const typed::SecurityOpaqueRefV1, u32, *mut u8, u32) -> u32;
    // SAFETY: the validated V2 table selects one of the frozen RX trampolines.
    let helper: Helper = unsafe { core::mem::transmute(target as usize) };
    Ok(unsafe { helper(reference, index, output, output_len) })
}

#[cfg(not(target_arch = "riscv32"))]
fn call_authority_lookup(
    _target: u32,
    _reference: &typed::SecurityOpaqueRefV1,
    _index: u32,
    _output: *mut u8,
    _output_len: u32,
) -> Result<u32, SecurityHelperError> {
    Err(SecurityHelperError::UnsupportedArchitecture)
}

#[cfg(target_arch = "riscv32")]
fn call_observe_effect_writes(
    target: u32,
    output: *mut u8,
    output_capacity: u32,
) -> Result<u64, SecurityHelperError> {
    type Helper = unsafe extern "C" fn(*mut u8, u32) -> u64;
    // SAFETY: the validated V2 table selects one of the frozen RX trampolines.
    let helper: Helper = unsafe { core::mem::transmute(target as usize) };
    Ok(unsafe { helper(output, output_capacity) })
}

#[cfg(not(target_arch = "riscv32"))]
fn call_observe_effect_writes(
    _target: u32,
    _output: *mut u8,
    _output_capacity: u32,
) -> Result<u64, SecurityHelperError> {
    Err(SecurityHelperError::UnsupportedArchitecture)
}

fn config_address(header: typed::SecurityHookInputHeaderV1) -> Option<u32> {
    if header.config_ref == 0 || header.config_ref & 3 != 0 || header.config_length == 0 {
        return None;
    }
    let address = header.metadata_base.checked_add(header.config_ref)?;
    address.checked_add(header.config_length)?;
    Some(address)
}

/// Generate the frozen Suite4 SECURITY module entry point.
///
/// The handler returns a typed output. Malformed input/helper data, a null
/// output pointer, or a non-canonical decision/error pair returns an ABI fault without
/// publishing a partial decision.
#[macro_export]
macro_rules! typed_security_module {
    ($handler:path) => {
        $crate::typed_security_module!(@context $handler, $crate::TypedHookContext);
    };
    (@context $handler:path, $context:ty) => {
        // Module entries do not allocate; accidental allocation fails closed.
        struct __TxplaneNoHeap;
        unsafe impl core::alloc::GlobalAlloc for __TxplaneNoHeap {
            unsafe fn alloc(&self, _: core::alloc::Layout) -> *mut u8 { core::ptr::null_mut() }
            unsafe fn dealloc(&self, _: *mut u8, _: core::alloc::Layout) {}
        }
        #[global_allocator]
        static __TXPLANE_NO_HEAP: __TxplaneNoHeap = __TxplaneNoHeap;
        #[panic_handler]
        fn __txplane_typed_security_panic(_info: &core::panic::PanicInfo) -> ! {
            // On RV32 the verifier and VM recognize the LLVM abort barrier. Panic must terminate. A legal RV32 NOP
            // preserves registers and the stack at entry, then traps unconditionally. An illegal terminal sentinel
            // cannot itself be the entry instruction.
            #[cfg(target_arch = "riscv32")]
            unsafe {
                core::arch::asm!(".word 0x00000013", ".word 0xc0001073", options(noreturn, nomem, nostack));
            }
            #[cfg(not(target_arch = "riscv32"))]
            loop {}
        }

        #[no_mangle]
        #[inline(never)]
        pub extern "C" fn security_hook_entry(
            input: *const u8,
            output: *mut u8,
            helpers: *const u8,
        ) -> u32 {
            if output.is_null() {
                return 1;
            }
            let Some(context) = (unsafe { <$context>::from_raw(input, helpers) })
            else {
                return 1;
            };
            let value = $handler(&context);
            let Some(bytes) = $crate::typed::encode_output(value) else {
                return 1;
            };
            // SAFETY: the kernel supplies the dedicated writable 8-byte cell.
            unsafe {
                for (index, byte) in bytes.iter().enumerate() {
                    output.add(index).write_volatile(*byte);
                }
            }
            0
        }
    };
}

/// Emit a SECURITY ABI V4 entry and its admitted fact-demand declaration.
/// V4 is explicit: packaging this entry as V3 is rejected by the packer.
#[macro_export]
macro_rules! borrowed_security_module {
    ($handler:path, $event:expr, $required:expr) => {
        struct __TxplaneBorrowedContext;
        impl __TxplaneBorrowedContext {
            unsafe fn from_raw(input: *const u8, _: *const u8) -> Option<*const u8> {
                (!input.is_null()).then_some(input)
            }
        }
        #[used]
        #[link_section = ".txplane.security_facts"]
        static __TXPLANE_SECURITY_FACTS: [u32; 2] = [$event, $required];
        fn __txplane_borrowed_handler(input: &*const u8) -> $crate::typed::SecurityHookOutputV1 {
            // SAFETY: the admitted module trampoline is the only entry caller;
            // all borrowed spans remain immutable until this call returns.
            unsafe { $crate::borrowed::with_raw_context(*input, $event, $required, $handler) }
                .unwrap_or($crate::typed::SecurityHookOutputV1 { decision: 0, error_code: 0 })
        }
        $crate::typed_security_module!(@context __txplane_borrowed_handler, __TxplaneBorrowedContext);
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::{vec, vec::Vec};

    #[test]
    fn byte_comparison_handles_empty_equal_and_different_ranges() {
        // SAFETY: a zero-length comparison never dereferences either pointer.
        assert_eq!(unsafe { bcmp(core::ptr::null(), core::ptr::null(), 0) }, 0);
        let left = [9, 0, 128, 255, 9];
        let mut right = left;
        // Exercise byte-offset pointers and bytes outside the compared range.
        right[0] = 10;
        right[4] = 10;
        let compare = |rhs: &[u8; 5], length| unsafe {
            // SAFETY: both arrays contain at least three bytes after offset 1.
            bcmp(
                left.as_ptr().add(1).cast(),
                rhs.as_ptr().add(1).cast(),
                length,
            )
        };
        assert_eq!(compare(&right, 3), 0);
        for index in 1..4 {
            let mut different = right;
            different[index] ^= 255;
            assert_ne!(compare(&different, 3), 0, "different byte {index}");
            assert_eq!(compare(&different, index - 1), 0);
        }
    }

    fn helper_bytes() -> [u8; typed::SecurityModuleHelperTableV2::BYTE_LEN] {
        typed::SecurityModuleHelperTableV2::canonical().to_le_bytes()
    }

    #[test]
    fn typed_output_has_frozen_golden_encoding() {
        let allow = typed::allow();
        assert_eq!(typed::encode_output(allow), Some([1, 0, 0, 0, 0, 0, 0, 0]));
        let deny = typed::deny(77);
        let bytes = typed::encode_output(deny).expect("valid decision");
        assert_eq!(bytes, [2, 0, 0, 0, 77, 0, 0, 0]);
        assert_eq!(typed::decode_output(&bytes), Some(deny));
        assert_eq!(typed::encode_output(typed::deny(0)), None);
        let invalid_allow = typed::SecurityHookOutputV1 {
            decision: typed::SECURITY_DECISION_ALLOW,
            error_code: 77,
        };
        assert_eq!(typed::encode_output(invalid_allow), None);
        assert_eq!(typed::decode_output(&invalid_allow.to_le_bytes()), None);
        assert_eq!(typed::decode_output(&[0; 8]), None);
    }

    #[test]
    fn typed_call_enter_reads_payload_and_argument() {
        let payload_offset = typed::SecurityHookInputHeaderV1::BYTE_LEN as u32;
        let argument_offset = payload_offset + typed::CallEnterPayloadV2::BYTE_LEN as u32;
        let total_length = argument_offset + 4;
        let header = typed::SecurityHookInputHeaderV1 {
            event_kind: typed::SECURITY_EVENT_CALL_ENTER,
            binding_id: 2,
            current_frame_id: typed::FRAME_ID_ROOT,
            scope_root_frame_id: typed::FRAME_ID_NONE,
            payload_offset,
            payload_length: typed::CallEnterPayloadV2::BYTE_LEN as u32,
            metadata_base: 0x1000,
            total_length,
            ..typed::SecurityHookInputHeaderV1::default()
        };
        let payload = typed::CallEnterPayloadV1 {
            destination_domain_id: 7,
            entry_id: 3,
            argument_offset,
            argument_length: 4,
            ..typed::CallEnterPayloadV1::default()
        };
        let mut bytes = [0u8; 112];
        bytes[..typed::SecurityHookInputHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        let start = payload_offset as usize;
        bytes[start..start + typed::CallEnterPayloadV2::BYTE_LEN]
            .copy_from_slice(&typed::CallEnterPayloadV2::new(payload).to_le_bytes());
        bytes[argument_offset as usize..total_length as usize]
            .copy_from_slice(&50u32.to_le_bytes());
        let helpers = helper_bytes();
        let context = unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }
            .expect("valid typed context");
        assert_eq!(context.call_enter_payload(), Some(payload));
        assert_eq!(context.call_enter_argument_u32(), Some(50));
    }

    #[test]
    fn typed_call_enter_reads_bounded_ancestor_and_grant_rows() {
        const TOTAL_LENGTH: usize = typed::SecurityHookInputHeaderV1::BYTE_LEN
            + typed::CallEnterPayloadV2::BYTE_LEN
            + typed::CallAncestorViewV1::BYTE_LEN
            + typed::ProposedGrantViewV2::BYTE_LEN;
        let payload_offset = typed::SecurityHookInputHeaderV1::BYTE_LEN as u32;
        let ancestors_offset = payload_offset + typed::CallEnterPayloadV2::BYTE_LEN as u32;
        let grants_offset = ancestors_offset + typed::CallAncestorViewV1::BYTE_LEN as u32;
        let total_length = TOTAL_LENGTH as u32;
        let header = typed::SecurityHookInputHeaderV1 {
            event_kind: typed::SECURITY_EVENT_CALL_ENTER,
            current_frame_id: typed::FRAME_ID_ROOT,
            scope_root_frame_id: typed::FRAME_ID_NONE,
            payload_offset,
            payload_length: typed::CallEnterPayloadV2::BYTE_LEN as u32,
            metadata_base: 0x1000,
            total_length,
            ..Default::default()
        };
        let payload = typed::CallEnterPayloadV1 {
            ancestors_offset,
            ancestor_count: 1,
            proposed_grants_offset: grants_offset,
            proposed_grant_count: 1,
            ..Default::default()
        };
        let ancestor = typed::CallAncestorViewV1 {
            frame_id: 7,
            domain_id: 11,
            entry_contract_handle: 13,
            entry_id: 17,
        };
        let grant = typed::ProposedGrantViewV1 {
            source_kind: 1,
            effective_grant_id: 19,
            parent_grant_id: 23,
            object_id: 29,
            rights: 3,
            receiver_scope: 31,
            parent_action: 37,
            policy_id: 41,
        };
        let grant = typed::ProposedGrantViewV2 {
            grant,
            object_type_id: 59013,
        };
        let mut bytes = [0u8; TOTAL_LENGTH];
        bytes[..typed::SecurityHookInputHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        bytes[payload_offset as usize..ancestors_offset as usize]
            .copy_from_slice(&typed::CallEnterPayloadV2::new(payload).to_le_bytes());
        bytes[ancestors_offset as usize..grants_offset as usize]
            .copy_from_slice(&ancestor.to_le_bytes());
        bytes[grants_offset as usize..total_length as usize].copy_from_slice(&grant.to_le_bytes());
        let helpers = helper_bytes();
        let context = unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }
            .expect("valid typed context");
        assert_eq!(context.call_enter_ancestor(0), Some(ancestor));
        assert_eq!(context.call_enter_ancestor(1), None);
        assert_eq!(context.call_enter_proposed_grant(0), Some(grant));
        assert_eq!(context.call_enter_proposed_grant(1), None);

        let malformed_payload = typed::CallEnterPayloadV1 {
            ancestors_offset: payload_offset,
            ..payload
        };
        bytes[payload_offset as usize..ancestors_offset as usize]
            .copy_from_slice(&typed::CallEnterPayloadV2::new(malformed_payload).to_le_bytes());
        assert!(unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }.is_none());
    }

    fn effect_input(history: &[typed::FrameHistoryViewV1], scope_root_frame_id: u32) -> Vec<u8> {
        let payload_offset = typed::SecurityHookInputHeaderV1::BYTE_LEN as u32;
        let fixed_end = payload_offset + typed::TxEffectCheckPayloadV1::BYTE_LEN as u32;
        let history_length = history.len() * typed::FrameHistoryViewV1::BYTE_LEN;
        let effect_offset = fixed_end as usize + history_length;
        let total_length = effect_offset + 4;
        let header = typed::SecurityHookInputHeaderV1 {
            event_kind: typed::SECURITY_EVENT_TX_EFFECT_CHECK,
            current_frame_id: typed::FRAME_ID_ROOT,
            scope_root_frame_id,
            payload_offset,
            payload_length: typed::TxEffectCheckPayloadV1::BYTE_LEN as u32,
            metadata_base: 0x1000,
            total_length: total_length as u32,
            ..Default::default()
        };
        let payload = typed::TxEffectCheckPayloadV1 {
            effect_material_offset: effect_offset as u32,
            effect_material_length: 4,
            frame_history_offset: fixed_end,
            frame_history_count: history.len() as u32,
            ..Default::default()
        };
        let mut bytes = vec![0u8; total_length];
        bytes[..typed::SecurityHookInputHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        bytes[payload_offset as usize..fixed_end as usize].copy_from_slice(&payload.to_le_bytes());
        for (index, row) in history.iter().enumerate() {
            let start = fixed_end as usize + index * typed::FrameHistoryViewV1::BYTE_LEN;
            bytes[start..start + typed::FrameHistoryViewV1::BYTE_LEN]
                .copy_from_slice(&row.to_le_bytes());
        }
        bytes
    }

    fn frame(parent_frame_id: u32) -> typed::FrameHistoryViewV1 {
        typed::FrameHistoryViewV1 {
            parent_frame_id,
            domain_id: 7,
            entry_contract_handle: 11,
            entry_id: 13,
            final_state: 1,
        }
    }

    #[test]
    fn effect_scope_walk_accepts_only_root_and_descendants() {
        // F0 has sibling children F1/F2; F3 is a child of F1.
        let history = [frame(typed::FRAME_ID_NONE), frame(0), frame(0), frame(1)];
        let bytes = effect_input(&history, 1);
        let helpers = helper_bytes();
        let context =
            unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }.unwrap();
        assert_eq!(context.effect_source_is_in_scope(1), Some(true));
        assert_eq!(context.effect_source_is_in_scope(3), Some(true));
        assert_eq!(context.effect_source_is_in_scope(0), Some(false));
        assert_eq!(context.effect_source_is_in_scope(2), Some(false));

        let root_bytes = effect_input(&history, typed::FRAME_ID_ROOT);
        let root =
            unsafe { TypedHookContext::from_raw(root_bytes.as_ptr(), helpers.as_ptr()) }.unwrap();
        for frame_id in 0..history.len() as u32 {
            assert_eq!(root.effect_source_is_in_scope(frame_id), Some(true));
        }
    }

    #[test]
    fn effect_scope_walk_fails_closed_on_invalid_frames_and_parent_chains() {
        let valid = [frame(typed::FRAME_ID_NONE), frame(0), frame(1)];
        let helpers = helper_bytes();
        let bytes = effect_input(&valid, 1);
        let context =
            unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }.unwrap();
        assert_eq!(context.effect_source_is_in_scope(3), None);

        let invalid_scope = effect_input(&valid, 3);
        let context =
            unsafe { TypedHookContext::from_raw(invalid_scope.as_ptr(), helpers.as_ptr()) }
                .unwrap();
        assert_eq!(context.effect_source_is_in_scope(1), None);

        for invalid in [
            [frame(0), frame(0), frame(1)],
            [frame(typed::FRAME_ID_NONE), frame(1), frame(1)],
            [frame(typed::FRAME_ID_NONE), frame(0), frame(3)],
        ] {
            let bytes = effect_input(&invalid, 1);
            let context =
                unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }.unwrap();
            assert_eq!(context.effect_source_is_in_scope(2), None);
        }
    }

    #[test]
    fn typed_kcall_request_reads_input_and_optional_candidate() {
        let offset = (typed::SecurityHookInputHeaderV1::BYTE_LEN
            + typed::KCallRequestPayloadV1::BYTE_LEN) as u32;
        let base = typed::KCallRequestPayloadV1 {
            kcall_id: 100,
            kcall_abi_ref: 4,
            kcall_abi_length: 16,
            input_offset: offset,
            input_length: 4,
            candidate_offset: offset + 4,
            candidate_length: 4,
            ..Default::default()
        };
        let helpers = helper_bytes();
        for (input_length, candidate_length) in [(4, 4), (4, 0), (0, 0)] {
            let payload = typed::KCallRequestPayloadV1 {
                input_offset: if input_length == 0 { 0 } else { offset },
                input_length,
                candidate_offset: if candidate_length == 0 { 0 } else { offset + 4 },
                candidate_length,
                ..base
            };
            let bytes = kcall_input(payload);
            // SAFETY: the fixed packet/helper arrays live throughout this
            // test; no metadata/config pointer is dereferenced by these APIs.
            let context =
                unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }.unwrap();
            assert_eq!(context.kcall_request_payload(), Some(payload));
            assert_eq!(
                context.kcall_request_input(),
                Some(&[1, 2, 3, 4][..input_length as usize])
            );
            assert_eq!(
                context.kcall_request_candidate(),
                Some(&[5, 6, 7, 8][..candidate_length as usize])
            );
            assert_eq!(context.call_enter_payload(), None);
        }
    }

    fn kcall_input(payload: typed::KCallRequestPayloadV1) -> [u8; 92] {
        let start = typed::SecurityHookInputHeaderV1::BYTE_LEN;
        let end = start + typed::KCallRequestPayloadV1::BYTE_LEN;
        let mut bytes = [0u8; 92];
        let header = typed::SecurityHookInputHeaderV1 {
            event_kind: typed::SECURITY_EVENT_KCALL_REQUEST,
            current_frame_id: typed::FRAME_ID_ROOT,
            scope_root_frame_id: typed::FRAME_ID_NONE,
            payload_offset: start as u32,
            payload_length: (end - start) as u32,
            metadata_base: 0x1000,
            total_length: bytes.len() as u32,
            ..Default::default()
        };
        bytes[..start].copy_from_slice(&header.to_le_bytes());
        bytes[start..end].copy_from_slice(&payload.to_le_bytes());
        bytes[end..].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        bytes
    }

    #[test]
    fn typed_kcall_request_rejects_bad_fixed_payload_and_ranges() {
        let offset = (typed::SecurityHookInputHeaderV1::BYTE_LEN
            + typed::KCallRequestPayloadV1::BYTE_LEN) as u32;
        let base = typed::KCallRequestPayloadV1 {
            kcall_abi_ref: 4,
            kcall_abi_length: 16,
            input_offset: offset,
            input_length: 4,
            ..Default::default()
        };
        let helpers = helper_bytes();
        for payload in [
            typed::KCallRequestPayloadV1 {
                kcall_abi_ref: 0,
                ..base
            },
            typed::KCallRequestPayloadV1 {
                kcall_abi_ref: 3,
                ..base
            },
            typed::KCallRequestPayloadV1 {
                kcall_abi_length: 0,
                ..base
            },
            typed::KCallRequestPayloadV1 {
                input_offset: offset - 1,
                ..base
            },
            typed::KCallRequestPayloadV1 {
                input_offset: u32::MAX,
                ..base
            },
            typed::KCallRequestPayloadV1 {
                input_length: 9,
                ..base
            },
            typed::KCallRequestPayloadV1 {
                input_length: 0,
                ..base
            },
            typed::KCallRequestPayloadV1 {
                candidate_offset: offset,
                ..base
            },
            typed::KCallRequestPayloadV1 {
                candidate_offset: 0,
                candidate_length: 4,
                ..base
            },
            typed::KCallRequestPayloadV1 {
                candidate_offset: offset + 7,
                candidate_length: 2,
                ..base
            },
        ] {
            let bytes = kcall_input(payload);
            let context =
                unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }.unwrap();
            assert_eq!(context.kcall_request_payload(), None, "{payload:?}");
            assert_eq!(context.kcall_request_input(), None);
            assert_eq!(context.kcall_request_candidate(), None);
        }
        for length in [
            typed::KCallRequestPayloadV1::BYTE_LEN as u32 - 1,
            typed::KCallRequestPayloadV1::BYTE_LEN as u32 + 1,
        ] {
            let bytes = kcall_input(base);
            let mut context =
                unsafe { TypedHookContext::from_raw(bytes.as_ptr(), helpers.as_ptr()) }.unwrap();
            context.header.payload_length = length;
            assert_eq!(context.kcall_request_payload(), None);
        }
    }

    #[test]
    fn typed_context_rejects_missing_helper_table() {
        let header = typed::SecurityHookInputHeaderV1 {
            event_kind: typed::SECURITY_EVENT_CALL_ENTER,
            binding_id: 2,
            current_frame_id: typed::FRAME_ID_ROOT,
            scope_root_frame_id: typed::FRAME_ID_NONE,
            payload_offset: 44,
            payload_length: 4,
            metadata_base: 0x1000,
            total_length: 48,
            ..typed::SecurityHookInputHeaderV1::default()
        };
        let bytes = header.to_le_bytes();
        assert!(unsafe { TypedHookContext::from_raw(bytes.as_ptr(), core::ptr::null()) }.is_none());
    }

    #[test]
    fn config_address_is_metadata_base_relative_and_checked() {
        let header = typed::SecurityHookInputHeaderV1 {
            metadata_base: 0x1000,
            config_ref: 0x20,
            config_length: 8,
            ..Default::default()
        };
        assert_eq!(config_address(header), Some(0x1020));
        assert_eq!(
            config_address(typed::SecurityHookInputHeaderV1 {
                metadata_base: u32::MAX - 3,
                config_ref: 4,
                ..header
            }),
            None
        );
    }

    #[test]
    fn helper_targets_are_invocation_scoped_and_canonical() {
        use txplane_abi::suite::stable_v1::hook::{
            SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2,
            SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2, SECURITY_HELPER_REF_LEN_OFFSET_V2,
            SECURITY_HELPER_REF_READ_OFFSET_V2,
        };

        let context = TypedHookContext {
            raw: core::ptr::null(),
            call_enter: None,
            header: typed::SecurityHookInputHeaderV1::default(),
            helpers: typed::SecurityModuleHelperTableV2::canonical(),
        };
        for offset in [
            SECURITY_HELPER_REF_LEN_OFFSET_V2,
            SECURITY_HELPER_REF_READ_OFFSET_V2,
            SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2,
            SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2,
        ] {
            assert_eq!(
                context.helper_target(offset),
                Ok(typed::KERNEL_BASE + offset)
            );
        }

        let invalid = TypedHookContext {
            helpers: typed::SecurityModuleHelperTableV2 {
                ref_len_offset: SECURITY_HELPER_REF_LEN_OFFSET_V2 + 4,
                ..typed::SecurityModuleHelperTableV2::canonical()
            },
            ..context
        };
        assert_eq!(
            invalid.helper_target(invalid.helpers.ref_len_offset),
            Err(SecurityHelperError::InvalidTable)
        );
    }

    #[cfg(not(target_arch = "riscv32"))]
    #[test]
    fn helper_wrappers_never_call_guest_targets_on_the_host() {
        let context = TypedHookContext {
            raw: core::ptr::null(),
            call_enter: None,
            header: typed::SecurityHookInputHeaderV1::default(),
            helpers: typed::SecurityModuleHelperTableV2::canonical(),
        };
        let reference =
            typed::SecurityOpaqueRefV1::new(typed::SecurityOpaqueRefV1::KIND_ANCESTORS, 1, 1, 1, 1);
        assert_eq!(
            context.ref_len(&reference, reference.kind),
            Err(SecurityHelperError::UnsupportedArchitecture)
        );
    }
}

/// G3 experiment diagnostic scopes; erased unless explicitly enabled.
pub mod measurement;
