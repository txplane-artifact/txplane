//! `KernelGovernance` contract helpers.
//!
//! Governance stays on the ordinary object path: the contract receives a
//! readable capability object and immutable artifact object, then appends one
//! update to its domain-bound writable `KernelDomainConfig` object. No
//! governance KCALL or host event interpretation is involved.
//!
//! The calling contract must declare `event_types = [8]` in its
//! `[package.metadata.txplane.contract_manifest]` for the audit event emitted
//! by `schedule`. Indirect SDK calls do not replace that explicit declaration.

pub const REQUEST_MAGIC: u32 = u32::from_le_bytes(*b"GOV4");
pub const REQUEST_VERSION: u32 = 1;
pub const REQUEST_HEADER_BYTES: usize = 64;
pub const EVENT_TYPE: u32 = 8;
pub const EVENT_TOPICS: &[u8] = b"t8.kernel-governance";
pub const UPDATE_FUNCTION_MODULE: u32 = 1;
pub const UPDATE_SECURITY_MODULE: u32 = 2;
pub const UPDATE_KERNEL: u32 = 3;
pub const CONFIG_BOUND_STATE_KEY: u32 = 8;
pub const CAPABILITY_MARKER: [u8; 8] = *b"TXGOVCAP";

/// The three ordinary-object updates supported by the current chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Update {
    FunctionModule = UPDATE_FUNCTION_MODULE,
    SecurityModule = UPDATE_SECURITY_MODULE,
    KernelRelease = UPDATE_KERNEL,
}

pub use native_schedule as schedule;
pub use native_with_object_inputs as with_object_inputs;
use syscalls as native_impl;
pub use native_impl::{native_schedule, native_with_object_inputs};

// Wire parsing and mapped object implementation stay in the collector's
// existing native-glue module, separate from the published SDK facade.
mod syscalls {
    use super::*;
    use crate::{call, object};
    use txplane_abi::suite::stable_v1::{
        artifact::{
            ArtifactObjectHeaderV1, ModuleRefV1, ARTIFACT_KIND_KERNEL_RELEASE_V1,
            ARTIFACT_KIND_MODULE_V1,
        },
        kernel_config::{
            ActivatedErrorCodeV1, ConfigTableRefV1, FunctionKCallBindingV1,
            FunctionModuleActivationV1, KCallSecurityBindingV1, KernelDomainConfigV2,
            ScheduledConfigUpdateV1, SecurityModuleActivationV1, SystemHookBindingV1,
        },
    };

    const FLAG_CONTRACT_SELECTABLE: u32 = 1;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) struct UpdateRequest<'a> {
        capability_object_id: u32,
        artifact_object_id: u32,
        artifact_id: u64,
        artifact_version: u64,
        activate_at_height: u64,
        function_kcall_count: u32,
        kcall_security_count: u32,
        system_hook_count: u32,
        error_count: u32,
        flags: u32,
        records: &'a [u8],
    }

    impl<'a> UpdateRequest<'a> {
        #[must_use]
        pub(super) fn native_from_bytes(bytes: &'a [u8]) -> Option<Self> {
            if bytes.len() < REQUEST_HEADER_BYTES
                || read_u32(bytes, 0)? != REQUEST_MAGIC
                || read_u32(bytes, 4)? != REQUEST_VERSION
                || read_u32(bytes, 60)? != 0
            {
                return None;
            }
            let request = Self {
                capability_object_id: read_u32(bytes, 8)?,
                artifact_object_id: read_u32(bytes, 12)?,
                artifact_id: read_u64(bytes, 16)?,
                artifact_version: read_u64(bytes, 24)?,
                activate_at_height: read_u64(bytes, 32)?,
                function_kcall_count: read_u32(bytes, 40)?,
                kcall_security_count: read_u32(bytes, 44)?,
                system_hook_count: read_u32(bytes, 48)?,
                error_count: read_u32(bytes, 52)?,
                flags: read_u32(bytes, 56)?,
                records: &bytes[REQUEST_HEADER_BYTES..],
            };
            let records_len = usize::try_from(request.function_kcall_count)
                .ok()?
                .checked_mul(FunctionKCallBindingV1::BYTE_LEN)?
                .checked_add(
                    usize::try_from(request.kcall_security_count)
                        .ok()?
                        .checked_mul(KCallSecurityBindingV1::BYTE_LEN)?,
                )?
                .checked_add(
                    usize::try_from(request.system_hook_count)
                        .ok()?
                        .checked_mul(SystemHookBindingV1::BYTE_LEN)?,
                )?
                .checked_add(
                    usize::try_from(request.error_count)
                        .ok()?
                        .checked_mul(ActivatedErrorCodeV1::BYTE_LEN)?,
                )?;
            (request.capability_object_id != u32::MAX
                && request.artifact_object_id != u32::MAX
                && request.artifact_id != 0
                && request.artifact_version != 0
                && request.activate_at_height != 0
                && request.records.len() == records_len)
                .then_some(request)
        }
    }

    #[derive(Clone, Copy)]
    struct RecordCursor<'a> {
        bytes: &'a [u8],
        offset: usize,
    }

    impl<'a> RecordCursor<'a> {
        fn take(&mut self, len: usize) -> Option<&'a [u8]> {
            let end = self.offset.checked_add(len)?;
            let bytes = self.bytes.get(self.offset..end)?;
            self.offset = end;
            Some(bytes)
        }
    }

    /// Apply one governance entry to the domain-bound configuration object.
    /// Returning `false` means the caller must abort the transaction.
    fn native_apply_request(
        kind: u32,
        bytes: &[u8],
        artifact: &object::ObjectHandle,
        config: &object::ObjectHandle,
        capability: &object::ObjectHandle,
    ) -> bool {
        let Some(request) = UpdateRequest::native_from_bytes(bytes) else {
            return false;
        };
        if request.flags & !FLAG_CONTRACT_SELECTABLE != 0
            || request.artifact_object_id != artifact.object_id()
            || request.capability_object_id != capability.object_id()
        {
            return false;
        }

        let mut marker = [0; CAPABILITY_MARKER.len()];
        if capability.object_id() != request.capability_object_id
            || capability.rights() & call::GRANT_READ == 0
            || capability.length() != marker.len() as u32
        {
            return false;
        }
        capability.read_at(0, &mut marker);
        if marker != CAPABILITY_MARKER {
            return false;
        }

        if artifact.object_id() != request.artifact_object_id
            || artifact.rights() & call::GRANT_READ == 0
            || artifact.length() < ArtifactObjectHeaderV1::BYTE_LEN as u32
        {
            return false;
        }
        // SAFETY: `artifact` is a readable Kernel-created VIEW and its complete
        // logical range remains mapped for this synchronous contract call.
        let artifact_bytes = unsafe {
            core::slice::from_raw_parts(artifact.address() as *const u8, artifact.length() as usize)
        };
        let Some(artifact_header) = ArtifactObjectHeaderV1::from_le_bytes(artifact_bytes) else {
            return false;
        };
        if artifact_header.validate(artifact_bytes).is_err()
            || artifact_header.artifact_kind
                != if kind == UPDATE_KERNEL {
                    ARTIFACT_KIND_KERNEL_RELEASE_V1
                } else {
                    ARTIFACT_KIND_MODULE_V1
                }
        {
            return false;
        }

        if config.rights() & (call::GRANT_READ | call::GRANT_WRITE)
            != (call::GRANT_READ | call::GRANT_WRITE)
            || config.length() < KernelDomainConfigV2::BYTE_LEN as u32
        {
            return false;
        }
        // SAFETY: `config` is the readable/writable domain-bound VIEW and the
        // object KCALL pins it for the duration of this call.
        let config_bytes = unsafe {
            core::slice::from_raw_parts(config.address() as *const u8, config.length() as usize)
        };
        let Ok(mut header) = KernelDomainConfigV2::decode_and_validate(config_bytes) else {
            return false;
        };
        if header.total_size != config.length() {
            return false;
        }

        let function_first = header.function_modules.count;
        let function_kcall_first = header.function_kcalls.count;
        let kcall_security_first = header.kcall_security.count;
        let security_first = header.security_modules.count;
        let system_hook_first = header.system_hooks.count;
        let error_first = header.error_codes.count;
        let mut cursor = RecordCursor {
            bytes: request.records,
            offset: 0,
        };

        match kind {
            UPDATE_FUNCTION_MODULE
                if request.function_kcall_count > 0
                    && request.system_hook_count == 0
                    && request.flags == 0 =>
            {
                let row = FunctionModuleActivationV1 {
                    module_ref: ModuleRefV1::new(request.artifact_id, request.artifact_version),
                    kcall_first: function_kcall_first,
                    kcall_count: request.function_kcall_count,
                };
                if !native_append_row(&config, &mut header.function_modules, &row.to_le_bytes()) {
                    return false;
                }
            }
            UPDATE_SECURITY_MODULE if request.function_kcall_count == 0 => {
                let row = SecurityModuleActivationV1::new(
                    ModuleRefV1::new(request.artifact_id, request.artifact_version),
                    request.flags & FLAG_CONTRACT_SELECTABLE != 0,
                );
                if !native_append_row(&config, &mut header.security_modules, &row.to_le_bytes()) {
                    return false;
                }
            }
            UPDATE_KERNEL
                if request.function_kcall_count == 0
                    && request.kcall_security_count == 0
                    && request.system_hook_count == 0
                    && request.error_count == 0
                    && request.flags == 0 => {}
            _ => return false,
        }

        for _ in 0..request.function_kcall_count {
            let Some(bytes) = cursor.take(FunctionKCallBindingV1::BYTE_LEN) else {
                return false;
            };
            let Some(row) = FunctionKCallBindingV1::from_le_bytes(bytes) else {
                return false;
            };
            if !native_append_row(&config, &mut header.function_kcalls, &row.to_le_bytes()) {
                return false;
            }
        }
        for _ in 0..request.kcall_security_count {
            let Some(bytes) = cursor.take(KCallSecurityBindingV1::BYTE_LEN) else {
                return false;
            };
            let Some(mut row) = KCallSecurityBindingV1::from_le_bytes(bytes) else {
                return false;
            };
            if kind == UPDATE_SECURITY_MODULE {
                if row.security_module_index != 0 {
                    return false;
                }
                row.security_module_index = security_first;
            }
            if !native_append_row(&config, &mut header.kcall_security, &row.to_le_bytes()) {
                return false;
            }
        }
        for _ in 0..request.system_hook_count {
            let Some(bytes) = cursor.take(SystemHookBindingV1::BYTE_LEN) else {
                return false;
            };
            let Some(mut row) = SystemHookBindingV1::from_le_bytes(bytes) else {
                return false;
            };
            if kind != UPDATE_SECURITY_MODULE || row.security_module_index != 0 {
                return false;
            }
            row.security_module_index = security_first;
            if !native_append_row(&config, &mut header.system_hooks, &row.to_le_bytes()) {
                return false;
            }
        }
        for _ in 0..request.error_count {
            let Some(bytes) = cursor.take(ActivatedErrorCodeV1::BYTE_LEN) else {
                return false;
            };
            let Some(row) = ActivatedErrorCodeV1::from_le_bytes(bytes) else {
                return false;
            };
            if !native_append_row(&config, &mut header.error_codes, &row.to_le_bytes()) {
                return false;
            }
        }
        if cursor.offset != request.records.len() {
            return false;
        }

        let update = ScheduledConfigUpdateV1 {
            activate_at_height: request.activate_at_height,
            kernel_release_ref: if kind == UPDATE_KERNEL {
                txplane_abi::suite::stable_v1::artifact::KernelReleaseRefV1::new(
                    request.artifact_id,
                    request.artifact_version,
                )
            } else {
                Default::default()
            },
            function_first: if kind == UPDATE_FUNCTION_MODULE {
                function_first
            } else {
                0
            },
            function_count: u32::from(kind == UPDATE_FUNCTION_MODULE),
            function_kcall_first: if request.function_kcall_count == 0 {
                0
            } else {
                function_kcall_first
            },
            function_kcall_count: request.function_kcall_count,
            kcall_security_first: if request.kcall_security_count == 0 {
                0
            } else {
                kcall_security_first
            },
            kcall_security_count: request.kcall_security_count,
            security_first: if kind == UPDATE_SECURITY_MODULE {
                security_first
            } else {
                0
            },
            security_count: u32::from(kind == UPDATE_SECURITY_MODULE),
            system_hook_first: if request.system_hook_count == 0 {
                0
            } else {
                system_hook_first
            },
            system_hook_count: request.system_hook_count,
            error_first: if request.error_count == 0 {
                0
            } else {
                error_first
            },
            error_count: request.error_count,
        };
        if !native_append_row(
            &config,
            &mut header.scheduled_updates,
            &update.to_le_bytes(),
        ) {
            return false;
        }
        let Some(next_version) = header.object_version().checked_add(1) else {
            return false;
        };
        header = header.with_object_version(next_version);
        config.write_at(0, &header.to_le_bytes());

        // Validate the exact post-write object before returning to the Kernel.
        // A later chain check independently binds persistent artifact identities
        // and replays the complete future timeline.
        let updated = unsafe {
            core::slice::from_raw_parts(config.address() as *const u8, config.length() as usize)
        };
        if header.validate(updated).is_err() {
            return false;
        }

        let mut event = [0u8; 24];
        event[..4].copy_from_slice(&kind.to_le_bytes());
        event[4..12].copy_from_slice(&request.activate_at_height.to_le_bytes());
        event[12..20].copy_from_slice(&request.artifact_id.to_le_bytes());
        event[20..24].copy_from_slice(&(next_version as u32).to_le_bytes());
        call::emit_event(EVENT_TYPE, EVENT_TOPICS, &event).is_ok()
    }

    pub(super) struct ObjectInputs {
        pub(super) artifact: object::ObjectHandle,
        pub(super) config: object::ObjectHandle,
        pub(super) capability: object::ObjectHandle,
        pub(super) proposal: object::ObjectHandle,
    }

    // A synchronous entry-local scope, not a fabricated chain TxContext. No
    // references escape the SDK; nested calls restore the previous scope.
    static mut ACTIVE_INPUTS: *const ObjectInputs = core::ptr::null();

    struct InputScope(*const ObjectInputs);
    impl Drop for InputScope {
        fn drop(&mut self) {
            unsafe { ACTIVE_INPUTS = self.0 };
        }
    }

    fn update_failed() -> ! {
        crate::fail(0xA802, b"governance object update rejected")
    }

    /// Schedule an update using this entry's artifact/config/capability/proposal
    /// objects. Any error aborts, including errors after partial object writes.
    ///
    /// The entry must use `with_object_inputs` in its domain-entry adapter.
    /// Ordinary ABI parameters stay empty; object slots are separate inputs.

    // The collector's existing native_* convention excludes SDK implementation
    // calls from the Move-shaped ABI body index. This statically linked operation
    // is not an externally callable contract entry or dependency module function.
    #[doc(hidden)]
    pub fn native_schedule(update: Update) {
        let inputs = unsafe { ACTIVE_INPUTS.as_ref() }.unwrap_or_else(|| update_failed());
        if inputs.proposal.rights() & call::GRANT_READ == 0
            || inputs.proposal.length() < REQUEST_HEADER_BYTES as u32
        {
            update_failed();
        }
        // SAFETY: the entry scope owns Kernel-projected readable VIEWs and their
        // mappings remain valid for this synchronous invocation.
        let request = unsafe {
            core::slice::from_raw_parts(
                inputs.proposal.address() as *const u8,
                inputs.proposal.length() as usize,
            )
        };
        if !native_apply_request(
            update as u32,
            request,
            &inputs.artifact,
            &inputs.config,
            &inputs.capability,
        ) {
            update_failed();
        }
    }

    /// Domain-entry adapter for the four ordered governance object slots.
    ///
    /// Use `handler { with: txplane_runtime::governance::with_object_inputs }` in
    /// `txplane_domain_entry!`. The handler is a normal zero-argument Rust entry.
    ///
    /// # Safety
    /// `views` must be the active Kernel-projected entry packet (artifact, config,
    /// capability, proposal), not user-constructed VIEW bytes. The mapped objects
    /// must remain valid until `handler` returns. The domain-entry macro supplies
    /// this packet and owns the unsafe boundary. This adapter is for the single
    /// guest execution thread; simultaneous calls from host threads are forbidden.

    #[doc(hidden)]
    /// # Safety
    /// The requirements documented on `with_object_inputs` apply here as well.
    pub unsafe fn native_with_object_inputs<R>(views: &[u8], handler: impl FnOnce() -> R) -> R {
        let inputs = decode_object_inputs(views).unwrap_or_else(|| update_failed());
        let previous = unsafe { ACTIVE_INPUTS };
        let _scope = InputScope(previous);
        unsafe { ACTIVE_INPUTS = &inputs };
        handler()
    }

    pub(super) fn decode_object_inputs(views: &[u8]) -> Option<ObjectInputs> {
        if views.len() != 4 * call::ObjectValueSlotV1::BYTE_LEN as usize {
            return None;
        }
        Some(ObjectInputs {
            artifact: object_view_at(views, 0)?,
            config: object_view_at(views, 1)?,
            capability: object_view_at(views, 2)?,
            proposal: object_view_at(views, 3)?,
        })
    }

    fn object_view_at(bytes: &[u8], index: usize) -> Option<object::ObjectHandle> {
        let start = index.checked_mul(call::ObjectValueSlotV1::BYTE_LEN as usize)?;
        let end = start.checked_add(call::ObjectValueSlotV1::BYTE_LEN as usize)?;
        let raw = bytes.get(start..end)?.try_into().ok()?;
        object::ObjectHandle::from_view(call::ObjectValueSlotV1::from_le_bytes(raw)).ok()
    }

    fn native_append_row(
        object: &object::ObjectHandle,
        table: &mut ConfigTableRefV1,
        row: &[u8],
    ) -> bool {
        if table.entry_size as usize != row.len() || table.count >= table.capacity {
            return false;
        }
        let Some(offset) = table
            .count
            .checked_mul(table.entry_size)
            .and_then(|bytes| table.offset.checked_add(bytes))
        else {
            return false;
        };
        if offset
            .checked_add(table.entry_size)
            .is_none_or(|end| end > object.length())
        {
            return false;
        }
        object.write_at(offset, row);
        table.count += 1;
        true
    }

    fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
        Some(u32::from_le_bytes(
            bytes.get(offset..offset + 4)?.try_into().ok()?,
        ))
    }

    fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
        Some(u64::from_le_bytes(
            bytes.get(offset..offset + 8)?.try_into().ok()?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::native_impl::{decode_object_inputs, UpdateRequest};
    use super::*;
    use crate::call;
    use txplane_abi::suite::stable_v1::kernel_config::FunctionKCallBindingV1;

    #[test]
    fn entry_requires_exactly_four_ordered_object_views() {
        let size = call::ObjectValueSlotV1::BYTE_LEN as usize;
        let mut bytes = [0u8; 4 * call::ObjectValueSlotV1::BYTE_LEN as usize];
        for (index, slot) in bytes.chunks_exact_mut(size).enumerate() {
            slot.copy_from_slice(
                &call::ObjectValueSlotV1::view(
                    index as u32 + 1,
                    index as u32,
                    0x1000,
                    64,
                    call::GRANT_READ,
                )
                .to_le_bytes(),
            );
        }
        // Decode only: no mapped object addresses are dereferenced on the host.
        let inputs = decode_object_inputs(&bytes).unwrap();
        assert_eq!(inputs.artifact.grant_id(), 1);
        assert_eq!(inputs.config.grant_id(), 2);
        assert_eq!(inputs.capability.grant_id(), 3);
        assert_eq!(inputs.proposal.grant_id(), 4);
        assert!(decode_object_inputs(&[]).is_none());
        assert!(decode_object_inputs(&bytes[..bytes.len() - 1]).is_none());
        assert!(
            decode_object_inputs(&[0; 4 * call::ObjectValueSlotV1::BYTE_LEN as usize + 1])
                .is_none()
        );
        for index in 0..4 {
            let mut malformed = bytes;
            malformed[index * size..(index + 1) * size].fill(0);
            assert!(decode_object_inputs(&malformed).is_none());
        }
    }

    #[test]
    fn request_requires_versioned_header_and_exact_rows() {
        let mut bytes = [0u8; REQUEST_HEADER_BYTES + FunctionKCallBindingV1::BYTE_LEN];
        bytes[..4].copy_from_slice(&REQUEST_MAGIC.to_le_bytes());
        bytes[4..8].copy_from_slice(&REQUEST_VERSION.to_le_bytes());
        bytes[16..24].copy_from_slice(&7u64.to_le_bytes());
        bytes[24..32].copy_from_slice(&1u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&20u64.to_le_bytes());
        bytes[40..44].copy_from_slice(&1u32.to_le_bytes());
        assert!(UpdateRequest::native_from_bytes(&bytes).is_some());
        assert!(UpdateRequest::native_from_bytes(&bytes[..bytes.len() - 1]).is_none());
    }
}
