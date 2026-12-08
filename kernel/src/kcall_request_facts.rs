// SPDX-License-Identifier: MPL-2.0

//! One-shot typed `KCALL_REQUEST` facts for the T8 Profile-owned hook chain.
//!
//! The dispatcher calls [`build`] only after `KCallTable` lookup and a
//! side-effect-free validation of the selected request ABI. The complete user
//! input is then copied into kernel-private scratch once and reused by every
//! binding for that `KCallID`.

use kernel_abi::{
    contract_table::CONTRACT_HANDLE_INVALID,
    gate::{
        FRAME_ID_NONE, KCALL_EVENT, KCALL_OBJECT_CREATE, KCALL_OBJECT_DELETE, KCALL_OBJECT_LOOKUP,
        KCALL_OBJECT_TRANSFER, KCallRequestPayloadV1, LOOKUP_BY_BOUND_STATE_KEY, LOOKUP_BY_OBJECT_ID,
        ObjectCreateRequestV1, ObjectDeleteRequestV1, ObjectLookupRequestV1, ObjectTransferRequestV1,
        SECURITY_EVENT_KCALL_REQUEST, STATUS_EINVAL, STATUS_EPERM, SecurityHookInputHeaderV1, is_assigned_frame_id,
    },
    security_profile::KCallHookBindingV1,
};

const INVALID_DOMAIN_ID: u32 = u32::MAX;

use crate::{kcall::wire::InputBuf, softtrap::SoftTrapView};

// EVENT includes a 12-byte header and topics in addition to its payload; its
// complete request is deliberately larger than the FUNCTION business budget.
pub const KCALL_REQUEST_MAX_INPUT_L2: usize = kernel_abi::gate::EventRequestV1::BYTE_LEN as usize
    + crate::event_log::MAX_EVENT_TOPICS_BYTES as usize
    + crate::event_log::MAX_EVENT_PAYLOAD_BYTES as usize;
pub const KCALL_REQUEST_FACTS_CAPACITY: usize = kernel_abi::selected_suite::resource_budget::KCALL_FACTS_BYTES as usize;
const _: () = assert!(
    SecurityHookInputHeaderV1::BYTE_LEN + KCallRequestPayloadV1::BYTE_LEN + KCALL_REQUEST_MAX_INPUT_L2
        <= KCALL_REQUEST_FACTS_CAPACITY
);
const KCALL_REQUEST_MAX_CONFIG_L2: usize = kernel_abi::security_profile::SECURITY_CONFIG_ARENA_CAPACITY_V1;
const KCALL_ABI_METADATA_REF: u32 = 4;
const KCALL_CONFIG_METADATA_REF: u32 = KCALL_ABI_METADATA_REF + size_of::<BaseKCallAbiL2>() as u32;
const KCALL_REQUEST_METADATA_CAPACITY: usize = KCALL_CONFIG_METADATA_REF as usize + KCALL_REQUEST_MAX_CONFIG_L2;

/// KCALLs whose complete validated request fits the current Kernel-private
/// facts window. Other KCALLs remain callable with an empty hook slice, but a
/// Profile that attaches a hook to them is rejected before USER execution.
pub const fn profile_binding_supported(kcall_id: u32) -> bool {
    matches!(
        kcall_id,
        KCALL_EVENT | KCALL_OBJECT_CREATE | KCALL_OBJECT_DELETE | KCALL_OBJECT_TRANSFER | KCALL_OBJECT_LOOKUP
    )
}

/// FUNCTION hooks accept bounded byte requests with a frozen descriptor. Even a zero-length layout must be
/// canonical. Profile admission enforces the core provider's binding prohibition separately.
pub(crate) fn function_binding_supported(abi: kernel_abi::wire::execution_profile::FunctionKCallAbiV1) -> bool {
    abi.supports_request_hook()
}

/// The dispatcher has validated input and output ranges. Synchronous V6 facts borrow the request body. The ABI
/// value lives on the outer dispatch stack until all hooks return.
pub(crate) fn build_function(
    view: &SoftTrapView,
    abi: &kernel_abi::wire::execution_profile::FunctionKCallAbiV1,
) -> Result<u32, i32> {
    use kernel_abi::wire::hook::borrowed::{ByteSpanV4, FACT_KCALL_ABI, FACT_KCALL_INPUT, KCallFactsV4};
    let mask = crate::borrowed_dispatch::kcall_demand(view.a7).ok_or(STATUS_EINVAL)?;
    if !function_binding_supported(*abi)
        || mask & !(FACT_KCALL_ABI | FACT_KCALL_INPUT) != 0
        || view.a1 > abi.max_request_bytes
    {
        return Err(STATUS_EINVAL);
    }
    let slot = crate::kernel_state::current_slot_id();
    let frame = crate::frame_table::slot_frame(slot);
    let domain = crate::domain::domain_id_for_active_slot(slot).ok_or(STATUS_EINVAL)?;
    let member = crate::contract_table::caller_contract_handle_for_trap(slot, view.trap_pc);
    if !is_assigned_frame_id(frame) || member == CONTRACT_HANDLE_INVALID {
        return Err(STATUS_EINVAL);
    }
    let facts = KCallFactsV4 {
        caller_domain_id: domain,
        caller_contract_handle: member,
        kcall_id: view.a7,
        output_capacity: view.a3,
        kcall_abi: if mask & FACT_KCALL_ABI != 0 {
            ByteSpanV4 {
                guest_va: abi as *const _ as u32,
                byte_len: core::mem::size_of_val(abi) as u32,
            }
        } else {
            ByteSpanV4::default()
        },
        input: if mask & FACT_KCALL_INPUT != 0 {
            ByteSpanV4 {
                guest_va: view.a0,
                byte_len: view.a1,
            }
        } else {
            ByteSpanV4::default()
        },
        candidate: ByteSpanV4::default(),
    };
    crate::borrowed_dispatch::publish(SECURITY_EVENT_KCALL_REQUEST, frame, mask, &facts.to_le_bytes())
        .map_err(|_| STATUS_EINVAL)
}

/// Base-Kernel request ABI descriptor. Dynamic function-module KCALLs will
/// instead receive descriptors from the future upstream Profile carrier.
#[repr(C)]
#[derive(Clone, Copy)]
struct BaseKCallAbiL2 {
    magic: u32,
    version: u32,
    kcall_id: u32,
    max_input_length: u32,
}

impl BaseKCallAbiL2 {
    fn to_le_bytes(self) -> [u8; 16] {
        let mut bytes = [0u8; 16];
        for (index, word) in [self.magic, self.version, self.kcall_id, self.max_input_length]
            .into_iter()
            .enumerate()
        {
            bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
}

const fn descriptor(kcall_id: u32, max_input_length: u32) -> BaseKCallAbiL2 {
    BaseKCallAbiL2 {
        magic: u32::from_le_bytes(*b"KB2L"),
        version: 1,
        kcall_id,
        max_input_length,
    }
}

#[used]
static BASE_KCALL_ABI_L2: [BaseKCallAbiL2; 5] = [
    descriptor(
        KCALL_EVENT,
        kernel_abi::gate::EventRequestV1::BYTE_LEN
            + crate::event_log::MAX_EVENT_TOPICS_BYTES
            + crate::event_log::MAX_EVENT_PAYLOAD_BYTES,
    ),
    descriptor(KCALL_OBJECT_CREATE, ObjectCreateRequestV1::BYTE_LEN),
    descriptor(KCALL_OBJECT_DELETE, ObjectDeleteRequestV1::BYTE_LEN),
    descriptor(KCALL_OBJECT_TRANSFER, ObjectTransferRequestV1::BYTE_LEN + 64),
    descriptor(KCALL_OBJECT_LOOKUP, ObjectLookupRequestV1::BYTE_LEN),
];

#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct KCallRequestFactsScratch([u8; KCALL_REQUEST_FACTS_CAPACITY]);

#[gkostd::link_section(".capacity_state")]
static KCALL_REQUEST_FACTS: gkostd::cell::PinnedStorage<KCallRequestFactsScratch> =
    gkostd::cell::PinnedStorage::new(KCallRequestFactsScratch([0; KCALL_REQUEST_FACTS_CAPACITY]));

#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct KCallRequestMetadataScratch([u8; KCALL_REQUEST_METADATA_CAPACITY]);

// Profile configuration may use its 16 KiB carrier independently of the
// KCALL request budget. Keep this zero-backed reservation in
// the existing demand-materialized state segment; copy only binding bytes.
#[gkostd::link_section(".capacity_state")]
static KCALL_REQUEST_METADATA: gkostd::cell::PinnedStorage<KCallRequestMetadataScratch> =
    gkostd::cell::PinnedStorage::new(KCallRequestMetadataScratch([0; KCALL_REQUEST_METADATA_CAPACITY]));

#[inline]
fn base() -> u32 {
    KCALL_REQUEST_FACTS.address() as u32
}

#[inline]
fn metadata_base() -> u32 {
    KCALL_REQUEST_METADATA.address() as u32
}

fn write_metadata_value(offset: u32, bytes: &[u8]) -> Result<(), i32> {
    let end = offset.checked_add(bytes.len() as u32).ok_or(STATUS_EINVAL)?;
    if offset & 3 != 0 || end as usize > KCALL_REQUEST_METADATA_CAPACITY {
        return Err(STATUS_EINVAL);
    }
    gkostd::mm::guest::copy_out(metadata_base().wrapping_add(offset), bytes).map_err(|_| STATUS_EINVAL)
}

fn copy_binding_config(reference: u32, length: u32) -> Result<u32, ()> {
    if !crate::entry_abi::entry_security_metadata_ref_is_valid(reference, length) {
        return Err(());
    }
    if length == 0 {
        return Ok(0);
    }
    let destination_end = KCALL_CONFIG_METADATA_REF.checked_add(length).ok_or(())?;
    if destination_end as usize > KCALL_REQUEST_METADATA_CAPACITY {
        return Err(());
    }
    let source = crate::entry_abi::entry_security_metadata_base()
        .checked_add(reference)
        .ok_or(())?;
    let destination = metadata_base().checked_add(KCALL_CONFIG_METADATA_REF).ok_or(())?;
    gkostd::mm::guest::copy_between(destination, source, length).map_err(|_| ())?;
    Ok(KCALL_CONFIG_METADATA_REF)
}

fn write_value(offset: u32, bytes: &[u8]) -> Result<(), i32> {
    let end = offset.checked_add(bytes.len() as u32).ok_or(STATUS_EINVAL)?;
    if offset & 3 != 0 || end as usize > KCALL_REQUEST_FACTS_CAPACITY {
        return Err(STATUS_EINVAL);
    }
    gkostd::mm::guest::copy_out(base().wrapping_add(offset), bytes).map_err(|_| STATUS_EINVAL)
}

fn copy_input(offset: u32, input: InputBuf) -> Result<(), i32> {
    let end = offset.checked_add(input.len).ok_or(STATUS_EINVAL)?;
    if end as usize > KCALL_REQUEST_FACTS_CAPACITY {
        return Err(STATUS_EINVAL);
    }
    gkostd::mm::guest::copy_between(base().wrapping_add(offset), input.ptr, input.len).map_err(|_| STATUS_EINVAL)?;
    Ok(())
}

fn read_header(address: u32) -> SecurityHookInputHeaderV1 {
    let word = |offset| gkostd::mm::guest::read_u32(address.wrapping_add(offset));
    SecurityHookInputHeaderV1 {
        event_kind: word(0),
        binding_id: word(4),
        current_frame_id: word(8),
        scope_root_frame_id: word(12),
        payload_offset: word(16),
        payload_length: word(20),
        metadata_base: word(24),
        config_ref: word(28),
        config_length: word(32),
        total_length: word(36),
        reserved: word(40),
    }
}

fn validate_request(view: &SoftTrapView, kcall_id: u32) -> Result<Option<InputBuf>, i32> {
    match kcall_id {
        KCALL_EVENT => {
            if view.a2 != 0 || view.a3 != 0 || view.a1 < kernel_abi::gate::EventRequestV1::BYTE_LEN {
                return Err(STATUS_EPERM);
            }
            let input = InputBuf::open(view.a0, view.a1).map_err(|_| STATUS_EPERM)?;
            let topics_len = input.read_u32(4).map_err(|_| STATUS_EPERM)?;
            let payload_len = input.read_u32(8).map_err(|_| STATUS_EPERM)?;
            if topics_len > crate::event_log::MAX_EVENT_TOPICS_BYTES
                || payload_len > crate::event_log::MAX_EVENT_PAYLOAD_BYTES
                || !crate::event_log::input_len_ok(view.a1, topics_len, payload_len)
            {
                return Err(STATUS_EPERM);
            }
            Ok(Some(input))
        }
        KCALL_OBJECT_CREATE => {
            if view.a1 != ObjectCreateRequestV1::BYTE_LEN || view.a2 == 0 || view.a3 < ObjectCreateRequestV1::OUTPUT_LEN
            {
                return Err(STATUS_EPERM);
            }
            InputBuf::open(view.a2, view.a3).map_err(|_| STATUS_EPERM)?;
            Ok(Some(InputBuf::open(view.a0, view.a1).map_err(|_| STATUS_EPERM)?))
        }
        KCALL_OBJECT_DELETE => {
            if view.a1 != ObjectDeleteRequestV1::BYTE_LEN || view.a2 != 0 || view.a3 != 0 {
                return Err(STATUS_EPERM);
            }
            Ok(Some(InputBuf::open(view.a0, view.a1).map_err(|_| STATUS_EPERM)?))
        }
        KCALL_OBJECT_TRANSFER => {
            if view.a1 < ObjectTransferRequestV1::BYTE_LEN || view.a2 != 0 || view.a3 != 0 {
                return Err(STATUS_EPERM);
            }
            let input = InputBuf::open(view.a0, view.a1).map_err(|_| STATUS_EPERM)?;
            let recipient_length = input.read_u32(8).map_err(|_| STATUS_EPERM)?;
            if recipient_length > 64 || view.a1 != ObjectTransferRequestV1::input_len(recipient_length) {
                return Err(STATUS_EPERM);
            }
            Ok(Some(input))
        }
        KCALL_OBJECT_LOOKUP => {
            if view.a1 != ObjectLookupRequestV1::BYTE_LEN || view.a2 == 0 || view.a3 < ObjectLookupRequestV1::OUTPUT_LEN
            {
                return Err(STATUS_EPERM);
            }
            let input = InputBuf::open(view.a0, view.a1).map_err(|_| STATUS_EPERM)?;
            let selector = input.read_u32(0).map_err(|_| STATUS_EPERM)?;
            let value = input.read_u32(4).map_err(|_| STATUS_EPERM)?;
            if !matches!(selector, LOOKUP_BY_BOUND_STATE_KEY | LOOKUP_BY_OBJECT_ID)
                || (selector == LOOKUP_BY_BOUND_STATE_KEY && value == 0)
            {
                return Err(STATUS_EPERM);
            }
            InputBuf::open(view.a2, view.a3).map_err(|_| STATUS_EPERM)?;
            Ok(Some(input))
        }
        _ => Err(STATUS_EINVAL),
    }
}

fn abi_descriptor(kcall_id: u32) -> Option<&'static BaseKCallAbiL2> {
    BASE_KCALL_ABI_L2.iter().find(|row| row.kcall_id == kcall_id)
}

/// Authority preparation for the audit-only V4 producer; clean V3 stays unchanged.
/// The verified input still belongs to the stopped caller; consuming a borrowed
/// view must finish synchronously before the handler can change its mappings.
struct PreparedRequest {
    descriptor: &'static BaseKCallAbiL2,
    input: Option<InputBuf>,
    current_frame_id: u32,
    caller_domain_id: u32,
    caller_contract_handle: u32,
}

fn prepare_request(view: &SoftTrapView) -> Result<PreparedRequest, i32> {
    let kcall_id = view.a7;
    let descriptor = abi_descriptor(kcall_id).ok_or(STATUS_EINVAL)?;
    let input = validate_request(view, kcall_id)?;
    let active_slot = crate::kernel_state::current_slot_id();
    let current_frame_id = crate::frame_table::slot_frame(active_slot);
    let caller_domain_id = crate::domain::domain_id_for_active_slot(active_slot).unwrap_or(INVALID_DOMAIN_ID);
    let caller_contract_handle = crate::contract_table::caller_contract_handle_for_trap(active_slot, view.trap_pc);
    if !is_assigned_frame_id(current_frame_id)
        || caller_domain_id == INVALID_DOMAIN_ID
        || caller_contract_handle == CONTRACT_HANDLE_INVALID
    {
        return Err(STATUS_EINVAL);
    }

    Ok(PreparedRequest {
        descriptor,
        input,
        current_frame_id,
        caller_domain_id,
        caller_contract_handle,
    })
}

/// Build the immutable V3 event image after validation and before the handler.
pub fn build(view: &SoftTrapView) -> Result<u32, i32> {
    if let Some(mask) = crate::borrowed_dispatch::kcall_demand(view.a7) {
        let _stage = gkostd::measurement::StageGuard::<2>::enter();
        return with_borrowed_request(view, mask, |frame, facts| {
            crate::borrowed_dispatch::publish(SECURITY_EVENT_KCALL_REQUEST, frame, mask, &facts.to_le_bytes())
        })
        .and_then(|r| r.map_err(|_| STATUS_EINVAL));
    }
    #[cfg(feature = "opt011-borrowed-audit")]
    let audit = with_borrowed_request(
        view,
        kernel_abi::wire::hook::borrowed::FACT_KCALL_ABI | kernel_abi::wire::hook::borrowed::FACT_KCALL_INPUT,
        |_, facts| crate::borrowed_facts_audit::kcall(facts),
    )?;

    #[cfg(feature = "e07-stage-trace")]
    gkostd::measurement::count::<8>(1);
    let kcall_id = view.a7;
    let descriptor = abi_descriptor(kcall_id).ok_or(STATUS_EINVAL)?;
    let input = validate_request(view, kcall_id)?;
    let active_slot = crate::kernel_state::current_slot_id();
    let current_frame_id = crate::frame_table::slot_frame(active_slot);
    let caller_domain_id = crate::domain::domain_id_for_active_slot(active_slot).unwrap_or(INVALID_DOMAIN_ID);
    let caller_contract_handle = crate::contract_table::caller_contract_handle_for_trap(active_slot, view.trap_pc);
    if !is_assigned_frame_id(current_frame_id)
        || caller_domain_id == INVALID_DOMAIN_ID
        || caller_contract_handle == CONTRACT_HANDLE_INVALID
    {
        return Err(STATUS_EINVAL);
    }

    let fixed_end = (SecurityHookInputHeaderV1::BYTE_LEN + KCallRequestPayloadV1::BYTE_LEN) as u32;
    let (input_offset, input_length, total_length) = match input {
        Some(input) => {
            copy_input(fixed_end, input)?;
            (fixed_end, input.len, fixed_end + input.len)
        }
        None => (0, 0, fixed_end),
    };
    write_metadata_value(KCALL_ABI_METADATA_REF, &descriptor.to_le_bytes())?;
    let metadata_base = metadata_base();
    let payload = KCallRequestPayloadV1 {
        caller_domain_id,
        caller_contract_handle,
        kcall_id,
        kcall_abi_ref: KCALL_ABI_METADATA_REF,
        kcall_abi_length: size_of::<BaseKCallAbiL2>() as u32,
        input_offset,
        input_length,
        candidate_offset: 0,
        candidate_length: 0,
        output_capacity: view.a3,
    };
    if !kernel_abi::gate::kcall_request_metadata_ref_is_well_formed(payload)
        || !kernel_abi::gate::kcall_request_projection_ranges_well_formed(payload, total_length)
    {
        return Err(STATUS_EINVAL);
    }
    let header = SecurityHookInputHeaderV1 {
        event_kind: SECURITY_EVENT_KCALL_REQUEST,
        binding_id: 0,
        current_frame_id,
        scope_root_frame_id: FRAME_ID_NONE,
        payload_offset: SecurityHookInputHeaderV1::BYTE_LEN as u32,
        payload_length: KCallRequestPayloadV1::BYTE_LEN as u32,
        metadata_base,
        config_ref: 0,
        config_length: 0,
        total_length,
        reserved: 0,
    };
    if !kernel_abi::gate::security_hook_input_is_well_formed(header) {
        return Err(STATUS_EINVAL);
    }
    write_value(0, &header.to_le_bytes())?;
    write_value(SecurityHookInputHeaderV1::BYTE_LEN as u32, &payload.to_le_bytes())?;
    #[cfg(feature = "opt011-borrowed-audit")]
    if audit != crate::borrowed_facts_audit::legacy_kcall(base()) {
        crate::gate_error::terminate_internal(
            crate::gate_error::exit::MODULE_BAD_REFERENCE,
            "OPT011 producer mismatch\n",
        );
    }
    Ok(base())
}

/// Prepare V4 directly from the validated request, without constructing V3.
/// The static ABI descriptor and request bytes are borrowed in their original
/// verified ranges. The admitted V6 dispatcher calls this producer directly;
/// V3 keeps its separate serializer. The callback must not retain addresses or
/// invoke a mapping-changing handler.
pub(crate) fn with_borrowed_request<R>(
    view: &SoftTrapView,
    requested: u32,
    consume: impl FnOnce(u32, kernel_abi::wire::hook::borrowed::KCallFactsV4) -> R,
) -> Result<R, i32> {
    use kernel_abi::wire::hook::borrowed::{ByteSpanV4, FACT_KCALL_ABI, FACT_KCALL_INPUT, KCallFactsV4};
    // No candidate is produced by these base KCALLs. Do not claim that a
    // requested candidate exists merely because an empty span is convenient.
    if requested & !(FACT_KCALL_ABI | FACT_KCALL_INPUT) != 0 {
        return Err(STATUS_EINVAL);
    }
    let PreparedRequest {
        descriptor,
        input,
        current_frame_id,
        caller_domain_id,
        caller_contract_handle,
    } = prepare_request(view)?;
    let input = borrowed_input(input, requested & FACT_KCALL_INPUT != 0)?;
    #[cfg(feature = "e07-stage-trace")]
    gkostd::measurement::count::<4>(input.byte_len);
    let kcall_abi = if requested & FACT_KCALL_ABI != 0 {
        ByteSpanV4 {
            guest_va: descriptor as *const BaseKCallAbiL2 as u32,
            byte_len: core::mem::size_of::<BaseKCallAbiL2>() as u32,
        }
    } else {
        ByteSpanV4::default()
    };
    Ok(consume(
        current_frame_id,
        KCallFactsV4 {
            caller_domain_id,
            caller_contract_handle,
            kcall_id: view.a7,
            output_capacity: view.a3,
            kcall_abi,
            input,
            candidate: ByteSpanV4::default(),
        },
    ))
}

fn borrowed_input(
    input: Option<InputBuf>,
    requested: bool,
) -> Result<kernel_abi::wire::hook::borrowed::ByteSpanV4, i32> {
    use kernel_abi::wire::hook::borrowed::ByteSpanV4;
    if !requested {
        return Ok(ByteSpanV4::default());
    }
    let span = input.map_or(ByteSpanV4::default(), |input| ByteSpanV4 {
        guest_va: input.ptr,
        byte_len: input.len,
    });
    if !span.is_valid() || span.byte_len as usize > KCALL_REQUEST_MAX_INPUT_L2 {
        return Err(STATUS_EINVAL);
    }
    Ok(span)
}

#[cfg(test)]
mod borrowed_tests {
    use super::*;
    #[test]
    fn function_projection_requires_bounded_canonical_frozen_descriptor() {
        use kernel_abi::wire::execution_profile::FunctionKCallAbiV1;
        let valid = FunctionKCallAbiV1 {
            request_layout_ref: 1,
            result_layout_ref: 2,
            max_request_bytes: 16_384,
            max_result_bytes: 32,
            error_list_first: 0,
            error_list_count: 1,
        };
        assert!(function_binding_supported(valid));
        assert!(function_binding_supported(FunctionKCallAbiV1::default()));
        for bad in [
            FunctionKCallAbiV1 {
                max_request_bytes: 16_385,
                ..valid
            },
            FunctionKCallAbiV1 {
                request_layout_ref: 0,
                ..valid
            },
            FunctionKCallAbiV1 {
                result_layout_ref: 0,
                ..valid
            },
            FunctionKCallAbiV1 {
                error_list_first: u32::MAX,
                ..valid
            },
        ] {
            assert!(!function_binding_supported(bad));
        }
        for id in [
            KCALL_EVENT,
            KCALL_OBJECT_CREATE,
            KCALL_OBJECT_DELETE,
            KCALL_OBJECT_TRANSFER,
            KCALL_OBJECT_LOOKUP,
        ] {
            assert!(profile_binding_supported(id));
        }
        assert!(!profile_binding_supported(kernel_abi::gate::KCALL_CALL));
        assert!(!profile_binding_supported(kernel_abi::gate::KCALL_RETURN));
    }

    #[test]
    fn input_is_the_verified_original_range_not_a_serialized_packet() {
        assert_eq!(KCALL_REQUEST_MAX_INPUT_L2, 16_524);
        assert_eq!(
            SecurityHookInputHeaderV1::BYTE_LEN + KCallRequestPayloadV1::BYTE_LEN + KCALL_REQUEST_MAX_INPUT_L2,
            16_608
        );
        assert_eq!(KCALL_REQUEST_FACTS_CAPACITY, 32_768);
        let maximum_event = InputBuf {
            ptr: 0x1000,
            len: 16_524,
        };
        assert_eq!(borrowed_input(Some(maximum_event), true).unwrap().byte_len, 16_524);
        let input = InputBuf { ptr: 0x1234, len: 128 };
        let span = borrowed_input(Some(input), true).unwrap();
        assert_eq!((span.guest_va, span.byte_len), (input.ptr, input.len));
        assert!(borrowed_input(Some(input), false).unwrap().is_absent());
        assert!(borrowed_input(None, true).unwrap().is_absent());
        for input in [
            InputBuf { ptr: 0, len: 1 },
            InputBuf {
                ptr: u32::MAX - 2,
                len: 4,
            },
            InputBuf {
                ptr: 4,
                len: KCALL_REQUEST_MAX_INPUT_L2 as u32 + 1,
            },
            InputBuf { ptr: 4, len: 0 },
        ] {
            assert!(borrowed_input(Some(input), true).is_err());
        }
    }
}

/// Select one Profile binding over the immutable request image.
pub fn select_binding(facts_va: u32, binding: KCallHookBindingV1) -> Result<(), ()> {
    if crate::borrowed_dispatch::owns(facts_va) {
        return crate::borrowed_dispatch::select(
            facts_va,
            SECURITY_EVENT_KCALL_REQUEST,
            binding.binding_id,
            kernel_abi::gate::FRAME_ID_NONE,
            binding.config_ref,
            binding.config_length,
        );
    }

    if facts_va != base()
        || !binding.is_well_formed()
        || !crate::entry_abi::entry_security_metadata_ref_is_valid(binding.config_ref, binding.config_length)
    {
        return Err(());
    }
    let mut header = read_header(facts_va);
    if !kernel_abi::gate::security_hook_input_is_well_formed(header)
        || header.event_kind != SECURITY_EVENT_KCALL_REQUEST
    {
        return Err(());
    }
    let config_ref = copy_binding_config(binding.config_ref, binding.config_length)?;
    header.binding_id = binding.binding_id;
    header.config_ref = config_ref;
    header.config_length = binding.config_length;
    if !kernel_abi::gate::security_hook_input_is_well_formed(header) {
        return Err(());
    }
    write_value(0, &header.to_le_bytes()).map_err(|_| ())
}

const _: [(); 16] = [(); size_of::<BaseKCallAbiL2>()];
