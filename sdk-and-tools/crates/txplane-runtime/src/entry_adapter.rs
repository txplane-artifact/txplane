//! Envelope decoding shared by SDK-generated external entry adapters.
//! This is not the group-call C ABI. No new wire fields are introduced.

use crate::{call::ObjectValueSlotV1, object::ObjectHandle};

// As with governance inputs, this scope belongs to the synchronous guest
// thread. No borrowed packet or mapped slice escapes through the public API.
static mut OBJECT_INPUTS: *const [u8] = &[];
struct ObjectInputScope(*const [u8]);
impl Drop for ObjectInputScope {
    fn drop(&mut self) {
        unsafe { OBJECT_INPUTS = self.0 };
    }
}

fn decode_object_inputs(arguments: &[u8]) -> Option<(&[u8], u32)> {
    let len = arguments.len().checked_sub(4)?;
    let width = ObjectValueSlotV1::BYTE_LEN as usize;
    let max_objects = txplane_abi::suite::stable_v1::entry_abi::ENTRY_ABI_MAX_OBJECTS_PER_DIRECTION;
    if len == 0 || len % width != 0 || len / width > max_objects {
        return None;
    }
    for bytes in arguments[..len].chunks_exact(width) {
        ObjectHandle::from_view(ObjectValueSlotV1::from_le_bytes(bytes.try_into().ok()?)).ok()?;
    }
    Some((
        &arguments[..len],
        u32::from_le_bytes(arguments[len..].try_into().ok()?),
    ))
}

/// Adapter for Kernel-projected object slots followed by one u32. The slot
/// count is bounded by the selected profile's per-direction object capacity
/// (currently 64 objects; the scalar also consumes one of 128 type positions).
/// Use `handler { with: entry_adapter::with_object_inputs_u32, parameters: (u32) }`.
/// The handler retrieves individual inputs with `entry_adapter::object_input`;
/// slot count/order and rights remain declared in the contract manifest.
///
/// # Safety
/// Only pass the active Kernel-projected entry arguments, never user-fabricated
/// VIEW bytes. Mappings must remain valid for the handler. This adapter is
/// single-guest-thread only; concurrent host calls are forbidden.
pub use native_with_object_inputs_u32 as with_object_inputs_u32;

#[doc(hidden)]
/// # Safety
/// See `with_object_inputs_u32`.
pub unsafe fn native_with_object_inputs_u32(arguments: &[u8], handler: fn(u32) -> u32) -> u32 {
    let (objects, value) = decode_object_inputs(arguments)
        .unwrap_or_else(|| crate::fail(0xF009, b"invalid object inputs"));
    let _scope = ObjectInputScope(unsafe { OBJECT_INPUTS });
    unsafe { OBJECT_INPUTS = objects as *const [u8] };
    handler(value)
}

/// Obtain a transaction-local handle for a declared object input, by slot
/// position, inside `with_object_inputs_u32`. This is not a persistent ObjectID.
/// Kernel grant checks still apply after transfer, deletion or nested calls.
pub use native_object_input as object_input;

#[doc(hidden)]
pub fn native_object_input(position: usize) -> ObjectHandle {
    let inputs = unsafe { &*OBJECT_INPUTS };
    let width = ObjectValueSlotV1::BYTE_LEN as usize;
    let view = position
        .checked_mul(width)
        .and_then(|start| inputs.get(start..start.checked_add(width)?))
        .and_then(|bytes| bytes.try_into().ok())
        .map(ObjectValueSlotV1::from_le_bytes)
        .and_then(|view| ObjectHandle::from_view(view).ok());
    view.unwrap_or_else(|| crate::fail(0xF009, b"missing scoped object input"))
}

// Shared with host macro fixtures so scalar validation has one implementation.
include!("entry_adapter/input_value.rs");

impl InputValue for crate::vector::Vec<u32> {
    fn validate(input: &mut &[u8]) -> bool {
        if txplane_abi::suite::stable_v1::entry_abi::VectorU32View::parse(input).is_err() {
            return false;
        }
        *input = &[];
        true
    }
    fn decode(input: &mut &[u8]) -> Option<Self> {
        let view = txplane_abi::suite::stable_v1::entry_abi::VectorU32View::parse(input).ok()?;
        // parse checks both the full payload and the element budget before collect allocates.
        let values = view.iter().collect();
        *input = &[];
        Some(values)
    }
}

impl InputValue for crate::string::String {
    fn validate(input: &mut &[u8]) -> bool {
        if txplane_abi::suite::stable_v1::entry_abi::parse_string_value(input).is_err() {
            return false;
        }
        *input = &[];
        true
    }
    fn decode(input: &mut &[u8]) -> Option<Self> {
        let value = txplane_abi::suite::stable_v1::entry_abi::parse_string_value(input).ok()?;
        let value = crate::string::utf8(value.as_bytes().to_vec());
        *input = &[];
        Some(value)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum EntryError {
    Envelope,
    Module,
    Function,
}

/// Validate the root selector against the entry already selected by the Kernel.
/// Nested calls are identified by CallEnvelopeV1.caller_contract_handle, never
/// by guessing whether arbitrary argument bytes look like a root selector.
pub fn arguments<'a>(packet: &'a [u8], module: &[u8], function: &[u8]) -> &'a [u8] {
    match checked_arguments(packet, module, function) {
        Ok(arguments) => arguments,
        Err(_) => crate::call::panic(0xF00B, b"entry selector mismatch"),
    }
}

/// Fixed-byte entries receive canonical value bytes for both root and child
/// calls. The chain has already resolved and removed the root selector for
/// this declared ABI; only the trusted four-byte CallEnvelope remains.
/// Generated adapters select this decoder from their fixed-byte signature,
/// never by inspecting or guessing the payload's contents.
pub fn projected_arguments(packet: &[u8]) -> &[u8] {
    checked_projected_arguments(packet)
        .unwrap_or_else(|_| crate::call::panic(0xF00B, b"invalid projected entry envelope"))
}

/// A declared ordinary Bytes value uses the canonical eight-byte descriptor;
/// legacy raw `bytes` entry adapters remain a separate explicit declaration.
// Match governance's native-glue facade: this is codec code, not a legacy
// Host/pool syscall API. Keep the collector's native-glue module boundary.
use syscalls as native_impl;
pub use native_impl::native_bounded_bytes_arguments as bounded_bytes_arguments;
pub(crate) use native_impl::native_return_bounded_bytes;

// Like governance's wire helpers, shared ABI parsing belongs to the
// collector's existing native-glue boundary. The public facade remains in the
// 0x1 runtime; txplane_abi is a statically linked codec, not a ledger module.
mod syscalls {
    pub fn native_bounded_bytes_arguments(value: &[u8], maximum: u32) -> &[u8] {
        txplane_abi::suite::stable_v1::entry_abi::decode_bounded_bytes(value, maximum)
            .unwrap_or_else(|| crate::call::panic(0xF001, b"noncanonical bounded byte argument"))
    }

    pub fn native_return_bounded_bytes(value: &[u8], maximum: u32) -> ! {
        let size = value
            .len()
            .checked_add(8)
            .filter(|size| {
                *size <= txplane_abi::suite::stable_v1::resource_budget::RETURN_BYTES as usize
            })
            .unwrap_or_else(|| {
                crate::call::panic(0xF001, b"bounded byte return exceeds value budget")
            });
        let mut encoded = alloc::vec![0; size];
        txplane_abi::suite::stable_v1::entry_abi::encode_bounded_bytes(
            value,
            maximum,
            &mut encoded,
        )
        .unwrap_or_else(|| crate::call::panic(0xF001, b"invalid bounded byte return"));
        crate::call::return_value(&encoded)
    }
}

fn checked_projected_arguments(packet: &[u8]) -> Result<&[u8], EntryError> {
    packet.get(4..).ok_or(EntryError::Envelope)
}

fn checked_arguments<'a>(
    packet: &'a [u8],
    module: &[u8],
    function: &[u8],
) -> Result<&'a [u8], EntryError> {
    let header = packet.get(..4).ok_or(EntryError::Envelope)?;
    let caller = u32::from_le_bytes(header.try_into().map_err(|_| EntryError::Envelope)?);
    let payload = &packet[4..];
    if caller != u32::MAX {
        return Ok(payload);
    }
    let module_end = payload
        .iter()
        .position(|&b| b == 0)
        .ok_or(EntryError::Module)?;
    if &payload[..module_end] != module {
        return Err(EntryError::Module);
    }
    let tail = &payload[module_end + 1..];
    let function_end = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or(EntryError::Function)?;
    if &tail[..function_end] != function {
        return Err(EntryError::Function);
    }
    Ok(&tail[function_end + 1..])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generated_struct_codec_checks_dynamic_bounds_before_writing() {
        use crate::string::String;
        #[crate::entry_value(id = 1, version = 1)]
        struct Order {
            id: u32,
            name: String,
        }
        #[crate::entry_value(id = 2, version = 1)]
        struct Batch {
            base: u32,
            values: crate::vector::Vec<u32>,
        }
        let order = Order {
            id: 7,
            name: crate::string::utf8("中🙂".as_bytes().to_vec()),
        };
        let bytes = crate::codec::to_bytes(&order);
        assert_eq!(&bytes[..5], &[7, 0, 0, 0, 7]);
        let decoded: Order = crate::codec::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.name.as_bytes(), order.name.as_bytes());
        let over = Order {
            id: 7,
            name: crate::string::utf8(alloc::vec![b'a'; 4097]),
        };
        let mut output = alloc::vec![42];
        assert!(crate::codec::encode_into(&over, &mut output).is_err());
        assert_eq!(output, [42]);
        let over = Batch {
            base: 7,
            values: alloc::vec![0; 1025],
        };
        assert!(crate::codec::encode_into(&over, &mut output).is_err());
        assert_eq!(output, [42]);
        assert!(crate::codec::from_bytes::<Order>(&[7, 0, 0, 0, 1, 255]).is_err());
    }
    #[test]
    fn vector_inputs_validate_before_allocating_and_preserve_scalar_prefix() {
        let mut input = &[7, 0, 0, 0, 2, 1, 0, 0, 0, 9, 0, 0, 0][..];
        assert_eq!(u32::decode(&mut input), Some(7));
        assert_eq!(
            crate::vector::Vec::<u32>::decode(&mut input),
            Some(alloc::vec![1, 9])
        );
        assert!(input.is_empty());
        for mut input in [&[128, 0][..], &[129, 8], &[1, 0], &[0, 0]] {
            assert!(crate::vector::Vec::<u32>::decode(&mut input).is_none());
        }
    }

    #[test]
    fn generated_value_adapters_consume_projected_root_and_nested_packets() {
        for caller in [0u32, 7, u32::MAX] {
            let mut packet = caller.to_le_bytes().to_vec();
            packet.extend_from_slice(&[7, 0, 0, 0, 1, 42, 0, 0, 0]);
            let packet = packet.as_slice();
            assert_eq!(crate::txplane_domain_entry!(@arguments (u32, Vec<u32>), packet, b"root", b"run"), &packet[4..]);
            assert_eq!(crate::txplane_domain_entry!(@arguments (Order), packet, b"root", b"run"), &packet[4..]);
            assert_eq!(crate::txplane_domain_entry!(@arguments (String), packet, b"root", b"run"), &packet[4..]);
        }
    }

    #[test]
    fn bounded_value_envelopes_keep_body_bounds_separate_from_total_bytes() {
        use txplane_abi::suite::stable_v1::entry_abi::{
            decode_bounded_bytes, encode_bounded_bytes,
        };
        for length in [0, 1, 257, 16376] {
            let body = alloc::vec![0x5a; length];
            let mut value = alloc::vec![0; length + 8];
            assert_eq!(
                encode_bounded_bytes(&body, 16384, &mut value),
                Some(length + 8)
            );
            for caller in [u32::MAX, 0, 7] {
                let mut packet = caller.to_le_bytes().to_vec();
                packet.extend_from_slice(&value);
                let values = checked_projected_arguments(&packet).unwrap();
                assert_eq!(bounded_bytes_arguments(values, 16384), body.as_slice());
                let packet = packet.as_slice();
                assert_eq!(
                    crate::txplane_domain_entry!(@arguments { with: decode, parameters: (u32, bounded_bytes!(16384)) }, packet, b"probe", b"run"),
                    values
                );
                assert_eq!(
                    crate::txplane_domain_entry!(@arguments { with: decode, parameters: (bounded_bytes!(16384)), }, packet, b"probe", b"run"),
                    values
                );
            }
            let mut bad = value.clone();
            bad[0] = 0;
            assert!(decode_bounded_bytes(&bad, 16384).is_none());
        }
        assert!(
            encode_bounded_bytes(&alloc::vec![0; 16377], 16384, &mut alloc::vec![0; 16385])
                .is_none()
        );
    }

    #[test]
    fn nested_object_input_scopes_restore_the_outer_packet() {
        fn packet(id: u32) -> alloc::vec::Vec<u8> {
            let mut bytes =
                ObjectValueSlotV1::view(id, id, 0xf8000000, 16, crate::call::GRANT_READ)
                    .to_le_bytes()
                    .to_vec();
            bytes.extend_from_slice(&id.to_le_bytes());
            bytes
        }
        fn inner(value: u32) -> u32 {
            assert_eq!(object_input(0).grant_id(), value);
            value
        }
        fn outer(value: u32) -> u32 {
            assert_eq!(object_input(0).grant_id(), value);
            // Synthetic packet is never dereferenced as mapped object memory.
            assert_eq!(unsafe { with_object_inputs_u32(&packet(2), inner) }, 2);
            assert_eq!(object_input(0).grant_id(), value);
            value
        }
        assert_eq!(unsafe { with_object_inputs_u32(&packet(1), outer) }, 1);
        assert!(unsafe { &*OBJECT_INPUTS }.is_empty());
    }
    #[test]
    fn object_inputs_reject_missing_truncated_invalid_and_over_capacity_views() {
        assert!(decode_object_inputs(&[]).is_none());
        assert!(decode_object_inputs(&[0; 4]).is_none());
        assert!(decode_object_inputs(&[0; 28]).is_none());
        let view = ObjectValueSlotV1::view(1, 2, 0xf8000000, 16, crate::call::GRANT_READ);
        let mut bytes = alloc::vec::Vec::new();
        for _ in 0..txplane_abi::suite::stable_v1::entry_abi::ENTRY_ABI_MAX_OBJECTS_PER_DIRECTION {
            bytes.extend_from_slice(&view.to_le_bytes());
        }
        bytes.extend_from_slice(&77u32.to_le_bytes());
        assert_eq!(decode_object_inputs(&bytes).unwrap().1, 77);
        assert!(decode_object_inputs(&bytes[..bytes.len() - 1]).is_none());
        bytes.splice(0..0, view.to_le_bytes());
        assert!(decode_object_inputs(&bytes).is_none());
    }
    #[test]
    fn root_and_nested_do_not_guess_each_others_protocol() {
        assert_eq!(
            checked_arguments(b"\xff\xff\xff\xffprobe\0run\0abcd", b"probe", b"run"),
            Ok(&b"abcd"[..])
        );
        assert_eq!(
            checked_arguments(b"\x00\x00\x00\x00probe\0run\0abcd", b"probe", b"run"),
            Ok(&b"probe\0run\0abcd"[..])
        );
    }
    #[test]
    fn malformed_or_wrong_root_has_no_fallback() {
        assert_eq!(
            checked_arguments(b"\xff\xff", b"probe", b"run"),
            Err(EntryError::Envelope)
        );
        for bytes in [
            &b"\xff\xff\xff\xffabcd"[..],
            &b"\xff\xff\xff\xffother\0run\0"[..],
        ] {
            assert_eq!(
                checked_arguments(bytes, b"probe", b"run"),
                Err(EntryError::Module)
            );
        }
        assert_eq!(
            checked_arguments(b"\xff\xff\xff\xffprobe\0other\0", b"probe", b"run"),
            Err(EntryError::Function)
        );
    }

    #[test]
    fn fixed_value_envelopes_preserve_all_bytes_without_selector_guessing() {
        for caller in [u32::MAX, 0, 7] {
            for length in [256, 16384] {
                let mut packet = caller.to_le_bytes().to_vec();
                let mut value = alloc::vec![0x5a; length];
                value[..10].copy_from_slice(b"probe\0run\0");
                packet.extend_from_slice(&value);
                assert_eq!(checked_projected_arguments(&packet), Ok(value.as_slice()));
                // Only the declaration selects this decoder. Legacy roots
                // continue to reject a mismatched selector without fallback.
                if caller == u32::MAX {
                    assert_eq!(
                        checked_arguments(&packet, b"other", b"run"),
                        Err(EntryError::Module)
                    );
                }
            }
        }
        for length in 0..4 {
            assert_eq!(
                checked_projected_arguments(&[0; 4][..length]),
                Err(EntryError::Envelope)
            );
        }
    }
}
