use super::allocation::measure;
use crate::codec::{bcs, BcsDeserializable, BcsSerializable};
use crate::{abilities, option, vector};

#[test]
fn public_bool_wrapper_preserves_wire_and_scalar_allocation() {
    for (value, expected) in [(false, 0), (true, 1)] {
        let (bytes, counts) = measure(0, || crate::serialize_bool(value));
        assert_eq!(bytes, [expected]);
        assert_eq!(bytes, value.to_bcs_bytes());
        assert_eq!(counts.allocs, 1);
        assert_eq!(counts.reallocs, 0);
        assert_eq!(counts.bytes_requested, 1);
        assert_eq!(crate::deserialize_bool(&bytes).unwrap(), value);
    }
    assert!(matches!(crate::deserialize_bool(&[]), Err(bcs::BcsError::InsufficientBytes)));
    for invalid in [&[2][..], &[0xff][..], &[1, 0][..]] {
        assert!(matches!(crate::deserialize_bool(invalid), Err(bcs::BcsError::InvalidInput)));
    }
}

#[test]
fn fixed_byte_arrays_keep_prefix_free_wire_and_stream_without_allocations() {
    fn check<T: BcsSerializable + BcsDeserializable + core::fmt::Debug + PartialEq>(
        value: T,
        expected: &[u8],
    ) {
        assert_eq!(T::FIXED_SIZE, Some(expected.len()));
        let (bytes, counts) = measure(0, || bcs::to_bytes(&value));
        assert_eq!(bytes, expected);
        assert_eq!(counts.allocs, usize::from(!expected.is_empty()));
        assert_eq!(counts.reallocs, 0);
        assert_eq!(T::from_bcs_bytes(&bytes).unwrap(), value);
        let mut buffer = [0xa5; 512];
        let (_, counts) = measure(0, || {
            assert_eq!(bcs::encode_into_slice(&value, &mut buffer).unwrap(), expected);
        });
        assert_eq!(counts.allocs, 0);
        assert_eq!(counts.reallocs, 0);
        if !expected.is_empty() {
            assert!(T::from_bcs_bytes(&expected[..expected.len() - 1]).is_err());
            let mut short = [0xa5; 512];
            assert!(bcs::encode_into_slice(&value, &mut short[..expected.len() - 1]).is_err());
            assert_eq!(short, [0xa5; 512]);
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(T::from_bcs_bytes(&trailing).is_err());
        struct Reject;
        impl bcs::BcsWriter for Reject {
            fn write(&mut self, _: &[u8]) -> bcs::BcsResult<()> {
                Err(bcs::BcsError::Custom)
            }
        }
        assert!(matches!(bcs::encode_into(&value, &mut Reject), Err(bcs::BcsError::Custom)));
    }
    let block = core::array::from_fn::<_, 256, _>(|i| i as u8);
    check(block, &block);
    let blocks = [block, [0x5a; 256]];
    check(blocks, blocks.as_flattened());
    check([[0u8; 256]; 0], &[]);
}

#[test]
fn fixed_width_size_queries_do_not_encode_and_vec_encoding_visits_once() {
    struct Fixed(core::cell::Cell<usize>);
    impl BcsSerializable for Fixed {
        const FIXED_SIZE: core::option::Option<usize> = Some(4);
        fn write_bcs<W: bcs::BcsWriter + ?Sized>(&self, writer: &mut W) -> bcs::BcsResult<()> {
            self.0.set(self.0.get() + 1);
            writer.write(&[0x78, 0x56, 0x34, 0x12])
        }
    }
    let value = Fixed(core::cell::Cell::new(0));
    assert_eq!(bcs::encoded_len(&value).unwrap(), 4);
    assert_eq!(value.0.get(), 0);
    assert_eq!(value.to_bcs_bytes(), [0x78, 0x56, 0x34, 0x12]);
    assert_eq!(value.0.get(), 1);
}

#[test]
fn small_scalars_keep_wire_bytes_and_allocate_only_their_width() {
    fn check<T: BcsSerializable>(value: T, expected: &[u8]) {
        let (bytes, counts) = measure(0, || bcs::to_bytes(&value));
        assert_eq!(bytes, expected);
        assert_eq!(counts.allocs, 1);
        assert_eq!(counts.reallocs, 0);
        assert_eq!(counts.bytes_requested, expected.len());
        assert_eq!(bcs::encoded_len(&value).unwrap(), expected.len());
        let mut buffer = [0xaa; 8];
        assert_eq!(
            bcs::encode_into_slice(&value, &mut buffer).unwrap(),
            expected
        );
        let mut short = [0xaa; 8];
        assert!(bcs::encode_into_slice(&value, &mut short[..expected.len() - 1]).is_err());
        assert_eq!(short, [0xaa; 8]);
    }
    check(false, &[0]);
    check(true, &[1]);
    check(0x7fu8, &[0x7f]);
    check(0x1234u16, &[0x34, 0x12]);
    check(0x12345678u32, &[0x78, 0x56, 0x34, 0x12]);
    check(0x0102030405060708u64, &[8, 7, 6, 5, 4, 3, 2, 1]);
}

#[abilities(copy, drop)]
struct Record {
    number: u32,
    enabled: bool,
}

#[abilities(copy, drop)]
struct CursorNames {
    reader: u8,
    __txplane_bcs_field_0: u32,
}

#[abilities(copy, drop)]
enum CursorChoice {
    Named { reader: u8, tail: u32 },
}

struct MacroRecord {
    reader: vector::Vec<u8>,
    enabled: bool,
}
use crate::bcs::BcsResult;
crate::bcs_struct!(MacroRecord { reader: vector::Vec<u8>, enabled: bool });

#[test]
fn generated_decoders_do_not_shadow_the_cursor_with_field_names() {
    let bytes = [7, 9, 0, 0, 0];
    let record = CursorNames::from_bcs_bytes(&bytes).unwrap();
    assert_eq!((record.reader, record.__txplane_bcs_field_0), (7, 9));
    let bytes = [&[0, 0, 0, 0][..], &bytes].concat();
    assert_eq!(
        CursorChoice::from_bcs_bytes(&bytes).unwrap().to_bcs_bytes(),
        bytes
    );
    let bytes = [2, 7, 8, 1];
    assert_eq!(
        MacroRecord::from_bcs_bytes(&bytes).unwrap().to_bcs_bytes(),
        bytes
    );
}

#[abilities(copy, drop)]
enum Choice {
    Empty,
    Named { number: u32, enabled: bool },
    Pair(u8, u64),
}

#[abilities(drop)]
struct OwnedRecord {
    data: vector::Vec<u8>,
    enabled: bool,
}

#[abilities(drop)]
enum OwnedChoice {
    Named {
        data: vector::Vec<u8>,
        enabled: bool,
    },
    Pair(vector::Vec<u8>, bool),
}

#[test]
fn rejected_owned_values_release_decoded_storage() {
    // Failure in a later field, and failure after a complete value (trailing byte).
    for bytes in [&[2, 7, 8, 3][..], &[2, 7, 8, 1, 0]] {
        let (_, counts) = measure(0, || assert!(OwnedRecord::from_bcs_bytes(bytes).is_err()));
        assert!(counts.allocs > 0);
        assert_eq!(counts.allocs, counts.deallocs);
    }
    for variant in [0u32, 1] {
        let bytes = [variant.to_le_bytes().as_slice(), &[2, 7, 8, 3]].concat();
        let (_, counts) = measure(0, || assert!(OwnedChoice::from_bcs_bytes(&bytes).is_err()));
        assert!(counts.allocs > 0);
        assert_eq!(counts.allocs, counts.deallocs);
    }
}

#[test]
fn lengths_reject_nonminimal_and_overflow_encodings() {
    for bytes in [
        &[0x80, 0][..],
        &[0x81, 0],
        &[0xff, 0],
        &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 2],
    ] {
        assert!(
            bcs::deserialize_uleb128(bytes).is_err(),
            "accepted {bytes:?}"
        );
    }
    for value in [0, 1, 127, 128, u32::MAX as u64, u64::MAX] {
        let bytes = bcs::serialize_vec_length(value);
        assert_eq!(
            bcs::deserialize_uleb128(&bytes).unwrap(),
            (value, bytes.len())
        );
        for end in 0..bytes.len() {
            assert!(bcs::deserialize_uleb128(&bytes[..end]).is_err());
        }
    }
}

#[test]
fn whole_value_decoding_rejects_trailing_bytes() {
    assert!(u32::from_bcs_bytes(&[1, 0, 0, 0, 2]).is_err());
    assert!(bool::from_bcs_bytes(&[1, 0]).is_err());
    assert!(vector::Vec::<u8>::from_bcs_bytes(&[1, 42, 0]).is_err());
    assert!(option::Option::<u32>::from_bcs_bytes(&[0, 0]).is_err());
    assert!(Choice::from_bcs_bytes(&[0, 0, 0, 0, 1]).is_err());
}

#[test]
fn nested_values_consume_their_own_input_and_reject_truncation() {
    let expected = (
        alloc::vec![option::some(7u32), option::none()],
        (5u16, true),
    );
    let bytes = expected.to_bcs_bytes();
    type Nested = (vector::Vec<option::Option<u32>>, (u16, bool));
    let decoded = Nested::from_bcs_bytes(&bytes).unwrap();
    assert_eq!(decoded.to_bcs_bytes(), bytes);
    for end in 0..bytes.len() {
        assert!(Nested::from_bcs_bytes(&bytes[..end]).is_err());
    }
}

#[test]
fn fixed_fields_and_derived_enums_decode_without_allocations() {
    let (record, counts) = measure(0, || Record::from_bcs_bytes(&[7, 0, 0, 0, 1]).unwrap());
    assert_eq!((record.number, record.enabled), (7, true));
    assert_eq!((counts.allocs, counts.reallocs), (0, 0));
    // Preserve the existing four-byte enum tag and field wire layout.
    for bytes in [
        &[0, 0, 0, 0][..],
        &[1, 0, 0, 0, 7, 0, 0, 0, 1],
        &[2, 0, 0, 0, 3, 9, 0, 0, 0, 0, 0, 0, 0],
    ] {
        let (value, counts) = measure(0, || Choice::from_bcs_bytes(bytes).unwrap());
        assert_eq!(value.to_bcs_bytes(), bytes);
        assert_eq!((counts.allocs, counts.reallocs), (0, 0));
        for end in 0..bytes.len() {
            assert!(Choice::from_bcs_bytes(&bytes[..end]).is_err());
        }
    }
}

#[test]
fn decoder_only_elements_and_cursor_boundaries_need_no_serializer() {
    struct Byte(u8);
    impl BcsDeserializable for Byte {
        fn read_bcs(reader: &mut bcs::BcsReader<'_>) -> bcs::BcsResult<Self> {
            Ok(Self(reader.take(1)?[0]))
        }
    }
    let bytes = [2, 7, 8, 9, 0];
    let mut reader = bcs::BcsReader::new(&bytes);
    let values = vector::Vec::<Byte>::read_bcs(&mut reader).unwrap();
    assert_eq!((values[0].0, values[1].0, reader.position()), (7, 8, 3));
    assert_eq!(u16::read_bcs(&mut reader).unwrap(), 9);
    assert!(reader.finish().is_ok());
    let mut reader = bcs::BcsReader::new(&bytes);
    assert!(reader.take(usize::MAX).is_err());
    assert_eq!(reader.position(), 0);
}

#[test]
fn text_decoding_validates_content_and_consumption() {
    let wire = [2, 0xc3, 0xa9, 1, b'a', 42];
    type Text = (crate::string::String, crate::ascii::String, u8);
    let text = Text::from_bcs_bytes(&wire).unwrap();
    assert_eq!(text.to_bcs_bytes(), wire);
    assert!(crate::string::String::from_bcs_bytes(&[1, 0xff]).is_err());
    assert!(crate::ascii::String::from_bcs_bytes(&[1, 0x80]).is_err());
    assert!(crate::ascii::Char::from_bcs_bytes(&[0x80]).is_err());
    assert!(crate::string::String::from_bcs_bytes(&[1, b'a', 0]).is_err());
}

#[test]
fn byte_and_text_encoding_allocate_only_the_final_buffer() {
    let data = alloc::vec![b'x'; 1024];
    let text = crate::string::utf8(data.clone());
    let ascii = crate::ascii::string(data.clone());
    for value in [
        data.to_bcs_bytes(),
        text.to_bcs_bytes(),
        ascii.to_bcs_bytes(),
    ] {
        assert_eq!(&value[..2], &[0x80, 8]);
        assert_eq!(&value[2..], data.as_slice());
    }
    let (_, bytes) = measure(0, || data.to_bcs_bytes());
    let (_, utf8) = measure(0, || text.to_bcs_bytes());
    let (_, ascii) = measure(0, || ascii.to_bcs_bytes());
    for counts in [bytes, utf8, ascii] {
        assert_eq!((counts.allocs, counts.reallocs), (1, 0));
        assert_eq!(counts.bytes_requested, 1026);
    }
}

#[test]
fn nested_encoding_uses_one_allocation_and_preserves_enum_tags() {
    let value = (
        alloc::vec![
            Record {
                number: 7,
                enabled: true
            },
            Record {
                number: 9,
                enabled: false
            }
        ],
        Choice::Pair(3, 9),
        option::some(5u16),
    );
    let (wire, counts) = measure(0, || value.to_bcs_bytes());
    assert_eq!(
        wire,
        [2, 7, 0, 0, 0, 1, 9, 0, 0, 0, 0, 2, 0, 0, 0, 3, 9, 0, 0, 0, 0, 0, 0, 0, 1, 5, 0]
    );
    assert_eq!((counts.allocs, counts.reallocs), (1, 0));
}

#[test]
fn byte_decode_checks_range_before_allocating_and_copies_once() {
    let mut wire = alloc::vec![0x80, 8];
    wire.extend_from_slice(&[42; 1024]);
    let (decoded, counts) = measure(0, || vector::Vec::<u8>::from_bcs_bytes(&wire).unwrap());
    assert_eq!(decoded, [42; 1024]);
    assert_eq!((counts.allocs, counts.reallocs), (1, 0));
    for wire in [&[0xff, 0xff, 0xff, 0xff, 0x0f][..], &[4, 1, 2, 3]] {
        let (result, counts) = measure(0, || vector::Vec::<u8>::from_bcs_bytes(wire));
        assert!(result.is_err());
        assert_eq!((counts.allocs, counts.reallocs), (0, 0));
    }
}

#[test]
fn reusable_buffers_preserve_prefix_tail_and_reject_short_capacity() {
    let value = alloc::vec![1u32, 2, 3];
    let expected = [3, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0];
    let mut output = vector::Vec::with_capacity(100);
    output.push(99);
    let (_, counts) = measure(0, || bcs::encode_into(&value, &mut output).unwrap());
    assert_eq!(output[0], 99);
    assert_eq!(&output[1..], &expected);
    assert_eq!((counts.allocs, counts.reallocs), (0, 0));
    let mut scratch = [0xa5; 20];
    for length in 0..expected.len() {
        assert!(bcs::encode_into_slice(&value, &mut scratch[..length]).is_err());
        assert_eq!(scratch, [0xa5; 20]);
    }
    let (_, counts) = measure(0, || {
        assert_eq!(
            bcs::encode_into_slice(&value, &mut scratch).unwrap(),
            expected
        );
    });
    assert_eq!(&scratch[13..], &[0xa5; 7]);
    assert_eq!((counts.allocs, counts.reallocs), (0, 0));
}

#[test]
fn borrowed_decoding_points_into_input_and_rejects_invalid_text_without_allocation() {
    let wire = [2, 0xc3, 0xa9, 2, 7, 8];
    let mut reader = bcs::BcsReader::new(&wire);
    let ((text, bytes), counts) = measure(0, || {
        (reader.read_str().unwrap(), reader.read_bytes().unwrap())
    });
    assert_eq!(text, "é");
    assert_eq!(bytes, [7, 8]);
    assert_eq!(text.as_ptr(), wire[1..].as_ptr());
    assert_eq!(bytes.as_ptr(), wire[4..].as_ptr());
    assert!(reader.finish().is_ok());
    assert_eq!((counts.allocs, counts.reallocs), (0, 0));
    let (_, counts) = measure(0, || {
        assert!(crate::string::String::from_bcs_bytes(&[1, 0xff]).is_err());
        assert!(crate::ascii::String::from_bcs_bytes(&[1, 0x80]).is_err());
    });
    assert_eq!((counts.allocs, counts.reallocs), (0, 0));
}

#[test]
fn typed_event_payload_streams_into_one_final_request() {
    let value = (7u32, true);
    let (wire, counts) = measure(0, || {
        crate::call::encode_bcs_event(1, b"t", &value).unwrap()
    });
    assert_eq!(
        wire,
        [1, 0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0, b't', 7, 0, 0, 0, 1]
    );
    assert_eq!((counts.allocs, counts.reallocs), (1, 0));
    assert_eq!(
        crate::call::emit_bcs_event(1, b"t", &value),
        Err(crate::call::KcallError {
            status: crate::call::STATUS_UNKNOWN_KCALL
        })
    );
}

#[test]
fn event_rejects_inconsistent_custom_encoder_without_buffer_growth() {
    struct Changing(core::cell::Cell<bool>, bool);
    impl BcsSerializable for Changing {
        fn write_bcs<W: bcs::BcsWriter + ?Sized>(&self, writer: &mut W) -> bcs::BcsResult<()> {
            let second = self.0.replace(true);
            if second == self.1 {
                writer.write(&[9; 1024])
            } else {
                writer.write(&[9])
            }
        }
    }
    for grows in [true, false] {
        let value = Changing(core::cell::Cell::new(false), grows);
        let (result, counts) = measure(0, || crate::call::encode_bcs_event(1, b"t", &value));
        assert!(result.is_err());
        assert_eq!((counts.allocs, counts.reallocs), (1, 0));
    }
}

#[test]
fn byte_slices_reuse_capacity_and_nested_buffers_stay_independent() {
    let data = [42; 1024];
    let mut parent = vector::Vec::with_capacity(1026);
    let mut child = [0u8; 8];
    let (_, counts) = measure(0, || {
        for _ in 0..16 {
            parent.clear();
            bcs::encode_into(data.as_slice(), &mut parent).unwrap();
            assert_eq!(
                bcs::encode_into_slice("child", &mut child).unwrap(),
                b"\x05child"
            );
            assert_eq!(&parent[..2], &[0x80, 8]);
            assert_eq!(&parent[2..], &data);
        }
    });
    assert_eq!((counts.allocs, counts.reallocs), (0, 0));
}
