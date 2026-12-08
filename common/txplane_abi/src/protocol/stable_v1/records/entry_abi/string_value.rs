//! Canonical BCS strings, bounded by UTF-8 byte length before allocation.
pub const STRING_MAX_BYTES: usize = 4096;
pub const STRING_MAX_ENCODED_BYTES: u32 = 4098;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StringValueError {
    Length,
    Limit,
    NonCanonical,
    Utf8,
}

pub fn parse_string_value(bytes: &[u8]) -> Result<&str, StringValueError> {
    let first = *bytes.first().ok_or(StringValueError::Length)?;
    let (length, prefix) = if first < 128 {
        (usize::from(first), 1)
    } else {
        let second = *bytes.get(1).ok_or(StringValueError::Length)?;
        if second == 0 || second >= 128 {
            return Err(StringValueError::NonCanonical);
        }
        (usize::from(first & 127) | usize::from(second) << 7, 2)
    };
    if length > STRING_MAX_BYTES {
        return Err(StringValueError::Limit);
    }
    if bytes.len() != prefix + length {
        return Err(StringValueError::Length);
    }
    core::str::from_utf8(&bytes[prefix..]).map_err(|_| StringValueError::Utf8)
}

pub fn string_encoded_len(value: &str) -> Result<usize, StringValueError> {
    if value.len() > STRING_MAX_BYTES {
        return Err(StringValueError::Limit);
    }
    Ok(value.len() + if value.len() < 128 { 1 } else { 2 })
}

pub fn encode_string_value(value: &str, output: &mut [u8]) -> Result<(), StringValueError> {
    if output.len() != string_encoded_len(value)? {
        return Err(StringValueError::Length);
    }
    let prefix = if value.len() < 128 {
        output[0] = value.len() as u8;
        1
    } else {
        output[0] = (value.len() as u8 & 127) | 128;
        output[1] = (value.len() >> 7) as u8;
        2
    };
    output[prefix..].copy_from_slice(value.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::*;
    #[test]
    fn eap3_is_explicit_and_keeps_vector_validation_separate() {
        for tag in [
            ABI_TY_STRING,
            StructValueSchema::parse("struct_u32_string<2,1;id,name>")
                .unwrap()
                .shape
                .tag()
                .unwrap(),
        ] {
            let mut record = EntryAbiRecordV1::default();
            record.param_type_count = 1;
            record.param_types[0] = tag;
            let plan = EntryAbiAccessPlanV1::derive(&record).unwrap();
            assert_eq!(plan.dynamic_kind, 2);
            assert_eq!(
                EntryAbiAccessPlanV1::from_le_bytes(&plan.to_le_bytes()),
                Some(plan)
            );
            let bytes = record.to_le_bytes();
            let wire = EntryAbiWireView::parse(&bytes).unwrap();
            let mut compact = [0; 28];
            wire.write_compact_abi(|offset, value| {
                compact[offset..offset + value.len()].copy_from_slice(value)
            });
            let wire = EntryAbiWireView::parse(&compact).unwrap();
            let mut cache = [0; 36];
            wire.write_compact_plan(|offset, value| {
                cache[offset..offset + value.len()].copy_from_slice(value)
            });
            assert_eq!(&cache[8..12], b"EAP3");
            assert!(wire.plan_matches(&cache));
            let parsed = EntryAbiPlanWireView::from_validated(&cache).unwrap();
            assert_eq!(parsed.to_record(), plan);
            let mut payload = [0; 12];
            let start = plan.param_exact_len as usize - 1;
            payload[start..start + 2].copy_from_slice(&[1, b'a']);
            assert!(
                validate_call(&parsed, start as u32 + 2, 0, Some(&payload[..start + 2])).is_ok()
            );
            payload[start + 1] = 255;
            assert!(
                validate_call(&parsed, start as u32 + 2, 0, Some(&payload[..start + 2])).is_err()
            );
            cache[32] = 1;
            assert!(!wire.plan_matches(&cache));
        }
    }
    #[test]
    fn utf8_byte_length_and_malformed_inputs() {
        let mut bytes = [0; 8];
        encode_string_value("中🙂", &mut bytes).unwrap();
        assert_eq!(bytes[0], 7);
        assert_eq!(parse_string_value(&bytes), Ok("中🙂"));
        assert_eq!(parse_string_value(&[0]), Ok(""));
        for bytes in [
            &[][..],
            &[128, 0],
            &[1],
            &[0, 0],
            &[1, 255],
            &[2, 0xc0, 0x80],
            &[3, 0xed, 0xa0, 0x80],
            &[129, 32],
        ] {
            assert!(parse_string_value(bytes).is_err(), "{bytes:?}");
        }
        let mut maximum = [b'a'; STRING_MAX_ENCODED_BYTES as usize];
        maximum[0] = 128;
        maximum[1] = 32;
        assert_eq!(
            parse_string_value(&maximum).unwrap().len(),
            STRING_MAX_BYTES
        );
    }
}
