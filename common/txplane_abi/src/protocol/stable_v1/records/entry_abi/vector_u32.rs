//! Bounded canonical BCS `vector<u32>`. Validation never allocates.

/// First implementation's shared element budget (4096 decoded bytes).
pub const VECTOR_U32_MAX_ELEMENTS: usize = 1024;
pub const VECTOR_U32_MAX_BYTES: u32 = 4098;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorU32Error {
    Length,
    Limit,
    NonCanonical,
}

#[derive(Clone, Copy, Debug)]
pub struct VectorU32View<'a> {
    elements: &'a [u8],
}

impl<'a> VectorU32View<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, VectorU32Error> {
        // With at most 1024 elements a canonical ULEB128 count uses 1 or 2 bytes.
        let first = *bytes.first().ok_or(VectorU32Error::Length)?;
        let (count, prefix) = if first < 128 {
            (usize::from(first), 1)
        } else {
            let second = *bytes.get(1).ok_or(VectorU32Error::Length)?;
            if second == 0 || second >= 128 {
                return Err(VectorU32Error::NonCanonical);
            }
            (usize::from(first & 127) | (usize::from(second) << 7), 2)
        };
        if count > VECTOR_U32_MAX_ELEMENTS {
            return Err(VectorU32Error::Limit);
        }
        if bytes.len() != prefix + count * 4 {
            return Err(VectorU32Error::Length);
        }
        Ok(Self {
            elements: &bytes[prefix..],
        })
    }

    pub fn len(self) -> usize {
        self.elements.len() / 4
    }
    pub fn is_empty(self) -> bool {
        self.elements.is_empty()
    }
    pub fn iter(self) -> impl Iterator<Item = u32> + 'a {
        self.elements
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
    }
}

pub fn vector_u32_encoded_len(count: usize) -> Result<usize, VectorU32Error> {
    if count > VECTOR_U32_MAX_ELEMENTS {
        return Err(VectorU32Error::Limit);
    }
    Ok(if count < 128 { 1 } else { 2 } + count * 4)
}

pub fn encode_vector_u32(values: &[u32], output: &mut [u8]) -> Result<(), VectorU32Error> {
    let len = vector_u32_encoded_len(values.len())?;
    if output.len() != len {
        return Err(VectorU32Error::Length);
    }
    let prefix = if values.len() < 128 {
        output[0] = values.len() as u8;
        1
    } else {
        output[0] = (values.len() as u8 & 127) | 128;
        output[1] = (values.len() >> 7) as u8;
        2
    };
    for (word, value) in output[prefix..].chunks_exact_mut(4).zip(values) {
        word.copy_from_slice(&value.to_le_bytes());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::*;

    #[test]
    fn native_and_wire_plans_agree_and_validate_dynamic_payloads() {
        let mut record = EntryAbiRecordV1::default();
        record.param_type_count = 2;
        record.param_types[..2].copy_from_slice(&[ABI_TY_U32, ABI_TY_VECTOR_U32]);
        let plan = EntryAbiAccessPlanV1::derive(&record).unwrap();
        assert_eq!(plan.param_exact_len, 5);
        assert_eq!(plan.param_max_len, 4 + VECTOR_U32_MAX_BYTES);
        let bytes = record.to_le_bytes();
        let wire = EntryAbiWireView::parse(&bytes).unwrap();
        let mut compact = [0; 32];
        wire.write_compact_abi(|offset, bytes| {
            compact[offset..offset + bytes.len()].copy_from_slice(bytes)
        });
        let compact_wire = EntryAbiWireView::parse(&compact).unwrap();
        assert_eq!(compact_wire.param_exact_len, plan.param_exact_len);
        assert_eq!(compact_wire.param_max_len, plan.param_max_len);
        let mut plan_bytes = [0; 32];
        compact_wire.write_compact_plan(|offset, bytes| {
            plan_bytes[offset..offset + bytes.len()].copy_from_slice(bytes)
        });
        let decoded = EntryAbiAccessPlanV1::from_le_bytes(&plan_bytes).unwrap();
        assert_eq!(decoded, plan);
        assert!(compact_wire.plan_matches(&plan_bytes));
        for payload in [&[7, 0, 0, 0, 0][..], &[7, 0, 0, 0, 1, 42, 0, 0, 0]] {
            assert_eq!(
                validate_call(&plan, payload.len() as u32, 0, Some(payload)),
                Ok(())
            );
            assert!(validate_call(&plan, payload.len() as u32, 0, None).is_err());
        }
        for payload in [
            &[7, 0, 0, 0][..],
            &[7, 0, 0, 0, 0, 0],
            &[7, 0, 0, 0, 128, 0],
        ] {
            assert!(validate_call(&plan, payload.len() as u32, 0, Some(payload)).is_err());
        }
        record.param_types.swap(0, 1);
        assert!(EntryAbiAccessPlanV1::derive(&record).is_none());
        assert!(EntryAbiWireView::parse(&record.to_le_bytes()).is_none());
        record.param_type_count = 0;
        record.param_types.fill(0);
        record.return_type_count = 1;
        record.return_types[0] = ABI_TY_VECTOR_U32;
        assert!(EntryAbiAccessPlanV1::derive(&record).is_none());
    }

    #[test]
    fn bcs_tails_and_master_bytes_types_keep_distinct_tags_and_padding_checks() {
        assert_eq!(ABI_TY_FIXED_BYTES, 5);
        assert_eq!(ABI_TY_BYTES, 6);
        assert_eq!(ABI_TY_VECTOR_U32, 7);
        assert_eq!(ABI_TY_STRING, 8);
        for tag in [ABI_TY_VECTOR_U32, ABI_TY_STRING] {
            let mut record = EntryAbiRecordV1::default();
            record.param_type_count = 3;
            record.param_types[..3].copy_from_slice(&[
                fixed_bytes_type(3).unwrap(),
                ABI_TY_U32,
                tag,
            ]);
            let bytes = record.to_le_bytes();
            let view = EntryAbiWireView::parse(&bytes).unwrap();
            let mut encoded = alloc::vec![0;view.compact_plan_len()];
            view.write_compact_plan(|at, data| encoded[at..at + data.len()].copy_from_slice(data));
            let plan = EntryAbiPlanWireView::from_validated(&encoded).unwrap();
            let mut abi = alloc::vec![0; view.compact_abi_len()];
            view.write_compact_abi(|at, data| abi[at..at+data.len()].copy_from_slice(data));
            let admitted = EntryAbiWireView::parse(&abi).unwrap();
            assert!(admitted.plan_matches(&encoded));
            let mut payload = alloc::vec![1, 2, 3, 0, 7, 0, 0, 0, 0];
            assert_eq!(
                validate_call(&plan, payload.len() as u32, 0, Some(&payload)),
                Ok(())
            );
            payload[3] = 1;
            assert!(validate_call(&plan, payload.len() as u32, 0, Some(&payload)).is_err());
            payload[3] = 0;
            payload[8] = 1;
            assert!(validate_call(&plan, payload.len() as u32, 0, Some(&payload)).is_err());
        }
    }

    #[test]
    fn golden_and_boundary_vectors() {
        let mut bytes = [0; 9];
        encode_vector_u32(&[1, 0x12345678], &mut bytes).unwrap();
        assert_eq!(bytes, [2, 1, 0, 0, 0, 0x78, 0x56, 0x34, 0x12]);
        assert!(VectorU32View::parse(&[0]).unwrap().is_empty());
        for count in [1, 127, 128, 1024] {
            let mut output = [0; VECTOR_U32_MAX_BYTES as usize];
            let values = [u32::MAX; VECTOR_U32_MAX_ELEMENTS];
            let len = vector_u32_encoded_len(count).unwrap();
            encode_vector_u32(&values[..count], &mut output[..len]).unwrap();
            let view = VectorU32View::parse(&output[..len]).unwrap();
            assert_eq!(view.len(), count);
            assert!(view.iter().all(|value| value == u32::MAX));
        }
    }

    #[test]
    fn rejects_malformed_and_excessive_lengths() {
        for bytes in [
            &[][..],
            &[1],
            &[0, 0],
            &[128],
            &[128, 0],
            &[129, 0],
            &[128, 128],
            &[129, 8],
        ] {
            assert!(VectorU32View::parse(bytes).is_err(), "{bytes:?}");
        }
        assert_eq!(vector_u32_encoded_len(1025), Err(VectorU32Error::Limit));
        assert!(encode_vector_u32(&[1], &mut [0; 4]).is_err());
    }
}
