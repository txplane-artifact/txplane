//! Parameterized ordinary values in the counted Entry ABI.
//!
//! Type words retain their low 16-bit kind; the high 16 bits hold a declared
//! byte bound, never a runtime offset. Runtime spans are two full u32 words.
//! Dynamic bodies form one consecutive tail after the statically located head.
use super::*;

pub const ABI_TY_FIXED_BYTES: u32 = 5;
pub const ABI_TY_BYTES: u32 = 6;
const VALUE_RULE_PADDING: u32 = 7;
pub const DYNAMIC_BYTES_HEADER_LEN: u32 = 8;
pub const VALUE_PLAN_EXTENSION_TAG: u32 = u32::from_le_bytes(*b"EVP1");
pub const VALUE_PLAN_EXTENSION_HEADER_BYTES: usize = 12;
pub const VALUE_RULE_BYTES: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValueLayoutRule {
    pub offset: u32,
    /// A parameterized Bytes type, or a bounded zero-padding rule.
    pub type_word: u32,
}

pub const fn type_kind(word: u32) -> u32 {
    word & 0xffff
}
pub const fn type_parameter(word: u32) -> u32 {
    word >> 16
}
pub const fn fixed_bytes_type(length: u32) -> Option<u32> {
    if length == 0 || length > MAX_CALL_DATA_BYTES {
        None
    } else {
        Some((length << 16) | ABI_TY_FIXED_BYTES)
    }
}
pub const fn bounded_bytes_type(maximum: u32) -> Option<u32> {
    if maximum > MAX_CALL_DATA_BYTES {
        None
    } else {
        Some((maximum << 16) | ABI_TY_BYTES)
    }
}
pub const fn is_parameterized_type(word: u32) -> bool {
    matches!(type_kind(word), ABI_TY_FIXED_BYTES | ABI_TY_BYTES)
}
pub(super) fn align_value(value: u32) -> Option<u32> {
    value.checked_add(3).map(|n| n & !3)
}
pub(super) fn padding_rule(offset: u32, length: u32) -> ValueLayoutRule {
    ValueLayoutRule {
        offset,
        type_word: (length << 16) | VALUE_RULE_PADDING,
    }
}

/// Strict metadata spelling: a decimal declaration, with no sign or alias.
pub(super) fn declared_byte_type(name: &str) -> Option<u32> {
    let (kind, digits) = name.split_once(':')?;
    if digits.is_empty()
        || !digits.bytes().all(|c| c.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return None;
    }
    let n = digits.parse::<u32>().ok()?;
    match kind {
        "fixed_bytes" => fixed_bytes_type(n),
        "bytes" => bounded_bytes_type(n),
        _ => None,
    }
}

/// Validate only the admitted plan's actual dynamic/padding rules. Object
/// identity is deliberately outside this codec and remains a Grant decision.
pub fn validate_value_layout(
    plan: &impl EntryPlanAccess,
    direction: u32,
    bytes: &[u8],
) -> Result<(), EntryAbiError> {
    validate_value_layout_with_read(plan, direction, bytes.len() as u32, |offset| {
        bytes.get(offset as usize).copied()
    })
}

/// Validate descriptor/padding bytes through a bounded reader. Kernel callers
/// can inspect their frozen image without making a second full-value copy.
pub fn validate_value_layout_with_read(
    plan: &impl EntryPlanAccess,
    direction: u32,
    length: u32,
    mut read: impl FnMut(u32) -> Option<u8>,
) -> Result<(), EntryAbiError> {
    let fields = plan.lengths();
    let error = if direction == OBJECT_DIR_INPUT {
        EntryAbiError::ParamLayout
    } else if direction == OBJECT_DIR_RETURN {
        EntryAbiError::ReturnLayout
    } else {
        return Err(EntryAbiError::ObjectBinding);
    };
    let count = plan.value_rule_count(direction);
    if count == 0 {
        return Ok(());
    }
    let head = if direction == OBJECT_DIR_INPUT {
        fields.param_exact_len
    } else {
        fields.return_min_len
    };
    if head > length {
        return Err(error);
    }
    let mut tail = head;
    for index in 0..count {
        let rule = plan.value_rule(direction, index).ok_or(error)?;
        let parameter = type_parameter(rule.type_word);
        match type_kind(rule.type_word) {
            VALUE_RULE_PADDING => {
                if parameter == 0 || parameter > 3 {
                    return Err(error);
                }
                let end = rule
                    .offset
                    .checked_add(parameter)
                    .filter(|n| *n <= head)
                    .ok_or(error)?;
                for at in rule.offset..end {
                    if read(at).ok_or(error)? != 0 {
                        return Err(error);
                    }
                }
            }
            ABI_TY_BYTES => {
                if parameter > MAX_CALL_DATA_BYTES {
                    return Err(error);
                }
                let end = rule
                    .offset
                    .checked_add(DYNAMIC_BYTES_HEADER_LEN)
                    .filter(|n| *n <= head)
                    .ok_or(error)?;
                let mut descriptor = [0u8; 8];
                for at in rule.offset..end {
                    descriptor[(at - rule.offset) as usize] = read(at).ok_or(error)?;
                }
                let offset = u32::from_le_bytes(descriptor[..4].try_into().map_err(|_| error)?);
                let body_length =
                    u32::from_le_bytes(descriptor[4..].try_into().map_err(|_| error)?);
                if offset != tail || body_length > parameter {
                    return Err(error);
                }
                tail = offset
                    .checked_add(body_length)
                    .filter(|n| *n <= length)
                    .ok_or(error)?;
            }
            _ => return Err(error),
        }
    }
    if tail != length && !(direction == OBJECT_DIR_INPUT && plan.dynamic_kind() != 0) {
        return Err(error);
    }
    Ok(())
}

/// Encode/decode a single bounded Bytes value; the eight-byte descriptor is
/// inside the directional value budget, and empty has the unique offset 8.
pub fn encode_bounded_bytes(payload: &[u8], maximum: u32, destination: &mut [u8]) -> Option<usize> {
    bounded_bytes_type(maximum)?;
    let total = payload
        .len()
        .checked_add(DYNAMIC_BYTES_HEADER_LEN as usize)?;
    if payload.len() > maximum as usize
        || total > MAX_CALL_DATA_BYTES as usize
        || destination.len() < total
    {
        return None;
    }
    destination[..4].copy_from_slice(&DYNAMIC_BYTES_HEADER_LEN.to_le_bytes());
    destination[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    destination[8..total].copy_from_slice(payload);
    Some(total)
}
pub fn decode_bounded_bytes(value: &[u8], maximum: u32) -> Option<&[u8]> {
    bounded_bytes_type(maximum)?;
    if value.len() > MAX_CALL_DATA_BYTES as usize {
        return None;
    }
    let descriptor = value.get(..8)?;
    let offset = u32::from_le_bytes(descriptor[..4].try_into().ok()?);
    let length = u32::from_le_bytes(descriptor[4..].try_into().ok()?);
    if offset != DYNAMIC_BYTES_HEADER_LEN
        || length > maximum
        || value.len() != 8usize.checked_add(length as usize)?
    {
        return None;
    }
    Some(&value[8..])
}
