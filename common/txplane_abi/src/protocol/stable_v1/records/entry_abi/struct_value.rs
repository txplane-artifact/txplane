//! Explicit schema identity for bounded ordinary structs, without Rust layout.
use super::{
    ABI_TY_STRING, ABI_TY_U32, ABI_TY_VECTOR_U32, STRING_MAX_ENCODED_BYTES, VECTOR_U32_MAX_BYTES,
};

pub const STRUCT_VALUE_MAX_FIELDS: usize = 64;
const STRUCT: u32 = 0x8000_0000;
const VECTOR_TAIL: u32 = 0x4000_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StructValueShape {
    pub id: u32,
    pub version: u32,
    pub fields: usize,
    pub vector_tail: bool,
    pub string_tail: bool,
}

impl StructValueShape {
    pub const fn from_tag(tag: u32) -> Option<Self> {
        if tag & STRUCT == 0 {
            return None;
        }
        let shape = Self {
            id: (tag >> 15) & 0x7fff,
            version: (tag >> 7) & 255,
            fields: (tag & 63) as usize + 1,
            vector_tail: tag & VECTOR_TAIL != 0 && tag & 64 == 0,
            string_tail: tag & VECTOR_TAIL != 0 && tag & 64 != 0,
        };
        if tag & 64 != 0 && tag & VECTOR_TAIL == 0 {
            return None;
        }
        if shape.id == 0
            || shape.version == 0
            || shape.fields == 0
            || shape.fields > STRUCT_VALUE_MAX_FIELDS
        {
            return None;
        }
        Some(shape)
    }
    pub const fn tag(self) -> Option<u32> {
        if self.id == 0
            || self.id > 32767
            || self.version == 0
            || self.version > 255
            || self.fields == 0
            || self.fields > STRUCT_VALUE_MAX_FIELDS
        {
            return None;
        }
        if self.vector_tail && self.string_tail {
            return None;
        }
        Some(
            STRUCT
                | if self.vector_tail || self.string_tail {
                    VECTOR_TAIL
                } else {
                    0
                }
                | if self.string_tail { 64 } else { 0 }
                | self.id << 15
                | self.version << 7
                | (self.fields as u32 - 1),
        )
    }
    pub const fn fixed_fields(self) -> usize {
        self.fields - (self.vector_tail || self.string_tail) as usize
    }
    pub const fn fixed_bytes(self) -> u32 {
        self.fixed_fields() as u32 * 4
    }
}

#[derive(Clone, Copy, Debug)]
pub struct StructValueSchema<'a> {
    pub shape: StructValueShape,
    names: &'a str,
}

impl<'a> StructValueSchema<'a> {
    /// Canonical metadata spelling: struct_u32<id,version;field,...>.
    /// The struct_u32_vec family has a final vector<u32> field.
    pub fn parse(value: &'a str) -> Option<Self> {
        let (body, vector_tail, string_tail) = if let Some(body) = value.strip_prefix("struct_u32<")
        {
            (body, false, false)
        } else if let Some(body) = value.strip_prefix("struct_u32_vec<") {
            (body, true, false)
        } else {
            (value.strip_prefix("struct_u32_string<")?, false, true)
        };
        let body = body.strip_suffix('>')?;
        let (identity, names) = body.split_once(';')?;
        let (id, version) = identity.split_once(',')?;
        fn number(text: &str) -> Option<u32> {
            if text.is_empty() || text.starts_with('0') || !text.bytes().all(|c| c.is_ascii_digit())
            {
                return None;
            }
            text.parse().ok()
        }
        let mut fields = 0;
        for (index, name) in names.split(',').enumerate() {
            if name.is_empty()
                || name.len() > 63
                || !name.bytes().enumerate().all(|(i, c)| {
                    c == b'_' || c.is_ascii_alphabetic() || i > 0 && c.is_ascii_digit()
                })
                || names.split(',').take(index).any(|prior| prior == name)
            {
                return None;
            }
            fields += 1;
            if fields > STRUCT_VALUE_MAX_FIELDS {
                return None;
            }
        }
        let shape = StructValueShape {
            id: number(id)?,
            version: number(version)?,
            fields,
            vector_tail,
            string_tail,
        };
        shape.tag()?;
        Some(Self { shape, names })
    }
    pub fn fields(self) -> impl Iterator<Item = &'a str> {
        self.names.split(',')
    }
}

pub const fn fixed_ordinary_size(tag: u32) -> Option<u32> {
    if tag == ABI_TY_U32 {
        return Some(4);
    }
    match StructValueShape::from_tag(tag) {
        Some(shape) if !shape.vector_tail && !shape.string_tail => Some(shape.fixed_bytes()),
        _ => None,
    }
}

/// Minimum and maximum size for a final dynamic input position.
pub fn dynamic_ordinary_size(tag: u32) -> Option<(u32, u32)> {
    if tag == ABI_TY_VECTOR_U32 {
        return Some((1, VECTOR_U32_MAX_BYTES));
    }
    if tag == ABI_TY_STRING {
        return Some((1, STRING_MAX_ENCODED_BYTES));
    }
    let shape = StructValueShape::from_tag(tag)?;
    if !shape.vector_tail && !shape.string_tail {
        return None;
    }
    Some((
        shape.fixed_bytes() + 1,
        shape.fixed_bytes()
            + if shape.string_tail {
                STRING_MAX_ENCODED_BYTES
            } else {
                VECTOR_U32_MAX_BYTES
            },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn schema_identity_bounds_and_canonical_names() {
        for name in ["struct_u32<1,1;a,b>", "struct_u32_vec<32767,255;a,values>"] {
            let schema = StructValueSchema::parse(name).unwrap();
            assert_eq!(
                StructValueShape::from_tag(schema.shape.tag().unwrap()),
                Some(schema.shape)
            );
            assert_eq!(schema.fields().count(), 2);
        }
        for name in [
            "struct_u32<0,1;a>",
            "struct_u32<1,0;a>",
            "struct_u32<01,1;a>",
            "struct_u32<32768,1;a>",
            "struct_u32<1,256;a>",
            "struct_u32<1,1;>",
            "struct_u32<1,1;a,a>",
            "struct_u32<1,1;2a>",
        ] {
            assert!(StructValueSchema::parse(name).is_none(), "{name}");
        }
    }
}

/// Dynamic validator carried explicitly by the derived access plan.
pub fn ordinary_dynamic_kind(tag: u32) -> u32 {
    if tag == ABI_TY_STRING || StructValueShape::from_tag(tag).is_some_and(|s| s.string_tail) {
        2
    } else if dynamic_ordinary_size(tag).is_some() {
        1
    } else {
        0
    }
}
