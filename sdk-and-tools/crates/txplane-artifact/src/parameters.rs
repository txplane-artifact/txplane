//! Bounded host encoders for ordinary values. Schemas come from entry metadata.
use crate::entry_abi::*;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::fmt;

pub struct BoundedVector(pub Vec<u32>);
impl<'de> Deserialize<'de> for BoundedVector {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Values;
        impl<'de> Visitor<'de> for Values {
            type Value = BoundedVector;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded u32 array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element::<u32>()? {
                    if values.len() == VECTOR_U32_MAX_ELEMENTS {
                        return Err(de::Error::custom("vector element limit exceeded"));
                    }
                    values.push(value);
                }
                Ok(BoundedVector(values))
            }
        }
        decoder.deserialize_seq(Values)
    }
}

struct BoundedString(String);
impl<'de> Deserialize<'de> for BoundedString {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Text;
        impl<'de> Visitor<'de> for Text {
            type Value = BoundedString;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded UTF-8 string")
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value.len() > STRING_MAX_BYTES {
                    return Err(E::custom("string byte limit exceeded"));
                }
                Ok(BoundedString(value.to_owned()))
            }
        }
        decoder.deserialize_str(Text)
    }
}

pub fn encode_string(value: &str) -> Result<Vec<u8>, String> {
    let length = string_encoded_len(value).map_err(|_| "string byte limit exceeded")?;
    let mut bytes = vec![0; length];
    encode_string_value(value, &mut bytes).map_err(|_| "invalid string")?;
    Ok(bytes)
}

pub fn encode_struct_json(schema: &str, json: &str) -> Result<Vec<u8>, String> {
    // This separate bound covers JSON text, including escaped UTF-8 and field names.
    if json.len() > 32768 {
        return Err("struct JSON text limit exceeded".into());
    }
    let schema = StructValueSchema::parse(schema).ok_or("invalid struct schema")?;
    struct Seed<'a>(StructValueSchema<'a>);
    impl<'de> DeserializeSeed<'de> for Seed<'_> {
        type Value = Vec<u8>;
        fn deserialize<D: Deserializer<'de>>(self, decoder: D) -> Result<Self::Value, D::Error> {
            decoder.deserialize_map(self)
        }
    }
    impl<'de> Visitor<'de> for Seed<'_> {
        type Value = Vec<u8>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object matching the declared struct schema")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Vec<u8>, A::Error> {
            let shape = self.0.shape;
            let mut seen = 0u64;
            let mut fields = [0u32; STRUCT_VALUE_MAX_FIELDS];
            let mut tail = Vec::new();
            while let Some(key) = map.next_key::<String>()? {
                let position = self
                    .0
                    .fields()
                    .position(|name| name == key)
                    .ok_or_else(|| de::Error::custom("unknown struct field"))?;
                if seen & (1u64 << position) != 0 {
                    return Err(de::Error::custom("duplicate struct field"));
                }
                seen |= 1u64 << position;
                if position == shape.fields - 1 && shape.vector_tail {
                    let BoundedVector(values) = map.next_value()?;
                    tail.resize(
                        vector_u32_encoded_len(values.len())
                            .map_err(|_| de::Error::custom("vector element limit exceeded"))?,
                        0,
                    );
                    encode_vector_u32(&values, &mut tail)
                        .map_err(|_| de::Error::custom("invalid vector"))?;
                } else if position == shape.fields - 1 && shape.string_tail {
                    let BoundedString(value) = map.next_value()?;
                    tail = encode_string(&value).map_err(de::Error::custom)?;
                } else {
                    fields[position] = map.next_value::<u32>()?;
                }
            }
            let required = if shape.fields == 64 {
                u64::MAX
            } else {
                (1u64 << shape.fields) - 1
            };
            if seen != required {
                return Err(de::Error::custom("missing struct field"));
            }
            let mut result = Vec::with_capacity(shape.fixed_bytes() as usize + tail.len());
            for value in &fields[..shape.fixed_fields()] {
                result.extend(value.to_le_bytes());
            }
            result.extend(tail);
            Ok(result)
        }
    }
    let mut decoder = serde_json::Deserializer::from_str(json);
    let result = Seed(schema)
        .deserialize(&mut decoder)
        .map_err(|e| e.to_string())?;
    decoder.end().map_err(|e| e.to_string())?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn struct_fields_are_exact_and_encoded_in_schema_order() {
        let schema = "struct_u32<1,1;price,quantity>";
        assert_eq!(
            encode_struct_json(schema, r#"{"quantity":2,"price":7}"#).unwrap(),
            [7, 0, 0, 0, 2, 0, 0, 0]
        );
        for value in [
            r#"{"price":7}"#,
            r#"{"price":7,"price":8,"quantity":2}"#,
            r#"{"price":7,"quantity":2,"extra":0}"#,
            r#"{"price":-1,"quantity":2}"#,
            r#"{"price":7,"quantity":2} {}"#,
        ] {
            assert!(encode_struct_json(schema, value).is_err());
        }
        assert_eq!(
            encode_struct_json(
                "struct_u32_string<2,1;id,name>",
                r#"{"name":"中🙂","id":7}"#
            )
            .unwrap()
            .len(),
            12
        );
        assert!(encode_string(&"中".repeat(1366)).is_err());
    }
}
