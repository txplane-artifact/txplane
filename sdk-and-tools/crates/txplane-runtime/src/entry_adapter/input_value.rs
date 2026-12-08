/// Supported ordinary entry values. Decode into owned memory only after validation.
pub trait InputValue: Sized {
    fn validate(input: &mut &[u8]) -> bool;
    fn decode(input: &mut &[u8]) -> Option<Self>;
}

impl InputValue for u32 {
    fn validate(input: &mut &[u8]) -> bool {
        Self::decode(input).is_some()
    }
    fn decode(input: &mut &[u8]) -> Option<Self> {
        let value = u32::from_le_bytes(input.get(..4)?.try_into().ok()?);
        *input = &input[4..];
        Some(value)
    }
}

#[doc(hidden)]
pub fn input_is_valid<T: InputValue>(input: &mut &[u8]) -> bool {
    T::validate(input)
}

#[doc(hidden)]
pub fn decode_input<T: InputValue>(input: &mut &[u8]) -> T {
    T::decode(input).unwrap_or_else(|| crate::call::panic(0xF001, b"invalid entry value"))
}

#[doc(hidden)]
pub fn validate_input<T: InputValue>(input: &mut &[u8]) {
    if !T::validate(input) {
        crate::call::panic(0xF001, b"invalid entry value");
    }
}

