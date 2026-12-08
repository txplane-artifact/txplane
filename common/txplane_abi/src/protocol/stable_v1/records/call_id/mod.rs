//! Frozen Call ID V1 namespace: `A7[31]` selects KCALL vs HCALL.

/// High bit of `A7`: set ⇒ HCALL namespace (kernel-only).
pub const HCALL_BIT: u32 = 1 << 31;

/// Classification of a raw `A7` call id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallClass {
    /// `A7 == 0` — invalid.
    Invalid,
    /// `A7[31] == 0` and non-zero — user→kernel KCALL namespace.
    Kcall,
    /// `A7[31] == 1` — kernel→host HCALL namespace.
    Hcall,
}

/// Classifies `call_id` from register `A7`.
#[inline]
pub const fn call_class(call_id: u32) -> CallClass {
    if call_id == 0 {
        CallClass::Invalid
    } else if call_id & HCALL_BIT != 0 {
        CallClass::Hcall
    } else {
        CallClass::Kcall
    }
}

#[inline]
pub const fn is_kcall_namespace(call_id: u32) -> bool {
    matches!(call_class(call_id), CallClass::Kcall)
}

#[inline]
pub const fn is_hcall(call_id: u32) -> bool {
    matches!(call_class(call_id), CallClass::Hcall)
}

#[inline]
pub const fn is_valid_call_id(call_id: u32) -> bool {
    !matches!(call_class(call_id), CallClass::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit31_splits_namespaces() {
        assert_eq!(call_class(0), CallClass::Invalid);
        assert_eq!(call_class(1), CallClass::Kcall);
        assert_eq!(call_class(HCALL_BIT | 1), CallClass::Hcall);
    }
}
