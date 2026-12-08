// pub trait AssertEqHelper {
//     fn eq_bytes(&self, other: &Self) -> Option<bool>;
// }

// impl<T: PartialEq> AssertEqHelper for T {
//     fn eq_bytes(&self, other: &Self) -> Option<bool> {
//         Some(self == other)
//     }
// }

#![allow(dead_code)]

#[inline(always)]
pub fn eq_assert<L, R>(l: &L, r: &R) -> bool
where
    L: ?Sized + core::cmp::PartialEq<R>,
    R: ?Sized,
{
    l == r
}

/// Compare by "byte view" across containers: `&[u8]`, `Vec<u8>`, `[u8; N]`, str, String, etc.
#[inline(always)]
pub fn eq_bytes<L, R>(l: &L, r: &R) -> bool
where
    L: AsRef<[u8]> + ?Sized,
    R: AsRef<[u8]> + ?Sized,
{
    l.as_ref() == r.as_ref()
}
